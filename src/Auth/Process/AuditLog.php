<?php

declare(strict_types=1);

namespace SimpleSAML\Module\elastic\Auth\Process;

use SimpleSAML\Auth\ProcessingFilter;
use SimpleSAML\Configuration;
use SimpleSAML\Error\Exception as SspException;
use SimpleSAML\Logger;
use SimpleSAML\Module\elastic\Util\EcsWriter;
use SimpleSAML\Session;
use SimpleSAML\Utils;
use Throwable;

/**
 * Authproc filter that writes one ECS "login" audit event per SSO response, as NDJSON.
 *
 * It never changes $state and never interrupts a login: any error is logged and swallowed.
 *
 * Example (authproc.idp in config.php, or in an IdP's/SP's metadata):
 *
 *   90 => [
 *       'class'           => 'elastic:AuditLog',
 *       'file'            => '/var/log/simplesamlphp/audit.ndjson',
 *       'userIdAttribute' => 'uid',
 *       'attributes'      => ['eduPersonAffiliation'],
 *       'hashUserId'      => false,
 *   ],
 *
 * Options:
 *  - file            NDJSON file (default 'audit.ndjson', relative to loggingdir)
 *  - userIdAttribute attribute whose first value identifies the user (default: none)
 *  - attributes      allow-list of attributes to include (default: none, to keep personal data out of Elastic)
 *  - hashUserId      store an HMAC-SHA256 of the user ID (keyed with secretsalt) in user.hash instead of user.name
 *  - maxAuthorities  cap on the authenticating-authority chain stored in the event (default 20)
 *  - serviceName     service.name in the event (default 'simplesamlphp')
 */
class AuditLog extends ProcessingFilter
{
    public const DATASET = 'simplesamlphp.audit';

    /** State key where SimpleSAML\Auth\Source stores the ID of the auth source that was used. */
    private const AUTHSOURCE_KEY = '\SimpleSAML\Auth\Source.id';

    private string $file;

    private ?string $userIdAttribute;

    /** @var list<string> */
    private array $attributes;

    private bool $hashUserId;

    private int $maxAuthorities;

    private string $serviceName;

    private ?string $hashKey = null;


    /**
     * @param array<string, mixed> $config
     */
    public function __construct(array &$config, mixed $reserved)
    {
        parent::__construct($config, $reserved);

        $file = $config['file'] ?? 'audit.ndjson';
        if (!is_string($file) || $file === '') {
            throw new SspException('elastic:AuditLog: option "file" must be a non-empty string.');
        }
        $loggingDir = Configuration::getInstance()->getPathValue('loggingdir', sys_get_temp_dir())
            ?? sys_get_temp_dir();
        $this->file = EcsWriter::resolvePath($file, $loggingDir);

        $userIdAttribute = $config['userIdAttribute'] ?? null;
        if ($userIdAttribute !== null && (!is_string($userIdAttribute) || $userIdAttribute === '')) {
            throw new SspException('elastic:AuditLog: option "userIdAttribute" must be a non-empty string.');
        }
        $this->userIdAttribute = $userIdAttribute;

        $attributes = $config['attributes'] ?? [];
        if (!is_array($attributes)) {
            throw new SspException('elastic:AuditLog: option "attributes" must be a list of attribute names.');
        }
        $this->attributes = [];
        foreach ($attributes as $name) {
            if (!is_string($name) || $name === '') {
                throw new SspException('elastic:AuditLog: option "attributes" must only contain attribute names.');
            }
            $this->attributes[] = $name;
        }

        $this->hashUserId = (bool) ($config['hashUserId'] ?? false);

        $max = $config['maxAuthorities'] ?? 20;
        if (!is_int($max) || $max < 1) {
            throw new SspException('elastic:AuditLog: option "maxAuthorities" must be a positive integer.');
        }
        $this->maxAuthorities = $max;

        $serviceName = $config['serviceName'] ?? 'simplesamlphp';
        $this->serviceName = is_string($serviceName) && $serviceName !== '' ? $serviceName : 'simplesamlphp';
    }


    /**
     * @param array<string, mixed> $state
     */
    public function process(array &$state): void
    {
        try {
            EcsWriter::appendEvent($this->file, $this->buildEvent($state));
        } catch (Throwable $e) {
            // Auditing must never block a login.
            Logger::warning('elastic:AuditLog: could not write audit event: ' . $e->getMessage());
        }
    }


    /**
     * @param array<string, mixed> $state
     * @return array<string, mixed>
     */
    public function buildEvent(array $state): array
    {
        // Read the client IP before anything that can log: in CLI mode SimpleSAML\Logger
        // overwrites $_SERVER['REMOTE_ADDR'] with "CLI" on every log call.
        $ip = EcsWriter::validIp($_SERVER['REMOTE_ADDR'] ?? null);

        $event = EcsWriter::baseEvent($this->serviceName);
        $event['event'] = [
            'kind' => 'event',
            'category' => ['authentication'],
            'type' => ['start'],
            'action' => 'login',
            'outcome' => 'success',
            'dataset' => self::DATASET,
        ];

        $sourceEntityId = $this->entityId($state, 'Source');
        $destinationEntityId = $this->entityId($state, 'Destination');

        $ssp = [];
        if ($sourceEntityId !== null) {
            $ssp['source'] = ['entityid' => $sourceEntityId];
        }
        if ($destinationEntityId !== null) {
            $ssp['destination'] = ['entityid' => $destinationEntityId];
        }

        $authSource = $state[self::AUTHSOURCE_KEY] ?? null;
        if (is_string($authSource) && $authSource !== '') {
            $ssp['authsource'] = $authSource;
        }

        $ssp['authenticating_authority'] = $this->authenticatingAuthority($state, $sourceEntityId);

        $trackId = $this->getTrackId();
        if ($trackId !== null) {
            $ssp['trackid'] = $trackId;
        }

        $attributes = is_array($state['Attributes'] ?? null) ? $state['Attributes'] : [];

        $selected = $this->selectedAttributes($attributes);
        if ($selected !== []) {
            $ssp['attributes'] = $selected;
        }

        $event['simplesamlphp'] = $ssp;

        $user = $this->user($attributes);
        if ($user !== []) {
            $event['user'] = $user;
        }

        if ($ip !== null) {
            $event['client'] = ['ip' => $ip];
        }

        $event['message'] = sprintf(
            'Login %s -> %s',
            $ssp['authenticating_authority']['origin'] ?? $sourceEntityId ?? 'unknown',
            $destinationEntityId ?? 'unknown',
        );

        return $event;
    }


    /**
     * The chain of IdPs the user authenticated through, for proxies of any depth.
     *
     * saml:SP builds $state['saml:AuthenticatingAuthority'] as the AuthenticatingAuthority list from the
     * received assertion, followed by the issuer of that assertion. The first entry is therefore the
     * user's home IdP and the last is the IdP that answered this SimpleSAMLphp instance.
     *
     * @param array<string, mixed> $state
     * @return array{chain: list<string>, depth: int, origin?: string, last?: string, truncated?: bool}
     */
    public function authenticatingAuthority(array $state, ?string $fallback): array
    {
        $raw = $state['saml:AuthenticatingAuthority'] ?? [];
        if (is_string($raw)) {
            $raw = [$raw];
        }

        $chain = [];
        if (is_array($raw)) {
            foreach ($raw as $authority) {
                if (!is_string($authority)) {
                    continue;
                }
                $authority = trim($authority);
                // Unique, keeping the first occurrence so the order of the chain is preserved.
                if ($authority !== '' && !in_array($authority, $chain, true)) {
                    $chain[] = $authority;
                }
            }
        }

        $result = ['chain' => [], 'depth' => count($chain)];

        if ($chain === []) {
            // Not proxied (local auth source): the source entity is the authority.
            if ($fallback !== null) {
                $result['origin'] = $fallback;
                $result['last'] = $fallback;
            }
            return $result;
        }

        $result['origin'] = $chain[0];
        $result['last'] = $chain[count($chain) - 1];

        if (count($chain) > $this->maxAuthorities) {
            // Keep the start of the chain; origin and last above still describe both ends.
            $chain = array_slice($chain, 0, $this->maxAuthorities);
            $result['truncated'] = true;
        }
        $result['chain'] = $chain;

        return $result;
    }


    /**
     * The track ID of the current session, which ties this event to the app log lines.
     * Protected so tests can override it without a real session.
     */
    protected function getTrackId(): ?string
    {
        try {
            $trackId = Session::getSessionFromRequest()->getTrackID();
            return $trackId !== '' ? $trackId : null;
        } catch (Throwable) {
            return null;
        }
    }


    /**
     * Key used for hashUserId. Protected so tests can override it.
     */
    protected function getHashKey(): string
    {
        if ($this->hashKey === null) {
            $this->hashKey = (new Utils\Config())->getSecretSalt();
        }
        return $this->hashKey;
    }


    /**
     * @param array<string, mixed> $attributes
     * @return array<string, string>
     */
    private function user(array $attributes): array
    {
        if ($this->userIdAttribute === null) {
            return [];
        }

        $values = $attributes[$this->userIdAttribute] ?? null;
        $first = is_array($values) ? reset($values) : $values;
        if (!is_scalar($first) || (string) $first === '') {
            return [];
        }

        $userId = (string) $first;
        if ($this->hashUserId) {
            return ['hash' => hash_hmac('sha256', $userId, $this->getHashKey())];
        }
        return ['name' => $userId];
    }


    /**
     * The allow-listed attributes, as lists of strings.
     *
     * Dots in attribute names (e.g. urn:oid:1.3.6.1...) are replaced with '_', because Elasticsearch
     * would otherwise read them as nested objects.
     *
     * @param array<string, mixed> $attributes
     * @return array<string, list<string>>
     */
    private function selectedAttributes(array $attributes): array
    {
        $selected = [];
        foreach ($this->attributes as $name) {
            if (!array_key_exists($name, $attributes)) {
                continue;
            }
            $values = is_array($attributes[$name]) ? $attributes[$name] : [$attributes[$name]];
            $strings = [];
            foreach ($values as $value) {
                if (is_scalar($value)) {
                    $strings[] = (string) $value;
                }
            }
            if ($strings !== []) {
                $selected[str_replace('.', '_', $name)] = $strings;
            }
        }
        return $selected;
    }


    /**
     * @param array<string, mixed> $state
     */
    private function entityId(array $state, string $key): ?string
    {
        $entityId = $state[$key]['entityid'] ?? null;
        return is_string($entityId) && $entityId !== '' ? $entityId : null;
    }
}
