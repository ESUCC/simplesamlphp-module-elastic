<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\elastic\Auth\Process;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Configuration;
use SimpleSAML\Error\Exception as SspException;
use SimpleSAML\Module\elastic\Auth\Process\AuditLog;

/**
 * AuditLog with a fixed track ID and hash key, so no real session or secretsalt is needed.
 */
final class TestableAuditLog extends AuditLog
{
    protected function getTrackId(): ?string
    {
        return 'track42';
    }


    protected function getHashKey(): string
    {
        return 'test-key';
    }
}


final class AuditLogTest extends TestCase
{
    private const IDP = 'https://idp.example.org/saml2/idp/metadata.php';

    private const SP = 'https://sp.example.org/sp';

    private string $dir;


    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/ssp-elastic-test-' . bin2hex(random_bytes(4));
        mkdir($this->dir);
        Configuration::setPreLoadedConfig(
            Configuration::loadFromArray(['loggingdir' => $this->dir, 'secretsalt' => 'salt']),
            'config.php',
        );
        $_SERVER['REMOTE_ADDR'] = '198.51.100.7';
    }


    protected function tearDown(): void
    {
        foreach (glob($this->dir . '/*') ?: [] as $file) {
            unlink($file);
        }
        rmdir($this->dir);
        unset($_SERVER['REMOTE_ADDR']);
    }


    /**
     * @param array<string, mixed> $config
     */
    private function filter(array $config = []): TestableAuditLog
    {
        return new TestableAuditLog($config, null);
    }


    /**
     * @param array<string, mixed> $extra
     * @return array<string, mixed>
     */
    private function state(array $extra = []): array
    {
        return $extra + [
            'Source' => ['entityid' => self::IDP],
            'Destination' => ['entityid' => self::SP],
            '\SimpleSAML\Auth\Source.id' => 'default-sp',
            'Attributes' => [
                'uid' => ['jdoe'],
                'mail' => ['jdoe@example.org'],
                'eduPersonAffiliation' => ['member', 'staff'],
                'urn:oid:1.3.6.1.4.1.5923.1.1.1.6' => ['jdoe@example.org'],
            ],
        ];
    }


    /**
     * @return list<array<string, mixed>>
     */
    private function events(): array
    {
        $events = [];
        foreach (file($this->dir . '/audit.ndjson', FILE_IGNORE_NEW_LINES) ?: [] as $line) {
            $events[] = json_decode($line, true, 512, JSON_THROW_ON_ERROR);
        }
        return $events;
    }


    public function testWritesOneLoginEventAndLeavesStateAlone(): void
    {
        $state = $this->state();
        $before = $state;

        $this->filter(['userIdAttribute' => 'uid'])->process($state);

        $this->assertSame($before, $state);
        $events = $this->events();
        $this->assertCount(1, $events);
        $e = $events[0];

        $this->assertSame(['authentication'], $e['event']['category']);
        $this->assertSame('login', $e['event']['action']);
        $this->assertSame('success', $e['event']['outcome']);
        $this->assertSame('simplesamlphp.audit', $e['event']['dataset']);
        $this->assertSame('jdoe', $e['user']['name']);
        $this->assertSame(self::IDP, $e['simplesamlphp']['source']['entityid']);
        $this->assertSame(self::SP, $e['simplesamlphp']['destination']['entityid']);
        $this->assertSame('default-sp', $e['simplesamlphp']['authsource']);
        $this->assertSame('track42', $e['simplesamlphp']['trackid']);
        $this->assertSame('198.51.100.7', $e['client']['ip']);
        $this->assertSame('Login ' . self::IDP . ' -> ' . self::SP, $e['message']);
    }


    public function testNoAttributesByDefault(): void
    {
        $state = $this->state();
        $this->filter()->process($state);

        $e = $this->events()[0];
        $this->assertArrayNotHasKey('attributes', $e['simplesamlphp']);
        $this->assertArrayNotHasKey('user', $e);
        $this->assertStringNotContainsString('jdoe', (string) file_get_contents($this->dir . '/audit.ndjson'));
    }


    public function testAttributeAllowListAndDotsInNames(): void
    {
        $state = $this->state();
        $this->filter([
            'attributes' => ['eduPersonAffiliation', 'urn:oid:1.3.6.1.4.1.5923.1.1.1.6', 'notPresent'],
        ])->process($state);

        $attrs = $this->events()[0]['simplesamlphp']['attributes'];
        $this->assertSame(
            [
                'eduPersonAffiliation' => ['member', 'staff'],
                'urn:oid:1_3_6_1_4_1_5923_1_1_1_6' => ['jdoe@example.org'],
            ],
            $attrs,
        );
    }


    public function testHashedUserId(): void
    {
        $state = $this->state();
        $this->filter(['userIdAttribute' => 'uid', 'hashUserId' => true])->process($state);

        $user = $this->events()[0]['user'];
        $this->assertSame(['hash' => hash_hmac('sha256', 'jdoe', 'test-key')], $user);
    }


    public function testMissingUserIdAttribute(): void
    {
        $state = $this->state();
        $this->filter(['userIdAttribute' => 'employeeNumber'])->process($state);
        $this->assertArrayNotHasKey('user', $this->events()[0]);
    }


    /**
     * @return array<string, array{mixed, list<string>, int, ?string, ?string}>
     */
    public static function chains(): array
    {
        $home = 'https://home-idp.example.edu';
        $hub = 'https://hub.example.org';
        $broker = 'https://broker.example.org';
        $edge = 'https://edge.example.org';

        return [
            'depth 0 (local auth source)' => [null, [], 0, self::IDP, self::IDP],
            'depth 1' => [[$home], [$home], 1, $home, $home],
            'depth 2' => [[$home, $hub], [$home, $hub], 2, $home, $hub],
            'depth 3' => [[$home, $hub, $broker], [$home, $hub, $broker], 3, $home, $broker],
            'depth 4' => [[$home, $hub, $broker, $edge], [$home, $hub, $broker, $edge], 4, $home, $edge],
            'duplicates and blanks' => [[$home, '', $hub, $home, ' ', $hub], [$home, $hub], 2, $home, $hub],
            'single string' => [$home, [$home], 1, $home, $home],
            'non-strings ignored' => [[$home, 42, null, ['x'], $hub], [$home, $hub], 2, $home, $hub],
        ];
    }


    /**
     * @param list<string> $chain
     */
    #[DataProvider('chains')]
    public function testAuthenticatingAuthorityChain(
        mixed $raw,
        array $chain,
        int $depth,
        ?string $origin,
        ?string $last,
    ): void {
        $state = $this->state($raw === null ? [] : ['saml:AuthenticatingAuthority' => $raw]);
        $this->filter()->process($state);

        $aa = $this->events()[0]['simplesamlphp']['authenticating_authority'];
        $this->assertSame($chain, $aa['chain']);
        $this->assertSame($depth, $aa['depth']);
        $this->assertSame($origin, $aa['origin'] ?? null);
        $this->assertSame($last, $aa['last'] ?? null);
        $this->assertArrayNotHasKey('truncated', $aa);
    }


    public function testChainIsCapped(): void
    {
        $raw = [];
        for ($i = 1; $i <= 5; $i++) {
            $raw[] = "https://idp$i.example.org";
        }
        $state = $this->state(['saml:AuthenticatingAuthority' => $raw]);
        $this->filter(['maxAuthorities' => 3])->process($state);

        $aa = $this->events()[0]['simplesamlphp']['authenticating_authority'];
        $this->assertSame(array_slice($raw, 0, 3), $aa['chain']);
        $this->assertSame(5, $aa['depth']);
        $this->assertSame($raw[0], $aa['origin']);
        $this->assertSame($raw[4], $aa['last']);
        $this->assertTrue($aa['truncated']);
    }


    public function testMessageUsesOrigin(): void
    {
        $state = $this->state(['saml:AuthenticatingAuthority' => ['https://home.example.edu', self::IDP]]);
        $this->filter()->process($state);
        $this->assertSame('Login https://home.example.edu -> ' . self::SP, $this->events()[0]['message']);
    }


    public function testEmptyStateStillLogs(): void
    {
        unset($_SERVER['REMOTE_ADDR']);
        $state = [];
        $this->filter(['userIdAttribute' => 'uid'])->process($state);

        $e = $this->events()[0];
        $this->assertSame(['chain' => [], 'depth' => 0], $e['simplesamlphp']['authenticating_authority']);
        $this->assertArrayNotHasKey('client', $e);
        $this->assertSame('Login unknown -> unknown', $e['message']);
    }


    public function testUnwritableFileDoesNotBreakLogin(): void
    {
        $errorLog = ini_set('error_log', $this->dir . '/php-error.log');
        try {
            $state = $this->state();
            $this->filter(['file' => $this->dir . '/missing-dir/audit.ndjson'])->process($state);
        } finally {
            ini_set('error_log', (string) $errorLog);
        }
        $this->assertFileDoesNotExist($this->dir . '/missing-dir/audit.ndjson');
    }


    /**
     * @return array<string, array{array<string, mixed>}>
     */
    public static function badConfigs(): array
    {
        return [
            'empty file' => [['file' => '']],
            'userIdAttribute not string' => [['userIdAttribute' => ['uid']]],
            'attributes not array' => [['attributes' => 'mail']],
            'attributes with non-string' => [['attributes' => ['mail', 3]]],
            'maxAuthorities zero' => [['maxAuthorities' => 0]],
        ];
    }


    /**
     * @param array<string, mixed> $config
     */
    #[DataProvider('badConfigs')]
    public function testInvalidConfigIsRejected(array $config): void
    {
        $this->expectException(SspException::class);
        $this->filter($config);
    }
}
