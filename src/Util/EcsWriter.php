<?php

declare(strict_types=1);

namespace SimpleSAML\Module\elastic\Util;

use DateTimeImmutable;
use DateTimeZone;
use JsonException;

/**
 * Appends ECS events (one JSON object per line) or plain text lines to a file.
 *
 * Design constraints:
 *  - Never throws: logging must never break a login. Failures go to PHP's error_log().
 *  - Never calls \SimpleSAML\Logger: this class is used *by* the logging handler, so that
 *    would recurse.
 *  - Opens, locks, appends and closes the file on every write and never keeps a handle open.
 *    That makes rename-based rotation (logrotate without copytruncate) safe: the next write
 *    simply creates a new file at the configured path.
 */
final class EcsWriter
{
    public const ECS_VERSION = '8.11.0';

    private const JSON_FLAGS = JSON_UNESCAPED_SLASHES
        | JSON_UNESCAPED_UNICODE
        | JSON_INVALID_UTF8_SUBSTITUTE
        | JSON_PRESERVE_ZERO_FRACTION
        | JSON_THROW_ON_ERROR;


    /**
     * Encode $event as JSON and append it as one line to $file.
     *
     * @param array<string, mixed> $event
     */
    public static function appendEvent(string $file, array $event): bool
    {
        try {
            $line = json_encode($event, self::JSON_FLAGS);
        } catch (JsonException $e) {
            self::reportFailure($file, 'could not encode event: ' . $e->getMessage());
            return false;
        }

        return self::appendLine($file, $line);
    }


    /**
     * Append $line plus a newline to $file under an exclusive lock.
     */
    public static function appendLine(string $file, string $line): bool
    {
        $fh = @fopen($file, 'ab');
        if ($fh === false) {
            self::reportFailure($file, 'could not open file for appending');
            return false;
        }

        $ok = false;
        try {
            if (@flock($fh, LOCK_EX)) {
                $data = $line . "\n";
                $written = @fwrite($fh, $data);
                @fflush($fh);
                @flock($fh, LOCK_UN);
                $ok = ($written === strlen($data));
            }
        } finally {
            @fclose($fh);
        }

        if (!$ok) {
            self::reportFailure($file, 'could not lock or write file');
        }
        return $ok;
    }


    /**
     * Current time as an RFC 3339 UTC timestamp with microseconds, e.g. 2026-12-08T10:15:30.123456Z.
     */
    public static function timestamp(): string
    {
        return (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d\TH:i:s.u\Z');
    }


    /**
     * Fields every event carries: @timestamp, ecs.version, service, host and process.
     *
     * @return array<string, mixed>
     */
    public static function baseEvent(string $serviceName): array
    {
        $event = [
            '@timestamp' => self::timestamp(),
            'ecs' => ['version' => self::ECS_VERSION],
            'service' => ['name' => $serviceName],
        ];

        $hostname = gethostname();
        if ($hostname !== false && $hostname !== '') {
            $event['host'] = ['hostname' => $hostname];
        }

        $pid = getmypid();
        if ($pid !== false) {
            $event['process'] = ['pid' => $pid];
        }

        return $event;
    }


    /**
     * Return $ip if it is a valid IPv4/IPv6 address (so it can be mapped as an `ip` field), otherwise null.
     */
    public static function validIp(mixed $ip): ?string
    {
        if (!is_string($ip)) {
            return null;
        }
        $ip = trim($ip);
        return filter_var($ip, FILTER_VALIDATE_IP) !== false ? $ip : null;
    }


    /**
     * Resolve a configured file name: absolute paths are kept, relative ones are put under $dir.
     */
    public static function resolvePath(string $file, string $dir): string
    {
        if ($file !== '' && $file[0] === '/') {
            return $file;
        }
        return rtrim($dir, '/') . '/' . $file;
    }


    private static function reportFailure(string $file, string $reason): void
    {
        // Rate-limit to one report per file and reason per process, so a full or
        // read-only disk doesn't flood the PHP error log.
        static $reported = [];
        $key = $file . "\0" . $reason;
        if (isset($reported[$key])) {
            return;
        }
        $reported[$key] = true;

        error_log(sprintf('simplesamlphp-module-elastic: %s: %s', $reason, $file));
    }
}
