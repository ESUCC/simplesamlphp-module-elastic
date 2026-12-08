<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\elastic\Logger;

use PHPUnit\Framework\TestCase;
use SimpleSAML\Configuration;
use SimpleSAML\Logger;
use SimpleSAML\Module\elastic\Logger\JsonLoggingHandler;

final class JsonLoggingHandlerTest extends TestCase
{
    private string $dir;


    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/ssp-elastic-test-' . bin2hex(random_bytes(4));
        mkdir($this->dir);
    }


    protected function tearDown(): void
    {
        foreach (glob($this->dir . '/*') ?: [] as $file) {
            unlink($file);
        }
        rmdir($this->dir);
    }


    /**
     * @param array<string, mixed> $extra
     */
    private function handler(array $extra = []): JsonLoggingHandler
    {
        $config = Configuration::loadFromArray(['loggingdir' => $this->dir] + $extra);
        $handler = new JsonLoggingHandler($config);
        $handler->setLogFormat(JsonLoggingHandler::FORMAT);
        return $handler;
    }


    /**
     * @return list<array<string, mixed>>
     */
    private function events(string $file = 'simplesamlphp.ndjson'): array
    {
        $path = $this->dir . '/' . $file;
        if (!file_exists($path)) {
            return [];
        }
        $events = [];
        foreach (file($path, FILE_IGNORE_NEW_LINES) ?: [] as $line) {
            $decoded = json_decode($line, true, 512, JSON_THROW_ON_ERROR);
            $this->assertIsArray($decoded);
            $events[] = $decoded;
        }
        return $events;
    }


    public function testWritesEcsEvent(): void
    {
        $this->handler()->log(Logger::WARNING, 'abc123def4|192.0.2.10||Something odd happened');

        $events = $this->events();
        $this->assertCount(1, $events);
        $e = $events[0];

        $this->assertMatchesRegularExpression('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$/', $e['@timestamp']);
        $this->assertSame('warning', $e['log']['level']);
        $this->assertSame(4, $e['log']['syslog']['severity']['code']);
        $this->assertSame('Something odd happened', $e['message']);
        $this->assertSame('abc123def4', $e['simplesamlphp']['trackid']);
        $this->assertSame('192.0.2.10', $e['client']['ip']);
        $this->assertSame('simplesamlphp.log', $e['event']['dataset']);
        $this->assertSame('simplesamlphp', $e['service']['name']);
        $this->assertArrayNotHasKey('tags', $e);
    }


    public function testPipeInsideMessageIsKept(): void
    {
        $this->handler()->log(Logger::INFO, 't1|192.0.2.1||a|b|c');
        $this->assertSame('a|b|c', $this->events()[0]['message']);
    }


    public function testMultilineMessageStaysOneLine(): void
    {
        $this->handler()->log(Logger::ERR, "t1|192.0.2.1||line one\nline two");

        $raw = file_get_contents($this->dir . '/simplesamlphp.ndjson');
        $this->assertSame(1, substr_count((string) $raw, "\n"));
        $this->assertSame("line one\nline two", $this->events()[0]['message']);
    }


    public function testStatLine(): void
    {
        $this->handler()->log(Logger::NOTICE, 't1|192.0.2.1|STAT |{"event":"saml20-idp-SSO"}');

        $e = $this->events()[0];
        $this->assertTrue($e['simplesamlphp']['stat']);
        $this->assertSame(['stat'], $e['tags']);
        $this->assertSame('{"event":"saml20-idp-SSO"}', $e['message']);
    }


    public function testMissingTrackIdAndCliSourceAreOmitted(): void
    {
        $this->handler()->log(Logger::INFO, 'N/A|CLI||shutdown');

        $e = $this->events()[0];
        $this->assertArrayNotHasKey('simplesamlphp', $e);
        $this->assertArrayNotHasKey('client', $e);
    }


    public function testIpv6ClientIp(): void
    {
        $this->handler()->log(Logger::INFO, 't1|2001:db8::1||hello');
        $this->assertSame('2001:db8::1', $this->events()[0]['client']['ip']);
    }


    public function testInvalidUtf8IsSubstitutedNotDropped(): void
    {
        $this->handler()->log(Logger::INFO, "t1|192.0.2.1||bad \xC3\x28 byte");
        $this->assertStringStartsWith('bad ', $this->events()[0]['message']);
    }


    public function testUnknownFormatKeepsWholeString(): void
    {
        $handler = $this->handler();
        $handler->setLogFormat('%date %level [%trackid] %msg');
        $handler->log(Logger::INFO, 'Dec 8 10:00:00 %level [t1] hello');

        $e = $this->events()[0];
        $this->assertSame('Dec 8 10:00:00 %level [t1] hello', $e['message']);
        $this->assertArrayNotHasKey('simplesamlphp', $e);
    }


    public function testDebugIsNotShippedByDefault(): void
    {
        $handler = $this->handler();
        $handler->log(Logger::DEBUG, 't1|192.0.2.1||debug detail');
        $handler->log(Logger::INFO, 't1|192.0.2.1||info line');

        $events = $this->events();
        $this->assertCount(1, $events);
        $this->assertSame('info line', $events[0]['message']);
    }


    public function testShipLevelIsConfigurable(): void
    {
        $handler = $this->handler(['elastic.level' => Logger::WARNING]);
        $handler->log(Logger::NOTICE, 't1|192.0.2.1||notice');
        $handler->log(Logger::ERR, 't1|192.0.2.1||error');

        $events = $this->events();
        $this->assertCount(1, $events);
        $this->assertSame('error', $events[0]['message']);
    }


    public function testDebugFileGetsEverythingNdjsonDoesNot(): void
    {
        $handler = $this->handler(['elastic.debugfile' => 'debug.log']);
        $handler->log(Logger::DEBUG, 't1|192.0.2.1||<samlp:Response>secret</samlp:Response>');
        $handler->log(Logger::INFO, 't1|192.0.2.1||info line');

        $debug = file($this->dir . '/debug.log', FILE_IGNORE_NEW_LINES) ?: [];
        $this->assertCount(2, $debug);
        $this->assertMatchesRegularExpression('/ DEBUG \[t1\] <samlp:Response>secret<\/samlp:Response>$/', $debug[0]);
        $this->assertMatchesRegularExpression('/ INFO \[t1\] info line$/', $debug[1]);

        $events = $this->events();
        $this->assertCount(1, $events);
        $this->assertStringNotContainsString('secret', (string) file_get_contents($this->dir . '/simplesamlphp.ndjson'));
    }


    public function testAbsoluteLogfilePath(): void
    {
        $handler = $this->handler(['elastic.logfile' => $this->dir . '/custom.ndjson']);
        $handler->log(Logger::INFO, 't1|192.0.2.1||hi');
        $this->assertCount(1, $this->events('custom.ndjson'));
    }


    public function testWriteFailureDoesNotThrow(): void
    {
        $handler = $this->handler(['elastic.logfile' => $this->dir . '/missing-dir/x.ndjson']);

        $errorLog = ini_set('error_log', $this->dir . '/php-error.log');
        try {
            $handler->log(Logger::ERR, 't1|192.0.2.1||cannot be written');
        } finally {
            ini_set('error_log', (string) $errorLog);
        }

        $this->assertFileDoesNotExist($this->dir . '/missing-dir/x.ndjson');
        $this->assertStringContainsString(
            'simplesamlphp-module-elastic',
            (string) file_get_contents($this->dir . '/php-error.log'),
        );
    }


    public function testRenameRotationStartsNewFile(): void
    {
        $handler = $this->handler();
        $handler->log(Logger::INFO, 't1|192.0.2.1||before');
        rename($this->dir . '/simplesamlphp.ndjson', $this->dir . '/simplesamlphp.ndjson.1');
        $handler->log(Logger::INFO, 't1|192.0.2.1||after');

        $this->assertSame('before', $this->events('simplesamlphp.ndjson.1')[0]['message']);
        $this->assertSame('after', $this->events()[0]['message']);
    }
}
