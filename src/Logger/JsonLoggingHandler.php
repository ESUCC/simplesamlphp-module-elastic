<?php

declare(strict_types=1);

namespace SimpleSAML\Module\elastic\Logger;

use SimpleSAML\Configuration;
use SimpleSAML\Logger;
use SimpleSAML\Logger\LoggingHandlerInterface;
use SimpleSAML\Module\elastic\Util\EcsWriter;

/**
 * SimpleSAMLphp logging handler that writes ECS-formatted NDJSON for Elastic Agent to ship.
 *
 * Enable it in config.php:
 *
 *   'logging.handler' => \SimpleSAML\Module\elastic\Logger\JsonLoggingHandler::class,
 *   'logging.format'  => '%trackid|%srcip|%stat|%msg',
 *
 * SimpleSAML\Logger fills in %trackid, %msg, %srcip and %stat before calling the handler, so
 * the handler only ever sees a formatted string. With the format above, the handler splits
 * that string back into its parts (into at most 4 pieces, so a '|' inside the message is kept).
 * With any other format, the whole string becomes `message`.
 *
 * Options (config.php):
 *  - elastic.logfile      NDJSON file to write (default 'simplesamlphp.ndjson', relative to loggingdir)
 *  - elastic.level        least severe level written to the NDJSON file (default Logger::INFO).
 *                         Debug lines are filtered out here, however low logging.level is set.
 *  - elastic.debugfile    optional plain-text file that receives EVERY line the handler gets
 *                         (debug included). Keep it out of the directory Elastic Agent reads.
 *  - elastic.service_name service.name in every event (default 'simplesamlphp')
 */
class JsonLoggingHandler implements LoggingHandlerInterface
{
    /** The logging.format this handler knows how to split back into its parts. */
    public const FORMAT = '%trackid|%srcip|%stat|%msg';

    public const DATASET = 'simplesamlphp.log';

    /** syslog level number => ECS log.level / log.syslog.severity.name */
    private const LEVEL_NAMES = [
        Logger::EMERG => 'emergency',
        Logger::ALERT => 'alert',
        Logger::CRIT => 'critical',
        Logger::ERR => 'error',
        Logger::WARNING => 'warning',
        Logger::NOTICE => 'notice',
        Logger::INFO => 'info',
        Logger::DEBUG => 'debug',
    ];

    private string $logFile;

    private ?string $debugFile;

    private int $shipLevel;

    private string $serviceName;

    private string $format = self::FORMAT;


    public function __construct(Configuration $config)
    {
        $loggingDir = $config->getPathValue('loggingdir', sys_get_temp_dir()) ?? sys_get_temp_dir();

        $this->logFile = EcsWriter::resolvePath(
            $config->getOptionalString('elastic.logfile', 'simplesamlphp.ndjson'),
            $loggingDir,
        );

        $debugFile = $config->getOptionalString('elastic.debugfile', null);
        $this->debugFile = ($debugFile === null || $debugFile === '')
            ? null
            : EcsWriter::resolvePath($debugFile, $loggingDir);

        $this->shipLevel = $config->getOptionalInteger('elastic.level', Logger::INFO);
        $this->serviceName = $config->getOptionalString('elastic.service_name', 'simplesamlphp');
    }


    public function setLogFormat(string $format): void
    {
        $this->format = $format;
    }


    public function log(int $level, string $string): void
    {
        $parts = $this->parse($string);

        if ($this->debugFile !== null) {
            EcsWriter::appendLine($this->debugFile, $this->textLine($level, $parts));
        }

        // Syslog levels: a lower number means more severe. Anything less severe than
        // elastic.level (e.g. DEBUG when elastic.level is INFO) is never shipped.
        if ($level > $this->shipLevel) {
            return;
        }

        EcsWriter::appendEvent($this->logFile, $this->buildEvent($level, $parts));
    }


    /**
     * Split a formatted log string back into its parts.
     *
     * @return array{trackid: ?string, srcip: ?string, stat: bool, message: string}
     */
    public function parse(string $string): array
    {
        if ($this->format === self::FORMAT) {
            $pieces = explode('|', $string, 4);
            if (count($pieces) === 4) {
                [$trackId, $srcIp, $stat, $message] = $pieces;
                return [
                    'trackid' => $this->normalizeTrackId($trackId),
                    'srcip' => $srcIp === '' ? null : $srcIp,
                    'stat' => trim($stat) === 'STAT',
                    'message' => $message,
                ];
            }
        }

        // Unknown format (or a string that doesn't match it): keep the whole thing as the message.
        return ['trackid' => null, 'srcip' => null, 'stat' => false, 'message' => $string];
    }


    /**
     * @param array{trackid: ?string, srcip: ?string, stat: bool, message: string} $parts
     * @return array<string, mixed>
     */
    public function buildEvent(int $level, array $parts): array
    {
        $levelName = self::LEVEL_NAMES[$level] ?? ('unknown' . $level);

        $event = EcsWriter::baseEvent($this->serviceName);
        $event['log'] = [
            'level' => $levelName,
            'logger' => 'simplesamlphp',
            'syslog' => ['severity' => ['code' => $level, 'name' => $levelName]],
        ];
        $event['message'] = $parts['message'];
        $event['event'] = ['kind' => 'event', 'dataset' => self::DATASET];

        $ip = EcsWriter::validIp($parts['srcip']);
        if ($ip !== null) {
            $event['client'] = ['ip' => $ip];
        }

        $ssp = [];
        if ($parts['trackid'] !== null) {
            $ssp['trackid'] = $parts['trackid'];
        }
        if ($parts['stat']) {
            $ssp['stat'] = true;
            $event['tags'] = ['stat'];
        }
        if ($ssp !== []) {
            $event['simplesamlphp'] = $ssp;
        }

        return $event;
    }


    /**
     * Plain-text line for the local debug file: "<timestamp> <LEVEL> [<trackid>] [STAT ]<message>".
     *
     * @param array{trackid: ?string, srcip: ?string, stat: bool, message: string} $parts
     */
    private function textLine(int $level, array $parts): string
    {
        return sprintf(
            '%s %s [%s] %s%s',
            EcsWriter::timestamp(),
            strtoupper(self::LEVEL_NAMES[$level] ?? ('unknown' . $level)),
            $parts['trackid'] ?? 'N/A',
            $parts['stat'] ? 'STAT ' : '',
            $parts['message'],
        );
    }


    private function normalizeTrackId(string $trackId): ?string
    {
        // 'N/A' is what SimpleSAML\Logger substitutes for log lines at shutdown that have no track ID.
        if ($trackId === '' || $trackId === 'N/A' || $trackId === Logger::NO_TRACKID) {
            return null;
        }
        return $trackId;
    }
}
