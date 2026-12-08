# simplesamlphp-module-elastic

Gets SimpleSAMLphp (2.x) logs into Elastic as structured [ECS](https://www.elastic.co/guide/en/ecs/current/index.html) events:

- **`JsonLoggingHandler`**: a logging handler that writes the application log as NDJSON (one JSON object per line).
  Debug lines can go to a local-only text file and are **never** written to the shipped file.
- **`elastic:AuditLog`**: an authproc filter that writes one login audit event per SSO response,
  including the full **authenticating-authority chain** for proxies of any depth.

The module only writes local files. **Elastic Agent** tails them and ships them, so a slow or down
Elastic cluster never affects logins.

```
SimpleSAMLphp ──> /var/log/simplesamlphp/simplesamlphp.ndjson ──┐
              ──> /var/log/simplesamlphp/audit.ndjson ──────────┼──> Elastic Agent ──> Elasticsearch
              ──> /var/simplesamlphp/debug/*.log  (local only, never shipped)
                  logrotate: rename daily, keep 3 days locally ─┘
```

## Install

```sh
composer repo add nnnc vcs https://github.com/nnnc-org/simplesamlphp-module-elastic
composer require nnnc-org/simplesamlphp-module-elastic
```

## Configure SimpleSAMLphp

`config/config.php`:

```php
'loggingdir'        => '/var/log/simplesamlphp/',   // the directory Elastic Agent reads
'logging.handler'   => \SimpleSAML\Module\elastic\Logger\JsonLoggingHandler::class,
'logging.format'    => '%trackid|%srcip|%stat|%msg', // required: the handler splits on this
'logging.level'     => \SimpleSAML\Logger::DEBUG,     // everything the handler receives (incl. debug file)
'elastic.level'     => \SimpleSAML\Logger::INFO,      // least severe level that is shipped to Elastic
'elastic.debugfile' => '/var/simplesamlphp/debug/simplesamlphp-debug.log', // optional, local only
// 'elastic.logfile'      => 'simplesamlphp.ndjson',  // default, relative to loggingdir
// 'elastic.service_name' => 'simplesamlphp',         // service.name in every event

'module.enable' => [
    'elastic' => true,
    // ...
],
```

| Option | Default | Meaning |
|---|---|---|
| `elastic.logfile` | `simplesamlphp.ndjson` | NDJSON output; relative paths are under `loggingdir` |
| `elastic.level` | `Logger::INFO` | least severe level written to the NDJSON file, whatever `logging.level` is set to |
| `elastic.debugfile` | none | plain-text file that receives **every** line the handler gets, debug included |
| `elastic.service_name` | `simplesamlphp` | `service.name` |

Login audit events, in `authproc.idp` (or in the IdP's hosted metadata):

```php
'authproc.idp' => [
    // ... run it late, after attributes are final
    90 => [
        'class'           => 'elastic:AuditLog',
        'file'            => '/var/log/simplesamlphp/audit.ndjson', // default: audit.ndjson under loggingdir
        'userIdAttribute' => 'uid',                    // optional
        'hashUserId'      => false,                    // true: HMAC-SHA256 (keyed with secretsalt) in user.hash
        'attributes'      => ['eduPersonAffiliation'], // allow-list; default: none
        // 'maxAuthorities' => 20,                     // cap on the chain stored in an event
    ],
],
```

Note: `authproc.idp` runs for every SSO response the IdP sends, so a user with an existing session
who logs into a second SP produces a second event. That's one event per service login, not one per
password entry.

### Keeping debug output out of Elastic

SimpleSAMLphp has one handler and one `logging.level`. When `logging.level` is `DEBUG`, the handler
receives full SAML messages and attributes, and it splits them:

- every line goes to `elastic.debugfile` (plain text, for local troubleshooting)
- only lines at `elastic.level` or more severe (default INFO) go to the NDJSON file

Keep the debug file in a directory that is **not** mounted into the Elastic Agent container (see
`docs/elastic-agent/docker-compose.override.yml`). The integration paths only match `*.ndjson*`
as well, so the debug file is excluded both by directory and by name.

## Event fields

App log (`event.dataset: simplesamlphp.log`): `@timestamp`, `log.level`, `log.syslog.severity.code`,
`message`, `client.ip`, `simplesamlphp.trackid`, `simplesamlphp.stat` and `tags: [stat]` for statistics lines,
`service.name`, `host.hostname`, `process.pid`.

Audit (`event.dataset: simplesamlphp.audit`): `event.category: [authentication]`, `event.action: login`,
`event.outcome: success`, `user.name` or `user.hash`, `client.ip`, `simplesamlphp.trackid` (the same value
as in the app log, so you can join the two), `simplesamlphp.source.entityid`, `simplesamlphp.destination.entityid`,
`simplesamlphp.authsource`, `simplesamlphp.attributes.*` (allow-listed only; dots in names become `_`), and:

| Field | Example (user → district IdP → hub → this proxy) |
|---|---|
| `simplesamlphp.authenticating_authority.chain` | `["https://district1.example.edu/idp", "https://hub.example.org/idp"]` |
| `simplesamlphp.authenticating_authority.origin` | `https://district1.example.edu/idp` (home IdP) |
| `simplesamlphp.authenticating_authority.last` | `https://hub.example.org/idp` (the hop that answered this instance) |
| `simplesamlphp.authenticating_authority.depth` | `2` (`0` for a local auth source; `origin`/`last` then fall back to the source entity) |

The order follows how `saml:SP` builds `saml:AuthenticatingAuthority`: the assertion's
AuthenticatingAuthority list first, then the assertion's issuer appended. So the first entry is always the home IdP.
Because `chain` is a keyword array, a `term` query on it matches a given IdP at any hop.

## Shipping with Elastic Agent

See `docs/elastic-agent/`:

- `docker-compose.override.yml`: an Elastic Agent container (Fleet-managed, log volume read-only, persistent
  state) and a logrotate sidecar
- `fleet-custom-logs-integrations.md`: the two *Custom Logs (Filestream)* integrations to add in Fleet
  (paths, parsers, fingerprint settings), and how to turn them into a real integration package later
- `elasticsearch-setup.console`: Kibana Dev Tools requests for the `@custom` mappings, ILM retention,
  optional GeoIP, and example queries

## Rotation and retention

Local files are only a buffer for Elastic or Elastic Agent outages. `docs/logrotate/simplesamlphp-elastic` rotates
daily and keeps 3 days, using rename and not `copytruncate`. That's safe because the module opens and closes the file
on every write, so the next line creates a new file. The agent follows the renamed file until it has read
all of it. You lose data only if the agent is down for longer than the `rotate` window.
Long-term retention is set in Elastic with ILM (30 days for app logs and 365 for audit in the example).

## Development

```sh
composer install
vendor/bin/phpunit
```
