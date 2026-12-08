# Fleet: "Custom Logs (Filestream)" integrations

Add **two** instances of the *Custom Logs (Filestream)* integration to the agent policy the
SimpleSAMLphp host's Elastic Agent is enrolled in. Use one instance per file so each file gets its own
dataset (and so its own data stream, mappings and retention).

| Setting            | App logs                                          | Audit / login events                       |
|--------------------|---------------------------------------------------|--------------------------------------------|
| Integration name   | `simplesamlphp-log`                               | `simplesamlphp-audit`                      |
| File paths         | `/var/log/simplesamlphp/simplesamlphp.ndjson*`    | `/var/log/simplesamlphp/audit.ndjson*`     |
| Exclude files      | `\.gz$`                                           | `\.gz$`                                    |
| Dataset name       | `simplesamlphp.log`                               | `simplesamlphp.audit`                      |
| Data stream        | `logs-simplesamlphp.log-<namespace>`              | `logs-simplesamlphp.audit-<namespace>`     |

The `*` at the end of the path matters: it also matches `simplesamlphp.ndjson.1`, so after logrotate
renames a file the agent can finish reading it (fingerprint identity recognises it as the same file
and resumes from the saved position, so nothing is read twice).

## Parsers (same YAML for both)

```yaml
- ndjson:
    target: ""
    add_error_key: true
    overwrite_keys: true
```

`overwrite_keys: true` lets the module's own `@timestamp`, `message`, `event.*` and `log.*` win
over the values the agent would set itself.

## Custom configurations (advanced YAML, same for both)

```yaml
# Identify files by a hash of their first bytes instead of inode/device. This is what makes
# rename-based rotation and Docker volumes safe. It is the default on Elastic Agent 9.x; it is
# harmless to set explicitly, and required on 8.x.
file_identity.fingerprint: ~
prospector.scanner.fingerprint:
  enabled: true
  # The default fingerprint length is 1024 bytes, so a file isn't read until it is at least that big.
  # A fresh audit file with a single ~800-byte event would wait for the next login. Every line starts
  # with {"@timestamp":"<microseconds>"..., so the first 64 bytes are unique enough.
  offset: 0
  length: 64
```

## Converting to a real integration package later

These are the same filestream input settings a standalone Filebeat would use, so they carry over
unchanged into a custom integration built with `elastic-package` (an input with these parsers, two
data streams, the field mappings from `elasticsearch-setup.console`, the pipelines and the ILM policies,
plus Kibana dashboards). Keep the dataset names (`simplesamlphp.log` / `simplesamlphp.audit`) and the
data written so far stays in the same data streams and stays searchable.
