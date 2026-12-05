# Configuration

Configuration lives at:

```text
/var/ossec/etc/wazuh-stix-taxii/config.json
```

Keep the file `640 root:wazuh` because it contains TAXII and indexer secrets.

## TAXII

| Key | Description |
|---|---|
| `taxii.server_url` | TAXII 2.1 discovery URL ending in `/taxii2/` |
| `taxii.api_root` | Optional explicit API root; normally auto-detected |
| `taxii.collections` | `[]` = all readable collections, or a list of collection IDs |
| `taxii.auth.type` | `none`, `basic`, or `bearer` |
| `taxii.auth.username/password` | Basic-auth credentials (when `basic`) |
| `taxii.auth.token` | Bearer token (when `bearer`) |
| `taxii.verify_ssl` | Verify the TAXII TLS certificate; disable only for lab/self-signed |
| `taxii.timeout`, `page_limit`, `max_pages` | HTTP and pagination guards |
| `taxii.retry` | Retry attempts/backoff for transient failures |

## Indicators

| Key | Description |
|---|---|
| `indicator.min_confidence` | Minimum STIX confidence to ingest |
| `indicator.types` | Supported STIX indicator types |
| `indicator.ioc_expiration_days` | Fail-safe expiry; `0` disables pruning by age |
| `indicator.strict_validation` | Require STIX 2.1 created/modified/valid_from |
| `indicator.cidr_expand_max` | Maximum IPv4 CIDR expansion into CDB keys |

## Output

| Key | Description |
|---|---|
| `output.lists_dir` | CDB list directory, normally `/var/ossec/etc/lists` |
| `output.cdb.enabled` | Write and reload CDB lists; set `false` for >1M indicators to use event-driven SQLite matching only |
| `output.list_prefix` | Prefix for `stix-ip`, `stix-domain`, etc. |
| `output.analysisd_socket` | Analysisd control socket for hot ruleset reload |
| `output.reload_command` | Fallback reload command, or `null` |
| `output.indexer.enabled` | Required for the two dashboards |
| `output.indexer.url` | Wazuh Indexer URL |
| `output.indexer.username/password` | Indexer credentials |
| `output.indexer.index_prefix` | Indicator index prefix (`wazuh-stix-taxii-indicators`) |
| `output.indexer.batch_size` | Bulk indexing batch size |

## Store and logging

| Key | Description |
|---|---|
| `store.path` | SQLite state database (`/var/ossec/etc/wazuh-stix-taxii/state/ti.db`) |
| `store.keep_raw` | Keep raw STIX JSON in SQLite (larger DB) |
| `logging.level` | `INFO` or `DEBUG` |
| `logging.file` | Sync log path |

## Recommended production settings

```json
{
  "taxii": {
    "verify_ssl": true,
    "page_limit": 1000,
    "max_pages": 1000,
    "retry": {"attempts": 3, "backoff": 2.0}
  },
  "indicator": {
    "strict_validation": true,
    "ioc_expiration_days": 90
  },
  "output": {
    "cdb": {"enabled": true},
    "indexer": {
      "enabled": true,
      "verify_ssl": true
    }
  }
}
```

If the TAXII server uses custom certificates, set `taxii.ca_bundle` to the CA
path and keep `verify_ssl` enabled.

## Wazuh 5 retro-hunt

The `wazuh5` block activates the Wazuh 5 adapter:

| Key | Description |
|---|---|
| `wazuh5.enabled` | Enable Wazuh 5 retro-hunt findings mode |
| `wazuh5.events_indices` | Event data stream patterns, default `wazuh-events-v5-*` |
| `wazuh5.findings_index` | Write target, default `wazuh-findings-v5-system-activity` |
| `wazuh5.lookback_hours` | How far back each run searches events |
| `wazuh5.batch_size` | Events requested per query |
| `wazuh5.max_events` | Maximum findings written per run |
| `wazuh5.scan_page_size` | Events fetched per search page (default 500) |
| `wazuh5.scan_max_events` | Hard cap on events scanned per index per run (default 5000) |
| `wazuh5.rule_id`, `rule_name`, `rule_level` | Metadata used on generated findings |

The sync still writes CDB source files in Wazuh 5 mode for compatibility and
debugging, but Wazuh 5 itself uses the indexer findings path, not CDB.
