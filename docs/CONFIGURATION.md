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
    "indexer": {
      "enabled": true,
      "verify_ssl": true
    }
  }
}
```

If the TAXII server uses custom certificates, set `taxii.ca_bundle` to the CA
path and keep `verify_ssl` enabled.
