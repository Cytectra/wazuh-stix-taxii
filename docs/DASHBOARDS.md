# Dashboards

Two dashboard sets are provided.

| Wazuh | File | Dashboard names |
|---|---|---|
| **4.14.x** | `wazuh-stix-taxii-dashboards.ndjson` | **Threat Intelligence (STIX/TAXII)**, **IOC Matches — Wazuh alerts (STIX/TAXII)** |
| **5.x** | `wazuh-stix-taxii-dashboards-wazuh5.ndjson` | **Threat Intelligence (STIX/TAXII)**, **IOC Matches — Wazuh findings (STIX/TAXII)** |

Each file contains 27 saved objects, including the index patterns.

## Wazuh 4.14.x

Data views:

- `wazuh-stix-taxii-indicators*` — indicator documents written by the sync.
- `wazuh-alerts-*` — alerts grouped by `rule.groups: stix_taxii`.

The IOC dashboard shows matched alerts, affected agents, rule levels, and
matched indicators.

## Wazuh 5.x

Data views:

- `wazuh-stix-taxii-indicators*` — indicator documents written by the sync.
- `wazuh-findings-v5-*` — WCS findings written by the retro-hunt.

The IOC dashboard shows findings grouped by `event.dataset: stix_taxii`,
including agent/host context, feed, indicator type, indicator value, matched
field, and confidence.

## Import

### Wazuh 4.14.x

```bash
DASHBOARD_URL=https://127.0.0.1:5601 \
DASHBOARD_USER=admin \
DASHBOARD_PASS='YOUR_DASHBOARD_PASSWORD' \
./dashboard/import_dashboards.sh
```

### Wazuh 5.x

```bash
NDJSON=dashboard/wazuh-stix-taxii-dashboards-wazuh5.ndjson \
DASHBOARD_URL=https://127.0.0.1:443 \
DASHBOARD_USER=admin \
DASHBOARD_PASS='YOUR_DASHBOARD_PASSWORD' \
./dashboard/import_dashboards.sh
```

The import is idempotent and uses `overwrite=true`.

Manual alternative:

1. Wazuh Dashboard → **Dashboards Management** → **Saved Objects**
2. **Import** → select the matching NDJSON file.
3. Choose overwrite when prompted.

## Data requirements

- Wazuh 4.x: the first sync must run with `output.indexer.enabled=true` and
  `rule.groups: stix_taxii` must exist in `wazuh-alerts-*`.
- Wazuh 5.x: the sync and retro-hunt must run; findings are written to
  `wazuh-findings-v5-system-activity`.
- Both modes require `wazuh-stix-taxii-indicators*` for the Threat Intelligence
  dashboard.

## Troubleshooting empty panels

Wazuh 4.x:

```bash
curl -k -u admin:'INDEXER_PASSWORD' \
  'https://127.0.0.1:9200/wazuh-stix-taxii-indicators/_count'
curl -k -u admin:'INDEXER_PASSWORD' \
  'https://127.0.0.1:9200/wazuh-alerts-*/_search?q=rule.groups:stix_taxii&size=1'
```

Wazuh 5.x:

```bash
curl -k -u admin:'INDEXER_PASSWORD' \
  'https://127.0.0.1:9200/wazuh-stix-taxii-indicators/_count'
curl -k -u admin:'INDEXER_PASSWORD' \
  'https://127.0.0.1:9200/wazuh-findings-v5-*/_search?q=event.dataset:stix_taxii&size=1'
```

If a count is zero, run the sync/retro-hunt and check
`/var/log/wazuh-stix-taxii/sync.log`.

## Preview

### Threat Intelligence (STIX/TAXII)

![Threat Intelligence dashboard](images/threat-intelligence-dashboard.png)

### IOC Matches — Wazuh alerts (STIX/TAXII) — Wazuh 4.14.x

![IOC Matches dashboard](images/ioc-matches-dashboard.png)

### Threat Intelligence (STIX/TAXII) — Wazuh 5.x

![Wazuh 5 Threat Intelligence dashboard](images/wazuh5-threat-intelligence-dashboard.png)

### IOC Matches — Wazuh findings — Wazuh 5.x

![Wazuh 5 IOC Matches dashboard](images/wazuh5-ioc-matches-dashboard.png)

## Wazuh 5 settings UI

The Wazuh 5 dashboard plugin adds **STIX/TAXII Settings** under **Server
management**. See [WAZUH5.md](WAZUH5.md#settings-ui).

![Wazuh 5 STIX/TAXII settings UI](images/wazuh5-stix-settings.png)
