# Dashboards

`dashboard/wazuh-stix-taxii-dashboards.ndjson` contains 27 saved objects and
two dashboards:

1. **Threat Intelligence (STIX/TAXII)**
2. **IOC Matches — Wazuh alerts (STIX/TAXII)**

The file also imports the index patterns:

- `wazuh-stix-taxii-indicators*` — indicator documents written by the sync
- `wazuh-alerts-*` — matched Wazuh alerts

## Threat Intelligence (STIX/TAXII)

Use this dashboard to verify feed health and indicator coverage:

- indicator documents and distinct STIX indicators
- active feeds, expiring-within-7-days, active/expiring/expired split
- indicators by observable type and by feed
- confidence distribution
- first-seen timeline
- top feeds and labels
- **Indicator explorer** and **Expiring indicators** saved searches

Data source: `wazuh-stix-taxii-indicators`.

## IOC Matches — Wazuh alerts (STIX/TAXII)

Use this dashboard for detection operations:

- IOC match alert count and timeline
- matched alerts list
- reporting agents and affected original agents
- distinct matched indicators
- matches grouped by rule level
- **IOC match alerts** saved search filtered with
  `rule.groups: stix_taxii`
- **Matched IOC details** saved search

Data source: `wazuh-alerts-*`.

## Preview

### Threat Intelligence (STIX/TAXII)

![Threat Intelligence dashboard](images/threat-intelligence-dashboard.png)

### IOC Matches — Wazuh alerts (STIX/TAXII)

![IOC Matches dashboard](images/ioc-matches-dashboard.png)

## Import

```bash
DASHBOARD_URL=https://127.0.0.1:5601 \
DASHBOARD_USER=admin \
DASHBOARD_PASS='YOUR_DASHBOARD_PASSWORD' \
./dashboard/import_dashboards.sh
```

If your dashboard uses the all-in-one default, replace `5601` with `443`.
The import is idempotent and uses `overwrite=true`.

Manual alternative:

1. Wazuh Dashboard → **Dashboards Management** → **Saved Objects**
2. **Import** → select
   `dashboard/wazuh-stix-taxii-dashboards.ndjson`
3. Choose overwrite when prompted.

## Requirements for populated panels

- The first sync must have run with `output.indexer.enabled=true`.
- `wazuh-stix-taxii-indicators` must exist in the indexer.
- For IOC Matches, at least one alert must match rules
  `100790` or `100800–100832`.
- The dashboard user needs read access to both index patterns.

## Troubleshooting empty panels

```bash
curl -k -u admin:'INDEXER_PASSWORD' \
  'https://127.0.0.1:9200/wazuh-stix-taxii-indicators/_count'

curl -k -u admin:'INDEXER_PASSWORD' \
  'https://127.0.0.1:9200/wazuh-alerts-*/_search?q=rule.groups:stix_taxii&size=1'
```

If the count is zero, run the sync and check
`/var/log/wazuh-stix-taxii/sync.log`. If alerts are zero, validate rules
`100800-stix-taxii_rules.xml` and trigger a test IOC alert.
