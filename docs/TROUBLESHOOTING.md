# Troubleshooting

## `wazuh-analysisd -t` reports a missing `stix-*` list

`analysisd` aborts if a registered `<list>` file is absent. The installer
creates empty placeholders. Re-run:

```bash
sudo ./install.sh
ls -l /var/ossec/etc/lists/stix-*
```

Ensure the `wazuh` user can write `*.cdb.tmp` in `/var/ossec/etc/lists`.

## TAXII authentication/TLS errors

Validate the endpoint independently:

```bash
curl -k -u 'user:password' \
  -H 'Accept: application/taxii+json;version=2.1' \
  'https://TAXII_HOST/taxii2/'
```

- For self-signed servers, set `taxii.verify_ssl=false` only in a lab.
- Prefer `taxii.ca_bundle` with `verify_ssl=true` in production.
- Confirm the URL is the discovery URL, not a collection URL.

## Sync succeeds but CDB lists are empty

Check:

```bash
wc -l /var/ossec/etc/lists/stix-*
tail -50 /var/log/wazuh-stix-taxii/sync.log
```

Possible causes:

- indicators are filtered by `min_confidence`, unsupported patterns, or expiry
- the TAXII collections contain no supported indicator types
- `output.lists_dir` is not `/var/ossec/etc/lists`

## Dashboard panels are empty

```bash
curl -k -u admin:'INDEXER_PASSWORD' \
  'https://127.0.0.1:9200/wazuh-stix-taxii-indicators/_count'
```

- `count=0`: the first sync has not run or indexer output is disabled.
- Count > 0 but panels empty: refresh the index-pattern fields or re-import
  the NDJSON.
- IOC Matches empty: no alert has matched `rule.groups: stix_taxii` yet.

## Timer does not run

```bash
systemctl status wazuh-stix-taxii-sync.timer
systemctl list-timers wazuh-stix-taxii-sync.timer
journalctl -u wazuh-stix-taxii-sync.service -n 100
```

If the timer was installed with `--no-start-timer`:

```bash
sudo systemctl enable --now wazuh-stix-taxii-sync.timer
```

## Integratord does not enrich alerts

- Confirm `/var/ossec/etc/ossec.conf` contains the integration block.
- Confirm the launcher exists:
  `/var/ossec/integrations/custom-stix-taxii.py`
- Check `/var/log/wazuh-stix-taxii/integrations.log`.
- Ensure matched alerts have `rule.groups: stix_taxii`.

## Uninstall

```bash
sudo ./uninstall.sh
# remove config/state/lists/logs too:
sudo ./uninstall.sh --purge
```

## Wazuh 5 findings are empty

Check the Wazuh 5 data streams and the retro-hunt:

```bash
# Indicator documents
curl -k -u admin:'INDEXER_PASSWORD' \
  'https://127.0.0.1:9200/wazuh-stix-taxii-indicators/_count'

# Retro-hunt output
sudo -u wazuh-manager env PYTHONPATH=/var/wazuh-manager/wazuh-stix-taxii \
  /var/wazuh-manager/framework/python/bin/python3 -m wazuh_stix_taxii.retrohunt \
  --config /etc/wazuh-stix-taxii/config.json --dry-run

# Findings
curl -k -u admin:'INDEXER_PASSWORD' \
  'https://127.0.0.1:9200/wazuh-findings-v5-*/_search?q=event.dataset:stix_taxii&size=1'
```

Common causes:

- `wazuh5.enabled` is false.
- No events in `wazuh-events-v5-*` during `lookback_hours`.
- The event uses a field not covered by the IOC field map (see
  [WAZUH5.md](WAZUH5.md)).
- The indexer account cannot read the event data stream or write the findings
  data stream.
- The sample event was indexed with a future timestamp; the dashboard time
  range excludes it.

## Wazuh 5 timer

```bash
systemctl status wazuh-stix-taxii-wazuh5-sync.timer
journalctl -u wazuh-stix-taxii-wazuh5-sync.service -n 100
```

## Wazuh 5 dashboard indexing errors

Re-import the Wazuh 5 NDJSON after an upgrade:

```bash
NDJSON=dashboard/wazuh-stix-taxii-dashboards-wazuh5.ndjson \
DASHBOARD_URL=https://127.0.0.1:443 \
DASHBOARD_USER=admin DASHBOARD_PASS='...' \
./dashboard/import_dashboards.sh
```
