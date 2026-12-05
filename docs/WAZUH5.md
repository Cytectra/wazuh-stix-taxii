# Wazuh 5 mode

Wazuh 5 is supported through a **retro-hunt findings** adapter. This page
explains why the mode exists, how it works, how to install it, and what was
tested.

Tested on **Wazuh 5.0.0-rc2** (single-node Docker: manager, indexer, dashboard).

## Why a separate mode?

Wazuh 5 removed the components the Wazuh 4.x integration depends on:

- `<integration>` / Wazuh integratord: removed.
- CDB lists: replaced by KVDBs managed by content management.
- Rules and decoders: created through content management, not copied as files.
- Alert schema: Wazuh 5 writes WCS **findings** to
  `wazuh-findings-v5-*`, not the 4.x `wazuh-alerts-*` documents.

Copying the 4.x XML rules and CDB files into Wazuh 5 does not work. The Wazuh 5
adapter therefore uses a different detection path that fits Wazuh 5's native
data model.

## Architecture

```text
TAXII 2.1 server
      │ scheduled sync (same TAXII client)
      ▼
SQLite + wazuh-stix-taxii-indicators* index
      │
      │ retro-hunt every timer run
      ▼
wazuh-events-v5-*  ── match ──►  wazuh-findings-v5-*
                                      │
                                      ▼
                    Wazuh 5 findings dashboards
```

The retro-hunt:

1. reads active indicators from the local SQLite store;
2. queries Wazuh 5 event data streams for matching WCS fields:
   - IPs: `source.ip`, `destination.ip`, `client.ip`, `server.ip`, `host.ip`
   - domains: `dns.question.name`, `url.domain`, host/source/destination domains
   - URLs: `url.full`, `url.original`, `http.url`
   - hashes: `file.hash.*`, `process.hash.*`
   - emails: `email.from.address`, `email.to.address`, `user.email`
3. writes one native WCS finding per matched indicator/event pair to
   `wazuh-findings-v5-system-activity`.

Findings include `threat.feed.name`, `threat.indicator.*`,
`threat.enrichments.matched.*`, `wazuh.integration.name`, agent/host context,
and the original event fields.

## Install

```bash
sudo cp -a wazuh-stix-taxii /opt/wazuh-stix-taxii
cd /opt/wazuh-stix-taxii
sudo ./install.sh --interval 15
```

The top-level installer detects Wazuh 5 and calls
`integration/install-wazuh5.sh`. It installs:

- package: `/var/wazuh-manager/wazuh-stix-taxii/`
- config: `/etc/wazuh-stix-taxii/config.json` (from `config/wazuh5.example.json`)
- state/lists/log directories
- `wazuh-stix-taxii-wazuh5-sync.service` and `.timer` (when systemd is running)

It does **not** edit `wazuh-manager.conf`, install rules/CDB files, or install
integratord.

The Wazuh 5 CLI/timer reads `/etc/wazuh-stix-taxii/config.json`. If you are
using the custom STIX/TAXII Feeds UI, the UI backend state is a separate source;
do not configure the same feed in both places.

Configure TAXII and indexer access in `/etc/wazuh-stix-taxii/config.json`:

```json
{
  "taxii": {
    "server_url": "https://taxii.example.com/taxii2/",
    "auth": {"type": "basic", "username": "USER", "password": "PASSWORD"},
    "verify_ssl": true
  },
  "output": {
    "indexer": {
      "enabled": true,
      "url": "https://127.0.0.1:9200",
      "username": "admin",
      "password": "INDEXER_PASSWORD",
      "verify_ssl": false
    }
  },
  "wazuh5": {
    "enabled": true,
    "events_indices": ["wazuh-events-v5-*"],
    "findings_index": "wazuh-findings-v5-system-activity",
    "lookback_hours": 24
  }
}
```

Keep the file `640 root:wazuh-manager`.

## Settings UI

The `wazuh5-plugin/` plugin adds **STIX/TAXII Settings** under **Server
management** in the Wazuh 5 dashboard. It supports multiple feeds, add/edit,
test, sync now, delete, interval, TLS, auth, collections, and enabled toggle.
The page automatically follows the Wazuh 5 dashboard light/dark theme. Add and
edit use a focused modal; delete uses a confirmation modal.

![Wazuh 5 STIX/TAXII settings](images/wazuh5-stix-settings.png)

![Wazuh 5 STIX/TAXII add-feed modal](images/wazuh5-stix-modal.png)

Install:

```bash
docker cp wazuh5-plugin/. single-node-wazuh.dashboard:/usr/share/wazuh-dashboard/plugins/wazuhStixTaxii
docker restart single-node-wazuh.dashboard
```

For a normal dashboard:

```bash
sudo ./wazuh5-plugin/install.sh /usr/share/wazuh-dashboard
sudo systemctl restart wazuh-dashboard
```

The plugin proxies to the `wazuh_soc` backend:

```text
http://host.docker.internal:8787
```

Set `WAZUH_STIX_TAXII_BACKEND` if the backend is elsewhere.

## First run

```bash
sudo ./verify.sh

sudo -u wazuh-manager env PYTHONPATH=/var/wazuh-manager/wazuh-stix-taxii \
  /var/wazuh-manager/framework/python/bin/python3 -m wazuh_stix_taxii.sync \
  --config /etc/wazuh-stix-taxii/config.json --full

sudo -u wazuh-manager env PYTHONPATH=/var/wazuh-manager/wazuh-stix-taxii \
  /var/wazuh-manager/framework/python/bin/python3 -m wazuh_stix_taxii.retrohunt \
  --config /etc/wazuh-stix-taxii/config.json
```

The timer runs both commands every configured interval (default 15 minutes).

## Dashboards

```bash
NDJSON=dashboard/wazuh-stix-taxii-dashboards-wazuh5.ndjson \
DASHBOARD_URL=https://127.0.0.1:443 \
DASHBOARD_USER=admin DASHBOARD_PASS='YOUR_DASHBOARD_PASSWORD' \
./dashboard/import_dashboards.sh
```

Open:

- **Threat Intelligence (STIX/TAXII)** — indicator coverage from the index.
- **IOC Matches — Wazuh findings (STIX/TAXII)** — WCS findings from the retro-hunt.

### Verified result

- TAXII sync: **17 indicators indexed**
- Retro-hunt: **3 findings** from a synthetic Wazuh 5 event containing a matching
  domain, IPv4, and URL
- Dashboards imported: **27 saved objects, 0 errors**
- Wazuh 5 IOC dashboard displayed the findings and per-indicator breakdown
- Wazuh 5 dashboard plugin loaded under **Server management**
- Add/delete feed through the Wazuh 5 UI verified against the live backend

![Wazuh 5 IOC Matches dashboard](images/wazuh5-ioc-matches-dashboard.png)

![Wazuh 5 Threat Intelligence dashboard](images/wazuh5-threat-intelligence-dashboard.png)

## Limitations

- This is **scheduled detection**, not inline integratord enrichment. Wazuh 5
  does not support integratord.
- Findings are written by the retro-hunt; they are not produced by a Wazuh 5
  Security Analytics detector.
- Wazuh 5's native CTI handles Wazuh-owned IOCs inline. This adapter is for
  **external TAXII feeds**.
- The Wazuh 5 dashboard uses WCS findings fields; 4.x `rule.*` fields are not
  used.
- Full native content-management integration (custom KVDBs, decoders, rules,
  detectors in the Custom space) is a future enhancement, not part of this mode.

## Uninstall

```bash
sudo ./uninstall.sh          # remove package/systemd units; keep config/data
sudo ./uninstall.sh --purge  # also remove config/logs
```
