# Wazuh STIX/TAXII

**Turn TAXII threat intelligence into native Wazuh findings — on Wazuh 4.14.x and Wazuh 5.x.**

[![Wazuh 4.14.x](https://img.shields.io/badge/Wazuh-4.14.x-005571?style=flat-square)](https://wazuh.com/)
[![Wazuh 5.x](https://img.shields.io/badge/Wazuh-5.x-005571?style=flat-square)](https://wazuh.com/)
[![STIX 2.1](https://img.shields.io/badge/STIX-2.1-6f42c1?style=flat-square)](https://oasis-open.github.io/cti-documentation/stix/intro)
[![TAXII 2.1](https://img.shields.io/badge/TAXII-2.1-6f42c1?style=flat-square)](https://oasis-open.github.io/cti-documentation/taxii/intro)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![GPL-2.0](https://img.shields.io/badge/License-GPL--2.0-success?style=flat-square)](LICENSE)

A lean, production-oriented STIX 2.1 / TAXII 2.1 integration for **Wazuh**.
It pulls indicators from any TAXII 2.1 server, turns them into local detection
data, and gives analysts multi-feed settings plus two dashboards: intelligence
coverage and IOC matches.

```text
TAXII 2.1 feed  →  SQLite + indexer  →  Wazuh detection  →  findings + dashboards
```

## Project status

**Production target: Wazuh 4.14.x.** The CDB, analysisd rules, integratord
enrichment, installer, and dashboards are the supported production path.

**Wazuh 5.x is a compatibility preview.** It has been tested with
`5.0.0-rc2`, not a stable Wazuh 5 release. Wazuh 5 removed `<integration>` and
CDB lists, so this mode uses scheduled retro-hunt findings instead of native
integratord enrichment; the dashboard settings plugin also requires a running
`wazuh_soc` backend. Do not treat the Wazuh 5 path as production-certified
until Wazuh 5 is GA and the Wazuh 5 native content-management adapter is
implemented and tested.

See [PRODUCTION.md](PRODUCTION.md) for the readiness checklist and
[SECURITY.md](SECURITY.md) for the security model and reporting process.

## Why this exists

Wazuh is excellent at collecting and correlating telemetry. Threat intelligence
usually arrives as STIX/TAXII, but Wazuh does not ship a native TAXII client.
The usual workarounds add either a full OpenCTI stack, a MISP hop, or a fragile
cron-and-CSV script.

This project closes that gap without adding a second SOC platform:

- **TAXII in, Wazuh out.** One sync engine moves indicators from any TAXII 2.1
  discovery endpoint into the manager you already run.
- **Native on 4.14.x.** CDB lists, analysisd rules, and integratord enrichment —
  no per-alert call to an external TI API.
- **Works on 5.x too.** Wazuh 5 removed integratord and CDB lists, so the Wazuh 5
  mode runs a scheduled retro-hunt and writes native WCS findings.
- **Settings UI on both generations.** Wazuh 4 uses the custom SOC console;
  Wazuh 5 gets a native dashboard plugin under **Server management** with
  modal-based add/edit, test, sync, delete, and per-feed intervals.
- **Small footprint.** Python standard library only. No Docker, PostgreSQL,
  Redis, Celery, or vendor agent required.

## Compatibility

| Wazuh version | Detection path | Status |
|---|---|---|
| **4.14.x** | CDB lists + analysisd rules + integratord | ✅ Supported and tested |
| **5.x** | TAXII sync + scheduled retro-hunt → WCS findings | ✅ Supported and tested on 5.0.0-rc2 |

Wazuh 5 removed `<integration>` and CDB lists. In Wazuh 5 mode, the timer runs
the TAXII sync and then a retro-hunt that compares events in
`wazuh-events-v5-*` with the local indicator store and writes findings to
`wazuh-findings-v5-*`. Wazuh 5's built-in CTI continues to provide Wazuh-owned
inline intelligence; this mode adds external TAXII feeds.

See **[docs/WAZUH5.md](docs/WAZUH5.md)** for the Wazuh 5 architecture,
limitations, and test evidence.

## At a glance

| | |
|---|---|
| **Input** | TAXII 2.1 discovery URL; basic, bearer, or no auth |
| **Indicator store** | SQLite + `wazuh-stix-taxii-indicators*` indexer documents |
| **Wazuh 4.14.x detection** | Native CDB rules `100790` and `100800–100832` + integratord enrichment |
| **Wazuh 5.x detection** | Scheduled retro-hunt → WCS findings `wazuh-findings-v5-*` |
| **Automation** | `systemd` timer, default every 15 minutes |
| **Dashboards** | Threat Intelligence (STIX/TAXII) + IOC Matches |
| **UI** | Wazuh 4 custom SOC console + Wazuh 5 dashboard plugin (Server management) |
| **Dependencies** | Python 3.8+ standard library only |

## Settings sources: UI or config file

There are two independent ways to run the integration. Pick one source of truth
per feed:

| Source | Where feed settings live | Who schedules sync |
|---|---|---|
| **Installer / CLI mode** | `config.json` on the Wazuh manager (Wazuh 4: `/var/ossec/etc/wazuh-stix-taxii/config.json`; Wazuh 5: `/etc/wazuh-stix-taxii/config.json`) | The installed systemd timer |
| **Wazuh 4 custom SOC console** | The `wazuh_soc` backend state database | The `wazuh_soc` scheduler |
| **Wazuh 5 dashboard plugin** | The same `wazuh_soc` backend state database, via the dashboard proxy | The `wazuh_soc` scheduler |

If you configure feeds in the UI — either the Wazuh 4 SOC console or the Wazuh 5
**Server management → STIX/TAXII Settings** page — you do **not** need to edit
`/var/ossec/etc/wazuh-stix-taxii/config.json` for feed settings. The backend
stores feed credentials, interval, and last-sync state and runs the per-feed
scheduler.

Do not configure the same feed in both places: you would get two independent
sync jobs and potentially two copies of the data.

## Quick start

### Wazuh 4.14.x

```bash
sudo cp -a wazuh-stix-taxii /opt/wazuh-stix-taxii
cd /opt/wazuh-stix-taxii

# 1. Install package, rules, CDB placeholders, timer, and ossec.conf integration.
sudo ./install.sh --interval 15

# 2. Add your TAXII endpoint, credentials, and indexer access.
sudo vi /var/ossec/etc/wazuh-stix-taxii/config.json

# 3. Validate, then run the first full sync.
sudo ./verify.sh
sudo -u wazuh env PYTHONPATH=/var/ossec/wazuh-stix-taxii \
  /var/ossec/framework/python/bin/python3 -m wazuh_stix_taxii.sync \
  --config /var/ossec/etc/wazuh-stix-taxii/config.json --full

# 4. Restart once so analysisd loads the new rules.
sudo /var/ossec/bin/wazuh-control restart

# 5. Import both Wazuh 4.x dashboards.
DASHBOARD_URL=https://127.0.0.1:5601 \
DASHBOARD_USER=admin DASHBOARD_PASS='YOUR_DASHBOARD_PASSWORD' \
./dashboard/import_dashboards.sh
```

Open **Wazuh Dashboard → Dashboards**:

- **Threat Intelligence (STIX/TAXII)**
- **IOC Matches — Wazuh alerts (STIX/TAXII)**

### Wazuh 5.x

The same top-level installer auto-detects Wazuh 5 and selects the retro-hunt
findings mode. There is no `ossec.conf`, CDB, rules, or integratord step:

```bash
sudo cp -a wazuh-stix-taxii /opt/wazuh-stix-taxii
cd /opt/wazuh-stix-taxii
sudo ./install.sh --interval 15
sudo vi /etc/wazuh-stix-taxii/config.json   # TAXII + indexer credentials

sudo -u wazuh-manager env PYTHONPATH=/var/wazuh-manager/wazuh-stix-taxii \
  /var/wazuh-manager/framework/python/bin/python3 -m wazuh_stix_taxii.sync \
  --config /etc/wazuh-stix-taxii/config.json --full
sudo -u wazuh-manager env PYTHONPATH=/var/wazuh-manager/wazuh-stix-taxii \
  /var/wazuh-manager/framework/python/bin/python3 -m wazuh_stix_taxii.retrohunt \
  --config /etc/wazuh-stix-taxii/config.json

# Optional but recommended: install the Wazuh 5 STIX/TAXII Settings plugin.
# It adds Server management -> STIX/TAXII Settings.
sudo ./wazuh5-plugin/install.sh /usr/share/wazuh-dashboard
sudo systemctl restart wazuh-dashboard

# Import the Wazuh 5 dashboards.
NDJSON=dashboard/wazuh-stix-taxii-dashboards-wazuh5.ndjson \
DASHBOARD_URL=https://127.0.0.1:443 \
DASHBOARD_USER=admin DASHBOARD_PASS='YOUR_DASHBOARD_PASSWORD' \
./dashboard/import_dashboards.sh
```

Open:

- **Threat Intelligence (STIX/TAXII)**
- **IOC Matches — Wazuh findings (STIX/TAXII)**

## Dashboard previews

### Threat Intelligence (STIX/TAXII)

Indicator coverage, feed health, confidence, expiry, and observable types — the
view to check before you trust the detections.

![Threat Intelligence (STIX/TAXII) dashboard](docs/images/threat-intelligence-dashboard.png)

### IOC Matches — Wazuh alerts (STIX/TAXII)

Wazuh 4.14.x matched alerts, affected agents, rule levels, and matched indicators.

![IOC Matches — Wazuh alerts (STIX/TAXII) dashboard](docs/images/ioc-matches-dashboard.png)

### Threat Intelligence (STIX/TAXII) — Wazuh 5

The Wazuh 5 Threat Intelligence dashboard reads the synced indicator index:
coverage, feeds, confidence, expiry, top labels, and an indicator explorer.

![Wazuh 5 Threat Intelligence (STIX/TAXII) dashboard](docs/images/wazuh5-threat-intelligence-dashboard.png)

### IOC Matches — Wazuh findings (Wazuh 5)

Wazuh 5 mode converts TAXII matches into native WCS findings, so the same
investigation workflow is available without integratord or CDB lists.

![IOC Matches — Wazuh 5 findings](docs/images/wazuh5-ioc-matches-dashboard.png)

Cloud test evidence: [Azure Wazuh 5 test](docs/AZURE-TEST.md).

## Wazuh 5 settings UI

The `wazuh5-plugin/` dashboard plugin adds **STIX/TAXII Settings** under
**Server management** in the Wazuh 5 dashboard, like the Wazuh 4 custom console.

![Wazuh 5 Server management menu](docs/images/wazuh5-stix-nav.png)

![Wazuh 5 STIX/TAXII settings](docs/images/wazuh5-stix-settings.png)

It is a proper dashboard app, not a static saved object:

- multiple feeds, each with its own interval, auth, TLS, and collections
- **Add feed** and **Edit feed** open a focused modal
- **Delete feed** opens a confirmation modal
- **Test** and **Sync now** show loading state and refresh last/next sync
- summary pills for feeds, enabled, connected, and scheduler state
- responsive layout and automatic dashboard **light/dark theme** following

![Wazuh 5 STIX/TAXII add-feed modal](docs/images/wazuh5-stix-modal.png)

### Install the plugin

```bash
# container lab
docker cp wazuh5-plugin/. single-node-wazuh.dashboard:/usr/share/wazuh-dashboard/plugins/wazuhStixTaxii
docker restart single-node-wazuh.dashboard

# normal Wazuh 5 dashboard
sudo ./wazuh5-plugin/install.sh /usr/share/wazuh-dashboard
sudo systemctl restart wazuh-dashboard
```

The plugin proxies to the `wazuh_soc` backend on port `8787`. Override the
backend URL with the `WAZUH_STIX_TAXII_BACKEND` environment variable on the
dashboard service:

```yaml
environment:
  - WAZUH_STIX_TAXII_BACKEND=http://host.docker.internal:8787
```

The backend must expose `/api/integrations/stix-taxii/feeds`. This is the same
backend used by the Wazuh 4 custom console.

## How it works

### Wazuh 4.14.x

1. **Sync** — the systemd timer runs `wazuh_stix_taxii.sync`, discovering TAXII
   collections and storing indicators in SQLite.
2. **Publish** — supported observables are written to five CDB lists and indexed
   into `wazuh-stix-taxii-indicators*`.
3. **Reload** — analysisd reloads the CDB lists through its control socket, so
   new indicators are live within seconds.
4. **Detect** — rules `100790` and `100800–100832` match IPs, domains, URLs,
   hashes, and emails against the lists.
5. **Enrich** — Wazuh integratord re-injects a structured alert containing the
   matched indicator, feed, confidence, and STIX identifier.
6. **Investigate** — the two dashboards summarise coverage and real detections.

### Wazuh 5.x

1. **Sync** — the timer runs the same TAXII sync into SQLite and
   `wazuh-stix-taxii-indicators*`.
2. **Retro-hunt** — `wazuh_stix_taxii.retrohunt` queries
   `wazuh-events-v5-*` for the active IOC values.
3. **Findings** — matches are written to `wazuh-findings-v5-*` with WCS fields
   such as `threat.feed.name`, `threat.indicator.*`, and the original event
   context.
4. **Investigate** — the Wazuh 5 version of both dashboards reads those findings.

## Requirements

- Wazuh manager **4.14.x** at `/var/ossec`, or **Wazuh 5.x** at
  `/var/wazuh-manager`.
- Wazuh indexer and dashboard reachable from the manager.
- Network access to a **TAXII 2.1** server.
- Python **3.8+**; both installers use the Wazuh-bundled Python.
- Root access for installation (and one initial ruleset restart on Wazuh 4.x).
- Wazuh 5 UI plugin only: the `wazuh_soc` backend must be reachable from the
  dashboard (default `http://host.docker.internal:8787`).

## Repository layout

```text
.
├── install.sh                     # auto-detects Wazuh 4.x / 5.x
├── verify.sh                      # config, lists, or Wazuh 5 findings checks
├── uninstall.sh
├── src/wazuh_stix_taxii/          # TAXII client, STIX parser, sync, retro-hunt, writers
├── integration/
│   ├── install.sh                 # Wazuh 4.x (CDB + integratord)
│   ├── install-wazuh5.sh          # Wazuh 5.x (sync + retro-hunt)
│   ├── custom-stix-taxii.py       # Wazuh 4.x integratord launcher
│   ├── rules/100800-stix-taxii_rules.xml
│   ├── systemd/                   # Wazuh 4.x / 5.x sync units
│   ├── tools/configure_ossec.py
│   └── ossec.conf.example
├── config/
│   ├── config.example.json        # Wazuh 4.x
│   └── wazuh5.example.json        # Wazuh 5.x
├── dashboard/
│   ├── wazuh-stix-taxii-dashboards.ndjson
│   ├── wazuh-stix-taxii-dashboards-wazuh5.ndjson
│   └── import_dashboards.sh
├── wazuh5-plugin/                 # Wazuh 5 dashboard settings UI plugin
└── docs/
    ├── INSTALL.md
    ├── DASHBOARDS.md
    ├── CONFIGURATION.md
    ├── TROUBLESHOOTING.md
    └── WAZUH5.md
```

## Documentation

| Guide | What it covers |
|---|---|
| [Installation](docs/INSTALL.md) | Prerequisites, Wazuh 4.x and 5.x install paths, first sync |
| [Dashboards](docs/DASHBOARDS.md) | Both dashboard sets, import, and data requirements |
| [Configuration](docs/CONFIGURATION.md) | TAXII, indicator, output, store, logging, and Wazuh 5 options |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Auth/TLS, empty data, timer failures, Wazuh 5 findings |
| [Wazuh 5 mode](docs/WAZUH5.md) | Retro-hunt architecture, dashboard UI, limitations, and test evidence |
| [Azure Wazuh 5 test](docs/AZURE-TEST.md) | Cloud deployment, sync, findings, dashboard, and cleanup evidence |

## Security notes

- `config.json` holds TAXII and indexer credentials. Keep it `640 root:wazuh`
  (or `root:wazuh-manager` on Wazuh 5).
- Never commit a real `config.json`, state, logs, or database files.
- Prefer a read-only TAXII account and a dedicated Wazuh indexer account.
- Keep `taxii.verify_ssl=true` in production. Use a CA bundle for private TAXII
  servers instead of disabling verification.
- Wazuh 5 mode writes to the findings data stream with the configured indexer
  account; scope that account to the required indices where possible.

## Uninstall

```bash
sudo ./uninstall.sh          # remove installed files; keep config and data
sudo ./uninstall.sh --purge  # also remove config, state, lists, and logs
```

## Related work

If your environment is already built around OpenCTI, also look at:

- [federicofantini/Wazuh-TI](https://github.com/federicofantini/Wazuh-TI) —
  OpenCTI TAXII ingestion and retro-hunting with Django/Celery.
- [hawkteam404/wazuh-opencti](https://github.com/hawkteam404/wazuh-opencti) —
  Wazuh integratord lookup against OpenCTI STIX indicators.

This project is intentionally narrower: a generic, dependency-light TAXII
client with native Wazuh detection for both major Wazuh generations.

## License

GNU General Public License v2.0. See [LICENSE](LICENSE).
