# Wazuh STIX/TAXII

**Bring TAXII threat intelligence into Wazuh — with native detection on Wazuh 4.14.x and a tested Wazuh 5 compatibility path.**

[![Wazuh 4.14.x](https://img.shields.io/badge/Wazuh-4.14.x-005571?style=flat-square)](https://wazuh.com/)
[![Wazuh 5.x preview](https://img.shields.io/badge/Wazuh-5.x-preview-orange?style=flat-square)](https://wazuh.com/)
[![STIX 2.1](https://img.shields.io/badge/STIX-2.1-6f42c1?style=flat-square)](https://oasis-open.github.io/cti-documentation/stix/intro)
[![TAXII 2.1](https://img.shields.io/badge/TAXII-2.1-6f42c1?style=flat-square)](https://oasis-open.github.io/cti-documentation/taxii/intro)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![GPL-2.0](https://img.shields.io/badge/License-GPL--2.0-success?style=flat-square)](LICENSE)

A lean, auditable STIX 2.1 / TAXII 2.1 integration for Wazuh. It syncs indicators
from one or more TAXII sources, detects IOC matches, and ships two operator
dashboards — without adding a full OpenCTI, MISP, or external SIEM stack.

```text
TAXII 2.1 feed  →  SQLite + indexer  →  Wazuh detection  →  findings + dashboards
```

> **Production scope:** Wazuh **4.14.x** is the supported production target.
> Wazuh **5.x** is a compatibility preview tested against `5.0.0-rc2`; it is not
> production-certified until Wazuh 5 reaches GA and the native content-management
> adapter is complete. See [PRODUCTION.md](PRODUCTION.md).

## Why this exists

Wazuh is excellent at collecting and correlating telemetry. Threat intelligence
usually arrives as STIX/TAXII, but Wazuh does not ship a native TAXII client. The
usual workarounds add a full OpenCTI stack, a MISP hop, or a fragile
cron-and-CSV script.

This project closes that gap while keeping the detection path native:

- **TAXII in, Wazuh out.** One sync engine handles any TAXII 2.1 discovery URL.
- **Native on 4.14.x.** CDB lists, analysisd rules, and integratord enrichment —
  no per-alert call to an external TI API.
- **Clear Wazuh 5 path.** Wazuh 5 removed integratord and CDB lists; the Wazuh 5
  mode runs a scheduled retro-hunt and writes native WCS findings.
- **Settings UI.** Wazuh 4 uses the custom SOC console; Wazuh 5 gets a dashboard
  plugin under **Server management** with modal-based multi-feed CRUD.
- **Small footprint.** Python standard library only. No Docker, PostgreSQL,
  Redis, Celery, or vendor agent required on the manager.

## Compatibility

| Wazuh version | Detection path | Status |
|---|---|---|
| **4.14.x** | CDB lists + analysisd rules + integratord | ✅ **Production target** |
| **5.x** | TAXII sync + scheduled retro-hunt → WCS findings | ⚠️ **Preview**, tested on `5.0.0-rc2` |

Wazuh 5 removed `<integration>` and CDB lists. In Wazuh 5 mode, the timer runs
the TAXII sync and then a retro-hunt that compares events in
`wazuh-events-v5-*` with the local indicator store and writes findings to
`wazuh-findings-v5-*`. Wazuh 5's built-in CTI continues to provide Wazuh-owned
inline intelligence; this mode adds external TAXII feeds.

See [docs/WAZUH5.md](docs/WAZUH5.md) for architecture and limitations, and
[docs/AZURE-TEST.md](docs/AZURE-TEST.md) for the cloud test evidence.

## At a glance

| | |
|---|---|
| **Input** | TAXII 2.1 discovery URL; basic, bearer, or no auth |
| **Indicator store** | SQLite + `wazuh-stix-taxii-indicators*` indexer documents |
| **Wazuh 4.14.x detection** | Native CDB rules `100790` and `100800–100832` + integratord enrichment |
| **Wazuh 5.x detection** | Scheduled retro-hunt → WCS findings `wazuh-findings-v5-*` |
| **Automation** | `systemd` timer, default every 15 minutes |
| **Dashboards** | Threat Intelligence (STIX/TAXII) + IOC Matches |
| **UI** | Wazuh 4 custom SOC console + Wazuh 5 dashboard plugin |
| **Dependencies** | Python 3.8+ standard library only |

## What you get

- **Multi-feed TAXII sync** — one or more sources, each with its own auth, TLS,
  collections, interval, and enabled state.
- **Five CDB lists** on Wazuh 4.14.x — `stix-ip`, `stix-domain`, `stix-url`,
  `stix-hash`, and `stix-email`; analysisd hot-reloads them after each sync.
- **Native IOC rules** on Wazuh 4.14.x — matches happen during event processing,
  not through an external API call.
- **Wazuh 5 findings adapter** — event-driven scheduled retro-hunt writes WCS
  findings with feed, indicator, match field, and original event context.
- **Designed for large stores** — indexed SQLite lookups measured at **0.46 ms
  p50 on 10 million indicators**; no full IOC scan into memory. Wazuh 4 uses
  the same indexed lookup in the integratord path; for >1M indicators, use the
  event-driven-only scale mode instead of full CDB reloads.
- **Two analyst dashboards** — one for intelligence health, one for IOC matches.
- **UI on both generations** — multi-feed CRUD, tests, manual sync, per-feed
  intervals, theme-aware modals.
- **Installers and cleanup tools** — top-level `install.sh`, `verify.sh`, and
  `uninstall.sh` dispatch by Wazuh version.

## Settings: UI or config file

Pick one source of truth per feed.

| Source | Where feed settings live | Who schedules sync |
|---|---|---|
| **Installer / CLI mode** | `config.json` (Wazuh 4: `/var/ossec/etc/wazuh-stix-taxii/config.json`; Wazuh 5: `/etc/wazuh-stix-taxii/config.json`) | Installed systemd timer |
| **Wazuh 4 custom SOC console** | `wazuh_cti` backend state database | `wazuh_cti` scheduler |
| **Wazuh 5 dashboard plugin** | The same `wazuh_cti` backend state database, via the dashboard proxy | `wazuh_cti` scheduler |

If you configure feeds in the UI, you do **not** need to edit the feed section of
`config.json`; the backend stores credentials, interval, and last-sync state and
runs the per-feed scheduler itself. Do not configure the same feed in both
places: that creates two sync jobs.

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

The top-level installer auto-detects Wazuh 5 and selects the retro-hunt findings
mode. There is no `ossec.conf`, CDB, rules, or integratord step:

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

# Optional but recommended: install the Wazuh 5 settings UI plugin.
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

## Wazuh 5 settings UI

The `wazuh5-plugin/` dashboard plugin adds **STIX/TAXII Settings** under
**Server management**. It is a proper dashboard app with multi-feed CRUD, test,
manual sync, per-feed interval, TLS, auth, collections, and enabled state.

![Wazuh 5 Server management menu](docs/images/wazuh5-stix-nav.png)

![Wazuh 5 STIX/TAXII settings](docs/images/wazuh5-stix-settings.png)

Add and edit use a focused modal; delete uses a confirmation modal. The page
automatically follows the Wazuh dashboard light/dark theme.

![Wazuh 5 STIX/TAXII add-feed modal](docs/images/wazuh5-stix-modal.png)

### Install the plugin

```bash
# Container lab
docker cp wazuh5-plugin/. single-node-wazuh.dashboard:/usr/share/wazuh-dashboard/plugins/wazuhStixTaxii
docker restart single-node-wazuh.dashboard

# Normal Wazuh 5 dashboard
sudo ./wazuh5-plugin/install.sh /usr/share/wazuh-dashboard
sudo systemctl restart wazuh-dashboard
```

The plugin proxies to the `wazuh_cti` backend (default
`http://host.docker.internal:8787`). Override it with
`WAZUH_STIX_TAXII_BACKEND` on the dashboard service. The backend must expose
`/api/integrations/stix-taxii/feeds`.

## Dashboard previews

### Threat Intelligence (STIX/TAXII) — Wazuh 4.14.x and Wazuh 5

![Threat Intelligence (STIX/TAXII) dashboard](docs/images/threat-intelligence-dashboard.png)

### IOC Matches — Wazuh alerts (Wazuh 4.14.x)

![IOC Matches — Wazuh alerts (STIX/TAXII) dashboard](docs/images/ioc-matches-dashboard.png)

### Threat Intelligence (STIX/TAXII) — Wazuh 5

![Wazuh 5 Threat Intelligence dashboard](docs/images/wazuh5-threat-intelligence-dashboard.png)

### IOC Matches — Wazuh findings (Wazuh 5)

![IOC Matches — Wazuh 5 findings](docs/images/wazuh5-ioc-matches-dashboard.png)

Cloud test evidence: [Azure Wazuh 5 test](docs/AZURE-TEST.md).

## How it works

### Wazuh 4.14.x

1. **Sync** — the timer runs `wazuh_stix_taxii.sync`, discovering TAXII
   collections and storing indicators in SQLite.
2. **Publish** — supported observables are written to five CDB lists and indexed
   into `wazuh-stix-taxii-indicators*`.
3. **Reload** — analysisd reloads the CDB lists through its control socket.
4. **Detect** — rules `100790` and `100800–100832` match IPs, domains, URLs,
   hashes, and emails against the lists.
5. **Enrich** — Wazuh integratord re-injects a structured alert with the matched
   indicator, feed, confidence, and STIX identifier.
6. **Investigate** — dashboards show coverage and real detections.

### Wazuh 5.x

1. **Sync** — the timer runs the same TAXII sync into SQLite and
   `wazuh-stix-taxii-indicators*`.
2. **Retro-hunt** — `wazuh_stix_taxii.retrohunt` queries `wazuh-events-v5-*` for
   active IOC values.
3. **Findings** — matches are written to `wazuh-findings-v5-*` with WCS fields
   such as `threat.feed.name`, `threat.indicator.*`, and original event context.
4. **Investigate** — the Wazuh 5 dashboards read those findings.

## Requirements

- Wazuh manager **4.14.x** at `/var/ossec`, or **Wazuh 5.x** at
  `/var/wazuh-manager`.
- Wazuh indexer and dashboard reachable from the manager.
- Network access to a **TAXII 2.1** server.
- Python **3.8+**; both installers use the Wazuh-bundled Python.
- Root access for installation (and one initial ruleset restart on Wazuh 4.x).
- Wazuh 5 UI plugin only: the `wazuh_cti` backend must be reachable from the
  dashboard (default `http://host.docker.internal:8787`).

## Testing and evidence

Local checks:

```bash
python -m pytest -q
for f in install.sh uninstall.sh verify.sh integration/*.sh dashboard/*.sh wazuh5-plugin/*.sh; do bash -n "$f"; done
node --check wazuh5-plugin/server/index.js
node --check wazuh5-plugin/target/public/wazuhStixTaxii.plugin.js
```

Validated in the lab:

- **9 unit tests** passing
- Wazuh 4.14.11 installer dry-run and CDB/integratord path
- Wazuh 5.0.0-rc2 sync, retro-hunt, findings, and both dashboards
- Wazuh 5 settings UI: add/edit/delete modal CRUD, light/dark theme
- **Azure**: Wazuh 5 single-node VM, 17 indicators indexed, 3 findings,
  dashboards imported with 27 saved objects; resource group deleted after test
- **Scale**: 10M indicators, 0.455 ms p50 / 0.848 ms p95 SQLite lookup
  on Wazuh 4 integratord and Wazuh 5 event-driven paths
  (see [docs/SCALE.md](docs/SCALE.md))

See [docs/AZURE-TEST.md](docs/AZURE-TEST.md) for the full cloud run.

## Repository layout

```text
.
├── install.sh                     # auto-selects Wazuh 4.x / 5.x
├── verify.sh
├── uninstall.sh
├── src/wazuh_stix_taxii/          # TAXII client, STIX parser, sync, retro-hunt, writers
├── integration/
│   ├── install.sh                 # Wazuh 4.x (CDB + integratord)
│   ├── install-wazuh5.sh          # Wazuh 5.x (sync + retro-hunt)
│   ├── custom-stix-taxii.py
│   ├── rules/100800-stix-taxii_rules.xml
│   ├── systemd/
│   ├── tools/configure_ossec.py
│   └── ossec.conf.example
├── config/
│   ├── config.example.json
│   └── wazuh5.example.json
├── dashboard/
│   ├── wazuh-stix-taxii-dashboards.ndjson
│   ├── wazuh-stix-taxii-dashboards-wazuh5.ndjson
│   └── import_dashboards.sh
├── wazuh5-plugin/                 # Wazuh 5 settings UI plugin
├── tests/                         # offline unit and asset checks
├── tools/benchmark_store.py       # 10M-row SQLite scale benchmark
├── .github/workflows/ci.yml       # CI
└── docs/
    ├── INSTALL.md
    ├── DASHBOARDS.md
    ├── CONFIGURATION.md
    ├── TROUBLESHOOTING.md
    ├── WAZUH5.md
    └── AZURE-TEST.md
```

## Documentation

| Guide | What it covers |
|---|---|
| [Installation](docs/INSTALL.md) | Wazuh 4.x and 5.x install paths, first sync |
| [Dashboards](docs/DASHBOARDS.md) | Both dashboard sets, import, and data requirements |
| [Configuration](docs/CONFIGURATION.md) | TAXII, indicator, output, store, logging, and Wazuh 5 options |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Auth/TLS, empty data, timer failures, Wazuh 5 findings |
| [Wazuh 5 mode](docs/WAZUH5.md) | Retro-hunt architecture, settings UI, limitations, evidence |
| [Azure test](docs/AZURE-TEST.md) | Cloud deployment, findings, dashboards, cleanup |
| [Scale](docs/SCALE.md) | 10M-row benchmark, capacity planning, event scan bounds |
| [Multi-node](docs/MULTI-NODE.md) | Singleton jobs, CDB/state distribution, HA backend plan |
| [Multi-node upgrade](docs/UPGRADE-MULTI-NODE.md) | Rolling upgrade runbook, pause/resume, rollback |
| [Production checklist](PRODUCTION.md) | Readiness gaps and hardening status |
| [Security policy](SECURITY.md) | Security model, supported versions, reporting |

## Security notes

- `config.json` holds TAXII and indexer credentials. Keep it `640 root:wazuh`
  (or `root:wazuh-manager` on Wazuh 5).
- Never commit a real `config.json`, state, logs, or database files.
- Prefer a read-only TAXII account and a dedicated, least-privilege indexer
  account.
- Keep `taxii.verify_ssl=true` in production. Use a CA bundle for private TAXII
  servers instead of disabling verification.
- Wazuh 5 mode writes to the findings data stream with the configured indexer
  account; scope that account to the required indices where possible.
- The Wazuh 5 settings UI backend must stay on a private network.

See [SECURITY.md](SECURITY.md) for reporting and hardening details.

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
client with native Wazuh detection and a clear production/preview split. See
[docs/MULTI-NODE.md](docs/MULTI-NODE.md) for the multi-node deployment path.

## License

GNU General Public License v2.0. See [LICENSE](LICENSE).
