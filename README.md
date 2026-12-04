# Wazuh STIX/TAXII

**Turn TAXII threat intelligence into native Wazuh detections — without adding a second SOC platform.**

[![Wazuh 4.14.x](https://img.shields.io/badge/Wazuh-4.14.x-005571?style=flat-square)](https://wazuh.com/)
[![STIX 2.1](https://img.shields.io/badge/STIX-2.1-6f42c1?style=flat-square)](https://oasis-open.github.io/cti-documentation/stix/intro)
[![TAXII 2.1](https://img.shields.io/badge/TAXII-2.1-6f42c1?style=flat-square)](https://oasis-open.github.io/cti-documentation/taxii/intro)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![GPL-2.0](https://img.shields.io/badge/License-GPL--2.0-success?style=flat-square)](LICENSE)

A lean, production-oriented STIX 2.1 / TAXII 2.1 integration for **Wazuh 4.14.x**.
Sync indicators into CDB lists, match them in `wazuh-analysisd` on every alert,
enrich the hits, and give analysts two ready-to-use dashboards.

```text
TAXII 2.1 feed  →  SQLite + CDB lists  →  Wazuh detection  →  enriched alerts + dashboards
```

## Why this exists

Wazuh is excellent at collecting and correlating telemetry. Threat intelligence
usually arrives as STIX/TAXII, but Wazuh does not ship a native TAXII client.
The usual workarounds add either a full OpenCTI stack, a MISP hop, or a fragile
cron-and-CSV script.

This project closes that gap with a focused pipeline:

- **TAXII in, Wazuh out.** One sync job moves indicators from any TAXII 2.1
  discovery endpoint into native Wazuh CDB lists.
- **Detection at alert time.** Analysisd matches IOC rules locally — no
  per-alert API call to an external TI platform.
- **Operational visibility.** Two dashboards answer two different questions:
  *“Is our intelligence healthy?”* and *“What did we detect?”*
- **Small footprint.** Python standard library only. No Docker, PostgreSQL,
  Redis, Celery, or vendor agent required.

## At a glance

| | |
|---|---|
| **Input** | TAXII 2.1 discovery URL; basic, bearer, or no auth |
| **Indicator store** | SQLite plus five CDB lists (`ip`, `domain`, `url`, `hash`, `email`) |
| **Detection** | Native `wazuh-analysisd` rules `100790` and `100800–100832` |
| **Enrichment** | Wazuh integratord re-injects matched IOC context |
| **Automation** | `systemd` timer, default every 15 minutes |
| **Dashboards** | Threat Intelligence (STIX/TAXII) + IOC Matches — Wazuh alerts (STIX/TAXII) |
| **Dependencies** | Python 3.8+ standard library only |
| **Target** | Wazuh manager 4.14.x |

## What you get

- **Scheduled TAXII sync** — pulls all readable collections, or only the
  collections you choose, and keeps a local SQLite snapshot.
- **Five CDB lists** — `stix-ip`, `stix-domain`, `stix-url`, `stix-hash`, and
  `stix-email` are rebuilt atomically and hot-reloaded into analysisd.
- **Native IOC rules** — CDB-backed rules catch matches as alerts are processed;
  no external lookup sits in the detection path.
- **Rich alert enrichment** — matched alerts carry the indicator value, feed,
  confidence, STIX ID, and original detection context.
- **Two analyst dashboards** — one for feed and indicator health, one for IOC
  matches and affected agents.
- **Idempotent installation** — `install.sh`, `verify.sh`, and `uninstall.sh`
  make upgrades, validation, and rollback predictable.
- **No third-party runtime dependencies** — deploy on the manager you already run.

## Quick start

Run these commands **on the Wazuh manager**:

```bash
sudo cp -a wazuh-stix-taxii /opt/wazuh-stix-taxii
cd /opt/wazuh-stix-taxii

# 1. Install the package, rules, CDB placeholders, timer, and integration block.
sudo ./install.sh --interval 15

# 2. Add your TAXII endpoint, credentials, and indexer access.
sudo vi /var/ossec/etc/wazuh-stix-taxii/config.json

# 3. Validate the configuration, then run the first full sync.
sudo ./verify.sh
sudo -u wazuh env PYTHONPATH=/var/ossec/wazuh-stix-taxii \
  /var/ossec/framework/python/bin/python3 -m wazuh_stix_taxii.sync \
  --config /var/ossec/etc/wazuh-stix-taxii/config.json --full

# 4. Restart once so analysisd loads the new rule file.
sudo /var/ossec/bin/wazuh-control restart

# 5. Import both dashboards.
DASHBOARD_URL=https://127.0.0.1:5601 \
DASHBOARD_USER=admin DASHBOARD_PASS='YOUR_DASHBOARD_PASSWORD' \
./dashboard/import_dashboards.sh
```

Open **Wazuh Dashboard → Dashboards** and select:

- **Threat Intelligence (STIX/TAXII)**
- **IOC Matches — Wazuh alerts (STIX/TAXII)**

For prerequisites, manual `ossec.conf` snippets, and troubleshooting, see
[docs/INSTALL.md](docs/INSTALL.md) and [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).

## Dashboard previews

### Threat Intelligence (STIX/TAXII)

Indicator coverage, feed health, confidence, expiry, and observable types — the
view to check before you trust the detections.

![Threat Intelligence (STIX/TAXII) dashboard](docs/images/threat-intelligence-dashboard.png)

### IOC Matches — Wazuh alerts (STIX/TAXII)

Matched alerts, affected agents, rule levels, and matched indicators — the view
to open when an IOC rule fires.

![IOC Matches — Wazuh alerts (STIX/TAXII) dashboard](docs/images/ioc-matches-dashboard.png)

> Screenshots from a lab deployment with **121,879 indicators** synced from a
> live TAXII 2.1 feed.

## How it works

1. **Sync** — the systemd timer runs `wazuh_stix_taxii.sync`, which discovers
   TAXII collections, fetches indicators, and stores them in SQLite.
2. **Publish** — supported observables are written to five CDB source lists and
   indexed into `wazuh-stix-taxii-indicators*`.
3. **Reload** — analysisd reloads the CDB lists through its control socket, so
   new indicators are live within seconds.
4. **Detect** — as Wazuh processes events, rules `100790` and `100800–100832`
   match IPs, domains, URLs, hashes, and emails against the lists.
5. **Enrich** — Wazuh integratord re-injects a structured alert containing the
   matched indicator, feed, confidence, and STIX identifier.
6. **Investigate** — the two dashboards summarise both intelligence coverage and
   real detections across agents.

## Requirements

- Wazuh manager **4.14.x**, installed at `/var/ossec`.
- Wazuh indexer and dashboard reachable from the manager.
- Network access to a **TAXII 2.1** server.
- Python **3.8+**. The Wazuh-bundled Python is used automatically by the timer.
- Root access for installation and for the initial ruleset restart.

## Repository layout

```text
.
├── install.sh                     # one-command installer wrapper
├── verify.sh                      # config, CDB, and indexer checks
├── uninstall.sh                   # clean removal
├── src/wazuh_stix_taxii/          # TAXII client, STIX parser, sync, CDB/indexer writers
├── integration/
│   ├── install.sh                 # idempotent Wazuh installer
│   ├── custom-stix-taxii.py       # integratord launcher
│   ├── rules/100800-stix-taxii_rules.xml
│   ├── systemd/                   # sync service + timer
│   ├── tools/configure_ossec.py
│   └── ossec.conf.example
├── config/config.example.json
├── dashboard/
│   ├── wazuh-stix-taxii-dashboards.ndjson
│   └── import_dashboards.sh
└── docs/
    ├── INSTALL.md
    ├── DASHBOARDS.md
    ├── CONFIGURATION.md
    └── TROUBLESHOOTING.md
```

## Documentation

| Guide | What it covers |
|---|---|
| [Installation](docs/INSTALL.md) | Prerequisites, install options, first sync, ruleset restart |
| [Dashboards](docs/DASHBOARDS.md) | Dashboard contents, import, and data requirements |
| [Configuration](docs/CONFIGURATION.md) | Every TAXII, indicator, output, store, and logging option |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Auth/TLS, empty lists, empty dashboards, timer failures |

## Security notes

- `config.json` holds TAXII and indexer credentials. Keep it `640 root:wazuh`.
- Never commit a real `config.json`, `state/`, logs, or database files.
- Prefer a read-only TAXII account and a dedicated Wazuh indexer user.
- The sync process runs as `wazuh` and needs write access to the configured CDB
  list directory and the analysisd control socket.
- Keep `taxii.verify_ssl=true` in production. Use a CA bundle for private TAXII
  servers instead of disabling verification.

## Uninstall

```bash
sudo ./uninstall.sh          # remove installed files; keep config and data
sudo ./uninstall.sh --purge  # also remove config, state, CDB lists, and logs
```

## Related work

This is not the first Wazuh threat-intelligence project. If your environment is
already built around OpenCTI, also look at:

- [federicofantini/Wazuh-TI](https://github.com/federicofantini/Wazuh-TI) —
  OpenCTI TAXII ingestion, CDB export, and retro-hunting with a Django/Celery stack.
- [hawkteam404/wazuh-opencti](https://github.com/hawkteam404/wazuh-opencti) —
  Wazuh integratord lookup against OpenCTI STIX indicators.

This project is intentionally narrower: a generic, dependency-light TAXII client
with native Wazuh CDB detection and two dashboards, packaged for a standard
Wazuh 4.14.x manager.

## License

GNU General Public License v2.0. See [LICENSE](LICENSE).
