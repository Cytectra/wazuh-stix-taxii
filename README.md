# Wazuh STIX/TAXII

Production-oriented STIX 2.1 / TAXII 2.1 integration for **Wazuh 4.14.x**:
ingest threat-intelligence indicators, match them against Wazuh alerts using
CDB lists, and browse the results in two Wazuh dashboards.

## What it provides

- **TAXII 2.1 sync** into a local SQLite store and five CDB lists
  (`stix-ip`, `stix-domain`, `stix-url`, `stix-hash`, `stix-email`).
- **Real-time IOC matching** in `wazuh-analysisd` through rules
  `100790` and `100800–100832`; no external query is needed per alert.
- **Wazuh integratord enrichment**: matched alerts are re-injected with the
  matching indicator, feed, confidence, and STIX ID.
- **Threat Intelligence (STIX/TAXII)** dashboard: indicator coverage, feeds,
  confidence, expiry, labels, and observable types.
- **IOC Matches — Wazuh alerts (STIX/TAXII)** dashboard: matched alerts,
  affected agents, rules, levels, and indicator details.
- **Scheduled sync** through `wazuh-stix-taxii-sync.timer` (default 15 min).
- Idempotent installer, validation helper, uninstaller, and no third-party
  Python dependencies.

## Requirements

- Wazuh manager **4.14.x** (`/var/ossec`).
- Wazuh indexer/dashboard reachable from the manager.
- Network access to a TAXII 2.1 server (basic/bearer/none auth).
- Python 3.8+ (the Wazuh bundled Python is used when present).

## Quick start (on the Wazuh manager)

```bash
sudo cp -a wazuh-stix-taxii /opt/wazuh-stix-taxii
cd /opt/wazuh-stix-taxii

# 1) Install files, rules, lists, systemd timer, and ossec.conf integration
sudo ./install.sh --interval 15

# 2) Configure the TAXII endpoint and indexer credentials
sudo vi /var/ossec/etc/wazuh-stix-taxii/config.json

# 3) Validate + first full sync
sudo ./verify.sh
sudo -u wazuh env PYTHONPATH=/var/ossec/wazuh-stix-taxii \
  /var/ossec/framework/python/bin/python3 -m wazuh_stix_taxii.sync \
  --config /var/ossec/etc/wazuh-stix-taxii/config.json --full

# 4) Restart the manager once so the rule file is loaded
sudo /var/ossec/bin/wazuh-control restart

# 5) Import both dashboards
DASHBOARD_URL=https://127.0.0.1:5601 \
DASHBOARD_USER=admin DASHBOARD_PASS='YOUR_DASHBOARD_PASSWORD' \
./dashboard/import_dashboards.sh
```

Open Wazuh Dashboard:

- **Threat Intelligence (STIX/TAXII)**
- **IOC Matches — Wazuh alerts (STIX/TAXII)**

## Dashboard previews

### Threat Intelligence (STIX/TAXII)

![Threat Intelligence (STIX/TAXII) dashboard](docs/images/threat-intelligence-dashboard.png)

### IOC Matches — Wazuh alerts (STIX/TAXII)

![IOC Matches — Wazuh alerts (STIX/TAXII) dashboard](docs/images/ioc-matches-dashboard.png)

## Repository layout

```text
.
├── install.sh                     # install wrapper (run as root)
├── verify.sh                      # config/list/indexer verification
├── uninstall.sh                   # uninstall wrapper
├── src/wazuh_stix_taxii/          # sync, TAXII client, STIX parser, CDB/indexer writers
├── integration/
│   ├── install.sh                 # installer
│   ├── uninstall.sh
│   ├── custom-stix-taxii.py       # Wazuh integratord launcher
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

## Operating model

```text
TAXII 2.1 server
      │ scheduled sync (systemd timer)
      ▼
SQLite store + CDB lists
      │ analysisd hot reload
      ▼
Wazuh analysisd ── IOC hit ──► alert rule 100790 / 100800–100832
      │                              │
      │                              └─► integratord enrichment
      ▼
Wazuh Indexer ──► Threat Intelligence + IOC Matches dashboards
```

## Security notes

- `config.json` contains TAXII and indexer credentials. Keep it root/wazuh
  readable only: `640 root:wazuh`.
- Do not commit a real `config.json`, `state/`, logs, or database files.
- Use a read-only TAXII account and a dedicated Wazuh indexer user where
  possible.
- The sync process runs as the `wazuh` user and needs write access to the
  configured CDB lists directory and analysisd control socket.

## Uninstall

```bash
sudo ./uninstall.sh                 # remove files/integration, keep config + data
sudo ./uninstall.sh --purge         # also remove config, state, lists, logs
```

## License

GNU General Public License v2.0. See [LICENSE](LICENSE).
