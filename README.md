# Wazuh STIX/TAXII — Native Threat Intelligence Integration

[![Wazuh 4.14.x](https://img.shields.io/badge/Wazuh-4.14.x-005571?style=flat-square)](https://wazuh.com/)
[![STIX 2.1](https://img.shields.io/badge/STIX-2.1-6f42c1?style=flat-square)](https://oasis-open.github.io/cti-documentation/stix/intro)
[![TAXII 2.1](https://img.shields.io/badge/TAXII-2.1-6f42c1?style=flat-square)](https://oasis-open.github.io/cti-documentation/taxii/intro)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![GPL-2.0](https://img.shields.io/badge/License-GPL--2.0-success?style=flat-square)](LICENSE)

Wazuh STIX/TAXII is a lightweight, production-oriented threat intelligence integration designed to bring standardized cyber threat intelligence directly into the Wazuh detection engine.

Built for security operations teams, the integration enables automated intelligence ingestion, local IOC correlation, contextual alert enrichment, and centralized threat intelligence visibility — without introducing unnecessary infrastructure or external API dependencies into the detection pipeline.

By leveraging STIX 2.1, TAXII 2.1, and native Wazuh CDB lists, organizations can transform external threat intelligence into operational security detections across their monitored infrastructure.

## Contextual Alert Enrichment

Transform basic IOC matches into intelligence-enriched security alerts.
Matched events are enriched with contextual information to support faster security investigations and more informed analyst decisions.
Enrichment includes:
- Matched indicator value.
- Threat intelligence source.
- Indicator confidence score.
- STIX object identifier.
- Original security event context.

## Compatibility

| Wazuh version | Status | Notes |
|---|---|---|
| **4.14.x** | ✅ Supported and tested | CDB lists, integratord, and the bundled dashboards are designed for this branch |
| **5.0.0-rc2** | ❌ Not supported | Tested in a single-node lab. Wazuh 5 removes `<integration>` and CDB lists, uses content management/KVDB and WCS findings indices, and has a different manager layout |

The TAXII sync library itself runs on Wazuh 5 Python (17 test indicators indexed
successfully), but the installer and detection path intentionally stop on
Wazuh 5. See **[docs/WAZUH5.md](docs/WAZUH5.md)** for the full test report and
the changes a Wazuh 5 adapter would require.

## Requirements

- Wazuh manager **4.14.x**, installed at `/var/ossec`.
- Wazuh indexer and dashboard reachable from the manager.
- Network access to a **TAXII 2.1** server.
- Python **3.8+**. The Wazuh-bundled Python is used automatically by the timer.
- Root access for installation and for the initial ruleset restart.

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

## Uninstall

```bash
sudo ./uninstall.sh          # remove installed files; keep config and data
sudo ./uninstall.sh --purge  # also remove config, state, CDB lists, and logs
```

## License

GNU General Public License v2.0. See [LICENSE](LICENSE).
