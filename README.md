# Wazuh STIX/TAXII

**Turn threat intelligence into actionable detections in Wazuh.**

[![Wazuh 4.14.x](https://img.shields.io/badge/Wazuh-4.14.x-005571?style=flat-square)](https://wazuh.com/)
[![Wazuh 5](https://img.shields.io/badge/Wazuh_5-Preview-orange?style=flat-square)](docs/WAZUH5.md)
[![STIX 2.1](https://img.shields.io/badge/STIX-2.1-6f42c1?style=flat-square)](https://oasis-open.github.io/cti-documentation/stix/intro)
[![TAXII 2.1](https://img.shields.io/badge/TAXII-2.1-6f42c1?style=flat-square)](https://oasis-open.github.io/cti-documentation/taxii/intro)
[![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=flat-square)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-GPL--2.0-blue?style=flat-square)](LICENSE)

A lightweight STIX 2.1 and TAXII 2.1 integration for Wazuh, enabling automated threat intelligence ingestion, IOC detection, alert enrichment, and retro-hunting.

## Features

- **Automated TAXII sync** — discovery, collection selection, authentication, pagination and incremental updates.
- **Native IOC detection** — Wazuh 4 CDB rules and integratord enrichment for IPs, domains, URLs, file hashes and emails.
- **Indicator management** — STIX parsing, confidence filtering, expiration and indexed SQLite storage.
- **Retro-hunting** — scheduled IOC matching against indexed Wazuh 5 events.
- **Analyst dashboards** — threat intelligence inventory and IOC matches.
- **Lightweight deployment** — Python standard library only; no additional database server required.

## Compatibility

| Version | Detection | Status |
| --- | --- | --- |
| Wazuh 4.14.x | CDB rules + integratord | Primary production target |
| Wazuh 5 | Scheduled retro-hunt + WCS findings | Preview (tested on 5.0.0-rc2) |

See [production readiness](PRODUCTION.md) for limitations.

## Architecture

```mermaid
flowchart TD
    A["TAXII 2.1 sources"] --> B["Sync and STIX parsing"]
    B --> C[("SQLite indicator store")]
    C --> D["Wazuh 4: CDB lists"]
    D --> E["analysisd detection"]
    E --> F["integratord enrichment"]
    C --> F
    C --> G["Wazuh 5: bounded retro-hunt"]
    H["Indexed Wazuh 5 events"] --> G
    F --> I["IOC alerts"]
    G --> J["WCS findings"]
    C --> K["Indexed indicator inventory"]
    I --> L["Analyst dashboards"]
    J --> L
    K --> L
```

## Dashboards

### Threat Intelligence

Monitor indicator inventory, sources and distribution.

![Threat Intelligence dashboard](docs/images/threat-intelligence-dashboard.png)

### IOC Matches

Investigate matched indicators, affected hosts and intelligence context.

![IOC Matches dashboard](docs/images/ioc-matches-dashboard.png)

[Wazuh 5 dashboard and settings UI previews](docs/WAZUH5.md)

## Quick start

Requires a Wazuh manager, indexer, dashboard, TAXII 2.1 endpoint and Python 3.8+.

### 1. Clone and install

Run on the Wazuh 4.14.x manager:

```bash
git clone https://github.com/cytectra/wazuh-stix-taxii.git
cd wazuh-stix-taxii
sudo ./install.sh --interval 15 --no-start-timer
```

### 2. Configure TAXII and indexer access

```bash
sudo vi /var/ossec/etc/wazuh-stix-taxii/config.json
```

Configure the TAXII discovery URL, authentication, collection IDs and indexer credentials. Enable TLS verification and supply trusted CA certificates where required.

See [example configuration](config/config.example.json) and [configuration guide](docs/CONFIGURATION.md).

### 3. Verify and synchronize

```bash
sudo ./verify.sh

sudo -u wazuh env PYTHONPATH=/var/ossec/wazuh-stix-taxii \
  /var/ossec/framework/python/bin/python3 -m wazuh_stix_taxii.sync \
  --config /var/ossec/etc/wazuh-stix-taxii/config.json --full

sudo /var/ossec/bin/wazuh-analysisd -t
sudo /var/ossec/bin/wazuh-control restart
sudo systemctl enable --now wazuh-stix-taxii-sync.timer
```

### 4. Import dashboards

```bash
read -r -s -p "Dashboard password: " DASHBOARD_PASS
echo
DASHBOARD_URL=https://127.0.0.1:5601 \
DASHBOARD_USER=admin DASHBOARD_PASS="$DASHBOARD_PASS" \
./dashboard/import_dashboards.sh
unset DASHBOARD_PASS
```

Open **Wazuh Dashboard → Dashboards** and select **Threat Intelligence (STIX/TAXII)** or **IOC Matches — Wazuh alerts (STIX/TAXII)**.

> The supplied dashboard import script skips TLS certificate verification. Harden it before use over an untrusted network. Use least-privilege credentials and enable indexer TLS verification in production.

### Wazuh 5 (Preview)

Follow the [Wazuh 5 installation guide](docs/WAZUH5.md) for sync, retro-hunting and dashboard import. The optional settings UI requires a separate `wazuh_cti` backend; CLI synchronization does not.

## Performance

The documented SQLite benchmark measured **0.455 ms median lookup latency** and **1,916.6 lookups/s** with **10 million synthetic indicators**. These results cover indexed lookups only, not end-to-end detection throughput.

[Benchmark methodology and scaling guidance](docs/SCALE.md) · [Azure validation results](docs/AZURE-TEST.md)

## Documentation

- [Installation](docs/INSTALL.md) · [Configuration](docs/CONFIGURATION.md) · [Dashboards](docs/DASHBOARDS.md)
- [Wazuh 5](docs/WAZUH5.md) · [Multi-node deployment](docs/MULTI-NODE.md) · [Upgrade guide](docs/UPGRADE-MULTI-NODE.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

To uninstall while preserving configuration and state:

```bash
sudo ./uninstall.sh
```

## Contributing & license

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and report vulnerabilities privately following [SECURITY.md](SECURITY.md).

Licensed under [GPL-2.0](LICENSE).

---

Developed and maintained by **[Cytectra](https://cytectra.id/)**. An independent integration, not an official Wazuh product.
