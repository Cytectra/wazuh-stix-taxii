# Installation

This repository supports two deployment modes:

| Wazuh | Mode | Guide |
|---|---|---|
| **4.14.x** | CDB + rules + integratord | This page, first section |
| **5.x** | Sync + retro-hunt findings | [WAZUH5.md](WAZUH5.md) |

## Configuration source: file or UI?

The Wazuh 4.x instructions below use `config.json` because this repository
installs a CLI/systemd integration. If feeds are managed from the custom
**STIX/TAXII Feeds** UI, the backend stores those settings in its own state
database, and this file is not used.

Do not configure the same feed in both places. Pick either:

- the installer + `config.json` path, or
- the custom UI + its scheduler.

Wazuh 5 uses `/etc/wazuh-stix-taxii/config.json`, not `/var/ossec`, because
Wazuh 5 changed the manager layout.

## Wazuh 4.14.x

### 1. Copy the repository

```bash
sudo cp -a wazuh-stix-taxii /opt/wazuh-stix-taxii
cd /opt/wazuh-stix-taxii
```

### 2. Install the integration

```bash
sudo ./install.sh --interval 15
```

Installer actions:

- copies the Python package to `/var/ossec/wazuh-stix-taxii/`
- installs `/var/ossec/integrations/custom-stix-taxii.py`
- installs `100800-stix-taxii_rules.xml`
- creates empty CDB lists under `/var/ossec/etc/lists/stix-*`
- creates `/var/ossec/etc/wazuh-stix-taxii/config.json` from the example
- installs and enables `wazuh-stix-taxii-sync.timer`
- backs up and updates `ossec.conf` with the integratord block and list
  registrations, then runs `wazuh-analysisd -t`

Useful options:

```text
--interval MINUTES   sync interval (default 15)
--no-start-timer     install timer but do not start it
--no-systemd         do not install the timer
--no-configure       print ossec.conf snippets instead of editing
--dry-run            print changes only
```

### 3. Configure TAXII and indexer access

Edit `/var/ossec/etc/wazuh-stix-taxii/config.json`:

```json
{
  "taxii": {
    "server_url": "https://taxii.example.com/taxii2/",
    "collections": [],
    "auth": {"type": "basic", "username": "USER", "password": "PASSWORD"},
    "verify_ssl": true
  },
  "output": {
    "indexer": {
      "enabled": true,
      "url": "https://127.0.0.1:9200",
      "username": "admin",
      "password": "INDEXER_PASSWORD",
      "verify_ssl": false,
      "index_prefix": "wazuh-stix-taxii-indicators"
    }
  }
}
```

- `server_url` is the TAXII discovery URL, not the API root.
- Leave `collections` empty to sync all readable collections.
- `output.indexer` is required for the dashboards.
- Keep the file at mode `640 root:wazuh`.

### 4. Validate and first sync

```bash
sudo ./verify.sh

sudo -u wazuh env PYTHONPATH=/var/ossec/wazuh-stix-taxii \
  /var/ossec/framework/python/bin/python3 -m wazuh_stix_taxii.sync \
  --config /var/ossec/etc/wazuh-stix-taxii/config.json --full
```

### 5. Load the rules once

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
sudo /var/ossec/bin/wazuh-control restart
```

### 6. Import dashboards

```bash
DASHBOARD_URL=https://127.0.0.1:5601 \
DASHBOARD_USER=admin \
DASHBOARD_PASS='YOUR_DASHBOARD_PASSWORD' \
./dashboard/import_dashboards.sh
```

### 7. Verify automation

```bash
systemctl status wazuh-stix-taxii-sync.timer
systemctl list-timers wazuh-stix-taxii-sync.timer
journalctl -u wazuh-stix-taxii-sync.service -n 50
tail -f /var/log/wazuh-stix-taxii/sync.log
```

## Wazuh 5.x

```bash
sudo cp -a wazuh-stix-taxii /opt/wazuh-stix-taxii
cd /opt/wazuh-stix-taxii
sudo ./install.sh --interval 15
sudo vi /etc/wazuh-stix-taxii/config.json
```

The top-level installer auto-detects `/var/wazuh-manager` and installs the
retro-hunt findings mode. See [WAZUH5.md](WAZUH5.md) for the full sequence,
including dashboard import and limitations.

## Idempotency and rollback

- Re-running the Wazuh 4.x installer updates installed code and preserves
  `config.json`.
- Re-running the Wazuh 5 installer updates the package and preserves
  `/etc/wazuh-stix-taxii/config.json`.
- `uninstall.sh` removes installed files and systemd units.
- `uninstall.sh --purge` also removes config/state/logs.
