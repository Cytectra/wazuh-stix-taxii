# Installation

Target: a Wazuh **4.14.x manager** with its indexer and dashboard. Wazuh 5 is not supported; see [WAZUH5.md](WAZUH5.md).

## 1. Copy the repository

```bash
sudo cp -a wazuh-stix-taxii /opt/wazuh-stix-taxii
cd /opt/wazuh-stix-taxii
```

## 2. Install the integration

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

## 3. Configure TAXII and indexer access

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
    "lists_dir": "/var/ossec/etc/lists",
    "analysisd_socket": "/var/ossec/queue/sockets/analysis",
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

- `server_url` is the TAXII **discovery** URL, not the API root.
- Leave `collections` empty to sync all readable collections.
- `output.indexer` is required for the two dashboards.
- Keep the file at mode `640 root:wazuh`.

## 4. Validate and first sync

```bash
sudo ./verify.sh

sudo -u wazuh env PYTHONPATH=/var/ossec/wazuh-stix-taxii \
  /var/ossec/framework/python/bin/python3 -m wazuh_stix_taxii.sync \
  --config /var/ossec/etc/wazuh-stix-taxii/config.json --full
```

The first sync writes the SQLite store, the CDB lists, the indexer documents,
and triggers an analysisd ruleset hot reload.

## 5. Load the rules once

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
sudo /var/ossec/bin/wazuh-control restart
```

After this, the timer performs future syncs without restarting the manager.

## 6. Import dashboards

```bash
DASHBOARD_URL=https://127.0.0.1:5601 \
DASHBOARD_USER=admin \
DASHBOARD_PASS='YOUR_DASHBOARD_PASSWORD' \
./dashboard/import_dashboards.sh
```

The import uses the dashboard saved-objects API and `overwrite=true`.

## 7. Verify automation

```bash
systemctl status wazuh-stix-taxii-sync.timer
systemctl list-timers wazuh-stix-taxii-sync.timer
journalctl -u wazuh-stix-taxii-sync.service -n 50
tail -f /var/log/wazuh-stix-taxii/sync.log
```

## Idempotency and rollback

- Re-running `install.sh` updates installed code and preserves `config.json`.
- `uninstall.sh` removes installed files and the timer.
- `uninstall.sh --purge` also removes config, state database, CDB lists, and logs.
