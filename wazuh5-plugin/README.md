# Wazuh 5 STIX/TAXII settings plugin

Adds **STIX/TAXII Settings** under **Server management** in the Wazuh 5
dashboard. The page is a same-origin wrapper around the feed API exposed by the
`wazuh_soc` backend used by the Wazuh 4 custom console.

## Install (container lab)

```bash
docker cp wazuh5-plugin/. single-node-wazuh.dashboard:/usr/share/wazuh-dashboard/plugins/wazuhStixTaxii
docker exec -u root single-node-wazuh.dashboard chown -R root:root /usr/share/wazuh-dashboard/plugins/wazuhStixTaxii
docker restart single-node-wazuh.dashboard
```

## Install (normal Wazuh 5 dashboard)

```bash
sudo ./install.sh /usr/share/wazuh-dashboard
sudo systemctl restart wazuh-dashboard
```

## Backend

Default backend: `http://host.docker.internal:8787`.
Override with `WAZUH_STIX_TAXII_BACKEND` in the dashboard service environment.

The backend must expose `/api/integrations/stix-taxii/feeds`.

## Result

```text
Server management
└── STIX/TAXII Settings
```

Supports multiple feeds, add/edit, test, sync now, delete, per-feed interval,
TLS, auth, collections, and enabled toggle. Add/edit use a modal and delete
uses a confirmation modal. The page automatically follows the Wazuh dashboard
light/dark theme.
