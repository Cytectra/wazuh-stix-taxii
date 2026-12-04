# Wazuh 5 compatibility test

## Result

**Wazuh 5 is not supported by this repository.** The TAXII ingestion library
runs on Wazuh 5 Python, but the Wazuh 4.x detection and dashboard design does
not map to Wazuh 5 without a separate adapter.

Tested on **Wazuh 5.0.0-rc2**, single-node Docker deployment
(manager + indexer + dashboard), on 2026-12-04.

## What passed

### The sync library runs

The unchanged `wazuh_stix_taxii` package was copied into the Wazuh 5 manager
and run with the Wazuh 5 framework Python against the lab TAXII feed:

```text
collections : 3 ok, 0 failed
objects     : 25 total, 18 indicators
CDB lists   : 17 keys written to an isolated /tmp test directory
indexer     : 17 documents indexed into wazuh-stix-taxii-indicators
```

The **Threat Intelligence (STIX/TAXII)** dashboard imported successfully and
rendered the 17 indicators in Wazuh 5:

![Wazuh 5 Threat Intelligence dashboard](images/wazuh5-threat-intelligence.png)

### Dashboard import

The existing saved-objects NDJSON imported into Wazuh 5 without errors:

```text
[import] success=True objects=27 errors=0
```

## What failed

### Installer preflight

Wazuh 5 uses different paths and has no `/var/ossec` tree:

```text
[fail] Wazuh directory not found: /var/ossec
```

With `WAZUH_HOME=/var/wazuh-manager`, the installer still cannot proceed:

```text
[fail] ossec.conf not found: /var/wazuh-manager/etc/ossec.conf
```

The actual Wazuh 5 file is `/etc/wazuh-manager/wazuh-manager.conf`.

### Detection path is not compatible

Wazuh 5 introduces breaking architectural changes:

- `<integration>` was removed. Integratord enrichment does not exist; Wazuh 5
  uses Alerting monitors + Notifications channels.
- CDB lists are replaced by **KVDBs**, managed through content management.
- Custom rules, decoders, and lists are created through content management,
  not by copying XML files into the manager installation.
- The manager layout moved from `/var/ossec` to `/var/wazuh-manager` and
  `/etc/wazuh-manager`.
- Alerts/findings use WCS findings indices such as `wazuh-findings-v5-*`;
  `wazuh-alerts-*` and the `rule.groups: stix_taxii` query from the 4.x
  dashboard do not exist.
- Wazuh 5 already has native **Wazuh CTI** IOCs/content, which is a different
  model from importing an external TAXII feed.

The **IOC Matches — Wazuh alerts (STIX/TAXII)** dashboard imports, but has no
data in Wazuh 5 because there is no `wazuh-alerts-*` data view and the 4.x
integratord enrichment does not run:

![Wazuh 5 IOC Matches dashboard](images/wazuh5-ioc-matches.png)

## What a Wazuh 5 adapter would need

1. Publish indicators to Wazuh 5 **KVDB** through the content management API.
2. Convert the CDB rules into Wazuh 5 rules/detectors with KVDB lookups, loaded
   into a custom content space.
3. Replace integratord enrichment with Wazuh 5 findings/alerting behavior.
4. Rebuild dashboards against WCS fields and `wazuh-findings-v5-*`.
5. Change installer paths/configuration to `/etc/wazuh-manager/...` and remove
   `ossec.conf`/`wazuh-control` assumptions.

Until that adapter exists, use this repository with **Wazuh 4.14.x** only.

## Test environment

- Wazuh manager, indexer, and dashboard: `5.0.0-rc2` Docker images
- Dashboard: `https://localhost:5443` (test lab)
- TAXII source: local mock TAXII 2.1 feed
- Instance was deployed only for compatibility testing; no production data was used.
