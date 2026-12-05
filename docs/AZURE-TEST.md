# Azure Wazuh 5 test

Date: 2026-12-05 (Asia/Jakarta)

## Environment

| Item | Value |
|---|---|
| Cloud | Microsoft Azure, East US |
| Resource group | `wazuh5-test-rg` |
| VM | `Standard_D4s_v3`, Ubuntu 22.04 |
| Wazuh | `5.0.0-rc2` single-node Docker stack |
| Components | manager + indexer + dashboard |
| Exposure | SSH, dashboard `:5443`, manager API `:55000`, indexer `:9201` |

## Test sequence

1. Provisioned the VM and installed Docker.
2. Pulled and started the Wazuh 5 single-node stack.
3. Fixed the host `vm.max_map_count=262144` bootstrap check required by the
   Wazuh 5 indexer.
4. Installed this repository's Wazuh 5 adapter inside the manager container.
5. Started the local mock TAXII 2.1 server and ran the TAXII sync.
6. Ran the retro-hunt against a synthetic Wazuh 5 event.
7. Imported the Wazuh 5 dashboards through the dashboard API.
8. Opened the **IOC Matches — Wazuh findings (STIX/TAXII)** dashboard.

## Results

```text
TAXII sync: 25 objects, 18 indicators, 17 indexer documents
Retro-hunt: 3 findings from 3 matching event fields
Findings index: wazuh-findings-v5-system-activity
Dashboard import: 27 saved objects, 0 errors
```

The dashboard showed:

- 3 IOC match findings
- 1 reporting agent
- 1 affected host
- 3 distinct matched indicators
- indicator type and feed breakdown

![Azure Wazuh 5 IOC findings](images/azure-wazuh5-ioc-findings.png)

## Cleanup

The Azure resource group was deleted after testing:

```bash
az group delete --name wazuh5-test-rg --yes --no-wait
```

Verified afterwards:

```text
az group exists --name wazuh5-test-rg
false
```

The dashboard endpoint returned `000` after deletion.

## Scope note

This validates the Wazuh 5 stack, TAXII sync, retro-hunt findings, and dashboard
on Azure. The Wazuh 5 custom settings UI plugin was not part of the Azure test
because it requires the external `wazuh_soc` backend. Wazuh 5 remains a
compatibility preview; see [PRODUCTION.md](../PRODUCTION.md).
