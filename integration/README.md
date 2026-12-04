# Wazuh STIX/TAXII integration package

This directory contains the files installed by `../install.sh` on a Wazuh
manager 4.14.x.

## Layout

| Path | Purpose |
|---|---|
| `install.sh` | Installs package, launcher, rules, lists, systemd units, ossec.conf snippets |
| `uninstall.sh` | Removes installed files; `--purge` removes config/state/lists/logs |
| `custom-stix-taxii.py` | Wazuh integratord launcher; enriches alerts with matched IOCs |
| `rules/100800-stix-taxii_rules.xml` | CDB-based IOC rules (100790, 100800–100832) |
| `systemd/*` | Background sync service/timer (default every 15 minutes) |
| `ossec.conf.example` | Manual configuration snippets |
| `tools/configure_ossec.py` | Idempotent manager config editor |
| `decoders/` | Optional custom decoders (none required for the JSON path) |

The installer is idempotent: it creates backups before editing `ossec.conf`,
creates empty CDB placeholders (analysisd fails if registered lists are
missing), and does not overwrite an existing `config.json`.

See `../docs/INSTALL.md` for the full installation sequence.
