# Contributing

1. Create a branch from `main`.
2. Run the full local checks:
   ```bash
   python -m compileall -q src
   python -m pytest -q
   for f in install.sh uninstall.sh verify.sh integration/*.sh dashboard/*.sh wazuh5-plugin/*.sh; do bash -n "$f"; done
   node --check wazuh5-plugin/server/index.js
   node --check wazuh5-plugin/target/public/wazuhStixTaxii.plugin.js
   ```
3. Do not commit real credentials, SQLite state, logs, or `.env` files.
4. Update tests and docs with behavior changes. Wazuh 4.14 changes must keep
   the CDB/integratord path intact; Wazuh 5 changes must keep the retro-hunt
   findings path intact.
5. Open a pull request with the Wazuh version and test evidence.
