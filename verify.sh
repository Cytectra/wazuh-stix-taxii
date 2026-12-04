#!/usr/bin/env bash
# Validate the installed configuration and the first sync artifacts.
# Usage:
#   sudo ./verify.sh [CONFIG_PATH]
set -euo pipefail
CONFIG_PATH="${1:-/var/ossec/etc/wazuh-stix-taxii/config.json}"
PYTHON="${PYTHON:-/var/ossec/framework/python/bin/python3}"
PACKAGE="${PACKAGE_ROOT:-/var/ossec/wazuh-stix-taxii}"
if [[ ! -f "${CONFIG_PATH}" ]]; then
  echo "ERROR: config not found: ${CONFIG_PATH}" >&2
  exit 2
fi
if [[ ! -x "${PYTHON}" ]]; then
  PYTHON="$(command -v python3 || true)"
fi
if [[ -z "${PYTHON}" ]]; then
  echo "ERROR: no Python interpreter found" >&2
  exit 2
fi
echo "[verify] validating config with ${PYTHON}"
sudo -u wazuh env PYTHONPATH="${PACKAGE}" "${PYTHON}" -m wazuh_stix_taxii.sync \
  --config "${CONFIG_PATH}" --validate
echo "[verify] checking CDB list placeholders"
for name in stix-ip stix-domain stix-url stix-hash stix-email; do
  path="/var/ossec/etc/lists/${name}"
  if [[ -f "${path}" ]]; then
    printf '  %-12s %s\n' "${name}" "$(wc -l < "${path}" | tr -d ' ') keys"
  else
    echo "  MISSING ${path}" >&2
  fi
done
echo "[verify] checking indexer output is enabled in config"
"${PYTHON}" - "${CONFIG_PATH}" <<'PY'
import json,sys
cfg=json.load(open(sys.argv[1]))
idx=(cfg.get("output") or {}).get("indexer") or {}
print("  indexer.enabled =", idx.get("enabled"))
print("  index_prefix    =", idx.get("index_prefix"))
PY
echo "[verify] if the dashboard is installed, open:"
echo "  Dashboards -> Threat Intelligence (STIX/TAXII)"
echo "  Dashboards -> IOC Matches — Wazuh alerts (STIX/TAXII)"
