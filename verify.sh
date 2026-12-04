#!/usr/bin/env bash
# Validate the installed configuration and check the local artifacts.
# Usage: sudo ./verify.sh [CONFIG_PATH]
set -euo pipefail
CONFIG_PATH="${1:-}"
if [[ -z "${CONFIG_PATH}" ]]; then
  if [[ -d /var/wazuh-manager || -f /etc/wazuh-manager/wazuh-manager.conf ]]; then
    CONFIG_PATH="/etc/wazuh-stix-taxii/config.json"
  else
    CONFIG_PATH="/var/ossec/etc/wazuh-stix-taxii/config.json"
  fi
fi
PYTHON="${PYTHON:-}"
if [[ -z "${PYTHON}" ]]; then
  if [[ -x /var/wazuh-manager/framework/python/bin/python3 ]]; then
    PYTHON=/var/wazuh-manager/framework/python/bin/python3
    PACKAGE="/var/wazuh-manager/wazuh-stix-taxii"
  else
    PYTHON=/var/ossec/framework/python/bin/python3
    PACKAGE="/var/ossec/wazuh-stix-taxii"
  fi
fi
if [[ ! -f "${CONFIG_PATH}" ]]; then
  echo "ERROR: config not found: ${CONFIG_PATH}" >&2
  exit 2
fi
echo "[verify] validating config with ${PYTHON}"
env PYTHONPATH="${PACKAGE}" "${PYTHON}" -m wazuh_stix_taxii.sync \
  --config "${CONFIG_PATH}" --validate
if [[ "${CONFIG_PATH}" == *"/etc/wazuh-stix-taxii/"* ]]; then
  echo "[verify] running Wazuh 5 retro-hunt dry-run"
  env PYTHONPATH="${PACKAGE}" "${PYTHON}" -m wazuh_stix_taxii.retrohunt \
    --config "${CONFIG_PATH}" --dry-run || true
  echo "[verify] Wazuh 5 findings data stream:"
  "${PYTHON}" - "${CONFIG_PATH}" <<'PY'
import json, sys
cfg=json.load(open(sys.argv[1]))
print("  findings:", (cfg.get("wazuh5") or {}).get("findings_index"))
print("  events:  ", (cfg.get("wazuh5") or {}).get("events_indices"))
PY
  exit 0
fi
echo "[verify] checking CDB list placeholders"
for name in stix-ip stix-domain stix-url stix-hash stix-email; do
  path="/var/ossec/etc/lists/${name}"
  if [[ -f "${path}" ]]; then
    printf '  %-12s %s keys\n' "${name}" "$(wc -l < "${path}" | tr -d ' ')"
  else
    echo "  MISSING ${path}" >&2
  fi
done
echo "[verify] checking indexer output is enabled in config"
python3 - "${CONFIG_PATH}" <<'PY'
import json, sys
cfg=json.load(open(sys.argv[1]))
idx=(cfg.get("output") or {}).get("indexer") or {}
print("  indexer.enabled =", idx.get("enabled"))
print("  index_prefix    =", idx.get("index_prefix"))
PY
