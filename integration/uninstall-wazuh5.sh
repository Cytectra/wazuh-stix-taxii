#!/usr/bin/env bash
# Remove a Wazuh 5 STIX/TAXII installation.
set -euo pipefail
WAZUH_HOME="${WAZUH_HOME:-/var/wazuh-manager}"
PACKAGE_ROOT="${PACKAGE_ROOT:-${WAZUH_HOME}/wazuh-stix-taxii}"
CONFIG_DIR="${CONFIG_DIR:-/etc/wazuh-stix-taxii}"
LOG_DIR="${LOG_DIR:-/var/log/wazuh-stix-taxii}"
PURGE=0
for arg in "$@"; do
  case "$arg" in
    --purge) PURGE=1 ;;
    -h|--help) echo "Usage: sudo ./uninstall.sh [--purge]"; exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done
if [[ "$(id -u)" -ne 0 ]]; then
  echo "must run as root" >&2; exit 1
fi
systemctl disable --now wazuh-stix-taxii-wazuh5-sync.timer 2>/dev/null || true
rm -f /etc/systemd/system/wazuh-stix-taxii-wazuh5-sync.timer /etc/systemd/system/wazuh-stix-taxii-wazuh5-sync.service
systemctl daemon-reload 2>/dev/null || true
rm -rf "${PACKAGE_ROOT}"
if [[ "${PURGE}" -eq 1 ]]; then
  rm -rf "${CONFIG_DIR}" "${LOG_DIR}"
  echo "removed package, config, state, and logs"
else
  echo "removed package and systemd units (config, state, and logs kept)"
fi
