#!/usr/bin/env bash
set -euo pipefail
DASHBOARD_HOME="${1:-/usr/share/wazuh-dashboard}"
TARGET="${DASHBOARD_HOME}/plugins/wazuhStixTaxii"
[[ "$(id -u)" -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
rm -rf "${TARGET}"
echo "removed ${TARGET}; restart the dashboard"
