#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DASHBOARD_HOME="${1:-/usr/share/wazuh-dashboard}"
TARGET="${DASHBOARD_HOME}/plugins/wazuhStixTaxii"
[[ "$(id -u)" -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
[[ -d "${DASHBOARD_HOME}/plugins" ]] || { echo "not a Wazuh dashboard: ${DASHBOARD_HOME}" >&2; exit 2; }
rm -rf "${TARGET}"
install -d -m 755 "${TARGET}"
cp -R "${ROOT}/server" "${ROOT}/target" "${TARGET}/"
cp "${ROOT}/opensearch_dashboards.json" "${ROOT}/package.json" "${TARGET}/"
chown -R root:root "${TARGET}"
chmod -R 755 "${TARGET}"
echo "installed ${TARGET}; restart the dashboard"
