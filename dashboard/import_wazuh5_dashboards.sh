#!/usr/bin/env bash
# Convenience wrapper for Wazuh 5 dashboard import.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export NDJSON="${NDJSON:-${SCRIPT_DIR}/wazuh-stix-taxii-dashboards-wazuh5.ndjson}"
exec "${SCRIPT_DIR}/import_dashboards.sh" "$@"
