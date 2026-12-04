#!/usr/bin/env bash
# Wazuh STIX/TAXII uninstaller wrapper (auto-detects Wazuh 5).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -d /var/wazuh-manager || -f /etc/wazuh-manager/wazuh-manager.conf ]]; then
  exec "${ROOT}/integration/uninstall-wazuh5.sh" "$@"
fi
exec "${ROOT}/integration/uninstall.sh" "$@"
