#!/usr/bin/env bash
# Wazuh STIX/TAXII installer wrapper.
#
# Automatically selects:
#   - Wazuh 5.x  -> sync + retro-hunt findings mode (no CDB/integratord)
#   - Wazuh 4.x  -> CDB lists + integratord + rules mode
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
  cat <<HELP
Wazuh STIX/TAXII installer

Wazuh 4.14.x:
  sudo ./install.sh [--no-configure] [--no-systemd] [--no-start-timer]
                    [--interval MINUTES] [--dry-run]

Wazuh 5.x:
  sudo ./install.sh [--no-systemd] [--no-start-timer] [--interval MINUTES] [--dry-run]

The wrapper detects Wazuh 5 at /var/wazuh-manager or
/etc/wazuh-manager/wazuh-manager.conf and uses the retro-hunt findings mode.
See docs/INSTALL.md and docs/WAZUH5.md.
HELP
  exit 0
fi

if [[ -d /var/wazuh-manager || -f /etc/wazuh-manager/wazuh-manager.conf ]]; then
  exec "${ROOT}/integration/install-wazuh5.sh" "$@"
fi
exec "${ROOT}/integration/install.sh" "$@"
