#!/usr/bin/env bash
# Convenience wrapper around integration/install.sh.
# Run on the Wazuh manager as root:
#   sudo ./install.sh
#   sudo ./install.sh --interval 15
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
  echo "Wazuh STIX/TAXII installer wrapper"
  echo "Usage: sudo ./install.sh [--no-configure] [--no-systemd] [--no-start-timer] [--interval MINUTES] [--dry-run]"
  echo "See docs/INSTALL.md for full instructions."
  exit 0
fi
exec "${ROOT}/integration/install.sh" "$@"
