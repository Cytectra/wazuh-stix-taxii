#!/usr/bin/env bash
# Convenience wrapper around integration/uninstall.sh.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "${ROOT}/integration/uninstall.sh" "$@"
