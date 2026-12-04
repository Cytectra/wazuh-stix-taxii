#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Wazuh STIX/TAXII integration - uninstaller (Wazuh manager 4.14.x)
#
# Reverses integration/install.sh safely and idempotently:
#   - removes ossec.conf blocks (marker-based, backed up first)
#   - removes the integratord launcher, rule file and installed Python package
#   - disables/removes the systemd timer + service
#
# By default it PRESERVES (never deletes):
#   ${WAZUH_HOME}/etc/wazuh-stix-taxii/       config.json + SQLite state/ti.db
#   ${WAZUH_HOME}/etc/lists/stix-*            synced CDB list files
#   /var/log/wazuh-stix-taxii/                sync + integration logs
# Use --purge to remove those as well (the script prints exactly what it does).
#
# Usage: sudo ./integration/uninstall.sh [options]
#   --no-configure  do not touch ossec.conf
#   --purge         also delete config, state database, CDB lists and logs
#   --dry-run       print what would be done, change nothing
#   -h, --help      this help
# ---------------------------------------------------------------------------
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
WAZUH_HOME="${WAZUH_HOME:-/var/ossec}"
WAZUH_GROUP="${WAZUH_GROUP:-wazuh}"
LOG_DIR="${LOG_DIR:-/var/log/wazuh-stix-taxii}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
TIMER_UNIT="wazuh-stix-taxii-sync.timer"
SERVICE_UNIT="wazuh-stix-taxii-sync.service"

CONFIGURE=1
PURGE=0
DRY_RUN=0

OPSECONF="${WAZUH_HOME}/etc/ossec.conf"
PACKAGE_ROOT="${WAZUH_HOME}/wazuh-stix-taxii"
INTEGRATIONS_DIR="${WAZUH_HOME}/integrations"
RULES_DIR="${WAZUH_HOME}/etc/rules"
LISTS_DIR="${WAZUH_HOME}/etc/lists"
CONFIG_DIR="${WAZUH_HOME}/etc/wazuh-stix-taxii"

info()  { printf '\033[1;34m[info]\033[0m  %s\n' "$*"; }
ok()    { printf '\033[1;32m[ ok ]\033[0m  %s\n' "$*"; }
warn()  { printf '\033[1;33m[warn]\033[0m  %s\n' "$*"; }
fail()  { printf '\033[1;31m[fail]\033[0m  %s\n' "$*" >&2; exit 1; }

run() {
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@"
  fi
}

usage() {
  sed -n '2,25p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit 0
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-configure) CONFIGURE=0 ;;
    --purge) PURGE=1 ;;
    --dry-run) DRY_RUN=1 ;;
    -h|--help) usage ;;
    *) fail "unknown option: $1 (try --help)" ;;
  esac
  shift
done

if [[ "${DRY_RUN}" -eq 0 && "$(id -u)" -ne 0 ]]; then
  fail "must run as root (use sudo), or pass --dry-run"
fi
[[ -d "${WAZUH_HOME}" ]] || fail "Wazuh directory not found: ${WAZUH_HOME} (set WAZUH_HOME)"

PYTHON="${PYTHON:-}"
if [[ -z "${PYTHON}" ]]; then
  if [[ -x "${WAZUH_HOME}/framework/python/bin/python3" ]]; then
    PYTHON="${WAZUH_HOME}/framework/python/bin/python3"
  elif command -v python3 >/dev/null 2>&1; then
    PYTHON="$(command -v python3)"
  fi
fi

info "removing Wazuh STIX/TAXII integration from ${WAZUH_HOME}"

# ---------------------------------------------------------------------------
# 1) systemd
# ---------------------------------------------------------------------------
if command -v systemctl >/dev/null 2>&1; then
  info "stopping/disabling ${TIMER_UNIT}"
  run systemctl stop "${TIMER_UNIT}" 2>/dev/null || true
  run systemctl disable "${TIMER_UNIT}" 2>/dev/null || true
  run systemctl stop "${SERVICE_UNIT}" 2>/dev/null || true
  run rm -f "${SYSTEMD_DIR}/${TIMER_UNIT}" "${SYSTEMD_DIR}/${SERVICE_UNIT}"
  if [[ "${DRY_RUN}" -eq 0 ]]; then
    systemctl daemon-reload || true
  else
    printf '[dry-run] systemctl daemon-reload\n'
  fi
  ok "systemd units removed (service/timer)"
else
  warn "systemctl not found; skipping systemd cleanup"
fi

# ---------------------------------------------------------------------------
# 2) ossec.conf
# ---------------------------------------------------------------------------
OSSCONF_CHANGED=0
if [[ "${CONFIGURE}" -eq 1 ]]; then
  if [[ ! -f "${OPSECONF}" ]]; then
    warn "ossec.conf not found, nothing to edit: ${OPSECONF}"
  elif [[ -z "${PYTHON}" ]]; then
    warn "python3 not found; cannot edit ossec.conf. Remove the marked blocks manually (search for WAZUH-STIX-TAXII)."
  else
    BACKUP="${OPSECONF}.bak-stix-taxii-uninstall.$(date +%Y%m%d%H%M%S)"
    if [[ "${DRY_RUN}" -eq 0 ]]; then
      cp -a "${OPSECONF}" "${BACKUP}"
      ok "backup: ${BACKUP}"
    fi
    CONFIGURE_ARGS=(--ossec-conf "${OPSECONF}" --action uninstall)
    if [[ "${DRY_RUN}" -eq 1 ]]; then
      CONFIGURE_ARGS+=(--dry-run)
    fi
    "${PYTHON}" "${SCRIPT_DIR}/tools/configure_ossec.py" "${CONFIGURE_ARGS[@]}"
    OSSCONF_CHANGED=1
    ok "ossec.conf blocks removed (integration + CDB list registrations)"
  fi
else
  info "ossec.conf not modified (--no-configure)"
fi

# ---------------------------------------------------------------------------
# 3) code artefacts
# ---------------------------------------------------------------------------
info "removing launcher, rules and Python package"
run rm -f "${INTEGRATIONS_DIR}/custom-stix-taxii.py"
run rm -f "${RULES_DIR}/100800-stix-taxii_rules.xml"
# Guard: only delete the package root if it is the expected absolute path.
case "${PACKAGE_ROOT}" in
  /) fail "refusing to remove ${PACKAGE_ROOT}" ;;
  "${WAZUH_HOME}"/*) ;;
  *) fail "refusing to remove unexpected path ${PACKAGE_ROOT}" ;;
esac
run rm -rf "${PACKAGE_ROOT}"
ok "code artefacts removed"

# ---------------------------------------------------------------------------
# 4) optional data purge
# ---------------------------------------------------------------------------
if [[ "${PURGE}" -eq 1 ]]; then
  warn "--purge: deleting config, SQLite state, synced CDB lists and logs"
  case "${CONFIG_DIR}" in
    /) fail "refusing to remove ${CONFIG_DIR}" ;;
    "${WAZUH_HOME}"/*) ;;
    *) fail "refusing to remove unexpected path ${CONFIG_DIR}" ;;
  esac
  run rm -rf "${CONFIG_DIR}"
  for name in stix-ip stix-domain stix-url stix-hash stix-email; do
    run rm -f "${LISTS_DIR}/${name}" "${LISTS_DIR}/${name}.cdb" "${LISTS_DIR}/${name}.cdb.tmp"
  done
  run rm -rf "${LOG_DIR}"
  ok "config, state, CDB lists and logs deleted"
else
  info "preserved (use --purge to delete):"
  info "  ${CONFIG_DIR}/            config.json + state/ti.db (indicator store)"
  info "  ${LISTS_DIR}/stix-*       synced CDB lists (.txt/.cdb)"
  info "  ${LOG_DIR}/               sync.log + integrations.log"
fi

# ---------------------------------------------------------------------------
# 5) next steps
# ---------------------------------------------------------------------------
cat <<EOF

================================================================================
Wazuh STIX/TAXII integration removed (ossec.conf modified: ${OSSCONF_CHANGED})
================================================================================
This script did NOT:
  - touch any other custom integration, rule, decoder or CDB list
  - remove the default Wazuh ruleset (ruleset/decoders, ruleset/rules)
  - remove /var/ossec/etc/rules/local_rules.xml or ossec.conf backups
  - restart the manager

NEXT STEPS:
  sudo ${WAZUH_HOME}/bin/wazuh-control restart
  # verify the marked blocks are gone:
  #   grep -n 'WAZUH-STIX-TAXII' ${OPSECONF}
  # optional: remove old ossec.conf backups
  #   ls ${OPSECONF}.bak-stix-taxii*
EOF
exit 0
