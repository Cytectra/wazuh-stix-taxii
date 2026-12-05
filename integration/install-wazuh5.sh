#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Wazuh 5 STIX/TAXII installer (retro-hunt / native WCS findings mode)
#
# Wazuh 5 removed <integration> and CDB lists.  This installer therefore does
# not touch wazuh-manager.conf and does not install rules/lists/integratord.
# Instead it installs the TAXII sync + retro-hunt scheduler.  The retro-hunt
# writes Wazuh 5 findings to the wazuh-findings-v5-* data stream.
#
# Usage: sudo ./integration/install-wazuh5.sh [options]
#   --no-systemd       do not install the systemd service/timer
#   --no-start-timer   install the timer but do not enable/start it
#   --interval MINUTES sync interval (default 15)
#   --dry-run          print what would be done, change nothing
#   -h, --help         this help
# ---------------------------------------------------------------------------
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
WAZUH_HOME="${WAZUH_HOME:-/var/wazuh-manager}"
CONFIG_DIR="${CONFIG_DIR:-/etc/wazuh-stix-taxii}"
CONFIG_PATH="${CONFIG_DIR}/config.json"
PACKAGE_ROOT="${PACKAGE_ROOT:-${WAZUH_HOME}/wazuh-stix-taxii}"
PACKAGE_SRC="${ROOT_DIR}/src/wazuh_stix_taxii"
WAZUH5_USER="${WAZUH5_USER:-wazuh-manager}"
WAZUH5_GROUP="${WAZUH5_GROUP:-wazuh-manager}"
STATE_DIR="${STATE_DIR:-/var/lib/wazuh-stix-taxii}"
LISTS_DIR="${LISTS_DIR:-${STATE_DIR}/lists}"
LOG_DIR="${LOG_DIR:-/var/log/wazuh-stix-taxii}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
PYTHON="${PYTHON:-${WAZUH_HOME}/framework/python/bin/python3}"
TIMER_UNIT="wazuh-stix-taxii-wazuh5-sync.timer"
SERVICE_UNIT="wazuh-stix-taxii-wazuh5-sync.service"
DRY_RUN=0
INSTALL_SYSTEMD=1
START_TIMER=1
INTERVAL_MIN=15

info() { printf '\033[1;34m[info]\033[0m  %s\n' "$*"; }
ok()   { printf '\033[1;32m[ ok ]\033[0m  %s\n' "$*"; }
warn() { printf '\033[1;33m[warn]\033[0m  %s\n' "$*"; }
fail() { printf '\033[1;31m[fail]\033[0m  %s\n' "$*" >&2; exit 1; }
run() { if [[ "${DRY_RUN}" -eq 1 ]]; then printf '[dry-run] %s\n' "$*"; else "$@"; fi; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-systemd) INSTALL_SYSTEMD=0 ;;
    --no-start-timer) START_TIMER=0 ;;
    --interval) INTERVAL_MIN="${2:?--interval needs a value}"; shift ;;
    --interval=*) INTERVAL_MIN="${1#*=}" ;;
    --dry-run) DRY_RUN=1 ;;
    -h|--help) sed -n '2,22p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) fail "unknown option: $1 (try --help)" ;;
  esac
  shift
done
[[ "${INTERVAL_MIN}" =~ ^[1-9][0-9]*$ ]] || fail "--interval must be a positive integer (minutes)"

if [[ "${DRY_RUN}" -eq 0 && "$(id -u)" -ne 0 ]]; then
  fail "must run as root (use sudo), or pass --dry-run"
fi
[[ -d "${WAZUH_HOME}" ]] || fail "Wazuh 5 manager directory not found: ${WAZUH_HOME}"
[[ -f /etc/wazuh-manager/wazuh-manager.conf ]] || warn "/etc/wazuh-manager/wazuh-manager.conf not found; continuing because WAZUH_HOME is set"
[[ -d "${PACKAGE_SRC}" ]] || fail "source package not found under ${PACKAGE_SRC}"
[[ -x "${PYTHON}" ]] || fail "Wazuh 5 framework Python not found: ${PYTHON}"

info "Wazuh 5 mode: sync + retro-hunt findings (no CDB, no integratord)"
info "repo:    ${ROOT_DIR}"
info "manager: ${WAZUH_HOME}"

# 1) package
info "installing Python package"
run install -d -m 750 -o root -g "${WAZUH5_GROUP}" "${PACKAGE_ROOT}"
if [[ "${DRY_RUN}" -eq 1 ]]; then
  printf '[dry-run] copy %s -> %s/wazuh_stix_taxii\n' "${PACKAGE_SRC}" "${PACKAGE_ROOT}"
  printf '[dry-run] install %s/README.md -> %s/README.md\n' "${SCRIPT_DIR}" "${PACKAGE_ROOT}"
else
  rm -rf "${PACKAGE_ROOT}/wazuh_stix_taxii"
  cp -R "${PACKAGE_SRC}" "${PACKAGE_ROOT}/wazuh_stix_taxii"
  find "${PACKAGE_ROOT}/wazuh_stix_taxii" -type d -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null || true
  install -m 640 "${SCRIPT_DIR}/README.md" "${PACKAGE_ROOT}/README.md"
fi
ok "package: ${PACKAGE_ROOT}"

# 2) config + writable dirs
info "preparing configuration, state, and logs"
run install -d -m 750 -o root -g "${WAZUH5_GROUP}" "${CONFIG_DIR}"
run install -d -m 750 -o "${WAZUH5_USER}" -g "${WAZUH5_GROUP}" "${STATE_DIR}"
run install -d -m 750 -o "${WAZUH5_USER}" -g "${WAZUH5_GROUP}" "${LISTS_DIR}"
run install -d -m 750 -o "${WAZUH5_USER}" -g "${WAZUH5_GROUP}" "${LOG_DIR}"
if [[ ! -f "${CONFIG_PATH}" ]]; then
  run install -m 640 -o root -g "${WAZUH5_GROUP}" "${ROOT_DIR}/config/wazuh5.example.json" "${CONFIG_PATH}"
  ok "config created: ${CONFIG_PATH} (EDIT TAXII + INDEXER CREDENTIALS)"
else
  warn "config exists, not overwriting: ${CONFIG_PATH}"
fi
ok "state/list/log dirs ready"

# 3) systemd
if [[ "${INSTALL_SYSTEMD}" -eq 1 ]]; then
  if [[ ! -d /run/systemd/system ]]; then
    warn "systemd is not running; skipping service/timer installation"
  else
    info "installing systemd timer/service"
    if [[ "${DRY_RUN}" -eq 1 ]]; then
      printf '[dry-run] write %s/%s and %s\n' "${SYSTEMD_DIR}" "${SERVICE_UNIT}" "${TIMER_UNIT}"
    else
      cat > "${SYSTEMD_DIR}/${SERVICE_UNIT}" <<UNIT
[Unit]
Description=Wazuh 5 STIX/TAXII sync + IOC retro-hunt
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
User=${WAZUH5_USER}
Group=${WAZUH5_GROUP}
UMask=0077
Environment=PYTHONPATH=${PACKAGE_ROOT}
Environment=PYTHONUNBUFFERED=1
ExecStart=${PYTHON} -m wazuh_stix_taxii.sync --config ${CONFIG_PATH}
ExecStartPost=${PYTHON} -m wazuh_stix_taxii.retrohunt --config ${CONFIG_PATH}
TimeoutStartSec=30min
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=7
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${STATE_DIR} ${LOG_DIR}
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
UNIT
      cat > "${SYSTEMD_DIR}/${TIMER_UNIT}" <<UNIT
[Unit]
Description=Run Wazuh 5 STIX/TAXII sync + IOC retro-hunt every ${INTERVAL_MIN} minutes
Documentation=file:${PACKAGE_ROOT}/README.md

[Timer]
OnBootSec=2min
OnUnitActiveSec=${INTERVAL_MIN}min
RandomizedDelaySec=30
Persistent=true
Unit=${SERVICE_UNIT}

[Install]
WantedBy=timers.target
UNIT
      systemctl daemon-reload || true
      if [[ "${START_TIMER}" -eq 1 ]]; then
        systemctl enable --now "${TIMER_UNIT}" || warn "could not enable ${TIMER_UNIT}; enable manually"
      fi
    fi
    ok "systemd: ${SERVICE_UNIT} + ${TIMER_UNIT}"
  fi
else
  info "systemd installation skipped"
fi

if [[ "${DRY_RUN}" -eq 1 ]]; then
  ok "dry-run complete (nothing changed)"
  exit 0
fi
cat <<EOF

Wazuh 5 installation complete.

Next steps:
  1. Edit ${CONFIG_PATH}: TAXII endpoint/auth and output.indexer credentials.
  2. Validate and run the first sync + retro-hunt:
       sudo -u ${WAZUH5_USER} env PYTHONPATH=${PACKAGE_ROOT} ${PYTHON} -m wazuh_stix_taxii.sync --config ${CONFIG_PATH} --full
       sudo -u ${WAZUH5_USER} env PYTHONPATH=${PACKAGE_ROOT} ${PYTHON} -m wazuh_stix_taxii.retrohunt --config ${CONFIG_PATH}
  3. Import the Wazuh 5 dashboards:
       cd ${ROOT_DIR}
       NDJSON=dashboard/wazuh-stix-taxii-dashboards-wazuh5.ndjson \\
       DASHBOARD_URL=https://127.0.0.1:443 DASHBOARD_USER=admin DASHBOARD_PASS='...' \\
       ./dashboard/import_dashboards.sh
  4. Open Dashboards -> Threat Intelligence (STIX/TAXII) and IOC Matches — Wazuh findings (STIX/TAXII).

The timer runs every ${INTERVAL_MIN} minutes. No wazuh-manager.conf edits,
CDB lists, rules, or integratord are required in Wazuh 5 mode.
EOF
