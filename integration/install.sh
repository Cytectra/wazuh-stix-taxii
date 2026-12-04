#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Wazuh STIX/TAXII integration - installer (Wazuh manager 4.14.x)
#
# Idempotent: running it again updates the installed files without duplicating
# anything (ossec.conf is edited through marker blocks; existing config.json is
# never overwritten).
#
# What it installs:
#   /var/ossec/wazuh-stix-taxii/                    Python package + README
#   /var/ossec/integrations/custom-stix-taxii.py    integratord launcher
#   /var/ossec/etc/rules/100800-stix-taxii_rules.xml
#   /var/ossec/etc/wazuh-stix-taxii/config.json     (only if missing)
#   /var/ossec/etc/lists/stix-*                     empty placeholder CDB lists
#   /var/log/wazuh-stix-taxii/                      integration log dir
#   /etc/systemd/system/wazuh-stix-taxii-sync.{service,timer}
#   ossec.conf: <integration> block + 5 <list> registrations (backed up first)
#
# Usage: sudo ./integration/install.sh [options]
#   --no-configure      do not touch ossec.conf (prints the snippets instead)
#   --no-systemd        do not install the systemd timer/service
#   --no-start-timer    install the timer but do not enable/start it
#   --interval MINUTES  sync interval for the timer (default 15)
#   --dry-run           print what would be done, change nothing
#   -h, --help          this help
# ---------------------------------------------------------------------------
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
WAZUH_HOME="${WAZUH_HOME:-/var/ossec}"
WAZUH_GROUP="${WAZUH_GROUP:-wazuh}"
WAZUH_USER="${WAZUH_USER:-wazuh}"
LOG_DIR="${LOG_DIR:-/var/log/wazuh-stix-taxii}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
INTEGRATION_NAME="custom-stix-taxii.py"
TIMER_UNIT="wazuh-stix-taxii-sync.timer"
SERVICE_UNIT="wazuh-stix-taxii-sync.service"

CONFIGURE=1
INSTALL_SYSTEMD=1
START_TIMER=1
INTERVAL_MIN=15
DRY_RUN=0

OPSECONF="${WAZUH_HOME}/etc/ossec.conf"
PACKAGE_ROOT="${WAZUH_HOME}/wazuh-stix-taxii"
INSTALLED_PACKAGE="${PACKAGE_ROOT}/wazuh_stix_taxii"
INTEGRATIONS_DIR="${WAZUH_HOME}/integrations"
RULES_DIR="${WAZUH_HOME}/etc/rules"
DECODERS_DIR="${WAZUH_HOME}/etc/decoders"
LISTS_DIR="${WAZUH_HOME}/etc/lists"
CONFIG_DIR="${WAZUH_HOME}/etc/wazuh-stix-taxii"
CONFIG_PATH="${CONFIG_DIR}/config.json"
STATE_DIR="${CONFIG_DIR}/state"

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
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

need_root() {
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    return 0
  fi
  if [[ "$(id -u)" -ne 0 ]]; then
    fail "must run as root (use sudo), or pass --dry-run"
  fi
}

usage() {
  sed -n '2,26p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit 0
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-configure) CONFIGURE=0 ;;
    --no-systemd) INSTALL_SYSTEMD=0 ;;
    --no-start-timer) START_TIMER=0 ;;
    --interval) INTERVAL_MIN="${2:?--interval needs a value}"; shift ;;
    --interval=*) INTERVAL_MIN="${1#*=}" ;;
    --dry-run) DRY_RUN=1 ;;
    -h|--help) usage ;;
    *) fail "unknown option: $1 (try --help)" ;;
  esac
  shift
done

[[ "${INTERVAL_MIN}" =~ ^[1-9][0-9]*$ ]] || fail "--interval must be a positive integer (minutes)"

# ---------------------------------------------------------------------------
# pre-flight
# ---------------------------------------------------------------------------
need_root
# Wazuh 5 uses /var/wazuh-manager and a completely different detection model
# (KVDB + content management, no <integration>/CDB lists). Fail before writing
# anything so operators do not get a half-installed 4.x integration.
if [[ -f /etc/wazuh-manager/wazuh-manager.conf || -d /var/wazuh-manager ]]; then
  fail "Wazuh 5.x detected. This integration targets Wazuh 4.14.x only. Wazuh 5 removes <integration> and CDB lists and uses content management/KVDB + WCS findings. Run the top-level ./install.sh instead; it selects the Wazuh 5 retro-hunt mode. See docs/WAZUH5.md."
fi
[[ -d "${WAZUH_HOME}" ]] || fail "Wazuh directory not found: ${WAZUH_HOME} (set WAZUH_HOME for a non-standard installation)"
[[ -f "${OPSECONF}" ]] || fail "ossec.conf not found: ${OPSECONF} - is this a Wazuh manager?"
[[ -f "${ROOT_DIR}/src/wazuh_stix_taxii/integration.py" ]] || fail "source package not found under ${ROOT_DIR}/src"
[[ -f "${SCRIPT_DIR}/custom-stix-taxii.py" ]] || fail "launcher not found: ${SCRIPT_DIR}/custom-stix-taxii.py"
[[ -f "${SCRIPT_DIR}/rules/100800-stix-taxii_rules.xml" ]] || fail "rules file not found under ${SCRIPT_DIR}/rules"

if ! id -u "${WAZUH_USER}" >/dev/null 2>&1; then
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    warn "user '${WAZUH_USER}' does not exist on this host (dry-run continues)"
  else
    fail "user '${WAZUH_USER}' does not exist - is this a Wazuh manager? (set WAZUH_USER to override)"
  fi
fi
if getent group "${WAZUH_GROUP}" >/dev/null 2>&1; then
  FILE_GROUP="${WAZUH_GROUP}"
else
  warn "group '${WAZUH_GROUP}' does not exist, using root:root ownership"
  FILE_GROUP="root"
fi

PYTHON="${PYTHON:-}"
if [[ -z "${PYTHON}" ]]; then
  if [[ -x "${WAZUH_HOME}/framework/python/bin/python3" ]]; then
    PYTHON="${WAZUH_HOME}/framework/python/bin/python3"
  elif command -v python3 >/dev/null 2>&1; then
    PYTHON="$(command -v python3)"
  else
    PYTHON=""
  fi
fi

info "repo:        ${ROOT_DIR}"
info "wazuh home:  ${WAZUH_HOME}"
info "python:      ${PYTHON:-<not found>}"
info "sync timer:  every ${INTERVAL_MIN} minutes"

# ---------------------------------------------------------------------------
# 1) Python package
# ---------------------------------------------------------------------------
info "installing Python package into ${PACKAGE_ROOT}"
run install -d -m 750 -o root -g "${FILE_GROUP}" "${PACKAGE_ROOT}"
if [[ "${DRY_RUN}" -eq 0 ]]; then
  rm -rf "${INSTALLED_PACKAGE}"
  cp -R "${ROOT_DIR}/src/wazuh_stix_taxii" "${INSTALLED_PACKAGE}"
  chown -R root:"${FILE_GROUP}" "${INSTALLED_PACKAGE}"
  find "${INSTALLED_PACKAGE}" -type d -exec chmod 750 {} +
  find "${INSTALLED_PACKAGE}" -type f -exec chmod 640 {} +
fi
if [[ -f "${SCRIPT_DIR}/README.md" ]]; then
  run install -m 640 -o root -g "${FILE_GROUP}" "${SCRIPT_DIR}/README.md" "${PACKAGE_ROOT}/README.md"
fi
ok "package installed (${INSTALLED_PACKAGE})"

# ---------------------------------------------------------------------------
# 2) integratord launcher
# ---------------------------------------------------------------------------
info "installing integratord launcher"
run install -d -m 750 -o root -g "${FILE_GROUP}" "${INTEGRATIONS_DIR}"
run install -m 750 -o root -g "${FILE_GROUP}" "${SCRIPT_DIR}/custom-stix-taxii.py" "${INTEGRATIONS_DIR}/${INTEGRATION_NAME}"
ok "launcher: ${INTEGRATIONS_DIR}/${INTEGRATION_NAME} (750 ${FILE_GROUP}, runs as the integratord 'wazuh' user)"

# ---------------------------------------------------------------------------
# 3) config + state directories
# ---------------------------------------------------------------------------
info "preparing configuration and state directories"
# The sync service and wazuh-integratord both run as the 'wazuh' user. The
# SQLite store is WAL-mode, so the reader (integratord) needs the writer
# (sync) to leave -wal/-shm files readable by the same user; keeping the whole
# directory wazuh-owned avoids root-owned WAL files and lets the read-only
# lookup run without the immutable=1 fallback (see verification/README.md #4).
run install -d -m 750 -o "${WAZUH_USER}" -g "${FILE_GROUP}" "${CONFIG_DIR}"
run install -d -m 750 -o "${WAZUH_USER}" -g "${FILE_GROUP}" "${STATE_DIR}"
if [[ -f "${CONFIG_PATH}" ]]; then
  warn "config exists, not overwriting: ${CONFIG_PATH}"
  run chown "${WAZUH_USER}:${FILE_GROUP}" "${CONFIG_PATH}"
  run chmod 640 "${CONFIG_PATH}"
else
  if [[ -f "${ROOT_DIR}/config/config.example.json" ]]; then
    run install -m 640 -o "${WAZUH_USER}" -g "${FILE_GROUP}" "${ROOT_DIR}/config/config.example.json" "${CONFIG_PATH}"
    ok "config created: ${CONFIG_PATH} (EDIT THE TAXII SECTION)"
  else
    warn "config/config.example.json not found; create ${CONFIG_PATH} manually"
  fi
fi
# Existing DB files from an older/root-run deployment: hand them to wazuh.
if [[ "${DRY_RUN}" -eq 0 && -d "${STATE_DIR}" ]]; then
  find "${STATE_DIR}" -maxdepth 1 -type f \( -name 'ti.db*' \) -exec chown "${WAZUH_USER}:${FILE_GROUP}" {} + 2>/dev/null || true
fi

# ---------------------------------------------------------------------------
# 4) rules (+ optional decoders)
# ---------------------------------------------------------------------------
info "installing custom rules"
run install -d -m 750 -o root -g "${FILE_GROUP}" "${RULES_DIR}"
run install -m 640 -o root -g "${FILE_GROUP}" "${SCRIPT_DIR}/rules/100800-stix-taxii_rules.xml" "${RULES_DIR}/100800-stix-taxii_rules.xml"
ok "rules: ${RULES_DIR}/100800-stix-taxii_rules.xml (IDs 100790, 100800-100812; parent-scoped Mode A)"
for sigma_pack in 210000-sigma-default_rules.xml 290000-sigma-linux-default_rules.xml 260000-webshell-detection_rules.xml 270000-zeek-suricata-rules.xml 280000-cloud-detection_rules.xml; do
  if [[ -f "${SCRIPT_DIR}/rules/${sigma_pack}" ]]; then
    run install -m 640 -o root -g "${FILE_GROUP}" "${SCRIPT_DIR}/rules/${sigma_pack}" "${RULES_DIR}/${sigma_pack}"
    ok "sigma: ${RULES_DIR}/${sigma_pack} (curated SigmaHQ default pack)"
  fi
done

shopt -s nullglob
DECODER_FILES=("${SCRIPT_DIR}"/decoders/*.xml)
shopt -u nullglob
if [[ ${#DECODER_FILES[@]} -gt 0 ]]; then
  run install -d -m 750 -o root -g "${FILE_GROUP}" "${DECODERS_DIR}"
  for decoder in "${DECODER_FILES[@]}"; do
    run install -m 640 -o root -g "${FILE_GROUP}" "${decoder}" "${DECODERS_DIR}/"
  done
  ok "decoders: ${#DECODER_FILES[@]} file(s) installed"
else
  ok "decoders: none required (re-injected JSON uses the built-in 'json' decoder)"
fi

# ---------------------------------------------------------------------------
# 5) CDB list placeholders
# ---------------------------------------------------------------------------
info "creating empty CDB list placeholders (analysisd aborts on missing lists)"
# NEVER chmod/chown an existing /var/ossec/etc/lists: wazuh-analysisd (user
# 'wazuh') must be able to write the "*.cdb.tmp" files next to the .txt lists
# when it rebuilds the CDB databases on start. The Wazuh package ships the
# directory as 0770 root:wazuh.
if [[ ! -d "${LISTS_DIR}" ]]; then
  run install -d -m 770 -o root -g "${FILE_GROUP}" "${LISTS_DIR}"
  ok "created ${LISTS_DIR} (0770 root:${FILE_GROUP})"
else
  info "using existing ${LISTS_DIR} (ownership/mode left untouched: analysisd needs write access for *.cdb)"
  if [[ -n "$(command -v stat)" ]]; then
    lists_owner="$(stat -c %U "${LISTS_DIR}" 2>/dev/null || echo unknown)"
    lists_mode="$(stat -c %a "${LISTS_DIR}" 2>/dev/null || echo 000)"
    if [[ "${lists_owner}" != "unknown" && "${lists_owner}" != "${WAZUH_GROUP}" && $(( 0${lists_mode} & 020 )) -eq 0 ]]; then
      warn "${LISTS_DIR} is ${lists_mode} ${lists_owner}:${FILE_GROUP}; wazuh-analysisd (user '${WAZUH_GROUP}') may fail to rebuild CDB lists."
      warn "fix with: sudo chmod 770 ${LISTS_DIR}   (or: chown ${WAZUH_GROUP}:${FILE_GROUP} ${LISTS_DIR})"
    fi
  fi
fi
for name in stix-ip stix-domain stix-url stix-hash stix-email; do
  target="${LISTS_DIR}/${name}"
  if [[ -f "${target}" ]]; then
    run chown root:"${FILE_GROUP}" "${target}"
    run chmod 660 "${target}"
  else
    run install -m 660 -o root -g "${FILE_GROUP}" /dev/null "${target}"
    info "created empty list: ${target}"
  fi
done
ok "CDB lists ready under ${LISTS_DIR}/stix-*"

# ---------------------------------------------------------------------------
# 6) log directory (owned by the wazuh user: integratord runs as 'wazuh')
# ---------------------------------------------------------------------------
info "preparing integration log directory"
run install -d -m 750 -o "${WAZUH_USER}" -g "${FILE_GROUP}" "${LOG_DIR}"
ok "log dir: ${LOG_DIR} (JSON-lines integrations.log)"

# ---------------------------------------------------------------------------
# 7) systemd timer/service
# ---------------------------------------------------------------------------
if [[ "${INSTALL_SYSTEMD}" -eq 1 ]]; then
  if ! command -v systemctl >/dev/null 2>&1; then
    warn "systemctl not found; skipping timer install (use cron: '*/15 * * * * PYTHONPATH=... python3 -m wazuh_stix_taxii.sync --config ...')"
  else
    info "installing systemd units in ${SYSTEMD_DIR}"
    run install -d -m 755 "${SYSTEMD_DIR}"
    if [[ "${DRY_RUN}" -eq 1 ]]; then
      printf '[dry-run] install %s -> %s\n' "${SCRIPT_DIR}/systemd/${SERVICE_UNIT}" "${SYSTEMD_DIR}/"
      printf '[dry-run] install %s -> %s\n' "${SCRIPT_DIR}/systemd/${TIMER_UNIT}" "${SYSTEMD_DIR}/"
    else
      install -m 644 "${SCRIPT_DIR}/systemd/${SERVICE_UNIT}" "${SYSTEMD_DIR}/${SERVICE_UNIT}"
      sed "s/^OnUnitActiveSec=.*/OnUnitActiveSec=${INTERVAL_MIN}min/" \
        "${SCRIPT_DIR}/systemd/${TIMER_UNIT}" > "${SYSTEMD_DIR}/${TIMER_UNIT}"
      chmod 644 "${SYSTEMD_DIR}/${TIMER_UNIT}"
      systemctl daemon-reload
    fi
    ok "systemd units installed (${SERVICE_UNIT}, ${TIMER_UNIT}, interval ${INTERVAL_MIN}m)"
    if [[ "${START_TIMER}" -eq 1 ]]; then
      run systemctl enable --now "${TIMER_UNIT}"
      ok "timer enabled and started"
    else
      ok "timer installed but NOT started (use: systemctl enable --now ${TIMER_UNIT})"
    fi
  fi
else
  info "systemd install skipped (--no-systemd); timer not configured"
fi

# ---------------------------------------------------------------------------
# 8) ossec.conf
# ---------------------------------------------------------------------------
OSSCONF_CHANGED=0
if [[ "${CONFIGURE}" -eq 1 ]]; then
  if [[ -z "${PYTHON}" ]]; then
    warn "python3 not found; cannot edit ossec.conf automatically. Snippets:"
    cat "${SCRIPT_DIR}/ossec.conf.example"
  else
    BACKUP="${OPSECONF}.bak-stix-taxii.$(date +%Y%m%d%H%M%S)"
    if [[ "${DRY_RUN}" -eq 0 ]]; then
      cp -a "${OPSECONF}" "${BACKUP}"
      ok "backup: ${BACKUP}"
    fi
    CONFIGURE_TOOL="${SCRIPT_DIR}/tools/configure_ossec.py"
    CONFIGURE_ARGS=(--ossec-conf "${OPSECONF}" --config-path "${CONFIG_PATH}" --action install)
    if [[ "${DRY_RUN}" -eq 1 ]]; then
      CONFIGURE_ARGS+=(--dry-run)
    fi
    "${PYTHON}" "${CONFIGURE_TOOL}" "${CONFIGURE_ARGS[@]}"
    OSSCONF_CHANGED=1
    ok "ossec.conf updated (integration + CDB list registrations)"
  fi
else
  info "ossec.conf not modified (--no-configure). Add these snippets manually:"
  cat "${SCRIPT_DIR}/ossec.conf.example"
fi

# ---------------------------------------------------------------------------
# 9) configuration test
# ---------------------------------------------------------------------------
VALIDATION_STATUS="skipped"
if [[ "${DRY_RUN}" -eq 0 && -x "${WAZUH_HOME}/bin/wazuh-analysisd" ]]; then
  info "validating manager configuration (wazuh-analysisd -t, cwd ${WAZUH_HOME})"
  # IMPORTANT: wazuh-analysisd resolves etc/internal_options.conf relative to its
  # CWD; without cd-ing to the Wazuh home the test fails with
  # "Could not open file 'etc/internal_options.conf'" even on a healthy manager.
  if ( cd "${WAZUH_HOME}" && ./bin/wazuh-analysisd -t ) >/tmp/wazuh-stix-taxii-validation.log 2>&1; then
    VALIDATION_STATUS="ok"
    ok "wazuh-analysisd -t passed"
  else
    VALIDATION_STATUS="failed"
    warn "wazuh-analysisd -t reported problems (see /tmp/wazuh-stix-taxii-validation.log):"
    tail -n 15 /tmp/wazuh-stix-taxii-validation.log || true
  fi
fi

# ---------------------------------------------------------------------------
# 10) next steps
# ---------------------------------------------------------------------------
cat <<EOF

================================================================================
Wazuh STIX/TAXII integration installed (ossec.conf validation: ${VALIDATION_STATUS})
================================================================================
Files:
  package      ${PACKAGE_ROOT}
  launcher     ${INTEGRATIONS_DIR}/${INTEGRATION_NAME}
  rules        ${RULES_DIR}/100800-stix-taxii_rules.xml
  config       ${CONFIG_PATH}
  CDB lists    ${LISTS_DIR}/stix-*
  logs         ${LOG_DIR}/sync.log, ${LOG_DIR}/integrations.log

NEXT STEPS (in this order):
  1. Edit the TAXII settings (server_url, collections, auth):
       sudo vi ${CONFIG_PATH}
  2. Validate the config:
       sudo -u ${WAZUH_USER} env PYTHONPATH=${PACKAGE_ROOT} \\
            ${PYTHON:-/var/ossec/framework/python/bin/python3} -m wazuh_stix_taxii.sync \\
            --config ${CONFIG_PATH} --validate
  3. First full pull (writes SQLite store + CDB lists + analysisd hot reload):
       sudo -u ${WAZUH_USER} env PYTHONPATH=${PACKAGE_ROOT} \\
            ${PYTHON:-python3} -m wazuh_stix_taxii.sync \\
            --config ${CONFIG_PATH} --full
  4. First deployment only: load the custom rules once.
       sudo ${WAZUH_HOME}/bin/wazuh-control restart
     Later sync runs use the analysisd hot reload (output.analysisd_socket,
     ~1 s, no restart); see integration/README.md and verification/05-hot-reload.txt.
  5. Timer:
       systemctl status ${TIMER_UNIT}
       systemctl enable --now ${TIMER_UNIT}     # if not started above
       journalctl -u wazuh-stix-taxii-sync.service -n 50
  6. Verify:
       tail -f ${LOG_DIR}/sync.log
       tail -f ${LOG_DIR}/integrations.log
       # trigger an alert whose srcip/hash/url/domain is in a synced indicator
       # and look for rule 100790 / 100800-100812 in the dashboard or alerts.json

Uninstall: sudo ${SCRIPT_DIR}/uninstall.sh   (see --help for options)
EOF

if [[ "${VALIDATION_STATUS}" == "failed" ]]; then
  exit 2
fi
exit 0
