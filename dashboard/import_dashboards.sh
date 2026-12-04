#!/usr/bin/env bash
# Import the STIX/TAXII Threat Intelligence saved objects into a Wazuh dashboard.
#
# Wazuh 4.x has no native provisioning for saved objects, so this one command is
# the "make the page appear" step after `integration/install.sh` and the first
# sync.  The indexer output itself is enabled by default (output.indexer.enabled
# = true), so the page has data as soon as the sync has run.
#
# Usage:
#   DASHBOARD_URL=https://127.0.0.1:5601 \
#   DASHBOARD_USER=admin DASHBOARD_PASS=YOUR_DASHBOARD_PASSWORD \
#   ./dashboard/import_dashboards.sh
#
# Exit codes: 0 imported/verified, 1 import failed, 2 usage/connectivity error.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NDJSON="${NDJSON:-${SCRIPT_DIR}/wazuh-stix-taxii-dashboards.ndjson}"
DASHBOARD_URL="${DASHBOARD_URL:-https://127.0.0.1:5601}"
DASHBOARD_USER="${DASHBOARD_USER:-admin}"
DASHBOARD_PASS="${DASHBOARD_PASS:-}"
CURL_OPTS=(-sk --connect-timeout 10 --max-time 120)

if [ ! -f "${NDJSON}" ]; then
  echo "ERROR: saved-objects file not found: ${NDJSON}" >&2
  exit 2
fi
if [ -z "${DASHBOARD_PASS}" ]; then
  echo "ERROR: set DASHBOARD_PASS (and DASHBOARD_USER/DASHBOARD_URL if not defaults)" >&2
  exit 2
fi
if ! curl "${CURL_OPTS[@]}" -u "${DASHBOARD_USER}:${DASHBOARD_PASS}" \
     -o /dev/null -w '' "${DASHBOARD_URL}/api/status"; then
  echo "ERROR: cannot reach the dashboard API at ${DASHBOARD_URL}" >&2
  exit 2
fi

echo "[import] importing $(wc -l < "${NDJSON}" | tr -d ' ') saved objects from ${NDJSON}"
response="$(curl "${CURL_OPTS[@]}" -u "${DASHBOARD_USER}:${DASHBOARD_PASS}" \
  -H 'osd-xsrf: true' \
  -F "file=@${NDJSON}" \
  "${DASHBOARD_URL}/api/saved_objects/_import?overwrite=true")"

python3 - "${response}" <<'PY'
import json, sys
try:
    payload = json.loads(sys.argv[1])
except Exception as exc:  # noqa: BLE001
    print(f"ERROR: non-JSON import response: {exc}: {sys.argv[1][:400]}", file=sys.stderr)
    raise SystemExit(1)
ok = payload.get("success") is True
print(
    "[import] success={} objects={} errors={}".format(
        ok, payload.get("successCount"), len(payload.get("errors") or [])
    )
)
for err in (payload.get("errors") or [])[:5]:
    print("  error:", json.dumps(err)[:300])
raise SystemExit(0 if ok else 1)
PY

echo "[import] verify: ${DASHBOARD_URL}/app/dashboards (open the imported dashboard)"
