"""wazuh-integratord custom integration: alert -> STIX/TAXII lookup -> enrichment.

This module is the entry point executed by ``wazuh-integratord`` through the
launcher :file:`integration/custom-stix-taxii.py` (installed as
``/var/ossec/integrations/custom-stix-taxii.py``).  It implements *Mode B* of
``docs/DESIGN.md``:

1. read the alert JSON file that integratord writes (argv contract below),
2. extract the alert observables (:mod:`wazuh_stix_taxii.iocs`),
3. look them up in the local indicator store in **one** indexed call
   (:func:`wazuh_stix_taxii.store.lookup_observables`),
4. on a match, build an enriched event and (depending on ``mode``)
   re-inject it into the manager queue and/or POST it to a webhook,
5. append one JSON line per run to the integration log.

Verified integratord v4.14.11 contract (``src/os_integrator/integrator.c``)

* the script path is ``/var/ossec/integrations/<name>``; ``<name>`` must start
  with ``custom-`` (``src/os_integrator/integrator.c`` rejects anything else),
* the process is executed as the ``wazuh`` user,
* argv is ``<script> <alert_file> <api_key> <hook_url> <debug|""> <options_file|""> <timeout> <retries>``
  (empty ``api_key``/``hook_url``/``debug``/``options`` become empty argv
  entries; the options temp file contains the raw ``<options>`` XML text plus a
  newline),
* a non-zero exit code is logged as an error by integratord; this module exits
  0 for "no match" and only returns non-zero for real errors.

Queue re-injection format (verified in ``src/analysisd/cleanevent.c`` and
``src/shared/mq_op.c``)

* manager-local event: ``1:<location>:<json>`` (``'1'`` = LOCALFILE_MQ).  The
  JSON body is decoded by the built-in ``json`` decoder
  (``ruleset/decoders/0006-json_decoders.xml``), which flattens nested keys into
  the rule fields ``stix_taxii.match``, ``stix_taxii.value``, ...
* agent event: ``1:[<agent_id>] (<agent_name>) <agent_ip>-><location>:<json>``
  (same format used by the official Wazuh MISP integration).

Environment overrides (contractual test hooks, see DESIGN v2):

=====================================  =========================================
``WSTX_CONFIG``                        config.json path
``WSTX_QUEUE_SOCKET``                  UNIX datagram queue path
``WSTX_LOG_FILE``                      integration log path (JSON-lines)
``WSTX_DRY_RUN``                       ``1/true/yes/on``: no inject/webhook,
                                       print the enriched payload to stdout
``WSTX_MODE``                          ``inject`` | ``webhook`` | ``both``
=====================================  =========================================

Options file (``<options>{...}</options>`` in ``ossec.conf``), all optional:
``config_path``, ``mode``, ``min_confidence``, ``extra_fields``,
``webhook_timeout``, ``max_inject``, ``dry_run`` plus the deployment helpers
``queue_socket``, ``log_file`` and ``webhook_url``.

Exit codes: 0 = success / no match / loop-guard skip, 2 = bad arguments, alert
JSON or configuration, 3 = store/IO error.
"""

from __future__ import annotations

import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .config import ConfigError, load_config
from .iocs import extract_alert_iocs
from .store import lookup_observables

#: Value written to the re-injected event (also checked by the loop guard).
INTEGRATION_NAME = "stix-taxii"
#: Witness location: integratord never sees it as source, used for loop guard.
LOCATION = "stix-taxii"

DEFAULT_CONFIG_PATH = "/var/ossec/etc/wazuh-stix-taxii/config.json"
DEFAULT_QUEUE_SOCKET = "/var/ossec/queue/sockets/queue"
DEFAULT_LOG_FILE = "/var/log/wazuh-stix-taxii/integrations.log"
DEFAULT_WEBHOOK_TIMEOUT = 10
DEFAULT_MAX_INJECT = 50

EXIT_OK = 0
EXIT_BAD_INPUT = 2
EXIT_IO_ERROR = 3

VALID_MODES = ("inject", "webhook", "both")

#: Maximum number of matches copied into one re-injected event.  The re-injected
#: datagram must stay well below ``OS_MAXSTR`` (64 KiB on v4.14.11) and the
#: dashboard only needs a bounded list; the primary match is always included.
MAX_MATCHES_IN_PAYLOAD = 25

ENV_CONFIG = "WSTX_CONFIG"
ENV_QUEUE_SOCKET = "WSTX_QUEUE_SOCKET"
ENV_LOG_FILE = "WSTX_LOG_FILE"
ENV_DRY_RUN = "WSTX_DRY_RUN"
ENV_MODE = "WSTX_MODE"

_TRUTHY = ("1", "true", "yes", "on", "y")
_PROG = "custom-stix-taxii"
_SAFE_TOKEN_RE = re.compile(r"[^A-Za-z0-9._-]+")


class _IntegrationError(Exception):
    """Internal error carrying the process exit code."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Run one integration invocation; return the process exit code.

    ``argv`` follows the integratord contract (``argv[0]`` is the script path).
    This function never raises: unexpected errors are logged and mapped to
    :data:`EXIT_IO_ERROR` so a bug cannot make integratord spin on crashes.
    """
    arguments = list(sys.argv if argv is None else argv)
    parsed: Optional[Dict[str, str]] = None
    try:
        parsed = _parse_argv(arguments)
        options = _load_options(parsed.get("options_file") or "")
        env = os.environ
        log_file = (
            env.get(ENV_LOG_FILE)
            or _as_str(options.get("log_file"))
            or DEFAULT_LOG_FILE
        )
        return _run(parsed, options, env, log_file)
    except _IntegrationError as exc:
        log_file = _safe_log_file(parsed, os.environ)
        _write_log(
            log_file,
            {"status": "error", "error": str(exc), "code": int(exc.code)},
        )
        return int(exc.code)
    except Exception as exc:  # noqa: BLE001 - last-resort guard for integratord
        log_file = _safe_log_file(parsed, os.environ)
        _write_log(
            log_file,
            {
                "status": "error",
                "error": "unexpected error: {!r}".format(exc),
                "code": EXIT_IO_ERROR,
            },
        )
        return EXIT_IO_ERROR


def _run(
    parsed: Dict[str, str],
    options: Dict[str, Any],
    env: Dict[str, str],
    log_file: str,
) -> int:
    """Body of :func:`main` (kept separate so errors are handled in one place)."""
    started = time.time()
    debug = parsed.get("debug") == "debug"
    mode = _resolve_mode(env, options)
    dry_run = _is_truthy(env.get(ENV_DRY_RUN)) or _is_truthy(options.get("dry_run"))
    entry: Dict[str, Any] = {
        "event": "integration_run",
        "integration": INTEGRATION_NAME,
        "mode": mode,
        "dry_run": dry_run,
    }
    if debug:
        entry["debug"] = True

    alert = _read_alert(parsed.get("alert_file") or "")
    entry.update(_alert_summary(alert))

    # Loop guard: never enrich our own re-injected match alert.
    if _is_loop_alert(alert):
        entry.update({"status": "skipped", "reason": "loop_guard"})
        _finish_log(log_file, entry, started, debug)
        return EXIT_OK

    config = _resolve_config(parsed, options, env)
    entry["store"] = _as_str(_dig(config, ("store", "path"))) or ""

    extra_fields = _resolve_extra_fields(options)
    min_confidence = _resolve_min_confidence(options, config)
    entry["min_confidence"] = min_confidence

    observables = extract_alert_iocs(alert, extra_fields)
    entry["observables"] = [list(item) for item in observables]
    entry["observable_count"] = len(observables)
    if not observables:
        entry.update({"status": "no_match", "reason": "no_observables"})
        _finish_log(log_file, entry, started, debug)
        return EXIT_OK

    # Single indexed lookup call for all observables of this alert: the store is
    # designed for millions of indicators, never loop one query per IOC here.
    db_path = _as_str(_dig(config, ("store", "path"))) or ""
    try:
        matches = lookup_observables(
            db_path, observables, min_confidence=min_confidence
        )
    except Exception as exc:  # noqa: BLE001 - store/IO problems must exit 3
        entry.update(
            {"status": "error", "stage": "lookup", "error": str(exc), "code": EXIT_IO_ERROR}
        )
        _finish_log(log_file, entry, started, debug)
        return EXIT_IO_ERROR

    if not matches:
        entry.update({"status": "no_match", "reason": "no_indicator_match"})
        _finish_log(log_file, entry, started, debug)
        return EXIT_OK

    payload = build_enriched_event(alert, matches)
    primary = payload["stix_taxii"]
    entry.update(
        {
            "status": "matched",
            "obs_type": primary["obs_type"],
            "value": primary["value"],
            "feed": primary["feed"],
            "stix_id": primary["stix_id"],
            "confidence": primary["confidence"],
            "match_count": primary["match_count"],
        }
    )

    if dry_run:
        sys.stdout.write(json.dumps(payload, separators=(",", ":"), ensure_ascii=False))
        sys.stdout.write("\n")
        sys.stdout.flush()
        entry["status"] = "dry_run"
        _finish_log(log_file, entry, started, debug)
        return EXIT_OK

    if mode in ("inject", "both"):
        queue_socket = _resolve_queue_socket(env, options)
        entry["queue_socket"] = queue_socket
        max_inject = _resolve_max_inject(options)
        state_file = _resolve_rate_state_file(env, options, log_file)
        if not _rate_limit_ok(state_file, max_inject):
            entry.update(
                {
                    "status": "rate_limited",
                    "max_inject": max_inject,
                }
            )
            _finish_log(log_file, entry, started, debug)
            return EXIT_OK
        message = build_queue_message(payload, _as_dict(alert.get("agent")))
        try:
            _send_datagram(queue_socket, message)
        except OSError as exc:
            entry.update(
                {
                    "status": "error",
                    "stage": "inject",
                    "error": str(exc),
                    "code": EXIT_IO_ERROR,
                }
            )
            _finish_log(log_file, entry, started, debug)
            return EXIT_IO_ERROR
        entry["injected"] = True

    if mode in ("webhook", "both"):
        webhook_url = (
            _as_str(options.get("webhook_url"))
            or parsed.get("hook_url")
            or ""
        )
        if not webhook_url:
            if mode == "webhook":
                entry.update(
                    {
                        "status": "error",
                        "stage": "webhook",
                        "error": "webhook mode selected but no hook_url/webhook_url configured",
                        "code": EXIT_BAD_INPUT,
                    }
                )
                _finish_log(log_file, entry, started, debug)
                return EXIT_BAD_INPUT
            entry["webhook"] = "skipped_no_url"
        else:
            timeout = _resolve_webhook_timeout(parsed, options)
            try:
                status_code = _post_webhook(webhook_url, payload, timeout)
                entry["webhook"] = {"status": "sent", "http_status": status_code}
            except Exception as exc:  # noqa: BLE001 - webhook is best effort
                # A webhook failure must not make integratord log an error for
                # every alert; the injection path (primary) still succeeded.
                entry["webhook"] = {"status": "failed", "error": str(exc)}

    if entry.get("injected") and entry.get("webhook"):
        entry["status"] = "injected"
    elif entry.get("injected"):
        entry["status"] = "injected"
    elif isinstance(entry.get("webhook"), dict):
        entry["status"] = (
            "webhook_sent"
            if entry["webhook"].get("status") == "sent"
            else "webhook_failed"
        )
    else:
        entry["status"] = "matched"
    _finish_log(log_file, entry, started, debug)
    return EXIT_OK


# ---------------------------------------------------------------------------
# Alert input / loop guard / payload
# ---------------------------------------------------------------------------


def _read_alert(alert_file: str) -> Dict[str, Any]:
    """Read the integratord alert JSON temp file (``-`` reads stdin)."""
    if not alert_file:
        raise _IntegrationError(EXIT_BAD_INPUT, "missing alert file argument (argv[1])")
    try:
        if alert_file == "-":
            raw = sys.stdin.read()
        else:
            with open(alert_file, "r", encoding="utf-8", errors="replace") as handle:
                raw = handle.read()
    except OSError as exc:
        raise _IntegrationError(
            EXIT_BAD_INPUT, "cannot read alert file {}: {}".format(alert_file, exc)
        )
    if not raw.strip():
        raise _IntegrationError(EXIT_BAD_INPUT, "alert file is empty")

    try:
        alert = json.loads(raw)
    except json.JSONDecodeError:
        # Integratord writes one object, but tolerate a JSON-lines file.
        alert = None
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                alert = json.loads(line)
            except json.JSONDecodeError:
                continue
            break
        if alert is None:
            raise _IntegrationError(
                EXIT_BAD_INPUT, "alert file does not contain valid JSON"
            )
    if isinstance(alert, list):
        alert = alert[0] if alert else None
    if not isinstance(alert, dict):
        raise _IntegrationError(EXIT_BAD_INPUT, "alert JSON must be an object")
    return alert


def _is_loop_alert(alert: Dict[str, Any]) -> bool:
    """True if the alert is one of our own re-injected match events.

    Checks both the top level (integratord alert file) and the ``data`` object
    (alert as stored in ``alerts.json``) so a re-read alert can never loop.
    """
    if _as_str(alert.get("location")) == LOCATION:
        return True
    if _as_str(alert.get("integration")) == INTEGRATION_NAME:
        return True
    data = alert.get("data")
    if isinstance(data, dict):
        if _as_str(data.get("integration")) == INTEGRATION_NAME:
            return True
        stix = data.get("stix_taxii")
        if isinstance(stix, dict) and _as_str(stix.get("match")).lower() == "true":
            return True
    return False


def build_enriched_event(
    alert: Dict[str, Any], matches: Sequence[Dict[str, Any]]
) -> Dict[str, Any]:
    """Build the re-injected/webhook payload from the alert and store matches.

    ``matches`` is the output of :func:`wazuh_stix_taxii.store.lookup_observables`
    (already sorted best match first).  The ``stix_taxii`` object is what the
    Wazuh rule/decoder and the dashboard use; the stable field set is part of
    the DESIGN v2 contract.
    """
    ordered = list(matches)
    primary = ordered[0] if ordered else {}
    rule = _as_dict(alert.get("rule"))
    agent = _as_dict(alert.get("agent"))
    stix: Dict[str, Any] = {
        "match": True,
        "obs_type": _as_str(primary.get("obs_type")),
        "value": _as_str(primary.get("value")),
        "feed": _as_str(primary.get("feed")),
        "stix_id": _as_str(primary.get("stix_id")),
        "confidence": _as_int(primary.get("confidence")),
        "valid_until": primary.get("valid_until"),
        "name": _as_str(primary.get("name")),
        "original_rule_id": _as_str(rule.get("id")),
        "original_rule_level": _as_int(rule.get("level")),
        "original_rule_description": _as_str(rule.get("description")),
        "original_alert_id": _as_str(alert.get("id")),
        "original_agent_id": _as_str(agent.get("id")) or "000",
        "original_agent_name": _as_str(agent.get("name")),
        "original_location": _as_str(alert.get("location")),
        "original_timestamp": _as_str(alert.get("timestamp")),
        "match_count": len(ordered),
        "matches": [_match_summary(item) for item in ordered[:MAX_MATCHES_IN_PAYLOAD]],
        "generated_at": _utcnow(),
    }
    if len(ordered) > MAX_MATCHES_IN_PAYLOAD:
        stix["matches_truncated"] = True
    return {
        "integration": INTEGRATION_NAME,
        "threat": "STIX/TAXII IOC match",
        "stix_taxii": stix,
    }


def _match_summary(match: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "obs_type": _as_str(match.get("obs_type")),
        "value": _as_str(match.get("value")),
        "feed": _as_str(match.get("feed")),
        "stix_id": _as_str(match.get("stix_id")),
        "confidence": _as_int(match.get("confidence")),
        "valid_until": match.get("valid_until"),
        "name": _as_str(match.get("name")),
    }


def build_queue_message(
    payload: Dict[str, Any], agent: Optional[Dict[str, Any]] = None
) -> bytes:
    """Serialize the enriched payload as a Wazuh queue datagram.

    Manager/local event: ``1:stix-taxii:<json>``.
    Agent event: ``1:[<id>] (<name>) <ip>->stix-taxii:<json>`` (the format used
    by the official ``custom-misp.py`` integration and parsed by
    ``OS_CleanMSG`` in ``src/analysisd/cleanevent.c``).
    """
    line = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    agent = agent if isinstance(agent, dict) else {}
    agent_id = _as_str(agent.get("id")) or "000"
    if agent_id in ("000", ""):
        message = "1:{}:{}".format(LOCATION, line)
    else:
        name = _SAFE_TOKEN_RE.sub("_", _as_str(agent.get("name")))[:64] or "agent"
        ip = _SAFE_TOKEN_RE.sub("_", _as_str(agent.get("ip")))[:64] or "any"
        message = "1:[{}] ({}) {}->{}:{}".format(agent_id, name, ip, LOCATION, line)
    return message.encode("utf-8", "replace")


# ---------------------------------------------------------------------------
# Outputs
# ---------------------------------------------------------------------------


def _send_datagram(socket_path: str, payload: bytes) -> None:
    """Send one UNIX datagram to the Wazuh queue socket."""
    # NOTE: connect()+send() mirrors the official custom-misp.py integration;
    # tests may monkeypatch this helper or ``socket.socket``.
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        sock.settimeout(2.0)
        sock.connect(socket_path)
        sock.send(payload)
    finally:
        sock.close()


def _post_webhook(url: str, payload: Dict[str, Any], timeout: int) -> int:
    """POST the enriched payload as JSON; return the HTTP status code."""
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    request = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "wazuh-stix-taxii/{}".format(
                os.environ.get("WSTX_VERSION", "0.1.0")
            ),
        },
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
        return int(getattr(response, "status", 0) or 0)


def _rate_limit_ok(state_file: str, max_inject: int) -> bool:
    """Best-effort per-second injection guard.

    integratord invokes custom scripts sequentially, so a tiny JSON state file
    is enough.  The guard fails **open** (any IO error -> allow) because losing
    alerts is worse than a burst; the store/DB path already bounds the work.
    """
    if max_inject <= 0 or not state_file:
        return True
    now = int(time.time())
    count = 0
    try:
        with open(state_file, "r", encoding="utf-8") as handle:
            state = json.load(handle)
        if int(state.get("second", 0)) == now:
            count = int(state.get("count", 0))
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        count = 0
    if count >= max_inject:
        return False
    try:
        tmp = state_file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump({"second": now, "count": count + 1}, handle)
        os.replace(tmp, state_file)
    except OSError:
        pass
    return True


# ---------------------------------------------------------------------------
# Configuration / argument resolution
# ---------------------------------------------------------------------------


def _parse_argv(argv: List[str]) -> Dict[str, str]:
    """Parse the integratord argv contract into a dict.

    Empty argv entries (``""``) are expected: integratord inserts empty strings
    for unset ``api_key``/``hook_url``/``debug``/``options``.  Positions are
    fixed, so we slice rather than parse flags.
    """
    if not argv:
        raise _IntegrationError(EXIT_BAD_INPUT, "empty argv")
    if len(argv) < 2:
        raise _IntegrationError(EXIT_BAD_INPUT, "missing alert file argument")
    parsed = {
        "alert_file": argv[1] if len(argv) > 1 else "",
        "api_key": argv[2] if len(argv) > 2 else "",
        "hook_url": argv[3] if len(argv) > 3 else "",
        "debug": argv[4] if len(argv) > 4 else "",
        "options_file": argv[5] if len(argv) > 5 else "",
        "timeout": argv[6] if len(argv) > 6 else "",
        "retries": argv[7] if len(argv) > 7 else "",
    }
    return {key: (value or "") for key, value in parsed.items()}


def _load_options(options_file: str) -> Dict[str, Any]:
    """Load the JSON object from the integratord options temp file."""
    if not options_file:
        return {}
    try:
        with open(options_file, "r", encoding="utf-8", errors="replace") as handle:
            raw = handle.read().strip()
    except OSError:
        return {}
    if not raw:
        return {}
    try:
        options = json.loads(raw)
    except json.JSONDecodeError:
        # The <options> text may be a non-JSON string for other integrations;
        # ours is expected to be JSON, but never fail the run because of it.
        return {}
    if not isinstance(options, dict):
        return {}
    return options


def _resolve_config(
    parsed: Dict[str, str], options: Dict[str, Any], env: Dict[str, str]
) -> Dict[str, Any]:
    """Resolve and load config.json (WSTX_CONFIG -> default path -> options)."""
    env_path = env.get(ENV_CONFIG) or ""
    if env_path:
        return _load_config_file(env_path, "WSTX_CONFIG")
    if os.path.isfile(DEFAULT_CONFIG_PATH):
        return _load_config_file(DEFAULT_CONFIG_PATH, "default path")
    option_path = _as_str(options.get("config_path"))
    if option_path:
        return _load_config_file(option_path, "options.config_path")
    raise _IntegrationError(
        EXIT_BAD_INPUT,
        "no configuration found: set WSTX_CONFIG, install /var/ossec/etc/"
        "wazuh-stix-taxii/config.json or use options.config_path",
    )


def _load_config_file(path: str, source: str) -> Dict[str, Any]:
    try:
        return load_config(path)
    except ConfigError as exc:
        raise _IntegrationError(
            EXIT_BAD_INPUT, "invalid configuration ({}): {}".format(source, exc)
        )


def _resolve_mode(env: Dict[str, str], options: Dict[str, Any]) -> str:
    mode = (_as_str(env.get(ENV_MODE)) or _as_str(options.get("mode")) or "inject").lower()
    if mode not in VALID_MODES:
        raise _IntegrationError(
            EXIT_BAD_INPUT,
            "invalid mode '{}': expected one of {}".format(mode, ", ".join(VALID_MODES)),
        )
    return mode


def _resolve_min_confidence(options: Dict[str, Any], config: Dict[str, Any]) -> int:
    raw = options.get("min_confidence")
    if raw is None:
        raw = _dig(config, ("indicator", "min_confidence"))
    try:
        return max(0, int(raw))
    except (TypeError, ValueError):
        return 0


def _resolve_extra_fields(options: Dict[str, Any]) -> Optional[List[str]]:
    raw = options.get("extra_fields")
    if not isinstance(raw, (list, tuple)):
        return None
    fields = [str(item).strip() for item in raw if isinstance(item, str) and item.strip()]
    return fields or None


def _resolve_queue_socket(env: Dict[str, str], options: Dict[str, Any]) -> str:
    return (
        _as_str(env.get(ENV_QUEUE_SOCKET))
        or _as_str(options.get("queue_socket"))
        or DEFAULT_QUEUE_SOCKET
    )


def _resolve_rate_state_file(
    env: Dict[str, str], options: Dict[str, Any], log_file: str
) -> str:
    explicit = _as_str(options.get("state_file"))
    if explicit:
        return explicit
    directory = os.path.dirname(os.path.abspath(log_file)) if log_file else ""
    if not directory:
        return ""
    return os.path.join(directory, "integration-rate.json")


def _resolve_webhook_timeout(parsed: Dict[str, str], options: Dict[str, Any]) -> int:
    raw = options.get("webhook_timeout")
    if raw is None:
        raw = parsed.get("timeout")
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_WEBHOOK_TIMEOUT
    return value if value > 0 else DEFAULT_WEBHOOK_TIMEOUT


def _resolve_max_inject(options: Dict[str, Any]) -> int:
    raw = options.get("max_inject")
    if raw is None:
        return DEFAULT_MAX_INJECT
    try:
        return int(raw)
    except (TypeError, ValueError):
        return DEFAULT_MAX_INJECT


# ---------------------------------------------------------------------------
# Logging helpers
# ---------------------------------------------------------------------------


def _safe_log_file(parsed: Optional[Dict[str, str]], env: Dict[str, str]) -> str:
    """Best-effort log path when argument parsing already failed."""
    env_path = _as_str(env.get(ENV_LOG_FILE))
    if env_path:
        return env_path
    if parsed:
        options = _load_options(parsed.get("options_file") or "")
        candidate = _as_str(options.get("log_file"))
        if candidate:
            return candidate
    return DEFAULT_LOG_FILE


def _finish_log(
    log_file: str, entry: Dict[str, Any], started: float, debug: bool
) -> None:
    entry["duration_ms"] = int((time.time() - started) * 1000)
    _write_log(log_file, entry)
    if debug:
        # Integratord captures stderr at mdebug2 level; useful for
        # ``wazuh-control debug`` / integration debugging.
        sys.stderr.write(
            "{}: {}\n".format(
                _PROG,
                json.dumps(entry, separators=(",", ":"), ensure_ascii=False, default=str),
            )
        )


def _write_log(log_file: str, entry: Dict[str, Any]) -> None:
    """Append one JSON line; fall back to stderr when the file is unwritable.

    Never raises: integratord must keep working even with a broken log path.
    """
    record = {"timestamp": _utcnow(), "event": "integration_run"}
    record.update(entry)
    line = json.dumps(record, separators=(",", ":"), ensure_ascii=False, default=str)
    path = log_file or ""
    if not path or path == "-":
        _stderr(line)
        return
    try:
        directory = os.path.dirname(os.path.abspath(path))
        if directory:
            os.makedirs(directory, mode=0o750, exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(line)
            handle.write("\n")
    except OSError:
        _stderr(line)


def _stderr(line: str) -> None:
    try:
        sys.stderr.write(line + "\n")
        sys.stderr.flush()
    except (OSError, ValueError):
        pass


# ---------------------------------------------------------------------------
# Small generic helpers
# ---------------------------------------------------------------------------


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in _TRUTHY


def _as_str(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list, tuple)):
        return ""
    return str(value).strip()


def _as_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _as_dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _dig(mapping: Any, keys: Sequence[str]) -> Any:
    current = mapping
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
        if current is None:
            return None
    return current


def _alert_summary(alert: Dict[str, Any]) -> Dict[str, Any]:
    rule = _as_dict(alert.get("rule"))
    agent = _as_dict(alert.get("agent"))
    return {
        "alert_id": _as_str(alert.get("id")),
        "rule_id": _as_str(rule.get("id")),
        "rule_level": _as_int(rule.get("level")),
        "rule_description": _as_str(rule.get("description")),
        "location": _as_str(alert.get("location")),
        "agent_id": _as_str(agent.get("id")) or "000",
        "agent_name": _as_str(agent.get("name")),
    }


__all__ = [
    "main",
    "build_enriched_event",
    "build_queue_message",
    "INTEGRATION_NAME",
    "LOCATION",
    "DEFAULT_CONFIG_PATH",
    "DEFAULT_QUEUE_SOCKET",
    "DEFAULT_LOG_FILE",
    "EXIT_OK",
    "EXIT_BAD_INPUT",
    "EXIT_IO_ERROR",
]
