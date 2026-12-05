"""Wazuh 5 retro-hunt: turn local TAXII indicators into native WCS findings.

Wazuh 5 removed ``<integration>`` and CDB lists, so the Wazuh 4.x integratord
path cannot run there.  This scheduled job is the Wazuh 5 detection adapter:
it compares events from the Wazuh 5 event data streams with the local indicator
store and writes WCS-compatible findings to the Wazuh 5 findings data stream.

Wazuh 5's native Wazuh CTI continues to handle Wazuh-owned intelligence; this
job adds external TAXII feeds on top of it.

Usage::

    python3 -m wazuh_stix_taxii.retrohunt --config /etc/wazuh-stix-taxii/config.json
    python3 -m wazuh_stix_taxii.retrohunt --config ... --dry-run
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import sys
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .config import load_config
from .indexer import IndexerClient, IndexerError
from .store import TIStore, StoreError
from . import stix as stix_module

LOGGER = logging.getLogger("wazuh_stix_taxii.retrohunt")


def utcnow() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

#: WCS event fields checked for each indicator type.  The same value can appear
#: in several fields; findings collapse duplicate field matches.
FIELD_PATHS: Dict[str, Tuple[str, ...]] = {
    "ipv4-addr": ("source.ip", "destination.ip", "client.ip", "server.ip", "host.ip"),
    "ipv6-addr": ("source.ip", "destination.ip", "client.ip", "server.ip", "host.ip"),
    "domain-name": ("dns.question.name", "url.domain", "source.domain", "destination.domain", "host.name"),
    "url": ("url.full", "url.original", "http.url"),
    "file": (
        "file.hash.sha256",
        "file.hash.sha1",
        "file.hash.md5",
        "process.hash.sha256",
        "process.hash.sha1",
        "process.hash.md5",
    ),
    "email-addr": (
        "email.from.address",
        "email.to.address",
        "user.email",
        "source.user.email",
        "destination.user.email",
    ),
}

HASH_FIELDS = {"file.hash.sha256", "file.hash.sha1", "file.hash.md5",
               "process.hash.sha256", "process.hash.sha1", "process.hash.md5"}


def _configure_logging(config: Dict[str, Any], json_log: bool) -> None:
    if json_log:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(logging.Formatter("%(message)s"))
    else:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(os.environ.get("WAZUH_STIX_LOG_LEVEL", "INFO").upper())


def _get_path(document: Dict[str, Any], path: str) -> List[Any]:
    current: Any = document
    for part in path.split("."):
        if isinstance(current, dict):
            current = current.get(part)
        elif isinstance(current, list):
            values = []
            for item in current:
                if isinstance(item, dict):
                    nxt = item.get(part)
                    if nxt is not None:
                        values.append(nxt)
            current = values
        else:
            return []
        if current is None:
            return []
    if isinstance(current, list):
        return current
    return [current]


def _as_text(value: Any) -> str:
    if isinstance(value, (str, int, float)):
        return str(value).strip()
    return ""


def _indicator_fields(observable_type: str, value: str, hit: Dict[str, Any]) -> Dict[str, Any]:
    """Return WCS ``threat.indicator.*`` fields for one matched value."""
    indicator: Dict[str, Any] = {
        "type": observable_type,
        "name": value,
    }
    if observable_type in ("ipv4-addr", "ipv6-addr"):
        indicator["ip"] = value
    elif observable_type == "url":
        indicator["url"] = {"full": value}
    elif observable_type == "email-addr":
        indicator["email"] = {"address": value}
    elif observable_type == "file":
        matched_field = str(hit.get("field") or "")
        algorithm = matched_field.rsplit(".", 1)[-1]
        if algorithm in ("sha256", "sha1", "md5"):
            indicator["file"] = {"hash": {algorithm: value}}
    confidence = hit.get("confidence")
    if confidence is not None:
        indicator["confidence"] = str(confidence)
    return indicator


def _finding_document(event: Dict[str, Any], indicator: Dict[str, Any], matched: Dict[str, Any],
                      feed: str, stix_id: Optional[str], rule: Dict[str, Any]) -> Dict[str, Any]:
    timestamp = event.get("@timestamp") or utcnow()
    value = indicator.get("name")
    document: Dict[str, Any] = {
        "@timestamp": timestamp,
        "event": {
            "kind": "alert",
            "category": ["threat"],
            "dataset": "stix_taxii",
            "type": ["indicator_match"],
            "action": "ioc_match",
        },
        "threat": {
            "feed": {"name": feed or "TAXII"},
            "indicator": indicator,
            "enrichments": {
                "indicator": indicator,
                "matched": {
                    "type": "indicator_match",
                    "field": matched.get("field"),
                    "atomic": value,
                },
            },
        },
        "message": "STIX/TAXII IOC match: %s (%s)" % (value, feed or "TAXII"),
    }
    if stix_id:
        document["threat"]["indicator"]["id"] = stix_id
        document["threat"]["enrichments"]["indicator"]["id"] = stix_id
    if matched.get("field"):
        document["threat"]["enrichments"]["matched"]["field"] = matched["field"]
    document["wazuh"] = {"integration": {"name": "stix-taxii"}}
    if rule.get("id"):
        document["tags"] = ["stix-taxii", "threat-intelligence", "ioc-match"]
    # Keep the original detection context where WCS fields are available.
    for field in ("agent", "host", "source", "destination", "dns", "url", "file", "email",
                  "user", "process", "network", "event"):
        if field in event and field != "event":
            document[field] = event[field]
    if isinstance(event.get("event"), dict):
        document["event"].update(event["event"])
        document["event"]["kind"] = "alert"
        document["event"]["category"] = ["threat"]
        document["event"]["dataset"] = "stix_taxii"
    return document


def _event_key(event: Dict[str, Any], index: str) -> str:
    return "%s:%s" % (index, event.get("_id") or event.get("@timestamp") or "unknown")


def _event_observables(event: Dict[str, Any]) -> List[Tuple[str, str, str]]:
    """Return ``(observable_type, field, normalized_value)`` for one event.

    The event is the driver.  We never enumerate the full indicator store in
    Python or send every IOC value to the indexer, which is what makes this
    path usable with millions of indicators.
    """
    found: List[Tuple[str, str, str]] = []
    seen = set()
    for obs_type, fields in FIELD_PATHS.items():
        for field in fields:
            for raw in _get_path(event, field):
                text = _as_text(raw)
                if not text:
                    continue
                try:
                    normalized = stix_module.normalize_value(obs_type, text)
                except (ValueError, stix_module.PatternError):
                    continue
                key = (obs_type, normalized)
                if key in seen:
                    continue
                seen.add(key)
                found.append((obs_type, field, normalized))
    return found


def _iter_event_pages(client: IndexerClient, indices: Sequence[str], lookback_hours: int,
                      page_size: int, scan_limit: int) -> Iterable[Tuple[str, Dict[str, Any]]]:
    """Yield raw Wazuh 5 events, bounded by ``scan_limit``.

    Uses bounded ``from``/``size`` paging so the retro-hunt never pulls an
    unbounded 24-hour event window into one request.  Raise
    ``wazuh5.scan_max_events`` for a wider scan.
    """
    for index in indices:
        offset = 0
        while offset < scan_limit:
            size = min(page_size, scan_limit - offset)
            query = {
                "size": size,
                "_source": True,
                "query": {
                    "bool": {
                        "filter": [{"range": {"@timestamp": {"gte": "now-%dh" % lookback_hours}}}]
                    }
                },
                "sort": [{"@timestamp": {"order": "desc"}}],
            }
            response = client.search_index(index, query)
            hits = (((response.get("hits") or {}).get("hits")) or [])
            if not hits:
                break
            for hit in hits:
                yield index, hit
            offset += len(hits)
            if len(hits) < size:
                break


def run(config: Dict[str, Any], *, dry_run: bool = False,
        lookback_hours: Optional[int] = None, max_events: Optional[int] = None) -> Dict[str, Any]:
    section = config.get("wazuh5") or {}
    if not section.get("enabled"):
        raise ValueError("wazuh5.enabled is false; set it to true to use Wazuh 5 retro-hunt mode")
    indexer_config = (config.get("output") or {}).get("indexer") or {}
    if not indexer_config.get("enabled", True):
        raise ValueError("output.indexer.enabled must be true for Wazuh 5 retro-hunt")
    client = IndexerClient(indexer_config)
    store_config = config.get("store") or {}
    store = TIStore(
        store_config.get("path") or "state/ti.db",
        strict_validation=bool((config.get("indicator") or {}).get("strict_validation", True)),
        keep_raw=bool(store_config.get("keep_raw", False)),
        readonly=True,
    )
    indicator_config = config.get("indicator") or {}
    min_confidence = int(indicator_config.get("min_confidence") or 0)
    expiration_days = int(indicator_config.get("ioc_expiration_days") or 0)
    lookback = int(lookback_hours or section.get("lookback_hours") or 24)
    limit = int(max_events or section.get("max_events") or 5000)
    page_size = max(100, int(section.get("scan_page_size") or 500))
    scan_limit = max(limit, int(section.get("scan_max_events") or limit))
    findings_index = str(section.get("findings_index") or "wazuh-findings-v5-system-activity")
    rule = {"id": section.get("rule_id"), "name": section.get("rule_name"), "level": section.get("rule_level")}
    summary: Dict[str, Any] = {
        "ok": True, "dry_run": dry_run, "findings_index": findings_index,
        "events_indices": list(section.get("events_indices") or []),
        "lookback_hours": lookback, "indicator_batches": 0,
        "events_seen": 0, "events_scanned_limit": scan_limit,
        "findings": 0, "indexed": 0, "failed": 0,
        "errors": [], "per_type": {},
    }
    findings: List[Dict[str, Any]] = []
    seen_findings = set()
    try:
        for index, hit in _iter_event_pages(
            client, summary["events_indices"], lookback, page_size, scan_limit
        ):
            summary["events_seen"] += 1
            source = hit.get("_source") or {}
            observables = _event_observables(source)
            if not observables:
                continue
            summary["indicator_batches"] += 1
            values = [(obs_type, value) for obs_type, _field, value in observables]
            matches = store.lookup(
                values,
                min_confidence=min_confidence,
                ioc_expiration_days=expiration_days,
            )
            if not matches:
                continue
            by_key = {(m["obs_type"], m["value"].lower()): m for m in matches}
            for obs_type, field, normalized in observables:
                match = by_key.get((obs_type, normalized))
                if not match:
                    continue
                value = match["value"]
                feed = match.get("feed") or ""
                stix_id = match.get("stix_id")
                key = (hit.get("_id"), field, stix_id, value)
                if key in seen_findings:
                    continue
                seen_findings.add(key)
                indicator = _indicator_fields(
                    obs_type, value, {"field": field, "confidence": match.get("confidence")}
                )
                document = _finding_document(
                    source, indicator, {"field": field}, feed, stix_id, rule
                )
                seed = "%s|%s|%s|%s" % (_event_key(hit, index), field, stix_id or "", value)
                document["_id"] = "stix5-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:32]
                findings.append(document)
                summary["per_type"][obs_type] = summary["per_type"].get(obs_type, 0) + 1
                if len(findings) >= limit:
                    break
            if len(findings) >= limit:
                break

        summary["findings"] = len(findings)
        if findings and not dry_run:
            result = client.bulk_index_documents(findings_index, findings, op_type="create")
            summary["indexed"] = result.get("indexed", 0)
            summary["failed"] = result.get("failed", 0)
            summary["errors"].extend(str(e) for e in result.get("errors") or [])
        summary["ok"] = summary["failed"] == 0
        return summary
    except (StoreError, IndexerError, ValueError) as exc:
        summary["ok"] = False
        summary["errors"].append(str(exc))
        return summary
    finally:
        store.close()


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m wazuh_stix_taxii.retrohunt",
        description="Match active TAXII indicators against Wazuh 5 events and write WCS findings.",
    )
    parser.add_argument("--config", required=True, help="path to the JSON configuration file")
    parser.add_argument("--dry-run", action="store_true", help="query events but do not write findings")
    parser.add_argument("--lookback-hours", type=int, help="override wazuh5.lookback_hours")
    parser.add_argument("--max-events", type=int, help="maximum findings to write in this run")
    parser.add_argument("--json-log", action="store_true", help="emit a single JSON summary")
    parser.add_argument("--version", action="version", version="%(prog)s 0.1.0")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _parser().parse_args(argv)
    try:
        config = load_config(args.config)
    except Exception as exc:
        print("config error: %s" % exc, file=sys.stderr)
        return 2
    _configure_logging(config, args.json_log)
    try:
        summary = run(config, dry_run=args.dry_run, lookback_hours=args.lookback_hours,
                      max_events=args.max_events)
    except Exception as exc:
        LOGGER.exception("retro-hunt failed: %s", exc)
        summary = {"ok": False, "errors": [str(exc)]}
    if args.json_log:
        print(json.dumps(summary, separators=(",", ":"), default=str))
    else:
        print("Wazuh 5 retro-hunt summary")
        for key in ("ok", "events_indices", "lookback_hours", "events_seen",
                    "findings", "indexed", "failed", "findings_index", "errors"):
            if key in summary:
                print("  %-16s %s" % (key, summary[key]))
    return 0 if summary.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
