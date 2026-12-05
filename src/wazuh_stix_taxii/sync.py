"""Scheduled TAXII 2.1 -> Wazuh CDB synchronisation CLI.

Usage::

    python3 -m wazuh_stix_taxii.sync --config /var/ossec/etc/wazuh-stix-taxii/config.json
    python3 -m wazuh_stix_taxii.sync --config ... --dry-run --json-log
    python3 -m wazuh_stix_taxii.sync --config ... --status
    python3 -m wazuh_stix_taxii.sync --config ... --validate

Exit codes: 0 ok, 2 config error, 3 TAXII error, 4 store/list/reload error,
5 partial success (at least one collection or the optional indexer failed).

Scale behaviour: each TAXII page is parsed and upserted in one transaction and
released, then the active observables are streamed from SQLite into CDB list
files -- memory stays bounded regardless of the number of indicators.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import __version__, cdb, stix as stix_module, taxii
from .config import ConfigError, load_config
from .store import StoreError, SyncStats, TIStore, utcnow

LOGGER = logging.getLogger("wazuh_stix_taxii.sync")

EXIT_OK = 0
EXIT_CONFIG = 2
EXIT_TAXII = 3
EXIT_STORE = 4
EXIT_PARTIAL = 5


def _configure_logging(config: Dict[str, Any], json_log: bool) -> None:
    level = getattr(
        logging,
        str((config.get("logging") or {}).get("level") or "INFO").upper(),
        logging.INFO,
    )
    LOGGER.setLevel(level)
    LOGGER.handlers.clear()
    if not json_log:
        stderr_handler = logging.StreamHandler(stream=sys.stderr)
        stderr_handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s %(message)s", "%Y-%m-%dT%H:%M:%S")
        )
        LOGGER.addHandler(stderr_handler)
    log_file = (config.get("logging") or {}).get("file")
    if log_file:
        try:
            directory = os.path.dirname(log_file)
            if directory:
                os.makedirs(directory, exist_ok=True)
            file_handler = logging.FileHandler(log_file, encoding="utf-8")
            file_handler.setFormatter(
                logging.Formatter("%(asctime)s %(levelname)s %(message)s")
            )
            LOGGER.addHandler(file_handler)
        except OSError as exc:
            LOGGER.warning("Cannot open log file %s: %s", log_file, exc)


def _merge_stats(target: SyncStats, source: SyncStats) -> None:
    target.total += source.total
    target.parsed += source.parsed
    target.updated += source.updated
    target.skipped += source.skipped
    target.unsupported += source.unsupported
    target.non_indicator += source.non_indicator
    target.stale += source.stale
    target.observables += source.observables
    for reason, count in source.reasons.items():
        target.reasons[reason] = target.reasons.get(reason, 0) + count


def _dry_run_stats(objects: Sequence[Dict[str, Any]], strict: bool = True) -> SyncStats:
    stats = SyncStats()
    for stix_object in objects:
        stats.total += 1
        if not isinstance(stix_object, dict) or stix_object.get("type") != "indicator":
            stats.non_indicator += 1
            stats.skipped += 1
            continue
        parsed, reason = stix_module.parse_indicator_ex(stix_object, strict=strict)
        if parsed is None:
            stats.unsupported += 1
            stats.add_reason(reason)
            continue
        stats.parsed += 1
        stats.observables += len(parsed.observables)
    return stats


def _is_iso_timestamp(value: Optional[str]) -> bool:
    if not value or not isinstance(value, str):
        return False
    text = value.strip()
    if not text:
        return False
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return False
    return parsed.tzinfo is not None


def _next_cursor(client: taxii.TaxiiClient, fallback: str) -> str:
    """Prefer the TAXII 2.1 ``X-Taxii-Date-Added-Last`` header as the cursor."""
    header = getattr(client, "last_added_header", None)
    if _is_iso_timestamp(header):
        return str(header).strip()
    return fallback


def _print_summary(summary: Dict[str, Any], json_log: bool) -> None:
    if json_log:
        print(json.dumps(summary, separators=(",", ":"), sort_keys=True))
        return
    print("TAXII sync summary")
    print(
        f"  collections : {summary['collections_ok']} ok, "
        f"{summary['collections_failed']} failed"
    )
    totals = summary["totals"]
    print(
        "  objects     : {total} total, {parsed} indicators, {updated} updated, "
        "{unsupported} unsupported, {non_indicator} ignored".format(**totals)
    )
    if "observables" in totals:
        print(f"  observables : {totals['observables']}")
    if summary.get("throughput"):
        throughput = summary["throughput"]
        print(
            f"  throughput  : {throughput['objects_per_second']:.1f} objects/s, "
            f"{throughput['indicators_per_second']:.1f} indicators/s"
        )
    if summary.get("lists"):
        print("  CDB lists   :")
        for name, path in summary["lists"].items():
            size = summary["list_sizes"].get(name, 0)
            details = summary.get("cdb", {}).get(name, {})
            print(
                f"    {name}: {path} ({size} bytes, {details.get('keys', 0)} keys)"
            )
    if summary.get("indexer"):
        print(f"  indexer     : {summary['indexer']}")
    if summary.get("reload"):
        reload_result = summary["reload"]
        print(
            f"  reload      : {reload_result['status']} "
            f"{reload_result.get('command') or ''}"
        )
    for error in summary.get("errors", []):
        print(f"  ERROR       : {error}", file=sys.stderr)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wazuh-stix-taxii-sync",
        description=(
            "Synchronise STIX 2.1 indicators from a TAXII 2.1 server into Wazuh "
            "CDB lists (and optionally the Wazuh Indexer)."
        ),
    )
    parser.add_argument("--config", required=True, help="path to the JSON configuration file")
    parser.add_argument(
        "--full",
        action="store_true",
        help="ignore stored cursors and re-fetch the full collections",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="pull and parse but do not write the store, CDB lists or indexer",
    )
    parser.add_argument(
        "--status",
        action="store_true",
        help="print store/list status as JSON and exit",
    )
    parser.add_argument(
        "--validate",
        action="store_true",
        help="validate the configuration file and exit",
    )
    parser.add_argument(
        "--json-log",
        action="store_true",
        help="emit machine-readable JSON summaries on stdout",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _parser().parse_args(argv)
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return EXIT_CONFIG

    if args.validate:
        print(f"config OK: {config['_config_path']}")
        return EXIT_OK

    _configure_logging(config, args.json_log)
    try:
        if args.status:
            return _run_status(config, args.json_log)
        return _run_sync(config, args)
    except StoreError as exc:
        LOGGER.error("store error: %s", exc)
        print(f"store error: {exc}", file=sys.stderr)
        return EXIT_STORE
    except taxii.TaxiiError as exc:
        LOGGER.error("TAXII error: %s", exc)
        print(f"TAXII error: {exc}", file=sys.stderr)
        return EXIT_TAXII
    except OSError as exc:
        LOGGER.error("I/O error: %s", exc)
        print(f"I/O error: {exc}", file=sys.stderr)
        return EXIT_STORE


def _run_status(config: Dict[str, Any], json_log: bool) -> int:
    db_path = config["store"]["path"]
    if not os.path.isfile(db_path):
        status: Dict[str, Any] = {
            "store_path": db_path,
            "initialised": False,
            "note": "store does not exist yet; run a sync first",
        }
    else:
        store = TIStore(db_path)
        try:
            status = store.status()
        finally:
            store.close()
        status["initialised"] = True
    if json_log:
        print(json.dumps(status, separators=(",", ":"), sort_keys=True))
    else:
        print(json.dumps(status, indent=2, sort_keys=True, default=str))
    return EXIT_OK


def _run_sync(config: Dict[str, Any], args: argparse.Namespace) -> int:
    taxii_config = config["taxii"]
    indicator_config = config["indicator"]
    output_config = config["output"]
    dry_run = bool(args.dry_run)
    started = time.monotonic()

    client = taxii.TaxiiClient(config)
    collections = client.list_collections()
    LOGGER.info(
        "TAXII sync starting: %d collection(s), server=%s, dry_run=%s",
        len(collections),
        taxii_config["server_url"],
        dry_run,
    )

    store: Optional[TIStore] = None
    if not dry_run:
        store = TIStore(
            config["store"]["path"],
            strict_validation=bool(indicator_config.get("strict_validation", True)),
            keep_raw=bool((config.get("store") or {}).get("keep_raw", False)),
        )
        store.init_schema()
        store.set_state("last_run", utcnow())
        store.set_state("last_run_status", "running")

    results: List[Dict[str, Any]] = []
    errors: List[str] = []
    totals = SyncStats()
    lists: Dict[str, str] = {}
    list_sizes: Dict[str, int] = {}
    list_details: Dict[str, Dict[str, Any]] = {}
    reload_result: Optional[Dict[str, Any]] = None
    indexer_result: Optional[Dict[str, Any]] = None
    pruned = 0

    try:
        for collection in collections:
            collection_id = str(collection["id"])
            title = str(collection.get("title") or collection_id)
            feed_label = str(
                (taxii_config.get("feed_name") or title) or collection_id
            )
            state = {} if dry_run or store is None else (
                store.get_collection_state(collection_id) or {}
            )
            cursor: Optional[str] = None if args.full else state.get("added_after")
            if not cursor:
                cursor = taxii_config.get("initial_added_after")
            collection_started = time.monotonic()
            stats = SyncStats()
            try:
                for page in client.iter_pages(collection_id, added_after=cursor):
                    page_stats = (
                        _dry_run_stats(page, bool(indicator_config.get("strict_validation", True)))
                        if dry_run
                        else store.upsert_feed_objects(collection_id, feed_label, page)
                    )
                    _merge_stats(stats, page_stats)
                    _merge_stats(totals, page_stats)
                elapsed = max(time.monotonic() - collection_started, 0.0001)
                if not dry_run and store is not None:
                    store.set_cursor(
                        collection_id,
                        _next_cursor(client, utcnow()),
                        feed=feed_label,
                        title=title,
                        status="ok",
                        error=None,
                        object_count=stats.total,
                    )
                results.append(
                    {
                        "collection": collection_id,
                        "title": title,
                        "status": "ok",
                        "objects": stats.total,
                        "parsed": stats.parsed,
                        "unsupported": stats.unsupported,
                        "dry_run": dry_run,
                        "objects_per_second": round(stats.total / elapsed, 2),
                    }
                )
                LOGGER.info(
                    "Collection %s (%s): %d objects, %d indicators parsed, "
                    "%d unsupported, %.1f objects/s",
                    collection_id,
                    title,
                    stats.total,
                    stats.parsed,
                    stats.unsupported,
                    stats.total / elapsed,
                )
            except taxii.TaxiiError as exc:
                message = f"{collection_id} ({title}): {exc}"
                errors.append(message)
                LOGGER.error("Collection %s failed: %s", collection_id, exc)
                if not dry_run and store is not None:
                    store.set_cursor(
                        collection_id,
                        cursor or "",
                        feed=feed_label,
                        title=title,
                        status="error",
                        error=str(exc)[:500],
                        object_count=stats.total,
                    )
                results.append(
                    {
                        "collection": collection_id,
                        "title": title,
                        "status": "error",
                        "error": str(exc),
                    }
                )

        succeeded = [item for item in results if item.get("status") == "ok"]

        if not dry_run and store is not None:
            pruned = store.prune_expired(indicator_config["ioc_expiration_days"])
            cdb_enabled = bool((output_config.get("cdb") or {}).get("enabled", True))
            if cdb_enabled:
                observables = store.iter_active_observables(
                    min_confidence=indicator_config["min_confidence"],
                    types=indicator_config.get("types") or None,
                    ioc_expiration_days=indicator_config["ioc_expiration_days"],
                )
                cdb_stats = cdb.write_lists_streaming(
                    output_config["lists_dir"],
                    observables,
                    prefix=output_config["list_prefix"],
                    cidr_expand_max=int(indicator_config.get("cidr_expand_max", 1024)),
                )
            else:
                # Scale mode for >1M indicators: skip the full CDB rewrite and
                # use the event-driven integratord SQLite lookup only.
                cdb_stats = {}
                LOGGER.info("CDB output disabled; using event-driven SQLite lookup only")
            lists = {name: details["path"] for name, details in cdb_stats.items()}
            list_sizes = {name: details["bytes"] for name, details in cdb_stats.items()}
            list_details = {
                name: {
                    "keys": details["keys"],
                    "bytes": details["bytes"],
                    "expanded": details["expanded"],
                    "skipped_cidr": details["skipped_cidr"],
                    "truncated": details["truncated"],
                }
                for name, details in cdb_stats.items()
            }
            if cdb_enabled:
                LOGGER.info(
                    "Wrote %d CDB list(s) (%d keys total); %d indicators pruned",
                    len(cdb_stats),
                    sum(details["keys"] for details in cdb_stats.values()),
                    pruned,
                )

            indexer_config = (output_config.get("indexer") or {})
            if indexer_config.get("enabled"):
                indexer_result = _run_indexer(config)
                if isinstance(indexer_result, dict) and indexer_result.get("error"):
                    # Dashboard output is enabled by default, so an unreachable
                    # or misconfigured Wazuh Indexer must be reported as a
                    # partial failure (exit 5) instead of failing silently.  CDB
                    # lists were already written, so native detection keeps
                    # working while the operator fixes indexer credentials.
                    errors.append(f"indexer output failed: {indexer_result['error']}")
                elif isinstance(indexer_result, dict) and indexer_result.get("docs_failed"):
                    errors.append(
                        "indexer output partially failed: "
                        f"{indexer_result['docs_failed']} document(s) rejected"
                    )

            reload_result = None
            if cdb_enabled:
                reload_result = cdb.reload_manager(
                    output_config.get("reload_command"),
                    analysisd_socket=output_config.get("analysisd_socket"),
                )
                if reload_result["status"] == "error":
                    errors.append(f"manager reload failed: {reload_result['output']}")

            store.set_state("last_success", utcnow())
            store.set_state("last_observables", str(sum(d["keys"] for d in cdb_stats.values())))
            store.set_state("last_pruned", str(pruned))
            store.set_state(
                "last_run_status",
                "partial" if errors else "ok",
            )

        elapsed_total = max(time.monotonic() - started, 0.0001)
        summary: Dict[str, Any] = {
            "sync_start": utcnow(),
            "dry_run": dry_run,
            "server": taxii_config["server_url"],
            "collections_ok": len(succeeded),
            "collections_failed": len(
                [item for item in results if item.get("status") == "error"]
            ),
            "results": results,
            "totals": totals.as_dict(),
            "unsupported_reasons": dict(
                sorted(totals.reasons.items(), key=lambda item: -item[1])[:20]
            ),
            "errors": errors,
            "lists": lists,
            "list_sizes": list_sizes,
            "cdb": list_details,
            "indexer": indexer_result,
            "reload": reload_result,
            "pruned": pruned,
            "elapsed_seconds": round(elapsed_total, 3),
            "throughput": {
                "objects_per_second": round(totals.total / elapsed_total, 2),
                "indicators_per_second": round(totals.parsed / elapsed_total, 2),
            },
        }
        _print_summary(summary, args.json_log)

        if not succeeded:
            return EXIT_TAXII
        if reload_result is not None and reload_result["status"] == "error":
            return EXIT_STORE
        if errors:
            return EXIT_PARTIAL
        return EXIT_OK
    finally:
        if store is not None:
            store.close()


def _run_indexer(config: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Call the optional Wazuh Indexer output module (R3 dashboard data)."""
    try:
        from . import indexer as indexer_module  # local import: optional feature
    except ImportError:
        LOGGER.error(
            "output.indexer.enabled but wazuh_stix_taxii.indexer is not installed"
        )
        return {"enabled": True, "error": "indexer module not installed"}
    try:
        return indexer_module.index_indicators(config)
    except Exception as exc:  # IndexerError or unexpected transport error
        LOGGER.error("Wazuh Indexer output failed: %s", exc)
        return {"enabled": True, "error": str(exc)}


if __name__ == "__main__":  # pragma: no cover - module entry point
    raise SystemExit(main())
