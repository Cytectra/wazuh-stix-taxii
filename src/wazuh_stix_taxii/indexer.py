"""Wazuh Indexer output: push active STIX/TAXII indicators into OpenSearch.

The Wazuh manager itself has no concept of a threat-intelligence index.  To be
able to build a dedicated *Threat Intelligence* page in the Wazuh dashboard
(OpenSearch Dashboards) -- the equivalent of Elastic's CTI page backed by
``logs-ti_*`` -- the active indicators from the local SQLite store have to be
visible in the Wazuh Indexer.

This module is that bridge:

    SQLite store (state/ti.db)  ->  iter_docs_from_store()  ->  IndexerClient
        -> wazuh-stix-taxii-indicators (index template + bulk NDJSON)

Design constraints (see ``docs/DESIGN.md`` section "v2 requirements / R3"):

* **stdlib only** -- the sync service runs on the Wazuh framework Python, so no
  ``requests``/``opensearch-py`` dependency is allowed;
* **read-only on the store** -- the indexer never writes SQLite; it opens the
  database with ``mode=ro`` and applies exactly the same "active indicator"
  predicate as ``store.py`` (``_active_condition``): ``revoked = 0``,
  ``valid_until IS NULL OR valid_until > now`` and, when
  ``indicator.ioc_expiration_days > 0``, ``valid_until IS NOT NULL OR
  first_seen_at >= now - ioc_expiration_days``; ``confidence >=
  indicator.min_confidence``;
* **idempotent** -- the document ``_id`` is
  ``sha1(stix_indicator_id | observable_type | observable_value)``, so a repeated
  backfill updates documents instead of duplicating them;
* **field names mirror ECS / Elastic's ``threat.indicator.*``** where a
  sensible equivalent exists, plus a ``stix.*`` namespace for the raw STIX
  attributes and ``wazuh.stix_taxii.*`` for Wazuh-specific bookkeeping, so the
  dashboard visualisations look like the Elastic CTI views.

CLI::

    python3 -m wazuh_stix_taxii.indexer --config /path/config.json
    python3 -m wazuh_stix_taxii.indexer --config ... --dry-run
    python3 -m wazuh_stix_taxii.indexer --config ... --backfill
    python3 -m wazuh_stix_taxii.indexer --config ... --include-inactive
    python3 -m wazuh_stix_taxii.indexer --config ... --verify-only

Exit codes: 0 ok, 2 config error, 3 indexer error, 4 store error,
5 partial (some documents failed to index).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import logging
import os
import re
import sqlite3
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

LOGGER = logging.getLogger("wazuh_stix_taxii.indexer")

EXIT_OK = 0
EXIT_CONFIG = 2
EXIT_INDEXER = 3
EXIT_STORE = 4
EXIT_PARTIAL = 5

#: Defaults for the ``output.indexer`` config block (merged over the user config).
#: The indexer output is ENABLED by default so a fresh deployment gets the
#: Threat Intelligence dashboard page out of the box; it only needs indexer
#: credentials.  Failures are reported as partial (sync exit 5) and never block
#: CDB list updates / native detection.
DEFAULT_INDEXER_CONFIG: Dict[str, Any] = {
    "enabled": True,
    "url": "https://127.0.0.1:9200",
    "username": "admin",
    "password": "CHANGE_ME",
    "verify_ssl": False,
    "index_prefix": "wazuh-stix-taxii-indicators",
    "batch_size": 2000,
    "retention_days": 30,
    # optional tuning knobs (documented in docs/DASHBOARD.md)
    "timeout": 30,
    "ca_bundle": None,
    "number_of_shards": 1,
    "number_of_replicas": 0,
    "refresh_interval": "5s",
}

_INDEX_PREFIX_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")

#: Indicator columns that only exist when the store was created by a v2 schema
#: (``store.py`` keeps them optional so old databases stay readable).  The
#: indexer introspects ``PRAGMA table_info`` and silently omits absent columns.
_OPTIONAL_INDICATOR_COLUMNS: Tuple[str, ...] = (
    "object_marking_refs",
    "external_references",
    "kill_chain_phases",
    "pattern_version",
    "pattern_type",
)

#: Fields copied from the stored raw STIX JSON when ``store.keep_raw`` is on and
#: the dedicated column does not exist yet.
_RAW_FALLBACK_FIELDS: Tuple[str, ...] = _OPTIONAL_INDICATOR_COLUMNS

_JSON_LIST_FIELDS = ("labels", "indicator_types")

#: Expiry bucket used by the "active vs expiring" dashboard visualization.
_EXPIRING_WINDOW = timedelta(days=7)


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #
class IndexerError(RuntimeError):
    """Raised when the Wazuh Indexer cannot be reached or returns an error."""


class IndexerConfigError(ValueError):
    """Raised for an invalid ``output.indexer`` configuration block."""


class StoreReadError(RuntimeError):
    """Raised when the SQLite indicator store cannot be read."""


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #
def utcnow() -> str:
    """Current UTC time as ``YYYY-MM-DDTHH:MM:SSZ`` (second precision)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_time(value: Any) -> Optional[datetime]:
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _iso(value: Optional[datetime]) -> Optional[str]:
    if value is None:
        return None
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _json_value(text: Any, default: Any) -> Any:
    """Parse a JSON-encoded TEXT column, returning ``default`` on any problem."""
    if text is None:
        return default
    if isinstance(text, (list, dict, bool, int, float)):
        return text
    if not isinstance(text, str) or not text.strip():
        return default
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return default


def _json_list(text: Any) -> List[Any]:
    """Parse a JSON TEXT column that is expected to contain a list."""
    value = _json_value(text, [])
    if isinstance(value, list):
        return value
    if isinstance(value, str):
        return [value]
    if value in (None, "", {}):
        return []
    return [value]


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def doc_id(stix_id: str, observable_type: str, observable_value: str) -> str:
    """Deterministic OpenSearch document id.

    ``sha1("stix_id|observable_type|observable_value")`` -- using a separator
    avoids the classic concatenation ambiguity (``ab``+``c`` vs ``a``+``bc``).
    Re-running a backfill therefore updates documents in place instead of
    creating duplicates.
    """
    raw = f"{stix_id}|{observable_type}|{observable_value}".encode("utf-8")
    return hashlib.sha1(raw).hexdigest()


def _fallback_doc_id(document: Dict[str, Any]) -> str:
    """Best-effort deterministic id for a document that has no explicit ``_id``."""
    stix_block = document.get("stix") or {}
    threat_indicator = (document.get("threat") or {}).get("indicator") or {}
    stix_id = str(stix_block.get("indicator_id") or "")
    obs_type = str(threat_indicator.get("type") or "")
    obs_value = str(threat_indicator.get("value") or "")
    if stix_id and obs_type and obs_value:
        return doc_id(stix_id, obs_type, obs_value)
    canonical = json.dumps(document, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha1(canonical).hexdigest()


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
def _looks_like_indexer_block(value: Dict[str, Any]) -> bool:
    return any(key in DEFAULT_INDEXER_CONFIG for key in value)


def indexer_config(config: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Return the validated ``output.indexer`` settings merged over defaults.

    ``config`` may be either the full application config (``{"output":
    {"indexer": {...}}}``) or an already-merged indexer block, which keeps
    ``IndexerClient`` convenient to use in tests and scripts.
    """
    config = config or {}
    if not isinstance(config, dict):
        raise IndexerConfigError("indexer config must be a JSON object")
    output = config.get("output")
    if isinstance(output, dict):
        block = output.get("indexer") or {}
    elif _looks_like_indexer_block(config):
        block = config
    else:
        block = {}
    if not isinstance(block, dict):
        raise IndexerConfigError("output.indexer must be a JSON object")

    merged: Dict[str, Any] = {}
    for key, default in DEFAULT_INDEXER_CONFIG.items():
        merged[key] = block.get(key, default)

    # -- validation ---------------------------------------------------------
    if not isinstance(merged["enabled"], bool):
        raise IndexerConfigError("output.indexer.enabled must be a boolean")
    if not isinstance(merged["url"], str) or not merged["url"].strip():
        raise IndexerConfigError("output.indexer.url is required")
    merged["url"] = merged["url"].strip().rstrip("/")
    if not (merged["url"].startswith("http://") or merged["url"].startswith("https://")):
        raise IndexerConfigError("output.indexer.url must start with http:// or https://")
    for field in ("username", "password"):
        if not isinstance(merged[field], str):
            raise IndexerConfigError(f"output.indexer.{field} must be a string")
    if not isinstance(merged["verify_ssl"], bool):
        raise IndexerConfigError("output.indexer.verify_ssl must be a boolean")
    ca_bundle = merged.get("ca_bundle")
    if ca_bundle is not None and not isinstance(ca_bundle, str):
        raise IndexerConfigError("output.indexer.ca_bundle must be a string or null")

    prefix = merged["index_prefix"]
    if not isinstance(prefix, str) or not prefix.strip():
        raise IndexerConfigError("output.indexer.index_prefix is required")
    prefix = prefix.strip().lower().rstrip("-")
    if not _INDEX_PREFIX_RE.match(prefix):
        raise IndexerConfigError(
            "output.indexer.index_prefix must contain only lowercase letters, "
            "digits, '.', '_' or '-' (OpenSearch index name rules)"
        )
    merged["index_prefix"] = prefix

    for field, low, high in (("batch_size", 1, 10000), ("timeout", 1, 3600)):
        value = merged[field]
        if isinstance(value, bool) or not isinstance(value, int):
            raise IndexerConfigError(f"output.indexer.{field} must be an integer")
        if not (low <= value <= high):
            raise IndexerConfigError(
                f"output.indexer.{field} must be between {low} and {high}"
            )
    retention = merged["retention_days"]
    if isinstance(retention, bool) or not isinstance(retention, int) or retention < 0:
        raise IndexerConfigError("output.indexer.retention_days must be an integer >= 0")
    for field in ("number_of_shards", "number_of_replicas"):
        value = merged[field]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise IndexerConfigError(f"output.indexer.{field} must be an integer >= 0")
    if merged["number_of_shards"] < 1:
        raise IndexerConfigError("output.indexer.number_of_shards must be >= 1")
    if not isinstance(merged["refresh_interval"], str) or not merged["refresh_interval"]:
        raise IndexerConfigError("output.indexer.refresh_interval must be a string")
    return merged


def index_name(config: Optional[Dict[str, Any]]) -> str:
    """Name of the (single) indicator index, i.e. the configured prefix."""
    return indexer_config(config)["index_prefix"]


# --------------------------------------------------------------------------- #
# Index template / mapping
# --------------------------------------------------------------------------- #
def build_template(
    prefix: str,
    *,
    number_of_shards: int = 1,
    number_of_replicas: int = 0,
    refresh_interval: str = "5s",
) -> Dict[str, Any]:
    """Build the composable index template used by the indicator documents.

    The template is intentionally a single mutable index (not a data stream):
    documents are upserted by deterministic id so that re-running a backfill
    does not duplicate indicators, and ``delete_expired`` can remove stale
    documents from the same index.

    ``index_patterns`` is ``"{prefix}*"`` so day-suffixed indices
    (``{prefix}-2026.12.04``) would also inherit the mapping if an operator
    chooses ``date_suffix`` naming later.
    """
    date_field = {"type": "date", "format": "strict_date_optional_time||epoch_millis"}
    keyword = {"type": "keyword", "ignore_above": 1024}
    properties: Dict[str, Any] = {
        "@timestamp": date_field,
        "ecs": {"properties": {"version": keyword}},
        "event": {
            "properties": {
                "category": keyword,
                "type": keyword,
                "kind": keyword,
                "module": keyword,
                "dataset": keyword,
                "ingested": date_field,
            }
        },
        "stix": {
            "properties": {
                "indicator_id": keyword,
                "type": keyword,
                "spec_version": keyword,
                "pattern": {"type": "keyword", "ignore_above": 8192},
                "pattern_type": keyword,
                "pattern_version": keyword,
                "name": keyword,
                "description": {"type": "text", "index": False},
                "confidence": {"type": "integer"},
                "labels": keyword,
                "indicator_types": keyword,
                "valid_from": date_field,
                "valid_until": date_field,
                "revoked": {"type": "boolean"},
                "active": {"type": "boolean"},
                "expiration_status": keyword,
                "created": date_field,
                "modified": date_field,
                "object_marking_refs": keyword,
                # NOTE: OpenSearch (the Wazuh Indexer) has no ``flattened``
                # field type, so the STIX lists-of-objects are mapped with
                # explicit sub-fields instead (searchable, unlike
                # ``"enabled": false``).
                "external_references": {
                    "properties": {
                        "source_name": keyword,
                        "external_id": keyword,
                        "url": keyword,
                        "description": {"type": "text", "index": False},
                    }
                },
                "kill_chain_phases": {
                    "properties": {
                        "kill_chain_name": keyword,
                        "phase_name": keyword,
                    }
                },
            }
        },
        "threat": {
            "properties": {
                "feed": {
                    "properties": {
                        "name": keyword,
                        "provider": keyword,
                    }
                },
                "indicator": {
                    "properties": {
                        "type": keyword,
                        "value": keyword,
                        "confidence": {"type": "integer"},
                        "name": keyword,
                        "first_seen": date_field,
                        "last_seen": date_field,
                    }
                },
            }
        },
        "wazuh": {
            "properties": {
                "stix_taxii": {
                    "properties": {
                        "feed": keyword,
                        "observable_type": keyword,
                        "collection_id": keyword,
                        "updated_at": date_field,
                        "active": {"type": "boolean"},
                    }
                }
            }
        },
    }
    return {
        "index_patterns": [f"{prefix}*"],
        "priority": 500,
        "version": 1,
        "_meta": {
            "managed_by": "wazuh-stix-taxii",
            "description": (
                "STIX 2.1 / TAXII 2.1 threat indicators exported from the "
                "Wazuh STIX/TAXII integration SQLite store"
            ),
            "dashboard": "Threat Intelligence (STIX/TAXII)",
        },
        "template": {
            "settings": {
                "index": {
                    "number_of_shards": int(number_of_shards),
                    "number_of_replicas": int(number_of_replicas),
                    "refresh_interval": refresh_interval,
                    "mapping": {"total_fields": {"limit": 4000}},
                }
            },
            "mappings": {
                "date_detection": False,
                "dynamic": True,
                "properties": properties,
            },
        },
    }


def template_name(prefix: str) -> str:
    return f"{prefix}-template"


def _template_settings(template: Dict[str, Any]) -> Dict[str, Any]:
    return dict((template.get("template") or {}).get("settings") or {})


def _template_mappings(template: Dict[str, Any]) -> Dict[str, Any]:
    return dict((template.get("template") or {}).get("mappings") or {})


# --------------------------------------------------------------------------- #
# Store -> document conversion
# --------------------------------------------------------------------------- #
def _store_path_from_config(config: Optional[Dict[str, Any]]) -> str:
    store = (config or {}).get("store") or {}
    path = store.get("path") if isinstance(store, dict) else None
    if not isinstance(path, str) or not path.strip():
        raise IndexerConfigError("store.path is required to read indicators")
    return os.path.expanduser(path)


def _store_uri(path: str) -> str:
    """SQLite read-only URI for an absolute path (``file:...?mode=ro``)."""
    absolute = os.path.abspath(path)
    uri = urllib.parse.quote(absolute, safe="/:")
    return f"file:{uri}?mode=ro"


def _open_store_readonly(store_path: str) -> sqlite3.Connection:
    if not os.path.isfile(store_path):
        raise StoreReadError(
            f"indicator store not found: {store_path} -- run the TAXII sync "
            "first or fix store.path in the config"
        )
    try:
        conn = sqlite3.connect(_store_uri(store_path), uri=True, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = 1")
        return conn
    except sqlite3.Error as exc:
        raise StoreReadError(f"cannot open indicator store {store_path}: {exc}")


def _indicator_columns(conn: sqlite3.Connection) -> List[str]:
    try:
        rows = conn.execute("PRAGMA table_info(indicators)").fetchall()
    except sqlite3.Error as exc:
        raise StoreReadError(f"cannot inspect store schema: {exc}")
    if not rows:
        raise StoreReadError(
            "the SQLite store has no 'indicators' table -- the file is not a "
            "wazuh-stix-taxii store (run the sync first)"
        )
    return [str(row["name"]) for row in rows]


def _active_condition(
    min_confidence: int, ioc_expiration_days: int, now: str
) -> Tuple[str, List[Any]]:
    """Mirror of ``store.TIStore._active_condition`` (do not diverge!).

    * ``i.revoked = 0``
    * ``i.confidence >= min_confidence``
    * ``i.valid_until IS NULL OR i.valid_until > now``
    * when ``ioc_expiration_days > 0``:
      ``i.valid_until IS NOT NULL OR i.first_seen_at >= cutoff`` (the default
      IOC expiry window, applied only to indicators without ``valid_until``)
    """
    clauses = ["i.revoked = 0", "i.confidence >= ?"]
    parameters: List[Any] = [int(min_confidence)]
    clauses.append("(i.valid_until IS NULL OR i.valid_until > ?)")
    parameters.append(now)
    if ioc_expiration_days > 0:
        cutoff = datetime.now(timezone.utc) - timedelta(days=int(ioc_expiration_days))
        clauses.append("(i.valid_until IS NOT NULL OR i.first_seen_at >= ?)")
        parameters.append(cutoff.strftime("%Y-%m-%dT%H:%M:%SZ"))
    return " AND ".join(clauses), parameters


def _expiration_status(
    revoked: bool, valid_until: Optional[datetime], now: datetime
) -> str:
    """Bucket used by the dashboard: ``no_expiry|active|expiring_7d|expired|revoked``."""
    if revoked:
        return "revoked"
    if valid_until is None:
        return "no_expiry"
    if valid_until <= now:
        return "expired"
    if valid_until <= now + _EXPIRING_WINDOW:
        return "expiring_7d"
    return "active"


def _build_document(
    row: sqlite3.Row,
    columns: Sequence[str],
    now: datetime,
    ingestion_time: str,
) -> Dict[str, Any]:
    """Convert one ``indicators JOIN observables`` row into an index document."""
    indicator_feed = (row["feed"] if "feed" in columns else "") or ""
    observable_feed = (row["observable_feed"] if "observable_feed" in columns else "") or ""
    feed_name = observable_feed or indicator_feed
    stix_id = str(row["stix_id"] or "")
    obs_type = str(row["obs_type"] or "")
    obs_value = str(row["obs_value"] or "")

    valid_until_dt = _parse_time(row["valid_until"] if "valid_until" in columns else None)
    first_seen = (row["first_seen_at"] if "first_seen_at" in columns else None) or ingestion_time
    updated_at = (row["updated_at"] if "updated_at" in columns else None) or ingestion_time
    revoked = bool(_as_int(row["revoked"] if "revoked" in columns else 0, 0))
    status = _expiration_status(revoked, valid_until_dt, now)

    raw: Dict[str, Any] = {}
    if "raw" in columns:
        parsed = _json_value(row["raw"], {})
        if isinstance(parsed, dict):
            raw = parsed
    extras: Dict[str, Any] = {}
    for field in _RAW_FALLBACK_FIELDS:
        if field in columns:
            value = _json_value(row[field], None)
        else:
            value = raw.get(field)
        if value in (None, [], {}):
            continue
        extras[field] = value

    document: Dict[str, Any] = {
        "@timestamp": ingestion_time,
        "ecs": {"version": "8.11.0"},
        "event": {
            "kind": "enrichment",
            "category": ["threat"],
            "type": ["indicator"],
            "module": "wazuh_stix_taxii",
            "dataset": "wazuh_stix_taxii.indicator",
            "ingested": ingestion_time,
        },
        "stix": {
            "indicator_id": stix_id,
            "type": "indicator",
            "spec_version": str(row["spec_version"] or "2.1") if "spec_version" in columns else "2.1",
            "pattern": str(row["pattern"] or ""),
            "name": str(row["name"] or ""),
            "description": str(row["description"] or ""),
            "confidence": _as_int(row["confidence"], 0),
            "labels": _json_list(row["labels"] if "labels" in columns else None),
            "indicator_types": _json_list(
                row["indicator_types"] if "indicator_types" in columns else None
            ),
            "valid_from": row["valid_from"] if "valid_from" in columns else None,
            "valid_until": row["valid_until"] if "valid_until" in columns else None,
            "created": row["created"] if "created" in columns else None,
            "modified": row["modified"] if "modified" in columns else None,
            "revoked": revoked,
            "active": status in ("no_expiry", "active", "expiring_7d"),
            "expiration_status": status,
        },
        "threat": {
            "feed": {"name": feed_name},
            "indicator": {
                "type": obs_type,
                "value": obs_value,
                "confidence": _as_int(row["confidence"], 0),
                "name": str(row["name"] or ""),
                "first_seen": first_seen,
                "last_seen": updated_at,
            },
        },
        "wazuh": {
            "stix_taxii": {
                "feed": feed_name,
                "observable_type": obs_type,
                "collection_id": str(row["collection_id"] or "") if "collection_id" in columns else "",
                "updated_at": updated_at,
                "active": status in ("no_expiry", "active", "expiring_7d"),
            }
        },
    }
    document["stix"].update(extras)
    # Remove empty optional date values so OpenSearch does not reject ``""``.
    for block_name, block in (("stix", document["stix"]),):
        for key in list(block):
            if isinstance(block[key], str) and block[key] == "" and key in (
                "valid_from",
                "valid_until",
                "created",
                "modified",
            ):
                block.pop(key, None)
    return document


def iter_docs_from_store(
    store_path: str,
    min_confidence: int = 0,
    ioc_expiration_days: int = 0,
    types: Optional[Sequence[str]] = None,
    include_inactive: bool = False,
    now: Optional[str] = None,
) -> Iterator[Dict[str, Any]]:
    """Stream index documents from the indicator SQLite store.

    One document is yielded per ``(indicator, observable)`` pair, using the
    exact same active-indicator predicate as ``store.TIStore._active_condition``
    (see :func:`_active_condition`).  The SQLite connection is opened read-only
    (``mode=ro``); the database is never modified.

    ``include_inactive=True`` also yields expired/revoked indicators (tagged with
    ``stix.active: false`` and ``stix.expiration_status``); this is only useful
    for the dashboard's "active vs expired" view, not for detection.

    Each document carries the deterministic id in a top-level ``_id`` key; the
    key is stripped by :meth:`IndexerClient.bulk_index` before indexing.
    """
    ingestion_time = now or utcnow()
    now_dt = _parse_time(ingestion_time) or datetime.now(timezone.utc)
    conn = _open_store_readonly(store_path)
    try:
        columns = _indicator_columns(conn)
        selected = [
            "stix_id",
            "feed",
            "collection_id",
            "pattern",
            "name",
            "description",
            "confidence",
            "labels",
            "indicator_types",
            "valid_from",
            "valid_until",
            "revoked",
            "created",
            "modified",
            "spec_version",
            "first_seen_at",
            "updated_at",
            "raw",
        ]
        selected.extend(
            column for column in _OPTIONAL_INDICATOR_COLUMNS if column in columns
        )
        select_sql = "SELECT " + ", ".join(
            f"i.{column}" for column in selected
        ) + ", o.obs_type, o.obs_value, o.feed AS observable_feed "
        select_sql += "FROM indicators i JOIN observables o ON o.stix_id = i.stix_id "

        parameters: List[Any] = []
        if include_inactive:
            where = "WHERE i.confidence >= ?"
            parameters.append(int(min_confidence))
        else:
            where, parameters = _active_condition(
                int(min_confidence), int(ioc_expiration_days), ingestion_time
            )
            where = "WHERE " + where
        if types:
            placeholders = ",".join("?" for _ in types)
            where += f" AND o.obs_type IN ({placeholders})"
            parameters.extend(list(types))
        sql = select_sql + where + " ORDER BY i.stix_id, o.obs_type, o.obs_value"

        LOGGER.debug("streaming indicator documents from %s", store_path)
        try:
            cursor = conn.execute(sql, parameters)
        except sqlite3.Error as exc:
            raise StoreReadError(f"failed to read indicators from {store_path}: {exc}")
        try:
            for row in cursor:
                document = _build_document(row, columns, now_dt, ingestion_time)
                observable_type = document["threat"]["indicator"]["type"]
                observable_value = document["threat"]["indicator"]["value"]
                document["_id"] = doc_id(
                    document["stix"]["indicator_id"], observable_type, observable_value
                )
                yield document
        except sqlite3.Error as exc:
            raise StoreReadError(f"failed while streaming indicators: {exc}")
    finally:
        conn.close()


# --------------------------------------------------------------------------- #
# Indexer client
# --------------------------------------------------------------------------- #
class IndexerClient:
    """Minimal stdlib Wazuh Indexer (OpenSearch) client for the indicator index.

    Only the handful of endpoints the integration needs are implemented:
    template management, bulk indexing, count/search, refresh and
    ``_delete_by_query`` for retention.
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = indexer_config(config)
        self.url = self.config["url"]
        self.index = self.config["index_prefix"]
        self.username = self.config["username"]
        self.password = self.config["password"]
        self.timeout = int(self.config["timeout"])
        self.batch_size = int(self.config["batch_size"])
        self.verify_ssl = bool(self.config["verify_ssl"])
        self.ca_bundle = self.config.get("ca_bundle")
        self.ssl_context = self._build_ssl_context()
        #: number of connection-level retries for 429/5xx answers
        self.retries = 3
        self.backoff = 1.0

    # -- transport ---------------------------------------------------------
    def _build_ssl_context(self) -> ssl.SSLContext:
        if self.verify_ssl:
            if self.ca_bundle:
                return ssl.create_default_context(cafile=self.ca_bundle)
            return ssl.create_default_context()
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context

    def _headers(self, content_type: Optional[str]) -> Dict[str, str]:
        headers = {"Accept": "application/json", "User-Agent": "wazuh-stix-taxii-indexer"}
        if content_type:
            headers["Content-Type"] = content_type
        if self.username:
            token = base64.b64encode(
                f"{self.username}:{self.password}".encode("utf-8")
            ).decode("ascii")
            headers["Authorization"] = f"Basic {token}"
        return headers

    def _http_error(self, method: str, path: str, status: int, payload: bytes) -> IndexerError:
        snippet = payload.decode("utf-8", "replace").strip()
        if len(snippet) > 800:
            snippet = snippet[:800] + "..."
        hint = ""
        if status in (401, 403):
            hint = (
                " -- authentication/authorization failed. Check "
                "output.indexer.username/password (Wazuh docker default: "
                "admin/INDEXER_PASSWORD) and that the user may manage indices."
            )
        elif status == 404:
            hint = " -- endpoint or index not found; check output.indexer.url and index_prefix"
        elif status == 400:
            hint = " -- the indexer rejected the request (invalid mapping or document)"
        return IndexerError(
            f"{method} {self.url}{path} -> HTTP {status}{hint}: {snippet}"
        )

    def _request(
        self,
        method: str,
        path: str,
        body: Any = None,
        content_type: Optional[str] = None,
        expect_json: bool = True,
    ) -> Tuple[int, Any]:
        """Perform an HTTP request against the indexer.

        Returns ``(status, parsed_json_or_bytes)``.  Raises :class:`IndexerError`
        with an actionable message on connection, TLS, auth and HTTP errors.
        Retries ``429``/``5xx`` answers (the cluster may still be starting).
        """
        url = self.url + path
        if body is None:
            data = None
        elif isinstance(body, bytes):
            data = body
            content_type = content_type or "application/json"
        elif isinstance(body, str):
            data = body.encode("utf-8")
            content_type = content_type or "application/json"
        else:
            data = json.dumps(body).encode("utf-8")
            content_type = content_type or "application/json"
        request = urllib.request.Request(
            url, data=data, headers=self._headers(content_type), method=method
        )

        attempt = 0
        while True:
            attempt += 1
            try:
                with urllib.request.urlopen(
                    request, timeout=self.timeout, context=self.ssl_context
                ) as response:
                    payload = response.read()
                    status = int(getattr(response, "status", 200))
                break
            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                payload = exc.read() or b""
                if status in (429, 502, 503, 504) and attempt < self.retries:
                    LOGGER.warning(
                        "indexer answered HTTP %s for %s %s; retrying (%d/%d)",
                        status,
                        method,
                        path,
                        attempt,
                        self.retries,
                    )
                    time.sleep(self.backoff * attempt)
                    continue
                raise self._http_error(method, path, status, payload) from exc
            except ssl.SSLCertVerificationError as exc:
                raise IndexerError(
                    f"TLS certificate verification failed for {self.url}: {exc}. "
                    "Wazuh ships a self-signed certificate: set "
                    "output.indexer.verify_ssl to false (or point "
                    "output.indexer.ca_bundle at the root CA)."
                ) from exc
            except urllib.error.URLError as exc:
                reason = getattr(exc, "reason", exc)
                raise IndexerError(
                    f"cannot connect to the Wazuh Indexer at {self.url}: {reason}. "
                    "Check output.indexer.url, that the indexer is running, and "
                    "firewall/proxy settings."
                ) from exc
            except (OSError, ssl.SSLError) as exc:
                raise IndexerError(
                    f"connection to the Wazuh Indexer at {self.url} failed: {exc}"
                ) from exc

        if not expect_json or not payload:
            return status, payload
        try:
            return status, json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise IndexerError(
                f"the indexer returned a non-JSON response for {method} {path} "
                f"(HTTP {status}): {payload[:400]!r}"
            ) from exc

    # -- read-only helpers -------------------------------------------------
    def info(self) -> Dict[str, Any]:
        """``GET /`` -- cluster name and version (also validates credentials)."""
        _, body = self._request("GET", "/")
        return body if isinstance(body, dict) else {}

    def cluster_health(self) -> Dict[str, Any]:
        _, body = self._request("GET", "/_cluster/health")
        return body if isinstance(body, dict) else {}

    def index_exists(self) -> bool:
        try:
            status, _ = self._request("HEAD", f"/{self.index}", expect_json=False)
            return status == 200
        except IndexerError as exc:
            if "HTTP 404" in str(exc):
                return False
            raise

    def template_exists(self) -> bool:
        try:
            status, _ = self._request(
                "HEAD", f"/_index_template/{template_name(self.index)}", expect_json=False
            )
            return status == 200
        except IndexerError as exc:
            if "HTTP 404" in str(exc):
                return False
            raise

    def count(self) -> Optional[int]:
        """Number of documents in the indicator index (``None`` if it exists not)."""
        try:
            _, body = self._request("GET", f"/{self.index}/_count")
        except IndexerError as exc:
            if "HTTP 404" in str(exc):
                return None
            raise
        if isinstance(body, dict):
            return _as_int(body.get("count"), 0)
        return None

    def search(self, body: Dict[str, Any]) -> Dict[str, Any]:
        _, payload = self._request("POST", f"/{self.index}/_search", body=body)
        return payload if isinstance(payload, dict) else {}

    def search_index(self, index: str, body: Dict[str, Any]) -> Dict[str, Any]:
        """Search an arbitrary index/data stream (used by Wazuh 5 retro-hunt)."""
        _, payload = self._request("POST", f"/{index}/_search", body=body)
        return payload if isinstance(payload, dict) else {}

    def bulk_index_documents(
        self, index: str, docs: Iterable[Dict[str, Any]], batch_size: Optional[int] = None,
        op_type: str = "index",
    ) -> Dict[str, Any]:
        """Bulk-index into an explicit index/data stream (Wazuh 5 findings).

        Data streams require ``op_type="create"``; duplicate deterministic IDs
        are reported as skipped, not as a fatal failure.
        """
        batch_size = int(batch_size or self.batch_size)
        stats: Dict[str, Any] = {"attempted": 0, "indexed": 0, "skipped": 0, "failed": 0, "errors": []}
        batch: List[Dict[str, Any]] = []

        def flush() -> None:
            if not batch:
                return
            lines: List[str] = []
            for document in batch:
                source = dict(document)
                doc_id = source.pop("_id", None)
                if not doc_id:
                    doc_id = _fallback_doc_id(source)
                action = {op_type: {"_index": index, "_id": doc_id}}
                lines.append(json.dumps(action, separators=(",", ":"), default=str))
                lines.append(json.dumps(source, separators=(",", ":"), default=str))
            try:
                _, response = self._request(
                    "POST", "/_bulk", body=("\n".join(lines) + "\n").encode("utf-8"),
                    content_type="application/x-ndjson",
                )
            except IndexerError:
                raise
            stats["attempted"] += len(batch)
            if isinstance(response, dict):
                for item in response.get("items") or []:
                    action = None
                    if isinstance(item, dict):
                        for key in (op_type, "create", "index", "update"):
                            if isinstance(item.get(key), dict):
                                action = item[key]
                                break
                    status = _as_int(action.get("status"), 0) if isinstance(action, dict) else 0
                    if 200 <= status < 300:
                        stats["indexed"] += 1
                    elif status == 409:
                        stats["skipped"] = stats.get("skipped", 0) + 1
                    else:
                        stats["failed"] += 1
                        if len(stats["errors"]) < 5:
                            stats["errors"].append(action or item)
            else:
                stats["failed"] += len(batch)
            batch.clear()

        for document in docs:
            if not isinstance(document, dict):
                raise IndexerError("bulk_index_documents expects document dicts")
            batch.append(document)
            if len(batch) >= batch_size:
                flush()
        flush()
        return stats

    # -- write helpers -----------------------------------------------------
    def ensure_template(self) -> Dict[str, Any]:
        """Create/update the composable index template (idempotent PUT)."""
        template = build_template(
            self.index,
            number_of_shards=int(self.config["number_of_shards"]),
            number_of_replicas=int(self.config["number_of_replicas"]),
            refresh_interval=str(self.config["refresh_interval"]),
        )
        _, body = self._request(
            "PUT", f"/_index_template/{template_name(self.index)}", body=template
        )
        LOGGER.info("index template %s ensured", template_name(self.index))
        return {"template": template_name(self.index), "response": body}

    def ensure_index(self) -> bool:
        """Create the indicator index with the template mapping if missing.

        Returns ``True`` when the index was created by this call.
        """
        if self.index_exists():
            return False
        template = build_template(
            self.index,
            number_of_shards=int(self.config["number_of_shards"]),
            number_of_replicas=int(self.config["number_of_replicas"]),
            refresh_interval=str(self.config["refresh_interval"]),
        )
        body = {
            "settings": _template_settings(template),
            "mappings": _template_mappings(template),
        }
        self._request("PUT", f"/{self.index}", body=body)
        LOGGER.info("created index %s", self.index)
        return True

    def refresh(self) -> None:
        try:
            self._request("POST", f"/{self.index}/_refresh", expect_json=False)
        except IndexerError as exc:
            if "HTTP 404" not in str(exc):
                raise

    def bulk_index(
        self, docs: Iterable[Dict[str, Any]], batch_size: Optional[int] = None
    ) -> Dict[str, Any]:
        """Bulk-index documents (NDJSON ``_bulk``) in bounded batches.

        Each item may be a plain document dict, optionally carrying a top-level
        ``_id`` key (removed before indexing), or a ``{"_id": ..., "_source":
        {...}}`` wrapper.  Per-item failures are counted and sampled in the
        returned statistics; transport/auth failures raise :class:`IndexerError`.
        """
        batch_size = int(batch_size or self.batch_size)
        stats: Dict[str, Any] = {
            "attempted": 0,
            "indexed": 0,
            "created": 0,
            "updated": 0,
            "failed": 0,
            "batches": 0,
            "errors": [],
        }
        batch: List[Dict[str, Any]] = []

        def flush() -> None:
            if not batch:
                return
            payload = self._bulk_payload(batch)
            stats["batches"] += 1
            try:
                _, response = self._request(
                    "POST",
                    "/_bulk",
                    body=payload,
                    content_type="application/x-ndjson",
                )
            except IndexerError:
                raise
            stats["attempted"] += len(batch)
            if isinstance(response, dict):
                items = response.get("items") or []
                for item in items:
                    action = item.get("index") if isinstance(item, dict) else None
                    if not isinstance(action, dict):
                        stats["failed"] += 1
                        continue
                    status = _as_int(action.get("status"), 0)
                    if 200 <= status < 300:
                        stats["indexed"] += 1
                        if status == 201:
                            stats["created"] += 1
                        else:
                            stats["updated"] += 1
                    else:
                        stats["failed"] += 1
                        if len(stats["errors"]) < 5:
                            error = action.get("error") or {}
                            stats["errors"].append(
                                {
                                    "id": action.get("_id"),
                                    "status": status,
                                    "type": error.get("type"),
                                    "reason": error.get("reason"),
                                }
                            )
                if response.get("errors") and stats["failed"]:
                    LOGGER.warning(
                        "bulk batch had %d failed item(s); first errors: %s",
                        stats["failed"],
                        stats["errors"][:2],
                    )
            else:  # pragma: no cover - defensive
                stats["failed"] += len(batch)
            batch.clear()

        for document in docs:
            if not isinstance(document, dict):
                raise IndexerError(
                    f"bulk_index expects document dicts, got {type(document).__name__}"
                )
            batch.append(document)
            if len(batch) >= batch_size:
                flush()
        flush()
        return stats

    def _bulk_payload(self, batch: Sequence[Dict[str, Any]]) -> bytes:
        lines: List[str] = []
        for document in batch:
            if "_source" in document and isinstance(document["_source"], dict):
                document_id = document.get("_id")
                source = document["_source"]
            else:
                source = dict(document)
                document_id = source.pop("_id", None)
            if not document_id:
                document_id = _fallback_doc_id(source)
            action: Dict[str, Any] = {"index": {"_index": self.index, "_id": document_id}}
            lines.append(json.dumps(action, separators=(",", ":"), default=str))
            lines.append(json.dumps(source, separators=(",", ":"), default=str))
        return ("\n".join(lines) + "\n").encode("utf-8")

    def delete_expired(self, retention_days: Optional[int] = None) -> int:
        """Delete documents that should no longer be shown/detected.

        Two conditions (boolean OR):

        * ``stix.valid_until < now`` -- the indicator version has expired
          (STIX ``valid_until`` semantics);
        * ``@timestamp < now - retention_days`` -- the document has not been
          re-indexed during the retention window, i.e. the indicator is no
          longer active in the SQLite store (the sync re-indexes every active
          document, which refreshes ``@timestamp``).

        Returns the number of deleted documents.
        """
        retention = (
            int(self.config["retention_days"]) if retention_days is None else int(retention_days)
        )
        if retention < 0:
            raise IndexerConfigError("retention_days must be >= 0")
        should: List[Dict[str, Any]] = [
            {"range": {"stix.valid_until": {"lt": "now"}}}
        ]
        if retention > 0:
            should.append({"range": {"@timestamp": {"lt": f"now-{retention}d/d"}}})
        body = {
            "query": {"bool": {"should": should, "minimum_should_match": 1}},
            "conflicts": "proceed",
        }
        if not self.index_exists():
            return 0
        _, response = self._request(
            "POST",
            f"/{self.index}/_delete_by_query?conflicts=proceed&refresh=true",
            body=body,
        )
        deleted = _as_int((response or {}).get("deleted"), 0)
        if deleted:
            LOGGER.info(
                "deleted %d stale/expired indicator document(s) (retention=%dd)",
                deleted,
                retention,
            )
        return deleted

    def verify(self) -> Dict[str, Any]:
        """Connectivity/mapping/count checks used by ``--verify-only`` and the lab."""
        info = self.info()
        version = info.get("version") or {}
        health = self.cluster_health()
        reported_version = version.get("number")
        result: Dict[str, Any] = {
            "url": self.url,
            "index": self.index,
            "template": template_name(self.index),
            "cluster_name": info.get("cluster_name"),
            "cluster_status": health.get("status"),
            "distribution": version.get("distribution"),
            "version": reported_version,
            "template_exists": self.template_exists(),
            "index_exists": self.index_exists(),
            "document_count": self.count(),
        }
        if not version.get("distribution") and reported_version:
            # The Wazuh indexer sets ``compatibility.override_main_response_version:
            # true`` so Beats/Logstash 7.x clients work; GET / therefore reports
            # 7.10.2 instead of the real OpenSearch version.
            result["version_note"] = (
                "reported version comes from the Beats compatibility override "
                "(compatibility.override_main_response_version); this is a "
                "Wazuh Indexer 4.14 / OpenSearch 2.x cluster"
            )
        return result


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #
def _indicator_settings(config: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    indicator = (config or {}).get("indicator") or {}
    if not isinstance(indicator, dict):
        return {"min_confidence": 0, "types": None, "ioc_expiration_days": 0}
    min_confidence = indicator.get("min_confidence", 0)
    if isinstance(min_confidence, bool) or not isinstance(min_confidence, int):
        raise IndexerConfigError("indicator.min_confidence must be an integer")
    types = indicator.get("types")
    if types is not None and not isinstance(types, list):
        raise IndexerConfigError("indicator.types must be a list of observable types")
    ioc_expiration_days = indicator.get("ioc_expiration_days", 0)
    if isinstance(ioc_expiration_days, bool) or not isinstance(ioc_expiration_days, int):
        raise IndexerConfigError("indicator.ioc_expiration_days must be an integer")
    return {
        "min_confidence": min_confidence,
        "types": [str(item) for item in types] if types else None,
        "ioc_expiration_days": ioc_expiration_days,
    }


def _noop_stats(reason: str, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    index: Optional[str] = None
    output = (config or {}).get("output")
    if isinstance(output, dict):
        block = output.get("indexer")
        if isinstance(block, dict) and isinstance(block.get("index_prefix"), str):
            index = block["index_prefix"]
    return {
        "enabled": False,
        "skipped": True,
        "reason": reason,
        "index": index,
        "docs_total": 0,
        "docs_indexed": 0,
        "docs_failed": 0,
    }


def reindex_store(
    config: Optional[Dict[str, Any]],
    dry_run: bool = False,
    include_inactive: bool = False,
    skip_retention: bool = False,
) -> Dict[str, Any]:
    """Index every active indicator from the SQLite store into the Wazuh Indexer.

    Idempotent: the document ids are deterministic, so a second run updates the
    same documents (``created`` vs ``updated`` is reported in the stats).

    Returns a JSON-serialisable statistics dict.  No-op
    (``{"enabled": false, "skipped": true}``) when ``output.indexer.enabled`` is
    false or the config has no ``output.indexer`` block -- except for
    ``dry_run``, which always streams the store so operators can preview counts.
    Raises :class:`IndexerError` on transport/auth errors,
    :class:`StoreReadError` when the SQLite store is missing/broken and
    :class:`IndexerConfigError` for invalid configuration.
    """
    cfg = indexer_config(config)
    if not cfg["enabled"] and not dry_run:
        LOGGER.info("output.indexer.enabled is false -- skipping indexer output")
        return _noop_stats("output.indexer.enabled is false", config)

    store_path = _store_path_from_config(config)
    settings = _indicator_settings(config)
    started = time.monotonic()
    stats: Dict[str, Any] = {
        "enabled": bool(cfg["enabled"]),
        "dry_run": bool(dry_run),
        "index": cfg["index_prefix"],
        "template": template_name(cfg["index_prefix"]),
        "store_path": store_path,
        "min_confidence": settings["min_confidence"],
        "ioc_expiration_days": settings["ioc_expiration_days"],
        "include_inactive": bool(include_inactive),
        "docs_total": 0,
        "docs_indexed": 0,
        "docs_failed": 0,
        "created": 0,
        "updated": 0,
        "batches": 0,
        "deleted": 0,
        "errors": [],
    }

    docs = iter_docs_from_store(
        store_path,
        min_confidence=settings["min_confidence"],
        ioc_expiration_days=settings["ioc_expiration_days"],
        types=settings["types"],
        include_inactive=include_inactive,
    )

    if dry_run:
        sample: Optional[Dict[str, Any]] = None
        for document in docs:
            stats["docs_total"] += 1
            if sample is None:
                sample = document
        if sample is not None:
            stats["sample"] = sample
        # Validate the rest of the config (URL etc.) even though no request is sent.
        stats["url"] = cfg["url"]
        stats["batch_size"] = cfg["batch_size"]
        stats["duration_s"] = round(time.monotonic() - started, 3)
        LOGGER.info(
            "dry run: %d document(s) would be indexed into %s",
            stats["docs_total"],
            cfg["index_prefix"],
        )
        return stats

    client = IndexerClient(config)
    stats["template_created"] = client.ensure_template()
    stats["index_created"] = client.ensure_index()

    def counted_docs() -> Iterator[Dict[str, Any]]:
        for document in docs:
            stats["docs_total"] += 1
            yield document

    bulk = client.bulk_index(counted_docs(), batch_size=cfg["batch_size"])
    stats["docs_indexed"] = bulk["indexed"]
    stats["docs_failed"] = bulk["failed"]
    stats["created"] = bulk["created"]
    stats["updated"] = bulk["updated"]
    stats["batches"] = bulk["batches"]
    stats["errors"] = bulk["errors"]
    client.refresh()
    if not skip_retention:
        stats["deleted"] = client.delete_expired(cfg["retention_days"])
    stats["duration_s"] = round(time.monotonic() - started, 3)
    LOGGER.info(
        "indexed %d/%d indicator document(s) into %s (%d failed, %d deleted, %.1fs)",
        stats["docs_indexed"],
        stats["docs_total"],
        cfg["index_prefix"],
        stats["docs_failed"],
        stats["deleted"],
        stats["duration_s"],
    )
    return stats


def index_indicators(
    config: Optional[Dict[str, Any]],
    dry_run: bool = False,
    include_inactive: bool = False,
    skip_retention: bool = False,
) -> Dict[str, Any]:
    """Entry point used by ``sync.py`` after the CDB lists are written.

    Thin alias of :func:`reindex_store` kept as a separate name because the sync
    pipeline and the standalone backfill CLI have different call sites (the
    design contract names this function ``index_indicators``).
    """
    return reindex_store(
        config,
        dry_run=dry_run,
        include_inactive=include_inactive,
        skip_retention=skip_retention,
    )


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def _configure_logging(level: str = "INFO") -> None:
    if LOGGER.handlers:
        return
    handler = logging.StreamHandler(stream=sys.stderr)
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(message)s", "%Y-%m-%dT%H:%M:%S")
    )
    LOGGER.addHandler(handler)
    LOGGER.setLevel(getattr(logging, str(level).upper(), logging.INFO))
    LOGGER.propagate = False


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m wazuh_stix_taxii.indexer",
        description=(
            "Push the active indicators from the local SQLite store into the "
            "Wazuh Indexer so the Threat Intelligence dashboard can visualise "
            "them (Elastic CTI equivalent)."
        ),
    )
    parser.add_argument("--config", required=True, help="path to config.json")
    parser.add_argument(
        "--backfill",
        action="store_true",
        help=(
            "explicitly reindex the whole active store (the standalone CLI "
            "always performs a full backfill; kept for cron/script readability)"
        ),
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="stream/validate the store and print counts without contacting the indexer",
    )
    parser.add_argument(
        "--include-inactive",
        action="store_true",
        help="also index expired/revoked indicators (tagged stix.active=false)",
    )
    parser.add_argument(
        "--skip-retention",
        action="store_true",
        help="do not run the retention delete-by-query after indexing",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="only check connectivity, template and document count (no writes)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print the result statistics as a single-line JSON object (default: pretty JSON)",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    _configure_logging()

    # Load the shared config loader lazily: the indexer also works with a plain
    # dict in tests/scripts without importing the whole package config module.
    try:
        from .config import load_config

        config = load_config(args.config)
    except ImportError:  # pragma: no cover - standalone copy of the file
        try:
            with open(args.config, "r", encoding="utf-8") as handle:
                config = json.load(handle)
        except (OSError, ValueError) as exc:
            LOGGER.error("cannot read config %s: %s", args.config, exc)
            return EXIT_CONFIG
    except Exception as exc:  # ConfigError and any loader regression
        LOGGER.error("invalid config %s: %s", args.config, exc)
        return EXIT_CONFIG

    _configure_logging(str((config.get("logging") or {}).get("level") or "INFO"))

    try:
        if args.verify_only:
            stats = IndexerClient(config).verify()
            stats["enabled"] = bool(indexer_config(config)["enabled"])
        else:
            stats = reindex_store(
                config,
                dry_run=args.dry_run,
                include_inactive=args.include_inactive,
                skip_retention=args.skip_retention,
            )
    except IndexerConfigError as exc:
        LOGGER.error("indexer configuration error: %s", exc)
        print(json.dumps({"error": "config", "message": str(exc)}))
        return EXIT_CONFIG
    except StoreReadError as exc:
        LOGGER.error("indicator store error: %s", exc)
        print(json.dumps({"error": "store", "message": str(exc)}))
        return EXIT_STORE
    except IndexerError as exc:
        LOGGER.error("indexer error: %s", exc)
        print(json.dumps({"error": "indexer", "message": str(exc)}))
        return EXIT_INDEXER

    if args.json:
        print(json.dumps(stats, default=str))
    else:
        print(json.dumps(stats, indent=2, sort_keys=True, default=str))
    return EXIT_PARTIAL if int(stats.get("docs_failed") or 0) > 0 else EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
