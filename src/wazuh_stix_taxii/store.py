"""SQLite persistence for STIX indicators and TAXII sync cursors.

The store is a single SQLite file (default ``state/ti.db``) designed for
millions of indicators:

* ``indicators``      one row per STIX 2.1 indicator (newest version wins),
* ``observables``     ``(type, value)`` pairs extracted from indicator patterns,
* ``ip_ranges``       packed IPv4/IPv6 start/end ranges for indexed CIDR matching,
* ``collections_meta`` per-collection sync state / ``added_after`` cursor,
* ``state``           generic key/value state (last run, last success, ...).

Concurrency model: the sync service owns writes (WAL mode, one transaction per
TAXII page); the integratord enrichment script only reads through
:func:`lookup_observables`, which opens a short-lived connection.  All queries
used by the hot paths are index-backed; nothing loads a full table into memory.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import sqlite3
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from . import stix as stix_module

LOGGER = logging.getLogger("wazuh_stix_taxii.store")

_SCHEMA = """
PRAGMA journal_mode=WAL;

CREATE TABLE IF NOT EXISTS indicators (
    stix_id        TEXT PRIMARY KEY,
    feed           TEXT NOT NULL DEFAULT '',
    collection_id  TEXT NOT NULL DEFAULT '',
    pattern        TEXT NOT NULL DEFAULT '',
    pattern_type   TEXT NOT NULL DEFAULT 'stix',
    pattern_version TEXT NOT NULL DEFAULT '2.1',
    name           TEXT NOT NULL DEFAULT '',
    description    TEXT NOT NULL DEFAULT '',
    confidence     INTEGER NOT NULL DEFAULT 0,
    labels         TEXT NOT NULL DEFAULT '[]',
    indicator_types TEXT NOT NULL DEFAULT '[]',
    object_marking_refs TEXT NOT NULL DEFAULT '[]',
    external_references TEXT NOT NULL DEFAULT '[]',
    kill_chain_phases TEXT NOT NULL DEFAULT '[]',
    valid_from     TEXT,
    valid_until    TEXT,
    revoked        INTEGER NOT NULL DEFAULT 0,
    created        TEXT,
    modified       TEXT,
    spec_version   TEXT NOT NULL DEFAULT '2.1',
    first_seen_at  TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    raw            TEXT
);

CREATE TABLE IF NOT EXISTS observables (
    stix_id    TEXT NOT NULL,
    obs_type   TEXT NOT NULL,
    obs_value  TEXT NOT NULL,
    feed       TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (stix_id, obs_type, obs_value)
);

CREATE INDEX IF NOT EXISTS idx_observables_type_value
    ON observables (obs_type, obs_value);

CREATE TABLE IF NOT EXISTS ip_ranges (
    stix_id    TEXT NOT NULL,
    obs_type   TEXT NOT NULL,
    start_addr BLOB NOT NULL,
    end_addr   BLOB NOT NULL,
    feed       TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (stix_id, obs_type, start_addr, end_addr)
);

CREATE INDEX IF NOT EXISTS idx_ip_ranges_type_start
    ON ip_ranges (obs_type, start_addr);

CREATE INDEX IF NOT EXISTS idx_indicators_active
    ON indicators (revoked, valid_until, confidence);

CREATE TABLE IF NOT EXISTS collections_meta (
    collection_id   TEXT PRIMARY KEY,
    feed            TEXT NOT NULL DEFAULT '',
    title           TEXT NOT NULL DEFAULT '',
    added_after     TEXT,
    last_sync       TEXT,
    last_status     TEXT NOT NULL DEFAULT 'unknown',
    last_error      TEXT,
    object_count    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS state (
    key   TEXT PRIMARY KEY,
    value TEXT
);
"""

_MIGRATIONS = {
    "indicators": {
        "pattern_type": "TEXT NOT NULL DEFAULT 'stix'",
        "pattern_version": "TEXT NOT NULL DEFAULT '2.1'",
        "object_marking_refs": "TEXT NOT NULL DEFAULT '[]'",
        "external_references": "TEXT NOT NULL DEFAULT '[]'",
        "kill_chain_phases": "TEXT NOT NULL DEFAULT '[]'",
    }
}


def utcnow() -> str:
    """Current UTC time as ``YYYY-MM-DDTHH:MM:SSZ`` (second precision)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_time(value: str) -> Optional[datetime]:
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


class StoreError(RuntimeError):
    """Raised when the indicator store cannot be opened, read or written."""


@dataclass
class SyncStats:
    """Per-page/collection ingestion statistics.

    Invariant: ``parsed + non_indicator + unsupported + stale == total``.
    ``skipped`` is the aggregate of ``non_indicator + stale`` (kept for
    backwards-compatible reporting).  ``updated`` is a subset of ``parsed``:
    rows that replaced an existing indicator version.
    """

    total: int = 0
    parsed: int = 0
    updated: int = 0
    skipped: int = 0
    unsupported: int = 0
    non_indicator: int = 0
    stale: int = 0
    observables: int = 0
    reasons: Dict[str, int] = field(default_factory=dict)

    def add_reason(self, reason: str) -> None:
        key = (reason or "unknown")[:120]
        self.reasons[key] = self.reasons.get(key, 0) + 1

    def as_dict(self) -> Dict[str, int]:
        return {
            "total": self.total,
            "parsed": self.parsed,
            "updated": self.updated,
            "skipped": self.skipped,
            "unsupported": self.unsupported,
            "non_indicator": self.non_indicator,
            "stale": self.stale,
            "observables": self.observables,
        }


def _pack_ip(value: str) -> Optional[Tuple[bytes, bytes]]:
    """Return ``(start, end)`` packed addresses for a CIDR/address, or None."""
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None
    if network.version == 4 and network.prefixlen == 32:
        return None
    if network.version == 6 and network.prefixlen == 128:
        return None
    start = int(network.network_address).to_bytes(network.max_prefixlen // 8, "big")
    end = int(network.broadcast_address).to_bytes(network.max_prefixlen // 8, "big")
    return start, end


class TIStore:
    """SQLite-backed indicator store."""

    def __init__(
        self,
        db_path: str,
        strict_validation: bool = True,
        keep_raw: bool = False,
        readonly: bool = False,
        immutable: bool = False,
    ):
        if not db_path:
            raise StoreError("store path is empty")
        self.db_path = os.path.abspath(os.path.expanduser(db_path))
        self.strict_validation = bool(strict_validation)
        self.keep_raw = bool(keep_raw)
        #: Read-only mode is used by alert enrichment and by any consumer that
        #: must never write to (or migrate) the store; it opens the SQLite file
        #: with ``mode=ro`` and skips schema initialisation.
        self.readonly = bool(readonly)
        #: ``immutable`` is a last-resort read-only fallback for stores whose
        #: WAL shared-memory file cannot be created (e.g. wrong file ownership):
        #: it skips WAL recovery and may therefore miss recent writes until the
        #: next checkpoint.  Prefer fixing ownership (both sync and integratord
        #: run as the wazuh user) over relying on this.
        self.immutable = bool(immutable)
        self._conn: Optional[sqlite3.Connection] = None

    # ------------------------------------------------------------ connection
    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            directory = os.path.dirname(self.db_path)
            if directory:
                os.makedirs(directory, exist_ok=True)
            try:
                if self.readonly:
                    if not os.path.isfile(self.db_path):
                        raise StoreError(f"indicator store not found: {self.db_path}")
                    uri = "file:{}?mode=ro{}".format(
                        urllib.parse.quote(self.db_path, safe="/:"),
                        "&immutable=1" if self.immutable else "",
                    )
                    connection = sqlite3.connect(uri, uri=True, timeout=30.0)
                else:
                    connection = sqlite3.connect(self.db_path, timeout=30.0)
            except StoreError:
                raise
            except sqlite3.Error as exc:
                raise StoreError(f"cannot open indicator store {self.db_path}: {exc}")
            connection.row_factory = sqlite3.Row
            try:
                connection.execute("PRAGMA busy_timeout=30000")
                if self.readonly:
                    connection.execute("PRAGMA query_only=ON")
                    self._conn = connection
                else:
                    connection.execute("PRAGMA foreign_keys=ON")
                    connection.execute("PRAGMA synchronous=NORMAL")
                    self._conn = connection
                    self.init_schema()
            except sqlite3.Error as exc:
                connection.close()
                raise StoreError(f"cannot initialise indicator store: {exc}")
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def __enter__(self) -> "TIStore":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def init_schema(self) -> None:
        try:
            self.conn.executescript(_SCHEMA)
            self._apply_migrations()
            self.conn.commit()
        except sqlite3.Error as exc:
            raise StoreError(f"cannot create indicator store schema: {exc}")

    def _apply_migrations(self) -> None:
        """Additive migrations for stores created by older PoC versions."""
        for table, columns in _MIGRATIONS.items():
            existing = {
                row["name"]
                for row in self.conn.execute(f"PRAGMA table_info({table})").fetchall()
            }
            for column, definition in columns.items():
                if column not in existing:
                    self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    # ---------------------------------------------------------------- helpers
    @staticmethod
    def _feed_label(collection_id: str, feed_name: Optional[str]) -> str:
        label = (feed_name or collection_id or "").strip()
        if not label:
            label = "unknown"
        label = re.sub(r"[\s:]+", "_", label)
        return label[:64] or "unknown"

    def _expiry_cutoff(self, ioc_expiration_days: int) -> Optional[str]:
        if ioc_expiration_days <= 0:
            return None
        cutoff = datetime.now(timezone.utc) - timedelta(days=ioc_expiration_days)
        return cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")

    # ------------------------------------------------------------- ingestion
    def upsert_feed_objects(
        self,
        collection_id: str,
        feed_name: Optional[str],
        objects: Iterable[Dict[str, Any]],
    ) -> SyncStats:
        """Parse and upsert STIX objects from one TAXII page/collection."""
        stats = SyncStats()
        feed = self._feed_label(collection_id, feed_name)
        now = utcnow()
        indicator_rows: List[Tuple[Any, ...]] = []
        observable_rows: List[Tuple[str, str, str, str]] = []
        for stix_object in objects:
            stats.total += 1
            if not isinstance(stix_object, dict) or stix_object.get("type") != "indicator":
                stats.non_indicator += 1
                stats.skipped += 1
                continue
            parsed, reason = stix_module.parse_indicator_ex(
                stix_object, strict=self.strict_validation
            )
            if parsed is None:
                stats.unsupported += 1
                stats.add_reason(reason)
                continue
            existing = self.conn.execute(
                "SELECT modified, first_seen_at FROM indicators WHERE stix_id = ?",
                (parsed.stix_id,),
            ).fetchone()
            if existing is not None:
                new_modified = parsed.modified
                old_modified = existing["modified"]
                if new_modified and old_modified and new_modified < old_modified:
                    stats.stale += 1
                    stats.skipped += 1
                    continue
                stats.updated += 1
                first_seen = existing["first_seen_at"] or now
            else:
                first_seen = parsed.created or now
            stats.parsed += 1
            indicator_rows.append(
                (
                    parsed.stix_id,
                    feed,
                    collection_id,
                    parsed.pattern,
                    parsed.pattern_type,
                    parsed.pattern_version,
                    parsed.name,
                    parsed.description,
                    parsed.confidence,
                    json.dumps(parsed.labels),
                    json.dumps(parsed.indicator_types),
                    json.dumps(parsed.object_marking_refs),
                    json.dumps(parsed.external_references),
                    json.dumps(parsed.kill_chain_phases),
                    parsed.valid_from,
                    parsed.valid_until,
                    1 if parsed.revoked else 0,
                    parsed.created,
                    parsed.modified,
                    parsed.spec_version,
                    first_seen,
                    now,
                    json.dumps(stix_object, separators=(",", ":"), sort_keys=True)
                    if self.keep_raw
                    else None,
                )
            )
            for obs_type, obs_value in parsed.observables:
                observable_rows.append((parsed.stix_id, obs_type, obs_value, feed))
                stats.observables += 1

        if not indicator_rows:
            return stats
        try:
            with self.conn:  # one transaction per page
                self.conn.executemany(
                    """
                    INSERT INTO indicators (
                        stix_id, feed, collection_id, pattern, pattern_type,
                        pattern_version, name, description, confidence, labels,
                        indicator_types, object_marking_refs, external_references,
                        kill_chain_phases, valid_from, valid_until, revoked,
                        created, modified, spec_version, first_seen_at, updated_at,
                        raw
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(stix_id) DO UPDATE SET
                        feed=excluded.feed,
                        collection_id=excluded.collection_id,
                        pattern=excluded.pattern,
                        pattern_type=excluded.pattern_type,
                        pattern_version=excluded.pattern_version,
                        name=excluded.name,
                        description=excluded.description,
                        confidence=excluded.confidence,
                        labels=excluded.labels,
                        indicator_types=excluded.indicator_types,
                        object_marking_refs=excluded.object_marking_refs,
                        external_references=excluded.external_references,
                        kill_chain_phases=excluded.kill_chain_phases,
                        valid_from=excluded.valid_from,
                        valid_until=excluded.valid_until,
                        revoked=excluded.revoked,
                        created=excluded.created,
                        modified=excluded.modified,
                        spec_version=excluded.spec_version,
                        first_seen_at=indicators.first_seen_at,
                        updated_at=excluded.updated_at,
                        raw=excluded.raw
                    """,
                    indicator_rows,
                )
                stix_ids = [row[0] for row in indicator_rows]
                for start in range(0, len(stix_ids), 500):
                    self._delete_children(stix_ids[start : start + 500])
                self.conn.executemany(
                    "INSERT OR IGNORE INTO observables (stix_id, obs_type, obs_value, feed)"
                    " VALUES (?, ?, ?, ?)",
                    observable_rows,
                )
                range_rows = []
                for stix_id, obs_type, obs_value, feed_value in observable_rows:
                    if obs_type not in ("ipv4-addr", "ipv6-addr"):
                        continue
                    packed = _pack_ip(obs_value)
                    if packed is None:
                        continue
                    range_rows.append((stix_id, obs_type, packed[0], packed[1], feed_value))
                if range_rows:
                    self.conn.executemany(
                        "INSERT OR IGNORE INTO ip_ranges "
                        "(stix_id, obs_type, start_addr, end_addr, feed) "
                        "VALUES (?, ?, ?, ?, ?)",
                        range_rows,
                    )
        except sqlite3.Error as exc:
            raise StoreError(f"failed to upsert indicators: {exc}")
        return stats

    def _delete_children(self, stix_ids: Sequence[str]) -> None:
        placeholders = ",".join("?" for _ in stix_ids)
        self.conn.execute(
            f"DELETE FROM observables WHERE stix_id IN ({placeholders})", list(stix_ids)
        )
        self.conn.execute(
            f"DELETE FROM ip_ranges WHERE stix_id IN ({placeholders})", list(stix_ids)
        )

    # ---------------------------------------------------------------- cursors
    def set_cursor(
        self,
        collection_id: str,
        added_after: str,
        feed: Optional[str] = None,
        title: Optional[str] = None,
        status: str = "ok",
        error: Optional[str] = None,
        object_count: Optional[int] = None,
    ) -> None:
        try:
            with self.conn:
                self.conn.execute(
                    """
                    INSERT INTO collections_meta (
                        collection_id, feed, title, added_after, last_sync,
                        last_status, last_error, object_count
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(collection_id) DO UPDATE SET
                        feed=excluded.feed,
                        title=CASE WHEN excluded.title != '' THEN excluded.title
                                   ELSE collections_meta.title END,
                        added_after=excluded.added_after,
                        last_sync=excluded.last_sync,
                        last_status=excluded.last_status,
                        last_error=excluded.last_error,
                        object_count=CASE WHEN excluded.object_count > 0
                                          THEN excluded.object_count
                                          ELSE collections_meta.object_count END
                    """,
                    (
                        collection_id,
                        self._feed_label(collection_id, feed),
                        title or "",
                        added_after,
                        utcnow(),
                        status,
                        error or "",
                        object_count if object_count is not None else 0,
                    ),
                )
        except sqlite3.Error as exc:
            raise StoreError(f"failed to persist cursor for {collection_id}: {exc}")

    def get_cursor(self, collection_id: str) -> Optional[str]:
        row = self.conn.execute(
            "SELECT added_after FROM collections_meta WHERE collection_id = ?",
            (collection_id,),
        ).fetchone()
        if row is None:
            return None
        return row["added_after"]

    def get_collection_state(self, collection_id: str) -> Optional[Dict[str, Any]]:
        row = self.conn.execute(
            "SELECT * FROM collections_meta WHERE collection_id = ?",
            (collection_id,),
        ).fetchone()
        return dict(row) if row is not None else None

    def set_state(self, key: str, value: str) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO state (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, str(value)),
            )

    def get_state(self, key: str, default: Optional[str] = None) -> Optional[str]:
        row = self.conn.execute(
            "SELECT value FROM state WHERE key = ?", (key,)
        ).fetchone()
        return row["value"] if row is not None else default

    # ------------------------------------------------------------- retention
    def prune_expired(
        self, ioc_expiration_days: int = 0, now: Optional[str] = None
    ) -> int:
        """Delete indicators that are expired/revoked (and their children)."""
        current = now or utcnow()
        cutoff = self._expiry_cutoff(ioc_expiration_days)
        conditions = [
            "(valid_until IS NOT NULL AND valid_until <= ?)",
            "(revoked = 1 AND (modified IS NULL OR modified <= ?))",
        ]
        parameters: List[Any] = [current, current]
        if cutoff:
            conditions.append(
                "(valid_until IS NULL AND first_seen_at IS NOT NULL AND first_seen_at < ?)"
            )
            parameters.append(cutoff)
        where = " OR ".join(conditions)
        try:
            with self.conn:
                stix_ids = [
                    row["stix_id"]
                    for row in self.conn.execute(
                        f"SELECT stix_id FROM indicators WHERE {where}", parameters
                    ).fetchall()
                ]
                for start in range(0, len(stix_ids), 500):
                    chunk = stix_ids[start : start + 500]
                    self._delete_children(chunk)
                    placeholders = ",".join("?" for _ in chunk)
                    self.conn.execute(
                        f"DELETE FROM indicators WHERE stix_id IN ({placeholders})", chunk
                    )
        except sqlite3.Error as exc:
            raise StoreError(f"failed to prune expired indicators: {exc}")
        if stix_ids:
            LOGGER.info("Pruned %d expired/revoked indicators", len(stix_ids))
        return len(stix_ids)

    # ------------------------------------------------------------ active view
    def _active_condition(
        self, min_confidence: int, ioc_expiration_days: int = 0
    ) -> Tuple[str, List[Any]]:
        clauses = ["i.revoked = 0", "i.confidence >= ?"]
        parameters: List[Any] = [int(min_confidence)]
        now = utcnow()
        clauses.append("(i.valid_until IS NULL OR i.valid_until > ?)")
        parameters.append(now)
        cutoff = self._expiry_cutoff(ioc_expiration_days)
        if cutoff:
            clauses.append("(i.valid_until IS NOT NULL OR i.first_seen_at >= ?)")
            parameters.append(cutoff)
        return " AND ".join(clauses), parameters

    def count_active(
        self, min_confidence: int = 0, ioc_expiration_days: int = 0
    ) -> Dict[str, int]:
        condition, parameters = self._active_condition(
            min_confidence, ioc_expiration_days
        )
        rows = self.conn.execute(
            "SELECT o.obs_type, COUNT(DISTINCT o.obs_value) AS c FROM observables o "
            "JOIN indicators i ON i.stix_id = o.stix_id "
            f"WHERE {condition} GROUP BY o.obs_type",
            parameters,
        ).fetchall()
        counts = {row["obs_type"]: int(row["c"]) for row in rows}
        counts["total"] = sum(counts.values())
        return counts

    def iter_active_observables(
        self,
        min_confidence: int = 0,
        types: Optional[Sequence[str]] = None,
        ioc_expiration_days: int = 0,
        batch_size: int = 5000,
    ) -> Iterator[Tuple[str, str, str]]:
        """Stream active observables as ``(obs_type, obs_value, feed)``.

        Memory usage is bounded by ``batch_size``: rows are ordered by
        ``(obs_type, obs_value, confidence DESC, feed)`` and the first row for
        each unique ``(type, value)`` wins, so the highest-confidence feed is
        reported without an in-memory per-key dict.
        """
        condition, parameters = self._active_condition(
            min_confidence, ioc_expiration_days
        )
        sql = (
            "SELECT o.obs_type, o.obs_value, o.feed, i.confidence FROM observables o "
            "JOIN indicators i ON i.stix_id = o.stix_id "
            f"WHERE {condition}"
        )
        if types:
            placeholders = ",".join("?" for _ in types)
            sql += f" AND o.obs_type IN ({placeholders})"
            parameters.extend(types)
        sql += " ORDER BY o.obs_type, o.obs_value, i.confidence DESC, o.feed"
        cursor = self.conn.execute(sql, parameters)
        last_key: Optional[Tuple[str, str]] = None
        while True:
            rows = cursor.fetchmany(batch_size)
            if not rows:
                break
            for row in rows:
                key = (row["obs_type"], row["obs_value"])
                if key == last_key:
                    continue
                last_key = key
                yield (row["obs_type"], row["obs_value"], row["feed"])

    def active_observables(
        self,
        min_confidence: int = 0,
        types: Optional[Sequence[str]] = None,
        ioc_expiration_days: int = 0,
    ) -> List[Tuple[str, str, str]]:
        """List wrapper around :meth:`iter_active_observables` (tests/small data)."""
        return list(
            self.iter_active_observables(
                min_confidence=min_confidence,
                types=types,
                ioc_expiration_days=ioc_expiration_days,
            )
        )

    def lookup(
        self, observables: Iterable[Tuple[str, str]], min_confidence: int = 0,
        ioc_expiration_days: int = 0,
    ) -> List[Dict[str, Any]]:
        """Look up alert observables against active indicators (index-backed).

        Returns match dicts with ``obs_type``, ``value``, ``stix_id``, ``feed``,
        ``confidence``, ``valid_until`` and ``name``.  CIDR indicators match
        contained IPs through the ``ip_ranges`` table.
        """
        normalized: List[Tuple[str, str]] = []
        for obs_type, value in observables:
            try:
                normalized.append((obs_type, stix_module.normalize_value(obs_type, value)))
            except (ValueError, stix_module.PatternError):
                continue
        if not normalized:
            return []
        condition, parameters = self._active_condition(min_confidence, ioc_expiration_days)
        matches: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        by_type: Dict[str, List[str]] = {}
        for obs_type, value in normalized:
            by_type.setdefault(obs_type, []).append(value)

        try:
            for obs_type, values in by_type.items():
                unique_values = sorted(set(values))
                for start in range(0, len(unique_values), 500):
                    chunk = unique_values[start : start + 500]
                    placeholders = ",".join("?" for _ in chunk)
                    rows = self.conn.execute(
                        "SELECT o.obs_type, o.obs_value, o.feed, i.stix_id, "
                        "i.confidence, i.valid_until, i.name "
                        "FROM observables o JOIN indicators i ON i.stix_id = o.stix_id "
                        f"WHERE {condition} AND o.obs_type = ? "
                        f"AND o.obs_value IN ({placeholders})",
                        parameters + [obs_type] + chunk,
                    ).fetchall()
                    for row in rows:
                        _add_match(matches, row)
                if obs_type in ("ipv4-addr", "ipv6-addr"):
                    for value in set(unique_values):
                        if "/" in value:
                            continue
                        try:
                            packed = ipaddress.ip_address(value).packed
                        except ValueError:
                            continue
                        rows = self.conn.execute(
                            "SELECT r.stix_id, r.obs_type, r.feed, i.confidence, "
                            "i.valid_until, i.name "
                            "FROM ip_ranges r JOIN indicators i ON i.stix_id = r.stix_id "
                            f"WHERE r.obs_type = ? AND r.start_addr <= ? "
                            f"AND r.end_addr >= ? AND {condition}",
                            [obs_type, packed, packed] + parameters,
                        ).fetchall()
                        for row in rows:
                            _add_range_match(matches, row, value)
        except sqlite3.Error as exc:
            raise StoreError(f"failed to look up observables: {exc}")

        return sorted(
            matches.values(),
            key=lambda item: (-int(item["confidence"]), item["obs_type"], item["value"]),
        )

    # ----------------------------------------------------------------- status
    def status(self) -> Dict[str, Any]:
        now = utcnow()
        try:
            indicators = self.conn.execute(
                "SELECT COUNT(*) AS total, "
                "SUM(CASE WHEN revoked = 1 THEN 1 ELSE 0 END) AS revoked, "
                "SUM(CASE WHEN valid_until IS NOT NULL AND valid_until <= ? THEN 1 ELSE 0 END) AS expired "
                "FROM indicators",
                (now,),
            ).fetchone()
            observable_counts = {
                row["obs_type"]: row["count"]
                for row in self.conn.execute(
                    "SELECT obs_type, COUNT(DISTINCT obs_value) AS count "
                    "FROM observables GROUP BY obs_type"
                ).fetchall()
            }
            range_count = self.conn.execute(
                "SELECT COUNT(*) AS count FROM ip_ranges"
            ).fetchone()["count"]
            collections = [
                dict(row)
                for row in self.conn.execute(
                    "SELECT collection_id, feed, title, added_after, last_sync, "
                    "last_status, last_error, object_count FROM collections_meta "
                    "ORDER BY collection_id"
                ).fetchall()
            ]
            state = {
                row["key"]: row["value"]
                for row in self.conn.execute("SELECT key, value FROM state").fetchall()
            }
        except sqlite3.Error as exc:
            raise StoreError(f"failed to read store status: {exc}")
        return {
            "store_path": self.db_path,
            "indicators": {
                "total": int(indicators["total"] or 0),
                "revoked": int(indicators["revoked"] or 0),
                "expired": int(indicators["expired"] or 0),
            },
            "observables": observable_counts,
            "ip_ranges": int(range_count or 0),
            "collections": collections,
            "state": state,
        }


def _add_match(
    matches: Dict[Tuple[str, str, str], Dict[str, Any]], row: sqlite3.Row
) -> None:
    key = (row["stix_id"], row["obs_type"], row["obs_value"])
    current = matches.get(key)
    if current is None or int(row["confidence"]) > int(current["confidence"]):
        matches[key] = {
            "obs_type": row["obs_type"],
            "value": row["obs_value"],
            "stix_id": row["stix_id"],
            "feed": row["feed"],
            "confidence": int(row["confidence"] or 0),
            "valid_until": row["valid_until"],
            "name": row["name"] or "",
        }


def _add_range_match(
    matches: Dict[Tuple[str, str, str], Dict[str, Any]],
    row: sqlite3.Row,
    alert_value: str,
) -> None:
    key = (row["stix_id"], row["obs_type"], f"range:{row['stix_id']}")
    current = matches.get(key)
    if current is None or int(row["confidence"]) > int(current["confidence"]):
        matches[key] = {
            "obs_type": row["obs_type"],
            "value": alert_value,
            "stix_id": row["stix_id"],
            "feed": row["feed"],
            "confidence": int(row["confidence"] or 0),
            "valid_until": row["valid_until"],
            "name": row["name"] or "",
            "range": True,
        }


def lookup_observables(
    db_path: str, observables: Iterable[Tuple[str, str]], min_confidence: int = 0
) -> List[Dict[str, Any]]:
    """Read-only lookup used by the integratord enrichment script.

    Returns an empty list (and logs no error) when the store does not exist yet,
    so a manager with a broken/missing sync does not spam integration errors.
    """
    if not db_path or not os.path.isfile(db_path):
        return []
    store = TIStore(db_path, readonly=True)
    try:
        return store.lookup(observables, min_confidence=min_confidence)
    except StoreError as exc:
        LOGGER.warning(
            "read-only indicator store lookup failed (%s); retrying with immutable=1. "
            "Fix ownership so the wazuh user can create the SQLite -shm file "
            "(sync and integratord should run as the same user).",
            exc,
        )
    finally:
        store.close()
    fallback = TIStore(db_path, readonly=True, immutable=True)
    try:
        return fallback.lookup(observables, min_confidence=min_confidence)
    except StoreError as exc:
        LOGGER.error("indicator store lookup failed: %s", exc)
        return []
    finally:
        fallback.close()
