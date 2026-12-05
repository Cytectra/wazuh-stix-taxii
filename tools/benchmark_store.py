#!/usr/bin/env python3
"""Synthetic scale benchmark for the event-driven SQLite lookup path.

This does not contact Wazuh or TAXII. It builds a disposable indicator store
with ``--rows`` indicators, then measures the indexed lookups used by the
Wazuh 5 retro-hunt after the event-driven redesign.

Usage:
    python tools/benchmark_store.py --rows 10000000 --lookups 10000
"""

from __future__ import annotations

import argparse
import hashlib
import os
import random
import sqlite3
import sys
import time
from typing import List

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from wazuh_stix_taxii.store import TIStore  # noqa: E402


def _value(i: int, kind: str) -> str:
    if kind == "ipv4-addr":
        return "10.%d.%d.%d" % ((i >> 16) & 255, (i >> 8) & 255, i & 255)
    if kind == "domain-name":
        return "host%d.evil.example" % i
    if kind == "url":
        return "https://evil%d.example/path" % i
    if kind == "file":
        return hashlib.sha256(str(i).encode()).hexdigest()
    return "user%d@evil.example" % i


def build(db_path: str, rows: int) -> None:
    if os.path.exists(db_path):
        os.remove(db_path)
    # Create schema through the production store constructor.
    store = TIStore(db_path)
    _ = store.conn  # force schema creation
    store.close()
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=OFF")
        conn.execute("PRAGMA temp_store=MEMORY")
        kinds = ["ipv4-addr", "domain-name", "url", "file", "email-addr"]
        batch = 50000
        for start in range(0, rows, batch):
            end = min(rows, start + batch)
            indicators = []
            observables = []
            for i in range(start, end):
                kind = kinds[i % len(kinds)]
                value = _value(i, kind)
                stix_id = "indicator--%012d" % i
                indicators.append((
                    stix_id, "bench-feed", "bench-collection", "[%s:value = '%s']" % (kind, value),
                    "stix", "2.1", "", "", i % 101, "[]", "[]", "[]", "[]", "[]",
                    None, None, 0, "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z",
                    "2.1", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z", None,
                ))
                observables.append((stix_id, kind, value, "bench-feed"))
            conn.executemany(
                "INSERT OR REPLACE INTO indicators (stix_id, feed, collection_id, pattern, "
                "pattern_type, pattern_version, name, description, confidence, labels, "
                "indicator_types, object_marking_refs, external_references, kill_chain_phases, "
                "valid_from, valid_until, revoked, created, modified, spec_version, "
                "first_seen_at, updated_at, raw) VALUES (" + ",".join("?" * 23) + ")",
                indicators,
            )
            conn.executemany(
                "INSERT OR REPLACE INTO observables (stix_id, obs_type, obs_value, feed) "
                "VALUES (?,?,?,?)",
                observables,
            )
            conn.commit()
            if end % 1000000 == 0 or end == rows:
                print("inserted %d/%d" % (end, rows), flush=True)
    finally:
        conn.close()


def bench_lookup(db_path: str, rows: int, lookups: int) -> dict:
    store = TIStore(db_path, readonly=True)
    random.seed(42)
    kinds = ["ipv4-addr", "domain-name", "url", "file", "email-addr"]
    latencies: List[float] = []
    matches = 0
    started = time.perf_counter()
    try:
        for _ in range(lookups):
            i = random.randrange(rows)
            kind = kinds[i % len(kinds)]
            values = [(kind, _value(i, kind))]
            at = time.perf_counter()
            result = store.lookup(values, min_confidence=0)
            latencies.append((time.perf_counter() - at) * 1000.0)
            matches += len(result)
    finally:
        store.close()
    elapsed = time.perf_counter() - started
    latencies.sort()
    return {
        "rows": rows,
        "lookups": lookups,
        "matches": matches,
        "elapsed_s": round(elapsed, 3),
        "lookups_per_s": round(lookups / elapsed, 1),
        "p50_ms": round(latencies[len(latencies) // 2], 3),
        "p95_ms": round(latencies[int(len(latencies) * 0.95)], 3),
        "p99_ms": round(latencies[int(len(latencies) * 0.99)], 3),
        "max_ms": round(latencies[-1], 3),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rows", type=int, default=1_000_000)
    parser.add_argument("--lookups", type=int, default=10_000)
    parser.add_argument("--db", default="/tmp/wazuh-stix-taxii-bench.db")
    parser.add_argument("--keep", action="store_true", help="keep the generated database")
    args = parser.parse_args()
    print("building %d indicators at %s" % (args.rows, args.db), flush=True)
    t0 = time.perf_counter()
    build(args.db, args.rows)
    print("build_s=%.3f size_mb=%.1f" % (
        time.perf_counter() - t0, os.path.getsize(args.db) / (1024 * 1024)), flush=True)
    result = bench_lookup(args.db, args.rows, args.lookups)
    print(result, flush=True)
    if not args.keep:
        for suffix in ("", "-wal", "-shm"):
            try:
                os.remove(args.db + suffix)
            except FileNotFoundError:
                pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
