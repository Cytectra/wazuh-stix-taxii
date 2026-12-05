# Scale and performance

## Summary

The Wazuh 5 retro-hunt is **event-driven**. It queries a bounded batch of Wazuh
events first, extracts the observables present in those events, and performs
indexed SQLite lookups. It no longer:

- loads every active indicator into a Python dictionary,
- sorts the full observable table, or
- sends every IOC value to the indexer in 200-value batches.

The Wazuh 4 integratord path already performs a single indexed lookup per alert
through the same SQLite store, so it shares the same bounded lookup model.

## 10-million-row benchmark

Environment: macOS, local SSD, Python 3.9, SQLite 3.

Command:

```bash
python tools/benchmark_store.py --rows 10000000 --lookups 20000
```

Results:

```text
build time       113.1 s
database size    4,902.5 MB
lookups          20,000
matches          20,000
elapsed          10.435 s
throughput       1,916.6 lookups/s
p50              0.455 ms
p95              0.848 ms
p99              1.699 ms
max              25.926 ms
```

The benchmark measures the exact indexed lookup used per event. The 10 million
rows are synthetic indicators with corresponding observables and realistic
indexes.

## Capacity guidance

| Indicator volume | Guidance |
|---|---|
| up to 100k | Comfortable on a small VM |
| 100k–1M | Use SSD and monitor WAL/database growth |
| 1M–10M | SSD, adequate free disk (~5 GB per 10M rows in this benchmark), bounded event scan |
| 10M+ | Plan for a larger disk, regular VACUUM/checkpoint, and tune the Wazuh 5 event scan window |

SQLite stores the indicator data in a single file plus WAL. For 10M indicators,
reserve at least **10–15 GB free disk** for the database, WAL, and maintenance
headroom. Database build/import time is a one-time ingestion cost; runtime
lookups remain indexed.

## Wazuh 5 event scan bound

`wazuh5.scan_max_events` bounds how many events one retro-hunt scans (default:
`max_events`, 5000). `wazuh5.scan_page_size` controls the page size. Increase
these only with measured indexer capacity. The scan is bounded per event index
so a busy data stream cannot pull an unbounded 24-hour window into one run.

## What is not covered

- TAXII network ingestion time is outside this benchmark.
- Wazuh indexer search latency for the event scan is outside this benchmark.
- Extremely high-cardinality event fields and very large `_source` documents
  increase network/JSON cost.
- Wazuh 4 CDB files are still written for compatibility with the native rules;
  the integration lookup itself is SQLite-backed and indexed.

Benchmark script: [`tools/benchmark_store.py`](../tools/benchmark_store.py).
