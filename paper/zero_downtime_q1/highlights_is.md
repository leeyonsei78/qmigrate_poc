# Highlights

- Live key transition is treated as a data-management task on database rows
- Dual-envelope records move through guarded dual-write, backfill and seal
- PostgreSQL 16 engine and bounded checker share one set of guard functions
- 5 runs: 0 errors, backfill p95 median 1.575x baseline, 574.957 ms RTO
- Crashes and key-store timeouts roll back with RPO 0; 128 states, 0 unreadable
