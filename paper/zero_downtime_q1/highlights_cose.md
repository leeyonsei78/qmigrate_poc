# Highlights

- Re-encrypting a live database is modelled as a guarded, auditable change process
- Rollback stays possible until a sealed epoch; key destruction requires the seal
- Five PostgreSQL 16 runs: no failed operation, backfill p95 at 1.575x baseline
- Injected crashes were undone by automatic rollback with no lost committed write
- Guards shared by engine and checker admit no unreadable state in a bounded check
