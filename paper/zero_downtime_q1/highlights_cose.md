# Highlights

- Zero-downtime key transition keeps live database traffic error-free
- Crash-injected rollback restores a consistent epoch with RPO = 0
- Bounded state-space check over production guards finds no unreadable state
- HSM cost sits in one-time session unlock, not per-record operations
- Five repeated PostgreSQL 16 runs report medians and IQRs for every metric
