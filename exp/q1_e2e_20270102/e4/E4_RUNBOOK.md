# Q1-E4 Runbook

This run executes the frozen protocol in `docs/PREREG_Q1_E2E_ZERO_DOWNTIME.md` §4.4.

The Docker testbed contains PostgreSQL 16, a dual-read application, and the
OpenSSL 3.5 hybrid endpoint reused from the sealed E3 testbed. The first client
container action is `e4_netem_probe.py`. If the kernel rejects `sch_netem`, the
primary F1 and F2 runs use the declared userspace TCP fault proxy and the exact
fallback is recorded in `out/netem_probe.json`, `results_e4_full.json`, and the
deviation log.

Run:

```text
python e4/run_e4_docker.py
```

The full run emits 7 scenarios x 20 attempts, a separate 10/10 no-plan control,
an exploratory F8 record, PostgreSQL-backed state hashes, RTO p50/p95, and
`SHA256SUMS_e4.txt`.

The measured TLS component is the available lightweight E3 OpenSSL 3.5 hybrid
endpoint. Nginx/HAProxy fronting and TLS termination directly in the dual-read
application are explicitly not measured and are listed in the result deviation
log; this does not alter the frozen E4 sample sizes or thresholds.
