# E3 harness sandbox selftest — NOT E3 DATA

This folder holds a functional selftest of the E3 harness/parsers/policy gate run on the
Linux sandbox against **local OpenSSL 3.5.10** (`s_server` roles started on loopback
127.0.0.1, no Docker), smoke scale (`--hybrid-n 5 --variant-n 2`).

- `results_e3_selftest.json` — `run_mode: "smoke"`, `data_label: "smoke-not-e3-primary"`,
  `observed_path_mtu: 65536` (loopback `lo`), endpoints at `127.0.0.1` → **cannot be cited as
  E3 Docker measurements**. It exists only to prove that the PKI script, server roles,
  s_client command lines, parsers, policy gate, variant matrix and audit log work against
  real OpenSSL 3.5.10 output before the laptop Docker run.
- `alerts_audit_selftest.jsonl` — 24 refusal entries (D01–D12 × 2), all with `alert: true`.

Selftest outcome: hybrid 15/15 accepted (5 per loopback MTU label), downgrade 24/24 rejected
(policy gate 4 = D07/D08 ×2; server 14; client verification 6), alerts/audit 24/24,
`smoke_pass: true`, `full_scale_requirement_met: false` (expected at smoke scale).
Deterministic summary hash (repeatable across selftest runs):
`1076d28520cbb20988df2335071526c9479aec621497c42094690721cab856b7`.

The real pre-registered E3 run is executed on the laptop Docker Desktop and will live under
`../out/` (`results_e3_smoke.json`, `results_e3_full.json`, `alerts_audit_*.jsonl`,
`repro_manifest_e3_*.json`) sealed by `../SHA256SUMS_e3.txt`.
