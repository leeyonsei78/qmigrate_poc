# Q1 Zero-Downtime E2E — E2 (B2 scorecard adapter) + E3 (Docker TLS 1.3 hybrid-AND testbed)

Protocol: `docs/PREREG_Q1_E2E_ZERO_DOWNTIME.md` (frozen 2027-01-02, base commit `50cb4593faf80fa66817d0dd0d64e43b39f448fb`).
Branch: `exp/q1-e2e-zero-downtime`.

```
exp/q1_e2e_20270102/
  README.md                         this file
  run_q1_e2_e3_laptop.py            laptop one-shot: E2 verify + pytest + E3 Docker smoke/full + seal (+commit/push)
  e2/
    b2 scorecard adapter module     poc/src/q1_scorecard.py (tests: poc/tests/test_q1_e2_scorecard.py)
    e2_profiles_30.json             30 asset profiles (testbed + public data + boundaries + missing fields)
    e2_manual_rescore.json          two manual B2 re-scorings (r1, r2) + consensus (indicator scores, total, group, flags)
    contract/cbom_asset.schema.json vendored planner schema (open_pqc_transition_planner @ 3378576)
    contract/PROVENANCE.json        provenance + hashes
    run_e2_adapter.py               runs adapter, compares to manual consensus, validates planner contract, seals
    out/priority_scorecard.json     B2 scorecard + planner-contract records (30 assets)
    out/planner_cbom_records.jsonl  30 planner cbom_asset records (43 fields each)
    out/results_e2.json             E2 results (gates, match table, boundary checks, contract cases, deterministic hash)
    SHA256SUMS_e2.txt
  e3/
    E3_RUNBOOK.md                   pre-registered variant matrix, policy definition, MTU method, Windows notes
    Dockerfile, docker-compose.yml, e3_pki_setup.sh, e3_server.sh, e3_harness.py,
    e3_downgrade_variants.json, run_e3_docker.py
    selftest/                       sandbox functional selftest (NOT E3 data)
    out/                            created by the laptop Docker run (results, audit log, manifest, log)
    SHA256SUMS_e3.txt               created by the laptop Docker run
```

## E2 — CBOM/asset → B2 nine-indicator scorecard adapter (pure Python, run in sandbox)

Rules: NCSC PQC 전환 가이드북(초안) 2026-11-16, p.154–157 표21·22 (`protocol §4.2`).
Indicators ①–⑨ → total 5–23 → 1st 19–23 · 2nd 14–18 · 3rd 8–13 · 4th ≤7; special rule ①=3+②=3 → separate escalation review; root CA / e-signature certificate systems handled separately; missing/ambiguous inputs escalated to the indicator maximum and flagged `needs_review=true` with the resolution recorded.

The adapter also emits a **planner-contract record** (43 fields) per asset that validates against the vendored `open_pqc_transition_planner` `cbom_asset.schema.json`, with documented deterministic mappings (`CONTRACT_RULES` in `poc/src/q1_scorecard.py`). The planner itself is a cited companion module; its optimisation numbers are not re-claimed.

Committed sandbox result (`e2/out/results_e2.json`):
- manual consensus match **30/30** (indicator scores, total, group, special rule, separate handling, needs_review)
- boundary cases **29/29** (group 19/18/14/13/8/7, min 5, max 23, retention 3/9/10, replacement 3/4/7/≥8/deprecated, special-rule 9/13/19 & negatives, root CA vs intermediate CA, missing/ambiguous inputs)
- planner contract cases **30/30** (self-contained validator + `jsonschema` Draft 2020-12 in the sandbox)
- deterministic summary SHA-256 = `6e5a10d1b8dd8b0acc6bcfd237b2a39c59dcc5a30ca27ac0328f95efeeb1701f`
- gate **PASS**

The laptop re-runs the adapter with `run_e2_adapter.py --verify-committed` (no writes) and must print `E2_REFERENCE_MATCH MATCH` (cross-machine identity with the committed deterministic hash).

## E3 — Docker TLS 1.3 hybrid-AND + downgrade 240/240 + MTU (PENDING laptop Docker run)

See `e3/E3_RUNBOOK.md`. Live Docker numbers are **not yet measured** (nothing fabricated): they will be written to `e3/out/results_e3_full.json` by the laptop run and sealed in `e3/SHA256SUMS_e3.txt`.

Sandbox functional selftest (local OpenSSL 3.5.10, loopback, smoke-scale, **not E3 data**): `e3/selftest/`.

## Laptop one-shot

```
cd C:\work\qmigrate_poc; git config core.autocrlf false; git fetch origin; git checkout -B exp/q1-e2e-zero-downtime origin/exp/q1-e2e-zero-downtime; .\.venv\Scripts\Activate.ps1; python exp\q1_e2e_20270102\run_q1_e2_e3_laptop.py --commit-push
```
