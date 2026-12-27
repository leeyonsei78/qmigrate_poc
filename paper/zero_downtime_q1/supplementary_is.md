# Supplementary Material

**Guarded, auditable key transition for live databases: an executable state-machine procedure with crash-safe rollback**

Jongjae Lee · Independent Researcher, Seoul, Republic of Korea

All values in this supplement are copied from the result files in the repository (paper/zero_downtime_q1/repeats/pg_full_5x_summary.json and the five round files, paper/zero_downtime_q1/pg_full_results.json and paper/zero_downtime_q1/baseline_smoke_results.json). Main-text tables and sections are referred to as in the article.

## S1. Complete five-run statistics (PostgreSQL 16 full profile, seeds 42–46)

Statistics are linear-interpolation percentiles (NumPy default, R type 7: position = (n−1)·p/100; Q1 = p25, median = p50, Q3 = p75, IQR = Q3 − Q1) over n = 5 runs; missing or non-numeric values are excluded from a metric's statistics and their count is recorded in the summary file. All five runs passed E1/H1, E2/H2 and E4/H4.

**Table S1. E1 five-run results — median, Q1, Q3, IQR, and range across seeds 42–46 (PostgreSQL 16 full profile, Windows 11, 12 CPUs; all 5/5 runs passed E1/H1 with zero errors).**

| Metric | Median | Q1 | Q3 | IQR | Min–Max |
|---|---:|---:|---:|---:|---:|
| Total operations | 151,548 | 150,639 | 151,573 | 934 | 148,556–151,668 |
| Reads | 98,186 | 97,137 | 98,296 | 1,159 | 96,607–98,302 |
| Writes (= committed writes) | 53,372 | 53,246 | 53,387 | 141 | 51,949–53,502 |
| Errors / error rate | 0 / 0.0 | 0 / 0.0 | 0 / 0.0 | 0 | 0 in all 5 |
| Throughput (TPS) | 1,695.48 | 1,693.4 | 1,699.78 | 6.38 | 1,664.05–1,723.56 |
| Workload window (s) | 89.2278 | 88.8472 | 89.4934 | 0.6462 | 86.1915–91.0871 |
| Overall latency mean (ms) | 4.6859 | 4.672 | 4.6899 | 0.0179 | 4.6077–4.7727 |
| Overall latency p50 (ms) | 4.3617 | 4.3285 | 4.386 | 0.0575 | 4.2736–4.4378 |
| Overall latency p95 (ms) | 8.1472 | 8.1084 | 8.2393 | 0.1309 | 8.0815–8.3782 |
| Overall latency p99 (ms) | 9.9732 | 9.8346 | 9.9738 | 0.1392 | 9.7522–10.1655 |
| Overall latency max (ms) | 105.8556 | 54.058 | 115.9882 | 61.9302 | 51.2475–282.1304 |
| S0 ops | 1,558 | 1,538 | 1,598 | 60 | 1,507–1,708 |
| S0 p50 (ms) | 1.7242 | 1.6755 | 1.7242 | 0.0487 | 1.4885–1.7275 |
| S0 p95 (ms) | 5.162 | 5.1297 | 5.358 | 0.2283 | 4.9749–5.7468 |
| S0 p99 (ms) | 18.6187 | 18.4993 | 19.7018 | 1.2025 | 17.2903–22.2049 |
| S1 p95 (ms) | 5.9113 | 5.7894 | 5.9443 | 0.1549 | 5.7465–6.2476 |
| S2 ops | 101,117 | 100,387 | 101,169 | 782 | 99,367–101,212 |
| S2 reads | 63,289 | 62,834 | 63,541 | 707 | 62,391–63,600 |
| S2 writes | 37,576 | 37,553 | 37,612 | 59 | 36,976–37,880 |
| S2 p50 (ms) | 4.5807 | 4.5518 | 4.6042 | 0.0524 | 4.5438–4.7026 |
| S2 p95 (ms) | 7.9784 | 7.9684 | 8.1297 | 0.1613 | 7.94–8.2303 |
| S2 p99 (ms) | 9.5803 | 9.5658 | 9.7823 | 0.2165 | 9.5362–9.9061 |
| S2 max (ms) | 105.8556 | 31.2896 | 115.9882 | 84.6986 | 25.8263–282.1304 |
| S3 unsealed p95 (ms) | 8.5246 | 8.4419 | 8.6886 | 0.2467 | 8.3777–8.7164 |
| S3 sealed p95 (ms) | 6.9339 | 6.7735 | 7.0516 | 0.2781 | 6.7068–7.1105 |
| S4 p95 (ms) | 6.7463 | 6.5542 | 6.7812 | 0.227 | 6.4675–7.0228 |
| H1: S2/S0 p95 ratio | 1.575 | 1.487 | 1.596 | 0.109 | 1.388–1.604 |
| H1: S2/S0 p99 ratio | 0.512 | 0.503 | 0.518 | 0.015 | 0.431–0.566 |
| H1: S2 p95 limit (ms) | 10.324 | 10.2594 | 10.716 | 0.4566 | 9.9749–11.4936 |
| H1: S2 p99 limit (ms) | 37.2374 | 36.9986 | 39.4036 | 2.405 | 34.5806–44.4098 |
| Init (ms) | 6,352.207 | 6,293.781 | 6,443.322 | 149.541 | 6,272.014–6,517.673 |
| Transition S1 (ms) | 17.691 | 16.197 | 18.041 | 1.844 | 15.976–19.03 |
| Transition S2 (ms) | 15.259 | 15.14 | 16.435 | 1.295 | 14.612–17.081 |
| Transition S3 (ms) | 19.331 | 18.06 | 20.491 | 2.431 | 17.42–21.004 |
| S3 seal (ms) | 19.41 | 19.327 | 20.274 | 0.947 | 18.471–21.508 |
| Transition S4 (ms) | 29.149 | 27.732 | 29.663 | 1.931 | 27.333–30.708 |
| S2 backfill phase (ms) | 38,448.534 | 38,133.424 | 38,941.12 | 807.696 | 37,869.524–39,220.345 |
| Backfill call elapsed (ms) | 38,433.359 | 38,118.781 | 38,925.829 | 807.048 | 37,853.057–39,203.045 |
| Backfill cohort done / total | 1,887 / 1,887 | 1,885 / 1,885 | 1,887 / 1,887 | 2 | 1,879–1,890 |
| Backfill pending / verify_fail | 0 / 0 | 0 / 0 | 0 / 0 | 0 | 0 in all 5 |
| Backfill processed this run | 4,245 | 4,242 | 4,265 | 23 | 4,242–4,268 |
| Skipped concurrent updates | 2,390 | 2,386 | 2,406 | 20 | 2,381–2,412 |
| Backfill rate (rec/s) | 110.37 | 109.64 | 111.36 | 1.72 | 108.79–112.06 |
| S2 dual-verify total / SHA-256 matches | 5,457 / 5,457 | 5,448 / 5,448 | 5,476 / 5,476 | 28 | 5,445–5,479 |
| S2 dual-verify elapsed (ms) | 23,265.853 | 22,789.981 | 23,283.397 | 493.416 | 22,410.858–24,125.732 |
| S3 PQC-primary verify total / matches | 7,477 / 7,477 | 7,469 / 7,469 | 7,479 / 7,479 | 10 | 7,387–7,517 |
| S3 PQC-primary verify elapsed (ms) | 26,001.669 | 25,663.051 | 26,127.652 | 464.601 | 24,302.002–26,214.993 |
| Final S4 PQC-only verify total / matches | 9,623 / 9,623 | 9,604 / 9,604 | 9,624 / 9,624 | 20 | 9,419–9,641 |
| Final verify mismatch / error count | 0 / 0 | 0 / 0 | 0 / 0 | 0 | 0 in all 5 |
| Final verify elapsed (ms) | 7,442.019 | 7,375.814 | 7,669.04 | 293.226 | 7,374.741–8,090.111 |
| H1 verdict | Accepted (5/5) | — | — | — | — |

**Table S2. E2 five-run results — median, Q1, Q3, IQR, and range across seeds 42–46 (PostgreSQL 16 full profile, 400 records per scenario; all 4/4 scenarios passed in every repeat, RPO lost 0).**

| Scenario / metric | Median | Q1 | Q3 | IQR | Min–Max |
|---|---:|---:|---:|---:|---:|
| `crash_25` RTO (ms) | 516.759 | 510.711 | 525.369 | 14.658 | 508.396–558.994 |
| `crash_25` rollback incl. reopen (ms) | 55.604 | 54.834 | 57.895 | 3.061 | 54.809–60.688 |
| `crash_25` fault detection (ms) | 827.816 | 821.457 | 836.139 | 14.682 | 796.613–855.666 |
| `crash_25` verification (SHA-256 matches / total) | 427 / 427 | 427 / 427 | 427 / 427 | 0 | 426–428 |
| `crash_50` RTO (ms) | 545.753 | 539.119 | 546.302 | 7.183 | 537.692–582.81 |
| `crash_50` rollback incl. reopen (ms) | 54.746 | 53.163 | 55.601 | 2.438 | 52.429–59.758 |
| `crash_50` fault detection (ms) | 1,656.193 | 1,652.696 | 1,660.622 | 7.926 | 1,640.722–1,941.02 |
| `crash_50` verification (SHA-256 matches / total) | 456 / 456 | 456 / 456 | 456 / 456 | 0 | 455–456 |
| `crash_75` RTO (ms) | 574.957 | 561.738 | 600.055 | 38.317 | 559.229–602.142 |
| `crash_75` rollback incl. reopen (ms) | 54.695 | 53.616 | 55.681 | 2.065 | 53.228–56.307 |
| `crash_75` fault detection (ms) | 2,680.65 | 2,640.777 | 2,683.062 | 42.285 | 2,621.125–2,727.101 |
| `crash_75` verification (SHA-256 matches / total) | 484 / 484 | 484 / 484 | 485 / 485 | 1 | 484–485 |
| `hsm_timeout_50` RTO (ms) | 564.788 | 561.105 | 588.482 | 27.377 | 551.876–681.732 |
| `hsm_timeout_50` rollback incl. reopen (ms) | 55.39 | 55.028 | 59.567 | 4.539 | 54.472–70.809 |
| `hsm_timeout_50` fault detection (ms) | 1,670.462 | 1,642.733 | 1,689.715 | 46.982 | 1,621.586–1,706.428 |
| `hsm_timeout_50` verification (SHA-256 matches / total) | 456 / 456 | 456 / 456 | 456 / 456 | 0 | 455–457 |
| RPO lost records (all scenarios) | 0 | 0 | 0 | 0 | 0 in all 5 |
| Max RTO per repeat (ms) | 574.957 | 564.788 | 600.055 | 35.267 | 561.738–681.732 |
| Mean RTO per repeat (ms) | 555.533 | 549.626 | 558.656 | 9.03 | 544.827–595.861 |
| Max rollback-only per repeat (ms) | 59.567 | 57.895 | 60.688 | 2.793 | 55.604–70.809 |
| Scenarios run / passed | 4 / 4 | 4 / 4 | 4 / 4 | 0 | 4 / 4 in all 5 |
| H2 verdict | Accepted (5/5) | — | — | — | — |

**Table S3. E4 across the five full-profile runs (seeds 42–46): structural metrics identical in 5/5 rounds; runtime median, Q1, Q3, IQR, and range.**

| Metric | Median | Q1 | Q3 | IQR | Min–Max |
|---|---:|---:|---:|---:|---:|
| States explored | 128 | 128 | 128 | 0 | 128–128 |
| Transitions explored | 1,152 | 1,152 | 1,152 | 0 | 1,152–1,152 |
| Max depth | 11 | 11 | 11 | 0 | 11–11 |
| `unreadable_states` | 0 | 0 | 0 | 0 | 0–0 |
| `invariant_violations` | 0 | 0 | 0 | 0 | 0–0 |
| Blocked transitions total | 732 | 732 | 732 | 0 | 732–732 |
| Sealed states | 36 | 36 | 36 | 0 | 36–36 |
| Absorbing S4 states | 18 | 18 | 18 | 0 | 18–18 |
| Ablation `unreadable_states` | 48 | 48 | 48 | 0 | 48–48 |
| Ablation `invariant_violations` | 724 | 724 | 724 | 0 | 724–724 |
| Runtime (ms) | 58.807 | 57.5 | 60.65 | 3.15 | 55.976–63.46 |
| `E4_result` / `all_edges_covered` / `H4_accepted` | PASS / true / true (5/5) | — | — | — | — |

## S2. Single reference run (seed 20261220)

This full-profile run was executed on the same Windows 11 host and PostgreSQL 16 container shortly before the five runs (17:52:56–17:55:24 +0900 on 2026-12-20; the five runs ran 18:17:14–18:27:11 +0900). It passed H1, H2 and H4, and its total operations (150,640), S2/S0 p95 ratio (1.562×) and final verification (9,641 / 9,641) lie inside the five-run range. Its latency and throughput figures are slower than the five-run medians (overall mean latency 5.794 ms vs 4.6859 ms; backfill 88.37 vs 110.37 rec/s; worst-case RTO 793.534 ms vs 574.957 ms; software wrap p50 96.3 µs vs 66.0 µs). The cause was not investigated; we therefore use the five runs for all confirmatory statements and keep this run for its per-phase breakdown and its epoch record.

**Table S4. E1 workload by phase — reference run (PostgreSQL 16 full profile, seed 20261220, 110.0132 s window, 150,640 operations).**

| Phase | Ops | Reads | Writes | approx TPS | p50 (ms) | p95 (ms) | p99 (ms) | max (ms) | Window (s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| S0 (Legacy) | 1,260 | 936 | 324 | 2,392.93 | 1.9996 | **6.4651** | **30.76** | 60.323 | 0.5266 |
| S1 (Dual-Write) | 471 | 331 | 140 | 1,674.73 | 3.4033 | 8.989 | 30.8675 | 39.0633 | 0.2812 |
| S2 (Backfill & Dual-Verify) | 100,930 | 63,213 | 37,717 | 1,326.06 | 5.6369 | **10.0993** | **12.1382** | 43.2775 | 76.1129 |
| S3 unsealed (PQC-primary verify) | 47,054 | 32,021 | 15,033 | 1,445.65 | 4.8022 | 10.6865 | 13.0774 | 55.1163 | 32.5488 |
| S3 sealed (PQC-only) | 459 | 318 | 141 | 1,567.63 | 3.723 | 9.2621 | 39.4534 | 45.5358 | 0.2928 |
| S4 (Crypto-Shred) | 466 | 320 | 146 | 1,828.73 | 3.6338 | 8.3773 | 10.3809 | 14.3625 | 0.2548 |
| **Overall** | **150,640** | **97,139** | **53,501** | **1,369.29** | 5.3848 | 10.2659 | 12.4988 | 60.323 | 110.0132 |

Overall latency: mean 5.794 ms, p50 5.3848 ms, p95 10.2659 ms, p99 12.4988 ms, max 60.323 ms. Read-only: mean 4.4928, p95 7.4738, p99 9.2411, max 59.043 ms. Write-only: mean 8.1566, p95 11.6636, p99 13.8626, max 60.323 ms. Errors: 0 of 150,640 (error rate 0.0); 53,501 committed writes.

**Table S5. E1 migration progress, verification, and epoch evidence — reference run (PostgreSQL 16, seed 20261220).**

| Item | Value |
|---|---|
| Init (2,000 S0 rows) | 7,680.544 ms |
| Transition timings | S1 25.296 ms · S2 25.967 ms · S3 24.381 ms · S3 seal 21.525 ms · S4 37.451 ms |
| S2 backfill | 1,924 / 1,924 cohort rows done (`backfill_pending=0`, `verify_fail=0`), processed 4,232, skipped concurrent updates 2,384, checkpoint `wl-3-000112` |
| Backfill duration / rate | 47,917.567 ms phase (47,891.543 ms backfill call), 88.37 rec/s |
| S2 dual-verify | 5,435 / 5,435 SHA-256 matches, 0 mismatch, 0 error (28,189.738 ms) |
| S3 PQC-primary verify | 7,469 / 7,469 matches (32,267.667 ms) |
| Final S4 PQC-only verify | **9,641 / 9,641 matches**, 0 mismatch, 0 error, 0 external mismatch (10,543.282 ms) |
| Epoch | `epoch-93b0d295abb5`, final state S4, `sealed=true`, `legacy_shredded=true`, 5 history entries (S0→S1, S1→S2, S2→S3, seal, S3→S4) |
| Seal digest | `9769f2a0cc11c3515da20f7f12d10fa6f91fb1874909776846b97458a919b585` |
| Invariants / audit | PASS (`seal_ok=true`) / audit chain ok (10 entries, head `d611905fb7c5592b...`) |

**H1 evaluation (reference run).** The pre-specified criterion required error rate 0, S2 p95 ≤ max(2·S0 p95, S0 p95 + 5 ms) = max(2 × 6.4651, 6.4651 + 5) = 12.9302 ms, S2 p99 ≤ max(2 × 30.76, 30.76 + 5) = 61.52 ms, and 100% final verification. Observed: error rate 0.0; S2 p95 10.0993 ms = **1.562×** S0 p95 (≤ 2×); S2 p99 12.1382 ms = **0.395×** S0 p99 (≤ limit 61.52 ms); final verification 9,641/9,641. **H1 is accepted.** Note that the S0 p99 baseline (30.76 ms) rests on only 1,260 operations during the short warm-up window and is dominated by a 60.323 ms maximum; the S2 p99 is actually lower than the S0 p99, while the p95 ratio (1.562×) is the conservative indicator. The per-phase view also shows S3 unsealed at p95 10.6865 ms (still within the limit) and S3 sealed at 9.2621 ms, with the S3-sealed p99 of 39.4534 ms reflecting a small-sample tail (459 operations, max 45.5358 ms).

**Table S6. E2 fault-injection results — reference run (PostgreSQL 16, seed 20261220, 400 records per scenario).**

| Scenario | Fault injected | Progress at fault | Checkpoint at fault | Rollback path | Recovery rollback (ms) | Rollback incl. reopen (ms) | **RTO (ms)** | Verification | Committed writes / ops | RPO lost |
|---|---|---|---:|---|---:|---:|---:|---|---:|---:|
| `crash_25` | `SimulatedCrash` | 100/400 (25.00%) | `rec-000100` | S2→S1 | 4.502 | 58.083 | **624.695** | 427/427, 0 err | 193 / 699 | **0** |
| `crash_50` | `SimulatedCrash` | 200/400 (50.00%) | `rec-000200` | S2→S1 | 8.273 | 64.49 | **793.534** | 456/456, 0 err | 395 / 1,438 | **0** |
| `crash_75` | `SimulatedCrash` | 300/400 (75.00%) | `rec-000300` | S2→S1 | 7.692 | 68.001 | **764.0** | 484/484, 0 err | 592 / 2,074 | **0** |
| `hsm_timeout_50` | `HsmTimeoutError` (during unwrap) | 200/400 (50.00%) | `rec-000200` | S2→S1 | 6.915 | 66.017 | **730.384** | 456/456, 0 err | 398 / 1,427 | **0** |

Additional observations: fault detection latency was 867.253 ms, 1,925.595 ms, 3,272.709 ms, and 2,071.353 ms respectively (time from backfill start to injected exception). After recovery all four scenarios end in S1 with `sealed=false`, invariants PASS, and audit chain ok (9 entries each). During the fault window the concurrent workload recorded zero errors (p95 5.1315 / 5.8294 / 6.1859 / 6.0249 ms; p99 6.1395 / 6.425 / 7.3421 / 6.9022 ms). Summary: 4/4 scenarios passed; `max_rpo_lost_records=0`; `min_rpo_lost_records=0`; **max RTO 793.534 ms, mean RTO 728.153 ms, max rollback-only 68.001 ms**.

**H2 evaluation (reference run).** All scenarios met the pre-specified criterion (injected fault, automatic rollback to S1, RPO lost 0, SHA-256 100%, invariants PASS, RTO ≤ 5,000 ms). **H2 is accepted.**

**Table S7. E3 software baseline — reference run (PostgreSQL 16 full profile, seed 20261220, Windows 11, 300 iterations; SoftHSM2 not detected on this host).**

| Operation | n | mean (µs) | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) |
|---|---:|---:|---:|---:|---:|---:|
| ML-KEM-768 DEK wrap (SW) | 300 | 110.2 | **96.3** | 162.8 | 202.3 | 387.7 |
| ML-KEM-768 DEK unwrap (SW) | 300 | 272.5 | **245.9** | 375.8 | 451.2 | 540.7 |

Keystore creation 48.559 ms; combined wrap+unwrap 5,226.4 ops/s; 16-record mini-backfill 63.523 ms (251.88 rec/s, verified 16/16). `softhsm2.available=false`; `comparison={}`; `h3.accepted=null` (not evaluable on this host).

## S3. Software key-operation baseline on the Windows host (five runs)

SoftHSM2 was not detected on the Windows host in any of the five runs (softhsm2_available = false and H3_accepted = null in 5/5), so every HSM metric is null and H3 could not be evaluated there. The software baseline is given for comparison with the Linux smoke run (main-text Table 10).

**Table S8. E3 software baseline across the five full-profile runs — median, Q1, Q3, IQR, and range (Windows 11, PostgreSQL 16 full profile, seeds 42–46, 300 iterations per round; SoftHSM2 not detected and all HSM metrics null in 5/5).**

| Metric | Median | Q1 | Q3 | IQR | Min–Max |
|---|---:|---:|---:|---:|---:|
| ML-KEM-768 DEK wrap p50 (µs) | 66.0 | 63.8 | 67.2 | 3.4 | 61.9–67.4 |
| ML-KEM-768 DEK wrap p95 (µs) | 130.9 | 107.1 | 132.8 | 25.7 | 105.2–150.3 |
| ML-KEM-768 DEK unwrap p50 (µs) | 182.3 | 176.7 | 183.9 | 7.2 | 173.1–184.4 |
| ML-KEM-768 DEK unwrap p95 (µs) | 291.8 | 283.3 | 298.3 | 15.0 | 226.4–337.4 |
| Combined wrap+unwrap (ops/s) | 7,254.9 | 7,124.3 | 7,798.0 | 673.7 | 6,570.3–7,824.0 |
| Keystore creation (ms) | 37.169 | 36.746 | 40.202 | 3.456 | 36.345–45.181 |
| 16-record mini-backfill (rec/s) | 337.64 | 311.73 | 340.45 | 28.72 | 267.38–344.46 |
| HSM metrics (unlock / token AES-GCM / HSM-sealed wrap-unwrap / H3 ratio) | null (n = 0, nulls = 5) | — | — | — | — |
| `softhsm2_available` / `H3_accepted` | false / null (5/5) | — | — | — | — |

## S4. SQLite WAL smoke run (Linux)

For completeness, the Linux SQLite WAL smoke run (`smoke`, 120 records, 2+1 threads) also passed H1/H2/H4: E1 executed 5,478 ops (3,392 reads / 2,086 writes) at 2,667.38 TPS with zero errors, S0 p95 0.8732 ms → S2 p95 2.0297 ms (2.324×, within the `S0 + 5 ms` allowance of 5.8732 ms), p99 ratio 1.631× (limit 6.6295 ms), backfill 54/54 in 290.273 ms (186.03 rec/s), final verification 417/417; E2 recovered all four scenarios with maximum RTO 126.53 ms (mean 114.735 ms, max rollback-only 49.036 ms) and verifications 80/80, 101/101, 117/117, 109/109, RPO 0. These numbers are not directly comparable with the PostgreSQL 16 runs (different OS, CPU count, storage backend, record count, thread counts and library versions) and serve only as a functional cross-check. The E3 SoftHSM2 measurements of this run are in main-text Table 10; the full E3 record also includes token initialization 20.618 ms, HSM-sealed key-store creation 87.584 ms, and a 16-record mini-backfill of 296.39 rec/s (software-sealed) vs 319.77 rec/s (HSM-sealed), both 16/16 verified (within noise for n = 16).

## S5. Sanitization of result files

Sanitization: all result JSONs (the single runs, the five repeat files and the summary) were checked for hostnames, user-identifying local paths (`C:\Users\...`, `/home/...`), credentials, and personal data; none were present (`dsn_hint` is masked as `postgresql://***@localhost:5432/qmigrate`). The repeat summary records its input files under the project working directory `C:\work\qmigrate_poc\paper\zero_downtime_q1\repeats\` (no user name or host name). The summary's `inputs[].sha256` values are hashes of the Windows working copies (CRLF line endings, e.g. 28,161 bytes for round 1), whereas the committed LF-normalized files are 27,216 bytes; the manifest registers the LF repository-file hashes, and normalizing CRLF→LF reproduces them exactly. No measured value was altered.

## S6. Reproduction commands and manifest

**Reproduction commands** (run from the `poc/` directory except Docker commands):

```powershell
# Full run: PostgreSQL 16 on Windows 11 (primary results)
docker compose -f docker\docker-compose.yml up -d
python scripts\run_zero_downtime_e1_e4.py --dsn "postgresql://qmigrate:<local-password>@localhost:5432/qmigrate" --profile full --out out\zero_downtime\pg_full_results.json
docker compose -f docker\docker-compose.yml down

# Baseline smoke run: SQLite WAL (+ SoftHSM2 E3 when environment variables are set)
python scripts\run_zero_downtime_e1_e4.py --profile smoke --out out\zero_downtime\smoke_results.json

# Repeated full-profile runs (N=5, seeds 42..46) + median/IQR summary: one shot from the repo root
#   Docker up -> wait healthy -> 5 runs -> summarize_repeats.py -> Docker down (E3 SoftHSM2 optional)
powershell -ExecutionPolicy Bypass -File paper\zero_downtime_q1\run_5x_pg.ps1
# Summary only, from previously saved round JSONs (run from poc\):
python scripts\summarize_repeats.py --input-dir ..\paper\zero_downtime_q1\repeats --pattern "pg_full_5x_round*.json" --out ..\paper\zero_downtime_q1\repeats\pg_full_5x_summary.json --expected 5
```

Environment variables for SoftHSM2 on Windows: `QMIGRATE_SOFTHSM2_UTIL`, `QMIGRATE_PKCS11_MODULE` (see `paper/zero_downtime_q1/PC_RUN_GUIDE.md`). In both result JSONs, `meta` records timestamps, profile, backend, platform, CPU count, Python and cryptography versions, KEM backend, and seed (20261220); each experiment's `config` records record counts, thread counts, fractions, iteration counts, and seed.

**Sealed manifest.** `paper/zero_downtime_q1/repro_manifest.json` lists SHA-256 digests for the engine modules (`state_machine.py`, `storage.py`, `engine.py`, `fault_injection.py`, `model_checker.py`), support modules (`key_manager.py`, `envelope.py`, `kem.py`, `app_crypto.py`, `audit_log.py`, `zeroize.py`), the runner, the repeat-run summarizer (`summarize_repeats.py`), the 5× PowerShell script (`run_5x_pg.ps1`), the zero-downtime and summarizer test files, `docker/docker-compose.yml`, the result JSONs (`pg_full_results.json`, `baseline_smoke_results.json`, the five `repeats/pg_full_5x_round*_seed*.json` files and `repeats/pg_full_5x_summary.json`), `PLAN.md`, and this manuscript; it also records the run commands, environment metadata extracted from the result files, the final hypothesis verdicts (five-repeat medians/IQRs plus the reference single run), and the sanitization check. The manifest itself is not self-hashed; its integrity is anchored by the git commit on `paper/is-submission` (the experimental artifacts are unchanged from `paper/jss-rewrite` `860c985`).

## S7. Guard predicates and checker event semantics

**Guard predicates (from `state_machine.py`, abbreviated):**

- `S0→S1`: `pqc_key_alive ∧ legacy_key_alive`
- `S1→S2`: `pqc_key_alive ∧ legacy_key_alive`; on entry sets `backfill_total = max(0, total − pqc_copy_rows)`, `backfill_done = 0`, `checkpoint_record_id = null`, `backfill_upper_bound = max_record_id`
- `S2→S3`: `verify_fail = 0 ∧ pending = 0 ∧ pqc_copy_rows ≥ total ∧ pqc_key_alive`
- `S3→S4`: `sealed ∧ pqc_copy_rows ≥ total ∧ verify_fail = 0 ∧ grace_satisfied ∧ legacy_key_alive ∧ pqc_key_alive`
- `S1→S0`: `legacy_key_alive ∧ backfill_done = 0 ∧ legacy_copy_rows ≥ total`
- `S2→S1`: `legacy_key_alive ∧ legacy_copy_rows ≥ total`
- `S3→S2`: `¬sealed ∧ legacy_key_alive ∧ legacy_copy_rows ≥ total`
- `seal_epoch` (S3, unsealed): `verify_fail = 0 ∧ pending = 0 ∧ pqc_copy_rows ≥ total ∧ pqc_key_alive`; sets `seal_digest = SHA-256(canonical_json(epoch_id, state="S3", suite, legacy_key_id/version, pqc_key_id/version, backfill_total/done/verify_ok/verify_fail))`

**Checker events (abstraction bound: each of `legacy_only`, `dual`, `pqc_only` ∈ {0,1,2}):**

- `WRITE`: add a row of the archetype dictated by `write_mode_for(phase, sealed)` (saturated at 2).
- `ADVANCE`: attempt the forward edge via production `apply_transition`; blocked if no forward edge or guard rejects.
- `BACKFILL_STEP`: in S2 with `legacy_only > 0`, move one row to `dual` and increment `backfill_done`.
- `SEAL`: in unsealed S3, call production `seal_epoch`; sets `sealed` and `seal_digest`.
- `ROLLBACK`: attempt the rollback edge via `apply_transition`.
- `CRASH`, `HSM_TIMEOUT`: attempt automatic rollback via the rollback edge (`HSM_TIMEOUT` only in S2); sealed S3 is not rolled back.
- `INJECT_VERIFY_FAIL`: in S2, set `verify_fail = true` (blocks S2→S3 and seal thereafter until rolled back).
- `SHRED_ATTEMPT`: from any state, attempt S3→S4 through the production guard; blocked outside sealed S3 (and in the ablation, bypassed to expose unreadable states).
- Ablation: forward, seal, and shred guards bypassed while edge structure is preserved; the checker finds 48 unreadable states and 724 invariant violations.
