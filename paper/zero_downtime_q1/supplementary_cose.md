# Supplementary Material — Zero-downtime, rollback-safe key transition for live enterprise databases and HSMs

Companion to the main manuscript. Tables S1–S6 collect the detailed per-run, per-phase, and repeat statistics that the main text summarises.

## Supplementary Table S1 — Full E1 five-repeat metric set (seeds 42–46)

**Table 6a. E1 five-repeat results — median, Q1, Q3, IQR, and range across seeds 42–46 (PostgreSQL 16 full profile, Windows 11, 12 CPUs; all 5/5 runs passed E1/H1 with zero errors).**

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

## Supplementary Tables S2–S3 — E1 reference single run (seed 20261220): per-phase workload and epoch evidence

**Reference single run (Tables 6–7).** The seed-20261220 reference run is reported in full in Tables 6–7; its total operations (150,640), S2/S0 p95 ratio (1.562×) and final verification (9,641/9,641) lie inside the repeat range, while its overall latency and backfill rate are slower than the repeat medians (overall mean 5.794 ms vs. median 4.6859 ms; backfill 88.37 rec/s vs. median 110.37 rec/s), so the five-run median is the headline and the reference run is used for the per-phase and epoch detail.

**Table 6. E1 workload by phase — reference single run (PostgreSQL 16 full profile, seed 20261220, 110.0132 s window, 150,640 operations).**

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

**Table 7. E1 migration progress, verification, and epoch evidence — reference single run (PostgreSQL 16, seed 20261220).**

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

**H1 evaluation.** The pre-registered criterion required error rate 0, S2 p95 ≤ max(2·S0 p95, S0 p95 + 5 ms) = max(2 × 6.4651, 6.4651 + 5) = 12.9302 ms, S2 p99 ≤ max(2 × 30.76, 30.76 + 5) = 61.52 ms, and 100% final verification. Observed: error rate 0.0; S2 p95 10.0993 ms = **1.562×** S0 p95 (≤ 2×); S2 p99 12.1382 ms = **0.395×** S0 p99 (≤ limit 61.52 ms); final verification 9,641/9,641. **H1 is accepted.** Note that the S0 p99 baseline (30.76 ms) rests on only 1,260 operations during the short warm-up window and is dominated by a 60.323 ms maximum; the S2 p99 is actually lower than the S0 p99, while the p95 ratio (1.562×) is the conservative indicator. The per-phase view also shows S3 unsealed at p95 10.6865 ms (still within the limit) and S3 sealed at 9.2621 ms, with the S3-sealed p99 of 39.4534 ms reflecting a small-sample tail (459 operations, max 45.5358 ms).

**Five-repeat H1 result.** H1 was accepted in all five repeats (5/5): the S2/S0 p95 ratio was a median 1.575 (Q1 1.487, Q3 1.596, IQR 0.109; range 1.388–1.604) against a median limit of 10.324 ms (IQR 0.4566), the S2/S0 p99 ratio a median 0.512 (IQR 0.015) against a median limit of 37.2374 ms (IQR 2.405), the error rate 0.0 in 5/5, and the final verification a median 9,623 / 9,623 (IQR 20) with zero mismatches. **H1 is accepted (5/5).**

## Supplementary Table S4 — E2 fault-injection detail (reference run and full five-repeat table)

**Table 8. E2 fault-injection results — reference single run (PostgreSQL 16, seed 20261220, 400 records per scenario).**

| Scenario | Fault injected | Progress at fault | Checkpoint at fault | Rollback path | Recovery rollback (ms) | Rollback incl. reopen (ms) | **RTO (ms)** | Verification | Committed writes / ops | RPO lost |
|---|---|---|---:|---|---:|---:|---:|---|---:|---:|
| `crash_25` | `SimulatedCrash` | 100/400 (25.00%) | `rec-000100` | S2→S1 | 4.502 | 58.083 | **624.695** | 427/427, 0 err | 193 / 699 | **0** |
| `crash_50` | `SimulatedCrash` | 200/400 (50.00%) | `rec-000200` | S2→S1 | 8.273 | 64.49 | **793.534** | 456/456, 0 err | 395 / 1,438 | **0** |
| `crash_75` | `SimulatedCrash` | 300/400 (75.00%) | `rec-000300` | S2→S1 | 7.692 | 68.001 | **764.0** | 484/484, 0 err | 592 / 2,074 | **0** |
| `hsm_timeout_50` | `HsmTimeoutError` (during unwrap) | 200/400 (50.00%) | `rec-000200` | S2→S1 | 6.915 | 66.017 | **730.384** | 456/456, 0 err | 398 / 1,427 | **0** |

Additional observations: fault detection latency was 867.253 ms, 1,925.595 ms, 3,272.709 ms, and 2,071.353 ms respectively (time from backfill start to injected exception). After recovery all four scenarios end in S1 with `sealed=false`, invariants PASS, and audit chain ok (9 entries each). During the fault window the concurrent workload recorded zero errors (p95 5.1315 / 5.8294 / 6.1859 / 6.0249 ms; p99 6.1395 / 6.425 / 7.3421 / 6.9022 ms). Summary: 4/4 scenarios passed; `max_rpo_lost_records=0`; `min_rpo_lost_records=0`; **max RTO 793.534 ms, mean RTO 728.153 ms, max rollback-only 68.001 ms**.

**H2 evaluation.** All scenarios met the pre-registered criterion (injected fault, automatic rollback to S1, RPO lost 0, SHA-256 100%, invariants PASS, RTO ≤ 5,000 ms). **H2 is accepted.**

**Table 8a. E2 five-repeat results — median, Q1, Q3, IQR, and range across seeds 42–46 (PostgreSQL 16 full profile, 400 records per scenario; all 4/4 scenarios passed in every repeat, RPO lost 0).**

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

## Supplementary Table S5 — E3 software baseline (reference run and five repeats)

**Table 9. E3 software baseline — reference single full run (PostgreSQL 16 full profile, seed 20261220, Windows 11, 300 iterations; SoftHSM2 not detected on this host).**

| Operation | n | mean (µs) | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) |
|---|---:|---:|---:|---:|---:|---:|
| ML-KEM-768 DEK wrap (SW) | 300 | 110.2 | **96.3** | 162.8 | 202.3 | 387.7 |
| ML-KEM-768 DEK unwrap (SW) | 300 | 272.5 | **245.9** | 375.8 | 451.2 | 540.7 |

Keystore creation 48.559 ms; combined wrap+unwrap 5,226.4 ops/s; 16-record mini-backfill 63.523 ms (251.88 rec/s, verified 16/16). `softhsm2.available=false`; `comparison={}`; `h3.accepted=null` (not evaluable on this host).

**Five-repeat software baseline (Table 9a).** In all five repeats SoftHSM2 was not detected on the Windows host (`softhsm2_available=false` 5/5, `H3_accepted=null` 5/5), so every E3 HSM metric is null in all five rounds (n = 0, nulls = 5) and H3 remains not evaluable on this host. The five-repeat software baseline is: ML-KEM-768 DEK wrap p50 median 66.0 µs (Q1 63.8, Q3 67.2, IQR 3.4), unwrap p50 median 182.3 µs (Q1 176.7, Q3 183.9, IQR 7.2), combined wrap+unwrap median 7,254.9 ops/s (IQR 673.7), keystore creation median 37.169 ms (IQR 3.456), and 16-record mini-backfill median 337.64 rec/s (IQR 28.72). The single reference run's software figures (wrap p50 96.3 µs, unwrap p50 245.9 µs, combined 5,226.4 ops/s, mini-backfill 251.88 rec/s) lie outside the repeat range and are slower than the five-run medians; they remain in Table 9 only as the software record of the seed-20261220 reference run. The repeated Windows wrap p50 (median 66.0 µs) is close to the Linux baseline software wrap p50 (65.4 µs), which supports using the Linux baseline ratios below as the H3 reference comparison.

**Table 9a. E3 software baseline across the five full-profile repeats — median, Q1, Q3, IQR, and range (Windows 11, PostgreSQL 16 full profile, seeds 42–46, 300 iterations per round; SoftHSM2 not detected and all HSM metrics null in 5/5).**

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

## Supplementary Table S6 — E4 five-repeat detail (seeds 42–46)

**Table 11a. E4 across the five full-profile repeats (seeds 42–46): structural metrics identical in 5/5 rounds; runtime median, Q1, Q3, IQR, and range.**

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
