# Pre-registered protocol — Assurance-Gated Zero-Downtime End-to-End Post-Quantum Migration (Q1 flagship)

**Manuscript (working title):** *Assurance-Gated Zero-Downtime Post-Quantum Migration: An End-to-End Six-Stage Architecture from CBOM Discovery to Automated Compliance Evidence* (working title; not final)

**Target journal:** Journal of Network and Computer Applications (JNCA), Elsevier, ISSN 1084-8045 / 1095-8592 — primary Q1 attempt (Elsevier hybrid subscription route, no publication fee). Q2 fallback on rejection: Enterprise Information Systems (Taylor & Francis).

**Author:** Jongjae Lee, Independent Researcher — ORCID `0009-0001-2693-1482` — `privat@naver.com`

**Protocol version:** 1.0 — **FROZEN 2027-01-02 (KST)**, written **before** any E1–E6 data of this manuscript are observed. No threshold, sample size, seed, or metric in §4–§5 may be changed after data are seen; any change is recorded in §8 and the original threshold remains the primary report.

**Repository / branch / base:** `leeyonsei78/qmigrate_poc`, branch `exp/q1-e2e-zero-downtime`, branched from `exp/e4-p1f-fp-recall-v3` at commit `bd07d5b64860d8e80792134ed6fe53ebb041c841`. `main`, `paper/*`, `exp/e4-p1f-fp-recall-v3` and `exp/e4-p1g-recall-v4` are frozen and are not modified by this protocol. All new work lives under `exp/q1-e2e-*`.

**Blueprint (source, read-only):** `documents/pqc_q1_zero_downtime_blueprint_20270102.md`, SHA-256 `73fef207d18fadb453af6323b8e16b4a81110a31bcd56f24723a7f40dbc5bc2d`.

**Status legend:** `COMPLETED (prior)` = sealed result already in the repository, cited only; `PENDING` = protocol frozen, execution not yet finished; `PLANNED` = not started.

---

## 0. Status board (2027-01-02, 10:30 KST)

| ID | Experiment | Stage | Status | Notes |
|---|---|---|---|---|
| E1 | P1g v4 held-out scanner evaluation | 1 | **PENDING** | Laptop CPU run not yet executed; frozen P1g protocol on `exp/e4-p1g-recall-v4` @ `6eb4ae2` |
| — | P1f v3 held-out baseline (prior round) | 1 | **COMPLETED (prior)** | 2027-01-01; cited baseline only (see §4.1) |
| E2 | CBOM → B2 9-indicator scorecard adapter | 2 | PLANNED | pure Python, no LLM |
| E3 | TLS 1.3 hybrid-AND + downgrade 240/240 + MTU | 3 | PLANNED | Docker testbed; environment not yet verified |
| E4 | 7 fault types × 20 runs, RPO=0, rollback 100%, RTO p95 ≤5 s | 4 | PLANNED | Docker testbed |
| E5 | 6-state key lifecycle + RPL-1 rotation + AUD-1 log | 5 | PLANNED | SoftHSM2 / PKCS#11 + model checker |
| E6 | 5-item audit report + tamper detection | 6 | PLANNED | regeneration hash determinism |

Unverified at freeze time (to be recorded, not assumed): Docker Desktop availability on the laptop; OpenSSL 3.5+/oqs-provider and Nginx/HAProxy builds supporting hybrid TLS 1.3 on the Home PC; JNCA Guide-for-Authors details (abstract limit, Highlights requirement, page limit) which are re-checked on the submission day (R-S2).

---

## 1. Scope, claims, and non-claims

### 1.1 What the manuscript claims (three sentences)

1. We connect CBOM discovery → B2 nine-indicator prioritisation → zero-downtime hybrid-AND cutover → fault-injection automated rollback → six-state key lifecycle → automated five-item audit report into **one executable end-to-end architecture**, with an **assurance gate (obligations O1–O6)** between consecutive stages that blocks progression if the obligation is not met.
2. Principles — *no cutover without a rollback plan*, *hybrid-AND downgrade rejection*, *no destruction of a legacy key before verification* — are implemented as **invariants refused by executing code**, and measured on real open-source components (TLS 1.3, HAProxy/Nginx, PostgreSQL 16, SoftHSM2/PKCS#11, Docker) against **pre-registered criteria**.
3. Results are emitted as an **automated five-item compliance audit report** (performance, interoperability, fault response, operational procedure, legacy data processing) plus a 26-subcategory gap checklist, sealed with SHA-256 manifests and cross-machine reproduction, including negative results.

**Falsifiable claim (novelty sentence, R-N1):** existing tools and guidance treat each stage (inventory, prioritisation, cutover, key management, verification) separately, but *no study to our knowledge enforces inter-stage obligations in executable code and measures violations through pre-registered fault injection, downgrade attacks and model checking.*

### 1.2 What this manuscript does **not** claim

- No real customer or institutional data: public datasets and open-source code only; real-institution CBOM = 0.
- SoftHSM2 (software token) only; commercial HSM integration is not verified.
- Single-host Docker testbed; no multi-site WAN and no QKD/physical layer.
- The Stage-1 scanner's blind verdicts are single-LLM judgements; the human limitations are reported.
- No number from a companion manuscript is re-reported as new (see §2).

### 1.3 Companion disclosure paragraph (for the abstract footnote / cover letter)

> Companion papers under review: (A) live single-database key-transition state machine (`INFOSYS-D-26-01453`); (B) offline four-stage pipeline (`SCICO-D-26-01176`); (C) planning model (`ANOR-D-26-05425`). This manuscript reports a different, end-to-end cross-layer system and new experiments; no result from the companions is re-reported as new.

---

## 2. Overlap / salami-slicing guard table

| Existing manuscript / asset (status) | Its question and scope | Data / environment | Relationship to this manuscript — **new vs cited only** |
|---|---|---|---|
| **qmigrate_poc IS paper** — *Guarded, auditable key transition for live databases…* (`INFOSYS-D-26-01453`, Information Systems, under review) | **Single DB layer**: five-stage guarded state machine (legacy → dual-write → verified backfill → cutover seal → legacy-key destruction); PostgreSQL 16; crash/keystore-timeout automatic rollback (RTO 574.957 ms, RPO 0); 128-state checker | PostgreSQL 16, 4 readers/4 writers, RSA→ML-KEM envelope | **Cited only, never re-reported**: DB-internal state machine, PostgreSQL figures, E1–E4. **New here**: TLS/LB/MTU transport layer, hybrid-AND downgrade prevention, cross-layer fault injection, Guide-C six-state key lifecycle, Guide-B2 five-item automated audit report, end-to-end orchestration. |
| **qmigrate_poc SCICO paper** (`SCICO-D-26-01176`, Science of Computer Programming, under review) | **Offline closed-network four-stage pipeline**: scanner, WSPT, Mode A/B, invariant checks, audit report; E4 public data (CCADB 4,759; UCI Online Retail 10,000×3; public code P1b/P1c negative results) | Offline batch; no live traffic, no live DB | **Cited only**: scanner, CBOM format, Mode A/B, E4 public-data figures as component evidence. **New here**: P1g v4 new held-out (separate), online zero-downtime testbed, TLS/network, rollback, key lifecycle, automated report. |
| **qmigrate_poc main / PoC** (`main` `6e1a36c` etc.) | Offline four-stage PoC code, 10,000-record batch, 66 pytest, demo web app | Synthetic insurance/finance fixtures + UCI | Same as SCICO/IS above — **not a new contribution**. |
| **open_pqc_transition_planner** (`ANOR-D-26-05425`, Annals of Operations Research, under review) | **36-quarter time-indexed MILP** transition plan (budget, FTE, DAG, RTO, EV-01–12); synthetic 4 archetypes × 20 seeds; RHEY −16.8% median | Synthetic institutions; 0 real-institution data | **Cited as a module only**: optimiser figures/benchmarks belong to the ANOR companion. **New here**: CBOM→B2 nine-indicator adapter and contract verification (E2), planner→testbed end-to-end linkage. |
| **open_insurance_pqc_hndl** JNSM v2 (`34d1be24…`, under review) | Insurance-context HNDL prioritisation, policy-aware re-wrapping, on-chain crypto-shredding | Insurance data, policies | **Out of scope** — no reuse, no re-claim; related-work citation only if needed. |
| **open_x402_pqc_bottleneck** (JSuper pending) | PQC bottleneck performance measurement in x402 payments | x402 benchmark | **Out of scope** — no reuse. |
| **open_qkd_pqc_e2e** (unsubmitted, M1 complete) | ETSI GS QKD 014 key supply + PQC transport↔storage E2E (local QKD simulator) | QKD simulator, hybrid pipeline | **Out of scope** — no reuse of QKD figures; future-work mention only. |
| **This manuscript (new flagship)** | Six-stage end-to-end architecture + assurance gates O1–O6 + hybrid-AND downgrade rejection + cross-layer fault-injection automated rollback + six-state key lifecycle + Guide-B2 five-item automated audit report | Docker testbed (real OSS stack) + public real-data inputs + new E1–E6 | **New manuscript** — never submitted to any journal; new title, abstract, data, metrics. |

**Guard checklist (must hold at submission):**

- [ ] Registered as a **new manuscript lineage** (working ledger ID `pqc_zero_downtime_e2e`), not a revision of `qmigrate_poc`.
- [ ] Companion disclosure paragraph (§1.3) present in abstract footnote / cover letter.
- [ ] Numbers table check: only E1–E6 new measurements; companion numbers appear only as "cited from companion [ref]"; zero reused sentences/tables (text-similarity check before submission).
- [ ] Journal active-submission check: JNCA, IEEE TNSM, ISF, EIS — 0 active submissions in the ledger (re-checked 2026-12-31 ledger grep and 2027-01-02).
- [ ] Six-month restriction check: none for the four candidate journals (TDSC restriction is unrelated to this manuscript).
- [ ] Data-reuse guard: UCI Online Retail 10,000 and CCADB 4,759 are SCICO companion E4 data — used here only as Stage-1/Stage-6 demonstration inputs, never counted as new contributions.

---

## 3. Assurance-gated six-stage architecture

### 3.1 Stages, engines, artefacts, guide mapping

| # | Stage | What it does | Core engine / asset | Artefacts | Guide mapping |
|---|---|---|---|---|---|
| 1 | **CBOM Discovery** | Four-layer scan: static code, config/certificate, DB metadata/procedures, runtime/network → CycloneDX 1.6 CBOM draft | Q-Migrate scanner (S1–S4), P1f/P1g v4 | `cbom.json` (CycloneDX 1.6), `scan_manifest.json`, human-review sheet | B2 ② inventory; A four areas; B2 KPI CBOM 100% |
| 2 | **Priority & Scheduling** | CBOM → B2 nine-indicator scorecard adapter → four priority groups → 36-quarter MILP plan | Scorecard adapter (new) + `open_pqc_transition_planner` (existing module, cited) | `priority_scorecard.json`, 36-quarter roadmap | B2 ③ priority (9 indicators, Tables 21/22), EV-01–12 |
| 3 | **Zero-Downtime Dual-Read / Canary Cutover + Hybrid-AND Downgrade Prevention** | S0→S5 state machine, three-generation Dual-Read, canary 1→5→25→100%, hybrid-AND enforcement and downgrade refusal | Q-Migrate Mode A/B + Dual-Read SDK (existing) + TLS/LB path measurement (new) | `cutover_state.json`, `negotiation_log.json`, downgrade-block matrix | B2 ⑤ execution procedure (p. 204), hybrid-AND (p. 75, 222–225); A Table 35 |
| 4 | **Fault Injection & Automated Rollback** | Pre-register and verify the rollback plan; inject `tc netem`, process kill, TLS/DB/HSM faults; automatic rollback | Rollback controller (new), Docker testbed | `fault_matrix.json`, RTO/RPO distributions, rollback success rate | B2 p. 205 (prohibition), ③ fault response (p. 208), ① performance (p. 205–206) |
| 5 | **Key Lifecycle 6-State Machine** | Map SoftHSM2 three states to Guide-C six states; allow only legal transitions; validity period, rotation, audit log | Key manager + PKCS#11 SoftHSM2 (existing three-state) + six-state extension (new) | `key_state_machine.json`, model-checker output, `audit_chain.jsonl` | C p. 79 (six states), p. 64 (Table 10 validity), RPL-1 (p. 132), AUD-1 (p. 119), DTS-2 (p. 105–106), 26 subcategories (p. 88) |
| 6 | **Automated 5-Item Compliance Audit Report** | Auto-generate performance, interoperability, fault response, operational procedure, legacy-data processing + Guide-C 26-requirement gap checklist | Audit report generator (extends existing `audit_report.json`) | `audit_report.json`, `report.md`/PDF, `manifest_sha256.txt`, `regulatory_mapping.json` | B2 p. 201, Tables 33–36, 41 (p. 237); A p. 54–55 Tables 35–36; C p. 88 |

### 3.2 Assurance gates — pass obligations O1–O6

Each stage emits a JSON artefact; the gate checks the entry condition of the next stage and **blocks progression if any item is unmet**.

| Gate | Obligation (pass condition) | Check location | Guide evidence |
|---|---|---|---|
| **O1 Identification** | CBOM draft + scanner accuracy/coverage/limitation statement (non-match ≠ safe) + human-review record | Stage 1 → 2 | B2 ② (inventory, p. 118–141), A four areas (p. 29–30), B2 KPI CBOM 100% (p. 247) |
| **O2 Prioritisation** | B2 nine-indicator total (5–23) + four priority groups + special rule (①3+②3 escalation review) + complete evidence fields | Stage 2 → 3 | B2 p. 154–157, Tables 21–22 |
| **O3 Zero-downtime, no downgrade** | Hybrid-AND negotiation confirmed; classic-only sessions 0; canary passed | Stage 3 → 4 | B2 p. 75, p. 222–225; A p. 48, Table 35 |
| **O4 Rollback** | Rollback plan documented, registered and verified **before** cutover; after fault injection RPO 0 and RTO met | Stage 4 → 5 | B2 p. 204–205 ("no cutover without a rollback plan") |
| **O5 Key lifecycle** | Only legal six-state transitions; rotation (RPL), validity period, audit log (AUD) satisfied; no legacy-key destruction before verification | Stage 5 → 6 | C p. 79, 64, 119, 132, 105–106 |
| **O6 Audit evidence** | Five-item verification report auto-generated + raw-data SHA-256 linkage + signed manifest | Stage 6 complete | B2 p. 201, Tables 33–36, 41 (p. 237) |

### 3.3 Stage-3 cutover state machine (S0–S5)

| State | Meaning | Allowed transitions | Rollback |
|---|---|---|---|
| S0 | Legacy only (e.g., RSA-2048-OAEP / ECDSA-P256 / classic TLS) | S1 | — |
| S1 | Dual-Write/Dual-Read preparation: old and new envelopes decrypted in parallel; new writes use the new envelope | S0, S2 | S0 |
| S2 | Canary: 1% of traffic/keys on hybrid | S1, S3 | S1 |
| S3 | Staged expansion 5% → 25% → 100% (gate: error rate, latency, verification pass) | S2, S4 | S2 |
| S4 | Hybrid-AND only (classic-only negotiation refused) | S3, S5 | S3 |
| S5 | Stabilisation · legacy-key destruction gate (destroy only after 100% verification) | — (destruction in Stage 5) | S4 |

The DB-single-layer five-state machine and crash-safe rollback are reported in the Information Systems companion (`INFOSYS-D-26-01453`) and are **cited, not re-reported** here.

### 3.4 Stage-4 fault-injection matrix

| ID | Fault | Tool | Layer | Measured |
|---|---|---|---|---|
| F1 | Packet loss 1% / 5% / 10% | `tc netem loss` | Network (LB↔app↔DB) | error rate, RTO, RPO |
| F2 | Delay 50/200 ms + jitter | `tc netem delay` | Network | p95 latency, timeouts, rollback |
| F3 | App process kill during backfill/cutover | `kill -9` / container stop | Application | restart, rollback, RPO |
| F4 | TLS handshake interruption / mass client disconnect | client kill, connection reset | Transport (TLS) | renegotiation, session refusal, availability |
| F5 | DB connection reset / restart | pg container restart / `pg_terminate_backend` | DB | transaction errors, RPO, RTO |
| F6 | Key token (SoftHSM2) temporarily unavailable | process stop / slot error injection | Key layer | fail-closed behaviour, recovery |
| F7 | 1-byte tamper of a stored envelope | script | Data | tamper detection, quarantine, rollback |
| F8 | Key rotation concurrent with cutover | orchestrator | Key/transition | state consistency (exploratory; reported separately, not part of the 140 primary runs) |

### 3.5 Stage-5 six-state key lifecycle mapping

| Guide-C six states [C p. 79] | Meaning (summary) | Current three-state manager | Mapping / transition rule |
|---|---|---|---|
| pre-activation | Created/registered, not yet usable | (new) | Immediately after creation; no encrypt/decrypt before transition to active |
| active | In use (encrypt/sign) | `active` | At most **one** active key per purpose; within cryptoperiod |
| suspended | Temporarily paused (rotation, fault, suspicion) | (new) | No new encryption; decrypt only if needed; temporary during rotation/rollback |
| deactivated | No new use; retained for decrypt/verify | `decrypt_only` | Legacy-data decryption allowed until re-encryption/verification completes |
| compromised | Compromised (or suspected) | (new) | **Immediate transition** [C p. 81, 129], immediate rotation, notify relying parties, audit record |
| destroyed | Destroyed (irrecoverable) | `retired` (after destruction confirmed) | Only after 100% re-encryption verification; DTS-2 procedure [C p. 105–106] |

Guide-C requirements implemented: key validity periods [C p. 64 Table 10] as a policy table (short cycles in the testbed to measure rotation); **RPL-1** [C p. 132] (`rotate_key(v1→v2)`, re-wrapping, legacy-data re-read, notification event); **AUD-1** [C p. 119] (SHA-256 hash-chained audit log covering every six-state transition); 26-subcategory gap checklist [C p. 88] auto-filled with human-confirmation items kept separate.

### 3.6 Stage-6 audit report — five items and automated criteria

| Guide-B2 item [B2 p. 201] | Guide detail [Tables 33–36] | Automated collection / decision | Pass criterion (pre-registered) |
|---|---|---|---|
| ① Performance | key generation/exchange time, TLS handshake, throughput, packet/message size growth, IP fragmentation, memory/CPU [p. 205–206] | auto-generated table from E3/E4/E5 raw data | pre-registered thresholds met (error rate, hybrid success, downgrade 0) |
| ② Interoperability | intra-institution, inter-institution, standard browser/client compatibility, certificate validation (OCSP/CRL), security-device traversal [p. 207]; A Table 35: firewall/IPS/LB/proxy path [A p. 54] | automatic recording of testbed paths (LB/proxy/firewall) and client matrix | all tested paths/clients pass; failures listed explicitly |
| ③ Fault response [p. 208] | fault scenarios, detection, rollback, recovery | automatic summary of E4 fault matrix | RPO 0, rollback 100%, RTO criterion met |
| ④ Operational procedure [p. 209] | certificate renewal, HSM key management, monitoring, logs, staff awareness | automatic attachment of rotation/audit-log/monitoring evidence + human-confirmation checkbox | required procedure evidence present (with human sign-off) |
| ⑤ Legacy data processing [p. 210–211, Table 41 p. 237] | in transit, signature, legacy cert/key, code signing, stored-data re-encryption **4 steps: decrypt → re-encrypt → hash-match verification (compare original hash) → follow-up** | re-encryption pipeline log, hash comparison, (LTV) signature items | SHA-256 match 100%, evidence for each of the 4 steps |

Report artefacts: `audit_report.json` (machine-readable), `report.md` (human-readable: 5-item check table, figures, evidence links, limitations, signature), `manifest_sha256.txt`, `regulatory_mapping.json`. Every numeric field carries the raw-file SHA-256 and commit SHA. Failed/incomplete items are marked `not_met`, never hidden.

### 3.7 Failure-mode taxonomy (response to "all problems during migration")

| # | Failure mode | Detection stage | Response (pass gate) |
|---|---|---|---|
| 1 | Inventory miss (hidden crypto asset) | Stage 1 P/R, human review | O1 accuracy/limitation statement, S3/S4 cross-check |
| 2 | Priority misjudgement (HNDL high risk under-rated) | Stage 2 special rule ①3+②3 | O2 escalation review, re-assessment |
| 3 | Silent classic fallback (downgrade) | Stage 3 negotiation log | O3 hybrid-AND enforcement, classic sessions 0 |
| 4 | Outage/fallback from MTU/fragmentation | Stage 3 MTU measurement | O3 MSS adjustment, path testing |
| 5 | Canary local error spread | Stage 3 canary gate | O3 latency/error threshold before expansion |
| 6 | Process/node failure during cutover | Stage 4 F3/F4/F5 | O4 automated rollback, RPO 0 |
| 7 | Missing or unverified rollback plan | Stage 4 pre-check | O4 cutover refusal 100% |
| 8 | HSM/key token unavailable | Stage 4 F6, Stage 5 | fail-closed, recovery procedure |
| 9 | Illegal key state transition / dual active | Stage 5 model checker | O5 illegal transition rejection 100% |
| 10 | Cryptoperiod expiry / missed rotation | Stage 5 policy engine | O5 cryptoperiod, RPL-1 |
| 11 | Audit-log tamper / omission | Stage 5 hash chain | O5 AUD-1, tamper detection 100% |
| 12 | Legacy-key destruction before verification / data loss | Stage 5 DTS-2 gate | O5 destroy refused until 100% re-encrypted |
| 13 | Missing/unreproducible audit evidence | Stage 6 report | O6 five items auto-filled, SHA-256, regeneration hash |
| 14 | Misread regulatory/guide conformance | Stage 6 regulatory_mapping | per-clause evidence links + human confirmation |

---

## 4. Pre-registered experiments E1–E6

### 4.1 E1 — Stage-1 scanner on a new held-out v4 corpus (PENDING) — plus cited P1f v3 baseline

**Question.** After P1g recall refinement, does the frozen scanner meet the pre-registered accuracy criteria on a new, non-overlapping held-out v4 corpus?

**Status and provenance.** `PENDING`: the held-out v4 corpus was collected and metadata-screened only (no clone, scan, sample, or score) under the frozen protocol `exp/public_eval_20261231/p1g_holdout_v4/holdout_v4_protocol.md` on branch `exp/e4-p1g-recall-v4` @ `6eb4ae263d151be28dac3d29ad8638bae5692f9b`. The single blind evaluation is executed on the laptop CPU (`run_p1g_v4_laptop.py`) and is not yet run at freeze time. This Q1 protocol **adopts the P1g v4 protocol verbatim** (same scanner, corpus, sampling, seeds, gates) and will import its sealed result JSON only by commit SHA and file hash; **no rule, guard, filter or threshold change is allowed**.

**Frozen P1g scanner.** `poc/src/scanner.py` with `include_extended_rules=True, include_p1e_guards=True, include_p1f_guards=True, include_p1g_guards=True` (P1g `e4-p1g-v1`), SHA-256 `463d2bb9aef5994007a01d84da5ef3a3dde62975ff10332614b8ec80d5b2e0bd`.

**Corpus.** 20 new public repositories (10 Python + 10 Java), repository- and owner-level non-overlap with all 108 repositories used by E4-P1 (20), P1b (20), P1c (20), P1d held-out (16), P1e held-out v2 (16), P1f held-out v3 (16); `pushed:>=2025-12-31`, license present, not archived, not fork; pinned default-branch HEAD commit SHA per repository; bias exclusion (crypto library/implementation, test-vector/CTF/writeup collections, specs/IaC/meta-tools); size caps 300 MiB / 6,000 in-scope files pre-clone, 6,000 files / 50 MiB re-checked post-clone with pre-registered substitution. Reference totals of the sandbox verification run: 20 repos, 9,384 files scanned, 332 occurrences, 8 P1g-added occurrences (all `P1G1_aes_cbc_cipher_init`); the laptop run must reproduce the four deterministic artefact hashes in `expected_hashes_holdout_v4.json`:

| Artefact | Expected SHA-256 (laptop must match) |
|---|---|
| `occurrences_holdout_v4.json` | `cbff06d8b1d7ac7bd79c2a0aa0d656c9ea594bc53f43973bacf664aafdb61643` |
| `files_scanned_holdout_v4.json` | `72e3ff484807d2c62f61f1d1bca0a08f3b926be06daa4490d2858d2d06c79119` |
| `precision_sample_holdout_v4.json` | `529ea382784094e2a218023e2d268354d8c085856533697eb779e975669e31fa` |
| `recall_candidates_holdout_v4_blind.json` | `070f24ee5585516688fadb47fff6564811e22a21343647a941c44182cfe0a279` |

A MISMATCH is reported as a mismatch, never hidden.

**Measurement design (pre-registered, unchanged from P1g v4).**
- Precision: population = all v4 occurrences, sorted by `(repo, file, line, rule_id)`; sample n = min(100, N) under repository-stratified sampling, cap `ceil(0.10 × n)` = **10 items per repository** (v3 used 20). Each sampled item is judged blind by a single LLM judge against the sealed sample (scanner output opened only after the blind verdicts are sealed).
- Recall: 100 blind-listed usage sites from a repository-stratified file sample, cap 10 files per repository, judged blind; recall = detected / usage sites.
- Secondary (pre-registered): repository-dispersion of precision (top-5-repository share of sample items, reported), and Cohen's κ from a two-reviewer cross-check of a 100-item sub-sample (human agreement reported; single-reviewer κ reported with the limitation stated).
- Seeds and sealing: seeds as fixed in the P1g v4 protocol; blind verdicts sealed (`sealed_blind_manifest_v4.json`) before scoring. **v3, v2, P1d held-out and dev are in-sample for P1g and are not used as validation figures.**

**Pre-registered thresholds (primary):** precision **≥85%**, recall **≥70%** on v4 (Wilson 95% CI reported). **If a threshold is not met, the manuscript makes no scanner-accuracy claim and reports the miss as a miss.**

**Cited baseline — P1f v3 (COMPLETED prior, 2027-01-01; not re-reported as new).** Frozen P1f scanner SHA-256 `40f9df1a8240623734d15b5da92734a966a21404f32f932d438b26f48d698ed4` (`include_extended_rules=True, include_p1e_guards=True, include_p1f_guards=True`, P1f guards `e4-p1f-v1`), 16-repo held-out v3 corpus (7,020 eligible files, 61.0 MB copied, 6,636 files scanned, 111 occurrences), single blind evaluation: **precision 98.0% (98/100; Wilson 95% CI 93.0–99.4%)**, **recall 90.5% (86/95; Wilson 95% CI 83.0–94.9%)**, gate PASS; deterministic summary SHA-256 `fd3e94129b0c892437d5ab681e7b5fb93f359a440628ba73965b20590b968ca1`; the P1f in-sample re-evaluation deterministic summary (cross-machine reproduced on the laptop) was `a6f177e7f051bbe4a07a012c1878a4780b061fab330f5410d094cfee2dfd5b57`. Stated limitations of v3: single LLM judge; the top-5 repositories held 82 of the 100 precision sample items; the corpus is small (111 occurrences; star floors lowered to 25/50) and not directly comparable to earlier rounds. Negative history reported alongside: P1c 63.0% / 51.9% (63/100; 96/185), P1d held-out 81.0% / 80.4% (81/100; 78/97), P1e held-out v2 70.0% / 62.3% (70/100; 33/53).

### 4.2 E2 — CBOM → B2 nine-indicator scorecard adapter (PLANNED)

**Question.** Does the adapter reproduce the Guide-B2 nine-indicator rules exactly?

**Target data.** 30 asset profiles derived from the testbed assets and public data, covering all four priority groups, the special rule (①3+②3), and root-CA boundaries.

**Environment.** Sandbox / PC, pure Python, no LLM. **Repetitions:** one full pass + two manual re-scorings.

**Adapter rules (from Guide B2 p. 154–157, Tables 21–22):**

| # | B2 indicator | Weight | Input field (CBOM/asset metadata) | Rule |
|---|---|---:|---|---|
| ① | Data importance | 3 | data class (PII/sensitive/general), regulatory tag | 3/2/1 |
| ② | Protection period | 3 | retention years | ≥10 y = 3 · 3–10 y = 2 · <3 y = 1 |
| ③ | External exposure | 3 | internet direct / partial / closed | 3/2/1 |
| ④ | Impact | 3 | business/customer/regulatory impact | 3/2/1 |
| ⑤ | Inter-institution linkage | 2 | linked institutions, shared certificates, external links | max 2 |
| ⑥ | Vendor dependence | 2 | commercial product / vendor support dependence | max 2 |
| ⑦ | Core trust infrastructure | 2 | root CA, certificate system, HSM and similar shared trust | max 2 |
| ⑧ | System replacement plan | 3 | replacement in 1–3 y = 3 · 4–7 y = 2 · ≥8 y/deprecated = 1 | max 3 |
| ⑨ | Migration difficulty | 2 | code change volume, dependencies, downtime constraint | max 2 |
| **Total** | | **5–23** | Four groups: 1st 19–23 · 2nd 14–18 · 3rd 8–13 · 4th ≤7 | Special rule: ①3 + ②3 triggers separate escalation review regardless of total; annual / change-triggered re-assessment; root CA / e-signature certificate systems handled separately |

Missing or ambiguous fields are conservatively escalated upward and flagged `needs_review=true`, with the resolution recorded.

**Pre-registered thresholds:** adapter total score and priority group **match 30/30 (100%)**; boundary cases 100%; missing-field handling recorded. **Baseline:** manual scoring from the B2 source text (two re-scorings); simple WSPT order (comparison only). The adapter contract from `priority_scorecard.json` to the existing planner module is checked end-to-end; planner optimisation figures are not re-claimed (ANOR companion).

### 4.3 E3 — Hybrid-AND zero-downtime cutover, downgrade rejection, MTU (PLANNED)

**Question.** Does hybrid-AND zero-downtime cutover work on the real stack and block downgrade 100%?

**Testbed (Docker).** Nginx/HAProxy (TLS 1.3 hybrid) · PostgreSQL 16 · Dual-Read application · SoftHSM2 (PKCS#11) · proxy/firewall path · `tc netem`.

**Environment.** Home-PC Docker (after the `open_pen_test` E3b job completes; outside 18:00–19:30 KST) or laptop Docker if available — recorded in `repro_manifest.json`. Images pinned by digest.

**Repetitions and sample sizes (pre-registered).**
- Normal hybrid connections: **≥1,000**.
- Downgrade attempts: **≥12 attack/misconfiguration variants × 20 connections = 240**, covering: ① classic-only client ② supported-group tampering/removal ③ misconfigured intermediary proxy/firewall ④ missing PQC signature ⑤ wrong key share/parameters ⑥ renegotiation inducement ⑦ certificate validation path error (OCSP/CRL) ⑧ MTU fragmentation-induced fallback, plus additional variants fixed in the E3 runbook before execution.
- Canary: 1% → 5% → 25% → 100% × **5 repetitions**.
- MTU: 1500 / 1280 / 9000.

**Primary metrics and pre-registered thresholds:**
- downgrade attempts rejected **240/240**;
- classic-only sessions **0**;
- normal hybrid negotiation success **≥99%**;
- invariant checks **100%**;
- latency p50/p95, overhead, packet/message size growth, and IP fragmentation reported at MTU 1500/1280/9000 (MSS adjustment and RFC 9242/9370 device review recommendations stated from data only).

**Baselines / controls:** classic TLS 1.3 + RSA-2048 envelope baseline; classic-only client (attack arm). Downgrade refusal produces an alert and an audit-log entry (100%).

### 4.4 E4 — Rollback-plan enforcement + cross-layer fault injection (PLANNED)

**Question.** Under rollback-plan enforcement and cross-layer fault injection, do RPO 0 and automated rollback hold?

**Testbed.** Same Docker testbed as E3, plus fault injection F1–F7 (§3.4).

**Repetitions (pre-registered).** **7 fault types (F1–F7) × 20 runs = 140 runs**; any staged reduction must be fixed before execution and reported as such. F8 is exploratory and reported separately. Response arm: 10/10 cutover requests without a valid rollback plan must be refused.

**Primary metrics and pre-registered thresholds:**
- **RPO = 0** on every attempt (committed writes lost = 0);
- automated rollback success **100%**;
- **RTO p95 ≤ 5 s** (application availability recovery; per-scenario start/end definitions fixed in the E4 runbook before execution; p50/p95 reported);
- invariant (SHA-256 exhaustive) pass rate **100%**;
- cutover without rollback plan refused **10/10**.

**Baselines / controls (re-measured on the new testbed, not reused from companion):** table-lock batch re-encryption arm (downtime incurred) and the "no plan" control arm. Companion IS PostgreSQL-16 numbers (RPO 0; worst-case RTO median 574.957 ms; 128-state checker, unreadable 0 with guard, 48 without; batch downtime median 10,167.077 ms) are cited from the companion only and are **not** reported as results of this manuscript. Missing a threshold is reported as a miss.

### 4.5 E5 — Six-state key lifecycle, rotation, audit log (PLANNED)

**Question.** Do the six-state key lifecycle, rotation and audit log satisfy the Guide-C requirements?

**Target.** Extended key manager (SoftHSM2 PKCS#11) + model checker + hash-chained audit log (`audit_chain.jsonl`).

**Environment.** Sandbox / Home PC (CPU). **Repetitions:** exhaustive finite-abstraction model check; rotation drills **3×** under load; compromise drill **1**; exhaustive illegal-transition tests.

**Primary metrics and pre-registered thresholds:**
- all reachable states legal (**illegal visible states 0**);
- illegal transitions rejected **100%**;
- audit chain verification **100%**, tamper detection **100%**;
- rotation + re-encryption verification **3/3 (100%)**;
- destroy refused until verification complete **100%** (DTS-2 gate);
- cryptoperiod policy table enforced (RPL-1 notification event emitted).

**Baselines / controls:** existing three-state mapping (contrast); guard-removed arm exposing illegal states. These are the new six-state measurements; no DB-layer transition result is re-reported.

### 4.6 E6 — Automated five-item audit report and tamper detection (PLANNED)

**Question.** Is the five-item audit report auto-generated, reproducible, and tamper-evident?

**Target.** E3–E5 artefacts + testbed. **Environment:** sandbox / Home PC (CPU). **Repetitions:** **2 regenerations**.

**Primary metrics and pre-registered thresholds:**
- **5/5 items** filled with required fields;
- Guide-C 26-subcategory automated-evaluation coverage reported (auto-evaluated vs human-confirmed split; target ≥90% auto-evaluable, reported as measured);
- regeneration deterministic summary hash **identical** across the 2 regenerations;
- tamper detection **100%** (1-byte change);
- generation time and manual-effort saving reported as an estimate only.

**Baseline:** manual template preparation time (estimate only). Failed/incomplete items are reported as `not_met`.

**E7 (optional, re-cited only).** UCI Online Retail 10,000 records and CCADB 4,759 certificates are the SCICO companion's sealed public measurements; they are used here only as Stage-1/Stage-6 demonstration inputs and are never counted as new contributions or new figures.

---

## 5. Pre-registered criteria summary (verbatim for abstract/protocol)

| ID | Primary thresholds | Reported statistics |
|---|---|---|
| E1 | precision ≥85%, recall ≥70% on new held-out v4 (gate = P1f gate) | point estimate + Wilson 95% CI; secondary: repository-dispersion of precision, Cohen's κ |
| E2 | 30/30 (100%) B2 rule match + boundary cases 100% | match table; missing-field log |
| E3 | downgrade rejected 240/240; classic-only sessions 0; hybrid success ≥99%; invariants 100% | latency p50/p95, overhead, MTU fragmentation results |
| E4 | RPO = 0 every attempt; rollback success 100%; RTO p95 ≤ 5 s; invariants 100%; no-plan cutover refused 10/10 | RTO p50/p95 distribution; rollback and error rates |
| E5 | illegal transitions 0 (model check); illegal-transition rejection 100%; audit chain verify 100%; tamper detection 100%; rotation 3/3 verified 100%; pre-verification destroy refused 100% | reachable-state/transition counts; drill logs |
| E6 | 5/5 items filled; regeneration hash identical; tamper detection 100%; C-26 coverage reported | coverage ratio; generation time (estimate) |

**Statistical plan.** Proportions with Wilson 95% CI; performance latencies: 5 repetitions → median, IQR, CV; fault injection 20 runs per scenario → per-scenario RTO p50/p95 distribution; where multiple comparisons are made, Holm correction. No p-variate threshold tuning: criteria above are fixed at freeze. Non-significant or failing outcomes are reported as such.

---

## 6. Reproducibility and sealing rules

### 6.1 Sealing checklist (copy at each experiment start)

- [ ] Protocol frozen (this commit SHA recorded); seeds fixed; §8 change log open.
- [ ] Scanner SHA-256 frozen (no edit); rule changes only on a new branch with unit tests.
- [ ] `repro_manifest.json`: OS, Python version, Docker image digests (3–4 images), OpenSSL / Nginx / HAProxy versions, PostgreSQL version, SoftHSM2 version, host load, start/end timestamps.
- [ ] Corpus/data: URL, version and SHA-256 committed only; large raw data not committed.
- [ ] `SHA256SUMS_q1_e2e.txt`: hashes of all artefacts · `deterministic_summary_sha256` · 2-run identity (E4, E6).
- [ ] Cross-machine reproduction: laptop ↔ sandbox (deterministic summary hashes must match; line-ending differences recorded as differences, not smoothed over).
- [ ] Commits/tags: only `exp/q1-e2e-*`; `main` and `paper/*` untouched; `exp/e4-p1f-fp-recall-v3` and `exp/e4-p1g-recall-v4` untouched.
- [ ] Negative/failed results and deviation reasons written verbatim into the report.

### 6.2 Rules

1. Protocol (questions, metrics, thresholds, samples, seeds, stopping/exclusion rules) is frozen **before** data. Every number is quoted only from committed JSON raw artefacts; estimates/measurements not taken are labelled.
2. Failures and missed thresholds are reported as failures; thresholds are never changed post hoc.
3. Code, scripts and raw JSON are committed on the `exp/q1-e2e-*` branch with `SHA256SUMS_*.txt`, deterministic summary hashes, Docker image digests and dataset hashes. `main` and `paper/*` stay frozen.
4. Performance experiments: **5 repetitions** (median, IQR, CV). Fault injection: **20–30 runs per scenario** (140 primary runs in E4). Proportions: **Wilson 95% CI**. Multiple comparisons: **Holm** correction where applied.
5. Scanner and policy code are SHA-256 sealed before evaluation; blind verdicts are sealed (`sealed_blind_manifest_*.json`) **before** the scanner output is opened, then scored.
6. Every numeric field in the Stage-6 report carries the raw-file SHA-256 and commit SHA.

### 6.3 Execution environment split — Laptop CPU vs Home PC

| Environment | State / constraint at freeze | Assigned experiments |
|---|---|---|
| **Laptop** (Windows 11, CPython 3.13.4, CPU) | Empty at freeze (P1g v4 scan pending). Prior cross-reproduction experience (P1d, P1f) | **E1** v4 clone + scan (CPU/network, tens of minutes); E2 (pure Python) if needed; small smoke runs of E3–E6 if Docker Desktop is confirmed |
| **Home PC** (Windows 11, 12 logical cores, Docker Desktop, `postgres:16-alpine`) | At freeze, the `open_pen_test` E3b drift B* job is running (~20 h; expected completion 2027-01-03 05:00–06:00 KST) → **no concurrent heavy runs**. Daily 18:00–19:30 KST is the manual stock local-LLM slot → **avoid** | After E3b completion: **E3, E4, E5, E6** Docker testbed main runs. Start 09:00–17:00 or after 19:30 KST. CPU affinity pinned; host load recorded |
| **Sandbox / PC light** | No LLM | E2, E5 model checker, E6 report regeneration, E1 blind-verdict sealing and scoring (before opening scanner output) |

**Concurrency rule.** During performance/latency measurements (E3, E4) no other heavy job runs; host load (CPU utilisation, uptime) and run timestamps go into `repro_manifest.json`. Hybrid TLS 1.3 support (OpenSSL 3.5+/oqs-provider with Nginx/HAProxy) is unverified at freeze and is confirmed at M0; if unavailable, the finding and the workaround/testbed revision are recorded in §8 before any E3 data are collected.

---

## 7. Deviation and amendment log

*(Empty at freeze. Every deviation from this protocol is appended with date/time, commit SHA, reason, and whether it occurred before or after observing data.)*

| # | Date (KST) | Section | Change | Reason | Data observed before change? | Commit SHA |
|---|---|---|---|---|---|---|
| 1 | 2027-01-02 | §4.3 E3 testbed (initial lightweight build) | First E3 execution uses a lightweight TLS endpoint testbed (OpenSSL 3.5.10 `s_server`, alpine:3.22, Docker; hybrid endpoint + 4 variant endpoints; 1,000 hybrid per MTU × MTU 1500/1280/9000; 12 variants × 20 = 240 downgrade attempts). Nginx/HAProxy front, PostgreSQL 16, Dual-Read app, SoftHSM2/PKCS#11, `tc netem`, and the canary sweep 1→5→25→100% × 5 are deferred to the full E3 stack run. E2 unchanged (30-profile adapter + planner contract). | Laptop Docker is available in parallel while the home PC runs `open_pen_test` E3b; TLS hybrid-AND negotiation, downgrade rejection and MTU are measured first. E3 live data not yet observed. | No (before any E3 data) | 0b8aed022f65b9042c338a07e0810b6df67a5c87 |
| 2 | 2027-01-02 | §4.4 F1/F2 execution environment | The Docker-internal `tc qdisc add ... netem` probe was executed before F1/F2 and returned `Specified qdisc kind is unknown`; all registered F1/F2 runs therefore use the declared userspace TCP fault proxy. The 7×20 sample, thresholds, and metrics are unchanged. | Docker Desktop WSL2 kernel does not expose `sch_netem` in the client namespace; the fallback is explicitly required by the task and is recorded in E4 JSON. | No (probe was before E4 primary F1/F2 data) | 4fc7d9e |
| 3 | 2027-01-02 | §4.4 testbed scope | E4 measures the available lightweight E3 OpenSSL 3.5 hybrid endpoint together with the real PostgreSQL 16 and Dual-Read app. Nginx/HAProxy fronting and TLS termination directly in the Dual-Read app were not measured; no E4 threshold or scenario definition changed. | The available E3 testbed is the lightweight endpoint build documented in row 1; the limitation is disclosed in `results_e4_full.json` and `E4_RUNBOOK.md`. | No (before E4 primary data) | 4fc7d9e |

---

## 8. Frozen references (commits, hashes, versions at freeze)

| Item | Value |
|---|---|
| Repository / branch / base commit | `leeyonsei78/qmigrate_poc` · `exp/q1-e2e-zero-downtime` · base `exp/e4-p1f-fp-recall-v3` @ `bd07d5b64860d8e80792134ed6fe53ebb041c841` |
| Blueprint | `documents/pqc_q1_zero_downtime_blueprint_20270102.md` — SHA-256 `73fef207d18fadb453af6323b8e16b4a81110a31bcd56f24723a7f40dbc5bc2d` |
| P1f held-out v3 (prior, COMPLETED) | scanner SHA-256 `40f9df1a8240623734d15b5da92734a966a21404f32f932d438b26f48d698ed4`; deterministic summary `fd3e94129b0c892437d5ab681e7b5fb93f359a440628ba73965b20590b968ca1`; results commit `bd07d5b`; branch `exp/e4-p1f-fp-recall-v3` |
| P1f in-sample re-evaluation (cross-reproduced on laptop) | deterministic summary `a6f177e7f051bbe4a07a012c1878a4780b061fab330f5410d094cfee2dfd5b57` |
| P1g v4 (PENDING, protocol frozen) | branch `exp/e4-p1g-recall-v4` @ `6eb4ae263d151be28dac3d29ad8638bae5692f9b`, scanner SHA-256 `463d2bb9aef5994007a01d84da5ef3a3dde62975ff10332614b8ec80d5b2e0bd`, protocol `exp/public_eval_20261231/p1g_holdout_v4/holdout_v4_protocol.md`, expected hashes `expected_hashes_holdout_v4.json` |
| Companion IDs | `INFOSYS-D-26-01453` (IS) · `SCICO-D-26-01176` (SCICO) · `ANOR-D-26-05425` (ANOR) · JNSM v2 `34d1be24…` |
| Target journal | JNCA, Elsevier, ISSN 1084-8045 / 1095-8592 · Editorial Manager `editorialmanager.com/jnca` · subscription route no fee (OA APC USD 3,080) |

*End of protocol v1.0 (frozen 2027-01-02).*
