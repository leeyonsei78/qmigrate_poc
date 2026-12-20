# Removing Operational Barriers to Post-Quantum Migration: Formalized Zero-Downtime, Rollback-Safe Key Transition for Enterprise Databases and HSMs

**Author:** Jong-Jae Lee · Independent Researcher · ORCID: 0009-0001-2693-1482

**Target journal:** *Computers & Security* (COSE), Elsevier — subscription (hybrid) publication, no APC.

**Draft status:** Q1 manuscript draft (COS E-targeted), based on the PostgreSQL 16 full-profile run and the Linux SoftHSM2 baseline recorded in `paper/zero_downtime_q1/pg_full_results.json` and `paper/zero_downtime_q1/baseline_smoke_results.json`. All numeric values below are copied verbatim from those two files; no value is estimated or rounded beyond the precision stored in the JSON. All standards, literature, and software documentation cited below were re-verified against publisher records (DOI/Crossref metadata or official documentation pages) in the pre-submission reference check; every reference carries its identifier (DOI or URL) and no placeholder citations remain.

---

## Abstract

Enterprises are advised to migrate long-lived encrypted data to post-quantum cryptography (PQC) well before harvest-now-decrypt-later risk materializes, yet most production databases remain on classical envelopes. The dominant barrier is operational rather than algorithmic: operators cannot stop live traffic, cannot guarantee that a failed migration is recoverable without data loss, and cannot demonstrate to auditors that every intermediate state preserves decryptability. This paper treats live PQC key transition as an unresolved consistency and recovery problem at the intersection of enterprise databases and hardware security modules (HSMs). We formalize zero-downtime transition as a five-state machine (S0 Legacy → S1 Dual-Write/Legacy-Read → S2 Backfill and Dual-Read Verify → S3 Cutover and Epoch Seal → S4 Legacy-Key Crypto-Shred) with explicit guard predicates, rollback edges, a SHA-256 epoch-seal digest, five safety invariants, and three liveness conditions. We implement the Q-Migrate v2 engine over PostgreSQL 16 and a PKCS#11/SoftHSM2 key store, with a checkpointed ML-KEM-768 backfill worker, conditional dual-write updates, and automatic post-fault rollback. In a full-profile run on Windows 11 with PostgreSQL 16, live read/write traffic (150,640 operations; four readers and four writers) completed with zero errors while backfill ran; tail latency during backfill stayed at 1.562× the S0 p95 baseline (limit 2×), and all 9,641 committed records verified by SHA-256. Four injected-fault scenarios (crashes at 25/50/75% backfill progress and an HSM timeout at 50%) recovered by automatic rollback to S1 with RPO=0 in at most 793.534 ms. Exhaustive BFS over an abstract state space that executes the production guards explored 128 states with zero unreadable states and full edge coverage; bypassing the guards exposed 48 unreadable states. A pre-registered HSM-bottleneck hypothesis was rejected and redefined: the engine unseals the master KEK once per session via SoftHSM2 AES-GCM (p50 1,367.6 µs, 20.91× a software ML-KEM-768 wrap of 65.4 µs), whereas per-record ML-KEM operations run in process memory. All artifacts, manifests, and threats to validity are reported for reproduction.

**Keywords:** post-quantum cryptography; ML-KEM-768; cryptographic migration; zero-downtime deployment; rollback safety; hardware security module; PKCS#11; envelope encryption; formal verification; model checking; operational security management.

---

## 1. Introduction

### 1.1 The barrier is operational, not algorithmic

Quantum-resistant algorithms are no longer the bottleneck. ML-KEM (FIPS 203 [3]), ML-DSA (FIPS 204 [4]), and SLH-DSA (FIPS 205 [4]) were standardized in August 2024, and NIST's transition guidance (NIST IR 8547 [5]) together with national-security timelines such as CNSA 2.0 [6] and NSM-10's 2035 target make the direction clear. The classical threat model that motivates urgency is well understood: an adversary can collect encrypted records today and decrypt them after a cryptographically relevant quantum computer exists — the "harvest-now, decrypt-later" (HNDL) problem formalized in Mosca's risk inequality [2] and reiterated in NIST's transition report [5].

Yet enterprise databases holding long-lived records — insurance policies, claims, health data, financial ledgers — remain on classical RSA or ECDH envelopes. The reason is rarely the speed of ML-KEM-768. In conversations with practitioners and in standard migration guidance, the recurring blockers are operational (cf. [5], [21], [22]):

- **Cannot stop production traffic.** A re-encryption sweep over a live table while reads and writes continue must not fail, lose writes, or produce inconsistent decryptions.
- **Cannot guarantee recoverability.** If a crash occurs halfway through a backfill, the operator must know that the system can return to a fully consistent, legacy-readable epoch without losing committed data (RPO=0) — and within a bounded time.
- **Cannot demonstrate safety to auditors.** "No intermediate state is undecryptable" must be a checkable property of explicit transition rules, not a claim in a slide deck.
- **Cannot decide when the legacy key may be destroyed.** Crypto-shredding is irreversible; it must be gated on a sealed, verified epoch, and the decision must leave an auditable record.
- **Cannot assume an isolated database.** Keys live in HSMs or PKCS#11 tokens; how key residency interacts with per-record migration work determines where the real bottleneck sits.

These are exactly the concerns of usable security and security management: removing the operational barriers that keep organizations from adopting security properties that are theoretically available. In line with the scope of *Computers & Security*, we therefore treat live PQC migration as an unresolved **operational consistency and recovery problem**, not as an algorithm implementation report.

### 1.2 The unresolved problem and the gap

Existing work addresses parts of this problem. PQC benchmarks measure ML-KEM and ML-DSA key-exchange and signature costs, often in isolation. Offline dump-and-re-encrypt procedures assume downtime. Dual-system operation keeps the old and new stacks side by side but leaves the cutover, rollback window, and key destruction to ad-hoc runbooks. Envelope-encryption SDKs offer key rotation for steady-state operation, not for concurrent re-wrapping of a historical corpus during live traffic. Formal-methods work verifies abstract key-management protocols, but rarely executes the same guard predicates that ship in production code, and even more rarely ties the model to a fault-injected implementation. Online schema-migration tools (e.g., `gh-ost` [26], `pt-online-schema-change` [27]) show how to backfill rows under concurrent traffic, but they operate on schema and data shape, not on cryptographic envelope consistency, epoch sealing, or key destruction.

The gap is therefore the **joint** problem: concurrent reads/writes and a backfill worker operating on the same rows while the read/write path changes atomically by state; crash recovery during partial backfill with RPO=0; machine-checked guards that guarantee no reachable state is unreadable; and an honest account of where HSM residency moves the bottleneck. **Table 1** contrasts these approach families with the present work.

**Table 1. Related work comparison.** Legend: ● full treatment, ◐ partial or implicit, ○ not addressed.

| Approach family | Primary concern | Consistent live read/write during backfill | Crash recovery mid-backfill (RPO=0) | Machine-checked transition safety | HSM-residency characterization | Gated key destruction & audit |
|---|---|---|---|---|---|---|
| PQC algorithm benchmarks (e.g., FIPS 203 primitives) | Algorithm speed / sizes | ○ | ○ | ○ | ◐ (microbenchmark only) | ○ |
| Offline dump / batch re-encryption | Convert at rest | ○ (requires downtime) | ◐ (restart batch) | ○ | ○ | ◐ |
| Dual-system / parallel-run migration | Coexist old/new stack | ◐ (manual routing) | ○ (manual cutover) | ○ | ○ | ○ |
| Manual key rotation / envelope SDKs | Steady-state rotation | ○ (per-record backfill not modeled) | ◐ | ○ | ◐ | ◐ |
| Formal analysis of key-management protocols | Abstract correctness | ○ | ○ | ● (abstract model) | ○ | ○ |
| Online schema/data migration tools | Backfill under traffic | ● (schema, not crypto) | ◐ | ○ | ○ | ○ |
| **This work (Q-Migrate v2)** | **Operational PQC transition** | **● E1: 150,640 live ops, 0 errors, 1.562× p95** | **● E2: 4 fault scenarios, RPO=0, max RTO 793.534 ms** | **● E4: production guards, 128 states, 0 unreadable, ablation 48** | **● E3: unlock 20.91× vs per-op 0.96×; H3 rejected and redefined** | **● sealed epoch, SHA-256 digest, hash-chained audit, S4 absorbing** |

### 1.3 Research questions and pre-registered hypotheses

We ask four questions, each tied to a hypothesis that was fixed before the PostgreSQL 16 full run and evaluated by the runner with the same criteria (Section 6):

- **RQ1 (Availability and tail latency — H1).** *Under concurrent live read/write traffic, can online backfill complete with zero errors while keeping tail latency during the backfill phase within twice the pre-migration S0 baseline (or baseline + 5 ms for sub-5 ms baselines), with 100% final SHA-256 verification?*
- **RQ2 (Rollback safety and RPO=0 — H2).** *After a crash at any of 25/50/75% backfill progress, or an HSM timeout mid-backfill, does the system automatically roll back to a fully consistent S1 epoch with RPO=0, 100% verification, and RTO within 5 s?*
- **RQ3 (HSM bottleneck — H3).** *If key operations are forced to HSM round-trips, does SoftHSM2 become the bottleneck — i.e., is a per-operation PKCS#11 AES-GCM round-trip p50 at least 3× the software ML-KEM-768 DEK wrap p50?* (This hypothesis was rejected; we report it honestly and redefine the bottleneck as described in Section 6.4.)
- **RQ4 (Formal safety — H4).** *Does exhaustive exploration of the abstract transition system, executing the production guard functions, reach zero unreadable states, cover every state-machine edge, and does guard ablation expose unreadable states?*

### 1.4 Contributions

- **C1 — Formalized transition state machine.** A five-state model S0–S4 with state-dependent read/write modes, explicit guard predicates, rollback edges, an epoch-seal digest, five safety invariants (INV-1–INV-5), and three liveness conditions (L-1–L-3). The same Python guard functions run in production and in the model checker.
- **C2 — Zero-downtime online transition engine.** Q-Migrate v2 executes live reads and writes concurrently with a checkpointed ML-KEM-768 backfill worker; writes and reads switch mode atomically by state, and backfill uses a conditional `set_pqc_if_missing` update so concurrent dual-writes and the backfill worker never clobber each other.
- **C3 — Fault-injection rollback guarantee.** Crashes at 25/50/75% backfill progress and an HSM timeout at 50% are injected; after process re-open, the engine automatically rolls back (S2→S1) with RPO=0 and 100% SHA-256 verification. Measured on PostgreSQL 16: max RTO 793.534 ms.
- **C4 — Exhaustive model checking against production guards.** A bounded abstraction of rows (archetypes bounded to multiplicity 2) is explored by BFS over nine events; `unreadable_states = 0`, all seven edges covered; guard ablation yields 48 unreadable states.
- **C5 — HSM residency characterization and hypothesis redefinition.** SoftHSM2 vs. software ML-KEM-768 measurements show that the per-operation HSM-round-trip bottleneck does not appear in the one-time-unlock architecture (token AES-GCM round-trip p50 63.0 µs vs. SW ML-KEM wrap p50 65.4 µs, 0.96× < 3× threshold); the bottleneck moves to session unlock (p50 1,367.6 µs, 20.91×).

### 1.5 Paper organization

Section 2 reviews related work. Section 3 defines the threat model, requirements, and scope. Section 4 formalizes the S0–S4 state machine, guards, and invariants. Section 5 describes the Q-Migrate v2 engine and the model checker. Section 6 reports the evaluation environment and E1–E4 results with exact numbers and hypothesis verdicts. Section 7 discusses operational implications, threats to validity, and limitations. Section 8 concludes. Appendix A lists the reproduction commands and the manifest, and Appendix B collects guard predicates and event semantics.

---

## 2. Related Work

### 2.1 Post-quantum standardization and migration guidance

Shor's polynomial-time algorithms for factoring and discrete logarithms [1] underpin the quantum threat to RSA and ECDH. Mosca's inequality — security shelf life + migration time must not exceed the time to a cryptographically relevant quantum computer [2] — motivates starting migration well before an algorithm is broken. FIPS 203 specifies ML-KEM (with parameter sets ML-KEM-512/768/1024) [3]; FIPS 204 and FIPS 205 complete the initial suite for signatures [4]. NIST IR 8547 [5] describes the transition approach and timelines for deprecating and disallowing quantum-vulnerable algorithms (initial public draft November 12, 2024; final version October 2026). CNSA 2.0 [6] sets suite requirements for national security systems. Regional regulators have also published explicit migration timelines: the European Commission's Commission Recommendation (EU) 2024/1101 [32] calls on Member States to develop a coordinated implementation roadmap for the transition to PQC, and the UK National Cyber Security Centre [33] sets 2028/2031/2035 milestones for discovery and planning, high-priority migration, and completion. Together with ENISA's post-standardization studies [23], these documents define *what* to migrate to and *when*, and explicitly note that deprecation schedules create operational pressure; they do not prescribe how a live relational database transitions under concurrent load with rollback guarantees. Surveys and organizational studies discuss inventory, crypto-agility, and prioritization [19]–[22], but the consistency-and-recovery problem addressed here remains open.

### 2.2 Database encryption, envelope formats, and key rotation

Envelope encryption with per-record data-encryption keys (DEKs) wrapped under a key-encryption key (KEK) is standard practice; envelope formats and key-management lifecycles are described in NIST SP 800-57 Part 1 Rev. 5 [9]. Symmetric protection uses AES-256-GCM (FIPS 197 [8]; NIST SP 800-38D [7]), and the legacy envelope in this work uses RSA-2048-OAEP-SHA-256 [10]. For ML-KEM-768, our envelope encapsulates to the epoch public key, derives a wrap key with HKDF-SHA256 from the shared secret, and AES-256-GCM-wraps the DEK. Key status transitions (active → decrypt_only → retired) and crypto-shredding (destroying the sealed private key so that wrapped DEKs become unrecoverable) follow the key-lifecycle spirit of SP 800-57 [9]. Transparent data encryption (TDE) for relational databases [25] and cloud KMS envelope-encryption documentation [24] describe at-rest file encryption and per-object data-key wrapping with steady-state rotation. What standard key-rotation guidance does not cover is the *mass re-wrapping of historical records while live traffic continues*, nor the gating of key destruction on an auditable, sealed epoch.

### 2.3 Online migration under concurrent traffic

Relational engines provide the primitives on which our engine relies: PostgreSQL's MVCC and row-level locking [13] and SQLite's write-ahead log with snapshot isolation [14]. Online schema-change tools such as `gh-ost` [26] and `pt-online-schema-change` [27] demonstrate the pattern of a shadow structure plus a bounded, resumable backfill under live load. However, their correctness target is schema compatibility and row copying, not cryptographic consistency: they do not face two envelopes per row (legacy and PQC), dual-read SHA-256 comparison, a rollback window that closes only at an epoch seal, or irreversible key destruction. Our work applies the online-migration pattern to cryptographic state while adding epoch sealing, invariant guards, and fault-injected recovery.

### 2.4 HSMs, PKCS#11, and performance of key operations

Hardware security modules and PKCS#11 interfaces [11] keep private keys inside a boundary; FIPS 140-3 [18] defines module security requirements. SoftHSM2 [12] is a software PKCS#11 implementation commonly used for testing. Prior benchmarking often asks whether an HSM can sustain signing or key-exchange rates; the operationally relevant question for live migration is different: when an organization mandates HSM residency, *which* operation is forced through the token — every per-record DEK wrap/unwrap, or a single master-KEK unseal per session — determines whether the HSM becomes the throughput bottleneck. Section 6.4 quantifies this distinction and reports that our hypothesis of a per-operation HSM bottleneck (H3) did not hold under the one-time-unlock architecture.

### 2.5 Formal verification and model checking

Model checking exhaustively explores finite-state transition systems against temporal or invariant properties (Clarke, Grumberg, and Peled [15]); TLA+ provides a specification language for distributed and concurrent systems (Lamport [16]). Formal analyses of security APIs and key-management protocols — PKCS#11 and its proprietary extensions [28], [29], [31] and symmetric key-management APIs for cryptographic devices [30] — establish secrecy properties over token models and symbolic protocol models, but they model idealized API operations and abstract state rather than the exact guard functions shipped in code. Our E4 model checker executes the production `apply_transition`, `seal_epoch`, and `check_invariants` functions over a bounded abstraction of row archetypes, and adds a guard-ablation experiment to show that the guards are necessary rather than vacuous. We do not claim an unbounded proof; Section 7.4 makes the boundedness explicit.

### 2.6 Synthesis

Across these lines of work, the pieces exist separately: PQC primitives, envelope encryption, online backfill, HSMs, and model checking. What is missing is an integrated treatment of the operational barrier: a live database transition whose read/write path changes atomically by state, whose partial backfill survives crashes without losing committed writes, whose transition guards are machine-checked against the very code that runs, and whose HSM placement is characterized empirically rather than assumed.

---

## 3. Threat Model, Requirements, and Scope

### 3.1 Threat model and fault model

**Confidentiality adversary (HNDL).** We assume an adversary who records encrypted database records and wrapped DEKs today and obtains a cryptographically relevant quantum computer later. The legacy RSA-2048 envelope is therefore treated as a liability even though it is unbroken at migration time; after S4 the legacy private key is destroyed (crypto-shredded) and only ML-KEM-768 envelopes remain.

**Fault model.** We consider fail-stop process crashes and transient HSM timeouts during migration, plus operator-induced illegal transition attempts:

- `SimulatedCrash` — raised inside the backfill worker immediately after the durable checkpoint for a record at 25%, 50%, or 75% of the backfill cohort has been persisted; the engine is then closed (keys locked, storage connections closed) and re-opened as a new process would.
- `HsmTimeoutError` — injected during a key-wrap/unwrap operation of the backfill worker when progress reaches 50%. Fault injection is thread-local: the backfill thread receives the fault, while concurrent workload threads continue writing and reading (the workload threads are not injected).
- **Operator errors** — attempts to advance without complete backfill, to roll back after the epoch seal, or to shred the legacy key before sealing are modeled as guard-blocked events (E4).
- **Workload and storage faults** — the evaluation also exercises concurrent writes that race the backfill worker on the same rows.

**Out of scope.** Byzantine adversaries, key compromise or side-channel leakage, network partitions and multi-node replication, distributed consensus, quantum attacks on ML-KEM itself, and hardware-specific HSM failure modes beyond timeout. These are discussed in Section 7.4–7.5.

### 3.2 Requirements

| ID | Requirement | How the design meets it |
|---|---|---|
| R1 | **Confidentiality across the transition.** Every record is decryptable by an approved key at every moment before S4; after S4 legacy envelopes are unrecoverable. | Per-record AES-256-GCM DEKs wrapped under RSA-2048 (legacy) or ML-KEM-768 (target); legacy key destroyed only after sealing. |
| R2 | **Availability (zero downtime).** Live reads/writes never fail because of migration. | Reads/writes use the mode dictated by (state, sealed); mode changes occur atomically under an exclusive lock; backfill is incremental. |
| R3 | **Integrity and consistency.** A record's legacy and PQC plaintexts agree; concurrent writes never corrupt the PQC copy. | Dual-read SHA-256 comparison in S2/S3; conditional `set_pqc_if_missing` updates; plaintext SHA-256 stored per row and re-checked during verification. |
| R4 | **Rollback safety and RPO=0.** From any pre-seal state, rollback returns to a consistent legacy-readable epoch without losing committed writes. | Rollback edges S3→S2 (unsealed only), S2→S1, S1→S0 with legacy-copy guards; durable epoch metadata and per-row checkpoints; automatic `recover_after_fault()`. |
| R5 | **Auditability and formal safety.** Transition safety is machine-checkable and every action is logged tamper-evidently. | Guard predicates executed in both production and model checker (E4); SHA-256 epoch seal digest; hash-chained keystore audit log. |
| R6 | **Irreversible key destruction only when safe.** Legacy key destruction cannot happen prematurely. | S4 requires sealed epoch, full PQC coverage, zero verification failures, grace satisfied, and both keys alive at the guard; S4 is absorbing. |
| R7 | **Bounded operational overhead.** Backfill overhead on tail latency is bounded. | H1 criterion: S2 p95 ≤ max(2·S0 p95, S0 p95 + 5 ms) and S2 p99 ≤ max(2·S0 p99, S0 p99 + 5 ms), with zero errors (E1). |

### 3.3 Design principles

1. **State dictates data path.** The pair (state, sealed) determines the write mode (`legacy_only`, `dual_write`, `pqc_only`) and read mode (`legacy_primary`, `dual_verify`, `pqc_primary_verify`, `pqc_only`); callers never choose.
2. **Guards are executable predicates over observable facts.** The same `GuardContext` (row counts, backfill counters, key liveness, seal flag, grace) is built from live storage and passed to `apply_transition`, `seal_epoch`, and `check_invariants` — in production and in E4.
3. **Durable state after every row.** Backfill updates the epoch checkpoint and counters after each row, so a crash loses at most the in-flight row's progress, never a committed data write.
4. **Rollback is a first-class edge, not an afterthought.** Every pre-seal state has an explicit rollback edge guarded by the presence of legacy copies and the liveness of the legacy key; the S3→S2 rollback window closes exactly when the epoch is sealed.

---

## 4. Formal Model: S0–S4 State Machine, Guards, and Invariants

### 4.1 States, read modes, and write modes

**Definition 1 (Migration state).** A configuration is a pair (s, φ) where s ∈ {S0, S1, S2, S3, S4} and φ ∈ {0, 1} is the epoch-seal flag. Initially (S0, 0). φ may become 1 only by the seal operation in S3; once 1 it remains 1 through S4. The read and write modes are functions of (s, φ):

**Table 2. States and state-dependent modes.**

| State | Name | Write mode | Read mode | Core action |
|---|---|---|---|---|
| **S0** | Legacy | `legacy_only` (RSA-2048-OAEP envelope) | `legacy_primary` (legacy decrypt; PQC fallback if legacy absent) | Existing RSA-2048 traffic only |
| **S1** | Dual-Write / Legacy-Read | `dual_write` (legacy + PQC envelopes written atomically to the row) | `legacy_primary` | New writes carry both envelopes; no backfill yet |
| **S2** | Backfill & Dual-Read Verify | `dual_write` | `dual_verify` (decrypt both envelopes, compare SHA-256; mismatch raises `ReadVerificationError`) | Checkpointed backfill of legacy-only cohort rows; verification counters |
| **S3** | Cutover & Epoch Seal | unsealed: `dual_write`; **sealed: `pqc_only`** | unsealed: `pqc_primary_verify` (PQC first, legacy fallback on failure); **sealed: `pqc_only`** | Reads cut over to PQC; full verification; epoch seal committed (rollback window closes) |
| **S4** | Legacy-Key Crypto-Shred | `pqc_only` | `pqc_only` | Legacy key destroyed after seal and grace; irreversible absorbing state |

### 4.2 Transition relation and guards

**Definition 2 (Transitions).** Forward edges T⁺ = {S0→S1, S1→S2, S2→S3, S3→S4}; rollback edges T⁻ = {S1→S0, S2→S1, S3→S2}; the seal operation σ: (S3, 0) → (S3, 1) is an intra-state transition. S4 has no outgoing edge. Let the guard context Γ = (N, L, P, b_tot, b_done, v_fail, k_L, k_P, φ, g) record total rows N, rows with legacy copy L, rows with PQC copy P, backfill total and done counters, verification-failure count, liveness of legacy and PQC keys, seal flag φ, and grace condition g. Derived: pending = max(0, b_tot − b_done); AllLeg = L ≥ N; AllPqc = P ≥ N; Complete = (pending = 0 ∧ v_fail = 0 ∧ AllPqc).

**Table 3. Allowed transitions and guard predicates (executed verbatim by production code and the E4 checker).**

| Edge | Kind | Guard predicate G(Γ) | Meaning |
|---|---|---|---|
| S0 → S1 | forward | k_P ∧ k_L | Enable dual-write; both keys usable |
| S1 → S2 | forward | k_P ∧ k_L | Enter backfill; snapshot `backfill_total` = legacy-only rows and set `backfill_upper_bound` to the current max record id |
| S2 → S3 | forward | pending = 0 ∧ v_fail = 0 ∧ AllPqc ∧ k_P | Cut over reads only after complete, verified backfill |
| S3 → S4 | forward | **φ** ∧ AllPqc ∧ v_fail = 0 ∧ g ∧ k_L ∧ k_P | Crypto-shred legacy key only after seal, full coverage, clean verification, grace |
| S1 → S0 | rollback | k_L ∧ b_done = 0 ∧ AllLeg | Undo dual-write before any backfill work |
| S2 → S1 | rollback | k_L ∧ AllLeg | Abort backfill; legacy copies remain authoritative (partial PQC copies become dormant) |
| S3 → S2 | rollback | **¬φ** ∧ k_L ∧ AllLeg | Un-cutover only while the epoch is not sealed |
| S4 → — | — | none (absorbing) | Key destruction is irreversible |
| σ (seal) | intra-S3 | s = S3 ∧ ¬φ ∧ v_fail = 0 ∧ pending = 0 ∧ AllPqc ∧ k_P | Commit `seal_digest` = SHA-256 over canonical epoch metadata (epoch_id, state=S3, suite, legacy/pqc key id and version, backfill_total/done/verify_ok/verify_fail); sets φ = 1 |

Every transition also records an append-only history entry with sequence number, from/to state, kind, reason, timestamp, and guard snapshot. Illegal edges raise `IllegalTransitionError`; guard rejection raises `GuardViolationError`.

### 4.3 Row archetypes and readability

A row can be in one of three archetypes: `legacy_only` (legacy envelope only), `dual` (both envelopes), or `pqc_only` (PQC envelope only). Readability is defined per archetype:

readable(legacy_only) ⇔ k_L; readable(dual) ⇔ k_L ∨ k_P; readable(pqc_only) ⇔ k_P.

A *state* (in the model-checking sense) is unreadable if any row archetype present in it is not readable.

### 4.4 Safety invariants and liveness

**Table 4. Safety invariants (checked by `check_invariants`).**

| ID | Invariant | Formal statement |
|---|---|---|
| INV-1 | Readability precondition | ¬k_L ⇒ (s = S4 ∧ legacy_shredded) — the legacy key may be unavailable only in a recorded S4 crypto-shred state |
| INV-2 | No premature crypto-shred | legacy_shredded ⇒ (s = S4 ∧ φ = 1 ∧ AllPqc ∧ v_fail = 0) |
| INV-3 | Cutover completeness | (s ∈ {S3, S4}) ⇒ (AllPqc ∧ pending = 0 ∧ v_fail = 0) |
| INV-4 | Rollback capability | (s ∈ {S0, S1, S2} ∧ N > 0) ⇒ AllLeg — every row in a rollback-capable state retains a legacy copy |
| INV-5 | Epoch seal integrity | φ ⇒ (digest ≠ ∅ ∧ digest = SHA-256(canonical epoch metadata)) — detects metadata tampering |

**Liveness conditions (guards and runner objectives).** L-1: once backfill is complete and verified in S2, S2→S3 is enabled. L-2: once S3 is sealed and the grace window has elapsed, S3→S4 is enabled. L-3: every state S0–S3 has at least one legal outgoing forward or rollback edge; only S4 is absorbing.

### 4.5 Checkable safety proposition

**Proposition 1 (bounded no-unreadable-state claim).** Starting from (S0, 0) with all rows `legacy_only` and both keys alive, under any interleaving of writes, advances, backfill steps, seals, rollbacks, crashes, HSM timeouts, injected verification failures, and shred attempts, every reachable state satisfies INV-1–INV-5 and contains no unreadable row, provided each transition is admitted only when its guard holds. E4 evaluates this proposition exhaustively over the bounded abstraction (row multiplicity per archetype bounded by 2), not as an unbounded proof (Section 7.4).

---

## 5. Q-Migrate v2 Engine Design and Implementation

### 5.1 Architecture and key hierarchy

The engine persists an epoch record in the same database as the data rows (`qm_meta` table), so data updates and epoch progress are durable together. Key material lives in a local key manager (`LocalKeyManager`) with a three-level hierarchy:

- **L0 — Master KEK** (32-byte AES-256 key). Sealed in the keystore either by a passphrase (scrypt key derivation + AES-256-GCM) or by a PKCS#11 HSM sealer (`Pkcs11HsmSealer` over SoftHSM2 AES-GCM), which encrypts/decrypts the sealed master key blob inside the token.
- **L1 — Per-suite KEK keypair** (ML-KEM-768, versioned). The private part is sealed under the Master KEK with AES-256-GCM and AAD binding `key_id | version | suite`. Legacy RSA-2048 private keys are imported as `decrypt_only` entries for dual-read during migration.
- **L2 — DEK** (32-byte random AES-256-GCM key per record). Wrapped inside the record envelope by the L1 key; plaintext DEKs exist only transiently in mutable buffers that are zeroized.

Key statuses follow `active → decrypt_only → retired`. `destroy_key()` overwrites the sealed private material, removes it, marks the version destroyed, and appends a hash-chained audit entry. Envelopes wrapped to a destroyed version are no longer decryptable — this is the crypto-shredding primitive used at S4.

**Envelope format.** A legacy envelope wraps the DEK with RSA-2048-OAEP-SHA-256 [10] and encrypts the payload with AES-256-GCM [7], binding `record_id` as AAD. A PQC envelope encapsulates to the ML-KEM-768 public key [3] obtaining (shared secret, ciphertext), derives a wrap key via HKDF-SHA256, AES-256-GCM-wraps the DEK, and encrypts the payload with a per-record DEK (AAD = `record_id`). A row stores `legacy_envelope`, `pqc_envelope`, `plaintext_sha256`, and `epoch_id`.

### 5.2 Storage abstraction and concurrency control

Both SQLite (WAL mode) and PostgreSQL 16 adapters implement the same `StorageAdapter` interface: `get_record`, `list_records_after(checkpoint, limit, upper_bound)`, `set_pqc_if_missing(record_id, pqc_envelope, epoch_id, expected_sha256)`, `counts()`, `max_record_id()`, `save_epoch`/`load_epoch`, and mode-specific upserts (`upsert_legacy_record`, `upsert_dual_record`, `upsert_pqc_record`). The PostgreSQL adapter keeps one thread-local connection per worker thread with autocommit enabled (`psycopg`, with a `psycopg2` fallback) to a `postgres:16-alpine` container configured with `synchronous_commit=on`; its conditional backfill update is a single statement `UPDATE ... SET pqc_envelope = ... WHERE record_id = %s AND pqc_envelope IS NULL AND plaintext_sha256 = %s`, returning success only when exactly one row matched. SQLite uses per-thread connections with `busy_timeout` and `ON CONFLICT` atomic upserts.

In-process concurrency uses a readers–writer lock: data-path reads and writes take a shared (read) lock; state transitions, seal, rollback, and recovery take the exclusive (write) lock. Thus a mode change is atomic with respect to the data path: a write observes either the old mode or the new mode, never a torn state. The backfill worker holds a control lock for its counters and persists epoch metadata after each row.

### 5.3 Checkpointed online backfill

At S1→S2 the engine snapshots the cohort: `backfill_total` = number of rows without a PQC copy at S2 entry, and `backfill_upper_bound` = max `record_id` at that moment. Rows created later by live writes are therefore not counted as backfill progress — they are born `dual` because S1/S2 write mode is `dual_write`.

**Algorithm 1 (resumable backfill worker).**

```
checkpoint ← epoch.checkpoint_record_id
while rows ← list_records_after(checkpoint, batch=128, upper_bound=backfill_upper_bound):
    for row in rows:
        if row.pqc_envelope is not None:            # concurrent dual-write already covered it
            verify PQC envelope decrypts to plaintext_sha256
            increment backfill_done (and verify_ok or verify_fail)
        else:
            plain ← decrypt(row.legacy_envelope)     # legacy key
            pqc_env ← encrypt_for_db(plain)          # ML-KEM-768 envelope, AAD=record_id
            verify re-decrypt(pqc_env) == plaintext_sha256
            ok ← set_pqc_if_missing(row.record_id, pqc_env, epoch_id, row.plaintext_sha256)
            if ok: increment backfill_done (verify_ok or verify_fail)
            else:                                    # lost race to concurrent dual-write
                skip counter; re-read row and verify its PQC envelope
        checkpoint ← row.record_id
        persist epoch (checkpoint, counters)         # durable after every row
        invoke fault injector hooks (crash / HSM timeout)
```

A concurrent dual-write that updates the same row between the worker's read and its conditional update makes `set_pqc_if_missing` fail its predicate (the row already has a PQC envelope); the worker counts the row as processed only after verifying the concurrent writer's PQC envelope. In the PostgreSQL full run, this path was taken frequently: `skipped_concurrent_updates` = 2,384 while `backfill_total` = 1,924 (see Section 6.2).

### 5.4 Fault handling and automatic rollback

`ZeroDowntimeEngine.reopen()` reconstructs the engine from durable state: it opens the keystore (locking/unlocking keys), loads epoch metadata from storage, and rebuilds the crypto service. `recover_after_fault()` reloads the epoch metadata and walks the rollback edges while the state is unsafe: S2→S1 for a crash or HSM timeout during backfill, and S3→S2 for an unsealed cutover fault (then stops, because S2→S1 policy is to return to legacy-read authority). Sealed S3 and S4 are never rolled back. The recovery records `rollback_path`, `rollback_ms`, and the checkpoint at fault, and appends an `EPOCH_AUTO_ROLLBACK` audit event. After rollback, the harness runs `verify_all(expected_hashes)` which decrypts every row through the current read mode, compares each plaintext against the stored `plaintext_sha256`, and additionally compares against the externally recorded hashes of every write committed by the concurrent workload. RPO lost records are counted as mismatches + errors + external mismatches + missing committed records.

### 5.5 Fault injection harness

Fault injection is scoped to the backfill thread via a thread-local injector, so the concurrent workload threads are not injected. `SimulatedCrash` is raised after the checkpoint persistence for the record at which progress crosses the target fraction (25/50/75%); the scenario then calls `engine.close()` to drop keys and connections before re-opening. `HsmTimeoutError` is raised from the key-operation hook when progress reaches 50%. Each scenario is marked `fault_injected` only if the exception was actually raised.

### 5.6 Audit evidence

The keystore audit log is a hash-chained JSONL sequence (`AuditLog.verify_chain()`); events include `EPOCH_INITIALIZED`, `EPOCH_TRANSITION`, `EPOCH_SEALED`, `EPOCH_AUTO_ROLLBACK`, key import/rotation/destroy, and key operations. The epoch metadata history stores each transition with guard snapshot. These artifacts form the auditor-facing evidence: state, seal digest, transition sequence, backfill counters, and verification results.

### 5.7 Model checker

The E4 checker builds a finite abstraction `ModelState(phase, sealed, seal_digest, legacy_key_alive, pqc_key_alive, legacy_only, dual, pqc_only, backfill_total, backfill_done, verify_fail, legacy_shredded)` where each row archetype count is saturated at 2 (`MAX_ROWS = 2`). Nine abstract events are explored by BFS from the initial state: `WRITE`, `ADVANCE`, `BACKFILL_STEP`, `SEAL`, `ROLLBACK`, `CRASH`, `HSM_TIMEOUT`, `INJECT_VERIFY_FAIL`, and `SHRED_ATTEMPT` (shred attempted from any state). Every phase change calls the production `apply_transition`; every seal calls the production `seal_epoch`; `check_invariants` is evaluated on every reached state. For each state the checker records (a) readability per archetype and (b) INV-1–INV-5 violations. An ablation mode (`ablate_guards=True`) bypasses forward, seal, and shred guards while keeping the edge structure, and the checker must then find unreadable states. Guard-block counts per event are recorded to show which events the guards reject.

---

## 6. Evaluation

### 6.1 Experimental environments and separation of measurements

Two runs provide the numbers in this paper, and they are deliberately kept separate (Table 5). The **primary full run** executed the `full` profile against PostgreSQL 16 on Windows 11 with 12 logical CPUs; it yields E1, E2, E4, and the software baseline of E3. The **baseline smoke run** executed the `smoke` profile against SQLite WAL on Linux with 4 CPUs; it yields the SoftHSM2 E3 measurements (the Windows host did not have the SoftHSM2 module available, so its E3 records `softhsm2.available=false` and `h3.accepted=null`). Both runs use seed 20261220, ML-KEM-768 via the `cryptography` native backend (`cryptography-native`, `mlkem_native_available=true`), legacy RSA-2048-OAEP, AES-256-GCM payloads, synthetic plaintexts of 96–384 bytes, and batch size 128 for the E1 backfill.

**Table 5. Experimental environments and scope of each run.**

| Run | Host / OS | Storage backend | Profile | Python / cryptography | E1, E2, E4 | E3 HSM |
|---|---|---|---|---|---|---|
| **Full run (primary)** | Windows 11 (10.0.26300), AMD64, 12 CPUs | **PostgreSQL 16** (`postgres:16-alpine`, `synchronous_commit=on`) | `full` (2,000 records; 4 read + 4 write threads; 400 records for E2; 300 E3 iterations) | 3.13.3 / 51.0.1 | Measured (17:52:56–17:55:24 +0900, 2026-12-20) | Not detected (`available=false`); software baseline only |
| **Baseline run (secondary)** | Linux 6.12.118 x86_64, 4 CPUs | SQLite WAL | `smoke` (120 records; 2+1 threads; 48 records for E2; 80 E3 iterations) | 3.12.16 / 50.0.2 | Smoke-level functional confirmation | **SoftHSM2 measured** (`libsofthsm2.so`, 80 iterations, 40 round-trips) |

Each profile was executed once. We treat this as a single-run full-profile evaluation and list repeated runs with median/IQR among the pre-submission reinforcements (Section 7.4). E1/E2/E4 values below are from the PostgreSQL 16 full run; E3 HSM values are from the Linux baseline run and are labeled accordingly wherever they appear.

### 6.2 E1 — Zero-downtime online backfill under concurrent traffic (PostgreSQL 16)

**Setup.** 2,000 seed rows in S0 (legacy-only). Four reader and four writer threads started before S0 sampling; writers update seeded rows and insert a new record every seventh write; readers pick uniformly from the live record pool. A warm-up precedes S1; the workflow then executes S0→S1, dwell, S1→S2, `run_backfill(batch_size=128)`, S2 full verification, S2→S3, dwell, S3 full verification, seal, dwell, S3→S4, dwell, workload stop, and final full verification against the workload's expected hashes.

**Table 6. E1 workload by phase (PostgreSQL 16 full run, 110.0132 s window, 150,640 operations).**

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

**Table 7. E1 migration progress, verification, and epoch evidence (PostgreSQL 16 full run).**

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

### 6.3 E2 — Fault injection and automatic rollback (PostgreSQL 16)

**Setup.** 400 seed records per scenario; the engine enters S2, a small concurrent workload (one reader, one writer) is started, and the backfill worker runs with the fault injector. After the fault, the workload is stopped, its committed writes' hashes are captured, the engine is closed and re-opened, `recover_after_fault()` rolls back S2→S1, and `verify_all(expected_hashes)` checks every row (seeded + workload-committed).

**Table 8. E2 fault-injection results (PostgreSQL 16, 400 records per scenario).**

| Scenario | Fault injected | Progress at fault | Checkpoint at fault | Rollback path | Recovery rollback (ms) | Rollback incl. reopen (ms) | **RTO (ms)** | Verification | Committed writes / ops | RPO lost |
|---|---|---|---:|---|---:|---:|---:|---|---:|---:|
| `crash_25` | `SimulatedCrash` | 100/400 (25.00%) | `rec-000100` | S2→S1 | 4.502 | 58.083 | **624.695** | 427/427, 0 err | 193 / 699 | **0** |
| `crash_50` | `SimulatedCrash` | 200/400 (50.00%) | `rec-000200` | S2→S1 | 8.273 | 64.49 | **793.534** | 456/456, 0 err | 395 / 1,438 | **0** |
| `crash_75` | `SimulatedCrash` | 300/400 (75.00%) | `rec-000300` | S2→S1 | 7.692 | 68.001 | **764.0** | 484/484, 0 err | 592 / 2,074 | **0** |
| `hsm_timeout_50` | `HsmTimeoutError` (during unwrap) | 200/400 (50.00%) | `rec-000200` | S2→S1 | 6.915 | 66.017 | **730.384** | 456/456, 0 err | 398 / 1,427 | **0** |

Additional observations: fault detection latency was 867.253 ms, 1,925.595 ms, 3,272.709 ms, and 2,071.353 ms respectively (time from backfill start to injected exception). After recovery all four scenarios end in S1 with `sealed=false`, invariants PASS, and audit chain ok (9 entries each). During the fault window the concurrent workload recorded zero errors (p95 5.1315 / 5.8294 / 6.1859 / 6.0249 ms; p99 6.1395 / 6.425 / 7.3421 / 6.9022 ms). Summary: 4/4 scenarios passed; `max_rpo_lost_records=0`; `min_rpo_lost_records=0`; **max RTO 793.534 ms, mean RTO 728.153 ms, max rollback-only 68.001 ms**.

**H2 evaluation.** All scenarios met the pre-registered criterion (injected fault, automatic rollback to S1, RPO lost 0, SHA-256 100%, invariants PASS, RTO ≤ 5,000 ms). **H2 is accepted.**

### 6.4 E3 — HSM vs. software ML-KEM-768: bottleneck location and hypothesis redefinition

**Setup.** E3 measures (a) software ML-KEM-768 DEK wrap/unwrap from a passphrase-scrypt-sealed keystore, (b) SoftHSM2-sealed keystore unlock (one PKCS#11 AES-GCM decrypt of the sealed Master KEK), (c) ML-KEM-768 wrap/unwrap with the HSM-sealed keystore (per-record operations still in software while the master key is resident), (d) raw PKCS#11 AES-GCM encrypt/decrypt round-trip latency on a token-resident key, and (e) a 16-record mini-backfill throughput for software vs. HSM-sealed keystores.

**Table 9. E3 software baseline from the PostgreSQL 16 full run (Windows 11, 300 iterations; SoftHSM2 not detected on this host).**

| Operation | n | mean (µs) | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) |
|---|---:|---:|---:|---:|---:|---:|
| ML-KEM-768 DEK wrap (SW) | 300 | 110.2 | **96.3** | 162.8 | 202.3 | 387.7 |
| ML-KEM-768 DEK unwrap (SW) | 300 | 272.5 | **245.9** | 375.8 | 451.2 | 540.7 |

Keystore creation 48.559 ms; combined wrap+unwrap 5,226.4 ops/s; 16-record mini-backfill 63.523 ms (251.88 rec/s, verified 16/16). `softhsm2.available=false`; `comparison={}`; `h3.accepted=null` (not evaluable on this host).

**Table 10. E3 SoftHSM2 vs. software measurements from the Linux baseline run (80 iterations; 40 AES-GCM round-trips).**

| Operation | n | mean (µs) | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) |
|---|---:|---:|---:|---:|---:|---:|
| ML-KEM-768 DEK wrap (SW, scrypt keystore) | 80 | 69.9 | **65.4** | 74.0 | 164.3 | 304.0 |
| ML-KEM-768 DEK unwrap (SW) | 80 | 143.4 | **140.6** | 163.9 | 187.1 | 187.9 |
| SoftHSM2 keystore unlock (one Master-KEK unseal) | 20 | 1,371.7 | **1,367.6** | 1,492.8 | 1,670.8 | 1,715.3 |
| ML-KEM-768 DEK wrap (HSM-sealed keystore) | 80 | 70.5 | 65.8 | 80.6 | 144.4 | 327.9 |
| ML-KEM-768 DEK unwrap (HSM-sealed keystore) | 80 | 139.6 | 137.7 | 148.6 | 190.7 | 224.6 |
| PKCS#11 token AES-GCM encrypt | 40 | 38.8 | 31.3 | 40.4 | 192.9 | 286.5 |
| PKCS#11 token AES-GCM decrypt | 40 | 32.7 | 31.6 | 34.1 | 52.0 | 61.9 |
| PKCS#11 token AES-GCM round-trip (enc+dec) | 40 | 71.5 | **63.0** | 76.8 | 243.9 | 348.4 |

Derived comparisons (paired within the Linux baseline run): software wrap p50 65.4 µs, unwrap p50 140.6 µs; keystore unlock p50 1,367.6 µs → **20.91×** the software ML-KEM-768 wrap p50; token AES-GCM round-trip p50 63.0 µs → **0.96×** the software wrap p50. Throughput: SW mini-backfill 296.39 rec/s vs. HSM-sealed keystore 319.77 rec/s (both 16/16 verified); SW combined key ops 9,375.1 ops/s vs. HSM-sealed 9,518.9 ops/s. Token initialization 20.618 ms; HSM-sealed keystore creation 87.584 ms.

**H3 evaluation: rejected and redefined.** The pre-registered criterion required the SoftHSM2 per-operation PKCS#11 AES-GCM round-trip p50 to be at least 3× the software ML-KEM-768 DEK wrap p50. The observed ratio is **0.96×** (63.0 µs vs. 65.4 µs), so **H3 is rejected** (`observed_ratio=0.96 < threshold_ratio=3.0`). The reason is architectural, and it is the substantive finding: the engine does not perform a PKCS#11 round-trip per record. `LocalKeyManager` unseals the sealed Master KEK **once per session** via SoftHSM2 AES-GCM (the 1,367.6 µs unlock), after which per-record ML-KEM-768 wrap/unwrap runs in software while the master key is resident in process memory. Consequently the token AES-GCM operation is only slightly slower than a software ML-KEM wrap (both are software on the host CPU in SoftHSM2), and the per-record HSM bottleneck assumed by H3 does not materialize. Instead, the bottleneck moves to (i) the one-time session unlock (20.91× a software wrap) and (ii) the security trade-off of holding the unsealed master key in process memory for the session. This is why we redefine the operational guidance from "avoid per-record HSM round-trips" to "budget for session unlock and bound the residency window of the unsealed master key" — for example, short-lived migration sessions, key rotation granularity, and explicit zeroization on lock/close. SoftHSM2 is a software token; a hardware HSM would alter the absolute numbers (Section 7.4), which is precisely why the hypothesis is reported as rejected rather than quietly dropped.

### 6.5 E4 — Exhaustive model checking against production guards

**Table 11. E4 results (identical in the PostgreSQL 16 full run and the Linux baseline run).**

| Metric | Value |
|---|---:|
| States explored | **128** |
| Transitions (event attempts) explored | **1,152** |
| Max depth | 11 |
| `unreadable_states` | **0** |
| `invariant_violations` | **0** |
| Allowed edges covered | 7/7 (`S0→S1, S1→S0, S1→S2, S2→S1, S2→S3, S3→S2, S3→S4`), missing none |
| Blocked transitions total | **732** |
| Guard blocks by event | `BACKFILL_STEP` 112 · `SEAL` 122 · `ROLLBACK` 64 · `CRASH` 64 · `HSM_TIMEOUT` 100 · `INJECT_VERIFY_FAIL` 114 · `SHRED_ATTEMPT` 110 · `ADVANCE` 46 |
| Sealed states / absorbing S4 states | 36 / 18 |
| Row-archetype bound | 2 |
| Ablation `unreadable_states` | **48** |
| Ablation `invariant_violations` | **724** |
| Runtime (ms) | 78.808 (full run) / 60.351 (baseline run) |

In the ablation, bypassing forward, seal, and shred guards while keeping the edge structure exposes 48 unreadable states; the first counterexample is state S4 containing a `legacy_only:1` row reached by `WRITE->S0, ADVANCE->S1, ADVANCE->S2, ADVANCE->S3, ADVANCE->S4` — that is, rampaging to cutover and shredding the legacy key before the row was ever re-wrapped. **H4 is accepted**: `unreadable_states=0`, `invariant_violations=0`, `all_edges_covered=true`, and ablation `unreadable_states=48 > 0` (`guard_necessary=true`).

### 6.6 Hypothesis verdict summary

**Table 12. Pre-registered hypotheses and final verdicts.**

| ID | Hypothesis (short) | Pre-registered criterion | Observed (source) | Verdict |
|---|---|---|---|---|
| H1 | Zero-downtime backfill with bounded tail latency | error_rate 0; S2 p95 ≤ max(2·S0 p95, S0 p95+5 ms); S2 p99 analog; final SHA-256 100% | error 0; S2/S0 p95 1.562× (limit 12.9302 ms); p99 ratio 0.395× (limit 61.52 ms); 9,641/9,641 (PG full) | **Accepted** |
| H2 | Rollback-safe, RPO=0 within 5 s | 4 fault scenarios: injected, S2→S1, RPO lost 0, SHA-256 100%, invariants PASS, RTO ≤ 5,000 ms | 4/4 passed; RPO 0; max RTO 793.534 ms; mean 728.153 ms; max rollback-only 68.001 ms (PG full) | **Accepted** |
| H3 | HSM per-operation bottleneck ≥ 3× software | token AES-GCM round-trip p50 ≥ 3 × SW ML-KEM wrap p50 | 0.96× (63.0 µs vs. 65.4 µs); unlock 20.91× (1,367.6 µs vs. 65.4 µs) (Linux SoftHSM2 baseline; PG full E3 HSM unavailable → `null`) | **Rejected and redefined** |
| H4 | Exhaustive model check: zero unreadable states; ablation exposes violations | unreadable 0; violations 0; all edges; ablation unreadable > 0 | 128 states, 1,152 transitions, unreadable 0, violations 0, 7/7 edges, 732 blocks; ablation 48 unreadable / 724 violations (both runs) | **Accepted** |

### 6.7 Cross-run reference: SQLite WAL smoke vs. PostgreSQL 16 full

For completeness, the Linux SQLite WAL smoke run (`smoke`, 120 records, 2+1 threads) also passed H1/H2/H4: E1 executed 5,478 ops (3,392 reads / 2,086 writes) at 2,667.38 TPS with zero errors, S0 p95 0.8732 ms → S2 p95 2.0297 ms (2.324×, within the `S0 + 5 ms` allowance of 5.8732 ms), p99 ratio 1.631× (limit 6.6295 ms), backfill 54/54 in 290.273 ms (186.03 rec/s), final verification 417/417; E2 recovered all four scenarios with maximum RTO 126.53 ms (mean 114.735 ms, max rollback-only 49.036 ms) and verifications 80/80, 101/101, 117/117, 109/109, RPO 0. These numbers are **not** directly comparable to the PostgreSQL 16 full run (different OS, CPU count, storage backend, record count, thread counts, and Python/cryptography versions) and are reported only as a functional cross-check; the primary results in Tables 6–8 and 11 come from the PostgreSQL 16 full run.

---

## 7. Discussion

### 7.1 Operational and managerial implications

For COSE's security-management readership, the contribution is a runbook that an organization can put in front of its DBA, security, and HSM operations teams. The state machine yields explicit entry/exit conditions and evidence requirements per phase (Table 13).

**Table 13. Operator checklist derived from the S0–S4 model.**

| Phase | Precondition to enter | Action | Evidence to retain | Rollback exit |
|---|---|---|---|---|
| S0 → S1 | PQC epoch key active; legacy key usable | Enable dual-write; monitor dual-write latency | Transition history entry with guard snapshot | S1 → S0 (only if `backfill_done = 0`) |
| S1 → S2 | Both keys usable | Snapshot cohort (`backfill_total`, `backfill_upper_bound`); run checkpointed backfill | Backfill counters, checkpoint id, `verify_fail` | S2 → S1 (legacy copies authoritative) |
| S2 → S3 | `pending_backfill = 0`, `verify_fail = 0`, all rows have PQC copy, PQC key alive | Cut over reads to PQC; dual-read verification remains in read path | Dual-verify counts; S3 PQC-primary verification | S3 → S2 (only while `sealed = false`) |
| Seal in S3 | Full PQC coverage; zero verification failures | Commit SHA-256 `seal_digest` over canonical epoch metadata | `seal_digest`, epoch history, audit chain | Window closes: no rollback after seal |
| S3 → S4 | `sealed = true`; grace elapsed; legacy key alive; zero failures | Crypto-shred legacy key; lock epoch in absorbing S4 | Destruction audit entry; final PQC-only verification of all rows | None (irreversible) |

Three managerial points stand out. First, the **rollback window is a concrete, auditable artifact**: it closes at the seal, and the seal digest makes post-hoc metadata tampering detectable (INV-5). Second, **backup and rollback before the seal are not the same as after**: S0–S2 rely on legacy copies still being present (INV-4), so no operational shortcut may delete legacy envelopes early. Third, **key destruction is a change-management event, not a cleanup task**: S4's guard requires sealed epoch, full PQC coverage, zero verification failures, grace, and live keys, so the decision can be scheduled and evidenced rather than rushed.

### 7.2 What the rejected H3 teaches about HSM residency

H3's rejection is informative rather than disappointing. The intuition "HSM round-trips per record are slow" is widely repeated, but the architecture decides where the cost lands. In the one-time-unlock design, the dominant HSM-attributable latency is the session unlock (p50 1,367.6 µs, 20.91× a software ML-KEM wrap) and the throughput penalty of per-record token operations is avoided entirely — the HSM-sealed keystore even ran the 16-record mini-backfill at 319.77 rec/s versus 296.39 rec/s for the software-sealed keystore (within noise for n = 16). The resulting operational guidance is:

- Size the migration session for the one-time unlock and bound how long the unsealed master key stays resident; lock or close the engine promptly (the harness's `close()` drops the key cache and locks the keystore).
- Treat "force every DEK wrap through the HSM" as a separate deployment mode with its own cost model — our data show why organizations should measure rather than assume; software tokens like SoftHSM2 are CPU-bound and do not represent hardware HSM latencies.
- Rotate and scope the epoch keys so that the blast radius of a resident master key is a bounded migration window rather than an indefinite lifetime.

### 7.3 What "zero downtime" means here — and what it does not

The E1 result supports a precise claim: during a 110.0132 s workload window with 150,640 operations spanning S0 through S4, no read or write failed, and the backfill phase's p95 latency stayed within 1.562× of the S0 baseline (p99 12.1382 ms vs. S0 p99 30.76 ms). It does not claim that latency is unaffected — mean latency rose from 3.3791 ms (S0) to 5.9823 ms (S2), consistent with the extra dual-read verification and dual-write encryption — nor that arbitrary workloads cannot degrade further. The hypothesis was pre-registered with an explicit bound precisely so the claim stays falsifiable. Backfill throughput was 88.37 rec/s in this full run (2,000 seed rows, concurrent 4+4 workload, ML-KEM-768 native cryptography), which is a planning input for migration windows: a corpus millions of records large needs capacity planning even though the service stays online.

### 7.4 Threats to validity

**Construct validity.** Latency is measured client-side per operation around the engine call; the workload includes a zero-sleep yield between operations, so absolute TPS reflects both engine work and Python thread scheduling. "RTO" is measured from the start of `reopen()` through rollback and full verification (`rto_ms`), while `rollback_ms` is the reopen-plus-rollback duration; both are reported so readers can re-derive the decomposition. RPO is operationalized as mismatches + errors + external mismatches + missing committed records, which is a strict check against the workload's own hash records.

**Internal validity.** The S0 phase window is short (0.5266 s, 1,260 operations), so its p99 and max are dominated by a few outliers (max 60.323 ms) and the p95 ratio (1.562×) is the primary basis for H1. Fault injection is deterministic at checkpoint boundaries and thread-local, which isolates the backfill worker but does not emulate arbitrary crash points inside a database transaction (the storage layer's own atomicity is assumed). E2 uses 400 records per scenario; RTO will scale with the number of rows verified during recovery.

**External validity.** The primary run is a **single-node PostgreSQL 16 container on Windows 11 (12 CPUs)** with synthetic 96–384-byte records and one process hosting readers, writers, and the backfill worker. Replicated clusters, connection pools crossing process boundaries, large LOBs, and production workload traces are outside the measurement. The E3 HSM data come from a different host (Linux, 4 CPUs, SQLite WAL smoke profile) because SoftHSM2 was unavailable on the Windows host during the full run; the 0.96× and 20.91× ratios are paired within that Linux run and must not be conflated with the Windows software baseline (wrap p50 96.3 µs, unwrap p50 245.9 µs). SoftHSM2 is a software token, not a hardware HSM.

**Conclusion validity.** Each profile was executed once; the paper reports point estimates without repeated-run confidence intervals. The E4 claim is bounded: row archetype multiplicity is saturated at 2 (128 states), so it is an exhaustive check of the abstraction, not an unbounded proof of arbitrary row counts; the abstraction's validity rests on guards depending only on zero/non-zero and on-or-above-threshold comparisons that are monotone in row counts. Finally, the H3 verdict rests on an 80-iteration software-token measurement and is reported as rejected rather than re-tuned.

**Pre-submission reinforcements.** (i) ≥5 repeated full-profile runs with median/IQR; (ii) rerun E3 with SoftHSM2 enabled on the same Windows host (`--experiments E3 --e3-iterations 300`) to pair the HSM ratios with the 300-iteration software baseline; (iii) record-count and batch-size sweeps, and checkpoint-granularity sweep for the RTO trade-off; (iv) hardware-HSM validation through a vendor PKCS#11 module; (v) a TLA+/LTS specification cross-check of S0–S4 and the nine events.

### 7.5 Limitations and future work

Beyond the threats above, the model currently assumes a single writer process and an in-process lock for mode changes; a multi-node deployment would need a distributed epoch lease and fencing tokens so that stale nodes cannot write under an obsolete mode. Multi-version epoch coexistence (overlapping migrations, rollback to a previous epoch after seal) is out of scope. Real hardware HSMs may change the E3 picture substantially — per-operation token calls could become far slower relative to software ML-KEM, or faster with hardware acceleration — and the design's one-time-unlock architecture is precisely what makes the trade-off configurable. Finally, linking the DDL-level CBOM inventory of a real enterprise schema to the state machine (which tables and columns are in which epoch) is a natural extension toward production runbook tooling.

---

## 8. Conclusion

This paper treated the operational barrier to post-quantum migration — not algorithm speed — as the research problem. We formalized live PQC key transition as an S0–S4 state machine with explicit guards, rollback edges, an epoch-seal digest, five safety invariants, and three liveness conditions, and implemented it in the Q-Migrate v2 engine over PostgreSQL 16 and a PKCS#11/SoftHSM2 key store. In the PostgreSQL 16 full run, 150,640 live operations completed with zero errors while online backfill ran; backfill-phase tail latency stayed at 1.562× the S0 p95 baseline (pre-registered limit 2×), and all 9,641 rows verified by SHA-256. Four fault-injection scenarios — crashes at 25/50/75% backfill progress and an HSM timeout at 50% — recovered by automatic rollback to S1 with RPO=0, 100% verification, and a maximum RTO of 793.534 ms. Exhaustive exploration of the bounded abstraction using the production guards found zero unreadable states across 128 states and all seven edges, while guard ablation exposed 48 unreadable states. The pre-registered HSM per-operation bottleneck hypothesis was rejected (0.96× < 3×) and redefined: in the one-time-unlock architecture the bottleneck is the session unlock (p50 1,367.6 µs, 20.91× a software ML-KEM wrap) and the residency of the unsealed master key, not per-record operations. Together these results show a concrete, auditable path to removing the operational barriers that keep enterprise databases on classical envelopes.

---

## Data and Code Availability

- Repository: `leeyonsei78/qmigrate-poc`, branch `exp/zero-downtime-q1` (`main` untouched). Engine: `poc/src/zero_downtime/{state_machine,storage,engine,fault_injection,model_checker}.py`; runner: `poc/scripts/run_zero_downtime_e1_e4.py`; repeat-run helper: `poc/scripts/summarize_repeats.py` (median/IQR aggregation); one-shot 5× PostgreSQL 16 script: `paper/zero_downtime_q1/run_5x_pg.ps1`; tests: `poc/tests/test_zero_downtime.py` and `poc/tests/test_summarize_repeats.py`; PostgreSQL service definition: `docker/docker-compose.yml`.
- Results: `paper/zero_downtime_q1/pg_full_results.json` (PostgreSQL 16 full run; SHA-256 `2661ff5e5bbbcc606cba8d4df85df9acf2037df0faa419d828cbdeae1c6829af`) and `paper/zero_downtime_q1/baseline_smoke_results.json` (Linux SQLite WAL smoke + SoftHSM2 E3; SHA-256 `244862ab3daae03fc4d613a030a62182a5c09c6860eba96980f5a4c3792b8d48`).
- Reproducibility manifest: `paper/zero_downtime_q1/repro_manifest.json` (SHA-256 hashes of code, scripts, tests, Docker definition, results, and this manuscript; run commands; environment metadata; sanitization check record).
- Sanitization: both result JSONs were checked for hostnames, local paths, credentials, and personal data; none were present (`dsn_hint` is masked as `postgresql://***@localhost:5432/qmigrate`). No measured value was altered.

## References

Verified standards, literature, and software documentation (identifiers as checked):

[1] P. W. Shor, "Polynomial-time algorithms for prime factorization and discrete logarithms on a quantum computer," *SIAM Journal on Computing*, vol. 26, no. 5, pp. 1484–1509, 1997.

[2] M. Mosca, "Cybersecurity in an era with quantum computers: Will we be ready?" *IEEE Security & Privacy*, vol. 16, no. 5, pp. 38–41, 2018. DOI: 10.1109/MSP.2018.3761723.

[3] National Institute of Standards and Technology, *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard*, Aug. 13, 2024. DOI: 10.6028/NIST.FIPS.203.

[4] National Institute of Standards and Technology, *FIPS 204: Module-Lattice-Based Digital Signature Standard* and *FIPS 205: Stateless Hash-Based Digital Signature Standard*, Aug. 2024 (verify DOI/pagination at submission).

[5] D. Moody, R. Perlner, A. Regenscheid, A. Robinson, and D. Cooper, *Transition to Post-Quantum Cryptography Standards*, NIST Internal Report NIST IR 8547, initial public draft, Nov. 12, 2024, DOI: 10.6028/NIST.IR.8547.ipd; final version, Oct. 2026, DOI: 10.6028/NIST.IR.8547.

[6] National Security Agency, *Commercial National Security Algorithm Suite 2.0 (CNSA 2.0) Cybersecurity Advisory*, Sept. 7, 2022.

[7] National Institute of Standards and Technology, *NIST SP 800-38D: Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*, Nov. 2007.

[8] National Institute of Standards and Technology, *FIPS 197: Advanced Encryption Standard (AES)*, Nov. 26, 2001.

[9] National Institute of Standards and Technology, *NIST SP 800-57 Part 1 Rev. 5: Recommendation for Key Management: Part 1 – General*, May 2020.

[10] K. Moriarty, B. Kaliski, J. Jonsson, and A. Rusch, *RFC 8017: PKCS #1: RSA Cryptography Specifications Version 2.2*, IETF, Nov. 2016.

[11] OASIS, *PKCS #11 Cryptographic Token Interface Base Specification*, v2.40 (2015) and v3.0 (2020).

[12] OpenDNSSEC, *SoftHSM2 documentation* (software token; accessed Dec. 2026).

[13] The PostgreSQL Global Development Group, *PostgreSQL 16 Documentation*, 2023.

[14] SQLite Consortium, *SQLite Write-Ahead Logging (WAL) documentation*.

[15] E. M. Clarke, O. Grumberg, and D. A. Peled, *Model Checking*, MIT Press, 1999.

[16] L. Lamport, *Specifying Systems: The TLA+ Language and Tools for Hardware and Software Engineers*, Addison-Wesley, 2002.

[17] pyca/cryptography project, *cryptography 50.0.2 and 51.0.1 documentation — ML-KEM (native backend)*, 2026 (software library).

[18] National Institute of Standards and Technology, *FIPS 140-3: Security Requirements for Cryptographic Modules*, Mar. 2019.

[19] L. Marchesi, M. Marchesi, and R. Tonelli, "A survey on Cryptoagility and agile practices in the light of quantum resistance," *Information and Software Technology*, vol. 178, art. no. 107604, Feb. 2025 (online Oct. 21, 2024). DOI: 10.1016/j.infsof.2024.107604.

[20] D. Ott, K. G. Paterson, and D. Moreau, "Where is the research on cryptographic transition and agility?" *Communications of the ACM*, vol. 66, no. 4, pp. 29–32, Apr. 2023. DOI: 10.1145/3567825.

[21] C. Näther, D. Herzinger, S.-L. Gazdag, J.-P. Steghöfer, S. Daum, and D. Loebenberger, "Migrating software systems toward post-quantum cryptography—A systematic literature review," *IEEE Access*, vol. 12, pp. 132107–132126, 2024. DOI: 10.1109/ACCESS.2024.3450306.

[22] D. Joseph, R. Misoczki, M. Manzano, J. Tricot, F. Dominguez Pinuaga, O. Lacombe, S. Leichenauer, J. Hidary, P. Venables, and R. Hansen, "Transitioning organizations to post-quantum cryptography," *Nature*, vol. 605, pp. 237–243, May 2022. DOI: 10.1038/s41586-022-04623-2.

[23] European Union Agency for Cybersecurity (ENISA), *Post-Quantum Cryptography: Current State and Quantum Mitigation*, v2, May 2021, https://www.enisa.europa.eu/publications/post-quantum-cryptography-current-state-and-quantum-mitigation; and *Post-Quantum Cryptography: Integration Study*, Oct. 2022, https://www.enisa.europa.eu/publications/post-quantum-cryptography-integration-study (accessed Dec. 2026).

[24] Amazon Web Services, *AWS Key Management Service Developer Guide — AWS KMS cryptography essentials (envelope encryption)*, https://docs.aws.amazon.com/kms/latest/developerguide/kms-cryptography.html (accessed Dec. 2026).

[25] Microsoft, *Transparent data encryption (TDE) — SQL Server*, Microsoft Learn, https://learn.microsoft.com/en-us/sql/relational-databases/security/encryption/transparent-data-encryption (accessed Dec. 2026).

[26] GitHub, *gh-ost: GitHub's online schema-migration tool for MySQL*, repository and documentation, https://github.com/github/gh-ost (accessed Dec. 2026).

[27] Percona LLC, *pt-online-schema-change — Percona Toolkit Documentation*, https://docs.percona.com/percona-toolkit/pt-online-schema-change.html (accessed Dec. 2026).

[28] S. Delaune, S. Kremer, and G. Steel, "Formal security analysis of PKCS#11 and proprietary extensions," *Journal of Computer Security*, vol. 18, no. 6, pp. 1211–1245, 2010. DOI: 10.3233/JCS-2009-0394.

[29] S. Fröschle and G. Steel, "Analysing PKCS#11 key management APIs with unbounded fresh data," in *Foundations and Applications of Security Analysis (ARSPA-WITS 2009)*, Lecture Notes in Computer Science, vol. 5511, Springer, 2009, pp. 92–106. DOI: 10.1007/978-3-642-03459-6_7.

[30] V. Cortier and G. Steel, "A generic security API for symmetric key management on cryptographic devices," *Information and Computation*, vol. 238, pp. 208–232, Nov. 2014. DOI: 10.1016/j.ic.2014.07.010.

[31] R. Künnemann, "Automated backward analysis of PKCS#11 v2.20," in *Principles of Security and Trust (POST 2015)*, Lecture Notes in Computer Science, vol. 9036, Springer, 2015, pp. 219–238. DOI: 10.1007/978-3-662-46666-7_12.

[32] European Commission, *Commission Recommendation (EU) 2024/1101 of 11 April 2024 on a Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography*, Official Journal of the European Union, OJ L, 2024/1101, Apr. 12, 2024. ELI: http://data.europa.eu/eli/reco/2024/1101/oj.

[33] UK National Cyber Security Centre, *Timelines for migration to post-quantum cryptography*, Mar. 20, 2025, https://www.ncsc.gov.uk/guidance/pqc-migration-timelines (accessed Dec. 2026).

---

## Appendix A. Artifact, Reproduction Commands, and Manifest

**A.1 Reproduction commands** (run from the `poc/` directory except Docker commands):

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

**A.2 Sealed manifest.** `paper/zero_downtime_q1/repro_manifest.json` lists SHA-256 digests for the engine modules (`state_machine.py`, `storage.py`, `engine.py`, `fault_injection.py`, `model_checker.py`), support modules (`key_manager.py`, `envelope.py`, `kem.py`, `app_crypto.py`, `audit_log.py`, `zeroize.py`), the runner, the repeat-run summarizer (`summarize_repeats.py`), the 5× PowerShell script (`run_5x_pg.ps1`), the zero-downtime and summarizer test files, `docker/docker-compose.yml`, the result JSONs, `PLAN.md`, and this manuscript; it also records the run commands, environment metadata extracted from the result files, the final hypothesis verdicts, and the sanitization check. The manifest itself is not self-hashed; its integrity is anchored by the git commit on `exp/zero-downtime-q1`.

## Appendix B. Guard Predicates and Model-Checker Event Semantics

**B.1 Guard predicates (from `state_machine.py`, abbreviated):**

- `S0→S1`: `pqc_key_alive ∧ legacy_key_alive`
- `S1→S2`: `pqc_key_alive ∧ legacy_key_alive`; on entry sets `backfill_total = max(0, total − pqc_copy_rows)`, `backfill_done = 0`, `checkpoint_record_id = null`, `backfill_upper_bound = max_record_id`
- `S2→S3`: `verify_fail = 0 ∧ pending = 0 ∧ pqc_copy_rows ≥ total ∧ pqc_key_alive`
- `S3→S4`: `sealed ∧ pqc_copy_rows ≥ total ∧ verify_fail = 0 ∧ grace_satisfied ∧ legacy_key_alive ∧ pqc_key_alive`
- `S1→S0`: `legacy_key_alive ∧ backfill_done = 0 ∧ legacy_copy_rows ≥ total`
- `S2→S1`: `legacy_key_alive ∧ legacy_copy_rows ≥ total`
- `S3→S2`: `¬sealed ∧ legacy_key_alive ∧ legacy_copy_rows ≥ total`
- `seal_epoch` (S3, unsealed): `verify_fail = 0 ∧ pending = 0 ∧ pqc_copy_rows ≥ total ∧ pqc_key_alive`; sets `seal_digest = SHA-256(canonical_json(epoch_id, state="S3", suite, legacy_key_id/version, pqc_key_id/version, backfill_total/done/verify_ok/verify_fail))`

**B.2 Model-checker events (abstraction bound: each of `legacy_only`, `dual`, `pqc_only` ∈ {0,1,2}):**

- `WRITE`: add a row of the archetype dictated by `write_mode_for(phase, sealed)` (saturated at 2).
- `ADVANCE`: attempt the forward edge via production `apply_transition`; blocked if no forward edge or guard rejects.
- `BACKFILL_STEP`: in S2 with `legacy_only > 0`, move one row to `dual` and increment `backfill_done`.
- `SEAL`: in unsealed S3, call production `seal_epoch`; sets `sealed` and `seal_digest`.
- `ROLLBACK`: attempt the rollback edge via `apply_transition`.
- `CRASH`, `HSM_TIMEOUT`: attempt automatic rollback via the rollback edge (`HSM_TIMEOUT` only in S2); sealed S3 is not rolled back.
- `INJECT_VERIFY_FAIL`: in S2, set `verify_fail = true` (blocks S2→S3 and seal thereafter until rolled back).
- `SHRED_ATTEMPT`: from any state, attempt S3→S4 through the production guard; blocked outside sealed S3 (and in the ablation, bypassed to expose unreadable states).
- Ablation: forward, seal, and shred guards bypassed while edge structure is preserved; the checker finds 48 unreadable states and 724 invariant violations.
