# Guarded, auditable key transition for live databases: an executable state-machine procedure with crash-safe rollback

**Author:** Jongjae Lee · Independent Researcher, Seoul, Republic of Korea · ORCID: 0009-0001-2693-1482 · E-mail: privat@naver.com

## Abstract

Long-lived relational databases must periodically change how the encryption envelope of each stored record is protected—after a key compromise, an algorithm deprecation or a move to post-quantum key establishment—while continuing to serve production traffic. We model live key transition as a data-management procedure over dual-representation records: a five-phase guarded state machine (legacy, dual-write, verified backfill, cutover with a sealed epoch, legacy-key destruction) whose rollback edges close at the seal, with five invariants and a hash-chained audit trail. The PostgreSQL 16 engine and a bounded exhaustive checker execute the same guard functions, so production code and verification share one definition of the guards. In five full-profile runs re-wrapping an RSA-2048 envelope corpus to ML-KEM-768 under four reader and four writer threads, a median 151,548 operations per run completed with zero errors, backfill-phase p95 latency was a median 1.575× the pre-migration baseline (IQR 0.109), and every committed record verified. Crashes at 25/50/75% of the backfill and a key-store timeout were recovered in all runs by automatic rollback with no lost committed writes, at median worst-case recovery time 574.957 ms. The checker found no unreadable state among 128 abstract states, whereas removing the guards exposed 48. An exploratory measurement suggests that, with one HSM unseal per session, key-custody cost lies in the unlock, not per-record token calls. We derive an operator checklist and release the artifacts.

**Keywords:** database migration; key rotation; envelope encryption; fault tolerance; crash recovery; runtime verification; auditability

## 1. Introduction

### 1.1 Live key transition as a data-management problem

A long-lived database must keep serving while the representation of its persistent state changes. Changing how the encryption envelope of each stored record is protected is therefore a data-management problem as much as a cryptographic one: a relational table whose rows carry per-record envelopes must move from one envelope format to another under concurrent load, without losing writes, and must decide when the old key may be destroyed. Organizations periodically have to change how stored data is protected. A key may be suspected of compromise, a policy may shorten key lifetimes, or an algorithm may be scheduled for deprecation. The largest current instance is the transition to post-quantum key establishment: NIST's transition report sets deprecation and disallowance dates for quantum-vulnerable public-key algorithms [1], the European Commission has asked Member States for a coordinated roadmap [2], and the UK National Cyber Security Centre has published 2028/2031/2035 milestones [3]. For long-lived records such as insurance policies, claims, health data and financial ledgers, Mosca's inequality [4] argues for starting early, because data recorded today can be decrypted later.

The algorithms themselves are standardized (for example ML-KEM in FIPS 203 [5]), and most migration guidance stresses inventory and prioritization [6], [7], [8]. What remains hard is the step in which the storage layer of every record changes while the database keeps serving the business. Migration studies and guidance repeatedly identify operational obstacles rather than algorithm speed [1], [7], [8]. Reviews of legacy-to-cloud migration examine the architectural dimensions of moving long-lived systems [9], and a multi-vocal review of DevSecOps identifies the dimensions along which security is integrated into software delivery [10]; both treat migration at the architecture and process level rather than the record-level transformation of protected data under live traffic. From a data-management and security-operations viewpoint, five obligations make this step difficult:

- **Availability.** Production reads and writes cannot be paused while a historical corpus is re-encrypted, and concurrent writes must not be lost or overwritten.
- **Recoverability.** If the process crashes halfway, the operator must be able to return to a consistent, legacy-readable state without losing committed data (recovery point objective, RPO, of zero) and within a known time (recovery time objective, RTO).
- **Assurance.** "No intermediate state leaves a record undecryptable" must be a property of explicit transition rules that can be checked, not an assertion in a runbook.
- **Irreversible destruction.** Destroying the old key (crypto-shredding) cannot be undone, so it must be gated on verified completeness and leave audit evidence.
- **Key custody.** Keys often live in hardware security modules (HSMs) or PKCS#11 tokens, and where custody places the cost determines how a migration window is planned.

This paper treats live key transition as a data-management procedure with security consequences: a database change task whose transition rules are executable guards shared by the production engine and a verification checker. The envelope algorithms are inputs to the procedure: the evaluation instantiates the legacy envelope with RSA-2048-OAEP and the target envelope with ML-KEM-768, but the state machine, guards and recovery logic do not depend on either algorithm.

### 1.2 Gap

Existing work covers parts of this problem (Table 1). Database schema evolution research addresses how a database changes its logical structure while its data and applications remain in use: PRISM derives schema modification operators and rewrites legacy queries and updates across schema versions [11], [12], context-aware evolution treats schema changes as data-management operations over contexts [13], empirical studies examine how tables actually evolve in operational databases [14], and schema profiling extracts the structure of document-oriented stores [15]. Surveys of schema versioning [16] and schema extraction for schema-flexible stores [17] document the structural dimensions of change, and database refactoring frames structural change as an ordered series of reversible steps [18]. This literature targets schema compatibility—migrating table structure and rewriting queries—not two coexisting cryptographic envelopes per row, a verification gate before cutover, or a point after which rollback is impossible. A recent study of incremental NoSQL refactoring quantifies data-migration cost as a decision factor [19]; it is complementary but concerns a different object from the per-record envelope transition studied here.

Online schema-change tools and research systems change table structure under live traffic [20], [21], [22], [23], and BullFrog performs online schema evolution through lazy evaluation, keeping data in a canonical schema and presenting schema- and data-level changes as views [24]. SPL-DB-Sync propagates feature-driven database transformations across software product-line variants [25]. Their correctness target is schema compatibility or view equivalence, not two coexisting envelopes per row, a verification gate before cutover, or an irreversible key-destruction step.

Database security and encryption research provides the other side of the background. Database security concepts, access control and inference are surveyed by Bertino and Sandhu [26], and database encryption studies identify the granularity, key-management and performance challenges of encrypting stored data [27]. Transparent data encryption protects files or pages at rest [28], application-layer systems such as CryptDICE and ProDB protect data across distributed or untrusted hosts [29], [30], and key-management guidance [31] and cloud envelope-encryption services [32] describe steady-state rotation. Key-rotation schemes from the cryptographic literature reduce the cost of re-encryption itself [33]. None of these sources prescribes how a live relational database re-wraps a historical corpus while serving traffic, switches read paths at a verification gate, and recovers from a crash midway.

Fault tolerance, runtime verification and formal analysis supply the evaluation vocabulary. The dependability taxonomy distinguishes availability, reliability and recoverability [34], and fault injection is the established way to exercise recovery paths [35]. Runtime verification checks an execution against explicit properties [36], [37], and model-based verification has established the correctness of a real-world robotic medication-dispensing system against an explicit controller model [38]. Formal analyses of security APIs prove secrecy properties of token interfaces [39], [40], and reviews of DevSecOps show that security activities are still organised around delivery pipelines [10]. These works frame transition safety as a verification or dependability problem, but none checks the transition rules of a running migration.

From a data-management viewpoint the gap is the joint problem: live reads and writes and a re-encryption worker on the same rows, a data path that changes atomically with the migration phase, crash recovery with RPO = 0, checkable guards that run in production code, and destruction of the old key only after an auditable seal. Schema-evolution systems decide how to make an old schema compatible with a new one; this work decides how long a record may carry two envelopes, when reads may switch to the new one, and when the old key may be destroyed.

**Table 1. Approaches to changing the encryption of stored data.** Yes: addressed; partly: addressed partly or implicitly; no: not addressed.

| Approach | Live reads/writes during re-encryption | Crash recovery mid-way (RPO = 0) | Checkable transition rules | Key-custody cost | Gated key destruction and audit |
|---|---|---|---|---|---|
| Offline dump and batch re-encryption | No (downtime) | Partly (restart batch) | No | No | Partly |
| Parallel old/new systems | Partly (manual routing) | No (manual cutover) | No | No | No |
| Steady-state key rotation (KMS, envelope SDKs, rotation schemes) | No | Partly | No | Partly | Partly |
| Online schema-change tools | Yes (schema, not envelopes) | Partly | No | No | No |
| Formal analysis of security APIs | No | No | Yes (abstract API model) | No | No |
| **This work** | **Yes** | **Yes** | **Partly (bounded check of production guards)** | **Partly (exploratory)** | **Yes** |

### 1.3 Research questions and hypotheses

We evaluate the procedure as a data-management artifact—an explicit state machine whose transition rules are executable, invariants checked after every step, and evidence attached to each irreversible action—and ask three confirmatory questions, reporting one exploratory observation:

- **RQ1 (availability, H1).** Can online re-encryption complete under concurrent reads and writes with zero errors, keeping backfill-phase p95 and p99 latency within max(2 × baseline, baseline + 5 ms) of the pre-migration phase, with every committed record verified at the end?
- **RQ2 (recoverability, H2).** After a crash at 25, 50 or 75% of the backfill, or a key-store timeout at 50%, does automatic rollback restore a consistent dual-write state with RPO = 0, full verification and RTO ≤ 5 s?
- **RQ3 (assurance, H4).** When the checker executes the same production guard functions as the engine, does exhaustive exploration of a bounded abstraction reach no unreadable state and cover every transition, and does removing the guards expose unreadable states?
- **Exploratory (key custody, H3).** Is a per-operation PKCS#11 token round-trip at least 3× slower than a software envelope wrap?

The hypotheses and pass criteria were written into the project plan and the experiment runner (commit 98eb71a) before the PostgreSQL 16 full-profile runs and were not changed afterwards. They are therefore pre-specified, but not externally pre-registered. The same commit also recorded a smaller SQLite smoke run in which H1, H2 and H4 passed and H3 was rejected. H3 was thus written down after its outcome was visible, and we report it as an exploratory observation rather than a confirmatory test.

### 1.4 Contributions

The contributions are data-management ones; no new cryptographic primitive or cryptanalytic result is claimed, and the envelope algorithms are standard inputs.

1. **A dual-envelope record model executed as a guarded state machine.** A five-phase state machine (S0–S4) in which the phase alone determines the read and write paths of each record, every forward and rollback edge has an executable guard, the rollback window closes at a sealed epoch digest, and five invariants rule out premature key destruction and unreadable records (Section 4).
2. **A live re-encryption engine with checkpointed backfill and sealed-epoch cutover.** A backfill worker with per-row checkpoints and conditional updates that cannot overwrite concurrent writes, evaluated over five repeated PostgreSQL 16 runs against a concurrent reader/writer workload (Sections 5 and 6.2).
3. **Crash-safe recovery evidence.** Automatic rollback after crashes and key-store timeouts, with RPO and RTO measured against the workload's own record of committed writes (Section 6.3).
4. **A bounded checker that executes production guard functions, and an operator checklist.** The checker runs the same guard functions as the engine over all reachable abstract states (128 states), a guard-removal ablation shows they are necessary, and the model is turned into phase entry and exit conditions with the evidence to retain (Sections 6.4 and 7.1).

## 2. Related Work

### 2.1 Database schema evolution and migration

Schema evolution research studies how a database changes its logical structure while its data and applications stay in service. Curino et al. introduced PRISM, which represents schema changes as schema modification operators, predicts the impact of a change on queries, and rewrites legacy queries and updates across versions [11]; the same authors later generalized the approach into an automated process for database and application migration [12]. Quintarelli et al. put context at the centre of schema evolution, treating evolution as a data-management process that preserves the meaning of data across contexts [13]. Empirical studies of operational databases show that tables evolve in recognizable patterns and often reach periods of rigidity [14], and schema profiling extracts the implicit structure of document-oriented stores [15]. Surveys cover schema versioning concepts and issues [16], schema extraction for schema-flexible JSON stores [17], and database refactoring as an ordered catalogue of reversible changes [18]. Recent work quantifies the cost of incremental NoSQL refactoring on a scientific database as an input to migration decisions [19], and SPL-DB-Sync keeps database transformations synchronized with feature-driven changes across product-line variants [25]. These works concern structural compatibility and query semantics; per-record encryption envelopes, the coexistence of two wrappings in one row, and an irreversible key-destruction step are outside their model.

### 2.2 Online migration under concurrent traffic

Relational engines provide multi-version concurrency control and row locking [41] and write-ahead logging [42], on which online migration builds. Tools such as gh-ost [20] and pt-online-schema-change [21] copy rows into a shadow structure with a bounded, resumable backfill. Rae et al. [22] describe asynchronous schema change in Google's F1 through a sequence of intermediate states, each compatible with its neighbours, and de Jong et al. [23] study zero-downtime schema evolution for continuous deployment. BullFrog keeps the data in a canonical schema and realizes schema evolution lazily through views that present changes to the application [24]. Our procedure follows the same principle of small, mutually compatible intermediate states, but the states concern the representation of protected records rather than table structure: two envelopes per row, a verification gate before reads cut over, and an irreversible final step. We also use the database's own transactional machinery—conditional updates and a durable checkpoint—rather than a separate shadow table.

### 2.3 Database encryption, key management and key rotation

Envelope encryption with per-record data-encryption keys (DEKs) wrapped under a key-encryption key (KEK) is standard practice, and NIST SP 800-57 [31] describes key states and lifecycles. Our envelopes use AES-256-GCM [43], [44] for payloads, RSA-2048-OAEP [45] as the legacy wrap and ML-KEM-768 [5] with HKDF-SHA256 as the target wrap. Database security research frames the requirements for protecting stored data [26], and studies of database encryption discuss encryption granularity, key management and the performance cost of encrypting fields versus pages or files [27]. Transparent data encryption [28] provides protection at rest with steady-state rotation, application-layer systems such as CryptDICE distribute key management and encryption across cloud storage and computation [29], and ProDB protects query processing with hardware enclaves and oblivious RAM [30]. Cloud KMS documentation [32] provides steady-state rotation, typically by re-wrapping keys lazily. Everspaugh et al. [33] formalize key rotation for authenticated encryption, including updatable schemes in which a server re-encrypts ciphertexts with a token; such schemes reduce per-record work but do not address the operational protocol around it: when reads switch to the new envelope, how a crash midway is undone, and when the old key may be destroyed. Migration guidance and organizational studies define what to migrate to and when—NIST IR 8547 [1], the European Commission recommendation [2], the NCSC milestones [3], ENISA's studies [6], and studies of inventory, crypto-agility and prioritization [7], [8], [46], [47]. Ott et al. [47] point out that research on how systems actually transition is scarce.

### 2.4 Key custody and formal analysis

HSMs and PKCS#11 tokens [48] keep private keys inside a module boundary, and FIPS 140-3 [49] sets module requirements; SoftHSM2 [50] is a software token used for testing. Benchmarks usually ask whether a module sustains a given operation rate. For a migration window the more useful question is which operation custody forces through the token. Formal analyses of PKCS#11 and key-management APIs [39], [40], [51], [52] establish secrecy over token models, and model checking [53] and TLA+ [54] are established ways to verify concurrent designs. Our check is more modest: it executes the guard functions shipped in the engine over a bounded abstraction and does not claim an unbounded proof (Section 7.3).

### 2.5 Fault tolerance and runtime verification

The dependability taxonomy of Avizienis et al. separates availability, reliability, safety and security attributes and defines recoverability as the ability to restore service after a fault [34]. Fault injection, in the tradition of Hsueh et al. [35], is used here to exercise the recovery path at defined points rather than to measure hardware fault rates. Runtime verification monitors a running system against explicit properties derived from a specification [36], [37]; our checker applies the same idea to the transition rules, but runs the production guard functions over an abstraction of the database state rather than monitoring traces. Model-based verification of a real-world system against a controller specification has the same intent of tying a model to implementation behaviour [38], whereas our check covers guard logic over a bounded state space. DevSecOps reviews describe where security activities sit in delivery pipelines [10], not how a running database verifies a security-critical change to its stored data.

## 3. Threat Model, Fault Model and Requirements

**Confidentiality.** We assume an adversary who records encrypted records and wrapped DEKs now and may break the legacy wrap later (for example with a cryptographically relevant quantum computer). The legacy envelope is therefore a liability even though it is unbroken during the migration. After the final phase the legacy private key is destroyed, so legacy envelopes still present in backups or copies become unrecoverable.

**Faults.** We consider fail-stop process crashes and transient key-store timeouts during re-encryption, and operator errors. Crashes are raised in the backfill worker immediately after the durable checkpoint for the record at 25, 50 or 75% of the cohort; the engine is then closed and reopened as a new process would be. A timeout is raised during a key operation of the backfill worker at 50%. Faults are injected only into the backfill thread, while the workload threads keep reading and writing. Operator errors (advancing before the backfill is complete, rolling back after the seal, destroying the legacy key before sealing) are modelled as guard-blocked events.

**Out of scope.** Byzantine behaviour, key compromise and side channels, network partitions and replication, attacks on the target algorithm itself, and HSM failure modes other than timeout.

**Table 2. Requirements and how the design meets them.**

| ID | Requirement | Design response |
|---|---|---|
| R1 | Every record is decryptable by an approved key at every moment before key destruction | Per-record AES-256-GCM DEKs wrapped by the legacy or the target key; legacy key destroyed only after the seal |
| R2 | Live reads and writes never fail because of the migration | Read and write paths are functions of the phase; phase changes are atomic; backfill is incremental |
| R3 | Legacy and target envelopes of a record decrypt to the same plaintext; concurrent writes are never overwritten | Dual-read SHA-256 comparison; conditional update that only fills a missing target envelope |
| R4 | From any pre-seal phase, rollback returns to a consistent legacy-readable state without losing committed writes | Rollback edges guarded by the presence of legacy envelopes; durable epoch metadata and per-row checkpoints; automatic recovery after a fault |
| R5 | Transition safety is checkable and every action is logged tamper-evidently | Guards shared by engine and checker; SHA-256 epoch seal; hash-chained audit log |
| R6 | The legacy key cannot be destroyed prematurely | Destruction requires a sealed epoch, full target coverage, no verification failures and a grace period |
| R7 | The overhead on tail latency is bounded | H1 criterion on backfill-phase p95 and p99 |

## 4. Transition Model

### 4.1 Phases and data paths

A configuration is a pair (s, φ), where s ∈ {S0, …, S4} is the phase and φ ∈ {0, 1} is the epoch-seal flag. The initial configuration is (S0, 0); φ can become 1 only through the seal operation in S3 and then stays 1. The read and write paths are functions of (s, φ), so callers never choose them (Table 3, Fig. 1).

**Table 3. Phases and the data paths they impose.**

| Phase | Name | Write path | Read path |
|---|---|---|---|
| S0 | Legacy | legacy envelope only | legacy (target as fallback if legacy absent) |
| S1 | Dual-write | both envelopes written atomically | legacy |
| S2 | Backfill and dual-read verify | both envelopes | decrypt both, compare SHA-256; mismatch is an error |
| S3 | Cutover and seal | unsealed: both; sealed: target only | unsealed: target first, legacy fallback; sealed: target only |
| S4 | Legacy-key destruction | target only | target only (absorbing phase) |

![Fig. 1. Phases, forward edges (solid), rollback edges (dashed) and the seal operation that closes the rollback window. Guards are given in Table 4.](figures/fig1_state_machine.png)

### 4.2 Transitions and guards

Forward edges are S0→S1, S1→S2, S2→S3 and S3→S4; rollback edges are S1→S0, S2→S1 and S3→S2; the seal σ: (S3, 0) → (S3, 1) is an intra-phase step, and S4 has no outgoing edge. Guards are predicates over a context Γ built from live storage: total rows N, rows with a legacy envelope L, rows with a target envelope P, the backfill cohort size and progress, the verification-failure count v_fail, the liveness of the legacy and target keys k_L and k_P, the seal flag φ and a grace condition g. We write pending = cohort − done, AllLeg = (L ≥ N) and AllTgt = (P ≥ N).

**Table 4. Transitions and guard predicates (the same functions are executed by the engine and by the checker).**

| Edge | Kind | Guard | Meaning |
|---|---|---|---|
| S0→S1 | forward | k_P ∧ k_L | Start dual-write with both keys usable |
| S1→S2 | forward | k_P ∧ k_L | Enter backfill; snapshot the cohort and its upper record id |
| S2→S3 | forward | pending = 0 ∧ v_fail = 0 ∧ AllTgt ∧ k_P | Cut reads over only after a complete, verified backfill |
| σ (seal) | intra-S3 | ¬φ ∧ pending = 0 ∧ v_fail = 0 ∧ AllTgt ∧ k_P | Commit SHA-256 digest over canonical epoch metadata; φ := 1 |
| S3→S4 | forward | φ ∧ AllTgt ∧ v_fail = 0 ∧ g ∧ k_L ∧ k_P | Destroy legacy key only after seal, full coverage and grace |
| S1→S0 | rollback | k_L ∧ done = 0 ∧ AllLeg | Undo dual-write before any backfill work |
| S2→S1 | rollback | k_L ∧ AllLeg | Abort backfill; legacy envelopes stay authoritative |
| S3→S2 | rollback | ¬φ ∧ k_L ∧ AllLeg | Undo cutover only while unsealed |

Every transition appends a history entry with sequence number, edge, reason, timestamp and guard snapshot. Illegal edges and rejected guards raise distinct errors.

### 4.3 Invariants and readability

A row is of one of three archetypes: legacy-only, dual or target-only. A legacy-only row is readable iff k_L, a dual row iff k_L ∨ k_P, a target-only row iff k_P. A configuration is unreadable if any archetype present in it is unreadable. Table 5 lists the safety invariants checked after every operation.

**Table 5. Safety invariants.**

| ID | Invariant | Statement |
|---|---|---|
| INV-1 | Readability precondition | ¬k_L ⇒ (s = S4 ∧ legacy destroyed) |
| INV-2 | No premature destruction | legacy destroyed ⇒ (s = S4 ∧ φ ∧ AllTgt ∧ v_fail = 0) |
| INV-3 | Cutover completeness | s ∈ {S3, S4} ⇒ (AllTgt ∧ pending = 0 ∧ v_fail = 0) |
| INV-4 | Rollback capability | (s ∈ {S0, S1, S2} ∧ N > 0) ⇒ AllLeg |
| INV-5 | Seal integrity | φ ⇒ digest = SHA-256(canonical epoch metadata) |

Three liveness conditions are design objectives rather than checked properties: a complete, verified backfill enables S2→S3; a sealed epoch after the grace period enables S3→S4; and every phase other than S4 has a legal outgoing edge.

**Proposition 1 (bounded).** From (S0, 0) with only legacy-only rows and both keys alive, under any interleaving of writes, advances, backfill steps, seals, rollbacks, crashes, timeouts, injected verification failures and destruction attempts, every reachable configuration satisfies INV-1–INV-5 and contains no unreadable row, provided each transition is taken only when its guard holds. Section 6.4 checks this exhaustively over an abstraction with at most two rows per archetype; Section 7.3 states what the abstraction does not cover.

## 5. Engine Design

### 5.1 Key hierarchy and envelopes

Epoch metadata is stored in the same database as the data rows, so data updates and migration progress are durable together. Keys are held in a three-level hierarchy. A 32-byte master KEK is sealed either by a passphrase (scrypt and AES-256-GCM) or inside a PKCS#11 token (SoftHSM2 AES-GCM). Per-suite KEK key pairs are sealed under the master KEK with AES-256-GCM, with the key identifier, version and suite bound as associated data; the legacy RSA private key is imported as a decrypt-only entry. Each record has its own 32-byte DEK, wrapped in the record envelope and zeroized after use. Key states follow active → decrypt-only → retired, and destroying a key overwrites and removes its sealed material and appends an audit entry; envelopes wrapped to a destroyed key become undecryptable. The ML-KEM implementation is the native backend of the pyca/cryptography library [55]. A row stores the legacy envelope, the target envelope, the SHA-256 of the plaintext and the epoch identifier; the record identifier is bound as associated data in both envelopes.

### 5.2 Storage and concurrency control

SQLite (write-ahead logging) and PostgreSQL 16 adapters implement the same interface. The PostgreSQL adapter keeps one autocommit connection per worker thread to a container with synchronous_commit enabled. The backfill update is a single conditional statement that sets the target envelope only where it is still missing and the stored plaintext hash matches, and reports success only if exactly one row changed. Inside the process a readers–writer lock serializes phase changes against the data path: reads and writes take the shared lock, and transitions, seal, rollback and recovery take the exclusive lock, so a write sees either the old or the new path, never a mixture.

### 5.3 Checkpointed backfill

On S1→S2 the engine snapshots the cohort (rows without a target envelope) and the current maximum record identifier. Rows created later are born dual, because S1 and S2 write both envelopes, and are not counted as backfill progress.

**Algorithm 1. Resumable backfill worker.**

```
checkpoint ← epoch.checkpoint
while rows ← list_after(checkpoint, batch = 128, upper_bound):
    for row in rows:
        if row has a target envelope:              # written by a concurrent dual-write
            verify target envelope against stored plaintext hash
            count row as done (verify_ok or verify_fail)
        else:
            plain ← decrypt(legacy envelope)
            env ← encrypt under target key; verify re-decryption
            if conditional_update(row, env, expected_hash):
                count row as done
            else:                                  # lost the race to a concurrent write
                re-read row and verify its target envelope
        checkpoint ← row.id; persist epoch (checkpoint, counters)
        fault-injection hook
```

A concurrent write that reaches the row between the worker's read and its update makes the conditional update fail; the worker then verifies the concurrent writer's envelope instead. In the full-profile runs this path was common: a median 2,390 skipped updates for a median cohort of 1,887 rows (Section 6.2).

### 5.4 Recovery and audit

After a fault the engine is reopened from durable state: the key store is opened, epoch metadata is loaded and the cryptographic service is rebuilt. Recovery then walks rollback edges while the phase is unsafe: S2→S1 after a fault during backfill, and S3→S2 after a fault in an unsealed cutover. A sealed S3 and S4 are never rolled back. Recovery records the rollback path, its duration and the checkpoint at the fault, and appends an audit event. A full verification then decrypts every row through the current read path, compares it with the stored plaintext hash and with the hashes that the workload recorded for every write it committed. The RPO loss is the number of mismatches, errors and missing committed records. The audit log is a hash-chained sequence of events (initialization, transitions, seal, automatic rollback, key import, rotation and destruction), which together with the epoch history and seal digest forms the evidence given to auditors.

### 5.5 Bounded checker

The checker explores an abstract state that records the phase, seal flag and digest, key liveness, the count of rows per archetype (saturated at two), backfill counters, a verification-failure flag and whether the legacy key has been destroyed. Breadth-first search applies nine events from the initial state: write, advance, backfill step, seal, rollback, crash, key-store timeout, injected verification failure and destruction attempt. Each phase change calls the engine's transition function, each seal calls its seal function, and the invariant checker runs on every reached state. In the ablation mode the forward, seal and destruction guards are bypassed while the edge structure is kept.

## 6. Evaluation

### 6.1 Setup

The two environments are listed in Table 6. The confirmatory results come from five full-profile runs against PostgreSQL 16 (seeds 42–46). Unless stated otherwise we report the median, the interquartile range (IQR, linear-interpolation percentiles over n = 5) and the range. An earlier single full-profile run (seed 20261220) provides per-phase detail and an example epoch record; it is reported in Supplementary Section S2. The key-custody measurements come from a Linux run with SoftHSM2, because SoftHSM2 was not available on the Windows host in any full-profile run. All runs use synthetic plaintexts of 96–384 bytes and a backfill batch size of 128.

**Table 6. Environments.**

| Run | Host | Storage | Workload | Used for |
|---|---|---|---|---|
| Full profile, n = 5 (seeds 42–46) | Windows 11, AMD64, 12 logical CPUs; Python 3.13.3, cryptography 51.0.1 | PostgreSQL 16 (postgres:16-alpine, synchronous_commit on) | 2,000 seed rows; 4 reader + 4 writer threads; 400 rows per fault scenario | E1, E2, E4 |
| Smoke profile, n = 1 | Linux x86_64, 4 CPUs; Python 3.12.16, cryptography 50.0.2 | SQLite WAL | 120 seed rows; 2 reader + 1 writer threads; 48 rows per fault scenario | E3 (SoftHSM2); functional cross-check |

### 6.2 E1: re-encryption under live traffic

**Setup.** The workload threads start in S0. Writers update seeded rows and insert a new record on every seventh write; readers choose uniformly from the live records. After a warm-up the engine walks S0→S1, S1→S2, runs the backfill, verifies all rows, moves to S3, verifies again, seals, moves to S4 and verifies all rows once more against the workload's recorded hashes. Latency is measured per operation by the client.

**Table 7. E1 results over five full-profile runs (PostgreSQL 16).** Complete per-metric statistics are in Supplementary Table S1.

| Metric | Median | IQR | Range |
|---|---:|---:|---:|
| Operations per run | 151,548 | 934 | 148,556–151,668 |
| Errors (error rate) | 0 (0.0) | 0 | 0 in all 5 |
| Throughput (operations/s) | 1,695.48 | 6.38 | 1,664.05–1,723.56 |
| Workload window (s) | 89.2278 | 0.6462 | 86.1915–91.0871 |
| S0 operations | 1,558 | 60 | 1,507–1,708 |
| S0 p95 / p99 latency (ms) | 5.162 / 18.6187 | 0.2283 / 1.2025 | 4.9749–5.7468 / 17.2903–22.2049 |
| S2 (backfill) p95 / p99 latency (ms) | 7.9784 / 9.5803 | 0.1613 / 0.2165 | 7.94–8.2303 / 9.5362–9.9061 |
| H1 ratio S2/S0, p95 | 1.575 | 0.109 | 1.388–1.604 |
| H1 ratio S2/S0, p99 | 0.512 | 0.015 | 0.431–0.566 |
| Backfill cohort done / total | 1,887 / 1,887 | 2 | 1,879–1,890 |
| Updates skipped because a concurrent write won | 2,390 | 20 | 2,381–2,412 |
| Backfill rate (records/s) | 110.37 | 1.72 | 108.79–112.06 |
| Final verification, matches / records | 9,623 / 9,623 | 20 | 9,419–9,641 |
| Final mismatches / errors | 0 / 0 | 0 | 0 in all 5 |

All five runs passed H1 (Table 7). No read or write failed in any phase, the backfill completed its cohort with no pending rows and no verification failures, and the final target-only verification matched every record, including all records written by the workload during the migration. The p95 ratio stayed below 2 in every run (maximum 1.604), so the verdict does not depend on the +5 ms allowance of the criterion. The p99 ratio is below 1 because the S0 window is short and its p99 is dominated by a few warm-up outliers (Section 7.3). Fig. 2 shows p95 latency by phase: the target-only phases (sealed S3 and S4) remain above S0 and S1, and the unsealed S3 phase, in which reads try the target envelope first, is the slowest.

In data-management terms, the procedure sustained a median 1,695.48 operations per second across a median 89.23 s workload window while re-wrapping a median cohort of 1,887 records at 110.37 records per second (Table 7); backfill-phase p95 latency was a median 1.575× the pre-migration p95, and the 2,390 skipped updates per run show that concurrent writers, not the worker, kept ownership of rows they touched.

![Fig. 2. p95 latency by phase over the five full-profile runs (bars: median; whiskers: Q1–Q3). The dashed line is the median H1 limit for the backfill phase (10.324 ms).](figures/fig2_phase_p95.png)

### 6.3 E2: fault injection and automatic rollback

**Setup.** For each scenario, 400 rows are seeded, the engine enters S2, a reader and a writer thread start, and the backfill runs with the fault injector. After the fault the workload stops and its committed-write hashes are captured; the engine is closed, reopened, rolled back automatically and fully verified. RTO runs from the start of reopening to the end of verification; the rollback time covers reopening and rollback only.

**Table 8. E2 results over five full-profile runs (median, IQR in parentheses). All four scenarios passed in every run.**

| Scenario | RTO (ms) | Rollback incl. reopen (ms) | Verified records | RPO lost |
|---|---:|---:|---:|---:|
| Crash at 25% | 516.759 (14.658) | 55.604 (3.061) | 427 / 427 | 0 |
| Crash at 50% | 545.753 (7.183) | 54.746 (2.438) | 456 / 456 | 0 |
| Crash at 75% | 574.957 (38.317) | 54.695 (2.065) | 484 / 484 | 0 |
| Key-store timeout at 50% | 564.788 (27.377) | 55.39 (4.539) | 456 / 456 | 0 |
| Per run: worst-case RTO | 574.957 (35.267); range 561.738–681.732 | | | |
| Per run: mean RTO | 555.533 (9.03) | | | |

In every scenario of every run the engine returned to S1, all invariants held, the audit chain verified and no committed write was lost (H2 accepted 5/5). The worst RTO over all 20 scenario executions was 681.732 ms, well inside the 5 s bound; rollback itself took about a tenth of the RTO, and the rest was full verification of the 427 to 485 rows. Because recovery verifies every row, RTO grows with the number of rows, which matters for planning (Section 7.1).

### 6.4 E4: bounded exhaustive check of the guards

**Table 9. E4 results (identical in all five full-profile runs and in the smoke run).**

| Metric | With guards | Guards bypassed |
|---|---:|---:|
| Reachable abstract states | 128 | — |
| Event attempts explored | 1,152 | — |
| Maximum depth | 11 | — |
| Unreadable states | **0** | **48** |
| Invariant violations | 0 | 724 |
| Transitions covered | 7 / 7 | — |
| Event attempts blocked by guards | 732 | — |
| Runtime, median (IQR) | 58.807 ms (3.15) | — |

With the guards in place, no reachable abstract state was unreadable or violated an invariant, and all seven phase edges were exercised (Table 9; H4 accepted 5/5). With the guards bypassed, 48 states were unreadable. The shortest counterexample writes one legacy-only row in S0 and then advances directly through S1, S2 and S3 to S4, destroying the legacy key before the row was ever re-encrypted. The ablation is close to a sanity check by construction, but it confirms that the guards, and not the edge structure alone, carry the safety argument.

### 6.5 Exploratory: where key custody places the cost

H3 asked whether a per-operation PKCS#11 round-trip is at least 3× slower than a software envelope wrap. Table 10 shows the Linux SoftHSM2 measurements.

**Table 10. Key-operation latency in the Linux smoke run (µs).**

| Operation | n | p50 | p95 |
|---|---:|---:|---:|
| Software ML-KEM-768 DEK wrap (passphrase-sealed key store) | 80 | 65.4 | 74.0 |
| Software ML-KEM-768 DEK unwrap | 80 | 140.6 | 163.9 |
| SoftHSM2 key-store unlock (one master-KEK unseal) | 20 | 1,367.6 | 1,492.8 |
| DEK wrap with HSM-sealed key store | 80 | 65.8 | 80.6 |
| DEK unwrap with HSM-sealed key store | 80 | 137.7 | 148.6 |
| PKCS#11 token AES-GCM round-trip | 40 | 63.0 | 76.8 |

The token round-trip was 0.96× the software wrap (63.0 vs 65.4 µs), so H3 is rejected; as explained in Section 1.3, this outcome was already visible when H3 was written down. The engine never performs a token call per record: it unseals the master KEK once per session (1,367.6 µs, 20.91× a software wrap) and then wraps DEKs in process memory. With this design, the HSM-attributable cost is the session unlock, and the security cost is that the unsealed master key is resident in memory for the session. SoftHSM2 runs on the host CPU, so these figures say nothing about hardware HSM latency; they only show that custody design, not the HSM itself, decides where the cost falls. The Windows host's software wrap p50 (median 66.0 µs, IQR 3.4, over five runs) was close to the Linux value; the full software baseline is in Supplementary Table S8.

### 6.6 Verdicts

**Table 11. Hypothesis verdicts.**

| ID | Criterion (pre-specified) | Observed | Verdict |
|---|---|---|---|
| H1 | Error rate 0; S2 p95 and p99 ≤ max(2 × S0, S0 + 5 ms); final verification 100% | 5/5 runs; p95 ratio median 1.575 (IQR 0.109), p99 ratio median 0.512 (IQR 0.015); final verification median 9,623 / 9,623 | Accepted (5/5) |
| H2 | Four fault scenarios: fault injected, rollback to S1, RPO lost 0, verification 100%, invariants hold, RTO ≤ 5,000 ms | 4/4 scenarios in 5/5 runs; worst-case RTO median 574.957 ms (IQR 35.267) | Accepted (5/5) |
| H4 | No unreadable state, no invariant violation, all edges covered; ablation exposes unreadable states | 128 states, 0 unreadable, 7/7 edges; ablation 48 unreadable | Accepted (5/5) |
| H3 (exploratory) | Token round-trip p50 ≥ 3 × software wrap p50 | 0.96× (Linux smoke run; not measurable on the Windows host) | Rejected |

The smoke run on SQLite passed H1, H2 and H4 as well. Its absolute values are not comparable with the PostgreSQL runs and are given in Supplementary Section S4.

## 7. Discussion

### 7.1 Operational implications for database teams

The state machine yields phase entry conditions, actions and the evidence to retain, which can be handed to database, security and key-custody teams as a checklist (Table 12).

**Table 12. Operator checklist derived from the model.**

| Step | Precondition | Action | Evidence to retain | Way back |
|---|---|---|---|---|
| S0→S1 | Target key active; legacy key usable | Enable dual-write; watch write latency | History entry with guard snapshot | S1→S0 while no row has been backfilled |
| S1→S2 | Both keys usable | Snapshot cohort; run checkpointed backfill | Backfill counters, checkpoint, verification failures | S2→S1 (legacy envelopes authoritative) |
| S2→S3 | Nothing pending; no verification failure; every row has a target envelope | Cut reads over to the target envelope | Dual-read and target-first verification counts | S3→S2 while unsealed |
| Seal | Same as S2→S3 | Commit the epoch digest | Seal digest, epoch history, audit chain | None after the seal |
| S3→S4 | Sealed; grace elapsed; both keys alive; no failures | Destroy the legacy key | Destruction audit entry; final target-only verification | None (irreversible) |

Three points follow for security management. First, the rollback window is an explicit artifact: it closes at the seal, and the seal digest makes later tampering with epoch metadata detectable (INV-5). Change-approval boards can therefore approve the seal and the destruction as separate decisions. Second, until the seal, recovery depends on legacy envelopes still being present (INV-4); a clean-up job that drops legacy envelopes early silently removes the way back. Third, destroying the legacy key is a change event with its own preconditions and evidence, which allows it to be scheduled after a grace period rather than performed as clean-up. For capacity planning, the median backfill rate of 110.37 records/s in this configuration means that large tables need either longer windows or parallel workers, and recovery time grows with the number of rows that recovery verifies.

For key custody, the exploratory result suggests three practices: budget for the session unlock and bound how long the unsealed master key stays resident (the engine drops its key cache and locks the key store on close); treat "every DEK operation through the HSM" as a separate deployment mode with its own cost model, measured on the target module; and scope migration keys so that a resident master key is exposed for a bounded window rather than indefinitely.

**Implications for database management practice.** Three practices generalize beyond key transition. First, transition rules can be written once as guard functions that the production engine and the checker both execute, so the verified model cannot drift from the running code. Second, each irreversible maintenance action can be gated on a machine-checkable precondition and leave an audit record (Table 12), turning a runbook step into an invariant that is checked at the moment of the change. Third, the operator checklist can serve as a release-evidence checklist: every phase records its precondition, action, evidence to retain and way back, so reviewers can see what was verified before an action that cannot be undone. The same pattern applies to other maintenance changes that alter persistent state under live traffic, such as schema or format migrations with an irreversible clean-up step.

### 7.2 What "zero downtime" means here

The E1 result supports a precise claim: in five runs, about 151,000 live operations spanning S0 to S4 completed without a single failed read or write, backfill-phase p95 latency stayed within 1.604× of the pre-migration phase, and every committed record verified. It does not claim that latency is unaffected (Fig. 2 shows a lasting increase after cutover, consistent with extra envelope work per operation) or that heavier workloads would stay within the same bound.

### 7.3 Threats to validity

**Construct validity.** Latency is measured around each engine call by the client and includes Python thread scheduling. RTO includes full verification, which makes it conservative; rollback time alone is reported separately. RPO is checked against the workload's own record of committed writes rather than against the database alone.

**Internal validity.** The S0 window is short (a median 1,558 operations), so its p99 is unstable; the p95 ratio is therefore the main basis for H1. The +5 ms allowance would have passed larger relative increases on a faster baseline: in the SQLite smoke run the p95 ratio was 2.324× and passed only through that allowance. Faults are injected at checkpoint boundaries and only into the backfill thread; crashes inside a database transaction rely on the storage engine's atomicity. There is no control run without migration and no comparison with a simple alternative such as locking the table for a batch re-encryption, so the cost of the procedure is shown relative to its own pre-migration phase only.

**External validity.** The runs use a single PostgreSQL 16 node in a container, 2,000 seed rows of 96–384 bytes, and one process that hosts readers, writers and the backfill worker. Replicated clusters, connection pools across processes, large objects and production traces are outside the measurement. The key-custody data come from a different host and from a software token.

**The bounded check.** The checker saturates each archetype count at two. Because a backfill step subtracts one from a saturated count, the abstraction is not a sound over-approximation for arbitrary row counts, and the result is an exhaustive check of the guard logic over this abstraction, not a proof for all databases. The race between a concurrent write and the backfill update, a crash in the middle of a row update and the liveness conditions are not represented in the model; they are covered only by the engine's conditional update, by testing and by E1 and E2. A TLA+ specification [54] cross-checked against the engine would strengthen this part.

**Conclusion validity.** Five runs give stable medians with narrow IQRs (for example, 934 operations on a median of 151,548), but five runs on one host cannot establish behaviour across hardware.

### 7.4 Limitations and future work

The engine assumes one writer process and an in-process lock for phase changes; a multi-node deployment needs a distributed epoch lease and fencing tokens so that a stale node cannot write under an outdated path. Overlapping migrations and rollback to an earlier epoch after a seal are out of scope. Hardware HSMs may change the custody picture in either direction. Further work includes sweeps over table size, batch size and checkpoint granularity; a control run and a baseline comparison; key-custody measurement on the same host and on a vendor module; and linking a schema-level cryptographic inventory to the state machine so that each table's phase is tracked in production tooling.

## 8. Conclusion

We treated the re-encryption of live database records, and the destruction of the key it replaces, as a data-management procedure in which the transition rules are executable and verifiable. A five-phase guarded state machine with rollback edges that close at a sealed epoch, five invariants and a hash-chained audit trail was implemented over PostgreSQL 16 and evaluated with a migration from an RSA-2048 to an ML-KEM-768 envelope. Over five runs, live traffic of about 151,000 operations per run saw no failed operation while the corpus was re-encrypted, backfill-phase p95 latency stayed at a median 1.575× the pre-migration level, crashes and key-store timeouts were recovered automatically with no lost committed write in under 0.7 s, and the guard logic admitted no unreadable abstract state. Because the engine and the checker execute the same guard functions, the argument that the transition is safe is tied to the code that performs it. The procedure, its checklist and its artifacts give database teams a concrete way to change the protection of live data, including the move to post-quantum key establishment, without downtime and with verifiable evidence for each irreversible step.

## Declarations

**CRediT authorship contribution statement.** Jongjae Lee: Conceptualization, Methodology, Software, Validation, Formal analysis, Investigation, Data curation, Visualization, Writing – original draft, Writing – review & editing.

**Declaration of competing interest.** The author has prepared a business plan for a commercial version of the engine described here (Q-Migrate); no company funded or had any role in this research. The author declares no other competing interests.

**Related manuscripts.** Two companion manuscripts are derived from the same project and are disclosed here. (i) A companion manuscript on an offline four-stage pipeline for post-quantum migration in air-gapped enterprises (cryptographic inventory, prioritization, offline transformation and verification) is under review at *Information and Software Technology* (INFSOF-D-26-03294); it reports no live-database state transitions, crash recovery or bounded guard checking, and its code paths, datasets and metrics are disjoint from those reported here. (ii) A companion manuscript on tiered re-wrapping and on-chain crypto-shredding for long-term records is being prepared for a separate journal; it concerns scheduling and on-chain registry design, whereas this paper concerns online state transitions and rollback in live databases. The three manuscripts have no overlapping results.

**Funding.** This research did not receive any specific grant from funding agencies in the public, commercial, or not-for-profit sectors.

**Declaration of generative AI and AI-assisted technologies in the manuscript preparation process.** During the preparation of this work the author used OpenCode and Claude Code (Anthropic) to run experiment and analysis scripts, and Claude Code to assist with drafting, revising and language-editing the manuscript and with cross-checking reported values against the result files. After using these tools, the author reviewed and edited the content as needed and takes full responsibility for the content of the published article.

**Data availability.** Code, run scripts, tests, raw result files and a SHA-256 manifest of all artifacts are available at https://github.com/leeyonsei78/qmigrate_poc (branch paper/is-submission; manuscript sources and results in paper/zero_downtime_q1/). All result files were checked for hostnames, user-identifying paths, credentials and personal data, and none were present. Supplementary Material contains the complete statistics for every metric, the single reference run, the software key-operation baseline, the smoke run, reproduction commands and the guard and event definitions.

## References

[1] D. Moody, R. Perlner, A. Regenscheid, A. Robinson, and D. Cooper, *Transition to Post-Quantum Cryptography Standards*, NIST IR 8547, initial public draft, Nov. 2024, https://doi.org/10.6028/NIST.IR.8547.ipd; final version, Oct. 2026, https://doi.org/10.6028/NIST.IR.8547

[2] European Commission, *Commission Recommendation (EU) 2024/1101 of 11 April 2024 on a Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography*, Official Journal of the European Union, OJ L 2024/1101, Apr. 2024. http://data.europa.eu/eli/reco/2024/1101/oj

[3] UK National Cyber Security Centre, *Timelines for migration to post-quantum cryptography*, Mar. 2025. https://www.ncsc.gov.uk/guidance/pqc-migration-timelines (accessed Dec. 2026)

[4] M. Mosca, "Cybersecurity in an era with quantum computers: Will we be ready?" *IEEE Security & Privacy*, vol. 16, no. 5, pp. 38–41, 2018. https://doi.org/10.1109/MSP.2018.3761723

[5] National Institute of Standards and Technology, *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard*, Aug. 2024. https://doi.org/10.6028/NIST.FIPS.203

[6] European Union Agency for Cybersecurity (ENISA), *Post-Quantum Cryptography: Current State and Quantum Mitigation*, v2, May 2021, https://www.enisa.europa.eu/publications/post-quantum-cryptography-current-state-and-quantum-mitigation; and *Post-Quantum Cryptography: Integration Study*, Oct. 2022, https://www.enisa.europa.eu/publications/post-quantum-cryptography-integration-study (accessed Dec. 2026)

[7] D. Joseph, R. Misoczki, M. Manzano, J. Tricot, F. Dominguez Pinuaga, O. Lacombe, S. Leichenauer, J. Hidary, P. Venables, and R. Hansen, "Transitioning organizations to post-quantum cryptography," *Nature*, vol. 605, pp. 237–243, 2022. https://doi.org/10.1038/s41586-022-04623-2

[8] C. Näther, D. Herzinger, S.-L. Gazdag, J.-P. Steghöfer, S. Daum, and D. Loebenberger, "Migrating software systems toward post-quantum cryptography—A systematic literature review," *IEEE Access*, vol. 12, pp. 132107–132126, 2024. https://doi.org/10.1109/ACCESS.2024.3450306

[9] M. H. Hasan, M. H. Osman, N. I. Admodisastro, and S. Muhammad, "Legacy systems to cloud migration: A review from the architectural perspective," *Journal of Systems and Software*, vol. 202, art. no. 111702, 2023. https://doi.org/10.1016/j.jss.2023.111702

[10] X. Zhao, T. Clear, and R. Lal, "Identifying the primary dimensions of DevSecOps: A multi-vocal literature review," *Journal of Systems and Software*, vol. 214, art. no. 112063, 2024. https://doi.org/10.1016/j.jss.2024.112063

[11] C. Curino, H. J. Moon, and C. Zaniolo, "Graceful database schema evolution: the PRISM workbench," *Proceedings of the VLDB Endowment*, vol. 1, no. 1, pp. 761–772, 2008. https://doi.org/10.14778/1453856.1453939

[12] C. Curino, H. J. Moon, A. Deutsch, and C. Zaniolo, "Automating the database schema evolution process," *The VLDB Journal*, vol. 22, no. 1, pp. 73–98, 2013. https://doi.org/10.1007/s00778-012-0302-x

[13] E. Quintarelli, E. Rabosio, and L. Tanca, "A principled approach to context schema evolution in a data management perspective," *Information Systems*, vol. 49, pp. 65–101, 2015. https://doi.org/10.1016/j.is.2014.11.008

[14] P. Vassiliadis, A. V. Zarras, and I. Skoulis, "Gravitating to rigidity: Patterns of schema evolution – and its absence – in the lives of tables," *Information Systems*, vol. 63, pp. 24–46, 2017. https://doi.org/10.1016/j.is.2016.06.010

[15] E. Gallinucci, M. Golfarelli, and S. Rizzi, "Schema profiling of document-oriented databases," *Information Systems*, vol. 75, pp. 13–25, 2018. https://doi.org/10.1016/j.is.2018.02.007

[16] J. F. Roddick, "A survey of schema versioning issues for database systems," *Information and Software Technology*, vol. 37, no. 7, pp. 383–393, 1995. https://doi.org/10.1016/0950-5849(95)91494-K

[17] M. Klettke, U. Störl, and S. Scherzinger, "Schema extraction and structural outlier detection for JSON-based NoSQL data stores," in *Datenbanksysteme für Business, Technologie und Web (BTW 2015)*, Lecture Notes in Informatics, vol. P-241, Gesellschaft für Informatik, Bonn, 2015, pp. 425–444.

[18] S. W. Ambler and P. J. Sadalage, *Refactoring Databases: Evolutionary Database Design*. Upper Saddle River, NJ: Addison-Wesley, 2006.

[19] E. Gallinucci, M. Golfarelli, W. Radwan, G. Zarate, and A. Abelló, "Impact study of incremental NoSQL refactoring in SkyServer database," *Information Systems*, vol. 140, art. no. 102743, 2026. https://doi.org/10.1016/j.is.2026.102743

[20] GitHub, *gh-ost: GitHub's online schema-migration tool for MySQL*. https://github.com/github/gh-ost (accessed Dec. 2026)

[21] Percona LLC, *pt-online-schema-change — Percona Toolkit Documentation*. https://docs.percona.com/percona-toolkit/pt-online-schema-change.html (accessed Dec. 2026)

[22] I. Rae, E. Rollins, J. Shute, S. Sodhi, and R. Vingralek, "Online, asynchronous schema change in F1," *Proceedings of the VLDB Endowment*, vol. 6, no. 11, pp. 1045–1056, 2013.

[23] M. de Jong, A. van Deursen, and A. Cleve, "Zero-downtime SQL database schema evolution for continuous deployment," in *Proc. 39th IEEE/ACM International Conference on Software Engineering: Software Engineering in Practice Track (ICSE-SEIP)*, 2017, pp. 143–152. https://doi.org/10.1109/ICSE-SEIP.2017.5

[24] S. Bhattacherjee, G. Liao, M. W. Hicks, and D. J. Abadi, "BullFrog: Online schema evolution via lazy evaluation," in *Proceedings of the 2021 International Conference on Management of Data (SIGMOD '21)*, 2021, pp. 194–206. https://doi.org/10.1145/3448016.3452842

[25] D. Ramos-Vidal, W. K. G. Assunção, A. Cortiñas, M. R. Luaces, Ó. Pedreira, and Á. S. Places, "SPL-DB-Sync: Seamless database transformation during feature-driven changes," *Journal of Systems and Software*, vol. 222, art. no. 112285, 2024. https://doi.org/10.1016/j.jss.2024.112285

[26] E. Bertino and R. Sandhu, "Database security—concepts, approaches, and challenges," *IEEE Transactions on Dependable and Secure Computing*, vol. 2, no. 1, pp. 2–19, 2005. https://doi.org/10.1109/TDSC.2005.9

[27] A. Shmueli, R. Vaisenberg, E. Elovici, and C. Glezer, "Database encryption: an overview of contemporary challenges and design considerations," *ACM SIGMOD Record*, vol. 38, no. 3, pp. 29–34, 2009. https://doi.org/10.1145/1815933.1815940

[28] Microsoft, *Transparent data encryption (TDE) — SQL Server*, Microsoft Learn. https://learn.microsoft.com/en-us/sql/relational-databases/security/encryption/transparent-data-encryption (accessed Dec. 2026)

[29] A. Rafique, D. Van Landuyt, E. Heydari Beni, B. Lagaisse, and W. Joosen, "CryptDICE: Distributed data protection system for secure cloud data storage and computation," *Information Systems*, vol. 96, art. no. 101671, 2021. https://doi.org/10.1016/j.is.2020.101671

[30] Z. Han and H. Hu, "ProDB: A memory-secure database using hardware enclave and practical oblivious RAM," *Information Systems*, vol. 96, art. no. 101681, 2021. https://doi.org/10.1016/j.is.2020.101681

[31] E. Barker, *NIST SP 800-57 Part 1 Rev. 5: Recommendation for Key Management: Part 1 – General*, National Institute of Standards and Technology, May 2020. https://doi.org/10.6028/NIST.SP.800-57pt1r5

[32] Amazon Web Services, *AWS Key Management Service Developer Guide — AWS KMS cryptography essentials*. https://docs.aws.amazon.com/kms/latest/developerguide/kms-cryptography.html (accessed Dec. 2026)

[33] A. Everspaugh, K. G. Paterson, T. Ristenpart, and S. Scott, "Key rotation for authenticated encryption," in *Advances in Cryptology – CRYPTO 2017*, Lecture Notes in Computer Science, vol. 10403, Springer, 2017, pp. 98–129. https://doi.org/10.1007/978-3-319-63697-9_4

[34] A. Avizienis, J.-C. Laprie, B. Randell, and C. Landwehr, "Basic concepts and taxonomy of dependable and secure computing," *IEEE Transactions on Dependable and Secure Computing*, vol. 1, no. 1, pp. 11–33, 2004. https://doi.org/10.1109/TDSC.2004.2

[35] M.-C. Hsueh, T. K. Tsai, and R. K. Iyer, "Fault injection techniques and tools," *IEEE Computer*, vol. 30, no. 4, pp. 75–82, 1997. https://doi.org/10.1109/2.585157

[36] M. Leucker and C. Schallhart, "A brief account of runtime verification," *The Journal of Logic and Algebraic Programming*, vol. 78, no. 5, pp. 293–303, 2009. https://doi.org/10.1016/j.jlap.2008.08.004

[37] E. Bartocci, Y. Falcone, A. Francalanza, and G. Reger, "Introduction to runtime verification," in *Lectures on Runtime Verification*, Lecture Notes in Computer Science, vol. 10457, Springer, 2018, pp. 1–33. https://doi.org/10.1007/978-3-319-75632-5_1

[38] F. A. da Silva Mendonça, M. Conserva Filho, and A. Mota, "Investigating the correctness of a robotic system via RoboChart: A real-world medication dispensing system," *Journal of Systems and Software*, vol. 247, art. no. 113230, 2026. https://doi.org/10.1016/j.jss.2026.113230

[39] S. Delaune, S. Kremer, and G. Steel, "Formal security analysis of PKCS#11 and proprietary extensions," *Journal of Computer Security*, vol. 18, no. 6, pp. 1211–1245, 2010. https://doi.org/10.3233/JCS-2009-0394

[40] V. Cortier and G. Steel, "A generic security API for symmetric key management on cryptographic devices," *Information and Computation*, vol. 238, pp. 208–232, 2014. https://doi.org/10.1016/j.ic.2014.07.010

[41] The PostgreSQL Global Development Group, *PostgreSQL 16 Documentation*, 2023. https://www.postgresql.org/docs/16/

[42] SQLite Consortium, *Write-Ahead Logging*. https://www.sqlite.org/wal.html (accessed Dec. 2026)

[43] M. Dworkin, *NIST SP 800-38D: Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*, National Institute of Standards and Technology, Nov. 2007. https://doi.org/10.6028/NIST.SP.800-38D

[44] National Institute of Standards and Technology, *FIPS 197: Advanced Encryption Standard (AES)*, Nov. 2001. https://doi.org/10.6028/NIST.FIPS.197

[45] K. Moriarty, B. Kaliski, J. Jonsson, and A. Rusch, *RFC 8017: PKCS #1: RSA Cryptography Specifications Version 2.2*, IETF, Nov. 2016. https://doi.org/10.17487/RFC8017

[46] L. Marchesi, M. Marchesi, and R. Tonelli, "A survey on cryptoagility and agile practices in the light of quantum resistance," *Information and Software Technology*, vol. 178, art. no. 107604, 2025. https://doi.org/10.1016/j.infsof.2024.107604

[47] D. Ott, K. G. Paterson, and D. Moreau, "Where is the research on cryptographic transition and agility?" *Communications of the ACM*, vol. 66, no. 4, pp. 29–32, 2023. https://doi.org/10.1145/3567825

[48] OASIS, *PKCS #11 Cryptographic Token Interface Base Specification*, Version 2.40 (2015) and Version 3.0 (2020).

[49] National Institute of Standards and Technology, *FIPS 140-3: Security Requirements for Cryptographic Modules*, Mar. 2019. https://doi.org/10.6028/NIST.FIPS.140-3

[50] OpenDNSSEC, *SoftHSM version 2*. https://github.com/softhsm/SoftHSMv2 (accessed Dec. 2026)

[51] S. Fröschle and G. Steel, "Analysing PKCS#11 key management APIs with unbounded fresh data," in *Foundations and Applications of Security Analysis (ARSPA-WITS 2009)*, Lecture Notes in Computer Science, vol. 5511, Springer, 2009, pp. 92–106. https://doi.org/10.1007/978-3-642-03459-6_7

[52] R. Künnemann, "Automated backward analysis of PKCS#11 v2.20," in *Principles of Security and Trust (POST 2015)*, Lecture Notes in Computer Science, vol. 9036, Springer, 2015, pp. 219–238. https://doi.org/10.1007/978-3-662-46666-7_12

[53] E. M. Clarke, O. Grumberg, and D. A. Peled, *Model Checking*, MIT Press, 1999.

[54] L. Lamport, *Specifying Systems: The TLA+ Language and Tools for Hardware and Software Engineers*, Addison-Wesley, 2002.

[55] Python Cryptographic Authority, *cryptography* library documentation, versions 50.0.2 and 51.0.1. https://cryptography.io (accessed Dec. 2026)
