# From Cryptographic Inventory to Verified Migration: An Offline Four-Stage Pipeline for Post-Quantum Transition in Air-Gapped Enterprises

**Author:** Jongjae Lee · Independent Researcher, Seoul, Republic of Korea · ORCID: 0009-0001-2693-1482 · E-mail: privat@naver.com

**Article type:** Research Paper (Information and Software Technology)

> **Draft status (2026-12-23).** This is the first complete draft of the IST submission package. The three-repeat measurements on the Windows host are complete: three fresh 10,000-record batch runs and three signature-benchmark runs (2026-12-23) are recorded in `paper/ist/repeats/summary.json`, and their median/IQR statistics are reported in the Abstract, Section 6.4 and Tables 10–11. All numbers are taken from committed repository artifacts identified in Appendix A and cross-checked by `paper/ist/verify_package.py`; no value is estimated.

## Abstract

**Context.** Long-lived enterprise systems in air-gapped networks still rely on quantum-vulnerable cryptography such as RSA-2048 and ECDSA-P256, and transition guidance calls for cryptographic inventories and staged migration. Practitioners lack an offline toolchain that can discover, transform and verify legacy data without network access.
**Objectives.** This paper presents and evaluates Q-Migrate, an air-gapped four-stage pipeline that (i) builds a CycloneDX-based cryptographic bill of materials (CBOM), (ii) orders records for migration, (iii) transforms them with ML-KEM-768 or hybrid X25519+ML-KEM-768 key encapsulation and ML-DSA-65 signatures, and (iv) verifies plaintext integrity and emits an auditable report.
**Methods.** We implemented the pipeline in Python with an offline wheelhouse, a socket-level egress guard and a 67-test suite including a real SoftHSM2 PKCS#11 token path. We evaluated it on a synthetic insurance/finance estate and a 10,000-record batch, measuring discovery agreement, integrity, tamper detection, latency, memory, storage and repeatability.
**Results.** The scanner identified 26 components across 35 occurrences (21 quantum-vulnerable) with 100% agreement to ground truth and no findings on a secure reference; opt-in Java/C# rules found 33 components and 42 occurrences. All 15 pipeline verifications and 10,000/10,000 batch records matched SHA-256 (100%); 12/12 tampered ciphertexts detected; storage grew by 2.73%; zero network attempts occurred. Three 10,000-record repeat runs on one host had a median of 93.39 s (IQR 0.40 s; 107.07 records/s, p95 42.37 ms).
**Conclusion.** An offline, artifact-verified pipeline can make post-quantum migration executable, auditable and reproducible in air-gapped enterprises. Evaluation uses synthetic fixtures and two hosts; live-database transition is reported in a companion study.

**Keywords:** post-quantum cryptography; cryptographic bill of materials; software migration; air-gapped systems; cryptographic agility; empirical software engineering; ML-KEM

## 1. Introduction

Cryptography is rarely a single library call in a long-lived enterprise system. It is spread across source code in several languages, configuration files, database schemas, stored records and certificates, and it accumulates in layers as systems age. The transition to post-quantum cryptography (PQC) turns this accumulated material into a software engineering problem: every RSA-2048 key transport, ECDSA-P256 signature and TLS cipher suite has to be found, understood, replaced and shown to have been replaced without corrupting the data they protect. NIST has standardized ML-KEM (FIPS 203) and ML-DSA (FIPS 204) [1], [2], and its transition report, NIST IR 8547, sets deprecation and disallowance dates for quantum-vulnerable algorithms [3]. The European Commission's recommendation (EU) 2024/1101 asks Member States for a coordinated transition roadmap [6], the UK National Cyber Security Centre publishes 2028, 2031 and 2035 milestones for discovery, priority migration and completion [7], and NIST SP 800-57 Part 1 Rev. 5 describes key-management lifecycles that assume orderly algorithm replacement [4]. For records that must be protected for decades — insurance policies, claims, settlement instructions and similar financial records — Mosca's inequality argues that the migration clock is already running because data recorded today can be decrypted later with a future quantum computer [5].

Guidance and research agree on the first step: organizations need a cryptographic inventory, typically expressed as a cryptography bill of materials (CBOM) in the CycloneDX 1.6 format [12]. They also agree that the last step is verification: migration is only complete when the transformed records still decrypt to the original content, old keys can no longer be abused, and an auditor can inspect the evidence. What lies between those two steps, however, is largely the responsibility of the software team that owns the system. In an air-gapped enterprise network — the setting common for financial and insurance records in regulated markets — that team cannot install a cloud scanning service, call an external key-management API, or download packages at run time. It needs an offline toolchain that can be executed and audited inside the perimeter.

Recent software-engineering work has begun to address pieces of the problem. Marchesi, Marchesi and Tonelli survey crypto-agility and agile practices in the light of quantum resistance [8]; Herrera et al. model post-quantum transition risk as a graph over TLS 1.3 and TLCP configurations [9]; Zhang states a research vision for quantum-safe software engineering [10]; and Bifolco et al. study the accuracy of a widely used dependency-graph inventory, a reminder that inventory artifacts themselves are empirical software-engineering objects that need evaluation [11]. Tool-oriented work includes the CycloneDX CBOM object model and its authoritative guide [12], BF-CBOM's comparative CBOM analysis at scale [13], NIST's draft on automated cryptographic discovery and inventory [14], and runtime inventories such as Calchas for cloud-native services [15]. Governance frameworks, such as S-CAG for 5G/6G service meshes [16], and prioritization frameworks for enterprise architectures [17] complement the literature, and Campbell analyses enterprise migration timelines and strategic frameworks [18]. Nevertheless, we are not aware of an openly available software artifact that implements the whole offline path — discovery, prioritization, transformation with key lifecycle management, and record-level integrity verification — and that is itself evaluated as a software-engineering artifact with reproducible evidence.

This paper presents Q-Migrate, a four-stage offline pipeline and its evaluation. The pipeline is implemented in Python with a pinned offline wheelhouse and a socket-level egress guard. It targets an air-gapped enterprise estate composed of source code, configuration, SQL, stored record envelopes and certificates. The pipeline produces machine-readable artifacts at every stage: a CycloneDX-based `cbom.json`, a priority plan, transformed records, and an audit report containing verification results, tamper tests, latency measurements, key lifecycle events and SHA-256 manifests.

The evaluation is framed by three research questions that follow the four stages:

- **RQ1 (Discovery).** How accurately can an offline, rule-based scanner identify legacy and quantum-vulnerable cryptographic assets across multiple artifact types and languages, measured against a ground-truth corpus? Specifically: does it recover the expected components and occurrences, does it avoid false positives on a secure reference implementation, and what do opt-in Java/C# rules add?
- **RQ2 (Transformation and integrity).** Can the fully automated transformation preserve plaintext content, detect tampering with the transformed envelopes and remain readable after key rotation? Specifically: do all pipeline verifications match the original SHA-256, are copied Mode A payloads byte-identical, are all tamper scenarios detected, is every old envelope still readable after rotation, and what is the size overhead?
- **RQ3 (Scale, air-gap and reproducibility).** What does a 10,000-record batch cost in time, latency, memory and storage, with zero network egress, and can the whole result be repeated from the sealed artifact package? We also report the test suite and the run-to-run variation that motivated a repeated-measurement protocol.

The paper makes four contributions:

1. **An artifact-driven, air-gapped four-stage pipeline.** Every stage emits a machine-readable artifact — a CycloneDX 1.6-based CBOM, a migration priority plan, transformed records, and an audit report — and a socket-level egress guard blocks and counts every outbound attempt (zero attempts were observed). A SHA-256 manifest seals the outputs.
2. **Multi-artifact, multi-language cryptographic discovery.** A deterministic scanner covers Python, opt-in Java/Spring and C#/.NET, configuration, SQL, stored records and PEM certificates. On a synthetic insurance/finance estate it identifies 26 components across 35 occurrences (21 quantum-vulnerable, 14 classically weak or deprecated) with 100% agreement to ground truth and no findings on a secure reference; the opt-in Java/C# rules identify 33 components and 42 occurrences.
3. **Automated transformation with two strategies, signature migration and key lifecycle management.** Mode A re-wraps data-encryption keys (DEKs) from RSA-2048-OAEP to ML-KEM-768 or hybrid X25519+ML-KEM-768 without touching AES-256-GCM payload ciphertexts; Mode B re-encrypts legacy directly RSA-encrypted fields under ML-KEM-768 plus AES-256-GCM; signatures are migrated from ECDSA-P256 to ML-DSA-65 or an ECDSA+ML-DSA hybrid. The key manager supports versioned keys, rotation with `decrypt_only` old versions, crypto-shredding, a hash-chained audit log and a PKCS#11/SoftHSM2 sealer with an explicit passphrase-sealer fallback.
4. **Empirical evidence and a reproducibility package.** On the pipeline corpus, SHA-256 agrees for 15/15 record verifications, 12/12 payload-ciphertext comparisons and 12/12 tamper scenarios; a 10,000-record batch verifies 10,000/10,000 records with 2.73% storage growth and zero network attempts; a 67-test suite includes a real SoftHSM2 PKCS#11 token path; and SHA-256 manifests plus an offline wheelhouse make the results reproducible without internet access.

**What is new here, and how it relates to companion manuscripts.** This paper is a software-engineering companion to two cryptographic studies: a live-database state-transition procedure (companion A, under review) [35] and a policy-aware tiered re-wrapping and on-chain crypto-shredding study (companion B, under review) [36]. It shares only standard cryptographic primitives and envelope formats with them. Companion A concerns live traffic, concurrency, crash-safe rollback and a guard state machine on a relational database; companion B concerns scheduling optimality, cloud key-management costs and an on-chain registry. This paper contributes the offline migration toolchain, its multi-language discovery and transformation components, and an empirical evaluation of integrity, scale and reproducibility. No live-traffic, rollback, scheduling-optimality, cloud-KMS or on-chain results are reported here. In particular, the prioritization stage applies well-known weighted shortest-processing-time (WSPT) ordering [21] as an engineering choice and does not claim its optimality as a contribution. To avoid a terminology clash with companion A, we call the automatic detection of legacy, hybrid and ML-KEM-768 envelopes on read *multi-generation read compatibility* rather than "dual-read": in this paper the term never denotes a two-envelope comparison under live traffic.

The remainder of the paper is organized as follows. Section 2 reviews background and related work. Section 3 states requirements and design goals. Section 4 describes the pipeline, Section 5 its implementation and reproducibility package, and Section 6 the empirical evaluation. Section 7 discusses implications, boundary with companion work and limitations; Section 8 concludes.

## 2. Background and Related Work

### 2.1 Transition guidance and the software-engineering framing

Post-quantum migration is now a scheduled engineering programme rather than a research question. FIPS 203 specifies ML-KEM [1] and FIPS 204 specifies ML-DSA [2]; NIST IR 8547 sets transition dates and recommends starting inventories early [3]; NIST SP 800-57 Part 1 Rev. 5 provides the key-management vocabulary (cryptoperiods, key states, rotation and destruction) that we reuse [4]. The European Commission's recommendation (EU) 2024/1101 [6] and the UK NCSC timeline [7] place discovery, prioritized migration and completion at 2028, 2031 and 2035-style horizons. RFC 7696 gives guidance on algorithmic agility and mandatory-to-implement algorithm selection, i.e. designing systems so that algorithms can be replaced [19]. Mosca formalizes why long-lived confidential data creates an immediate exposure even before a cryptographically relevant quantum computer exists [5].

These documents describe *what* to migrate to and *when*; they give little concrete software-engineering guidance on the mechanics of migrating stored records offline, with evidence. This is the gap that the present paper addresses with an executable artifact rather than a framework alone.

### 2.2 Cryptographic discovery, CBOM and crypto-agility

A cryptographic inventory is the entry point of every migration. CycloneDX 1.6 introduced a cryptography bill of materials: cryptographic assets are modeled as components with `cryptoProperties`, and evidence occurrences tie each finding to a file and location [12]. BF-CBOM compares CBOM outputs to uncover cryptographic assets at scale [13]; NIST's draft report on automated cryptographic discovery and inventory surveys tool categories and their limitations [14]; Calchas uses eBPF for runtime inventory of cryptographic parameters in cloud-native services [15]. In software engineering, Marchesi et al. survey the literature on crypto-agility and agile practices under quantum resistance, based on selected agile practices and an industry survey [8]; Herrera et al. build a graph-based risk model for TLS 1.3 and TLCP configurations [9]; and Zhang articulates a vision for quantum-safe software engineering [10].

Our scanner differs from these approaches in scope and evaluation: it is a deterministic, rule-based static scanner for code, configuration, SQL, stored records and certificates that emits a CycloneDX-1.6-flavoured CBOM; it is evaluated against a ground-truth corpus, including a secure reference implementation that should produce zero findings, and it is embedded in an end-to-end pipeline rather than used as an isolated inventory tool. Runtime approaches such as Calchas complement static scanning; we do not evaluate runtime interception.

Inventory artifacts are themselves software artifacts whose accuracy matters. Bifolco et al. study the inaccuracy of GitHub's dependency graph [11], illustrating why an inventory should be checked against known truth and why false positives on already-safe components are harmful. We adopt the same stance: the scanner's agreement with ground truth and its zero findings on a secure reference are first-class results.

### 2.3 Prioritisation: risk and scheduling

Migration budgets are finite, so inventory items need an order. Campbell analyses enterprise migration timelines and strategic frameworks [18], and Naa et al. propose a capability-driven prioritisation framework for enterprise architectures [17]. For the pipeline's Stage 2 we use a simple, auditable score that combines retention period, sensitivity, exposure and the Mosca margin, then divides the risk weight by an estimated per-record processing time — weighted shortest-processing-time (WSPT) ordering, which goes back to Smith's single-stage production scheduling result [21]. Companion B [36] develops a scheduling model with optimality results for tiered re-wrapping; in the present paper we only apply the rule as an implementation detail, using PoC constants for the processing estimates, and explicitly do not claim the scheduling result.

### 2.4 Key wrapping, key rotation and migration engineering

Envelope encryption — a per-record data encryption key protected by a key-encryption key — is standard practice, and the NIST key-management guidance describes its lifecycle [4]. Our envelopes use AES-256-GCM [26] for payloads, RSA-2048-OAEP [27] as the legacy wrap, ML-KEM-768 [1] with HKDF-SHA256 [29] for the target wrap, and X25519 [28] for the hybrid suite; TLS 1.3 [30] is the standard that motivates the hybrid key exchange in the legacy TLS cipher suites that the scanner flags from certificates and configuration.

Everspaugh et al. formalize key rotation for authenticated encryption and construct updatable schemes that reduce re-encryption cost [20]. Their work targets the cryptographic primitive; our Mode A applies the same idea at the envelope level — re-wrap the DEK, leave the authenticated ciphertext unchanged — and we focus on the software-engineering process around it: how records are selected, transformed, verified, rotated and audited offline. Online schema-change and migration tools provide a useful comparison for the software-evolution view: SPL-DB-Sync synchronizes database transformations across product-line variants [22], de Jong et al. study zero-downtime SQL schema evolution [23], and Rae et al. describe F1's asynchronous schema changes [24]. These change table structure while serving live traffic; our pipeline changes cryptographic envelopes in an offline batch and does not attempt live transition (the latter is companion A [35]).

### 2.5 Protocol design and domain-specific PQC work

There is a growing body of domain-specific PQC migration work — for example, Soni et al. propose a post-quantum-resilient blockchain-assisted authentication protocol for smart healthcare [25]. Such work designs or analyses protocols; it does not provide a general offline discovery-and-transformation toolchain for an enterprise record estate, and it does not evaluate record-level migration artifacts. We therefore cite it as context and keep our evaluation scoped to the software artifact.

### 2.6 Positioning relative to the companion manuscripts

Companion A [35] addresses live-database key transition: a five-phase guarded state machine with concurrent readers and writers, crash-safe rollback and a bounded checker shared with production guards. Companion B [36] addresses scheduling and on-chain crypto-shredding for long-term records: policy-aware tiered re-wrapping, an optimality theorem, cloud key-management costs and an on-chain registry. This paper addresses neither. It contributes the offline, air-gapped migration toolchain, its discovery and transformation components, and an empirical evaluation of integrity, scale and reproducibility. The boundary is summarized in Appendix B.

## 3. Problem, Requirements and Design Goals

### 3.1 Setting and problem statement

We consider an enterprise that operates an air-gapped (on-premise, no outbound network) record estate. The estate contains:

- legacy **envelope records** whose payload is encrypted with AES-256-GCM under a random 32-byte DEK, and whose DEK is wrapped with RSA-2048-OAEP (Mode A targets);
- legacy **direct-field records** whose fields are encrypted directly with RSA-2048-OAEP, with plaintext fields larger than the RSA-OAEP capacity represented as chunk lists (Mode B targets);
- **signing material** based on ECDSA-P256, plus code, configuration, SQL schemas and certificates that reference legacy algorithms.

The goal is to move this estate to ML-KEM-768 (with X25519+ML-KEM-768 hybrid support) and ML-DSA-65 while the pipeline runs offline, produces evidence for every stage, and leaves the data verifiable.

We use the following terms. A **record** is one migration unit: an envelope record (Mode A) or a direct-field record (Mode B). A **component** is a (rule, file) pair emitted in the CBOM; an **occurrence** is one textual, certificate or record evidence item for that component. The **pipeline corpus** consists of the synthetic fixtures in the repository: 9 records (6 Mode A, 3 Mode B) plus 11 default-scanned files (14 with opt-in Java/C# scanning).

### 3.2 Requirements and design goals

From the setting, we derive six design goals for the artifact (summarized with their mechanisms and evidence in Table 1).

- **G1 — Offline by construction.** No stage may use the network. The artifact installs a runtime socket guard that blocks and counts every connection, DNS lookup or send attempt, and a static audit checks every runtime module for forbidden network imports and call patterns. Dependencies are shipped in a pinned offline wheelhouse.
- **G2 — Artifact-driven traceability.** Every stage emits a machine-readable artifact; a SHA-256 manifest seals the outputs. A reader must be able to trace a reported number to a file and a hash.
- **G3 — Non-destructive-first transformation.** Mode A must re-wrap only the DEK and copy the payload ciphertext byte-for-byte; Mode B must re-encrypt only legacy direct fields. Plaintext content must be verified by comparing SHA-256 before and after. Rotation must keep old versions in a `decrypt_only` state until they are intentionally retired.
- **G4 — Verifiable integrity and tamper detection.** Verification must cover both the decryption path and explicit negative tests: flipping a bit in a wrapped DEK, a KEM ciphertext, a nonce, an authentication tag or a ciphertext must fail. A hash-chained audit log records key lifecycle events.
- **G5 — Key custody that degrades explicitly.** The keystore must work with a passphrase-sealed master key (scrypt + AES-256-GCM) and must support a PKCS#11/HSM sealer; when a token is unavailable, the fallback must be explicit and reported, not silent.
- **G6 — Reproducible and portable package.** Fixtures must be generated deterministically, dependencies pinned, measurements defined with exact metric definitions, and the test suite executable offline. Platform-specific assumptions (for example wheelhouse architecture) must be stated.

**Table 1. Design goals, mechanisms and evidence.**

| ID | Goal | Mechanism in the artifact | Evidence in this paper |
|---|---|---|---|
| G1 | Offline by construction | Runtime socket guard; static AST audit; offline wheelhouse | 0 network attempts; 0 forbidden imports/call hits; 9 wheels, 6,851,234 B |
| G2 | Artifact-driven traceability | Stage JSON artifacts; SHA-256 manifest; repro manifest | `audit_manifest.sha256` 12/12; `repro_manifest.json` 8/8 hashes |
| G3 | Non-destructive-first transformation | Mode A payload copied byte-for-byte; Mode B re-encrypts only direct fields; rotation keeps old keys `decrypt_only` | 12/12 payload ciphertexts identical; 9/9 post-rotation re-reads |
| G4 | Verifiable integrity and tamper detection | SHA-256 plaintext comparison; 12 tamper tests; hash-chained audit log | 15/15 verification; 12/12 tamper detections; chain OK (44 entries) |
| G5 | Explicit key custody | scrypt-sealed keystore; PKCS#11/SoftHSM2 sealer; reported fallback | 3 real SoftHSM2 token tests pass; fallback reported |
| G6 | Reproducible and portable package | Deterministic fixtures; seeded benchmark; lockfile; 67 tests | 67 tests; manifests; documented reproduction commands |

### 3.3 Out of scope

The following are deliberately out of scope and belong to the companion manuscripts or to future work: live-traffic re-encryption with concurrent reads and writes, crash recovery, rollback and guard model checking (companion A [35]); scheduling optimality proofs, cloud KMS/S3 costs and on-chain registries (companion B [36]); HSM performance benchmarking (we verify a real SoftHSM2 token path functionally and do not report token timing); cryptanalysis of the primitives; and any real customer or policy data (all data are synthetic).

## 4. The Q-Migrate Pipeline

### 4.1 Overview and data flow

Figure 1 (planned) shows the four stages and the artifacts that flow between them.

1. **Stage 1 — CBOM scanner** (`src/scanner.py`) scans the estate and writes `cbom.json`, a CycloneDX-1.6-flavoured CBOM whose `qmigrate_summary` carries aggregate counts.
2. **Stage 2 — HNDL-aware prioritisation** (`src/prioritizer.py`) reads the CBOM and the record fixtures and writes `out/priority_plan.json`, an ordered list of migration units with risk weights, priority tiers and HNDL labels.
3. **Stage 3 — Transformation engine** (`src/migrator.py`, `src/envelope.py`, `src/kem.py`, `src/key_manager.py`, `src/signing_migrator.py`) transforms records in priority order, writes `out/migrated_records.json`, the sealed keystore `out/keystore.json`, the hash-chained audit log `out/keystore.audit.jsonl`, and raw latency samples.
4. **Stage 4 — Verification and audit report** (`src/verifier.py`) decrypts and compares every transformed record with its original, runs tamper tests and benchmarks, and writes `audit_report.json`, `experiment_results.md`, and the detached SHA-256 manifest `audit_manifest.sha256`.

An application-facing database SDK (`src/app_crypto.py`) and a small offline demonstration web application (`demo_web/`) sit beside the pipeline; the SDK is exercised by `examples/app_db_roundtrip.py` as part of the pipeline run. All stages run under the runtime egress guard (`src/offline_guard.py`).

### 4.2 Stage 1 — CBOM scanner

The scanner is a deterministic, regex- and token-based analyzer. It walks the fixture tree, skips key material and generator files, dispatches by source type, and emits one CycloneDX `cryptographic-asset` component per (rule, file) pair with an `evidence.occurrences` list (file, line, snippet, detail). The output is sorted deterministically (file, then rule id), and `qmigrate_summary` reports counts by rule and algorithm.

Source types are: Python legacy code (`.py` under `legacy_code/`); opt-in Java/Spring and C#/.NET code (`.java`, `.cs`, only when `include_extended_languages=True`); configuration (`.yml`, `.yaml`, `.json` under `config/`); database schema (`.sql`) and stored record files (`.json` under `db/`); and PEM certificates (`certs/*.pem`, parsed with the `cryptography` X.509 API for key type, curve/size and signature hash).

Table 2 lists the eleven rules. Rules R01–R07 cover the default artifact set: RSA-2048, ECDSA-P256, AES-128-CBC, SHA-1, MD5 and two legacy TLS cipher suites. Rules R08–R11 are the opt-in Java/.NET additions: legacy RSA and EC APIs, legacy ECDSA API and `AesManaged`. The opt-in design keeps the baseline CBOM and its tests stable while letting a staged rollout audit JVM/.NET sources with the same scanner.

**Table 2. Scanner rules (default R01–R07; opt-in Java/C# R08–R11).**

| Rule | Algorithm | Category | Status | Trigger (patterns / certificate) | Default / opt-in |
|---|---|---|---|---|---|
| QMIG-R01 | RSA-2048 | asymmetric PKE | quantum-vulnerable | `key_size = 2048`, `RSA-2048`, X.509 RSA-2048 key | default |
| QMIG-R02 | ECDSA-P256 | signature | quantum-vulnerable | `SECP256R1` / `ec.SECP256R1`, `ECDSA-P256`, X.509 P-256 key | default |
| QMIG-R03 | AES-128-CBC | symmetric | deprecated | `modes.CBC(`, `AES-128-CBC` | default |
| QMIG-R04 | SHA-1 | hash | broken | `hashlib.sha1(`, `hashes.SHA1(`, `SHA-?1`, `SHA1withRSA`, X.509 SHA-1 signature | default |
| QMIG-R05 | MD5 | hash | broken | `hashlib.md5(`, `MD5` | default |
| QMIG-R06 | TLS-ECDHE-RSA-AES128-CBC-SHA | TLS suite | quantum-vulnerable | `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA` | default |
| QMIG-R07 | TLS-RSA-AES128-CBC-SHA256 | TLS suite | quantum-vulnerable | `TLS_RSA_WITH_AES_128_CBC_SHA256` | default |
| QMIG-R08 | RSA (legacy API) | asymmetric PKE | quantum-vulnerable | `Cipher.getInstance("RSA/ECB/…")`, `RSACryptoServiceProvider` | opt-in |
| QMIG-R09 | EC (legacy API) | key agreement | quantum-vulnerable | `KeyPairGenerator.getInstance("EC")`, `ECDsa.Create(` | opt-in |
| QMIG-R10 | ECDSA (legacy API) | signature | quantum-vulnerable | `Signature.getInstance("SHA256withECDSA")` | opt-in |
| QMIG-R11 | AESManaged (.NET) | symmetric | deprecated | `AesManaged` | opt-in |

The scanner is intentionally static: it does not inspect compiled binaries or runtime cryptographic traffic. This limitation is recorded in the artifact's `limitations` list and revisited in Section 6.5.

### 4.3 Stage 2 — HNDL-aware WSPT prioritisation

Each record has a retention period *X* (years), a sensitivity class (high/medium/low), an exposure class (external/partner/internal), a mode (A or B) and an estimated processing time *p* (seconds). The risk weight *w* is

*w* = 0.45 · retention + 0.25 · sensitivity + 0.15 · exposure + 0.15 · Mosca,

where retention scores are 1.0 for X ≥ 30, 0.7 for X ≥ 10, 0.45 for X ≥ 5 and 0.2 otherwise; sensitivity scores are 1.0, 0.7 and 0.4; exposure scores are 1.0, 0.8 and 0.5. The Mosca component is 1 when *X* + *Y* > *Z* with lead time *Y* = 3 years and target year *Z* = 2035 (9 remaining years from base year 2026). The priority score is `wspt_score = w / p_est`, ordered non-increasing, with ties broken by record id. The PoC processing estimates are constants: `p_est` = 0.95 ms for Mode A and 1.05 ms for Mode B. The plan assigns a HNDL risk label (CRITICAL, HIGH, MEDIUM, LOW) and a priority tier (P1, P2, P3) from the score.

The plan is a transparent engineering heuristic: the processing estimates are constants derived from primitive costs and can be replaced in production by measured service times. As noted in Section 2.3, the WSPT optimality result belongs to companion B [36] and is cited, not claimed here. The artifact's `method.reference` records the companion reference and the Mosca criteria.

### 4.4 Stage 3 — Transformation engine

#### 4.4.1 Primitives and envelope formats

The pipeline uses AES-256-GCM [26] for payload and field encryption, RSA-2048-OAEP (SHA-256) [27] as the legacy wrap, ML-KEM-768 [1] as the target key-encapsulation mechanism (with a `kyber-py` pure-Python fallback when `cryptography` does not expose the native class), X25519+ML-KEM-768 for the hybrid suite [28], and HKDF-SHA256 [29] for key derivation. The wrapped-DEK wire formats are byte-exact:

- ML-KEM-768: `kem_ct(1088) || nonce(12) || AES-256-GCM(wrap_key, DEK)(48)` = **1,148 B**;
- X25519+ML-KEM-768: `eph_pub(32) || kem_ct(1088) || nonce(12) || AES-256-GCM(wrap_key, DEK)(48)` = **1,180 B**;
- RSA-2048-OAEP legacy: RSA-OAEP-SHA256 ciphertext of the 32-byte DEK = **256 B**.

For ML-KEM-768 the wrap key is `HKDF-SHA256(ikm = mlkem_ss, info = "qmigrate-dek-wrap-v1|ML-KEM-768")`; for the hybrid suite it is `HKDF-SHA256(ikm = x25519_ss || mlkem_ss, info = "qmigrate-dek-wrap-v1|X25519+ML-KEM-768")`. The wrapped DEK is encrypted with AES-256-GCM and the suite name as associated data, so a key or suite swap fails authentication. FIPS 203 parameter sizes are respected (encapsulation key 1,184 B, ML-KEM ciphertext 1,088 B, shared secret 32 B).

#### 4.4.2 Mode A — DEK re-wrapping

An envelope record stores `payload_nonce`, `payload_ciphertext` (AES-256-GCM), and `wrapped_dek` (RSA-2048-OAEP). Mode A unwraps the DEK with the legacy RSA private key, wraps it with the active ML-KEM-768 or hybrid recipient key, and writes a new envelope while copying `payload_nonce` and `payload_ciphertext` verbatim. The payload is never decrypted or re-encrypted by the migrator; the verifier later decrypts both legacy and transformed envelopes independently to compare plaintext. This is the "non-destructive-first" strategy: it minimises the amount of data touched, keeps the authenticated payload bytes unchanged, and makes the size delta predictable (the wrapped-DEK growth).

#### 4.4.3 Mode B — re-encryption of legacy direct fields

A direct-field record stores a legacy RSA-2048-OAEP ciphertext (or a list of chunks, each at most 190 bytes of plaintext to respect the RSA-OAEP-SHA256 payload capacity). Mode B decrypts the legacy ciphertext, generates a fresh 32-byte DEK and a fresh nonce, encrypts the plaintext with AES-256-GCM, and wraps the new DEK with ML-KEM-768 (or the hybrid suite in batch runs). The resulting envelope stores the new field ciphertext and the wrapped DEK.

#### 4.4.4 Key management and lifecycle

The key manager implements a three-level hierarchy:

- **Level 0 — master KEK (32-byte AES-256 key).** Sealed with a master passphrase using scrypt (n = 16384, r = 8, p = 1) and AES-256-GCM in the keystore file. Optionally sealed through a PKCS#11 token (`Pkcs11HsmSealer`, tested against SoftHSM2 [32]); when a token is absent, the `PassphraseKeySealer` is selected and reported as a fallback in the audit report.
- **Level 1 — versioned KEK keypair per suite (ML-KEM-768 or X25519+ML-KEM-768).** The private part is sealed under the master KEK with AES-256-GCM; associated data binds `key_id | version | suite`. Legacy RSA-2048 private keys can be imported as `decrypt_only` entries for multi-generation reads during migration.
- **Level 2 — DEK (random 32-byte AES-256-GCM key per record or field).** Plaintext DEKs exist only transiently in `bytearray` buffers and are zeroized after use.

Keys have a status lifecycle (`active`, `decrypt_only`, `retired`) and are rotated explicitly. In the pipeline, `pipeline-envelope` v1 (ML-KEM-768) is rotated to v2 (X25519+ML-KEM-768) and v1 becomes `decrypt_only`; `pipeline-direct-field` remains active. Crypto-shredding is supported at the key-version and row levels. A hash-chained JSONL audit log records key generation, status changes, rotations and destruction; chain verification is performed at the end of the run. Memory zeroization uses `ctypes.memset` on `bytearray` buffers; the documented limitation is that opaque key objects owned by `cryptography`/OpenSSL cannot be zeroized from Python.

#### 4.4.5 Signature migration

`src/signing_migrator.py` migrates ECDSA-P256 signatures to ML-DSA-65 [2] or to a hybrid ECDSA-P256+ML-DSA-65 double signature. In the hybrid mode both signatures are required for verification. Before migrating a signature, the legacy ECDSA signature is verified; tampered signatures are rejected. The preferred backend is a native `cryptography` ML-DSA implementation when present; on the current hosts `cryptography` does not expose it, so the approved pure-Python `dilithium-py` fallback is used and reported in the benchmark metadata. No network access occurs in either path.

#### 4.4.6 Application-facing SDK and multi-generation read compatibility

`src/app_crypto.py` provides `encrypt_for_db(plaintext, key_id, aad=...)` and `decrypt_from_db(envelope)` for application rows. Its read path classifies an envelope into one of three generations — legacy RSA-2048, transition hybrid X25519+ML-KEM-768, or ML-KEM-768 — and decrypts automatically; new writes use the active key version. We call this *multi-generation read compatibility*. It is distinct from companion A's two-envelope comparison during live transition. `examples/app_db_roundtrip.py` exercises this SDK end to end on SQLite: legacy import as `decrypt_only`, rotation to hybrid then ML-KEM-768, reads across all three generations, tamper rejection, row-level and key-level crypto-shredding, lock/unlock and audit-chain verification.

### 4.5 Stage 4 — Verification and audit report

`src/verifier.py` performs four kinds of checks. First, **record verification**: for each migrated record it decrypts the transformed envelope and compares the SHA-256 of the recovered plaintext with the expected hash; results are aggregated overall and per group (Mode A ML-KEM, Mode B ML-KEM, Mode A hybrid), and the pass 1 envelopes are re-read after rotation to confirm that `decrypt_only` keys still work. Second, **tamper tests**: twelve negative tests mutate one byte or structural property and expect a decryption failure. The tests cover the ML-KEM-768 ciphertext, wrap nonce and wrap tag; the hybrid ephemeral public key and KEM ciphertext; a Mode A payload ciphertext for both suites; a Mode B field ciphertext and wrapped DEK; a wrong key for a record; a truncated wrapped DEK; and a zeroed wrapped-DEK shred. Third, **size metrics**: wrapped DEK sizes, per-record envelope sizes before and after transformation, and average relative deltas. Fourth, **latency and microbenchmarks**: per-record transformation and verification latency (100 iterations per record per group, warm-up excluded, nearest-rank percentiles `ceil(n·q)`) and primitive microbenchmarks (KEM encapsulate/decapsulate, full wrap/unwrap, AES-GCM encrypt/decrypt, RSA wrap/unwrap, PEM load). The audit report is a single JSON document with sections `scope`, `environment`, `airgap`, `cbom`, `prioritization`, `migration`, `key_management`, `verification`, `post_rotation_readability`, `tamper_tests`, `latency`, `size_metrics`, `app_db_demo`, `offline_deployment`, `regulatory_mapping`, `limitations` and `audit_manifest`. A human-readable Markdown rendering (`experiment_results.md`) is generated from the same report object, and `audit_manifest.sha256` seals the output files. A separate `repro_manifest.json` records the git state, platform, package list and output hashes.

### 4.6 Offline assurance

Offline operation is enforced at two levels. At run time, `src/offline_guard.py` patches `socket.socket.connect`, `connect_ex`, `sendto`, `socket.create_connection`, `socket.getaddrinfo` and `socket.gethostbyname` so that any call raises `NetworkBlockedError` and increments a counter; the pipeline run aborts if the counter is non-zero, and the count is recorded in the audit report. Statically, `tools/offline_audit.py` parses the AST of all 17 runtime modules and searches for 28 forbidden network-related modules and call patterns, with a single allowlist exception for `src/offline_guard.py` itself. It also inventories the offline wheelhouse: 9 wheels totalling 6,851,234 bytes with a lock file. This dual approach addresses both accidental network use and dormant code that could reach the network in another path.

## 5. Implementation and Reproducibility Package

### 5.1 Code organization and dependencies

The reference implementation is Python (CPython 3.12.16 on the Linux host and 3.13.3 on the Windows host). The pipeline modules are `src/scanner.py`, `src/prioritizer.py`, `src/migrator.py`, `src/envelope.py`, `src/kem.py`, `src/key_manager.py`, `src/signing_migrator.py`, `src/app_crypto.py`, `src/verifier.py`, `src/offline_guard.py`, `src/audit_log.py` and `src/zeroize.py`. The entry point is `poc/run_demo.py`; batch runners are `poc/scripts/bench_10k.py` and `poc/scripts/bench_signing.py`; offline audit and reproducibility capture are `poc/tools/offline_audit.py` and `poc/tools/capture_repro.py`. The third-party dependencies are `cryptography` [31] (native ML-KEM on the current versions), with `kyber-py` as a pure-Python ML-KEM fallback [33], `dilithium-py` as the pure-Python ML-DSA fallback [34] and `pytest` for the test suite. SoftHSM2 [32] plus `python-pkcs11` is optional and exercised by the token tests; when absent, the tests skip automatically and the passphrase sealer is used with an explicit fallback flag.

The offline wheelhouse contains 9 wheels (6,851,234 bytes) for Linux x86_64 and CPython 3.12: `cffi`, `cryptography`, `iniconfig`, `kyber-py`, `packaging`, `pluggy`, `pycparser`, `pygments` and `pytest`, together with lock files and install scripts. Because these wheels are platform-specific, a Windows target requires rebuilding the wheelhouse; the artifact states this explicitly rather than pretending that one wheelhouse fits all hosts. The code and artifacts are released under the MIT License.

### 5.2 Test suite

The 67-test suite is summarized together with the evaluation in Section 6.4. On the Linux host without a SoftHSM2 token, 64 tests pass and 3 token tests are skipped; with a local SoftHSM2 library and `softhsm2-util` configured, all 67 tests pass, including the three real PKCS#11 token tests (`test_softhsm2_token.py`: seal/unseal round-trip, multi-generation keystore after reopen, and sealer selection using a real PKCS#11 token). The test files cover the pipeline (22 tests), the application SDK (12), the key manager (11), offline behavior (6), the PKCS#11 fallback boundary (4), the demo web app (3), the signing migrator (3), the extended scanner (2), the SoftHSM2 token path (3) and the Unix RSS unit fix (1).

### 5.3 Demonstration web application (exploratory)

`poc/demo_web/` is a small, standard-library-only web application (`http.server` plus `sqlite3`) that demonstrates five steps: initialise a legacy state; scan and prioritise; migrate a selected or all records; read mixed-generation rows and store new records; and run SHA-256 verification and a one-byte tamper test. It serves static assets without CDN or external URLs, binds to `127.0.0.1` by default and sends a `default-src 'self'` content security policy. It is a demonstration and training surface; it is covered by three tests but is not part of the empirical evaluation in Section 6, and we make no usability claims about it.

### 5.4 Reproduction package and commands

The repository contains deterministic fixture generation (`fixtures/generate_fixtures.py`), the synthetic ground truth, the seeded 10,000-record benchmark (seed 20261219), the test suite and the manifests. The key commands (run from `poc/`) are: `python -m pytest -q`; `python run_demo.py`; `python examples/app_db_roundtrip.py`; `python scripts/bench_10k.py`; `python scripts/bench_signing.py`; `python tools/offline_audit.py`; `python tools/capture_repro.py`. The artifact snapshot evaluated in this draft is commit `8973691` on branch `paper/ist-submission` of `https://github.com/leeyonsei78/qmigrate_poc`; the three-repeat benchmark outputs are in `paper/ist/repeats/` (added in commit `3e957de`). Appendix A lists the artifact files and their roles. `paper/ist/verify_package.py` checks the package's structural rules (abstract length, highlights, declarations, claim-to-source mapping) and the hashes in `audit_manifest.sha256` and `repro_manifest.json`.

## 6. Empirical Evaluation

### 6.1 Setup, hosts, datasets and measurement protocol

We used two hosts (Table 3). Host A is a Linux x86_64 virtual machine (kernel 6.12.123, 4 vCPUs) with CPython 3.12.16, `cryptography` 50.0.2 and the native ML-KEM backend; the 9-record pipeline (15 record verifications), test suite, microbenchmarks and pipeline latency measurements were run there. Host B is a Windows 11 machine (10.0.26300) with CPython 3.13.3 and `cryptography` 51.0.1; the 10,000-record batch and the signature benchmark were run there. This division is a property of the current artifact snapshot and is stated in every table; we do not compare absolute latency across hosts.

**Table 3. Hosts and datasets.**

| Item | Host A (pipeline, tests, microbenchmarks) | Host B (10,000-record batch, signatures) |
|---|---|---|
| OS / CPU | Linux x86_64, kernel 6.12.123, 4 vCPUs | Windows 11 (10.0.26300) |
| Python | CPython 3.12.16 | CPython 3.13.3 |
| cryptography | 50.0.2 (native ML-KEM backend) | 51.0.1 |
| ML-DSA backend | `dilithium-py` 1.5.1 fallback | `dilithium-py` 1.5.1 fallback |
| SoftHSM2 | available locally; 3 token tests pass | not installed; passphrase sealer fallback |
| Workloads | 9-record pipeline, 67 tests, microbenchmarks, pipeline latency | 10,000-record batch (single runs 2026-12-19; 3 repeats 2026-12-23), signature benchmark (same) |
| Dataset | synthetic estate: 11 files (14 extended), 9 records (6 Mode A, 3 Mode B) | seeded batch: 10,000 records (A 7,000 / B 3,000), ML-KEM 5,000 / hybrid 5,000, 64–16,383 B, seed 20261219 |

The datasets are: (i) the synthetic insurance/finance fixture estate (11 default-scanned files, 14 with extended languages; 9 records: 6 Mode A envelopes and 3 Mode B direct fields; ground truth for the scanner in `fixtures/ground_truth.json`); and (ii) a seeded 10,000-record batch (Mode A 7,000 and Mode B 3,000; ML-KEM-768 5,000 and hybrid 5,000; plaintext lengths uniformly drawn from 64 to 16,383 bytes; seed 20261219). The batch protocol pre-specifies an AND success condition: 10,000 records processed, 7,000 Mode A and 3,000 Mode B, 10,000/10,000 SHA-256 matches, both suites used, zero network calls and raw JSONL evidence retained. Performance values have no pre-specified pass threshold; they are reported as measured. Latency quantiles use the nearest-rank method `ceil(n·q)`. The total batch time is the wall-clock time from the start of record generation through legacy encryption, PQC transformation, decryption, verification and raw-evidence writing.

**Repeatability note.** During the same Windows session on 2026-12-19, two official single runs of the 10,000-record benchmark produced 76.757 s (130.28 records/s; run `bench-10k-20261219T013353Z`) and 98.349 s (101.68 records/s; run `bench-10k-20261219T015339Z`). The script, data and seed were identical between the two runs; the cause of this ~28% difference cannot be determined from repository evidence. We therefore report both single runs as measured and, to quantify repeatability, ran the pre-specified three-repeat protocol on the same host on 2026-12-23: three fresh 10,000-record batch runs (`bench-10k-20261223T023454Z`, `bench-10k-20261223T023628Z`, `bench-10k-20261223T023802Z`) and three signature-benchmark runs. All six runs used CPython 3.13.3, `cryptography` 51.0.1 and the same Windows 11 host as the 2026-12-19 runs; raw JSON and the derived `summary.json` are in `paper/ist/repeats/`. The three batch runs took 93.3927 s, 93.8966 s and 93.0973 s: median 93.393 s, IQR 0.400 s, min–max 93.097–93.897 s. IQR is q3 − q1 with `statistics.quantiles(n=4, method='inclusive')`, which for n = 3 gives q1 = (min + median)/2 and q3 = (median + max)/2. Every run matched 10,000/10,000 SHA-256 values and recorded zero network attempts. The 2026-12-19 single runs remain in Table 10; the repeat statistics are reported alongside them and the earlier single-run difference is not attributed.

### 6.2 RQ1 — Discovery

Table 4 reports the default scan. The scanner found 26 components across 35 occurrences in 11 files: 21 occurrences are quantum-vulnerable (RSA-2048: 15, ECDSA-P256: 4, two legacy TLS cipher suites: 1 each) and 14 are classically weak or deprecated (AES-128-CBC: 6, SHA-1: 5, MD5: 3). Component counts by algorithm are RSA-2048: 8, ECDSA-P256: 4, AES-128-CBC: 4, SHA-1: 5, MD5: 3, and one each for the two TLS suites. Compared with the ground truth in `fixtures/ground_truth.json`, agreement is exactly 100% (no missing and no extra findings), and the secure reference implementation (`legacy_code/secure_reference_impl.py`, which uses only AES-256-GCM, SHA-256 and ML-KEM-768) produced zero findings.

**Table 4. Default CBOM vs ground truth (host A, 11 files).**

| Algorithm | Rule | Quantum-vulnerable | Components | Occurrences | Agreement |
|---|---|---:|---:|---:|---:|
| RSA-2048 | QMIG-R01 | yes | 8 | 15 | 100% |
| ECDSA-P256 | QMIG-R02 | yes | 4 | 4 | 100% |
| TLS-ECDHE-RSA-AES128-CBC-SHA | QMIG-R06 | yes | 1 | 1 | 100% |
| TLS-RSA-AES128-CBC-SHA256 | QMIG-R07 | yes | 1 | 1 | 100% |
| AES-128-CBC | QMIG-R03 | no (deprecated) | 4 | 6 | 100% |
| SHA-1 | QMIG-R04 | no (broken) | 5 | 5 | 100% |
| MD5 | QMIG-R05 | no (broken) | 3 | 3 | 100% |
| **Total** | — | **21 of 35 occurrences** | **26** | **35** | **100%** |

Secure-reference false positives: 0.

Table 5 reports the opt-in extended scan. Enabling Java/Spring and C#/.NET rules scans 14 files (adding two legacy-language files and one secure JVM/.NET reference file) and finds 33 components across 42 occurrences: 26 quantum-vulnerable and 16 classically weak. This is +7 components and +7 occurrences over the default scan, with no findings on the secure JVM/.NET reference. The extended rules therefore add detection coverage without adding false positives to the secure reference; the trade-off is that they remain opt-in so that the baseline CBOM stays stable.

**Table 5. Default vs opt-in extended discovery.**

| Setting | Files scanned | Components | Occurrences | Quantum-vulnerable occurrences | Classically weak occurrences | Secure-reference findings |
|---|---:|---:|---:|---:|---:|---:|
| Default (Python code, config, SQL, records, certificates) | 11 | 26 | 35 | 21 | 14 | 0 |
| Extended (adds Java/Spring and C#/.NET) | 14 | 33 | 42 | 26 | 16 | 0 (incl. secure JVM/.NET reference) |
| Delta (extended − default) | +3 | +7 | +7 | +5 | +2 | 0 |

**Answer to RQ1.** On the synthetic estate, the offline deterministic scanner recovered the ground truth exactly (26/35 default; 33/42 with opt-in Java/C# rules) and produced no false positives on either secure reference. The evidence supports the rule set's correctness on this corpus, not its coverage of arbitrary real-world estates; Section 6.5 discusses this threat.

### 6.3 RQ2 — Transformation and integrity

Table 6 summarizes the pipeline transformation and verification on host A. The priority plan contains 9 units: P1 4, P2 3, P3 2; HNDL labels CRITICAL 3, HIGH 3, MEDIUM 2, LOW 1; 6 units are in the Mosca risk zone (X + 3 > 9, i.e. X ≥ 10 years: four 30-year units and two 10-year units). The first-ranked unit is `POL-2019-000412` (Mode A, X = 30, w = 1.0, WSPT score 1052.63).

**Table 6. Pipeline transformation and verification summary (host A, 9 records).**

| Check | Result |
|---|---|
| Priority units | 9 (P1 4 / P2 3 / P3 2; CRITICAL 3 / HIGH 3 / MEDIUM 2 / LOW 1; 6 in Mosca risk zone) |
| Pass 1 (ML-KEM-768) | 9 records: Mode A 6 + Mode B 3 |
| Key rotation | `pipeline-envelope` v1 (ML-KEM-768) → v2 (X25519+ML-KEM-768); v1 becomes `decrypt_only` |
| Pass 2 (hybrid) | Mode A 6 records |
| SHA-256 verification | 15/15 (100%): pass 1 9/9 + pass 2 6/6 |
| Mode A payload ciphertext identical | 12/12 |
| Post-rotation re-read of v1 envelopes | 9/9 |
| Tamper tests detected | 12/12 |
| Key audit chain | OK, 44 entries |
| Application DB SDK | 3 generations 3/3; active-version write; tamper rejected; row/key crypto-shredding; lock/unlock; 27-entry audit chain OK |

Pass 1 migrates all 9 records in priority order with ML-KEM-768 (Mode A 6, Mode B 3); the envelope key is then rotated from v1 (ML-KEM-768) to v2 (X25519+ML-KEM-768), and pass 2 re-migrates the 6 Mode A records with the hybrid suite. Verification covers 15 record verifications (9 + 6): all 15 recovered plaintexts match the original SHA-256 (15/15, 100%). The Mode A payload-ciphertext comparison is byte-identical for 12/12 envelopes (6 ML-KEM + 6 hybrid). After rotation, the 9 pass-1 envelopes remain readable through the `decrypt_only` v1 key (9/9). All 12 tamper tests are detected by decryption or authentication failure (12/12). The key-management audit chain verifies (44 entries), and the application DB SDK exercises three generations with 3/3 successful reads, rotation-live writes using the active v3 key, tamper rejection, row-level and key-level crypto-shredding, lock rejection and unlock recovery, with a valid 27-entry audit chain.

Table 7 reports size overhead. The wrapped DEK grows from 256 B (RSA-2048-OAEP) to 1,148 B (ML-KEM-768, +892 B) or 1,180 B (X25519+ML-KEM-768, +924 B). For the six Mode A records the average envelope grows from 1,936.0 B to 2,828.0 B (+892.0 B, +62.76%) or 2,860.0 B (+924.0 B, +65.01%). Because the envelope overhead is fixed per record while the payload is unchanged, the relative overhead ranges from 20.42% to 113.78% for ML-KEM (21.15% to 117.86% for hybrid) across payloads of 512–4,096 bytes; the smallest record shows the largest relative increase. For the three Mode B records (14-byte plaintexts), the average legacy ciphertext is 256.0 B and the new envelope is 1,178.0 B (30 B AES-GCM field ciphertext + 1,148 B wrapped DEK), a delta of 922.0 B and a ratio of 4.60×. These numbers show the expected trade-off: fixed-size KEM ciphertexts dominate for small fields, while for typical multi-kilobyte documents the growth is modest.

**Table 7. Envelope size overhead (host A).**

| Item | Legacy RSA-2048-OAEP | ML-KEM-768 | X25519+ML-KEM-768 | Delta ML-KEM | Delta hybrid |
|---|---:|---:|---:|---:|---:|
| Wrapped DEK (B) | 256 | 1,148 | 1,180 | +892 | +924 |
| Mode A average envelope (B), 6 records | 1,936.0 | 2,828.0 | 2,860.0 | +892.0 (+62.76%) | +924.0 (+65.01%) |
| Mode A relative delta range | — | 20.42%–113.78% | 21.15%–117.86% | — | — |
| Mode B average envelope (B), 3 records | 256.0 | 1,178.0 | — | +922.0 (4.60×) | — |

Table 8 reports primitive microbenchmarks on host A. ML-KEM-768 decapsulation (p50 105.67 µs) is faster than RSA-2048-OAEP unwrap (p50 241.18 µs), and a full ML-KEM DEK unwrap p50 113.84 µs versus RSA unwrap p50 241.18 µs is about 2.1× faster on this host; RSA wrapping (p50 32.7 µs) is slightly faster than ML-KEM wrapping (p50 42.58 µs). AES-256-GCM on 2,048 bytes is sub-microsecond (p50 0.95 µs encrypt, 0.97 µs decrypt). Loading the RSA private key from PEM once costs about 35.1 ms p50, which is why the latency measurement parses the legacy key once and caches it in memory; per-stage pipeline latency (Table 9) is therefore not dominated by key parsing. The pipeline latency groups show transformation p50 0.3359 ms (Mode A ML-KEM), 0.3346 ms (Mode B ML-KEM) and 0.4117 ms (Mode A hybrid), and verification p50 0.1463, 0.1410 and 0.2153 ms respectively; p95 values are 0.3686/0.3854/0.4613 ms (transform) and 0.1571/0.1593/0.2334 ms (verify). These are single-run measurements on a shared staging VM and vary between runs; we report the committed run and do not claim sub-millisecond differences as intrinsic.

**Table 8. Primitive microbenchmarks (host A; n, mean / p50 / p95 in µs).**

| Operation | n | mean | p50 | p95 |
|---|---:|---:|---:|---:|
| RSA-2048-OAEP wrap DEK (32 B) | 200 | 32.90 | 32.70 | 33.49 |
| RSA-2048-OAEP unwrap DEK (32 B) | 200 | 250.47 | 241.18 | 255.21 |
| RSA-2048 PEM load (once) | 20 | 35,525.49 | 35,118.54 | 38,426.79 |
| ML-KEM-768 keygen | 100 | 100.59 | 99.85 | 101.82 |
| ML-KEM-768 encapsulate | 200 | 36.60 | 36.35 | 36.91 |
| ML-KEM-768 decapsulate | 200 | 107.26 | 105.67 | 114.64 |
| ML-KEM-768 wrap DEK (full) | 200 | 42.92 | 42.58 | 43.58 |
| ML-KEM-768 unwrap DEK (full) | 200 | 114.51 | 113.84 | 116.06 |
| Hybrid wrap DEK (full) | 200 | 110.12 | 109.55 | 111.42 |
| Hybrid unwrap DEK (full) | 200 | 180.65 | 178.85 | 192.39 |
| AES-256-GCM encrypt 2,048 B | 200 | 0.96 | 0.95 | 1.02 |
| AES-256-GCM decrypt 2,048 B | 200 | 0.97 | 0.97 | 1.02 |

**Table 9. Pipeline transformation and verification latency (host A, nearest-rank percentiles, ms).**

| Group | Records × iterations = operations | Transform mean / p50 / p95 | Verify mean / p50 / p95 |
|---|---|---|---|
| Mode A · ML-KEM-768 | 6 × 100 = 600 | 0.3480 / 0.3359 / 0.3686 | 0.1475 / 0.1463 / 0.1571 |
| Mode B · ML-KEM-768 | 3 × 100 = 300 | 0.3472 / 0.3346 / 0.3854 | 0.1433 / 0.1410 / 0.1593 |
| Mode A · X25519+ML-KEM-768 | 6 × 100 = 600 | 0.4243 / 0.4117 / 0.4613 | 0.2182 / 0.2153 / 0.2334 |

**Answer to RQ2.** Across the pipeline corpus, automated transformation preserved plaintext for every verification (15/15 SHA-256), left every Mode A payload ciphertext byte-identical (12/12), detected every tamper scenario (12/12), and kept every old envelope readable after rotation (9/9). The cost is a fixed per-record envelope growth (+892 B ML-KEM, +924 B hybrid), which is 20–114% for small Mode A records and 2.7% in total for the 10,000-record batch.

### 6.4 RQ3 — Scale, offline operation and reproducibility

Table 10 reports the 10,000-record batch. In the committed run (run `bench-10k-20261219T015339Z`, host B, attempt 2), all 10,000 records were processed (Mode A 7,000, Mode B 3,000; ML-KEM-768 5,000, hybrid 5,000; plaintext 64–16,383 B), and all 10,000 SHA-256 comparisons matched (100%, 0 mismatches). Total time was 98.3488935 s, throughput 101.68 records/s, per-record latency p50/p95/p99 = 1.3433/43.5416/53.6192 ms (min 0.8222 ms, max 66.611 ms). Peak RSS was 109.65 MB (start 27.23 MB, delta 82.42 MB; Windows `GetProcessMemoryInfo` working set). Storage grew from 128,207,002 B to 131,711,237 B: +3,504,235 B (+2.73%). Zero network attempts were blocked and zero calls were allowed. The first official run the same day (run `bench-10k-20261219T013353Z`) on the same host and code measured 76.757 s, 130.28 records/s, p50/p95/p99 = 0.9618/34.5217/40.2469 ms, and peak RSS 109.04 MB. Attempt 1 of the committed run was discarded because a Windows `GetProcessMemoryInfo` call returned 0 before its argument types were corrected; its raw evidence is retained and it is not counted as a successful measurement.

Across the three repeats on 2026-12-23 (runs `bench-10k-20261223T023454Z`, `bench-10k-20261223T023628Z`, `bench-10k-20261223T023802Z`; same host, seed 20261219, CPython 3.13.3, `cryptography` 51.0.1), every run processed 10,000 records (Mode A 7,000 / Mode B 3,000; ML-KEM-768 5,000 / hybrid 5,000; plaintext 64–16,383 B), matched 10,000/10,000 SHA-256 values, and recorded zero network attempts and zero allowed calls. The three total times were 93.3927012 s, 93.8966498 s and 93.0973176 s: median 93.393 s (IQR 0.400 s; min–max 93.097–93.897 s). The median is 5.0% below the committed single run (98.3488935 s) and 21.7% above the 2026-12-19 first run (76.757 s); within the three repeats the IQR was 0.43% of the median. Throughput had a median of 107.07 records/s (IQR 0.46; 106.50–107.41). Per-record latency medians were p50 1.0704 ms (IQR 0.0610; 0.9650–1.0870), p95 42.3731 ms (IQR 0.4875; 41.5495–42.5244) and p99 52.3899 ms (IQR 1.1115; 51.5457–53.7686). Peak RSS had a median of 109.02 MB (IQR 0.23; 108.91–109.36) and RSS delta a median of 81.91 MB (IQR 0.23; 81.51–81.97). Storage growth was identical in all three runs: +3,504,235 B (+2.73%; IQR 0).

**Table 10. 10,000-record batch results (host B; run 1 and run 2 are the 2026-12-19 single runs — run 1 from branch `feat/opencode-scale` commit `ee9dc5b`, run 2 from the committed `out/bench_10k.json`; the 3-repeat column gives the median (IQR; min–max) of three fresh runs on 2026-12-23 in `paper/ist/repeats/summary.json`: `bench-10k-20261223T023454Z`, `bench-10k-20261223T023628Z`, `bench-10k-20261223T023802Z`).**

| Metric | Run 1 (`bench-10k-20261219T013353Z`) | Run 2 (`bench-10k-20261219T015339Z`, committed) | 3-repeat median (IQR; min–max), 2026-12-23 |
|---|---:|---:|---:|
| Records | 10,000 (A 7,000 / B 3,000; ML-KEM 5,000 / hybrid 5,000; 64–16,383 B; seed 20261219) | same | same in 3/3 runs |
| SHA-256 matches | 10,000/10,000 | 10,000/10,000 | 10,000/10,000 in 3/3 runs (IQR 0) |
| Total time | 76.757 s | 98.3488935 s | 93.393 s (IQR 0.400 s; 93.097–93.897 s) |
| Throughput | 130.28 records/s | 101.68 records/s | 107.07 records/s (IQR 0.46; 106.50–107.41) |
| Latency p50 | 0.9618 ms | 1.3433 ms | 1.0704 ms (IQR 0.0610; 0.9650–1.0870) |
| Latency p95 | 34.5217 ms | 43.5416 ms | 42.3731 ms (IQR 0.4875; 41.5495–42.5244) |
| Latency p99 | 40.2469 ms | 53.6192 ms | 52.3899 ms (IQR 1.1115; 51.5457–53.7686) |
| Peak RSS | 109.04 MB | 109.65 MB | 109.02 MB (IQR 0.23; 108.91–109.36) |
| Storage increase | +3,504,235 B (+2.73%) | +3,504,235 B (+2.73%) | +3,504,235 B (+2.73%) in 3/3 runs (IQR 0) |
| Network attempts | 0 | 0 | 0 in 3/3 runs (IQR 0) |

Table 11 reports the signature benchmark (host B, 32 iterations, 70-byte payload, `dilithium-py` fallback). In the committed single run (run 2, 2026-12-19), ECDSA-P256 DER signatures are 70 B; ML-DSA-65 signatures are 3,309 B (47.27×) and hybrid packed signatures 3,381 B (48.30×). ECDSA verification p50 is 0.0824 ms; ML-DSA-65 verification p50/p95/p99 is 11.1352/14.3623/14.5375 ms (135.14× ECDSA p50); hybrid verification is 9.3732/13.9481/14.3058 ms (113.75×); ML-DSA-65 signing p50 is 32.3809 ms. In the first run the same day, ML-DSA-65 verification p50 was 7.2504 ms, hybrid 7.4047 ms and ECDSA DER 71 B (ECDSA DER length varies between 70 and 72 B). In the three repeats on 2026-12-23 (runs at 02:39:36Z, 02:39:39Z and 02:39:41Z UTC), the median (IQR) was 71 B (0.5) for ECDSA-P256 DER, 3,309 B (0) for ML-DSA-65 and 3,382 B (0.5) for hybrid packed signatures; ECDSA verification p50 was 0.0743 ms (0); ML-DSA-65 verification p50/p95/p99 was 7.6003 (0.0568) / 12.4826 (1.7708) / 13.2166 ms (1.4613); hybrid verification p50/p95/p99 was 7.6615 (0.0606) / 13.2239 (1.7555) / 14.4863 ms (0.7403); and ML-DSA-65 signing p50 was 29.8526 ms (5.8343). The corresponding min–max ranges were 71–72 B (ECDSA DER), 3,382–3,383 B (hybrid), 7.5592–7.6729 / 11.7758–15.3175 / 12.6385–15.5612 ms (ML-DSA-65 verify p50/p95/p99), 7.6354–7.7567 / 10.6581–14.1690 / 13.7960–15.2766 ms (hybrid verify p50/p95/p99) and 26.8418–38.5104 ms (ML-DSA-65 sign p50). Because the ML-DSA implementation is pure Python and the values vary between runs, we report median and IQR over the three repeats; the practical implication is that signature verification should be attached at batch and audit-checkpoint granularity rather than per record.

**Table 11. Signature migration benchmark (host B, 32 iterations, 70 B payload, `dilithium-py` 1.5.1 fallback; run 1 and run 2 are the 2026-12-19 single runs, and the 3-repeat column gives the median (IQR) of three runs on 2026-12-23 in `paper/ist/repeats/summary.json`).**

| Metric | Run 2 (committed) | Run 1 (same day) | 3-repeat median (IQR) |
|---|---:|---:|---:|
| ECDSA-P256 DER signature | 70 B | 71 B | 71 B (IQR 0.5; 71–72 B) |
| ML-DSA-65 signature | 3,309 B (47.27×) | 3,309 B | 3,309 B (IQR 0) |
| Hybrid packed signature | 3,381 B (48.30×) | 3,382 B | 3,382 B (IQR 0.5; 3,382–3,383 B) |
| ECDSA verify p50 | 0.0824 ms | 0.0716 ms | 0.0743 ms (IQR 0) |
| ML-DSA-65 verify p50 / p95 / p99 | 11.1352 / 14.3623 / 14.5375 ms | 7.2504 / 13.7956 / 15.6316 ms | 7.6003 / 12.4826 / 13.2166 ms (IQR 0.0568 / 1.7708 / 1.4613) |
| Hybrid verify p50 / p95 / p99 | 9.3732 / 13.9481 / 14.3058 ms | 7.4047 / 12.7362 / 13.1116 ms | 7.6615 / 13.2239 / 14.4863 ms (IQR 0.0606 / 1.7555 / 0.7403) |
| ML-DSA-65 sign p50 | 32.3809 ms | 38.0823 ms | 29.8526 ms (IQR 5.8343; 26.8418–38.5104 ms) |

Offline assurance results on host A: the runtime guard blocked zero attempts during the pipeline run (the guard aborts on any non-zero count); the static audit scanned 17 runtime modules, found zero forbidden imports and zero forbidden call-pattern hits (with the documented allowlist exception), and the wheelhouse inventory confirms 9 wheels and 6,851,234 bytes. Tests: 67 collected, 64 passed and 3 skipped without a SoftHSM2 token, and 67 passed with a local SoftHSM2 token (Table 12). The manifest checks pass: all 12 entries of `audit_manifest.sha256` verify, and all 8 hashes in `repro_manifest.json` match the files on disk; the reproducibility manifest records the artifact commit `8973691` on branch `paper/ist-submission`. Note that `repro_manifest.json` was captured on host A and includes hashes for the two host-B benchmark files (`out/bench_10k.json`, `out/signing_benchmark.json`) and their Markdown result (`experiment_results_10k.md`), which are unchanged from the committed host-B runs and are labelled as host-B values in every table.

**Table 12. Test suite (67 tests).**

| Test file | Tests | Focus |
|---|---:|---|
| `tests/test_pipeline.py` | 22 | Scanner, prioritizer, migrator, verifier, audit report |
| `tests/test_app_crypto.py` | 12 | DB SDK, envelope generations, rotation, tamper rejection |
| `tests/test_key_manager.py` | 11 | Key lifecycle, rotation, crypto-shredding, audit chain |
| `tests/test_offline.py` | 6 | Runtime egress guard and static offline audit |
| `tests/test_pkcs11_fallback.py` | 4 | PKCS#11 fallback boundary |
| `tests/test_demo_web.py` | 3 | Demonstration web application scenarios |
| `tests/test_signing_migrator.py` | 3 | Signature migration and verification |
| `tests/test_extended_scanner.py` | 2 | Java/C# rules and secure JVM/.NET reference |
| `tests/test_softhsm2_token.py` | 3 | Real SoftHSM2 PKCS#11 token path (skipped without token) |
| `tests/test_bench_rss.py` | 1 | Unix `ru_maxrss` unit normalisation |
| **Total** | **67** | Host A: 64 passed + 3 skipped without token; 67 passed with local SoftHSM2 token |

**Answer to RQ3.** The 10,000-record batch completed offline with 100% integrity in every run. Across the three repeats on 2026-12-23, total time had a median of 93.39 s (IQR 0.40 s), throughput 107.07 records/s (IQR 0.46), p95 42.37 ms, peak RSS 109.02 MB and 2.73% storage growth, with 10,000/10,000 SHA-256 matches and zero network attempts in all three runs; the two 2026-12-19 single runs remain reported as measured (98.35 s and 76.76 s). The within-session IQR was 0.43% of the median total time, against the ~28% difference between the two earlier single runs. The 67-test suite and both SHA-256 manifests pass.

### 6.5 Threats to validity

**Construct validity.** Our metrics are proxies for real migration outcomes. Record-level SHA-256 equality establishes that plaintext content was preserved for the transformed records; it does not prove semantic correctness of an application that reads the records. The tamper tests cover 12 mutation points but cannot enumerate all adversarial modifications. Discovery accuracy is measured against a hand-authored ground truth for a synthetic estate; the "100%" result is agreement with that ground truth, not a claim of complete coverage of all possible code patterns.

**Internal validity.** Timing measurements on shared staging hosts and virtual machines vary between runs. We observed substantial run-to-run variation between two 2026-12-19 single runs of the 10,000-record batch (76.76 s vs 98.35 s) and in the pipeline latency (for example, the fresh host-A run reports broader latency than an earlier run on the same host). We do not attribute causes; we report both single runs and the three-repeat median/IQR (93.39 s, IQR 0.40 s across three repeats on 2026-12-23), keep the raw samples (including the per-run JSON in `paper/ist/repeats/`) and note that three repeats within one session measure within-session variation only and cannot separate session-level from host-level variation. The Windows RSS measurement required an argument-type fix after a failed attempt; the failed attempt is retained as evidence and excluded from results. The signature benchmark uses a pure-Python ML-DSA fallback and is not representative of native or hardware-accelerated implementations.

**External validity.** The estate is synthetic and small: 11/14 files and 9 records for the pipeline, plus one seeded 10,000-record batch. The scanner is static and rule-based; it does not parse compiled binaries, dynamically generated code or runtime traffic. The wheelhouse is Linux x86_64/CPython 3.12-specific; other platforms require rebuilding it. Two hosts and one author limit generalisation. These limitations are deliberately documented in the artifact's `limitations` section.

**Conclusion validity.** The 10,000-record and signature-benchmark values are reported as three-repeat medians with IQR and min–max, alongside the 2026-12-19 single runs, with full raw JSON and a pre-specified measurement definition; three repeats capture within-session variation only. We do not claim statistical significance or generalisable throughput; we claim that the artifact produces verifiable, reproducible evidence at this scale on these hosts.

## 7. Discussion

### 7.1 Implications for software engineering practice

The pipeline treats migration as an evidence-producing software process rather than as a one-off cryptographic operation. Four properties make it useful in air-gapped enterprises. First, every stage produces a machine-readable artifact that an auditor can inspect: the CBOM ties each finding to a file and line, the priority plan explains its ordering with explicit weights, the migration outputs record envelope metadata, and the audit report aggregates verification, tamper, latency and key-lifecycle evidence. Second, the "non-destructive-first" Mode A keeps payload ciphertexts untouched, so a migration can be rolled out with a predictable change surface; Mode B is reserved for legacy directly encrypted fields where re-encryption is unavoidable. Third, the offline guard and static audit make the "no network access" claim testable rather than aspirational. Fourth, the reproducibility package — deterministic fixtures, a seeded benchmark, a pinned wheelhouse, SHA-256 manifests and a verification script — lets another team rerun the evidence inside its own perimeter.

For IST's readership, the contribution is a software-engineering artifact study: we designed an architecture with explicit stage boundaries and artifact contracts, implemented it with testable modules, and evaluated it empirically with metrics that a practitioner can reproduce. The paper avoids presenting a standard cryptographic procedure as novel; its novelty lies in the integration, the offline assurance and the empirical evidence.

### 7.2 Relationship to companion manuscripts and positioning

The two companions address adjacent questions with disjoint data, code paths and metrics (Table 13). Companion A studies live-database transition (five-phase guarded state machine, concurrent traffic, crash-safe rollback, bounded checker). Companion B studies policy-aware tiered re-wrapping, scheduling optimality and on-chain crypto-shredding, with cloud key-management costs. This paper studies the offline, air-gapped migration toolchain: discovery, prioritization as an implementation detail, transformation with key lifecycle management and signature migration, and integrity verification with reproducibility. We share standard primitives and envelope formats (AES-256-GCM, RSA-2048-OAEP, ML-KEM-768, hybrid X25519+ML-KEM-768, ML-DSA-65) with them; the sizes of wrapped DEKs are definitional and appear identically in the companion's size table. No live-traffic, rollback, scheduling-optimality, cloud-KMS or on-chain results are reported here. The pipeline's 1,148 B / 1,180 B wrapped-DEK sizes follow from FIPS 203 ciphertext sizes and the wire format, not from a shared experiment.

### 7.3 Limitations and future work

We see five directions. (1) **More hosts and sessions**: the three-repeat median/IQR protocol for the 10,000-record batch and the signature benchmark is complete on host B (three runs each, 2026-12-23); replicating it on additional hosts and sessions, and adding a Windows wheelhouse and a Windows pipeline run so that a single host produces all artifacts, remain future work. (2) **Larger and more diverse estates**: the current fixtures are synthetic; a pilot with an anonymized real estate (and a realistic multi-language mix) would test scanner recall and the throughput model. (3) **Deeper discovery**: combine the static scanner with a runtime inventory (in the spirit of eBPF-based approaches [15]) and with dependency-graph evidence [11], and evaluate false positives and negatives on public benchmark corpora. (4) **Native cryptography**: evaluate native ML-DSA implementations and HSM-backed key operations for signature and key-custody costs, and extend the PKCS#11 path from functional verification to a deployment profile. (5) **Lifecycle and governance**: integrate retention policies and legal-hold metadata (the motivation for the regulatory mapping in the audit report), and define a formal artifact contract so that manifests and reports can be externally anchored. A future version could also add a Windows-native demo UI and packaging, but we keep the current demonstration web app out of the evaluation.

### 7.4 Reproducibility and artifact availability

All code, tests, fixtures, result files and manifests are public at the repository listed in the Data availability statement. The branch `paper/ist-submission` contains the artifact snapshot (commit `8973691`) and this manuscript package (`paper/ist/`). The verification script `paper/ist/verify_package.py` checks the package structure, the claim-to-source mapping and the SHA-256 manifests. Readers who wish to reproduce the host-A results can use the offline wheelhouse; host-B results can be reproduced with a CPython 3.13.3 environment with `cryptography 51.0.1` and `dilithium-py 1.5.1`, or with the provided PowerShell repeat block after pulling the branch.

## 8. Conclusion

We presented Q-Migrate, an air-gapped four-stage software pipeline for post-quantum migration, and evaluated it as a software-engineering artifact. The pipeline discovers legacy cryptographic assets into a CycloneDX-based CBOM, orders records with an HNDL-aware WSPT heuristic, transforms them with ML-KEM-768 and hybrid X25519+ML-KEM-768 envelopes (and migrates signatures to ML-DSA-65 or a hybrid), and verifies plaintext integrity with an auditable report. On a synthetic insurance/finance estate, discovery matched ground truth exactly (26 components/35 occurrences; 33/42 with opt-in Java/C# rules) with zero false positives on secure references; 15/15 record verifications, 12/12 payload comparisons, 12/12 tamper tests and 9/9 post-rotation reads succeeded; and a 10,000-record batch verified 10,000/10,000 SHA-256 values with 2.73% storage growth and zero network attempts. In three repeated runs on the same host the batch took a median of 93.39 s (IQR 0.40 s; 107.07 records/s), against 98.35 s and 76.76 s in two earlier single runs. The 67-test suite, including a real SoftHSM2 PKCS#11 path, and the SHA-256 manifests make the result reproducible offline. We conclude that an offline, artifact-verified pipeline can make post-quantum migration executable, auditable and reproducible in air-gapped enterprises, while live-database transition, scheduling optimality and cloud/on-chain concerns remain the subjects of companion manuscripts.

## Declarations

**CRediT authorship contribution statement.** Jongjae Lee: Conceptualization, Methodology, Software, Validation, Formal analysis, Investigation, Data curation, Visualization, Writing – original draft, Writing – review & editing.

**Declaration of competing interest.** The author has prepared a business plan for a commercial version of the pipeline described here (Q-Migrate); no company funded or had any role in this research. The author declares no other competing interests.

**Related manuscripts.** Two companion manuscripts are under review at other journals: one on guarded, auditable key transition for live databases (companion A) and one on policy-aware tiered re-wrapping and on-chain crypto-shredding for long-term insurance records (companion B). They share only standard cryptographic primitives and envelope formats with this paper. This manuscript addresses the offline, air-gapped migration toolchain and reports no overlapping results; the experimental datasets, code paths and metrics are disjoint.

**Funding.** This research did not receive any specific grant from funding agencies in the public, commercial, or not-for-profit sectors.

**Ethics.** Not applicable. The study uses synthetic fixtures only and involves no human participants or real customer data.

**Declaration of generative AI and AI-assisted technologies in the manuscript preparation process.** During the preparation of this work the author used Claude (Anthropic) to assist with drafting, revising and language-editing the manuscript and with cross-checking reported values against the result files, and used OpenCode and Claude Code to run experiment and analysis scripts. After using these tools, the author reviewed and edited the content as needed and takes full responsibility for the content of the published article.

**Data availability.** Code, run scripts, tests, fixtures, result files and SHA-256 manifests are available at https://github.com/leeyonsei78/qmigrate_poc (branch `paper/ist-submission`; artifact snapshot commit `8973691`, reproducibility manifest refreshed in `e39c6cf`; manuscript package and three-repeat benchmark outputs in `paper/ist/`). All data are synthetic; no real customer, policy or credential data are included. The PoC code and artifacts are released under the MIT License; the business-plan documents in the repository are internal planning documents and are not part of the research data.

## References

[1] National Institute of Standards and Technology, 2024. Module-Lattice-Based Key-Encapsulation Mechanism Standard. FIPS PUB 203. https://doi.org/10.6028/NIST.FIPS.203

[2] National Institute of Standards and Technology, 2024. Module-Lattice-Based Digital Signature Standard. FIPS PUB 204. https://doi.org/10.6028/NIST.FIPS.204

[3] Regenscheid, A., 2024. Transition to Post-Quantum Cryptography Standards. NIST Internal Report 8547 (Initial Public Draft). https://doi.org/10.6028/NIST.IR.8547.ipd

[4] Barker, E., 2020. Recommendation for Key Management: Part 1 – General. NIST Special Publication 800-57 Part 1 Rev. 5. https://doi.org/10.6028/NIST.SP.800-57pt1r5

[5] Mosca, M., 2018. Cybersecurity in an era with quantum computers: Will we be ready? IEEE Security & Privacy 16(5), 38–41. https://doi.org/10.1109/MSP.2018.3761723

[6] European Commission, 2024. Commission Recommendation (EU) 2024/1101 of 11 April 2024 on a Coordinated Implementation Roadmap for the transition to Post-Quantum Cryptography. Official Journal of the European Union, 12 April 2024. https://eur-lex.europa.eu/eli/reco/2024/1101/oj

[7] National Cyber Security Centre, 2025. Timelines for migration to post-quantum cryptography. https://www.ncsc.gov.uk/guidance/pqc-migration-timelines

[8] Marchesi, L., Marchesi, M., Tonelli, R., 2025. A survey on cryptoagility and agile practices in the light of quantum resistance. Information and Software Technology 178, 107604. https://doi.org/10.1016/j.infsof.2024.107604

[9] Herrera, A.F., Gadimaliyev, M., Meng, Y., Wang, L., 2026. A graph-based framework for cryptographic risk modeling in the post-quantum transition: TLS 1.3 and TLCP analysis. Information and Software Technology 195, 108099. https://doi.org/10.1016/j.infsof.2026.108099

[10] Zhang, L., 2026. Toward quantum-safe software engineering: A vision for post-quantum cryptography migration. In: Proceedings of the 48th IEEE/ACM International Conference on Software Engineering (ICSE), pp. 402–403. https://doi.org/10.1145/3774748.3795653

[11] Bifolco, D., Romano, S., Nocera, S., Francese, R., Scanniello, G., Di Penta, M., 2025. An empirical study on the accuracy of GitHub's dependency graph and the nature of its inaccuracy. Information and Software Technology 187, 107854. https://doi.org/10.1016/j.infsof.2025.107854

[12] OWASP Foundation, 2024. CycloneDX 1.6 specification (ECMA-424, 1st ed.) and Authoritative Guide to CBOM. https://cyclonedx.org/docs/1.6/json/

[13] Bögli, R., Spieler, J., Kehrer, T., 2026. BF-CBOM: Uncovering cryptographic assets through comparative CBOM analysis at scale. In: Proceedings of the 34th IEEE/ACM International Conference on Program Comprehension (ICPC), pp. 463–467. https://doi.org/10.1145/3794763.3794831

[14] Newhouse, B., 2025. Automated Cryptographic Discovery and Inventory. NIST Internal Report 8589 (Initial Public Draft). https://doi.org/10.6028/NIST.IR.8589.ipd

[15] Moon, H., Nam, J., 2027. Calchas: eBPF-based runtime inventory of cryptographic parameters for cloud-native services. IEEE Transactions on Network and Service Management 24, 594–609. https://doi.org/10.1109/TNSM.2026.3759802

[16] Zhang, M., Peng, H., Zhang, Y., Zhang, Y., Yang, K., He, S., 2026. S-CAG: A service-mesh-based crypto-agility governance framework for 5G/6G service-based architectures. IEEE Transactions on Network and Service Management (early access). https://doi.org/10.1109/TNSM.2026.3763052

[17] Naa, F., Boulahia-Cuppens, N., Cuppens, F., 2026. A capability-driven framework for prioritizing post-quantum cryptography migration in enterprise architectures. In: Proceedings of the 23rd International Conference on Security and Cryptography (SECRYPT), pp. 181–192. https://doi.org/10.5220/0015138600004103

[18] Campbell, R., 2025. Enterprise migration to post-quantum cryptography: Timeline analysis and strategic frameworks. Computers 15(1), 9. https://doi.org/10.3390/computers15010009

[19] Housley, R., 2015. Guidelines for Cryptographic Algorithm Agility and Selecting Mandatory-to-Implement Algorithms. RFC 7696. https://doi.org/10.17487/RFC7696

[20] Everspaugh, A., Paterson, K., Ristenpart, T., Scott, S., 2017. Key rotation for authenticated encryption. In: Advances in Cryptology – CRYPTO 2017, Lecture Notes in Computer Science, pp. 98–129. https://doi.org/10.1007/978-3-319-63697-9_4

[21] Smith, W.E., 1956. Various optimizers for single-stage production. Naval Research Logistics Quarterly 3(1–2), 59–66. https://doi.org/10.1002/nav.3800030106

[22] Ramos-Vidal, D., Assunção, W.K.G., Cortiñas, A., Luaces, M.R., Pedreira, O., Saavedra Places, Á., 2025. SPL-DB-Sync: Seamless database transformation during feature-driven changes. Journal of Systems and Software 222, 112285. https://doi.org/10.1016/j.jss.2024.112285

[23] de Jong, M., van Deursen, A., Cleve, A., 2017. Zero-downtime SQL database schema evolution for continuous deployment. In: Proceedings of the 39th International Conference on Software Engineering: Software Engineering in Practice Track (ICSE-SEIP), pp. 143–152. https://doi.org/10.1109/ICSE-SEIP.2017.5

[24] Rae, I., Rollins, E., Shute, J., Sodhi, S., Vingralek, R., 2013. Online, asynchronous schema change in F1. Proceedings of the VLDB Endowment 6(11), 1045–1056. https://doi.org/10.14778/2536222.2536230

[25] Soni, L., Chandra, H., Gupta, D.S., 2024. Post-quantum attack resilience blockchain-assisted data authentication protocol for smart healthcare system. Software: Practice and Experience 54(11), 2170–2190. https://doi.org/10.1002/spe.3336

[26] Dworkin, M.J., 2007. Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC. NIST Special Publication 800-38D. https://doi.org/10.6028/NIST.SP.800-38D

[27] Moriarty, K. (Ed.), Kaliski, B., Jonsson, J., Rusch, A., 2016. PKCS #1: RSA Cryptography Specifications Version 2.2. RFC 8017. https://doi.org/10.17487/RFC8017

[28] Langley, A., Hamburg, M., Turner, S., 2016. Elliptic Curves for Security. RFC 7748. https://doi.org/10.17487/RFC7748

[29] Krawczyk, H., Eronen, P., 2010. HMAC-based Extract-and-Expand Key Derivation Function (HKDF). RFC 5869. https://doi.org/10.17487/RFC5869

[30] Rescorla, E., 2018. The Transport Layer Security (TLS) Protocol Version 1.3. RFC 8446. https://doi.org/10.17487/RFC8446

[31] Python Cryptographic Authority, 2026. cryptography (version 50.0.2 / 51.0.1). https://github.com/pyca/cryptography

[32] OpenDNSSEC, 2026. SoftHSM2. https://github.com/opendnssec/SoftHSM2

[33] kyber-py: A pure Python implementation of ML-KEM (Kyber) (version 1.2.0). https://github.com/GiacomoPope/kyber-py

[34] dilithium-py: A pure Python implementation of ML-DSA (Dilithium) (version 1.5.1). https://github.com/GiacomoPope/dilithium-py

[35] Lee, J., under review. Guarded, auditable key transition for live databases: an executable state-machine procedure with crash-safe rollback. Companion manuscript (under review).

[36] Lee, J., under review. Policy-aware tiered re-wrapping and on-chain crypto-shredding for long-term insurance records against harvest-now-decrypt-later threats. Companion manuscript (under review).

## Appendix A. Artifact map and reproduction commands

Artifact snapshot: `leeyonsei78/qmigrate_poc`, branch `paper/ist-submission`, commit `8973691` (PoC code and regenerated artifacts; the reproducibility manifest was refreshed in `e39c6cf`; the 3-repeat benchmark outputs were added in `3e957de`). The files below are the evidence base for the numbers in this paper.

| Artifact | Role | Primary numbers |
|---|---|---|
| `poc/cbom.json` | Stage 1 CycloneDX CBOM | 26 components / 35 occurrences; 21 quantum-vulnerable; 14 classically weak |
| `poc/out/priority_plan.json` | Stage 2 priority plan | 9 units; P1 4 / P2 3 / P3 2; 6 in risk zone |
| `poc/audit_report.json` | Stage 4 audit report (single JSON) | 15/15, 12/12, 9/9; tamper 12/12; sizes; latency; environment; manifests |
| `poc/experiment_results.md` | Markdown rendering of the audit report | Human-readable tables |
| `poc/audit_manifest.sha256` | Detached SHA-256 manifest | 12 output files |
| `poc/repro_manifest.json` | Environment, git, package and output hashes | 8 hashed outputs; artifact commit `8973691` |
| `poc/out/bench_10k.json` | 10,000-record batch (host B) | 98.3488935 s; 101.68 rec/s; SHA-256 10,000/10,000; +2.73% |
| `poc/out/signing_benchmark.json` | Signature benchmark (host B) | 3,309 B / 3,381 B; p50 values |
| `poc/experiment_results_10k.md` | Markdown summary of the 10,000-record batch | Same as `bench_10k.json` |
| `paper/ist/repeats/summary.json` (with `bench_10k_run{1,2,3}.json`, `signing_benchmark_run{1,2,3}.json`) | 3-repeat median/IQR of the host-B batch and signature benchmarks (2026-12-23) | 93.393 s (IQR 0.400 s); 107.07 records/s; p50/p95/p99 1.0704/42.3731/52.3899 ms; peak RSS 109.02 MB; signing medians in Table 11 |
| `poc/experiment_protocol_10k.md` | Pre-specified batch protocol and metric definitions | M01–M08 definitions |
| `poc/tests/` | 67 tests including SoftHSM2 token tests | 64 passed + 3 skipped (no token); 67 passed (token) |
| `paper/ist/verify_package.py` | Package verification script | Structural and claim checks |

Reproduction commands (from `poc/`): `python -m pytest -q`; `python run_demo.py`; `python scripts/bench_signing.py`; `python scripts/bench_10k.py`; `python tools/offline_audit.py`; `python tools/capture_repro.py`; and `python paper/ist/verify_package.py` from the repository root. On the Windows host, `paper/ist/pc_repeats.ps1` (or the block in `paper/ist/PC_RUN_GUIDE.md`) runs three batch repeats and three signing repeats and writes them to `poc/out/repeats/`.

## Appendix B. Companion boundary

Table 13 summarizes the boundary between this paper and the two companion manuscripts.

**Table 13. Boundary between this paper and companion manuscripts (companion A: live-database transition; companion B: tiered re-wrapping and on-chain shredding).**

| Aspect | Companion A (not reported here) | Companion B (not reported here) | This paper |
|---|---|---|---|
| Setting | Live PostgreSQL database with concurrent reads/writes; guarded state machine; rollback | Long-term record scheduling; tiered re-wrapping; cloud KMS/S3; on-chain registry | Air-gapped offline batch estate |
| Core object | Five-phase guarded transition (S0–S4), crash recovery, bounded checker | Scheduling optimality theorem, HNDL exposure, crypto-shredding commitments | Four-stage pipeline: CBOM → priority → transformation → verification |
| Metrics | Live ops, p95 ratios, RTO/RPO, abstract states | Exposure days, KMS latency, gas, on-chain commitments | Discovery agreement, SHA-256 integrity, tamper tests, batch throughput/latency/RSS/storage, 67 tests |
| Shared with this paper | Standard primitives and envelope formats only | Standard primitives and envelope formats only (definitional DEK sizes) | — |
| This paper does not report | Live traffic, concurrency, rollback, model checking, HSM session timing | Optimality proofs, cloud costs, on-chain results, microbenchmark claims | — |
