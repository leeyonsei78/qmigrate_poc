# Automating Post-Quantum Migration of Legacy Software Artifacts: Design and Implementation of the Q-Migrate Four-Stage Pipeline for Air-Gapped Enterprises

**Author:** Jongjae Lee · Independent Researcher, Seoul, Republic of Korea · ORCID: 0009-0001-2693-1482 · E-mail: privat@naver.com

**Article type:** Research Paper (Research Papers Track — Experimental software technology), *Science of Computer Programming*

> **Package status (2026-12-31, SCICO submission).** This is the Science of Computer Programming submission package, prepared on branch `paper/scico-submission`. It carries the pre-registered public-data evaluation (E4, Section 6.5 and Table 13) and the withdrawal of the scanner-accuracy claim for public code, and it follows the Elsevier Guide for Authors for this journal: numbered sections, numbered references in order of citation, an abstract of at most 250 words, 1–7 keywords, a separate Highlights file (`highlights_scico.docx`, 3–5 bullets of at most 85 characters each), single-anonymized review (author details are shown on the manuscript) and the Declaration of generative AI and AI-assisted technologies in the manuscript preparation process immediately before the References. The three-repeat measurements on the Windows host remain as reported: three fresh 10,000-record batch runs and three signature-benchmark runs (2026-12-23) are recorded in `paper/scico/repeats/summary.json`, and their median/IQR statistics are reported in the Abstract, Section 6.4 and Tables 11–12. All numbers are taken from committed repository artifacts identified in Appendix A and Appendix C and cross-checked by `paper/scico/verify_package_scico.py`; the ablation and sensitivity values of Table 14 are recomputed from the same artifacts by `paper/scico/ablation_sensitivity.py`, and the public-data values of Table 13 are checked against the E4 summary JSON files by `paper/scico/verify_package_scico.py`. No value is estimated.

## Abstract

Long-lived enterprise software in air-gapped networks still relies on quantum-vulnerable cryptography, and guidance calls for cryptographic inventories and staged migration. Automation is difficult because cryptographic assets are spread across source code, configuration, database schemas, stored records and certificates, and every transformation must be shown not to corrupt the data it protects. This paper reports the design, implementation and evaluation of Q-Migrate, an offline four-stage pipeline for the maintenance and renovation of legacy software artifacts that automates cryptographic discovery, prioritisation, transformation and invariant checking: it (i) builds a CycloneDX 1.6 cryptography bill of materials; (ii) orders migration units with a harvest-now-decrypt-later-aware weighted shortest-processing-time rule; (iii) re-wraps data-encryption keys, re-encrypts legacy direct fields and migrates signatures to ML-KEM-768, hybrid X25519+ML-KEM-768 and ML-DSA-65 under an explicit key lifecycle; and (iv) executes written invariant checks and emits a manifest-sealed report. Stage 1 is a rule-based reference implementation whose accuracy on public code did not meet pre-registered thresholds (precision 78.0%, recall 0/96; two extended rule sets reached 83.0%/61.0% and 63.0%/51.9%) and report this negative result. On public data, 4,759 CCADB CA certificates were classified at 28,489 per second, 74.5% carrying legacy algorithms (RSA-2048 67.4%, SHA-1 20.9%) with 100% agreement to an independent oracle and 99.81% to OpenSSL; 10,000 UCI Online Retail records migrated with 100% SHA-256 invariance in three repeats (30,000/30,000; storage +124.44%); and 1k–100k synthetic batches scaled linearly (245–275 records/s, 47–50 MB peak RSS). A synthetic 10,000-record batch took a median of 93.39 s (IQR 0.40 s) with zero network attempts.

**Keywords:** post-quantum cryptography; cryptographic bill of materials; software migration; air-gapped systems; invariant checking; ML-KEM

## 1. Introduction

Automating the maintenance of long-lived enterprise software requires tools that can find, change and check the artifacts that make up a running system. When the change is a mandated cryptographic transition, the artifacts to change are scattered across source code, configuration, database schemas, stored records and certificates, and the work must be carried out inside air-gapped networks where no cloud service or package download is available; we are not aware of an openly available software artifact that implements the whole path — automated discovery, prioritisation, transformation with key lifecycle management, and record-level invariant checking — and that is itself evaluated with reproducible evidence. This paper reports the design, implementation and evaluation of Q-Migrate, an offline four-stage pipeline that automates cryptographic discovery, prioritisation, transformation and invariant checking for legacy software artifacts so that the path becomes executable, auditable and repeatable.

Cryptography is rarely a single library call in a long-lived enterprise system. It is spread across source code in several languages, configuration files, database schemas, stored records and certificates, and it accumulates in layers as systems age — the same accumulation that software evolution research has long described as the burden of a growing, aging system [1,2]. The transition to post-quantum cryptography (PQC) turns this accumulated material into a software engineering problem: every RSA-2048 key transport, ECDSA-P256 signature and legacy TLS cipher suite has to be found, understood, replaced and shown to have been replaced without corrupting the data they protect. NIST has standardized ML-KEM in FIPS 203 [3] and ML-DSA in FIPS 204 [4], and its transition report, NIST IR 8547, sets deprecation and disallowance dates for quantum-vulnerable algorithms [5]. The European Commission's recommendation (EU) 2024/1101 asks Member States for a coordinated transition roadmap [6], the UK National Cyber Security Centre publishes 2028, 2031 and 2035 milestones for discovery, priority migration and completion [7], and NIST SP 800-57 Part 1 Rev. 5 describes key-management lifecycles that assume orderly algorithm replacement [8]. For records that must be protected for decades — insurance policies, claims, settlement instructions and similar financial records — Mosca's inequality argues that the migration clock is already running because data recorded today can be decrypted later with a future quantum computer [9].

Guidance and research agree on the first step: organizations need a cryptographic inventory, typically expressed as a cryptography bill of materials (CBOM) in the CycloneDX 1.6 format [10]. They also agree that the last step is evidence: migration is only complete when the transformed records still decrypt to the original content, old keys can no longer be abused, and an auditor can inspect the evidence. What lies between those two steps, however, is largely the responsibility of the software team that owns the system. In an air-gapped enterprise network — the setting common for financial and insurance records in regulated markets — that team cannot install a cloud scanning service, call an external key-management API, or download packages at run time. It needs an offline toolchain that can be executed and audited inside the perimeter.

Science of Computer Programming is dedicated to software systems development, use and maintenance in its many facets, from methodological foundations to industrial practice: its subjects include the maintenance, metrics and renovation of software, programming environments and development tools, and its Research Papers Track includes Experimental software technology — implementations of and experiments with novel systems and methods. The journal has a tradition of automated change at scale: Veerman proposed lightweight checks for mass maintenance transformations [11], and recent papers report a lightweight template-based fixing tool for deadlocks (TDFix) [12], automatic transformation of XACML policies into mCRL2 specifications [13], automated planning for functional software changes [14], an open-source visualization ecosystem for object-oriented variability (VariCity) [15], a tool for the analysis of robustness of cyber-physical systems (Stark) [16], and a practical migration from C to verifiable Rust [17]. Recent automation research follows the same tool-building line: a tool for automated testing of system simulators, where LLM-generated input programs act as test cases for gem5 [18]; synthesis of physics-based motion programs with machine learning and knowledge-graph analogy [19]; model-driven automation of software language translation between programming languages [20]; static-analysis-based extraction and migration of smart-contract state, with soundness validated by abstract interpretation [21]; and an agenda for automated quantum software engineering [22]. Work on software migration and analysis tools has also appeared in the software-engineering literature: a declarative benchmark tool for the controlled evaluation of microservice resiliency patterns [23], the iQuantum simulation toolkit [24], a log-based prototype for explaining cascading microservice failures with fault-injection experiments [25], an aspect-oriented service-migration framework implemented on SGX-enabled cloud virtual machines [26], an automatic data-migration framework for internet-scale data lakes [27], and a quality-driven migration framework developed through a multi-method design science study [28]. Static-analysis tooling for software debloating [29] and stateful, recovery-aware architectures for auditable workflows [30] follow the same tool-building line. In software engineering more broadly, Marchesi, Marchesi and Tonelli survey crypto-agility and agile practices in the light of quantum resistance [31]; Herrera et al. model post-quantum transition risk as a graph over TLS 1.3 and TLCP configurations [32]; L. Zhang states a research vision for quantum-safe software engineering [33]; and Bifolco et al. study the accuracy of a widely used dependency-graph inventory, a reminder that inventory artifacts themselves are empirical software-engineering objects that need evaluation [34]. Tool-oriented work includes the CycloneDX CBOM object model and its authoritative guide [10], BF-CBOM's comparative CBOM analysis at scale [35], NIST's draft on automated cryptographic discovery and inventory [36], binary-level migration tooling such as QED [37], and source-level analyzers such as Cryptoscope [38]; runtime inventories such as Calchas cover cloud-native services [39]. Governance frameworks, such as S-CAG for 5G/6G service meshes [40], and prioritization frameworks for enterprise architectures [41] complement the literature, and Campbell analyses enterprise migration timelines and strategic frameworks [42]. Each covers part of the path — inventory, or analysis, or migration, or governance — and none reports an automated offline pipeline that discovers, transforms and checks stored records end to end and leaves checkable evidence at every stage.

This paper presents Q-Migrate, an automated four-stage offline pipeline, and reports its design, implementation and evaluation. The pipeline is implemented in Python with a pinned offline wheelhouse and a socket-level egress guard. It targets an air-gapped enterprise estate composed of source code, configuration, SQL, stored record envelopes and certificates. The pipeline produces machine-readable artifacts at every stage: a CycloneDX-based `cbom.json`, a priority plan, transformed records, and an audit report containing integrity-check results, tamper tests, latency measurements, key lifecycle events and SHA-256 manifests. Fig. 1 shows the stages and artifacts.

The evaluation is framed by three research questions that follow the four stages:

- **RQ1 (Discovery).** How accurately can an offline, rule-based scanner identify legacy and quantum-vulnerable cryptographic assets across multiple artifact types and languages, measured against a ground-truth corpus, and how far does the same rule set generalise to public open-source code? Specifically: does it recover the expected components and occurrences on the fixture estate, does it avoid false positives on a secure reference implementation, what do opt-in Java/C# rules add, and what precision and recall does it reach on public code under pre-registered thresholds?
- **RQ2 (Transformation and integrity invariants).** Can the fully automated transformation preserve plaintext content, detect tampering with the transformed envelopes and remain readable after key rotation? Specifically: do all record integrity checks match the original SHA-256, are copied Mode A payloads byte-identical, are all tamper scenarios detected, is every old envelope still readable after rotation, and what is the size overhead?
- **RQ3 (Scale, air-gap and reproducibility).** What does a 10,000-record batch cost in time, latency, memory and storage, with zero network egress, and can the whole result be repeated from the sealed artifact package? We also report the test suite and the run-to-run variation that motivated a repeated-measurement protocol.

The paper makes five contributions:

1. **An artifact-driven automated pipeline for air-gapped software estates.** Every stage emits a machine-readable artifact — a CycloneDX 1.6-based CBOM, a migration priority plan, transformed records, and an audit report — and a socket-level egress guard blocks and counts every outbound attempt (zero attempts were observed). A SHA-256 manifest seals the outputs.
2. **Multi-artifact, multi-language cryptographic discovery by static analysis — a rule-based reference implementation.** A deterministic rule-based scanner covers Python, opt-in Java/Spring and C#/.NET, configuration, SQL, stored records and PEM certificates. On the synthetic fixture estate it identifies 26 components across 35 occurrences (21 quantum-vulnerable, 14 classically weak or deprecated) with 100% agreement to the fixture ground truth and no findings on a secure reference; the opt-in Java/C# rules identify 33 components and 42 occurrences on the same fixtures. On public code the same rule set did not reach the pre-registered thresholds (precision ≥ 85%, recall ≥ 70%): the default rules gave precision 78.0% and recall 0/96, and two extended rule sets gave 83.0%/61.0% and 63.0%/51.9% on fresh held-out repositories (Section 6.5.4). We therefore present Stage 1 as a reference implementation and report the failure as a result.
3. **Automated transformation with two strategies, signature migration and key lifecycle management.** Mode A re-wraps data-encryption keys (DEKs) from RSA-2048-OAEP to ML-KEM-768 or hybrid X25519+ML-KEM-768 without touching AES-256-GCM payload ciphertexts; Mode B re-encrypts legacy directly RSA-encrypted fields under ML-KEM-768 plus AES-256-GCM; signatures are migrated from ECDSA-P256 to ML-DSA-65 or an ECDSA+ML-DSA hybrid. The key manager supports versioned keys, rotation with `decrypt_only` old versions, crypto-shredding, a hash-chained audit log and a PKCS#11/SoftHSM2 sealer with an explicit passphrase-sealer fallback.
4. **Empirical evaluation with executable invariant checks on synthetic and public data, and a reproducibility package.** On the pipeline corpus, SHA-256 agrees for 15/15 record checks, 12/12 payload-ciphertext comparisons and 12/12 tamper scenarios; a 10,000-record synthetic batch checks 10,000/10,000 records with 2.73% storage growth and zero network attempts; on public data, 10,000 UCI Online Retail records migrate with 10,000/10,000 SHA-256 equality in each of three repeats (30,000/30,000; storage +124.44%), 4,759 CCADB CA certificates are classified at 28,489 certificates/s with 100% agreement to an independent oracle and 74.5% carrying legacy algorithms, and synthetic batches scale linearly from 1k to 100k records (245–275 records/s, 47–50 MB peak RSS). A 67-test suite includes a real SoftHSM2 PKCS#11 token path; a protocol fixed and hashed before data collection, fixed seeds, SHA-256 manifests and an offline wheelhouse make the results reproducible without internet access.
5. **A comparison with prior tools, an ablation and sensitivity analysis, adoption lessons, and an open account of a failed sub-claim.** We tabulate how seven prior specifications, tools and studies compare on input, discovery, transformation, invariants and evaluation (Table 1); we recompute ordering-heuristic sensitivity, scanner rule and channel attribution, tamper-check attribution and envelope-overhead break-even points from committed artifacts (Table 14); we distill a list of adoption lessons for teams that must automate a comparable migration (Section 7.1); and we report that the discovery-accuracy sub-claim did not survive evaluation on public code and was withdrawn (Sections 6.5.4 and 7.5).

**What is new here, and how it relates to companion manuscripts.** This paper is a software-engineering companion to two cryptographic studies: companion A, a live-database state-transition procedure under review [43], and companion B, a policy-aware tiered re-wrapping and on-chain crypto-shredding study under review [44]. It shares only standard cryptographic primitives and envelope formats with them. Companion A concerns live traffic, concurrency, crash-safe rollback and a guard state machine on a relational database; companion B concerns scheduling optimality, cloud key-management costs and an on-chain registry. This paper contributes the automated offline migration toolchain, its multi-language discovery and transformation components, and an empirical evaluation of integrity, scale and reproducibility. No live-traffic, rollback, scheduling-optimality, cloud-KMS or on-chain results are reported here. In particular, the prioritization stage applies well-known weighted shortest-processing-time (WSPT) ordering [45] as an engineering choice and does not claim its optimality as a contribution. To avoid a terminology clash with companion A, we call the automatic detection of legacy, hybrid and ML-KEM-768 envelopes on read *multi-generation read compatibility* rather than "dual-read": in this paper the term never denotes a two-envelope comparison under live traffic.

The remainder of the paper is organized as follows. Section 2 reviews background and related work. Section 3 states requirements and design goals. Section 4 describes the pipeline, Section 5 its implementation and reproducibility package, and Section 6 the empirical evaluation including ablation, sensitivity and counterarguments. Section 7 discusses practical lessons, the rationale for synthetic evaluation and limitations; Section 8 concludes.

## 2. Background and Related Work

### 2.1 Transition guidance and the software-engineering framing

Post-quantum migration is now a scheduled engineering programme rather than a research question. FIPS 203 specifies ML-KEM [3] and FIPS 204 specifies ML-DSA [4]; NIST IR 8547 sets transition dates and recommends starting inventories early [5]; NIST SP 800-57 Part 1 Rev. 5 provides the key-management vocabulary (cryptoperiods, key states, rotation and destruction) that we reuse [8]. The European Commission's recommendation (EU) 2024/1101 [6] and the UK NCSC timeline [7] place discovery, prioritized migration and completion at 2028, 2031 and 2035-style horizons. RFC 7696 gives guidance on algorithmic agility and mandatory-to-implement algorithm selection, i.e. designing systems so that algorithms can be replaced [46]. Mosca formalizes why long-lived confidential data creates an immediate exposure even before a cryptographically relevant quantum computer exists [9].

These documents describe *what* to migrate to and *when*; they give little concrete software-engineering guidance on the mechanics of migrating stored records offline, with evidence. This is the gap that the present paper addresses with an executable artifact rather than a framework alone.

### 2.2 Software evolution, maintenance and migration practice

Post-quantum migration of a record estate is a software evolution problem before it is a cryptographic one. Lehman's laws describe how long-lived systems must be continually adapted or they become progressively less satisfactory [1]; Bennett and Rajlich's roadmap places maintenance and evolution at the centre of the software lifecycle, and Chapin et al. classify evolution and maintenance types — including adaptive and corrective changes that alter data and code together [2,47]. Cryptographic migration is such an adaptive change: the system's function is unchanged, but the material that protects its data must be replaced while the data itself survives.

The closest practice literature is on online schema change and live data migration. PRISM and its workbench support database schema evolution without taking the database offline [48]; F1 performs online, asynchronous schema changes on a globally distributed database [49]; de Jong et al. report zero-downtime SQL schema evolution for continuous deployment [50]; and BullFrog performs online schema evolution through lazy evaluation [51]. Recent work extends the picture: SPL-DB-Sync synchronizes database transformations across product-line variants [52], a systematic mapping study consolidates data schema evolution for self-adaptive software [53], Panacea automates data migration for constructing internet-scale open data lakes [27], and Fritzsch et al. develop a quality-driven migration framework for moving systems to microservices [28]. In the software-engineering literature, Ayub et al. extract the storage state of Ethereum smart contracts by static analysis of call graphs and events and migrate it through a migration adapter, validating the soundness of the extracted state with abstract interpretation [21]; that work automates a state migration of blockchain contracts, whereas our pipeline migrates the cryptographic envelopes that protect stored enterprise records. These tools change table structure or move data while serving live traffic; our pipeline changes cryptographic envelopes in an offline batch and does not attempt live transition; the latter is companion A [43]. The shared engineering lesson is that a migration is an evolution step with a contract: what changes, what stays byte-identical, how to read both old and new representations during the transition window, and how to prove afterwards that nothing was corrupted. The idea of pairing a mass transformation with lightweight checks has a direct precedent in this journal: Veerman studied lightweight checks for mass maintenance transformations [11], Xia et al. migrate C code and specifications to verifiable Rust [17], and Chondamrongkul and Sun plan functional software changes automatically [14]. Our pipeline follows that combination of automation and checking for a different object — cryptographic envelopes, keys and signatures rather than programs or policies.

Invariant checking is the other half of that contract. Runtime verification is the discipline of monitoring a system execution against properties and raising an alarm when they are violated [54], and dependability taxonomy distinguishes faults, errors and failures and asks what mechanisms prevent them from reaching the system boundary [55]. We do not propose a verification methodology — the contribution here is a design and its implementation. We use *invariant checking* in a deliberately narrow sense: each design goal of Section 3.2 is paired with a check that is executed by the pipeline at the end of every run (plaintext SHA-256 equality, byte identity of untouched payload ciphertexts, negative tamper tests, post-rotation readability, hash-chain verification, manifest hashes), and a failed check is a run failure. Section 4.5 describes the checks and Section 6.3 reports their results.

### 2.3 Cryptographic discovery, CBOM and crypto-agility

A cryptographic inventory is the entry point of every migration. CycloneDX 1.6 introduced a cryptography bill of materials: cryptographic assets are modeled as components with `cryptoProperties`, and evidence occurrences tie each finding to a file and location [10]. NIST's draft report on automated cryptographic discovery and inventory surveys tool categories and their limitations [36]. Recent research tools push discovery further in complementary directions: BF-CBOM orchestrates several CBOM generators in containerised workers and compares their outputs through n-way matching, and reports preliminary exploratory results that the generators disagree substantially and that runtimes range from seconds to minutes [35]; QED detects quantum-vulnerable dependencies in binary executables in three phases (file, API, static trace), reporting 100% accuracy on a synthetic dataset with four cryptographic libraries, less than 4 s per executable on more than 200 real-world executables and a reduction of more than 90% in analyst workload [37]; Cryptoscope applies compiler-style control- and data-flow analysis to source code, reporting comprehensive cryptographic operation views for more than 92% of its test cases and detecting 11 of 15 cryptographic weaknesses in CamBench [38]; Calchas uses eBPF to inventory negotiated cryptographic parameters at run time across a Kubernetes cluster, recording every handshake of short-lived (2.7 ms) processes once a library is instrumented, with a peak-throughput cost of 4.8% when every request handshakes and 13–18% on keep-alive connections with 1 KB responses [39]. In software engineering, Marchesi et al. survey the literature on crypto-agility and agile practices under quantum resistance [31]; Herrera et al. build a graph-based risk model for TLS 1.3 and TLCP configurations [32]; and Zhang articulates a vision for quantum-safe software engineering [33]. S-CAG proposes a service-mesh-based crypto-agility governance framework for 5G/6G service-based architectures [40].

Table 1 compares these proposals with the present work. The comparison is deliberately limited to what each cited source reports; fields that the source does not report are marked *Not reported* and were not inferred.

**Table 1. Prior specifications, tools and studies compared with Q-Migrate.**

| Tool or study | Type | Input and scope | Discovery | Transformation and key lifecycle | Invariant or evidence output | Evaluation data and reported result |
|---|---|---|---|---|---|---|
| CycloneDX 1.6 CBOM [10] | Specification (ECMA-424) | JSON object model for cryptographic assets | Format only; no scanner | None | Schema validation only | Not reported (specification) |
| NIST IR 8589 (ipd) [36] | NIST internal report | Survey of automated discovery and inventory | Describes tool categories and limitations; not a tool | None | None | Not reported (guidance report) |
| BF-CBOM [35] | Orchestration and comparative-analysis framework (ICPC 2026 tool demonstration) | GitHub repositories; four CBOM generators (CBOMKit, cdxgen, CryptobomForge, DeepSeek LLM) | Aggregates and cross-matches generator outputs | None | CBOM comparison views | Preliminary exploratory study; systematic validation reserved for later work; runtimes seconds to minutes; generators disagree substantially |
| QED [37] | Binary executable detection toolchain (IEEE Access 2025) | Software executables | Yes: file → API → static trace, three phases | None (assists analyst-led migration) | None | Synthetic dataset, four crypto libraries: 100% accuracy; >200 real-world executables: <4 s per executable; >90% analyst workload reduction |
| Cryptoscope [38] | Static source-code analyzer (arXiv preprint 2025) | Source code; compiler-style control- and data-flow analysis | Yes: inventory of cryptographic operations with keys, nonces and randomness sources | None | Reports cryptographic weaknesses and vulnerabilities | >92% of test cases yield comprehensive operation views; 11 of 15 CamBench weaknesses detected |
| Calchas [39] | eBPF runtime inventory (IEEE TNSM 2026) | Cloud-native workloads on a Kubernetes cluster | Yes: negotiated parameters per workload at run time | None | None | Every handshake of 2.7 ms processes recorded once instrumented; 32 MB buffer; throughput cost 4.8% (all requests handshake), 13–18% (keep-alive, 1 KB), at most 4.8% (database record encryption) |
| S-CAG [40] | Service-mesh crypto-agility governance framework (IEEE TNSM 2026) | 5G/6G service-based architectures | Governance framework | Policy-based crypto agility governance | Not reported | Not reported in this study (cited as a governance framework) |
| Q-Migrate (this work) | Offline four-stage pipeline and reproducibility package | Code, configuration, SQL, stored records, PEM certificates (static) | Yes: deterministic rules as a reference implementation; 11 rules, opt-in Java/C#, CycloneDX 1.6 CBOM; on public code below pre-registered thresholds (precision 78.0% / recall 0/96 default; 83.0% / 61.0% and 63.0% / 51.9% extended) | Mode A DEK re-wrap; Mode B direct-field re-encryption; ECDSA→ML-DSA signature migration; versioned keys, rotation, crypto-shredding, hash-chained audit log | Written invariant checks: plaintext SHA-256 equality, payload byte identity, 12 tamper tests, post-rotation reads, manifest hashes | Synthetic estate: 26/35 default and 33/42 extended with 100% fixture ground-truth agreement; 15/15 checks; 12/12 tamper; seeded 10,000-record batch ×3: median 93.39 s, 10,000/10,000 SHA-256, +2.73% storage, 0 network attempts; 67 tests. Public data (E4): 4,759 CCADB CA certificates (74.5% legacy-hit, 100% oracle agreement), 10,000 UCI Online Retail records ×3 (30,000/30,000 SHA-256, +124.44% storage), scale 1k–100k (245–275 records/s) |

Our scanner differs from these approaches in scope: it is a deterministic, rule-based static scanner for code, configuration, SQL, stored records and certificates that emits a CycloneDX-1.6-flavoured CBOM; it is embedded in an end-to-end pipeline rather than used as an isolated inventory tool, and we describe it as a rule-based reference implementation. Runtime approaches such as Calchas and binary approaches such as QED complement static scanning; we do not evaluate runtime interception or binaries.

Transformation tools published in this journal occupy the same design space from the other side: XACML2mCRL2 transforms access-control policies into mCRL2 specifications [13], TDFix repairs deadlocks with lightweight templates [12], and the C-to-verifiable-Rust migration moves both code and specifications [17]. Q-Migrate differs in what is transformed — stored cryptographic envelopes, keys and signatures rather than programs or policies — and in pairing each transformation with executable invariant checks.

Inventory artifacts are themselves software artifacts whose accuracy matters. Bifolco et al. study the inaccuracy of GitHub's dependency graph [34], illustrating why an inventory should be checked against known truth and why false positives on already-safe components are harmful. BF-CBOM's finding that different CBOM generators disagree reinforces the point [35]. We took the same stance: we measured the scanner on a fixture ground truth and then on public open-source code under a pre-registered protocol (Section 6.5.4). On the fixtures it agrees exactly; on public code its precision and recall fell below the pre-registered thresholds, so the accuracy claim is withdrawn and the scanner is reported as a reference implementation rather than as an evaluated detector.

### 2.4 Prioritisation: risk and scheduling

Migration budgets are finite, so inventory items need an order. Campbell analyses enterprise migration timelines and strategic frameworks [42], and Naa et al. propose a capability-driven prioritisation framework for enterprise architectures [41]. For the pipeline's Stage 2 we use a simple, auditable score that combines retention period, sensitivity, exposure and the Mosca margin, then divides the risk weight by an estimated per-record processing time — weighted shortest-processing-time (WSPT) ordering, which goes back to Smith's single-stage production scheduling result [45]. Companion B [44] develops a scheduling model with optimality results for tiered re-wrapping; in the present paper we only apply the rule as an implementation detail, using PoC constants for the processing estimates, and explicitly do not claim the scheduling result. Section 6.6 reports how the ranking changes when the weights or the processing-time estimates are varied.

### 2.5 Key wrapping, key rotation and migration engineering

Envelope encryption — a per-record data encryption key protected by a key-encryption key — is standard practice, and the NIST key-management guidance describes its lifecycle [8]. Our envelopes use AES-256-GCM [56] for payloads, RSA-2048-OAEP [57] as the legacy wrap, ML-KEM-768 [3] with HKDF-SHA256 [58] for the target wrap, and X25519 [59] for the hybrid suite; TLS 1.3 [60] is the standard that motivates the hybrid key exchange in the legacy TLS cipher suites that the scanner flags from certificates and configuration.

Everspaugh et al. formalize key rotation for authenticated encryption and construct updatable schemes that reduce re-encryption cost [61]. Their work targets the cryptographic primitive; our Mode A applies the same idea at the envelope level — re-wrap the DEK, leave the authenticated ciphertext unchanged — and we focus on the software-engineering process around it: how records are selected, transformed, checked, rotated and audited offline.

### 2.6 Domain-specific PQC work and automation-oriented tool studies

There is a growing body of domain-specific PQC migration work — for example, Soni et al. propose a post-quantum-resilient blockchain-assisted authentication protocol for smart healthcare [62]. Such work designs or analyses protocols; it does not provide a general offline discovery-and-transformation toolchain for an enterprise record estate, and it does not evaluate record-level migration artifacts. We therefore cite it as context and keep our evaluation scoped to the software artifact. A tool or prototype evaluated under a controlled protocol is an established form of contribution in software-engineering journals. Recent examples in this journal include TDFix, a lightweight fixing tool presented with its implementation and evaluation [12], Stark, an analysis tool for CPS robustness [16], and VariCity, an open-source visualization ecosystem for code understanding and maintenance [15]; elsewhere, SearchSYS, a tool that uses LLM-generated input programs as test cases, was evaluated on the gem5 system simulator with six LLMs and reported 21 new bugs [18], and MP, a motion-program synthesis approach, was evaluated on a range of motion-program generation tasks [19]. Tool and migration papers in the software-engineering literature — ResilienceBench [23], iQuantum [24], yRCA [25], enCloud [26], Panacea [27] and Fritzsch et al. [28] — show the same standard of evidence: a specified measurement protocol, repeatable experiments and an explicit account of what was not evaluated.

### 2.7 Positioning relative to the companion manuscripts

Companion A [43] addresses live-database key transition: a five-phase guarded state machine with concurrent readers and writers, crash-safe rollback and a bounded checker shared with production guards. Companion B [44] addresses scheduling and on-chain crypto-shredding for long-term records: policy-aware tiered re-wrapping, an optimality theorem, cloud key-management costs and an on-chain registry. This paper addresses neither. It contributes the offline, air-gapped migration toolchain, its discovery and transformation components, and an empirical evaluation of integrity, scale and reproducibility. The boundary is summarized in Appendix B.

## 3. Problem, Requirements and Design Goals

### 3.1 Setting and problem statement

We consider an enterprise that operates an air-gapped (on-premise, no outbound network) record estate. The estate contains:

- legacy **envelope records** whose payload is encrypted with AES-256-GCM under a random 32-byte DEK, and whose DEK is wrapped with RSA-2048-OAEP (Mode A targets);
- legacy **direct-field records** whose fields are encrypted directly with RSA-2048-OAEP, with plaintext fields larger than the RSA-OAEP capacity represented as chunk lists (Mode B targets);
- **signing material** based on ECDSA-P256, plus code, configuration, SQL schemas and certificates that reference legacy algorithms.

The goal is to move this estate to ML-KEM-768 (with X25519+ML-KEM-768 hybrid support) and ML-DSA-65 while the pipeline runs offline, produces evidence for every stage, and leaves the data checkable.

We use the following terms. A **record** is one migration unit: an envelope record (Mode A) or a direct-field record (Mode B). A **component** is a (rule, file) pair emitted in the CBOM; an **occurrence** is one textual, certificate or record evidence item for that component. An **invariant check** is a check that the pipeline executes on its own outputs against a written property and that fails the run when violated. The **pipeline corpus** consists of the synthetic fixtures in the repository: 9 records (6 Mode A, 3 Mode B) plus 11 default-scanned files (14 with opt-in Java/C# scanning).

### 3.2 Requirements and design goals

From the setting, we derive six design goals for the artifact (summarized with their mechanisms and evidence in Table 2).

- **G1 — Offline by construction.** No stage may use the network. The artifact installs a runtime socket guard that blocks and counts every connection, DNS lookup or send attempt, and a static audit checks every runtime module for forbidden network imports and call patterns. Dependencies are shipped in a pinned offline wheelhouse.
- **G2 — Artifact-driven traceability.** Every stage emits a machine-readable artifact; a SHA-256 manifest seals the outputs. A reader must be able to trace a reported number to a file and a hash.
- **G3 — Non-destructive-first transformation.** Mode A must re-wrap only the DEK and copy the payload ciphertext byte-for-byte; Mode B must re-encrypt only legacy direct fields. Plaintext content must be checked by comparing SHA-256 before and after. Rotation must keep old versions in a `decrypt_only` state until they are intentionally retired.
- **G4 — Checkable integrity invariants and tamper detection.** Integrity checks must cover both the decryption path and explicit negative tests: flipping a bit in a wrapped DEK, a KEM ciphertext, a nonce, an authentication tag or a ciphertext must fail. A hash-chained audit log records key lifecycle events.
- **G5 — Key custody that degrades explicitly.** The keystore must work with a passphrase-sealed master key (scrypt + AES-256-GCM) and must support a PKCS#11/HSM sealer; when a token is unavailable, the fallback must be explicit and reported, not silent.
- **G6 — Reproducible and portable package.** Fixtures must be generated deterministically, dependencies pinned, measurements defined with exact metric definitions, and the test suite executable offline. Platform-specific assumptions (for example wheelhouse architecture) must be stated.

**Table 2. Design goals, mechanisms and evidence.**

| ID | Goal | Mechanism in the artifact | Evidence in this paper |
|---|---|---|---|
| G1 | Offline by construction | Runtime socket guard; static AST audit; offline wheelhouse | 0 network attempts; 0 forbidden imports/call hits; 9 wheels, 6,851,234 B |
| G2 | Artifact-driven traceability | Stage JSON artifacts; SHA-256 manifest; repro manifest | `audit_manifest.sha256` 12/12; `repro_manifest.json` 8/8 hashes |
| G3 | Non-destructive-first transformation | Mode A payload copied byte-for-byte; Mode B re-encrypts only direct fields; rotation keeps old keys `decrypt_only` | 12/12 payload ciphertexts identical; 9/9 post-rotation re-reads |
| G4 | Checkable integrity invariants and tamper detection | SHA-256 plaintext comparison; 12 tamper tests; hash-chained audit log | 15/15 record checks; 12/12 tamper detections; chain OK (44 entries) |
| G5 | Explicit key custody | scrypt-sealed keystore; PKCS#11/SoftHSM2 sealer; reported fallback | 3 real SoftHSM2 token tests pass; fallback reported |
| G6 | Reproducible and portable package | Deterministic fixtures; seeded benchmark; lockfile; 67 tests | 67 tests; manifests; documented reproduction commands |

### 3.3 Out of scope

The following are deliberately out of scope and belong to the companion manuscripts or to future work: live-traffic re-encryption with concurrent reads and writes, crash recovery, rollback and guard model checking, which belong to companion A [43]; scheduling optimality proofs, cloud KMS/S3 costs and on-chain registries, which belong to companion B [44]; HSM performance benchmarking (we verify a real SoftHSM2 token path functionally and do not report token timing); cryptanalysis of the primitives; and any real customer or policy data (all data are synthetic). We also do not propose a new verification methodology: the checks of Stage 4 are implementation-level invariants attached to this pipeline's design goals, not a general theory of validation or verification.

## 4. The Q-Migrate Pipeline

### 4.1 Overview and data flow

Fig. 1 shows the four stages, the modules that implement them, and the artifacts that flow between them: `cbom.json` (Stage 1), `priority_plan.json` (Stage 2), the transformed records, keystore and hash-chained audit log (Stage 3), and the audit report with its SHA-256 manifest (Stage 4). The same figure marks the offline assurance band and the reproducibility package described in Sections 4.6 and 5.

1. **Stage 1 — CBOM scanner** (`src/scanner.py`) scans the estate and writes `cbom.json`, a CycloneDX-1.6-flavoured CBOM whose `qmigrate_summary` carries aggregate counts.
2. **Stage 2 — HNDL-aware prioritisation** (`src/prioritizer.py`) reads the CBOM and the record fixtures and writes `out/priority_plan.json`, an ordered list of migration units with risk weights, priority tiers and HNDL labels.
3. **Stage 3 — Transformation engine** (`src/migrator.py`, `src/envelope.py`, `src/kem.py`, `src/key_manager.py`, `src/signing_migrator.py`) transforms records in priority order, writes `out/migrated_records.json`, the sealed keystore `out/keystore.json`, the hash-chained audit log `out/keystore.audit.jsonl`, and raw latency samples.
4. **Stage 4 — Invariant checking and audit report** (`src/verifier.py`) decrypts and compares every transformed record with its original, runs tamper tests and benchmarks, and writes `audit_report.json`, `experiment_results.md`, and the detached SHA-256 manifest `audit_manifest.sha256`.

![Q-Migrate architecture: the four offline stages, their modules and artifacts, the offline assurance band and the reproducibility package.](figures/Figure1.png)

**Fig. 1** Q-Migrate architecture and migration pipeline. The air-gapped estate (top) is scanned by Stage 1 into a CycloneDX 1.6 CBOM; Stage 2 orders the migration units; Stage 3 transforms records (Mode A DEK re-wrap, Mode B direct-field re-encryption, signature migration) under a versioned key manager; Stage 4 runs the written invariant checks and emits the manifest-sealed audit report. The offline assurance band (socket egress guard, static AST audit, offline wheelhouse, key custody) applies to every stage; the lower band lists the reproducibility package.

An application-facing database SDK (`src/app_crypto.py`) and a small offline demonstration web application (`demo_web/`) sit beside the pipeline; the SDK is exercised by `examples/app_db_roundtrip.py` as part of the pipeline run. All stages run under the runtime egress guard (`src/offline_guard.py`).

### 4.2 Stage 1 — CBOM scanner

The scanner is a deterministic, regex- and token-based analyzer, which we describe as a rule-based reference implementation: its agreement with the fixture ground truth (Section 6.2) shows that the implementation matches the rule set, while its accuracy on public code did not reach the pre-registered thresholds (Section 6.5.4), so no field-accuracy claim is made. It walks the fixture tree, skips key material and generator files, dispatches by source type, and emits one CycloneDX `cryptographic-asset` component per (rule, file) pair with an `evidence.occurrences` list (file, line, snippet, detail). The output is sorted deterministically (file, then rule id), and `qmigrate_summary` reports counts by rule and algorithm.

Source types are: Python legacy code (`.py` under `legacy_code/`); opt-in Java/Spring and C#/.NET code (`.java`, `.cs`, only when `include_extended_languages=True`); configuration (`.yml`, `.yaml`, `.json` under `config/`); database schema (`.sql`) and stored record files (`.json` under `db/`); and PEM certificates (`certs/*.pem`, parsed with the `cryptography` X.509 API for key type, curve/size and signature hash).

Table 3 lists the eleven rules. Rules R01–R07 cover the default artifact set: RSA-2048, ECDSA-P256, AES-128-CBC, SHA-1, MD5 and two legacy TLS cipher suites. Rules R08–R11 are the opt-in Java/.NET additions: legacy RSA and EC APIs, legacy ECDSA API and `AesManaged`. The opt-in design keeps the baseline CBOM and its tests stable while letting a staged rollout audit JVM/.NET sources with the same scanner.

**Table 3. Scanner rules (default R01–R07; opt-in Java/C# R08–R11).**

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

The scanner is intentionally static: it does not inspect compiled binaries or runtime cryptographic traffic. This limitation is recorded in the artifact's `limitations` list and revisited in Section 6.7. Section 6.6 reports which rule and which artifact channel contributes how much of the fixture detection.

### 4.3 Stage 2 — HNDL-aware WSPT prioritisation

Each record has a retention period *X* (years), a sensitivity class (high/medium/low), an exposure class (external/partner/internal), a mode (A or B) and an estimated processing time *p* (seconds). The risk weight *w* is

*w* = 0.45 · retention + 0.25 · sensitivity + 0.15 · exposure + 0.15 · Mosca,

where retention scores are 1.0 for X ≥ 30, 0.7 for X ≥ 10, 0.45 for X ≥ 5 and 0.2 otherwise; sensitivity scores are 1.0, 0.7 and 0.4; exposure scores are 1.0, 0.8 and 0.5. The Mosca component is 1 when *X* + *Y* > *Z* with lead time *Y* = 3 years and target year *Z* = 2035 (9 remaining years from base year 2026). The priority score is `wspt_score = w / p_est`, ordered non-increasing, with ties broken by record id. The PoC processing estimates are constants: `p_est` = 0.95 ms for Mode A and 1.05 ms for Mode B. The plan assigns a HNDL risk label (CRITICAL, HIGH, MEDIUM, LOW) and a priority tier (P1, P2, P3) from the score.

The plan is a transparent engineering heuristic: the processing estimates are constants derived from primitive costs and can be replaced in production by measured service times. As noted in Section 2.4, the WSPT optimality result belongs to companion B [44] and is cited, not claimed here. The artifact's `method.reference` records the companion reference and the Mosca criteria. Section 6.6 recomputes the plan under four alternative heuristics to show how sensitive the order is to the weights and to the processing-time estimate.

### 4.4 Stage 3 — Transformation engine

#### 4.4.1 Primitives and envelope formats

The pipeline uses AES-256-GCM [56] for payload and field encryption, RSA-2048-OAEP (SHA-256) [57] as the legacy wrap, ML-KEM-768 [3] as the target key-encapsulation mechanism (with a `kyber-py` pure-Python fallback when `cryptography` does not expose the native class), X25519+ML-KEM-768 for the hybrid suite [59], and HKDF-SHA256 [58] for key derivation. The wrapped-DEK wire formats are byte-exact:

- ML-KEM-768: `kem_ct(1088) || nonce(12) || AES-256-GCM(wrap_key, DEK)(48)` = **1,148 B**;
- X25519+ML-KEM-768: `eph_pub(32) || kem_ct(1088) || nonce(12) || AES-256-GCM(wrap_key, DEK)(48)` = **1,180 B**;
- RSA-2048-OAEP legacy: RSA-OAEP-SHA256 ciphertext of the 32-byte DEK = **256 B**.

For ML-KEM-768 the wrap key is `HKDF-SHA256(ikm = mlkem_ss, info = "qmigrate-dek-wrap-v1|ML-KEM-768")`; for the hybrid suite it is `HKDF-SHA256(ikm = x25519_ss || mlkem_ss, info = "qmigrate-dek-wrap-v1|X25519+ML-KEM-768")`. The wrapped DEK is encrypted with AES-256-GCM and the suite name as associated data, so a key or suite swap fails authentication. FIPS 203 parameter sizes are respected (encapsulation key 1,184 B, ML-KEM ciphertext 1,088 B, shared secret 32 B).

#### 4.4.2 Mode A — DEK re-wrapping

An envelope record stores `payload_nonce`, `payload_ciphertext` (AES-256-GCM), and `wrapped_dek` (RSA-2048-OAEP). Mode A unwraps the DEK with the legacy RSA private key, wraps it with the active ML-KEM-768 or hybrid recipient key, and writes a new envelope while copying `payload_nonce` and `payload_ciphertext` verbatim. The payload is never decrypted or re-encrypted by the migrator; Stage 4 later decrypts both legacy and transformed envelopes independently to compare plaintext. This is the "non-destructive-first" strategy: it minimises the amount of data touched, keeps the authenticated payload bytes unchanged, and makes the size delta predictable (the wrapped-DEK growth).

#### 4.4.3 Mode B — re-encryption of legacy direct fields

A direct-field record stores a legacy RSA-2048-OAEP ciphertext (or a list of chunks, each at most 190 bytes of plaintext to respect the RSA-OAEP-SHA256 payload capacity). Mode B decrypts the legacy ciphertext, generates a fresh 32-byte DEK and a fresh nonce, encrypts the plaintext with AES-256-GCM, and wraps the new DEK with ML-KEM-768 (or the hybrid suite in batch runs). The resulting envelope stores the new field ciphertext and the wrapped DEK.

#### 4.4.4 Key management and lifecycle

The key manager implements a three-level hierarchy:

- **Level 0 — master KEK (32-byte AES-256 key).** Sealed with a master passphrase using scrypt (n = 16384, r = 8, p = 1) and AES-256-GCM in the keystore file. Optionally sealed through a PKCS#11 token (`Pkcs11HsmSealer`, tested against SoftHSM2 [63]); when a token is absent, the `PassphraseKeySealer` is selected and reported as a fallback in the audit report.
- **Level 1 — versioned KEK keypair per suite (ML-KEM-768 or X25519+ML-KEM-768).** The private part is sealed under the master KEK with AES-256-GCM; associated data binds `key_id | version | suite`. Legacy RSA-2048 private keys can be imported as `decrypt_only` entries for multi-generation reads during migration.
- **Level 2 — DEK (random 32-byte AES-256-GCM key per record or field).** Plaintext DEKs exist only transiently in `bytearray` buffers and are zeroized after use.

Keys have a status lifecycle (`active`, `decrypt_only`, `retired`) and are rotated explicitly. In the pipeline, `pipeline-envelope` v1 (ML-KEM-768) is rotated to v2 (X25519+ML-KEM-768) and v1 becomes `decrypt_only`; `pipeline-direct-field` remains active. Crypto-shredding is supported at the key-version and row levels. A hash-chained JSONL audit log records key generation, status changes, rotations and destruction; chain verification is performed at the end of the run. Memory zeroization uses `ctypes.memset` on `bytearray` buffers; the documented limitation is that opaque key objects owned by `cryptography`/OpenSSL cannot be zeroized from Python.

#### 4.4.5 Signature migration

`src/signing_migrator.py` migrates ECDSA-P256 signatures to ML-DSA-65 [4] or to a hybrid ECDSA-P256+ML-DSA-65 double signature. In the hybrid mode both signatures are required for verification. Before migrating a signature, the legacy ECDSA signature is verified; tampered signatures are rejected. The preferred backend is a native `cryptography` ML-DSA implementation when present; on the current hosts `cryptography` does not expose it, so the approved pure-Python `dilithium-py` fallback is used and reported in the benchmark metadata. No network access occurs in either path.

#### 4.4.6 Application-facing SDK and multi-generation read compatibility

`src/app_crypto.py` provides `encrypt_for_db(plaintext, key_id, aad=...)` and `decrypt_from_db(envelope)` for application rows. Its read path classifies an envelope into one of three generations — legacy RSA-2048, transition hybrid X25519+ML-KEM-768, or ML-KEM-768 — and decrypts automatically; new writes use the active key version. We call this *multi-generation read compatibility*. It is distinct from companion A's two-envelope comparison during live transition. `examples/app_db_roundtrip.py` exercises this SDK end to end on SQLite: legacy import as `decrypt_only`, rotation to hybrid then ML-KEM-768, reads across all three generations, tamper rejection, row-level and key-level crypto-shredding, lock/unlock and audit-chain verification.

### 4.5 Stage 4 — Invariant checking and audit report

`src/verifier.py` executes the written invariant checks of Table 2. First, **record integrity checks**: for each migrated record it decrypts the transformed envelope and compares the SHA-256 of the recovered plaintext with the expected hash; results are aggregated overall and per group (Mode A ML-KEM, Mode B ML-KEM, Mode A hybrid), and the pass 1 envelopes are re-read after rotation to confirm that `decrypt_only` keys still work. Second, **tamper tests**: twelve negative tests mutate one byte or structural property and expect a decryption failure. The tests cover the ML-KEM-768 ciphertext, wrap nonce and wrap tag; the hybrid ephemeral public key and KEM ciphertext; a Mode A payload ciphertext for both suites; a Mode B field ciphertext and wrapped DEK; a wrong key for a record; a truncated wrapped DEK; and a zeroed wrapped-DEK shred. Third, **size metrics**: wrapped DEK sizes, per-record envelope sizes before and after transformation, and average relative deltas. Fourth, **latency and microbenchmarks**: per-record transformation and checking latency (100 iterations per record per group, warm-up excluded, nearest-rank percentiles `ceil(n·q)`) and primitive microbenchmarks (KEM encapsulate/decapsulate, full wrap/unwrap, AES-GCM encrypt/decrypt, RSA wrap/unwrap, PEM load). The audit report is a single JSON document with sections for scope, environment, airgap, cbom, prioritization, migration, key management, record integrity checks, post-rotation readability, tamper tests, latency, size metrics, the application-SDK demonstration, offline deployment, regulatory mapping, limitations and the audit manifest. A human-readable Markdown rendering (`experiment_results.md`) is generated from the same report object, and `audit_manifest.sha256` seals the output files. A separate `repro_manifest.json` records the git state, platform, package list and output hashes.

### 4.6 Offline assurance

Offline operation is enforced at two levels. At run time, `src/offline_guard.py` patches `socket.socket.connect`, `connect_ex`, `sendto`, `socket.create_connection`, `socket.getaddrinfo` and `socket.gethostbyname` so that any call raises `NetworkBlockedError` and increments a counter; the pipeline run aborts if the counter is non-zero, and the count is recorded in the audit report. Statically, `tools/offline_audit.py` parses the AST of all 17 runtime modules and searches for 28 forbidden network-related modules and call patterns, with a single allowlist exception for `src/offline_guard.py` itself. It also inventories the offline wheelhouse: 9 wheels totalling 6,851,234 bytes with a lock file. This dual approach addresses both accidental network use and dormant code that could reach the network in another path.

## 5. Implementation and Reproducibility Package

### 5.1 Code organization and dependencies

The reference implementation is Python (CPython 3.12.16 on the Linux host and 3.13.3 on the Windows host). The pipeline modules are `src/scanner.py`, `src/prioritizer.py`, `src/migrator.py`, `src/envelope.py`, `src/kem.py`, `src/key_manager.py`, `src/signing_migrator.py`, `src/app_crypto.py`, `src/verifier.py`, `src/offline_guard.py`, `src/audit_log.py` and `src/zeroize.py`. The entry point is `poc/run_demo.py`; batch runners are `poc/scripts/bench_10k.py` and `poc/scripts/bench_signing.py`; offline audit and reproducibility capture are `poc/tools/offline_audit.py` and `poc/tools/capture_repro.py`. The third-party dependencies are `cryptography` [64] (native ML-KEM on the current versions), with `kyber-py` as a pure-Python ML-KEM fallback [65], `dilithium-py` as the pure-Python ML-DSA fallback [66] and `pytest` for the test suite. SoftHSM2 [63] plus `python-pkcs11` is optional and exercised by the token tests; when absent, the tests skip automatically and the passphrase sealer is used with an explicit fallback flag.

The offline wheelhouse contains 9 wheels (6,851,234 bytes) for Linux x86_64 and CPython 3.12: `cffi`, `cryptography`, `iniconfig`, `kyber-py`, `packaging`, `pluggy`, `pycparser`, `pygments` and `pytest`, together with lock files and install scripts. Because these wheels are platform-specific, a Windows target requires rebuilding the wheelhouse; the artifact states this explicitly rather than pretending that one wheelhouse fits all hosts. The code and artifacts are released under the MIT License.

### 5.2 Test suite

The 67-test suite is summarized together with the evaluation in Section 6.6 (Table 15). On the Linux host without a SoftHSM2 token, 64 tests pass and 3 token tests are skipped; with a local SoftHSM2 library and `softhsm2-util` configured, all 67 tests pass, including the three real PKCS#11 token tests (`test_softhsm2_token.py`: seal/unseal round-trip, multi-generation keystore after reopen, and sealer selection using a real PKCS#11 token). The test files cover the pipeline (22 tests), the application SDK (12), the key manager (11), offline behavior (6), the PKCS#11 fallback boundary (4), the demo web app (3), the signing migrator (3), the extended scanner (2), the SoftHSM2 token path (3) and the Unix RSS unit fix (1).

### 5.3 Demonstration web application (exploratory)

`poc/demo_web/` is a small, standard-library-only web application (`http.server` plus `sqlite3`) that demonstrates five steps: initialise a legacy state; scan and prioritise; migrate a selected or all records; read mixed-generation rows and store new records; and run SHA-256 checks and a one-byte tamper test. It serves static assets without CDN or external URLs, binds to `127.0.0.1` by default and sends a `default-src 'self'` content security policy. It is a demonstration and training surface; it is covered by three tests but is not part of the empirical evaluation in Section 6, and we make no usability claims about it.

### 5.4 Reproduction package and commands

The repository contains deterministic fixture generation (`fixtures/generate_fixtures.py`), the synthetic ground truth, the seeded 10,000-record benchmark (seed 20261219), the test suite and the manifests. The key commands (run from `poc/`) are: `python -m pytest -q`; `python run_demo.py`; `python examples/app_db_roundtrip.py`; `python scripts/bench_10k.py`; `python scripts/bench_signing.py`; `python tools/offline_audit.py`; `python tools/capture_repro.py`. The artifact snapshot evaluated in this paper is commit `8973691` (tag `artifact-v1`; the snapshot was the tip of the prior working branch) of `https://github.com/leeyonsei78/qmigrate_poc`; the three-repeat benchmark outputs are in `paper/scico/repeats/` (added in commit `3e957de`). Appendix A lists the artifact files and their roles. `paper/scico/verify_package_scico.py` checks the package's structural rules (abstract length, keywords, declarations, Elsevier numbered reference style, citation–reference consistency, claim-to-source mapping) and the hashes in `audit_manifest.sha256` and `repro_manifest.json`; `paper/scico/ablation_sensitivity.py` recomputes Table 14; `paper/scico/make_figure1.py` regenerates Fig. 1. The figure is supplied as PNG (300 dpi), PDF and SVG in `paper/scico/figures/`.

### 5.5 Use of AI tools

This section documents the use of AI tools, in line with the publisher's policy on generative AI and AI-assisted technologies; the same use is declared in the Declaration of generative AI and AI-assisted technologies in the manuscript preparation process, immediately before the References. Claude (Anthropic) was used to assist with drafting, revising and language editing of the manuscript and with cross-checking reported values against the result files. OpenCode and Claude Code were used to run the experiment and analysis scripts. After using these tools, the author reviewed and edited the content as needed and takes full responsibility for the content of the article.

## 6. Empirical Evaluation

### 6.1 Setup, hosts, datasets and measurement protocol

We used two hosts (Table 4). Host A is a Linux x86_64 virtual machine (kernel 6.12.123, 4 vCPUs) with CPython 3.12.16, `cryptography` 50.0.2 and the native ML-KEM backend; the 9-record pipeline (15 record checks), test suite, microbenchmarks and pipeline latency measurements were run there. Host B is a Windows 11 machine (10.0.26300) with CPython 3.13.3 and `cryptography` 51.0.1; the 10,000-record batch and the signature benchmark were run there. This division is a property of the current artifact snapshot and is stated in every table; we do not compare absolute latency across hosts.

**Table 4. Hosts and datasets.**

| Item | Host A (pipeline, tests, microbenchmarks) | Host B (10,000-record batch, signatures) |
|---|---|---|
| OS / CPU | Linux x86_64, kernel 6.12.123, 4 vCPUs | Windows 11 (10.0.26300) |
| Python | CPython 3.12.16 | CPython 3.13.3 |
| cryptography | 50.0.2 (native ML-KEM backend) | 51.0.1 |
| ML-DSA backend | `dilithium-py` 1.5.1 fallback | `dilithium-py` 1.5.1 fallback |
| SoftHSM2 | available locally; 3 token tests pass | not installed; passphrase sealer fallback |
| Workloads | 9-record pipeline, 67 tests, microbenchmarks, pipeline latency | 10,000-record batch (single runs 2026-12-19; 3 repeats 2026-12-23), signature benchmark (same) |
| Dataset | synthetic estate: 11 files (14 extended), 9 records (6 Mode A, 3 Mode B) | seeded batch: 10,000 records (A 7,000 / B 3,000), ML-KEM 5,000 / hybrid 5,000, 64–16,383 B, seed 20261219 |
| Public-data evaluation (E4, Section 6.5) | CCADB 4,759 CA certificates; UCI Online Retail 10,000-record sample (×3 repeats); 20+20+20 held-out public GitHub repositories; scale batches 1k/10k/100k (seed 20261219) | not used (E4 ran on the host-A environment) |

The datasets are: (i) the synthetic insurance/finance fixture estate (11 default-scanned files, 14 with extended languages; 9 records: 6 Mode A envelopes and 3 Mode B direct fields; ground truth for the scanner in `fixtures/ground_truth.json`); (ii) a seeded 10,000-record batch (Mode A 7,000 and Mode B 3,000; ML-KEM-768 5,000 and hybrid 5,000; plaintext lengths uniformly drawn from 64 to 16,383 bytes; seed 20261219); and (iii) the public datasets of Section 6.5: the CCADB certificate list, a 10,000-record sample of UCI Online Retail, three held-out corpora of 20 public GitHub repositories each, and the 1k/10k/100k scale batches. The batch protocol pre-specifies an AND success condition: 10,000 records processed, 7,000 Mode A and 3,000 Mode B, 10,000/10,000 SHA-256 matches, both suites used, zero network calls and raw JSONL evidence retained. Performance values have no pre-specified pass threshold; they are reported as measured. Latency quantiles use the nearest-rank method `ceil(n·q)`. The total batch time is the wall-clock time from the start of record generation through legacy encryption, PQC transformation, decryption, integrity checking and raw-evidence writing. The public-data evaluation followed its own protocol, fixed and hashed before data collection (Section 6.5).

**Repeatability note.** During the same Windows session on 2026-12-19, two official single runs of the 10,000-record benchmark produced 76.757 s (130.28 records/s; run `bench-10k-20261219T013353Z`) and 98.349 s (101.68 records/s; run `bench-10k-20261219T015339Z`). The script, data and seed were identical between the two runs; the cause of this ~28% difference cannot be determined from repository evidence. We therefore report both single runs as measured and, to quantify repeatability, ran the pre-specified three-repeat protocol on the same host on 2026-12-23: three fresh 10,000-record batch runs (`bench-10k-20261223T023454Z`, `bench-10k-20261223T023628Z`, `bench-10k-20261223T023802Z`) and three signature-benchmark runs. All six runs used CPython 3.13.3, `cryptography` 51.0.1 and the same Windows 11 host as the 2026-12-19 runs; raw JSON and the derived `summary.json` are in `paper/scico/repeats/`. The three batch runs took 93.3927 s, 93.8966 s and 93.0973 s: median 93.393 s, IQR 0.400 s, min–max 93.097–93.897 s. IQR is q3 − q1 with `statistics.quantiles(n=4, method='inclusive')`, which for n = 3 gives q1 = (min + median)/2 and q3 = (median + max)/2. Every run matched 10,000/10,000 SHA-256 values and recorded zero network attempts. The 2026-12-19 single runs remain in Table 11; the repeat statistics are reported alongside them and the earlier single-run difference is not attributed.

### 6.2 RQ1 — Discovery

This subsection reports the scanner on its fixture estate (§3.1); the public-code evaluation that puts the accuracy claim to the test is Section 6.5.4. Table 5 reports the default scan. The scanner found 26 components across 35 occurrences in 11 files: 21 occurrences are quantum-vulnerable (RSA-2048: 15, ECDSA-P256: 4, two legacy TLS cipher suites: 1 each) and 14 are classically weak or deprecated (AES-128-CBC: 6, SHA-1: 5, MD5: 3). Component counts by algorithm are RSA-2048: 8, ECDSA-P256: 4, AES-128-CBC: 4, SHA-1: 5, MD5: 3, and one each for the two TLS suites. Compared with the fixture ground truth in `fixtures/ground_truth.json`, fixture agreement is exactly 100% (no missing and no extra findings), and the secure reference implementation (`legacy_code/secure_reference_impl.py`, which uses only AES-256-GCM, SHA-256 and ML-KEM-768) produced zero findings.

**Table 5. Fixture CBOM vs fixture ground truth — reference implementation (host A, 11 files).**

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

Table 6 reports the opt-in extended scan. Enabling Java/Spring and C#/.NET rules scans 14 files (adding two legacy-language files and one secure JVM/.NET reference file) and finds 33 components across 42 occurrences: 26 quantum-vulnerable and 16 classically weak. This is +7 components and +7 occurrences over the default scan, with no findings on the secure JVM/.NET reference. On the fixtures the extended rules therefore add detection coverage without adding false positives to the secure reference; on public code the extended rule sets still did not reach the pre-registered thresholds (Section 6.5.4), and they remain opt-in so that the baseline CBOM stays stable.

**Table 6. Default vs opt-in extended discovery on the fixture estate (reference implementation).**

| Setting | Files scanned | Components | Occurrences | Quantum-vulnerable occurrences | Classically weak occurrences | Secure-reference findings |
|---|---:|---:|---:|---:|---:|---:|
| Default (Python code, config, SQL, records, certificates) | 11 | 26 | 35 | 21 | 14 | 0 |
| Extended (adds Java/Spring and C#/.NET) | 14 | 33 | 42 | 26 | 16 | 0 (incl. secure JVM/.NET reference) |
| Delta (extended − default) | +3 | +7 | +7 | +5 | +2 | 0 |

**Answer to RQ1.** On the synthetic fixture estate, the offline rule-based scanner recovered the fixture ground truth exactly (26/35 default; 33/42 with opt-in Java/C# rules) and produced no false positives on either secure reference; this shows that the reference implementation behaves as specified on the fixtures it was written for, nothing more. The public-code evaluation is the decisive test (Section 6.5.4): with the default rules precision was 78.0% and recall 0/96, and two extended rule sets reached 83.0%/61.0% and 63.0%/51.9% on fresh held-out repositories — all below the pre-registered thresholds (precision ≥ 85%, recall ≥ 70%). We therefore withdraw any claim that the scanner is accurate on real code and present it as a rule-based reference implementation. Section 6.7 discusses this threat, and Table 14B attributes fixture detections to rules and artifact channels.

### 6.3 RQ2 — Transformation and integrity invariants

Table 7 summarizes the pipeline transformation and invariant checks on host A. The priority plan contains 9 units: P1 4, P2 3, P3 2; HNDL labels CRITICAL 3, HIGH 3, MEDIUM 2, LOW 1; 6 units are in the Mosca risk zone (X + 3 > 9, i.e. X ≥ 10 years: four 30-year units and two 10-year units). The first-ranked unit is `POL-2019-000412` (Mode A, X = 30, w = 1.0, WSPT score 1052.63).

**Table 7. Pipeline transformation and invariant-check summary (host A, 9 records).**

| Check | Result |
|---|---|
| Priority units | 9 (P1 4 / P2 3 / P3 2; CRITICAL 3 / HIGH 3 / MEDIUM 2 / LOW 1; 6 in Mosca risk zone) |
| Pass 1 (ML-KEM-768) | 9 records: Mode A 6 + Mode B 3 |
| Key rotation | `pipeline-envelope` v1 (ML-KEM-768) → v2 (X25519+ML-KEM-768); v1 becomes `decrypt_only` |
| Pass 2 (hybrid) | Mode A 6 records |
| SHA-256 record checks | 15/15 (100%): pass 1 9/9 + pass 2 6/6 |
| Mode A payload ciphertext identical | 12/12 |
| Post-rotation re-read of v1 envelopes | 9/9 |
| Tamper tests detected | 12/12 |
| Key audit chain | OK, 44 entries |
| Application DB SDK | 3 generations 3/3; active-version write; tamper rejected; row/key crypto-shredding; lock/unlock; 27-entry audit chain OK |

Pass 1 migrates all 9 records in priority order with ML-KEM-768 (Mode A 6, Mode B 3); the envelope key is then rotated from v1 (ML-KEM-768) to v2 (X25519+ML-KEM-768), and pass 2 re-migrates the 6 Mode A records with the hybrid suite. The record integrity checks cover 15 records (9 + 6): all 15 recovered plaintexts match the original SHA-256 (15/15, 100%). The Mode A payload-ciphertext comparison is byte-identical for 12/12 envelopes (6 ML-KEM + 6 hybrid). After rotation, the 9 pass-1 envelopes remain readable through the `decrypt_only` v1 key (9/9). All 12 tamper tests are detected by decryption or authentication failure (12/12). The key-management audit chain verifies (44 entries), and the application DB SDK exercises three generations with 3/3 successful reads, rotation-live writes using the active v3 key, tamper rejection, row-level and key-level crypto-shredding, lock rejection and unlock recovery, with a valid 27-entry audit chain.

Table 8 reports size overhead. The wrapped DEK grows from 256 B (RSA-2048-OAEP) to 1,148 B (ML-KEM-768, +892 B) or 1,180 B (X25519+ML-KEM-768, +924 B). For the six Mode A records the average envelope grows from 1,936.0 B to 2,828.0 B (+892.0 B, +62.76%) or 2,860.0 B (+924.0 B, +65.01%). Because the envelope overhead is fixed per record while the payload is unchanged, the relative overhead ranges from 20.42% to 113.78% for ML-KEM (21.15% to 117.86% for hybrid) across payloads of 512–4,096 bytes; the smallest record shows the largest relative increase. For the three Mode B records (14-byte plaintexts), the average legacy ciphertext is 256.0 B and the new envelope is 1,178.0 B (30 B AES-GCM field ciphertext + 1,148 B wrapped DEK), a delta of 922.0 B and a ratio of 4.60×. These numbers show the expected trade-off: fixed-size KEM ciphertexts dominate for small fields, while for typical multi-kilobyte documents the growth is modest. The same fixed per-record overhead dominates on public data: in the UCI Online Retail sample the average serialized record is 193.30 B and storage grew by +124.44% (Section 6.5.2). Section 6.6 (Table 14D) derives the break-even payload sizes.

**Table 8. Envelope size overhead (host A).**

| Item | Legacy RSA-2048-OAEP | ML-KEM-768 | X25519+ML-KEM-768 | Delta ML-KEM | Delta hybrid |
|---|---:|---:|---:|---:|---:|
| Wrapped DEK (B) | 256 | 1,148 | 1,180 | +892 | +924 |
| Mode A average envelope (B), 6 records | 1,936.0 | 2,828.0 | 2,860.0 | +892.0 (+62.76%) | +924.0 (+65.01%) |
| Mode A relative delta range | — | 20.42%–113.78% | 21.15%–117.86% | — | — |
| Mode B average envelope (B), 3 records | 256.0 | 1,178.0 | — | +922.0 (4.60×) | — |

Table 9 reports primitive microbenchmarks on host A. ML-KEM-768 decapsulation (p50 105.67 µs) is faster than RSA-2048-OAEP unwrap (p50 241.18 µs), and a full ML-KEM DEK unwrap p50 113.84 µs versus RSA unwrap p50 241.18 µs is about 2.1× faster on this host; RSA wrapping (p50 32.7 µs) is slightly faster than ML-KEM wrapping (p50 42.58 µs). AES-256-GCM on 2,048 bytes is sub-microsecond (p50 0.95 µs encrypt, 0.97 µs decrypt). Loading the RSA private key from PEM once costs about 35.1 ms p50, which is why the latency measurement parses the legacy key once and caches it in memory; per-stage pipeline latency (Table 10) is therefore not dominated by key parsing. The pipeline latency groups show transformation p50 0.3359 ms (Mode A ML-KEM), 0.3346 ms (Mode B ML-KEM) and 0.4117 ms (Mode A hybrid), and integrity-check p50 0.1463, 0.1410 and 0.2153 ms respectively; p95 values are 0.3686/0.3854/0.4613 ms (transform) and 0.1571/0.1593/0.2334 ms (check). These are single-run measurements on a shared staging VM and vary between runs; we report the committed run and do not claim sub-millisecond differences as intrinsic.

**Table 9. Primitive microbenchmarks (host A; n, mean / p50 / p95 in µs).**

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

**Table 10. Pipeline transformation and integrity-check latency (host A, nearest-rank percentiles, ms).**

| Group | Records × iterations = operations | Transform mean / p50 / p95 | Check mean / p50 / p95 |
|---|---|---|---|
| Mode A · ML-KEM-768 | 6 × 100 = 600 | 0.3480 / 0.3359 / 0.3686 | 0.1475 / 0.1463 / 0.1571 |
| Mode B · ML-KEM-768 | 3 × 100 = 300 | 0.3472 / 0.3346 / 0.3854 | 0.1433 / 0.1410 / 0.1593 |
| Mode A · X25519+ML-KEM-768 | 6 × 100 = 600 | 0.4243 / 0.4117 / 0.4613 | 0.2182 / 0.2153 / 0.2334 |

**Answer to RQ2.** Across the pipeline corpus, automated transformation preserved plaintext for every record check (15/15 SHA-256), left every Mode A payload ciphertext byte-identical (12/12), detected every tamper scenario (12/12), and kept every old envelope readable after rotation (9/9). On public data, 10,000 UCI Online Retail records migrated with 10,000/10,000 SHA-256 equality in each of three repeats (30,000/30,000; Section 6.5.2). The cost is a fixed per-record envelope growth (+892 B ML-KEM, +924 B hybrid), which is 20–114% for small Mode A records, 2.7% in total for the 10,000-record synthetic batch and +124.44% for the small 193 B public retail records.

### 6.4 RQ3 — Scale, offline operation and reproducibility

Table 11 reports the 10,000-record batch. In the committed run (run `bench-10k-20261219T015339Z`, host B, attempt 2), all 10,000 records were processed (Mode A 7,000, Mode B 3,000; ML-KEM-768 5,000, hybrid 5,000; plaintext 64–16,383 B), and all 10,000 SHA-256 comparisons matched (100%, 0 mismatches). Total time was 98.3488935 s, throughput 101.68 records/s, per-record latency p50/p95/p99 = 1.3433/43.5416/53.6192 ms (min 0.8222 ms, max 66.611 ms). Peak RSS was 109.65 MB (start 27.23 MB, delta 82.42 MB; Windows `GetProcessMemoryInfo` working set). Storage grew from 128,207,002 B to 131,711,237 B: +3,504,235 B (+2.73%). Zero network attempts were blocked and zero calls were allowed. The first official run the same day (run `bench-10k-20261219T013353Z`) on the same host and code measured 76.757 s, 130.28 records/s, p50/p95/p99 = 0.9618/34.5217/40.2469 ms, and peak RSS 109.04 MB. Attempt 1 of the committed run was discarded because a Windows `GetProcessMemoryInfo` call returned 0 before its argument types were corrected; its raw evidence is retained and it is not counted as a successful measurement.

Across the three repeats on 2026-12-23 (runs `bench-10k-20261223T023454Z`, `bench-10k-20261223T023628Z`, `bench-10k-20261223T023802Z`; same host, seed 20261219, CPython 3.13.3, `cryptography` 51.0.1), every run processed 10,000 records (Mode A 7,000 / Mode B 3,000; ML-KEM-768 5,000 / hybrid 5,000; plaintext 64–16,383 B), matched 10,000/10,000 SHA-256 values, and recorded zero network attempts and zero allowed calls. The three total times were 93.3927012 s, 93.8966498 s and 93.0973176 s: median 93.393 s (IQR 0.400 s; min–max 93.097–93.897 s). The median is 5.0% below the committed single run (98.3488935 s) and 21.7% above the 2026-12-19 first run (76.757 s); within the three repeats the IQR was 0.43% of the median. Throughput had a median of 107.07 records/s (IQR 0.46; 106.50–107.41). Per-record latency medians were p50 1.0704 ms (IQR 0.0610; 0.9650–1.0870), p95 42.3731 ms (IQR 0.4875; 41.5495–42.5244) and p99 52.3899 ms (IQR 1.1115; 51.5457–53.7686). Peak RSS had a median of 109.02 MB (IQR 0.23; 108.91–109.36) and RSS delta a median of 81.91 MB (IQR 0.23; 81.51–81.97). Storage growth was identical in all three runs: +3,504,235 B (+2.73%; IQR 0).

**Table 11. 10,000-record batch results (host B; run 1 and run 2 are the 2026-12-19 single runs — run 1 from a development branch at commit ee9dc5b, run 2 from the committed out/bench_10k.json; the 3-repeat column gives the median (IQR; min–max) of three fresh runs on 2026-12-23 in paper/scico/repeats/summary.json: bench-10k-20261223T023454Z, bench-10k-20261223T023628Z, bench-10k-20261223T023802Z).**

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

Table 12 reports the signature benchmark (host B, 32 iterations, 70-byte payload, `dilithium-py` fallback). In the committed single run (run 2, 2026-12-19), ECDSA-P256 DER signatures are 70 B; ML-DSA-65 signatures are 3,309 B (47.27×) and hybrid packed signatures 3,381 B (48.30×). ECDSA verification p50 is 0.0824 ms; ML-DSA-65 verification p50/p95/p99 is 11.1352/14.3623/14.5375 ms (135.14× ECDSA p50); hybrid verification is 9.3732/13.9481/14.3058 ms (113.75×); ML-DSA-65 signing p50 is 32.3809 ms. In the first run the same day, ML-DSA-65 verification p50 was 7.2504 ms, hybrid 7.4047 ms and ECDSA DER 71 B (ECDSA DER length varies between 70 and 72 B). In the three repeats on 2026-12-23 (runs at 02:39:36Z, 02:39:39Z and 02:39:41Z UTC), the median (IQR) was 71 B (0.5) for ECDSA-P256 DER, 3,309 B (0) for ML-DSA-65 and 3,382 B (0.5) for hybrid packed signatures; ECDSA verification p50 was 0.0743 ms (0); ML-DSA-65 verification p50/p95/p99 was 7.6003 (0.0568) / 12.4826 (1.7708) / 13.2166 ms (1.4613); hybrid verification p50/p95/p99 was 7.6615 (0.0606) / 13.2239 (1.7555) / 14.4863 ms (0.7403); and ML-DSA-65 signing p50 was 29.8526 ms (5.8343). The corresponding min–max ranges were 71–72 B (ECDSA DER), 3,382–3,383 B (hybrid), 7.5592–7.6729 / 11.7758–15.3175 / 12.6385–15.5612 ms (ML-DSA-65 verify p50/p95/p99), 7.6354–7.7567 / 10.6581–14.1690 / 13.7960–15.2766 ms (hybrid verify p50/p95/p99) and 26.8418–38.5104 ms (ML-DSA-65 sign p50). Because the ML-DSA implementation is pure Python and the values vary between runs, we report median and IQR over the three repeats; the practical implication is that signature verification should be attached at batch and audit-checkpoint granularity rather than per record.

**Table 12. Signature migration benchmark (host B, 32 iterations, 70 B payload, dilithium-py 1.5.1 fallback; run 1 and run 2 are the 2026-12-19 single runs, and the 3-repeat column gives the median (IQR) of three runs on 2026-12-23 in paper/scico/repeats/summary.json).**

| Metric | Run 2 (committed) | Run 1 (same day) | 3-repeat median (IQR) |
|---|---:|---:|---:|
| ECDSA-P256 DER signature | 70 B | 71 B | 71 B (IQR 0.5; 71–72 B) |
| ML-DSA-65 signature | 3,309 B (47.27×) | 3,309 B | 3,309 B (IQR 0) |
| Hybrid packed signature | 3,381 B (48.30×) | 3,382 B | 3,382 B (IQR 0.5; 3,382–3,383 B) |
| ECDSA verify p50 | 0.0824 ms | 0.0716 ms | 0.0743 ms (IQR 0) |
| ML-DSA-65 verify p50 / p95 / p99 | 11.1352 / 14.3623 / 14.5375 ms | 7.2504 / 13.7956 / 15.6316 ms | 7.6003 / 12.4826 / 13.2166 ms (IQR 0.0568 / 1.7708 / 1.4613) |
| Hybrid verify p50 / p95 / p99 | 9.3732 / 13.9481 / 14.3058 ms | 7.4047 / 12.7362 / 13.1116 ms | 7.6615 / 13.2239 / 14.4863 ms (IQR 0.0606 / 1.7555 / 0.7403) |
| ML-DSA-65 sign p50 | 32.3809 ms | 38.0823 ms | 29.8526 ms (IQR 5.8343; 26.8418–38.5104 ms) |

Offline assurance results on host A: the runtime guard blocked zero attempts during the pipeline run (the guard aborts on any non-zero count); the static audit scanned 17 runtime modules, found zero forbidden imports and zero forbidden call-pattern hits (with the documented allowlist exception), and the wheelhouse inventory confirms 9 wheels and 6,851,234 bytes. Tests: 67 collected, 64 passed and 3 skipped without a SoftHSM2 token, and 67 passed with a local SoftHSM2 token (Table 15). The manifest checks pass: all 12 entries of `audit_manifest.sha256` verify, and all 8 hashes in `repro_manifest.json` match the files on disk; the reproducibility manifest records the artifact commit `8973691` (captured on the working branch before the artifact was frozen as tag `artifact-v1`). Note that `repro_manifest.json` was captured on host A and includes hashes for the two host-B benchmark files (`out/bench_10k.json`, `out/signing_benchmark.json`) and their Markdown result (`experiment_results_10k.md`), which are unchanged from the committed host-B runs and are labelled as host-B values in every table.

**Answer to RQ3.** The 10,000-record batch completed offline with 100% integrity in every run. Across the three repeats on 2026-12-23, total time had a median of 93.39 s (IQR 0.40 s), throughput 107.07 records/s (IQR 0.46), p95 42.37 ms, peak RSS 109.02 MB and 2.73% storage growth, with 10,000/10,000 SHA-256 matches and zero network attempts in all three runs; the two 2026-12-19 single runs remain reported as measured (98.35 s and 76.76 s). The within-session IQR was 0.43% of the median total time, against the ~28% difference between the two earlier single runs. The 67-test suite and both SHA-256 manifests pass. In the public-data evaluation, the certificate path classified 4,759 CCADB CA certificates at 28,489 certificates/s with 100% agreement to an independent oracle (Section 6.5.1), and the synthetic batch scaled linearly from 1,000 to 100,000 records — 3.967 s, 36.323 s and 375.319 s (245–275 records/s, peak RSS 47–50 MB) with 100% SHA-256 in every run (Section 6.5.3).

### 6.5 Public-data evaluation (E4)

Sections 6.2–6.4 evaluate the pipeline on artifacts written for this study. To test how far the results depend on that authorship, we ran a pre-registered public-data evaluation (E4) on 2026-12-31 in the host-A environment (Linux x86_64, CPython 3.12.16, `cryptography` 50.0.2). The protocol (`documents/qmigrate_public_eval_protocol_20261231.md`) was written and hashed before any data were collected (original SHA-256 `d4f92f34a1114cf876f2821c18b67d00f1fe67ae76d329cc6e804cfe93e5d42f`, recorded in the provenance manifest; the file was later extended with a dated change log for the E4-P1b and E4-P1c rounds and now hashes to `8e485316813ea83e37bad8ee98254feb71d31ac3eb606017ba94727dff9971ce`); it fixes the metrics, the pre-registered thresholds (precision ≥ 85% and recall ≥ 70% for the code scanner; no pass threshold for performance), the sampling seeds (20261231 for certificate and record sampling and for the scanner samples; the generator seed 20261219 for the scale batches) and the rule that each verdict is taken once on a held-out corpus after the rules are frozen. Each dataset's source URL, license, byte size, row count and SHA-256 are recorded in a provenance manifest (`documents/qmigrate_public_eval_data_provenance_20261231.md`), and the raw downloads are not committed: anyone can re-download the two public data files and obtain the same hashes. All numbers below are taken from the committed JSON results in `exp/public_eval_20261231/` (Appendix C).

**E4-P2 — public CA certificates (Table 13A).** The certificate scan path (`_scan_cert`) was run on the CCADB list `AllCertificatePEMsCSVFormat?NotBeforeDecade=2010` [67] (9,882,790 B; SHA-256 `30f6c8db28e7df5bc32dcce30cbec87d4e560b1822da2990622b29f6a6a5f095`; 4,759 rows, 4,754 unique fingerprints, 5 duplicate-fingerprint rows; re-downloaded on 2026-12-31 and byte-identical). Of the 4,759 certificates, 3,546 (74.5%) matched at least one legacy rule: RSA-2048 (QMIG-R01) 3,208 (67.4%), SHA-1 signature (QMIG-R04) 994 (20.9%) and ECDSA P-256 (QMIG-R02) 223 (4.7%). The remaining 1,213 certificates (25.5%) matched no rule: 986 are RSA-4096 keys, 208 are P-384 or P-521 curves and 8 other RSA key sizes, all outside the rule set, and 11 could not be parsed; "not matched" does not mean "safe". An oracle that re-derives the three rule definitions from the parsed X.509 fields with the same `cryptography` library agrees on 4,759/4,759 certificates (100%; 14,277/14,277 binary rule decisions); because it shares the library, it checks the scanner's parsing and threshold logic rather than an independent implementation. A second, independent parser — the OpenSSL 3.5 command-line tool — agrees on 4,748 of the 4,757 certificates it can parse (99.81%); the 9 disagreements are all RSA-2048 certificates on which the scanner raised a parse error (11 certificates in total) and therefore emitted no QMIG-R01, and 2 further certificates fail in OpenSSL as well. Joining the list with the CCADB V5 metadata file (10,507 rows; SHA-256 `127f8807191164411ca34fab8fc61e3465dd4015668f9d742d60061533bf8f4b`) found every one of the 4,759 PEM rows by fingerprint (0 missing) and matching validity dates on 4,748/4,748 parsable rows. The scanner classified the corpus at 28,489 certificates/s (0.167 s; 0.0351 ms per certificate). Scope: this is the CA (root and intermediate) trust-store layer with validity starting in 2010–2019, not leaf TLS certificates.

**E4-P3 — public records (Table 13B).** To test the migration invariant on records we did not generate, we sampled 10,000 rows without replacement from the UCI Online Retail dataset (id 352; DOI 10.24432/C5BW33; CC BY 4.0 [68]; 541,909 rows; zip SHA-256 `f5385cbb54bbebf7196389109c6b0621faab0c304e3702548165e71c84aede8b`, xlsx `43465a06f2ccf7c8b5bd2892bc7defb52f97487934fe93b16ae4c3936424676d`), using seed 20261231. Each row was serialized deterministically as JSON (mean 193.30 B, min 161 B, max 209 B over the sample; whole data set mean 193.35 B), wrapped in the legacy envelope (RSA-2048-OAEP + AES-256-GCM) and migrated with `Migrator.migrate_mode_a` to ML-KEM-768 or X25519+ML-KEM-768 (alternating, 5,000 each); the invariant was SHA-256 equality between the migrated-then-decrypted record and the serialized original. All 10,000 records passed (10,000/10,000; 0 failures), and each of three independent repeats passed 10,000/10,000 as well — 30,000/30,000 in total. The pipeline took a median of 4.7878 s per 10,000-record run (IQR 0.0283 s; CV 0.64%), 0.479 ms per record, and storage grew from 11,416,978 B to 25,624,056 B (+124.44%) because the fixed 1,148 B wrapped DEK dominates a 193 B record; peak RSS was 363.3 MB. Missing cells in the source data (in the sample, CustomerID 25.2% and Description 0.25%) were preserved as JSON null, so "lossless" here means that the serialized row bytes round-trip exactly.

**E4-P4 — scale curve (Table 13C).** The synthetic batch generator (`bench_10k.py` record generation and pipeline; seed 20261219; Mode A:B = 7:3; ML-KEM-768 and hybrid 1:1) was parameterized by record count. Total time was 3.967 s at 1,000 records (median of three repeats; IQR 0.046 s; CV 1.23%), 36.323 s at 10,000 records (median of three repeats; IQR 0.100 s; CV 0.32%) and 375.319 s at 100,000 records (one run, split into two invocations by the sandbox's per-invocation time and file-size limits, with the same seed and keystore). The count ratios are ×10 and ×10 with time ratios ×9.16 and ×10.33; throughput stayed in the 245–275 records/s band (252.06, 275.31 and 266.44 records/s), peak RSS stayed at 47–50 MB and storage growth was +1.83%, +2.83% and +2.63%. Every run matched 100% of SHA-256 values (1,000/1,000; 10,000/10,000; 100,000/100,000).

**E4-P1, P1b, P1c — scanner on public code: a negative result (Table 13D).** We tested whether the Stage-1 scanner works on real open-source code by selecting public GitHub repositories with pre-registered queries (Python: `cryptography`, stars ≥ 500; Java: `javax.crypto`, stars ≥ 200; license present, pushed within one year, vendor and test files excluded) and judging a random sample of at most 100 findings for precision and 100 keyword-selected files for recall (seed 20261231; single reviewer, the author; Wilson 95% confidence intervals). With the default rules (E4-P1; 20 repositories, 12,718 files, 175 occurrences) precision was 78.0% (78 TP / 22 FP of 100 sampled occurrences; CI 68.9–85.0%) and recall 0/96 = 0.0% (CI 0.0–3.85%): the default patterns matched the fixture syntax, and every one of the 96 usage sites found by the keyword sample was missed (96/96 rule gap). A first extended rule set (E4-P1b; opt-in flag `include_extended_rules=True`, new QMIG-R12 AES-CBC rule, comment/Javadoc masking and string-literal handling; evaluated once on a fresh 20-repository validation corpus of 32,139 files and 243.6 MB, 790 occurrences) reached precision 83.0% (83/100; CI 74.5–89.1%) and recall 61.0% (47 of 77 usage sites; CI 49.9–71.2%). A second extended rule set designed on the 40 repositories already seen (E4-P1c; evaluated once on a further fresh 20-repository corpus of 22,348 files and 207.9 MB, 1,380 occurrences) reached precision 63.0% (63/100; CI 53.2–71.8%) and recall 51.9% (96 of 185 usage sites; CI 44.7–59.0%): its ECDSA rule (QMIG-R02) produced 30 of its 37 false positives, 29 of them on sample data, and 89 of 89 missed usages were rule gaps. On the development repositories the extended rules found 96/96 and 77/77 of the earlier missed sites, but that proxy did not transfer: held-out recall stayed between 51.9% and 61.0%. All three results are below the pre-registered thresholds (precision ≥ 85%, recall ≥ 70%), so the scanner-accuracy claim (C4) is withdrawn; Section 7.5 explains why further expansion rounds were stopped. Protocol deviations were recorded before scanning: because GitHub repository search does not index code, the Java corpora were selected through a code-search union of five `javax.crypto` keywords filtered with the same thresholds; and in E4-P1c one selected repository whose checkout (2.1 GB, 99,808 Java files from nine Android framework trees) exceeded the environment limits was replaced by the next accepted candidate by stars.

**Table 13. Public-data evaluation (E4; host-A environment, 2026-12-31; protocol fixed before data collection; seed 20261231 unless stated).**

*(A) E4-P2 — CCADB public CA certificates (4,759 rows; SHA-256 30f6c8db…f095).*

| Item | Result |
|---|---|
| Certificates / unique fingerprints | 4,759 / 4,754 (5 duplicate-fingerprint rows) |
| Matched at least one legacy rule | 3,546 (74.5%) |
| QMIG-R01 RSA-2048 | 3,208 (67.4%) |
| QMIG-R04 SHA-1 signature | 994 (20.9%) |
| QMIG-R02 ECDSA P-256 | 223 (4.7%) |
| Agreement with cryptography oracle | 4,759/4,759 certificates (100%); 14,277/14,277 rule decisions |
| Agreement with OpenSSL 3.5 | 4,748/4,757 parsable certificates (99.81%) |
| Throughput | 28,489 certificates/s (0.167 s; 0.0351 ms per certificate) |

*(B) E4-P3 — UCI Online Retail records (541,909 rows; CC BY 4.0; sample 10,000, seed 20261231).*

| Item | Result |
|---|---|
| Records per run × repeats | 10,000 × 3 |
| SHA-256 invariant | 10,000/10,000 per run; 30,000/30,000 total (0 failures) |
| Total time | median 4.7878 s (IQR 0.0283 s; CV 0.64%) |
| Per-record time | 0.479 ms |
| Storage | 11,416,978 B → 25,624,056 B (+124.44%) |
| Peak RSS | 363.3 MB (median) |

*(C) E4-P4 — scale curve (seed 20261219; Mode A:B = 7:3; ML-KEM/hybrid 1:1).*

| Count | Total time | Throughput | Peak RSS | Storage increase | SHA-256 |
|---:|---:|---:|---:|---:|---:|
| 1,000 | 3.967 s (median of 3; IQR 0.046 s; CV 1.23%) | 252.06 records/s | 47.4 MB | +1.83% | 1,000/1,000 |
| 10,000 | 36.323 s (median of 3; IQR 0.100 s; CV 0.32%) | 275.31 records/s | 47.1 MB | +2.83% | 10,000/10,000 |
| 100,000 | 375.319 s (1 run, 2 invocations) | 266.44 records/s | 50.5 MB | +2.63% | 100,000/100,000 |

*(D) E4-P1 / P1b / P1c — scanner on public code against pre-registered thresholds (precision ≥ 85%, recall ≥ 70%).*

| Round (rules) | Corpus | Occurrences | Precision (Wilson 95% CI) | Recall (Wilson 95% CI) | Verdict |
|---|---|---|---|---|---|
| P1 (default rules) | 20 repos, 12,718 files | 175 | 78.0% (68.9–85.0%) | 0/96 = 0.0% (0.0–3.85%) | miss |
| P1b (extended v1) | 20 fresh repos, 32,139 files | 790 | 83.0% (74.5–89.1%) | 61.0% (49.9–71.2%) | miss |
| P1c (extended v2) | 20 fresh repos, 22,348 files | 1,380 | 63.0% (53.2–71.8%) | 51.9% (44.7–59.0%) | miss |

**Summary of the public-data evaluation.** On public data the transformation invariant (RQ2) held for 30,000/30,000 records, the certificate path agreed with an independent parser (RQ3), and run time grew linearly to 100,000 records; discovery accuracy on public code (RQ1) did not reach the pre-registered thresholds and is reported as a negative result.

### 6.6 Ablation, sensitivity and test-suite coverage

We recomputed four analyses from the committed artifacts with `paper/scico/ablation_sensitivity.py` (output `paper/scico/ablation_results.json`); Table 14 reports them. None involves a new measurement run: each is a deterministic re-analysis of `poc/audit_report.json` or `poc/cbom.json`, or a re-invocation of the scanner on the committed fixtures. A leave-one-guard-out re-execution of the transformation engine (for example, re-running the batch with the DEK-wrap AEAD layer disabled) was not performed because the committed artifact provides no switch to disable individual guards; we flag this as **[data unavailable]** rather than estimating its effect.

**Stage-2 ordering sensitivity (Table 14A).** Using the nine committed migration units and the documented processing-time estimates (0.95 ms Mode A, 1.05 ms Mode B), we re-ordered the units under four alternative heuristics and evaluated each order by the weighted completion time Σ w·C (C = cumulative processing time), Kendall's τ against the committed WSPT order and the overlap of the top-3 units. The committed WSPT order gives Σ w·C = 30.23 weight·ms. Ignoring the processing-time term (V1) changes little (ratio 1.002, τ 0.944) because the two p_est constants differ by only 10.5%, so in this corpus the WSPT denominator is effectively a tie-breaker. Replacing the composite weight with retention alone (V2) keeps 2 of the top 3 units (τ 0.833), equal component weights (V3) keep the top-3 set (τ 0.833), and a naive identifier order (V4) costs +24.1% weighted completion time and shares none of the top 3 (τ −0.389). The practical reading is that the risk weight, not the cost estimate, drives the ranking here; once measured service times replace the PoC constants, the WSPT term becomes meaningful.

**Scanner rule and channel attribution (Table 14B).** Removing any rule from the default scan removes exactly that rule's occurrences from the 100%-agreement result. Rule QMIG-R01 (RSA-2048) accounts for 15 of 35 occurrences (42.86%) and 8 of 26 components; QMIG-R03 (AES-128-CBC) for 6 (17.14%), QMIG-R04 (SHA-1) for 5 (14.29%), QMIG-R02 (ECDSA-P256) for 4 (11.43%), QMIG-R05 (MD5) for 3 (8.57%) and the two TLS rules for 1 each (2.86%). Attributing by artifact channel rather than by rule shows that 27 of 35 occurrences (77.14%) sit outside source code: stored records contribute 16 (45.71%, 7 components) and configuration 11 (31.43%, 11 components), while certificates and legacy code contribute 4 each (11.43%). A code-only scanner would therefore have missed more than three quarters of the occurrences in this estate. The opt-in Java/C# rules add 7 components and 7 occurrences (5 of them quantum-vulnerable: 21 to 26) across 3 additional files (11 to 14).

**Tamper-check layer attribution (Table 14C).** Of the 12 committed tamper tests, 7 raised their failure at the DEK-wrap AEAD tag (`InvalidTag` at DEK unwrap), 1 at the structural length check of the wrapped DEK (truncated to 1,143 of 1,148 bytes), 1 at the structural parse of a zeroed wrapped DEK, 2 at the payload AEAD tag and 1 at the field AEAD tag; by mode, 9 tests exercise Mode A and 3 Mode B, and by suite 8 exercise ML-KEM-768 and 4 the hybrid suite. The wrap AEAD is therefore the first gate that fires for tampered KEM ciphertexts, wrap nonces, wrap tags, an ephemeral public key or a wrong key — before any payload decryption is attempted. This is an attribution of the layer that raised the committed failure, not a claim of a unique line of defence: an altered KEM ciphertext yields a different shared secret and would also fail downstream payload authentication, only later and after a decryption attempt.

**Envelope-overhead sensitivity (Table 14D).** Because the overhead added by Mode A is a fixed Δ per record (892 B ML-KEM, 924 B hybrid) while the legacy envelope is plaintext + 16 B GCM tag + 256 B RSA-wrapped DEK, the relative overhead is Δ / (plaintext + 272). The formula reproduces the committed per-record percentages within 0.01 percentage points for all six Mode A records. Solving for the payload size at which relative overhead falls to a threshold gives the break-even sizes in Table 14D: below 4,188 B (ML-KEM) the overhead exceeds 20%, by 8,648 B it is below 10%, and by 17,568 B below 5% (hybrid: 4,348 / 8,968 / 18,208 B). Budgets should therefore be planned in absolute bytes per record, with the relative figure quoted against the actual record-size distribution (the smallest 512 B record grows by 113.78%, the batch as a whole by 2.73%).

**Test-suite coverage and token availability (Table 15).** The 67 tests are grouped into ten files. Without a SoftHSM2 token, 64 tests pass and the 3 token tests are skipped; with a local token all 67 pass. The token tests are the only ones gated on external hardware or software, which means a CI environment without an HSM still exercises 64 of 67 tests, including the PKCS#11 fallback boundary tests (4).

**Table 14. Ablation and sensitivity analyses recomputed from committed artifacts (ablation_sensitivity.py → ablation_results.json).**

*(A) Stage-2 ordering heuristics on the nine committed migration units (p_est 0.95 ms Mode A / 1.05 ms Mode B; Σ w·C in weight·ms).*

| Ordering variant | Σ w·C | Ratio vs WSPT | Kendall τ vs WSPT | Top-3 overlap |
|---|---:|---:|---:|---:|
| V0 WSPT (committed) | 30.23 | 1.000 | 1.000 | 3 |
| V1 weight only, p_est ignored | 30.30 | 1.002 | 0.944 | 3 |
| V2 retention-only weight | 30.46 | 1.008 | 0.833 | 2 |
| V3 equal component weights (0.25 each) | 30.41 | 1.006 | 0.833 | 3 |
| V4 identifier order (naive FIFO baseline) | 37.50 | 1.241 | −0.389 | 0 |

*(B) Scanner rule and artifact-channel attribution (default scan: 26 components, 35 occurrences).*

| Rule | Algorithm | Components | Occurrences | Share of occurrences |
|---|---|---:|---:|---:|
| QMIG-R01 | RSA-2048 | 8 | 15 | 42.86% |
| QMIG-R03 | AES-128-CBC | 4 | 6 | 17.14% |
| QMIG-R04 | SHA-1 | 5 | 5 | 14.29% |
| QMIG-R02 | ECDSA-P256 | 4 | 4 | 11.43% |
| QMIG-R05 | MD5 | 3 | 3 | 8.57% |
| QMIG-R06 | TLS-ECDHE-RSA-AES128-CBC-SHA | 1 | 1 | 2.86% |
| QMIG-R07 | TLS-RSA-AES128-CBC-SHA256 | 1 | 1 | 2.86% |
| **Channel** | **artifact root** | **Components touching** | **Occurrences** | **Share** |
| db | stored records | 7 | 16 | 45.71% |
| config | configuration | 11 | 11 | 31.43% |
| certs | PEM certificates | 4 | 4 | 11.43% |
| legacy_code | Python legacy code | 4 | 4 | 11.43% |

*(C) Tamper-test attribution: layer that raised the committed failure (12/12 detected).*

| Layer | Tests | Tests (share) |
|---|---:|---:|
| DEK-wrap AEAD tag (AES-256-GCM under KEM-derived wrap key) | 7 | 58.3% |
| Payload AEAD tag (AES-256-GCM) | 2 | 16.7% |
| Field AEAD tag (AES-256-GCM) | 1 | 8.3% |
| Structural length validation of wrapped DEK | 1 | 8.3% |
| Structural parse validation (zeroed wrapped DEK) | 1 | 8.3% |
| **By mode / suite** | **A 9, B 3; ML-KEM-768 8, hybrid 4** | — |

*(D) Envelope-overhead sensitivity: break-even plaintext size where relative overhead falls to the threshold (formula Δ / (plaintext + 272), Δ = 892 B ML-KEM, 924 B hybrid).*

| Threshold | ML-KEM-768 payload (B) | Hybrid payload (B) |
|---|---:|---:|
| 20% | 4,188 | 4,348 |
| 10% | 8,648 | 8,968 |
| 5% | 17,568 | 18,208 |
| 1% | 88,928 | 92,128 |

**Table 15. Test suite (67 tests).**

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

### 6.7 Threats to validity

**Construct validity.** Our metrics are proxies for real migration outcomes. Record-level SHA-256 equality establishes that plaintext content was preserved for the transformed records; it does not prove semantic correctness of an application that reads the records. The tamper tests cover 12 mutation points but cannot enumerate all adversarial modifications. Discovery accuracy on the fixtures is measured against a hand-authored ground truth for a synthetic estate; the "100%" result is agreement with that ground truth, not a claim of coverage of real code patterns. On public code, precision and recall were judged by a single reviewer (the author) on random samples of at most 100 findings or files per round, so no inter-rater agreement exists and the Wilson 95% intervals are wide (for example 74.5–89.1% for the P1b precision and 44.7–59.0% for the P1c recall). The recorded precision and recall are those of a rule-based reference implementation against pre-registered thresholds, and all three rounds missed them.

**Internal validity.** Timing measurements on shared staging hosts and virtual machines vary between runs. In the public-data evaluation, E4-P2 and the 100,000-record scale point were run once (the 100,000-record run was split into two invocations by the sandbox time and file-size limits) and E4-P3 was repeated three times (CV 0.64%); the public-code rounds are one-shot by design (rules frozen before the held-out corpus is scanned). We observed substantial run-to-run variation between two 2026-12-19 single runs of the 10,000-record batch (76.76 s vs 98.35 s) and in the pipeline latency (for example, the fresh host-A run reports broader latency than an earlier run on the same host). We do not attribute causes; we report both single runs and the three-repeat median/IQR (93.39 s, IQR 0.40 s across three repeats on 2026-12-23), keep the raw samples (including the per-run JSON in `paper/scico/repeats/`) and note that three repeats within one session measure within-session variation only and cannot separate session-level from host-level variation. The Windows RSS measurement required an argument-type fix after a failed attempt; the failed attempt is retained as evidence and excluded from results. The signature benchmark uses a pure-Python ML-DSA fallback and is not representative of native or hardware-accelerated implementations.

**External validity.** The synthetic estate is small: 11/14 files and 9 records for the pipeline, plus one seeded 10,000-record batch. The public-data evaluation broadens the evidence but bounds its own generality: CCADB covers 4,759 CA (root and intermediate) certificates with validity starting in 2010–2019, not leaf TLS certificates; Online Retail is one UK retail data set from 2010–2011 with small records (mean 193.30 B); and the code corpora are three sets of 20 star-ranked repositories in Python and Java. The scanner is static and rule-based; it does not parse compiled binaries, dynamically generated code or runtime traffic. The wheelhouse is Linux x86_64/CPython 3.12-specific; other platforms require rebuilding it. Two hosts and one author limit generalisation. These limitations are deliberately documented in the artifact's `limitations` section.

**Conclusion validity.** The 10,000-record and signature-benchmark values are reported as three-repeat medians with IQR and min–max, alongside the 2026-12-19 single runs, with full raw JSON and a pre-specified measurement definition; three repeats capture within-session variation only. Public-data metrics carry Wilson 95% intervals and a pre-registered pass rule, and the scanner verdict uses the held-out corpus only. We do not claim statistical significance or generalisable throughput, and we do not claim scanner accuracy beyond the fixtures; we claim that the artifact produces reproducible, checkable evidence at this scale on these hosts and that its failure modes have been measured.

### 6.8 Anticipated counterarguments and responses

**Counterargument 1 — "The evaluation is entirely synthetic."** A reviewer may object that synthetic fixtures say nothing about a real estate. *Response:* the evaluation is no longer only synthetic. The public-data evaluation (Section 6.5) adds 4,759 CCADB CA certificates, 10,000 UCI Online Retail records in three repeats, three held-out corpora of public GitHub repositories and a scale curve to 100,000 synthetic records, and we report its negative result for the scanner as measured. Synthetic fixtures remain because they are the only way to measure discovery agreement against complete ground truth and to inject the 12 tampering scenarios without exposing live keys, and they publish a reproducible seed (20261219). Public data establish external validity for the certificate path, record invariance and scale, not a field pilot on an enterprise estate, which remains future work (Section 7.5). We report this boundary explicitly rather than extrapolating.

**Counterargument 2 — "The pipeline composes standard algorithms and libraries; there is no new cryptography."** *Response:* we agree and claim no cryptographic novelty; ML-KEM-768, X25519, ML-DSA-65 and AES-256-GCM are used as published. The contribution is an automated software-engineering one: stage contracts and artifacts, an offline assurance mechanism, a non-destructive Mode A with byte-identity evidence, a versioned key lifecycle with multi-generation reads, tamper checks and a manifest-sealed reproducibility package that a tool builder can reuse for another legacy artifact estate.

**Counterargument 3 — "Nine records are a toy corpus and one host measures throughput."** *Response:* correctness invariants are evaluated on the 9-record ground-truth corpus and on 10,000 public UCI Online Retail records (10,000/10,000 in each of three repeats; 30,000/30,000); scale is evaluated on seeded batches of 1,000, 10,000 and 100,000 records (245–275 records/s, 47–50 MB peak RSS, time growing ×9.16 and ×10.33 for ×10 records) and on a 10,000-record batch with three repeats on one host and two earlier single runs. We report all of them without extrapolating throughput to other hardware or to other platforms.

**Counterargument 4 — "The scanner is a set of regular expressions, not a program analysis."** *Response:* we agree that the Stage 1 scanner is deliberately a deterministic, rule-based static analysis and does not perform the control- and data-flow analysis of Cryptoscope [38] or the binary analysis of QED [37]. The public-code evaluation confirmed the limit: the default rules gave precision 78.0% and recall 0/96, and two extended rule sets reached only 83.0%/61.0% and 63.0%/51.9% on fresh held-out repositories, so the accuracy claim is withdrawn and the scanner is presented as a rule-based reference implementation (Section 6.5.4). What the paper still relies on is narrower: the fixture result (26/35, with 27 of the 35 occurrences, 77.14%, outside source code, Table 14B); the certificate path of the same scanner, which agrees with OpenSSL on 99.81% of parsable public CA certificates and flags 74.5% of them as legacy (Section 6.5.1); and its role as one stage of an automated pipeline whose transformation and scale results hold on public data.

## 7. Discussion

### 7.1 Adoption lessons for automating an air-gapped migration

The following list distils the experience of building and checking this pipeline into advice that a team can apply when it automates its own air-gapped migration. Each item points to a concrete result in this paper.

1. **Give every stage an artifact contract.** Stage 1 writes `cbom.json`, Stage 2 `priority_plan.json`, Stage 3 the transformed records, keystore and audit log, and Stage 4 the audit report and its SHA-256 manifest (12/12 hashes verify). If a stage's output cannot be hashed and re-read, an auditor cannot trace a reported number to its source.
2. **Re-wrap first; re-encrypt only what must be re-encrypted.** Mode A copied payload ciphertexts byte-for-byte (12/12 identical) and changed only the wrapped DEK (+892 B for ML-KEM-768, +924 B for the hybrid suite); Mode B is reserved for legacy directly encrypted fields where re-encryption is unavoidable.
3. **Wrap the DEK with an AEAD and bind the suite name as associated data.** A key or suite swap then fails authentication; 7 of the 12 tamper tests were caught at this layer with `InvalidTag` before any payload decryption (Table 14C). Treat this as a fail-fast gate, not as the only line of defence.
4. **Keep retired keys readable until the check window closes.** The lifecycle `active → decrypt_only → retired` let all 9 pass-1 envelopes be re-read after rotation to v2 (9/9); retire a key version only after the post-rotation re-read has passed.
5. **Make "offline" a testable property.** The socket-level guard blocked and counted every outbound attempt (zero observed, and the run aborts on any non-zero count); the static AST audit examined 17 runtime modules against 28 forbidden network modules and call patterns with one documented allowlist exception; the wheelhouse held 9 wheels (6,851,234 B) with a lock file.
6. **Degrade HSM support explicitly, never silently.** With a PKCS#11 token the keystore is sealed by the token (3 token tests pass, 67/67 overall); without one the pipeline falls back to the scrypt-sealed passphrase sealer (n = 16384, r = 8, p = 1) and records the fallback in the audit report.
7. **Seal outputs and let a script fail the package on stale numbers.** `audit_manifest.sha256` covers 12 files and `repro_manifest.json` hashes 8 outputs; `verify_package_scico.py` resolves every claim in `claims.json` against the artifacts, so an edited number that no longer matches a source fails the package check.
8. **Measure repeatability before quoting a number.** Two single runs of the same 10,000-record batch, script, data and seed on the same host differed by ~28% (76.757 s vs 98.349 s); the pre-specified three-repeat protocol then gave a median of 93.393 s with IQR 0.400 s (0.43% of the median). Report median, IQR and min–max, and keep the single runs visible.
9. **Fail loudly on measurement errors and keep the failed attempt.** A Windows `GetProcessMemoryInfo` call returned 0 before its argument types were set; that attempt is retained as evidence, labelled FAILED_MEASUREMENT and excluded from results. Dropping it silently would overstate reliability.
10. **Budget storage in absolute bytes per record.** +892 B (ML-KEM) or +924 B (hybrid) per record is 113.78% on a 512 B record, 20.42% on a 4,096 B record and 2.73% across the 10,000-record batch; relative overhead falls below 10% once the payload exceeds 8,648 B (ML-KEM, Table 14D); on the public 193 B retail records the same fixed overhead produced +124.44% (Section 6.5.2).
11. **Pin platform-specific artifacts and state the boundary.** The Linux x86_64/CPython 3.12 wheelhouse cannot be reused on the Windows host, which needed its own CPython 3.13.3 environment; every table in this paper names the host that produced its numbers (Table 4).
12. **Stage discovery rules behind an opt-in switch.** Keeping Java/C# rules opt-in left the baseline CBOM and its tests stable while adding 7 components and 7 occurrences (5 quantum-vulnerable) with no false positives on the secure JVM/.NET reference.
13. **Fix the threshold for an accuracy claim before collecting data, and withdraw the claim when it is missed.** We fixed precision ≥ 85% and recall ≥ 70% in a protocol hashed before data collection. The default rules gave precision 78.0% and recall 0/96, and two extended rule sets gave 83.0%/61.0% and 63.0%/51.9% on fresh held-out repositories (Table 13D). Reporting the scanner as a reference implementation, with the negative result visible, costs far less than a reviewer discovering the gap in the field.

### 7.2 Why the evaluation combines synthetic fixtures with public data

The choice of synthetic fixtures is part of the design, not a convenience. Real insurance and finance records cannot be published: they carry policyholder data and live key material, and placing either in a research artifact would itself be a disclosure risk. A deterministic fixture generator (`fixtures/generate_fixtures.py`) with a machine-readable ground truth (`fixtures/ground_truth.json`) makes possible measurements that a real estate cannot support: exact discovery agreement (26 components and 35 occurrences, no missing or extra findings), a false-positive check on secure reference implementations, deliberate defect injection in the form of the 12 tamper scenarios, and a seeded 10,000-record batch (seed 20261219) that any reader can regenerate. The same rationale explains the secure reference files: they are the negative controls that make "zero findings" a result rather than an accident.

Synthetic fixtures alone, however, say little about how the artifact behaves on material its authors did not write. The evaluation therefore pairs them with the pre-registered public-data evaluation of Section 6.5: the CCADB CA certificate list for the certificate scan path, a 10,000-record sample of UCI Online Retail for the migration invariant (three repeats), three held-out corpora of public GitHub repositories for the scanner, and a scale curve to 100,000 records. The limits of this design are equally clear, and we state them in the paper rather than leaving them to a reviewer. Ground-truth agreement on a hand-authored estate is not recall or precision on real codebases, and the public-code evaluation measured exactly that gap: the scanner fell below the pre-registered thresholds (Section 6.5.4), which BF-CBOM's finding that real CBOM generators disagree substantially [35] and Bifolco et al.'s evidence on dependency-graph inaccuracy [34] led us to expect. Defect injection covers 12 mutation points. Throughput on real database engines, real record serialisation formats and real hardware is not measured, and the public records are small (mean 193.30 B). These are the questions of an anonymised field pilot (Section 7.5), not of the artifact-level evidence reported here; we do not generalise synthetic results to a real estate.

### 7.3 Implications for software engineering practice

The pipeline treats migration as an evidence-producing software process rather than as a one-off cryptographic operation. Four properties make it useful in air-gapped enterprises. First, every stage produces a machine-readable artifact that an auditor can inspect: the CBOM ties each finding to a file and line, the priority plan explains its ordering with explicit weights, the migration outputs record envelope metadata, and the audit report aggregates integrity-check, tamper, latency and key-lifecycle evidence. Second, the "non-destructive-first" Mode A keeps payload ciphertexts untouched, so a migration can be rolled out with a predictable change surface; Mode B is reserved for legacy directly encrypted fields where re-encryption is unavoidable. Third, the offline guard and static audit make the "no network access" claim testable rather than aspirational. Fourth, the reproducibility package — deterministic fixtures, a seeded benchmark, a pinned wheelhouse, SHA-256 manifests and a verification script — lets another team rerun the evidence inside its own perimeter. Tool papers in this journal show the same values in practice — an open-source visualization ecosystem for code understanding (VariCity) [15], a robustness-analysis tool (Stark) [16], and automated planning of functional changes [14] — namely that a tool contribution is judged by what was implemented, what it was evaluated on, and what the authors admit it does not cover.

For tool builders working on automated software engineering, the contribution is an automated technique and tool: we designed an architecture with explicit stage boundaries and artifact contracts, implemented it with testable modules, and evaluated it with metrics that another team can reproduce. The paper avoids presenting a standard cryptographic procedure as novel; its contribution lies in the automation of discovery, transformation and invariant checking, the offline assurance and the checkable evidence.

### 7.4 Relationship to companion manuscripts and positioning

The two companions address adjacent questions with disjoint data, code paths and metrics (Table 16). Companion A studies live-database transition (five-phase guarded state machine, concurrent traffic, crash-safe rollback, bounded checker). Companion B studies policy-aware tiered re-wrapping, scheduling optimality and on-chain crypto-shredding, with cloud key-management costs. This paper studies the offline, air-gapped migration toolchain: discovery, prioritization as an implementation detail, transformation with key lifecycle management and signature migration, and integrity checks with reproducibility. We share standard primitives and envelope formats (AES-256-GCM, RSA-2048-OAEP, ML-KEM-768, hybrid X25519+ML-KEM-768, ML-DSA-65) with them; the sizes of wrapped DEKs are definitional and appear identically in the companion's size table. No live-traffic, rollback, scheduling-optimality, cloud-KMS or on-chain results are reported here. The pipeline's 1,148 B / 1,180 B wrapped-DEK sizes follow from FIPS 203 ciphertext sizes and the wire format, not from a shared experiment.

### 7.5 Limitations and future work

We see five directions. (1) **More hosts and sessions**: the three-repeat median/IQR protocol for the 10,000-record batch and the signature benchmark is complete on host B (three runs each, 2026-12-23); replicating it on additional hosts and sessions, and adding a Windows wheelhouse and a Windows pipeline run so that a single host produces all artifacts, remain future work. (2) **Larger and more diverse estates**: the public evaluation covers one CA-certificate corpus (4,759 roots and intermediates), one retail data set (10,000 records sampled from 541,909, mean 193.30 B) and three corpora of 20 public repositories; a second public record or certificate corpus, leaf TLS certificates, larger records and a pilot with an anonymized real estate remain future work. (3) **Deeper discovery**: the rule-based scanner did not meet the pre-registered thresholds on public code — E4-P1 precision 78.0% and recall 0/96 (0.0%), E4-P1b 83.0%/61.0%, E4-P1c 63.0%/51.9% (Table 13D) — and further rule-expansion rounds were stopped after the two held-out failures. Each round overfit the repositories already seen (the development-corpus recall proxy reached 96/96 and 77/77 while held-out recall stayed at 51.9–61.0%), the v2 ECDSA rule lowered precision to 63.0% on sample data, and the pool of fresh, untainted repositories for another held-out round is finite. Progress needs program analysis — control- and data-flow analysis in the spirit of Cryptoscope [38], or the runtime and binary inventories of Calchas and QED [37,39] — and dependency-graph evidence [34], rather than more regular expression rules. (4) **Native cryptography**: evaluate native ML-DSA implementations and HSM-backed key operations for signature and key-custody costs, and extend the PKCS#11 path from functional verification to a deployment profile. (5) **Lifecycle and governance**: integrate retention policies and legal-hold metadata (the motivation for the regulatory mapping in the audit report), and define a formal artifact contract so that manifests and reports can be externally anchored. A future version could also add a Windows-native demo UI and packaging, but we keep the current demonstration web app out of the evaluation. A leave-one-guard-out re-execution of the transformation engine is also left to future work because the current artifact does not expose switches to disable individual guards ([data unavailable] in Section 6.6).

### 7.6 Reproducibility and artifact availability

All code, tests, fixtures, result files and manifests are public at the repository listed in the Data availability statement. The artifact snapshot is frozen as tag `artifact-v1` (commit `8973691`); the submission package is on branch `paper/scico-submission` under `paper/scico/`. The verification script `paper/scico/verify_package_scico.py` checks the package structure, citation–reference consistency, the claim-to-source mapping, the public-data values of Table 13 and the SHA-256 manifests; `paper/scico/ablation_sensitivity.py` recomputes Table 14 and `paper/scico/make_figure1.py` regenerates Fig. 1. The public-data evaluation is reproducible from the protocol (SHA-256 `d4f92f34…d42f`), the provenance manifest with source URLs and SHA-256 digests, and the committed result files on branches `exp/e4-p1-public-code`, `exp/e4-p1b-rule-expansion`, `exp/e4-p1c-rule-expansion-2`, `exp/e4-p2-public-certs` and `exp/e4-p3p4-records-scale` (Appendix C); both public data files can be re-downloaded from the cited sources and checked against their hashes. Readers who wish to reproduce the host-A results can use the offline wheelhouse; host-B results can be reproduced with a CPython 3.13.3 environment with `cryptography` 51.0.1 and `dilithium-py` 1.5.1, or by re-running the repeat script on a matching host.

## 8. Conclusion

We presented Q-Migrate, an automated four-stage offline software pipeline for post-quantum migration, and reported its design, implementation and evaluation as a software artifact. The pipeline discovers legacy cryptographic assets into a CycloneDX-based CBOM, orders records with an HNDL-aware WSPT heuristic, transforms them with ML-KEM-768 and hybrid X25519+ML-KEM-768 envelopes (and migrates signatures to ML-DSA-65 or a hybrid), and checks plaintext integrity with an auditable report. On a synthetic insurance/finance estate, discovery matched the fixture ground truth exactly (26 components/35 occurrences; 33/42 with opt-in Java/C# rules) with zero false positives on secure references; 15/15 record checks, 12/12 payload comparisons, 12/12 tamper tests and 9/9 post-rotation reads succeeded; and a 10,000-record batch matched 10,000/10,000 SHA-256 values with 2.73% storage growth and zero network attempts. In three repeated runs on the same host the batch took a median of 93.39 s (IQR 0.40 s; 107.07 records/s), against 98.35 s and 76.76 s in two earlier single runs. The pre-registered public-data evaluation then tested the artifact on material its authors did not write. The transformation invariant held for 10,000 UCI Online Retail records in each of three repeats (30,000/30,000; storage +124.44%); 4,759 CCADB CA certificates were classified at 28,489 certificates/s, 74.5% of them carrying legacy algorithms, with 99.81% agreement to OpenSSL; and run time grew linearly from 1,000 to 100,000 records (245–275 records/s, 47–50 MB peak RSS). The scanner's accuracy on public code, by contrast, did not reach the pre-registered thresholds (precision 78.0% and recall 0/96 with the default rules; 83.0%/61.0% and 63.0%/51.9% with two extended rule sets), so we report Stage 1 as a rule-based reference implementation and withdraw the accuracy claim. The 67-test suite, including a real SoftHSM2 PKCS#11 path, and the SHA-256 manifests make the result reproducible offline. We conclude that an offline, artifact-checked pipeline can make post-quantum migration executable, auditable and reproducible in air-gapped enterprises, while live-database transition, scheduling optimality and cloud/on-chain concerns remain the subjects of companion manuscripts.

## CRediT authorship contribution statement

Jongjae Lee: Conceptualization, Methodology, Software, Validation, Formal analysis, Investigation, Data curation, Visualization, Writing – original draft, Writing – review & editing.

## Declaration of competing interest

The author has prepared a business plan for a commercial version of the pipeline described here (Q-Migrate); no company funded or had any role in this research. The author declares no other competing financial or personal interests that could have appeared to influence the work reported in this paper.

## Funding

This research did not receive any specific grant from funding agencies in the public, commercial, or not-for-profit sectors.

## Ethics statement

Not applicable. The study uses synthetic fixtures and two public research datasets (the CCADB certificate list and the UCI Online Retail dataset, CC BY 4.0); it involves no human participants and no real customer, policy or credential data.

## Related manuscripts

Two companion manuscripts are under review elsewhere: one on guarded, auditable key transition for live databases (companion A) and one on policy-aware tiered re-wrapping and on-chain crypto-shredding for long-term insurance records (companion B). They share only standard cryptographic primitives and envelope formats with this paper. This manuscript addresses the offline, air-gapped migration toolchain and reports no overlapping results; the experimental datasets, code paths and metrics are disjoint. This manuscript is original, has not been published elsewhere, and is not under consideration by another journal.

## Data availability

Code, run scripts, tests, fixtures, result files and SHA-256 manifests are available at https://github.com/leeyonsei78/qmigrate_poc, frozen at tag `artifact-v1` (artifact snapshot commit `8973691`); the manuscript package, the three-repeat benchmark outputs and the public-data revision are in `paper/scico/` on branch `paper/scico-submission`. The first-party fixtures and results are synthetic; no real customer, policy or credential data are included. The public-data evaluation used the CCADB certificate list [67] under the CCADB Data Usage Terms (CDLA-Permissive-2.0, attribution) and the UCI Online Retail dataset [68] (DOI 10.24432/C5BW33, CC BY 4.0); the raw downloads are not redistributed, and their source URLs, byte sizes, row counts and SHA-256 digests are recorded in the provenance manifest (`documents/qmigrate_public_eval_data_provenance_20261231.md`), together with the protocol (SHA-256 `d4f92f34a1114cf876f2821c18b67d00f1fe67ae76d329cc6e804cfe93e5d42f`, fixed before data collection). The public-data result files are committed on branches `exp/e4-p1-public-code`, `exp/e4-p1b-rule-expansion`, `exp/e4-p1c-rule-expansion-2`, `exp/e4-p2-public-certs` and `exp/e4-p3p4-records-scale` (Appendix C). The PoC code and artifacts are released under the MIT License; the business-plan documents in the repository are internal planning documents and are not part of the research data.

## Declaration of generative AI and AI-assisted technologies in the manuscript preparation process

During the preparation of this work the author used Claude (Anthropic) to assist with drafting, revising and language-editing the manuscript and with cross-checking reported values against the result files, and used OpenCode and Claude Code to run experiment and analysis scripts. After using these tools, the author reviewed and edited the content as needed and takes full responsibility for the content of the published article.

## References

[1] M.M. Lehman, Programs, life cycles, and laws of software evolution, Proc. IEEE 68 (1980) 1060–1076. https://doi.org/10.1109/PROC.1980.11805

[2] N. Chapin, J.E. Hale, K.M. Khan, J.F. Ramil, W.-G. Tan, Types of software evolution and software maintenance, J. Softw. Maint. Evol. Res. Pract. 13 (2001) 3–30. https://doi.org/10.1002/smr.220

[3] National Institute of Standards and Technology (NIST), Module-lattice-based key-encapsulation mechanism standard, Federal Information Processing Standards Publication 203, NIST, Gaithersburg, 2024. https://doi.org/10.6028/NIST.FIPS.203

[4] National Institute of Standards and Technology (NIST), Module-lattice-based digital signature standard, Federal Information Processing Standards Publication 204, NIST, Gaithersburg, 2024. https://doi.org/10.6028/NIST.FIPS.204

[5] A. Regenscheid, Transition to post-quantum cryptography standards, NIST Internal Report 8547 (Initial Public Draft), National Institute of Standards and Technology, Gaithersburg, 2024. https://doi.org/10.6028/NIST.IR.8547.ipd

[6] European Commission, Commission recommendation (EU) 2024/1101 of 11 April 2024 on a coordinated implementation roadmap for the transition to post-quantum cryptography, Off. J. Eur. Union, 2024. https://eur-lex.europa.eu/eli/reco/2024/1101/oj (accessed 30 December 2026).

[7] National Cyber Security Centre (NCSC), Timelines for migration to post-quantum cryptography, https://www.ncsc.gov.uk/guidance/pqc-migration-timelines, 2025 (accessed 30 December 2026).

[8] E. Barker, Recommendation for key management: part 1 – general, NIST Special Publication 800-57 Part 1 Revision 5, National Institute of Standards and Technology, Gaithersburg, 2020. https://doi.org/10.6028/NIST.SP.800-57pt1r5

[9] M. Mosca, Cybersecurity in an era with quantum computers: will we be ready? IEEE Secur. Priv. 16 (2018) 38–41. https://doi.org/10.1109/MSP.2018.3761723

[10] OWASP Foundation, CycloneDX 1.6 specification (ECMA-424, 1st ed.) and authoritative guide to CBOM, https://cyclonedx.org/docs/1.6/json/, 2024 (accessed 30 December 2026).

[11] N. Veerman, Towards lightweight checks for mass maintenance transformations, Sci. Comput. Program. 57 (2005) 129–163. https://doi.org/10.1016/j.scico.2005.01.001

[12] W. Ji, L. Bo, Y. Yuan, X. Sun, TDFix: A lightweight tool for fixing deadlocks based on templates, Sci. Comput. Program. 233 (2024) 103073. https://doi.org/10.1016/j.scico.2023.103073

[13] H. Arshad, R. Horne, C. Johansen, O. Owe, T.A.C. Willemse, XACML2mCRL2: Automatic transformation of XACML policies into mCRL2 specifications, Sci. Comput. Program. 232 (2024) 103046. https://doi.org/10.1016/j.scico.2023.103046

[14] N. Chondamrongkul, J. Sun, Software evolutionary architecture: Automated planning for functional changes, Sci. Comput. Program. 230 (2023) 102978. https://doi.org/10.1016/j.scico.2023.102978

[15] P. Collet, J. Mortara, Y. Brault, A.-M. Dery-Pinna, The VariCity ecosystem: City visualization of object-oriented variability in Java and TypeScript, Sci. Comput. Program. 240 (2025) 103210. https://doi.org/10.1016/j.scico.2024.103210

[16] V. Castiglioni, M. Loreti, S. Tini, Stark: A tool for the analysis of CPSs robustness, Sci. Comput. Program. 236 (2024) 103134. https://doi.org/10.1016/j.scico.2024.103134

[17] S. Xia, Y. Ou, C. Su, Y. Guo, Y. Li, L. Chen, From C to verifiable Rust: Towards practical migration of code and specifications, Sci. Comput. Program. 254 (2026) 103535. https://doi.org/10.1016/j.scico.2026.103535

[18] A. Dakhama, K. Even-Mendoza, W.B. Langdon, H.D. Menéndez, J. Petke, Enhancing search-based testing with LLMs for finding bugs in system simulators, Autom. Softw. Eng. 32 (2025) 63. https://doi.org/10.1007/s10515-025-00531-7

[19] C.-H. Cai, MP: motion program synthesis with machine learning interpretability and knowledge graph analogy, Autom. Softw. Eng. 32 (2025) 21. https://doi.org/10.1007/s10515-025-00495-8

[20] K. Lano, H. Siala, Using model-driven engineering to automate software language translation, Autom. Softw. Eng. 31 (2024) 20. https://doi.org/10.1007/s10515-024-00419-y

[21] M. Ayub, M.W. Khan, M.U. Janjua, Sound analysis and migration of data from Ethereum smart contracts, Autom. Softw. Eng. 31 (2024) 21. https://doi.org/10.1007/s10515-024-00422-3

[22] A. Sarkar, Automated quantum software engineering, Autom. Softw. Eng. 31 (2024) 36. https://doi.org/10.1007/s10515-024-00436-x

[23] C.M. Aderaldo, T.M. Costa, D.M. Vasconcelos, N.C. Mendonça, J. Cámara, D. Garlan, A declarative approach and benchmark tool for controlled evaluation of microservice resiliency patterns, Softw. Pract. Exp. 55 (2025) 170–192. https://doi.org/10.1002/spe.3368

[24] H.T. Nguyen, M. Usman, R. Buyya, iQuantum: a toolkit for modeling and simulation of quantum computing environments, Softw. Pract. Exp. 54 (2024) 1141–1171. https://doi.org/10.1002/spe.3331

[25] J. Soldani, S. Forti, L. Roveroni, A. Brogi, Explaining microservices' cascading failures from their logs, Softw. Pract. Exp. 55 (2025) 809–828. https://doi.org/10.1002/spe.3400

[26] S. Yoo, Y. Kim, H. Park, J. Hwang, K. Kim, enCloud: aspect-oriented trusted service migration on SGX-enabled cloud VM, Softw. Pract. Exp. 54 (2024) 2454–2480. https://doi.org/10.1002/spe.3357

[27] D. Kim, H. Won, M.-S. Gil, Y.-S. Moon, Panacea: an automatic data migration framework for constructing internet-scale open data lakes, Softw. Pract. Exp. 55 (2025) 1106–1126. https://doi.org/10.1002/spe.3411

[28] J. Fritzsch, J. Bogner, T. Haller, D. Koch, M. Knodel, A. Zimmermann, S. Wagner, Developing a framework for the quality-driven migration to microservices: a multi-method design science study, Softw. Pract. Exp. 56 (2026) 658–686. https://doi.org/10.1002/spe.70062

[29] X. Song, H. Yu, Y. Wang, Z. Zhu, Debloating software through enhanced static analysis and constraint rules, Softw. Pract. Exp. 55 (2025) 1696–1710. https://doi.org/10.1002/spe.70003

[30] R. Samanta, B. Saha, S.K. Ghosh, R. Buyya, AgentR: a stateful and recovery-aware software architecture for LLM-based auditable workflows, Softw. Pract. Exp. (2026). https://doi.org/10.1002/spe.70136

[31] L. Marchesi, M. Marchesi, R. Tonelli, A survey on cryptoagility and agile practices in the light of quantum resistance, Inf. Softw. Technol. 178 (2025) 107604. https://doi.org/10.1016/j.infsof.2024.107604

[32] A.F. Herrera, M. Gadimaliyev, Y. Meng, L. Wang, A graph-based framework for cryptographic risk modeling in the post-quantum transition: TLS 1.3 and TLCP analysis, Inf. Softw. Technol. 195 (2026) 108099. https://doi.org/10.1016/j.infsof.2026.108099

[33] L. Zhang, Toward quantum-safe software engineering: a vision for post-quantum cryptography migration, in: Proceedings of the 48th IEEE/ACM International Conference on Software Engineering (ICSE), ACM, New York, 2026, pp. 402–403. https://doi.org/10.1145/3774748.3795653

[34] D. Bifolco, S. Romano, S. Nocera, R. Francese, G. Scanniello, M. Di Penta, An empirical study on the accuracy of GitHub's dependency graph and the nature of its inaccuracy, Inf. Softw. Technol. 187 (2025) 107854. https://doi.org/10.1016/j.infsof.2025.107854

[35] R. Bögli, J. Spieler, T. Kehrer, BF-CBOM: uncovering cryptographic assets through comparative CBOM analysis at scale, in: Proceedings of the 34th IEEE/ACM International Conference on Program Comprehension (ICPC), ACM, New York, 2026, pp. 463–467. https://doi.org/10.1145/3794763.3794831

[36] B. Newhouse, Automated cryptographic discovery and inventory, NIST Internal Report 8589 (Initial Public Draft), National Institute of Standards and Technology, Gaithersburg, 2025. https://doi.org/10.6028/NIST.IR.8589.ipd

[37] N. Rattanavipanon, J. Suaboot, W. Werapun, A toolchain for assisting migration of software executables towards post-quantum cryptography, IEEE Access 13 (2025) 4368–4380. https://doi.org/10.1109/ACCESS.2024.3524309

[38] M. Moffie, O. Boehm, A. Koyfman, et al., Cryptoscope: analyzing cryptographic usages in modern software, arXiv:2503.19531, 2025. https://arxiv.org/abs/2503.19531 (accessed 30 December 2026).

[39] H. Moon, J. Nam, Calchas: eBPF-based runtime inventory of cryptographic parameters for cloud-native services, IEEE Trans. Netw. Serv. Manag. (2026). https://doi.org/10.1109/TNSM.2026.3759802

[40] M. Zhang, H. Peng, Y. Zhang, Y. Zhang, K. Yang, S. He, S-CAG: a service-mesh-based crypto-agility governance framework for 5G/6G service-based architectures, IEEE Trans. Netw. Serv. Manag. (2026). https://doi.org/10.1109/TNSM.2026.3763052

[41] F. Naa, N. Boulahia-Cuppens, F. Cuppens, A capability-driven framework for prioritizing post-quantum cryptography migration in enterprise architectures, in: Proceedings of the 23rd International Conference on Security and Cryptography (SECRYPT), SciTePress, 2026, pp. 181–192. https://doi.org/10.5220/0015138600004103

[42] R. Campbell, Enterprise migration to post-quantum cryptography: timeline analysis and strategic frameworks, Computers 15 (2026) 9. https://doi.org/10.3390/computers15010009

[43] J. Lee, Guarded, auditable key transition for live databases: an executable state-machine procedure with crash-safe rollback, Companion manuscript, under review, 2026.

[44] J. Lee, Policy-aware tiered re-wrapping and on-chain crypto-shredding for long-term insurance records against harvest-now-decrypt-later threats, Companion manuscript, under review, 2026.

[45] W.E. Smith, Various optimizers for single-stage production, Nav. Res. Logist. Q. 3 (1956) 59–66. https://doi.org/10.1002/nav.3800030106

[46] R. Housley, Guidelines for cryptographic algorithm agility and selecting mandatory-to-implement algorithms, RFC 7696, Internet Engineering Task Force, 2015. https://doi.org/10.17487/RFC7696

[47] K.H. Bennett, V.T. Rajlich, Software maintenance and evolution: a roadmap, in: Proceedings of the Conference on the Future of Software Engineering, ACM, New York, 2000, pp. 73–87. https://doi.org/10.1145/336512.336534

[48] C.A. Curino, H.J. Moon, M. Ham, C. Zaniolo, The PRISM workbench: database schema evolution without tears, in: 2009 IEEE 25th International Conference on Data Engineering (ICDE), IEEE, Piscataway, 2009, pp. 1523–1526. https://doi.org/10.1109/ICDE.2009.46

[49] I. Rae, E. Rollins, J. Shute, S. Sodhi, R. Vingralek, Online, asynchronous schema change in F1, Proc. VLDB Endow. 6 (2013) 1045–1056. https://doi.org/10.14778/2536222.2536230

[50] M. de Jong, A. van Deursen, A. Cleve, Zero-downtime SQL database schema evolution for continuous deployment, in: 2017 IEEE/ACM 39th International Conference on Software Engineering: Software Engineering in Practice Track (ICSE-SEIP), IEEE, Piscataway, 2017, pp. 143–152. https://doi.org/10.1109/ICSE-SEIP.2017.5

[51] S. Bhattacherjee, G. Liao, M. Hicks, D.J. Abadi, BullFrog: online schema evolution via lazy evaluation, in: Proceedings of the 2021 International Conference on Management of Data (SIGMOD), ACM, New York, 2021, pp. 194–206. https://doi.org/10.1145/3448016.3452842

[52] D. Ramos-Vidal, W.K.G. Assunção, A. Cortiñas, M.R. Luaces, O. Pedreira, Á. Saavedra Places, SPL-DB-Sync: seamless database transformation during feature-driven changes, J. Syst. Softw. 222 (2025) 112285. https://doi.org/10.1016/j.jss.2024.112285

[53] G.N. Campos, F.R. de Moraes, N.R. de Almeida, D. de Almeida, F.J. Affonso, Data schema evolution for the self-adaptive software domain: a systematic mapping study, Softw. Pract. Exp. 56 (2026) 1034–1062. https://doi.org/10.1002/spe.70083

[54] M. Leucker, C. Schallhart, A brief account of runtime verification, J. Log. Algebr. Program. 78 (2009) 293–303. https://doi.org/10.1016/j.jlap.2008.08.004

[55] A. Avižienis, J.-C. Laprie, B. Randell, C. Landwehr, Basic concepts and taxonomy of dependable and secure computing, IEEE Trans. Dependable Secure Comput. 1 (2004) 11–33. https://doi.org/10.1109/TDSC.2004.2

[56] M.J. Dworkin, Recommendation for block cipher modes of operation: Galois/Counter Mode (GCM) and GMAC, NIST Special Publication 800-38D, National Institute of Standards and Technology, Gaithersburg, 2007. https://doi.org/10.6028/NIST.SP.800-38D

[57] B. Kaliski, J. Jonsson, A. Rusch, PKCS #1: RSA cryptography specifications version 2.2, RFC 8017, Internet Engineering Task Force, 2016. https://doi.org/10.17487/RFC8017

[58] H. Krawczyk, P. Eronen, HMAC-based extract-and-expand key derivation function (HKDF), RFC 5869, Internet Engineering Task Force, 2010. https://doi.org/10.17487/RFC5869

[59] A. Langley, M. Hamburg, S. Turner, Elliptic curves for security, RFC 7748, Internet Engineering Task Force, 2016. https://doi.org/10.17487/RFC7748

[60] E. Rescorla, The transport layer security (TLS) protocol version 1.3, RFC 8446, Internet Engineering Task Force, 2018. https://doi.org/10.17487/RFC8446

[61] A. Everspaugh, K. Paterson, T. Ristenpart, S. Scott, Key rotation for authenticated encryption, in: Advances in Cryptology – CRYPTO 2017, Lecture Notes in Computer Science, Springer, Cham, 2017, pp. 98–129. https://doi.org/10.1007/978-3-319-63697-9_4

[62] L. Soni, H. Chandra, D.S. Gupta, Post-quantum attack resilience blockchain-assisted data authentication protocol for smart healthcare system, Softw. Pract. Exp. 54 (2024) 2170–2190. https://doi.org/10.1002/spe.3336

[63] OpenDNSSEC, SoftHSM2, https://github.com/opendnssec/SoftHSM2, 2026 (accessed 30 December 2026).

[64] Python Cryptographic Authority, cryptography, versions 50.0.2 and 51.0.1, https://github.com/pyca/cryptography, 2026 (accessed 30 December 2026).

[65] G. Pope, kyber-py: a pure Python implementation of ML-KEM (Kyber), version 1.2.0, https://github.com/GiacomoPope/kyber-py, 2026 (accessed 30 December 2026).

[66] G. Pope, dilithium-py: a pure Python implementation of ML-DSA (Dilithium), version 1.5.1, https://github.com/GiacomoPope/dilithium-py, 2026 (accessed 30 December 2026).

[67] Common CA Database (CCADB), AllCertificatePEMsCSVFormat?NotBeforeDecade=2010 [data set], Mozilla / Linux Foundation, https://ccadb.my.salesforce-sites.com/ccadb/AllCertificatePEMsCSVFormat?NotBeforeDecade=2010, 2026 (accessed 31 December 2026). Data usage terms: CCADB Data Usage Terms / CDLA-Permissive-2.0.

[68] D. Chen, Online Retail [data set], UCI Machine Learning Repository, 2015. https://doi.org/10.24432/C5BW33

## Appendix A. Artifact map and reproduction commands

Artifact snapshot: `leeyonsei78/qmigrate_poc`, tag `artifact-v1`, commit `8973691` (PoC code and regenerated artifacts; the reproducibility manifest was refreshed in `e39c6cf`; the 3-repeat benchmark outputs were added in `3e957de`). The files below are the evidence base for the numbers in this paper.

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
| `paper/scico/repeats/summary.json` (with `bench_10k_run{1,2,3}.json`, `signing_benchmark_run{1,2,3}.json`) | 3-repeat median/IQR of the host-B batch and signature benchmarks (2026-12-23) | 93.393 s (IQR 0.400 s); 107.07 records/s; p50/p95/p99 1.0704/42.3731/52.3899 ms; peak RSS 109.02 MB; signing medians in Table 12 |
| `poc/experiment_protocol_10k.md` | Pre-specified batch protocol and metric definitions | M01–M08 definitions |
| `poc/tests/` | 67 tests including SoftHSM2 token tests | 64 passed + 3 skipped (no token); 67 passed (token) |
| `paper/scico/ablation_sensitivity.py` → `paper/scico/ablation_results.json` | Recomputes Table 14 from committed artifacts | panels A–D |
| `paper/scico/make_figure1.py` → `paper/scico/figures/Figure1.{png,pdf,svg}` | Generates Fig. 1 | 300 dpi PNG, PDF, SVG |
| `paper/scico/verify_package_scico.py` | Package verification script | Structural, citation, claim and public-data value checks |
| `exp/public_eval_20261231/p2_certs/` (`results.json`, `crosscheck_openssl.json`, `crosscheck_ccadb_v5.json`, `manifest.json`) | E4-P2 CCADB certificate scan and cross-checks | 4,759 certificates; 74.5% legacy-hit; 100% oracle; 99.81% OpenSSL; 28,489 certificates/s |
| `exp/public_eval_20261231/p3_records/` (`results.json`, `repeats.json`, `manifest.json`) | E4-P3 UCI Online Retail record migration | 10,000/10,000 × 3 = 30,000/30,000; median 4.7878 s; +124.44%; 363.3 MB |
| `exp/public_eval_20261231/p4_scale/` (`results_1000/10000/100000.json`, `repeats.json`) | E4-P4 scale curve | 3.967 / 36.323 / 375.319 s; 245–275 records/s; 47–50 MB |
| `exp/public_eval_20261231/p1_code/`, `p1b_rules/`, `p1c_rules/` (`results.json`, manifests, samples) | E4-P1/P1b/P1c scanner on public code | precision 78.0/83.0/63.0%; recall 0/96, 61.0%, 51.9% |

Reproduction commands (from `poc/`): `python -m pytest -q`; `python run_demo.py`; `python scripts/bench_signing.py`; `python scripts/bench_10k.py`; `python tools/offline_audit.py`; `python tools/capture_repro.py`; and `python paper/scico/verify_package_scico.py` from the repository root. The Windows host runs the three-repeat protocol with a PowerShell runner that writes the six per-run JSON files and the derived `summary.json` to `paper/scico/repeats/`.

## Appendix B. Companion boundary

Table 16 summarizes the boundary between this paper and the two companion manuscripts.

**Table 16. Boundary between this paper and companion manuscripts (companion A: live-database transition; companion B: tiered re-wrapping and on-chain shredding).**

| Aspect | Companion A (not reported here) | Companion B (not reported here) | This paper |
|---|---|---|---|
| Setting | Live PostgreSQL database with concurrent reads/writes; guarded state machine; rollback | Long-term record scheduling; tiered re-wrapping; cloud KMS/S3; on-chain registry | Air-gapped offline batch estate |
| Core object | Five-phase guarded transition (S0–S4), crash recovery, bounded checker | Scheduling optimality theorem, HNDL exposure, crypto-shredding commitments | Four-stage pipeline: CBOM → priority → transformation → invariant checks |
| Metrics | Live ops, p95 ratios, RTO/RPO, abstract states | Exposure days, KMS latency, gas, on-chain commitments | Discovery agreement, SHA-256 integrity, tamper tests, batch throughput/latency/RSS/storage, 67 tests |
| Shared with this paper | Standard primitives and envelope formats only | Standard primitives and envelope formats only (definitional DEK sizes) | — |
| This paper does not report | Live traffic, concurrency, rollback, model checking, HSM session timing | Optimality proofs, cloud costs, on-chain results, microbenchmark claims | — |


## Appendix C. Public-data evaluation: protocol, provenance and hashes

**Protocol.** `documents/qmigrate_public_eval_protocol_20261231.md`; original SHA-256 `d4f92f34a1114cf876f2821c18b67d00f1fe67ae76d329cc6e804cfe93e5d42f`, recorded in the provenance manifest before data collection (2026-12-31); the file was later extended with a dated change log for the E4-P1b and E4-P1c rounds and now hashes to `8e485316813ea83e37bad8ee98254feb71d31ac3eb606017ba94727dff9971ce`. Pre-registered thresholds: precision ≥ 85% and recall ≥ 70% for the code scanner (E4-P1); no performance threshold. Seeds: 20261231 (certificate and record sampling; scanner precision and recall samples); 20261219 (scale-batch generator). Protocol deviations and substitutions are recorded in the protocol and in each result's notes.

**Datasets (source URLs and SHA-256; raw files not redistributed).**

| Dataset | Source | License | Bytes / rows | SHA-256 |
|---|---|---|---|---|
| CCADB AllCertificatePEMsCSVFormat?NotBeforeDecade=2010 [67] | https://ccadb.my.salesforce-sites.com/ccadb/AllCertificatePEMsCSVFormat?NotBeforeDecade=2010 | CCADB Data Usage Terms / CDLA-Permissive-2.0 (attribution) | 9,882,790 B / 4,759 rows | 30f6c8db28e7df5bc32dcce30cbec87d4e560b1822da2990622b29f6a6a5f095 |
| CCADB AllCertificateRecordsCSVFormatV5 (cross-check) | https://ccadb.my.salesforce-sites.com/ccadb/AllCertificateRecordsCSVFormatV5 | CCADB Data Usage Terms | 11,637,177 B / 10,507 rows | 127f8807191164411ca34fab8fc61e3465dd4015668f9d742d60061533bf8f4b |
| UCI Online Retail, id 352 [68] | https://archive.ics.uci.edu/dataset/352/online+retail | CC BY 4.0 | zip 23,715,478 B; xlsx 23,715,344 B / 541,909 rows | zip f5385cbb54bbebf7196389109c6b0621faab0c304e3702548165e71c84aede8b; xlsx 43465a06f2ccf7c8b5bd2892bc7defb52f97487934fe93b16ae4c3936424676d |

**Committed result artifacts.** Branch `exp/e4-p1-public-code` (`exp/public_eval_20261231/p1_code/`), `exp/e4-p1b-rule-expansion` (`exp/public_eval_20261231/p1b_rules/`), `exp/e4-p1c-rule-expansion-2` (`exp/public_eval_20261231/p1c_rules/`), `exp/e4-p2-public-certs` (`exp/public_eval_20261231/p2_certs/`), `exp/e4-p3p4-records-scale` (`exp/public_eval_20261231/p3_records/`, `exp/public_eval_20261231/p4_scale/`). Summary JSON files (`p1_code_summary.json`, `p1b_rules_summary.json`, `p1c_rules_summary.json`) and the provenance manifest (`documents/qmigrate_public_eval_data_provenance_20261231.md`) accompany the revision package. Scanner builds evaluated: default rules (scanner SHA-256 `b3b9477d2df65c3d6f2d352310eeff303d05ea27f9e92c578d98d52c0a29fb9c`), extended v1 (`aa8409dc35f84791a5395dcb896095d16603dce4d03756bfa18456200637e501`), extended v2 (`041209b57be3559d7a8bdcc75a222306afa218e080e6893018fb89c9bc0f5e79`).
