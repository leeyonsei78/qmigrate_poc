The Editors
Information Systems

Dear Editors,

I am pleased to submit the manuscript "Guarded, auditable key transition for live databases: an executable state-machine procedure with crash-safe rollback" for consideration as a research article in Information Systems.

The manuscript treats the re-encryption of a live relational database, and the destruction of the key it replaces, as a data-management problem: records temporarily carry two envelopes, a checkpointed backfill re-wraps the corpus under concurrent reads and writes, reads cut over only after a verification gate, rollback edges close at a sealed epoch, and destruction of the legacy key is gated on verified completeness with a hash-chained audit trail. The procedure is formalized as a five-phase guarded state machine (S0–S4) whose production engine and bounded checker execute the same guard functions, implemented over PostgreSQL 16 with a PKCS#11/SoftHSM2 key store, and evaluated over five repeated full-profile runs.

The evaluation reports a median 151,548 live operations per run with zero errors, backfill-phase p95 latency at a median 1.575× the pre-migration baseline (IQR 0.109), automatic rollback after crashes at 25/50/75% of the backfill and a key-store timeout with no lost committed writes and a median worst-case recovery time of 574.957 ms, an exhaustive check of 128 abstract states with 0 unreadable states (48 when the guards are removed), and an exploratory observation of where key custody places the cost.

The manuscript fits Information Systems because its contribution is a data-management one: a record-level state model for dual-representation data, a checkpointed online transformation of stored records, fault-tolerance evidence on a relational engine, and reusable operational guidance for changing how live data is protected. It does not propose a new cryptographic primitive: RSA-2048-OAEP and ML-KEM-768 (FIPS 203) are standard inputs. It complements work published in the journal on incremental database refactoring and migration cost (Gallinucci et al., 2026), schema evolution in a data-management perspective (Quintarelli et al., 2015), empirical schema evolution (Vassiliadis et al., 2017), and data protection systems such as CryptDICE (Rafique et al., 2021) and ProDB (Han and Hu, 2021).

Transparency on related work from the same project: a companion manuscript derived from the same code base addresses an offline four-stage pipeline for post-quantum migration in air-gapped enterprises (cryptographic inventory, prioritization, offline transformation) and is under review at Information and Software Technology (INFSOF-D-26-03294). The present manuscript reports only live-database state transitions, crash recovery and guard checking; the code paths, datasets and metrics are disjoint and no results overlap. A second companion manuscript on tiered re-wrapping and on-chain crypto-shredding is in preparation for a separate journal.

I request the subscription route of publication (no article publishing charge, $0). I am an independent researcher with no institutional affiliation or institutional e-mail address; please use privat@naver.com for correspondence.

All code, data, and SHA-256 manifests are available at https://github.com/leeyonsei78/qmigrate_poc (branch paper/is-submission; manuscript and results in paper/zero_downtime_q1/).

I declare the following:

- This manuscript is original, is not published elsewhere, and is not under consideration by another journal.
- The author has prepared a business plan for a commercial version of the described engine (Q-Migrate); no company funded or had any role in this research. The author declares no other competing interests.
- This research received no specific funding.
- During preparation of this work the author used OpenCode and Claude Code (Anthropic) to run experiment and analysis scripts, and Claude Code to assist with drafting, revising and language-editing the manuscript and with cross-checking reported values against the result files. The author reviewed and edited the content and takes full responsibility for it.

Thank you for your consideration.

Sincerely,
Jongjae Lee
Independent Researcher, Seoul, Republic of Korea
ORCID: 0009-0001-2693-1482
privat@naver.com
