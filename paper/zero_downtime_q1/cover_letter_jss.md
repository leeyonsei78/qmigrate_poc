The Editors
Journal of Systems and Software

Dear Editors,

I am pleased to submit the manuscript "Guarded, auditable key transition for live databases: an executable state-machine procedure with crash-safe rollback" for consideration as a research article in the Journal of Systems and Software.

The manuscript treats the re-encryption of a live production database, and the destruction of the key it replaces, as a software evolution and maintenance problem: a long-lived system must change how its persistent state is protected while continuing to serve traffic, must be able to reverse a half-finished change without losing committed writes, and must verify the transition rules that make the irreversible step safe. It formalizes a five-phase guarded state machine (S0–S4) whose production engine and bounded checker execute the same guard functions, implements a checkpointed backfill worker over PostgreSQL 16 with a PKCS#11/SoftHSM2 key store, and evaluates the procedure over five repeated full-profile runs.

The evaluation reports a median 151,548 live operations per run with zero errors, backfill-phase p95 latency at a median 1.575× the pre-migration baseline (IQR 0.109), automatic rollback after crashes at 25/50/75% of the backfill and a key-store timeout with no lost committed writes and a median worst-case recovery time of 574.957 ms, an exhaustive check of 128 abstract states with 0 unreadable states (48 when the guards are removed), and an exploratory observation of where key custody places the cost. The paper derives an operator checklist and releases its artifacts.

The manuscript fits the Journal of Systems and Software because its contribution is a software engineering one: an executable specification shared by the implementation and the checker, invariant-checked maintenance steps, empirical evidence from a real database engine, and reusable guidance for evolving persistent state under live traffic. It complements work published in the journal on database transformation during feature-driven change (SPL-DB-Sync; Ramos-Vidal et al., 2024), architectural migration of legacy systems (Hasan et al., 2023), DevSecOps (Zhao et al., 2024) and model-based correctness verification (da Silva Mendonça et al., 2026), while addressing record-level cryptographic transition, rollback safety and key destruction.

All code, data, and SHA-256 manifests are available at https://github.com/leeyonsei78/qmigrate_poc (branch paper/jss-rewrite).

I declare the following:

- This manuscript is original, is not published elsewhere, and is not under consideration by another journal.
- A companion manuscript on tiered re-wrapping and on-chain crypto-shredding for long-term records is being prepared for a separate journal. It addresses scheduling and on-chain registry design; the present manuscript addresses online state transitions and rollback in live databases, and the two have no overlapping results.
- The author has prepared a business plan for a commercial version of the described engine (Q-Migrate); no company funded or had any role in this research. The author declares no other competing interests.
- This research received no specific funding.
- As an independent researcher, I have no institutional affiliation or institutional e-mail address; please use privat@naver.com for correspondence.

Thank you for your consideration.

Sincerely,
Jongjae Lee
Independent Researcher, Seoul, Republic of Korea
ORCID: 0009-0001-2693-1482
privat@naver.com
