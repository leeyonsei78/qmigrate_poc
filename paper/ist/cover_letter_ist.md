# Cover Letter

The Editors
Information and Software Technology

Dear Editors,

I am pleased to submit the manuscript "From Cryptographic Inventory to Verified Migration: An Offline Four-Stage Pipeline for Post-Quantum Transition in Air-Gapped Enterprises" for consideration as a research article in *Information and Software Technology*.

The manuscript treats post-quantum migration of legacy enterprise records as a software engineering problem: organizations must discover cryptographic assets across heterogeneous artifacts, order the migration of long-lived records, transform them without corrupting data, and produce verifiable evidence — all while operating inside an air-gapped network. We present Q-Migrate, an offline four-stage software pipeline that (i) builds a CycloneDX 1.6-based cryptography bill of materials, (ii) orders records with an HNDL-aware WSPT heuristic, (iii) transforms them with ML-KEM-768 or hybrid X25519+ML-KEM-768 envelopes and ML-DSA-65 signatures under an explicit key lifecycle, and (iv) verifies plaintext integrity and emits an auditable report. A socket-level egress guard, a static audit and a SHA-256 manifest make the offline claims testable, and a 67-test suite includes a real SoftHSM2 PKCS#11 token path.

The evaluation reports 26 components across 35 occurrences (21 quantum-vulnerable) in the default scan with 100% agreement to ground truth and zero false positives on a secure reference; 33 components and 42 occurrences with opt-in Java/C# rules; 15/15 record verifications, 12/12 byte-identical payload ciphertexts, 12/12 tamper detections and 9/9 post-rotation reads in the pipeline; and a 10,000-record batch that verified 10,000/10,000 SHA-256 values with 2.73% storage growth and zero network attempts. Three repeated 10,000-record runs on the same host gave a median of 93.39 s (IQR 0.40 s; 107.07 records/s, p95 42.37 ms); the two earlier single runs (98.35 s and 76.76 s) are reported alongside them transparently in the manuscript.

The manuscript fits *Information and Software Technology* because its contribution is a software engineering artifact study: architecture with explicit stage contracts, an implementation with an offline test suite, an empirical evaluation with reproducible metrics, and released artifacts. It complements recent work published in the journal on crypto-agility practices (Marchesi et al., 2025) and graph-based cryptographic risk modelling (Herrera et al., 2026) by providing an executable, end-to-end toolchain and its empirical evaluation, and it builds on the journal's tradition of empirical software artifact research (for example, dependency-graph accuracy, Bifolco et al., 2025).

I declare the following:

- This manuscript is original, is not published elsewhere, and is not under consideration by another journal.
- Two companion manuscripts are under review at other journals: one on guarded key transition for live databases (companion A, under review at another Elsevier journal) and one on policy-aware tiered re-wrapping and on-chain crypto-shredding (companion B, under review elsewhere). This manuscript addresses the offline, air-gapped migration toolchain and reports no overlapping results; the experimental datasets, code paths and metrics are disjoint.
- The author has prepared a business plan for a commercial version of the pipeline described here (Q-Migrate); no company funded or had any role in this research. The author declares no other competing interests.
- This research received no specific funding.
- As an independent researcher, I have no institutional affiliation or institutional e-mail address; please use privat@naver.com for correspondence.
- During preparation of this work the author used Claude (Anthropic) to assist with drafting, revising and language-editing the manuscript and with cross-checking reported values against the result files. The author reviewed and edited the content and takes full responsibility for it.

All code, data, tests and SHA-256 manifests are available at https://github.com/leeyonsei78/qmigrate_poc (branch `paper/ist-submission`; manuscript package in `paper/ist/`).

Thank you for your consideration.

Sincerely,
Jongjae Lee
Independent Researcher, Seoul, Republic of Korea
ORCID: 0009-0001-2693-1482
privat@naver.com
