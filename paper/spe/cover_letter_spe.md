# Cover Letter

The Editors
Software: Practice and Experience

Dear Editors,

I am pleased to submit the manuscript "Offline Post-Quantum Record Migration in Air-Gapped Enterprises: Design, Implementation, and Invariant Checking of a Four-Stage Pipeline" for consideration as a Research Article in *Software: Practice and Experience*.

The manuscript reports the design and implementation, and the practical experience, of Q-Migrate, an offline four-stage software pipeline for moving long-lived enterprise records to post-quantum cryptography inside an air-gapped network: organizations must discover cryptographic assets across heterogeneous artifacts, order the migration of long-lived records, transform them without corrupting data, and leave checkable evidence for every stage. The pipeline (i) builds a CycloneDX 1.6-based cryptography bill of materials (CBOM), (ii) orders records with a harvest-now-decrypt-later-aware weighted shortest-processing-time heuristic, (iii) transforms them with ML-KEM-768 or hybrid X25519+ML-KEM-768 envelopes and ML-DSA-65 signatures under an explicit key lifecycle, and (iv) checks written invariants — plaintext SHA-256 equality, byte-identical payload ciphertexts, tamper tests and a hash-chained key audit log — and emits a manifest-sealed audit report. A socket-level egress guard, a static AST audit and a pinned offline wheelhouse make the offline claim testable, and a 67-test suite includes a real SoftHSM2 PKCS#11 token path.

The evaluation reports 26 components across 35 occurrences (21 quantum-vulnerable) in the default scan with 100% agreement to ground truth and zero false positives on a secure reference; 33 components and 42 occurrences with opt-in Java/C# rules; 15/15 record checks, 12/12 byte-identical payload ciphertexts, 12/12 tamper detections and 9/9 post-rotation reads in the pipeline; and a 10,000-record batch that matched 10,000/10,000 SHA-256 values with 2.73% storage growth and zero network attempts. Three repeated 10,000-record runs on the same host gave a median of 93.39 s (IQR 0.40 s; 107.07 records/s, p95 42.37 ms); the two earlier single runs (98.35 s and 76.76 s) are reported alongside them transparently in the manuscript.

The manuscript fits *Software: Practice and Experience* because its criterion is a contribution from which researchers and practitioners engaged in the design and/or implementation of software can benefit. The paper is an account of a completed software project offered as a how-to-do-it model: an architecture with explicit stage boundaries and artifact contracts, an implementation with an offline test suite, an ablation and sensitivity analysis recomputed from committed artifacts, and a section of practical lessons for teams that must run a comparable migration. It builds directly on recent work published in the journal on controlled evaluation of resilience patterns (Aderaldo et al., 2025), the iQuantum simulation toolkit (Nguyen et al., 2024), log-based failure explanation (Soldani et al., 2025), service migration on SGX-enabled cloud VMs (Yoo et al., 2024), automatic data migration (Kim et al., 2025), quality-driven migration to microservices (Fritzsch et al., 2026), data schema evolution (Campos et al., 2026) and static analysis for software debloating (Song et al., 2025). The paper does not propose new cryptography or a validation and verification methodology; its checking stage is an implementation-level set of invariants attached to its design goals.

I declare the following:

- **Single author.** This manuscript is the work of a single author, Jongjae Lee, Independent Researcher, Seoul, Republic of Korea (ORCID 0009-0001-2693-1482). As an independent researcher I have no institutional affiliation or institutional e-mail address; please use privat@naver.com for correspondence.
- **Original and not under consideration elsewhere.** This manuscript is original, has not been published elsewhere, and is not under consideration by another journal. The same manuscript has not been submitted to any other journal.
- **Companion manuscripts.** Two companion manuscripts are under review elsewhere: one on guarded key transition for live databases (companion A) and one on policy-aware tiered re-wrapping and on-chain crypto-shredding (companion B). This manuscript addresses the offline, air-gapped migration toolchain and reports no overlapping results; the experimental datasets, code paths and metrics are disjoint. No live-traffic, rollback, scheduling-optimality, cloud-KMS or on-chain results are reported here.
- **Conflict of interest.** The author has prepared a business plan for a commercial version of the pipeline described here (Q-Migrate); no company funded or had any role in this research. The author declares no other conflicts of interest.
- **Funding.** This research received no specific grant from any funding agency in the public, commercial, or not-for-profit sectors.
- **Publication route.** The author intends to publish under the journal's standard subscription (non-open-access) route, for which no article publication charge applies; no open-access fee is requested.
- **Generative AI.** During preparation of this work the author used Claude (Anthropic) to assist with drafting, revising and language-editing the manuscript and with cross-checking reported values against the result files. The author reviewed and edited the content and takes full responsibility for it.

All code, data, tests and SHA-256 manifests are available at https://github.com/leeyonsei78/qmigrate_poc, frozen at tag `artifact-v1` (artifact snapshot commit `8973691`); the submission package is in `paper/spe/` on branch `paper/spe-submission`.

Thank you for your consideration.

Sincerely,
Jongjae Lee
Independent Researcher, Seoul, Republic of Korea
ORCID: 0009-0001-2693-1482
privat@naver.com
