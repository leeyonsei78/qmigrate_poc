# Cover Letter

The Editors
Automated Software Engineering

Dear Editors,

I am pleased to submit the manuscript "Automating Post-Quantum Migration of Legacy Software Artifacts: Design and Implementation of the Q-Migrate Four-Stage Pipeline for Air-Gapped Enterprises" for consideration as an Original Paper in *Automated Software Engineering*.

The manuscript reports the design, implementation and evaluation of Q-Migrate, an automated four-stage software pipeline that moves long-lived enterprise records to post-quantum cryptography inside an air-gapped network. Automating this software-engineering task is difficult because the cryptographic artifacts to change are spread across source code, configuration, database schemas, stored records and certificates, and because every transformation must be shown not to corrupt the data it protects. Q-Migrate (i) builds a CycloneDX 1.6-based cryptography bill of materials (CBOM) with a deterministic, rule-based reference scanner, (ii) orders migration units with a harvest-now-decrypt-later-aware weighted shortest-processing-time heuristic, (iii) transforms records with ML-KEM-768 or hybrid X25519+ML-KEM-768 envelopes and ML-DSA-65 signatures under an explicit key lifecycle, and (iv) executes written invariant checks — plaintext SHA-256 equality, byte-identical payload ciphertexts, tamper tests and a hash-chained key audit log — and emits a manifest-sealed audit report. An offline wheelhouse, a socket-level egress guard, a static AST audit and a 67-test suite that includes a real SoftHSM2 PKCS#11 token path make the offline claim testable.

The evaluation combines synthetic fixtures with a pre-registered public-data evaluation. On the fixture estate the reference scanner finds 26 components across 35 occurrences (21 quantum-vulnerable) with 100% agreement to the fixture ground truth and zero false positives on a secure reference; 15/15 record checks, 12/12 byte-identical payload ciphertexts, 12/12 tamper detections and 9/9 post-rotation reads succeed; and a 10,000-record batch matches 10,000/10,000 SHA-256 values with 2.73% storage growth and zero network attempts (three repeats: median 93.39 s, IQR 0.40 s). On public data, 10,000 UCI Online Retail records migrated with 100% SHA-256 invariance in each of three repeats (30,000/30,000; storage +124.44%), 4,759 CCADB CA certificates were classified with 74.5% carrying legacy algorithms and 99.81% agreement to OpenSSL, and synthetic batches scaled linearly from 1k to 100k records. The scanner's accuracy on public code did not meet the pre-registered thresholds (precision 78.0% / recall 0/96 with the default rules; 83.0% / 61.0% and 63.0% / 51.9% with two extended rule sets); the manuscript reports this negative result and presents the scanner as a rule-based reference implementation.

The manuscript fits *Automated Software Engineering* because it concerns the automation of a complex software engineering task and the tools that construct, understand, adapt and check software artifacts. It connects directly to recent work in the journal: the use of automated tools to generate test inputs for system simulators (Dakhama et al. 2025), program synthesis for motion programs (Cai 2025), model-driven automation of software language translation (Lano and Siala 2024), static-analysis-based extraction and migration of smart-contract state (Ayub et al. 2024) and the agenda for automated quantum software engineering (Sarkar 2024). Relative to prior cryptographic discovery tools (CycloneDX 1.6, NIST IR 8589, BF-CBOM, QED, Cryptoscope, Calchas, S-CAG), the paper's contribution is an end-to-end automated pipeline that not only inventories but also transforms stored records and checks invariants on every stage, with an ablation and sensitivity analysis recomputed from committed artifacts and a reproducibility package that another team can rerun offline. The paper does not propose new cryptography; it is a software-engineering tool contribution.

I declare the following:

- **Single author.** This manuscript is the work of a single author, Jongjae Lee, Independent Researcher, Seoul, Republic of Korea (ORCID 0009-0001-2693-1482). As an independent researcher I have no institutional affiliation or institutional e-mail address; please use privat@naver.com for correspondence.
- **Original and not under consideration elsewhere.** This manuscript is original, has not been published elsewhere, and is not under consideration by another journal.
- **Companion manuscripts.** Two companion manuscripts are under review elsewhere: one on guarded key transition for live databases (companion A) and one on policy-aware tiered re-wrapping and on-chain crypto-shredding (companion B). This manuscript addresses the offline, air-gapped migration toolchain and reports no overlapping results; the experimental datasets, code paths and metrics are disjoint. No live-traffic, rollback, scheduling-optimality, cloud-KMS or on-chain results are reported here.
- **Competing interests.** The author has prepared a business plan for a commercial version of the pipeline described here (Q-Migrate); no company funded or had any role in this research. The author declares no other conflicts of interest.
- **Funding.** This research received no specific grant from any funding agency in the public, commercial, or not-for-profit sectors.
- **Publication route.** The author intends to publish under the journal's subscription publishing model, under which no article processing charge applies; no open-access fee is requested.
- **Use of AI tools.** During preparation of this work the author used Claude (Anthropic) to assist with drafting, revising and language-editing the manuscript and with cross-checking reported values against the result files, and used OpenCode and Claude Code to run experiment and analysis scripts. The author reviewed and edited the content and takes full responsibility for it. The use of AI tools is also documented in Section 5.5 of the manuscript, as the journal's policy on large language models requires.

All code, data, tests and SHA-256 manifests are available at https://github.com/leeyonsei78/qmigrate_poc, frozen at tag `artifact-v1` (artifact snapshot commit `8973691`); the submission package is in `paper/ase/` on branch `paper/q3-submission`.

Thank you for your consideration.

Sincerely,
Jongjae Lee
Independent Researcher, Seoul, Republic of Korea
ORCID: 0009-0001-2693-1482
privat@naver.com
