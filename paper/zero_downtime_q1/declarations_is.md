# Declarations

**Manuscript:** Guarded, auditable key transition for live databases: an executable state-machine procedure with crash-safe rollback

**Author:** Jongjae Lee, Independent Researcher, Seoul, Republic of Korea. ORCID: 0009-0001-2693-1482. E-mail: privat@naver.com

**Declaration of competing interest.** The author has prepared a business plan for a commercial version of the engine described here (Q-Migrate); no company funded or had any role in this research. The author declares no other competing interests.

**Funding.** This research did not receive any specific grant from funding agencies in the public, commercial, or not-for-profit sectors.

**CRediT authorship contribution statement.** Jongjae Lee: Conceptualization, Methodology, Software, Validation, Formal analysis, Investigation, Data curation, Visualization, Writing – original draft, Writing – review & editing.

**Declaration of generative AI and AI-assisted technologies in the manuscript preparation process.** During the preparation of this work the author used OpenCode and Claude Code (Anthropic) to run experiment and analysis scripts, and Claude Code to assist with drafting, revising and language-editing the manuscript and with cross-checking reported values against the result files. After using these tools, the author reviewed and edited the content as needed and takes full responsibility for the content of the published article.

**Related manuscripts.** Two companion manuscripts are derived from the same project and are disclosed here. (i) A companion manuscript on an offline four-stage pipeline for post-quantum migration in air-gapped enterprises (cryptographic inventory, prioritization, offline transformation and verification) is under review at *Information and Software Technology* (INFSOF-D-26-03294); it reports no live-database state transitions, crash recovery or bounded guard checking, and its code paths, datasets and metrics are disjoint from those reported here. (ii) A companion manuscript on tiered re-wrapping and on-chain crypto-shredding for long-term records is being prepared for a separate journal; it concerns scheduling and on-chain registry design, whereas this paper concerns online state transitions and rollback in live databases. The three manuscripts have no overlapping results.

**Data availability.** Code, run scripts, tests, raw result files and a SHA-256 manifest of all artifacts are available at https://github.com/leeyonsei78/qmigrate_poc (branch paper/is-submission; manuscript sources and results in paper/zero_downtime_q1/). Supplementary Material contains the complete statistics for every metric, the single reference run, the software key-operation baseline, the smoke run, reproduction commands and the guard and event definitions.
