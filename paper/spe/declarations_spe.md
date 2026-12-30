# Declarations (Software: Practice and Experience submission)

**Manuscript:** "Offline Post-Quantum Record Migration in Air-Gapped Enterprises: Design, Implementation, and Invariant Checking of a Four-Stage Pipeline"
**Author:** Jongjae Lee, Independent Researcher, Seoul, Republic of Korea · ORCID 0009-0001-2693-1482 · privat@naver.com

## CRediT authorship contribution statement

Jongjae Lee: Conceptualization, Methodology, Software, Validation, Formal analysis, Investigation, Data curation, Visualization, Writing – original draft, Writing – review & editing.

## Conflict of interest

The author has prepared a business plan for a commercial version of the pipeline described here (Q-Migrate); no company funded or had any role in this research. The author declares no other conflicts of interest.

## Funding

This research did not receive any specific grant from funding agencies in the public, commercial, or not-for-profit sectors.

## Ethics statement

Not applicable. The study uses synthetic fixtures only and involves no human participants or real customer data.

## Related manuscripts

Two companion manuscripts are under review elsewhere: one on guarded, auditable key transition for live databases (companion A) and one on policy-aware tiered re-wrapping and on-chain crypto-shredding for long-term insurance records (companion B). They share only standard cryptographic primitives and envelope formats with this paper. This manuscript addresses the offline, air-gapped migration toolchain and reports no overlapping results; the experimental datasets, code paths and metrics are disjoint. This manuscript is original, has not been published elsewhere, and is not under consideration by another journal.

## Data and code availability

Code, run scripts, tests, fixtures, result files and SHA-256 manifests are available at https://github.com/leeyonsei78/qmigrate_poc, frozen at tag `artifact-v1` (artifact snapshot commit `8973691`); the manuscript package and the three-repeat benchmark outputs are in `paper/spe/` on branch `paper/spe-submission`. All data are synthetic; no real customer, policy or credential data are included. The PoC code and artifacts are released under the MIT License; the business-plan documents in the repository are internal planning documents and are not part of the research data.

## Declaration of generative AI and AI-assisted technologies in the manuscript preparation process

During the preparation of this work the author used Claude (Anthropic) to assist with drafting, revising and language-editing the manuscript and with cross-checking reported values against the result files, and used OpenCode and Claude Code to run experiment and analysis scripts. After using these tools, the author reviewed and edited the content as needed and takes full responsibility for the content of the published article.
