# Statements and Declarations (Automated Software Engineering submission)

**Manuscript:** "Automating Post-Quantum Migration of Legacy Software Artifacts: Design and Implementation of the Q-Migrate Four-Stage Pipeline for Air-Gapped Enterprises"
**Author:** Jongjae Lee, Independent Researcher, Seoul, Republic of Korea · ORCID 0009-0001-2693-1482 · privat@naver.com

## CRediT authorship contribution statement

Jongjae Lee: Conceptualization, Methodology, Software, Validation, Formal analysis, Investigation, Data curation, Visualization, Writing – original draft, Writing – review & editing.

## Competing interests

The author has prepared a business plan for a commercial version of the pipeline described here (Q-Migrate); no company funded or had any role in this research. The author declares no other conflicts of interest.

## Funding

This research did not receive any specific grant from funding agencies in the public, commercial, or not-for-profit sectors.

## Ethics approval and consent to participate

Not applicable. The study uses synthetic fixtures and two public research datasets (the CCADB certificate list and the UCI Online Retail dataset, CC BY 4.0); it involves no human participants and no real customer, policy or credential data.

## Related manuscripts

Two companion manuscripts are under review elsewhere: one on guarded, auditable key transition for live databases (companion A) and one on policy-aware tiered re-wrapping and on-chain crypto-shredding for long-term insurance records (companion B). They share only standard cryptographic primitives and envelope formats with this paper. This manuscript addresses the offline, air-gapped migration toolchain and reports no overlapping results; the experimental datasets, code paths and metrics are disjoint. This manuscript is original, has not been published elsewhere, and is not under consideration by another journal.

## Data and code availability

Code, run scripts, tests, fixtures, result files and SHA-256 manifests are available at https://github.com/leeyonsei78/qmigrate_poc, frozen at tag `artifact-v1` (artifact snapshot commit `8973691`); the manuscript package, the three-repeat benchmark outputs and the public-data revision are in `paper/ase/` on branch `paper/q3-submission`. The first-party fixtures and results are synthetic; no real customer, policy or credential data are included. The public-data evaluation used the CCADB certificate list (CCADB Data Usage Terms / CDLA-Permissive-2.0, attribution) and the UCI Online Retail dataset (DOI 10.24432/C5BW33, CC BY 4.0); the raw downloads are not redistributed, and their source URLs, byte sizes, row counts and SHA-256 digests are recorded in the provenance manifest `documents/qmigrate_public_eval_data_provenance_20261231.md`, together with the pre-registered protocol (SHA-256 `d4f92f34a1114cf876f2821c18b67d00f1fe67ae76d329cc6e804cfe93e5d42f`). All public-data result files are committed on the `exp/e4-*` branches listed in Appendix C of the manuscript. The PoC code and artifacts are released under the MIT License; the business-plan documents in the repository are internal planning documents and are not part of the research data.

## Use of AI tools (documented in Section 5.5 of the manuscript)

Claude (Anthropic) was used to assist with drafting, revising and language editing of the manuscript and with cross-checking reported values against the result files. OpenCode and Claude Code were used to run the experiment and analysis scripts. After using these tools, the author reviewed and edited the content as needed and takes full responsibility for the content of the article.

## Declaration of generative AI and AI-assisted technologies in the manuscript preparation process

During the preparation of this work the author used Claude (Anthropic) to assist with drafting, revising and language-editing the manuscript and with cross-checking reported values against the result files, and used OpenCode and Claude Code to run experiment and analysis scripts. After using these tools, the author reviewed and edited the content as needed and takes full responsibility for the content of the published article.
