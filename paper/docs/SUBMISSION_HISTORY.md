# Submission history — Q-Migrate live-database key transition manuscript

This file records the submission lineage of the manuscript **"Guarded, auditable key transition for live databases: an executable state-machine procedure with crash-safe rollback"** (solo author: Jongjae Lee, Independent Researcher). Each journal attempt lives on its own branch; see the branch column for the exact source of each package.

| Date (KST) | Journal (publisher) | Manuscript ID | Outcome |
|---|---|---|---|
| 2026-12-18 | Computers & Security (Elsevier) | `COSE-D-26-08410` (provisional `COSE-S-26-08781`) | Submitted. **2026-12-21 16:40 desk reject** — Editor-in-Chief Steven Furnell: COSE does not review papers where cryptography is the main topic (policy since 2006); returned without review, no resubmission restriction stated. |
| 2026-12-22 08:25 | Journal of Systems and Software (Elsevier) | `JSSOFTWARE-D-26-03807` | Submitted after software-evolution reframing (`paper/jss-rewrite` `860c985`). **2026-12-27 15:35 prescreening desk reject** — Editor Maleknaz Nayebi: outside the core scope of JSS and insufficient engagement with the relevant software engineering literature. The same notification included an Elsevier Transfer Your Manuscript suggestion (including Science of Computer Programming); **the transfer link is left untouched as a backup** and has not been used. |
| 2026-12-27 | Information Systems (Elsevier) | not assigned | **Preparation only — not submitted.** Reframed as a data-management contribution (dual-envelope records, checkpointed backfill, sealed-epoch cutover, crash-safe rollback, audit trail) with verified database-security, schema-evolution, dependability and runtime-verification literature added. Branch `paper/is-submission`, sources in `paper/zero_downtime_q1/manuscript_is.md`; upload bundle staged at `documents/is-upload-20261227/`. Intended route: subscription (`$0`, no APC), single-anonymized review. |

## Related manuscript from the same project (not a resubmission of this manuscript)

| Branch | Journal | Manuscript ID | Status | Boundary |
|---|---|---|---|---|
| `paper/ist-submission` (`1e61000`) | Information and Software Technology (Elsevier) | `INFSOF-D-26-03294` (provisional `INFSOF-S-26-03544`) | Submitted 2026-12-23 12:49; `Editor Received` confirmed 2026-12-25 | *From Cryptographic Inventory to Verified Migration: An Offline Four-Stage Pipeline for Post-Quantum Transition in Air-Gapped Enterprises* — offline CBOM/discovery, prioritization, offline transformation and verification for air-gapped estates. Disjoint code paths, datasets and metrics; disclosed in the Information Systems cover letter and declaration. |

## Branch map for this manuscript

- `paper/cose-rewrite` / `exp/cose-reposition` — COSE-era drafts and position artefacts (historical).
- `paper/jss-rewrite` (`860c985`) — JSS package: `manuscript_jss.md`, `highlights_jss.md`, `cover_letter_jss.md`, `supplementary_jss.md`, `out/*_jss.docx`. All experimental results (PostgreSQL 16 five-run summary, fault injection, bounded checker) originate here and are preserved verbatim on later branches.
- `paper/is-submission` — Information Systems package branched from `paper/jss-rewrite` `860c985`: `manuscript_is.md`, `highlights_is.md`, `cover_letter_is.md`, `declarations_is.md`, `out/*_is.docx`, `build_support_is.py`, and this file. `main`, `paper/jss-rewrite` and `paper/ist-submission` are not modified.

## Notes

- Desk-rejection lessons carried into the Information Systems version: (1) no new cryptographic primitive is claimed — RSA-2048-OAEP and ML-KEM-768 (FIPS 203) are standard inputs; the contribution is the data-management procedure, its guards, crash-safe rollback and auditability. (2) The gap section positions the work against database schema evolution (PRISM, *-schema versioning surveys, BullFrog, online schema-change tools), database encryption/key management (Bertino & Sandhu, Shmueli et al., CryptDICE, ProDB), dependability/fault injection (Avizienis et al., Hsueh et al.) and runtime verification (Leucker & Schallhart, Bartocci et al.). Every newly added reference was checked against Crossref/OpenAlex/publisher metadata on 2026-12-27.
- The gate report's candidate reference "Qiu et al., \*-HistEx (PVLDB 6(12), 2013)" could not be verified in Crossref, OpenAlex or web search and was therefore omitted.
- No new experiments were run and no numerical values were changed; all tables (1–12) are byte-identical to `paper/jss-rewrite` `860c985`.
