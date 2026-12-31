# paper/ase — Automated Software Engineering submission package

Manuscript: **"Automating Post-Quantum Migration of Legacy Software Artifacts: Design and Implementation of the Q-Migrate Four-Stage Pipeline for Air-Gapped Enterprises"**
Author: Jongjae Lee · Independent Researcher, Seoul, Republic of Korea · ORCID 0009-0001-2693-1482 · privat@naver.com
Journal: Automated Software Engineering (Springer, ISSN 0928-8910 / 1573-7535, JCR 2025 IF 3.9, Q2 SE 37/128; hybrid, subscription route = no APC)
Artifact snapshot: commit `8973691` (tag `artifact-v1`) · Q3 revision branch `paper/q3-submission` (cut from `paper/ase-submission` @ `cd57f5a`; this revision adds the E4 public-data evaluation, Section 6.5 and Table 13, and withdraws the scanner-accuracy claim for public code)

## Contents

| File | Role |
|---|---|
| `manuscript_ase_source.md` | Markdown source with `{{cite:key}}` tokens (author-date) |
| `references_ase.json` | Springer author-date reference entries keyed by citation key (61 entries; 56 converted + 5 ASE papers; the CCADB and UCI Online Retail dataset entries were added in the Q3 revision) |
| `manuscript_ase.md` | Resolved manuscript (author-date citations, alphabetical reference list) |
| `manuscript_ase.docx` | Word manuscript, full version (A4, Times New Roman 11 pt, 2.54 cm margins, 16 numbered tables, Fig. 1 embedded, author block present) — for the single-blind review route |
| `manuscript_ase.pdf` | PDF rendering (A4, Liberation Serif 11 pt) — **37 pages** |
| `manuscript_ase_anonymised.md/.docx/.pdf` | Anonymised contingency version (author block, ORCID, e-mail, affiliation, repository URL and companion self-citations removed; 59 references) |
| `title_page_ase.md/.docx` | Separate title page: title, author, affiliation, ORCID, corresponding e-mail, keywords, metrics, CRediT |
| `figures/Figure1.png` / `.pdf` / `.svg` | Fig. 1, architecture and pipeline diagram (PNG 300 dpi) |
| `make_figure1.py` | Regenerates Fig. 1 |
| `cover_letter_ase.md` / `.docx` | Cover letter for the ASE editors (single author, subscription non-OA route, companion boundary, ASE scope, AI declaration summary) |
| `declarations_ase.md` / `.docx` | Statements and Declarations: CRediT, competing interests, funding, ethics, related manuscripts, data/code availability, AI-tool statement |
| `checklist_ase_R-S1_R-P4.md` | Pre-submission self-check against the R-S1~R-P4 gate checklist (Korean) |
| `claims.json` | 181 claim-to-artifact mappings checked against the committed artifacts |
| `ablation_sensitivity.py` → `ablation_results.json` | Recomputed ablation and sensitivity analyses (Table 13) |
| `repeats/` | Three-repeat benchmark outputs (host B, 2026-12-23) carried unchanged from the sealed artifact: `summary.json` + 3 batch + 3 signing JSON |
| `verify_package_ase.py` | Offline package verification script (author-date checks, traces, claims, repeats, ablation, E4 public-data values) |
| `build_ase_docx.py` | Builds the resolved markdown, DOCX and PDF for the full, anonymised, title-page, cover-letter and declarations documents |

## Measured form checks

- Abstract: **245 words** (ASE rule: 150–250) · Keywords: **6** (ASE rule: 4–6) · Tables: 16 numbered captions (incl. the four Table 13 panels of the E4 public-data evaluation) · Figures: 1
- References: **61** (Springer author–date, alphabetical, DOI links); ASE journal articles cited: **5** (Dakhama et al. 2025; Cai 2025; Lano and Siala 2024; Ayub et al. 2024; Sarkar 2024)
- PDF: **37 pages** (A4) · main text 19,396 words excluding the reference list (21,744 total)
- Prior-venue journal papers (cited as ordinary literature, abbreviated `Softw. Pract. Exp.` in the reference list): 10; none is used for venue-specific framing.

## Build and verify (from the repository root)

```
python paper/ase/build_ase_docx.py        # resolve citations -> manuscript md/docx/pdf, anonymised, title page, cover letter, declarations
python paper/ase/ablation_sensitivity.py  # recompute Table 13 -> ablation_results.json
python paper/ase/verify_package_ase.py    # offline verification of the whole package
```

## Notes

- All numbers in the manuscript are cross-checked against `poc/cbom.json`, `poc/audit_report.json`, `poc/out/bench_10k.json`, `poc/out/signing_benchmark.json` and `paper/ase/repeats/` by `verify_package_ase.py`.
- `poc/repro_manifest.json` is a sealed capture from 2026-12-23; its `git_branch` field records the branch name at capture time and is left untouched as artifact metadata.
- Review model: the journal's published Instructions for Authors (Springer Nature Link submission-guidelines page, archived 7 March 2026; the live page was still blank on 31 December 2026) state "This journal follows a single-blind reviewing procedure." The full manuscript is the file for that route; the anonymised version is a contingency.
- Submission format: the same Instructions state that manuscripts must be submitted in LaTeX using the Springer Nature LaTeX template with `\documentclass{sn-jnl}`. The DOCX/PDF in this package are the review-ready rendering; a `sn-jnl` LaTeX source has to be produced and compiled before upload if the submission system enforces the LaTeX requirement (see checklist §7).
- The journal's Editorial Manager page now redirects authors to Springer Nature's new submission site (`https://submission.nature.com/new-submission/10515/3`), which returned HTTP 404 on 2026-12-31.
- **Q3 revision (2026-12-31).** Branch `paper/q3-submission`. Section 6.5 and Table 13 report the pre-registered public-data evaluation (E4: CCADB 4,759 CA certificates, UCI Online Retail 10,000 records ×3, scale 1k–100k, scanner on public code P1/P1b/P1c). The abstract, contributions, Section 2.3, Sections 4.2, 6.2–6.4, 6.6–6.8, 7.1–7.2, 7.5–7.6, 8, Statements and Appendices A/C were revised; the scanner is described as a rule-based reference implementation and its accuracy claim on public code is withdrawn. A change list is in `documents/qmigrate_q3_revision_20261231/CHANGES.md` (workspace documents, outside the repository). Journal-specific formatting (reference style, section layout, template) is deferred until the Q3 journal is fixed; the package keeps the ASE-format layout for now.
