# paper/scico — Science of Computer Programming submission package

Manuscript: **"Automating Post-Quantum Migration of Legacy Software Artifacts: Design and Implementation of the Q-Migrate Four-Stage Pipeline for Air-Gapped Enterprises"**
Author: Jongjae Lee · Independent Researcher, Seoul, Republic of Korea · ORCID 0009-0001-2693-1482 · privat@naver.com
Journal: Science of Computer Programming (Elsevier, ISSN 0167-6423 / 1872-7964, JCR 2025 IF 1.6, Q3 COMPUTER SCIENCE, SOFTWARE ENGINEERING 90/128, SCIE; hybrid — subscription route = no APC, OA APC USD 2,600)
Submission portal: Editorial Manager `https://www.editorialmanager.com/scico/default.aspx` · Article type: Research Paper (Research Papers Track — Experimental software technology)
Branch: `paper/scico-submission` (cut from the Q3 revision commit `74abb34`, which carries the E4 public-data evaluation and the scanner-accuracy withdrawal) · Artifact snapshot: commit `8973691` (tag `artifact-v1`)

## Contents

| File | Role |
|---|---|
| `manuscript_scico_source.md` | Markdown source with `{{cite:key}}` tokens (resolved to Elsevier numbered citations `[n]`) |
| `references_scico.json` | Elsevier numbered reference entries keyed by citation key (68 entries: 61 converted from the Q3 author-date entries + 7 Science of Computer Programming articles added in the SCICO revision) |
| `manuscript_scico.md` | Resolved manuscript (numbered citations `[1]`–`[68]`, numbered reference list in citation order) |
| `manuscript_scico.docx` | Word manuscript (A4, Times New Roman 11 pt, 2.54 cm margins, 24 Word tables for 16 numbered captions, Fig. 1 embedded, author block present) — for the single-anonymized review route |
| `manuscript_scico.pdf` | PDF rendering (A4, Liberation Serif 10.6 pt) — **38 pages** |
| `highlights_scico.md/.docx/.txt` | **Highlights** (Elsevier requires a separate file: 5 bullets, at most 85 characters each — 84/66/63/63/75) |
| `title_page_scico.md/.docx` | Separate title page: title, author, affiliation, ORCID, corresponding e-mail, keywords, article type, metrics, CRediT, competing interest, review model |
| `figures/Figure1.png` / `.pdf` / `.svg` | Fig. 1, architecture and pipeline diagram (PNG 300 dpi) |
| `make_figure1.py` | Regenerates Fig. 1 |
| `cover_letter_scico.md` / `.docx` | Cover letter for the SCICO editors (scope quote, Experimental software technology positioning, E4 public-data summary, response to earlier desk feedback, companion boundary, subscription non-OA route, AI declaration summary) |
| `declarations_scico.md` / `.docx` | Statements and Declarations: CRediT, declaration of competing interest, funding, ethics, related manuscripts, data availability, Elsevier AI declaration |
| `checklist_scico_R-S1_R-P4.md` | Pre-submission self-check against the R-S1~R-P4 gate checklist (Korean) |
| `claims.json` | 181 claim-to-artifact mappings checked against the committed artifacts |
| `ablation_sensitivity.py` → `ablation_results.json` | Recomputed ablation and sensitivity analyses (Table 14) |
| `repeats/` | Three-repeat benchmark outputs (host B, 2026-12-23) carried unchanged from the sealed artifact: `summary.json` + 3 batch + 3 signing JSON (+ 3 result markdown files) |
| `verify_package_scico.py` | Offline package verification script (SCICO form, Highlights, numbered references, traces, claims, repeats, ablation, E4 public-data values) |
| `build_scico_docx.py` | Builds the resolved markdown, DOCX, PDF, Highlights, title page, cover letter and declarations |

## Measured form checks

- Abstract: **247 words** (SCICO limit: ≤ 250) · Keywords: **6** (limit: 1–7) · Highlights: **5 bullets** (3–5 required), 84 / 66 / 63 / 63 / 75 characters (≤ 85)
- Tables: 16 numbered captions (incl. the four Table 13 panels of the E4 public-data evaluation; 24 Word tables) · Figures: 1
- References: **68**, Elsevier numbered style in order of citation (57 DOIs resolve at Crossref/DataCite, 2026-12-31; 2 companion manuscripts under review; 9 URL-only sources); Science of Computer Programming articles cited: **7** (Veerman 2005; Ji et al. 2024; Arshad et al. 2024; Chondamrongkul and Sun 2023; Collet et al. 2025; Castiglioni et al. 2024; Xia et al. 2026)
- PDF: **38 pages** (A4) · main text Sections 1–8: 18,565 words · 19,553 words excluding the reference list · 22,133 words total
- Review model: **single anonymized** (journal website, model-extracted summary checked 2026-12-28: "The journal uses single anonymized peer review, typically with a minimum of two reviewers"; reviewer identities are anonymous, authors' identities are known to them) → the manuscript with the author block is the submission file; no anonymised variant is needed
- AI declaration: section "Declaration of generative AI and AI-assisted technologies in the manuscript preparation process" immediately before the References, Elsevier standard wording ("After using these tools, the author reviewed and edited the content as needed and takes full responsibility for the content of the published article")

## Build and verify (from the repository root)

Verification result at build time: **89 checks passed, 0 failed** (`verify_package_scico.py`), `pytest` 64 passed + 3 skipped without a SoftHSM2 token (67 collected), 57/57 reference DOIs resolved at Crossref/DataCite (2026-12-31).

```
python paper/scico/build_scico_docx.py        # resolve numbered citations -> manuscript md/docx/pdf, highlights, title page, cover letter, declarations
python paper/scico/ablation_sensitivity.py    # recompute Table 14 -> ablation_results.json
python paper/scico/verify_package_scico.py    # offline verification of the whole package
```

## Notes

- All numbers in the manuscript are cross-checked against `poc/cbom.json`, `poc/audit_report.json`, `poc/out/bench_10k.json`, `poc/out/signing_benchmark.json` and `paper/scico/repeats/` by `verify_package_scico.py`. The numeric content is unchanged from the Q3 revision commit `74abb34`: E4 public-data evaluation (Section 6.5, Table 13), scanner-accuracy claim withdrawn.
- `poc/repro_manifest.json` is a sealed capture from 2026-12-23; its `git_branch` field records the branch name at capture time and is left untouched as artifact metadata.
- Sources of the SCICO format rules: journalcompass SCICO page (publisher-website model-extracted summary, 2026-12-28: abstract ≤ 250 words, keywords 1–7, numbered references in order of citation, Highlights required, single anonymized review, AI declaration) and the Elsevier Guide for Authors conventions (3–5 highlight bullets of ≤ 85 characters, numbered square-bracket citations, "Declaration of generative AI and AI-assisted technologies in the manuscript preparation process" before the References). The ScienceDirect Guide for Authors page itself answered HTTP 302 to automated fetch on 2026-12-31; the live page should be re-read on the submission day (checklist §7).
- Elsevier accepts Word or LaTeX (`elsarticle`) submissions for this journal; this package ships DOCX/PDF renderings. No TeX toolchain is available in this environment, so an `elsarticle` LaTeX source was not produced.
- Submission route: Editorial Manager → Article type **Research Paper** → upload manuscript, Highlights, cover letter, figure, declarations → choose the **Subscription** publishing route (no APC). The final Submit is done by the author.
- The earlier journal packages in this repository are kept unmodified on this branch; the prior revision branch is unchanged.
