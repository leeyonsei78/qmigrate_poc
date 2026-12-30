# paper/spe — Software: Practice and Experience submission package

Manuscript: **"Offline Post-Quantum Record Migration in Air-Gapped Enterprises: Design, Implementation, and Invariant Checking of a Four-Stage Pipeline"**
Author: Jongjae Lee · Independent Researcher, Seoul, Republic of Korea · ORCID 0009-0001-2693-1482 · privat@naver.com
Artifact snapshot: commit `8973691` (tag `artifact-v1`) · submission branch `paper/spe-submission`

## Contents

| File | Role |
|---|---|
| `manuscript_spe_source.md` | Markdown source with `{{cite:key}}` tokens |
| `references_spe.json` | AMA reference strings keyed by citation key (54 entries, DOIs verified via Crossref on 2026-12-30) |
| `manuscript_spe.md` | Numbered manuscript (citations resolved to [n], AMA reference list appended) |
| `manuscript_spe.docx` | Word manuscript (A4, Times New Roman 11 pt, 2.54 cm margins, 15 tables, Figure 1 embedded) |
| `manuscript_spe.pdf` | PDF rendering (A4, Liberation Serif 11 pt) — **30 pages** |
| `figures/Figure1.png` / `.pdf` / `.svg` | Figure 1, architecture and pipeline diagram (PNG 300 dpi) |
| `make_figure1.py` | Regenerates Figure 1 |
| `cover_letter_spe.md` / `.docx` | Cover letter draft tailored to the SPE editors (single author, subscription `$0` route, not under consideration elsewhere) |
| `declarations_spe.md` / `.docx` | CRediT, conflict of interest, funding, ethics, related manuscripts, data/code availability, AI-use statement |
| `checklist_spe_R-S1_R-P4.md` | Pre-submission self-check against the R-S1~R-P4 gate checklist |
| `claims.json` | 181 claim-to-artifact mappings checked against the committed artifacts |
| `ablation_sensitivity.py` → `ablation_results.json` | Recomputed ablation and sensitivity analyses (Table 13) |
| `repeats/` | Three-repeat benchmark outputs (host B, 2026-12-23) carried unchanged from the sealed artifact: `summary.json` + 3 batch + 3 signing JSON |
| `pc_repeats.ps1`, `PC_RUN_GUIDE.md` | Windows repeat runner and run guide (paths point to `paper/spe/repeats`) |
| `verify_package_spe.py` | Offline package verification script |
| `build_spe_docx.py` | Builds the numbered markdown, DOCX and PDF |

## Measured form checks

- Abstract: **237 words** (limit 250) · Keywords: **7** (limit 7) · Tables: 15 · Figures: 1 · References: 54 (AMA)
- PDF: **30 pages** (limit 40 regular article, figures and tables included)
- SPE articles cited: **10** (2024–2026; DOIs `10.1002/spe.3336`, `.3331`, `.3368`, `.3400`, `.3357`, `.3411`, `.70062`, `.70083`, `.70003`, `.70136`)

## Build and verify (from the repository root)

```
python paper/spe/make_figure1.py          # regenerate Figure 1
python paper/spe/build_spe_docx.py        # resolve citations -> manuscript_spe.md, .docx, .pdf
python paper/spe/ablation_sensitivity.py  # recompute Table 13 -> ablation_results.json
python paper/spe/verify_package_spe.py    # offline verification of the whole package
```

## Notes

- All numbers in the manuscript are cross-checked against `poc/cbom.json`, `poc/audit_report.json`, `poc/out/bench_10k.json`, `poc/out/signing_benchmark.json` and `paper/spe/repeats/` by `verify_package_spe.py`.
- `poc/repro_manifest.json` is a sealed capture from 2026-12-23; its `git_branch` field records the branch name at capture time and is left untouched as artifact metadata.
- Remaining submission-screen checks (review anonymization policy, article type, non-OA route) are listed in `checklist_spe_R-S1_R-P4.md` §7.
