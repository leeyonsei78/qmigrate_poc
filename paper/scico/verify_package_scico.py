#!/usr/bin/env python3
"""Verify the paper/scico Science of Computer Programming (Elsevier) submission package (offline).

Checks
  1. Package files exist (manuscript md/docx/pdf, source, references, Highlights md/docx/txt,
     title page, Figure 1 png/pdf/svg, cover letter, declarations, checklist, claims,
     ablation script/results, repeats, this script).
  2. SCICO form checks (Elsevier Guide for Authors): abstract <= 250 words (unstructured),
     keywords 1-7, title has no "verified", single author "Jongjae Lee", affiliation
     "Independent Researcher", no Yonsei; article type line names Science of Computer Programming.
  3. Highlights: 3-5 bullets, each <= 85 characters including spaces (md, txt and docx).
  4. Table captions 1..16 in order; Fig. 1 caption present; Figure 1 PNG is 300 dpi.
  5. PDF page count reported (38); DOCX contains 24 tables and an embedded image.
  6. No submission-trace tokens from prior venues in any package text file (markdown, docx XML,
     pdf text, json, py) or the repository working tree. Bibliographic journal abbreviations in
     the reference list (Autom. Softw. Eng., Softw. Pract. Exp., Inf. Softw. Technol.) and the one
     publisher name "Springer, Cham" in a cited CRYPTO proceedings entry are counted and reported
     separately as literature citations, not traces.
  7. Elsevier numbered reference list: entries [1]..[N] in order of first appearance, every entry
     in references_scico.json, every reference cited in text, every [n] resolves, every entry has
     an https://doi.org/ link or URL (companion manuscripts under review excepted), no residual
     {{cite:...}} tokens, no author-date citations, no AMA "doi:" strings.
  8. >= 3 Science of Computer Programming articles cited (7 expected).
  9. Every claim in claims.json (181) resolves to the stated value in the committed artifact and
     its formatted value appears in the manuscript.
 10. AI declaration: the section "Declaration of generative AI and AI-assisted technologies in the
     manuscript preparation process" immediately precedes "## References" and carries the Elsevier
     standard wording; Section 5.5 "Use of AI tools" present; single-anonymized review (author
     block, ORCID and e-mail present; no anonymised variant needed).
 11. Recompute the extended-language scan and pytest collection (67 tests).
 12. Verify SHA-256 manifests (poc/audit_manifest.sha256, poc/repro_manifest.json).
 13. Recompute the 3-repeat summary from the six raw run JSONs in paper/scico/repeats.
 14. Re-run paper/scico/ablation_sensitivity.py and confirm ablation_results.json is byte-identical
     and its values appear in the manuscript.
 15. E4 public-data evaluation tokens and scanner-withdrawal wording (Section 6.5, Table 13),
     cross-checked against the E4 summary JSON files when present.

Usage:  python paper/scico/verify_package_scico.py
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import statistics
import subprocess
import sys
from pathlib import Path

SCICO_DIR = Path(__file__).resolve().parent
DEFAULT_ROOT = SCICO_DIR.parents[1]

# Submission-process traces of prior venues (journal names full form, package paths, file names,
# submission-system words). Abbreviated journal names inside the reference list are literature.
TRACE_RE = [
    r"Automated Software Engineering",
    r"Software: Practice and Experience",
    r"Information and Software Technology",
    r"Journal of Systems and Software",
    r"\bASE\b",
    r"\bSPE\b",
    r"\bIST\b",
    r"\bJSS\b",
    r"\bCOSE\b",
    r"sn-jnl",
    r"paper/ase",
    r"paper/spe",
    r"paper/ist",
    r"q3-submission",
    r"verify_package_ase",
    r"verify_package_spe",
    r"checklist_ase",
    r"checklist_spe",
    r"manuscript_ase",
    r"manuscript_spe",
    r"manuscript_ist",
    r"cover_letter_ase",
    r"cover_letter_spe",
    r"declarations_ase",
    r"declarations_spe",
    r"title_page_ase",
    r"title_page_spe",
    r"references_ase",
    r"references_spe",
    r"build_ase_docx",
    r"build_spe_docx",
    r"ablation_sensitivity_ase",
    r"Original Paper \(Automated",
    r"Original Paper \(Springer",
    r"ScholarOne",
    r"INFSOF-D",
    r"JSSOFTWARE-D",
    r"COSE-D",
    r"Yonsei",
    r"연세",
]
# Journal-name fragments that remain only inside bibliographic reference entries (literature).
BIBLIO_RE = {
    "Autom. Softw. Eng.": "ASE literature",
    "Softw. Pract. Exp.": "SPE literature",
    "Inf. Softw. Technol.": "IST literature",
    "J. Syst. Softw.": "JSS literature",
}
TEXT_FILES = [
    "manuscript_scico.md",
    "manuscript_scico_source.md",
    "highlights_scico.md",
    "highlights_scico.txt",
    "title_page_scico.md",
    "cover_letter_scico.md",
    "declarations_scico.md",
    "checklist_scico_R-S1_R-P4.md",
    "README.md",
    "references_scico.json",
    "claims.json",
    "ablation_results.json",
    "ablation_sensitivity.py",
    "build_scico_docx.py",
    "make_figure1.py",
]
SCICO_REF_N = 68
SCICO_ARTICLES_MIN = 3
SCICO_ARTICLES_EXPECTED = 7
PDF_PAGES_EXPECTED = 38
DOCX_TABLES_EXPECTED = 24
CLAIM_N = 181


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def resolve(doc, path: str):
    cur = doc
    for token in path.split("."):
        m = re.match(r"^([^\[\]]+)(?:\[name=([^\]]+)\])?$", token)
        if not m:
            raise KeyError(f"bad token {token!r} in {path}")
        key, sel = m.group(1), m.group(2)
        if not isinstance(cur, dict) or key not in cur:
            raise KeyError(f"{key!r} missing in {path}")
        cur = cur[key]
        if sel is not None:
            cur = next(x for x in cur if x.get("name") == sel)
    return cur


def render(value, fmt):
    if fmt is None:
        return str(value)
    if fmt == "+{}":
        return "+" + str(value)
    return fmt.format(value)


def close(a, b) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return abs(float(a) - float(b)) <= 1e-6 * max(1.0, abs(float(b)))
    return a == b


def split_body_refs(md: str) -> tuple[str, str]:
    """Return (narrative body without the reference list, reference list block)."""
    i = md.index("## References")
    j = md.index("## Appendix A")
    return md[:i] + md[j:], md[i:j]


def main() -> int:
    root = DEFAULT_ROOT.resolve()
    poc = root / "poc"
    failures: list[str] = []
    passed: list[str] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        if ok:
            passed.append(name)
            print(f"PASS  {name}" + (f" — {detail}" if detail else ""))
        else:
            failures.append(f"{name}: {detail}")
            print(f"FAIL  {name} — {detail}")

    # 1. files
    for rel in [
        "manuscript_scico.md", "manuscript_scico.docx", "manuscript_scico.pdf",
        "manuscript_scico_source.md", "references_scico.json",
        "highlights_scico.md", "highlights_scico.docx", "highlights_scico.txt",
        "title_page_scico.md", "title_page_scico.docx",
        "cover_letter_scico.md", "cover_letter_scico.docx",
        "declarations_scico.md", "declarations_scico.docx",
        "checklist_scico_R-S1_R-P4.md", "claims.json", "ablation_sensitivity.py",
        "ablation_results.json", "make_figure1.py", "build_scico_docx.py", "verify_package_scico.py",
        "README.md",
        "figures/Figure1.png", "figures/Figure1.pdf", "figures/Figure1.svg",
        "repeats/summary.json",
    ]:
        check(f"file {rel}", (SCICO_DIR / rel).is_file(), str(SCICO_DIR / rel))

    manuscript = (SCICO_DIR / "manuscript_scico.md").read_text(encoding="utf-8")
    body_md, refs_block = split_body_refs(manuscript)

    # 2. form checks
    title = manuscript.splitlines()[0].lstrip("# ").strip()
    check("title has no 'verified'/'verification'", not re.search(r"verif", title, re.I), title)
    check("title carries the maintenance/automation framing",
          "Automating" in title and "Legacy Software Artifacts" in title, title)
    check("article type line names the SCICO Research Paper track",
          "**Article type:** Research Paper (Research Papers Track — Experimental software technology), *Science of Computer Programming*"
          in manuscript)
    m = re.search(r"## Abstract\s+(.*?)\*\*Keywords:\*\*\s*(.*?)\n", manuscript, re.S)
    check("abstract found", m is not None)
    abstract = ""
    if m:
        abstract = m.group(1).replace("**", "").strip()
        words = len(abstract.split())
        check("abstract <= 250 words (SCICO / Elsevier)", 150 <= words <= 250, f"{words} words")
        check("abstract has no 'verification'/'verified'", not re.search(r"verif", abstract, re.I), "clean")
        kws = [k.strip() for k in m.group(2).split(";") if k.strip()]
        check("keywords 1-7 (SCICO)", 1 <= len(kws) <= 7, f"{len(kws)} keywords")
        check("abstract mentions the automation framing",
              "automates cryptographic discovery, prioritisation, transformation and invariant checking" in abstract)
        check("abstract uses the maintenance/renovation framing",
              "maintenance and renovation of legacy software artifacts" in abstract)
    check("single author Jongjae Lee", "**Author:** Jongjae Lee" in manuscript)
    check("affiliation Independent Researcher", "Independent Researcher" in manuscript)
    check("author ORCID and e-mail shown (single-anonymized review)", "0009-0001-2693-1482" in manuscript
          and "privat@naver.com" in manuscript)
    check("no Yonsei affiliation", not re.search(r"Yonsei|연세", manuscript))

    # 3. Highlights
    hm = (SCICO_DIR / "highlights_scico.md").read_text(encoding="utf-8")
    hbul = [l.strip()[2:].strip() for l in hm.splitlines() if l.strip().startswith("- ")]
    check("Highlights: 3-5 bullets (SCICO / Elsevier)", 3 <= len(hbul) <= 5, f"{len(hbul)} bullets")
    check("Highlights: every bullet <= 85 characters",
          all(len(b) <= 85 for b in hbul), ", ".join(str(len(b)) for b in hbul))
    ht = (SCICO_DIR / "highlights_scico.txt").read_text(encoding="utf-8")
    htxt = [l.strip()[2:].strip() for l in ht.splitlines() if l.strip().startswith("- ")]
    check("Highlights txt mirrors the md bullets", htxt == hbul, f"{len(htxt)} bullets")
    check("Highlights carry the key public-data numbers",
          all(s in hm for s in ["30,000", "4,759", "1k to 100k", "accuracy claim withdrawn"]))
    try:
        from docx import Document
        hd = Document(str(SCICO_DIR / "highlights_scico.docx"))
        htext = "\n".join(p.text for p in hd.paragraphs)
        check("Highlights docx contains all five bullets",
              all(b in htext for b in hbul), f"{len(hbul)} bullets in docx")
    except Exception as exc:  # noqa: BLE001
        check("Highlights docx contains all five bullets", False, repr(exc))

    # 4. captions / figure
    caps = [int(x) for x in re.findall(r"\*\*Table (\d+)\.", manuscript)]
    check("table captions 1..16 in order", caps == list(range(1, 17)), f"{caps}")
    figs = [int(x) for x in re.findall(r"\*\*Fig\. (\d+)\*\*", manuscript)]
    check("Fig. 1 caption present", figs == [1], f"{figs}")
    try:
        from PIL import Image
        im = Image.open(SCICO_DIR / "figures" / "Figure1.png")
        dpi = im.info.get("dpi", (0, 0))[0]
        check("Figure1.png is 300 dpi", abs(float(dpi) - 300) < 1, f"{im.size}, dpi={dpi}")
    except Exception as exc:  # noqa: BLE001
        check("Figure1.png is 300 dpi", False, repr(exc))

    # 5. pdf pages / docx contents
    try:
        from pypdf import PdfReader
        pages = len(PdfReader(str(SCICO_DIR / "manuscript_scico.pdf")).pages)
        print(f"INFO  PDF pages = {pages}")
        check(f"PDF page count matches title page claim ({PDF_PAGES_EXPECTED})",
              pages == PDF_PAGES_EXPECTED, f"{pages} pages")
        pdf_text = "\n".join((pg.extract_text() or "") for pg in PdfReader(str(SCICO_DIR / "manuscript_scico.pdf")).pages)
    except Exception as exc:  # noqa: BLE001
        pdf_text = ""
        check("PDF readable", False, repr(exc))
    try:
        from docx import Document
        d = Document(str(SCICO_DIR / "manuscript_scico.docx"))
        ntab = len(d.tables)
        check(f"DOCX has {DOCX_TABLES_EXPECTED} tables (16 numbered captions incl. 4 Table 13 and 4 Table 14 panels + Appendix A map + Appendix C provenance)",
              ntab == DOCX_TABLES_EXPECTED, f"{ntab} tables")
        xml = d.element.xml
        check("DOCX embeds an image", "<w:drawing>" in xml or "graphicData" in xml)
        docx_text = "\n".join(p.text for p in d.paragraphs) + "\n" + "\n".join(
            cell.text for t in d.tables for row in t.rows for cell in row.cells)
    except Exception as exc:  # noqa: BLE001
        docx_text = ""
        check("DOCX readable", False, repr(exc))

    # 6. submission-trace tokens in all package text files (incl. docx and pdf text)
    hits: list[str] = []
    for rel in TEXT_FILES:
        p = SCICO_DIR / rel
        if not p.is_file():
            continue
        text = p.read_text(encoding="utf-8", errors="ignore")
        for pat in TRACE_RE:
            if re.search(pat, text):
                hits.append(f"{rel}:{pat}")
    for pat in TRACE_RE:
        if re.search(pat, docx_text):
            hits.append(f"manuscript_scico.docx:{pat}")
        if re.search(pat, pdf_text):
            hits.append(f"manuscript_scico.pdf:{pat}")
    check("no submission-trace tokens (package text + docx + pdf)", not hits,
          ", ".join(hits[:20]) or "0 hits")
    check("no 'Springer' in the narrative body or metadata (bibliographic only)",
          "Springer" not in body_md and "Springer" not in docx_text.replace("Springer, Cham", ""),
          f"body hits = {body_md.count('Springer')}; docx non-ref hits = {docx_text.replace('Springer, Cham', '').count('Springer')}")
    check("no prior-venue token in the repository working tree (excluding .git, poc/repro_manifest.json, prior paper/ packages)",
          _repo_trace_clean(root)[0], _repo_trace_clean(root)[1])

    # bibliographic journal abbreviations counted, not forbidden
    ref_entries = [p.strip() for p in refs_block.split("\n\n") if p.strip().startswith("[")]
    bib_counts = {k: sum(1 for e in ref_entries if k in e) for k in BIBLIO_RE}
    print("INFO  reference entries =", len(ref_entries),
          "| bibliographic journals:", bib_counts,
          "| 'Springer, Cham' entries:", sum(1 for e in ref_entries if "Springer, Cham" in e))

    # 7. Elsevier numbered references
    refs_json = json.loads((SCICO_DIR / "references_scico.json").read_text(encoding="utf-8"))["refs"]
    check(f"references_scico.json has {SCICO_REF_N} entries", len(refs_json) == SCICO_REF_N, f"{len(refs_json)}")
    nums = []
    for e in ref_entries:
        mm = re.match(r"^\[(\d+)\] ", e)
        nums.append(int(mm.group(1)) if mm else None)
    check("numbered reference list [1]..[68] in order",
          nums == list(range(1, SCICO_REF_N + 1)), f"first={nums[:3]} last={nums[-3:]} n={len(nums)}")
    entries_by_text = {v["entry"]: k for k, v in refs_json.items()}
    stripped = [re.sub(r"^\[\d+\] ", "", e) for e in ref_entries]
    check("every reference entry matches references_scico.json",
          all(s in entries_by_text for s in stripped) and len(set(stripped)) == SCICO_REF_N,
          f"{sum(1 for s in stripped if s in entries_by_text)}/{SCICO_REF_N} match")
    check("every entry carries a DOI link or URL (companion manuscripts excepted)",
          not [e[:40] for e in ref_entries if ("https://doi.org/" not in e and "http" not in e
                                               and "Companion manuscript" not in e)])
    check("no AMA 'doi:' strings left in references",
          not any(re.search(r"\bdoi:10\.", e) for e in ref_entries))
    check("no unresolved {{cite:...}} tokens", "{{cite:" not in manuscript)
    check("no author-date citations remain (e.g. 'et al. 2024' or '{{cite}}' style)",
          not re.search(r"et al\. (19|20)\d\d", body_md)
          and not re.search(r"\((?:[A-Z][A-Za-zÀ-ž'\-]+(?: et al\.| and [A-Z][A-Za-zÀ-ž'\-]+)?)\s(?:19|20)\d\d[a-z]?\)", body_md),
          "clean")
    cited: set[int] = set()
    for mm in re.finditer(r"\[(\d+(?:[,\u2013]\d+)*)\]", body_md):
        for part in mm.group(1).split(","):
            if "\u2013" in part:
                a, b = part.split("\u2013")
                cited.update(range(int(a), int(b) + 1))
            else:
                cited.add(int(part))
    check("every in-text [n] resolves to the numbered list (1..68)",
          cited and min(cited) >= 1 and max(cited) <= SCICO_REF_N, f"min={min(cited)} max={max(cited)}")
    check("every reference [n] is cited in text",
          cited == set(range(1, SCICO_REF_N + 1)),
          f"uncited={sorted(set(range(1, SCICO_REF_N + 1)) - cited)}")
    scico_refs = [e for e in ref_entries if "Sci. Comput. Program." in e]
    check(f">= {SCICO_ARTICLES_MIN} Science of Computer Programming articles cited (R-F1)",
          len(scico_refs) >= SCICO_ARTICLES_MIN,
          f"{len(scico_refs)} (expected {SCICO_ARTICLES_EXPECTED}): " +
          ", ".join(re.findall(r"10\.1016/j\.scico\.[0-9.]+", " ".join(scico_refs))))
    check(f"Science of Computer Programming articles = {SCICO_ARTICLES_EXPECTED} (6 recent + Veerman 2005)",
          len(scico_refs) == SCICO_ARTICLES_EXPECTED)
    for doi in ["10.1016/j.scico.2026.103535", "10.1016/j.scico.2023.102978",
                "10.1016/j.scico.2024.103210", "10.1016/j.scico.2023.103073",
                "10.1016/j.scico.2024.103134", "10.1016/j.scico.2023.103046",
                "10.1016/j.scico.2005.01.001"]:
        if doi not in manuscript:
            check(f"SCICO DOI present {doi}", False)
    check("all 7 SCICO DOIs present in the reference list", all(
        doi in manuscript for doi in ["10.1016/j.scico.2026.103535", "10.1016/j.scico.2023.102978",
                                      "10.1016/j.scico.2024.103210", "10.1016/j.scico.2023.103073",
                                      "10.1016/j.scico.2024.103134", "10.1016/j.scico.2023.103046",
                                      "10.1016/j.scico.2005.01.001"]))

    # 8. claims
    claims = json.loads((SCICO_DIR / "claims.json").read_text(encoding="utf-8"))
    cpass = cfail = 0
    for c in claims["claims"]:
        try:
            doc = json.loads((root / c["file"]).read_text(encoding="utf-8"))
            val = resolve(doc, c["path"])
            if c.get("aggregate") == "len":
                val = len(val)
            elif c.get("aggregate") == "count_true":
                field = c["field"]
                val = sum(1 for item in val if resolve(item, field))
            if "expect" in c and not close(val, c["expect"]):
                raise AssertionError(f"expected {c['expect']!r}, artifact has {val!r}")
            if c.get("check_render", True):
                rendered = render(val, c.get("format"))
                if rendered not in manuscript:
                    raise AssertionError(f"rendered value {rendered!r} not found in manuscript")
            for s in c.get("must_appear", []):
                if s not in manuscript:
                    raise AssertionError(f"required text {s!r} not found in manuscript")
            cpass += 1
        except Exception as exc:  # noqa: BLE001
            cfail += 1
            failures.append(f"claim {c.get('id')}: {exc}")
            print(f"FAIL  claim {c.get('id')} — {exc}")
    check(f"claim-to-artifact mapping ({CLAIM_N} claims)", cfail == 0 and cpass == CLAIM_N,
          f"{cpass} claims pass, {cfail} fail")
    extra_fail = 0
    for block in claims["extra_text_checks"]:
        for s in block["strings"]:
            if s not in manuscript:
                extra_fail += 1
                failures.append(f"extra text {block['id']}: {s!r} missing")
    check("extra text checks", extra_fail == 0)

    # 9. AI declaration and statements
    ai_head = "## Declaration of generative AI and AI-assisted technologies in the manuscript preparation process"
    check("Elsevier AI declaration heading present", ai_head in manuscript)
    if ai_head in manuscript:
        after = manuscript[manuscript.index(ai_head) + len(ai_head):].lstrip()
        check("AI declaration is the section immediately before References",
              after.startswith("During the preparation of this work the author used Claude (Anthropic)")
              and "## References" in after and after.index("## References") < 600,
              after[:80].replace("\n", " "))
    check("AI declaration has the Elsevier responsibility wording",
          "takes full responsibility for the content of the published article" in manuscript)
    check("Use of AI tools section present in Section 5.5",
          "### 5.5 Use of AI tools" in manuscript and "Claude (Anthropic)" in manuscript
          and "OpenCode and Claude Code" in manuscript)
    check("statements present: CRediT, competing interest, funding, ethics, data availability",
          all(s in manuscript for s in ["## CRediT authorship contribution statement",
                                        "## Declaration of competing interest", "## Funding",
                                        "## Ethics statement", "## Data availability",
                                        "## Related manuscripts"]))
    check("title page has author, ORCID, e-mail, keywords, word count (247 words)",
          all(s in (SCICO_DIR / "title_page_scico.md").read_text(encoding="utf-8")
              for s in ["Jongjae Lee", "0009-0001-2693-1482", "privat@naver.com", "Keywords", "247 words"]))
    check("README documents single-anonymized review (no anonymised variant needed)",
          "single-anonymized" in (SCICO_DIR / "README.md").read_text(encoding="utf-8")
          .lower().replace("single anonymized", "single-anonymized"))
    check("no prior-venue checklist name in package", not any(
        "checklist_ase" in (SCICO_DIR / f).read_text(encoding="utf-8", errors="ignore")
        for f in TEXT_FILES if (SCICO_DIR / f).is_file()))

    # 10. word counts
    word_total = len(manuscript.split())
    word_norefs = len(manuscript[:manuscript.index("## References")].split())
    print(f"INFO  words: total = {word_total}, excluding references = {word_norefs}")
    check("word counts reported (total / excluding references)", word_total > 15000 and word_norefs > 14000,
          f"{word_total} / {word_norefs}")

    # 10b. E4 public-data evaluation values (Section 6.5, Table 13) and scanner-claim withdrawal
    e4_tokens = [
        "6.5 Public-data evaluation (E4)", "Table 13. Public-data evaluation (E4",
        "d4f92f34a1114cf876f2821c18b67d00f1fe67ae76d329cc6e804cfe93e5d42f",
        "30f6c8db28e7df5bc32dcce30cbec87d4e560b1822da2990622b29f6a6a5f095",
        "f5385cbb54bbebf7196389109c6b0621faab0c304e3702548165e71c84aede8b",
        "4,759", "74.5%", "67.4%", "20.9%", "4.7%", "99.81%", "28,489",
        "10,000/10,000", "30,000/30,000", "+124.44%", "4.7878 s", "0.0283 s", "0.64%", "0.479 ms", "363.3 MB",
        "3.967 s", "36.323 s", "375.319 s", "245–275 records/s", "47–50 MB",
        "78.0%", "83.0%", "63.0%", "61.0%", "51.9%", "0/96", "47 of 77", "96 of 185",
        "68.9–85.0%", "74.5–89.1%", "53.2–71.8%", "44.7–59.0%",
        "did not meet pre-registered thresholds", "rule-based reference implementation",
        "CCADB certificate list", "UCI Online Retail dataset",
    ]
    miss_e4 = [s for s in e4_tokens if s not in manuscript]
    check("E4 public-data values and scanner-withdrawal wording present (Section 6.5, Table 13)", not miss_e4,
          f"missing={miss_e4}" if miss_e4 else f"{len(e4_tokens)} tokens")
    e4_dir = root.parent / "documents" / "qmigrate_public_eval_20261231"
    if e4_dir.is_dir():
        try:
            p1 = json.loads((e4_dir / "p1_code_summary.json").read_text(encoding="utf-8"))
            p1b = json.loads((e4_dir / "p1b_rules_summary.json").read_text(encoding="utf-8"))
            p1c = json.loads((e4_dir / "p1c_rules_summary.json").read_text(encoding="utf-8"))
            expect = {
                "P1 precision %": (f"{p1['primary']['precision']['precision'] * 100:.1f}%", "78.0%"),
                "P1 recall": (f"{p1['primary']['recall']['detected']}/{p1['primary']['recall']['usages_total']}", "0/96"),
                "P1b precision %": (f"{p1b['validation']['precision']['precision'] * 100:.1f}%", "83.0%"),
                "P1b recall %": (f"{p1b['validation']['recall']['recall'] * 100:.1f}%", "61.0%"),
                "P1c precision %": (f"{p1c['validation']['precision']['precision'] * 100:.1f}%", "63.0%"),
                "P1c recall %": (f"{p1c['validation']['recall']['recall'] * 100:.1f}%", "51.9%"),
                "P1b recall wilson": ("{:.1f}–{:.1f}%".format(p1b['validation']['recall']['recall_wilson95'][0] * 100, p1b['validation']['recall']['recall_wilson95'][1] * 100), "49.9–71.2%"),
                "P1c precision wilson": ("{:.1f}–{:.1f}%".format(p1c['validation']['precision']['precision_wilson95'][0] * 100, p1c['validation']['precision']['precision_wilson95'][1] * 100), "53.2–71.8%"),
            }
            bad_e4 = [k for k, (got, want) in expect.items() if got != want or want not in manuscript]
            check("E4 scanner summary JSON matches the manuscript values (P1/P1b/P1c)", not bad_e4,
                  f"mismatch={bad_e4}" if bad_e4 else f"{len(expect)} values")
        except Exception as exc:  # noqa: BLE001
            check("E4 scanner summary JSON matches the manuscript values (P1/P1b/P1c)", False, repr(exc))
    else:
        print(f"INFO  E4 summary directory not found at {e4_dir}; JSON cross-check skipped")

    # 11. recomputed scan / pytest collection
    if str(poc) not in sys.path:
        sys.path.insert(0, str(poc))
    try:
        spec = importlib.util.spec_from_file_location("qmigrate_scanner_scico_verify", poc / "src" / "scanner.py")
        scanner = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = scanner
        spec.loader.exec_module(scanner)  # type: ignore[union-attr]
        ext = scanner.scan_fixtures(poc / "fixtures", include_extended_languages=True)["qmigrate_summary"]
        expected_ext = {
            "files_scanned_count": 14, "components_total": 33, "occurrences_total": 42,
            "quantum_vulnerable_occurrences": 26, "classically_weak_occurrences": 16,
        }
        got = {k: ext.get(k) for k in expected_ext}
        check("extended scan recomputation", got == expected_ext, f"{got}")
    except Exception as exc:  # noqa: BLE001
        check("extended scan recomputation", False, repr(exc))
    try:
        out = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q"],
                             cwd=str(poc), capture_output=True, text=True, timeout=120)
        text = out.stdout + out.stderr
        cm = re.search(r"(\d+) tests? collected", text)
        collected = int(cm.group(1)) if cm else None
        check("pytest collection == 67", collected == 67, f"collected {collected}")
    except Exception as exc:  # noqa: BLE001
        check("pytest collection == 67", False, repr(exc))

    # 12. manifests
    tracked_proc = subprocess.run(["git", "ls-files"], cwd=str(poc), capture_output=True, text=True)
    tracked = set(tracked_proc.stdout.split()) if tracked_proc.returncode == 0 else set()
    manifest_path = poc / "audit_manifest.sha256"
    manifest_lines = [l for l in manifest_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    bad, skipped = [], []
    for line in manifest_lines:
        digest, rel = line.split(None, 1)
        rel = rel.strip()
        target = poc / rel
        if not target.is_file():
            (skipped if tracked and rel not in tracked else bad).append(rel)
        elif sha256_file(target) != digest:
            bad.append(rel)
    check("audit_manifest.sha256 verifies (tracked files)", not bad,
          f"{len(manifest_lines) - len(skipped)} checked, {len(skipped)} generated-not-in-git skipped, bad={bad}")
    repro = json.loads((poc / "repro_manifest.json").read_text(encoding="utf-8"))
    bad2 = []
    for rel, digest in repro.get("output_sha256", {}).items():
        target = poc / rel
        if target.is_file() and sha256_file(target) != digest:
            bad2.append(rel)
    check("repro_manifest.json output hashes verify (present files)", not bad2, f"bad={bad2}")

    # 13. 3-repeat summary recomputation
    repeats_dir = SCICO_DIR / "repeats"
    req = ["summary.json"] + [f"bench_10k_run{i}.json" for i in (1, 2, 3)] + [
        f"signing_benchmark_run{i}.json" for i in (1, 2, 3)]
    missing = [f for f in req if not (repeats_dir / f).is_file()]
    check("3-repeat files present (summary + 3 batch + 3 signing JSON)", not missing,
          f"missing={missing}" if missing else f"{len(req)} files")
    try:
        summary = json.loads((repeats_dir / "summary.json").read_text(encoding="utf-8"))
        bruns = [json.loads((repeats_dir / f"bench_10k_run{i}.json").read_text(encoding="utf-8")) for i in (1, 2, 3)]
        sruns = [json.loads((repeats_dir / f"signing_benchmark_run{i}.json").read_text(encoding="utf-8")) for i in (1, 2, 3)]
        check("all 3 batch runs: 10,000/10,000 SHA-256",
              all(r["integrity"]["sha256_matches"] == 10000 and r["integrity"]["sha256_mismatches"] == 0 for r in bruns))
        check("all 3 batch runs: zero network attempts",
              all(r["offline"]["network_attempts_blocked"] == 0 and r["offline"]["network_calls_allowed"] == 0 for r in bruns))

        def iqr_stats(vals):
            q = statistics.quantiles(vals, n=4, method="inclusive")
            return {"median": statistics.median(vals), "q1": q[0], "q3": q[2],
                    "iqr": q[2] - q[0], "min": min(vals), "max": max(vals)}

        def dig(doc, path):
            cur = doc
            for key in path.split("."):
                cur = cur[key]
            return float(cur)

        bench_paths = {
            "total_seconds": "performance.total_seconds",
            "records_per_second": "performance.records_per_second",
            "latency_p50_ms": "performance.latency_ms.p50",
            "latency_p95_ms": "performance.latency_ms.p95",
            "latency_p99_ms": "performance.latency_ms.p99",
            "max_rss_mb": "memory.max_rss_mb",
            "rss_delta_mb": "memory.rss_delta_mb",
            "storage_increase_bytes": "storage.increase_bytes",
            "storage_increase_percent": "storage.increase_percent",
            "sha256_matches": "integrity.sha256_matches",
            "network_attempts_blocked": "offline.network_attempts_blocked",
        }
        sign_paths = {
            "ecdsa_p256_der_bytes": "measurement.signature_bytes.ecdsa_p256_der",
            "ml_dsa_65_bytes": "measurement.signature_bytes.ml_dsa_65",
            "hybrid_packed_bytes": "measurement.signature_bytes.hybrid_packed",
            "ecdsa_verify_p50_ms": "measurement.latency_ms.ecdsa_verify_p50",
            "ml_dsa_verify_p50_ms": "measurement.latency_ms.ml_dsa_verify_p50",
            "ml_dsa_verify_p95_ms": "measurement.latency_ms.ml_dsa_verify_p95",
            "ml_dsa_verify_p99_ms": "measurement.latency_ms.ml_dsa_verify_p99",
            "hybrid_verify_p50_ms": "measurement.latency_ms.hybrid_verify_p50",
            "hybrid_verify_p95_ms": "measurement.latency_ms.hybrid_verify_p95",
            "hybrid_verify_p99_ms": "measurement.latency_ms.hybrid_verify_p99",
            "ml_dsa_sign_p50_ms": "measurement.latency_ms.ml_dsa_sign_p50",
        }
        bad_stats = []
        for key, path in bench_paths.items():
            rec = iqr_stats([dig(r, path) for r in bruns])
            ref = summary["bench_10k"]["metrics"][key]
            if any(abs(rec[k] - ref[k]) > 1e-9 * max(1.0, abs(ref[k])) for k in rec):
                bad_stats.append(f"bench_10k.{key}")
        for key, path in sign_paths.items():
            rec = iqr_stats([dig(r, path) for r in sruns])
            ref = summary["signing"]["metrics"][key]
            if any(abs(rec[k] - ref[k]) > 1e-9 * max(1.0, abs(ref[k])) for k in rec):
                bad_stats.append(f"signing.{key}")
        check("summary.json medians/IQRs recompute from the 6 raw run JSONs", not bad_stats,
              f"{len(bench_paths) + len(sign_paths)} metrics match" if not bad_stats else f"mismatch: {bad_stats}")
    except Exception as exc:  # noqa: BLE001
        check("3-repeat summary self-consistency", False, repr(exc))

    # 14. ablation script determinism and value presence
    try:
        before = (SCICO_DIR / "ablation_results.json").read_text(encoding="utf-8")
        subprocess.run([sys.executable, str(SCICO_DIR / "ablation_sensitivity.py")],
                       cwd=str(root), capture_output=True, text=True, timeout=180, check=True)
        after = (SCICO_DIR / "ablation_results.json").read_text(encoding="utf-8")
        check("ablation_results.json is deterministic (re-run byte-identical)", before == after)
        need = ["30.23", "30.30", "30.46", "30.41", "37.50", "1.002", "0.944", "0.833", "1.241",
                "−0.389", "42.86%", "17.14%", "14.29%", "11.43%", "8.57%", "2.86%",
                "45.71%", "31.43%", "77.14%", "4,188", "8,648", "17,568", "88,928",
                "4,348", "8,968", "18,208", "92,128"]
        misses = [s for s in need if s not in manuscript]
        check("ablation values appear in manuscript", not misses, f"missing={misses}" if misses else f"{len(need)} tokens")
        ab = json.loads(after)
        va = {v["variant"][:2]: v for v in ab["A_prioritisation_sensitivity"]["variants"]}
        ok = (abs(va["V0"]["weighted_completion_weight_ms"] - 30.2309) < 0.01
              and va["V4"]["ratio_vs_baseline"] == 1.2405
              and ab["D_size_overhead_sensitivity"]["break_even_payload_bytes"]["10pct"]["mlkem_payload_bytes"] == 8648)
        check("ablation JSON values match manuscript claims", ok)
    except Exception as exc:  # noqa: BLE001
        check("ablation script re-run", False, repr(exc))

    print()
    print(f"RESULT: {len(passed)} checks passed, {len(failures)} failed")
    if failures:
        print("Failures:")
        for f in failures:
            print(" -", f)
        return 1
    return 0


def _repo_trace_clean(root: Path) -> tuple[bool, str]:
    """Scan the working tree text files for prior-venue submission-trace tokens.

    Excludes .git, the sealed artifact metadata poc/repro_manifest.json, the prior package trees
    (paper/ase, paper/spe — kept unmodified on this branch) and the verifiers that carry the
    pattern list themselves.
    """
    bad = []
    exts = {".md", ".json", ".py", ".txt", ".ps1", ".sha256"}
    skip_files = {"poc/repro_manifest.json", "paper/ase/verify_package_ase.py",
                  "paper/spe/verify_package_spe.py", "paper/scico/verify_package_scico.py"}
    for p in root.rglob("*"):
        if not p.is_file() or ".git" in p.parts:
            continue
        if p.suffix.lower() not in exts:
            continue
        rel = p.relative_to(root).as_posix()
        if rel in skip_files or rel.startswith("paper/ase/") or rel.startswith("paper/spe/") or rel.startswith("scratch_"):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except Exception:  # noqa: BLE001
            continue
        for pat in TRACE_RE:
            if re.search(pat, text):
                bad.append(f"{rel}:{pat}")
    return (not bad, "0 hits" if not bad else ", ".join(bad[:10]))


if __name__ == "__main__":
    raise SystemExit(main())
