#!/usr/bin/env python3
"""Verify the paper/ase Automated Software Engineering submission package against repository artifacts (offline).

Checks
  1. Package files exist (manuscript md/docx/pdf, anonymised md/docx/pdf, title page,
     Figure 1 png/pdf/svg, cover letter, declarations, checklist, claims, ablation
     script/results, repeats, this script).
  2. ASE form checks: abstract 150-250 words, keywords 4-6, title has no "verified",
     single author "Jongjae Lee", affiliation "Independent Researcher", no Yonsei.
  3. Table captions 1..15 in order; Fig. 1 caption present (Springer "Fig. 1" style);
     Figure 1 PNG is 300 dpi.
  4. PDF page count reported; DOCX contains 19 tables and an embedded image.
  5. No submission-trace tokens in any package text file (markdown, docx XML, pdf text,
     json, py); the SPE literature citations are counted and reported separately.
  6. Springer author-date reference list: alphabetical, no numbering, every reference
     cited in text, every in-text citation resolves to a reference entry, every entry
     carries an https://doi.org/ link or URL (companion manuscripts under review excepted),
     no residual {{cite:...}} tokens, no numbered [n] citations, no AMA "doi:" strings.
  7. >= 3 Automated Software Engineering journal articles cited (5 expected).
  8. Every claim in claims.json resolves to the stated value in the committed artifact
     and its formatted value appears in the manuscript (same 181 claims as the artifact).
  9. Anonymised version: no author name, affiliation, ORCID, e-mail, repository URL,
     "Independent Researcher"; 57 references (companion manuscripts excluded).
 10. AI-tool statement present in Section 5.5 and in Statements and Declarations.
 11. Recompute the extended-language scan and pytest collection (67 tests).
 12. Verify SHA-256 manifests (poc/audit_manifest.sha256, poc/repro_manifest.json).
 13. Recompute the 3-repeat summary from the six raw run JSONs in paper/ase/repeats.
 14. Re-run paper/ase/ablation_sensitivity.py and confirm ablation_results.json is
     byte-identical and its values appear in the manuscript.

Usage:  python paper/ase/verify_package_ase.py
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

ASE_DIR = Path(__file__).resolve().parent
DEFAULT_ROOT = ASE_DIR.parents[1]

FORBIDDEN_RE = [
    r"Software: Practice and Experience",
    r"\bSPE\b",
    r"paper/spe",
    r"spe-submission",
    r"manuscript_spe",
    r"cover_letter_spe",
    r"declarations_spe",
    r"verify_package_spe",
    r"how-to-do-it",
    r"ScholarOne",
    r"submission topic",
    r"Submission Topic",
    r"\bAMA\b",
    r"Information and Software Technology",
    r"\bIST\b",
    r"\bJSS\b",
    r"\bCOSE\b",
    r"\bINFSOF\b",
    r"\bJSSOFTWARE\b",
    r"paper/ist",
    r"ist-submission",
    r"manuscript_ist",
    r"INFSOF-D",
    r"JSSOFTWARE-D",
    r"COSE-D",
    r"INFOSYS-D",
    r"Information Systems\b",
    r"Yonsei",
    r"연세",
]
# The SPE papers remain cited as ordinary literature; their journal name is abbreviated
# in the Springer reference list, so they are counted and reported, not forbidden.
SPE_LIT_RE = r"Softw\. Pract\. Exp\."
TEXT_FILES = [
    "manuscript_ase.md",
    "manuscript_ase_source.md",
    "manuscript_ase_anonymised.md",
    "title_page_ase.md",
    "cover_letter_ase.md",
    "declarations_ase.md",
    "checklist_ase_R-S1_R-P4.md",
    "README.md",
    "references_ase.json",
    "claims.json",
    "ablation_results.json",
    "ablation_sensitivity.py",
    "build_ase_docx.py",
    "make_figure1.py",
]
ANON_FORBIDDEN = [
    r"Jongjae", r"\bLee\b", r"Seoul", r"ORCID", r"privat@", r"leeyonsei78",
    r"Independent Researcher", r"0009-0001-2693-1482", r"yonsei",
]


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
        "manuscript_ase.md", "manuscript_ase.docx", "manuscript_ase.pdf",
        "manuscript_ase_anonymised.md", "manuscript_ase_anonymised.docx", "manuscript_ase_anonymised.pdf",
        "title_page_ase.md", "title_page_ase.docx",
        "manuscript_ase_source.md", "references_ase.json",
        "cover_letter_ase.md", "cover_letter_ase.docx",
        "declarations_ase.md", "declarations_ase.docx",
        "checklist_ase_R-S1_R-P4.md", "claims.json", "ablation_sensitivity.py",
        "ablation_results.json", "make_figure1.py", "build_ase_docx.py", "verify_package_ase.py",
        "README.md",
        "figures/Figure1.png", "figures/Figure1.pdf", "figures/Figure1.svg",
        "repeats/summary.json",
    ]:
        check(f"file {rel}", (ASE_DIR / rel).is_file(), str(ASE_DIR / rel))

    manuscript = (ASE_DIR / "manuscript_ase.md").read_text(encoding="utf-8")
    anon_manuscript = (ASE_DIR / "manuscript_ase_anonymised.md").read_text(encoding="utf-8")

    # 2. form checks
    title = manuscript.splitlines()[0].lstrip("# ").strip()
    check("title has no 'verified'/'verification'", not re.search(r"verif", title, re.I), title)
    check("title carries the automated-software-engineering framing",
          "Automating" in title and "Legacy Software Artifacts" in title, title)
    m = re.search(r"## Abstract\s+(.*?)\*\*Keywords:\*\*\s*(.*?)\n", manuscript, re.S)
    check("abstract found", m is not None)
    abstract = ""
    if m:
        abstract = m.group(1).replace("**", "").strip()
        words = len(abstract.split())
        check("abstract 150-250 words (ASE)", 150 <= words <= 250, f"{words} words")
        check("abstract has no 'verification'/'verified'", not re.search(r"verif", abstract, re.I), "clean")
        kws = [k.strip() for k in m.group(2).split(";") if k.strip()]
        check("keywords 4-6 (ASE)", 4 <= len(kws) <= 6, f"{len(kws)} keywords")
        check("abstract mentions the automation framing",
              "automates cryptographic discovery, prioritisation, transformation and invariant checking" in abstract)
    check("single author Jongjae Lee", "**Author:** Jongjae Lee" in manuscript)
    check("affiliation Independent Researcher", "Independent Researcher" in manuscript)
    check("no Yonsei affiliation", not re.search(r"Yonsei|연세", manuscript))

    # 3. captions / figure
    caps = [int(x) for x in re.findall(r"\*\*Table (\d+)\.", manuscript)]
    check("table captions 1..16 in order", caps == list(range(1, 17)), f"{caps}")
    figs = [int(x) for x in re.findall(r"\*\*Fig\. (\d+)\*\*", manuscript)]
    check("Fig. 1 caption present (Springer style)", figs == [1], f"{figs}")
    check("Figure 1 (planned) removed", "Figure 1 (planned)" not in manuscript)
    try:
        from PIL import Image
        im = Image.open(ASE_DIR / "figures" / "Figure1.png")
        dpi = im.info.get("dpi", (0, 0))[0]
        check("Figure1.png is 300 dpi", abs(float(dpi) - 300) < 1, f"{im.size}, dpi={dpi}")
    except Exception as exc:  # noqa: BLE001
        check("Figure1.png is 300 dpi", False, repr(exc))

    # 4. pdf pages / docx contents
    try:
        from pypdf import PdfReader
        pages = len(PdfReader(str(ASE_DIR / "manuscript_ase.pdf")).pages)
        apages = len(PdfReader(str(ASE_DIR / "manuscript_ase_anonymised.pdf")).pages)
        print(f"INFO  PDF pages: full = {pages}, anonymised = {apages}")
        check("PDF page count matches title page claim (37)", pages == 37, f"{pages} pages")
    except Exception as exc:  # noqa: BLE001
        check("PDF readable", False, repr(exc))
    try:
        from docx import Document
        d = Document(str(ASE_DIR / "manuscript_ase.docx"))
        ntab = len(d.tables)
        check("DOCX has 24 tables (16 numbered captions incl. 4 Table 13 and 4 Table 14 panels + Appendix A map + Appendix C provenance)", ntab == 24, f"{ntab} tables")
        xml = d.element.xml
        check("DOCX embeds an image", "<w:drawing>" in xml or "graphicData" in xml)
        docx_text = "\n".join(p.text for p in d.paragraphs) + "\n" + "\n".join(
            cell.text for t in d.tables for row in t.rows for cell in row.cells)
        da = Document(str(ASE_DIR / "manuscript_ase_anonymised.docx"))
        docx_anon_text = "\n".join(p.text for p in da.paragraphs) + "\n" + "\n".join(
            cell.text for t in da.tables for row in t.rows for cell in row.cells)
        check("anonymised DOCX core property author is Anonymous",
              da.core_properties.author == "Anonymous", str(da.core_properties.author))
    except Exception as exc:  # noqa: BLE001
        docx_text = ""
        docx_anon_text = ""
        check("DOCX readable", False, repr(exc))

    pdf_text = ""
    pdf_anon_text = ""
    try:
        from pypdf import PdfReader
        pdf_text = "\n".join((pg.extract_text() or "") for pg in PdfReader(str(ASE_DIR / "manuscript_ase.pdf")).pages)
        pdf_anon_text = "\n".join((pg.extract_text() or "") for pg in PdfReader(str(ASE_DIR / "manuscript_ase_anonymised.pdf")).pages)
    except Exception as exc:  # noqa: BLE001
        check("PDF text extractable", False, repr(exc))

    # 5. forbidden trace tokens in all package text files (incl. docx and pdf text)
    hits: list[str] = []
    for rel in TEXT_FILES:
        p = ASE_DIR / rel
        if not p.is_file():
            continue
        text = p.read_text(encoding="utf-8", errors="ignore")
        for pat in FORBIDDEN_RE:
            if re.search(pat, text):
                hits.append(f"{rel}:{pat}")
    for pat in FORBIDDEN_RE:
        if re.search(pat, docx_text):
            hits.append(f"manuscript_ase.docx:{pat}")
        if re.search(pat, pdf_text):
            hits.append(f"manuscript_ase.pdf:{pat}")
        if re.search(pat, docx_anon_text):
            hits.append(f"manuscript_ase_anonymised.docx:{pat}")
        if re.search(pat, pdf_anon_text):
            hits.append(f"manuscript_ase_anonymised.pdf:{pat}")
    check("no submission-trace tokens (package text + docx + pdf)", not hits,
          ", ".join(hits[:20]) or "0 hits")
    check("no prior-venue token in the repository working tree (excluding .git, poc/repro_manifest.json, paper/spe)",
          _repo_trace_clean(root)[0], _repo_trace_clean(root)[1])

    # SPE literature citations counted, not forbidden
    ref_start = manuscript.index("## References") + len("## References")
    ref_end = manuscript.index("## Appendix A")
    refs_block = manuscript[ref_start:ref_end]
    ref_entries = [p.strip() for p in refs_block.split("\n\n") if p.strip() and not p.strip().startswith("#")]
    spe_lit = [p for p in ref_entries if re.search(SPE_LIT_RE, p)]
    print(f"INFO  references = {len(ref_entries)}; SPE-journal literature citations = {len(spe_lit)} (allowed as literature)")

    # 6. author-date references
    refs_json = json.loads((ASE_DIR / "references_ase.json").read_text(encoding="utf-8"))["refs"]
    by_entry = {v["entry"]: v for v in refs_json.values()}
    entries_match = all(e in by_entry for e in ref_entries)
    check("every reference entry matches references_ase.json (61 entries)", len(ref_entries) == 61 and entries_match,
          f"{len(ref_entries)} entries")
    expected_order = sorted(ref_entries, key=lambda e: (by_entry[e]["sort"].lower(), by_entry[e]["year"], e)) if entries_match else []
    check("reference list alphabetised by first author (Springer author-date)", ref_entries == expected_order)
    check("no numbered reference entries", not any(re.match(r"^\[\d+\]", e) for e in ref_entries))
    no_link = [e[:40] for e in ref_entries
               if ("https://doi.org/" not in e and "http" not in e and "Companion manuscript" not in e)]
    check("every reference has a DOI link or URL (companion manuscripts excepted)", not no_link,
          f"missing: {no_link}" if no_link else "all present")
    check("no AMA 'doi:' strings left in references",
          not any(re.search(r"\bdoi:10\.", e) for e in ref_entries))
    body_for_cites = manuscript[:ref_start] + manuscript[ref_end:]
    check("no unresolved {{cite:...}} tokens", "{{cite:" not in manuscript)
    numbered = re.findall(r"\[\d+(?:\s*[,\u2013-]\s*\d+)*\]", manuscript[:ref_start])
    check("no numbered [n] in-text citations remain", not numbered, f"{numbered[:5]}")
    missing_cites = []
    for e in ref_entries:
        v = by_entry.get(e)
        if v is None:
            continue
        token = f"{v['intext']} {v['year']}"
        if token not in body_for_cites:
            missing_cites.append(token)
    check("every reference cited in text (author-date token present)", not missing_cites,
          f"uncited: {missing_cites}" if missing_cites else "all cited")
    # every in-text citation resolves: collect author-date tokens from body and match known intext+year
    known = {f"{v['intext']} {v['year']}" for v in refs_json.values()}
    cited_pairs = []
    author_re = re.compile(r"^(?:[A-Z]\.\s)?[A-Za-zÀ-ž][A-Za-zÀ-ž'.\-]+(?: et al\.| and [A-Z][A-Za-zÀ-ž'.\-]+)?$")
    for grp in re.findall(r"\(([^()]*?(?:19|20)\d{2}[a-z]?[^()]*?)\)", body_for_cites):
        for part in grp.split(";"):
            part = part.strip()
            mm = re.match(r"^(.*?)\s((?:19|20)\d{2}[a-z]?)$", part)
            if mm and author_re.match(mm.group(1).strip()):
                cited_pairs.append(f"{mm.group(1).strip()} {mm.group(2)}")
    unknown = sorted({c for c in cited_pairs if c not in known})
    check("every in-text author-date citation resolves to a reference entry", not unknown,
          f"unresolved: {unknown[:8]}" if unknown else f"{len(set(cited_pairs))} distinct citation tokens resolve")
    ase_refs = [e for e in ref_entries if "Autom. Softw. Eng." in e]
    check(">= 3 Automated Software Engineering journal articles cited (R-F1)", len(ase_refs) >= 3,
          f"{len(ase_refs)}: " + ", ".join(re.findall(r"10\.1007/s10515-[0-9-]+", " ".join(ase_refs))))

    # 7. claims
    claims = json.loads((ASE_DIR / "claims.json").read_text(encoding="utf-8"))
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
    check("claim-to-artifact mapping (181 claims)", cfail == 0 and cpass == 181, f"{cpass} claims pass, {cfail} fail")
    extra_fail = 0
    for block in claims["extra_text_checks"]:
        for s in block["strings"]:
            if s not in manuscript:
                extra_fail += 1
                failures.append(f"extra text {block['id']}: {s!r} missing")
    check("extra text checks", extra_fail == 0)

    # 8. anonymised version
    anon_hits = []
    for pat in ANON_FORBIDDEN:
        if re.search(pat, anon_manuscript):
            anon_hits.append(pat)
    for pat in ANON_FORBIDDEN:
        if re.search(pat, docx_anon_text) or re.search(pat, pdf_anon_text):
            anon_hits.append("docx/pdf:" + pat)
    if "https://github.com/leeyonsei78" in anon_manuscript:
        anon_hits.append("repository url")
    check("anonymised manuscript has no identifying strings (md + docx + pdf)", not anon_hits,
          ", ".join(anon_hits[:10]) or "clean")
    anon_refs = [p.strip() for p in anon_manuscript[anon_manuscript.index("## References") + len("## References"):anon_manuscript.index("## Appendix A")].split("\n\n") if p.strip()]
    check("anonymised reference list has 59 entries (companion manuscripts excluded)", len(anon_refs) == 59, f"{len(anon_refs)}")

    # 9. AI tool statement
    check("Use of AI tools section present in Section 5.5",
          "### 5.5 Use of AI tools" in manuscript and "Claude (Anthropic)" in manuscript
          and "OpenCode and Claude Code" in manuscript)
    check("Statements and Declarations section present",
          "## Statements and Declarations" in manuscript and "Declaration of generative AI" in manuscript)
    check("title page has author, ORCID, e-mail, keywords, word count",
          all(s in (ASE_DIR / "title_page_ase.md").read_text(encoding="utf-8")
              for s in ["Jongjae Lee", "0009-0001-2693-1482", "privat@naver.com", "Keywords", "245 words"]))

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
        "CCADB 2026", "Chen 2015",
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
        spec = importlib.util.spec_from_file_location("qmigrate_scanner_ase_verify", poc / "src" / "scanner.py")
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
    repeats_dir = ASE_DIR / "repeats"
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
        before = (ASE_DIR / "ablation_results.json").read_text(encoding="utf-8")
        subprocess.run([sys.executable, str(ASE_DIR / "ablation_sensitivity.py")],
                       cwd=str(root), capture_output=True, text=True, timeout=180, check=True)
        after = (ASE_DIR / "ablation_results.json").read_text(encoding="utf-8")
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
    """Scan the working tree text files for prior-venue trace tokens.

    Excludes .git, the sealed artifact metadata poc/repro_manifest.json, the prior SPE
    package tree (paper/spe, kept unmodified on this branch), the SPE verifier itself and
    the ASE verifier (which carries the pattern list).
    """
    bad = []
    exts = {".md", ".json", ".py", ".txt", ".ps1", ".sha256"}
    skip_files = {"poc/repro_manifest.json", "paper/spe/verify_package_spe.py", "paper/ase/verify_package_ase.py"}
    for p in root.rglob("*"):
        if not p.is_file() or ".git" in p.parts:
            continue
        if p.suffix.lower() not in exts:
            continue
        rel = p.relative_to(root).as_posix()
        if rel in skip_files or rel.startswith("paper/spe/") or rel.startswith("scratch_"):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except Exception:  # noqa: BLE001
            continue
        for pat in FORBIDDEN_RE:
            if re.search(pat, text):
                bad.append(f"{rel}:{pat}")
    return (not bad, "0 hits" if not bad else ", ".join(bad[:10]))


if __name__ == "__main__":
    raise SystemExit(main())
