#!/usr/bin/env python3
"""Verify the Information Systems submission package for the Q-Migrate
live-database key-transition manuscript (paper/is-submission branch).

Checks (offline unless --online is given):
  1. Source and DOCX files exist in paper/zero_downtime_q1/ (and, with
     --bundle DIR, the staged copies in the upload bundle are byte-identical).
  2. Information Systems form limits: abstract <= 250 words (single paragraph),
     1-7 keywords, 3-5 highlights each <= 85 characters.
  3. Reference list: 55 entries, numbered 1..N consecutively, cited in order of
     first appearance, every entry cited.
  4. All tables (12) are byte-identical to paper/jss-rewrite 860c985
     (manuscript_jss.md); all verified key numbers are present unchanged.
  5. Newly added references: 18 DOIs/metadata records listed with --online
     Crossref/OpenAlex verification.
  6. Forbidden strings absent (Yonsei affiliation, LINA, placeholders, leaked
     local paths; the required repository URL handle `leeyonsei78` is the only
     allowed 'yonsei' occurrence).
  7. DOCX integrity: manuscript 12 tables, line numbers, page-number footer,
     no markdown leftovers; highlights docx carries 5 bullets; cover letter and
     declarations carry the required statements (incl. INFSOF-D-26-03294 and
     the subscription $0 request).
  8. Figures: both PNGs present, >= 300 dpi.
  9. paper/docs/SUBMISSION_HISTORY.md records the lineage IDs.

Usage:
    python3 paper/zero_downtime_q1/verify_is_package.py [--online]
        [--bundle /workspace/documents/is-upload-20261227]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path

from docx import Document
from docx.oxml.ns import qn

HERE = Path(__file__).resolve().parent           # paper/zero_downtime_q1
REPO = HERE.parents[1]                           # repo root
BUNDLE_DEFAULT = Path("/workspace/documents/is-upload-20261227")

MD_FILES = ["manuscript_is.md", "highlights_is.md", "cover_letter_is.md", "declarations_is.md"]
OUT_FILES = ["manuscript_is.docx", "highlights_is.docx", "cover_letter_is.docx", "declarations_is.docx"]
FIGURES = ["fig1_state_machine.png", "fig2_phase_p95.png"]

# Newly added references (temp numbers 38-55 before renumbering): expected
# bibliographic facts checked online (Crossref and/or OpenAlex).
NEW_REFS = [
    ("10.14778/1453856.1453939", "Graceful database schema evolution", "Curino", "2008"),
    ("10.1007/s00778-012-0302-x", "Automating the database schema evolution process", "Curino", "2013"),
    ("10.1016/j.is.2014.11.008", "context schema evolution", "Quintarelli", "2015"),
    ("10.1016/j.is.2016.06.010", "Gravitating to rigidity", "Vassiliadis", "2017"),
    ("10.1016/j.is.2018.02.007", "Schema profiling of document-oriented databases", "Gallinucci", "2018"),
    ("10.1016/0950-5849(95)91494-k", "schema versioning issues", "Roddick", "1995"),
    (None, "Schema extraction and structural outlier detection", "Klettke", "2015"),  # BTW 2015, no DOI
    (None, "Refactoring Databases", "Ambler", "2006"),  # book, verified via Open Library/publisher
    ("10.1016/j.is.2026.102743", "incremental NoSQL refactoring", "Gallinucci", "2026"),
    ("10.1145/3448016.3452842", "BullFrog", "Bhattacherjee", "2021"),
    ("10.1109/tdsc.2005.9", "Database security", "Bertino", "2005"),
    ("10.1145/1815933.1815940", "Database encryption", "Shmueli", "2009|2010"),
    ("10.1016/j.is.2020.101671", "CryptDICE", "Rafique", "2021"),
    ("10.1016/j.is.2020.101681", "ProDB", "Han", "2021"),
    ("10.1109/tdsc.2004.2", "dependable and secure computing", "Avizienis", "2004"),
    ("10.1109/2.585157", "Fault injection techniques and tools", "Hsueh", "1997"),
    ("10.1016/j.jlap.2008.08.004", "brief account of runtime verification", "Leucker", "2009"),
    ("10.1007/978-3-319-75632-5_1", "Introduction to Runtime Verification", "Bartocci", "2018"),
]

KEY_NUMBERS = ["151,548", "1.575", "0.109", "574.957", "128", "48", "9,623", "1,695.48",
               "110.37", "1,887", "2,390", "89.23"]

FORBIDDEN = [
    "Yonsei University", "연세대", "연세대학교", "LINA", "라이나", "Life Insurance",
    "TODO", "TBD", "XXX", "INSERT", "[Author", "저자 확정", "Draft status",
    "Target journal", "PLACEHOLDER", "/workspace", "C:\\Users", "D:\\", "Desktop\\",
]
ALLOWED_URL = "https://github.com/leeyonsei78/qmigrate_poc"

passed: list[str] = []
failed: list[str] = []


def check(cond: bool, label: str, detail: str = "") -> bool:
    if cond:
        passed.append(f"[PASS] {label}" + (f" :: {detail}" if detail else ""))
        return True
    failed.append(f"[FAIL] {label}" + (f" :: {detail}" if detail else ""))
    return False


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def docx_text(path: Path) -> tuple[str, Document]:
    d = Document(str(path))
    parts = [p.text for p in d.paragraphs]
    for t in d.tables:
        for row in t.rows:
            for c in row.cells:
                parts.append(c.text)
    return "\n".join(parts), d


def table_blocks(md: str) -> list[str]:
    blocks, cur = [], []
    for ln in md.split("\n"):
        if ln.startswith("|"):
            cur.append(ln)
        elif cur:
            blocks.append("\n".join(cur))
            cur = []
    if cur:
        blocks.append("\n".join(cur))
    return blocks


def forbidden_hits(text: str) -> dict[str, int]:
    hits: dict[str, int] = {}
    for tok in FORBIDDEN:
        c = text.count(tok)
        if c:
            hits[tok] = c
    # every case-insensitive 'yonsei' must sit inside the allowed repo URL
    stripped = text.replace(ALLOWED_URL, "")
    y = len(re.findall(r"yonsei", stripped, flags=re.I))
    if y:
        hits["yonsei(outside URL)"] = y
    return hits


def online_verify_new_refs() -> list[str]:
    out = []
    ua = {"User-Agent": "q-migrate-ref-check/1.0 (mailto:privat@naver.com)"}

    def get(url: str):
        req = urllib.request.Request(url, headers=ua)
        with urllib.request.urlopen(req, timeout=40) as r:
            return json.load(r)

    for doi, title_sub, family, year in NEW_REFS:
        if doi is None:
            out.append(f"[SKIP-ONLINE] {family} {year} ({title_sub}) — no DOI; verified via OpenAlex/publisher/Open Library")
            continue
        ok = False
        detail = ""
        try:
            m = get("https://api.crossref.org/works/" + urllib.parse.quote(doi))["message"]
            titles = " ".join(m.get("title") or [])
            fam = [a.get("family", "") for a in m.get("author", [])]
            yrs = []
            for k in ("published", "issued", "published-print", "published-online"):
                if k in m and m[k].get("date-parts"):
                    yrs.append(str(m[k]["date-parts"][0][0]))
            yr_ok = year in yrs if "|" not in year else any(y in year.split("|") for y in yrs)
            if title_sub.lower() in titles.lower() and any(family.lower() == f.lower() for f in fam) \
                    and yr_ok:
                ok = True
            detail = f"crossref title={titles[:70]!r} fam={fam[:2]} years={sorted(set(yrs))}"
        except Exception as e:  # noqa: BLE001
            detail = f"crossref error: {e}"
        if not ok:
            try:
                w = get("https://api.openalex.org/works/https://doi.org/" + doi)
                titles = w.get("title") or ""
                fam = [a["author"]["display_name"] for a in w.get("authorships", [])]
                yr = str(w.get("publication_year"))
                if title_sub.lower() in titles.lower() and any(family.lower() in f.lower() for f in fam) \
                        and (year == yr or year == "2009|2010" and yr in ("2009", "2010")):
                    ok = True
                detail += f" | openalex title={titles[:70]!r} fam={fam[:2]} year={yr}"
            except Exception as e:  # noqa: BLE001
                detail += f" | openalex error: {e}"
        check(ok, f"new reference DOI verified: {doi}", f"{family} {year} — {detail[:160]}")
        out.append(f"  {doi} :: {detail[:200]}")
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--online", action="store_true", help="verify new refs via Crossref/OpenAlex")
    ap.add_argument("--bundle", type=Path, default=BUNDLE_DEFAULT)
    args = ap.parse_args()

    # 1. Files exist
    for rel in MD_FILES + [f"out/{n}" for n in OUT_FILES] + [f"figures/{n}" for n in FIGURES]:
        check((HERE / rel).is_file(), f"repo file exists: {rel}")
    check((REPO / "paper/docs/SUBMISSION_HISTORY.md").is_file(), "paper/docs/SUBMISSION_HISTORY.md exists")

    md = (HERE / "manuscript_is.md").read_text(encoding="utf-8")
    body, refs_part = md.split("## References", 1)
    jss = (HERE / "manuscript_jss.md").read_text(encoding="utf-8")

    # 2. Form limits
    abstract = body.split("## Abstract", 1)[1].split("**Keywords:**", 1)[0].strip()
    aw = len(abstract.split())
    check(0 < aw <= 250, "abstract <= 250 words (single paragraph)", f"{aw} words")
    check("\n\n" not in abstract, "abstract is a single paragraph")
    body_words = len(body.split())
    total_words = len(md.split())
    ref_words = len(refs_part.split())
    check(0 < body_words, "word counts recorded (body / references / whole source markdown)",
          f"body {body_words} words; references {ref_words} words; source markdown {total_words} words")
    kw_line = body.split("**Keywords:**", 1)[1].split("\n", 1)[0].strip()
    kws = [k.strip() for k in kw_line.split(";") if k.strip()]
    check(1 <= len(kws) <= 7, "keywords 1-7", f"{len(kws)}: {kw_line}")

    hl_lines = [ln[2:].strip() for ln in (HERE / "highlights_is.md").read_text(encoding="utf-8").splitlines()
                if ln.startswith("- ")]
    check(3 <= len(hl_lines) <= 5, "highlights 3-5 bullets", str(len(hl_lines)))
    lens = [len(h) for h in hl_lines]
    check(all(n <= 85 for n in lens) and len(lens) > 0, "each highlight <= 85 characters", str(lens))

    # 3. References
    entries = re.findall(r"^\[(\d+)\] ", refs_part, flags=re.M)
    nums = [int(x) for x in entries]
    check(nums == list(range(1, len(nums) + 1)), "reference list numbered 1..N contiguously",
          f"{len(nums)} entries")
    cits = [int(x) for x in re.findall(r"\[(\d+)\]", body)]
    seen: list[int] = []
    for c in cits:
        if c not in seen:
            seen.append(c)
    check(seen == list(range(1, len(nums) + 1)), "citations appear in order of first appearance (1..N)")
    check(set(seen) == set(nums), "every reference cited; no dangling citation")
    check(len(nums) == 55, "55 references (37 original + 18 verified new)", str(len(nums)))
    # supplementary copy: tables identical to supplementary_jss.md
    sup_j, sup_i = HERE / "supplementary_jss.md", HERE / "supplementary_is.md"
    if sup_i.is_file():
        sj = table_blocks(sup_j.read_text(encoding="utf-8"))
        si = table_blocks(sup_i.read_text(encoding="utf-8"))
        check(sj == si and len(si) == 8, "supplementary_is.md tables identical to supplementary_jss.md",
              f"{len(si)} blocks")
        check((HERE / "out" / "supplementary_is.docx").is_file(), "out/supplementary_is.docx exists")
    # citation clusters sorted
    bad_clusters = []
    for m in re.finditer(r"\[\d+\](?:, \[\d+\])+", body):
        c = [int(x) for x in re.findall(r"\[(\d+)\]", m.group(0))]
        if c != sorted(c):
            bad_clusters.append(m.group(0))
    check(not bad_clusters, "citation clusters ascending", str(bad_clusters[:3]))

    # 4. Tables & numbers preserved
    ta, tb = table_blocks(jss), table_blocks(md)
    check(ta == tb and len(tb) == 12, "all 12 tables byte-identical to manuscript_jss.md (860c985)",
          f"{len(tb)} blocks")
    missing = [n for n in KEY_NUMBERS if n not in body]
    check(not missing, "verified key numbers present in IS body", str(missing))
    for s in ["PostgreSQL 16", "151,548", "1.575×", "IQR 0.109", "574.957 ms", "128 abstract states",
              "48", "RPO = 0", "9,623 / 9,623"]:
        check(s in body, f"manuscript contains verified value/phrase: {s}")

    # 5. New reference metadata in the list
    for doi, title_sub, family, year in NEW_REFS:
        if doi:
            check(doi.lower() in refs_part.lower(), f"new ref DOI present in reference list: {doi}")
        check(family in refs_part and any(y in refs_part for y in year.split("|")),
              f"new ref author/year present: {family} {year}")
    check("Qiu" not in refs_part and "HistEx" not in refs_part,
          "unverifiable candidate reference (Qiu/HistEx) omitted")
    if args.online:
        online_notes = online_verify_new_refs()
    else:
        online_notes = []

    # 6. Forbidden strings
    for rel in MD_FILES:
        t = (HERE / rel).read_text(encoding="utf-8")
        hits = forbidden_hits(t)
        check(not hits, f"forbidden strings absent in {rel}", str(hits))
    check("yonsei" not in md.lower().replace(ALLOWED_URL.lower(), ""), "no Yonsei affiliation token (URL handle allowed)")
    check("Independent Researcher" in md and "0009-0001-2693-1482" in md and "privat@naver.com" in md,
          "solo author block: Jongjae Lee / Independent Researcher / ORCID / e-mail")
    check("Jongjae Lee" in md, "author name present")

    # 7. DOCX integrity
    for name in OUT_FILES:
        p = HERE / "out" / name
        text, d = docx_text(p)
        hits = forbidden_hits(text)
        check(not hits, f"forbidden strings absent in out/{name}", str(hits))
        cp = d.core_properties
        check(cp.author == "Jongjae Lee", f"out/{name} core author = Jongjae Lee")
    mdoc = Document(str(HERE / "out" / "manuscript_is.docx"))
    mtext, _ = docx_text(HERE / "out" / "manuscript_is.docx")
    check(len(mdoc.tables) == 12, "manuscript_is.docx tables == 12", str(len(mdoc.tables)))
    check("**" not in mtext and "```" not in mtext and "|---" not in mtext,
          "manuscript_is.docx no leftover markdown markers")
    sect = mdoc.sections[0]._sectPr
    check(sect.find(qn("w:lnNumType")) is not None, "manuscript_is.docx has continuous line numbers")
    footer = mdoc.sections[0].footer._element.xml
    check("PAGE" in footer and "NUMPAGES" in footer, "manuscript_is.docx has Page X of Y footer")
    check("151,548" in mtext and "1.575" in mtext and "574.957" in mtext,
          "manuscript_is.docx carries verified numbers")
    check("data-management procedure" in mtext and "Long-lived relational databases" in mtext,
          "manuscript_is.docx abstract reframed as data-management procedure")
    check(len(mdoc.inline_shapes) == 2, "manuscript_is.docx embeds 2 figures", str(len(mdoc.inline_shapes)))
    htext, _ = docx_text(HERE / "out" / "highlights_is.docx")
    check(all(h in htext for h in hl_lines), "highlights_is.docx contains all 5 highlights")
    ctext, _ = docx_text(HERE / "out" / "cover_letter_is.docx")
    for s in ["Information Systems", "INFSOF-D-26-03294", "subscription", "$0",
              "new cryptographic primitive", "privat@naver.com",
              "https://github.com/leeyonsei78/qmigrate_poc", "paper/is-submission"]:
        check(s in ctext, f"cover_letter_is.docx contains: {s}")
    dtext, _ = docx_text(HERE / "out" / "declarations_is.docx")
    for s in ["competing interest", "Funding", "CRediT", "generative AI",
              "Data availability", "INFSOF-D-26-03294", "paper/is-submission"]:
        check(s in dtext, f"declarations_is.docx contains: {s}")

    # 8. Figures
    try:
        from PIL import Image
        for fig in FIGURES:
            im = Image.open(HERE / "figures" / fig)
            dpi = im.info.get("dpi", (0, 0))
            check(min(dpi) >= 299.9, f"{fig} >= 300 dpi", f"size={im.size} dpi={tuple(round(x, 2) for x in dpi)}")
    except Exception as e:  # noqa: BLE001
        check(False, "figure DPI check", str(e))

    # 9. Submission history
    hist = (REPO / "paper/docs/SUBMISSION_HISTORY.md").read_text(encoding="utf-8")
    for s in ["COSE-D-26-08410", "JSSOFTWARE-D-26-03807", "Information Systems", "INFSOF-D-26-03294",
              "paper/is-submission", "860c985"]:
        check(s in hist, f"SUBMISSION_HISTORY.md contains: {s}")

    # 10. Staged bundle identity
    bundle = args.bundle
    if bundle.is_dir():
        for name in OUT_FILES:
            bp = bundle / name
            check(bp.is_file() and sha256(bp) == sha256(HERE / "out" / name),
                  f"bundle {name} identical to repo out/{name}")
        for fig in FIGURES:
            bp = bundle / "figures" / fig
            check(bp.is_file() and sha256(bp) == sha256(HERE / "figures" / fig),
                  f"bundle figures/{fig} identical to repo figures/{fig}")
        check((bundle / "README.md").is_file(), "bundle README.md exists")
        check((bundle / "verification_is.txt").is_file(), "bundle verification_is.txt exists")
        for extra in ("supplementary_is.docx",):
            bp = bundle / extra
            check(bp.is_file() and sha256(bp) == sha256(HERE / "out" / extra),
                  f"bundle {extra} identical to repo out/{extra}")
        btext = (bundle / "README.md").read_text(encoding="utf-8")
        for s in ["manuscript_is.docx", "highlights_is.docx", "cover_letter_is.docx",
                  "declarations_is.docx", "Subscription", "$0", "Information Systems"]:
            check(s in btext, f"bundle README contains: {s}")
    else:
        check(False, "bundle directory exists", str(bundle))

    # Report
    print("== repo ==")
    print("path:", HERE)
    try:
        br = subprocess.run(["git", "-C", str(REPO), "branch", "--show-current"],
                            capture_output=True, text=True, check=True).stdout.strip()
        sha = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"],
                             capture_output=True, text=True, check=True).stdout.strip()
        subj = subprocess.run(["git", "-C", str(REPO), "log", "-1", "--format=%s"],
                              capture_output=True, text=True, check=True).stdout.strip()
        print(f"git branch: {br}")
        print(f"git HEAD: {sha}")
        print(f"git HEAD subject: {subj}")
        clean = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain"],
                               capture_output=True, text=True, check=True).stdout.strip()
        print(f"git working tree clean: {clean == ''}")
    except Exception as e:  # noqa: BLE001
        print("git info unavailable:", e)
    for ln in passed:
        print(ln)
    for ln in failed:
        print(ln)
    if online_notes:
        print("== online DOI verification (Crossref/OpenAlex) ==")
        for ln in online_notes:
            print(ln)
    print("--")
    print(f"PASSED {len(passed)}  FAILED {len(failed)}")
    print("ALL CHECKS PASSED" if not failed else "CHECKS FAILED")
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
