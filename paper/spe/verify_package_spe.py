#!/usr/bin/env python3
"""Verify the paper/spe SPE submission package against repository artifacts (offline).

Checks
  1. Package files exist (manuscript md/docx/pdf, Figure 1 png/pdf/svg, cover letter,
     declarations, checklist, claims, ablation script/results, repeats, this script).
  2. SPE form checks: abstract <= 250 words, keywords <= 7, no "verification"/"verified"
     in the title and abstract, single author "Jongjae Lee", affiliation
     "Independent Researcher", no Yonsei affiliation.
  3. Table captions 1..15 in order; Figure 1 caption present; Figure 1 PNG is 300 dpi.
  4. PDF exists and has <= 40 pages; DOCX contains 15 tables and an embedded image.
  5. No submission-trace tokens in any package text file (markdown, docx XML, pdf text,
     json, py, ps1).
  6. AMA reference list is contiguous 1..N, every reference is cited, no citation lacks
     an entry, every reference carries a DOI or URL.
  7. Every claim in claims.json resolves to the stated value in the committed artifact
     and its formatted value appears in the manuscript (same 181 claims as the artifact).
  8. Recompute the extended-language scan and pytest collection (67 tests).
  9. Verify SHA-256 manifests (poc/audit_manifest.sha256, poc/repro_manifest.json).
 10. Recompute the 3-repeat summary from the six raw run JSONs in paper/spe/repeats.
 11. Re-run paper/spe/ablation_sensitivity.py and confirm ablation_results.json is
     byte-identical and its values appear in the manuscript.

Usage:  python paper/spe/verify_package_spe.py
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

SPE_DIR = Path(__file__).resolve().parent
DEFAULT_ROOT = SPE_DIR.parents[1]

FORBIDDEN_RE = [
    r"Information and Software Technology",
    r"\bIST\b",
    r"\bJSS\b",
    r"\bCOSE\b",
    r"\bINFSOF\b",
    r"\bJSSOFTWARE\b",
    r"paper/ist",
    r"ist-submission",
    r"manuscript_ist",
    r"cover_letter_ist",
    r"highlights_ist",
    r"For IST",
    r"\bIST's\b",
    r"INFSOF-D",
    r"JSSOFTWARE-D",
    r"COSE-D",
    r"INFOSYS-D",
    r"Information Systems",
    r"Yonsei",
    r"연세",
]
TEXT_FILES = [
    "manuscript_spe.md",
    "manuscript_spe_source.md",
    "cover_letter_spe.md",
    "declarations_spe.md",
    "checklist_spe_R-S1_R-P4.md",
    "README.md",
    "references_spe.json",
    "claims.json",
    "ablation_results.json",
    "ablation_sensitivity.py",
    "build_spe_docx.py",
    "make_figure1.py",
    "pc_repeats.ps1",
    "PC_RUN_GUIDE.md",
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
        "manuscript_spe.md", "manuscript_spe.docx", "manuscript_spe.pdf",
        "manuscript_spe_source.md", "references_spe.json", "cover_letter_spe.md",
        "cover_letter_spe.docx", "declarations_spe.md", "declarations_spe.docx",
        "checklist_spe_R-S1_R-P4.md", "claims.json", "ablation_sensitivity.py",
        "ablation_results.json", "make_figure1.py", "verify_package_spe.py",
        "README.md", "pc_repeats.ps1", "PC_RUN_GUIDE.md",
        "figures/Figure1.png", "figures/Figure1.pdf", "figures/Figure1.svg",
        "repeats/summary.json",
    ]:
        check(f"file {rel}", (SPE_DIR / rel).is_file(), str(SPE_DIR / rel))

    manuscript = (SPE_DIR / "manuscript_spe.md").read_text(encoding="utf-8")

    # 2. form checks
    title = manuscript.splitlines()[0].lstrip("# ").strip()
    check("title has no 'verified'/'verification'", not re.search(r"verif", title, re.I), title)
    m = re.search(r"## Abstract\s+(.*?)\*\*Keywords:\*\*\s*(.*?)\n", manuscript, re.S)
    check("abstract found", m is not None)
    abstract = ""
    if m:
        abstract = m.group(1).replace("**", "").strip()
        words = len(abstract.split())
        check("abstract <= 250 words", words <= 250, f"{words} words")
        check("abstract has no 'verification'/'verified'", not re.search(r"verif", abstract, re.I),
              "clean")
        kws = [k.strip() for k in m.group(2).split(";") if k.strip()]
        check("keywords <= 7", 1 <= len(kws) <= 7, f"{len(kws)} keywords")
    check("single author Jongjae Lee", "**Author:** Jongjae Lee" in manuscript)
    check("affiliation Independent Researcher", "Independent Researcher" in manuscript)
    check("no Yonsei affiliation", not re.search(r"Yonsei|연세", manuscript))

    # 3. captions / figure
    caps = [int(x) for x in re.findall(r"\*\*Table (\d+)\.", manuscript)]
    check("table captions 1..15 in order", caps == list(range(1, 16)), f"{caps}")
    figs = [int(x) for x in re.findall(r"\*\*Figure (\d+)\.", manuscript)]
    check("figure caption 1 present", figs == [1], f"{figs}")
    check("Figure 1 (planned) removed", "Figure 1 (planned)" not in manuscript)
    try:
        from PIL import Image
        im = Image.open(SPE_DIR / "figures" / "Figure1.png")
        dpi = im.info.get("dpi", (0, 0))[0]
        check("Figure1.png is 300 dpi", abs(float(dpi) - 300) < 1, f"{im.size}, dpi={dpi}")
    except Exception as exc:  # noqa: BLE001
        check("Figure1.png is 300 dpi", False, repr(exc))

    # 4. pdf pages / docx contents
    try:
        from pypdf import PdfReader
        pages = len(PdfReader(str(SPE_DIR / "manuscript_spe.pdf")).pages)
        check("PDF <= 40 pages", pages <= 40, f"{pages} pages")
    except Exception as exc:  # noqa: BLE001
        check("PDF <= 40 pages", False, repr(exc))
    try:
        from docx import Document
        d = Document(str(SPE_DIR / "manuscript_spe.docx"))
        ntab = len(d.tables)
        check("DOCX has 19 tables (15 numbered captions incl. 4 Table 13 panels + Appendix A map)", ntab == 19, f"{ntab} tables")
        xml = d.element.xml
        check("DOCX embeds an image", "<w:drawing>" in xml or "graphicData" in xml)
        docx_text = "\n".join(p.text for p in d.paragraphs) + "\n" + "\n".join(
            cell.text for t in d.tables for row in t.rows for cell in row.cells)
    except Exception as exc:  # noqa: BLE001
        docx_text = ""
        check("DOCX readable", False, repr(exc))

    pdf_text = ""
    try:
        from pypdf import PdfReader
        pdf_text = "\n".join((pg.extract_text() or "") for pg in PdfReader(str(SPE_DIR / "manuscript_spe.pdf")).pages)
    except Exception as exc:  # noqa: BLE001
        check("PDF text extractable", False, repr(exc))

    # 5. forbidden trace tokens in all package text files (incl. docx and pdf text)
    hits: list[str] = []
    for rel in TEXT_FILES:
        p = SPE_DIR / rel
        if not p.is_file():
            continue
        text = p.read_text(encoding="utf-8", errors="ignore")
        for pat in FORBIDDEN_RE:
            if re.search(pat, text):
                hits.append(f"{rel}:{pat}")
    for pat in FORBIDDEN_RE:
        if re.search(pat, docx_text):
            hits.append(f"manuscript_spe.docx:{pat}")
        if re.search(pat, pdf_text):
            hits.append(f"manuscript_spe.pdf:{pat}")
    check("no submission-trace tokens (package text + docx + pdf)", not hits,
          ", ".join(hits[:20]) or "0 hits")
    check("no prior-venue token in the repository working tree (excluding .git and poc/repro_manifest.json)",
          _repo_trace_clean(root)[0], _repo_trace_clean(root)[1])

    # 6. references
    ref_start = manuscript.index("## References") + len("## References")
    ref_end = manuscript.index("## Appendix A")
    refs_block = manuscript[ref_start:ref_end]
    ref_lines = [l.strip() for l in refs_block.splitlines() if re.match(r"^\[\d+\] ", l.strip())]
    ref_nums = [int(re.match(r"^\[(\d+)\]", l).group(1)) for l in ref_lines]
    check("references contiguous 1..N", ref_nums == list(range(1, len(ref_nums) + 1)), f"1..{len(ref_nums)}")
    body_for_cites = manuscript[:ref_start] + manuscript[ref_end:]
    cited = set()
    for grp in re.findall(r"\[([0-9,\u2013\- ]+)\]", manuscript[:ref_start]):
        for part in grp.split(","):
            part = part.strip()
            if re.fullmatch(r"\d+", part):
                cited.add(int(part))
            elif re.fullmatch(r"\d+–\d+", part):
                a, b = part.split("–")
                cited.update(range(int(a), int(b) + 1))
    missing_cites = [n for n in ref_nums if n not in cited]
    extra_cites = sorted(cited - set(ref_nums))
    check("every reference cited in text", not missing_cites, f"uncited: {missing_cites}" if missing_cites else "all cited")
    check("no citation without reference entry", not extra_cites, f"extra: {extra_cites}" if extra_cites else "none")
    no_doi = [n for n, l in zip(ref_nums, ref_lines)
              if ("doi:" not in l and "http" not in l and "Companion manuscript" not in l)]
    check("every AMA reference has a DOI or URL (except companion manuscripts under review)",
          not no_doi, f"missing: {no_doi}" if no_doi else "all present")
    # count SPE citations by DOI
    spe_dois = [re.search(r"doi:10\.1002/spe\.[0-9]+", l).group(0) for l in ref_lines
                if re.search(r"doi:10\.1002/spe\.[0-9]+", l)]
    check(">= 5 SPE articles cited", len(spe_dois) >= 5, f"{len(spe_dois)}: {', '.join(d[4:] for d in spe_dois)}")

    # 7. claims
    claims = json.loads((SPE_DIR / "claims.json").read_text(encoding="utf-8"))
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
    check("claim-to-artifact mapping", cfail == 0, f"{cpass} claims pass, {cfail} fail")
    extra_fail = 0
    for block in claims["extra_text_checks"]:
        for s in block["strings"]:
            if s not in manuscript:
                extra_fail += 1
                failures.append(f"extra text {block['id']}: {s!r} missing")
    check("extra text checks", extra_fail == 0)

    # 8. recomputed scan / pytest collection
    if str(poc) not in sys.path:
        sys.path.insert(0, str(poc))
    try:
        spec = importlib.util.spec_from_file_location("qmigrate_scanner_spe_verify", poc / "src" / "scanner.py")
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

    # 9. manifests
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

    # 10. 3-repeat summary recomputation
    repeats_dir = SPE_DIR / "repeats"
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

    # 11. ablation script determinism and value presence
    try:
        before = (SPE_DIR / "ablation_results.json").read_text(encoding="utf-8")
        subprocess.run([sys.executable, str(SPE_DIR / "ablation_sensitivity.py")],
                       cwd=str(root), capture_output=True, text=True, timeout=180, check=True)
        after = (SPE_DIR / "ablation_results.json").read_text(encoding="utf-8")
        check("ablation_results.json is deterministic (re-run byte-identical)", before == after)
        ab = json.loads(after)
        need = ["30.23", "30.30", "30.46", "30.41", "37.50", "1.002", "0.944", "0.833", "1.241",
                "−0.389", "42.86%", "17.14%", "14.29%", "11.43%", "8.57%", "2.86%",
                "45.71%", "31.43%", "77.14%", "4,188", "8,648", "17,568", "88,928",
                "4,348", "8,968", "18,208", "92,128"]
        misses = [s for s in need if s not in manuscript]
        check("ablation values appear in manuscript", not misses, f"missing={misses}" if misses else f"{len(need)} tokens")
        # cross-check a few values against the recomputed JSON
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
    """Scan the working tree text files (excluding .git and poc/repro_manifest.json)."""
    bad = []
    exts = {".md", ".json", ".py", ".txt", ".ps1", ".sha256"}
    for p in root.rglob("*"):
        if not p.is_file() or ".git" in p.parts:
            continue
        if p.suffix.lower() not in exts:
            continue
        rel = p.relative_to(root).as_posix()
        if rel in ("poc/repro_manifest.json", "paper/spe/verify_package_spe.py"):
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
