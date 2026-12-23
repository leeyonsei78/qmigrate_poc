#!/usr/bin/env python3
"""Verify the paper/ist IST submission package against repository artifacts.

Checks (all offline):
  1. Package files exist (manuscript, highlights, cover letter, title options,
     figure/table list, claims, this script, Windows repeat runner and guide).
  2. Elsevier IST form checks: structured abstract <= 250 words with the five
     headings, 1-7 keywords, 3-5 highlights each <= 85 characters, main body
     <= 15,000 words, declarations present, required tables in order.
  3. No submission-trace venue tokens (see FORBIDDEN_TRACES) in any
     paper/ist text file.
  4. Reference list is contiguous and every reference is cited in the text.
  5. Every claim in claims.json resolves to the stated value in the committed
     artifact (poc/cbom.json, poc/audit_report.json, poc/out/bench_10k.json,
     poc/out/signing_benchmark.json) and its formatted value appears in the
     manuscript.
  6. Recompute the extended-language scan (14 files, 33 components, 42
     occurrences, 26 quantum-vulnerable, 16 classically weak) and pytest
     collection counts (67 tests) from the repository.
  7. Verify every SHA-256 in poc/audit_manifest.sha256 and the output hashes in
     poc/repro_manifest.json.
  8. Check the 3-repeat benchmark outputs in paper/ist/repeats: summary.json
     exists with the six raw run JSONs, all runs share one environment, every
     batch run has integrity.sha256_matches == 10000 and
     offline.network_attempts_blocked == 0, and the medians/IQRs in
     summary.json recompute from the raw run files (inclusive quartiles).
  9. Confirm no [TBD-3RUN] placeholder remains in the manuscript or abstract.

Usage (from anywhere):
    python paper/ist/verify_package.py
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import statistics
import subprocess
import sys
from pathlib import Path

IST_DIR = Path(__file__).resolve().parent
DEFAULT_ROOT = IST_DIR.parents[1]

FORBIDDEN_TRACES = [
    "CS" + "I",
    "CO" + "SE",
    "JS" + "S",
    "JI" + "SA",
    "JN" + "SM",
    "FG" + "CS",
    "TD" + "SC",
    "EC" + "RA",
    "JI" + "IS",
    "JS" + "SOFTWARE",
]
PACKAGE_TEXT_FILES = [
    "manuscript_ist.md",
    "highlights_ist.md",
    "cover_letter_ist.md",
    "title_options.md",
    "figures_tables.md",
    "README.md",
    "PC_RUN_GUIDE.md",
    "pc_repeats.ps1",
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
            if not isinstance(cur, list):
                raise TypeError(f"selector on non-list at {key} in {path}")
            cur = next(x for x in cur if x.get("name") == sel)
    return cur


def render(value, fmt: str | None) -> str:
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
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(DEFAULT_ROOT))
    args = ap.parse_args()
    root = Path(args.root).resolve()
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

    # 1. Files
    for rel in [
        "manuscript_ist.md",
        "highlights_ist.md",
        "cover_letter_ist.md",
        "title_options.md",
        "figures_tables.md",
        "claims.json",
        "verify_package.py",
        "pc_repeats.ps1",
        "PC_RUN_GUIDE.md",
        "README.md",
    ]:
        check(f"file {rel}", (IST_DIR / rel).is_file(), str(IST_DIR / rel))

    manuscript = (IST_DIR / "manuscript_ist.md").read_text(encoding="utf-8")

    # 2. Form checks
    m = re.search(r"## Abstract\s+(.*?)\*\*Keywords:\*\*\s*(.*?)\n", manuscript, re.S)
    check("abstract found", m is not None)
    if m:
        abstract = m.group(1).replace("**", "").strip()
        abstract_words = len(abstract.split())
        check("abstract <= 250 words", abstract_words <= 250, f"{abstract_words} words")
        for heading in ["Context.", "Objectives.", "Methods.", "Results.", "Conclusion."]:
            check(f"abstract section {heading}", heading in abstract)
        keywords = [k.strip() for k in m.group(2).split(";") if k.strip()]
        check("keywords 1-7", 1 <= len(keywords) <= 7, f"{len(keywords)} keywords")

    hl_text = (IST_DIR / "highlights_ist.md").read_text(encoding="utf-8")
    highlights = [line[2:].strip() for line in hl_text.splitlines() if line.startswith("- ")]
    check("highlights 3-5", 3 <= len(highlights) <= 5, f"{len(highlights)} highlights")
    for i, h in enumerate(highlights, 1):
        check(f"highlight {i} <= 85 chars", len(h) <= 85, f"{len(h)} chars: {h!r}")

    start = manuscript.index("## 1. Introduction")
    end = manuscript.index("## Declarations")
    main_body = manuscript[start:end]
    main_words = len(main_body.split())
    total_words = len(manuscript.split())
    check("main body <= 15,000 words", main_words <= 15000, f"{main_words} words (whole file {total_words})")

    for token in [
        "CRediT authorship contribution statement",
        "Declaration of competing interest",
        "Related manuscripts",
        "Funding",
        "Declaration of generative AI and AI-assisted technologies",
        "Data availability",
    ]:
        check(f"declaration: {token}", token in manuscript)

    # Tables in caption order
    captions = [int(x) for x in re.findall(r"\*\*Table (\d+)\.", manuscript)]
    check("table captions 1..13 in order", captions == list(range(1, 14)), f"{captions}")

    # 3. Forbidden trace tokens (case-sensitive)
    trace_hits: list[str] = []
    for rel in PACKAGE_TEXT_FILES:
        p = IST_DIR / rel
        if not p.is_file():
            continue
        text = p.read_text(encoding="utf-8")
        for token in FORBIDDEN_TRACES:
            if token in text:
                trace_hits.append(f"{rel}:{token}")
    check("no submission-trace tokens in package text files", not trace_hits, ", ".join(trace_hits) or "none")

    # 4. References and citations
    ref_start = manuscript.index("## References") + len("## References")
    ref_end = manuscript.index("## Appendix A")
    refs_block = manuscript[ref_start:ref_end]
    ref_nums = sorted(int(n) for n in re.findall(r"^\[(\d+)\]", refs_block, re.M))
    check("references contiguous 1..N", ref_nums == list(range(1, len(ref_nums) + 1)), f"1..{len(ref_nums)}")
    body_for_cites = manuscript[:ref_start]
    cited = {int(n) for n in re.findall(r"\[(\d+)\]", body_for_cites)}
    missing_cites = [n for n in ref_nums if n not in cited]
    extra_cites = sorted(cited - set(ref_nums))
    check("every reference cited in text", not missing_cites, f"uncited: {missing_cites}" if missing_cites else "all cited")
    check("no citation without reference entry", not extra_cites, f"extra: {extra_cites}" if extra_cites else "none")

    # 5. Claims
    claims = json.loads((IST_DIR / "claims.json").read_text(encoding="utf-8"))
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
                print(f"FAIL  extra text {block['id']} — {s!r} missing in manuscript")
    check("extra text checks (run-1 values, companion boundary, repeat run ids)", extra_fail == 0)

    # 6. Recomputed checks
    if str(poc) not in sys.path:
        sys.path.insert(0, str(poc))
    try:
        spec = importlib.util.spec_from_file_location("qmigrate_scanner_for_verify", poc / "src" / "scanner.py")
        scanner = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = scanner
        spec.loader.exec_module(scanner)  # type: ignore[union-attr]
        ext = scanner.scan_fixtures(poc / "fixtures", include_extended_languages=True)["qmigrate_summary"]
        expected_ext = {
            "files_scanned_count": 14,
            "components_total": 33,
            "occurrences_total": 42,
            "quantum_vulnerable_occurrences": 26,
            "classically_weak_occurrences": 16,
        }
        got = {k: ext.get(k) for k in expected_ext}
        check("extended scan recomputation", got == expected_ext, f"{got}")
        check("extended scan numbers in manuscript", all(s in manuscript for s in ["33 components", "42 occurrences", "26 quantum-vulnerable", "16 classically weak"]))
    except Exception as exc:  # noqa: BLE001
        check("extended scan recomputation", False, repr(exc))

    try:
        out = subprocess.run(
            [sys.executable, "-m", "pytest", "--collect-only", "-q"],
            cwd=str(poc),
            capture_output=True,
            text=True,
            timeout=120,
        )
        text = out.stdout + out.stderr
        cm = re.search(r"(\d+) tests? collected", text)
        collected = int(cm.group(1)) if cm else None
        check("pytest collection == 67", collected == 67, f"collected {collected}")
        per_file = {}
        for line in text.splitlines():
            mm = re.match(r"(tests/test_[a-z0-9_]+\.py)::", line.strip())
            if mm:
                per_file[mm.group(1)] = per_file.get(mm.group(1), 0) + 1
        expected_files = {
            "tests/test_pipeline.py": 22,
            "tests/test_app_crypto.py": 12,
            "tests/test_key_manager.py": 11,
            "tests/test_offline.py": 6,
            "tests/test_pkcs11_fallback.py": 4,
            "tests/test_demo_web.py": 3,
            "tests/test_signing_migrator.py": 3,
            "tests/test_extended_scanner.py": 2,
            "tests/test_softhsm2_token.py": 3,
            "tests/test_bench_rss.py": 1,
        }
        check("test counts per file match Table 12", per_file == expected_files, f"{per_file}")
        check("67-test claim in manuscript", "67-test suite" in manuscript and "67 tests" in manuscript)
    except Exception as exc:  # noqa: BLE001
        check("pytest collection == 67", False, repr(exc))

    # 7. Manifest checks
    # Files under poc/out/ other than the committed benchmark JSONs are
    # gitignored outputs of run_demo.py.  In a fresh clone they are absent:
    # report them as SKIP instead of FAIL, while any present file must match.
    tracked_proc = subprocess.run(["git", "ls-files"], cwd=str(poc), capture_output=True, text=True)
    tracked = set(tracked_proc.stdout.split()) if tracked_proc.returncode == 0 else set()

    manifest_path = poc / "audit_manifest.sha256"
    manifest_lines = [l for l in manifest_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    bad: list[str] = []
    skipped_gen: list[str] = []
    for line in manifest_lines:
        digest, rel = line.split(None, 1)
        rel = rel.strip()
        target = poc / rel
        if not target.is_file():
            if tracked and rel not in tracked:
                skipped_gen.append(rel)
            else:
                bad.append(rel)
        elif sha256_file(target) != digest:
            bad.append(rel)
    check("audit_manifest.sha256 verifies", not bad,
          f"{len(manifest_lines) - len(skipped_gen)} checked, {len(skipped_gen)} generated-not-in-git skipped, bad={bad}")
    if skipped_gen:
        print("NOTE  generated outputs absent (run `python poc/run_demo.py` to recreate): " + ", ".join(skipped_gen))

    repro = json.loads((poc / "repro_manifest.json").read_text(encoding="utf-8"))
    bad2: list[str] = []
    skipped2: list[str] = []
    for rel, digest in repro.get("output_sha256", {}).items():
        target = poc / rel
        if not target.is_file():
            if tracked and rel not in tracked:
                skipped2.append(rel)
            else:
                bad2.append(rel)
        elif sha256_file(target) != digest:
            bad2.append(rel)
    check("repro_manifest.json output hashes verify", not bad2,
          f"{len(repro.get('output_sha256', {})) - len(skipped2)} checked, {len(skipped2)} generated-not-in-git skipped, bad={bad2}")
    if skipped2:
        print("NOTE  generated outputs absent (run `python poc/run_demo.py` to recreate): " + ", ".join(skipped2))
    check("repro_manifest records artifact commit 8973691 on paper/ist-submission",
          str(repro.get("git_commit", "")).startswith("8973691") and repro.get("git_branch") == "paper/ist-submission",
          f"commit={repro.get('git_commit')} branch={repro.get('git_branch')}")

    # 3-repeat benchmark summary (paper/ist/repeats) and pending markers
    pending = manuscript.count("[TBD-3RUN]")
    check("no pending [TBD-3RUN] markers remain in manuscript", pending == 0, f"{pending} occurrences")
    in_abstract = "[TBD-3RUN]" in abstract if m else False
    check("abstract carries no pending marker", not in_abstract, "abstract clean")

    repeats_dir = IST_DIR / "repeats"
    req = ["summary.json"] + [f"bench_10k_run{i}.json" for i in (1, 2, 3)] + [
        f"signing_benchmark_run{i}.json" for i in (1, 2, 3)
    ]
    missing = [f for f in req if not (repeats_dir / f).is_file()]
    check("3-repeat files present (summary + 3 batch + 3 signing JSON)", not missing,
          f"missing={missing}" if missing else f"{len(req)} files")
    try:
        summary = json.loads((repeats_dir / "summary.json").read_text(encoding="utf-8"))
        bruns = [json.loads((repeats_dir / f"bench_10k_run{i}.json").read_text(encoding="utf-8")) for i in (1, 2, 3)]
        sruns = [json.loads((repeats_dir / f"signing_benchmark_run{i}.json").read_text(encoding="utf-8")) for i in (1, 2, 3)]
        envs = summary["bench_10k"]["environments"]
        same_env = len(envs) == 3 and all(e == envs[0] for e in envs)
        check("3-repeat environments identical across runs", same_env,
              f"{envs[0]} x3" if same_env else str(envs))
        if same_env:
            run_envs_match = all(
                (r["run"].get("python"), r["run"].get("platform"), r["run"].get("cryptography"))
                == (envs[0]["python"], envs[0]["platform"], envs[0]["cryptography"])
                for r in bruns
            ) and all(
                (r.get("python"), r.get("platform")) == (envs[0]["python"], envs[0]["platform"])
                for r in sruns
            )
            check("3-repeat environments match per-run JSON metadata", run_envs_match, envs[0]["platform"])
        check("all 3 batch runs: integrity.sha256_matches == 10000",
              all(r["integrity"]["total"] == 10000 and r["integrity"]["sha256_matches"] == 10000
                  and r["integrity"]["sha256_mismatches"] == 0 for r in bruns),
              str([r["integrity"]["sha256_matches"] for r in bruns]))
        check("all 3 batch runs: offline.network_attempts_blocked == 0",
              all(r["offline"]["network_attempts_blocked"] == 0 and r["offline"]["network_calls_allowed"] == 0
                  for r in bruns),
              str([(r["offline"]["network_attempts_blocked"], r["offline"]["network_calls_allowed"]) for r in bruns]))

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
        bad_stats: list[str] = []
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

    print()
    print(f"RESULT: {len(passed)} checks passed, {len(failures)} failed")
    if failures:
        print("Failures:")
        for f in failures:
            print(" -", f)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
