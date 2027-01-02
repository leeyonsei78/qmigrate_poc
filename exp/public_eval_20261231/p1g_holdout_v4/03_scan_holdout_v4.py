#!/usr/bin/env python3
"""E4-P1g held-out v4 step 3 — file selection, fixture staging and FROZEN P1g scanner run.

Identical selection/timing logic to E4-P1c 03_scan_validation2.py:
  - .py (python group) / .java (java group); exclude dir components test/tests/testing/selftest/
    selftests/vendor/third_party/node_modules/examples/docs/generated and test file-name patterns;
  - strict UTF-8; non-regular files excluded and counted;
  - fixture layout <tmp>/legacy_code/<owner__name>/<repo-relative path>;
  - scan_fixtures(tmp, application_name='e4p1g-holdout-v4-<slug>',
                  include_extended_languages=(group == "java"), include_extended_rules=True,
                  include_p1e_guards=True, include_p1f_guards=True, include_p1g_guards=True).

Outputs: occurrences_holdout_v4.json, files_scanned_holdout_v4.json, results_scan.json,
_scan_log_holdout_v4.txt

LF vs CRLF: clones are made with core.autocrlf=false, core.eol=lf and committed files are LF;
if a Windows checkout uses core.autocrlf=true the working-tree bytes change, so byte-level
hashes (scanner_sha256 assertion below, SHA256SUMS) can differ although the deterministic
summary is computed from paths/lines/rule ids and stays the same.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
WT = HERE.parents[2]
sys.path.insert(0, str(WT / "poc"))
from src import scanner  # noqa: E402

REPOS_DIR = Path(os.environ.get("E4P1G_HOLDOUT_V4_REPOS_DIR", "/workspace/.e4p1_public_eval/p1g_holdout_v4_repos"))
FIXTURE_ROOT = Path(os.environ.get("E4P1G_HOLDOUT_V4_FIXTURE_ROOT", "/workspace/.e4p1_public_eval/p1g_holdout_v4_fixtures"))
PARTS = HERE / "_scan_parts_holdout_v4"
SUFFIX = {"python": ".py", "java": ".java"}
DIR_NAMES = sorted({
    "test", "tests", "testing", "selftest", "selftests", "vendor", "third_party",
    "node_modules", "examples", "docs", "generated",
})
FILE_TEST_PATTERNS = {
    "python": [r"^test_.*\.py$", r".*_test\.py$", r"^conftest\.py$"],
    "java": [r"^Test.*\.java$", r".*(Test|Tests|IT)\.java$"],
}
EXCLUSION_RULE = {
    "description": "same test/vendor exclusion as E4-P1/E4-P1b/E4-P1c: dir components + standard test-file names",
    "dir_names": DIR_NAMES,
    "file_test_patterns": FILE_TEST_PATTERNS,
}
RULE_IDS = [
    ("QMIG-R01", "RSA-2048"), ("QMIG-R02", "ECDSA-P256"), ("QMIG-R03", "AES-128-CBC"),
    ("QMIG-R04", "SHA-1"), ("QMIG-R05", "MD5"), ("QMIG-R06", "TLS-ECDHE-RSA-AES128-CBC-SHA"),
    ("QMIG-R07", "TLS-RSA-AES128-CBC-SHA256"), ("QMIG-R08", "RSA (legacy API)"),
    ("QMIG-R09", "EC (legacy API)"), ("QMIG-R10", "ECDSA (legacy API)"), ("QMIG-R11", "AESManaged (.NET)"),
    ("QMIG-R12", "AES-CBC"),
]


def slug(full_name: str) -> str:
    return full_name.replace("/", "__")


def select_files(repo_root: Path, group: str) -> tuple[list[Path], int]:
    suffix = SUFFIX[group]
    dir_names = {d.lower() for d in DIR_NAMES}
    pats = [re.compile(p) for p in FILE_TEST_PATTERNS[group]]
    eligible: list[Path] = []
    excluded = 0
    for dirpath, dirnames, filenames in os.walk(repo_root):
        rel_dir = Path(dirpath).relative_to(repo_root)
        parts = rel_dir.parts
        if ".git" in parts:
            dirnames[:] = []
            continue
        if any(p.lower() in dir_names for p in parts if p != "."):
            for sub_dp, sub_dn, sub_fn in os.walk(dirpath):
                sub_parts = Path(sub_dp).relative_to(repo_root).parts
                if ".git" in sub_parts:
                    sub_dn[:] = []
                    continue
                excluded += sum(1 for f in sub_fn if f.endswith(suffix))
            dirnames[:] = []
            continue
        for f in filenames:
            if not f.endswith(suffix):
                continue
            if any(rx.search(f) for rx in pats):
                excluded += 1
                continue
            eligible.append((rel_dir / f) if str(rel_dir) != "." else Path(f))
    eligible.sort(key=lambda p: p.as_posix())
    return eligible, excluded


def scan_repo(full_name: str, group: str, expected_commit: str, scanner_sha: str) -> dict:
    part_path = PARTS / f"{slug(full_name)}.json"
    if part_path.exists():
        try:
            part = json.loads(part_path.read_text(encoding="utf-8"))
            if part.get("commit_sha") == expected_commit and part.get("scanner_sha256") == scanner_sha:
                return part
        except Exception:  # noqa: BLE001
            pass
    repo_root = REPOS_DIR / slug(full_name)
    eligible, excluded_count = select_files(repo_root, group)
    ok_files: list[Path] = []
    read_failures: list[dict] = []
    non_files: list[dict] = []
    total_bytes = 0
    for rel in eligible:
        p = repo_root / rel
        if not p.is_file():
            non_files.append({"repo": full_name, "path": rel.as_posix(), "reason": "not a regular file (broken symlink or special file)"})
            continue
        data = p.read_bytes()
        try:
            data.decode("utf-8")
        except UnicodeDecodeError as e:
            read_failures.append({"repo": full_name, "path": rel.as_posix(), "bytes": len(data), "error": f"UnicodeDecodeError: {e}"})
            continue
        total_bytes += len(data)
        ok_files.append(rel)

    fx = FIXTURE_ROOT / slug(full_name)
    if fx.exists():
        shutil.rmtree(fx)
    base = fx / "legacy_code" / slug(full_name)
    t0 = time.perf_counter()
    for rel in ok_files:
        dst = base / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(repo_root / rel, dst)
    copy_seconds = round(time.perf_counter() - t0, 3)

    t0 = time.perf_counter()
    err = None
    cbom = None
    try:
        cbom = scanner.scan_fixtures(
            fx,
            application_name=f"e4p1g-holdout-v4-{slug(full_name)}",
            include_extended_languages=(group == "java"),
            include_extended_rules=True,
            include_p1e_guards=True,
            include_p1f_guards=True,
            include_p1g_guards=True,
        )
    except Exception as e:  # noqa: BLE001
        err = f"{type(e).__name__}: {e}"
    scan_seconds = round(time.perf_counter() - t0, 3)

    repo_occs: list[dict] = []
    files_doc = {}
    scanner_skipped: list[dict] = []
    p1e_path_excluded: list[dict] = []
    p1e_suppressed: list[dict] = []
    p1e_by_guard: dict = {}
    p1e_version = None
    p1f_version = None
    p1g_doc: dict = {}
    if cbom is not None:
        summary = cbom["qmigrate_summary"]
        p1e = summary.get("p1e_guards", {})
        p1e_version = p1e.get("version")
        p1f = summary.get("p1f_guards", {})
        p1f_version = p1f.get("version")
        p1g = summary.get("p1g_refinement", {}) or {}

        def _repo_rel(fixture_file: str) -> str:
            parts = fixture_file.split("/")
            return "/".join(parts[2:]) if len(parts) > 2 else fixture_file

        p1e_path_excluded = [{"file": _repo_rel(e["file"]), "guard": e["guard"]} for e in p1e.get("path_excluded_files", [])]
        p1e_suppressed = [{"file": _repo_rel(e["file"]), "line": e.get("line"), "rule_id": e.get("rule_id"), "guards": e.get("guards", [])}
                         for e in p1e.get("suppressed_occurrences", [])]
        p1e_by_guard = p1e.get("suppressed_by_guard", {})
        p1e_excluded_rels = {e["file"] for e in p1e_path_excluded}
        p1f_path_excluded = [{"file": _repo_rel(e["file"]), "guard": e["guard"]} for e in p1f.get("path_excluded_files", [])]
        p1f_suppressed = [{"file": _repo_rel(e["file"]), "line": e.get("line"), "rule_id": e.get("rule_id"), "guards": e.get("guards", [])}
                          for e in p1f.get("suppressed_occurrences", [])]
        p1f_by_guard = p1f.get("suppressed_by_guard", {})
        p1g_added = [{"file": _repo_rel(e["file"]), "line": e.get("line"), "rule_id": e.get("rule_id"),
                      "pattern": e.get("pattern")} for e in p1g.get("added_occurrences", [])]
        p1g_by_pattern = p1g.get("added_by_pattern", {})
        p1g_doc = {"version": p1g.get("version"), "added_occurrences": p1g_added,
                   "added_count": len(p1g_added), "added_by_pattern": p1g_by_pattern}
        excluded_rels_all = p1e_excluded_rels | {e["file"] for e in p1f_path_excluded}
        for comp in cbom["components"]:
            props = {p["name"]: p["value"] for p in comp["properties"]}
            fixture_file = props["qmigrate:file"]
            repo_rel = "/".join(fixture_file.split("/")[2:])
            for occ in comp["evidence"]["occurrences"]:
                repo_occs.append({
                    "repo": full_name, "group": group, "rule_id": props["qmigrate:ruleId"],
                    "algorithm": props["qmigrate:algorithm"], "file": repo_rel, "line": occ.get("line"),
                    "snippet": occ.get("snippet", ""), "source_type": props.get("qmigrate:sourceType"),
                })
        scanned = summary["files_scanned"]
        scanned_set = set(scanned)
        copied_set = {f"legacy_code/{slug(full_name)}/{rel.as_posix()}" for rel in ok_files}
        missing = sorted(copied_set - scanned_set)
        missing_rels = {m.split("/", 2)[2] for m in missing}
        p1e_excluded_here = sorted(p1e_excluded_rels & missing_rels)
        p1f_excluded_here = sorted({e["file"] for e in p1f_path_excluded} & missing_rels)
        scanner_skip_missing = [m for m in missing if m.split("/", 2)[2] not in excluded_rels_all]
        for m in scanner_skip_missing:
            scanner_skipped.append({"repo": full_name, "path": m.split("/", 2)[2], "reason": "scanner skip rule (filename in SKIP_FILES or path part keys/__pycache__)"})
        files_doc = {
            "group": group,
            "copied_files": [rel.as_posix() for rel in ok_files],
            "scanner_files_scanned": scanned,
            "copied_but_not_scanned": [m.split("/", 2)[2] for m in missing],
            "p1e_path_excluded_files": p1e_excluded_here,
            "p1f_path_excluded_files": p1f_excluded_here,
            "scanner_skipped_files": [m.split("/", 2)[2] for m in scanner_skip_missing],
        }
        by_rule = summary.get("by_rule", {})
        result = {
            "group": group,
            "scan_ok": err is None,
            "error": err,
            "commit_sha": expected_commit,
            "eligible_files": len(eligible),
            "excluded_files": excluded_count,
            "read_failures": len(read_failures),
            "non_regular_files": len(non_files),
            "copied_files": len(ok_files),
            "copied_bytes": total_bytes,
            "files_scanned": summary.get("files_scanned_count"),
            "copied_but_not_scanned": len(missing),
            "p1e_path_excluded_files": len(p1e_excluded_here),
            "p1e_suppressed_occurrences": len(p1e_suppressed),
            "p1e_suppressed_by_guard": p1e_by_guard,
            "p1f_path_excluded_files": len(p1f_excluded_here),
            "p1f_suppressed_occurrences": len(p1f_suppressed),
            "p1f_suppressed_by_guard": p1f_by_guard,
            "p1g_added_occurrences": len(p1g_added),
            "p1g_added_by_pattern": p1g_by_pattern,
            "scanner_skipped_files": len(scanner_skip_missing),
            "components_total": summary.get("components_total"),
            "occurrences_total": summary.get("occurrences_total"),
            "quantum_vulnerable_occurrences": summary.get("quantum_vulnerable_occurrences"),
            "classically_weak_occurrences": summary.get("classically_weak_occurrences"),
            "by_rule": {
                rid: {"algorithm": v["algorithm"], "components": v["components"], "occurrences": v["occurrences"]}
                for rid, v in by_rule.items()
            },
            "copy_seconds": copy_seconds,
            "scan_seconds": scan_seconds,
        }
    else:
        result = {
            "group": group, "scan_ok": False, "error": err, "commit_sha": expected_commit,
            "eligible_files": len(eligible), "excluded_files": excluded_count,
            "copied_files": len(ok_files), "copy_seconds": copy_seconds, "scan_seconds": scan_seconds,
        }
    part = {
        "repo": full_name, "group": group, "commit_sha": expected_commit, "scanner_sha256": scanner_sha,
        "result": result, "occurrences": repo_occs, "files_doc": files_doc,
        "p1e_guards": {
            "version": p1e_version,
            "path_excluded_files": p1e_path_excluded,
            "suppressed_occurrences": p1e_suppressed,
            "suppressed_by_guard": p1e_by_guard,
        },
        "p1f_guards": {
            "version": p1f_version if cbom is not None else None,
            "path_excluded_files": p1f_path_excluded if cbom is not None else [],
            "suppressed_occurrences": p1f_suppressed if cbom is not None else [],
            "suppressed_by_guard": p1f_by_guard if cbom is not None else {},
        },
        "p1g_refinement": p1g_doc,
        "read_failures": read_failures, "scanner_skipped": scanner_skipped, "non_files": non_files,
        "tag": "holdout_v4",
    }
    PARTS.mkdir(parents=True, exist_ok=True)
    part_path.write_text(json.dumps(part, ensure_ascii=False) + "\n", encoding="utf-8")
    shutil.rmtree(fx, ignore_errors=True)
    return part


def main() -> None:
    manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    clones = json.loads((HERE / "clones_holdout_v4.json").read_text(encoding="utf-8"))
    scanner_sha = hashlib.sha256((WT / "poc/src/scanner.py").read_bytes()).hexdigest()
    assert scanner_sha == manifest["rule_freeze"]["scanner_sha256"], "scanner source changed — rule freeze violated"
    PARTS.mkdir(parents=True, exist_ok=True)

    results = {
        "meta": {
            "experiment": "E4-P1g held-out v4 evaluation — frozen P1g extended scanner + P1e/P1f/P1g guards on a new public-repository corpus",
            "run_tag": "holdout_v4",
            "protocol": "exp/public_eval_20261231/p1g_holdout_v4/holdout_v4_protocol.md",
            "date": "2027-01-02",
            "scanner_source": "poc/src/scanner.py (extended rules v3 + P1e guards e4-p1e-v1 + P1f guards e4-p1f-v1 + P1g refinement e4-p1g-v1, include_extended_rules=True, include_p1e_guards=True, include_p1f_guards=True, include_p1g_guards=True, FROZEN)",
            "scanner_version": scanner.SCANNER_VERSION,
            "p1e_guards_version": manifest["rule_freeze"].get("p1e_guards_version"),
            "p1f_guards_version": manifest["rule_freeze"].get("p1f_guards_version"),
            "p1g_version": manifest["rule_freeze"].get("p1g_version"),
            "scanner_sha256": scanner_sha,
            "call": "scan_fixtures(<tmp>, application_name='e4p1g-holdout-v4-<owner__name>', include_extended_languages=<group=='java'>, include_extended_rules=True, include_p1e_guards=True, include_p1f_guards=True, include_p1g_guards=True)",
            "fixture_layout": "<tmp>/legacy_code/<owner__name>/<repo-relative path>",
            "exclusion_rule": {**EXCLUSION_RULE, "vcs": ".git directory excluded from traversal", "suffix": SUFFIX},
            "encoding_rule": "files are read strictly as UTF-8; non-UTF-8 files are excluded and counted in read_failures; non-regular files are counted in non_regular_files",
            "repos_dir_not_committed": str(REPOS_DIR),
        },
        "repos": {},
        "read_failures": [],
        "scanner_skipped": [],
        "non_regular_files": [],
        "p1e_guards": {},
        "p1f_guards": {},
        "p1g_refinement": {},
    }
    occurrences: list[dict] = []
    files_scanned_doc: dict[str, dict] = {}
    log_lines: list[str] = []
    p1g_added_total: list[dict] = []

    for group in ("python", "java"):
        for full_name in manifest["selected"][group]:
            rec = clones.get(full_name, {})
            if not rec.get("clone_ok"):
                raise SystemExit(f"clone missing for selected repo {full_name}")
            part = scan_repo(full_name, group, rec.get("commit_sha"), scanner_sha)
            r = part["result"]
            cand = next(c for c in manifest["candidates"][group] if c["full_name"] == full_name)
            r["stars"] = cand.get("stars")
            r["license"] = cand.get("license_key")
            r["commit_date"] = rec.get("commit_date")
            results["repos"][full_name] = r
            results["read_failures"].extend(part["read_failures"])
            results["scanner_skipped"].extend(part["scanner_skipped"])
            results["non_regular_files"].extend(part["non_files"])
            results["p1e_guards"][full_name] = part.get("p1e_guards", {})
            results["p1f_guards"][full_name] = part.get("p1f_guards", {})
            results["p1g_refinement"][full_name] = part.get("p1g_refinement", {})
            for a in (part.get("p1g_refinement", {}) or {}).get("added_occurrences", []):
                p1g_added_total.append({"repo": full_name, **a})
            occurrences.extend(part["occurrences"])
            if part["files_doc"]:
                files_scanned_doc[full_name] = part["files_doc"]
            line = (f"{group:6} {full_name:40} elig={r.get('eligible_files', 0):6} excl={r.get('excluded_files', 0):5} "
                    f"copied={r.get('copied_files', 0):6} bytes={r.get('copied_bytes', 0):9} nonutf8={r.get('read_failures', 0)} "
                    f"nonfile={r.get('non_regular_files', 0)} scanned={r.get('files_scanned')} p1e_pathexcl={r.get('p1e_path_excluded_files', 0)} "
                    f"p1e_suppressed={r.get('p1e_suppressed_occurrences', 0)} p1f_pathexcl={r.get('p1f_path_excluded_files', 0)} "
                    f"p1f_suppressed={r.get('p1f_suppressed_occurrences', 0)} p1g_added={r.get('p1g_added_occurrences', 0)} comps={r.get('components_total')} "
                    f"occ={r.get('occurrences_total')} copy={r.get('copy_seconds')}s scan={r.get('scan_seconds')}s err={r.get('error')}")
            log_lines.append(line)
            print(line, flush=True)
            _write_aggregates(results, occurrences, files_scanned_doc, log_lines, RULE_IDS, p1g_added_total)
    print("done", flush=True)


def _write_aggregates(results, occurrences, files_scanned_doc, log_lines, rule_ids, p1g_added_total):
    results["totals"] = {
        "repos_total": len(results["repos"]),
        "repos_with_findings": sum(1 for r in results["repos"].values() if r.get("occurrences_total")),
        "eligible_files": sum(r.get("eligible_files", 0) for r in results["repos"].values()),
        "excluded_files": sum(r.get("excluded_files", 0) for r in results["repos"].values()),
        "copied_files": sum(r.get("copied_files", 0) for r in results["repos"].values()),
        "copied_bytes": sum(r.get("copied_bytes", 0) for r in results["repos"].values()),
        "files_scanned": sum(r.get("files_scanned", 0) for r in results["repos"].values()),
        "read_failures": len(results["read_failures"]),
        "scanner_skipped_files": len(results["scanner_skipped"]),
        "non_regular_files": len(results["non_regular_files"]),
        "p1e_path_excluded_files": sum(r.get("p1e_path_excluded_files", 0) for r in results["repos"].values()),
        "p1e_suppressed_occurrences": sum(r.get("p1e_suppressed_occurrences", 0) for r in results["repos"].values()),
        "p1f_path_excluded_files": sum(r.get("p1f_path_excluded_files", 0) for r in results["repos"].values()),
        "p1f_suppressed_occurrences": sum(r.get("p1f_suppressed_occurrences", 0) for r in results["repos"].values()),
        "p1g_added_occurrences": sum(r.get("p1g_added_occurrences", 0) for r in results["repos"].values()),
        "components_total": sum(r.get("components_total", 0) for r in results["repos"].values()),
        "occurrences_total": sum(r.get("occurrences_total", 0) for r in results["repos"].values()),
        "quantum_vulnerable_occurrences": sum(r.get("quantum_vulnerable_occurrences", 0) for r in results["repos"].values()),
        "classically_weak_occurrences": sum(r.get("classically_weak_occurrences", 0) for r in results["repos"].values()),
        "copy_seconds_total": round(sum(r.get("copy_seconds", 0) for r in results["repos"].values()), 3),
        "scan_seconds_total": round(sum(r.get("scan_seconds", 0) for r in results["repos"].values()), 3),
    }
    by_rule: dict[str, dict] = {}
    for rid, alg in rule_ids:
        rr = [r.get("by_rule", {}).get(rid) for r in results["repos"].values() if r.get("by_rule", {}).get(rid)]
        by_rule[rid] = {
            "algorithm": alg,
            "components": sum(x["components"] for x in rr),
            "occurrences": sum(x["occurrences"] for x in rr),
            "repos_with_findings": sum(1 for r in results["repos"].values() if r.get("by_rule", {}).get(rid)),
        }
    results["by_rule"] = by_rule
    sup_by_guard: dict[str, int] = {}
    for g in results.get("p1e_guards", {}).values():
        for k, v in (g.get("suppressed_by_guard") or {}).items():
            sup_by_guard[k] = sup_by_guard.get(k, 0) + v
    results["p1e_guard_totals"] = {
        "version": results.get("meta", {}).get("p1e_guards_version"),
        "path_excluded_files": results["totals"]["p1e_path_excluded_files"],
        "suppressed_occurrences": results["totals"]["p1e_suppressed_occurrences"],
        "suppressed_by_guard": dict(sorted(sup_by_guard.items())),
    }
    sup_by_guard_f: dict[str, int] = {}
    for g in results.get("p1f_guards", {}).values():
        for k, v in (g.get("suppressed_by_guard") or {}).items():
            sup_by_guard_f[k] = sup_by_guard_f.get(k, 0) + v
    results["p1f_guard_totals"] = {
        "version": results.get("meta", {}).get("p1f_guards_version"),
        "path_excluded_files": results["totals"]["p1f_path_excluded_files"],
        "suppressed_occurrences": results["totals"]["p1f_suppressed_occurrences"],
        "suppressed_by_guard": dict(sorted(sup_by_guard_f.items())),
    }
    p1g_by_pattern_total: dict[str, int] = {}
    for g in results.get("p1g_refinement", {}).values():
        for k, v in (g.get("added_by_pattern") or {}).items():
            p1g_by_pattern_total[k] = p1g_by_pattern_total.get(k, 0) + v
    p1g_added_sorted = sorted(p1g_added_total, key=lambda a: (a["repo"], a["file"], a.get("line") or 0, a["rule_id"]))
    results["p1g_refinement_totals"] = {
        "version": results.get("meta", {}).get("p1g_version"),
        "added_count": len(p1g_added_sorted),
        "added_by_pattern": dict(sorted(p1g_by_pattern_total.items())),
        "added_occurrences": p1g_added_sorted,
    }
    results["by_repo_totals"] = {
        name: {
            "group": r.get("group"), "stars": r.get("stars"), "license": r.get("license"),
            "commit_sha": r.get("commit_sha"), "eligible_files": r.get("eligible_files"),
            "copied_files": r.get("copied_files"), "copied_bytes": r.get("copied_bytes"),
            "components_total": r.get("components_total"), "occurrences_total": r.get("occurrences_total"),
            "scan_seconds": r.get("scan_seconds"),
        }
        for name, r in results["repos"].items()
    }
    occurrences.sort(key=lambda o: (o["repo"], o["file"], o["line"] or 0, o["rule_id"]))
    (HERE / "occurrences_holdout_v4.json").write_text(json.dumps(occurrences, ensure_ascii=False) + "\n", encoding="utf-8")
    (HERE / "files_scanned_holdout_v4.json").write_text(json.dumps(files_scanned_doc, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    (HERE / "results_scan.json").write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (HERE / "_scan_log_holdout_v4.txt").write_text("\n".join(log_lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
