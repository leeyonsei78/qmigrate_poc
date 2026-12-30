#!/usr/bin/env python3
"""E4-P1 step 3 — file selection, fixture staging and Stage-1 scanner execution on real public code.

Usage: python3 03_scan.py <tag>
  tag = "primary"  → protocol-faithful exclusion: vendor/test paths excluded, where test files are
                     excluded both by directory component and by test-file naming convention
                     (see EXCLUSION_RULES["primary"]).
  tag = "runA"     → sensitivity variant: exclusion by the explicitly listed directory component
                     names ONLY (test, tests, vendor, third_party, node_modules, examples, docs,
                     generated); test-named files outside such directories are NOT excluded.
Both variants scan identical suffixes (.py for the python corpus, .java for the java corpus) with
the unmodified scanner.

Per repository:
  1. select source files (suffix + exclusion rule), exclude VCS metadata .git;
  2. read each selected file strictly as UTF-8 (the scanner's own `path.read_text(encoding="utf-8")`
     has no error handling; non-UTF-8 files are recorded in read_failures and NOT copied — they
     would abort the whole repository scan);
  3. copy to a temporary fixture tree  <tmp>/legacy_code/<owner>__<name>/<repo-relative path>
     and run the unmodified scanner:
        scan_fixtures(tmp, application_name=..., include_extended_languages=(group == "java"))
     (RULES and scanner.py are not modified);
  4. collect every occurrence from the CBOM and per-repo timings/counts.

Outputs (per tag): results_<tag>.json, occurrences_<tag>.json, files_scanned_<tag>.json, _scan_log_<tag>.txt
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORKTREE = HERE.parents[2]  # /workspace/wt/e4p1
sys.path.insert(0, str(WORKTREE / "poc"))
from src import scanner  # noqa: E402

REPOS_DIR = Path(os.environ.get("E4P1_REPOS_DIR", "/workspace/.e4p1_public_eval/repos"))
FIXTURE_ROOT = Path(os.environ.get("E4P1_FIXTURE_ROOT", "/workspace/.e4p1_public_eval/fixtures"))
SEED = 20261231
SUFFIX = {"python": ".py", "java": ".java"}

# Directory components excluded in BOTH variants (protocol list + brief's "generated").
LISTED_DIR_NAMES = {"test", "tests", "vendor", "third_party", "node_modules", "examples", "docs", "generated"}
# "primary" additionally treats these directories as test directories (unit-test packages by name).
EXTRA_TEST_DIR_NAMES = {"testing", "selftest", "selftests"}

EXCLUSION_RULES = {
    "runA": {
        "description": "path-component-only exclusion: directory component (case-insensitive) in LISTED_DIR_NAMES",
        "dir_names": sorted(LISTED_DIR_NAMES),
        "file_test_patterns": [],
    },
    "primary": {
        "description": "protocol test/vendor exclusion: LISTED_DIR_NAMES + EXTRA_TEST_DIR_NAMES directory components, plus standard test-file names",
        "dir_names": sorted(LISTED_DIR_NAMES | EXTRA_TEST_DIR_NAMES),
        "file_test_patterns": {
            "python": [r"^test_.*\.py$", r".*_test\.py$", r"^conftest\.py$"],
            "java": [r"^Test.*\.java$", r".*(Test|Tests|IT)\.java$"],
        },
    },
}


def slug(full_name: str) -> str:
    return full_name.replace("/", "__")


def select_files(repo_root: Path, group: str, tag: str) -> tuple[list[Path], int]:
    """Return (eligible repo-relative paths, count of suffix files excluded)."""
    suffix = SUFFIX[group]
    rule = EXCLUSION_RULES[tag]
    dir_names = {d.lower() for d in rule["dir_names"]}
    file_patterns = [re.compile(p) for p in rule["file_test_patterns"].get(group, [])] if rule["file_test_patterns"] else []
    eligible: list[Path] = []
    excluded = 0
    for dirpath, dirnames, filenames in os.walk(repo_root):
        rel_dir = Path(dirpath).relative_to(repo_root)
        parts = rel_dir.parts
        if ".git" in parts:
            dirnames[:] = []
            continue
        if any(p.lower() in dir_names for p in parts if p != "."):
            # count every suffix file in the excluded subtree (not only the top level)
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
            if any(rx.search(f) for rx in file_patterns):
                excluded += 1
                continue
            eligible.append((rel_dir / f) if str(rel_dir) != "." else Path(f))
    eligible.sort(key=lambda p: p.as_posix())
    return eligible, excluded


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in EXCLUSION_RULES:
        raise SystemExit("usage: 03_scan.py primary|runA")
    tag = sys.argv[1]
    manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    clones = json.loads((HERE / "clones.json").read_text(encoding="utf-8"))
    results_path = HERE / f"results_{tag}.json"
    occ_path = HERE / f"occurrences_{tag}.json"
    files_scanned_path = HERE / f"files_scanned_{tag}.json"
    log_path = HERE / f"_scan_log_{tag}.txt"

    import hashlib
    results = {
        "meta": {
            "experiment": "E4-P1 public code scanner measurement",
            "run_tag": tag,
            "protocol": "qmigrate_public_eval_protocol_20261231.md (E4-P1)",
            "date": "2026-12-31",
            "scanner_source": "poc/src/scanner.py",
            "scanner_version": scanner.SCANNER_VERSION,
            "worktree_head": os.popen(f"git -C {WORKTREE} rev-parse HEAD").read().strip(),
            "scanner_sha256": hashlib.sha256((WORKTREE / "poc/src/scanner.py").read_bytes()).hexdigest(),
            "call": "scan_fixtures(<tmp>, application_name='e4p1-<repo>', include_extended_languages=<group=='java'>)",
            "fixture_layout": "<tmp>/legacy_code/<owner>__<name>/<repo-relative path>",
            "exclusion_rule": {**EXCLUSION_RULES[tag], "vcs": ".git directory excluded from traversal", "suffix": SUFFIX},
            "encoding_rule": "files are read strictly as UTF-8; non-UTF-8 files are excluded and counted in read_failures (scanner would raise UnicodeDecodeError)",
            "seed": SEED,
            "repos_dir_not_committed": str(REPOS_DIR),
        },
        "repos": {},
        "read_failures": [],
        "scanner_skipped": [],
    }

    occurrences: list[dict] = []
    files_scanned_doc: dict[str, dict] = {}
    log_lines: list[str] = []

    for group in ("python", "java"):
        for full_name in manifest["selected"][group]:
            repo_root = REPOS_DIR / slug(full_name)
            rec = clones.get(full_name, {})
            if not (repo_root / ".git").exists() or not rec.get("clone_ok"):
                results["repos"][full_name] = {"group": group, "scan_ok": False, "error": "clone missing"}
                continue
            eligible, excluded_count = select_files(repo_root, group, tag)
            ok_files: list[Path] = []
            read_failures_repo: list[dict] = []
            total_bytes = 0
            for rel in eligible:
                p = repo_root / rel
                data = p.read_bytes()
                try:
                    data.decode("utf-8")
                except UnicodeDecodeError as e:
                    read_failures_repo.append({
                        "repo": full_name, "path": rel.as_posix(), "bytes": len(data),
                        "error": f"UnicodeDecodeError: {e}",
                    })
                    continue
                total_bytes += len(data)
                ok_files.append(rel)

            fx = FIXTURE_ROOT / tag / slug(full_name)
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
                cbom = scanner.scan_fixtures(fx, application_name=f"e4p1-{slug(full_name)}", include_extended_languages=(group == "java"))
            except Exception as e:  # noqa: BLE001
                err = f"{type(e).__name__}: {e}"
            scan_seconds = round(time.perf_counter() - t0, 3)

            repo_occs: list[dict] = []
            summary = {}
            cand = next(c for c in manifest["candidates"][group] if c["full_name"] == full_name)
            if cbom is not None:
                summary = cbom["qmigrate_summary"]
                for comp in cbom["components"]:
                    props = {p["name"]: p["value"] for p in comp["properties"]}
                    rule_id = props["qmigrate:ruleId"]
                    alg = props["qmigrate:algorithm"]
                    fixture_file = props["qmigrate:file"]
                    parts = fixture_file.split("/")
                    repo_rel = "/".join(parts[2:])
                    for occ in comp["evidence"]["occurrences"]:
                        repo_occs.append({
                            "repo": full_name, "group": group, "rule_id": rule_id, "algorithm": alg,
                            "file": repo_rel, "line": occ.get("line"), "snippet": occ.get("snippet", ""),
                            "source_type": props.get("qmigrate:sourceType"),
                        })
                scanned = summary["files_scanned"]
                scanned_set = set(scanned)
                copied_set = {f"legacy_code/{slug(full_name)}/{rel.as_posix()}" for rel in ok_files}
                missing = sorted(copied_set - scanned_set)
                for m in missing:
                    results["scanner_skipped"].append({"repo": full_name, "path": m.split("/", 2)[2], "reason": "scanner skip rule (filename in SKIP_FILES or path part keys/__pycache__)"})
                files_scanned_doc[full_name] = {
                    "group": group,
                    "copied_files": [rel.as_posix() for rel in ok_files],
                    "scanner_files_scanned": scanned,
                    "copied_but_not_scanned": [m.split("/", 2)[2] for m in missing],
                }
                by_rule = summary.get("by_rule", {})
                results["repos"][full_name] = {
                    "group": group,
                    "scan_ok": err is None,
                    "error": err,
                    "stars": cand["stars"],
                    "license": cand["license_key"],
                    "commit_sha": rec.get("commit_sha"),
                    "commit_date": rec.get("commit_date"),
                    "default_branch": cand["default_branch"],
                    "eligible_files": len(eligible),
                    "excluded_files": excluded_count,
                    "read_failures": len(read_failures_repo),
                    "copied_files": len(ok_files),
                    "copied_bytes": total_bytes,
                    "files_scanned": summary.get("files_scanned_count"),
                    "copied_but_not_scanned": len(missing),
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
                results["repos"][full_name] = {
                    "group": group, "scan_ok": False, "error": err,
                    "eligible_files": len(eligible), "excluded_files": excluded_count,
                    "copied_files": len(ok_files), "copy_seconds": copy_seconds, "scan_seconds": scan_seconds,
                }
            results["read_failures"].extend(read_failures_repo)
            occurrences.extend(repo_occs)
            log_lines.append(
                f"{group:6} {full_name:45} elig={len(eligible):5} excl={excluded_count:5} copied={len(ok_files):5} nonutf8={len(read_failures_repo):3} "
                f"scanned={summary.get('files_scanned_count')} comps={summary.get('components_total')} occ={summary.get('occurrences_total')} "
                f"copy={copy_seconds}s scan={scan_seconds}s err={err}"
            )
            print(log_lines[-1], flush=True)
            shutil.rmtree(fx, ignore_errors=True)

    # totals
    tot = {
        "repos_total": len(results["repos"]),
        "repos_with_findings": sum(1 for r in results["repos"].values() if r.get("occurrences_total")),
        "eligible_files": sum(r.get("eligible_files", 0) for r in results["repos"].values()),
        "excluded_files": sum(r.get("excluded_files", 0) for r in results["repos"].values()),
        "copied_files": sum(r.get("copied_files", 0) for r in results["repos"].values()),
        "copied_bytes": sum(r.get("copied_bytes", 0) for r in results["repos"].values()),
        "files_scanned": sum(r.get("files_scanned", 0) for r in results["repos"].values()),
        "read_failures": len(results["read_failures"]),
        "scanner_skipped_files": len(results["scanner_skipped"]),
        "components_total": sum(r.get("components_total", 0) for r in results["repos"].values()),
        "occurrences_total": sum(r.get("occurrences_total", 0) for r in results["repos"].values()),
        "quantum_vulnerable_occurrences": sum(r.get("quantum_vulnerable_occurrences", 0) for r in results["repos"].values()),
        "classically_weak_occurrences": sum(r.get("classically_weak_occurrences", 0) for r in results["repos"].values()),
        "copy_seconds_total": round(sum(r.get("copy_seconds", 0) for r in results["repos"].values()), 3),
        "scan_seconds_total": round(sum(r.get("scan_seconds", 0) for r in results["repos"].values()), 3),
    }
    by_rule: dict[str, dict] = {}
    for rid, meta in (("QMIG-R01", "RSA-2048"), ("QMIG-R02", "ECDSA-P256"), ("QMIG-R03", "AES-128-CBC"), ("QMIG-R04", "SHA-1"), ("QMIG-R05", "MD5"), ("QMIG-R06", "TLS-ECDHE-RSA-AES128-CBC-SHA"), ("QMIG-R07", "TLS-RSA-AES128-CBC-SHA256"), ("QMIG-R08", "RSA (legacy API)"), ("QMIG-R09", "EC (legacy API)"), ("QMIG-R10", "ECDSA (legacy API)"), ("QMIG-R11", "AESManaged (.NET)")):
        rr = [r.get("by_rule", {}).get(rid) for r in results["repos"].values() if r.get("by_rule", {}).get(rid)]
        by_rule[rid] = {
            "algorithm": meta,
            "components": sum(x["components"] for x in rr),
            "occurrences": sum(x["occurrences"] for x in rr),
            "repos_with_findings": sum(1 for r in results["repos"].values() if r.get("by_rule", {}).get(rid)),
        }
    results["totals"] = tot
    results["by_rule"] = by_rule
    results["by_repo_totals"] = {
        name: {"group": r.get("group"), "stars": r.get("stars"), "license": r.get("license"), "commit_sha": r.get("commit_sha"),
               "eligible_files": r.get("eligible_files"), "copied_files": r.get("copied_files"), "copied_bytes": r.get("copied_bytes"),
               "components_total": r.get("components_total"), "occurrences_total": r.get("occurrences_total"),
               "scan_seconds": r.get("scan_seconds")}
        for name, r in results["repos"].items()
    }

    occ_path.write_text(json.dumps(occurrences, ensure_ascii=False) + "\n", encoding="utf-8")
    files_scanned_path.write_text(json.dumps(files_scanned_doc, ensure_ascii=False, indent=1), encoding="utf-8")
    results_path.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    log_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    print(json.dumps(tot, indent=1), flush=True)
    print("done", flush=True)


if __name__ == "__main__":
    main()
