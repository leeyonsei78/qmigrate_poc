#!/usr/bin/env python3
"""E4-P1g held-out v4 — one-shot laptop (CPU-only) orchestrator.

Runs, in order, on the user's Windows laptop in the repository root:

  1. scanner freeze check: sha256(poc/src/scanner.py) == manifest.json["rule_freeze"]["scanner_sha256"]
  2. unit tests: `python -m pytest -q` in poc/ (skip with --skip-tests)
  3. 02_clone_holdout_v4.py  — pinned-SHA shallow clones under .e4p1g_cache/holdout_v4_repos
  4. 03_scan_holdout_v4.py   — frozen P1g scan (per-repo cache .e4p1g_cache is NOT in the repo path)
  5. 04_sample_precision_holdout_v4.py — blind precision sheet (seed 20270401, cap 10/repo)
  6. 05_sample_recall_holdout_v4.py    — blind recall sheet (seed 20270402, cap 10/repo)
  7. prints the LAPTOP SUMMARY block with SHA-256 hashes (also written to
     laptop_run_summary_holdout_v4.json) and compares the deterministic artifact hashes with
     expected_hashes_holdout_v4.json (sandbox CPython 3.12 reference; a mismatch is reported,
     never hidden)
  8. with --commit-push: removes the scan cache, stages ONLY this folder, commits and pushes
     exp/e4-p1g-recall-v4, then prints the commit SHA and the remote ref.

Resumable: re-running the same command continues from the clone/scan caches.
It NEVER runs 06 (sealing) or 07 (finalize) — blind verdicts are written by the labeller
from the two review sheets only, in a later step.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
CACHE_ROOT = REPO_ROOT / ".e4p1g_cache"
BRANCH = "exp/e4-p1g-recall-v4"


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def run_step(script: str, env: dict[str, str], *, cwd: Path) -> None:
    print(f"\n=== RUN {script} ===", flush=True)
    rc = subprocess.run([sys.executable, str(HERE / script)], cwd=str(cwd), env=env).returncode
    if rc != 0:
        raise SystemExit(f"step {script} failed (exit {rc}); fix the issue and rerun the same command "
                         "(clone/scan caches resume where they stopped)")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-tests", action="store_true", help="skip the pytest step")
    ap.add_argument("--commit-push", action="store_true", help="commit this folder and push the branch")
    ap.add_argument("--repos-dir", default=None, help="override the clone directory")
    args = ap.parse_args()

    manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    expected_scanner = manifest["rule_freeze"]["scanner_sha256"]
    scanner_sha = sha256_file(REPO_ROOT / "poc" / "src" / "scanner.py")
    if scanner_sha != expected_scanner:
        raise SystemExit(
            "FROZEN SCANNER MISMATCH — do not scan.\n"
            f"  expected {expected_scanner}\n  actual   {scanner_sha}\n"
            "Check out the exact frozen commit/branch (core.autocrlf=false) and rerun."
        )
    print(f"scanner freeze OK: {scanner_sha}")

    branch = subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=str(REPO_ROOT),
                            capture_output=True, text=True).stdout.strip()
    if branch != BRANCH:
        print(f"WARNING: current git branch is {branch!r}, expected {BRANCH!r}")
    else:
        print(f"branch OK: {branch}")

    if not args.skip_tests:
        print("\n=== RUN pytest (poc/) ===", flush=True)
        rc = subprocess.run([sys.executable, "-m", "pytest", "-q"], cwd=str(REPO_ROOT / "poc")).returncode
        if rc != 0:
            raise SystemExit("pytest failed — do not scan until the unit tests pass")

    env = dict(os.environ)
    env.setdefault("E4P1G_HOLDOUT_V4_REPOS_DIR", args.repos_dir or str(CACHE_ROOT / "holdout_v4_repos"))
    env.setdefault("E4P1G_HOLDOUT_V4_FIXTURE_ROOT", str(CACHE_ROOT / "holdout_v4_fixtures"))
    env.setdefault("E4P1G_HOLDOUT_V4_CLONE_WORKERS", "3")
    print(f"repos dir: {env['E4P1G_HOLDOUT_V4_REPOS_DIR']}")

    for script in ("02_clone_holdout_v4.py", "03_scan_holdout_v4.py",
                   "04_sample_precision_holdout_v4.py", "05_sample_recall_holdout_v4.py"):
        run_step(script, env, cwd=REPO_ROOT)

    # ---------------- summary ----------------
    clones = json.loads((HERE / "clones_holdout_v4.json").read_text(encoding="utf-8"))
    scan = json.loads((HERE / "results_scan.json").read_text(encoding="utf-8"))
    manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    ps = json.loads((HERE / "precision_sample_holdout_v4.json").read_text(encoding="utf-8"))
    rc_doc = json.loads((HERE / "recall_candidates_holdout_v4_blind.json").read_text(encoding="utf-8"))

    sel = manifest["selected"]["python"] + manifest["selected"]["java"]
    pinned_ok = sum(1 for n in sel if clones.get(n, {}).get("pinned_sha_ok"))

    hashes = {
        "occurrences_holdout_v4.json": sha256_file(HERE / "occurrences_holdout_v4.json"),
        "files_scanned_holdout_v4.json": sha256_file(HERE / "files_scanned_holdout_v4.json"),
        "precision_sample_holdout_v4.json": sha256_file(HERE / "precision_sample_holdout_v4.json"),
        "recall_candidates_holdout_v4_blind.json": sha256_file(HERE / "recall_candidates_holdout_v4_blind.json"),
    }
    ref = {}
    ref_path = HERE / "expected_hashes_holdout_v4.json"
    if ref_path.is_file():
        ref = json.loads(ref_path.read_text(encoding="utf-8"))

    summary = {
        "run_tag": "p1g_holdout_v4",
        "scanner_sha256": scanner_sha,
        "scanner_freeze_ok": scanner_sha == expected_scanner,
        "repos_selected": len(sel),
        "repos_python": len(manifest["selected"]["python"]),
        "repos_java": len(manifest["selected"]["java"]),
        "pinned_sha_ok": pinned_ok,
        "substitutions": manifest.get("substitutions", []),
        "files_scanned": scan["totals"]["files_scanned"],
        "occurrences_total": scan["totals"]["occurrences_total"],
        "p1g_added_occurrences": scan["totals"].get("p1g_added_occurrences"),
        "p1g_added_by_pattern": (scan.get("p1g_refinement_totals", {}) or {}).get("added_by_pattern", {}),
        "precision_sample_size": ps["sample_size"],
        "precision_population": ps["population_size"],
        "precision_cap_per_repo": ps["strata"]["cap"],
        "recall_sample_size": rc_doc["sample_size"],
        "recall_pool_size": rc_doc["pool_size"],
        "recall_cap_per_repo": rc_doc["strata"]["cap"],
        "artifact_sha256": hashes,
        "reference_sha256": ref.get("artifact_sha256", {}),
        "reference_match": ({k: (ref.get("artifact_sha256", {}).get(k) == v) for k, v in hashes.items()}
                            if ref.get("artifact_sha256") else {}),
    }
    (HERE / "laptop_run_summary_holdout_v4.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    lines = [
        "================ P1G V4 LAPTOP SUMMARY (copy this block back) ================",
        f"SCANNER_SHA256 {scanner_sha}",
        f"SCANNER_FREEZE_OK {summary['scanner_freeze_ok']}",
        f"REPOS_SELECTED {summary['repos_selected']} (python {summary['repos_python']}, java {summary['repos_java']}) PINNED_SHA_OK {pinned_ok}",
        f"SUBSTITUTIONS {len(summary['substitutions'])}",
        f"FILES_SCANNED {summary['files_scanned']}",
        f"OCCURRENCES_TOTAL {summary['occurrences_total']}",
        f"P1G_ADDED_OCCURRENCES {summary['p1g_added_occurrences']}",
        f"P1G_ADDED_BY_PATTERN {json.dumps(summary['p1g_added_by_pattern'], sort_keys=True)}",
        f"PRECISION_SAMPLE_N {summary['precision_sample_size']} (population {summary['precision_population']}, cap {summary['precision_cap_per_repo']}/repo)",
        f"RECALL_SAMPLE_N {summary['recall_sample_size']} (pool {summary['recall_pool_size']}, cap {summary['recall_cap_per_repo']}/repo)",
    ]
    for k, v in hashes.items():
        lines.append(f"SHA256 {k} {v}")
    for k, ok in summary["reference_match"].items():
        lines.append(f"REFERENCE_MATCH {k} {'MATCH' if ok else 'MISMATCH'}")
    lines.append("==============================================================================")
    block = "\n".join(lines)
    print("\n" + block + "\n", flush=True)

    if args.commit_push:
        # never commit scan caches / bytecode
        shutil.rmtree(HERE / "_scan_parts_holdout_v4", ignore_errors=True)
        for pc in HERE.rglob("__pycache__"):
            shutil.rmtree(pc, ignore_errors=True)
        rel = HERE.relative_to(REPO_ROOT).as_posix()
        def git(*gargs: str, check: bool = True) -> subprocess.CompletedProcess:
            return subprocess.run(["git", *gargs], cwd=str(REPO_ROOT), text=True,
                                  capture_output=True, check=check)
        git("add", "--", rel)
        st = git("status", "--short").stdout
        print("--- git status --short ---\n" + st)
        if not st.strip():
            print("nothing to commit")
        else:
            msg = "exp(E4-P1g holdout v4): laptop clone, scan, and blind samples (Windows 11, CPython 3.13)"
            c = git("commit", "-m", msg)
            print(c.stdout.strip())
        p = git("push", "origin", BRANCH, check=False)
        print(p.stdout.strip())
        if p.returncode != 0:
            print(p.stderr.strip())
            raise SystemExit("git push failed — run `git push origin " + BRANCH + "` manually after checking the error")
        sha = git("rev-parse", "HEAD").stdout.strip()
        lsr = git("ls-remote", "origin", f"refs/heads/{BRANCH}").stdout.strip()
        print(f"COMMIT_SHA {sha}")
        print(f"REMOTE_REF {lsr}")


if __name__ == "__main__":
    main()
