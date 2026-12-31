#!/usr/bin/env python3
"""E4-P1b — development-corpus calibration run (E4-P1's 20 repos ONLY).

The development corpus is the 20 repositories already measured in E4-P1.  It is used only to
design and calibrate the extended rules; the validation corpus is collected and scanned later,
once the rules are frozen.

What it does:
  1. selects the same files as E4-P1 "primary" (same exclusion rule: directory components +
     test-file names; suffix .py for Python group / .java for Java group; UTF-8 check);
  2. copies them to a temporary fixture tree and runs
        scanner.scan_fixtures(tmp, application_name=..., include_extended_languages=(group=="java"),
                               include_extended_rules=True)
  3. writes occurrences_dev_extended.json / results_dev_extended.json;
  4. compares against E4-P1 baseline occurrences (occurrences_primary.json) and checks how many of
     the 96 E4-P1 missed usage sites (recall_verdicts_primary.json) now have a finding on the same
     line (same rule family), to guide rule design (development numbers only).

Run: python3 dev_calibration.py
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
WT = HERE.parents[2]
P1 = HERE.parent / "p1_code"
sys.path.insert(0, str(WT / "poc"))
from src import scanner  # noqa: E402

REPOS_DIR = Path(os.environ.get("E4P1_REPOS_DIR", "/workspace/.e4p1_public_eval/repos"))
FIXTURE_ROOT = Path(os.environ.get("E4P1_FIXTURE_ROOT", "/workspace/.e4p1_public_eval/fixtures"))
SUFFIX = {"python": ".py", "java": ".java"}
DIR_NAMES = {
    "test", "tests", "testing", "selftest", "selftests", "vendor", "third_party",
    "node_modules", "examples", "docs", "generated",
}
FILE_TEST_PATTERNS = {
    "python": [r"^test_.*\.py$", r".*_test\.py$", r"^conftest\.py$"],
    "java": [r"^Test.*\.java$", r".*(Test|Tests|IT)\.java$"],
}
RULE_FAMILY = {
    "QMIG-R01": {"RSA"},
    "QMIG-R02": {"ECDSA", "EC"},
    "QMIG-R03": {"AES-CBC"},
    "QMIG-R04": {"SHA-1"},
    "QMIG-R05": {"MD5"},
    "QMIG-R06": {"TLS"},
    "QMIG-R07": {"TLS"},
    "QMIG-R08": {"RSA"},
    "QMIG-R09": {"EC", "ECDSA"},
    "QMIG-R10": {"ECDSA", "EC"},
    "QMIG-R11": {"NET"},
    "QMIG-R12": {"AES-CBC"},
}


def select_files(repo_root: Path, group: str) -> list[Path]:
    suffix = SUFFIX[group]
    dir_names = {d.lower() for d in DIR_NAMES}
    pats = [re.compile(p) for p in FILE_TEST_PATTERNS[group]]
    eligible: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        rel_dir = Path(dirpath).relative_to(repo_root)
        parts = rel_dir.parts
        if ".git" in parts:
            dirnames[:] = []
            continue
        if any(p.lower() in dir_names for p in parts if p != "."):
            dirnames[:] = []
            continue
        for f in filenames:
            if not f.endswith(suffix):
                continue
            if any(rx.search(f) for rx in pats):
                continue
            eligible.append((rel_dir / f) if str(rel_dir) != "." else Path(f))
    eligible.sort(key=lambda p: p.as_posix())
    return eligible


def main() -> None:
    p1_manifest = json.loads((P1 / "manifest.json").read_text(encoding="utf-8"))
    p1_clones = json.loads((P1 / "clones.json").read_text(encoding="utf-8"))
    occurrences: list[dict] = []
    repo_stats: dict[str, dict] = {}
    t_all = time.perf_counter()
    for group in ("python", "java"):
        for full_name in p1_manifest["selected"][group]:
            repo_root = REPOS_DIR / full_name.replace("/", "__")
            eligible = select_files(repo_root, group)
            ok_files = []
            for rel in eligible:
                data = (repo_root / rel).read_bytes()
                try:
                    data.decode("utf-8")
                except UnicodeDecodeError:
                    continue
                ok_files.append(rel)
            fx = FIXTURE_ROOT / "dev_p1b" / full_name.replace("/", "__")
            if fx.exists():
                shutil.rmtree(fx)
            base = fx / "legacy_code" / full_name.replace("/", "__")
            t0 = time.perf_counter()
            for rel in ok_files:
                dst = base / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(repo_root / rel, dst)
            copy_s = round(time.perf_counter() - t0, 3)
            t0 = time.perf_counter()
            cbom = scanner.scan_fixtures(
                fx,
                application_name=f"e4p1b-dev-{full_name.replace('/', '__')}",
                include_extended_languages=(group == "java"),
                include_extended_rules=True,
            )
            scan_s = round(time.perf_counter() - t0, 3)
            summary = cbom["qmigrate_summary"]
            for comp in cbom["components"]:
                props = {p["name"]: p["value"] for p in comp["properties"]}
                fixture_file = props["qmigrate:file"]
                repo_rel = "/".join(fixture_file.split("/")[2:])
                for occ in comp["evidence"]["occurrences"]:
                    occurrences.append({
                        "repo": full_name,
                        "group": group,
                        "rule_id": props["qmigrate:ruleId"],
                        "algorithm": props["qmigrate:algorithm"],
                        "file": repo_rel,
                        "line": occ.get("line"),
                        "snippet": occ.get("snippet", ""),
                    })
            repo_stats[full_name] = {
                "group": group,
                "files": summary["files_scanned_count"],
                "components": summary["components_total"],
                "occurrences": summary["occurrences_total"],
                "by_rule": {rid: v["occurrences"] for rid, v in summary["by_rule"].items()},
                "copy_seconds": copy_s,
                "scan_seconds": scan_s,
            }
            print(f"{group:6} {full_name:45} files={summary['files_scanned_count']:5} occ={summary['occurrences_total']:5} scan={scan_s}s", flush=True)
            shutil.rmtree(fx, ignore_errors=True)

    occurrences.sort(key=lambda o: (o["repo"], o["file"], o["line"] or 0, o["rule_id"]))
    (HERE / "occurrences_dev_extended.json").write_text(json.dumps(occurrences, ensure_ascii=False, indent=0) + "\n", encoding="utf-8")
    doc = {
        "experiment": "E4-P1b development-corpus calibration (extended rules; E4-P1 20 repos only)",
        "scanner_sha256": hashlib.sha256((WT / "poc/src/scanner.py").read_bytes()).hexdigest(),
        "total_seconds": round(time.perf_counter() - t_all, 2),
        "repos": repo_stats,
        "by_rule": dict(Counter(o["rule_id"] for o in occurrences)),
        "occurrences_total": len(occurrences),
    }
    (HERE / "results_dev_extended.json").write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")

    # ---- development recall proxy: did the 96 E4-P1 missed usage sites get a finding now? ----
    verdicts = json.loads((P1 / "recall_verdicts_primary.json").read_text(encoding="utf-8"))
    sample = json.loads((P1 / "recall_sample_primary.json").read_text(encoding="utf-8"))
    files = {f"R{r['sample_no']:03d}": (r["repo"], r["file"]) for r in sample["records"]}
    by_file_line = defaultdict(list)
    for o in occurrences:
        by_file_line[(o["repo"], o["file"], o["line"])].append(o)
    total = detected = 0
    misses = []
    for key, items in verdicts.items():
        repo, rel = files[key]
        for it in items:
            total += 1
            hits = [o for o in by_file_line.get((repo, rel, it["line"]), []) if it["family"] in RULE_FAMILY.get(o["rule_id"], set())]
            if hits:
                detected += 1
            else:
                misses.append({"id": key, "repo": repo, "file": rel, "line": it["line"], "family": it["family"], "desc": it["desc"]})
    print(f"\n[dev recall proxy] {detected}/{total} of E4-P1 missed usage sites now detected")
    for m in misses:
        print("  MISS", m["id"], m["family"], m["file"], m["line"], m["desc"][:90])


if __name__ == "__main__":
    main()
