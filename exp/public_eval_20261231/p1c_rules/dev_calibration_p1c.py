#!/usr/bin/env python3
"""E4-P1c — development-corpus calibration run (the 40 already-seen repositories ONLY).

Development corpus = E4-P1's 20 repos (``/workspace/.e4p1_public_eval/repos``) + E4-P1b's
20 validation repos (``/workspace/.e4p1_public_eval/p1b_repos``).  Both corpora have already
been measured, so they are used ONLY to design/calibrate the second rule expansion; the E4-P1c
validation corpus is collected and scanned later, once the rules are frozen.

Outputs (in this directory):
  occurrences_dev_p1c.json / results_dev_p1c.json   (resumable per-repo cache in _scan_parts_dev/)
  dev_p1c_checks.json                               (P1b 30 missed sites, P1 96 sites, P1b 17 FPs)

Run: python3 dev_calibration_p1c.py   (re-run to resume; stops after E4P1C_MAX_SECONDS)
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
P1B = HERE.parent / "p1b_rules"
sys.path.insert(0, str(WT / "poc"))
from src import scanner  # noqa: E402

REPOS_P1 = Path(os.environ.get("E4P1_REPOS_DIR", "/workspace/.e4p1_public_eval/repos"))
REPOS_P1B = Path(os.environ.get("E4P1B_REPOS_DIR", "/workspace/.e4p1_public_eval/p1b_repos"))
FIXTURE_ROOT = Path(os.environ.get("E4P1C_DEV_FIXTURES", "/workspace/.e4p1_public_eval/p1c_dev_fixtures"))
PARTS = HERE / "_scan_parts_dev"
MAX_SECONDS = int(os.environ.get("E4P1C_MAX_SECONDS", "260"))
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
    "QMIG-R01": {"RSA"}, "QMIG-R02": {"ECDSA", "EC"}, "QMIG-R03": {"AES-CBC"},
    "QMIG-R04": {"SHA-1"}, "QMIG-R05": {"MD5"}, "QMIG-R06": {"TLS"}, "QMIG-R07": {"TLS"},
    "QMIG-R08": {"RSA"}, "QMIG-R09": {"EC", "ECDSA"}, "QMIG-R10": {"ECDSA", "EC"},
    "QMIG-R11": {"NET"}, "QMIG-R12": {"AES-CBC"},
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


def dev_repos() -> list[tuple[str, str, Path]]:
    out = []
    p1m = json.loads((P1 / "manifest.json").read_text(encoding="utf-8"))
    for g in ("python", "java"):
        for n in p1m["selected"][g]:
            out.append(("p1", g, n))
    p1bm = json.loads((P1B / "manifest.json").read_text(encoding="utf-8"))
    for g in ("python", "java"):
        for n in p1bm["selected"][g]:
            out.append(("p1b", g, n))
    return out


def main() -> None:
    scanner_sha = hashlib.sha256((WT / "poc/src/scanner.py").read_bytes()).hexdigest()
    PARTS.mkdir(parents=True, exist_ok=True)
    t_start = time.perf_counter()
    all_occ: list[dict] = []
    repo_stats: dict[str, dict] = {}
    stopped = False
    for src, group, full_name in dev_repos():
        repos_dir = REPOS_P1 if src == "p1" else REPOS_P1B
        slug = full_name.replace("/", "__")
        part_path = PARTS / f"{src}__{slug}.json"
        part = None
        if part_path.exists():
            try:
                p = json.loads(part_path.read_text(encoding="utf-8"))
                if p.get("scanner_sha256") == scanner_sha:
                    part = p
            except Exception:  # noqa: BLE001
                part = None
        if part is None:
            if time.perf_counter() - t_start > MAX_SECONDS:
                stopped = True
                print(f"[stop] time budget reached before {full_name}; re-run to resume", flush=True)
                break
            repo_root = repos_dir / slug
            eligible = select_files(repo_root, group)
            ok_files = []
            for rel in eligible:
                p = repo_root / rel
                if not p.is_file():
                    continue  # broken symlink / special file
                try:
                    p.read_bytes().decode("utf-8")
                except UnicodeDecodeError:
                    continue
                ok_files.append(rel)
            fx = FIXTURE_ROOT / f"{src}__{slug}"
            if fx.exists():
                shutil.rmtree(fx)
            base = fx / "legacy_code" / slug
            for rel in ok_files:
                dst = base / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(repo_root / rel, dst)
            t0 = time.perf_counter()
            cbom = scanner.scan_fixtures(
                fx, application_name=f"e4p1c-dev-{slug}",
                include_extended_languages=(group == "java"), include_extended_rules=True,
            )
            scan_s = round(time.perf_counter() - t0, 3)
            occs = []
            summary = cbom["qmigrate_summary"]
            for comp in cbom["components"]:
                props = {p["name"]: p["value"] for p in comp["properties"]}
                fixture_file = props["qmigrate:file"]
                repo_rel = "/".join(fixture_file.split("/")[2:])
                for occ in comp["evidence"]["occurrences"]:
                    occs.append({
                        "repo": full_name, "group": group, "rule_id": props["qmigrate:ruleId"],
                        "algorithm": props["qmigrate:algorithm"], "file": repo_rel,
                        "line": occ.get("line"), "snippet": occ.get("snippet", ""),
                    })
            part = {
                "repo": full_name, "src": src, "group": group, "scanner_sha256": scanner_sha,
                "files_scanned": summary["files_scanned_count"],
                "occurrences": occs, "scan_seconds": scan_s,
                "by_rule": {rid: v["occurrences"] for rid, v in summary["by_rule"].items()},
            }
            part_path.write_text(json.dumps(part, ensure_ascii=False) + "\n", encoding="utf-8")
            shutil.rmtree(fx, ignore_errors=True)
            print(f"{src:3} {group:6} {full_name:45} files={part['files_scanned']:5} occ={len(occs):5} scan={scan_s}s", flush=True)
        all_occ.extend(part["occurrences"])
        repo_stats[full_name] = {
            "src": src, "group": group, "files": part["files_scanned"],
            "occurrences": len(part["occurrences"]), "scan_seconds": part["scan_seconds"],
            "by_rule": part["by_rule"],
        }

    if stopped:
        return

    all_occ.sort(key=lambda o: (o["repo"], o["file"], o["line"] or 0, o["rule_id"]))
    (HERE / "occurrences_dev_p1c.json").write_text(json.dumps(all_occ, ensure_ascii=False) + "\n", encoding="utf-8")
    doc = {
        "experiment": "E4-P1c development-corpus calibration (extended rules v2; 40 already-seen repos)",
        "scanner_sha256": scanner_sha,
        "repos": repo_stats,
        "by_rule": dict(Counter(o["rule_id"] for o in all_occ)),
        "occurrences_total": len(all_occ),
        "components_total": None,
    }
    (HERE / "results_dev_p1c.json").write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")

    # ---- checks against earlier adjudications ----
    by_line = defaultdict(list)
    for o in all_occ:
        by_line[(o["repo"], o["file"], o["line"])].append(o)
    checks = {"p1b_missed_30": [], "p1_96": {"total": 0, "detected": 0}, "p1b_fp_17": []}
    # P1b missed 30 sites
    rec_s = json.loads((P1B / "recall_sample_validation.json").read_text(encoding="utf-8"))
    rec_v = json.loads((P1B / "recall_verdicts_validation.json").read_text(encoding="utf-8"))
    files = {f"R{r['sample_no']:03d}": (r["repo"], r["file"]) for r in rec_s["records"]}
    for key, items in rec_v.items():
        repo, rel = files[key]
        for it in items:
            hits = [o for o in by_line.get((repo, rel, it["line"]), []) if it["family"] in RULE_FAMILY.get(o["rule_id"], set())]
            checks["p1b_missed_30"].append({
                "id": key, "repo": repo, "file": rel, "line": it["line"], "family": it["family"],
                "desc": it["desc"], "detected": bool(hits),
                "rules": sorted({o["rule_id"] for o in hits}),
            })
    # P1 96 sites regression
    p1_s = json.loads((P1 / "recall_sample_primary.json").read_text(encoding="utf-8"))
    p1_v = json.loads((P1 / "recall_verdicts_primary.json").read_text(encoding="utf-8"))
    files1 = {f"R{r['sample_no']:03d}": (r["repo"], r["file"]) for r in p1_s["records"]}
    for key, items in p1_v.items():
        repo, rel = files1[key]
        for it in items:
            checks["p1_96"]["total"] += 1
            hits = [o for o in by_line.get((repo, rel, it["line"]), []) if it["family"] in RULE_FAMILY.get(o["rule_id"], set())]
            if hits:
                checks["p1_96"]["detected"] += 1
            else:
                checks["p1_96"].setdefault("misses", []).append({"id": key, "repo": repo, "file": rel, "line": it["line"], "family": it["family"], "desc": it["desc"]})
    # P1b FPs (17 sampled)
    fp_s = json.loads((P1B / "precision_sample_validation.json").read_text(encoding="utf-8"))
    for r in fp_s["records"]:
        if r["verdict"] != "FP":
            continue
        hits = [o for o in by_line.get((r["repo"], r["file"], r["line"]), []) if o["rule_id"] == r["rule_id"]]
        checks["p1b_fp_17"].append({
            "sample_no": r["sample_no"], "rule_id": r["rule_id"], "repo": r["repo"], "file": r["file"],
            "line": r["line"], "reason": r["reason"], "still_fires": bool(hits),
        })
    (HERE / "dev_p1c_checks.json").write_text(json.dumps(checks, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")

    det30 = sum(1 for x in checks["p1b_missed_30"] if x["detected"])
    print(f"\n[dev] occurrences total: {len(all_occ)} by_rule={doc['by_rule']}")
    print(f"[dev] P1b missed 30 sites now detected: {det30}/30")
    for x in checks["p1b_missed_30"]:
        if not x["detected"]:
            print("   MISS", x["id"], x["family"], x["file"], x["line"], x["desc"][:80])
    print(f"[dev] P1 96 sites still detected: {checks['p1_96']['detected']}/{checks['p1_96']['total']}")
    for x in checks["p1_96"].get("misses", []):
        print("   REGRESS", x["id"], x["family"], x["file"], x["line"], x["desc"][:80])
    still = sum(1 for x in checks["p1b_fp_17"] if x["still_fires"])
    print(f"[dev] P1b FPs still firing: {still}/17")
    for x in checks["p1b_fp_17"]:
        if x["still_fires"]:
            print("   STILL", x["sample_no"], x["rule_id"], x["file"].split("/")[-1], x["line"], x["reason"][:80])


if __name__ == "__main__":
    main()
