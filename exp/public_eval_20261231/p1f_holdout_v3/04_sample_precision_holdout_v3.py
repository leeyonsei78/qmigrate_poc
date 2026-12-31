#!/usr/bin/env python3
"""E4-P1f held-out v3 step 4 — repository-stratified blind precision sample and review sheet.

Pre-registered rule (holdout_v3_protocol.md §4): population = every occurrence of the frozen
P1f scanner on the held-out v3 corpus (occurrences_holdout_v3.json, sorted repo/file/line/rule_id).
Sample size n = min(100, N) drawn with random.Random(20270301) under the repository-stratified
capping rule in p1f_guards_v2/stratified_sampling.py: at most ceil(0.20 * n) items per repository
(n=100 -> 20); a repository that reaches the cap is removed from the remaining pool and its share
is reassigned to other repositories.  NO per-repo/per-rule summary is computed here so that the
verdicts are written before any aggregate is seen.

Outputs: precision_sample_holdout_v3.json, precision_review_sheet_holdout_v3.md
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "p1f_guards_v2"))
import stratified_sampling  # noqa: E402

REPOS_DIR = Path(os.environ.get("E4P1F_HOLDOUT_V3_REPOS_DIR", "/workspace/.e4p1_public_eval/p1f_holdout_v3_repos"))
SEED = stratified_sampling.SEED_PRECISION_V3  # 20270301
SAMPLE_N = stratified_sampling.SAMPLE_N       # 100


def main() -> None:
    occ = json.loads((HERE / "occurrences_holdout_v3.json").read_text(encoding="utf-8"))
    res = stratified_sampling.stratified_precision_sample(occ, SEED, SAMPLE_N)
    draws = res.pop("selected_records")
    records = []
    for sample_no, o in enumerate(draws, start=1):
        root = REPOS_DIR / o["repo"].replace("/", "__")
        lines = (root / o["file"]).read_text(encoding="utf-8").splitlines()
        ln = o["line"]
        lo = max(1, ln - 3)
        hi = min(len(lines), ln + 3)
        ctx = [{"lineno": j, "text": lines[j - 1], "is_match": j == ln} for j in range(lo, hi + 1)]
        records.append({
            "sample_no": sample_no,
            "repo": o["repo"],
            "group": o.get("group"),
            "file": o["file"],
            "line": ln,
            "rule_id": o["rule_id"],
            "algorithm": o["algorithm"],
            "snippet": o.get("snippet", ""),
            "context": ctx,
            "verdict": None,
            "reason": None,
        })
    doc = {
        "run_tag": "p1f_holdout_v3",
        "seed": SEED,
        "population_size": len(occ),
        "sample_size": len(records),
        "strata": {k: res[k] for k in ("cap_fraction", "cap", "capacity", "per_repo_counts", "draw")},
        "draw": res["draw"],
        "records": records,
    }
    (HERE / "precision_sample_holdout_v3.json").write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    out = [f"# Precision review sheet (p1f holdout v3) — seed {SEED}, population {len(occ)}, sample {len(records)}, cap {res['cap']}/repo", ""]
    for r in records:
        out.append(f"## S{r['sample_no']:03d} | {r['rule_id']} {r['algorithm']} | {r['repo']} :: {r['file']}:{r['line']}")
        out.append("```")
        for c in r["context"]:
            mark = ">>" if c["is_match"] else "  "
            out.append(f"{mark}{c['lineno']:>5}| {c['text'][:220]}")
        out.append("```")
    (HERE / "precision_review_sheet_holdout_v3.md").write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"precision sample: {len(records)} of {len(occ)} (cap {res['cap']}/repo, capacity {res['capacity']})")
    print("per repo:", res["per_repo_counts"])


if __name__ == "__main__":
    main()
