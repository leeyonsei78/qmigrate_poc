#!/usr/bin/env python3
"""E4-P1e held-out v2 step 4 — draw the blind precision sample and review sheet.

Population: every occurrence of the frozen P1e scanner on the held-out v2 corpus
(occurrences_holdout_v2.json, sorted repo/file/line/rule_id).
Sample   : random.Random(20270201).sample(range(N), min(100, N)).
Review sheet: matched line ±3 lines of source; NO per-repo/per-rule summary is computed here so
that the 100 verdicts are written before any aggregate is seen.

Outputs: precision_sample_holdout_v2.json, precision_review_sheet_holdout_v2.md
"""
from __future__ import annotations

import json
import os
import random
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPOS_DIR = Path(os.environ.get("E4P1E_HOLDOUT_V2_REPOS_DIR", "/workspace/.e4p1_public_eval/p1e_holdout_v2_repos"))
SEED = 20270201
SAMPLE_N = 100


def main() -> None:
    occ = json.loads((HERE / "occurrences_holdout_v2.json").read_text(encoding="utf-8"))
    n = len(occ)
    rng = random.Random(SEED)
    k = min(SAMPLE_N, n)
    idx = rng.sample(range(n), k)
    records = []
    for sample_no, i in enumerate(idx, start=1):
        o = occ[i]
        root = REPOS_DIR / o["repo"].replace("/", "__")
        lines = (root / o["file"]).read_text(encoding="utf-8").splitlines()
        ln = o["line"]
        lo = max(1, ln - 3)
        hi = min(len(lines), ln + 3)
        ctx = [{"lineno": j, "text": lines[j - 1], "is_match": j == ln} for j in range(lo, hi + 1)]
        records.append({
            "sample_no": sample_no,
            "population_index": i,
            "repo": o["repo"],
            "group": o["group"],
            "file": o["file"],
            "line": ln,
            "rule_id": o["rule_id"],
            "algorithm": o["algorithm"],
            "snippet": o["snippet"],
            "context": ctx,
            "verdict": None,
            "reason": None,
        })
    doc = {
        "run_tag": "p1e_holdout_v2",
        "seed": SEED,
        "population_size": n,
        "sample_size": k,
        "draw": "random.Random(seed).sample(range(population_size), sample_size); population order = occurrences_holdout_v2.json order (repo, file, line, rule_id)",
        "records": records,
    }
    (HERE / "precision_sample_holdout_v2.json").write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    out = [f"# Precision review sheet (p1e holdout v2) — seed {SEED}, population {n}, sample {k}", ""]
    for r in records:
        out.append(f"## S{r['sample_no']:03d} | {r['rule_id']} {r['algorithm']} | {r['repo']} :: {r['file']}:{r['line']}")
        out.append("```")
        for c in r["context"]:
            mark = ">>" if c["is_match"] else "  "
            out.append(f"{mark}{c['lineno']:>5}| {c['text'][:220]}")
        out.append("```")
    (HERE / "precision_review_sheet_holdout_v2.md").write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"precision sample: {k} of {n}; sheet lines {len(out)}")


if __name__ == "__main__":
    main()
