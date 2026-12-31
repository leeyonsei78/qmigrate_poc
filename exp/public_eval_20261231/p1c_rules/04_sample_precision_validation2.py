#!/usr/bin/env python3
"""E4-P1c step 4 — draw the precision review sample (seed 20261231, validation corpus) and build the review sheet.

Population: every scanner occurrence (file:line:rule) in occurrences_validation2.json (790 at run time).
Sample   : random.Random(20261231).sample(range(population_size), min(100, population_size)).
For each sampled occurrence the sheet shows the matched line ±3 lines of source from the validation
clone (/workspace/.e4p1_public_eval/p1c_repos), as in E4-P1.
"""
from __future__ import annotations

import json
import os
import random
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPOS_DIR = Path(os.environ.get("E4P1C_REPOS_DIR", "/workspace/.e4p1_public_eval/p1c_repos"))
SEED = 20261231
SAMPLE_N = 100


def main() -> None:
    occ = json.loads((HERE / "occurrences_validation2.json").read_text(encoding="utf-8"))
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
        "run_tag": "validation2",
        "seed": SEED,
        "population_size": n,
        "sample_size": k,
        "draw": "random.Random(seed).sample(range(population_size), sample_size); population order = occurrences_validation2.json order",
        "records": records,
    }
    (HERE / "precision_sample_validation2.json").write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    out = [f"# Precision review sheet (validation2) — seed {SEED}, population {n}, sample {k}", ""]
    for r in records:
        out.append(f"## S{r['sample_no']:03d} | {r['rule_id']} {r['algorithm']} | {r['repo']} :: {r['file']}:{r['line']}")
        out.append("```")
        for c in r["context"]:
            mark = ">>" if c["is_match"] else "  "
            out.append(f"{mark}{c['lineno']:>5}| {c['text'][:220]}")
        out.append("```")
    (HERE / "precision_review_sheet_validation2.md").write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"[validation] precision sample: {k} of {n}; reps: {Counter(r['repo'] for r in records)}")
    print(Counter(r["rule_id"] for r in records))


if __name__ == "__main__":
    main()
