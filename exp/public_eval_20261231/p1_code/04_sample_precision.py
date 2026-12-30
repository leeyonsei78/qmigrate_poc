#!/usr/bin/env python3
"""E4-P1 step 4 — draw the precision review sample (seed 20261231) and build review sheets.

Usage: python3 04_sample_precision.py <tag>            (tag = primary | runA)
Population: every scanner occurrence (file:line:rule) in occurrences_<tag>.json.
Sample   : random.Random(20261231).sample(range(population_size), min(100, population_size)).
           The draw uses the occurrence list order of occurrences_<tag>.json.
For each sampled occurrence the review sheet shows the matched line ±3 lines of source
(original clone file), so a human can judge TP (real legacy-algorithm use) vs FP
(comment / string / doc / test / false positive).
"""
from __future__ import annotations

import json
import os
import random
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPOS_DIR = Path(os.environ.get("E4P1_REPOS_DIR", "/workspace/.e4p1_public_eval/repos"))
SEED = 20261231
SAMPLE_N = 100


def main() -> None:
    tag = sys.argv[1] if len(sys.argv) > 1 else "primary"
    occ = json.loads((HERE / f"occurrences_{tag}.json").read_text(encoding="utf-8"))
    n = len(occ)
    rng = random.Random(SEED)
    k = min(SAMPLE_N, n)
    idx = rng.sample(range(n), k)  # draw order = sample order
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
        "run_tag": tag,
        "seed": SEED,
        "population_size": n,
        "sample_size": k,
        "draw": "random.Random(seed).sample(range(population_size), sample_size); population order = occurrences_<tag>.json order",
        "records": records,
    }
    (HERE / f"precision_sample_{tag}.json").write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    out = [f"# Precision review sheet ({tag}) — seed {SEED}, population {n}, sample {k}", ""]
    for r in records:
        out.append(f"## S{r['sample_no']:03d} | {r['rule_id']} {r['algorithm']} | {r['repo']} :: {r['file']}:{r['line']}")
        out.append("```")
        for c in r["context"]:
            mark = ">>" if c["is_match"] else "  "
            out.append(f"{mark}{c['lineno']:>5}| {c['text'][:220]}")
        out.append("```")
    (HERE / f"precision_review_sheet_{tag}.md").write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"[{tag}] precision sample: {k} of {n}; repos: {sorted(set(r['repo'] for r in records))}")
    print(Counter(r["rule_id"] for r in records))


if __name__ == "__main__":
    main()
