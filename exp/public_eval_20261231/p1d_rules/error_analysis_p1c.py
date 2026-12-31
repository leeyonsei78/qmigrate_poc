#!/usr/bin/env python3
"""Build error_analysis_p1c.json — cause-by-cause classification of the E4-P1c precision FPs (37)
and recall FNs (89) from the committed P1c sample/verdict files, with the P1d change that answers
each cause.

Run: python3 error_analysis_p1c.py   (reads only ../p1c_rules/*.json; no network, no corpus)
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from p1d_eval import (  # noqa: E402
    FN_CAUSES, FP_CAUSE_BY_SAMPLE, FP_CAUSE_META, P1C, RULE_FAMILY, classify_fn,
)


def main() -> None:
    pv = json.loads((P1C / "precision_verdicts_validation2.json").read_text(encoding="utf-8"))
    ps = json.loads((P1C / "precision_sample_validation2.json").read_text(encoding="utf-8"))
    rv = json.loads((P1C / "recall_verdicts_validation2.json").read_text(encoding="utf-8"))
    rs = json.loads((P1C / "recall_sample_validation2.json").read_text(encoding="utf-8"))
    occ = json.loads((P1C / "occurrences_validation2.json").read_text(encoding="utf-8"))
    occ_idx: dict[tuple, list[str]] = {}
    for o in occ:
        occ_idx.setdefault((o["repo"], o["file"], o["line"]), []).append(o["rule_id"])

    fp_items, tp_items = [], []
    for r in ps["records"]:
        key = f"S{r['sample_no']:03d}"
        verdict, reason = pv[key]
        item = {"sample_no": key, "rule_id": r["rule_id"], "algorithm": r["algorithm"], "repo": r["repo"],
                "file": r["file"], "line": r["line"], "snippet": r["snippet"], "verdict": verdict, "reason": reason}
        if verdict == "FP":
            cause = FP_CAUSE_BY_SAMPLE.get(key)
            if cause is None:
                raise SystemExit(f"unclassified FP {key}")
            item["cause"] = cause
            item["p1d_response"] = FP_CAUSE_META[cause]["p1d_response"]
            fp_items.append(item)
        else:
            if key in FP_CAUSE_BY_SAMPLE:
                raise SystemExit(f"TP listed as FP cause {key}")
            tp_items.append(item)

    fn_items = []
    for r in rs["records"]:
        key = f"R{r['sample_no']:03d}"
        for u in rv.get(key, []):
            hits = [rid for rid in occ_idx.get((r["repo"], r["file"], u["line"]), []) if u["family"] in RULE_FAMILY.get(rid, set())]
            if hits:
                continue
            cause = classify_fn(u)
            fn_items.append({"sample_no": key, "repo": r["repo"], "file": r["file"], "line": u["line"],
                             "family": u["family"], "desc": u.get("desc", ""), "miss_detail": u.get("miss_detail", ""),
                             "cause": cause})
    fn_meta = {cid: {"description": d, "rules": r, "p1d_response": resp} for cid, d, r, resp in FN_CAUSES}

    fp_counts = Counter(x["cause"] for x in fp_items)
    fn_counts = Counter(x["cause"] for x in fn_items)
    if sum(fp_counts.values()) != 37:
        raise SystemExit(f"expected 37 FPs, got {sum(fp_counts.values())}")
    if sum(fn_counts.values()) != 89:
        raise SystemExit(f"expected 89 FNs, got {sum(fn_counts.values())}")

    by_cause_fp = {}
    for cause, n in fp_counts.most_common():
        sub = [x for x in fp_items if x["cause"] == cause]
        by_cause_fp[cause] = {
            "count": n, "share_of_fp": round(n / 37, 4), "meta": FP_CAUSE_META[cause],
            "rules": dict(Counter(x["rule_id"] for x in sub)), "repos": dict(Counter(x["repo"] for x in sub)),
            "sample_nos": [x["sample_no"] for x in sub],
        }
    by_cause_fn = {}
    for cause, n in fn_counts.most_common():
        sub = [x for x in fn_items if x["cause"] == cause]
        by_cause_fn[cause] = {
            "count": n, "share_of_fn": round(n / 89, 4), "meta": fn_meta.get(cause, {"description": "unclassified"}),
            "families": dict(Counter(x["family"] for x in sub)), "repos": dict(Counter(x["repo"] for x in sub)),
            "files": dict(Counter(x["file"] for x in sub)),
            "sites": [f"{x['sample_no']} {x['repo']} {x['file']}:{x['line']}" for x in sub],
        }

    doc = {
        "experiment": "E4-P1c validation error analysis (input to E4-P1d refinement)",
        "source": "exp/public_eval_20261231/p1c_rules/{precision,recall}_{sample,verdicts}_validation2.json, occurrences_validation2.json",
        "precision": {
            "population": ps["population_size"], "sample": len(ps["records"]),
            "TP": len(tp_items), "FP": len(fp_items),
            "fp_by_cause": by_cause_fp, "fp_items": fp_items,
        },
        "recall": {
            "usages_total": 185, "detected_p1c": 185 - len(fn_items), "missed_p1c": len(fn_items),
            "fn_by_cause": by_cause_fn, "fn_items": fn_items,
        },
        "summary": {
            "fp_causes": {k: v["count"] for k, v in by_cause_fp.items()},
            "fn_causes": {k: v["count"] for k, v in by_cause_fn.items()},
        },
    }
    out = Path(__file__).resolve().parent / "error_analysis_p1c.json"
    out.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("FP causes:", json.dumps(doc["summary"]["fp_causes"], ensure_ascii=False))
    print("FN causes:", json.dumps(doc["summary"]["fn_causes"], ensure_ascii=False))
    print("written", out)


if __name__ == "__main__":
    main()
