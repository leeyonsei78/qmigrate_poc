#!/usr/bin/env python3
"""E4-P1 step 6 — merge human verdicts, compute metrics and write the final results.json.

Reads : manifest.json, clones.json, results_primary.json, results_runA.json,
        occurrences_<tag>.json, precision_sample_<tag>.json, precision_verdicts_<tag>.json,
        recall_sample_primary.json, recall_verdicts_primary.json
Writes: precision_sample_<tag>.json (annotated), recall_sample_primary.json (annotated),
        results.json (final aggregate used for every number quoted in README / report)
"""
from __future__ import annotations

import json
import math
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
SEED = 20261231

# rule -> algorithm family used for matching recall "detected" to scanner findings
RULE_FAMILY = {
    "QMIG-R01": {"RSA"},
    "QMIG-R02": {"ECDSA", "EC"},
    "QMIG-R03": {"AES-CBC"},
    "QMIG-R04": {"SHA-1"},
    "QMIG-R05": {"MD5"},
    "QMIG-R06": {"TLS"},
    "QMIG-R07": {"TLS"},
    "QMIG-R08": {"RSA"},
    "QMIG-R09": {"EC"},
    "QMIG-R10": {"ECDSA"},
    "QMIG-R11": {"NET"},
}


def wilson(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def fp_category(reason: str) -> str:
    r = reason.lower()
    if "test" in r:
        return "test_file"
    if "comment" in reason or "javadoc" in reason or "docstring" in reason:
        return "comment_doc"
    if "lcg_constants" in reason or "data table" in r or "data-table" in r:
        return "constant_data_table"
    if "false rule match" in r or "policy constant" in r:
        return "rule_false_match"
    return "other"


def finalize_precision(tag: str) -> dict:
    sample = json.loads((HERE / f"precision_sample_{tag}.json").read_text(encoding="utf-8"))
    verdicts = json.loads((HERE / f"precision_verdicts_{tag}.json").read_text(encoding="utf-8"))
    recs = sample["records"]
    missing = [f"S{r['sample_no']:03d}" for r in recs if f"S{r['sample_no']:03d}" not in verdicts]
    if missing:
        raise SystemExit(f"missing verdicts for {tag}: {missing}")
    tp = fp = 0
    cat_counter = Counter()
    by_rule = defaultdict(lambda: {"TP": 0, "FP": 0})
    for r in recs:
        key = f"S{r['sample_no']:03d}"
        verdict, reason = verdicts[key]
        r["verdict"] = verdict
        r["reason"] = reason
        r["fp_category"] = fp_category(reason) if verdict == "FP" else None
        if verdict == "TP":
            tp += 1
        else:
            fp += 1
            cat_counter[r["fp_category"]] += 1
        by_rule[r["rule_id"]][verdict] += 1
    n = tp + fp
    lo, hi = wilson(tp, n)
    (HERE / f"precision_sample_{tag}.json").write_text(json.dumps(sample, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    # also a CSV for quick reading
    import csv
    with open(HERE / f"precision_sample_{tag}.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["sample_no", "repo", "file", "line", "rule_id", "algorithm", "verdict", "fp_category", "reason", "snippet"])
        for r in recs:
            w.writerow([r["sample_no"], r["repo"], r["file"], r["line"], r["rule_id"], r["algorithm"], r["verdict"], r["fp_category"] or "", r["reason"], r["snippet"]])
    # sensitivity: if test-file FP were excluded from the corpus (runA only)
    test_fp = cat_counter.get("test_file", 0)
    out = {
        "seed": sample["seed"],
        "population_size": sample["population_size"],
        "sample_size": n,
        "TP": tp,
        "FP": fp,
        "precision": round(tp / n, 4) if n else None,
        "precision_wilson95": [round(lo, 4), round(hi, 4)],
        "fp_categories": dict(cat_counter),
        "by_rule": {k: dict(v) for k, v in sorted(by_rule.items())},
        "sample_file": f"precision_sample_{tag}.json / .csv",
        "review_sheet": f"precision_review_sheet_{tag}.md",
    }
    if tag == "runA" and fp:
        out["secondary_excluding_test_files"] = {
            "note": "exploratory: same 100-sample verdicts with test-file FP excluded (i.e. what runA would have measured had test-name files been excluded from the corpus)",
            "TP": tp, "FP": fp - test_fp, "n": n - test_fp,
            "precision": round(tp / (n - test_fp), 4),
            "wilson95": [round(x, 4) for x in wilson(tp, n - test_fp)],
        }
    return out


def finalize_recall(tag: str) -> dict:
    sample = json.loads((HERE / f"recall_sample_{tag}.json").read_text(encoding="utf-8"))
    verdicts = json.loads((HERE / f"recall_verdicts_{tag}.json").read_text(encoding="utf-8"))
    recs = sample["records"]
    total_usages = 0
    detected = 0
    fam = Counter()
    fam_det = Counter()
    miss_detail = Counter()
    files_with_usages = 0
    per_file = []
    for r in recs:
        key = f"R{r['sample_no']:03d}"
        usages = verdicts.get(key, [])
        findings_by_line = defaultdict(list)
        for f in r["scanner_findings"]:
            findings_by_line[f["line"]].append(f)
        annotated = []
        for u in usages:
            fams = RULE_FAMILY  # noqa
            hit = [f for f in findings_by_line.get(u["line"], []) if u["family"] in RULE_FAMILY.get(f["rule_id"], set())]
            det = bool(hit)
            au = {**u, "detected": det, "matched_findings": hit}
            annotated.append(au)
            total_usages += 1
            fam[u["family"]] += 1
            if det:
                detected += 1
                fam_det[u["family"]] += 1
            else:
                miss_detail[u.get("miss_detail", "rule_gap")] += 1
        if annotated:
            files_with_usages += 1
        r["usages"] = annotated
        per_file.append({"sample_no": r["sample_no"], "repo": r["repo"], "file": r["file"], "n_usages": len(annotated), "n_detected": sum(1 for a in annotated if a["detected"])})
    sample["records"] = recs
    (HERE / f"recall_sample_{tag}.json").write_text(json.dumps(sample, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    import csv
    with open(HERE / f"recall_sample_{tag}.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["sample_no", "repo", "file", "line", "family", "description", "detected", "miss_detail"])
        for r in recs:
            for u in r["usages"]:
                w.writerow([r["sample_no"], r["repo"], r["file"], u["line"], u["family"], u["desc"], u["detected"], "" if u["detected"] else u.get("miss_detail", "")])
    # all scanner findings that fall on a sampled file but on non-usage lines
    fp_findings_in_sample = sum(len(r["scanner_findings"]) for r in recs) - detected
    lo, hi = wilson(detected, total_usages)
    return {
        "seed": sample["seed"],
        "universe_files": sample["universe_files"],
        "pool_size": sample["pool_size"],
        "sample_files": sample["sample_size"],
        "files_with_usages": files_with_usages,
        "usages_total": total_usages,
        "detected": detected,
        "recall": round(detected / total_usages, 4) if total_usages else None,
        "recall_wilson95": [round(lo, 4), round(hi, 4)],
        "by_family": {k: {"usages": v, "detected": fam_det.get(k, 0)} for k, v in fam.most_common()},
        "miss_types": {"rule_gap": sum(1 for k in miss_detail for _ in range(miss_detail[k])), "file_format": 0},
        "miss_details_top": miss_detail.most_common(20),
        "scanner_findings_on_sampled_files": sum(len(r["scanner_findings"]) for r in recs),
        "scanner_findings_not_matching_any_enumerated_usage": fp_findings_in_sample,
        "files_with_scanner_findings_sampled": sum(1 for r in recs if r["scanner_findings"]),
        "sample_file": f"recall_sample_{tag}.json / .csv",
        "review_sheet": f"recall_review_sheet_{tag}.md",
        "per_file": per_file,
    }


def main() -> None:
    manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    clones = json.loads((HERE / "clones.json").read_text(encoding="utf-8"))
    res_p = json.loads((HERE / "results_primary.json").read_text(encoding="utf-8"))
    res_a = json.loads((HERE / "results_runA.json").read_text(encoding="utf-8"))

    prec_p = finalize_precision("primary")
    prec_a = finalize_precision("runA")
    rec = finalize_recall("primary")

    final = {
        "experiment": "E4-P1 — public code scanner measurement (Q-Migrate Stage-1 scanner on real GitHub repositories)",
        "date": "2026-12-31",
        "protocol": "qmigrate_public_eval_protocol_20261231.md (E4-P1)",
        "seed": SEED,
        "scanner": res_p["meta"]["scanner_version"],
        "scanner_sha256": res_p["meta"]["scanner_sha256"],
        "worktree_head": res_p["meta"]["worktree_head"],
        "corpus": {
            "selection_queries": {k: {"protocol_query": v["protocol_query"], "executed_args": v["executed_args"], "raw_file": v["raw_file"]} for k, v in manifest["queries"].items()},
            "filters": manifest["filters"],
            "search_attempts": manifest["search_attempts"],
            "selected": manifest["selected"],
            "candidates": manifest["candidates"],
            "repos": {
                name: {
                    "group": (c["query_group"]),
                    "url": c["url"],
                    "stars": c["stars"],
                    "license": c["license_key"],
                    "default_branch": c["default_branch"],
                    "pushed_at": c["pushed_at"],
                    "commit_sha": clones[name].get("commit_sha"),
                    "commit_date": clones[name].get("commit_date"),
                }
                for g in ("python", "java") for name in manifest["selected"][g]
                for c in manifest["candidates"][g] if c["full_name"] == name
            },
        },
        "exclusion_rules": {
            "primary": res_p["meta"]["exclusion_rule"],
            "runA": res_a["meta"]["exclusion_rule"],
            "note": "primary is the protocol-faithful test/vendor exclusion (test files excluded by directory and by standard test-file names); runA is the narrower sensitivity variant that excludes only the explicitly listed directory names.",
        },
        "primary": {
            "totals": res_p["totals"],
            "by_rule": res_p["by_rule"],
            "repos": res_p["by_repo_totals"],
            "read_failures": res_p["read_failures"],
            "scanner_skipped": res_p["scanner_skipped"],
            "precision": prec_p,
            "recall": rec,
        },
        "sensitivity_runA_pathcomponent_only": {
            "totals": res_a["totals"],
            "by_rule": res_a["by_rule"],
            "repos": res_a["by_repo_totals"],
            "precision": prec_a,
        },
    }
    (HERE / "results.json").write_text(json.dumps(final, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print("=== PRIMARY totals ===")
    print(json.dumps(res_p["totals"], indent=1))
    print("=== PRIMARY by_rule ===")
    print(json.dumps(res_p["by_rule"], indent=1))
    print("=== PRIMARY precision ===")
    print(json.dumps(prec_p, indent=1, ensure_ascii=False))
    print("=== PRIMARY recall ===")
    print(json.dumps({k: v for k, v in rec.items() if k not in ("per_file",)}, indent=1, ensure_ascii=False))
    print("=== runA totals ===")
    print(json.dumps(res_a["totals"], indent=1))
    print("=== runA precision ===")
    print(json.dumps(prec_a, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
