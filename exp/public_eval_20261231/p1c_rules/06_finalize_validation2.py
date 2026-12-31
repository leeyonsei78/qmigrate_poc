#!/usr/bin/env python3
"""E4-P1b step 6 — merge validation verdicts, compute metrics and write the final results.json.

Reads : manifest.json, clones_validation2.json, results_validation.json, occurrences_validation.json,
        precision_sample_validation.json, precision_verdicts_validation.json,
        recall_sample_validation.json, recall_verdicts_validation.json
        plus E4-P1 (../p1_code/results.json) and the development calibration (results_dev_extended.json)
        for the reference before/after comparison.
Writes: precision_sample_validation.json / .csv (annotated), recall_sample_validation.json / .csv,
        results.json (final aggregate used for every number quoted in README / report)
"""
from __future__ import annotations

import csv
import json
import math
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
P1 = HERE.parent / "p1_code"
P1B = HERE.parent / "p1b_rules"
SEED = 20261231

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
    if "import" in r:
        return "import_statement"
    if "comment" in r or "javadoc" in r or "docstring" in r:
        return "comment_doc"
    if "rule_false_match" in r or "different algorithm" in r:
        return "rule_false_match"
    if "sample data" in r or "test data" in r:
        return "sample_data"
    if "header" in r or "protocol" in r or "attribute name" in r or "file extension" in r or "resource key" in r or "property" in r or "option name" in r or "string constant" in r:
        return "string_identifier_not_algorithm"
    return "other"


def finalize_precision() -> dict:
    sample = json.loads((HERE / "precision_sample_validation2.json").read_text(encoding="utf-8"))
    verdicts = json.loads((HERE / "precision_verdicts_validation2.json").read_text(encoding="utf-8"))
    recs = sample["records"]
    missing = [f"S{r['sample_no']:03d}" for r in recs if f"S{r['sample_no']:03d}" not in verdicts]
    if missing:
        raise SystemExit(f"missing verdicts: {missing}")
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
    (HERE / "precision_sample_validation2.json").write_text(json.dumps(sample, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    with open(HERE / "precision_sample_validation2.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["sample_no", "repo", "file", "line", "rule_id", "algorithm", "verdict", "fp_category", "reason", "snippet"])
        for r in recs:
            w.writerow([r["sample_no"], r["repo"], r["file"], r["line"], r["rule_id"], r["algorithm"], r["verdict"], r["fp_category"] or "", r["reason"], r["snippet"]])
    return {
        "seed": sample["seed"],
        "population_size": sample["population_size"],
        "sample_size": n,
        "TP": tp,
        "FP": fp,
        "precision": round(tp / n, 4) if n else None,
        "precision_wilson95": [round(lo, 4), round(hi, 4)],
        "fp_categories": dict(cat_counter),
        "by_rule": {k: dict(v) for k, v in sorted(by_rule.items())},
        "sample_file": "precision_sample_validation2.json / .csv",
        "review_sheet": "precision_review_sheet_validation2.md",
    }


def finalize_recall() -> dict:
    sample = json.loads((HERE / "recall_sample_validation2.json").read_text(encoding="utf-8"))
    verdicts = json.loads((HERE / "recall_verdicts_validation2.json").read_text(encoding="utf-8"))
    recs = sample["records"]
    total_usages = detected = 0
    fam = Counter()
    fam_det = Counter()
    miss_detail = Counter()
    files_with_usages = 0
    per_file = []
    misses = []
    for r in recs:
        key = f"R{r['sample_no']:03d}"
        usages = verdicts.get(key, [])
        findings_by_line = defaultdict(list)
        for f in r["scanner_findings"]:
            findings_by_line[f["line"]].append(f)
        annotated = []
        for u in usages:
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
                misses.append({"id": key, "repo": r["repo"], "file": r["file"], "line": u["line"], "family": u["family"], "desc": u["desc"], "miss_detail": u.get("miss_detail", "")})
        if annotated:
            files_with_usages += 1
        r["usages"] = annotated
        per_file.append({"sample_no": r["sample_no"], "repo": r["repo"], "file": r["file"], "n_usages": len(annotated), "n_detected": sum(1 for a in annotated if a["detected"])})
    (HERE / "recall_sample_validation2.json").write_text(json.dumps(sample, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    with open(HERE / "recall_sample_validation2.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["sample_no", "repo", "file", "line", "family", "description", "detected", "miss_detail"])
        for r in recs:
            for u in r["usages"]:
                w.writerow([r["sample_no"], r["repo"], r["file"], u["line"], u["family"], u["desc"], u["detected"], "" if u["detected"] else u.get("miss_detail", "")])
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
        "miss_types": {"rule_gap": total_usages - detected, "file_format": 0},
        "miss_details": misses,
        "sample_file": "recall_sample_validation2.json / .csv",
        "review_sheet": "recall_review_sheet_validation2.md",
        "per_file": per_file,
    }


def main() -> None:
    manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    clones = json.loads((HERE / "clones_validation2.json").read_text(encoding="utf-8"))
    res = json.loads((HERE / "results_validation2.json").read_text(encoding="utf-8"))
    p1_res = json.loads((P1 / "results.json").read_text(encoding="utf-8"))
    p1b_res = json.loads((P1B / "results.json").read_text(encoding="utf-8"))
    dev = json.loads((HERE / "results_dev_p1c.json").read_text(encoding="utf-8"))
    dev_checks = json.loads((HERE / "dev_p1c_checks.json").read_text(encoding="utf-8"))

    prec = finalize_precision()
    rec = finalize_recall()

    p1_prec = p1_res["primary"]["precision"]
    p1_rec = p1_res["primary"]["recall"]
    p1b_prec = p1b_res["validation"]["precision"]
    p1b_rec = p1b_res["validation"]["recall"]

    final = {
        "experiment": "E4-P1c — second extended scanner rule set re-validated once on a fresh public-code corpus",
        "date": "2026-12-31",
        "protocol": "qmigrate_public_eval_protocol_20261231.md (E4-P1 prior; E4-P1c brief 2026-12-31)",
        "seed": SEED,
        "scanner": res["meta"]["scanner_version"],
        "scanner_sha256": res["meta"]["scanner_sha256"],
        "criteria": {"precision_min": 0.85, "recall_min": 0.70, "judged_on": "validation corpus only (one-shot, rules frozen before collection)"},
        "verdict": {
            "precision_pass": prec["precision"] >= 0.85,
            "recall_pass": rec["recall"] >= 0.70,
            "overall_pass": (prec["precision"] >= 0.85) and (rec["recall"] >= 0.70),
        },
        "validation_corpus": {
            "selected": manifest["selected"],
            "repos": {
                name: {
                    "group": "python" if name in manifest["selected"]["python"] else "java",
                    "url": clones[name]["url"],
                    "commit_sha": clones[name].get("commit_sha"),
                    "commit_date": clones[name].get("commit_date"),
                    "clone_method": clones[name].get("method", "git clone --depth 1 --single-branch"),
                }
                for g in ("python", "java") for name in manifest["selected"][g]
            },
            "search_attempts": manifest["search_attempts"],
            "queries": manifest["queries"],
            "read_failures": res["read_failures"],
            "scanner_skipped": res["scanner_skipped"],
            "non_regular_files": res["non_regular_files"],
            "substitutions": manifest.get("substitutions", []),
            "excluded_previous_40": manifest.get("excluded_full_names_40"),
        },
        "validation": {
            "totals": res["totals"],
            "by_rule": res["by_rule"],
            "repos": res["by_repo_totals"],
            "precision": prec,
            "recall": rec,
        },
        "previous_experiments": {
            "e4p1_primary": {
                "corpus": "20 repos (E4-P1), default RULES",
                "precision": p1_prec["precision"], "precision_wilson95": p1_prec["precision_wilson95"],
                "recall": p1_rec["recall"], "recall_detected": p1_rec["detected"], "recall_usages_total": p1_rec["usages_total"],
            },
            "e4p1b_validation": {
                "corpus": "20 new repos (E4-P1b), extended rules v1",
                "precision": p1b_prec["precision"], "precision_wilson95": p1b_prec["precision_wilson95"],
                "recall": p1b_rec["recall"], "recall_detected": p1b_rec["detected"], "recall_usages_total": p1b_rec["usages_total"],
            },
        },
        "development_corpus_reference_only": {
            "note": "40 already-seen repos (E4-P1 20 + E4-P1b validation 20) were used only to design rules v2; numbers are reference only and were NOT used for the pass/fail verdict.",
            "scanner_sha256": dev.get("scanner_sha256"),
            "occurrences_total": dev["occurrences_total"],
            "by_rule": dev["by_rule"],
            "p1b_missed_usage_sites_now_detected": {
                "total": sum(1 for x in dev_checks["p1b_missed_30"] if x["detected"]),
                "of": len(dev_checks["p1b_missed_30"]),
                "note": "all 77 E4-P1b validation usage sites were re-checked; E4-P1b detected 47/77, v2 detects the count shown (the 30 E4-P1b misses + the 47 prior detections).",
            },
            "p1_96_usage_sites_still_detected": dev_checks["p1_96"],
            "p1b_sampled_fp_17_still_firing": sum(1 for x in dev_checks["p1b_fp_17"] if x["still_fires"]),
            "p1b_sampled_fp_17_detail": dev_checks["p1b_fp_17"],
        },
    }

    (HERE / "results.json").write_text(json.dumps(final, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("=== VALIDATION ===")
    print(json.dumps(res["totals"], indent=1))
    print(json.dumps(res["by_rule"], indent=1))
    print("=== PRECISION ===")
    print(json.dumps(prec, indent=1, ensure_ascii=False))
    print("=== RECALL ===")
    print(json.dumps({k: v for k, v in rec.items() if k not in ("per_file", "miss_details")}, indent=1, ensure_ascii=False))
    print("=== VERDICT ===", json.dumps(final["verdict"]))
    print("=== DEV ===", dev["occurrences_total"], final["development_corpus_reference_only"]["p1b_missed_usage_sites_now_detected"], final["development_corpus_reference_only"]["p1_96_usage_sites_still_detected"], "fp still", final["development_corpus_reference_only"]["p1b_sampled_fp_17_still_firing"])


if __name__ == "__main__":
    main()
