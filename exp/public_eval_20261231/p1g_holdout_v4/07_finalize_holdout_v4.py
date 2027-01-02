#!/usr/bin/env python3
"""E4-P1g held-out v4 step 7 — merge the sealed blind verdicts with the frozen P1g scanner's
detections, compute precision/recall with Wilson 95% CIs, evaluate the pre-registered gate,
write results_holdout_v4.json, report.md and SHA256SUMS_holdout_v4.txt.

The sealed verdict files (precision_verdicts_holdout_v4_blind.json,
recall_verdicts_holdout_v4_blind.json) were written from the two blind review sheets only,
before any per-rule/per-repo aggregate or scanner detection on the labelled lines was consulted;
their SHA-256 hashes are recorded in sealed_blind_manifest_v4.json and re-checked here.
"""
from __future__ import annotations

import hashlib
import json
import math
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent.parent

RULE_FAMILY = {
    "QMIG-R01": {"RSA"}, "QMIG-R02": {"ECDSA", "EC"}, "QMIG-R03": {"AES-CBC"}, "QMIG-R04": {"SHA-1"},
    "QMIG-R05": {"MD5"}, "QMIG-R06": {"TLS"}, "QMIG-R07": {"TLS"}, "QMIG-R08": {"RSA"},
    "QMIG-R09": {"EC", "ECDSA"}, "QMIG-R10": {"ECDSA", "EC"}, "QMIG-R11": {"NET"}, "QMIG-R12": {"AES-CBC"},
}
RULE_IDS = [
    ("QMIG-R01", "RSA-2048"), ("QMIG-R02", "ECDSA-P256"), ("QMIG-R03", "AES-128-CBC"), ("QMIG-R04", "SHA-1"),
    ("QMIG-R05", "MD5"), ("QMIG-R06", "TLS-ECDHE-RSA-AES128-CBC-SHA"), ("QMIG-R07", "TLS-RSA-AES128-CBC-SHA256"),
    ("QMIG-R08", "RSA (legacy API)"), ("QMIG-R09", "EC (legacy API)"), ("QMIG-R10", "ECDSA (legacy API)"),
    ("QMIG-R11", "AESManaged (.NET)"), ("QMIG-R12", "AES-CBC"),
]
SEED_PRECISION = 20270401
SEED_RECALL = 20270402
CAP_FRACTION = 0.10
TAG = "holdout_v4"


def wilson(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def sha256_json(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()


def file_sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def fp_category(reason: str) -> str:
    r = reason.lower()
    if "테스트" in r or "fixture" in r or "test-data" in r or "testdata" in r:
        return "test_code_or_test_data"
    if "파서" in r or "parser" in r or "antlr" in r or "grammar" in r or "token" in r:
        return "parser_or_generated_plumbing"
    if "메서드 선언" in r or "method declaration" in r:
        return "identifier_or_type_only"
    if "문서" in r or "example" in r or "display string" in r or "메시지" in r or "error message" in r:
        return "name_or_message_string"
    if "헤더" in r or "header" in r or "option name" in r or "json field" in r or "metadata" in r:
        return "string_identifier_not_algorithm"
    if "wrong-algorithm" in r:
        return "wrong_algorithm"
    return "other"


def load_baselines() -> dict:
    out = {}
    p1c = json.loads((HERE.parent / "p1c_rules" / "results.json").read_text(encoding="utf-8"))["validation"]
    out["p1c_external"] = {
        "label": "E4-P1c 외부검증 (새 20 repo, 확장규칙 v2)",
        "precision": (p1c["precision"]["TP"], p1c["precision"]["sample_size"]),
        "recall": (p1c["recall"]["detected"], p1c["recall"]["usages_total"]),
    }
    p1d = json.loads((HERE.parent / "p1d_holdout" / "results_holdout.json").read_text(encoding="utf-8"))["deterministic_summary"]
    out["p1d_holdout"] = {
        "label": "E4-P1d held-out (새 16 repo, 확장규칙 v3)",
        "precision": (p1d["precision_holdout"]["TP"], p1d["precision_holdout"]["sample_size"]),
        "recall": (p1d["recall_holdout"]["detected"], p1d["recall_holdout"]["usage_sites"]),
    }
    p1e = json.loads((HERE.parent / "p1e_holdout_v2" / "results_holdout_v2.json").read_text(encoding="utf-8"))["deterministic_summary"]
    out["p1e_holdout_v2"] = {
        "label": "E4-P1e held-out v2 (새 16 repo, 확장규칙 v3 + P1e 가드)",
        "precision": (p1e["precision_holdout"]["TP"], p1e["precision_holdout"]["sample_size"]),
        "recall": (p1e["recall_holdout"]["detected"], p1e["recall_holdout"]["usage_sites"]),
    }
    p1f_ins = json.loads((HERE.parent / "p1f_guards_v2" / "results_p1f_insample.json").read_text(encoding="utf-8"))["deterministic_summary"]
    v2p = p1f_ins["corpora"]["v2"]["precision_heldout_v2_sealed_sample"]["p1f"]
    v2r = p1f_ins["corpora"]["v2"]["recall"]
    out["p1f_insample_v2"] = {
        "label": "E4-P1f in-sample (P1e held-out v2의 같은 봉인 표본 재채점 — 라벨 설계에 사용, held-out 증거 아님)",
        "precision": (v2p["TP_kept"], v2p["n_scored"]),
        "recall": (v2r["detected_after"], v2r["usage_sites"]),
    }
    p1f3 = json.loads((HERE.parent / "p1f_holdout_v3" / "results_holdout_v3.json").read_text(encoding="utf-8"))["deterministic_summary"]
    out["p1f_holdout_v3"] = {
        "label": "E4-P1f held-out v3 (새 16 repo, 확장규칙 v3 + P1e/P1f 가드)",
        "precision": (p1f3["precision_holdout"]["TP"], p1f3["precision_holdout"]["sample_size"]),
        "recall": (p1f3["recall_holdout"]["detected"], p1f3["recall_holdout"]["usage_sites"]),
    }
    return out


def main() -> None:
    manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    clones = json.loads((HERE / "clones_holdout_v4.json").read_text(encoding="utf-8"))
    scan = json.loads((HERE / "results_scan.json").read_text(encoding="utf-8"))
    occ = json.loads((HERE / "occurrences_holdout_v4.json").read_text(encoding="utf-8"))
    sealed = json.loads((HERE / "sealed_blind_manifest_v4.json").read_text(encoding="utf-8"))
    files_doc = json.loads((HERE / "files_scanned_holdout_v4.json").read_text(encoding="utf-8"))

    # --- 1) verify sealed files unchanged AND scanner frozen ---
    sealed_checks = {}
    for key, fname in (("precision_sample", "precision_sample_holdout_v4.json"),
                       ("recall_candidates", "recall_candidates_holdout_v4_blind.json"),
                       ("precision_verdicts", "precision_verdicts_holdout_v4_blind.json"),
                       ("recall_verdicts", "recall_verdicts_holdout_v4_blind.json")):
        actual = file_sha(HERE / fname)
        sealed_checks[key] = {"file": fname, "sealed_sha256": sealed[key]["sha256"], "actual_sha256": actual,
                              "unchanged_since_seal": actual == sealed[key]["sha256"]}
        assert actual == sealed[key]["sha256"], f"{fname} changed after sealing"

    scanner_path = REPO_ROOT / "poc" / "src" / "scanner.py"
    scanner_sha = file_sha(scanner_path)
    expected_scanner_sha = manifest["rule_freeze"]["scanner_sha256"]
    assert scanner_sha == expected_scanner_sha, f"poc/src/scanner.py sha256 mismatch: {scanner_sha} != {expected_scanner_sha}"
    assert scan["meta"]["scanner_sha256"] == expected_scanner_sha, "results_scan.json scanner_sha256 differs from manifest rule_freeze"

    ps = json.loads((HERE / "precision_sample_holdout_v4.json").read_text(encoding="utf-8"))
    pv_doc = json.loads((HERE / "precision_verdicts_holdout_v4_blind.json").read_text(encoding="utf-8"))
    pv = pv_doc["verdicts"]
    assert ps["run_tag"] == "p1g_holdout_v4" and ps["seed"] == SEED_PRECISION and ps["population_size"] == len(occ)
    assert pv_doc["sample_sha256"] == file_sha(HERE / "precision_sample_holdout_v4.json")
    assert sorted(pv) == [f"S{i:03d}" for i in range(1, len(ps["records"]) + 1)]

    tp = fp = 0
    by_rule = defaultdict(lambda: {"TP": 0, "FP": 0})
    by_repo_prec = defaultdict(lambda: {"TP": 0, "FP": 0})
    fp_items = []
    prec_records = []
    for r in ps["records"]:
        key = f"S{r['sample_no']:03d}"
        verdict, reason = pv[key]
        assert verdict in ("TP", "FP")
        cat = fp_category(reason) if verdict == "FP" else None
        by_rule[r["rule_id"]][verdict] += 1
        by_repo_prec[r["repo"]][verdict] += 1
        if verdict == "TP":
            tp += 1
        else:
            fp += 1
            fp_items.append({"sample_no": key, "rule_id": r["rule_id"], "repo": r["repo"], "file": r["file"],
                             "line": r["line"], "reason": reason, "fp_category": cat})
        prec_records.append({"sample_no": key, "repo": r["repo"], "file": r["file"], "line": r["line"],
                             "rule_id": r["rule_id"], "verdict": verdict, "reason": reason, "fp_category": cat})
    n_prec = tp + fp
    assert n_prec == len(ps["records"])
    plo, phi = wilson(tp, n_prec)

    # --- 2) recall: sealed usage labels vs scanner detections (exact repo/file/line + family) ---
    rc = json.loads((HERE / "recall_candidates_holdout_v4_blind.json").read_text(encoding="utf-8"))
    rv_doc = json.loads((HERE / "recall_verdicts_holdout_v4_blind.json").read_text(encoding="utf-8"))
    rv = rv_doc["verdicts"]
    assert rv_doc["sample_sha256"] == file_sha(HERE / "recall_candidates_holdout_v4_blind.json")
    assert rc["seed"] == SEED_RECALL
    assert sorted(rv) == [f"R{i:03d}" for i in range(1, rc["sample_size"] + 1)]
    assert all(isinstance(v, list) for v in rv.values())

    idx = defaultdict(set)
    for o in occ:
        idx[(o["repo"], o["file"], o["line"])].add(o["rule_id"])
    usage_records = []
    detected = total = 0
    by_family = defaultdict(lambda: {"usages": 0, "detected": 0})
    by_repo_rec = defaultdict(lambda: {"usages": 0, "detected": 0})
    for rec in rc["records"]:
        key = f"R{rec['sample_no']:03d}"
        for u in rv.get(key, []):
            total += 1
            fam = u["family"]
            hits = sorted(rid for rid in idx.get((rec["repo"], rec["file"], u["line"]), set())
                          if fam in RULE_FAMILY.get(rid, set()))
            det = bool(hits)
            if det:
                detected += 1
            by_family[fam]["usages"] += 1
            by_repo_rec[rec["repo"]]["usages"] += 1
            if det:
                by_family[fam]["detected"] += 1
                by_repo_rec[rec["repo"]]["detected"] += 1
            usage_records.append({"id": key, "repo": rec["repo"], "file": rec["file"], "line": u["line"],
                                  "family": fam, "desc": u["desc"], "scanner_rules": hits, "detected": det})
    rlo, rhi = wilson(detected, total)
    missed = [x for x in usage_records if not x["detected"]]

    # --- 3) overlap sanity check (repository/owner must not overlap the 108 prior repos) ---
    sel = manifest["selected"]["python"] + manifest["selected"]["java"]
    used = set(manifest["excluded_full_names_108"])
    used_owners = {o.lower() for o in manifest["excluded_owners_108"]}
    overlap_check = {
        "selected_repos": len(sel),
        "excluded_prior_repos": len(used),
        "repo_overlap": sorted(set(sel) & used),
        "owner_overlap": sorted({s.split("/", 1)[0].lower() for s in sel} & used_owners),
    }
    assert not overlap_check["repo_overlap"] and not overlap_check["owner_overlap"]

    # repo concentration of the precision sample (v3 limitation: top-5 repos held 82/100)
    repo_counts = Counter(r["repo"] for r in ps["records"])
    top5_share = sum(c for _, c in repo_counts.most_common(5))
    top1_share = repo_counts.most_common(1)[0][1] if repo_counts else 0
    p1g_totals = scan.get("p1g_refinement_totals", {})

    # --- 4) deterministic summary ---
    files_digest = sha256_json({k: v["copied_files"] for k, v in files_doc.items()})
    occ_digest = sha256_json([[o["repo"], o["file"], o["line"], o["rule_id"]] for o in occ])
    corpus = {
        "repos": len(sel),
        "python_repos": manifest["selected"]["python"],
        "java_repos": manifest["selected"]["java"],
        "commits": {n: clones[n]["commit_sha"] for n in sel},
        "files_in_scope": scan["totals"]["copied_files"],
        "files_scanned": scan["totals"]["files_scanned"],
        "scanner_skipped_files": scan["totals"]["scanner_skipped_files"],
        "p1e_path_excluded_files": scan["totals"]["p1e_path_excluded_files"],
        "p1e_suppressed_occurrences": scan["totals"]["p1e_suppressed_occurrences"],
        "p1f_path_excluded_files": scan["totals"]["p1f_path_excluded_files"],
        "p1f_suppressed_occurrences": scan["totals"]["p1f_suppressed_occurrences"],
        "p1g_added_occurrences": scan["totals"].get("p1g_added_occurrences", 0),
        "p1e_suppressed_by_guard": scan["p1e_guard_totals"]["suppressed_by_guard"],
        "p1f_suppressed_by_guard": scan["p1f_guard_totals"]["suppressed_by_guard"],
        "p1g_added_by_pattern": p1g_totals.get("added_by_pattern", {}),
        "bytes_in_scope": scan["totals"]["copied_bytes"],
        "files_list_digest": files_digest,
        "occurrences": len(occ),
        "quantum_vulnerable_occurrences": scan["totals"]["quantum_vulnerable_occurrences"],
        "classically_weak_occurrences": scan["totals"]["classically_weak_occurrences"],
        "components": scan["totals"]["components_total"],
        "by_rule": {rid: scan["by_rule"][rid]["occurrences"] for rid, _ in RULE_IDS},
        "occurrences_digest": occ_digest,
        "overlap_check": overlap_check,
    }
    summary = {
        "experiment": "E4-P1g held-out v4 (single-shot evaluation of frozen P1g scanner + P1e/P1f guards + P1g refinement on a new 20-repo public corpus)",
        "scanner_sha256": expected_scanner_sha,
        "scanner_call": {"include_extended_rules": True, "include_p1e_guards": True, "include_p1f_guards": True,
                         "include_p1g_guards": True,
                         "p1e_guards_version": manifest["rule_freeze"].get("p1e_guards_version"),
                         "p1f_guards_version": manifest["rule_freeze"].get("p1f_guards_version"),
                         "p1g_version": manifest["rule_freeze"].get("p1g_version")},
        "rule_freeze_intact": scanner_sha == expected_scanner_sha,
        "corpus": corpus,
        "precision_holdout": {
            "seed": SEED_PRECISION, "population": len(occ), "sample_size": n_prec,
            "TP": tp, "FP": fp, "precision": round(tp / n_prec, 4),
            "wilson95": [round(plo, 4), round(phi, 4)],
            "by_rule": {k: dict(v) for k, v in sorted(by_rule.items())},
            "by_repo": {k: dict(v) for k, v in sorted(by_repo_prec.items())},
            "fp_categories": dict(Counter(x["fp_category"] for x in fp_items)),
            "cap_fraction": CAP_FRACTION, "cap_per_repo": ps["strata"]["cap"],
            "top5_repo_share": top5_share, "top1_repo_share": top1_share,
        },
        "recall_holdout": {
            "seed": SEED_RECALL, "pool_files": rc["pool_size"], "universe_files": rc["universe_files"],
            "sample_files": rc["sample_size"], "files_with_usages": len({x["id"] for x in usage_records}),
            "usage_sites": total, "detected": detected, "recall": round(detected / total, 4) if total else None,
            "wilson95": [round(rlo, 4), round(rhi, 4)],
            "by_family": {k: dict(v) for k, v in sorted(by_family.items())},
            "by_repo": {k: dict(v) for k, v in sorted(by_repo_rec.items())},
            "cap_fraction": CAP_FRACTION, "cap_per_file_repo": rc["strata"]["cap"],
        },
        "sealed_verdicts": {
            "precision_verdicts_sha256": sealed["precision_verdicts"]["sha256"],
            "recall_verdicts_sha256": sealed["recall_verdicts"]["sha256"],
            "precision_sample_sha256": sealed["precision_sample"]["sha256"],
            "recall_candidates_sha256": sealed["recall_candidates"]["sha256"],
            "unchanged_since_seal": all(v["unchanged_since_seal"] for v in sealed_checks.values()),
        },
        "criteria": {"precision_min": 0.85, "recall_min": 0.70},
        "gate": {
            "precision_pass": (tp / n_prec) >= 0.85,
            "recall_pass": bool(total and (detected / total) >= 0.70),
            "overall_pass": ((tp / n_prec) >= 0.85) and bool(total and (detected / total) >= 0.70),
        },
    }
    summary_sha = sha256_json(summary)

    results = {
        "meta": {
            "experiment": "E4-P1g held-out v4 — frozen P1g extended scanner + P1e/P1f guards + P1g refinement evaluated once on a new public-repository corpus",
            "date": "2027-01-02",
            "protocol": "exp/public_eval_20261231/p1g_holdout_v4/holdout_v4_protocol.md",
            "branch": "exp/e4-p1g-recall-v4",
            "base_commit": manifest["rule_freeze"]["base_commit"],
            "base_branch": manifest["rule_freeze"].get("base_branch"),
            "scanner_source": "poc/src/scanner.py (extended rules v3 + P1e guards e4-p1e-v1 + P1f guards e4-p1f-v1 + P1g refinement e4-p1g-v1, include_extended_rules=True, include_p1e_guards=True, include_p1f_guards=True, include_p1g_guards=True, FROZEN)",
            "scanner_sha256": scanner_sha,
            "seeds": {"precision": SEED_PRECISION, "recall": SEED_RECALL},
            "selection_rule": "holdout_v4_protocol.md §2 (documented in manifest.json: queries, filters, bias rules, pre-clone bias review, star-floor fallback, substitutions)",
            "substitutions": manifest["substitutions"],
            "star_floor_fallback": {
                "python_floors_tried": manifest["search_attempts"]["python"]["floors_tried"],
                "java_floors_tried": manifest["search_attempts"]["java"]["floors_tried"],
            },
            "pre_clone_bias_exclusions": len(manifest.get("pre_clone_bias_review", [])),
            "p1e_guards_totals": scan["p1e_guard_totals"],
            "p1f_guards_totals": scan["p1f_guard_totals"],
            "p1g_refinement_totals": p1g_totals,
            "sealed_checks": sealed_checks,
            "sealed_at_utc": sealed["sealed_at_utc"],
            "results_scan_totals": scan["totals"],
            "scan_seconds_total": scan["totals"]["scan_seconds_total"],
            "notes": "Single-shot held-out v4 evaluation; no rule, guard, filter or scanner source was modified before, during or after this run. Blind verdicts were written from the review sheets only and sealed before any scanner-detection comparison.",
        },
        "precision_holdout": {"TP": tp, "FP": fp, "precision": round(tp / n_prec, 4),
                              "wilson95": [round(plo, 4), round(phi, 4)],
                              "by_rule": {k: dict(v) for k, v in sorted(by_rule.items())},
                              "by_repo": {k: dict(v) for k, v in sorted(by_repo_prec.items())},
                              "fp_items": fp_items, "records": prec_records},
        "recall_holdout": {"usage_sites": total, "detected": detected,
                           "recall": round(detected / total, 4) if total else None,
                           "wilson95": [round(rlo, 4), round(rhi, 4)],
                           "by_family": {k: dict(v) for k, v in sorted(by_family.items())},
                           "by_repo": {k: dict(v) for k, v in sorted(by_repo_rec.items())},
                           "missed": missed,
                           "usage_records": usage_records},
        "gate": summary["gate"],
        "deterministic_summary": summary,
        "deterministic_summary_sha256": summary_sha,
    }
    (HERE / "results_holdout_v4.json").write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # --- 5) report.md ---
    base = load_baselines()
    prec_pass = (tp / n_prec) >= 0.85
    rec_pass = bool(total and detected / total >= 0.70)
    overall = prec_pass and rec_pass

    def pct(k, n):
        return f"{k / n * 100:.1f}% ({k}/{n})"

    def ci(k, n):
        a, b = wilson(k, n)
        return f"{a * 100:.1f}–{b * 100:.1f}%"

    rows = []
    for key in ("p1c_external", "p1d_holdout", "p1e_holdout_v2", "p1f_insample_v2", "p1f_holdout_v3"):
        b = base[key]
        rows.append(f"| {b['label']} | {pct(*b['precision'])} · CI {ci(*b['precision'])} | {pct(*b['recall'])} · CI {ci(*b['recall'])} | — |")
    rows.append(f"| **E4-P1g held-out v4 (이번, 새 20 repo)** | **{pct(tp, n_prec)} · Wilson 95% CI {plo * 100:.1f}–{phi * 100:.1f}%** | "
                f"**{pct(detected, total)} · Wilson 95% CI {rlo * 100:.1f}–{rhi * 100:.1f}%** | 정밀도 {'충족' if prec_pass else '미달'} / 재현율 {'충족' if rec_pass else '미달'} |")

    repo_rows = []
    for g in ("python", "java"):
        for name in manifest["selected"][g]:
            r = scan["repos"][name]
            cand = next(c for c in manifest["candidates"][g] if c["full_name"] == name)
            repo_rows.append((g, name, cand.get("stars"), cand.get("license_key"), clones[name]["commit_sha"][:12],
                              r.get("copied_files"), r.get("copied_bytes"), r.get("files_scanned"),
                              r.get("p1e_path_excluded_files", 0), r.get("p1e_suppressed_occurrences", 0),
                              r.get("p1f_path_excluded_files", 0), r.get("p1f_suppressed_occurrences", 0),
                              r.get("p1g_added_occurrences", 0),
                              r.get("occurrences_total")))

    t = scan["totals"]
    p1g_notes = ", ".join(f"`{k}` {v}" for k, v in (p1g_totals.get("added_by_pattern") or {}).items()) or "없음"
    top_repo_counts = ", ".join(f"{k} {v}" for k, v in repo_counts.most_common(5)) or "없음"
    sample_spread = f"표본 {n_prec}건은 상위 5개 저장소에 {top5_share}건(최대 단일 저장소 {top1_share}건) — 저장소별 상한 {ps['strata']['cap']}건"
    # P1g-added occurrences (p1g_refinement.added_occurrences) vs the sealed precision sample / recall labels
    p1g_added_set = {(a["repo"], a["file"], a["line"], a["rule_id"]) for a in (p1g_totals.get("added_occurrences") or [])}
    p1g_in_sample = []
    for r in ps["records"]:
        k = f"S{r['sample_no']:03d}"
        if (r["repo"], r["file"], r["line"], r["rule_id"]) in p1g_added_set:
            p1g_in_sample.append((k, pv[k][0], r["repo"], r["file"], r["line"]))
    p1g_sample_tp = sum(1 for x in p1g_in_sample if x[1] == "TP")
    p1g_sample_fp = len(p1g_in_sample) - p1g_sample_tp
    p1g_recall_hits = [x for x in usage_records if x["detected"] and any((x["repo"], x["file"], x["line"], rid) in p1g_added_set for rid in x["scanner_rules"])]
    p1g_sample_txt = ", ".join(f"{a} {b} {c}:{e}" for a, b, c, _d, e in p1g_in_sample) or "없음"
    v3_top5 = 82
    v3_repos_in_sample = 11
    subs_txt = ("; ".join(f"{s['dropped']}→{s['replacement']} ({s['reason']})" for s in manifest["substitutions"])
                if manifest["substitutions"] else f"없음 — 선정 {len(sel)}개 저장소가 그대로 스캔됨")
    rl = [
        "# E4-P1g held-out v4 평가 — 동결된 P1g 스캐너(P1e/P1f 가드 + P1g 재현 보강)의 새 공개 저장소 1회 검증 (2027-01-02)",
        "",
        "프로토콜: `holdout_v4_protocol.md` (사전 등록) · 스캐너: `poc/src/scanner.py` 확장 규칙 v3 + P1e 가드 "
        "`e4-p1e-v1` + P1f 가드/패턴 `e4-p1f-v1` + P1g 재현 보강 `e4-p1g-v1`, `include_extended_rules=True, include_p1e_guards=True, include_p1f_guards=True, include_p1g_guards=True`, "
        f"SHA-256 `{scanner_sha}` **동결(무수정)**",
        "",
        "## 0. 결론 요약 (한 눈에)",
        "",
        "| 실험 | 정밀도 (Wilson 95% CI) | 재현율 (Wilson 95% CI) | 사전 기준 (≥85% / ≥70%) 판정 |",
        "|---|---|---|---|",
        *rows,
        "",
        f"- **이번 held-out v4 판정: 정밀도 {'기준 충족' if prec_pass else '기준 미달'} (≥85%), 재현율 {'기준 충족' if rec_pass else '기준 미달'} (≥70%) → 종합 {'PASS' if overall else 'FAIL'}** — 사전에 정한 기준을 그대로 적용했고 결과를 보고 기준을 바꾸지 않았다.",
        "- 규칙·가드·필터·스캐너 소스는 수정하지 않았고, 판정은 스캐너 탐지 대조 전에 봉인했다(`precision_verdicts_holdout_v4_blind.json`, `recall_verdicts_holdout_v4_blind.json`; 봉인 해시는 `sealed_blind_manifest_v4.json`에 기록되고 이 스크립트가 재검증).",
        f"- 결정적 요약 SHA-256: **`{summary_sha}`**",
        f"- 코퍼스 비겹침 확인: 선택 {len(sel)}개 저장소의 저장소명·소유자(org) 겹침 각각 {len(overlap_check['repo_overlap'])}건 / {len(overlap_check['owner_overlap'])}건 (기존 108개 대비).",
        f"- P1g가 새로 추가한 occurrence: **{t.get('p1g_added_occurrences', 0)}건** — {p1g_notes} (P1f 동결 스캐너였다면 이 줄들은 탐지되지 않았다).",
        f"- P1g 추가분의 판정: 정밀도 표본 100건 중 P1g 추가 occurrence가 표본에 든 것은 **{len(p1g_in_sample)}건(TP {p1g_sample_tp} / FP {p1g_sample_fp})** — {p1g_sample_txt}. 나머지 {max(0, t.get('p1g_added_occurrences', 0) - len(p1g_in_sample))}건은 표본에 뽑히지 않아 판정 대상이 아니므로 TP/FP를 추정하지 않는다. 재현율 쪽에서 P1g 추가분에 직접 검출(가족 일치)된 사용 지점은 {len(p1g_recall_hits)}개다.",
        f"- **교차 플랫폼 차이(투명 기록)**: 노트북 산출물의 결정적 해시 4개가 준비 단계의 Linux 샌드박스 기준값(`expected_hashes_holdout_v4.json`)과 달랐다(occurrence 331 vs 332, recall 후보 풀 365 vs 369, 스캔 파일 9,384 동일). 원인은 `muc111/OTRv4Plus`의 심볼릭 링크 4개가 Linux에서는 대상 내용으로, Windows에서는 링크 경로 문자열 파일로 체크아웃된 것 — 차이 1건은 같은 줄의 별칭 중복이다(§7.1). 채점은 사전 등록한 노트북 실행 산출물로 했다.",
        "",
        "## 1. held-out v4 코퍼스 (새 저장소, 기존 108개와 저장소·소유자·파일 비겹침)",
        "",
        "선택 규칙은 `holdout_v4_protocol.md` §2에 사전 등록: Python 10 + Java 10, 소유자(org) 단위까지 이전 E4-P1/P1b/P1c/P1d held-out/P1e held-out v2/P1f held-out v3 108개 저장소와 비겹침, "
        "고정 커밋 SHA, 파일·바이트 상한(사전), 테스트/벡터·암호 라이브러리 구현체·메타도구·중복 미러 제외(사유 기록).",
        "",
        "| lang | repo | stars | license | commit | in-scope files | bytes | scanned | P1e 경로제외 | P1e 억제 | P1f 경로제외 | P1f 억제 | P1g 추가 | occurrences |",
        "|---|---|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for g, name, stars, lic, sha, files, b, scanned, pex, psup, fpex, fpsup, p1g_add, oc in repo_rows:
        rl.append(f"| {g} | {name} | {stars} | {lic} | `{sha}` | {files:,} | {b:,} | {scanned:,} | {pex} | {psup} | {fpex} | {fpsup} | {p1g_add} | {oc} |")
    rl += [
        f"| | **합계** | | | | **{t['copied_files']:,}** | **{t['copied_bytes']:,}** | **{t['files_scanned']:,}** | **{t['p1e_path_excluded_files']}** | **{t['p1e_suppressed_occurrences']}** | **{t['p1f_path_excluded_files']}** | **{t['p1f_suppressed_occurrences']}** | **{t.get('p1g_added_occurrences', 0)}** | **{t['occurrences_total']}** |",
        "",
        f"- 스캔 파일 {t['files_scanned']:,} (스캐너 스킵 {t['scanner_skipped_files']}, P1e 경로 가드 제외 {t['p1e_path_excluded_files']}파일, P1f 경로 가드 제외 {t['p1f_path_excluded_files']}파일), UTF-8 실패 {t['read_failures']}, 비정규 파일 {t['non_regular_files']}, 스캔 {t['scan_seconds_total']}s",
        f"- **P1e 가드 억제**: 경로 가드 {t['p1e_path_excluded_files']}파일, 라인 가드 {t['p1e_suppressed_occurrences']}건 — " + (", ".join(f"`{k}` {v}" for k, v in scan['p1e_guard_totals']['suppressed_by_guard'].items()) or "없음"),
        f"- **P1f 가드 억제**: 경로 가드 {t['p1f_path_excluded_files']}파일, 라인 가드 {t['p1f_suppressed_occurrences']}건 — " + (", ".join(f"`{k}` {v}" for k, v in scan['p1f_guard_totals']['suppressed_by_guard'].items()) or "없음"),
        f"- **P1g 재현 보강 추가**: {t.get('p1g_added_occurrences', 0)}건 — {p1g_notes}",
        f"- 대체(substitutions, 스캔 전 기록 {len(manifest['substitutions'])}건): {subs_txt}",
        f"- 별 수 하한 하향(사전 규칙, 클론 전): Python `{manifest['search_attempts']['python']['floors_tried']}`, Java `{manifest['search_attempts']['java']['floors_tried']}` — 상세는 `manifest.json`의 `queries`/`search_attempts`.",
        f"- 클론 전 수동 bias 검토 제외 {len(manifest.get('pre_clone_bias_review', []))}건(v2/v3 재검토 38 + v4 신규 27; 중복 프로젝트 미러 규칙 포함) — 근거는 `manifest.json`의 `pre_clone_bias_review`.",
        f"- 규칙별 occurrence: " + ", ".join(f"{rid} {scan['by_rule'][rid]['occurrences']}" for rid, _ in RULE_IDS),
        f"- 양자취약 {t['quantum_vulnerable_occurrences']}건 / 고전적 취약 {t['classically_weak_occurrences']}건 (스캐너 분류).",
        "",
        f"## 2. 정밀도 (held-out v4, seed {SEED_PRECISION}, 모집단 {len(occ)}건 중 {n_prec}건 표본, 저장소 층화 상한 {ps['strata']['cap']}/저장소)",
        "",
        f"- **TP {tp} / FP {fp} → 정밀도 {tp / n_prec * 100:.1f}% (Wilson 95% CI {plo * 100:.1f}–{phi * 100:.1f}%)**",
        f"- {sample_spread}. 상위 5개 저장소: {top_repo_counts}.",
        "- 판정 기준은 E4-P1c/P1d/P1e/P1f와 동일(TP=실제 레거시 알고리즘 사용/선택/등록/맵/구현, FP=주석·임포트·식별자/타입뿐인 줄·메시지/표시 문자열·문서 예시·헤더 이름·테스트 데이터·다른 알고리즘 등).",
        "- 판정은 규칙과 무관하게 두 검수 시트(`precision_review_sheet_holdout_v4.md`, `recall_review_sheet_holdout_v4_blind.md`)만 읽고 내린 단일 LLM 판정자의 블라인드 판정이다(§5 한계 참조).",
        "",
        "### 규칙별",
        "",
        "| 규칙 | 이름 | TP | FP |",
        "|---|---|---:|---:|",
    ]
    for rid, nm in RULE_IDS:
        v = by_rule.get(rid, {"TP": 0, "FP": 0})
        rl.append(f"| {rid} | {nm} | {v['TP']} | {v['FP']} |")
    rl += ["", "### 저장소별 (표본에 포함된 저장소)", "", "| repo | TP | FP | 정밀도 |", "|---|---:|---:|---:|"]
    for repo, v in sorted(by_repo_prec.items(), key=lambda kv: -(kv[1]["TP"] + kv[1]["FP"])):
        n = v["TP"] + v["FP"]
        rl.append(f"| {repo} | {v['TP']} | {v['FP']} | {v['TP'] / n * 100:.1f}% ({v['TP']}/{n}) |")
    rl += ["", f"### FP {fp}건", "", "| # | rule | repo :: file:line | 범주 | 사유 |", "|---|---|---|---|---|"]
    for x in fp_items:
        rl.append(f"| {x['sample_no']} | {x['rule_id']} | {x['repo']} :: `{x['file']}:{x['line']}` | {x['fp_category']} | {x['reason']} |")
    cat = Counter(x["fp_category"] for x in fp_items)
    rl += ["", "FP 범주: " + (", ".join(f"{k} {v}" for k, v in cat.most_common()) or "없음"), "",
           f"## 3. 재현율 (held-out v4, seed {SEED_RECALL})",
           "",
           f"- 후보 풀: 스캐너 산출과 무관하게 E4-P1c/P1d/v2/v3와 같은 광범위 키워드 정규식으로 in-scope {rc['universe_files']:,}파일 중 **{rc['pool_size']}파일**이 풀에 들어갔고, 그중 **{rc['sample_size']}파일**을 저장소 층화 규칙(상한 {rc['strata']['cap']}/저장소)" + ("으로 추출(풀 전체가 표본이 됨)." if rc['sample_size'] == rc['pool_size'] else "으로 추출."),
           f"- 표본 파일에서 블라인드로 열거한 사용 지점 **{total}개**(사용 지점이 있는 파일 {len({x['id'] for x in usage_records})}개), 그중 동결 스캐너 검출 **{detected}개** → **재현율 {detected / total * 100:.1f}% (Wilson 95% CI {rlo * 100:.1f}–{rhi * 100:.1f}%)**.",
           "- 검출 판정은 저장소·파일·줄이 정확히 같고 규칙 가족이 라벨 가족과 일치하는 occurrence가 있는지로 계산(v2/v3와 동일한 방식).",
           "",
           "### 가족별",
           "",
           "| 가족 | 사용 지점 | 검출 | 미검출 |",
           "|---|---:|---:|---:|"]
    for fam, v in sorted(by_family.items()):
        rl.append(f"| {fam} | {v['usages']} | {v['detected']} | {v['usages'] - v['detected']} |")
    rl += ["", "### 저장소별 (사용 지점이 있는 저장소)", "", "| repo | 사용 지점 | 검출 | 재현율 |", "|---|---:|---:|---:|"]
    for repo, v in sorted(by_repo_rec.items(), key=lambda kv: -kv[1]["usages"]):
        if v["usages"]:
            rl.append(f"| {repo} | {v['usages']} | {v['detected']} | {v['detected'] / v['usages'] * 100:.1f}% |")
    rl += ["", f"### 미검출 {len(missed)}건", ""]
    for x in missed:
        rl.append(f"- {x['id']} `{x['repo']}` `{x['file']}:{x['line']}` [{x['family']}] {x['desc']}")
    rl += [
        "",
        "## 4. P1c · P1d held-out · P1e held-out v2 · P1f held-out v3 · P1f in-sample · P1g held-out v4 비교 — 무엇이 달라졌나",
        "",
        "| 실험 | 코퍼스 | 정밀도 | 재현율 | 비고 |",
        "|---|---|---|---|---|",
        "| E4-P1c 외부검증 | 새 20 repo (22,348파일) | 63.0% (63/100) | 51.9% (96/185) | 확장 규칙 v2, 라벨 설계에 사용 → 이후 in-sample |",
        "| E4-P1d held-out | 새 16 repo (11,151파일) | 81.0% (81/100) | 80.4% (78/97) | 확장 규칙 v3, FP 19건 → P1e 가드 설계 재료 |",
        "| E4-P1e held-out v2 | 새 16 repo (4,592파일) | 70.0% (70/100) | 62.3% (33/53) | P1e 가드 적용, FP 30건·미검출 20곳 → P1f 가드/패턴 설계 재료 |",
        "| E4-P1f in-sample (v2 표본) | P1e held-out v2의 같은 봉인 표본 재채점 | 100.0% (70/70) | 100.0% (53/53) | v2 라벨을 보고 만든 P1f를 같은 표본에 재점수 — held-out 증거 아님 |",
        "| E4-P1f held-out v3 | 새 16 repo (7,020파일, 61.0 MB) | 98.0% (98/100) | 90.5% (86/95) | P1f 동결 스캐너의 단일 held-out. 미검출 9건 → P1g 패턴 설계 재료(v3는 이제 P1g에 in-sample) |",
        f"| **E4-P1g held-out v4 (이번)** | **새 20 repo ({t['copied_files']:,}파일, {t['copied_bytes'] / 1e6:.1f} MB)** | **{tp / n_prec * 100:.1f}% ({tp}/{n_prec})** | **{detected / total * 100:.1f}% ({detected}/{total})** | P1g 동결 스캐너: 규칙·가드 동결 후 처음 보는 새 코드 |",
        "",
        "- P1g는 v3에서 미검출된 9개 사용 지점(AES-CBC `cipher.init` 5, `isinstance(..., ec.SECP256R1)` 2, `md5.update` 1, JWK `\"crv\":\"P-256\"` 1)을 보고 설계했으므로 **v3·v2·P1d held-out·개발 코퍼스는 전부 P1g에 in-sample**이다. 이 v4 한 번만이 P1g의 held-out 측정이다.",
        f"- v4에서는 저장소 수를 20개로 늘리고 층화 상한을 {ps['strata']['cap']}건/저장소(v3 20건)로 낮춰 저장소 쏠림을 줄였다. 이번 표본의 상위 5개 저장소 몫은 {top5_share}/{n_prec}건(최대 단일 {top1_share}건, 표본에 포함된 저장소 {len(repo_counts)}개)이다. v3에서는 상위 5개 저장소가 {v3_top5}/100건(최대 단일 20건, 표본 저장소 {v3_repos_in_sample}개)이었다 — 쏠림은 {v3_top5}% → {top5_share}%로 줄었고 최대 단일 저장소 몫은 20건 → {top1_share}건이다.",
        f"- 이번 실행에서 P1g 패턴이 추가한 occurrence는 {t.get('p1g_added_occurrences', 0)}건이다({p1g_notes}).",
        "- 코퍼스가 다르므로 이전 라운드와의 정밀도·재현율 차이를 직접 인과로 읽으면 안 된다(별 수 하한이 Python 0·Java 25까지 내려간 저별 저장소 풀).",
        "",
        "## 5. 정직한 한계",
        "",
        "- **단일 LLM 판정자·비맹(rules-aware) 편향**: 정밀도·재현율 라벨 모두 작성자 1인(스캐너 규칙과 P1e/P1f/P1g 가드를 아는 AI)이 판정했고 검수자 간 일치도가 없다. 판정 순서는 봉인 절차를 지켰지만(두 검수 시트만 읽음), 규칙 계열을 아는 판정자의 해석 편향 가능성은 남는다.",
        "- **경계 사례 해석**: v3 프로토콜의 해석 기준을 그대로 쓴다 — 알고리즘 이름 상수·enum 매핑, 키 타입→이름 매핑과 JWK/otpauth의 알고리즘 식별 문자열(`\"kty\":\"EC\"`, `\"crv\":\"P-256\"`), TLS named group 설정 배열의 `P-256`/`P-384`, in-scope Cipher의 `init` 줄(RSA/AES-CBC), 암호 알고리즘을 지정하는 `setBlockModes(BLOCK_MODE_CBC)`, `isinstance(curve, ec.SECP256R1)` 곡선 타입 분기는 TP/사용 지점으로 본다. 반대로 주석·docstring·임포트, 에러/로그 메시지, `MessageDigest.isEqual`, 알고리즘을 변수로 받는 범용 래퍼, 이름뿐인 식별자, AES-GCM/CTR/CFB/OFB/ECB·DES·Ed25519·X25519·SHA-2/3 사용은 FP/제외로 본다.",
        "- **v4에서 경계로 판정한 유형(각 판정 사유에 표시)**: (1) 매니페스트/API 해시 객체의 알고리즘 이름 키로 체크섬을 골라 실제 해시 검증에 넘기는 줄(`hashField(file, \"sha1\")`, `hashes.get(\"sha1\")`, `server.get(\"sha1\")`, `jarInfo.getString(\"md5\")`), (2) 앱 HTTPS `setIncludeCipherSuites`의 TLS 1.2 암호군 문자열(ECDSA/ECDHE_RSA/AES-CBC — scout.rt), (3) SASL 메커니즘 허용 목록의 `SCRAM-SHA-1`(실제 `mech.use_mechs` 제한에 쓰임 — OTRv4Plus), (4) 알고리즘 검증 화이트리스트·함수 기본 인자·UI 선택 항목의 `SHA1`(desktop-2fa, password_generator), (5) 키 타입/키 길이 정책 분기(`instanceof RSAPrivateKey`, `KeyAlgorithm.RSA`, `\"RSA\".equals(jwk.get(\"kty\"))`), (6) 번들된 libsignal 사본(`libs/…`, settings.gradle에 include된 모듈)은 TP·사용 지점으로 봤다. 반대로 진단 기록용 SASL 메커니즘 이름 표시 목록(`server_proof.py`), 회귀·QA 테스트 하네스(`regress/`, `desktop/harness/`), 합성 테스트 입력(`native/tools/check_lifecycle.py`), 타입 주석만 있는 줄(TypedDict 필드·Literal cast)은 FP·비사용으로 봤다.",
        "- **정밀도 표본의 틀**: 표본 추출틀이 스캐너가 이미 탐지한 occurrence 모집단이므로(면접 표본), 스캐너가 아예 놓친 유형의 오탐은 이 지표에 나타나지 않는다. 층화 상한 덕에 저장소 쏠림은 줄었지만, 한 저장소에 같은 패턴이 반복되면 표본이 그 저장소 최대 10건까지 차지할 수 있다.",
        "- **재현율 후보 풀의 한계**: 키워드 정규식이 닿지 않는 형태는 분모에서 빠진다. 또한 같은 파일에서 여러 줄이 같은 사용 하나를 구성하는 경우(예: `getInstance`→`init`→`update`/`digest`) 줄마다 따로 셌기 때문에, 스캐너가 대표 줄 하나만 탐지하면 미검출로 집계된다.",
        f"- **표본 크기**: 정밀도 n={n_prec}, 재현율 사용 지점 n={total}(사용 지점이 있는 파일 {len({x['id'] for x in usage_records})}개). 가족별 소표본은 신뢰구간이 매우 넓고, 가족별 수치는 참고용이다.",
        f"- **코퍼스 규모·대표성**: 사전 상한(레포당 6,000파일·50 MiB, pre-clone API size 300 MiB)과 bias 제외, 별 수 하한가 Python 0·Java 25까지 내려간 풀에서 뽑은 {len(sel)}개 저장소는 비무작위 표본이며 별 수가 낮은 저장소가 많다. 최종 코퍼스는 {t['copied_files']:,}파일·{t['copied_bytes'] / 1e6:.1f} MB, occurrence {len(occ)}건이다.",
        "- **검색 질의 시점 차이**: 같은 GitHub 검색 질의를 나중에 다시 실행하면 후보가 달라질 수 있다. 선정은 커밋 SHA로 고정했고 대체(substitution)는 위에 기록했다.",
        "- **결정적 요약 해시**: 고정 커밋·고정 파일목록·고정 판정 파일에서 계산된다(시간·절대경로 제외).",
        "- **실행 환경**: 클론·스캔·표본 생성은 사용자 노트북(Windows, `C:\\work\\qmigrate_poc`)에서, 봉인·채점은 같은 고정 커밋의 리눅스 작업트리에서 수행했다. 스캔 산출물 바이트는 커밋된 LF 기준이며 `poc/src/scanner.py` 해시가 동결값과 일치함을 채점 스크립트가 확인했다.",
        "",
        "## 6. 다음 후보 (규칙·가드는 고치지 않고 아이디어만 — 고치면 이 v4도 in-sample이 되므로 새 held-out v5가 필요)",
        "",
        "1. 이번 v4의 미검출·FP 유형을 오류 분석해 새 패턴·가드 후보를 정리한다(다음 라운드에서만 적용).",
        "2. 표본 설계: 저장소별 반복 패턴(같은 파일·같은 규칙)을 하나의 항목으로 묶는 클러스터 표본 또는 규칙별 층화는 사전 등록 후보로 검토한다.",
        "3. 코퍼스 규모: 108개 제외 뒤 남는 공개 저장소 풀에서 별 수 하한이 낮아졌으므로, 다음 라운드는 코드 검색 기반 후보 수집 비중을 늘리는 방안을 사전 등록 후보로 검토한다.",
        "",
        "## 7. LF vs CRLF (재현성 주의)",
        "",
        "- 커밋된 산출물(JSON·마크다운·스크립트)은 Git에서 LF로 저장된다. Windows에서 `core.autocrlf=true`로 체크아웃하면 작업트리의 파일 bytes가 CRLF로 바뀌어 `sha256sum`/`SHA256SUMS_holdout_v4.txt` 검증값이 달라질 수 있다(같은 커밋의 Git blob 해시는 LF 기준).",
        "- 클론은 `core.autocrlf=false, core.eol=lf`로 수행했고, 이번 봉인·채점 작업트리도 `core.autocrlf=false`로 체크아웃했다. `deterministic_summary` 해시는 파일 목록(경로)·occurrence의 (repo, file, line, rule_id)·판정 파일에서 계산되며 파일 내용 bytes 해시가 아니다. `scanner_sha256`은 `poc/src/scanner.py`의 작업트리 bytes 해시이므로 CRLF 체크아웃에서는 달라질 수 있다.",
        "",
        "### 7.1 Windows 노트북 실행(331) vs Linux 샌드박스 기준 실행(332) — 차이 1건의 원인 (심볼릭 링크)",
        "",
        "노트북 산출물의 결정적 해시 4개가 준비 단계의 Linux 샌드박스 기준값(`expected_hashes_holdout_v4.json`)과 모두 달랐다. 봉인·채점 뒤 같은 고정 커밋·같은 스캐너 해시로 Linux 샌드박스에서 `03_scan_holdout_v4.py`를 다시 실행해 대조한 결과는 다음과 같다.",
        "",
        "- Linux 재실행 산출물 해시가 기준값과 **정확히 일치**했다: `occurrences_holdout_v4.json` `cbff06d8…61643`, `files_scanned_holdout_v4.json` `72e3ff48…79119` (332건, 9,384파일).",
        "- 노트북 331건과의 차이는 **정확히 1건**: `muc111/OTRv4Plus` `otrv4plus_xmpp.py:3329` QMIG-R04 (Linux에만 있음). 나머지 331건은 (repo, file, line, rule_id) 집합이 동일하고, 20개 저장소의 파일 목록·스캔 파일 수·가드 억제 수·저장소별 occurrence(OTRv4Plus 제외)도 모두 같다.",
        "- 원인은 줄바꿈(CRLF)·인코딩·정규식 차이가 아니라 그 저장소의 **심볼릭 링크 4개**다(고정 커밋 `fe172f3c…`에 존재).",
        "",
        "| 링크 경로 | 링크 대상 | Linux(링크 체크아웃 → 링크를 따라 읽음) | Windows(core.symlinks=false → 링크 경로 문자열 파일) |",
        "|---|---|---:|---:|",
        "| `otrv4+.py` | `client/otrv4+.py` | 225,849 | 16 |",
        "| `client/otrv4plus.py` | `otrv4+.py` | 225,849 | 9 |",
        "| `client/otrv4_.py` | `otrv4+.py` | 225,849 | 9 |",
        "| `otrv4plus_xmpp.py` | `client/otrv4plus_xmpp.py` | 168,935 | 24 |",
        "| 합계 | | **846,482** | **58** |",
        "",
        "- `03_scan_holdout_v4.py`의 파일 선별은 `Path.is_file()`(심볼릭 링크를 따라가 참)과 `read_bytes()`(대상 내용을 읽음)를 쓰므로, Linux 체크아웃에서는 이 4개 링크가 대상 파일 내용을 가진 별도 파일로 스테이징된다. Windows 체크아웃(기본 `core.symlinks=false`)에서는 링크가 대상 경로 한 줄짜리 일반 파일이 된다.",
        "- 바이트 검산: OTRv4Plus in-scope 바이트 Linux 4,748,186 vs 노트북 3,901,762 → 차이 846,424 = 846,482 − 58. 나머지 19개 저장소는 in-scope 파일 수·바이트 합계가 모두 정확히 일치한다. 파일 수는 양쪽 157개로 같다.",
        "- occurrence 1건 차이의 정체: 링크 `otrv4plus_xmpp.py`가 가리키는 `client/otrv4plus_xmpp.py`의 3329번 줄(`\"SCRAM-SHA-1-PLUS\", \"SCRAM-SHA-1\",`, QMIG-R04)이 Linux에서는 원본 경로와 링크 경로 양쪽에서 검출되어 1건 더 잡힌다 — **같은 코드 줄의 별칭 중복**이다. 나머지 세 링크가 가리키는 `client/otrv4+.py`에는 occurrence가 없어 차이가 없다. Linux에서 OTRv4Plus만 따로 스캔해 확인: 7건(노트북 6건 + 링크 별칭 1건).",
        "- recall 후보 풀 차이 4파일: 같은 4개 링크 경로가 Linux에서는 대상 내용(키워드 포함)을 읽어 풀에 들어가고(369), Windows에서는 링크 경로 문자열뿐이라 키워드가 없어 빠진다(365). 두 풀 모두 100파일 표본(시드 20270402)을 뽑았으며, 채점은 노트북 풀(365)의 표본으로 했다.",
        "- 채택: 사전 등록한 단일 평가 실행은 노트북 실행이므로 채점은 노트북 산출물(모집단 331, 표본 100)로 한다. Linux 기준 실행의 332는 심볼릭 링크가 만든 같은 줄의 별칭 중복 1건이라 정본 모집단으로 채택하지 않는다. 332를 모집단으로 썼다면 시드 20270401 표본 자체가 달라졌을 것이며, 그 표본은 별도로 뽑거나 채점하지 않았다.",
        "- 다음 라운드 개선 제안(규칙·스캐너는 동결 유지): 파일 선별에서 심볼릭 링크를 제외(`not p.is_symlink()`)하거나 realpath 기준으로 중복을 제거하면 플랫폼 간 결정적 산출물이 일치한다. 이번 준비 단계의 기대 해시 대조가 MISMATCH로 나온 것도 이 때문이다.",
        "",
        "## 8. 파일과 재현",
        "",
        "```",
        "exp/public_eval_20261231/p1g_holdout_v4/",
        "  holdout_v4_protocol.md   사전 등록 프로토콜(선택 규칙·표본·판정 기준·봉인 절차)",
        "  manifest.json            질의·필터·후보·선정·대체·bias 제외·수동 bias 검토·고정 커밋 기록",
        "  01_collect_holdout_v4.py   후보 수집·선정 (raw/holdout_v4_*.json)",
        "  02_clone_holdout_v4.py     고정 커밋 shallow clone + 크기 상한(대체 기록)",
        "  03_scan_holdout_v4.py      파일 선별·스테이징·동결 P1g 스캐너 실행 → occurrences_holdout_v4.json, files_scanned_holdout_v4.json, results_scan.json",
        "  04_sample_precision_holdout_v4.py  정밀도 표본(seed 20270401, 저장소 층화 상한 10)·검수 시트",
        "  05_sample_recall_holdout_v4.py     독립 키워드 후보 풀(seed 20270402, 층화 상한 10)·블라인드 검수 시트",
        "  precision_review_sheet_holdout_v4.md / recall_review_sheet_holdout_v4_blind.md  블라인드 검수 시트",
        "  precision_verdicts_holdout_v4_blind.json / recall_verdicts_holdout_v4_blind.json  봉인 판정(스캐너 대조 전)",
        "  sealed_blind_manifest_v4.json   봉인 해시(sealed_at_utc, 4개 SHA-256)",
        "  06_seal_holdout_v4_blind.py    봉인 스크립트",
        "  07_finalize_holdout_v4.py 채점 → results_holdout_v4.json, report.md, SHA256SUMS_holdout_v4.txt",
        "  run_p1g_v4_laptop.py       노트북 원샷 오케스트레이터(02→05 + 해시 요약 + 선택적 commit/push)",
        "```",
        "재현(채점만): `python3 exp/public_eval_20261231/p1g_holdout_v4/07_finalize_holdout_v4.py`",
        "(02~05는 노트북에서 실행해 커밋된 산출물이며, 06 봉인 뒤 판정 파일은 수정하지 않았다. 표본·판정을 새로 하려면 판정 파일을 다시 작성하고 봉인해야 한다.)",
        "",
    ]
    (HERE / "report.md").write_text("\n".join(rl) + "\n", encoding="utf-8")

    # --- 6) SHA256SUMS (committed files only; excludes scan caches) ---
    skip_dirs = {"_scan_parts_holdout_v4", "__pycache__"}
    sum_lines = []
    for p in sorted(HERE.rglob("*")):
        if not p.is_file() or p.name == "SHA256SUMS_holdout_v4.txt":
            continue
        if any(part in skip_dirs for part in p.parts) or "__pycache__" in p.parts:
            continue
        rel = p.relative_to(HERE).as_posix()
        sum_lines.append(f"{file_sha(p)}  {rel}")
    (HERE / "SHA256SUMS_holdout_v4.txt").write_text("\n".join(sum_lines) + "\n", encoding="utf-8")

    print(f"PRECISION TP={tp} FP={fp} precision={tp / n_prec:.4f} wilson={plo:.4f}-{phi:.4f}")
    print(f"RECALL detected={detected}/{total} recall={(detected / total if total else 0):.4f} wilson={rlo:.4f}-{rhi:.4f}")
    print(f"BY_FAMILY {dict(by_family)}")
    print(f"P1E_GUARDS {json.dumps(scan['p1e_guard_totals'], ensure_ascii=False)}")
    print(f"P1F_GUARDS {json.dumps(scan['p1f_guard_totals'], ensure_ascii=False)}")
    print(f"P1G_REFINEMENT {json.dumps(p1g_totals, ensure_ascii=False)}")
    print(f"GATE precision={'PASS' if prec_pass else 'FAIL'} recall={'PASS' if rec_pass else 'FAIL'} overall={'PASS' if overall else 'FAIL'}")
    print(f"DETERMINISTIC_SUMMARY_SHA256 {summary_sha}")


if __name__ == "__main__":
    main()
