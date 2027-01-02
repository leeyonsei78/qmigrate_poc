#!/usr/bin/env python3
"""Q1-E2 — run the B2 nine-indicator scorecard adapter on the 30 contract cases.

Outputs (all deterministic, LF):
  out/priority_scorecard.json      B2 scorecard + planner-contract records
  out/planner_cbom_records.jsonl   one planner cbom_asset record per line
  out/results_e2.json              gate result (30/30 match + boundary + contract)
  SHA256SUMS_e2.txt                SHA-256 of every E2 artefact (relative to this folder)

Usage:
  python exp/q1_e2e_20270102/e2/run_e2_adapter.py
  python exp/q1_e2e_20270102/e2/run_e2_adapter.py --verify-committed
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
POC = REPO / "poc"
if str(POC) not in sys.path:
    sys.path.insert(0, str(POC))

from src import q1_scorecard as qs  # noqa: E402

PROFILES = HERE / "e2_profiles_30.json"
MANUAL = HERE / "e2_manual_rescore.json"
SCHEMA = HERE / "contract" / "cbom_asset.schema.json"
OUT = HERE / "out"
PROTOCOL_BASE_COMMIT = "50cb4593faf80fa66817d0dd0d64e43b39f448fb"

# Boundary / special cases pre-declared in the E2 runbook (checked by asset id).
BOUNDARY_CHECKS: list[dict] = [
    # total / group boundaries (19/18, 14/13, 8/7, max 23, min 5)
    {"id": "B01", "kind": "group_upper_boundary_19", "asset_id": "INS-0101", "expect": {"total": 19, "priority_group": "1st"}},
    {"id": "B02", "kind": "group_lower_boundary_18", "asset_id": "PUB-0201", "expect": {"total": 18, "priority_group": "2nd"}},
    {"id": "B03", "kind": "group_lower_boundary_14", "asset_id": "INS-0104", "expect": {"total": 14, "priority_group": "2nd"}},
    {"id": "B04", "kind": "group_upper_boundary_13", "asset_id": "INS-0108", "expect": {"total": 13, "priority_group": "3rd"}},
    {"id": "B05", "kind": "group_lower_boundary_8", "asset_id": "PUB-0212", "expect": {"total": 8, "priority_group": "3rd"}},
    {"id": "B06", "kind": "group_upper_boundary_7", "asset_id": "INS-0111", "expect": {"total": 7, "priority_group": "4th"}},
    {"id": "B07", "kind": "total_max_23", "asset_id": "PUB-0204", "expect": {"total": 23, "priority_group": "1st"}},
    {"id": "B08", "kind": "total_min_5", "asset_id": "INS-0110", "expect": {"total": 5, "priority_group": "4th"}},
    # ② protection-period boundaries: 2y→1, 3y→2, 9y→2, 10y→3
    {"id": "B09", "kind": "retention_lt3", "asset_id": "INS-0110", "expect": {"protection_period": 1}},
    {"id": "B10", "kind": "retention_eq3", "asset_id": "PUB-0212", "expect": {"protection_period": 2}},
    {"id": "B11", "kind": "retention_eq9", "asset_id": "PUB-0208", "expect": {"protection_period": 2}},
    {"id": "B12", "kind": "retention_eq10", "asset_id": "INS-0101", "expect": {"protection_period": 3}},
    # ⑧ replacement boundaries: 3y→3, 4y→2, 7y→2, 10y→1, deprecated→1
    {"id": "B13", "kind": "replacement_eq3", "asset_id": "INS-0102", "expect": {"replacement_plan": 3}},
    {"id": "B14", "kind": "replacement_eq4", "asset_id": "PUB-0207", "expect": {"replacement_plan": 2}},
    {"id": "B15", "kind": "replacement_eq7", "asset_id": "FIN-0302", "expect": {"replacement_plan": 2}},
    {"id": "B16", "kind": "replacement_ge8", "asset_id": "PUB-0201", "expect": {"replacement_plan": 1}},
    {"id": "B17", "kind": "replacement_deprecated", "asset_id": "INS-0110", "expect": {"replacement_plan": 1}},
    # special rule ①3+②3 (high total, low total 13, low total 9 = minimum possible with ①3②3, and negatives)
    {"id": "B18", "kind": "special_rule_19", "asset_id": "INS-0101", "expect": {"special_rule_escalation_review": True}},
    {"id": "B19", "kind": "special_rule_13", "asset_id": "PUB-0209", "expect": {"special_rule_escalation_review": True}},
    {"id": "B20", "kind": "special_rule_9_min", "asset_id": "PUB-0211", "expect": {"special_rule_escalation_review": True, "total": 9}},
    {"id": "B21", "kind": "special_rule_not_triggered_2_3", "asset_id": "INS-0104", "expect": {"special_rule_escalation_review": False}},
    {"id": "B22", "kind": "special_rule_not_triggered_3_2", "asset_id": "PUB-0201", "expect": {"special_rule_escalation_review": False}},
    # root CA / e-signature separate handling boundaries
    {"id": "B23", "kind": "root_ca_separate", "asset_id": "PUB-0201", "expect": {"root_ca_or_esig_separate_handling": True}},
    {"id": "B24", "kind": "esig_infra_separate", "asset_id": "PUB-0202", "expect": {"root_ca_or_esig_separate_handling": True}},
    {"id": "B25", "kind": "root_ca_separate_in_3rd_group", "asset_id": "PUB-0210", "expect": {"root_ca_or_esig_separate_handling": True, "priority_group": "3rd"}},
    {"id": "B26", "kind": "intermediate_ca_not_separate", "asset_id": "PUB-0206", "expect": {"root_ca_or_esig_separate_handling": False, "core_trust_infrastructure": 2}},
    # missing / ambiguous inputs: conservative upward escalation + needs_review + recorded resolution
    {"id": "B27", "kind": "all_fields_missing_max", "asset_id": "PUB-0204", "expect": {"total": 23, "needs_review": True}},
    {"id": "B28", "kind": "retention_missing_escalate_3", "asset_id": "INS-0109", "expect": {"protection_period": 3, "needs_review": True}},
    {"id": "B29", "kind": "ambiguous_class_conflict_escalate_3", "asset_id": "INS-0108", "expect": {"data_importance": 3, "needs_review": True}},
]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _flatten(entry: dict) -> dict:
    flat = dict(entry["indicator_scores"])
    flat.update(
        total=entry["total"],
        priority_group=entry["priority_group"],
        special_rule_escalation_review=entry["special_rule_escalation_review"],
        root_ca_or_esig_separate_handling=entry["root_ca_or_esig_separate_handling"],
        needs_review=entry["needs_review"],
    )
    return flat


def run(verify_committed: bool = False) -> dict:
    profiles_doc = json.loads(PROFILES.read_text(encoding="utf-8"))
    manual_doc = json.loads(MANUAL.read_text(encoding="utf-8"))
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    profiles = profiles_doc["profiles"]
    manual_by_id = {a["asset_id"]: a["consensus"] for a in manual_doc["assets"]}

    scorecard = qs.adapt_all(profiles)
    by_id = {a["asset_id"]: a for a in scorecard["assets"]}

    # --- 1) manual consensus match (indicator scores, total, group, flags) ---
    match_rows = []
    n_total_match = n_group_match = n_full_match = 0
    for p in profiles:
        aid = p["asset_id"]
        entry = by_id[aid]
        exp = manual_by_id[aid]
        flat = _flatten(entry)
        diffs = []
        for k, v in exp["indicator_scores"].items():
            if entry["indicator_scores"][k] != v:
                diffs.append(f"{k}: adapter={entry['indicator_scores'][k]} manual={v}")
        for k in ("total", "priority_group", "special_rule_escalation_review",
                  "root_ca_or_esig_separate_handling", "needs_review"):
            if flat[k] != exp[k]:
                diffs.append(f"{k}: adapter={flat[k]} manual={exp[k]}")
        total_ok = entry["total"] == exp["total"]
        group_ok = entry["priority_group"] == exp["priority_group"]
        n_total_match += int(total_ok)
        n_group_match += int(group_ok)
        full_ok = not diffs
        n_full_match += int(full_ok)
        match_rows.append({
            "asset_id": aid,
            "adapter_total": entry["total"],
            "manual_total": exp["total"],
            "adapter_group": entry["priority_group"],
            "manual_group": exp["priority_group"],
            "total_match": total_ok,
            "group_match": group_ok,
            "full_match": full_ok,
            "diffs": diffs,
        })

    # --- 2) boundary checks ---
    boundary_rows = []
    for chk in BOUNDARY_CHECKS:
        entry = by_id[chk["asset_id"]]
        flat = _flatten(entry)
        ok = all(flat.get(k) == v for k, v in chk["expect"].items())
        boundary_rows.append({
            "id": chk["id"], "kind": chk["kind"], "asset_id": chk["asset_id"],
            "expected": chk["expect"], "actual": {k: flat.get(k) for k in chk["expect"]},
            "pass": ok,
        })
    n_boundary_pass = sum(1 for b in boundary_rows if b["pass"])
    n_boundary = len(boundary_rows)

    # --- 3) planner contract verification (30/30 contract cases) ---
    try:
        import jsonschema  # optional; not in the laptop offline venv
        have_jsonschema = True
    except Exception:  # pragma: no cover
        jsonschema = None
        have_jsonschema = False

    contract_rows = []
    n_contract_valid = 0
    n_jsonschema_valid = 0
    for p in profiles:
        aid = p["asset_id"]
        entry = by_id[aid]
        rec = entry["planner_contract"]
        errs = qs.validate_planner_record(rec)
        errs += [f"consistency: {e}" for e in qs.check_contract_consistency(entry, rec, p)]
        manual_ok = match_rows[[m["asset_id"] for m in match_rows].index(aid)]["full_match"]
        js_ok = True
        if have_jsonschema:
            v = jsonschema.Draft202012Validator(schema)
            js_errs = sorted(v.iter_errors(rec), key=lambda e: list(e.path))
            js_ok = not js_errs
            n_jsonschema_valid += int(js_ok)
            if js_errs:
                errs += [f"jsonschema: {e.message}" for e in js_errs[:5]]
        valid = (not errs) and manual_ok
        n_contract_valid += int(valid)
        contract_rows.append({
            "asset_id": aid,
            "contract_case_pass": valid,
            "schema_valid_selfcontained": not qs.validate_planner_record(rec),
            "jsonschema_valid": js_ok if have_jsonschema else None,
            "consistency_ok": not qs.check_contract_consistency(entry, rec, p),
            "manual_match": manual_ok,
            "errors": errs,
        })

    # --- 4) assemble deterministic results ---
    matched_assets = [a for a in scorecard["assets"] if manual_by_id[a["asset_id"]]]
    scorecard_out = {
        "schema": scorecard["schema"],
        "guide_reference": scorecard["guide_reference"],
        "asset_count": scorecard["asset_count"],
        "group_counts": scorecard["group_counts"],
        "escalation_review_count": scorecard["escalation_review_count"],
        "separate_handling_count": scorecard["separate_handling_count"],
        "needs_review_count": scorecard["needs_review_count"],
        "assets": sorted(matched_assets, key=lambda a: a["asset_id"]),
    }
    planner_records_out = sorted([a["planner_contract"] for a in scorecard["assets"]], key=lambda r: r["asset_id"])

    deterministic_core = {
        "schema": "q1.e2.deterministic_core.v1",
        "protocol_version": qs.PROTOCOL_VERSION,
        "protocol_base_commit": PROTOCOL_BASE_COMMIT,
        "adapter_sha256": sha256_file(POC / "src" / "q1_scorecard.py"),
        "profiles_sha256": sha256_file(PROFILES),
        "manual_rescore_sha256": sha256_file(MANUAL),
        "planner_schema_sha256": sha256_file(SCHEMA),
        "match_rows": match_rows,
        "boundary_rows": boundary_rows,
        "contract_rows": [{k: r[k] for k in ("asset_id", "contract_case_pass", "schema_valid_selfcontained",
                                              "consistency_ok", "manual_match")} for r in contract_rows],
        "group_counts": scorecard_out["group_counts"],
    }
    det_sha = qs.canonical_sha256(deterministic_core)

    gates = {
        "total_match_30_30": n_total_match == len(profiles) == 30,
        "group_match_30_30": n_group_match == len(profiles) == 30,
        "indicator_and_flag_match_30_30": n_full_match == len(profiles) == 30,
        "boundary_cases_100pct": n_boundary_pass == n_boundary,
        "planner_contract_cases_30_30": n_contract_valid == 30,
        "gate_pass": (
            n_total_match == 30 and n_group_match == 30 and n_full_match == 30
            and n_boundary_pass == n_boundary and n_contract_valid == 30
        ),
    }
    results = {
        "experiment": "Q1-E2 — CBOM → B2 nine-indicator scorecard adapter + planner contract",
        "schema": "q1.e2.results.v1",
        "protocol": "docs/PREREG_Q1_E2E_ZERO_DOWNTIME.md §4.2 (frozen 2027-01-02)",
        "protocol_base_commit": PROTOCOL_BASE_COMMIT,
        "adapter_source": "poc/src/q1_scorecard.py",
        "adapter_sha256": deterministic_core["adapter_sha256"],
        "fixtures": {
            "profiles": "exp/q1_e2e_20270102/e2/e2_profiles_30.json",
            "profiles_sha256": deterministic_core["profiles_sha256"],
            "manual_rescore": "exp/q1_e2e_20270102/e2/e2_manual_rescore.json",
            "manual_rescore_sha256": deterministic_core["manual_rescore_sha256"],
            "planner_schema": "exp/q1_e2e_20270102/e2/contract/cbom_asset.schema.json",
            "planner_schema_sha256": deterministic_core["planner_schema_sha256"],
        },
        "summary": {
            "assets": len(profiles),
            "manual_match_total": f"{n_total_match}/30",
            "manual_match_group": f"{n_group_match}/30",
            "manual_match_all_fields": f"{n_full_match}/30",
            "boundary_cases": f"{n_boundary_pass}/{n_boundary}",
            "contract_cases": f"{n_contract_valid}/30",
            "jsonschema_available": have_jsonschema,
            "jsonschema_valid": (f"{n_jsonschema_valid}/30" if have_jsonschema else None),
            "group_counts": scorecard_out["group_counts"],
            "escalation_review_count": scorecard_out["escalation_review_count"],
            "separate_handling_count": scorecard_out["separate_handling_count"],
            "needs_review_count": scorecard_out["needs_review_count"],
        },
        "gates": gates,
        "match_table": match_rows,
        "boundary_checks": boundary_rows,
        "contract_cases": contract_rows,
        "deterministic_summary_sha256": det_sha,
        "artifacts": {
            "priority_scorecard": "exp/q1_e2e_20270102/e2/out/priority_scorecard.json",
            "planner_cbom_records": "exp/q1_e2e_20270102/e2/out/planner_cbom_records.jsonl",
        },
    }

    if verify_committed:
        committed = json.loads((OUT / "results_e2.json").read_text(encoding="utf-8"))
        match = committed.get("deterministic_summary_sha256") == det_sha
        print("================ E2 CROSS-MACHINE VERIFY ================")
        print("E2_DETERMINISTIC_SHA256", det_sha)
        print("E2_COMMITTED_SHA256    ", committed.get("deterministic_summary_sha256"))
        print("E2_REFERENCE_MATCH", "MATCH" if match else "MISMATCH")
        print("E2_GATE", "PASS" if gates["gate_pass"] else "FAIL")
        print("==========================================================")
        return {"verify_match": match, "deterministic_summary_sha256": det_sha, "gate_pass": gates["gate_pass"]}

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "priority_scorecard.json").write_text(
        json.dumps(scorecard_out, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
    with (OUT / "planner_cbom_records.jsonl").open("w", encoding="utf-8", newline="\n") as fh:
        for rec in planner_records_out:
            fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n")
    (OUT / "results_e2.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")

    # SHA256SUMS (relative to this folder, matching the p1f convention)
    sums_lines = []
    for rel in ("e2_profiles_30.json", "e2_manual_rescore.json", "contract/cbom_asset.schema.json",
                "contract/PROVENANCE.json", "run_e2_adapter.py",
                "out/priority_scorecard.json", "out/planner_cbom_records.jsonl", "out/results_e2.json"):
        sums_lines.append(f"{sha256_file(HERE / rel)}  {rel}")
    (HERE / "SHA256SUMS_e2.txt").write_text("\n".join(sums_lines) + "\n", encoding="utf-8", newline="\n")

    print("================ E2 B2 SCORECARD ADAPTER SUMMARY ================")
    print(f"PYTHON_VERSION {platform.python_version()}")
    print(f"ASSETS {len(profiles)}")
    print(f"MANUAL_MATCH total={n_total_match}/30 group={n_group_match}/30 all_fields={n_full_match}/30")
    print(f"BOUNDARY_CASES {n_boundary_pass}/{n_boundary}")
    print(f"CONTRACT_CASES {n_contract_valid}/30 (jsonschema={'yes' if have_jsonschema else 'no'})")
    print(f"GROUP_COUNTS {json.dumps(scorecard_out['group_counts'], ensure_ascii=False)}")
    print(f"ESCALATION_REVIEW {scorecard_out['escalation_review_count']} SEPARATE_HANDLING {scorecard_out['separate_handling_count']} NEEDS_REVIEW {scorecard_out['needs_review_count']}")
    print(f"DETERMINISTIC_SUMMARY_SHA256 {det_sha}")
    print(f"GATE {'PASS' if gates['gate_pass'] else 'FAIL'}")
    print("=================================================================")
    return results


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--verify-committed", action="store_true",
                    help="recompute and compare deterministic summary with committed out/results_e2.json (no writes)")
    args = ap.parse_args()
    out = run(verify_committed=args.verify_committed)
    if args.verify_committed:
        return 0 if out["verify_match"] and out["gate_pass"] else 1
    return 0 if out["gates"]["gate_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
