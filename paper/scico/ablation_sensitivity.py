#!/usr/bin/env python3
"""Recompute the ablation and sensitivity analyses reported in the Science of Computer Programming package.

Every number is derived from committed repository artifacts only:
  * poc/audit_report.json   (priority plan, size metrics, tamper tests)
  * poc/cbom.json           (default CBOM: rules, evidence channels)
  * poc/fixtures/ + poc/src/scanner.py (extended-language scan recomputation)

Outputs ``ablation_results.json`` next to this script and prints a summary.

Analyses
  A. Stage-2 prioritisation sensitivity: five alternative ordering heuristics are
     compared with the committed WSPT order (weighted completion time, rank
     correlation, top-3 overlap).  p_est is the documented per-record estimate
     (0.95 ms Mode A, 1.05 ms Mode B) taken from the committed plan.
  B. Stage-1 scanner rule/channel ablation: detections attributable to each rule
     and to each artifact channel (certificates, config, stored records, code),
     plus the contribution of the opt-in Java/C# rules.
  C. Stage-4 tamper-test attribution: which implementation layer raised the
     failure for each of the 12 committed tamper cases.
  D. Envelope-overhead sensitivity: relative size growth as a function of
     plaintext length, and the break-even payload sizes for 20/10/5/1 % overhead.

Usage:  python paper/scico/ablation_sensitivity.py
"""
from __future__ import annotations

import importlib.util
import json
import statistics
import sys
from pathlib import Path

SCICO_DIR = Path(__file__).resolve().parent
ROOT = SCICO_DIR.parents[1]
POC = ROOT / "poc"


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def kendall_tau(a: list[str], b: list[str]) -> float:
    """Kendall tau-a between two orderings given as lists of ids (no ties in order)."""
    pos_b = {x: i for i, x in enumerate(b)}
    n = len(a)
    conc = disc = 0
    for i in range(n):
        for j in range(i + 1, n):
            if pos_b[a[i]] < pos_b[a[j]]:
                conc += 1
            else:
                disc += 1
    total = n * (n - 1) // 2
    return (conc - disc) / total if total else 0.0


def panel_a(units: list[dict]) -> dict:
    """Ordering-heuristic sensitivity for Stage 2."""
    for u in units:
        rc = u["risk_components"]
        assert abs(u["risk_weight_w"] - (0.45 * rc["retention"] + 0.25 * rc["sensitivity"]
                                         + 0.15 * rc["exposure"] + 0.15 * rc["mosca"])) < 1e-6

    def wspt_of(u, w):
        return w / u["est_processing_seconds_p"]

    variants: dict[str, callable] = {
        "V0 WSPT (committed)": lambda u: u["wspt_score"],
        "V1 weight only, p_est ignored": lambda u: u["risk_weight_w"],
        "V2 retention-only weight": lambda u: wspt_of(u, u["risk_components"]["retention"]),
        "V3 equal component weights (0.25 each)": lambda u: wspt_of(
            u, sum(u["risk_components"].values()) / 4.0),
        "V4 identifier order (naive FIFO baseline)": None,  # filled below
    }

    base_order = [u["record_id"] for u in sorted(units, key=lambda u: u["rank"])]
    w_by_id = {u["record_id"]: u["risk_weight_w"] for u in units}
    p_by_id = {u["record_id"]: u["est_processing_seconds_p"] for u in units}

    def evaluate(order: list[str]) -> dict:
        cum = 0.0
        wc = 0.0
        for rid in order:
            cum += p_by_id[rid]
            wc += w_by_id[rid] * cum
        return wc

    base_wc = evaluate(base_order)
    rows = []
    for name, fn in variants.items():
        if fn is None:
            order = sorted([u["record_id"] for u in units])
        else:
            order = [u["record_id"] for u in sorted(
                units, key=lambda u: (-fn(u), u["record_id"]))]
        wc = evaluate(order)
        rows.append({
            "variant": name,
            "order": order,
            "weighted_completion_seconds": round(wc, 6),
            "weighted_completion_weight_ms": round(wc * 1000.0, 4),
            "ratio_vs_baseline": round(wc / base_wc, 4),
            "kendall_tau_vs_baseline": round(kendall_tau(order, base_order), 4),
            "top3_overlap_with_baseline": len(set(order[:3]) & set(base_order[:3])),
            "top3": order[:3],
        })
    return {
        "units": len(units),
        "p_est_ms": {"mode_A": 0.95, "mode_B": 1.05},
        "baseline_order": base_order,
        "baseline_weighted_completion_seconds": round(base_wc, 6),
        "baseline_weighted_completion_weight_ms": round(base_wc * 1000.0, 4),
        "variants": rows,
    }


def panel_b(audit: dict, cbom: dict) -> dict:
    """Scanner rule and channel ablation from the committed CBOM + recomputed scan."""
    by_rule = cbom["qmigrate_summary"]["by_rule"]
    total_c = cbom["qmigrate_summary"]["components_total"]
    total_o = cbom["qmigrate_summary"]["occurrences_total"]
    rule_rows = []
    for rid in sorted(by_rule):
        r = by_rule[rid]
        rule_rows.append({
            "rule": rid, "algorithm": r["algorithm"],
            "components": r["components"], "occurrences": r["occurrences"],
            "quantum_vulnerable": r["quantum_vulnerable"],
            "share_of_occurrences_pct": round(100.0 * r["occurrences"] / total_o, 2),
        })
    rule_rows.sort(key=lambda x: (-x["occurrences"], x["rule"]))

    # Channel attribution from evidence locations in cbom.json
    chan = {}
    chan_comp = {}
    for comp in cbom["components"]:
        for occ in comp["evidence"]["occurrences"]:
            loc = occ.get("location") or ""
            ch = loc.split("/")[0] if loc else "?"
            chan[ch] = chan.get(ch, 0) + 1
            chan_comp.setdefault(ch, set()).add(comp["bom-ref"])
    total_o_check = sum(chan.values())
    assert total_o_check == total_o, (total_o_check, total_o)
    chan_rows = [{"channel": k, "occurrences": v,
                  "components_touching_channel": len(chan_comp[k]),
                  "share_of_occurrences_pct": round(100.0 * v / total_o, 2)}
                 for k, v in sorted(chan.items(), key=lambda kv: (-kv[1], kv[0]))]

    # Extended-language scan recomputation (opt-in Java/C# rules)
    spec = importlib.util.spec_from_file_location("qmigrate_scanner_ablation", POC / "src" / "scanner.py")
    scanner = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = scanner
    spec.loader.exec_module(scanner)  # type: ignore[union-attr]
    ext = scanner.scan_fixtures(POC / "fixtures", include_extended_languages=True)["qmigrate_summary"]
    default = scanner.scan_fixtures(POC / "fixtures", include_extended_languages=False)["qmigrate_summary"]
    optin_delta = {
        "components": ext["components_total"] - default["components_total"],
        "occurrences": ext["occurrences_total"] - default["occurrences_total"],
        "quantum_vulnerable_occurrences": ext["quantum_vulnerable_occurrences"] - default["quantum_vulnerable_occurrences"],
        "files_scanned": ext["files_scanned_count"] - default["files_scanned_count"],
    }
    return {
        "total_components": total_c, "total_occurrences": total_o,
        "by_rule": rule_rows, "by_channel": chan_rows,
        "default_scan": {k: default[k] for k in ("files_scanned_count", "components_total", "occurrences_total")},
        "extended_scan": {k: ext[k] for k in ("files_scanned_count", "components_total", "occurrences_total")},
        "optin_delta": optin_delta,
    }


def panel_c(audit: dict) -> dict:
    """Attribute each of the 12 tamper detections to the layer that raised it."""
    rows = []
    layer_counts: dict[str, int] = {}
    mode_counts: dict[str, int] = {}
    suite_counts: dict[str, int] = {}
    for t in audit["tamper_tests"]:
        err = t["error"]
        if "InvalidTag" in err and "DEK unwrap failed" in err:
            layer = "DEK-wrap AEAD tag (AES-256-GCM under the KEM-derived wrap key)"
        elif "wrapped DEK must be" in err:
            layer = "structural length validation of wrapped DEK"
        elif "ValueError" in err and "DEK unwrap failed" in err:
            layer = "structural parse validation (zeroed/shredded wrapped DEK)"
        elif "migrated payload authentication failed" in err:
            layer = "payload AEAD tag (AES-256-GCM)"
        elif "migrated field authentication failed" in err:
            layer = "field AEAD tag (AES-256-GCM)"
        else:
            layer = "other"
        layer_counts[layer] = layer_counts.get(layer, 0) + 1
        mode_counts[t["mode"]] = mode_counts.get(t["mode"], 0) + 1
        suite_counts[t["suite"]] = suite_counts.get(t["suite"], 0) + 1
        rows.append({"name": t["name"], "mode": t["mode"], "suite": t["suite"],
                     "tamper": t["tamper"], "detected": t["detected"], "layer": layer})
    return {"total": len(rows), "all_detected": all(r["detected"] for r in rows),
            "by_layer": layer_counts, "by_mode": mode_counts, "by_suite": suite_counts,
            "rows": rows}


def panel_d(audit: dict) -> dict:
    """Envelope-size sensitivity to payload length from committed size metrics."""
    sm = audit["size_metrics"]
    delta = sm["wrapped_dek_bytes"]["delta_mlkem_vs_rsa"]
    delta_h = sm["wrapped_dek_bytes"]["delta_hybrid_vs_rsa"]
    # legacy envelope = plaintext + 16 (GCM tag) + 256 (RSA-2048-OAEP wrapped DEK)
    fixed_legacy = 16 + 256
    checked = []
    for rec in sm["mode_a_records"]:
        pred = 100.0 * delta / (rec["plaintext_bytes"] + fixed_legacy)
        pred_h = 100.0 * delta_h / (rec["plaintext_bytes"] + fixed_legacy)
        assert abs(pred - rec["relative_delta_mlkem_pct"]) < 0.01, (pred, rec["relative_delta_mlkem_pct"])
        assert abs(pred_h - rec["relative_delta_hybrid_pct"]) < 0.01
        checked.append(rec["record_id"])
    break_even = {}
    for frac in (0.20, 0.10, 0.05, 0.01):
        break_even[f"{int(frac*100)}pct"] = {
            "mlkem_payload_bytes": int(round(delta / frac - fixed_legacy)),
            "hybrid_payload_bytes": int(round(delta_h / frac - fixed_legacy)),
        }
    return {
        "formula": "relative overhead = delta / (plaintext_bytes + 272)",
        "delta_mlkem_bytes": delta, "delta_hybrid_bytes": delta_h,
        "fixed_legacy_overhead_bytes": fixed_legacy,
        "records_verified_against_formula": checked,
        "break_even_payload_bytes": break_even,
    }


def main() -> int:
    audit = load_json(POC / "audit_report.json")
    cbom = load_json(POC / "cbom.json")
    units = audit["prioritization"]["full_units"]

    out = {
        "source_artifacts": {
            "poc/audit_report.json": "sha256 sealed in poc/audit_manifest.sha256",
            "poc/cbom.json": "sha256 sealed in poc/audit_manifest.sha256",
            "poc/src/scanner.py": "recomputed extended-language scan",
        },
        "A_prioritisation_sensitivity": panel_a(units),
        "B_scanner_rule_channel_ablation": panel_b(audit, cbom),
        "C_tamper_layer_attribution": panel_c(audit),
        "D_size_overhead_sensitivity": panel_d(audit),
    }
    (SCICO_DIR / "ablation_results.json").write_text(
        json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    a = out["A_prioritisation_sensitivity"]
    print("A. prioritisation sensitivity (baseline ΣwC = %s weight·ms)" % a["baseline_weighted_completion_weight_ms"])
    for v in a["variants"]:
        print(f"   {v['variant']:<44} ratio={v['ratio_vs_baseline']:<7} tau={v['kendall_tau_vs_baseline']:<7} top3_overlap={v['top3_overlap_with_baseline']}")
    b = out["B_scanner_rule_channel_ablation"]
    print("B. scanner: rules / channels")
    for r in b["by_rule"]:
        print(f"   {r['rule']} {r['algorithm']:<34} comp={r['components']:<3} occ={r['occurrences']:<3} ({r['share_of_occurrences_pct']}%)")
    for c in b["by_channel"]:
        print(f"   channel {c['channel']:<12} occ={c['occurrences']:<3} comps={c['components_touching_channel']:<3} ({c['share_of_occurrences_pct']}%)")
    print("   opt-in delta:", b["optin_delta"])
    c = out["C_tamper_layer_attribution"]
    print("C. tamper layers:", c["by_layer"], c["by_mode"], c["by_suite"])
    d = out["D_size_overhead_sensitivity"]
    print("D. break-even payload sizes:", d["break_even_payload_bytes"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
