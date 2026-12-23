"""Stage 2 — HNDL-aware WSPT prioritisation of migration records.

Method
------
* Risk weight ``w`` combines retention period (X), data sensitivity, system
  exposure and the Mosca inequality ``X + Y > Z`` (Y = transition lead time,
  Z = target year 2035 → 9 years from base year 2026).
* Service-time estimate ``p`` is the per-record migration cost estimate:
  Mode A DEK re-wrap is O(1) in payload size; Mode B legacy direct-field
  re-encryption costs slightly more.
* Priority score is Smith's WSPT ratio ``w / p`` — optimal for the weighted
  completion time objective Σ w_i C_i when one pipeline stage dominates
  (Theorem 1 of the companion manuscript on tiered re-wrapping, under review). In this PoC
  both stages are O(1) per record, so the order closely follows risk weight.
"""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

BASE_YEAR = 2026
Z_TARGET_YEAR = 2035  # NIST IR 8547 disallowed-after / G7 general target
TRANSITION_LEAD_YEARS = 3  # Y: assumed time-to-transition organisational lead

WEIGHTS = {"retention": 0.45, "sensitivity": 0.25, "exposure": 0.15, "mosca": 0.15}
SENSITIVITY_SCORE = {"high": 1.0, "medium": 0.7, "low": 0.4}
EXPOSURE_SCORE = {"external": 1.0, "partner": 0.8, "internal": 0.5}
EST_PROCESSING_SECONDS = {"A": 0.00095, "B": 0.00105}


def retention_score(years: int) -> float:
    if years >= 30:
        return 1.0
    if years >= 10:
        return 0.7
    if years >= 5:
        return 0.45
    return 0.2


def mosca(retention_years: int, transition_lead_years: int = TRANSITION_LEAD_YEARS) -> dict[str, Any]:
    z_remaining = Z_TARGET_YEAR - BASE_YEAR
    margin = retention_years + transition_lead_years - z_remaining
    return {
        "X_retention_years": retention_years,
        "Y_transition_lead_years": transition_lead_years,
        "Z_target_year": Z_TARGET_YEAR,
        "Z_remaining_years": z_remaining,
        "margin_years": margin,
        "in_risk_zone": margin > 0,
        "X_plus_Y_over_Z": round((retention_years + transition_lead_years) / z_remaining, 4),
    }


def compute_unit(record: dict[str, Any]) -> dict[str, Any]:
    retention_years = int(record["retention_years"])
    sensitivity = str(record["sensitivity"]).lower()
    exposure = str(record["exposure"]).lower()
    mode = str(record["mode"]).upper()
    if sensitivity not in SENSITIVITY_SCORE:
        raise ValueError(f"unknown sensitivity: {sensitivity}")
    if exposure not in EXPOSURE_SCORE:
        raise ValueError(f"unknown exposure: {exposure}")
    if mode not in EST_PROCESSING_SECONDS:
        raise ValueError(f"unknown mode: {mode}")

    r = retention_score(retention_years)
    s = SENSITIVITY_SCORE[sensitivity]
    e = EXPOSURE_SCORE[exposure]
    m_info = mosca(retention_years)
    m = min(1.0, m_info["X_plus_Y_over_Z"])
    w = (
        WEIGHTS["retention"] * r
        + WEIGHTS["sensitivity"] * s
        + WEIGHTS["exposure"] * e
        + WEIGHTS["mosca"] * m
    )
    p = EST_PROCESSING_SECONDS[mode]
    wspt = w / p

    if m_info["in_risk_zone"] and w >= 0.9:
        hndl_label = "CRITICAL"
    elif m_info["in_risk_zone"]:
        hndl_label = "HIGH"
    elif w >= 0.5:
        hndl_label = "MEDIUM"
    else:
        hndl_label = "LOW"

    if m_info["in_risk_zone"] and w >= 0.85:
        tier = "P1"
    elif m_info["in_risk_zone"] or w >= 0.6:
        tier = "P2"
    else:
        tier = "P3"

    return {
        "risk_weight_w": round(w, 6),
        "est_processing_seconds_p": p,
        "wspt_score": round(wspt, 4),
        "risk_components": {
            "retention": r,
            "sensitivity": s,
            "exposure": e,
            "mosca": round(m, 6),
        },
        "mosca": m_info,
        "hndl_risk_label": hndl_label,
        "priority_tier": tier,
    }


def _component_props(comp: dict[str, Any]) -> dict[str, str]:
    return {p["name"]: p["value"] for p in comp.get("properties", [])}


def _link_cbom(record: dict[str, Any], cbom: dict[str, Any] | None) -> tuple[list[str], list[str]]:
    if not cbom:
        return [], []
    scheme = str(record.get("legacy_scheme", ""))
    tokens: list[str] = []
    if "RSA-2048" in scheme:
        tokens.append("RSA-2048")
    if "ECDSA-P256" in scheme:
        tokens.append("ECDSA-P256")
    if "AES-128-CBC" in scheme:
        tokens.append("AES-128-CBC")
    if "SHA-1" in scheme:
        tokens.append("SHA-1")
    source_file = record.get("source_file")
    linked: list[str] = []
    related: list[str] = []
    for comp in cbom.get("components", []):
        props = _component_props(comp)
        alg = props.get("qmigrate:algorithm")
        if alg not in tokens:
            continue
        related.append(comp["bom-ref"])
        if props.get("qmigrate:sourceType") == "db_records" and (
            source_file is None or props.get("qmigrate:file") == source_file
        ):
            linked.append(comp["bom-ref"])
    return linked, related


def build_priority_plan(cbom: dict[str, Any] | None, records: list[dict[str, Any]]) -> dict[str, Any]:
    """Score every record and return the ordered migration plan."""
    units: list[dict[str, Any]] = []
    for rec in records:
        scored = compute_unit(rec)
        linked, related = _link_cbom(rec, cbom)
        units.append(
            {
                "record_id": rec["record_id"],
                "source_file": rec.get("source_file"),
                "data_class": rec.get("data_class"),
                "field_name": rec.get("field_name"),
                "mode": str(rec["mode"]).upper(),
                "legacy_scheme": rec.get("legacy_scheme"),
                "retention_years": int(rec["retention_years"]),
                "sensitivity": str(rec["sensitivity"]).lower(),
                "exposure": str(rec["exposure"]).lower(),
                "plaintext_bytes": rec.get("plaintext_bytes"),
                **scored,
                "linked_cbom_refs": linked,
                "related_asset_refs": related,
            }
        )

    units.sort(key=lambda u: (-u["wspt_score"], u["record_id"]))
    for rank, unit in enumerate(units, start=1):
        unit["rank"] = rank

    tiers: dict[str, int] = {"P1": 0, "P2": 0, "P3": 0}
    labels: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for u in units:
        tiers[u["priority_tier"]] += 1
        labels[u["hndl_risk_label"]] += 1

    return {
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "method": {
            "name": "HNDL-aware WSPT (Smith's rule)",
            "formula": "wspt_score = w / p_est ; order = non-increasing wspt_score (tie: record_id asc)",
            "reference": "companion manuscript (tiered re-wrapping and on-chain crypto-shredding, under review) Theorem 1; IT와 법 연구 v5 §VI.4 Mosca differential criteria",
            "base_year": BASE_YEAR,
            "Z_target_year": Z_TARGET_YEAR,
            "Z_remaining_years": Z_TARGET_YEAR - BASE_YEAR,
            "Y_transition_lead_years": TRANSITION_LEAD_YEARS,
            "weights": WEIGHTS,
            "sensitivity_scores": SENSITIVITY_SCORE,
            "exposure_scores": EXPOSURE_SCORE,
            "processing_estimates_seconds": EST_PROCESSING_SECONDS,
            "processing_estimate_note": "PoC constants derived from the native cryptographic primitive cost; replace with the companion manuscript's scheduler measured CPU service time in production.",
        },
        "tiers_summary": tiers,
        "risk_label_summary": labels,
        "unit_count": len(units),
        "units": units,
    }


def load_records_from_fixtures(fixtures_dir: str | Path) -> list[dict[str, Any]]:
    """Load the synthetic DB records (Mode A envelope + Mode B direct-field)."""
    root = Path(fixtures_dir)
    records: list[dict[str, Any]] = []
    for name in ("envelope_records.json", "direct_field_records.json"):
        p = root / "db" / name
        doc = json.loads(p.read_text(encoding="utf-8"))
        for rec in doc.get("records", []):
            rec = dict(rec)
            rec["source_file"] = f"db/{name}"
            records.append(rec)
    return records


def write_priority_plan(plan: dict[str, Any], path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(plan, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return p


if __name__ == "__main__":  # pragma: no cover
    import sys

    poc_root = Path(__file__).resolve().parent.parent
    fixtures = Path(sys.argv[1]) if len(sys.argv) > 1 else poc_root / "fixtures"
    cbom_path = poc_root / "cbom.json"
    cbom = json.loads(cbom_path.read_text(encoding="utf-8")) if cbom_path.exists() else None
    recs = load_records_from_fixtures(fixtures)
    plan = build_priority_plan(cbom, recs)
    for u in plan["units"]:
        print(
            f"{u['rank']:>2}. {u['record_id']:<16} mode={u['mode']} X={u['retention_years']:>2}y "
            f"w={u['risk_weight_w']:.4f} score={u['wspt_score']:.2f} {u['priority_tier']} {u['hndl_risk_label']}"
        )
