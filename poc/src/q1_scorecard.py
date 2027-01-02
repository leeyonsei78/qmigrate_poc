"""Q1-E2 — CBOM/asset metadata → B2 nine-indicator priority scorecard adapter.

Source rules (frozen protocol, docs/PREREG_Q1_E2E_ZERO_DOWNTIME.md §4.2;
NCSC「국가·공공기관 양자내성암호 전환 가이드북(초안)」2026-11-16, p.154–157,
Tables 21–22):

    ① Data importance           1–3   higher=3 / medium=2 / low=1
    ② Protection period         1–3   ≥10 y=3 / 3 y ≤ y < 10 y=2 / <3 y=1
    ③ External exposure         1–3   internet direct=3 / partial=2 / closed=1
    ④ Impact                    1–3   high=3 / medium=2 / low=1
    ⑤ Inter-institution linkage 0–2   broad=2 / partial=1 / none=0
    ⑥ Vendor dependence         0–2   full or EOL=2 / partial=1 / self=0
    ⑦ Core trust infrastructure 0–2   issuance/signing core=2 / verification=1 / none=0
    ⑧ System replacement plan   1–3   ≤3 y=3 / 4–7 y=2 / ≥8 y or deprecated=1
    ⑨ Migration difficulty      0–2   long (years)=2 / medium (months–1 y)=1 / short=0
    Total 5–23; 1st 19–23 · 2nd 14–18 · 3rd 8–13 · 4th ≤7
    Special rule: ①=3 and ②=3 → separate escalation review regardless of total.
    Root CA / e-signature certificate systems are handled separately.

Missing or ambiguous inputs are conservatively escalated upward (to the
indicator maximum) and flagged ``needs_review=true`` with a recorded resolution.

The adapter also emits a planner-contract record for each asset.  The record
satisfies ``open_pqc_transition_planner`` ``schemas/cbom_asset.schema.json``
(vendored for E2 under ``exp/q1_e2e_20270102/e2/contract/``) so that
``priority_scorecard.json`` connects directly to the 36-quarter MILP planner
module (cited, not re-claimed).  Every contract mapping is deterministic and
documented in ``CONTRACT_RULES`` below.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

PROTOCOL_VERSION = "q1-e2-b2-scorecard-adapter-v1.0"
GUIDE_REFERENCE = (
    "NCSC 국가·공공기관 양자내성암호 전환 가이드북(초안) 2026-11-16 "
    "p.154–157 표21·표22; PREREG_Q1_E2E_ZERO_DOWNTIME.md §4.2"
)

INDICATORS: list[tuple[str, str, str]] = [
    ("data_importance", "① 데이터 중요도", "0"),
    ("protection_period", "② 데이터 보호 기간", "1"),
    ("external_exposure", "③ 외부 노출 수준", "2"),
    ("impact", "④ 파급력", "3"),
    ("inter_institution_linkage", "⑤ 기관 간 연계", "4"),
    ("vendor_dependence", "⑥ 공급업체 의존도", "5"),
    ("core_trust_infrastructure", "⑦ 핵심 신뢰 인프라", "6"),
    ("replacement_plan", "⑧ 시스템 교체 계획", "7"),
    ("migration_difficulty", "⑨ 전환 난이도", "8"),
]
INDICATOR_KEYS = [k for k, _, _ in INDICATORS]
INDICATOR_LABELS = {k: label for k, label, _ in INDICATORS}

TOTAL_MIN = 5
TOTAL_MAX = 23
GROUP_BOUNDS = {"1st": (19, 23), "2nd": (14, 18), "3rd": (8, 13), "4th": (0, 7)}
GROUP_LABELS = {
    "1st": "1순위 즉시 전환",
    "2nd": "2순위 우선 전환",
    "3rd": "3순위 계획 포함",
    "4th": "4순위 모니터링",
}
GROUP_TIER = {"1st": "T1", "2nd": "T2", "3rd": "T3", "4th": "T3"}
SEPARATE_INFRA_CLASSES = {"root_ca", "e_signature_cert"}

# --- raw-input normalisation tables -----------------------------------------

_DATA_CLASS = {
    "state_secret": 3,
    "large_pii": 3,
    "pii": 3,
    "pii_high": 3,
    "sensitive": 2,
    "general": 1,
}
_PII_TAGS = {"개인정보보호법", "PIPA", "PII", "개인정보", "민감정보"}
_EXPOSURE = {"internet_direct": 3, "partial": 2, "closed": 1}
_LEVEL3 = {"high": 3, "medium": 2, "low": 1}
_LINKAGE = {"broad": 2, "partial": 1, "none": 0}
_VENDOR = {"full_or_eol": 2, "full": 2, "partial": 1, "self": 0}
_CORE_TRUST = {
    "issuance_or_signing_core": 2,
    "verification_or_linkage": 1,
    "none": 0,
}
_DIFFICULTY = {"long": 2, "medium": 1, "short": 0}

# --- planner contract (open_pqc_transition_planner cbom_asset.schema.json) ---

PLANNER_SCHEMA_ID = (
    "https://github.com/leeyonsei78/open_pqc_transition_planner/"
    "schemas/cbom_asset.schema.json"
)
PLANNER_REQUIRED_FIELDS: tuple[str, ...] = (
    "asset_id",
    "bom_ref",
    "component_ref",
    "archetype",
    "asset_type",
    "algorithm_family",
    "parameter_set",
    "key_bits",
    "protocol",
    "exposure_class",
    "data_sensitivity",
    "confidentiality_shelf_life_years",
    "harvestable",
    "stream_volume",
    "business_criticality",
    "signature_role",
    "discovery_evidence_grade",
    "dependency_parents",
    "dag_layer",
    "migration_path",
    "vendor_readiness_lag_q",
    "cost_effort_pw",
    "rto_minutes",
    "rto_hybrid_minutes",
    "rto_cap_minutes",
    "evidence_maturity",
    "transition_required",
    "tier",
    "deadline_quarter",
    "w_conf",
    "w_sig",
    "duration_direct_q",
    "duration_hybrid_q",
    "cost_direct_ncu",
    "cost_hybrid_ncu",
    "hybrid_overhead",
    "required_evidence",
    "initial_aec",
    "evidence_work_pw",
    "synthetic",
    "provenance",
    "generator_version",
    "seed",
)
PLANNER_ENUMS: dict[str, tuple[str, ...]] = {
    "archetype": ("bank", "insurer", "public_agency", "fintech"),
    "asset_type": (
        "algorithm",
        "certificate",
        "key",
        "protocol",
        "crypto_library",
        "service",
        "hardware",
    ),
    "algorithm_family": ("RSA", "ECDSA", "ECDH", "DH", "symmetric", "hash", "PQC", "unknown"),
    "exposure_class": ("internet", "partner", "internal", "airgapped", "third_party"),
    "data_sensitivity": ("L1", "L2", "L3", "L4"),
    "discovery_evidence_grade": ("E1", "E2", "E3", "E4", "E5"),
    "migration_path": ("config", "software", "firmware", "hardware"),
    "tier": ("T1", "T2", "T3"),
}
_EVIDENCE_IDS = tuple(f"EV-{i:02d}" for i in range(1, 13))
_EVIDENCE_STATUS = ("valid", "partial", "missing")
_STATUS_SCORE = {"valid": 1.0, "partial": 0.5, "missing": 0.0}
_ID_PATTERN = re.compile(r"^(BNK|INS|PUB|FIN)-[0-9]{4,}$")

QUANTUM_VULNERABLE_FAMILIES = {"RSA", "ECDSA", "ECDH", "DH", "unknown"}

CONTRACT_RULES: dict[str, str] = {
    "asset_id": "profile.asset_id (pattern ^(BNK|INS|PUB|FIN)-[0-9]{4,}$)",
    "bom_ref": "profile.cbom_ref (CBOM bom-ref or e2-cbom-<n>)",
    "component_ref": "profile.component_ref",
    "archetype": "profile.archetype",
    "asset_type": "profile.asset_type",
    "algorithm_family": "parsed from profile.algorithm (RSA/ECDSA/ECDH/DH/symmetric/hash/PQC/unknown)",
    "parameter_set": "profile.algorithm verbatim",
    "key_bits": "first 3–4-digit integer in algorithm; null for PQC/unknown",
    "protocol": "profile.protocol",
    "exposure_class": "③ input: internet_direct→internet, partial→partner, closed→airgapped; missing→internet",
    "data_sensitivity": "① score 1→L2, 2→L3, 3→L4",
    "confidentiality_shelf_life_years": "input retention_years; missing→10 (conservative floor of the escalated ②=3 band)",
    "harvestable": "②=2+ and ③=2+ (long protection period AND reachable)",
    "stream_volume": "profile.meta.stream_volume_class (1–5)",
    "business_criticality": "④ score 1→1, 2→3, 3→5",
    "signature_role": "profile.meta.signature_role",
    "discovery_evidence_grade": "profile.meta.discovery_evidence_grade",
    "dependency_parents": "profile.meta.dependency_parents",
    "dag_layer": "profile.meta.dag_layer (0 infra, 1 platform, 2 application)",
    "migration_path": "profile.meta.migration_path",
    "vendor_readiness_lag_q": "profile.meta.vendor_readiness_lag_q",
    "cost_effort_pw": "⑨ score 0→0.5, 1→2.0, 2→6.0 person-weeks (modelling assumption)",
    "rto_minutes": "min(meta.rto_cap_minutes, 5.0); 0 when cap=0",
    "rto_hybrid_minutes": "same as rto_minutes",
    "rto_cap_minutes": "profile.meta.rto_cap_minutes ∈ {0,5,60,480}",
    "evidence_maturity": "grade E1→0.9, E2→0.75, E3→0.6, E4→0.35, E5→0.15",
    "transition_required": "true for RSA/ECDSA/ECDH/DH/unknown; false for symmetric/hash/PQC",
    "tier": "group 1st→T1, 2nd→T2, 3rd/4th→T3; HNDL escalation (①3+②3) raises T3→T2 for review",
    "deadline_quarter": "T1→19 (2031Q4); T2→19 if harvestable and shelf≥10 else 35; T3→35",
    "w_conf": "round((①+②+③)/9, 4) when transition_required else 0",
    "w_sig": "round((④+⑦)/5, 4) when transition_required and signature_role else 0",
    "duration_direct_q": "⑨ score 0→1, 1→3, 2→6 quarters",
    "duration_hybrid_q": "min(12, duration_direct_q + 2)",
    "cost_direct_ncu": "= cost_effort_pw",
    "cost_hybrid_ncu": "round(cost_direct_ncu × (1 + hybrid_overhead), 4)",
    "hybrid_overhead": "⑨ score 0→0.25, 1→0.5, 2→1.0",
    "required_evidence": "EV-01..04 base; +EV-07; +EV-08 if signature_role or HSM; +EV-10 if vendor dependence>0; +EV-09 if exposure≥partial or trust-infra class",
    "initial_aec": "mean status score of required_evidence (valid=1, partial=0.5, missing=0)",
    "evidence_work_pw": "0.25×missing + 0.125×partial over required_evidence; 0 when transition_required=false",
    "synthetic": "true (all E2 profiles are synthetic/derived; no real-institution data)",
    "provenance": "generated",
    "generator_version": "1.0.0",
    "seed": "20270102",
}


def _canonical(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def canonical_sha256(obj: Any) -> str:
    return hashlib.sha256(_canonical(obj).encode("utf-8")).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# indicator rules — each returns (score, needs_review, resolution_note)
# ---------------------------------------------------------------------------
def _missing(indicator: str, maximum: int) -> tuple[int, bool, str]:
    return maximum, True, f"{indicator}: input missing → conservative maximum {maximum}; needs_review"


def _score_data_importance(inputs: dict[str, Any]) -> tuple[int, bool, str]:
    raw = inputs.get("data")
    if raw is None:
        return _missing("①", 3)
    if not isinstance(raw, dict):
        return 3, True, "①: ambiguous non-mapping input → conservative 3; needs_review"
    cls_raw = raw.get("data_class")
    cls = str(cls_raw).strip().lower() if cls_raw is not None else ""
    tags = raw.get("regulatory_tags") or []
    if cls in ("state_secret", "large_pii", "pii", "pii_high"):
        return 3, False, f"①: data_class={cls} → 3 (high; 자동 3점 권고 대상 포함)"
    if cls == "sensitive":
        return 2, False, "①: data_class=sensitive → 2 (medium)"
    if cls == "general":
        conflict = [t for t in tags if str(t) in _PII_TAGS]
        if conflict:
            return (
                3,
                True,
                "①: ambiguous — data_class=general 이나 규제 태그 "
                f"{conflict} 존재 → 보수적 상향 3; needs_review",
            )
        return 1, False, "①: data_class=general → 1 (low)"
    return (
        3,
        True,
        f"①: data_class={cls_raw!r} unknown/missing → conservative 3; needs_review",
    )


def _score_protection_period(inputs: dict[str, Any]) -> tuple[int, bool, str]:
    raw = inputs.get("retention_years")
    if raw is None or isinstance(raw, bool):
        return _missing("②", 3)
    try:
        years = int(raw)
    except (TypeError, ValueError):
        return 3, True, f"②: retention_years={raw!r} not numeric → conservative 3; needs_review"
    if years < 0:
        return 3, True, f"②: retention_years={years} invalid → conservative 3; needs_review"
    if years >= 10:
        return 3, False, f"②: retention_years={years} (≥10) → 3"
    if years >= 3:
        return 2, False, f"②: retention_years={years} (3≤y<10) → 2"
    return 1, False, f"②: retention_years={years} (<3) → 1"


def _score_external_exposure(inputs: dict[str, Any]) -> tuple[int, bool, str]:
    raw = inputs.get("exposure")
    key = str(raw).strip().lower() if isinstance(raw, str) else None
    if key in _EXPOSURE:
        return _EXPOSURE[key], False, f"③: exposure={key} → {_EXPOSURE[key]}"
    return (
        3,
        True,
        f"③: exposure={raw!r} missing/unknown → conservative 3; needs_review",
    )


def _score_impact(inputs: dict[str, Any]) -> tuple[int, bool, str]:
    raw = inputs.get("impact")
    if raw is None:
        return _missing("④", 3)
    if isinstance(raw, str):
        key = raw.strip().lower()
        if key in _LEVEL3:
            return _LEVEL3[key], False, f"④: impact={key} → {_LEVEL3[key]}"
        return 3, True, f"④: impact={raw!r} unknown → conservative 3; needs_review"
    if isinstance(raw, dict):
        if not raw:
            return _missing("④", 3)
        vals: list[int] = []
        for comp, level in raw.items():
            key = str(level).strip().lower()
            if key not in _LEVEL3:
                return (
                    3,
                    True,
                    f"④: impact.{comp}={level!r} unknown → conservative 3; needs_review",
                )
            vals.append(_LEVEL3[key])
        top = max(vals)
        return top, False, f"④: max over components {raw} → {top}"
    return 3, True, "④: ambiguous impact input → conservative 3; needs_review"


def _score_linkage(inputs: dict[str, Any]) -> tuple[int, bool, str]:
    raw = inputs.get("linkage")
    level = raw.get("level") if isinstance(raw, dict) else raw
    key = str(level).strip().lower() if isinstance(level, str) else None
    if key in _LINKAGE:
        return _LINKAGE[key], False, f"⑤: linkage={key} → {_LINKAGE[key]}"
    return 2, True, f"⑤: linkage={level!r} missing/unknown → conservative 2; needs_review"


def _score_vendor(inputs: dict[str, Any]) -> tuple[int, bool, str]:
    raw = inputs.get("vendor_dependence")
    level = raw.get("level") if isinstance(raw, dict) else raw
    key = str(level).strip().lower() if isinstance(level, str) else None
    if key in _VENDOR:
        return _VENDOR[key], False, f"⑥: vendor_dependence={key} → {_VENDOR[key]}"
    return 2, True, f"⑥: vendor_dependence={level!r} missing/unknown → conservative 2; needs_review"


def _score_core_trust(inputs: dict[str, Any]) -> tuple[int, bool, str]:
    raw = inputs.get("core_trust")
    level = raw.get("level") if isinstance(raw, dict) else raw
    key = str(level).strip().lower() if isinstance(level, str) else None
    if key in _CORE_TRUST:
        return _CORE_TRUST[key], False, f"⑦: core_trust={key} → {_CORE_TRUST[key]}"
    return 2, True, f"⑦: core_trust={level!r} missing/unknown → conservative 2; needs_review"


def _score_replacement(inputs: dict[str, Any]) -> tuple[int, bool, str]:
    raw = inputs.get("replacement")
    if raw is None:
        return _missing("⑧", 3)
    if isinstance(raw, dict):
        if raw.get("deprecated") is True:
            return 1, False, "⑧: replacement deprecated → 1"
        years_raw = raw.get("years")
    else:
        years_raw = raw
    if isinstance(years_raw, str) and years_raw.strip().lower() == "deprecated":
        return 1, False, "⑧: replacement deprecated → 1"
    if years_raw is None or isinstance(years_raw, bool):
        return 3, True, "⑧: replacement years missing → conservative 3; needs_review"
    try:
        years = int(years_raw)
    except (TypeError, ValueError):
        return 3, True, f"⑧: replacement={years_raw!r} not numeric → conservative 3; needs_review"
    if years < 0:
        return 3, True, f"⑧: replacement={years} invalid → conservative 3; needs_review"
    if years <= 3:
        return 3, False, f"⑧: replacement in {years} y (≤3) → 3"
    if years <= 7:
        return 2, False, f"⑧: replacement in {years} y (4–7) → 2"
    return 1, False, f"⑧: replacement in {years} y (≥8) → 1"


def _score_difficulty(inputs: dict[str, Any]) -> tuple[int, bool, str]:
    raw = inputs.get("difficulty")
    level = raw.get("level") if isinstance(raw, dict) else raw
    key = str(level).strip().lower() if isinstance(level, str) else None
    if key in _DIFFICULTY:
        return _DIFFICULTY[key], False, f"⑨: difficulty={key} → {_DIFFICULTY[key]}"
    return 2, True, f"⑨: difficulty={level!r} missing/unknown → conservative 2; needs_review"


_SCORERS = {
    "data_importance": _score_data_importance,
    "protection_period": _score_protection_period,
    "external_exposure": _score_external_exposure,
    "impact": _score_impact,
    "inter_institution_linkage": _score_linkage,
    "vendor_dependence": _score_vendor,
    "core_trust_infrastructure": _score_core_trust,
    "replacement_plan": _score_replacement,
    "migration_difficulty": _score_difficulty,
}


# ---------------------------------------------------------------------------
# B2 grouping / flags
# ---------------------------------------------------------------------------
def priority_group(total: int) -> str:
    if not TOTAL_MIN <= total <= TOTAL_MAX:
        raise ValueError(f"total score {total} outside B2 range {TOTAL_MIN}-{TOTAL_MAX}")
    for name, (lo, hi) in GROUP_BOUNDS.items():
        if lo <= total <= hi:
            return name
    raise AssertionError(total)


def evaluate_b2_scores(scores: dict[str, int]) -> dict[str, Any]:
    """Apply the B2 total/group/special-rule logic to nine indicator scores."""
    missing_keys = [k for k in INDICATOR_KEYS if k not in scores]
    if missing_keys:
        raise KeyError(f"missing indicator scores: {missing_keys}")
    for key in INDICATOR_KEYS:
        value = scores[key]
        lo = 0 if key in ("inter_institution_linkage", "vendor_dependence",
                          "core_trust_infrastructure", "migration_difficulty") else 1
        hi = 3 if key in ("data_importance", "protection_period", "external_exposure",
                          "impact", "replacement_plan") else 2
        if not isinstance(value, int) or not lo <= value <= hi:
            raise ValueError(f"indicator {key}={value!r} outside {lo}-{hi}")
    total = sum(int(scores[k]) for k in INDICATOR_KEYS)
    group = priority_group(total)
    escalation = scores["data_importance"] == 3 and scores["protection_period"] == 3
    return {
        "total": total,
        "priority_group": group,
        "priority_group_label": GROUP_LABELS[group],
        "special_rule_escalation_review": escalation,
        "special_rule_reason": (
            "①=3 + ②=3 (HNDL 직접 위협) → 총점과 무관하게 별도 상향 검토"
            if escalation
            else None
        ),
    }


def _evidence_complete(profile: dict[str, Any]) -> tuple[bool, list[str]]:
    evidence = profile.get("evidence") or {}
    missing: list[str] = []
    for key in INDICATOR_KEYS:
        value = evidence.get(key)
        if not isinstance(value, str) or not value.strip() or value.strip().upper().startswith("MISSING"):
            missing.append(key)
    return (len(missing) == 0, missing)


def adapt_asset(profile: dict[str, Any]) -> dict[str, Any]:
    """Score one CBOM/asset profile → priority scorecard entry."""
    inputs = profile.get("inputs") or {}
    scores: dict[str, int] = {}
    resolutions: dict[str, str] = {}
    review_reasons: list[dict[str, str]] = []
    for key in INDICATOR_KEYS:
        score, needs_review, note = _SCORERS[key](inputs)
        scores[key] = score
        resolutions[key] = note
        if needs_review:
            review_reasons.append({"indicator": key, "resolution": note})

    evidence_ok, missing_evidence = _evidence_complete(profile)
    for key in missing_evidence:
        review_reasons.append(
            {"indicator": key, "resolution": f"evidence field missing for {key}; needs_review"}
        )

    core_raw = inputs.get("core_trust")
    infra_class = (
        str(core_raw.get("infra_class", "none")).strip().lower()
        if isinstance(core_raw, dict)
        else "none"
    )
    if infra_class in ("", "none", "null"):
        infra_class = "none"
    separate = infra_class in SEPARATE_INFRA_CLASSES

    b2 = evaluate_b2_scores(scores)
    needs_review = bool(review_reasons)
    entry = {
        "asset_id": profile["asset_id"],
        "name_ko": profile.get("name_ko"),
        "source": profile.get("source"),
        "cbom_ref": profile.get("cbom_ref"),
        "archetype": profile.get("archetype"),
        "asset_type": profile.get("asset_type"),
        "algorithm": profile.get("algorithm"),
        "protocol": profile.get("protocol"),
        "indicator_scores": scores,
        "indicator_resolutions": resolutions,
        "total": b2["total"],
        "priority_group": b2["priority_group"],
        "priority_group_label": b2["priority_group_label"],
        "special_rule_escalation_review": b2["special_rule_escalation_review"],
        "special_rule_reason": b2["special_rule_reason"],
        "root_ca_or_esig_separate_handling": separate,
        "separate_handling_reason": (
            f"infra_class={infra_class}: 루트 CA·전자서명 인증체계는 기관 단독 전환 불가 공통 인프라로 별도 취급 [B2 p.159–160]"
            if separate
            else None
        ),
        "needs_review": needs_review,
        "review_reasons": review_reasons,
        "evidence_complete": evidence_ok,
        "reassessment_rule": "매년 또는 주요 변화(암호 적용 현황·정부 정책) 시 재평가 [B2 p.157]",
    }
    entry["planner_contract"] = to_planner_record(profile, entry)
    return entry


def adapt_all(profiles: list[dict[str, Any]]) -> dict[str, Any]:
    assets = [adapt_asset(p) for p in profiles]
    group_counts = {g: 0 for g in GROUP_BOUNDS}
    for a in assets:
        group_counts[a["priority_group"]] += 1
    return {
        "schema": PROTOCOL_VERSION,
        "guide_reference": GUIDE_REFERENCE,
        "asset_count": len(assets),
        "group_counts": group_counts,
        "escalation_review_count": sum(1 for a in assets if a["special_rule_escalation_review"]),
        "separate_handling_count": sum(1 for a in assets if a["root_ca_or_esig_separate_handling"]),
        "needs_review_count": sum(1 for a in assets if a["needs_review"]),
        "assets": assets,
    }


# ---------------------------------------------------------------------------
# planner contract
# ---------------------------------------------------------------------------
def algorithm_family(algorithm: Any) -> str:
    text = str(algorithm or "").strip().upper()
    if not text or text == "UNKNOWN":
        return "unknown"
    if text.startswith("RSA"):
        return "RSA"
    if text.startswith("ECDSA") or text.startswith("EC-"):
        return "ECDSA"
    if text.startswith("ECDH"):
        return "ECDH"
    if text.startswith("DH"):
        return "DH"
    if text.startswith("AES") or text.startswith("3DES") or "CHACHA" in text:
        return "symmetric"
    if text.startswith("SHA") or text.startswith("MD5"):
        return "hash"
    if any(tok in text for tok in ("ML-KEM", "MLKEM", "ML-DSA", "MLDSA", "SLH-DSA")):
        return "PQC"
    return "unknown"


def key_bits_for(algorithm: Any, family: str) -> int | None:
    if family in ("PQC", "unknown"):
        return None
    m = re.search(r"(\d{3,4})", str(algorithm or ""))
    return int(m.group(1)) if m else None


def _effective_retention(inputs: dict[str, Any]) -> int:
    raw = inputs.get("retention_years")
    if raw is None or isinstance(raw, bool):
        return 10  # conservative floor of the escalated ②=3 band
    try:
        years = int(raw)
    except (TypeError, ValueError):
        return 10
    if years < 1:
        return 1
    return min(years, 100)


def _exposure_class(inputs: dict[str, Any]) -> str:
    raw = inputs.get("exposure")
    key = str(raw).strip().lower() if isinstance(raw, str) else ""
    return {"internet_direct": "internet", "partial": "partner", "closed": "airgapped"}.get(key, "internet")


def _evidence_items(profile: dict[str, Any], entry: dict[str, Any]) -> list[dict[str, str]]:
    meta = profile.get("meta") or {}
    inputs = profile.get("inputs") or {}
    core_raw = inputs.get("core_trust")
    infra_class = (
        str(core_raw.get("infra_class", "none")).strip().lower()
        if isinstance(core_raw, dict)
        else "none"
    )
    vendor_raw = inputs.get("vendor_dependence")
    vendor_level = (
        str(vendor_raw.get("level", "")).strip().lower()
        if isinstance(vendor_raw, dict)
        else str(vendor_raw or "").strip().lower()
    )
    ids = ["EV-01", "EV-02", "EV-03", "EV-04", "EV-07"]
    if meta.get("signature_role") or infra_class == "hsm_kms":
        ids.append("EV-08")
    if vendor_level in ("partial", "full", "full_or_eol"):
        ids.append("EV-10")
    if entry["indicator_scores"]["external_exposure"] >= 2 or infra_class in (
        "root_ca",
        "e_signature_cert",
        "ca_intermediate",
    ):
        ids.append("EV-09")
    ordered = sorted(set(ids), key=lambda x: int(x.split("-")[1]))
    grade = str(meta.get("discovery_evidence_grade", "E5"))
    status_by_id = {
        "EV-01": "valid" if entry["evidence_complete"] else "partial",
        "EV-02": {"E1": "valid", "E2": "valid", "E3": "partial", "E4": "missing", "E5": "missing"}.get(grade, "missing"),
        "EV-03": "partial" if entry["needs_review"] else "valid",
        "EV-04": "partial" if entry["needs_review"] else "valid",
        "EV-07": "missing",
        "EV-08": "partial",
        "EV-09": "missing",
        "EV-10": "missing",
    }
    return [{"evidence_id": eid, "status": status_by_id[eid]} for eid in ordered]


def to_planner_record(profile: dict[str, Any], entry: dict[str, Any]) -> dict[str, Any]:
    """Build the planner-contract record (43 fields) from a scorecard entry."""
    meta = profile.get("meta") or {}
    inputs = profile.get("inputs") or {}
    s = entry["indicator_scores"]
    alg = profile.get("algorithm")
    fam = algorithm_family(alg)
    transition_required = fam in QUANTUM_VULNERABLE_FAMILIES

    tier = GROUP_TIER[entry["priority_group"]]
    if entry["special_rule_escalation_review"] and tier == "T3":
        tier = "T2"  # separate upward review for HNDL (①3+②3) assets

    shelf = _effective_retention(inputs)
    harvestable = s["protection_period"] >= 2 and s["external_exposure"] >= 2
    if tier == "T1":
        deadline = 19  # 2031Q4
    elif tier == "T2":
        deadline = 19 if (harvestable and shelf >= 10) else 35  # 2035Q4
    else:
        deadline = 35

    difficulty = s["migration_difficulty"]
    cost_effort = {0: 0.5, 1: 2.0, 2: 6.0}[difficulty]
    overhead = {0: 0.25, 1: 0.5, 2: 1.0}[difficulty]
    direct_q = {0: 1, 1: 3, 2: 6}[difficulty]
    hybrid_q = min(12, direct_q + 2)

    cap = int(meta.get("rto_cap_minutes", 5))
    rto = float(min(cap, 5)) if cap > 0 else 0.0

    items = _evidence_items(profile, entry)
    aec = round(sum(_STATUS_SCORE[i["status"]] for i in items) / len(items), 4)
    missing_n = sum(1 for i in items if i["status"] == "missing")
    partial_n = sum(1 for i in items if i["status"] == "partial")
    work = round(0.25 * missing_n + 0.125 * partial_n, 4) if transition_required else 0.0

    return {
        "asset_id": profile["asset_id"],
        "bom_ref": profile.get("cbom_ref") or f"e2-cbom-{profile['asset_id'].split('-')[-1]}",
        "component_ref": profile.get("component_ref") or f"e2-profile:{profile['asset_id']}",
        "archetype": profile.get("archetype"),
        "asset_type": profile.get("asset_type"),
        "algorithm_family": fam,
        "parameter_set": str(alg),
        "key_bits": key_bits_for(alg, fam),
        "protocol": profile.get("protocol") or "unknown",
        "exposure_class": _exposure_class(inputs),
        "data_sensitivity": {1: "L2", 2: "L3", 3: "L4"}[s["data_importance"]],
        "confidentiality_shelf_life_years": shelf,
        "harvestable": harvestable,
        "stream_volume": int(meta.get("stream_volume_class", 3)),
        "business_criticality": {1: 1, 2: 3, 3: 5}[s["impact"]],
        "signature_role": bool(meta.get("signature_role", False)),
        "discovery_evidence_grade": meta.get("discovery_evidence_grade", "E5"),
        "dependency_parents": list(meta.get("dependency_parents") or []),
        "dag_layer": int(meta.get("dag_layer", 2)),
        "migration_path": meta.get("migration_path", "software"),
        "vendor_readiness_lag_q": int(meta.get("vendor_readiness_lag_q", 0)),
        "cost_effort_pw": cost_effort,
        "rto_minutes": rto,
        "rto_hybrid_minutes": rto,
        "rto_cap_minutes": cap,
        "evidence_maturity": {
            "E1": 0.9,
            "E2": 0.75,
            "E3": 0.6,
            "E4": 0.35,
            "E5": 0.15,
        }[meta.get("discovery_evidence_grade", "E5")],
        "transition_required": transition_required,
        "tier": tier,
        "deadline_quarter": deadline,
        "w_conf": round((s["data_importance"] + s["protection_period"] + s["external_exposure"]) / 9.0, 4)
        if transition_required
        else 0.0,
        "w_sig": round((s["impact"] + s["core_trust_infrastructure"]) / 5.0, 4)
        if (transition_required and meta.get("signature_role"))
        else 0.0,
        "duration_direct_q": direct_q,
        "duration_hybrid_q": hybrid_q,
        "cost_direct_ncu": cost_effort,
        "cost_hybrid_ncu": round(cost_effort * (1.0 + overhead), 4),
        "hybrid_overhead": overhead,
        "required_evidence": items,
        "initial_aec": aec,
        "evidence_work_pw": work,
        "synthetic": True,
        "provenance": "generated",
        "generator_version": "1.0.0",
        "seed": 20270102,
    }


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def validate_planner_record(rec: dict[str, Any]) -> list[str]:
    """Self-contained validator for the planner cbom_asset contract (no deps)."""
    errs: list[str] = []
    if not isinstance(rec, dict):
        return ["record is not an object"]
    keys = set(rec.keys())
    required = set(PLANNER_REQUIRED_FIELDS)
    extra = sorted(keys - required)
    lacking = sorted(required - keys)
    if lacking:
        errs.append(f"missing fields: {lacking}")
    if extra:
        errs.append(f"additional fields not allowed: {extra}")

    def bad_enum(field: str) -> None:
        if rec.get(field) not in PLANNER_ENUMS[field]:
            errs.append(f"{field}={rec.get(field)!r} not in {PLANNER_ENUMS[field]}")

    for field in PLANNER_ENUMS:
        if field in rec:
            bad_enum(field)
    if "asset_id" in rec and (not isinstance(rec["asset_id"], str) or not _ID_PATTERN.match(rec["asset_id"])):
        errs.append(f"asset_id={rec.get('asset_id')!r} violates pattern")
    for field in ("bom_ref", "component_ref", "parameter_set", "protocol", "generator_version"):
        if field in rec and (not isinstance(rec[field], str) or not rec[field]):
            errs.append(f"{field} must be a non-empty string")
    if "generator_version" in rec and isinstance(rec["generator_version"], str):
        if not re.match(r"^[0-9]+\.[0-9]+\.[0-9]+$", rec["generator_version"]):
            errs.append("generator_version pattern mismatch")
    if "key_bits" in rec and rec["key_bits"] is not None:
        if not isinstance(rec["key_bits"], int) or isinstance(rec["key_bits"], bool) or rec["key_bits"] < 0:
            errs.append("key_bits must be null or non-negative integer")
    if "confidentiality_shelf_life_years" in rec:
        v = rec["confidentiality_shelf_life_years"]
        if not isinstance(v, int) or isinstance(v, bool) or not 1 <= v <= 100:
            errs.append("confidentiality_shelf_life_years must be 1..100")
    if "stream_volume" in rec and (not isinstance(rec["stream_volume"], int) or not 1 <= rec["stream_volume"] <= 5):
        errs.append("stream_volume must be 1..5")
    if "business_criticality" in rec and (not isinstance(rec["business_criticality"], int) or not 1 <= rec["business_criticality"] <= 5):
        errs.append("business_criticality must be 1..5")
    if "dag_layer" in rec and (not isinstance(rec["dag_layer"], int) or not 0 <= rec["dag_layer"] <= 2):
        errs.append("dag_layer must be 0..2")
    if "vendor_readiness_lag_q" in rec and (not isinstance(rec["vendor_readiness_lag_q"], int) or not 0 <= rec["vendor_readiness_lag_q"] <= 16):
        errs.append("vendor_readiness_lag_q must be 0..16")
    if "deadline_quarter" in rec and (not isinstance(rec["deadline_quarter"], int) or not 0 <= rec["deadline_quarter"] <= 35):
        errs.append("deadline_quarter must be 0..35")
    for field in ("duration_direct_q", "duration_hybrid_q"):
        if field in rec and (not isinstance(rec[field], int) or not 1 <= rec[field] <= 12):
            errs.append(f"{field} must be 1..12")
    for field in ("cost_effort_pw", "cost_direct_ncu", "cost_hybrid_ncu"):
        if field in rec and (not _is_number(rec[field]) or rec[field] <= 0):
            errs.append(f"{field} must be > 0")
    if "cost_hybrid_ncu" in rec and _is_number(rec.get("cost_direct_ncu")) and _is_number(rec.get("hybrid_overhead")):
        expected = round(rec["cost_direct_ncu"] * (1 + rec["hybrid_overhead"]), 4)
        if abs(rec["cost_hybrid_ncu"] - expected) > 1e-6:
            errs.append("cost_hybrid_ncu != cost_direct_ncu*(1+hybrid_overhead)")
    for field in ("rto_minutes", "rto_hybrid_minutes"):
        if field in rec and (not _is_number(rec[field]) or rec[field] < 0):
            errs.append(f"{field} must be >= 0")
    if "rto_cap_minutes" in rec and rec["rto_cap_minutes"] not in (0, 5, 60, 480):
        errs.append("rto_cap_minutes not in [0,5,60,480]")
    for field in ("evidence_maturity", "initial_aec", "w_conf", "w_sig"):
        if field in rec and (not _is_number(rec[field]) or not 0 <= rec[field] <= 1):
            errs.append(f"{field} must be 0..1")
    for field in ("hybrid_overhead",):
        if field in rec and (not _is_number(rec[field]) or not 0 <= rec[field] <= 5):
            errs.append(f"{field} must be 0..5")
    if "evidence_work_pw" in rec and (not _is_number(rec["evidence_work_pw"]) or rec["evidence_work_pw"] < 0):
        errs.append("evidence_work_pw must be >= 0")
    for field in ("harvestable", "signature_role", "transition_required"):
        if field in rec and not isinstance(rec[field], bool):
            errs.append(f"{field} must be boolean")
    if "dependency_parents" in rec:
        parents = rec["dependency_parents"]
        if not isinstance(parents, list) or len(set(parents)) != len(parents):
            errs.append("dependency_parents must be a list of unique ids")
        else:
            for p in parents:
                if not isinstance(p, str) or not _ID_PATTERN.match(p):
                    errs.append(f"dependency parent {p!r} violates pattern")
    if "required_evidence" in rec:
        items = rec["required_evidence"]
        if not isinstance(items, list) or len(items) < 3:
            errs.append("required_evidence must have >= 3 items")
        else:
            for i, item in enumerate(items):
                if not isinstance(item, dict) or set(item.keys()) != {"evidence_id", "status"}:
                    errs.append(f"required_evidence[{i}] must have exactly evidence_id/status")
                    continue
                if item["evidence_id"] not in _EVIDENCE_IDS:
                    errs.append(f"required_evidence[{i}].evidence_id invalid")
                if item["status"] not in _EVIDENCE_STATUS:
                    errs.append(f"required_evidence[{i}].status invalid")
            if all(
                isinstance(it, dict)
                and it.get("evidence_id") in _EVIDENCE_IDS
                and it.get("status") in _EVIDENCE_STATUS
                for it in items
            ):
                ids = [it["evidence_id"] for it in items]
                if len(set(ids)) != len(ids):
                    errs.append("required_evidence duplicates an evidence_id")
                aec = round(sum(_STATUS_SCORE[it["status"]] for it in items) / len(items), 4)
                if abs(rec.get("initial_aec", -1) - aec) > 1e-6:
                    errs.append("initial_aec does not match required_evidence statuses")
                missing_n = sum(1 for it in items if it["status"] == "missing")
                partial_n = sum(1 for it in items if it["status"] == "partial")
                expr = round(0.25 * missing_n + 0.125 * partial_n, 4)
                if not rec.get("transition_required"):
                    expr = 0.0
                if abs(rec.get("evidence_work_pw", -1) - expr) > 1e-6:
                    errs.append("evidence_work_pw does not match required_evidence statuses")
    if rec.get("synthetic") is not True:
        errs.append("synthetic must be true")
    if rec.get("provenance") != "generated":
        errs.append("provenance must be 'generated'")
    if "seed" in rec and (not isinstance(rec["seed"], int) or isinstance(rec["seed"], bool)):
        errs.append("seed must be integer")
    return errs


def check_contract_consistency(entry: dict[str, Any], rec: dict[str, Any], profile: dict[str, Any]) -> list[str]:
    """Cross-field invariants between the B2 scorecard and its planner record."""
    errs: list[str] = []
    s = entry["indicator_scores"]
    inputs = profile.get("inputs") or {}
    if rec.get("exposure_class") != _exposure_class(inputs):
        errs.append("exposure_class does not follow ③ input mapping")
    if rec.get("data_sensitivity") != {1: "L2", 2: "L3", 3: "L4"}[s["data_importance"]]:
        errs.append("data_sensitivity does not follow ① mapping")
    if rec.get("business_criticality") != {1: 1, 2: 3, 3: 5}[s["impact"]]:
        errs.append("business_criticality does not follow ④ mapping")
    if rec.get("confidentiality_shelf_life_years") != _effective_retention(inputs):
        errs.append("confidentiality_shelf_life_years does not follow retention input")
    exp_tier = GROUP_TIER[entry["priority_group"]]
    if entry["special_rule_escalation_review"] and exp_tier == "T3":
        exp_tier = "T2"
    if rec.get("tier") != exp_tier:
        errs.append("tier does not follow B2 group/escalation mapping")
    harvestable = s["protection_period"] >= 2 and s["external_exposure"] >= 2
    if rec.get("harvestable") != harvestable:
        errs.append("harvestable does not follow ②③ rule")
    exp_deadline = 19 if rec.get("tier") == "T1" else (19 if (rec.get("tier") == "T2" and harvestable and rec.get("confidentiality_shelf_life_years", 0) >= 10) else 35)
    if rec.get("deadline_quarter") != exp_deadline:
        errs.append("deadline_quarter does not follow tier/harvestable mapping")
    fam = algorithm_family(profile.get("algorithm"))
    if rec.get("algorithm_family") != fam:
        errs.append("algorithm_family mismatch")
    if rec.get("transition_required") != (fam in QUANTUM_VULNERABLE_FAMILIES):
        errs.append("transition_required does not follow algorithm family")
    exp_wconf = round((s["data_importance"] + s["protection_period"] + s["external_exposure"]) / 9.0, 4) if rec.get("transition_required") else 0.0
    if abs(rec.get("w_conf", -1) - exp_wconf) > 1e-6:
        errs.append("w_conf formula mismatch")
    meta = profile.get("meta") or {}
    exp_wsig = round((s["impact"] + s["core_trust_infrastructure"]) / 5.0, 4) if (rec.get("transition_required") and meta.get("signature_role")) else 0.0
    if abs(rec.get("w_sig", -1) - exp_wsig) > 1e-6:
        errs.append("w_sig formula mismatch")
    return errs


def planner_records(scorecard: dict[str, Any]) -> list[dict[str, Any]]:
    return [a["planner_contract"] for a in scorecard["assets"]]
