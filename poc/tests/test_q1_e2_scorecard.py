"""Q1-E2 — B2 nine-indicator scorecard adapter tests (protocol §4.2)."""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from src import q1_scorecard as qs

REPO = Path(__file__).resolve().parents[2]
E2_DIR = REPO / "exp" / "q1_e2e_20270102" / "e2"
IND = qs.INDICATOR_KEYS


def _clean_profile(**overrides) -> dict:
    profile = {
        "asset_id": "INS-9001",
        "name_ko": "test asset",
        "source": "testbed",
        "cbom_ref": "e2-cbom-9001",
        "component_ref": "test-component",
        "archetype": "insurer",
        "asset_type": "certificate",
        "algorithm": "RSA-2048",
        "protocol": "TLS1.3",
        "meta": {
            "stream_volume_class": 3,
            "signature_role": True,
            "discovery_evidence_grade": "E2",
            "dag_layer": 1,
            "dependency_parents": [],
            "migration_path": "software",
            "vendor_readiness_lag_q": 1,
            "rto_cap_minutes": 5,
        },
        "inputs": {
            "data": {"data_class": "pii", "regulatory_tags": ["개인정보보호법"]},
            "retention_years": 10,
            "exposure": "closed",
            "impact": "low",
            "linkage": {"level": "none"},
            "vendor_dependence": {"level": "self"},
            "core_trust": {"level": "none", "infra_class": "none"},
            "replacement": {"years": 10},
            "difficulty": "short",
        },
        "evidence": {k: "unit-test evidence" for k in IND},
    }
    profile.update(overrides)
    return profile


def _inputs(profile: dict) -> dict:
    return profile["inputs"]


# --------------------------------------------------------------------------
# 1. Frozen 30-profile contract cases (E2 pre-registered target)
# --------------------------------------------------------------------------
def test_e2_30_profiles_match_manual_consensus_and_contract():
    profiles = json.loads((E2_DIR / "e2_profiles_30.json").read_text(encoding="utf-8"))["profiles"]
    manual = json.loads((E2_DIR / "e2_manual_rescore.json").read_text(encoding="utf-8"))["assets"]
    assert len(profiles) == 30 and len(manual) == 30
    manual_by_id = {a["asset_id"]: a["consensus"] for a in manual}
    scorecard = qs.adapt_all(profiles)
    assert scorecard["asset_count"] == 30
    for entry in scorecard["assets"]:
        exp = manual_by_id[entry["asset_id"]]
        assert entry["indicator_scores"] == exp["indicator_scores"], entry["asset_id"]
        assert entry["total"] == exp["total"], entry["asset_id"]
        assert entry["priority_group"] == exp["priority_group"], entry["asset_id"]
        assert entry["special_rule_escalation_review"] == exp["special_rule_escalation_review"]
        assert entry["root_ca_or_esig_separate_handling"] == exp["root_ca_or_esig_separate_handling"]
        assert entry["needs_review"] == exp["needs_review"]
        rec = entry["planner_contract"]
        assert qs.validate_planner_record(rec) == [], entry["asset_id"]
    # all four groups are covered, the special rule and root-CA boundaries included
    assert scorecard["group_counts"] == {"1st": 7, "2nd": 8, "3rd": 8, "4th": 7}
    assert scorecard["escalation_review_count"] >= 1
    assert scorecard["separate_handling_count"] == 3
    assert scorecard["needs_review_count"] == 3


def test_e2_committed_results_gate_pass_and_determinism():
    results = json.loads((E2_DIR / "out" / "results_e2.json").read_text(encoding="utf-8"))
    assert results["gates"]["gate_pass"] is True
    assert results["summary"]["manual_match_total"] == "30/30"
    assert results["summary"]["manual_match_group"] == "30/30"
    assert results["summary"]["contract_cases"] == "30/30"
    profiles = json.loads((E2_DIR / "e2_profiles_30.json").read_text(encoding="utf-8"))["profiles"]
    a = qs.adapt_all(profiles)
    b = qs.adapt_all(profiles)
    assert qs.canonical_sha256(a) == qs.canonical_sha256(b)


def test_e2_planner_records_validate_with_vendored_jsonschema():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((E2_DIR / "contract" / "cbom_asset.schema.json").read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    lines = (E2_DIR / "out" / "planner_cbom_records.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 30
    for line in lines:
        rec = json.loads(line)
        errs = list(validator.iter_errors(rec))
        assert errs == [], (rec["asset_id"], errs[0].message if errs else None)


# --------------------------------------------------------------------------
# 2. B2 rule boundaries
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "retention,expected",
    [(0, 1), (2, 1), (3, 2), (9, 2), (10, 3), (30, 3)],
)
def test_protection_period_boundaries(retention, expected):
    p = _clean_profile()
    _inputs(p)["retention_years"] = retention
    entry = qs.adapt_asset(p)
    assert entry["indicator_scores"]["protection_period"] == expected
    assert "protection_period" not in {r["indicator"] for r in entry["review_reasons"]}


@pytest.mark.parametrize(
    "replacement,expected",
    [
        ({"years": 1}, 3),
        ({"years": 3}, 3),
        ({"years": 4}, 2),
        ({"years": 7}, 2),
        ({"years": 8}, 1),
        ({"years": 20}, 1),
        ({"deprecated": True}, 1),
        ("deprecated", 1),
    ],
)
def test_replacement_plan_boundaries(replacement, expected):
    p = _clean_profile()
    _inputs(p)["replacement"] = replacement
    entry = qs.adapt_asset(p)
    assert entry["indicator_scores"]["replacement_plan"] == expected


@pytest.mark.parametrize(
    "total,group",
    [
        (5, "4th"), (7, "4th"), (8, "3rd"), (13, "3rd"),
        (14, "2nd"), (18, "2nd"), (19, "1st"), (23, "1st"),
    ],
)
def test_group_boundaries(total, group):
    assert qs.priority_group(total) == group


def test_total_outside_range_is_rejected():
    with pytest.raises(ValueError):
        qs.priority_group(4)
    with pytest.raises(ValueError):
        qs.priority_group(24)


def test_minimum_and_maximum_totals():
    low = _clean_profile()
    low["inputs"] = {
        "data": {"data_class": "general", "regulatory_tags": []},
        "retention_years": 2,
        "exposure": "closed",
        "impact": "low",
        "linkage": {"level": "none"},
        "vendor_dependence": {"level": "self"},
        "core_trust": {"level": "none", "infra_class": "none"},
        "replacement": {"deprecated": True},
        "difficulty": "short",
    }
    assert qs.adapt_asset(low)["total"] == 5

    high = _clean_profile()
    high["inputs"] = {
        "data": {"data_class": "large_pii", "regulatory_tags": []},
        "retention_years": 30,
        "exposure": "internet_direct",
        "impact": {"business": "high", "customer": "high", "regulatory": "high"},
        "linkage": {"level": "broad"},
        "vendor_dependence": {"level": "full_or_eol"},
        "core_trust": {"level": "issuance_or_signing_core", "infra_class": "root_ca"},
        "replacement": {"years": 1},
        "difficulty": "long",
    }
    e = qs.adapt_asset(high)
    assert e["total"] == 23
    assert e["priority_group"] == "1st"


def test_special_rule_hndl_escalation_regardless_of_total():
    p = _clean_profile()
    p["inputs"] = {
        "data": {"data_class": "pii", "regulatory_tags": []},
        "retention_years": 20,
        "exposure": "closed",
        "impact": "low",
        "linkage": {"level": "none"},
        "vendor_dependence": {"level": "self"},
        "core_trust": {"level": "none", "infra_class": "none"},
        "replacement": {"years": 10},
        "difficulty": "short",
    }
    e = qs.adapt_asset(p)
    assert e["total"] == 9  # lowest total reachable with ①=3 and ②=3
    assert e["priority_group"] == "3rd"
    assert e["special_rule_escalation_review"] is True

    p2 = _clean_profile()
    _inputs(p2)["data"] = {"data_class": "sensitive", "regulatory_tags": []}
    e2 = qs.adapt_asset(p2)
    assert e2["special_rule_escalation_review"] is False


def test_root_ca_and_esig_separate_handling_boundary():
    root = _clean_profile()
    _inputs(root)["core_trust"] = {"level": "issuance_or_signing_core", "infra_class": "root_ca"}
    e = qs.adapt_asset(root)
    assert e["root_ca_or_esig_separate_handling"] is True
    assert e["indicator_scores"]["core_trust_infrastructure"] == 2

    inter = _clean_profile()
    _inputs(inter)["core_trust"] = {"level": "issuance_or_signing_core", "infra_class": "ca_intermediate"}
    e = qs.adapt_asset(inter)
    assert e["root_ca_or_esig_separate_handling"] is False  # intermediate CA is not root/e-sig
    assert e["indicator_scores"]["core_trust_infrastructure"] == 2

    esig = _clean_profile()
    _inputs(esig)["core_trust"] = {"level": "issuance_or_signing_core", "infra_class": "e_signature_cert"}
    assert qs.adapt_asset(esig)["root_ca_or_esig_separate_handling"] is True


# --------------------------------------------------------------------------
# 3. Missing / ambiguous input handling (conservative upward + needs_review)
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "field,max_score",
    [
        ("data", 3),
        ("retention_years", 3),
        ("exposure", 3),
        ("impact", 3),
        ("linkage", 2),
        ("vendor_dependence", 2),
        ("core_trust", 2),
        ("replacement", 3),
        ("difficulty", 2),
    ],
)
def test_missing_field_is_escalated_to_maximum_and_flagged(field, max_score):
    p = _clean_profile()
    p["inputs"][field] = None
    e = qs.adapt_asset(p)
    assert e["needs_review"] is True
    assert len(e["review_reasons"]) == 1
    assert e["review_reasons"][0]["indicator"] in IND
    assert "conservative" in e["review_reasons"][0]["resolution"]
    # the escalated indicator carries the maximum for its band
    if field == "data":
        score = e["indicator_scores"]["data_importance"]
    elif field == "retention_years":
        score = e["indicator_scores"]["protection_period"]
    elif field == "exposure":
        score = e["indicator_scores"]["external_exposure"]
    elif field == "impact":
        score = e["indicator_scores"]["impact"]
    elif field == "linkage":
        score = e["indicator_scores"]["inter_institution_linkage"]
    elif field == "vendor_dependence":
        score = e["indicator_scores"]["vendor_dependence"]
    elif field == "core_trust":
        score = e["indicator_scores"]["core_trust_infrastructure"]
    elif field == "replacement":
        score = e["indicator_scores"]["replacement_plan"]
    else:
        score = e["indicator_scores"]["migration_difficulty"]
    assert score == max_score


def test_all_missing_inputs_yield_max_23_and_review():
    p = _clean_profile()
    p["inputs"] = {k: None for k in p["inputs"]}
    p["evidence"] = {k: "MISSING: not collected" for k in IND}
    e = qs.adapt_asset(p)
    assert e["total"] == 23
    assert e["priority_group"] == "1st"
    assert e["needs_review"] is True
    assert e["evidence_complete"] is False
    assert len(e["review_reasons"]) == 18  # 9 indicator escalations + 9 missing evidence notes


def test_ambiguous_general_class_with_pii_tag_escalates():
    p = _clean_profile()
    _inputs(p)["data"] = {"data_class": "general", "regulatory_tags": ["개인정보보호법"]}
    e = qs.adapt_asset(p)
    assert e["indicator_scores"]["data_importance"] == 3
    assert e["needs_review"] is True
    assert "ambiguous" in e["review_reasons"][0]["resolution"]


def test_missing_evidence_field_alone_sets_needs_review():
    p = _clean_profile()
    p["evidence"] = {k: "ok" for k in IND if k != "impact"}
    e = qs.adapt_asset(p)
    assert e["evidence_complete"] is False
    assert e["needs_review"] is True
    assert e["review_reasons"][0]["indicator"] == "impact"


# --------------------------------------------------------------------------
# 4. Planner contract mapping and validator
# --------------------------------------------------------------------------
def _valid_entry_and_record():
    p = _clean_profile()
    e = qs.adapt_asset(p)
    return p, e, e["planner_contract"]


def test_clean_contract_record_is_valid_and_consistent():
    p, e, rec = _valid_entry_and_record()
    assert qs.validate_planner_record(rec) == []
    assert qs.check_contract_consistency(e, rec, p) == []
    assert rec["transition_required"] is True
    assert rec["algorithm_family"] == "RSA"
    assert rec["key_bits"] == 2048
    # clean profile total = 9 (3rd group) but ①=3 + ②=3 escalates the planner tier T3→T2
    assert e["priority_group"] == "3rd"
    assert rec["tier"] == "T2"


def test_symmetric_asset_is_not_transition_required():
    p = _clean_profile(algorithm="AES-256-GCM")
    e = qs.adapt_asset(p)
    rec = e["planner_contract"]
    assert rec["algorithm_family"] == "symmetric"
    assert rec["transition_required"] is False
    assert rec["w_conf"] == 0.0 and rec["w_sig"] == 0.0
    assert rec["evidence_work_pw"] == 0.0
    assert qs.validate_planner_record(rec) == []


def test_pqc_asset_family_and_null_key_bits():
    p = _clean_profile(algorithm="ML-KEM-768")
    e = qs.adapt_asset(p)
    rec = e["planner_contract"]
    assert rec["algorithm_family"] == "PQC"
    assert rec["key_bits"] is None
    assert rec["transition_required"] is False
    assert qs.validate_planner_record(rec) == []


def test_hndl_escalation_promotes_t3_to_t2_for_review():
    p = _clean_profile()
    p["inputs"] = {
        "data": {"data_class": "pii", "regulatory_tags": []},
        "retention_years": 20,
        "exposure": "closed",
        "impact": "low",
        "linkage": {"level": "none"},
        "vendor_dependence": {"level": "self"},
        "core_trust": {"level": "none", "infra_class": "none"},
        "replacement": {"years": 10},
        "difficulty": "short",
    }
    e = qs.adapt_asset(p)
    rec = e["planner_contract"]
    assert e["priority_group"] == "3rd"
    assert rec["tier"] == "T2"  # escalated for separate review
    assert qs.validate_planner_record(rec) == []
    assert qs.check_contract_consistency(e, rec, p) == []


def test_contract_validator_rejects_broken_records():
    p, e, rec = _valid_entry_and_record()
    bad = copy.deepcopy(rec)
    bad.pop("tier")
    assert any("missing fields" in x for x in qs.validate_planner_record(bad))

    bad = copy.deepcopy(rec)
    bad["extra_field"] = 1
    assert any("additional fields" in x for x in qs.validate_planner_record(bad))

    bad = copy.deepcopy(rec)
    bad["tier"] = "T9"
    assert any("tier" in x for x in qs.validate_planner_record(bad))

    bad = copy.deepcopy(rec)
    bad["asset_id"] = "XYZ-1"
    assert any("asset_id" in x for x in qs.validate_planner_record(bad))

    bad = copy.deepcopy(rec)
    bad["required_evidence"] = bad["required_evidence"][:2]
    assert any("required_evidence" in x for x in qs.validate_planner_record(bad))

    bad = copy.deepcopy(rec)
    bad["initial_aec"] = 0.1234
    assert any("initial_aec" in x for x in qs.validate_planner_record(bad))

    bad = copy.deepcopy(rec)
    bad["synthetic"] = False
    assert any("synthetic" in x for x in qs.validate_planner_record(bad))

    bad = copy.deepcopy(rec)
    bad["transition_required"] = False
    assert any("transition_required" in x for x in qs.check_contract_consistency(e, bad, p))

    bad = copy.deepcopy(rec)
    bad["data_sensitivity"] = "L1"
    assert any("data_sensitivity" in x for x in qs.check_contract_consistency(e, bad, p))
