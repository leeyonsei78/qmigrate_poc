"""Sealed-artifact checks for the Q1 E4/E5/E6 execution."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path


REPO = Path(__file__).resolve().parents[2]
Q1 = REPO / "exp" / "q1_e2e_20270102"


def _json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _verify_sums(folder: Path, name: str) -> None:
    for line in (folder / name).read_text(encoding="utf-8").splitlines():
        digest, relative = line.split("  ", 1)
        target = folder / relative
        assert target.is_file(), relative
        assert hashlib.sha256(target.read_bytes()).hexdigest() == digest, relative


def test_e4_full_matrix_and_gate_are_sealed():
    result = _json(Q1 / "e4" / "out" / "results_e4_full.json")
    assert len(result["fault_matrix"]) == 140
    assert {row["id"] for row in result["fault_matrix"]} == {f"F{i}" for i in range(1, 8)}
    assert all(row["rollback_success"] and row["rpo_lost_commits"] == 0 for row in result["fault_matrix"])
    assert result["gates"]["gate_pass"] is True
    assert result["netem_probe"]["tested_before_f1_f2"] is True
    if result["netem_probe"]["selected_mode"] == "userspace_proxy":
        assert result["netem_probe"]["deviation"]
    _verify_sums(Q1 / "e4", "SHA256SUMS_e4.txt")


def test_e5_six_state_controls_and_audit_are_sealed():
    result = _json(Q1 / "e5" / "out" / "results_e5.json")
    assert result["states"] == ["pre_activation", "active", "suspended", "deactivated", "compromised", "destroyed"]
    assert result["metrics"]["illegal_rejected"] == result["metrics"]["illegal_expected"]
    assert result["metrics"]["rotation_verified"] == "3/3"
    assert result["metrics"]["dts2_refuse"] == "1/1"
    assert result["metrics"]["tamper_detect"] == "1/1"
    assert result["soft_hsm2"]["status"] == "pass"
    assert result["gates"]["gate_pass"] is True
    _verify_sums(Q1 / "e5", "SHA256SUMS_e5.txt")


def test_e6_report_regeneration_and_coverage_are_sealed():
    result = _json(Q1 / "e6" / "out" / "results_e6.json")
    assert result["items_filled"] == result["items_required"] == 5
    legacy = _json(Q1 / "e6" / "out" / "audit_report.json")["items"][4]["observed"]["four_step_legacy_processing"]
    assert [step["step"] for step in legacy] == [
        "decrypt_read_legacy", "re_encrypt", "sha256_hash_match_verification", "follow_up_dts2_and_retention"
    ]
    assert all(step["status"] == "met" for step in legacy)
    assert result["guide_c_coverage"]["total"] == 26
    assert result["guide_c_coverage"]["automatic_pct"] >= 90
    assert result["regeneration"]["regeneration_match"] is True
    assert result["regeneration"]["tamper_detection"]["detected"] is True
    assert result["gate"]["gate_pass"] is True
    _verify_sums(Q1 / "e6", "SHA256SUMS_e6.txt")
