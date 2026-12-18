"""Tests for the Q-Migrate PoC pipeline: scanner, prioritizer, migrator, verifier."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from src import envelope as env
from src import kem, prioritizer, scanner, verifier
from src.key_manager import LocalKeyManager
from src.migrator import (
    DecryptionError,
    Migrator,
    decrypt_legacy_record,
    decrypt_migrated_record,
)
from src.zeroize import zeroize

PASS = "test-passphrase-123"


# ---------------------------------------------------------------------------
# Scanner (Stage 1)
# ---------------------------------------------------------------------------
def test_scanner_matches_ground_truth(fixtures_dir: Path, cbom: dict):
    gt = json.loads((fixtures_dir / "ground_truth.json").read_text(encoding="utf-8"))
    s = cbom["qmigrate_summary"]

    assert s["components_total"] == gt["total_components"] == 26
    assert s["occurrences_total"] == gt["total_occurrences"] == 35
    assert s["quantum_vulnerable_occurrences"] == gt["quantum_vulnerable_occurrences"] == 21
    assert s["classically_weak_occurrences"] == gt["classically_weak_occurrences"] == 14

    got_alg = {k: v["occurrences"] for k, v in s["by_algorithm"].items()}
    assert got_alg == gt["by_algorithm_occurrences"]

    got_components = []
    for comp in cbom["components"]:
        props = {p["name"]: p["value"] for p in comp["properties"]}
        got_components.append(
            {
                "file": props["qmigrate:file"],
                "rule_id": props["qmigrate:ruleId"],
                "algorithm": props["qmigrate:algorithm"],
                "occurrences": len(comp["evidence"]["occurrences"]),
            }
        )
    key = lambda c: (c["file"], c["rule_id"])
    assert sorted(got_components, key=key) == sorted(gt["components"], key=key)


def test_scanner_no_false_positives_on_secure_reference(fixtures_dir: Path, cbom: dict):
    gt = json.loads((fixtures_dir / "ground_truth.json").read_text(encoding="utf-8"))
    files_with_findings = {
        p["value"] for c in cbom["components"] for p in c["properties"] if p["name"] == "qmigrate:file"
    }
    for secure_file in gt["no_finding_files"]:
        assert secure_file not in files_with_findings
        assert secure_file in cbom["qmigrate_summary"]["files_scanned"]
    # Safe tokens are never reported as algorithms.
    for safe in gt["safe_tokens_ignored"]:
        assert safe not in cbom["qmigrate_summary"]["by_algorithm"]


def test_scanner_certificate_parsing(fixtures_dir: Path, cbom: dict):
    def comps_for(file_rel: str) -> dict[str, dict]:
        out = {}
        for c in cbom["components"]:
            props = {p["name"]: p["value"] for p in c["properties"]}
            if props["qmigrate:file"] == file_rel:
                out[props["qmigrate:ruleId"]] = c
        return out

    rsa = comps_for("certs/legacy_rsa2048_tls.pem")
    assert set(rsa) == {"QMIG-R01"}
    occ = rsa["QMIG-R01"]["evidence"]["occurrences"][0]
    assert occ["detail"]["signature_hash"] == "sha256"
    assert occ["detail"]["key_size"] == 2048

    ec_cert = comps_for("certs/legacy_ecdsa_p256_signing.pem")
    assert set(ec_cert) == {"QMIG-R02"}
    assert ec_cert["QMIG-R02"]["evidence"]["occurrences"][0]["detail"]["curve"] == "secp256r1"

    sha1_cert = comps_for("certs/legacy_rsa2048_sha1_tls.pem")
    assert set(sha1_cert) == {"QMIG-R01", "QMIG-R04"}
    detail = sha1_cert["QMIG-R04"]["evidence"]["occurrences"][0]["detail"]
    assert detail["signature_hash"] == "sha1"
    assert detail["usage"] == "certificate_signature_hash"


def test_cbom_structure(cbom: dict):
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert cbom["components"]
    for comp in cbom["components"]:
        assert comp["type"] == "cryptographic-asset"
        ap = comp["cryptoProperties"]["algorithmProperties"]
        for key in ("primitive", "parameterSetIdentifier", "cryptoFunctions", "classicalSecurityLevel", "nistQuantumSecurityLevel"):
            assert key in ap
        assert comp["evidence"]["occurrences"]
        props = {p["name"]: p["value"] for p in comp["properties"]}
        assert props["qmigrate:quantumVulnerable"] in ("true", "false")
        assert props["qmigrate:recommendedReplacement"]


def test_scanner_is_deterministic(fixtures_dir: Path, cbom: dict):
    again = scanner.scan_fixtures(fixtures_dir)
    assert [c["name"] for c in again["components"]] == [c["name"] for c in cbom["components"]]
    assert again["qmigrate_summary"]["occurrences_total"] == cbom["qmigrate_summary"]["occurrences_total"]


# ---------------------------------------------------------------------------
# Prioritizer (Stage 2)
# ---------------------------------------------------------------------------
def test_wspt_ordering_descending(cbom: dict, records: list[dict]):
    plan = prioritizer.build_priority_plan(cbom, records)
    scores = [u["wspt_score"] for u in plan["units"]]
    assert scores == sorted(scores, reverse=True)
    assert [u["rank"] for u in plan["units"]] == list(range(1, len(records) + 1))
    assert plan["unit_count"] == 9
    assert plan["units"][0]["record_id"] == "POL-2019-000412"
    assert plan["tiers_summary"] == {"P1": 4, "P2": 3, "P3": 2}


def test_mosca_risk_zone_flags(cbom: dict, records: list[dict]):
    plan = prioritizer.build_priority_plan(cbom, records)
    by_id = {u["record_id"]: u for u in plan["units"]}
    # Z=2035, base 2026 -> 9 years remaining; Y=3 -> X+Y>9 requires X>6
    assert by_id["POL-2019-000412"]["mosca"]["in_risk_zone"] is True  # 30y
    assert by_id["CLM-2024-005512"]["mosca"]["in_risk_zone"] is True  # 10y
    assert by_id["PAY-2024-001022"]["mosca"]["in_risk_zone"] is False  # 5y (5+3=8<=9)
    assert by_id["MKT-2024-000587"]["mosca"]["in_risk_zone"] is False  # 3y
    assert by_id["POL-2019-000412"]["mosca"]["Z_remaining_years"] == 9
    assert by_id["POL-2019-000412"]["mosca"]["margin_years"] == 24


def test_risk_weight_monotonic_in_retention():
    base = {"mode": "A", "sensitivity": "medium", "exposure": "internal"}
    ws = []
    for years in (30, 10, 5, 3):
        ws.append(prioritizer.compute_unit({**base, "retention_years": years})["risk_weight_w"])
    assert ws == sorted(ws, reverse=True)
    assert ws[0] > ws[1] > ws[2] > ws[3]


def test_tie_break_and_linked_cbom_refs(cbom: dict, records: list[dict]):
    plan = prioritizer.build_priority_plan(cbom, records)
    by_id = {u["record_id"]: u for u in plan["units"]}
    # Two claim records share the same score; record_id ascending breaks the tie.
    a, b = by_id["CLM-2021-002907"], by_id["CLM-2024-005512"]
    assert a["wspt_score"] == b["wspt_score"]
    assert a["rank"] < b["rank"]
    # CBOM linkage: db_records component + related RSA-2048 assets
    u = by_id["POL-2019-000412"]
    assert u["linked_cbom_refs"], "record should link to its db_records CBOM component"
    assert len(u["related_asset_refs"]) >= len(u["linked_cbom_refs"])
    env_comp = next(c for c in cbom["components"] if c["bom-ref"] == u["linked_cbom_refs"][0])
    props = {p["name"]: p["value"] for p in env_comp["properties"]}
    assert props["qmigrate:file"] == "db/envelope_records.json"
    assert props["qmigrate:algorithm"] == "RSA-2048"


def test_priority_plan_is_order_independent(cbom: dict, records: list[dict]):
    p1 = prioritizer.build_priority_plan(cbom, records)
    p2 = prioritizer.build_priority_plan(cbom, list(reversed(records)))
    assert [u["record_id"] for u in p1["units"]] == [u["record_id"] for u in p2["units"]]


# ---------------------------------------------------------------------------
# Migrator (Stage 3) & Verifier (Stage 4)
# ---------------------------------------------------------------------------
@pytest.fixture()
def km(tmp_path: Path):
    manager = LocalKeyManager.create(tmp_path / "keystore.json", PASS, tmp_path / "audit.jsonl")
    manager.generate_key("env", suite=env.SUITE_MLKEM768)
    manager.generate_key("fld", suite=env.SUITE_MLKEM768)
    yield manager
    manager.lock()


def _records_by_id(fixtures_dir: Path) -> dict[str, dict]:
    return {r["record_id"]: r for r in prioritizer.load_records_from_fixtures(fixtures_dir)}


def test_mode_a_rewrap_payload_identical_and_decrypts(km, fixtures_dir: Path):
    recs = _records_by_id(fixtures_dir)
    rec = recs["POL-2019-000412"]
    migrator = Migrator(km, fixtures_dir)
    mig = migrator.migrate_mode_a(rec, "env")

    assert mig["mode"] == "A" and mig["kem_suite"] == "ML-KEM-768"
    assert len(env.b64d(mig["wrapped_dek_b64"])) == 1148
    # payload is NOT re-encrypted
    assert mig["payload_ciphertext_b64"] == rec["payload_ciphertext_b64"]
    assert mig["payload_nonce_b64"] == rec["payload_nonce_b64"]
    assert mig["payload_unchanged"] is True
    assert mig["payload_sha256"] == hashlib.sha256(env.b64d(rec["payload_ciphertext_b64"])).hexdigest()

    pem = migrator.legacy_private_pem(rec)
    baseline = decrypt_legacy_record(rec, pem)
    restored = decrypt_migrated_record(mig, km)
    assert baseline == restored
    assert hashlib.sha256(baseline).hexdigest() == mig["payload_sha256"] or len(baseline) == rec["plaintext_bytes"]
    assert len(restored) == rec["plaintext_bytes"] == 2048

    res = verifier.verify_record(rec, mig, migrator, km)
    assert res["sha256_match"] is True
    assert res["payload_unchanged"] is True


def test_mode_a_hybrid_roundtrip_and_size(km, fixtures_dir: Path):
    km.generate_key("env-hybrid", suite=env.SUITE_HYBRID)
    recs = _records_by_id(fixtures_dir)
    rec = recs["POL-2016-003118"]
    migrator = Migrator(km, fixtures_dir)
    mig = migrator.migrate_mode_a(rec, "env-hybrid")
    assert mig["kem_suite"] == "X25519+ML-KEM-768"
    assert len(env.b64d(mig["wrapped_dek_b64"])) == 1180
    baseline = decrypt_legacy_record(rec, migrator.legacy_private_pem(rec))
    restored = decrypt_migrated_record(mig, km)
    assert baseline == restored


def test_mode_b_reencrypt_and_decrypt(km, fixtures_dir: Path):
    recs = _records_by_id(fixtures_dir)
    rec = recs["CLM-2024-005512"]
    migrator = Migrator(km, fixtures_dir)
    mig = migrator.migrate_mode_b(rec, "fld")
    assert mig["mode"] == "B" and mig["kem_suite"] == "ML-KEM-768"
    assert mig["field_cipher"] == "AES-256-GCM"
    assert len(env.b64d(mig["wrapped_dek_b64"])) == 1148
    assert len(env.b64d(mig["field_ciphertext_b64"])) == rec["plaintext_bytes"] + 16  # GCM tag

    baseline = decrypt_legacy_record(rec, migrator.legacy_private_pem(rec))
    restored = decrypt_migrated_record(mig, km)
    assert baseline == restored
    assert hashlib.sha256(baseline).hexdigest() == mig["plaintext_sha256"]
    assert len(restored) == 14
    res = verifier.verify_record(rec, mig, migrator, km)
    assert res["sha256_match"] is True


def test_migration_uses_fresh_randomness(km, fixtures_dir: Path):
    recs = _records_by_id(fixtures_dir)
    rec = recs["POL-2019-000412"]
    migrator = Migrator(km, fixtures_dir)
    m1 = migrator.migrate_mode_a(rec, "env")
    m2 = migrator.migrate_mode_a(rec, "env")
    assert m1["wrapped_dek_b64"] != m2["wrapped_dek_b64"]
    assert decrypt_migrated_record(m1, km) == decrypt_migrated_record(m2, km)


def test_rotation_keeps_old_envelopes_readable(km, fixtures_dir: Path):
    recs = _records_by_id(fixtures_dir)
    rec = recs["POL-2019-000412"]
    migrator = Migrator(km, fixtures_dir)
    old = migrator.migrate_mode_a(rec, "env")  # v1 ML-KEM-768
    assert old["key_version"] == 1

    rotated = km.rotate_key("env", suite=env.SUITE_HYBRID)
    assert rotated["version"] == 2
    assert km.get_key("env", 1)["status"] == "decrypt_only"
    assert km.get_key("env", 2)["status"] == "active"

    new = migrator.migrate_mode_a(rec, "env")
    assert new["key_version"] == 2 and new["kem_suite"] == "X25519+ML-KEM-768"
    # dual-read: old envelope (v1, decrypt_only) and new envelope (v2) both decrypt
    assert decrypt_migrated_record(old, km) == decrypt_migrated_record(new, km)
    with pytest.raises(Exception):
        # using the wrong version for a blob must fail
        bad = dict(old)
        bad["key_version"] = 2
        decrypt_migrated_record(bad, km)


def test_tampered_payload_is_rejected(km, fixtures_dir: Path):
    recs = _records_by_id(fixtures_dir)
    rec = recs["POL-2019-000412"]
    migrator = Migrator(km, fixtures_dir)
    mig = migrator.migrate_mode_a(rec, "env")
    tampered = dict(mig)
    raw = bytearray(env.b64d(tampered["payload_ciphertext_b64"]))
    raw[0] ^= 0x01
    tampered["payload_ciphertext_b64"] = env.b64e(bytes(raw))
    with pytest.raises(DecryptionError):
        decrypt_migrated_record(tampered, km)


def test_tampered_mode_b_field_is_rejected(km, fixtures_dir: Path):
    recs = _records_by_id(fixtures_dir)
    rec = recs["CLM-2024-005512"]
    migrator = Migrator(km, fixtures_dir)
    mig = migrator.migrate_mode_b(rec, "fld")
    tampered = dict(mig)
    raw = bytearray(env.b64d(tampered["field_ciphertext_b64"]))
    raw[0] ^= 0x01
    tampered["field_ciphertext_b64"] = env.b64e(bytes(raw))
    with pytest.raises(DecryptionError):
        decrypt_migrated_record(tampered, km)


def test_truncated_wrapped_dek_is_rejected(km, fixtures_dir: Path):
    recs = _records_by_id(fixtures_dir)
    rec = recs["POL-2019-000412"]
    migrator = Migrator(km, fixtures_dir)
    mig = migrator.migrate_mode_a(rec, "env")
    tampered = dict(mig)
    tampered["wrapped_dek_b64"] = env.b64e(env.b64d(mig["wrapped_dek_b64"])[:-1])
    with pytest.raises(Exception):
        decrypt_migrated_record(tampered, km)


def test_tamper_suite_detects_all_tampering(km, fixtures_dir: Path):
    recs = _records_by_id(fixtures_dir)
    migrator = Migrator(km, fixtures_dir)
    order = [
        "POL-2019-000412", "POL-2016-003118", "POL-2023-001775", "POL-2025-000903",
        "CLM-2021-002907", "CLM-2024-005512", "PAY-2024-001022", "AGT-2025-000233", "MKT-2024-000587",
    ]
    p1 = [migrator.migrate_record(recs[rid], envelope_key_id="env", field_key_id="fld", audit=False) for rid in order]
    km.rotate_key("env", suite=env.SUITE_HYBRID)
    p2 = [migrator.migrate_mode_a(recs[rid], "env", audit=False) for rid in order if recs[rid]["mode"] == "A"]
    results = verifier.run_tamper_tests(p1, p2, km)
    assert len(results) == 12
    assert all(r["detected"] for r in results), [r for r in results if not r["detected"]]


def test_kem_backend_roundtrip():
    info = kem.backend_info()
    assert info["mlkem_native_available"] or info["kyber_py_available"]
    mat = kem.mlkem768_keygen()
    ss, ct = kem.mlkem768_encapsulate(mat.public_key)
    assert len(ss) == 32 and len(ct) == 1088
    assert kem.mlkem768_decapsulate(mat.private_key, ct) == ss
    # tampered ciphertext yields a different secret (implicit rejection) -> GCM will fail
    bad = bytearray(ct)
    bad[0] ^= 0x01
    assert kem.mlkem768_decapsulate(mat.private_key, bytes(bad)) != ss


def test_zeroize_helper():
    buf = bytearray(b"top-secret-dek-material")
    zeroize(buf)
    assert all(b == 0 for b in buf)
    with pytest.raises(TypeError):
        zeroize(b"immutable")


# ---------------------------------------------------------------------------
# Full pipeline (stages 1-4 + DB SDK + air-gap), fast iterations
# ---------------------------------------------------------------------------
def test_run_pipeline_end_to_end(tmp_path: Path, fixtures_dir: Path):
    from src.offline_guard import OfflineGuard
    import run_demo

    with OfflineGuard() as guard:
        result = run_demo.run_pipeline(
            fixtures=fixtures_dir,
            out_root=tmp_path,
            iterations=2,
            micro_iterations=3,
            passphrase=PASS,
            quiet=True,
            guard=guard,
        )
        assert guard.attempt_count == 0

    # stage outputs exist
    for rel in [
        "cbom.json", "audit_report.json", "experiment_results.md", "audit_manifest.sha256",
        "out/priority_plan.json", "out/migrated_records.json", "out/keystore.json",
        "out/keystore.audit.jsonl", "out/latency_samples.json",
        "out/app_db_demo/app_db_demo.sqlite", "out/app_db_demo/app_db_demo_summary.json",
    ]:
        assert (tmp_path / rel).exists(), rel

    v = result["verification"]
    assert v["total"] == 15 and v["matched"] == 15 and v["match_rate"] == 1.0
    assert result["post_rotation"]["matched"] == 9
    assert all(t["detected"] for t in result["tamper_tests"])
    assert result["airgap"]["network_attempts_blocked"] == 0
    assert result["app_db_demo"]["audit_chain"]["ok"] is True

    report = json.loads((tmp_path / "audit_report.json").read_text(encoding="utf-8"))
    assert report["schema"] == "qmigrate.audit-report/0.2"
    assert report["cbom"]["components_total"] == 26
    assert report["verification"]["match_rate"] == 1.0
    assert report["airgap"]["network_attempts_blocked"] == 0
    assert report["key_management"]["audit_chain_ok"] is True
    assert report["size_metrics"]["wrapped_dek_bytes"]["ML-KEM-768"] == 1148
    assert report["size_metrics"]["wrapped_dek_bytes"]["X25519+ML-KEM-768"] == 1180
    assert report["regulatory_mapping"] and report["limitations"]

    md = (tmp_path / "experiment_results.md").read_text(encoding="utf-8")
    assert "SHA-256 일치율" in md and "Q-Migrate PoC 실험 결과" in md
    assert "15/15" in md or "100.0%" in md

    # detached manifest covers audit_report.json and experiment_results.md
    manifest_lines = (tmp_path / "audit_manifest.sha256").read_text(encoding="utf-8").strip().splitlines()
    entries = dict(line.split("  ", 1)[::-1] for line in manifest_lines)
    for name in ("cbom.json", "audit_report.json", "experiment_results.md", "out/keystore.json"):
        assert name in entries
        digest = hashlib.sha256((tmp_path / name).read_bytes()).hexdigest()
        assert entries[name] == digest
