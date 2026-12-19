"""ML-DSA-65 fallback and hybrid signature migration tests."""
from __future__ import annotations

from pathlib import Path

import pytest

from src.signing_migrator import (
    backend_info,
    benchmark_signature_overhead,
    migrate_ecdsa_signature,
    verify_migrated_signature,
)


def test_ecdsa_to_mldsa_hybrid_roundtrip(fixtures_dir: Path):
    if not backend_info()["available"]:
        pytest.skip("no native ML-DSA or approved dilithium-py fallback installed")
    private_pem = (fixtures_dir / "keys" / "legacy_ecdsa_p256_private.pem").read_bytes()
    payload = b"synthetic policy settlement canonical bytes"
    migrated = migrate_ecdsa_signature(payload, private_pem, mode="hybrid")
    assert migrated["pqc"]["algorithm"] == "ML-DSA-65"
    assert migrated["hybrid"]["verification_policy"] == "both-required"
    result = verify_migrated_signature(payload, migrated)
    assert result == {"ecdsa_valid": True, "ml_dsa_valid": True, "hybrid_valid": True, "valid": True}

    tampered = dict(migrated)
    tampered["pqc"] = dict(migrated["pqc"])
    raw = bytearray(__import__("base64").b64decode(tampered["pqc"]["signature_b64"]))
    raw[0] ^= 1
    tampered["pqc"]["signature_b64"] = __import__("base64").b64encode(raw).decode("ascii")
    assert verify_migrated_signature(payload, tampered)["valid"] is False


def test_legacy_signature_must_verify_before_conversion(fixtures_dir: Path):
    if not backend_info()["available"]:
        pytest.skip("no native ML-DSA or approved dilithium-py fallback installed")
    private_pem = (fixtures_dir / "keys" / "legacy_ecdsa_p256_private.pem").read_bytes()
    with pytest.raises(Exception, match="legacy ECDSA"):
        migrate_ecdsa_signature(b"payload", private_pem, legacy_signature=b"not-a-signature")


def test_signature_size_and_latency_overhead_are_measured(fixtures_dir: Path):
    if not backend_info()["available"]:
        pytest.skip("no native ML-DSA or approved dilithium-py fallback installed")
    private_pem = (fixtures_dir / "keys" / "legacy_ecdsa_p256_private.pem").read_bytes()
    measured = benchmark_signature_overhead(b"small synthetic claim", private_pem, iterations=3)
    sizes = measured["signature_bytes"]
    assert measured["backend"] in {"cryptography-native", "dilithium-py"}
    assert sizes["ecdsa_p256_der"] > 0
    assert sizes["ml_dsa_65"] > sizes["ecdsa_p256_der"]
    assert sizes["hybrid_packed"] == sizes["ml_dsa_65"] + sizes["ecdsa_p256_der"] + 2
    assert measured["latency_ms"]["ml_dsa_verify_p50"] >= 0
