"""Offline ECDSA-P256 -> ML-DSA-65 signature migration helpers.

The preferred backend is the native ``cryptography`` ML-DSA implementation
when present.  The PoC's current cryptography build does not expose it, so the
optional, pure-Python ``dilithium-py`` implementation is used as a local
fallback.  No backend downloads or network calls are performed here.
"""
from __future__ import annotations

import base64
import hashlib
import json
import statistics
import time
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

try:  # cryptography >= a future release may provide ML-DSA natively.
    from cryptography.hazmat.primitives.asymmetric import ml_dsa as _native_ml_dsa
except ImportError:  # pragma: no cover - depends on installed cryptography
    _native_ml_dsa = None

try:  # optional offline wheel; no import-time failure for legacy-only installs
    from dilithium_py.ml_dsa import ML_DSA_65 as _fallback_ml_dsa
except ImportError:  # pragma: no cover - exercised on minimal installations
    _fallback_ml_dsa = None


class SigningMigrationError(Exception):
    """Raised when a legacy signature cannot be safely migrated or verified."""


@dataclass(frozen=True)
class MLDSA65KeyPair:
    backend: str
    private_key: Any
    public_key: Any
    private_key_bytes: bytes
    public_key_bytes: bytes


def backend_info() -> dict[str, Any]:
    """Return the locally available signing backend without probing a network."""
    if _native_ml_dsa is not None:
        return {"algorithm": "ML-DSA-65", "backend": "cryptography-native", "available": True}
    if _fallback_ml_dsa is not None:
        return {"algorithm": "ML-DSA-65", "backend": "dilithium-py", "available": True}
    return {
        "algorithm": "ML-DSA-65",
        "backend": None,
        "available": False,
        "reason": "install an approved offline dilithium-py wheel or cryptography with ML-DSA support",
    }


def _b64e(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _b64d(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"), validate=True)


def _native_raw_private(key: Any) -> bytes:
    if hasattr(key, "private_bytes_raw"):
        return key.private_bytes_raw()
    return key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )


def _native_raw_public(key: Any) -> bytes:
    if hasattr(key, "public_bytes_raw"):
        return key.public_bytes_raw()
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def generate_ml_dsa65_keypair() -> MLDSA65KeyPair:
    """Generate a local ML-DSA-65 keypair using the available backend."""
    if _native_ml_dsa is not None:  # pragma: no cover - future cryptography path
        private = _native_ml_dsa.MLDSA65PrivateKey.generate()
        public = private.public_key()
        return MLDSA65KeyPair(
            "cryptography-native",
            private,
            public,
            _native_raw_private(private),
            _native_raw_public(public),
        )
    if _fallback_ml_dsa is not None:
        public, private = _fallback_ml_dsa.keygen()
        return MLDSA65KeyPair("dilithium-py", private, public, private, public)
    raise SigningMigrationError(backend_info()["reason"])


def _sign_pqc(keypair: MLDSA65KeyPair, message: bytes) -> bytes:
    if keypair.backend == "cryptography-native":  # pragma: no cover - future path
        return keypair.private_key.sign(message)
    if keypair.backend == "dilithium-py":
        return _fallback_ml_dsa.sign(keypair.private_key, message)
    raise SigningMigrationError(f"unsupported ML-DSA backend: {keypair.backend}")


def _verify_pqc(keypair: MLDSA65KeyPair, message: bytes, signature: bytes) -> bool:
    try:
        if keypair.backend == "cryptography-native":  # pragma: no cover - future path
            keypair.public_key.verify(signature, message)
            return True
        if keypair.backend == "dilithium-py":
            return bool(_fallback_ml_dsa.verify(keypair.public_key, message, signature))
    except (InvalidSignature, ValueError):
        return False
    raise SigningMigrationError(f"unsupported ML-DSA backend: {keypair.backend}")


def _ecdsa_private(private_pem: bytes):
    key = serialization.load_pem_private_key(private_pem, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise SigningMigrationError("expected an ECDSA P-256 private key")
    return key


def _ecdsa_public(public_pem: bytes):
    key = serialization.load_pem_public_key(public_pem)
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
        raise SigningMigrationError("expected an ECDSA P-256 public key")
    return key


def _ecdsa_sign(private_key: Any, message: bytes) -> bytes:
    return private_key.sign(message, ec.ECDSA(hashes.SHA256()))


def _ecdsa_verify(public_key: Any, message: bytes, signature: bytes) -> bool:
    try:
        public_key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


def _hybrid_pack(ecdsa_signature: bytes, pqc_signature: bytes) -> bytes:
    if len(ecdsa_signature) > 0xFFFF:
        raise SigningMigrationError("ECDSA signature is unexpectedly large")
    return len(ecdsa_signature).to_bytes(2, "big") + ecdsa_signature + pqc_signature


def _hybrid_unpack(value: bytes) -> tuple[bytes, bytes]:
    if len(value) < 2:
        raise SigningMigrationError("hybrid signature is truncated")
    ecdsa_len = int.from_bytes(value[:2], "big")
    if len(value) < 2 + ecdsa_len:
        raise SigningMigrationError("hybrid ECDSA component is truncated")
    return value[2:2 + ecdsa_len], value[2 + ecdsa_len:]


def migrate_ecdsa_signature(
    payload: bytes,
    ecdsa_private_pem: bytes,
    *,
    pqc_keypair: MLDSA65KeyPair | None = None,
    legacy_signature: bytes | None = None,
    mode: str = "hybrid",
) -> dict[str, Any]:
    """Verify an existing ECDSA signature and issue ML-DSA or hybrid output.

    A missing ``legacy_signature`` is treated as a legacy system that is
    re-signing the canonical payload during migration.  When supplied, it must
    verify before any PQC signature is emitted.
    """
    if mode not in {"ml-dsa-65", "hybrid"}:
        raise SigningMigrationError("mode must be 'ml-dsa-65' or 'hybrid'")
    private = _ecdsa_private(ecdsa_private_pem)
    public = private.public_key()
    ecdsa_signature = legacy_signature or _ecdsa_sign(private, payload)
    if not _ecdsa_verify(public, payload, ecdsa_signature):
        raise SigningMigrationError("legacy ECDSA-P256 signature rejected")

    pqc_keypair = pqc_keypair or generate_ml_dsa65_keypair()
    pqc_signature = _sign_pqc(pqc_keypair, payload)
    result: dict[str, Any] = {
        "format": "qmigrate-signature-migration/1",
        "message_sha256": hashlib.sha256(payload).hexdigest(),
        "mode": mode,
        "legacy": {
            "algorithm": "ECDSA-P256-SHA256",
            "signature_b64": _b64e(ecdsa_signature),
            "public_key_pem_b64": _b64e(
                public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
            ),
        },
        "pqc": {
            "algorithm": "ML-DSA-65",
            "backend": pqc_keypair.backend,
            "signature_b64": _b64e(pqc_signature),
            "public_key_b64": _b64e(pqc_keypair.public_key_bytes),
        },
    }
    if mode == "hybrid":
        result["hybrid"] = {
            "algorithm": "ECDSA-P256+ML-DSA-65",
            "signature_b64": _b64e(_hybrid_pack(ecdsa_signature, pqc_signature)),
            "verification_policy": "both-required",
        }
    return result


def verify_migrated_signature(
    payload: bytes,
    migrated: dict[str, Any],
    *,
    require_hybrid: bool = True,
) -> dict[str, Any]:
    """Verify all signatures in a migration record and return audit facts."""
    if migrated.get("format") != "qmigrate-signature-migration/1":
        raise SigningMigrationError("unsupported signature migration format")
    if migrated.get("message_sha256") != hashlib.sha256(payload).hexdigest():
        raise SigningMigrationError("payload hash does not match migration record")
    legacy = migrated.get("legacy", {})
    pqc = migrated.get("pqc", {})
    ecdsa_public = _ecdsa_public(_b64d(legacy["public_key_pem_b64"]))
    ecdsa_signature = _b64d(legacy["signature_b64"])
    pqc_public = _b64d(pqc["public_key_b64"])
    if _fallback_ml_dsa is not None and pqc.get("backend") == "dilithium-py":
        pqc_ok = bool(_fallback_ml_dsa.verify(pqc_public, payload, _b64d(pqc["signature_b64"])))
    elif _native_ml_dsa is not None and pqc.get("backend") == "cryptography-native":  # pragma: no cover
        public = _native_ml_dsa.MLDSA65PublicKey.from_public_bytes(pqc_public)
        try:
            public.verify(_b64d(pqc["signature_b64"]), payload)
            pqc_ok = True
        except InvalidSignature:
            pqc_ok = False
    else:
        raise SigningMigrationError("record backend is unavailable on this host")
    ecdsa_ok = _ecdsa_verify(ecdsa_public, payload, ecdsa_signature)
    hybrid_ok = None
    if migrated.get("mode") == "hybrid":
        packed = _b64d(migrated["hybrid"]["signature_b64"])
        hybrid_ecdsa, hybrid_pqc = _hybrid_unpack(packed)
        hybrid_ok = (
            _ecdsa_verify(ecdsa_public, payload, hybrid_ecdsa)
            and (
                bool(_fallback_ml_dsa.verify(pqc_public, payload, hybrid_pqc))
                if pqc.get("backend") == "dilithium-py" and _fallback_ml_dsa is not None
                else pqc_ok
            )
        )
    valid = ecdsa_ok and pqc_ok and (hybrid_ok if require_hybrid and hybrid_ok is not None else True)
    return {"ecdsa_valid": ecdsa_ok, "ml_dsa_valid": pqc_ok, "hybrid_valid": hybrid_ok, "valid": valid}


def _nearest_rank(values: list[float], quantile: float) -> float:
    if not values:
        raise ValueError("cannot calculate a quantile from no values")
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, int((len(ordered) * quantile + 0.999999999) - 1)))
    return ordered[index]


def benchmark_signature_overhead(
    payload: bytes,
    ecdsa_private_pem: bytes,
    *,
    iterations: int = 32,
) -> dict[str, Any]:
    """Measure signature sizes and local sign/verify latency overhead."""
    if iterations < 3:
        raise ValueError("iterations must be at least 3")
    pqc = generate_ml_dsa65_keypair()
    private = _ecdsa_private(ecdsa_private_pem)
    public = private.public_key()
    ecdsa_sign_times: list[float] = []
    ecdsa_verify_times: list[float] = []
    pqc_sign_times: list[float] = []
    pqc_verify_times: list[float] = []
    hybrid_verify_times: list[float] = []
    ecdsa_signature = _ecdsa_sign(private, payload)
    pqc_signature = _sign_pqc(pqc, payload)
    for _ in range(iterations):
        start = time.perf_counter_ns()
        current_ecdsa = _ecdsa_sign(private, payload)
        ecdsa_sign_times.append((time.perf_counter_ns() - start) / 1_000_000)
        start = time.perf_counter_ns()
        if not _ecdsa_verify(public, payload, current_ecdsa):
            raise SigningMigrationError("ECDSA self-check failed")
        ecdsa_verify_times.append((time.perf_counter_ns() - start) / 1_000_000)
        start = time.perf_counter_ns()
        current_pqc = _sign_pqc(pqc, payload)
        pqc_sign_times.append((time.perf_counter_ns() - start) / 1_000_000)
        start = time.perf_counter_ns()
        if not _verify_pqc(pqc, payload, current_pqc):
            raise SigningMigrationError("ML-DSA self-check failed")
        pqc_verify_times.append((time.perf_counter_ns() - start) / 1_000_000)
        packed = _hybrid_pack(ecdsa_signature, pqc_signature)
        start = time.perf_counter_ns()
        first, second = _hybrid_unpack(packed)
        if not _ecdsa_verify(public, payload, first) or not _verify_pqc(pqc, payload, second):
            raise SigningMigrationError("hybrid self-check failed")
        hybrid_verify_times.append((time.perf_counter_ns() - start) / 1_000_000)

    return {
        "backend": pqc.backend,
        "iterations": iterations,
        "signature_bytes": {
            "ecdsa_p256_der": len(ecdsa_signature),
            "ml_dsa_65": len(pqc_signature),
            "hybrid_packed": len(_hybrid_pack(ecdsa_signature, pqc_signature)),
        },
        "latency_ms": {
            "ecdsa_sign_p50": _nearest_rank(ecdsa_sign_times, 0.50),
            "ecdsa_verify_p50": _nearest_rank(ecdsa_verify_times, 0.50),
            "ecdsa_verify_p95": _nearest_rank(ecdsa_verify_times, 0.95),
            "ecdsa_verify_p99": _nearest_rank(ecdsa_verify_times, 0.99),
            "ml_dsa_sign_p50": _nearest_rank(pqc_sign_times, 0.50),
            "ml_dsa_verify_p50": _nearest_rank(pqc_verify_times, 0.50),
            "ml_dsa_verify_p95": _nearest_rank(pqc_verify_times, 0.95),
            "ml_dsa_verify_p99": _nearest_rank(pqc_verify_times, 0.99),
            "hybrid_verify_p50": _nearest_rank(hybrid_verify_times, 0.50),
            "hybrid_verify_p95": _nearest_rank(hybrid_verify_times, 0.95),
            "hybrid_verify_p99": _nearest_rank(hybrid_verify_times, 0.99),
            "ecdsa_sign_mean": statistics.fmean(ecdsa_sign_times),
            "ecdsa_verify_mean": statistics.fmean(ecdsa_verify_times),
            "ml_dsa_sign_mean": statistics.fmean(pqc_sign_times),
            "ml_dsa_verify_mean": statistics.fmean(pqc_verify_times),
            "hybrid_verify_mean": statistics.fmean(hybrid_verify_times),
        },
        "overhead": {
            "ml_dsa_signature_size_ratio_vs_ecdsa": len(pqc_signature) / len(ecdsa_signature),
            "hybrid_signature_size_ratio_vs_ecdsa": len(_hybrid_pack(ecdsa_signature, pqc_signature))
            / len(ecdsa_signature),
            "ml_dsa_verify_p50_ratio_vs_ecdsa": _nearest_rank(pqc_verify_times, 0.50)
            / _nearest_rank(ecdsa_verify_times, 0.50),
            "hybrid_verify_p50_ratio_vs_ecdsa": _nearest_rank(hybrid_verify_times, 0.50)
            / _nearest_rank(ecdsa_verify_times, 0.50),
        },
    }


def signature_record_json(record: dict[str, Any]) -> str:
    """Canonical JSON representation for an audit log or detached evidence."""
    return json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
