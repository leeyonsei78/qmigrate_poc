"""Envelope primitives: DEK wrapping for RSA-2048 (legacy), ML-KEM-768 and
X25519+ML-KEM-768 (hybrid).

Wrapped-DEK wire formats (byte-exact, matching the companion manuscript's size table):
    ML-KEM-768        : kem_ct(1088) || nonce(12) || AES-256-GCM(wrap_key, DEK)(48)          = 1148 B
    X25519+ML-KEM-768 : eph_pub(32) || kem_ct(1088) || nonce(12) || AES-256-GCM(wrap)(48)   = 1180 B
    RSA-2048-OAEP     : RSA-OAEP-SHA256 ciphertext of the 32-byte DEK                       =  256 B

Key derivation:
    ML-KEM-768        : wrap_key = HKDF-SHA256(ikm = mlkem_ss, info = "qmigrate-dek-wrap-v1|ML-KEM-768")
    X25519+ML-KEM-768 : wrap_key = HKDF-SHA256(ikm = x25519_ss || mlkem_ss,
                                               info = "qmigrate-dek-wrap-v1|X25519+ML-KEM-768")
The wrapped DEK is encrypted with AES-256-GCM and the suite name as AAD, so a
key/suite swap fails authentication.
"""
from __future__ import annotations

import base64
import os
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import kem
from .zeroize import zeroize

SUITE_RSA2048 = "RSA-2048-OAEP"
SUITE_MLKEM768 = "ML-KEM-768"
SUITE_HYBRID = "X25519+ML-KEM-768"
PQC_SUITES = (SUITE_MLKEM768, SUITE_HYBRID)
ALL_SUITES = (SUITE_RSA2048, SUITE_MLKEM768, SUITE_HYBRID)

DEK_BYTES = 32
WRAP_NONCE_BYTES = 12
GCM_TAG_BYTES = 16
MLKEM_CT_BYTES = 1088
X25519_KEY_BYTES = 32

WRAPPED_DEK_SIZE = {
    SUITE_RSA2048: 256,
    SUITE_MLKEM768: MLKEM_CT_BYTES + WRAP_NONCE_BYTES + DEK_BYTES + GCM_TAG_BYTES,  # 1148
    SUITE_HYBRID: X25519_KEY_BYTES + MLKEM_CT_BYTES + WRAP_NONCE_BYTES + DEK_BYTES + GCM_TAG_BYTES,  # 1180
}

_HKDF_INFO = {
    SUITE_MLKEM768: b"qmigrate-dek-wrap-v1|ML-KEM-768",
    SUITE_HYBRID: b"qmigrate-dek-wrap-v1|X25519+ML-KEM-768",
}
_WRAP_AAD = {
    SUITE_MLKEM768: b"qmigrate:ML-KEM-768",
    SUITE_HYBRID: b"qmigrate:X25519+ML-KEM-768",
}


class EnvelopeError(Exception):
    """Raised when an envelope or wrapped DEK cannot be parsed or authenticated."""


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:  # noqa: BLE001
        raise EnvelopeError(f"invalid base64: {exc}") from exc


def hkdf_sha256(ikm: bytes, info: bytes, salt: bytes | None = None, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def suite_metadata(suite: str) -> dict[str, Any]:
    meta = {
        SUITE_RSA2048: {
            "suite": SUITE_RSA2048,
            "dek_cipher": "AES-256-GCM",
            "key_wrap": "RSA-2048-OAEP-SHA256",
            "quantum_safe": False,
            "status": "legacy",
        },
        SUITE_MLKEM768: {
            "suite": SUITE_MLKEM768,
            "dek_cipher": "AES-256-GCM",
            "key_wrap": "ML-KEM-768 (FIPS 203) + HKDF-SHA256 + AES-256-GCM key wrap",
            "quantum_safe": True,
            "status": "pqc",
        },
        SUITE_HYBRID: {
            "suite": SUITE_HYBRID,
            "dek_cipher": "AES-256-GCM",
            "key_wrap": "X25519 + ML-KEM-768 combiner (HKDF-SHA256) + AES-256-GCM key wrap",
            "quantum_safe": True,
            "status": "pqc-hybrid",
        },
    }
    if suite not in meta:
        raise EnvelopeError(f"unknown suite: {suite}")
    return meta[suite]


@dataclass(frozen=True)
class SuiteKeyMaterial:
    suite: str
    backend: str | None = None
    mlkem_public_key: bytes | None = None
    mlkem_private_key: bytes | None = None
    x25519_public_key: bytes | None = None
    x25519_private_key: bytes | None = None
    rsa_public_pem: bytes | None = None
    rsa_private_pem: bytes | None = None

    # ---- serialization ---------------------------------------------------
    @staticmethod
    def _b64opt(v: bytes | None) -> str | None:
        return b64e(v) if v is not None else None

    def public_material(self) -> dict[str, Any]:
        d: dict[str, Any] = {"suite": self.suite}
        if self.mlkem_public_key is not None:
            d["mlkem_public_key_b64"] = b64e(self.mlkem_public_key)
        if self.x25519_public_key is not None:
            d["x25519_public_key_b64"] = b64e(self.x25519_public_key)
        if self.rsa_public_pem is not None:
            d["rsa_public_pem_b64"] = b64e(self.rsa_public_pem)
        return d

    def private_material(self) -> dict[str, Any]:
        """Secret material. Callers must seal or zeroize the serialized copy."""
        d: dict[str, Any] = {"suite": self.suite, "backend": self.backend}
        if self.mlkem_private_key is not None:
            d["mlkem_private_key_b64"] = b64e(self.mlkem_private_key)
        if self.x25519_private_key is not None:
            d["x25519_private_key_b64"] = b64e(self.x25519_private_key)
        if self.rsa_private_pem is not None:
            d["rsa_private_pem_b64"] = b64e(self.rsa_private_pem)
        return d

    @classmethod
    def from_private_material(cls, d: dict[str, Any], public: dict[str, Any] | None = None) -> "SuiteKeyMaterial":
        public = public or {}
        return cls(
            suite=d["suite"],
            backend=d.get("backend"),
            mlkem_public_key=b64d(public["mlkem_public_key_b64"]) if public.get("mlkem_public_key_b64") else None,
            mlkem_private_key=b64d(d["mlkem_private_key_b64"]) if d.get("mlkem_private_key_b64") else None,
            x25519_public_key=b64d(public["x25519_public_key_b64"]) if public.get("x25519_public_key_b64") else None,
            x25519_private_key=b64d(d["x25519_private_key_b64"]) if d.get("x25519_private_key_b64") else None,
            rsa_public_pem=b64d(public["rsa_public_pem_b64"]) if public.get("rsa_public_pem_b64") else None,
            rsa_private_pem=b64d(d["rsa_private_pem_b64"]) if d.get("rsa_private_pem_b64") else None,
        )


def generate_suite_keypair(suite: str) -> SuiteKeyMaterial:
    """Generate a fresh keypair for a PQC suite (ML-KEM-768 or hybrid)."""
    if suite == SUITE_MLKEM768:
        km = kem.mlkem768_keygen()
        return SuiteKeyMaterial(
            suite=suite,
            backend=km.backend,
            mlkem_public_key=km.public_key,
            mlkem_private_key=km.private_key,
        )
    if suite == SUITE_HYBRID:
        km = kem.mlkem768_keygen()
        x_priv = X25519PrivateKey.generate()
        return SuiteKeyMaterial(
            suite=suite,
            backend=km.backend,
            mlkem_public_key=km.public_key,
            mlkem_private_key=km.private_key,
            x25519_public_key=x_priv.public_key().public_bytes_raw(),
            x25519_private_key=x_priv.private_bytes_raw(),
        )
    raise EnvelopeError(f"keypair generation is only defined for PQC suites, got {suite}")


def legacy_rsa_material_from_pem(private_pem: bytes, public_pem: bytes | None = None) -> SuiteKeyMaterial:
    """Wrap an existing RSA-2048 private key (PEM) as a legacy suite key entry."""
    private_key = serialization.load_pem_private_key(private_pem, password=None)
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise EnvelopeError("legacy key is not an RSA private key")
    if public_pem is None:
        public_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    return SuiteKeyMaterial(
        suite=SUITE_RSA2048,
        rsa_public_pem=public_pem,
        rsa_private_pem=private_pem,
    )


# ---------------------------------------------------------------------------
# RSA-2048-OAEP (legacy)
# ---------------------------------------------------------------------------
def _oaep_sha256() -> padding.OAEP:
    return padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def wrap_dek_rsa2048(dek: bytes, public_pem: bytes) -> bytes:
    pub = serialization.load_pem_public_key(public_pem)
    if not isinstance(pub, rsa.RSAPublicKey):
        raise EnvelopeError("RSA public key expected")
    return pub.encrypt(bytes(dek), _oaep_sha256())


def load_rsa2048_private_key(private_pem: bytes):
    """Parse a legacy RSA-2048 private key PEM once (expensive; cache per run)."""
    try:
        priv = serialization.load_pem_private_key(private_pem, password=None)
    except Exception as exc:  # noqa: BLE001
        raise EnvelopeError(f"RSA private key parse failed: {exc.__class__.__name__}") from exc
    if not isinstance(priv, rsa.RSAPrivateKey):
        raise EnvelopeError("RSA private key expected")
    return priv


def rsa2048_oaep_decrypt_with_key(wrapped: bytes, priv) -> bytearray:
    """RSA-2048-OAEP-SHA256 decrypt with an already-loaded private key object."""
    try:
        plain = priv.decrypt(wrapped, _oaep_sha256())
    except Exception as exc:  # noqa: BLE001
        raise EnvelopeError(f"RSA-OAEP decrypt failed: {exc.__class__.__name__}") from exc
    return bytearray(plain)


def rsa2048_oaep_decrypt_raw(wrapped: bytes, private_pem: bytes | object) -> bytearray:
    """RSA-2048-OAEP-SHA256 decrypt without the 32-byte DEK length assumption.

    Accepts either a PEM byte string or an already-loaded RSA private key.
    """
    if isinstance(private_pem, (bytes, bytearray)):
        priv = load_rsa2048_private_key(bytes(private_pem))
    else:
        priv = private_pem
    return rsa2048_oaep_decrypt_with_key(wrapped, priv)


def unwrap_dek_rsa2048(wrapped: bytes, private_pem: bytes | object) -> bytearray:
    dek = rsa2048_oaep_decrypt_raw(wrapped, private_pem)
    if len(dek) != DEK_BYTES:
        zeroize(dek)
        raise EnvelopeError(f"unexpected DEK length {len(dek)}")
    return dek


# ---------------------------------------------------------------------------
# ML-KEM-768 / Hybrid
# ---------------------------------------------------------------------------
def wrap_dek(suite: str, dek: bytes, mat: SuiteKeyMaterial) -> bytes:
    """Wrap a 32-byte DEK with the given PQC suite. The DEK is not modified."""
    dek = bytes(dek)
    if len(dek) != DEK_BYTES:
        raise EnvelopeError(f"DEK must be {DEK_BYTES} bytes, got {len(dek)}")

    if suite == SUITE_MLKEM768:
        if mat.mlkem_public_key is None:
            raise EnvelopeError("ML-KEM-768 public key missing")
        ss, kem_ct = kem.mlkem768_encapsulate(mat.mlkem_public_key)
        nonce = os.urandom(WRAP_NONCE_BYTES)
        wrap_key = hkdf_sha256(ss, _HKDF_INFO[suite])
        wrapped = AESGCM(wrap_key).encrypt(nonce, dek, _WRAP_AAD[suite])
        blob = kem_ct + nonce + wrapped
        assert len(blob) == WRAPPED_DEK_SIZE[suite]
        return blob

    if suite == SUITE_HYBRID:
        if mat.mlkem_public_key is None or mat.x25519_public_key is None:
            raise EnvelopeError("hybrid public key material missing")
        eph = X25519PrivateKey.generate()
        eph_pub = eph.public_key().public_bytes_raw()
        x_ss = eph.exchange(X25519PublicKey.from_public_bytes(mat.x25519_public_key))
        m_ss, kem_ct = kem.mlkem768_encapsulate(mat.mlkem_public_key)
        nonce = os.urandom(WRAP_NONCE_BYTES)
        wrap_key = hkdf_sha256(x_ss + m_ss, _HKDF_INFO[suite])
        wrapped = AESGCM(wrap_key).encrypt(nonce, dek, _WRAP_AAD[suite])
        blob = eph_pub + kem_ct + nonce + wrapped
        assert len(blob) == WRAPPED_DEK_SIZE[suite]
        return blob

    if suite == SUITE_RSA2048:
        if mat.rsa_public_pem is None:
            raise EnvelopeError("RSA public PEM missing")
        blob = wrap_dek_rsa2048(dek, mat.rsa_public_pem)
        return blob

    raise EnvelopeError(f"unknown suite: {suite}")


def unwrap_dek(suite: str, wrapped: bytes, mat: SuiteKeyMaterial) -> bytearray:
    """Unwrap a DEK. Returns a mutable bytearray that the caller must zeroize."""
    expected = WRAPPED_DEK_SIZE.get(suite)
    if expected is None:
        raise EnvelopeError(f"unknown suite: {suite}")

    if suite == SUITE_RSA2048:
        if mat.rsa_private_pem is None:
            raise EnvelopeError("RSA private PEM missing")
        return unwrap_dek_rsa2048(wrapped, mat.rsa_private_pem)

    if len(wrapped) != expected:
        raise EnvelopeError(f"{suite} wrapped DEK must be {expected} bytes, got {len(wrapped)}")

    if suite == SUITE_MLKEM768:
        kem_ct = wrapped[:MLKEM_CT_BYTES]
        nonce = wrapped[MLKEM_CT_BYTES:MLKEM_CT_BYTES + WRAP_NONCE_BYTES]
        ct = wrapped[MLKEM_CT_BYTES + WRAP_NONCE_BYTES:]
        try:
            if mat.mlkem_private_key is None:
                raise EnvelopeError("ML-KEM-768 private key missing")
            ss = kem.mlkem768_decapsulate(mat.mlkem_private_key, kem_ct)
            wrap_key = hkdf_sha256(ss, _HKDF_INFO[suite])
            dek = AESGCM(wrap_key).decrypt(nonce, ct, _WRAP_AAD[suite])
        except EnvelopeError:
            raise
        except (InvalidTag, ValueError) as exc:
            raise EnvelopeError(f"ML-KEM-768 DEK unwrap failed: {exc.__class__.__name__}") from exc
        if len(dek) != DEK_BYTES:
            raise EnvelopeError("unexpected DEK length")
        return bytearray(dek)

    # hybrid
    eph_pub = wrapped[:X25519_KEY_BYTES]
    kem_ct = wrapped[X25519_KEY_BYTES:X25519_KEY_BYTES + MLKEM_CT_BYTES]
    off = X25519_KEY_BYTES + MLKEM_CT_BYTES
    nonce = wrapped[off:off + WRAP_NONCE_BYTES]
    ct = wrapped[off + WRAP_NONCE_BYTES:]
    try:
        if mat.mlkem_private_key is None or mat.x25519_private_key is None:
            raise EnvelopeError("hybrid private key material missing")
        x_priv = X25519PrivateKey.from_private_bytes(mat.x25519_private_key)
        x_ss = x_priv.exchange(X25519PublicKey.from_public_bytes(eph_pub))
        m_ss = kem.mlkem768_decapsulate(mat.mlkem_private_key, kem_ct)
        wrap_key = hkdf_sha256(x_ss + m_ss, _HKDF_INFO[suite])
        dek = AESGCM(wrap_key).decrypt(nonce, ct, _WRAP_AAD[suite])
    except EnvelopeError:
        raise
    except (InvalidTag, ValueError) as exc:
        raise EnvelopeError(f"hybrid DEK unwrap failed: {exc.__class__.__name__}") from exc
    if len(dek) != DEK_BYTES:
        raise EnvelopeError("unexpected DEK length")
    return bytearray(dek)


def key_material_sizes(mat: SuiteKeyMaterial) -> dict[str, int | None]:
    """Raw key sizes in bytes for reporting."""
    return {
        "public_key_bytes": (
            len(mat.mlkem_public_key) + (len(mat.x25519_public_key) if mat.x25519_public_key else 0)
            if mat.mlkem_public_key is not None
            else (len(mat.rsa_public_pem) if mat.rsa_public_pem else None)
        ),
        "private_key_bytes": (
            len(mat.mlkem_private_key) + (len(mat.x25519_private_key) if mat.x25519_private_key else 0)
            if mat.mlkem_private_key is not None
            else (len(mat.rsa_private_pem) if mat.rsa_private_pem else None)
        ),
    }
