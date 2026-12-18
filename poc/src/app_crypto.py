"""Application-facing DB encryption SDK (offline) for Q-Migrate.

Usage from an application
-------------------------
    from src.app_crypto import DBCryptoService

    svc = DBCryptoService(key_manager)
    envelope = svc.encrypt_for_db("고객 메모", key_id="appdb-policy", aad="policy:123")
    row_json = json.dumps(envelope)          # store in DB TEXT/JSONB column
    plaintext = svc.decrypt_from_db(json.loads(row_json))

Module-level convenience (configure once at process start):
    import src.app_crypto as app_crypto
    app_crypto.configure_default_key_manager(key_manager)
    envelope = app_crypto.encrypt_for_db("...", key_id="appdb-policy", aad="...")
    plaintext = app_crypto.decrypt_from_db(envelope)

Envelope generations (auto-detected on read — "dual-read")
-----------------------------------------------------------
0-legacy           RSA-2048-OAEP wrapped DEK + AES-256-GCM payload (pre-PQC rows)
1 (hybrid)         X25519+ML-KEM-768 wrapped DEK + AES-256-GCM payload (transition rows)
1 (pqc)            ML-KEM-768 wrapped DEK + AES-256-GCM payload (new rows)

Header binding: the AES-GCM AAD covers ``fmt | key_id | key_version | suite |
caller_aad``, so tampering with the envelope metadata invalidates the tag.
"""
from __future__ import annotations

import base64
import datetime as dt
import json
import os
import uuid
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import envelope as env
from .key_manager import (
    ACTIVE,
    LocalKeyManager,
    KeyManagerError,
)
from .zeroize import zeroize

ENVELOPE_FMT = "qmigrate-db-envelope/1"
LEGACY_FMT = "qmigrate-db-envelope/0-legacy"
SUPPORTED_FMTS = (ENVELOPE_FMT, LEGACY_FMT)

GENERATION_LEGACY = "legacy-rsa2048"
GENERATION_HYBRID = "transition-x25519-mlkem768"
GENERATION_PQC = "pqc-mlkem768"


class DBCryptoError(Exception):
    pass


class UnsupportedEnvelopeError(DBCryptoError):
    pass


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:  # noqa: BLE001
        raise DBCryptoError(f"invalid base64 in envelope: {exc}") from exc


def _to_bytes(value: str | bytes | bytearray | None) -> bytes:
    if value is None:
        return b""
    if isinstance(value, str):
        return value.encode("utf-8")
    return bytes(value)


def _payload_aad(header: dict[str, Any], caller_aad_b64: str) -> bytes:
    """AAD binding envelope metadata + caller context to the AES-GCM tag."""
    parts = [
        b"qmigrate-db-envelope",
        str(header["fmt"]).encode("utf-8"),
        str(header["key_id"]).encode("utf-8"),
        f"v{int(header['key_version'])}".encode("utf-8"),
        str(header["suite"]).encode("utf-8"),
        caller_aad_b64.encode("ascii"),
    ]
    return b"|".join(parts)


def classify_envelope(envelope: dict[str, Any] | str) -> str:
    """Return which envelope generation a stored row belongs to (for dual-read)."""
    e = parse_envelope(envelope)
    fmt = e.get("fmt")
    suite = e.get("suite")
    if fmt == LEGACY_FMT or suite == env.SUITE_RSA2048:
        return GENERATION_LEGACY
    if fmt == ENVELOPE_FMT and suite == env.SUITE_HYBRID:
        return GENERATION_HYBRID
    if fmt == ENVELOPE_FMT and suite == env.SUITE_MLKEM768:
        return GENERATION_PQC
    raise UnsupportedEnvelopeError(f"unsupported envelope (fmt={fmt!r}, suite={suite!r})")


def parse_envelope(envelope: dict[str, Any] | str) -> dict[str, Any]:
    if isinstance(envelope, str):
        try:
            envelope = json.loads(envelope)
        except Exception as exc:  # noqa: BLE001
            raise DBCryptoError(f"envelope is not valid JSON: {exc}") from exc
    if not isinstance(envelope, dict):
        raise DBCryptoError("envelope must be a JSON object")
    required = ("fmt", "key_id", "key_version", "suite", "wrapped_dek_b64", "nonce_b64", "ciphertext_b64")
    missing = [k for k in required if k not in envelope]
    if missing:
        raise DBCryptoError(f"envelope missing required fields: {missing}")
    if envelope["fmt"] not in SUPPORTED_FMTS:
        raise UnsupportedEnvelopeError(f"unsupported envelope fmt: {envelope['fmt']!r}")
    try:
        int(envelope["key_version"])
    except Exception as exc:  # noqa: BLE001
        raise DBCryptoError(f"invalid key_version: {envelope['key_version']!r}") from exc
    return envelope


def envelope_to_json(envelope: dict[str, Any]) -> str:
    return json.dumps(envelope, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


class DBCryptoService:
    """DB field encryption service with rotation-safe dual-read decryption."""

    def __init__(self, key_manager: LocalKeyManager):
        self.km = key_manager

    # ---- write path ------------------------------------------------------
    def encrypt_for_db(
        self,
        plaintext: str | bytes | bytearray,
        key_id: str,
        aad: str | bytes | None = None,
    ) -> dict[str, Any]:
        """Encrypt a value for DB storage using the ACTIVE key version.

        PQC hybrid envelope: ML-KEM-768 / X25519+ML-KEM-768 wraps a fresh
        per-value DEK; AES-256-GCM encrypts the data. Envelope includes
        key_id, key_version, suite and algorithm metadata.
        """
        plaintext_bytes = _to_bytes(plaintext)
        version = self.km.active_version(key_id)
        entry = self.km.get_key(key_id, version)
        suite = entry["suite"]
        if suite not in env.PQC_SUITES:
            raise DBCryptoError(f"active key version {version} of {key_id} uses non-PQC suite {suite}")
        aad_b64 = _b64e(_to_bytes(aad))

        dek = bytearray(os.urandom(env.DEK_BYTES))
        try:
            wrap_version, wrapped = self.km.wrap_dek_for_key(key_id, dek, version=version)
            assert wrap_version == version
            header: dict[str, Any] = {
                "fmt": ENVELOPE_FMT,
                "envelope_id": "env-" + uuid.uuid4().hex[:16],
                "key_id": key_id,
                "key_version": version,
                "suite": suite,
                "algorithms": {
                    "data": "AES-256-GCM",
                    "key_wrap": env.suite_metadata(suite)["key_wrap"],
                    "dek_wrap_suite": suite,
                },
                "aad_b64": aad_b64,
                "wrapped_dek_b64": _b64e(wrapped),
                "nonce_b64": "",
                "ciphertext_b64": "",
                "plaintext_bytes": len(plaintext_bytes),
                "created_at": _utc_now(),
                "status": "active",
            }
            nonce = os.urandom(12)
            ct = AESGCM(bytes(dek)).encrypt(nonce, plaintext_bytes, _payload_aad(header, aad_b64))
            header["nonce_b64"] = _b64e(nonce)
            header["ciphertext_b64"] = _b64e(ct)
            return header
        finally:
            zeroize(dek)

    def simulate_legacy_write(
        self,
        plaintext: str | bytes,
        key_id: str,
        version: int,
        aad: str | bytes | None = None,
    ) -> dict[str, Any]:
        """Demo/test helper: build a legacy RSA-2048 envelope like pre-SDK rows.

        Production applications never call this; it exists so the PoC and tests
        can reproduce the historical generation that dual-read must support.
        """
        entry = self.km.get_key(key_id, version)
        if entry["suite"] != env.SUITE_RSA2048:
            raise DBCryptoError(f"key {key_id} v{version} is not a legacy RSA key")
        pub_b64 = entry["public_material"].get("rsa_public_pem_b64")
        if not pub_b64:
            raise DBCryptoError("legacy key entry has no public key")
        plaintext_bytes = _to_bytes(plaintext)
        aad_b64 = _b64e(_to_bytes(aad))
        dek = bytearray(os.urandom(env.DEK_BYTES))
        try:
            material = env.SuiteKeyMaterial(suite=env.SUITE_RSA2048, rsa_public_pem=base64.b64decode(pub_b64))
            wrapped = env.wrap_dek(env.SUITE_RSA2048, dek, material)
            header: dict[str, Any] = {
                "fmt": LEGACY_FMT,
                "envelope_id": "env-" + uuid.uuid4().hex[:16],
                "key_id": key_id,
                "key_version": version,
                "suite": env.SUITE_RSA2048,
                "algorithms": {"data": "AES-256-GCM", "key_wrap": "RSA-2048-OAEP-SHA256"},
                "aad_b64": aad_b64,
                "wrapped_dek_b64": _b64e(wrapped),
                "nonce_b64": "",
                "ciphertext_b64": "",
                "plaintext_bytes": len(plaintext_bytes),
                "created_at": _utc_now(),
                "status": "legacy",
            }
            nonce = os.urandom(12)
            ct = AESGCM(bytes(dek)).encrypt(nonce, plaintext_bytes, _payload_aad(header, aad_b64))
            header["nonce_b64"] = _b64e(nonce)
            header["ciphertext_b64"] = _b64e(ct)
            self.km.audit.append(
                "LEGACY_ENVELOPE_SIMULATED", key_id=key_id, version=version, envelope_id=header["envelope_id"]
            )
            return header
        finally:
            zeroize(dek)

    # ---- read path -------------------------------------------------------
    def decrypt_from_db(self, envelope: dict[str, Any] | str) -> bytes:
        """Decrypt a DB envelope of ANY supported generation (dual-read).

        The envelope header selects the key_id/version/suite; the exact key
        version is loaded from the keystore whether it is active or
        decrypt_only (rotated). Retired/destroyed keys fail cleanly.
        """
        env_dict = parse_envelope(envelope)
        generation = classify_envelope(env_dict)
        key_id = str(env_dict["key_id"])
        version = int(env_dict["key_version"])
        suite = str(env_dict["suite"])
        aad_b64 = str(env_dict.get("aad_b64", ""))
        try:
            entry = self.km.get_key(key_id, version)
        except KeyManagerError as exc:
            raise DBCryptoError(str(exc)) from exc
        if entry["suite"] != suite:
            raise DBCryptoError(
                f"envelope suite {suite!r} does not match suite {entry['suite']!r} of key {key_id} v{version}"
            )
        try:
            wrapped = _b64d(env_dict["wrapped_dek_b64"])
            dek = self.km.unwrap_dek_for_key(key_id, version, wrapped)
        except (env.EnvelopeError, KeyManagerError) as exc:
            raise DBCryptoError(f"dual-read unwrap failed ({generation}): {exc}") from exc
        try:
            nonce = _b64d(env_dict["nonce_b64"])
            ct = _b64d(env_dict["ciphertext_b64"])
            try:
                return AESGCM(bytes(dek)).decrypt(nonce, ct, _payload_aad(env_dict, aad_b64))
            except InvalidTag as exc:
                raise DBCryptoError("payload authentication failed (tampered or AAD mismatch)") from exc
        finally:
            zeroize(dek)

    # ---- crypto-shredding (row level) -----------------------------------
    def shred_for_db(self, envelope: dict[str, Any] | str, reason: str = "crypto-shredding") -> dict[str, Any]:
        """Zero out the wrapped DEK so the stored row becomes undecryptable.

        The ciphertext column is kept unchanged (audit/commitment) but without
        the wrapped DEK it cannot be decrypted. Logged to the audit chain.
        """
        env_dict = dict(parse_envelope(envelope))
        wrapped = _b64d(env_dict["wrapped_dek_b64"])
        buf = bytearray(wrapped)
        zeroize(buf)
        env_dict["wrapped_dek_b64"] = _b64e(bytes(buf))
        env_dict["status"] = "shredded"
        env_dict["shredded_at"] = _utc_now()
        env_dict["shred_reason"] = reason
        self.km.audit.append(
            "ROW_SHREDDED",
            key_id=env_dict["key_id"],
            version=int(env_dict["key_version"]),
            envelope_id=env_dict.get("envelope_id"),
            reason=reason,
        )
        return env_dict


# ---------------------------------------------------------------------------
# Module-level convenience API
# ---------------------------------------------------------------------------
_default_service: DBCryptoService | None = None


def configure_default_key_manager(key_manager: LocalKeyManager) -> None:
    """Bind the process-wide key manager used by the module-level functions."""
    global _default_service
    _default_service = DBCryptoService(key_manager)


def _service() -> DBCryptoService:
    if _default_service is None:
        raise DBCryptoError(
            "no default key manager configured; call configure_default_key_manager(km) "
            "or use DBCryptoService(km) directly"
        )
    return _default_service


def encrypt_for_db(plaintext: str | bytes, key_id: str, aad: str | bytes | None = None) -> dict[str, Any]:
    """Encrypt plaintext for DB storage with the active key version (hybrid envelope)."""
    return _service().encrypt_for_db(plaintext, key_id, aad=aad)


def decrypt_from_db(envelope: dict[str, Any] | str) -> bytes:
    """Decrypt a DB envelope, auto-detecting legacy / hybrid / PQC generations."""
    return _service().decrypt_from_db(envelope)


def shred_for_db(envelope: dict[str, Any] | str, reason: str = "crypto-shredding") -> dict[str, Any]:
    """Crypto-shred a stored row by zeroizing its wrapped DEK."""
    return _service().shred_for_db(envelope, reason=reason)
