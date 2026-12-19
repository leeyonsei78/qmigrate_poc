"""Stage 3 — PQC migration engine (Mode A DEK re-wrap / Mode B re-encrypt).

Mode A (envelope records, payload AES-256-GCM stays untouched):
    legacy wrapped DEK (RSA-2048-OAEP) --RSA unwrap--> DEK --ML-KEM-768 or
    X25519+ML-KEM-768 wrap--> new wrapped DEK. Payload ciphertext is copied
    byte-for-byte (no service interruption / no payload re-encryption).

Mode B (legacy direct-encrypted fields):
    legacy direct ciphertext (RSA-2048-OAEP) --RSA decrypt--> plaintext --
    fresh DEK + AES-256-GCM--> field ciphertext, DEK wrapped with ML-KEM-768.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import envelope as env
from .key_manager import LocalKeyManager, KeyManagerError
from .zeroize import zeroize

MODE_A_SCHEME_LABEL = "DEK re-wrap (payload unchanged)"
MODE_B_SCHEME_LABEL = "legacy direct field -> ML-KEM-768 + AES-256-GCM envelope"


class DecryptionError(Exception):
    """Raised when a migrated or legacy record fails authenticated decryption."""


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def mode_b_aad(record_id: str, field_name: str) -> bytes:
    """AAD binding for Mode B AES-256-GCM field ciphertext."""
    return f"qmigrate-mode-b|{record_id}|{field_name}".encode("utf-8")


class Migrator:
    def __init__(self, key_manager: LocalKeyManager, fixtures_dir: str | Path):
        self.km = key_manager
        self.fixtures_dir = Path(fixtures_dir)
        self._legacy_pem_cache: dict[str, bytes] = {}
        self._legacy_key_cache: dict[str, object] = {}

    # ---- legacy key access ----------------------------------------------
    def legacy_private_pem(self, record: dict[str, Any]) -> bytes:
        ref = record.get("legacy_key_ref")
        if not ref:
            raise ValueError(f"record {record.get('record_id')} has no legacy_key_ref")
        if ref not in self._legacy_pem_cache:
            path = (self.fixtures_dir / ref).resolve()
            if not path.is_file():
                raise FileNotFoundError(f"legacy key not found: {path}")
            self._legacy_pem_cache[ref] = path.read_bytes()
        return self._legacy_pem_cache[ref]

    def legacy_private_key(self, record: dict[str, Any]):
        """Parsed legacy RSA key cached per run (a KMS would hold the key, not re-parse PEM)."""
        ref = record.get("legacy_key_ref") or ""
        if ref not in self._legacy_key_cache:
            self._legacy_key_cache[ref] = env.load_rsa2048_private_key(self.legacy_private_pem(record))
        return self._legacy_key_cache[ref]

    def _decrypt_mode_b_plaintext(self, record: dict[str, Any], pem_or_key) -> bytearray:
        """Decrypt a direct RSA field, including chunked large-field fixtures.

        Legacy RSA-OAEP-2048 can carry only a small plaintext.  Real systems
        commonly split a direct field into RSA chunks, so the benchmark uses
        ``legacy_ciphertext_chunks_b64`` for records larger than that limit.
        The original single-ciphertext fixture format remains unchanged.
        """
        if record.get("legacy_ciphertext_chunks_b64") is not None:
            chunks = record["legacy_ciphertext_chunks_b64"]
            out = bytearray()
            try:
                for chunk in chunks:
                    part = env.rsa2048_oaep_decrypt_raw(env.b64d(chunk), pem_or_key)
                    out.extend(part)
                    zeroize(part)
                return out
            except Exception:
                zeroize(out)
                raise
        return env.rsa2048_oaep_decrypt_raw(env.b64d(record["legacy_ciphertext_b64"]), pem_or_key)

    # ---- migration -------------------------------------------------------
    def migrate_mode_a(
        self,
        record: dict[str, Any],
        key_id: str,
        *,
        audit: bool = True,
    ) -> dict[str, Any]:
        pem = self.legacy_private_key(record)
        legacy_wrapped = env.b64d(record["legacy_wrapped_dek_b64"])
        payload_ct = env.b64d(record["payload_ciphertext_b64"])
        dek = env.unwrap_dek_rsa2048(legacy_wrapped, pem)
        try:
            version, wrapped = self.km.wrap_dek_for_key(key_id, dek, audit=audit)
        finally:
            zeroize(dek)
        entry = self.km.get_key(key_id, version)
        payload_sha = hashlib.sha256(payload_ct).hexdigest()
        migrated = {
            "record_id": record["record_id"],
            "data_class": record.get("data_class"),
            "field_name": record.get("field_name"),
            "mode": "A",
            "legacy_scheme": record.get("legacy_scheme"),
            "migration": {
                "scheme": MODE_A_SCHEME_LABEL,
                "key_id": key_id,
                "key_version": version,
                "suite": entry["suite"],
                "migrated_at": _utc_now(),
            },
            "kem_suite": entry["suite"],
            "key_id": key_id,
            "key_version": version,
            "wrapped_dek_b64": env.b64e(wrapped),
            "payload_nonce_b64": record["payload_nonce_b64"],
            "payload_ciphertext_b64": record["payload_ciphertext_b64"],
            "payload_sha256": payload_sha,
            "payload_unchanged": True,
            "record_metadata": {
                "retention_years": record.get("retention_years"),
                "sensitivity": record.get("sensitivity"),
                "exposure": record.get("exposure"),
                "plaintext_bytes": record.get("plaintext_bytes"),
            },
        }
        return migrated

    def migrate_mode_b(
        self,
        record: dict[str, Any],
        key_id: str,
        *,
        audit: bool = True,
    ) -> dict[str, Any]:
        pem = self.legacy_private_key(record)
        plaintext = self._decrypt_mode_b_plaintext(record, pem)
        dek = bytearray(os.urandom(env.DEK_BYTES))
        try:
            aad = mode_b_aad(record["record_id"], record["field_name"])
            nonce = os.urandom(12)
            field_ct = AESGCM(bytes(dek)).encrypt(nonce, bytes(plaintext), aad)
            plaintext_sha = hashlib.sha256(bytes(plaintext)).hexdigest()
            plaintext_len = len(plaintext)
            version, wrapped = self.km.wrap_dek_for_key(key_id, dek, audit=audit)
        finally:
            zeroize(plaintext)
            zeroize(dek)
        entry = self.km.get_key(key_id, version)
        migrated = {
            "record_id": record["record_id"],
            "data_class": record.get("data_class"),
            "field_name": record.get("field_name"),
            "mode": "B",
            "legacy_scheme": record.get("legacy_scheme"),
            "migration": {
                "scheme": MODE_B_SCHEME_LABEL,
                "key_id": key_id,
                "key_version": version,
                "suite": entry["suite"],
                "migrated_at": _utc_now(),
            },
            "kem_suite": entry["suite"],
            "key_id": key_id,
            "key_version": version,
            "wrapped_dek_b64": env.b64e(wrapped),
            "field_nonce_b64": env.b64e(nonce),
            "field_ciphertext_b64": env.b64e(field_ct),
            "field_cipher": "AES-256-GCM",
            "field_aad_scheme": "qmigrate-mode-b|record_id|field_name",
            "plaintext_bytes": plaintext_len,
            "plaintext_sha256": plaintext_sha,
            "record_metadata": {
                "retention_years": record.get("retention_years"),
                "sensitivity": record.get("sensitivity"),
                "exposure": record.get("exposure"),
                "plaintext_bytes": record.get("plaintext_bytes"),
            },
        }
        return migrated

    def migrate_record(self, record: dict[str, Any], *, envelope_key_id: str, field_key_id: str, audit: bool = True) -> dict[str, Any]:
        mode = str(record["mode"]).upper()
        if mode == "A":
            return self.migrate_mode_a(record, envelope_key_id, audit=audit)
        if mode == "B":
            return self.migrate_mode_b(record, field_key_id, audit=audit)
        raise ValueError(f"unknown mode: {record['mode']}")


# ---------------------------------------------------------------------------
# Decryption helpers (used by verifier, benchmarks and tamper tests)
# ---------------------------------------------------------------------------
def decrypt_legacy_record(record: dict[str, Any], legacy_key) -> bytes:
    """Decrypt the original legacy record to obtain the baseline plaintext.

    ``legacy_key`` may be a PEM byte string or an already-parsed RSA private key.
    """
    mode = str(record["mode"]).upper()
    try:
        if mode == "A":
            wrapped = env.b64d(record["legacy_wrapped_dek_b64"])
            dek = env.unwrap_dek_rsa2048(wrapped, legacy_key)
            try:
                nonce = env.b64d(record["payload_nonce_b64"])
                ct = env.b64d(record["payload_ciphertext_b64"])
                return AESGCM(bytes(dek)).decrypt(nonce, ct, None)
            finally:
                zeroize(dek)
        if mode == "B":
            if record.get("legacy_ciphertext_chunks_b64") is not None:
                plain = bytearray()
                try:
                    for chunk in record["legacy_ciphertext_chunks_b64"]:
                        part = env.rsa2048_oaep_decrypt_raw(env.b64d(chunk), legacy_key)
                        plain.extend(part)
                        zeroize(part)
                    return bytes(plain)
                finally:
                    zeroize(plain)
            ct = env.b64d(record["legacy_ciphertext_b64"])
            plain = env.rsa2048_oaep_decrypt_raw(ct, legacy_key)
            return bytes(plain)
    except env.EnvelopeError as exc:
        raise DecryptionError(f"legacy decryption failed: {exc}") from exc
    except InvalidTag as exc:
        raise DecryptionError("legacy payload authentication failed") from exc
    raise ValueError(f"unknown mode: {record['mode']}")


def decrypt_migrated_record(
    migrated: dict[str, Any],
    km: LocalKeyManager,
    *,
    audit: bool = False,
) -> bytes:
    """Decrypt a migrated record using the version named in its header."""
    mode = str(migrated["mode"]).upper()
    key_id = migrated["key_id"]
    version = int(migrated["key_version"])
    try:
        wrapped = env.b64d(migrated["wrapped_dek_b64"])
        dek = km.unwrap_dek_for_key(key_id, version, wrapped, audit=audit)
    except (KeyManagerError, env.EnvelopeError) as exc:
        raise DecryptionError(f"DEK unwrap failed: {exc}") from exc
    try:
        if mode == "A":
            try:
                nonce = env.b64d(migrated["payload_nonce_b64"])
                ct = env.b64d(migrated["payload_ciphertext_b64"])
                return AESGCM(bytes(dek)).decrypt(nonce, ct, None)
            except InvalidTag as exc:
                raise DecryptionError("migrated payload authentication failed") from exc
        if mode == "B":
            try:
                nonce = env.b64d(migrated["field_nonce_b64"])
                ct = env.b64d(migrated["field_ciphertext_b64"])
                aad = mode_b_aad(migrated["record_id"], migrated["field_name"])
                return AESGCM(bytes(dek)).decrypt(nonce, ct, aad)
            except InvalidTag as exc:
                raise DecryptionError("migrated field authentication failed") from exc
    finally:
        zeroize(dek)
    raise ValueError(f"unknown mode: {migrated['mode']}")


def write_migrated_records(records: list[dict[str, Any]], path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"records": records}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return p
