#!/usr/bin/env python3
"""Generate the synthetic fixture set for the Q-Migrate PoC.

Everything produced here is SYNTHETIC test data. No real customer, policy,
claim, certificate key or credential is included. The RSA/ECDSA keys under
``fixtures/keys`` are test-only keys committed alongside the fixtures so the
PoC can run fully offline and deterministically.

Usage (from the poc/ directory):
    python3 fixtures/generate_fixtures.py

The SHA-1 legacy certificate is created with the local ``openssl`` CLI because
the ``cryptography`` library refuses to sign certificates with SHA-1. The
generated PEM is saved into ``fixtures/certs``; the runtime PoC never calls
OpenSSL directly and never needs network access.
"""
from __future__ import annotations

import base64
import datetime as dt
import json
import os
import subprocess
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID

HERE = Path(__file__).resolve().parent
NOW = dt.datetime(2026, 12, 19, 0, 0, 0, tzinfo=dt.timezone.utc)


# --------------------------------------------------------------------------
# 1. Legacy source code fixtures
# --------------------------------------------------------------------------
INSURANCE_CLAIM_CRYPTO = '''"""Legacy claim-field crypto helpers (synthetic fixture for the Q-Migrate CBOM scanner PoC).

WARNING: This file is intentionally insecure sample code. Do not use in production.
"""
import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def generate_policy_wrapping_key():
    """Create the RSA key that wraps per-record DEKs."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def wrap_dek_legacy(public_key, dek: bytes) -> bytes:
    return public_key.encrypt(
        dek,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def legacy_cbc_encrypt(key_16: bytes, iv: bytes, data: bytes) -> bytes:
    """Legacy field-level encryption using a 16-byte key in CBC mode (AES-128-CBC)."""
    cipher = Cipher(algorithms.AES(key_16), modes.CBC(iv))
    encryptor = cipher.encryptor()
    return encryptor.update(data) + encryptor.finalize()


def legacy_claim_fingerprint(record_bytes: bytes) -> str:
    """Old audit fingerprint built on SHA-1."""
    return hashlib.sha1(record_bytes).hexdigest()
'''

POLICY_ENROLLMENT_SERVICE = '''"""Legacy policy-enrollment signing service (synthetic fixture).

WARNING: Intentionally weak key generation for the CBOM scanner PoC.
"""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


def generate_enrollment_signing_key():
    """ECDSA signing key on the P-256 curve."""
    return ec.generate_private_key(ec.SECP256R1())


def sign_enrollment(payload: bytes, private_key) -> bytes:
    return private_key.sign(payload, ec.ECDSA(hashes.SHA256()))


def verify_enrollment(payload: bytes, signature: bytes, public_key) -> None:
    public_key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
'''

SECURE_REFERENCE_IMPL = '''"""Approved-primitive reference implementation (no findings expected).

Uses AES-256-GCM, SHA-256 and ML-KEM-768 only.
"""
import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def sha256_digest(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def aes256_gcm_encrypt(key_32: bytes, nonce: bytes, data: bytes, aad: bytes) -> bytes:
    return AESGCM(key_32).encrypt(nonce, data, aad)


def derive_wrap_key(shared_secret: bytes) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"qmigrate-reference",
    )
    return hkdf.derive(shared_secret)


def generate_ml_kem_768_key():
    return mlkem.MLKEM768PrivateKey.generate()
'''


# --------------------------------------------------------------------------
# 2. Config fixtures
# --------------------------------------------------------------------------
APPLICATION_YML = '''# Synthetic legacy insurance core configuration (CBOM scanner fixture)
application:
  name: insurance-policy-core
  profile: legacy-2024

crypto:
  field_encryption: AES-128-CBC
  key_wrap: RSA-2048-OAEP
  token_signing: ECDSA-P256-SHA256
  audit_checksum: MD5
  password_kdf: PBKDF2-HMAC-SHA1
  session_encryption: AES-256-GCM
  policy_digest: SHA-256
  future_kem: ML-KEM-768

tls:
  min_version: TLSv1.2
  certificate_ref: certs/legacy_rsa2048_sha1_tls.pem
'''

CRYPTO_POLICY_JSON = {
    "profile": "legacy-fin-tls-2024",
    "tls": {
        "min_version": "TLSv1.2",
        "cipher_suites": [
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
            "TLS_RSA_WITH_AES_128_CBC_SHA256",
            "TLS_AES_256_GCM_SHA384",
        ],
        "certificate": "certs/legacy_rsa2048_sha1_tls.pem",
        "signature_algorithm": "SHA1withRSA",
    },
    "backup": {
        "algorithm": "AES-128-CBC",
        "key_rotation_days": 365,
    },
    "key_wrap": {
        "kem": "RSA-2048-OAEP",
    },
    "audit": {
        "checksum": "MD5",
        "digest": "SHA-256",
    },
}

# --------------------------------------------------------------------------
# 3. DB schema fixture
# --------------------------------------------------------------------------
SCHEMA_SQL = '''-- Synthetic legacy insurance schema (CBOM scanner fixture)
-- Column-level crypto annotations follow the legacy COMMENT convention.

CREATE TABLE policy_master (
  policy_no          VARCHAR(20) PRIMARY KEY,
  customer_name      VARCHAR(100) NOT NULL,
  customer_rrn       VARBINARY(256) COMMENT 'ENC:AES-128-CBC',
  bank_account       VARBINARY(256) COMMENT 'ENC:AES-128-CBC',
  policy_signature   VARBINARY(1024) COMMENT 'SIGN:ECDSA-P256-SHA256',
  document_digest    CHAR(40) COMMENT 'HASH:SHA-1',
  enrolled_at        TIMESTAMP NOT NULL
);

CREATE TABLE claim_history (
  claim_id           BIGINT PRIMARY KEY,
  policy_no          VARCHAR(20) NOT NULL,
  claim_amount       DECIMAL(18, 0),
  medical_note       VARBINARY(4096) COMMENT 'ENC:AES-128-CBC',
  patient_rrn        VARBINARY(512) COMMENT 'ENC-RSA:RSA-2048-OAEP',
  audit_checksum     CHAR(32) COMMENT 'HASH:MD5',
  filed_at           TIMESTAMP NOT NULL
);
'''


# --------------------------------------------------------------------------
# 4. Record fixtures (synthetic insurance data)
# --------------------------------------------------------------------------
MODE_A_RECORDS = [
    # record_id, data_class, field_name, retention_years, sensitivity, exposure,
    # plaintext_bytes, created_at
    ("POL-2019-000412", "보험계약(청약·계약서)", "policy_document", 30, "high", "external", 2048, "2019-03-14"),
    ("POL-2016-003118", "보험계약(수익자·건강정보)", "beneficiary_health_note", 30, "high", "partner", 4096, "2016-07-22"),
    ("POL-2025-000903", "보험계약(일반)", "policy_summary", 30, "medium", "internal", 1536, "2025-01-09"),
    ("PAY-2024-001022", "결제·이체기록", "payment_detail", 5, "medium", "external", 768, "2024-05-30"),
    ("AGT-2025-000233", "감사로그(접속기록)", "access_audit_log", 5, "low", "internal", 1024, "2025-02-18"),
    ("MKT-2024-000587", "마케팅 동의·이벤트", "marketing_consent", 3, "low", "external", 512, "2024-09-02"),
]

MODE_B_RECORDS = [
    # record_id, data_class, field_name, plaintext (synthetic), retention_years,
    # sensitivity, exposure, created_at
    ("POL-2023-001775", "보험계약(고객 식별정보)", "customer_rrn", "000101-0000001", 30, "high", "external", "2023-04-11"),
    ("CLM-2024-005512", "청구(진료·의료정보)", "patient_rrn", "000202-0000002", 10, "high", "internal", "2024-02-05"),
    ("CLM-2021-002907", "청구(계좌·지급정보)", "bank_account", "000-000-000001", 10, "high", "internal", "2021-11-16"),
]


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _oaep_sha256():
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def _pem_private(key) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _pem_public(key) -> bytes:
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _make_plaintext(record_id: str, data_class: str, target_bytes: int) -> bytes:
    seed = (
        f"합성 보험 기록 | record_id={record_id} | 구분={data_class} | "
        "이 문서는 Q-Migrate PoC 테스트용 합성 데이터이며 실제 고객 정보가 아니다. "
        "계약번호·성명·담보·보험금·청구내역은 모두 가상의 값이다. "
    ).encode("utf-8")
    raw = seed
    while len(raw) < target_bytes:
        raw += seed
    return raw[:target_bytes]


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _cert_pem(subject_cn: str, key, sign_hash) -> bytes:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - dt.timedelta(days=30))
        .not_valid_after(NOW + dt.timedelta(days=3650))
        .sign(key, sign_hash)
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def _sha1_cert_with_openssl(subject_cn: str) -> bytes:
    """Create a legacy RSA-2048 certificate with a SHA-1 signature via openssl CLI."""
    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = Path(tmp)
        key_path = tmpdir / "key.pem"
        cert_path = tmpdir / "cert.pem"
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-sha1", "-days", "3650", "-subj", f"/CN={subject_cn}",
                "-keyout", str(key_path), "-out", str(cert_path),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        return cert_path.read_bytes()


def main() -> None:
    # --- code ---
    _write(HERE / "legacy_code" / "insurance_claim_crypto.py", INSURANCE_CLAIM_CRYPTO)
    _write(HERE / "legacy_code" / "policy_enrollment_service.py", POLICY_ENROLLMENT_SERVICE)
    _write(HERE / "legacy_code" / "secure_reference_impl.py", SECURE_REFERENCE_IMPL)

    # --- config ---
    _write(HERE / "config" / "application.yml", APPLICATION_YML)
    _write(
        HERE / "config" / "crypto_policy.json",
        json.dumps(CRYPTO_POLICY_JSON, ensure_ascii=False, indent=2) + "\n",
    )

    # --- db schema ---
    _write(HERE / "db" / "schema.sql", SCHEMA_SQL)

    # --- keys (TEST ONLY) ---
    envelope_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    field_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ecdsa_key = ec.generate_private_key(ec.SECP256R1())

    _write_bytes(HERE / "keys" / "legacy_rsa2048_envelope_private.pem", _pem_private(envelope_key))
    _write_bytes(HERE / "keys" / "legacy_rsa2048_field_private.pem", _pem_private(field_key))
    _write_bytes(HERE / "keys" / "legacy_ecdsa_p256_private.pem", _pem_private(ecdsa_key))
    _write_bytes(HERE / "keys" / "legacy_rsa2048_envelope_public.pem", _pem_public(envelope_key))
    _write_bytes(HERE / "keys" / "legacy_rsa2048_field_public.pem", _pem_public(field_key))
    _write_bytes(HERE / "keys" / "legacy_ecdsa_p256_public.pem", _pem_public(ecdsa_key))

    # --- certificates (self-signed, synthetic) ---
    tls_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    signing_key = ec.generate_private_key(ec.SECP256R1())
    _write_bytes(
        HERE / "certs" / "legacy_rsa2048_tls.pem",
        _cert_pem("legacy-insurance-core.example.internal", tls_key, hashes.SHA256()),
    )
    _write_bytes(
        HERE / "certs" / "legacy_ecdsa_p256_signing.pem",
        _cert_pem("legacy-policy-signing.example.internal", signing_key, hashes.SHA256()),
    )
    _write_bytes(
        HERE / "certs" / "legacy_rsa2048_sha1_tls.pem",
        _sha1_cert_with_openssl("legacy-vpn-gateway.example.internal"),
    )

    # --- Mode A envelope records ---
    envelope_public = envelope_key.public_key()
    mode_a_out = []
    for (rid, data_class, field_name, retention, sensitivity, exposure,
         plaintext_bytes, created_at) in MODE_A_RECORDS:
        plaintext = _make_plaintext(rid, data_class, plaintext_bytes)
        dek = os.urandom(32)
        nonce = os.urandom(12)
        payload_ct = AESGCM(dek).encrypt(nonce, plaintext, None)
        wrapped_dek = envelope_public.encrypt(dek, _oaep_sha256())
        mode_a_out.append(
            {
                "record_id": rid,
                "data_class": data_class,
                "field_name": field_name,
                "mode": "A",
                "legacy_scheme": "RSA-2048-OAEP + AES-256-GCM",
                "payload_cipher": "AES-256-GCM",
                "retention_years": retention,
                "sensitivity": sensitivity,
                "exposure": exposure,
                "plaintext_bytes": plaintext_bytes,
                "created_at": created_at,
                "legacy_key_ref": "keys/legacy_rsa2048_envelope_private.pem",
                "payload_nonce_b64": _b64(nonce),
                "payload_ciphertext_b64": _b64(payload_ct),
                "legacy_wrapped_dek_b64": _b64(wrapped_dek),
            }
        )
    envelope_doc = {
        "dataset": "synthetic-envelope-records",
        "synthetic": True,
        "note": "All values are synthetic test data. No real customer information is included.",
        "record_count": len(mode_a_out),
        "records": mode_a_out,
    }
    _write(
        HERE / "db" / "envelope_records.json",
        json.dumps(envelope_doc, ensure_ascii=False, indent=2) + "\n",
    )

    # --- Mode B direct-field records ---
    field_public = field_key.public_key()
    mode_b_out = []
    for (rid, data_class, field_name, plaintext_text, retention, sensitivity,
         exposure, created_at) in MODE_B_RECORDS:
        plaintext = plaintext_text.encode("utf-8")
        ct = field_public.encrypt(plaintext, _oaep_sha256())
        mode_b_out.append(
            {
                "record_id": rid,
                "data_class": data_class,
                "field_name": field_name,
                "mode": "B",
                "legacy_scheme": "RSA-2048-OAEP direct",
                "field_cipher": "RSA-OAEP-SHA256 (direct field encryption)",
                "retention_years": retention,
                "sensitivity": sensitivity,
                "exposure": exposure,
                "plaintext_bytes": len(plaintext),
                "created_at": created_at,
                "legacy_key_ref": "keys/legacy_rsa2048_field_private.pem",
                "legacy_ciphertext_b64": _b64(ct),
            }
        )
    direct_doc = {
        "dataset": "synthetic-direct-field-records",
        "synthetic": True,
        "note": "All values are synthetic test data. No real customer information is included.",
        "record_count": len(mode_b_out),
        "records": mode_b_out,
    }
    _write(
        HERE / "db" / "direct_field_records.json",
        json.dumps(direct_doc, ensure_ascii=False, indent=2) + "\n",
    )

    print(f"Fixtures written to {HERE}")
    print(f"  Mode A envelope records: {len(mode_a_out)}")
    print(f"  Mode B direct-field records: {len(mode_b_out)}")


if __name__ == "__main__":
    main()
