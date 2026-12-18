"""Legacy claim-field crypto helpers (synthetic fixture for the Q-Migrate CBOM scanner PoC).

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
