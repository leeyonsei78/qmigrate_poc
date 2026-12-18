"""Approved-primitive reference implementation (no findings expected).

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
