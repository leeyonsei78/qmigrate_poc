"""ML-KEM-768 backend wrapper.

Prefers the native ML-KEM-768 implementation shipped with ``cryptography``
(OpenSSL backend). Falls back to the pure-Python ``kyber-py`` package when the
native class is unavailable. Both backends are fully offline.

Sizes (FIPS 203 ML-KEM-768):
    encapsulation key (public): 1184 bytes
    decapsulation key (private):  64-byte seed in ``cryptography`` / 2400-byte
                                  expanded key in ``kyber-py``
    ciphertext:                 1088 bytes
    shared secret:                32 bytes
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class MLKEMKeyMaterial:
    backend: str
    public_key: bytes
    private_key: bytes


def _native_available() -> bool:
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem  # noqa: F401
        return hasattr(mlkem, "MLKEM768PrivateKey")
    except Exception:
        return False


def _kyber_py_available() -> bool:
    try:
        from kyber_py.ml_kem import ML_KEM_768  # noqa: F401
        return True
    except Exception:
        return False


def _select_backend() -> str:
    requested = os.environ.get("QMIGRATE_KEM_BACKEND", "auto").strip().lower()
    if requested == "native":
        if not _native_available():
            raise RuntimeError("QMIGRATE_KEM_BACKEND=native but cryptography ML-KEM-768 is unavailable")
        return "cryptography-native"
    if requested == "kyber":
        if not _kyber_py_available():
            raise RuntimeError("QMIGRATE_KEM_BACKEND=kyber but kyber-py is unavailable")
        return "kyber-py"
    if _native_available():
        return "cryptography-native"
    if _kyber_py_available():
        return "kyber-py"
    raise RuntimeError("No ML-KEM-768 backend available (need cryptography with MLKEM768 or kyber-py)")


def backend_info() -> dict[str, Any]:
    backend = _select_backend()
    info: dict[str, Any] = {"backend": backend}
    try:
        import cryptography
        info["cryptography_version"] = cryptography.__version__
    except Exception:  # pragma: no cover
        pass
    if backend == "kyber-py":
        try:
            import importlib.metadata as md
            info["kyber_py_version"] = md.version("kyber-py")
        except Exception:  # pragma: no cover
            pass
    info["mlkem_native_available"] = _native_available()
    info["kyber_py_available"] = _kyber_py_available()
    return info


def mlkem768_keygen() -> MLKEMKeyMaterial:
    backend = _select_backend()
    if backend == "cryptography-native":
        from cryptography.hazmat.primitives.asymmetric import mlkem
        key = mlkem.MLKEM768PrivateKey.generate()
        return MLKEMKeyMaterial(
            backend=backend,
            public_key=key.public_key().public_bytes_raw(),
            private_key=key.private_bytes_raw(),
        )
    from kyber_py.ml_kem import ML_KEM_768
    ek, dk = ML_KEM_768.keygen()
    return MLKEMKeyMaterial(backend=backend, public_key=bytes(ek), private_key=bytes(dk))


def mlkem768_encapsulate(public_key: bytes) -> tuple[bytes, bytes]:
    """Return (shared_secret[32], ciphertext[1088])."""
    if len(public_key) != 1184:
        raise ValueError(f"ML-KEM-768 public key must be 1184 bytes, got {len(public_key)}")
    backend = _select_backend()
    if backend == "cryptography-native":
        from cryptography.hazmat.primitives.asymmetric import mlkem
        pub = mlkem.MLKEM768PublicKey.from_public_bytes(public_key)
        shared_secret, ciphertext = pub.encapsulate()
        return bytes(shared_secret), bytes(ciphertext)
    from kyber_py.ml_kem import ML_KEM_768
    shared_secret, ciphertext = ML_KEM_768.encaps(public_key)
    return bytes(shared_secret), bytes(ciphertext)


def mlkem768_decapsulate(private_key: bytes, ciphertext: bytes) -> bytes:
    if len(ciphertext) != 1088:
        raise ValueError(f"ML-KEM-768 ciphertext must be 1088 bytes, got {len(ciphertext)}")
    backend = _select_backend()
    if backend == "cryptography-native":
        from cryptography.hazmat.primitives.asymmetric import mlkem
        if len(private_key) != 64:
            raise ValueError(f"native ML-KEM-768 private seed must be 64 bytes, got {len(private_key)}")
        key = mlkem.MLKEM768PrivateKey.from_seed_bytes(private_key)
        return bytes(key.decapsulate(ciphertext))
    from kyber_py.ml_kem import ML_KEM_768
    return bytes(ML_KEM_768.decaps(private_key, ciphertext))


def mlkem768_public_from_private(private_key: bytes) -> bytes:
    """Derive the encapsulation key from the private seed (native backend only)."""
    backend = _select_backend()
    if backend == "cryptography-native":
        from cryptography.hazmat.primitives.asymmetric import mlkem
        key = mlkem.MLKEM768PrivateKey.from_seed_bytes(private_key)
        return bytes(key.public_key().public_bytes_raw())
    raise RuntimeError("public key derivation from private key is only supported on the native backend")
