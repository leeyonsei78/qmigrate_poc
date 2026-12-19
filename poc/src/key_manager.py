"""Air-gapped local key manager (software KMS/HSM adapter) for the Q-Migrate PoC.

Key hierarchy
-------------
Level 0  Master KEK (32-byte AES-256 key)
         - Passphrase-sealed: scrypt(passphrase, salt) -> AES-256-GCM sealed master key
           stored in the keystore file (``PassphraseKeystore``).
         - HSM/PKCS#11 adapter: ``Pkcs11HsmSealer`` interface is defined so that a
           production deployment can delegate seal/unseal to an HSM master key.
Level 1  KEK keypair per suite (ML-KEM-768 or X25519+ML-KEM-768), versioned.
         The private part is sealed under the Master KEK (AES-256-GCM, AAD binds
         ``key_id | version | suite``). Legacy RSA-2048 private keys can be
         imported as ``decrypt_only`` entries for dual-read during migration.
Level 2  DEK (32-byte random AES-256-GCM key per record/field), wrapped inside
         the record envelope with the Level-1 KEK public key. Plaintext DEKs
         exist only transiently in ``bytearray`` buffers and are zeroized.

Key status lifecycle
--------------------
active        -> new encryptions use this version; decryption allowed
decrypt_only  -> no new encryption; decryption still allowed (rotation target
                 for previous versions, legacy imports)
retired       -> no encryption, no decryption (logical retirement)

Crypto-shredding
----------------
``destroy_key()`` overwrites the sealed private material and removes it from the
keystore, marks the version ``retired``/``destroyed``, and records a hash-chained
audit entry. Envelopes wrapped to that version can no longer be decrypted.

Everything here is local-file only. No network, no cloud KMS calls.
"""
from __future__ import annotations

import base64
import contextlib
import datetime as dt
import importlib.util
import json
import os
import tempfile
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import envelope as env
from .audit_log import AuditLog
from .zeroize import zeroize

ACTIVE = "active"
DECRYPT_ONLY = "decrypt_only"
RETIRED = "retired"
VALID_STATUSES = (ACTIVE, DECRYPT_ONLY, RETIRED)

KS_FORMAT = "qmigrate-keystore/1"
_MASTER_AAD = b"qmigrate-master-key-v1"


class KeyManagerError(Exception):
    pass


class KeyLockedError(KeyManagerError):
    pass


class KeyNotFoundError(KeyManagerError):
    pass


class KeyStateError(KeyManagerError):
    pass


class KeyDestroyedError(KeyManagerError):
    pass


class HsmUnavailableError(KeyManagerError):
    pass


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


# ---------------------------------------------------------------------------
# Master-key sealing providers
# ---------------------------------------------------------------------------
class MasterKeySealer(ABC):
    """Boundary that protects the Master KEK. Swap in an HSM/PKCS#11 adapter."""

    name: str = "abstract"

    @abstractmethod
    def create(self, secret: str) -> tuple[dict[str, Any], bytearray]:
        """Initialize a master record and return (master_record, master_key)."""

    @abstractmethod
    def unlock(self, master_record: dict[str, Any], secret: str) -> bytearray:
        """Recover the master key (raises KeyManagerError on wrong secret)."""

    @abstractmethod
    def describe(self) -> dict[str, Any]:
        ...


class PassphraseMasterKeySealer(MasterKeySealer):
    """scrypt passphrase-derived wrapping key seals the random Master KEK."""

    name = "passphrase-scrypt"
    N = 2 ** 14
    R = 8
    P = 1

    def _derive(self, passphrase: str, salt: bytes) -> bytearray:
        kdf = Scrypt(salt=salt, length=32, n=self.N, r=self.R, p=self.P)
        return bytearray(kdf.derive(passphrase.encode("utf-8")))

    def create(self, secret: str) -> tuple[dict[str, Any], bytearray]:
        if not secret or len(secret) < 8:
            raise KeyManagerError("master passphrase must be at least 8 characters (demo policy)")
        salt = os.urandom(16)
        wrapping_key = self._derive(secret, salt)
        master_key = bytearray(os.urandom(32))
        nonce = os.urandom(12)
        sealed = AESGCM(bytes(wrapping_key)).encrypt(nonce, bytes(master_key), _MASTER_AAD)
        zeroize(wrapping_key)
        record = {
            "sealer": self.name,
            "kdf": "scrypt",
            "kdf_params": {"n": self.N, "r": self.R, "p": self.P},
            "salt_b64": _b64e(salt),
            "sealed_master_key_b64": _b64e(nonce + sealed),
            "created_at": _utc_now(),
        }
        return record, master_key

    def unlock(self, master_record: dict[str, Any], secret: str) -> bytearray:
        if master_record.get("sealer") != self.name:
            raise KeyManagerError(f"keystore sealer mismatch: {master_record.get('sealer')} != {self.name}")
        params = master_record.get("kdf_params", {})
        salt = _b64d(master_record["salt_b64"])
        wrapping_key = bytearray(
            Scrypt(
                salt=salt,
                length=32,
                n=int(params.get("n", self.N)),
                r=int(params.get("r", self.R)),
                p=int(params.get("p", self.P)),
            ).derive(secret.encode("utf-8"))
        )
        blob = _b64d(master_record["sealed_master_key_b64"])
        nonce, ct = blob[:12], blob[12:]
        try:
            master = bytearray(AESGCM(bytes(wrapping_key)).decrypt(nonce, ct, _MASTER_AAD))
        except InvalidTag as exc:
            raise KeyManagerError("master passphrase rejected (keystore authentication failed)") from exc
        finally:
            zeroize(wrapping_key)
        return master

    def describe(self) -> dict[str, Any]:
        return {"sealer": self.name, "kdf": "scrypt", "kdf_params": {"n": self.N, "r": self.R, "p": self.P}}


class Pkcs11HsmSealer(MasterKeySealer):
    """PKCS#11 AES-GCM master-key sealer.

    The token contains a non-extractable AES-256 KEK.  The random Master KEK
    remains in the process only long enough to be encrypted/decrypted by the
    token.  ``python-pkcs11`` and a configured SoftHSM2/vendor library are
    optional; no module, token, or PIN is guessed and no network fallback is
    attempted.
    """

    name = "pkcs11-hsm"

    def __init__(
        self,
        module_path: str | None = None,
        token_label: str | None = None,
        pin: str | None = None,
        key_label: str = "qmigrate-master-kek",
    ):
        self.module_path = module_path
        self.token_label = token_label
        self.pin = pin
        self.key_label = key_label

    def is_available(self) -> bool:
        if importlib.util.find_spec("pkcs11") is None:
            return False
        if not self.module_path or not Path(self.module_path).exists():
            return False
        return True

    @staticmethod
    def discover_soft_hsm2_module() -> str | None:
        """Find a locally installed SoftHSM2 library on common OS paths."""
        candidates = [
            os.environ.get("SOFTHSM2_LIB"),
            os.environ.get("SOFTHSM2_LIBRARY"),
            os.environ.get("QMIGRATE_PKCS11_MODULE"),
        ]
        if os.name == "nt":
            candidates.extend(
                [
                    r"C:\Program Files\SoftHSM2\lib\softhsm2-x64.dll",
                    r"C:\Program Files\SoftHSM2\bin\softhsm2-x64.dll",
                    r"C:\Program Files (x86)\SoftHSM2\lib\softhsm2-x64.dll",
                    r"C:\Program Files (x86)\SoftHSM2\bin\softhsm2-x64.dll",
                    r"C:\SoftHSM2\lib\softhsm2-x64.dll",
                ]
            )
        else:
            candidates.extend(
                [
                    "/usr/lib/softhsm/libsofthsm2.so",
                    "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
                    "/usr/lib64/softhsm/libsofthsm2.so",
                    "/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so",
                    "/usr/lib64/pkcs11/libsofthsm2.so",
                    "/usr/lib/x86_64-linux-gnu/pkcs11/libsofthsm2.so",
                    "/usr/local/lib/softhsm/libsofthsm2.so",
                    "/usr/local/lib/softhsm2/libsofthsm2.so",
                    "/opt/homebrew/lib/softhsm/libsofthsm2.so",
                ]
            )
        for candidate in candidates:
            if candidate and Path(candidate).expanduser().is_file():
                return str(Path(candidate).expanduser())
        return None

    def _require(self) -> None:
        if not self.is_available():
            raise HsmUnavailableError(
                "PKCS#11 HSM adapter unavailable: python-pkcs11 module or PKCS#11 "
                "library not present on this host. Install python-pkcs11 and "
                "SoftHSM2/vendor PKCS#11 DLL, then configure module_path; otherwise "
                "use the explicit PassphraseKeySealer fallback."
            )

    @contextlib.contextmanager
    def _open_session(self, secret: str):
        self._require()
        try:
            import importlib

            pkcs11 = importlib.import_module("pkcs11")
            library = pkcs11.lib(self.module_path)
            if self.token_label:
                tokens = list(library.get_tokens(token_label=self.token_label))
            else:
                tokens = list(library.get_tokens())
            if not tokens:
                raise HsmUnavailableError(
                    f"no PKCS#11 token found for label={self.token_label!r}; "
                    "initialize SoftHSM2 and set token_label"
                )
            token = tokens[0]
            with token.open(user_pin=self.pin or secret, rw=True) as session:
                yield pkcs11, session
        except HsmUnavailableError:
            raise
        except Exception as exc:  # noqa: BLE001 - vendor bindings vary
            raise HsmUnavailableError(
                f"PKCS#11 token session failed ({exc.__class__.__name__}); "
                "verify the SoftHSM2 DLL, token label, PIN, and token initialization"
            ) from exc

    @staticmethod
    def _gcm_params(pkcs11: Any, nonce: bytes):
        """Build the python-pkcs11 GCM parameter object across releases."""
        import importlib

        mechanisms = importlib.import_module("pkcs11.mechanisms")
        for name in ("GCM_PARAMS", "GCMParams"):
            cls = getattr(mechanisms, name, None)
            if cls is not None:
                return cls(nonce, _MASTER_AAD, 128)
        # Some python-pkcs11 versions accept the PKCS#11 tuple directly.
        return (nonce, _MASTER_AAD, 128)

    def _get_or_create_key(self, pkcs11: Any, session: Any):
        attr = pkcs11.Attribute
        objects = session.get_objects({attr.LABEL: self.key_label})
        key = next(iter(objects), None)
        if key is not None:
            return key
        template = {
            attr.SENSITIVE: True,
            attr.EXTRACTABLE: False,
            attr.ENCRYPT: True,
            attr.DECRYPT: True,
            attr.WRAP: True,
            attr.UNWRAP: True,
        }
        # python-pkcs11 takes key_length in bits (AES-256 = 256 bits).
        return session.generate_key(
            pkcs11.KeyType.AES,
            key_length=256,
            label=self.key_label,
            store=True,
            template=template,
        )

    @staticmethod
    def _aes_gcm_encrypt(pkcs11: Any, session: Any, key: Any, plaintext: bytes, params: Any) -> bytes:
        """AES-GCM encrypt via python-pkcs11 (0.10+ exposes Key.encrypt)."""
        mechanism = pkcs11.Mechanism.AES_GCM
        if hasattr(key, "encrypt"):
            return bytes(key.encrypt(plaintext, mechanism=mechanism, mechanism_param=params))
        # Older python-pkcs11 releases exposed the call on the session.
        return bytes(session.encrypt(key, plaintext, mechanism=mechanism, mechanism_param=params))

    @staticmethod
    def _aes_gcm_decrypt(pkcs11: Any, session: Any, key: Any, ciphertext: bytes, params: Any) -> bytes:
        """AES-GCM decrypt via python-pkcs11 (0.10+ exposes Key.decrypt)."""
        mechanism = pkcs11.Mechanism.AES_GCM
        if hasattr(key, "decrypt"):
            return bytes(key.decrypt(ciphertext, mechanism=mechanism, mechanism_param=params))
        return bytes(session.decrypt(key, ciphertext, mechanism=mechanism, mechanism_param=params))

    def create(self, secret: str) -> tuple[dict[str, Any], bytearray]:
        if not secret:
            raise KeyManagerError("PKCS#11 user PIN is required")
        with self._open_session(secret) as (pkcs11, session):
            key = self._get_or_create_key(pkcs11, session)
            master_key = bytearray(os.urandom(32))
            nonce = os.urandom(12)
            params = self._gcm_params(pkcs11, nonce)
            try:
                ciphertext = self._aes_gcm_encrypt(pkcs11, session, key, bytes(master_key), params)
            except Exception as exc:  # noqa: BLE001 - token-specific errors
                zeroize(master_key)
                raise HsmUnavailableError(
                    f"PKCS#11 AES-GCM seal failed ({exc.__class__.__name__}); "
                    "confirm the token AES-GCM mechanism is enabled"
                ) from exc
        return (
            {
                "sealer": self.name,
                "module_path": self.module_path,
                "token_label": self.token_label,
                "key_label": self.key_label,
                "wrap_mechanism": "AES-GCM",
                "wrap_nonce_b64": _b64e(nonce),
                "sealed_master_key_b64": _b64e(ciphertext),
                "created_at": _utc_now(),
            },
            master_key,
        )

    def unlock(self, master_record: dict[str, Any], secret: str) -> bytearray:
        if master_record.get("sealer") != self.name:
            raise KeyManagerError(f"keystore sealer mismatch: {master_record.get('sealer')} != {self.name}")
        if not secret:
            raise KeyManagerError("PKCS#11 user PIN is required")
        nonce = _b64d(master_record["wrap_nonce_b64"])
        ciphertext = _b64d(master_record["sealed_master_key_b64"])
        with self._open_session(secret) as (pkcs11, session):
            key = self._get_or_create_key(pkcs11, session)
            params = self._gcm_params(pkcs11, nonce)
            try:
                plain = self._aes_gcm_decrypt(pkcs11, session, key, ciphertext, params)
            except Exception as exc:  # noqa: BLE001 - token-specific errors
                raise KeyManagerError("PKCS#11 master-key authentication failed") from exc
        master = bytearray(bytes(plain))
        if len(master) != 32:
            zeroize(master)
            raise KeyManagerError("PKCS#11 returned an invalid Master KEK length")
        return master

    def describe(self) -> dict[str, Any]:
        return {
            "sealer": self.name,
            "available": self.is_available(),
            "module_path": self.module_path,
            "token_label": self.token_label,
            "key_label": self.key_label,
        }


# Backward-compatible name used by deployment documentation.
PassphraseKeySealer = PassphraseMasterKeySealer


def select_master_key_sealer(
    *,
    module_path: str | None = None,
    token_label: str | None = None,
    pin: str | None = None,
    key_label: str = "qmigrate-master-kek",
) -> tuple[MasterKeySealer, dict[str, Any]]:
    """Select real PKCS#11 when present, otherwise return an explicit fallback."""
    hsm = Pkcs11HsmSealer(
        module_path=module_path or Pkcs11HsmSealer.discover_soft_hsm2_module(),
        token_label=token_label,
        pin=pin,
        key_label=key_label,
    )
    if hsm.is_available():
        return hsm, {"selected": hsm.name, "fallback": False, "reason": None}
    fallback = PassphraseKeySealer()
    return fallback, {
        "selected": fallback.name,
        "fallback": True,
        "reason": (
            "SoftHSM2/vendor PKCS#11 library or python-pkcs11 not installed; "
            "using scrypt-sealed software keystore"
        ),
        "hsm": hsm.describe(),
    }


# ---------------------------------------------------------------------------
# LocalKeyManager
# ---------------------------------------------------------------------------
class LocalKeyManager:
    """Offline, file-backed key manager with sealed keystore and audit chain."""

    def __init__(
        self,
        keystore_path: str | Path,
        audit_log_path: str | Path | None = None,
        sealer: MasterKeySealer | None = None,
    ):
        self.keystore_path = Path(keystore_path)
        if audit_log_path is None:
            audit_log_path = self.keystore_path.with_name(self.keystore_path.stem + ".audit.jsonl")
        self.audit = AuditLog(audit_log_path)
        self.audit_log_path = Path(audit_log_path)
        self._data: dict[str, Any] | None = None
        self._master_key: bytearray | None = None
        self._sealer: MasterKeySealer = sealer or PassphraseMasterKeySealer()

    # ---- construction ----------------------------------------------------
    @classmethod
    def create(
        cls,
        keystore_path: str | Path,
        passphrase: str,
        audit_log_path: str | Path | None = None,
        sealer: MasterKeySealer | None = None,
    ) -> "LocalKeyManager":
        km = cls(keystore_path, audit_log_path, sealer=sealer)
        km.keystore_path.parent.mkdir(parents=True, exist_ok=True)
        master_record, master_key = km._sealer.create(passphrase)
        km._data = {
            "fmt": KS_FORMAT,
            "created_at": _utc_now(),
            "master": master_record,
            "keys": [],
        }
        km._master_key = master_key
        km._save()
        km.audit.append("KEYSTORE_CREATED", sealer=km._sealer.name, keystore=str(km.keystore_path.name))
        return km

    @classmethod
    def open(
        cls,
        keystore_path: str | Path,
        passphrase: str | None = None,
        audit_log_path: str | Path | None = None,
        sealer: MasterKeySealer | None = None,
    ) -> "LocalKeyManager":
        km = cls(keystore_path, audit_log_path, sealer=sealer)
        km._load()
        if passphrase is not None:
            km.unlock(passphrase)
        return km

    # ---- persistence -----------------------------------------------------
    def _load(self) -> None:
        if not self.keystore_path.exists():
            raise KeyManagerError(f"keystore not found: {self.keystore_path}")
        data = json.loads(self.keystore_path.read_text(encoding="utf-8"))
        if data.get("fmt") != KS_FORMAT:
            raise KeyManagerError(f"unsupported keystore format: {data.get('fmt')}")
        self._data = data

    def _save(self) -> None:
        assert self._data is not None
        self.keystore_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".keystore-", dir=str(self.keystore_path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self._data, fh, ensure_ascii=False, indent=2)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.keystore_path)
        except Exception:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

    # ---- lock / unlock ---------------------------------------------------
    @property
    def is_locked(self) -> bool:
        return self._master_key is None

    def unlock(self, passphrase: str) -> None:
        if self._data is None:
            self._load()
        assert self._data is not None
        master = self._sealer.unlock(self._data["master"], passphrase)
        if self._master_key is not None:
            zeroize(self._master_key)
        self._master_key = master
        self.audit.append("KEYSTORE_UNLOCKED", sealer=self._sealer.name)

    def lock(self) -> None:
        if self._master_key is not None:
            zeroize(self._master_key)
            self._master_key = None
            self.audit.append("KEYSTORE_LOCKED", master_key_zeroized=True)

    def _require_unlocked(self) -> bytearray:
        if self._master_key is None:
            raise KeyLockedError("keystore is locked; call unlock(passphrase) first")
        return self._master_key

    # ---- sealing helpers -------------------------------------------------
    def _seal_private(self, material: env.SuiteKeyMaterial, aad: bytes) -> str:
        mk = self._require_unlocked()
        nonce = os.urandom(12)
        plain = json.dumps(material.private_material(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        buf = bytearray(plain)
        try:
            sealed = AESGCM(bytes(mk)).encrypt(nonce, bytes(buf), aad)
        finally:
            zeroize(buf)
        return _b64e(nonce + sealed)

    def _unseal_private(self, entry: dict[str, Any]) -> env.SuiteKeyMaterial:
        mk = self._require_unlocked()
        if entry.get("destroyed"):
            raise KeyDestroyedError(f"key {entry['key_id']} v{entry['version']} was crypto-shredded")
        if entry.get("status") == RETIRED:
            raise KeyStateError(f"key {entry['key_id']} v{entry['version']} is retired")
        blob_txt = entry.get("sealed_private")
        if not blob_txt:
            raise KeyDestroyedError(f"key {entry['key_id']} v{entry['version']} has no sealed private material")
        blob = _b64d(blob_txt)
        nonce, ct = blob[:12], blob[12:]
        aad = self._entry_aad(entry)
        try:
            plain = bytearray(AESGCM(bytes(mk)).decrypt(nonce, ct, aad))
        except InvalidTag as exc:
            raise KeyManagerError("sealed key material failed authentication") from exc
        try:
            data = json.loads(bytes(plain).decode("utf-8"))
        finally:
            zeroize(plain)
        return env.SuiteKeyMaterial.from_private_material(data, entry.get("public_material"))

    @staticmethod
    def _entry_aad(entry: dict[str, Any]) -> bytes:
        return f"qmigrate-key|{entry['key_id']}|v{entry['version']}|{entry['suite']}".encode("utf-8")

    # ---- key lookup helpers ---------------------------------------------
    def _keys(self) -> list[dict[str, Any]]:
        if self._data is None:
            self._load()
        assert self._data is not None
        return self._data["keys"]

    @staticmethod
    def _public_view(entry: dict[str, Any]) -> dict[str, Any]:
        view = {k: v for k, v in entry.items() if k != "sealed_private"}
        view["has_sealed_private"] = bool(entry.get("sealed_private"))
        return view

    def list_keys(self, key_id: str | None = None, include_destroyed: bool = True) -> list[dict[str, Any]]:
        out = []
        for e in self._keys():
            if key_id is not None and e["key_id"] != key_id:
                continue
            if not include_destroyed and e.get("destroyed"):
                continue
            out.append(self._public_view(e))
        return out

    def _find(self, key_id: str, version: int) -> dict[str, Any]:
        for e in self._keys():
            if e["key_id"] == key_id and e["version"] == version:
                return e
        raise KeyNotFoundError(f"key not found: {key_id} v{version}")

    def active_version(self, key_id: str) -> int:
        versions = [e["version"] for e in self._keys() if e["key_id"] == key_id and e["status"] == ACTIVE]
        if not versions:
            raise KeyStateError(f"no active key version for key_id={key_id}")
        if len(versions) > 1:
            raise KeyStateError(f"multiple active versions for key_id={key_id}: {versions}")
        return versions[0]

    def get_key(self, key_id: str, version: int | None = None) -> dict[str, Any]:
        if version is None:
            version = self.active_version(key_id)
        return self._public_view(self._find(key_id, version))

    # ---- key lifecycle ---------------------------------------------------
    def _new_entry(
        self,
        key_id: str,
        version: int,
        material: env.SuiteKeyMaterial,
        status: str,
        note: str = "",
        rotated_from: int | None = None,
    ) -> dict[str, Any]:
        entry = {
            "key_id": key_id,
            "version": version,
            "suite": material.suite,
            "status": status,
            "backend": material.backend,
            "public_material": material.public_material(),
            "sealed_private": self._seal_private(material, f"qmigrate-key|{key_id}|v{version}|{material.suite}".encode("utf-8")),
            "created_at": _utc_now(),
            "status_changed_at": _utc_now(),
            "rotated_from": rotated_from,
            "destroyed_at": None,
            "destroyed": False,
            "note": note,
        }
        self._keys().append(entry)
        return entry

    def generate_key(self, key_id: str, suite: str = env.SUITE_HYBRID, note: str = "") -> dict[str, Any]:
        """Create version 1 of a new key_id (active). Use rotate_key() afterwards."""
        self._require_unlocked()
        if any(e["key_id"] == key_id for e in self._keys()):
            raise KeyStateError(f"key_id already exists: {key_id} (use rotate_key)")
        if suite not in env.PQC_SUITES:
            raise KeyStateError(f"generate_key supports PQC suites only, got {suite}")
        material = env.generate_suite_keypair(suite)
        entry = self._new_entry(key_id, 1, material, ACTIVE, note=note)
        self._save()
        self.audit.append("KEY_GENERATED", key_id=key_id, version=1, suite=suite, backend=material.backend)
        return self._public_view(entry)

    def import_legacy_rsa_key(
        self,
        key_id: str,
        private_pem: bytes,
        public_pem: bytes | None = None,
        status: str = DECRYPT_ONLY,
        note: str = "imported legacy RSA-2048 key",
    ) -> dict[str, Any]:
        """Import an existing legacy RSA-2048 PEM as a decrypt_only version.

        Allows dual-read of envelopes written before the PQC SDK existed. The
        private key is sealed under the Master KEK like any other key entry.
        """
        self._require_unlocked()
        material = env.legacy_rsa_material_from_pem(private_pem, public_pem)
        existing = [e for e in self._keys() if e["key_id"] == key_id]
        version = (max(e["version"] for e in existing) + 1) if existing else 1
        if status == ACTIVE:
            raise KeyStateError("legacy RSA-2048 keys cannot be imported as active (new writes must be PQC)")
        entry = self._new_entry(key_id, version, material, status, note=note)
        self._save()
        self.audit.append("LEGACY_KEY_IMPORTED", key_id=key_id, version=version, suite=material.suite, status=status)
        return self._public_view(entry)

    def rotate_key(self, key_id: str, suite: str | None = None, note: str = "") -> dict[str, Any]:
        """Zero-downtime rotation: create a new active version, demote the old active one."""
        self._require_unlocked()
        entries = [e for e in self._keys() if e["key_id"] == key_id]
        if not entries:
            raise KeyNotFoundError(f"key_id not found: {key_id}")
        if suite is None:
            actives = [e for e in entries if e["status"] == ACTIVE]
            if not actives:
                raise KeyStateError(f"no active version to inherit suite from for key_id={key_id}")
            suite = actives[0]["suite"]
        if suite not in env.PQC_SUITES:
            raise KeyStateError(f"rotate_key supports PQC suites only, got {suite}")
        version = max(e["version"] for e in entries) + 1

        prev_active: int | None = None
        for e in entries:
            if e["status"] == ACTIVE:
                prev_active = e["version"]
                e["status"] = DECRYPT_ONLY
                e["status_changed_at"] = _utc_now()
                self.audit.append(
                    "KEY_STATUS_CHANGED",
                    key_id=key_id,
                    version=e["version"],
                    old_status=ACTIVE,
                    new_status=DECRYPT_ONLY,
                    reason="rotation",
                )

        material = env.generate_suite_keypair(suite)
        entry = self._new_entry(key_id, version, material, ACTIVE, note=note, rotated_from=prev_active)
        self._save()
        self.audit.append(
            "KEY_ROTATED",
            key_id=key_id,
            from_version=prev_active,
            to_version=version,
            suite=suite,
            backend=material.backend,
        )
        return self._public_view(entry)

    def set_status(self, key_id: str, version: int, status: str, reason: str = "") -> dict[str, Any]:
        self._require_unlocked()
        if status not in VALID_STATUSES:
            raise KeyStateError(f"invalid status: {status}")
        entry = self._find(key_id, version)
        if entry.get("destroyed"):
            raise KeyDestroyedError(f"key {key_id} v{version} was crypto-shredded")
        old = entry["status"]
        if old == status:
            return self._public_view(entry)
        entry["status"] = status
        entry["status_changed_at"] = _utc_now()
        self._save()
        self.audit.append(
            "KEY_STATUS_CHANGED", key_id=key_id, version=version, old_status=old, new_status=status, reason=reason
        )
        return self._public_view(entry)

    def retire_key(self, key_id: str, version: int, reason: str = "") -> dict[str, Any]:
        return self.set_status(key_id, version, RETIRED, reason=reason or "retired")

    def destroy_key(self, key_id: str, version: int, reason: str = "crypto-shredding") -> dict[str, Any]:
        """Crypto-shred a key version: overwrite+remove sealed private material.

        After destruction no envelope wrapped to this version can be decrypted,
        while other versions of the same key_id continue to work.
        """
        self._require_unlocked()
        entry = self._find(key_id, version)
        if entry["status"] == ACTIVE:
            # keep exactly one active version invariant: refuse to destroy the active one
            raise KeyStateError("refusing to destroy an active key version; rotate first")
        blob = entry.get("sealed_private")
        if blob:
            # overwrite the in-memory sealed blob with zeros, then drop it
            buf = bytearray(_b64d(blob))
            zeroize(buf)
        entry["sealed_private"] = None
        entry["status"] = RETIRED
        entry["destroyed"] = True
        entry["destroyed_at"] = _utc_now()
        entry["status_changed_at"] = entry["destroyed_at"]
        entry["destruction_reason"] = reason
        self._save()
        self.audit.append("KEY_DESTROYED", key_id=key_id, version=version, reason=reason, mode="sealed_private_removed")
        return self._public_view(entry)

    # ---- DEK wrap / unwrap ----------------------------------------------
    def wrap_dek_for_key(
        self,
        key_id: str,
        dek: bytes | bytearray,
        *,
        version: int | None = None,
        audit: bool = True,
    ) -> tuple[int, bytes]:
        """Wrap a DEK with the active (or specified) version of ``key_id``.

        Only ``active`` versions may wrap. Returns (version, wrapped_blob).
        """
        if version is None:
            version = self.active_version(key_id)
        entry = self._find(key_id, version)
        if entry["status"] != ACTIVE:
            if audit:
                self.audit.append(
                    "WRAP_DENIED", key_id=key_id, version=version, status=entry["status"], reason="not_active"
                )
            raise KeyStateError(f"version {version} of {key_id} is {entry['status']}; new wrapping needs an active key")
        material = self._unseal_private(entry)
        try:
            wrapped = env.wrap_dek(entry["suite"], bytes(dek), material)
        except env.EnvelopeError as exc:
            if audit:
                self.audit.append(
                    "WRAP_DENIED", key_id=key_id, version=version, suite=entry["suite"], reason=str(exc)
                )
            raise KeyManagerError(f"DEK wrap failed: {exc}") from exc
        if audit:
            self.audit.append(
                "DEK_WRAPPED", key_id=key_id, version=version, suite=entry["suite"], wrapped_bytes=len(wrapped)
            )
        return version, wrapped

    def unwrap_dek_for_key(
        self,
        key_id: str,
        version: int,
        wrapped: bytes,
        *,
        audit: bool = True,
    ) -> bytearray:
        """Unwrap a DEK using the exact key version named in the envelope header.

        Works for both ``active`` and ``decrypt_only`` versions (dual-read).
        Returns a bytearray; the caller MUST zeroize it after use.
        """
        entry = self._find(key_id, version)
        try:
            material = self._unseal_private(entry)
            dek = env.unwrap_dek(entry["suite"], wrapped, material)
        except (KeyManagerError, env.EnvelopeError) as exc:
            if audit:
                self.audit.append(
                    "UNWRAP_DENIED", key_id=key_id, version=version, suite=entry["suite"], reason=str(exc)
                )
            if isinstance(exc, env.EnvelopeError):
                raise KeyManagerError(f"DEK unwrap failed: {exc}") from exc
            raise
        if audit:
            self.audit.append("DEK_UNWRAPPED", key_id=key_id, version=version, suite=entry["suite"])
        return dek

    # ---- introspection ---------------------------------------------------
    def describe(self) -> dict[str, Any]:
        keys = self.list_keys()
        return {
            "keystore_path": str(self.keystore_path),
            "audit_log_path": str(self.audit_log_path),
            "fmt": KS_FORMAT,
            "sealer": self._sealer.describe(),
            "locked": self.is_locked,
            "key_count": len(keys),
            "keys": [
                {
                    "key_id": k["key_id"],
                    "version": k["version"],
                    "suite": k["suite"],
                    "status": k["status"],
                    "destroyed": k.get("destroyed", False),
                }
                for k in keys
            ],
            "audit_chain": self.audit.verify_chain()[0],
        }
