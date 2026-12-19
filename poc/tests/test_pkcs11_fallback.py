"""PKCS#11 selection, fallback, and injectable mock sealer tests."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from src.key_manager import (
    MasterKeySealer,
    PassphraseKeySealer,
    PassphraseMasterKeySealer,
    Pkcs11HsmSealer,
    LocalKeyManager,
    select_master_key_sealer,
)


class MockPkcs11Sealer(MasterKeySealer):
    """Local mock for the token boundary; it never represents a real HSM."""

    name = "mock-pkcs11"

    def create(self, secret: str) -> tuple[dict[str, Any], bytearray]:
        key = bytearray(hashlib.sha256(("mock:" + secret).encode()).digest())
        return {"sealer": self.name, "mock": True}, key

    def unlock(self, master_record: dict[str, Any], secret: str) -> bytearray:
        if master_record.get("sealer") != self.name:
            raise ValueError("mock sealer mismatch")
        return bytearray(hashlib.sha256(("mock:" + secret).encode()).digest())

    def describe(self) -> dict[str, Any]:
        return {"sealer": self.name, "mock": True}


def test_soft_hsm_selection_has_explicit_passphrase_fallback(tmp_path: Path):
    sealer, selection = select_master_key_sealer(module_path=str(tmp_path / "missing.dll"))
    assert isinstance(sealer, PassphraseMasterKeySealer)
    assert isinstance(sealer, PassphraseKeySealer)
    assert selection["fallback"] is True
    assert "not installed" in selection["reason"]


def test_pkcs11_boundary_accepts_mock_sealer_and_reopens(tmp_path: Path):
    path = tmp_path / "keystore.json"
    audit = tmp_path / "audit.jsonl"
    manager = LocalKeyManager.create(path, "mock-pin-123", audit, sealer=MockPkcs11Sealer())
    assert manager.describe()["sealer"]["sealer"] == "mock-pkcs11"
    manager.lock()
    reopened = LocalKeyManager.open(path, "mock-pin-123", audit, sealer=MockPkcs11Sealer())
    assert not reopened.is_locked
    reopened.lock()


def test_soft_hsm_module_discovery_is_local_only():
    hsm = Pkcs11HsmSealer(module_path=None)
    assert hsm.describe()["sealer"] == "pkcs11-hsm"


def test_soft_hsm_module_discovery_honours_env_override(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("SOFTHSM2_LIB", raising=False)
    monkeypatch.delenv("SOFTHSM2_LIBRARY", raising=False)
    fake = tmp_path / "libsofthsm2.so"
    fake.write_bytes(b"not-a-real-library")
    monkeypatch.setenv("QMIGRATE_PKCS11_MODULE", str(fake))
    assert Pkcs11HsmSealer.discover_soft_hsm2_module() == str(fake)
