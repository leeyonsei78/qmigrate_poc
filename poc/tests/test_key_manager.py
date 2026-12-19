"""Tests for the air-gapped local key manager (src/key_manager.py)."""
from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from src import envelope as env
from src.key_manager import (
    ACTIVE,
    DECRYPT_ONLY,
    RETIRED,
    HsmUnavailableError,
    KeyDestroyedError,
    KeyLockedError,
    KeyManagerError,
    KeyStateError,
    LocalKeyManager,
    Pkcs11HsmSealer,
)
from src.zeroize import is_zeroized

PASS = "test-passphrase-123"


@pytest.fixture()
def km(tmp_path: Path):
    manager = LocalKeyManager.create(tmp_path / "keystore.json", PASS, tmp_path / "audit.jsonl")
    yield manager
    if not manager.is_locked:
        manager.lock()


def test_create_lock_unlock_and_wrong_passphrase(km, tmp_path: Path):
    assert not km.is_locked
    km.generate_key("k1", suite=env.SUITE_MLKEM768)

    km.lock()
    assert km.is_locked
    with pytest.raises(KeyLockedError):
        km.generate_key("k2", suite=env.SUITE_MLKEM768)
    with pytest.raises(KeyLockedError):
        km.wrap_dek_for_key("k1", os.urandom(32))

    reopened = LocalKeyManager.open(tmp_path / "keystore.json", audit_log_path=tmp_path / "audit.jsonl")
    assert reopened.is_locked
    with pytest.raises(KeyManagerError):
        reopened.unlock("wrong-passphrase")
    reopened.unlock(PASS)
    assert not reopened.is_locked
    assert reopened.active_version("k1") == 1
    reopened.lock()


def test_keystore_permissions_and_sealed_material(km, tmp_path: Path):
    km.generate_key("k1", suite=env.SUITE_MLKEM768)
    ks_path = tmp_path / "keystore.json"
    if os.name != "nt":
        mode = stat.S_IMODE(ks_path.stat().st_mode)
        assert mode == 0o600
    raw = json.loads(ks_path.read_text(encoding="utf-8"))
    entry = raw["keys"][0]
    assert "sealed_private" in entry and entry["sealed_private"]
    # private key material is not stored in clear: only the sealed blob exists
    assert "mlkem_private_key_b64" not in json.dumps(entry)
    assert "private_key" not in json.dumps(entry["public_material"])


def test_generate_existing_key_id_rejected(km):
    km.generate_key("k1", suite=env.SUITE_MLKEM768)
    with pytest.raises(KeyStateError):
        km.generate_key("k1", suite=env.SUITE_MLKEM768)
    with pytest.raises(KeyStateError):
        km.generate_key("legacy-active", suite=env.SUITE_RSA2048)


def test_rotate_zero_downtime_dual_read(km):
    km.generate_key("appdb", suite=env.SUITE_MLKEM768)
    dek = bytearray(os.urandom(32))
    v1, blob_v1 = km.wrap_dek_for_key("appdb", dek)
    assert v1 == 1 and len(blob_v1) == 1148

    rotated = km.rotate_key("appdb", suite=env.SUITE_HYBRID)
    assert rotated["version"] == 2 and rotated["status"] == ACTIVE
    assert km.get_key("appdb", 1)["status"] == DECRYPT_ONLY
    assert km.active_version("appdb") == 2

    # new writes use the new active version
    v2, blob_v2 = km.wrap_dek_for_key("appdb", dek)
    assert v2 == 2 and len(blob_v2) == 1180

    # old rows remain readable with the previous version (dual-read)
    out1 = km.unwrap_dek_for_key("appdb", 1, blob_v1)
    assert bytes(out1) == bytes(dek)
    out2 = km.unwrap_dek_for_key("appdb", 2, blob_v2)
    assert bytes(out2) == bytes(dek)
    # wrong version for the blob must fail
    with pytest.raises(KeyManagerError):
        km.unwrap_dek_for_key("appdb", 2, blob_v1)

    # decrypt_only cannot wrap new DEKs
    with pytest.raises(KeyStateError):
        km.wrap_dek_for_key("appdb", dek, version=1)
    events = [e["event"] for e in km.audit.entries()]
    assert "KEY_ROTATED" in events and "KEY_STATUS_CHANGED" in events and "WRAP_DENIED" in events


def test_retire_disables_decryption(km):
    km.generate_key("appdb", suite=env.SUITE_MLKEM768)
    _, blob = km.wrap_dek_for_key("appdb", os.urandom(32))
    km.rotate_key("appdb", suite=env.SUITE_MLKEM768)
    km.retire_key("appdb", 1, reason="retention-expired")
    assert km.get_key("appdb", 1)["status"] == RETIRED
    with pytest.raises(KeyStateError):
        km.unwrap_dek_for_key("appdb", 1, blob)
    # active v2 still works
    _, blob2 = km.wrap_dek_for_key("appdb", os.urandom(32))
    assert len(km.unwrap_dek_for_key("appdb", 2, blob2)) == 32


def test_destroy_key_crypto_shredding(km, tmp_path: Path):
    km.generate_key("appdb", suite=env.SUITE_MLKEM768)
    dek = os.urandom(32)
    _, blob = km.wrap_dek_for_key("appdb", dek)
    # destroying the active version is refused
    with pytest.raises(KeyStateError):
        km.destroy_key("appdb", 1)

    km.rotate_key("appdb", suite=env.SUITE_MLKEM768)
    before = next(e for e in json.loads((tmp_path / "keystore.json").read_text())["keys"] if e["version"] == 1)
    old_sealed = before["sealed_private"]
    assert old_sealed

    destroyed = km.destroy_key("appdb", 1, reason="retention-expired")
    assert destroyed["destroyed"] is True
    assert destroyed["status"] == RETIRED
    assert destroyed["has_sealed_private"] is False
    stored = next(e for e in json.loads((tmp_path / "keystore.json").read_text())["keys"] if e["version"] == 1)
    assert stored["sealed_private"] is None
    with pytest.raises(KeyDestroyedError):
        km.unwrap_dek_for_key("appdb", 1, blob)
    # sealed material no longer present anywhere in the keystore file
    text = (tmp_path / "keystore.json").read_text(encoding="utf-8")
    assert old_sealed not in text
    # other versions are unaffected
    _, blob2 = km.wrap_dek_for_key("appdb", dek)
    assert len(km.unwrap_dek_for_key("appdb", 2, blob2)) == 32
    events = [e["event"] for e in km.audit.entries()]
    assert "KEY_DESTROYED" in events


def test_import_legacy_rsa_decrypt_only(km, fixtures_dir: Path):
    pem = (fixtures_dir / "keys" / "legacy_rsa2048_envelope_private.pem").read_bytes()
    pub_pem = (fixtures_dir / "keys" / "legacy_rsa2048_envelope_public.pem").read_bytes()
    entry = km.import_legacy_rsa_key("legacy", pem, note="legacy rows")
    assert entry["version"] == 1 and entry["suite"] == env.SUITE_RSA2048 and entry["status"] == DECRYPT_ONLY
    with pytest.raises(KeyStateError):
        km.import_legacy_rsa_key("legacy", pem, status=ACTIVE)

    dek = os.urandom(32)
    mat = env.SuiteKeyMaterial(suite=env.SUITE_RSA2048, rsa_public_pem=pub_pem)
    blob = env.wrap_dek(env.SUITE_RSA2048, dek, mat)
    assert len(blob) == 256
    out = km.unwrap_dek_for_key("legacy", 1, blob)
    assert bytes(out) == dek
    with pytest.raises(KeyStateError):
        km.wrap_dek_for_key("legacy", os.urandom(32), version=1)


def test_lock_zeroizes_master_key(km):
    km.generate_key("k1", suite=env.SUITE_MLKEM768)
    master_ref = km._master_key
    assert isinstance(master_ref, bytearray) and not is_zeroized(master_ref)
    km.lock()
    assert is_zeroized(master_ref)
    assert km._master_key is None


def test_persist_and_reopen(km, tmp_path: Path):
    km.generate_key("persist", suite=env.SUITE_HYBRID)
    _, blob = km.wrap_dek_for_key("persist", os.urandom(32))
    km.lock()

    reopened = LocalKeyManager.open(tmp_path / "keystore.json", PASS, tmp_path / "audit.jsonl")
    assert reopened.get_key("persist", 1)["suite"] == env.SUITE_HYBRID
    assert len(reopened.unwrap_dek_for_key("persist", 1, blob)) == 32
    reopened.lock()


def test_audit_chain_detects_tampering(km, tmp_path: Path):
    km.generate_key("k1", suite=env.SUITE_MLKEM768)
    km.rotate_key("k1", suite=env.SUITE_MLKEM768)
    ok, msg = km.audit.verify_chain()
    assert ok, msg

    audit_path = tmp_path / "audit.jsonl"
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[1])
    tampered["event"] = "KEY_STATUS_CHANGED_TAMPERED"
    lines[1] = json.dumps(tampered, ensure_ascii=False)
    audit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok2, msg2 = km.audit.verify_chain()
    assert not ok2
    assert "hash mismatch" in msg2


def test_pkcs11_hsm_adapter_is_interface_only():
    hsm = Pkcs11HsmSealer(module_path="/nonexistent/libpkcs11.so")
    assert hsm.is_available() is False
    desc = hsm.describe()
    assert desc["sealer"] == "pkcs11-hsm" and desc["available"] is False
    with pytest.raises(HsmUnavailableError):
        hsm.create("pin")
