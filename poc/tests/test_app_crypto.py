"""Tests for the DB crypto SDK (src/app_crypto.py) and the SQLite E2E demo."""
from __future__ import annotations

import base64
import json
import sqlite3
from pathlib import Path

import pytest

from src import app_crypto
from src.app_crypto import (
    DBCryptoError,
    DBCryptoService,
    GENERATION_HYBRID,
    GENERATION_LEGACY,
    GENERATION_PQC,
    classify_envelope,
    envelope_to_json,
    parse_envelope,
)
from src.envelope import SUITE_HYBRID, SUITE_MLKEM768
from src.key_manager import DECRYPT_ONLY, LocalKeyManager

PASS = "test-passphrase-123"


@pytest.fixture()
def sdk(tmp_path: Path, fixtures_dir: Path):
    km = LocalKeyManager.create(tmp_path / "keystore.json", PASS, tmp_path / "audit.jsonl")
    legacy_pem = (fixtures_dir / "keys" / "legacy_rsa2048_envelope_private.pem").read_bytes()
    km.import_legacy_rsa_key("appdb", legacy_pem, status=DECRYPT_ONLY, note="legacy rows")
    svc = DBCryptoService(km)

    legacy_env = svc.simulate_legacy_write("legacy row plaintext", "appdb", 1, aad="row:legacy")
    km.rotate_key("appdb", suite=SUITE_HYBRID, note="transition hybrid")
    hybrid_env = svc.encrypt_for_db("hybrid transition row", "appdb", aad="row:hybrid")
    km.rotate_key("appdb", suite=SUITE_MLKEM768, note="new PQC")
    yield {"km": km, "svc": svc, "legacy_env": legacy_env, "hybrid_env": hybrid_env}
    if not km.is_locked:
        km.lock()


def test_encrypt_for_db_metadata_and_roundtrip(sdk):
    svc = sdk["svc"]
    env_doc = svc.encrypt_for_db("민감한 고객 메모", "appdb", aad="policy:POL-1")
    assert env_doc["fmt"] == "qmigrate-db-envelope/1"
    assert env_doc["key_id"] == "appdb"
    assert env_doc["key_version"] == 3
    assert env_doc["suite"] == "ML-KEM-768"
    assert env_doc["algorithms"]["data"] == "AES-256-GCM"
    assert "ML-KEM-768" in env_doc["algorithms"]["key_wrap"]
    assert env_doc["status"] == "active"
    assert env_doc["plaintext_bytes"] == len("민감한 고객 메모".encode("utf-8"))
    assert len(base64.b64decode(env_doc["wrapped_dek_b64"])) == 1148
    assert env_doc["envelope_id"].startswith("env-")

    assert svc.decrypt_from_db(env_doc) == "민감한 고객 메모".encode("utf-8")
    # JSON round-trip (as stored in a DB text column)
    assert svc.decrypt_from_db(envelope_to_json(env_doc)) == "민감한 고객 메모".encode("utf-8")


def test_module_level_convenience_api(sdk):
    app_crypto.configure_default_key_manager(sdk["km"])
    env_doc = app_crypto.encrypt_for_db("모듈 함수 호출", "appdb", aad="row:1")
    assert app_crypto.decrypt_from_db(env_doc) == "모듈 함수 호출".encode("utf-8")
    shredded = app_crypto.shred_for_db(env_doc)
    with pytest.raises(DBCryptoError):
        app_crypto.decrypt_from_db(shredded)


def test_dual_read_three_generations(sdk):
    svc = sdk["svc"]
    legacy, hybrid = sdk["legacy_env"], sdk["hybrid_env"]
    new = svc.encrypt_for_db("new pqc row", "appdb", aad="row:new")

    assert classify_envelope(legacy) == GENERATION_LEGACY
    assert classify_envelope(hybrid) == GENERATION_HYBRID
    assert classify_envelope(new) == GENERATION_PQC

    assert svc.decrypt_from_db(legacy) == b"legacy row plaintext"
    assert svc.decrypt_from_db(hybrid) == b"hybrid transition row"
    assert svc.decrypt_from_db(new) == b"new pqc row"

    assert legacy["key_version"] == 1 and legacy["suite"] == "RSA-2048-OAEP"
    assert hybrid["key_version"] == 2 and hybrid["suite"] == "X25519+ML-KEM-768"
    assert new["key_version"] == 3 and new["suite"] == "ML-KEM-768"


def test_new_writes_use_active_version_after_rotation(sdk):
    km, svc = sdk["km"], sdk["svc"]
    assert km.active_version("appdb") == 3
    env_doc = svc.encrypt_for_db("after rotation", "appdb")
    assert env_doc["key_version"] == 3
    # older versions are decrypt_only
    assert km.get_key("appdb", 1)["status"] == DECRYPT_ONLY
    assert km.get_key("appdb", 2)["status"] == DECRYPT_ONLY
    # and still readable
    assert svc.decrypt_from_db(sdk["hybrid_env"]) == b"hybrid transition row"


def _flip_b64(text: str, index: int = 0) -> str:
    raw = bytearray(base64.b64decode(text))
    raw[index % len(raw)] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


def test_tampered_ciphertext_rejected(sdk):
    svc = sdk["svc"]
    env_doc = svc.encrypt_for_db("tamper me", "appdb")
    bad = dict(env_doc)
    bad["ciphertext_b64"] = _flip_b64(bad["ciphertext_b64"])
    with pytest.raises(DBCryptoError):
        svc.decrypt_from_db(bad)


def test_tampered_wrapped_dek_rejected(sdk):
    svc = sdk["svc"]
    env_doc = svc.encrypt_for_db("tamper me", "appdb")
    bad = dict(env_doc)
    bad["wrapped_dek_b64"] = _flip_b64(bad["wrapped_dek_b64"], -1)
    with pytest.raises(DBCryptoError):
        svc.decrypt_from_db(bad)


def test_tampered_header_metadata_rejected(sdk):
    svc = sdk["svc"]
    env_doc = svc.encrypt_for_db("header binding", "appdb", aad="row:1")

    # suite swap
    bad = dict(env_doc)
    bad["suite"] = "X25519+ML-KEM-768"
    with pytest.raises(DBCryptoError):
        svc.decrypt_from_db(bad)

    # key_version swap
    bad = dict(env_doc)
    bad["key_version"] = 2
    with pytest.raises(DBCryptoError):
        svc.decrypt_from_db(bad)

    # key_id swap
    bad = dict(env_doc)
    bad["key_id"] = "other"
    with pytest.raises(DBCryptoError):
        svc.decrypt_from_db(bad)

    # caller AAD swap (header binding includes aad_b64)
    bad = dict(env_doc)
    bad["aad_b64"] = base64.b64encode(b"row:2").decode("ascii")
    with pytest.raises(DBCryptoError):
        svc.decrypt_from_db(bad)


def test_unsupported_or_malformed_envelope_rejected(sdk):
    svc = sdk["svc"]
    with pytest.raises(DBCryptoError):
        svc.decrypt_from_db("not json")
    with pytest.raises(DBCryptoError):
        parse_envelope({"fmt": "unknown"})
    env_doc = svc.encrypt_for_db("x", "appdb")
    bad = dict(env_doc)
    bad["fmt"] = "unknown/9"
    with pytest.raises(app_crypto.UnsupportedEnvelopeError):
        classify_envelope(bad)


def test_shred_for_db_zeroizes_wrapped_dek_and_blocks_decryption(sdk):
    svc = sdk["svc"]
    env_doc = svc.encrypt_for_db("to be shredded", "appdb", aad="row:shred")
    other = svc.encrypt_for_db("keep me", "appdb", aad="row:keep")
    shredded = svc.shred_for_db(env_doc, reason="retention-expired")
    assert shredded["status"] == "shredded"
    assert set(base64.b64decode(shredded["wrapped_dek_b64"])) == {0}
    with pytest.raises(DBCryptoError):
        svc.decrypt_from_db(shredded)
    assert svc.decrypt_from_db(other) == b"keep me"
    assert any(e["event"] == "ROW_SHREDDED" for e in sdk["km"].audit.entries())


def test_retired_and_destroyed_keys_rejected(sdk):
    km, svc = sdk["km"], sdk["svc"]
    # retire hybrid v2 -> hybrid envelope no longer decryptable
    km.retire_key("appdb", 2, reason="retired-test")
    with pytest.raises(DBCryptoError):
        svc.decrypt_from_db(sdk["hybrid_env"])
    # destroy legacy v1 (decrypt_only -> allowed) -> legacy envelope no longer decryptable
    km.destroy_key("appdb", 1, reason="crypto-shred-test")
    with pytest.raises(DBCryptoError):
        svc.decrypt_from_db(sdk["legacy_env"])
    # active v3 still works
    env_doc = svc.encrypt_for_db("still works", "appdb")
    assert svc.decrypt_from_db(env_doc) == b"still works"


def test_locked_key_manager_rejects_decrypt(sdk):
    km, svc = sdk["km"], sdk["svc"]
    env_doc = svc.encrypt_for_db("lock test", "appdb")
    km.lock()
    with pytest.raises(DBCryptoError):
        svc.decrypt_from_db(env_doc)
    km.unlock(PASS)
    assert svc.decrypt_from_db(env_doc) == b"lock test"


def test_sqlite_e2e_demo(tmp_path: Path, fixtures_dir: Path):
    from examples.app_db_roundtrip import run_app_db_demo

    out = tmp_path / "app_db_demo"
    summary = run_app_db_demo(out, passphrase=PASS, fixtures_dir=fixtures_dir, quiet=True)

    assert [d["generation"] for d in summary["dual_read"]] == [
        GENERATION_LEGACY,
        GENERATION_HYBRID,
        GENERATION_PQC,
    ]
    assert all(d["decrypted_matches_original"] for d in summary["dual_read"])
    assert summary["new_write_uses_active_version"] is True
    assert summary["tamper_rejected"] is True
    assert summary["row_shred"] == {"decrypt_fails": True, "other_rows_intact": True}
    assert summary["key_shred"] == {"decrypt_ok_before_destroy": True, "decrypt_fails_after_destroy": True}
    assert summary["locked_rejected"] is True and summary["unlocked_ok"] is True
    assert summary["audit_chain"]["ok"] is True
    assert [k["status"] for k in summary["final_key_versions"]] == ["decrypt_only", "decrypt_only", "active"]

    # the SQLite database really holds the encrypted envelopes
    con = sqlite3.connect(str(out / "app_db_demo.sqlite"))
    rows = con.execute("SELECT record_id, envelope FROM policy_notes ORDER BY record_id").fetchall()
    con.close()
    assert len(rows) == 4
    stored = {rid: json.loads(env_text) for rid, env_text in rows}
    assert stored["NOTE-LEGACY-001"]["fmt"] == app_crypto.LEGACY_FMT
    assert stored["NOTE-HYBRID-002"]["status"] == "shredded"
    assert stored["NOTE-PQC-003"]["fmt"] == app_crypto.ENVELOPE_FMT
    # no plaintext leaks into the stored envelope text
    assert "합성 계약 메모" not in rows[2][1]
