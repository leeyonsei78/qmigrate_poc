"""Real SoftHSM2 / PKCS#11 token integration tests (auto-skip without SoftHSM2).

These tests exercise ``Pkcs11HsmSealer`` against an actual PKCS#11 token
backed by SoftHSM2 — not the mock boundary in ``test_pkcs11_fallback.py``.
They create a throwaway token in ``tmp_path`` via ``softhsm2-util``.

To run against a locally installed (or locally extracted) SoftHSM2:

    export QMIGRATE_SOFTHSM2_UTIL=/path/to/softhsm2-util
    export QMIGRATE_PKCS11_MODULE=/path/to/libsofthsm2.so     # or libsofthsm2-x64.dll
    python3 -m pytest tests/test_softhsm2_token.py -v

If ``softhsm2-util``, the PKCS#11 library, or ``python-pkcs11`` is missing,
every test in this module is skipped with the reason.
"""
from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from src import app_crypto
from src.app_crypto import (
    DBCryptoError,
    DBCryptoService,
    GENERATION_LEGACY,
    GENERATION_PQC,
    classify_envelope,
)
from src.envelope import SUITE_MLKEM768
from src.key_manager import (
    DECRYPT_ONLY,
    KeyManagerError,
    LocalKeyManager,
    Pkcs11HsmSealer,
    select_master_key_sealer,
)

TOKEN_LABEL = "qmigrate-pytest"
USER_PIN = "1234"
SO_PIN = "12345678"


def _find_util() -> str | None:
    env_util = os.environ.get("QMIGRATE_SOFTHSM2_UTIL")
    if env_util and Path(env_util).is_file():
        return env_util
    return shutil.which("softhsm2-util")


def _find_module() -> str | None:
    for env_name in ("QMIGRATE_PKCS11_MODULE", "SOFTHSM2_LIB", "SOFTHSM2_LIBRARY"):
        val = os.environ.get(env_name)
        if val and Path(val).expanduser().is_file():
            return str(Path(val).expanduser())
    return Pkcs11HsmSealer.discover_soft_hsm2_module()


@pytest.fixture(scope="module")
def softhsm2_env(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    """Initialize an isolated SoftHSM2 token in a temporary directory."""
    if importlib.util.find_spec("pkcs11") is None:
        pytest.skip("python-pkcs11 is not installed (pip install python-pkcs11)")
    module_path = _find_module()
    if not module_path:
        pytest.skip("SoftHSM2 PKCS#11 library (libsofthsm2.so / softhsm2-x64.dll) not found")
    util = _find_util()
    if not util:
        pytest.skip("softhsm2-util not found; cannot initialize a throwaway token")

    base = tmp_path_factory.mktemp("softhsm2")
    token_dir = base / "tokens"
    token_dir.mkdir()
    conf = base / "softhsm2.conf"
    conf.write_text(
        f"directories.tokendir = {token_dir}\n"
        "objectstore.backend = file\n"
        "log.level = ERROR\n"
        "slots.removable = false\n"
        "slots.mechanisms = ALL\n"
        "library.reset_on_fork = false\n",
        encoding="utf-8",
    )

    env = os.environ.copy()
    env["SOFTHSM2_CONF"] = str(conf)
    lib_dir = str(Path(module_path).parent)
    env["LD_LIBRARY_PATH"] = lib_dir + (":" + env["LD_LIBRARY_PATH"] if env.get("LD_LIBRARY_PATH") else "")
    proc = subprocess.run(
        [
            util,
            "--module",
            module_path,
            "--init-token",
            "--free",
            "--label",
            TOKEN_LABEL,
            "--pin",
            USER_PIN,
            "--so-pin",
            SO_PIN,
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if proc.returncode != 0:
        pytest.skip(f"softhsm2-util --init-token failed: {proc.stderr.strip() or proc.stdout.strip()}")

    # The in-process PKCS#11 library reads SOFTHSM2_CONF on initialize.
    previous_conf = os.environ.get("SOFTHSM2_CONF")
    os.environ["SOFTHSM2_CONF"] = str(conf)
    try:
        yield {"module_path": module_path, "util": util, "conf": str(conf), "token_dir": str(token_dir)}
    finally:
        if previous_conf is None:
            os.environ.pop("SOFTHSM2_CONF", None)
        else:
            os.environ["SOFTHSM2_CONF"] = previous_conf


def _sealer(env: dict[str, str], key_label: str, pin: str = USER_PIN) -> Pkcs11HsmSealer:
    return Pkcs11HsmSealer(
        module_path=env["module_path"], token_label=TOKEN_LABEL, pin=pin, key_label=key_label
    )


def test_softhsm2_sealer_seal_and_unseal_roundtrip(softhsm2_env: dict[str, str]):
    hsm = _sealer(softhsm2_env, "qmigrate-test-seal")
    assert hsm.is_available() is True
    assert hsm.describe()["available"] is True

    record, master_key = hsm.create(USER_PIN)
    assert record["sealer"] == "pkcs11-hsm"
    assert record["wrap_mechanism"] == "AES-GCM"
    assert record["token_label"] == TOKEN_LABEL
    assert len(master_key) == 32
    assert any(master_key) and not all(b == 0 for b in master_key)

    recovered = hsm.unlock(record, USER_PIN)
    assert bytes(recovered) == bytes(master_key)

    # A different PIN must be rejected by the token itself.
    wrong_pin_hsm = _sealer(softhsm2_env, "qmigrate-test-seal", pin="9999")
    with pytest.raises(KeyManagerError):
        wrong_pin_hsm.unlock(record, "9999")

    # Tampered sealed blob fails AES-GCM authentication.
    tampered = dict(record)
    blob = bytearray(app_crypto._b64d(tampered["sealed_master_key_b64"]))
    blob[0] ^= 0x01
    tampered["sealed_master_key_b64"] = app_crypto._b64e(bytes(blob))
    with pytest.raises(KeyManagerError):
        hsm.unlock(tampered, USER_PIN)


def test_softhsm2_keystore_dual_read_after_reopen(softhsm2_env: dict[str, str], tmp_path: Path, fixtures_dir: Path):
    key_label = "qmigrate-test-keystore-kek"
    keystore = tmp_path / "keystore_hsm.json"
    audit = tmp_path / "audit_hsm.jsonl"

    km = LocalKeyManager.create(keystore, USER_PIN, audit, sealer=_sealer(softhsm2_env, key_label))
    assert km.describe()["sealer"]["sealer"] == "pkcs11-hsm"
    assert km.describe()["sealer"]["available"] is True

    legacy_pem = (fixtures_dir / "keys" / "legacy_rsa2048_envelope_private.pem").read_bytes()
    km.import_legacy_rsa_key("appdb-hsm", legacy_pem, status=DECRYPT_ONLY, note="legacy RSA key for HSM test")
    svc = DBCryptoService(km)

    legacy_env = svc.simulate_legacy_write("SoftHSM2로 보호되는 레거시 행", "appdb-hsm", 1, aad="hsm:legacy")
    km.rotate_key("appdb-hsm", suite=SUITE_MLKEM768, note="ML-KEM-768 active under SoftHSM2 KEK")
    pqc_env = svc.encrypt_for_db("SoftHSM2로 보호되는 신규 PQC 행", "appdb-hsm", aad="hsm:new")

    assert classify_envelope(legacy_env) == GENERATION_LEGACY
    assert classify_envelope(pqc_env) == GENERATION_PQC
    assert svc.decrypt_from_db(legacy_env) == "SoftHSM2로 보호되는 레거시 행".encode("utf-8")
    assert svc.decrypt_from_db(pqc_env) == "SoftHSM2로 보호되는 신규 PQC 행".encode("utf-8")

    # Lock the keystore, then reopen it with a fresh sealer bound to the same token.
    km.lock()
    reopened = LocalKeyManager.open(
        keystore, USER_PIN, audit, sealer=_sealer(softhsm2_env, key_label)
    )
    reopened_svc = DBCryptoService(reopened)
    assert reopened.describe()["sealer"]["sealer"] == "pkcs11-hsm"
    assert reopened_svc.decrypt_from_db(legacy_env) == "SoftHSM2로 보호되는 레거시 행".encode("utf-8")
    assert reopened_svc.decrypt_from_db(pqc_env) == "SoftHSM2로 보호되는 신규 PQC 행".encode("utf-8")

    # Tampered ciphertext is rejected while the token-sealed KEK is active.
    bad = dict(pqc_env)
    raw = bytearray(app_crypto._b64d(bad["ciphertext_b64"]))
    raw[0] ^= 0x01
    bad["ciphertext_b64"] = app_crypto._b64e(bytes(raw))
    with pytest.raises(DBCryptoError):
        reopened_svc.decrypt_from_db(bad)

    ok, msg = reopened.audit.verify_chain()
    assert ok, msg
    reopened.lock()


def test_select_master_key_sealer_uses_real_pkcs11_when_available(softhsm2_env: dict[str, str]):
    sealer, selection = select_master_key_sealer(
        module_path=softhsm2_env["module_path"],
        token_label=TOKEN_LABEL,
        pin=USER_PIN,
        key_label="qmigrate-test-select",
    )
    assert isinstance(sealer, Pkcs11HsmSealer)
    assert selection["selected"] == "pkcs11-hsm"
    assert selection["fallback"] is False
