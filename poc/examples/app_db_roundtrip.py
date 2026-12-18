#!/usr/bin/env python3
"""End-to-end offline SQLite demo of the Q-Migrate DB crypto SDK.

Run from the poc/ directory:
    python3 examples/app_db_roundtrip.py

Flow (all local, zero network calls):
  1. Create an encrypted keystore protected by a master passphrase.
  2. Import a legacy RSA-2048 key (decrypt_only) and write a legacy-style row.
  3. Rotate to X25519+ML-KEM-768 (transition hybrid) -> new rows use v2.
  4. Rotate to ML-KEM-768 (new PQC) -> new rows use v3.
  5. Read ALL rows back through ``decrypt_from_db`` (dual-read auto-detect).
  6. Show tamper rejection, row-level crypto-shredding, key-level crypto-shredding,
     lock/unlock, and audit-chain verification.
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
POC_DIR = HERE.parent
if str(POC_DIR) not in sys.path:
    sys.path.insert(0, str(POC_DIR))

from src import app_crypto  # noqa: E402
from src.app_crypto import (  # noqa: E402
    DBCryptoError,
    DBCryptoService,
    classify_envelope,
    envelope_to_json,
)
from src.envelope import SUITE_HYBRID, SUITE_MLKEM768  # noqa: E402
from src.key_manager import (  # noqa: E402
    ACTIVE,
    DECRYPT_ONLY,
    LocalKeyManager,
)

DEFAULT_PASSPHRASE = "qmigrate-poc-demo-passphrase"
KEY_ID = "appdb-policy"


def run_app_db_demo(
    out_dir: str | Path,
    passphrase: str = DEFAULT_PASSPHRASE,
    fixtures_dir: str | Path | None = None,
    quiet: bool = False,
) -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    fixtures = Path(fixtures_dir) if fixtures_dir else POC_DIR / "fixtures"

    keystore_path = out / "keystore.json"
    audit_path = out / "audit_log.jsonl"
    db_path = out / "app_db_demo.sqlite"
    for p in (keystore_path, audit_path, db_path):
        if p.exists():
            p.unlink()

    def log(msg: str) -> None:
        if not quiet:
            print(msg)

    summary: dict = {"steps": [], "db_path": str(db_path), "keystore_path": str(keystore_path)}

    # 1. Keystore + legacy key -------------------------------------------
    km = LocalKeyManager.create(keystore_path, passphrase, audit_path)
    legacy_pem = (fixtures / "keys" / "legacy_rsa2048_envelope_private.pem").read_bytes()
    km.import_legacy_rsa_key(
        KEY_ID, legacy_pem, status=DECRYPT_ONLY, note="legacy pre-SDK rows (dual-read only)"
    )
    svc = DBCryptoService(km)
    app_crypto.configure_default_key_manager(km)
    log("[1] keystore created; legacy RSA-2048 key imported as appdb-policy v1 (decrypt_only)")

    # SQLite table --------------------------------------------------------
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "CREATE TABLE policy_notes ("
        "record_id TEXT PRIMARY KEY, "
        "category TEXT NOT NULL, "
        "envelope TEXT NOT NULL, "
        "updated_at TEXT NOT NULL)"
    )
    conn.commit()

    def insert_row(record_id: str, category: str, envelope: dict) -> None:
        conn.execute(
            "INSERT INTO policy_notes(record_id, category, envelope, updated_at) VALUES (?,?,?,datetime('now'))",
            (record_id, category, envelope_to_json(envelope)),
        )
        conn.commit()

    def read_envelope(record_id: str) -> dict:
        row = conn.execute("SELECT envelope FROM policy_notes WHERE record_id=?", (record_id,)).fetchone()
        if row is None:
            raise KeyError(record_id)
        return json.loads(row[0])

    def read_decrypt(record_id: str) -> bytes:
        return svc.decrypt_from_db(read_envelope(record_id))

    # 2. Legacy row (pre-SDK generation) ---------------------------------
    plaintexts = {
        "NOTE-LEGACY-001": "합성 계약 메모: 2019년 종신보험 청약 — 레거시 RSA-2048 봉투",
        "NOTE-HYBRID-002": "합성 계약 메모: 전환기 하이브리드(X25519+ML-KEM-768) 봉투",
        "NOTE-PQC-003": "합성 계약 메모: 신규 PQC(ML-KEM-768) 봉투",
    }
    legacy_env = svc.simulate_legacy_write(plaintexts["NOTE-LEGACY-001"], KEY_ID, 1, aad="policy:NOTE-LEGACY-001")
    insert_row("NOTE-LEGACY-001", "legacy-rsa2048", legacy_env)

    # 3. Rotate to hybrid: v2 active, v1 decrypt_only ----------------------
    v2 = km.rotate_key(KEY_ID, suite=SUITE_HYBRID, note="transition period: X25519+ML-KEM-768")
    hybrid_env = app_crypto.encrypt_for_db(plaintexts["NOTE-HYBRID-002"], KEY_ID, aad="policy:NOTE-HYBRID-002")
    insert_row("NOTE-HYBRID-002", "transition-hybrid", hybrid_env)
    log(f"[2] rotated -> v{v2['version']} {v2['suite']} (active); hybrid row written")

    # 4. Rotate to ML-KEM-768: v3 active, v2 decrypt_only ------------------
    v3 = km.rotate_key(KEY_ID, suite=SUITE_MLKEM768, note="new PQC: ML-KEM-768")
    pqc_env = app_crypto.encrypt_for_db(plaintexts["NOTE-PQC-003"], KEY_ID, aad="policy:NOTE-PQC-003")
    insert_row("NOTE-PQC-003", "pqc-mlkem768", pqc_env)
    log(f"[3] rotated -> v{v3['version']} {v3['suite']} (active); PQC row written")

    # 5. Dual-read all rows ------------------------------------------------
    dual_read = []
    for rid, expected in plaintexts.items():
        env_stored = read_envelope(rid)
        generation = classify_envelope(env_stored)
        got = read_decrypt(rid).decode("utf-8")
        ok = got == expected
        dual_read.append(
            {
                "record_id": rid,
                "generation": generation,
                "key_version": env_stored["key_version"],
                "suite": env_stored["suite"],
                "decrypted_matches_original": ok,
            }
        )
        if not ok:
            raise AssertionError(f"dual-read mismatch for {rid}")
    summary["dual_read"] = dual_read
    summary["final_key_versions"] = [
        {"version": k["version"], "suite": k["suite"], "status": k["status"]}
        for k in km.list_keys(KEY_ID)
    ]
    log("[4] dual-read OK across legacy / hybrid / PQC generations: " + ", ".join(
        f"{d['record_id']}={d['generation']}" for d in dual_read
    ))

    # 6a. New writes always use the active version -------------------------
    new_env = svc.encrypt_for_db("회전 후 신규 저장", KEY_ID, aad="policy:NOTE-NEW-004")
    insert_row("NOTE-NEW-004", "pqc-mlkem768", new_env)
    new_row_uses_active = new_env["key_version"] == km.active_version(KEY_ID) == 3
    summary["new_write_uses_active_version"] = new_row_uses_active
    if not new_row_uses_active:
        raise AssertionError("new writes did not use the active key version")

    # 6b. Tamper rejection --------------------------------------------------
    tampered = dict(pqc_env)
    raw_ct = bytearray(app_crypto._b64d(tampered["ciphertext_b64"]))
    raw_ct[0] ^= 0x01
    tampered["ciphertext_b64"] = app_crypto._b64e(bytes(raw_ct))
    tamper_detected = False
    try:
        svc.decrypt_from_db(tampered)
    except DBCryptoError as exc:
        tamper_detected = True
        tamper_error = str(exc)
    summary["tamper_rejected"] = tamper_detected
    if not tamper_detected:
        raise AssertionError("tampered envelope was not rejected")

    # 6c. Row-level crypto-shredding ---------------------------------------
    shred_env = svc.shred_for_db(read_envelope("NOTE-HYBRID-002"), reason="retention-expired-demo")
    conn.execute(
        "UPDATE policy_notes SET envelope=?, updated_at=datetime('now') WHERE record_id=?",
        (envelope_to_json(shred_env), "NOTE-HYBRID-002"),
    )
    conn.commit()
    shred_rejected = False
    try:
        read_decrypt("NOTE-HYBRID-002")
    except DBCryptoError as exc:
        shred_rejected = True
        shred_error = str(exc)
    others_still_ok = (
        read_decrypt("NOTE-PQC-003").decode("utf-8") == plaintexts["NOTE-PQC-003"]
        and read_decrypt("NOTE-LEGACY-001").decode("utf-8") == plaintexts["NOTE-LEGACY-001"]
    )
    summary["row_shred"] = {"decrypt_fails": shred_rejected, "other_rows_intact": others_still_ok}
    if not shred_rejected or not others_still_ok:
        raise AssertionError("row-level crypto-shredding behaviour unexpected")
    log("[5] tamper rejected; row-level crypto-shredding makes row undecryptable while other rows stay readable")

    # 6d. Key-level crypto-shredding (separate ephemeral key) --------------
    km.generate_key("marketing-temp", suite=SUITE_MLKEM768, note="ephemeral key for shred demo")
    temp_env = svc.encrypt_for_db("임시 마케팅 메모", "marketing-temp", aad="mkt:1")
    temp_ok_before = svc.decrypt_from_db(temp_env) == "임시 마케팅 메모".encode("utf-8")
    km.set_status("marketing-temp", 1, DECRYPT_ONLY, reason="preparing shred")
    km.destroy_key("marketing-temp", 1, reason="retention-expired-demo")
    key_shred_rejected = False
    try:
        svc.decrypt_from_db(temp_env)
    except DBCryptoError:
        key_shred_rejected = True
    summary["key_shred"] = {"decrypt_ok_before_destroy": temp_ok_before, "decrypt_fails_after_destroy": key_shred_rejected}
    if not (temp_ok_before and key_shred_rejected):
        raise AssertionError("key-level crypto-shredding behaviour unexpected")

    # 6e. Lock / unlock -----------------------------------------------------
    km.lock()
    locked_rejected = False
    try:
        svc.decrypt_from_db(read_envelope("NOTE-PQC-003"))
    except DBCryptoError:
        locked_rejected = True
    summary["locked_rejected"] = locked_rejected
    if not locked_rejected:
        raise AssertionError("decryption succeeded while keystore was locked")
    km.unlock(passphrase)
    unlocked_ok = read_decrypt("NOTE-PQC-003").decode("utf-8") == plaintexts["NOTE-PQC-003"]
    summary["unlocked_ok"] = unlocked_ok
    if not unlocked_ok:
        raise AssertionError("decryption failed after unlock")

    # 6f. Audit chain -------------------------------------------------------
    chain_ok, chain_msg = km.audit.verify_chain()
    summary["audit_chain"] = {"ok": chain_ok, "message": chain_msg, "entries": len(km.audit.entries())}
    if not chain_ok:
        raise AssertionError(f"audit chain invalid: {chain_msg}")
    summary["key_manager"] = km.describe()

    # close & persist summary
    conn.close()
    (out / "app_db_demo_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    log(f"[6] audit chain verified: {chain_msg}")
    log(f"[7] SQLite demo DB: {db_path}")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Q-Migrate DB crypto SDK SQLite E2E demo (offline)")
    parser.add_argument("--out", default=str(POC_DIR / "out" / "app_db_demo"))
    parser.add_argument(
        "--passphrase",
        default=os.environ.get("QMIGRATE_MASTER_PASSPHRASE", DEFAULT_PASSPHRASE),
        help="master passphrase for the demo keystore (demo default is not a secret)",
    )
    parser.add_argument("--fixtures", default=None)
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    from src.offline_guard import OfflineGuard

    with OfflineGuard():
        run_app_db_demo(args.out, args.passphrase, args.fixtures, quiet=args.quiet)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
