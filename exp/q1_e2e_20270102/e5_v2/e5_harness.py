#!/usr/bin/env python3
"""Real SoftHSM2 PKCS#11 rotation drills and six-state controls."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import sqlite3
import subprocess
import threading
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from statistics import median

import pkcs11
from pkcs11 import Attribute, KeyType, Mechanism, ObjectClass


OUT = Path(os.environ.get("E5_OUT_DIR", "/work/out"))
ROOT = Path("/tmp/q1e5v2-softhsm")
TOKEN_DIR = ROOT / "tokens"
CONF = ROOT / "softhsm2.conf"
MODULE = "/usr/lib/softhsm/libsofthsm2.so"
TOKEN_LABEL = "q1e5v2"
PIN = "1234"
SO_PIN = "12345678"
DB_PATH = Path("/tmp/q1e5v2-rotation.sqlite3")
ROW_TARGET = int(os.environ.get("E5_ROWS", "100"))
DRILL_TARGET = int(os.environ.get("E5_DRILLS", "3"))
PKCS11_LOCK = threading.RLock()
STATES = ("pre_activation", "active", "suspended", "deactivated", "compromised", "destroyed")
ALLOWED = {
    "pre_activation": {"active", "destroyed"},
    "active": {"suspended", "deactivated", "compromised"},
    "suspended": {"active", "deactivated", "compromised"},
    "deactivated": {"compromised", "destroyed"},
    "compromised": {"destroyed"},
    "destroyed": set(),
}


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def digest(value: object) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


class AuditChain:
    def __init__(self) -> None:
        self.entries: list[dict[str, object]] = []

    def append(self, event: str, **fields: object) -> dict[str, object]:
        body: dict[str, object] = {
            "seq": len(self.entries) + 1,
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": event,
            **fields,
            "prev_hash": self.entries[-1]["hash"] if self.entries else "0" * 64,
        }
        body["hash"] = hashlib.sha256(canonical(body)).hexdigest()
        self.entries.append(body)
        return body

    @staticmethod
    def verify(entries: list[dict[str, object]]) -> tuple[bool, str]:
        previous = "0" * 64
        for expected, entry in enumerate(entries, 1):
            if entry.get("seq") != expected or entry.get("prev_hash") != previous:
                return False, f"entry {expected}: sequence or previous hash mismatch"
            body = {key: value for key, value in entry.items() if key != "hash"}
            actual = hashlib.sha256(canonical(body)).hexdigest()
            if entry.get("hash") != actual:
                return False, f"entry {expected}: hash mismatch"
            previous = str(entry["hash"])
        return True, f"ok ({len(entries)} entries)"


class Lifecycle:
    def __init__(self, audit: AuditChain) -> None:
        self.audit = audit
        self.states: dict[str, str] = {}
        self.lock = threading.Lock()

    def create(self, key_id: str) -> None:
        self.states[key_id] = "pre_activation"
        self.audit.append("KEY_CREATED", key_id=key_id, state="pre_activation")

    def transition(self, key_id: str, target: str, reason: str = "") -> None:
        with self.lock:
            source = self.states[key_id]
            if target not in STATES or target not in ALLOWED[source]:
                self.audit.append("ILLEGAL_TRANSITION_REJECTED", key_id=key_id, from_state=source, to_state=target)
                raise ValueError(f"illegal transition {source}->{target}")
            if target == "active" and any(value == "active" for other, value in self.states.items() if other != key_id):
                self.audit.append("DUAL_ACTIVE_REJECTED", key_id=key_id, from_state=source, to_state=target)
                raise ValueError("two active keys for purpose")
            self.states[key_id] = target
            self.audit.append("KEY_STATE_CHANGED", key_id=key_id, from_state=source, to_state=target, reason=reason)


class Hsm:
    def __init__(self) -> None:
        self.library = None
        self.token = None
        self.kek_labels: tuple[str, ...] = ()
        self.wrap_mechanism = Mechanism.AES_KEY_WRAP

    def initialise(self) -> dict[str, object]:
        shutil.rmtree(ROOT, ignore_errors=True)
        TOKEN_DIR.mkdir(parents=True)
        CONF.write_text(
            f"directories.tokendir = {TOKEN_DIR}\nobjectstore.backend = file\nlog.level = ERROR\n",
            encoding="utf-8",
        )
        os.environ["SOFTHSM2_CONF"] = str(CONF)
        util = shutil.which("softhsm2-util")
        if not util or not Path(MODULE).exists() or importlib.util.find_spec("pkcs11") is None:
            raise RuntimeError("SoftHSM2 utility, PKCS#11 module, or python-pkcs11 is unavailable")
        init = subprocess.run(
            [util, "--module", MODULE, "--init-token", "--free", "--label", TOKEN_LABEL, "--pin", PIN, "--so-pin", SO_PIN],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False, timeout=60,
        )
        if init.returncode:
            raise RuntimeError(f"softhsm2-util stderr: {init.stderr.strip() or init.stdout.strip()}")
        self.library = pkcs11.lib(MODULE)
        tokens = list(self.library.get_tokens(token_label=TOKEN_LABEL))
        if not tokens:
            raise RuntimeError("initialized SoftHSM2 token is not visible via python-pkcs11")
        self.token = tokens[0]
        labels = tuple(f"q1e5-v{i}" for i in range(1, 4))
        with self.token.open(user_pin=PIN, rw=True) as session:
            for label in labels:
                session.generate_key(
                    KeyType.AES,
                    key_length=256,
                    label=label,
                    store=True,
                    template={
                        Attribute.SENSITIVE: True,
                        Attribute.EXTRACTABLE: False,
                        Attribute.WRAP: True,
                        Attribute.UNWRAP: True,
                        Attribute.ENCRYPT: True,
                        Attribute.DECRYPT: True,
                    },
                )
            object_counts = {
                label: len(list(session.get_objects({Attribute.LABEL: label}))) for label in labels
            }
        self.kek_labels = labels
        probe = self.roundtrip(labels[0], b"softhsm2-real-probe")
        return {
            "backend": "SoftHSM2",
            "module": MODULE,
            "token_label": TOKEN_LABEL,
            "python_pkcs11_installed": True,
            "initialized": True,
            "real_key_labels": list(labels),
            "real_key_object_counts": object_counts,
            "probe_roundtrip_verified": probe,
            "status": "pass" if probe and all(count > 0 for count in object_counts.values()) else "fail",
        }

    def session(self):
        if self.token is None:
            raise RuntimeError("SoftHSM2 token is not initialized")
        return self.token.open(user_pin=PIN, rw=True)

    @staticmethod
    def key(session, label: str):
        keys = list(session.get_objects({Attribute.LABEL: label}))
        if not keys:
            raise RuntimeError(f"SoftHSM2 key object missing: {label}")
        return keys[0]

    def roundtrip(self, label: str, plaintext: bytes) -> bool:
        with PKCS11_LOCK:
            with self.session() as session:
                key = self.key(session, label)
                iv = os.urandom(16)
                ciphertext = key.encrypt(plaintext, mechanism=Mechanism.AES_CBC_PAD, mechanism_param=iv)
                recovered = key.decrypt(ciphertext, mechanism=Mechanism.AES_CBC_PAD, mechanism_param=iv)
                return recovered == plaintext

    def new_dek(self, session, label: str):
        return session.generate_key(
            KeyType.AES,
            key_length=256,
            label=label,
            store=False,
            template={
                Attribute.SENSITIVE: True,
                Attribute.EXTRACTABLE: True,
                Attribute.ENCRYPT: True,
                Attribute.DECRYPT: True,
            },
        )

    def wrap(self, kek, dek) -> bytes:
        try:
            return bytes(kek.wrap_key(dek, mechanism=self.wrap_mechanism))
        except Exception:
            self.wrap_mechanism = Mechanism.AES_KEY_WRAP_PAD
            return bytes(kek.wrap_key(dek, mechanism=self.wrap_mechanism))

    def unwrap(self, kek, wrapped: bytes, label: str):
        return kek.unwrap_key(
            ObjectClass.SECRET_KEY,
            KeyType.AES,
            wrapped,
            label=label,
            mechanism=self.wrap_mechanism,
            store=False,
            template={
                Attribute.SENSITIVE: True,
                Attribute.EXTRACTABLE: True,
                Attribute.ENCRYPT: True,
                Attribute.DECRYPT: True,
            },
        )


def open_db() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH, timeout=10.0, check_same_thread=False)
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA busy_timeout=5000")
    return connection


def initialise_db() -> None:
    if DB_PATH.exists():
        DB_PATH.unlink()
    with open_db() as db:
        db.executescript(
            "CREATE TABLE key_registry (version TEXT PRIMARY KEY, hsm_label TEXT NOT NULL, state TEXT NOT NULL);"
            "CREATE TABLE rotation_records ("
            "id INTEGER PRIMARY KEY, plain_hash TEXT NOT NULL, nonce BLOB NOT NULL, ciphertext BLOB NOT NULL, "
            "wrapped_dek BLOB NOT NULL, key_version TEXT NOT NULL, last_touched_ns INTEGER NOT NULL);"
        )


def set_registry(version: str, label: str, state: str) -> None:
    with open_db() as db:
        db.execute("INSERT OR REPLACE INTO key_registry(version,hsm_label,state) VALUES(?,?,?)", (version, label, state))
        db.commit()


def seed_rows(hsm: Hsm, old_version: str, drill: int) -> int:
    old_label = dict(zip((f"v{i}" for i in range(1, 4)), hsm.kek_labels))[old_version]
    with hsm.session() as session, open_db() as db:
        old_kek = hsm.key(session, old_label)
        db.execute("DELETE FROM rotation_records")
        for ident in range(ROW_TARGET):
            plaintext = f"e5-v2-drill-{drill}-row-{ident}".encode("utf-8")
            dek = hsm.new_dek(session, f"dek-{drill}-{ident}")
            nonce = os.urandom(16)
            ciphertext = dek.encrypt(plaintext, mechanism=Mechanism.AES_CBC_PAD, mechanism_param=nonce)
            wrapped = hsm.wrap(old_kek, dek)
            db.execute(
                "INSERT INTO rotation_records VALUES(?,?,?,?,?,?,?)",
                (ident, hashlib.sha256(plaintext).hexdigest(), nonce, ciphertext, wrapped, old_version, time.time_ns()),
            )
        db.commit()
        observed = int(db.execute("SELECT count(*) FROM rotation_records").fetchone()[0])
    if observed != ROW_TARGET:
        raise RuntimeError(f"seed database count assertion failed: observed {observed}, expected {ROW_TARGET}")
    return observed


class LoadWorker:
    def __init__(self, hsm: Hsm, session, stop: threading.Event, drill: int) -> None:
        self.hsm = hsm
        self.session = session
        self.stop = stop
        self.drill = drill
        self.operations = 0
        self.errors: list[str] = []
        self.latencies: list[float] = []
        self.lock = threading.Lock()

    def run(self) -> None:
        try:
            with open_db() as db:
                while not self.stop.is_set():
                    started = time.perf_counter_ns()
                    try:
                        row = db.execute(
                            "SELECT id,plain_hash,nonce,ciphertext,wrapped_dek,key_version FROM rotation_records "
                            "ORDER BY RANDOM() LIMIT 1"
                        ).fetchone()
                        if row is None:
                            continue
                        ident, expected_hash, nonce, ciphertext, wrapped, version = row
                        registry = db.execute("SELECT hsm_label FROM key_registry WHERE version=?", (version,)).fetchone()
                        if registry is None:
                            raise RuntimeError(f"missing key registry row for {version}")
                        with PKCS11_LOCK:
                            kek = self.hsm.key(self.session, registry[0])
                            dek = self.hsm.unwrap(kek, bytes(wrapped), f"load-dek-{self.drill}-{ident}")
                            plaintext = bytes(dek.decrypt(bytes(ciphertext), mechanism=Mechanism.AES_CBC_PAD, mechanism_param=bytes(nonce)))
                            new_nonce = os.urandom(16)
                            new_cipher = dek.encrypt(plaintext, mechanism=Mechanism.AES_CBC_PAD, mechanism_param=new_nonce)
                        if hashlib.sha256(plaintext).hexdigest() != expected_hash:
                            raise RuntimeError(f"load plaintext hash mismatch for row {ident}")
                        updated = db.execute(
                            "UPDATE rotation_records SET nonce=?,ciphertext=?,last_touched_ns=? "
                            "WHERE id=? AND key_version=?",
                            (new_nonce, new_cipher, time.time_ns(), ident, version),
                        ).rowcount
                        if not updated:
                            db.rollback()
                            continue
                        db.commit()
                        elapsed = (time.perf_counter_ns() - started) / 1_000_000.0
                        with self.lock:
                            self.operations += 1
                            self.latencies.append(elapsed)
                    except Exception as exc:
                        db.rollback()
                        with self.lock:
                            self.errors.append(f"{exc.__class__.__name__}: {exc}")
        except Exception as exc:
            with self.lock:
                self.errors.append(f"worker_setup:{exc.__class__.__name__}: {exc}")


def verify_rows(hsm: Hsm, expected_version: str, drill: int) -> tuple[int, int]:
    verified = 0
    observed = 0
    labels = dict(zip((f"v{i}" for i in range(1, 4)), hsm.kek_labels))
    with hsm.session() as session, open_db() as db:
        rows = db.execute(
            "SELECT id,plain_hash,nonce,ciphertext,wrapped_dek,key_version FROM rotation_records ORDER BY id"
        ).fetchall()
        observed = len(rows)
        for ident, expected_hash, nonce, ciphertext, wrapped, version in rows:
            if version != expected_version:
                raise RuntimeError(f"key version mismatch for row {ident}: {version}")
            kek = hsm.key(session, labels[version])
            dek = hsm.unwrap(kek, bytes(wrapped), f"verify-dek-{drill}-{ident}")
            plaintext = bytes(dek.decrypt(bytes(ciphertext), mechanism=Mechanism.AES_CBC_PAD, mechanism_param=bytes(nonce)))
            if hashlib.sha256(plaintext).hexdigest() != expected_hash:
                raise RuntimeError(f"byte-for-byte plaintext verification failed for row {ident}")
            verified += 1
    return observed, verified


def rotate_rows(hsm: Hsm, old_version: str, new_version: str, drill: int, stop: threading.Event) -> dict[str, object]:
    labels = dict(zip((f"v{i}" for i in range(1, 4)), hsm.kek_labels))
    updated = 0
    unwrapped_count = 0
    wrapped_count = 0
    started = time.perf_counter_ns()
    with hsm.session() as session:
        load = LoadWorker(hsm, session, stop, drill)
        workers = [threading.Thread(target=load.run, daemon=True) for _ in range(2)]
        for worker in workers:
            worker.start()
        try:
            with open_db() as db:
                with PKCS11_LOCK:
                    old_kek = hsm.key(session, labels[old_version])
                    new_kek = hsm.key(session, labels[new_version])
                rows = db.execute(
                    "SELECT id,plain_hash,nonce,ciphertext,wrapped_dek FROM rotation_records WHERE key_version=? ORDER BY id",
                    (old_version,),
                ).fetchall()
                for ident, expected_hash, nonce, ciphertext, wrapped in rows:
                    with PKCS11_LOCK:
                        old_dek = hsm.unwrap(old_kek, bytes(wrapped), f"rotate-old-{drill}-{ident}")
                        unwrapped_count += 1
                        plaintext = bytes(old_dek.decrypt(bytes(ciphertext), mechanism=Mechanism.AES_CBC_PAD, mechanism_param=bytes(nonce)))
                    if hashlib.sha256(plaintext).hexdigest() != expected_hash:
                        raise RuntimeError(f"pre-rotation plaintext mismatch for row {ident}")
                    with PKCS11_LOCK:
                        new_dek = hsm.new_dek(session, f"rotate-new-{drill}-{ident}")
                        new_nonce = os.urandom(16)
                        new_ciphertext = new_dek.encrypt(plaintext, mechanism=Mechanism.AES_CBC_PAD, mechanism_param=new_nonce)
                        new_wrapped = hsm.wrap(new_kek, new_dek)
                        wrapped_count += 1
                    changed = db.execute(
                        "UPDATE rotation_records SET nonce=?,ciphertext=?,wrapped_dek=?,key_version=?,last_touched_ns=? "
                        "WHERE id=? AND key_version=?",
                        (new_nonce, new_ciphertext, new_wrapped, new_version, time.time_ns(), ident, old_version),
                    ).rowcount
                    updated += changed
                    if changed:
                        db.commit()
        finally:
            stop.set()
            for worker in workers:
                worker.join(timeout=30)
    observed, verified = verify_rows(hsm, new_version, drill)
    with load.lock:
        operations = load.operations
        errors = list(load.errors)
        latencies = list(load.latencies)
    ordered = sorted(latencies)
    p95 = ordered[max(0, min(len(ordered) - 1, int(len(ordered) * 0.95 + 0.999999) - 1))] if ordered else None
    return {
        "records_reencrypted": updated,
        "records_observed_after_rotation": observed,
        "records_verified_byte_for_byte": verified,
        "real_dek_unwrap_operations": unwrapped_count,
        "real_dek_wrap_operations": wrapped_count,
        "real_hsm_updates": updated,
        "verification_ratio": (verified / observed) if observed else None,
        "concurrent_operations": operations,
        "concurrent_errors": len(errors),
        "concurrent_error_samples": errors[:20],
        "concurrent_p95_ms": round(p95, 3) if p95 is not None else None,
        "rotation_wall_ms": round((time.perf_counter_ns() - started) / 1_000_000.0, 3),
    }


def model_check(audit: AuditChain) -> dict[str, object]:
    legal = sum(target in ALLOWED[source] for source in STATES for target in STATES)
    illegal_expected = sum(target not in ALLOWED[source] for source in STATES for target in STATES)
    rejected = 0
    for source in STATES:
        for target in STATES:
            if target in ALLOWED[source]:
                continue
            manager = Lifecycle(audit)
            manager.states["model-key"] = source
            try:
                manager.transition("model-key", target, reason="six-state-model-check")
            except ValueError:
                rejected += 1
    return {
        "states": list(STATES),
        "ordered_state_pairs": len(STATES) * len(STATES),
        "legal_pairs": legal,
        "illegal_pairs": illegal_expected,
        "illegal_rejected": rejected,
        "illegal_expected": illegal_expected,
        "all_rejected": rejected == illegal_expected,
    }


def tamper_check(entries: list[dict[str, object]]) -> dict[str, object]:
    clean_ok, clean_message = AuditChain.verify(entries)
    serialized = b"\n".join(canonical(entry) for entry in entries) + b"\n"
    tampered = bytearray(serialized)
    if tampered:
        tampered[len(tampered) // 2] ^= 1
    changed = sum(left != right for left, right in zip(serialized, tampered))
    try:
        parsed = [json.loads(line) for line in tampered.splitlines()]
        tampered_ok, tampered_message = AuditChain.verify(parsed)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        tampered_ok, tampered_message = False, f"one-byte mutation invalidated JSON: {exc.__class__.__name__}"
    return {
        "clean_chain_ok": clean_ok,
        "clean_message": clean_message,
        "tamper_bytes_changed": changed,
        "tamper_detected": bool(changed and not tampered_ok),
        "tampered_chain_ok": tampered_ok,
        "tampered_message": tampered_message,
    }


def attempt_destroy(hsm: Hsm, version: str, label: str, audit: AuditChain) -> dict[str, object]:
    with open_db() as db:
        reference_count = int(db.execute("SELECT count(*) FROM rotation_records WHERE key_version=?", (version,)).fetchone()[0])
    if reference_count > 0:
        audit.append(
            "DTS2_DESTROY_REFUSED",
            key_version=version,
            db_active_wrapped_dek_reference_count=reference_count,
            reason="live database references remain",
        )
        return {"attempted": True, "refused": True, "db_reference_count": reference_count, "destroy_called": False}
    with hsm.session() as session:
        hsm.key(session, label).destroy()
    return {"attempted": True, "refused": False, "db_reference_count": reference_count, "destroy_called": True}


def p95(values: list[float]) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, int(len(ordered) * 0.95 + 0.999999) - 1))
    return round(ordered[index], 3)


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    audit = AuditChain()
    hsm_record: dict[str, object]
    try:
        hsm = Hsm()
        hsm_record = hsm.initialise()
        initialise_db()
        labels = dict(zip((f"v{i}" for i in range(1, 4)), hsm.kek_labels))
        for version, label in labels.items():
            set_registry(version, label, "active" if version == "v1" else "pre_activation")
        audit.append("REAL_HSM_KEYS_CREATED", labels=labels, object_counts=hsm_record["real_key_object_counts"])
        model = model_check(audit)
        drills: list[dict[str, object]] = []
        pairs = (("v1", "v2"), ("v2", "v3"), ("v1", "v3"))
        for drill, (old_version, new_version) in enumerate(pairs[:DRILL_TARGET], 1):
            manager = Lifecycle(audit)
            manager.create(old_version)
            manager.transition(old_version, "active", "real rotation setup")
            manager.create(new_version)
            try:
                manager.transition(new_version, "active", "dual-active negative control")
                dual_active_rejected = False
            except ValueError:
                dual_active_rejected = True
            seeded = seed_rows(hsm, old_version, drill)
            set_registry(old_version, labels[old_version], "compromised")
            compromise_started = time.perf_counter_ns()
            manager.transition(old_version, "compromised", "key compromise marked in live drill")
            manager.transition(new_version, "active", "new active key selected")
            real_roundtrip = hsm.roundtrip(labels[new_version], f"rotation-roundtrip-{drill}".encode("utf-8"))
            compromised_to_rotation_ms = (time.perf_counter_ns() - compromise_started) / 1_000_000.0
            stop = threading.Event()
            rotation = rotate_rows(hsm, old_version, new_version, drill, stop)
            set_registry(new_version, labels[new_version], "active")
            with open_db() as reference_db:
                observed_refs = int(reference_db.execute("SELECT count(*) FROM rotation_records WHERE key_version=?", (new_version,)).fetchone()[0])
            verified = rotation["records_verified_byte_for_byte"] == rotation["records_observed_after_rotation"] == seeded
            drill_status = all([
                dual_active_rejected,
                real_roundtrip,
                rotation["records_reencrypted"] == seeded,
                verified,
                rotation["concurrent_errors"] == 0,
            ])
            audit.append(
                "RPL1_REAL_ROTATION_COMPLETED",
                drill=drill,
                old_key=old_version,
                new_key=new_version,
                records_updated=rotation["records_reencrypted"],
                records_verified=rotation["records_verified_byte_for_byte"],
                concurrent_operations=rotation["concurrent_operations"],
            )
            drills.append({
                "drill": drill,
                "old_key": old_version,
                "new_key": new_version,
                "rows_seeded_observed": seeded,
                **rotation,
                "compromised_to_rotation_ms": round(compromised_to_rotation_ms, 3),
                "compromise_roundtrip_verified": real_roundtrip,
                "active_wrapped_reference_count": observed_refs,
                "dual_active_rejected": dual_active_rejected,
                "status": "pass" if drill_status else "fail",
            })
        with hsm.session() as session:
            active_label = labels["v3"]
            object_count_before = len(list(session.get_objects({Attribute.LABEL: active_label})))
        with open_db() as reference_db:
            db_ref_count = int(reference_db.execute("SELECT count(*) FROM rotation_records WHERE key_version='v3'").fetchone()[0])
        dts2_attempt = attempt_destroy(hsm, "v3", active_label, audit)
        dts2_refused = bool(dts2_attempt["refused"] and dts2_attempt["db_reference_count"] > 0)
        with hsm.session() as session:
            object_count_after = len(list(session.get_objects({Attribute.LABEL: active_label})))
        dts2 = {
            "refused": dts2_refused and object_count_after == object_count_before,
            "db_active_wrapped_dek_reference_count": db_ref_count,
            "hsm_object_count_before": object_count_before,
            "hsm_object_count_after": object_count_after,
            "destroy_attempted": dts2_attempt["attempted"],
            "destroy_called": dts2_attempt["destroy_called"],
        }
        chain = tamper_check(audit.entries)
        audit_path = OUT / "audit_chain.jsonl"
        audit_path.write_text("\n".join(json.dumps(entry, separators=(",", ":")) for entry in audit.entries) + "\n", encoding="utf-8", newline="\n")
        (OUT / "key_state_machine.json").write_text(json.dumps({"states": list(STATES), "allowed_transitions": {key: sorted(value) for key, value in ALLOWED.items()}, "model_check": model, "drills": drills, "dts2": dts2}, indent=2) + "\n", encoding="utf-8", newline="\n")
        (OUT / "softhsm2_probe.json").write_text(json.dumps(hsm_record, indent=2) + "\n", encoding="utf-8", newline="\n")
        errors = sum(int(drill["concurrent_errors"]) for drill in drills)
        results = {
            "schema": "q1.e5_v2.results.v1",
            "experiment": "Q1-E5v2 real SoftHSM2 re-encryption and rotation",
            "data_label": "e5-v2-real-pkcs11-sqlite",
            "states": list(STATES),
            "soft_hsm2": hsm_record,
            "model_check": model,
            "rotation_drills": drills,
            "dts2": dts2,
            "audit_chain": chain,
            "metrics": {
                "real_reencryption": [drill["records_reencrypted"] for drill in drills],
                "real_rotation_ms": [drill["compromised_to_rotation_ms"] for drill in drills],
                "concurrent_errors": errors,
                "dts2_db_refuse": int(dts2["refused"]),
                "illegal_rejected": model["illegal_rejected"],
                "illegal_expected": model["illegal_expected"],
                "tamper_detected": int(chain["tamper_detected"]),
            },
            "gates": {
                "soft_hsm2": hsm_record.get("status") == "pass",
                "six_state_model": model["all_rejected"],
                "real_rotations": len(drills) == DRILL_TARGET and all(drill["status"] == "pass" for drill in drills),
                "concurrent_load": all(drill["concurrent_operations"] > 0 and drill["concurrent_errors"] == 0 for drill in drills),
                "dts2": dts2["refused"],
                "audit_chain": chain["clean_chain_ok"] and chain["tamper_detected"],
            },
            "generated_utc": datetime.now(timezone.utc).isoformat(),
        }
        results["gates"]["gate_pass"] = all(results["gates"].values())
        results["deterministic_summary_sha256"] = digest({
            "states": list(STATES),
            "model": {key: model[key] for key in ("legal_pairs", "illegal_pairs", "illegal_rejected")},
            "rotations": [{key: drill[key] for key in ("drill", "records_reencrypted", "records_verified_byte_for_byte", "compromised_to_rotation_ms", "status")} for drill in drills],
            "dts2": dts2,
            "audit": {"clean": chain["clean_chain_ok"], "tamper": chain["tamper_detected"]},
        })
        (OUT / "results_e5_v2.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(json.dumps({"gate": results["gates"]["gate_pass"], "reencryption": results["metrics"]["real_reencryption"], "rotation_ms": results["metrics"]["real_rotation_ms"]}, sort_keys=True))
        return 0 if results["gates"]["gate_pass"] else 1
    except Exception as exc:
        error = f"{exc.__class__.__name__}: {exc}\n{traceback.format_exc()}"
        (OUT / "results_e5_v2.json").write_text(json.dumps({"schema": "q1.e5_v2.results.v1", "status": "unsupported", "stderr": error, "states": list(STATES)}, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(json.dumps({"gate": False, "status": "unsupported", "stderr": error}, sort_keys=True))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
