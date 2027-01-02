#!/usr/bin/env python3
"""Real ACCESS EXCLUSIVE lock baseline with AES-256-GCM batch re-encryption."""
from __future__ import annotations

import base64
import json
import os
import subprocess
import threading
import time
from pathlib import Path
from statistics import median

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


OUT = Path(os.environ.get("E4_OUT_DIR", "/work/out"))
ROW_TARGET = int(os.environ.get("E4_LOCK_ROWS", "10000"))
RUN_TARGET = int(os.environ.get("E4_LOCK_RUNS", "5"))
DB_ENV = os.environ.copy()


def sql(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def psql(statement: str) -> str:
    proc = subprocess.run(
        ["psql", "-v", "ON_ERROR_STOP=1", "-qAt", "-F", "\t", "-c", statement],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=180,
        env={**DB_ENV, "PGAPPNAME": "e4-v2-lock-baseline"},
    )
    if proc.returncode:
        raise RuntimeError(proc.stderr.strip() or "psql returned a failure status")
    return proc.stdout.strip()


def percentile(values: list[float], percent: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, int((percent / 100.0) * len(ordered) + 0.999999) - 1))
    return round(ordered[index], 3)


def seed(run_no: int) -> tuple[bytes, bytes, int]:
    old_key = AESGCM.generate_key(bit_length=256)
    new_key = AESGCM.generate_key(bit_length=256)
    psql(
        "CREATE TABLE IF NOT EXISTS e4_lock_records ("
        "id INTEGER PRIMARY KEY, nonce BYTEA NOT NULL, ciphertext BYTEA NOT NULL, key_version TEXT NOT NULL)"
    )
    psql("TRUNCATE e4_lock_records")
    chunk_size = 500
    for offset in range(0, ROW_TARGET, chunk_size):
        entries = []
        for ident in range(offset, min(offset + chunk_size, ROW_TARGET)):
            plain = f"lock-baseline-{run_no}-{ident}".encode("utf-8")
            nonce = os.urandom(12)
            cipher = AESGCM(old_key).encrypt(nonce, plain, None)
            entries.append(
                f"({ident},decode('{nonce.hex()}','hex'),decode('{cipher.hex()}','hex'),'v1')"
            )
        psql("INSERT INTO e4_lock_records (id,nonce,ciphertext,key_version) VALUES " + ",".join(entries))
    count = int(psql("SELECT count(*) FROM e4_lock_records"))
    if count != ROW_TARGET:
        raise RuntimeError(f"seed row count assertion failed: observed {count}, expected {ROW_TARGET}")
    return old_key, new_key, count


def run_one(run_no: int) -> dict[str, object]:
    started = time.perf_counter_ns()
    try:
        old_key, new_key, seeded_count = seed(run_no)
        rows = psql("SELECT id,encode(nonce,'hex'),encode(ciphertext,'hex') FROM e4_lock_records ORDER BY id").splitlines()
        updates: list[str] = []
        expected_plain: dict[int, bytes] = {}
        for row in rows:
            ident_text, nonce_hex, cipher_hex = row.split("\t")
            ident = int(ident_text)
            plain = AESGCM(old_key).decrypt(bytes.fromhex(nonce_hex), bytes.fromhex(cipher_hex), None)
            expected_plain[ident] = plain
            new_nonce = os.urandom(12)
            new_cipher = AESGCM(new_key).encrypt(new_nonce, plain, None)
            updates.append(
                "UPDATE e4_lock_records SET nonce=decode(" + sql(new_nonce.hex()) +
                ", 'hex'),ciphertext=decode(" + sql(new_cipher.hex()) +
                ", 'hex'),key_version='v2' WHERE id=" + str(ident) + ";"
            )
        if len(rows) != seeded_count:
            raise RuntimeError(f"fetched row count assertion failed: observed {len(rows)}, expected {seeded_count}")

        lock_ready = threading.Event()
        traffic_latencies: list[float] = []
        traffic_errors: list[str] = []
        traffic_lock = threading.Lock()

        def traffic() -> None:
            lock_ready.wait(timeout=30)
            query_started = time.perf_counter_ns()
            try:
                observed = psql("SELECT count(*) FROM e4_lock_records")
                if not observed:
                    raise RuntimeError("traffic query returned no count")
                elapsed = (time.perf_counter_ns() - query_started) / 1_000_000.0
                with traffic_lock:
                    traffic_latencies.append(elapsed)
            except Exception as exc:
                with traffic_lock:
                    traffic_errors.append(f"{exc.__class__.__name__}: {exc}")

        traffic_threads = [threading.Thread(target=traffic, daemon=True) for _ in range(12)]
        for traffic_thread in traffic_threads:
            traffic_thread.start()
        proc = subprocess.Popen(
            ["psql", "-qAt", "-v", "ON_ERROR_STOP=1"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env={**DB_ENV, "PGAPPNAME": f"e4-lock-batch-{run_no}"},
        )
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        lock_started = time.perf_counter_ns()
        proc.stdin.write("BEGIN;\nLOCK TABLE e4_lock_records IN ACCESS EXCLUSIVE MODE;\nSELECT 'LOCKED';\n")
        proc.stdin.flush()
        marker = proc.stdout.readline().strip()
        if marker != "LOCKED":
            raise RuntimeError(f"table lock marker missing: {marker!r}")
        lock_ready.set()
        for statement in updates:
            proc.stdin.write(statement + "\n")
        proc.stdin.write("COMMIT;\n")
        proc.stdin.close()
        return_code = proc.wait(timeout=180)
        stderr = proc.stderr.read().strip()
        batch_ms = (time.perf_counter_ns() - lock_started) / 1_000_000.0
        for traffic_thread in traffic_threads:
            traffic_thread.join(timeout=60)
        if return_code:
            raise RuntimeError(stderr or f"batch psql exited with status {return_code}")
        observed_updated = int(psql("SELECT count(*) FROM e4_lock_records WHERE key_version='v2'"))
        verified = 0
        for row in psql("SELECT id,encode(nonce,'hex'),encode(ciphertext,'hex'),key_version FROM e4_lock_records ORDER BY id").splitlines():
            ident_text, nonce_hex, cipher_hex, version = row.split("\t")
            ident = int(ident_text)
            plain = AESGCM(new_key).decrypt(bytes.fromhex(nonce_hex), bytes.fromhex(cipher_hex), None)
            if version != "v2" or plain != expected_plain[ident]:
                raise RuntimeError(f"byte-for-byte verification failed for row {ident}")
            verified += 1
        if observed_updated != seeded_count or verified != seeded_count:
            raise RuntimeError(
                f"database verification failed: updated={observed_updated}, verified={verified}, seeded={seeded_count}"
            )
        with traffic_lock:
            latencies = list(traffic_latencies)
            errors = list(traffic_errors)
        return {
            "run": run_no,
            "status": "pass" if not errors and latencies else "fail",
            "rows_seeded": seeded_count,
            "rows_updated_observed": observed_updated,
            "rows_verified_byte_for_byte": verified,
            "batch_reencrypted_ms": round(batch_ms, 3),
            "blocked_client_wait_ms": {
                "count": len(latencies),
                "p50": percentile(latencies, 50),
                "p95": percentile(latencies, 95),
                "samples": [round(value, 3) for value in latencies],
            },
            "concurrent_errors": errors,
            "setup_ms": round((lock_started - started) / 1_000_000.0, 3),
        }
    except Exception as exc:
        return {
            "run": run_no,
            "status": "unsupported" if isinstance(exc, (FileNotFoundError, ImportError)) else "fail",
            "stderr": f"{exc.__class__.__name__}: {exc}",
            "setup_ms": round((time.perf_counter_ns() - started) / 1_000_000.0, 3),
        }


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    rows = [run_one(run_no) for run_no in range(1, RUN_TARGET + 1)]
    waits = [row["blocked_client_wait_ms"]["samples"] for row in rows if row.get("status") == "pass"]
    samples = [value for batch in waits for value in batch]
    result = {
        "schema": "q1.e4_v2.lock_baseline.v1",
        "table": "e4_lock_records",
        "operation": "LOCK TABLE ... IN ACCESS EXCLUSIVE MODE plus AES-256-GCM decrypt/re-encrypt/UPDATE",
        "rows": rows,
        "summary": {
            "runs": len(rows),
            "pass": sum(row.get("status") == "pass" for row in rows),
            "p50_ms": percentile(samples, 50),
            "p95_ms": percentile(samples, 95),
            "observed_wait_samples": len(samples),
            "median_batch_ms": round(median([row["batch_reencrypted_ms"] for row in rows if row.get("status") == "pass"]), 3)
            if any(row.get("status") == "pass" for row in rows) else None,
        },
    }
    (OUT / "lock_baseline.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    return 0 if result["summary"]["pass"] == len(rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
