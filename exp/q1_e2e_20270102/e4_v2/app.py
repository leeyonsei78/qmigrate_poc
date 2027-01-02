#!/usr/bin/env python3
"""PostgreSQL-backed cutover worker used by the independent E4v2 controller."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import socketserver
import subprocess
import threading
import time
from pathlib import Path


DB_ENV = os.environ.copy()
KEYSTORE = (os.environ.get("KEYSTORE_HOST", "keystore-proxy"), int(os.environ.get("KEYSTORE_PORT", "7071")))
WORKERS: dict[str, threading.Thread] = {}
WORKERS_LOCK = threading.Lock()


def quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def psql(sql: str, *, app_name: str = "e4-v2-app") -> str:
    env = DB_ENV.copy()
    env["PGAPPNAME"] = app_name
    proc = subprocess.run(
        ["psql", "-v", "ON_ERROR_STOP=1", "-qAt", "-F", "\t", "-c", sql],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=30,
        env=env,
    )
    if proc.returncode:
        raise RuntimeError(proc.stderr.strip() or "psql failed without stderr")
    return proc.stdout.strip()


def wait_for_db() -> None:
    for _ in range(120):
        try:
            psql("SELECT 1")
            return
        except Exception:
            time.sleep(0.25)
    raise RuntimeError("PostgreSQL did not become ready")


def initialise() -> None:
    psql(
        "CREATE TABLE IF NOT EXISTS e4_records ("
        "id TEXT PRIMARY KEY, legacy_payload TEXT NOT NULL, pqc_payload BYTEA, "
        "generation TEXT NOT NULL, cipher_sha256 TEXT, cipher_key_label TEXT, "
        "updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP);"
        "ALTER TABLE e4_records ADD COLUMN IF NOT EXISTS cipher_key_label TEXT;"
        "CREATE TABLE IF NOT EXISTS e4_runs ("
        "run_id TEXT PRIMARY KEY, status TEXT NOT NULL, fault_text TEXT NOT NULL DEFAULT '', "
        "backend_pid INTEGER, heartbeat_ns BIGINT NOT NULL DEFAULT 0, updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP);"
        "CREATE TABLE IF NOT EXISTS e4_audit ("
        "id BIGSERIAL PRIMARY KEY, run_id TEXT NOT NULL, event TEXT NOT NULL, detail TEXT NOT NULL, "
        "created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP);"
    )


def state_hash() -> str:
    rows = psql(
        "SELECT id || '|' || legacy_payload || '|' || COALESCE(encode(pqc_payload, 'base64'), '') || '|' || "
        "COALESCE(cipher_key_label, '') || '|' || generation "
        "FROM e4_records ORDER BY id"
    )
    return hashlib.sha256((rows + "\n").encode("utf-8")).hexdigest()


def reset(run_id: str) -> str:
    record_count = 24
    values = []
    for index in range(record_count):
        ident = f"seed-{index:02d}"
        payload = f"legacy:{run_id}:{index:02d}"
        values.append(f"({quote(ident)}, {quote(payload)}, 'legacy')")
    psql("TRUNCATE e4_records, e4_runs")
    psql("INSERT INTO e4_records (id, legacy_payload, generation) VALUES " + ",".join(values))
    psql(
        f"INSERT INTO e4_runs (run_id, status, heartbeat_ns) VALUES ({quote(run_id)}, 'reset', {time.time_ns()})"
    )
    return state_hash()


def set_run(run_id: str, status: str, fault: str = "", pid: int | None = None) -> None:
    pid_sql = "NULL" if pid is None else str(pid)
    psql(
        "UPDATE e4_runs SET status=" + quote(status) + ", fault_text=" + quote(fault[:4000]) +
        f", backend_pid={pid_sql}, heartbeat_ns={time.time_ns()}, updated_at=CURRENT_TIMESTAMP "
        f"WHERE run_id={quote(run_id)} AND status <> 'rolled_back'"
    )


def status(run_id: str) -> dict[str, object]:
    row = psql(
        "SELECT run_id,status,fault_text,COALESCE(backend_pid,0),heartbeat_ns "
        f"FROM e4_runs WHERE run_id={quote(run_id)}"
    )
    if not row:
        return {"run_id": run_id, "status": "missing"}
    fields = row.split("\t")
    return {
        "run_id": fields[0],
        "status": fields[1],
        "fault_text": fields[2],
        "backend_pid": int(fields[3]),
        "heartbeat_ns": int(fields[4]),
    }


def keystore(command: str) -> str:
    with socket.create_connection(KEYSTORE, timeout=2.0) as sock:
        sock.settimeout(2.0)
        sock.sendall((command + "\n").encode("utf-8"))
        data = sock.recv(65536)
    if not data:
        raise ConnectionError("keystore returned an empty response")
    response = data.decode("utf-8").strip()
    if response.startswith("ERROR "):
        raise RuntimeError(response[6:])
    return response


def start_cutover(run_id: str, synchronous: bool = False) -> str:
    with WORKERS_LOCK:
        existing = WORKERS.get(run_id)
        if existing and existing.is_alive():
            raise RuntimeError("cutover already running")
        worker = threading.Thread(target=cutover_worker, args=(run_id,), daemon=True)
        WORKERS[run_id] = worker
        worker.start()
    if synchronous:
        worker.join(timeout=30)
        return "START_SYNC " + status(run_id)["status"]
    return "START accepted"


def cutover_worker(run_id: str) -> None:
    process: subprocess.Popen[str] | None = None
    try:
        records = psql("SELECT id,legacy_payload FROM e4_records ORDER BY id").splitlines()
        set_run(run_id, "running")
        process = subprocess.Popen(
            ["psql", "-qAt", "-v", "ON_ERROR_STOP=1", "-F", "\t"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env={**DB_ENV, "PGAPPNAME": f"e4-cutover-{run_id}"},
        )
        assert process.stdin is not None and process.stdout is not None and process.stderr is not None
        process.stdin.write("BEGIN;\nSELECT pg_backend_pid();\n")
        process.stdin.flush()
        pid_line = process.stdout.readline().strip()
        if not pid_line.isdigit():
            raise RuntimeError("cutover PostgreSQL backend pid was not returned")
        backend_pid = int(pid_line)
        set_run(run_id, "running", pid=backend_pid)
        middle = len(records) // 2
        for index, record in enumerate(records):
            ident, legacy = record.split("\t", 1)
            if index == middle:
                set_run(run_id, "midflight", pid=backend_pid)
            encrypted = keystore("ENC " + legacy)
            encoded = encrypted.split(" ", 2)[1]
            cipher_hash = hashlib.sha256(base64.b64decode(encoded)).hexdigest()
            statement = (
                "UPDATE e4_records SET pqc_payload=decode(" + quote(encoded) + ", 'base64'), "
                "generation='pqc', cipher_sha256=" + quote(cipher_hash) + ", cipher_key_label=" + quote(encrypted.split(" ", 2)[2]) +
                " WHERE id=" + quote(ident) + ";\n"
            )
            process.stdin.write(statement)
            process.stdin.flush()
            if index % 2 == 0:
                set_run(run_id, "midflight", pid=backend_pid)
        process.stdin.write("COMMIT;\n")
        process.stdin.close()
        return_code = process.wait(timeout=30)
        stderr = process.stderr.read().strip()
        if return_code:
            raise RuntimeError(stderr or f"cutover psql exited with status {return_code}")
        set_run(run_id, "committed", pid=backend_pid)
    except Exception as exc:
        if process and process.poll() is None:
            try:
                # Closing the real PostgreSQL client releases the transaction
                # even when the fault occurred while the client was blocked.
                process.kill()
                process.wait(timeout=5)
            except Exception:
                try:
                    process.kill()
                except OSError:
                    pass
        detail = f"{exc.__class__.__name__}: {exc}"
        try:
            set_run(run_id, "fault", detail)
        except Exception:
            # A killed database connection is itself the observed fault. The
            # controller's stale-heartbeat watchdog handles this case.
            pass


def verify_payloads(run_id: str) -> str:
    rows = psql(
        "SELECT id,legacy_payload,cipher_key_label,encode(pqc_payload,'hex') FROM e4_records "
        "WHERE generation='pqc' ORDER BY id"
    ).splitlines()
    checked = 0
    try:
        for row in rows:
            ident, legacy, key_label, encoded = row.split("\t", 3)
            encoded_b64 = base64.b64encode(bytes.fromhex(encoded)).decode("ascii")
            decoded = base64.b64decode(keystore("DEC " + encoded_b64 + " " + key_label).split(" ", 2)[1]).decode("utf-8")
            if decoded != legacy:
                raise ValueError(f"plaintext mismatch for {ident}")
            checked += 1
    except Exception as exc:
        detail = f"{exc.__class__.__name__}: {exc}"
        set_run(run_id, "fault", detail)
        raise
    return f"VERIFY {checked}"


def tamper() -> str:
    return psql(
        "WITH target AS (SELECT id FROM e4_records WHERE generation='pqc' ORDER BY id LIMIT 1) "
        "UPDATE e4_records SET pqc_payload=set_byte(pqc_payload, 0, "
        "((get_byte(pqc_payload, 0) + 1) % 256)) WHERE id IN (SELECT id FROM target) RETURNING id"
    ) or "0"


def post_recovery(run_id: str) -> str:
    ident = f"post-recovery-{run_id}"
    payload = f"recovered:{run_id}:{time.time_ns()}"
    psql(
        "INSERT INTO e4_records (id,legacy_payload,pqc_payload,generation) VALUES (" +
        f"{quote(ident)},{quote(payload)},NULL,'legacy')"
    )
    verified = psql(f"SELECT legacy_payload FROM e4_records WHERE id={quote(ident)}")
    if verified != payload:
        raise RuntimeError("post-recovery read did not match committed write")
    return "POST_RECOVERY committed"


class Handler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        line = self.rfile.readline(65536)
        if not line:
            return
        command = line.decode("utf-8").rstrip("\r\n")
        parts = command.split(" ", 2)
        op = parts[0].upper()
        try:
            if op == "PING":
                response = "PONG"
            elif op == "RESET":
                response = "RESET " + reset(parts[1])
            elif op == "HASH":
                response = "HASH " + state_hash()
            elif op == "WRITE":
                run_id = parts[1]
                ident = f"cutover-{run_id}"
                payload = f"committed:{run_id}:{time.time_ns()}"
                psql(
                    "INSERT INTO e4_records (id,legacy_payload,pqc_payload,generation) VALUES (" +
                    f"{quote(ident)},{quote(payload)},NULL,'legacy')"
                )
                response = "WRITE committed"
            elif op == "START":
                response = start_cutover(parts[1])
            elif op == "START_SYNC":
                response = start_cutover(parts[1], synchronous=True)
            elif op == "STATUS":
                response = json.dumps(status(parts[1]), sort_keys=True)
            elif op == "VERIFY":
                response = verify_payloads(parts[1])
            elif op == "TAMPER":
                response = "TAMPER updated=" + tamper()
            elif op == "POST_RECOVERY":
                response = post_recovery(parts[1])
            else:
                raise ValueError(f"unknown command: {op}")
        except Exception as exc:
            response = f"ERROR {exc.__class__.__name__}: {exc}"
        try:
            self.wfile.write((response + "\n").encode("utf-8"))
            self.wfile.flush()
        except OSError as exc:
            if op in {"START_SYNC", "START"} and len(parts) > 1:
                try:
                    set_run(parts[1], "fault", f"client disconnect: {exc.__class__.__name__}: {exc}")
                except Exception:
                    pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> None:
    wait_for_db()
    initialise()
    with Server(("0.0.0.0", 8080), Handler) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
