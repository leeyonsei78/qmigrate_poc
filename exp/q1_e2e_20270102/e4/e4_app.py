#!/usr/bin/env python3
"""Small dual-read application backed by the real PostgreSQL 16 service.

The protocol is intentionally narrow: every state-changing command is an
individual PostgreSQL transaction, and the harness records the hash before and
after the injected fault.  This makes RPO and rollback assertions inspectable
without adding a database driver to the sealed E3 image.
"""
from __future__ import annotations

import hashlib
import os
import socketserver
import subprocess
import time


def sql_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def psql(sql: str) -> str:
    proc = subprocess.run(
        ["psql", "-v", "ON_ERROR_STOP=1", "-At", "-F", "\t", "-c", sql],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=20,
        env=os.environ,
    )
    if proc.returncode:
        raise RuntimeError(proc.stderr.strip() or "psql failed")
    return proc.stdout.strip()


def wait_for_db() -> None:
    for _ in range(60):
        try:
            psql("SELECT 1")
            return
        except Exception:
            time.sleep(0.5)
    raise RuntimeError("PostgreSQL 16 did not become ready")


def initialise() -> None:
    psql(
        "CREATE TABLE IF NOT EXISTS migration_records ("
        "id TEXT PRIMARY KEY, legacy_payload TEXT NOT NULL, pqc_payload TEXT, "
        "generation TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"
    )


def state_hash() -> str:
    rows = psql(
        "SELECT id || '|' || legacy_payload || '|' || COALESCE(pqc_payload, '') || '|' || generation "
        "FROM migration_records ORDER BY id"
    )
    return hashlib.sha256((rows + "\n").encode("utf-8")).hexdigest()


def reset(run_id: str) -> str:
    values = []
    for i in range(24):
        ident = f"seed-{i:02d}"
        payload = f"legacy:{run_id}:{i:02d}"
        values.append(f"({sql_quote(ident)}, {sql_quote(payload)}, {sql_quote(payload)}, 'legacy')")
    psql("TRUNCATE migration_records")
    psql("INSERT INTO migration_records (id, legacy_payload, pqc_payload, generation) VALUES " + ",".join(values))
    return state_hash()


def handle(command: str) -> str | None:
    parts = command.strip().split(" ", 1)
    op = parts[0].upper()
    arg = parts[1] if len(parts) == 2 else ""
    if op == "PING":
        return "PONG"
    if op == "RESET":
        return "RESET " + reset(arg)
    if op == "WRITE":
        ident = f"cutover-{arg}"
        payload = f"committed:{arg}"
        psql(
            "INSERT INTO migration_records (id, legacy_payload, pqc_payload, generation) VALUES "
            f"({sql_quote(ident)}, {sql_quote(payload)}, {sql_quote(payload)}, 'legacy')"
        )
        return "WRITE committed"
    if op == "HASH":
        return "HASH " + state_hash()
    if op == "MIGRATE":
        psql("UPDATE migration_records SET pqc_payload = 'PQC:' || legacy_payload, generation = 'pqc'")
        return "MIGRATE committed"
    if op == "ROLLBACK":
        psql("UPDATE migration_records SET pqc_payload = legacy_payload, generation = 'legacy'")
        return "ROLLBACK committed"
    if op == "TAMPER":
        psql("UPDATE migration_records SET pqc_payload = 'tampered:one-byte' WHERE id = 'seed-00'")
        return "TAMPER injected"
    if op == "HSM_DOWN":
        return "FAIL fail_closed:hsm_unavailable"
    if op == "DB_RESET":
        return "FAIL connection_reset_injected"
    if op == "TLS_INTERRUPT":
        return None
    if op == "KILL":
        # The compose restart policy brings the application back. PostgreSQL
        # state remains committed, so the harness can verify RPO after restart.
        os._exit(137)
    raise ValueError(f"unknown command: {op}")


class Handler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        line = self.rfile.readline(4096)
        if not line:
            return
        response = handle(line.decode("utf-8").rstrip("\r\n"))
        if response is not None:
            self.wfile.write((response + "\n").encode("utf-8"))
            self.wfile.flush()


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
