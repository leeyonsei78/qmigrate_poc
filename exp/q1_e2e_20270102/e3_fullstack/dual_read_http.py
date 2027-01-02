#!/usr/bin/env python3
"""HTTP form of the E4 dual-read application, backed by PostgreSQL 16.

The SQL and state transitions intentionally mirror e4/e4_app.py.  Plain HTTP is
used only between the native TLS-terminating proxy and the backends.  For the
declared TCP-pass-through fallback, the same application also exposes HTTPS on
8443 with the backend's assigned certificate and TLS group.
"""
from __future__ import annotations

import hashlib
import json
import os
import ssl
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


BACKEND_ID = os.environ.get("BACKEND_ID", "unknown")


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


def handle(method: str, path: str, body: bytes) -> dict:
    parsed = urlparse(path)
    query = parse_qs(parsed.query)
    op = parsed.path.rstrip("/").lower()
    if method == "GET" and op == "/ping":
        return {"ok": True, "backend": BACKEND_ID, "protocol": "dual-read"}
    if method == "GET" and op == "/hash":
        return {"ok": True, "backend": BACKEND_ID, "hash": state_hash()}
    if method == "GET" and op == "/verify":
        prefix = query.get("prefix", [""])[0]
        count = int(psql("SELECT count(*) FROM migration_records WHERE id LIKE " + sql_quote(prefix + "%")))
        return {"ok": True, "backend": BACKEND_ID, "prefix": prefix, "committed_count": count}
    if method == "POST" and op == "/reset":
        run_id = query.get("run_id", [""])[0]
        if not run_id:
            raise ValueError("run_id is required")
        return {"ok": True, "backend": BACKEND_ID, "reset_hash": reset(run_id)}
    if method == "POST" and op == "/write":
        arg = query.get("arg", [""])[0]
        if not arg:
            raise ValueError("arg is required")
        ident = f"cutover-{arg}"
        payload = f"committed:{arg}"
        psql(
            "INSERT INTO migration_records (id, legacy_payload, pqc_payload, generation) VALUES "
            f"({sql_quote(ident)}, {sql_quote(payload)}, {sql_quote(payload)}, 'legacy')"
        )
        return {"ok": True, "backend": BACKEND_ID, "committed_id": ident}
    if method == "POST" and op == "/migrate":
        psql("UPDATE migration_records SET pqc_payload = 'PQC:' || legacy_payload, generation = 'pqc'")
        return {"ok": True, "backend": BACKEND_ID, "migrated": True}
    if method == "POST" and op == "/rollback":
        psql("UPDATE migration_records SET pqc_payload = legacy_payload, generation = 'legacy'")
        return {"ok": True, "backend": BACKEND_ID, "rolled_back": True}
    raise ValueError(f"unknown endpoint: {method} {parsed.path}")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _reply(self, status: int, payload: dict) -> None:
        encoded = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("X-Backend-ID", BACKEND_ID)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(encoded)

    def _dispatch(self) -> None:
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(content_length) if content_length else b""
            self._reply(200, handle(self.command, self.path, body))
        except Exception as exc:  # noqa: BLE001
            self._reply(500, {"ok": False, "backend": BACKEND_ID, "error": str(exc)})

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch()

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch()

    def log_message(self, _format: str, *_args) -> None:
        return


def _tls_context() -> ssl.SSLContext:
    cert = os.environ["TLS_CERT"]
    key = os.environ["TLS_KEY"]
    chain = os.environ["TLS_CHAIN"]
    combined = os.path.join(tempfile.gettempdir(), f"{BACKEND_ID}-chain.pem")
    with open(combined, "wb") as output:
        output.write(open(cert, "rb").read())
        output.write(open(chain, "rb").read())
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.set_ecdh_curve(os.environ.get("TLS_GROUP", "X25519MLKEM768"))
    context.load_cert_chain(combined, key)
    return context


def serve(port: int, context: ssl.SSLContext | None = None) -> None:
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    if context is not None:
        server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


def main() -> None:
    wait_for_db()
    initialise()
    plain = threading.Thread(target=serve, args=(8080,), daemon=True)
    plain.start()
    # Native proxy termination keeps the backend on HTTP.  Direct backend TLS
    # is enabled only for the declared TCP-pass-through fallback.
    if os.environ.get("ENABLE_BACKEND_TLS") == "tcp":
        tls = threading.Thread(target=serve, args=(8443, _tls_context()), daemon=True)
        tls.start()
    plain.join()


if __name__ == "__main__":
    main()
