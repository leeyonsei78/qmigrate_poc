#!/usr/bin/env python3
"""Independent signed-plan controller and autonomous rollback watchdog."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import select
import socket
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


DB_ENV = os.environ.copy()
APP = (os.environ.get("APP_HOST", "app"), int(os.environ.get("APP_PORT", "8080")))
SECRET = os.environ.get("PLAN_SECRET", "q1-e4-v2-plan-secret").encode("utf-8")
ROLLED_BACK: set[str] = set()
ROLLED_BACK_LOCK = threading.Lock()


def quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def psql(sql: str) -> str:
    proc = subprocess.run(
        ["psql", "-v", "ON_ERROR_STOP=1", "-qAt", "-F", "\t", "-c", sql],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=20,
        env={**DB_ENV, "PGAPPNAME": "e4-v2-controller"},
    )
    if proc.returncode:
        raise RuntimeError(proc.stderr.strip() or "controller psql failed")
    return proc.stdout.strip()


def app_request(command: str, timeout: float = 30.0) -> str:
    with socket.create_connection(APP, timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall((command + "\n").encode("utf-8"))
        response = sock.recv(65536)
    if not response:
        raise ConnectionError("app returned an empty response")
    return response.decode("utf-8").strip()


def canonical_plan(plan: dict[str, object]) -> bytes:
    return json.dumps(plan, sort_keys=True, separators=(",", ":")).encode("utf-8")


def signature(plan: dict[str, object]) -> str:
    return hmac.new(SECRET, canonical_plan(plan), hashlib.sha256).hexdigest()


def audit(run_id: str, event: str, detail: dict[str, object]) -> None:
    psql(
        "INSERT INTO e4_audit (run_id,event,detail) VALUES (" +
        f"{quote(run_id)},{quote(event)},{quote(json.dumps(detail, sort_keys=True))})"
    )


def refuse(run_id: str, reason: str, supplied: dict[str, object]) -> None:
    audit(run_id, "NO_PLAN_REFUSED", {"reason": reason, "supplied": supplied})


def autonomous_rollback(run_id: str, reason: str) -> None:
    with ROLLED_BACK_LOCK:
        if run_id in ROLLED_BACK:
            return
        ROLLED_BACK.add(run_id)
    try:
        psql(
            "BEGIN;"
            "UPDATE e4_records SET pqc_payload=NULL,generation='legacy',cipher_sha256=NULL,cipher_key_label=NULL;"
            "UPDATE e4_runs SET status='rolled_back',heartbeat_ns=" + str(time.time_ns()) +
            ",updated_at=CURRENT_TIMESTAMP WHERE run_id=" + quote(run_id) + ";"
            "INSERT INTO e4_audit (run_id,event,detail) VALUES (" + quote(run_id) +"," +
            quote("AUTONOMOUS_ROLLBACK_COMMITTED") + "," +
            "json_build_object('reason'," + quote(reason) + ",'remaining_pqc',"
            "(SELECT count(*) FROM e4_records WHERE generation='pqc'))::text);"
            "COMMIT;"
        )
    except Exception:
        with ROLLED_BACK_LOCK:
            ROLLED_BACK.discard(run_id)
        raise


def watchdog() -> None:
    while True:
        try:
            rows = psql(
                "SELECT run_id,status,heartbeat_ns FROM e4_runs "
                "WHERE status IN ('running','midflight','fault')"
            ).splitlines()
            now = time.time_ns()
            for row in rows:
                if not row:
                    continue
                run_id, state, heartbeat = row.split("\t")
                stale = now - int(heartbeat) > 1_000_000_000
                if state == "fault":
                    autonomous_rollback(run_id, "app health failure")
                elif state in {"running", "midflight"} and stale:
                    autonomous_rollback(run_id, "stale app heartbeat")
        except Exception:
            pass
        time.sleep(0.05)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._send(200, {"status": "ok"})
        else:
            self._send(404, {"error": "unknown endpoint"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/cutover":
            self._send(404, {"error": "unknown endpoint"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw.decode("utf-8"))
            run_id = str(body.get("run_id", "missing-run"))
            plan = body.get("rollback_plan")
            supplied_signature = str(body.get("signature", ""))
            valid = isinstance(plan, dict) and hmac.compare_digest(signature(plan), supplied_signature)
            if not valid:
                reason = "missing_or_invalid_signed_rollback_plan"
                refuse(run_id, reason, body)
                self._send(403, {"status": "refused", "reason": reason})
                return
            audit(run_id, "CUTOVER_ACCEPTED", {"plan_hash": hashlib.sha256(canonical_plan(plan)).hexdigest()})
            mode = str(body.get("mode", "async"))
            disconnected = False
            if mode == "f4":
                readable, _, _ = select.select([self.connection], [], [], 0.05)
                if readable:
                    try:
                        disconnected = self.connection.recv(1, socket.MSG_PEEK) == b""
                    except (ConnectionResetError, OSError):
                        disconnected = True
            response = app_request(("START_SYNC " if mode == "f4" else "START ") + run_id)
            if response.startswith("ERROR "):
                raise RuntimeError(response)
            if mode == "f4" and not disconnected:
                readable, _, _ = select.select([self.connection], [], [], 0.05)
                if readable:
                    try:
                        disconnected = self.connection.recv(1, socket.MSG_PEEK) == b""
                    except (ConnectionResetError, OSError):
                        disconnected = True
            if mode == "f4" and disconnected:
                detail = "client disconnect observed on controller socket"
                psql(
                    "UPDATE e4_runs SET status='fault',fault_text=" + quote(detail) +
                    f",heartbeat_ns={time.time_ns()} WHERE run_id={quote(run_id)}"
                )
                audit(run_id, "CLIENT_DISCONNECT", {"observed": True})
            self._send(202, {"status": "accepted", "app": response})
        except (BrokenPipeError, ConnectionResetError) as exc:
            if "run_id" in locals():
                audit(run_id, "CLIENT_DISCONNECT", {"exception": f"{exc.__class__.__name__}: {exc}"})
                try:
                    psql(
                        "UPDATE e4_runs SET status='fault',fault_text=" +
                        quote(f"client disconnect: {exc.__class__.__name__}: {exc}") +
                        f",heartbeat_ns={time.time_ns()} WHERE run_id={quote(run_id)}"
                    )
                except Exception:
                    pass
        except Exception as exc:
            self._send(500, {"status": "error", "stderr": f"{exc.__class__.__name__}: {exc}"})

    def log_message(self, *_args: object) -> None:
        return

    def _send(self, status: int, body: dict[str, object]) -> None:
        data = json.dumps(body, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main() -> None:
    for _ in range(120):
        try:
            psql("SELECT 1")
            app_request("PING", timeout=2)
            break
        except Exception:
            time.sleep(0.25)
    threading.Thread(target=watchdog, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()


if __name__ == "__main__":
    main()
