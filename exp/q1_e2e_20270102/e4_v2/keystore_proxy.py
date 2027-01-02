#!/usr/bin/env python3
"""Real TCP fault proxy in front of the SoftHSM2 sidecar."""
from __future__ import annotations

import json
import socket
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


TARGET = ("keystore", 7070)


class State:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.mode = "none"
        self.delay_ms = 0.0
        self.total = 0
        self.dropped = 0
        self.forwarded = 0
        self.last_fault = ""

    def snapshot(self) -> dict[str, object]:
        with self.lock:
            return {
                "mode": self.mode,
                "delay_ms": self.delay_ms,
                "total": self.total,
                "dropped": self.dropped,
                "forwarded": self.forwarded,
                "last_fault": self.last_fault,
            }


STATE = State()


class DataHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        payload = self.rfile.readline(65536)
        with STATE.lock:
            STATE.total += 1
            mode = STATE.mode
            delay_ms = STATE.delay_ms
            if mode == "drop":
                STATE.dropped += 1
                STATE.mode = "none"
            elif mode == "delay":
                STATE.mode = "none"
        if mode == "drop":
            self.request.shutdown(socket.SHUT_RDWR)
            self.request.close()
            return
        if mode == "delay":
            time.sleep(delay_ms / 1000.0)
        try:
            with socket.create_connection(TARGET, timeout=2.0) as upstream:
                upstream.settimeout(2.0)
                upstream.sendall(payload)
                response = upstream.recv(65536)
            if response:
                self.request.sendall(response)
                with STATE.lock:
                    STATE.forwarded += 1
        except Exception as exc:
            with STATE.lock:
                STATE.last_fault = f"{exc.__class__.__name__}: {exc}"
            try:
                self.request.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class DataServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class AdminHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        query = parse_qs(urlparse(self.path).query)
        mode = query.get("mode", [""])[0]
        if urlparse(self.path).path == "/fault" and mode in {"drop", "delay"}:
            delay = float(query.get("delay_ms", ["0"])[0]) if mode == "delay" else 0.0
            with STATE.lock:
                STATE.mode = mode
                STATE.delay_ms = delay
                STATE.last_fault = ""
            self._json(200, STATE.snapshot())
            return
        if urlparse(self.path).path == "/stats":
            self._json(200, STATE.snapshot())
            return
        self._json(404, {"error": "unknown admin path"})

    def log_message(self, *_args: object) -> None:
        return

    def _json(self, status: int, body: dict[str, object]) -> None:
        data = json.dumps(body, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main() -> None:
    data = DataServer(("0.0.0.0", 7071), DataHandler)
    admin = ThreadingHTTPServer(("0.0.0.0", 8081), AdminHandler)
    threading.Thread(target=data.serve_forever, daemon=True).start()
    admin.serve_forever()


if __name__ == "__main__":
    main()
