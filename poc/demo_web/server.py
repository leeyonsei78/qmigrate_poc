#!/usr/bin/env python3
"""Q-Migrate Dual-Read 무중단 조회 실전 데모 웹앱 (표준 라이브러리 전용 · 오프라인).

실행:
    python poc/demo_web/server.py                # 저장소 루트에서
    python3 demo_web/server.py                   # poc/ 디렉터리에서
    python3 demo_web/server.py --port 8765 --host 127.0.0.1

외부 웹 프레임워크·CDN 없이 Python 표준 라이브러리 ``http.server`` 로만 동작하며,
기본 바인딩은 로컬호스트(127.0.0.1)입니다. 모든 상태 파일은 로컬
``poc/out/demo_web/`` (변경 가능)에 저장됩니다.
"""
from __future__ import annotations

import argparse
import json
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
POC_DIR = HERE.parent
if str(POC_DIR) not in sys.path:
    sys.path.insert(0, str(POC_DIR))
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from demo_web.engine import DemoEngine, DemoError  # noqa: E402

APP_NAME = "qmigrate-demo-web"
MAX_BODY_BYTES = 64 * 1024
STATIC_DIR = HERE / "static"
STATIC_FILES = {
    "app.css": "text/css; charset=utf-8",
    "app.js": "application/javascript; charset=utf-8",
}
CSP_HEADER = (
    "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
    "script-src 'self'; connect-src 'self'; font-src 'self'; object-src 'none'; "
    "base-uri 'none'; frame-ancestors 'none'"
)


class DemoRequestHandler(BaseHTTPRequestHandler):
    server_version = "QMigrateDemo/1.0"
    protocol_version = "HTTP/1.1"

    # ---------------------------------------------------------------- helpers
    @property
    def engine(self) -> DemoEngine:
        return self.server.engine  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003 - stdlib hook
        sys.stderr.write("[demo-web] %s - %s\n" % (self.address_string(), fmt % args))

    def _common_headers(self, content_type: str, length: int, cache: str = "no-store") -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP_HEADER)

    def _send_json(self, payload: dict, status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self._common_headers("application/json; charset=utf-8", len(body))
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, body: bytes, content_type: str, status: int = 200) -> None:
        self.send_response(status)
        self._common_headers(content_type, len(body))
        self.end_headers()
        self.wfile.write(body)

    def _send_error_json(self, message: str, status: int) -> None:
        self._send_json({"ok": False, "error": message}, status=status)

    def _read_json_body(self) -> dict:
        raw_length = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_length)
        except ValueError as exc:
            raise DemoError("잘못된 Content-Length 입니다.", 400) from exc
        if length < 0 or length > MAX_BODY_BYTES:
            raise DemoError("요청 본문이 너무 큽니다.", 413)
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise DemoError(f"JSON 본문을 해석할 수 없습니다: {exc}", 400) from exc
        if not isinstance(data, dict):
            raise DemoError("요청 본문은 JSON 객체여야 합니다.", 400)
        return data

    # ---------------------------------------------------------------- GET
    def do_GET(self) -> None:  # noqa: N802 - stdlib hook
        path = self.path.split("?", 1)[0]
        try:
            if path in ("/", "/index.html"):
                index = STATIC_DIR / "index.html"
                self._send_bytes(index.read_bytes(), "text/html; charset=utf-8")
                return
            if path == "/favicon.ico":
                self.send_response(204)
                self._common_headers("image/x-icon", 0, cache="max-age=3600")
                self.end_headers()
                return
            if path.startswith("/static/"):
                name = path[len("/static/"):]
                if name in STATIC_FILES:
                    self._send_bytes((STATIC_DIR / name).read_bytes(), STATIC_FILES[name])
                    return
                self._send_error_json("정적 파일을 찾을 수 없습니다.", 404)
                return
            if path == "/api/health":
                self._send_json({"ok": True, "app": APP_NAME, "offline": True})
                return
            if path == "/api/state":
                self._send_json(self.engine.snapshot())
                return
            if path == "/api/records":
                self._send_json(self.engine.list_records())
                return
            if path == "/api/audit":
                limit = 50
                if "?" in self.path:
                    query = self.path.split("?", 1)[1]
                    for part in query.split("&"):
                        key, _, value = part.partition("=")
                        if key == "limit":
                            try:
                                limit = int(value)
                            except ValueError:
                                limit = 50
                self._send_json(self.engine.audit_log(limit=limit))
                return
            self._send_error_json("요청한 경로를 찾을 수 없습니다.", 404)
        except DemoError as exc:
            self._send_error_json(str(exc), exc.status)
        except Exception as exc:  # noqa: BLE001
            traceback.print_exc()
            self._send_error_json(f"서버 오류: {exc.__class__.__name__}: {exc}", 500)

    # ---------------------------------------------------------------- POST
    def do_POST(self) -> None:  # noqa: N802 - stdlib hook
        path = self.path.split("?", 1)[0]
        try:
            body = self._read_json_body()
            if path == "/api/reset":
                self.engine.reset()
                self._send_json({"ok": True, "state": self.engine.snapshot()})
                return
            if path == "/api/scan":
                self._send_json({"ok": True, "state": self.engine.scan()})
                return
            if path == "/api/migrate":
                if body.get("all") is True:
                    result = self.engine.migrate(migrate_all=True)
                else:
                    result = self.engine.migrate(record_ids=body.get("record_ids"))
                self._send_json(result)
                return
            if path == "/api/records":
                self._send_json(self.engine.add_customer(body))
                return
            if path == "/api/verify/integrity":
                self._send_json(self.engine.verify_integrity(body.get("record_ids")))
                return
            if path == "/api/tamper-test":
                restore = body.get("restore", True)
                self._send_json(
                    self.engine.tamper_test(record_id=body.get("record_id"), restore=bool(restore))
                )
                return
            self._send_error_json("요청한 경로를 찾을 수 없습니다.", 404)
        except DemoError as exc:
            self._send_error_json(str(exc), exc.status)
        except (ValueError, KeyError) as exc:
            self._send_error_json(f"입력 오류: {exc}", 400)
        except Exception as exc:  # noqa: BLE001
            traceback.print_exc()
            self._send_error_json(f"서버 오류: {exc.__class__.__name__}: {exc}", 500)


def create_server(engine: DemoEngine | None = None, host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    eng = engine or DemoEngine()
    httpd = ThreadingHTTPServer((host, port), DemoRequestHandler)
    httpd.daemon_threads = True
    httpd.engine = eng  # type: ignore[attr-defined]
    return httpd


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Q-Migrate Dual-Read 무중단 전환 데모 웹앱 (오프라인)")
    parser.add_argument("--host", default="127.0.0.1", help="바인딩 주소 (기본: 127.0.0.1 로컬 전용)")
    parser.add_argument("--port", type=int, default=8765, help="포트 (기본: 8765)")
    parser.add_argument("--workspace", default=None, help="상태 저장 디렉터리 (기본: poc/out/demo_web)")
    parser.add_argument("--fixtures", default=None, help="fixture 디렉터리 (기본: poc/fixtures)")
    parser.add_argument("--passphrase", default=None, help="데모 키스토어 마스터 패스프레이즈")
    args = parser.parse_args(argv)

    engine = DemoEngine(workspace_dir=args.workspace, fixtures_dir=args.fixtures, passphrase=args.passphrase)
    try:
        httpd = create_server(engine, host=args.host, port=args.port)
    except OSError as exc:
        print(f"ERROR: {args.host}:{args.port} 에 서버를 열 수 없습니다: {exc}", file=sys.stderr)
        return 1

    bound_host, bound_port = httpd.server_address[:2]
    print("=" * 66)
    print(" Q-Migrate 데모 웹앱 — Dual-Read 무중단 전환 · PQC(ML-KEM-768)")
    print(f" 브라우저에서 열기: http://{bound_host}:{bound_port}/")
    print(" 오프라인 데모 (외부 CDN/네트워크 호출 없음 · 합성 데이터만 사용)")
    print(" 종료: Ctrl+C")
    print("=" * 66)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n서버를 종료합니다.")
    finally:
        httpd.server_close()
        engine.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
