"""E2E tests for the offline Dual-Read demo web app (demo_web)."""
from __future__ import annotations

import http.client
import json
import sqlite3
import threading
from pathlib import Path

import pytest

from demo_web.engine import DemoEngine
from demo_web.server import create_server

POC_DIR = Path(__file__).resolve().parents[1]
STATIC_DIR = POC_DIR / "demo_web" / "static"


class HttpClient:
    """Tiny HTTP client for the local test server (no external access)."""

    def __init__(self, port: int):
        self.port = port

    def request(self, method: str, path: str, body: dict | None = None, raw: bytes | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        headers = {}
        data = None
        if raw is not None:
            data = raw
            headers["Content-Type"] = "application/json"
        elif body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        try:
            conn.request(method, path, body=data, headers=headers)
            resp = conn.getresponse()
            payload = resp.read()
            content_type = resp.getheader("Content-Type", "")
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            status = resp.status
        finally:
            conn.close()
        if "application/json" in content_type:
            return status, json.loads(payload.decode("utf-8")), resp_headers
        return status, payload, resp_headers

    def get(self, path: str):
        return self.request("GET", path)

    def post(self, path: str, body: dict | None = None):
        return self.request("POST", path, body if body is not None else {})


@pytest.fixture()
def demo_server(tmp_path: Path, fixtures_dir: Path):
    engine = DemoEngine(workspace_dir=tmp_path / "demo_ws", fixtures_dir=fixtures_dir)
    httpd = create_server(engine, host="127.0.0.1", port=0)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield HttpClient(port), engine, tmp_path / "demo_ws"
    finally:
        httpd.shutdown()
        httpd.server_close()
        engine.close()


def test_static_assets_are_offline_and_served(demo_server):
    client, _engine, _ws = demo_server

    status, body, headers = client.get("/")
    assert status == 200
    html = body.decode("utf-8")
    assert "Q-Migrate" in html and "초기화" in html and "Dual-Read" in html
    assert headers["content-type"].startswith("text/html")
    csp = headers["content-security-policy"]
    assert "default-src 'self'" in csp and "script-src 'self'" in csp and "connect-src 'self'" in csp

    status, css, headers = client.get("/static/app.css")
    assert status == 200 and headers["content-type"].startswith("text/css")
    status, js, headers = client.get("/static/app.js")
    assert status == 200 and "javascript" in headers["content-type"]
    assert len(css) > 1000 and len(js) > 1000

    # Offline principle: no CDN / external URL anywhere in the shipped static assets.
    for name in ("index.html", "app.css", "app.js"):
        text = (STATIC_DIR / name).read_text(encoding="utf-8")
        assert "http://" not in text, name
        assert "https://" not in text, name
        assert "//cdn" not in text.lower(), name
        assert "@import" not in text, name
    js_text = (STATIC_DIR / "app.js").read_text(encoding="utf-8")
    assert "XMLHttpRequest" not in js_text and "WebSocket" not in js_text

    status, body, _ = client.get("/api/health")
    assert status == 200 and body["ok"] is True and body["offline"] is True
    status, _body, _ = client.get("/favicon.ico")
    assert status == 204


def test_full_five_step_demo_scenario_e2e(demo_server):
    client, engine, workspace = demo_server

    # --- before init: state is readable, mutating endpoints are gated -------
    status, snap, _ = client.get("/api/state")
    assert status == 200 and snap["initialized"] is False
    status, err, _ = client.get("/api/records")
    assert status == 409 and err["ok"] is False

    # --- STEP 1: legacy state ------------------------------------------------
    status, res, _ = client.post("/api/reset")
    assert status == 200 and res["ok"] is True
    snap = res["state"]
    assert snap["initialized"] is True
    assert snap["counts"] == {"total": 9, "legacy": 9, "migrated": 0, "new_pqc": 0, "mixed": False}
    keys = {(k["key_id"], k["version"]): k for k in snap["keys"]}
    assert keys[("appdb-policy", 1)]["suite"] == "RSA-2048-OAEP"
    assert keys[("appdb-policy", 1)]["status"] == "decrypt_only"
    assert keys[("appdb-policy", 2)]["suite"] == "ML-KEM-768"
    assert keys[("appdb-policy", 2)]["status"] == "active"
    assert keys[("appdb-field", 2)]["status"] == "active"

    status, records_res, _ = client.get("/api/records")
    assert status == 200 and records_res["dual_read_all_ok"] is True
    records = records_res["records"]
    assert len(records) == 9
    assert all(r["generation"] == "legacy" and r["decrypt_ok"] for r in records)
    assert all(r["decrypt_path"].startswith("legacy RSA-2048") for r in records)
    assert all(len(r["plaintext_sha256"]) == 64 and r["sha256_matches"] for r in records)
    modes = {r["mode"] for r in records}
    assert modes == {"A", "B"}
    mode_a_cipher_sha = {r["record_id"]: r["payload_ciphertext_sha256"] for r in records if r["mode"] == "A"}

    # --- STEP 5 (early): 1-byte tamper test on a LEGACY row ------------------
    status, tamper_legacy_b, _ = client.post("/api/tamper-test", {"record_id": "POL-2023-001775"})
    assert status == 200
    assert tamper_legacy_b["blocked"] is True
    assert tamper_legacy_b["field"] == "legacy_ciphertext_b64"
    assert tamper_legacy_b["restored"] is True
    assert tamper_legacy_b["audit_event"] == "TAMPER_TEST_BLOCKED"
    status, tamper_legacy_a, _ = client.post("/api/tamper-test", {"record_id": "POL-2019-000412"})
    assert status == 200 and tamper_legacy_a["blocked"] is True
    assert tamper_legacy_a["field"] == "payload_ciphertext_b64"
    # restored rows still decrypt cleanly
    status, records_res, _ = client.get("/api/records")
    assert records_res["dual_read_all_ok"] is True

    # --- STEP 2: CBOM scan & HNDL priority -----------------------------------
    status, scan_res, _ = client.post("/api/scan")
    assert status == 200 and scan_res["state"]["cbom"] is not None
    cbom = scan_res["state"]["cbom"]
    assert cbom["files_scanned_count"] == 11
    assert cbom["components_total"] == 26
    assert cbom["occurrences_total"] == 35
    assert cbom["quantum_vulnerable_occurrences"] == 21
    assert cbom["classically_weak_occurrences"] == 14
    priority = scan_res["state"]["priority"]
    assert priority["unit_count"] == 9
    assert priority["tier_summary"] == {"P1": 4, "P2": 3, "P3": 2}
    units = priority["units"]
    assert units[0]["record_id"] == "POL-2019-000412"
    assert units[0]["priority_tier"] == "P1" and units[0]["hndl_risk_label"] == "CRITICAL"
    scores = [u["wspt_score"] for u in units]
    assert scores == sorted(scores, reverse=True)
    assert all(u["db_generation"] == "legacy" for u in units)

    # --- STEP 3: partial migration -> mixed state ----------------------------
    top3 = [u["record_id"] for u in units[:3]]
    status, mig_res, _ = client.post("/api/migrate", {"record_ids": top3})
    assert status == 200 and mig_res["ok"] is True
    assert mig_res["count"] == 3
    assert mig_res["counts"]["legacy"] == 6 and mig_res["counts"]["migrated"] == 3
    assert mig_res["mixed_state"] is True
    modes_migrated = {r["record_id"]: r["mode"] for r in mig_res["migrated"]}
    assert modes_migrated["POL-2023-001775"] == "B"
    for r in mig_res["migrated"]:
        assert r["suite"] == "ML-KEM-768" and r["key_version"] == 2 and r["readback_verified"] is True
        if r["mode"] == "A":
            assert r["payload_unchanged"] is True
            assert r["payload_ciphertext_before_sha256"] == r["payload_ciphertext_after_sha256"]
            assert r["payload_ciphertext_after_sha256"] == mode_a_cipher_sha[r["record_id"]]

    status, records_res, _ = client.get("/api/records")
    assert records_res["dual_read_all_ok"] is True
    assert records_res["counts"] == {"total": 9, "legacy": 6, "migrated": 3, "new_pqc": 0, "mixed": True}
    status, snap_after_partial, _ = client.get("/api/state")
    live_units = {u["record_id"]: u for u in snap_after_partial["priority"]["units"]}
    assert live_units[top3[0]]["db_generation"] == "migrated-pqc"
    by_id = {r["record_id"]: r for r in records_res["records"]}
    for rid in top3:
        rec = by_id[rid]
        assert rec["generation"] == "migrated-pqc" and rec["decrypt_ok"] is True
        assert rec["suite"] == "ML-KEM-768" and rec["key_version"] == 2
        assert "ML-KEM-768" in rec["decrypt_path"]
    legacy_left = [r for r in records_res["records"] if r["generation"] == "legacy"]
    assert len(legacy_left) == 6 and all(r["decrypt_ok"] for r in legacy_left)
    # Mode A payload ciphertext byte-identical after re-wrap
    assert by_id["POL-2019-000412"]["mode_a_payload_unchanged"] is True
    assert by_id["POL-2019-000412"]["payload_ciphertext_sha256"] == mode_a_cipher_sha["POL-2019-000412"]

    # --- STEP 3 (complete): migrate the rest ---------------------------------
    status, mig_all, _ = client.post("/api/migrate", {"all": True})
    assert status == 200 and mig_all["count"] == 6
    assert mig_all["counts"]["legacy"] == 0 and mig_all["counts"]["migrated"] == 9
    assert mig_all["mixed_state"] is False
    status, records_res, _ = client.get("/api/records")
    assert records_res["dual_read_all_ok"] is True
    assert all(r["generation"] == "migrated-pqc" for r in records_res["records"])

    # --- STEP 4: new customer record saved via web form as ML-KEM-768 --------
    new_payload = {
        "name": "홍길동(합성)",
        "product": "PQC 안심종신보험",
        "amount": "120000",
        "memo": "합성 메모 — Dual-Read 확인",
    }
    status, new_res, _ = client.post("/api/records", new_payload)
    assert status == 200 and new_res["ok"] is True
    new_rec = new_res["record"]
    env = new_res["envelope"]
    assert new_rec["record_id"] == "CUST-2026-0001"
    assert new_rec["generation"] == "new-pqc" and new_rec["generation_label"] == "신규 PQC ML-KEM-768"
    assert new_rec["suite"] == "ML-KEM-768" and new_rec["key_version"] == 2
    assert new_rec["mode"] == "NEW" and new_rec["decrypt_ok"] is True
    assert new_rec["decrypt_path"] == "app_crypto Dual-Read SDK (신규 PQC)"
    assert "홍길동(합성)" in new_rec["plaintext_preview"]
    assert env["fmt"] == "qmigrate-db-envelope/1"
    assert env["envelope_id"].startswith("env-")
    assert env["suite"] == "ML-KEM-768" and env["key_version"] == 2
    assert env["wrapped_dek_bytes"] == 1148
    assert env["roundtrip_verified"] is True

    # Stored SQLite row must contain ciphertext only (no plaintext leak).
    con = sqlite3.connect(str(workspace / "demo.sqlite"))
    con.row_factory = sqlite3.Row
    db_row = dict(
        con.execute("SELECT * FROM insurance_records WHERE record_id=?", ("CUST-2026-0001",)).fetchone()
    )
    con.close()
    raw_blob = db_row["cipher_blob"]
    assert "홍길동" not in str(db_row) and "PQC 안심종신보험" not in str(db_row)
    assert db_row["customer_label"] == "홍**"
    assert "ciphertext_b64" in raw_blob

    status, records_res, _ = client.get("/api/records")
    assert records_res["counts"] == {"total": 10, "legacy": 0, "migrated": 9, "new_pqc": 1, "mixed": False}
    assert records_res["dual_read_all_ok"] is True

    # --- STEP 5: SHA-256 integrity verification ------------------------------
    status, verify_res, _ = client.post("/api/verify/integrity", {})
    assert status == 200 and verify_res["ok"] is True
    assert verify_res["total"] == 10 and verify_res["matched"] == 10 and verify_res["mismatched"] == 0
    assert verify_res["all_match"] is True and verify_res["match_rate"] == 1.0
    assert all(r["sha256_match"] and r["decrypt_ok"] for r in verify_res["results"])

    # --- STEP 5: 1-byte tamper test on migrated and new-PQC rows ------------
    status, tamper_mig, _ = client.post("/api/tamper-test", {"record_id": "POL-2019-000412"})
    assert status == 200
    assert tamper_mig["blocked"] is True and tamper_mig["restored"] is True
    assert tamper_mig["field"] == "payload_ciphertext_b64"
    assert tamper_mig["original_ciphertext_sha256"] != tamper_mig["tampered_ciphertext_sha256"]
    assert tamper_mig["audit_event"] == "TAMPER_TEST_BLOCKED"
    assert "authentication failed" in tamper_mig["error"]

    status, tamper_new, _ = client.post("/api/tamper-test", {"record_id": "CUST-2026-0001"})
    assert status == 200
    assert tamper_new["blocked"] is True and tamper_new["restored"] is True
    assert tamper_new["field"] == "ciphertext_b64"
    assert tamper_new["generation"] == "new-pqc"
    assert tamper_new["audit_event"] == "TAMPER_TEST_BLOCKED"

    # After restore, every row still reads and verifies.
    status, records_res, _ = client.get("/api/records")
    assert records_res["dual_read_all_ok"] is True
    status, verify_res, _ = client.post("/api/verify/integrity", {})
    assert verify_res["all_match"] is True and verify_res["matched"] == 10

    # --- audit log hash chain ------------------------------------------------
    status, audit_res, _ = client.get("/api/audit?limit=100")
    assert status == 200 and audit_res["chain_ok"] is True
    events = [e["event"] for e in audit_res["entries"]]
    for expected in (
        "DEMO_INITIALIZED",
        "KEY_ROTATED",
        "CBOM_SCANNED",
        "PRIORITY_PLAN_BUILT",
        "MIGRATION_COMPLETED",
        "NEW_RECORD_SAVED_PQC",
        "INTEGRITY_VERIFIED",
        "TAMPER_TEST_BLOCKED",
    ):
        assert expected in events, expected
    # Newest first
    assert audit_res["entries"][0]["seq"] > audit_res["entries"][-1]["seq"]
    # Engine-level hash chain check
    ok, msg = engine.km.audit.verify_chain()
    assert ok, msg
    # Timestamp ordering for the tamper event
    tamper_entries = [e for e in audit_res["entries"] if e["event"] == "TAMPER_TEST_BLOCKED"]
    assert len(tamper_entries) >= 4
    assert any(e["fields"].get("record_id") == "CUST-2026-0001" and e["fields"].get("restored") is True for e in tamper_entries)


def test_error_handling_and_input_validation(demo_server):
    client, _engine, _ws = demo_server

    # uninitialized gating
    for method, path, body in (
        ("POST", "/api/scan", {}),
        ("POST", "/api/migrate", {"all": True}),
        ("POST", "/api/records", {"name": "홍길동", "product": "보험"}),
        ("POST", "/api/verify/integrity", {}),
        ("POST", "/api/tamper-test", {}),
    ):
        status, res, _ = client.post(path, body)
        assert status == 409 and res["ok"] is False, path

    status, res, _ = client.post("/api/reset")
    assert status == 200 and res["ok"] is True

    # validation errors
    status, res, _ = client.post("/api/records", {})
    assert status == 400 and "고객명" in res["error"]
    status, res, _ = client.post("/api/records", {"name": "홍길동", "product": "보험", "amount": "abc"})
    assert status == 400 and "계약금액" in res["error"]
    status, res, _ = client.post("/api/records", {"name": "홍길동", "product": "보험", "amount": "-1"})
    assert status == 400
    status, res, _ = client.post("/api/migrate", {})
    assert status == 400
    status, res, _ = client.post("/api/migrate", {"record_ids": ["NO-SUCH-ID"]})
    assert status == 404
    status, res, _ = client.post("/api/tamper-test", {"record_id": "NO-SUCH-ID"})
    assert status == 404

    # malformed JSON / unknown routes / traversal
    status, res, _ = client.request("POST", "/api/reset", raw=b"not-json")
    assert status == 400 and res["ok"] is False
    status, res, _ = client.get("/api/unknown")
    assert status == 404 and res["ok"] is False
    status, res, _ = client.get("/static/../server.py")
    assert status == 404
    status, res, _ = client.get("/static/../../README.md")
    assert status == 404
