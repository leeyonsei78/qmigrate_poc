"""Air-gap / offline deployment tests."""
from __future__ import annotations

import socket
from pathlib import Path

import pytest

from src import prioritizer, scanner
from src.offline_guard import NetworkBlockedError, OfflineGuard
from tools.offline_audit import run_offline_audit, static_network_audit, wheelhouse_info

POC_DIR = Path(__file__).resolve().parents[1]


def test_static_network_audit_is_clean():
    audit = static_network_audit(POC_DIR)
    assert audit["clean"] is True
    assert audit["forbidden_imports_found"] == 0
    assert audit["forbidden_call_pattern_hits"] == 0
    assert "src/offline_guard.py" in audit["allowed_import_exceptions"]
    assert "run_demo.py" in audit["file_list"]
    assert "src/app_crypto.py" in audit["file_list"]
    assert "src/key_manager.py" in audit["file_list"]


def test_offline_wheelhouse_is_present():
    wh = wheelhouse_info(POC_DIR)
    assert wh["exists"] is True
    assert wh["wheel_count"] == 9
    names = wh["files"]
    assert any(n.startswith("cryptography-50.0.2-") and n.endswith(".whl") for n in names)
    assert any(n.startswith("kyber_py-1.2.0-") and n.endswith(".whl") for n in names)
    assert any(n.startswith("pytest-8.4.2-") and n.endswith(".whl") for n in names)
    assert wh["total_bytes"] > 5_000_000
    assert wh["requirements_lock"]["exists"] is True
    for entry in wh["entries"]:
        assert len(entry["sha256"]) == 64


def test_offline_audit_bundle():
    result = run_offline_audit(POC_DIR)
    assert result["static_audit"]["clean"] is True
    assert result["wheelhouse"]["wheel_count"] == 9


def test_socket_guard_blocks_and_counts_and_restores():
    original_connect = socket.socket.connect
    original_create = socket.create_connection
    original_gai = socket.getaddrinfo

    guard = OfflineGuard()
    with guard as active:
        assert active is guard
        with pytest.raises(NetworkBlockedError):
            socket.create_connection(("example.com", 443), timeout=1)
        with pytest.raises(NetworkBlockedError):
            socket.getaddrinfo("example.com", 443)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            with pytest.raises(NetworkBlockedError):
                s.connect(("203.0.113.10", 443))
        finally:
            s.close()
        assert guard.attempt_count == 3
        summary = guard.summary()
        assert summary["enforced"] is True
        assert summary["network_attempts_blocked"] == 3

    assert guard.installed is False
    assert socket.socket.connect is original_connect
    assert socket.create_connection is original_create
    assert socket.getaddrinfo is original_gai
    assert OfflineGuard.current() is None


def test_nested_guard_reuses_active_guard():
    with OfflineGuard() as outer:
        with OfflineGuard() as inner:
            assert inner is outer
            with pytest.raises(NetworkBlockedError):
                socket.gethostbyname("example.com")
        # still active in outer scope
        assert outer.installed is True
        assert OfflineGuard.current() is outer
        assert outer.attempt_count == 1
    assert outer.installed is False
    assert OfflineGuard.current() is None


def test_scan_and_priority_make_zero_network_attempts(fixtures_dir: Path):
    with OfflineGuard() as guard:
        cbom = scanner.scan_fixtures(fixtures_dir)
        records = prioritizer.load_records_from_fixtures(fixtures_dir)
        plan = prioritizer.build_priority_plan(cbom, records)
        assert plan["unit_count"] == 9
        assert guard.attempt_count == 0
