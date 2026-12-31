#!/usr/bin/env python3
"""IS (Information Systems) reviewer-defense extra experiments for zero-downtime PQC migration.

This script accompanies ``run_zero_downtime_e1_e4.py`` and reuses the *exact* existing
engine / storage / state-machine interfaces (:mod:`src.zero_downtime`) without modifying
any library behaviour or schema.  It adds four selectable experiments requested for the
IS revision package:

``control``
    Identical mixed reader/writer workload to E1 (same ``ConcurrentWorkload``, same
    200-record pool, same threads / seeds) running in S0 **without** any migration,
    transition, or backfill.  Reports TPS, p50/p95/p99 latency, error rate and
    invariants.  In ``full`` all seeds (default 42..46) are run; ``smoke`` runs the
    first seed only.
``batch``
    Simple alternative baseline: a stop-the-world maintenance window.  An exclusive
    workload gate is closed (blocking all reads and writes), the ``qm_records`` table
    is locked (PostgreSQL: ``BEGIN; LOCK TABLE qm_records IN ACCESS EXCLUSIVE MODE``;
    SQLite: in-process exclusive write gate), all rows are re-encrypted through the
    normal S0->S4 migration path with no concurrent traffic, the lock is released, and
    traffic resumes.  Reports total wall-clock downtime (blocked window), throughput,
    p95/p99 blocked wait, workload error rate, and invariants.
``scale``
    Zero-downtime (online) migration at larger row counts.  Reports migration
    duration, S2/S0 p95 latency ratio (same criterion as E1-H1), RSS/memory (psutil is
    optional; native fallbacks on Windows/Linux), error rate and invariants.
``large_record``
    Records with a 1 MiB payload (``--large-bytes``) through the online migration with
    a read-only workload.  Reports migration duration, envelope overhead %, p95 latency
    and invariants.

Storage backend
---------------
Default is SQLite WAL (no external DB).  Pass ``--dsn`` (for example
``postgresql://qmigrate:qmigrate_local_demo@localhost:5432/qmigrate`` from
``docker/docker-compose.yml``) to run against PostgreSQL 16.  The runner resets
``qm_records`` / ``qm_meta`` per scenario via ``engine.initialize`` (``storage.reset()``),
so use a throw-away local database only.

Outputs (written into ``--out`` directory)
------------------------------------------
``is_extras_raw.json``
    Raw measured output: provenance meta + every experiment result, including
    wall-clock, duration, latency, throughput and RSS fields.
``is_extras_deterministic.json``
    Deterministic projection of the same run: config, seeds, pass/fail flags, invariant
    results, verification counts (SHA-256 100% checks), audit-chain status and epoch
    outcomes.  Timing / wall-clock / throughput / RSS fields are intentionally excluded.
``SHA256SUMS_is_extras.txt``
    Deterministic ``sha256sum``-style manifest covering ``is_extras_deterministic.json``
    only (the raw measured output is NOT hashed there because it contains timings).

Usage (from anywhere; paths in examples assume the repository root)::

    python poc/scripts/run_is_rebuttal_extras.py --profile smoke --out /tmp/is_extras_smoke
    python poc/scripts/run_is_rebuttal_extras.py --dsn postgresql://... --profile full \
        --out poc/out/is_extras_full
    python poc/scripts/run_is_rebuttal_extras.py --experiments batch,large_record --profile smoke
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import random
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

POC_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = POC_DIR.parent
if str(POC_DIR) not in sys.path:
    sys.path.insert(0, str(POC_DIR))

from src import kem  # noqa: E402
from src.zero_downtime import (  # noqa: E402
    ConcurrentWorkload,
    PostgresStorage,
    SQLiteStorage,
    ZeroDowntimeEngine,
    latency_stats,
)

SCHEMA = "qmigrate-is-rebuttal-extras/1"
DETERMINISTIC_SCHEMA = "qmigrate-is-rebuttal-extras/deterministic/1"
KST = dt.timezone(dt.timedelta(hours=9))
RAW_FILENAME = "is_extras_raw.json"
DETERMINISTIC_FILENAME = "is_extras_deterministic.json"
CHECKSUM_FILENAME = "SHA256SUMS_is_extras.txt"
EXPERIMENT_NAMES = ("control", "batch", "scale", "large_record")
DEFAULT_SEEDS = "42,43,44,45,46"

PROFILES: dict[str, dict[str, Any]] = {
    "smoke": {
        # control: identical workload config to E1 smoke (120 records, 2r/1w, 1.5 s)
        "records": 120,
        "workload_seconds": 1.5,
        "read_threads": 2,
        "write_threads": 1,
        # batch: same seeded record count / threads as E1 smoke
        "batch_records": 120,
        "batch_warm_s": 0.30,
        "batch_post_s": 0.25,
        # scale: row counts + short dwells so smoke stays seconds-long
        "scale_rows": [200, 500],
        "scale_warm_s": 0.15,
        "scale_dwell_s": 0.05,
        # large_record: 10 x 1 MiB records, read-only workload
        "large_record_count": 10,
        "large_read_threads": 2,
        "large_warm_s": 0.20,
        "large_dwell_s": 0.05,
    },
    "full": {
        # control: identical workload config to E1 full (2000 records, 4r/4w, 20 s)
        "records": 2000,
        "workload_seconds": 20.0,
        "read_threads": 4,
        "write_threads": 4,
        # batch
        "batch_records": 2000,
        "batch_warm_s": 0.50,
        "batch_post_s": 0.50,
        # scale: 100000 is opt-in via --scale-rows so a laptop run does not stall
        "scale_rows": [2000, 10000, 50000],
        "scale_warm_s": 0.30,
        "scale_dwell_s": 0.20,
        # large_record: 50 x 1 MiB records
        "large_record_count": 50,
        "large_read_threads": 4,
        "large_warm_s": 0.30,
        "large_dwell_s": 0.20,
    },
}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _now_kst() -> str:
    return dt.datetime.now(KST).isoformat(timespec="seconds")


def _ms_since(t0: float) -> float:
    return round((time.perf_counter() - t0) * 1000.0, 3)


def _public_dsn(dsn: str | None) -> str | None:
    """Hide credentials before writing a DSN hint into the results file."""
    if not dsn:
        return None
    try:
        from urllib.parse import urlsplit, urlunsplit

        parts = urlsplit(dsn)
        host = parts.hostname or ""
        port = f":{parts.port}" if parts.port else ""
        return urlunsplit((parts.scheme, f"***@{host}{port}", parts.path, "", ""))
    except Exception:  # noqa: BLE001
        return "<dsn>"


def _git_info() -> dict[str, Any]:
    info: dict[str, Any] = {"commit": None, "branch": None, "dirty": None}
    try:
        info["commit"] = (
            subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=10,
            ).stdout.strip()
            or None
        )
        info["branch"] = (
            subprocess.run(
                ["git", "rev-parse", "--abbrev-ref", "HEAD"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=10,
            ).stdout.strip()
            or None
        )
        status = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=10,
        ).stdout
        info["dirty"] = bool(status.strip())
    except Exception:  # noqa: BLE001
        pass
    return info


def _psutil_version() -> str | None:
    try:
        import psutil

        return getattr(psutil, "__version__", "unknown")
    except Exception:  # noqa: BLE001
        return None


def _rss_source() -> str | None:
    if _psutil_version() is not None:
        return "psutil"
    if Path("/proc/self/statm").exists():
        return "procfs"
    if platform.system() == "Windows":
        return "win32-psapi"
    return None


def _rss_bytes() -> int | None:
    """Current process RSS (bytes) via psutil, /proc, or Win32 PSAPI (optional fallback)."""
    try:
        import psutil

        return int(psutil.Process().memory_info().rss)
    except Exception:  # noqa: BLE001
        pass
    try:
        statm = Path("/proc/self/statm")
        if statm.exists():
            parts = statm.read_text(encoding="ascii").split()
            if len(parts) >= 2:
                return int(parts[1]) * int(os.sysconf("SC_PAGE_SIZE"))
    except Exception:  # noqa: BLE001
        pass
    if platform.system() == "Windows":
        try:
            import ctypes
            from ctypes import wintypes

            class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            counters = _PROCESS_MEMORY_COUNTERS()
            counters.cb = ctypes.sizeof(counters)
            kernel32 = ctypes.windll.kernel32
            psapi = ctypes.windll.psapi
            kernel32.GetCurrentProcess.restype = ctypes.c_void_p
            psapi.GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD]
            psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
            handle = kernel32.GetCurrentProcess()
            if psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                return int(counters.WorkingSetSize)
        except Exception:  # noqa: BLE001
            pass
    return None


def _mb(value: int | None) -> float | None:
    if value is None:
        return None
    return round(value / (1024.0 * 1024.0), 3)


class RssSampler(threading.Thread):
    """Background poller recording process RSS (peak) while an experiment runs."""

    def __init__(self, interval_s: float = 0.05) -> None:
        super().__init__(name="qm-rss-sampler", daemon=True)
        self.interval_s = float(interval_s)
        self._stop_evt = threading.Event()
        self._samples: list[int] = []
        self._lock = threading.Lock()
        self._result: dict[str, Any] | None = None
        self.start_rss = _rss_bytes()

    def run(self) -> None:
        while not self._stop_evt.is_set():
            value = _rss_bytes()
            if value is not None:
                with self._lock:
                    self._samples.append(int(value))
            self._stop_evt.wait(self.interval_s)

    def stop(self) -> dict[str, Any]:
        if self._result is not None:
            return self._result
        self._stop_evt.set()
        if self.is_alive():
            self.join(timeout=5.0)
        end = _rss_bytes()
        with self._lock:
            samples = list(self._samples)
        if end is not None:
            samples.append(int(end))
        source = _rss_source()
        if source is None or not samples:
            self._result = {
                "available": False,
                "source": None,
                "note": "RSS source unavailable (install psutil or use the native Linux/Windows fallback)",
            }
            return self._result
        start = self.start_rss if self.start_rss is not None else samples[0]
        peak = max(samples)
        self._result = {
            "available": True,
            "source": source,
            "start_mb": _mb(start),
            "peak_mb": _mb(peak),
            "end_mb": _mb(end),
            "peak_delta_mb": round((peak - start) / (1024.0 * 1024.0), 3),
            "samples": len(samples),
        }
        return self._result


def _make_storage(dsn: str | None, sqlite_path: Path | None):
    """Fresh storage adapter for one scenario (SQLite files are removed beforehand)."""
    if dsn:
        return PostgresStorage(dsn)
    assert sqlite_path is not None
    _cleanup_sqlite(sqlite_path)
    return SQLiteStorage(sqlite_path)


def _cleanup_sqlite(sqlite_path: Path | None) -> None:
    if sqlite_path is None:
        return
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(sqlite_path) + suffix)
        if p.exists():
            try:
                p.unlink()
            except Exception:  # noqa: BLE001
                pass


def _agg(values: list[Any]) -> dict[str, Any]:
    """n / median / Q1 / Q3 / min / max across seeds (linear interpolation, R type 7)."""
    vals = sorted(float(v) for v in values if v is not None)
    n = len(vals)
    if n == 0:
        return {"n": 0, "median": None, "q1": None, "q3": None, "min": None, "max": None}

    def _pct(p: float) -> float:
        if n == 1:
            return vals[0]
        k = (n - 1) * p / 100.0
        f = int(k)
        c = min(f + 1, n - 1)
        if f == c:
            return vals[f]
        return vals[f] * (c - k) + vals[c] * (k - f)

    return {
        "n": n,
        "median": round(_pct(50.0), 4),
        "q1": round(_pct(25.0), 4),
        "q3": round(_pct(75.0), 4),
        "min": round(vals[0], 4),
        "max": round(vals[-1], 4),
    }


def latency_ratio_vs_s0(summary: dict[str, Any]) -> dict[str, Any]:
    """E1-H1-style comparison: backfill-phase (S2) tail latency vs S0 baseline."""
    per = summary.get("per_phase", {})
    s0 = per.get("S0")
    s2 = per.get("S2")
    if not s0 or not s2:
        return {"available": False, "reason": "missing S0 or S2 phase samples"}
    base95 = float(s0["latency_ms"]["p95_ms"])
    base99 = float(s0["latency_ms"]["p99_ms"])
    s2_95 = float(s2["latency_ms"]["p95_ms"])
    s2_99 = float(s2["latency_ms"]["p99_ms"])
    lim95 = max(2.0 * base95, base95 + 5.0)
    lim99 = max(2.0 * base99, base99 + 5.0)
    zero_err = float(summary.get("error_rate", 1.0)) == 0.0
    return {
        "available": True,
        "baseline_S0_p95_ms": base95,
        "baseline_S0_p99_ms": base99,
        "backfill_S2_p95_ms": s2_95,
        "backfill_S2_p99_ms": s2_99,
        "ratio_S2_over_S0_p95": round(s2_95 / base95, 3) if base95 > 0 else None,
        "ratio_S2_over_S0_p99": round(s2_99 / base99, 3) if base99 > 0 else None,
        "e1_h1_limit_p95_ms": round(lim95, 4),
        "e1_h1_limit_p99_ms": round(lim99, 4),
        "e1_h1_accepted": bool(zero_err and s2_95 <= lim95 and s2_99 <= lim99),
    }


# ---------------------------------------------------------------------------
# Maintenance-window gate (batch baseline)
# ---------------------------------------------------------------------------
class WorkloadGate:
    """Traffic gate used by the batch baseline.

    ``close_and_drain`` stops new workload operations and waits for in-flight ones to
    finish; operations that arrive while the gate is closed block inside ``enter`` and
    their blocked wait is recorded.  ``open`` releases all of them at once.
    """

    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._closed = False
        self._active = 0
        self._wait_ms: list[float] = []
        self._blocked_ops = 0

    def enter(self) -> None:
        with self._cond:
            if not self._closed:
                self._active += 1
                return
            self._blocked_ops += 1
            t0 = time.perf_counter()
            while self._closed:
                self._cond.wait()
            self._wait_ms.append((time.perf_counter() - t0) * 1000.0)
            self._active += 1

    def exit(self) -> None:
        with self._cond:
            self._active -= 1
            if self._active == 0:
                self._cond.notify_all()

    def close_and_drain(self, timeout_s: float = 30.0) -> float:
        """Close the gate and wait for in-flight operations to complete (returns drain ms)."""
        t0 = time.perf_counter()
        with self._cond:
            self._closed = True
            deadline = time.monotonic() + timeout_s
            while self._active > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._cond.wait(remaining)
        return (time.perf_counter() - t0) * 1000.0

    def open(self) -> None:
        with self._cond:
            self._closed = False
            self._cond.notify_all()

    def stats(self) -> dict[str, Any]:
        with self._cond:
            waits = list(self._wait_ms)
            blocked = int(self._blocked_ops)
        st = latency_stats(waits)
        return {
            "blocked_ops": blocked,
            "blocked_wait_ms": {
                "n": st["n"],
                "mean_ms": st["mean_ms"],
                "p50_ms": st["p50_ms"],
                "p95_ms": st["p95_ms"],
                "p99_ms": st["p99_ms"],
                "max_ms": st["max_ms"],
            },
        }


class GateEngine:
    """Engine facade for ``ConcurrentWorkload``: every data op passes the maintenance gate."""

    def __init__(self, engine: ZeroDowntimeEngine, gate: WorkloadGate) -> None:
        self._engine = engine
        self._gate = gate

    @property
    def storage(self):
        return self._engine.storage

    def phase_label(self) -> str:
        return self._engine.phase_label()

    def read_record(self, record_id: str) -> bytes:
        self._gate.enter()
        try:
            return self._engine.read_record(record_id)
        finally:
            self._gate.exit()

    def write_record(self, record_id: str, plaintext: str | bytes) -> str:
        self._gate.enter()
        try:
            return self._engine.write_record(record_id, plaintext)
        finally:
            self._gate.exit()


def _acquire_table_lock(engine: ZeroDowntimeEngine) -> dict[str, Any]:
    """Take the exclusive write block for the batch baseline.

    PostgreSQL: ``BEGIN; LOCK TABLE qm_records IN ACCESS EXCLUSIVE MODE`` on the batch
    thread's own storage connection (blocks every other session's reads and writes;
    ``EXCLUSIVE`` alone would leave SELECTs unblocked).  The whole batch migration runs
    in that transaction and ``COMMIT`` releases the lock.
    SQLite: the lock is the in-process exclusive workload gate (already closed).
    """
    storage = engine.storage
    info: dict[str, Any] = {
        "backend": storage.backend,
        "kind": "sqlite-write-gate",
        "mode": "exclusive-write-gate",
        "sql": None,
        "acquired": False,
        "released": False,
        "error": None,
    }
    if storage.backend == "postgresql":
        info["kind"] = "postgresql-table-lock"
        info["mode"] = "ACCESS EXCLUSIVE"
        info["sql"] = "BEGIN; LOCK TABLE qm_records IN ACCESS EXCLUSIVE MODE"
        storage._exec("BEGIN")  # noqa: SLF001 - reuse PostgresStorage's thread connection
        info["tx_open"] = True
        try:
            storage._exec("LOCK TABLE qm_records IN ACCESS EXCLUSIVE MODE")  # noqa: SLF001
        except Exception as exc:  # noqa: BLE001
            info["error"] = f"{type(exc).__name__}: {exc}"
            try:
                storage._exec("ROLLBACK")  # noqa: SLF001
                info["released"] = True
            except Exception:  # noqa: BLE001
                pass
            raise
    info["acquired"] = True
    return info


def _release_table_lock(engine: ZeroDowntimeEngine, info: dict[str, Any]) -> None:
    storage = engine.storage
    if info.get("kind") != "postgresql-table-lock" or not info.get("tx_open"):
        info["released"] = True
        return
    stmt = "ROLLBACK" if info.get("error") else "COMMIT"
    try:
        storage._exec(stmt)  # noqa: SLF001
        info["released"] = True
    except Exception as exc:  # noqa: BLE001
        try:
            storage._exec("ROLLBACK")  # noqa: SLF001
            info["released"] = True
        except Exception:  # noqa: BLE001
            info["release_error"] = f"{type(exc).__name__}: {exc}"


# ---------------------------------------------------------------------------
# control — E1 workload with no migration / backfill
# ---------------------------------------------------------------------------
def run_control_seed(
    args: argparse.Namespace, workdir: Path, seed: int, prof: dict[str, Any]
) -> dict[str, Any]:
    cdir = workdir / "control" / f"seed{seed}"
    cdir.mkdir(parents=True, exist_ok=True)
    db_path = None if args.dsn else cdir / "control.sqlite"
    storage = _make_storage(args.dsn, db_path)
    keystore = cdir / "control_keystore.json"

    t0 = time.perf_counter()
    engine = ZeroDowntimeEngine.initialize(
        storage=storage,
        keystore_path=keystore,
        num_records=int(prof["records"]),
        seed=seed,
    )
    init_ms = _ms_since(t0)

    record_ids = [r.record_id for r in storage.list_records()]
    pool = record_ids[: min(len(record_ids), 200)]
    duration_s = float(
        args.control_seconds if args.control_seconds is not None else prof["workload_seconds"]
    )
    workload = ConcurrentWorkload(
        engine,
        read_threads=int(prof["read_threads"]),
        write_threads=int(prof["write_threads"]),
        record_ids=pool,
        seed=seed + 7,
    )
    errors: list[str] = []
    workload.start()
    time.sleep(max(0.05, duration_s))
    summary = workload.stop()
    expected = workload.expected_hashes()
    final_verify = engine.verify_all(expected_hashes=expected)
    invariants = engine.verify_invariants()
    audit_ok, audit_msg = engine.km.audit.verify_chain()  # type: ignore[union-attr]
    epoch = engine.epoch_dict()
    total = int(final_verify.get("total", 0))
    passed = bool(
        not errors
        and summary["errors"] == 0
        and final_verify.get("sha256_match") == total
        and final_verify.get("mismatch_count") == 0
        and final_verify.get("error_count") == 0
        and final_verify.get("external_mismatch_count") == 0
        and invariants["result"] == "PASS"
        and audit_ok
        and epoch["state"] == "S0"
        and int(epoch["transition_count"]) == 0
    )
    result = {
        "experiment": "control",
        "seed": seed,
        "backend": storage.backend,
        "config": {
            "records": int(prof["records"]),
            "read_threads": int(prof["read_threads"]),
            "write_threads": int(prof["write_threads"]),
            "control_seconds": duration_s,
            "workload_new_record_every": 7,
            "note": (
                "identical ConcurrentWorkload loop to E1 (same record pool/threads/seed "
                "offset) with no migration, transition or backfill"
            ),
        },
        "init_ms": init_ms,
        "workload": summary,
        "final_verify": final_verify,
        "epoch": {
            "epoch_id": epoch["epoch_id"],
            "state": epoch["state"],
            "sealed": epoch["sealed"],
            "legacy_shredded": epoch["legacy_shredded"],
            "transition_count": epoch["transition_count"],
        },
        "invariants": invariants,
        "audit_chain": {"ok": bool(audit_ok), "message": audit_msg},
        "errors": errors,
        "passed": passed,
    }
    engine.close()
    _cleanup_sqlite(db_path)
    return result


def run_control(
    args: argparse.Namespace, workdir: Path, seeds: list[int], prof: dict[str, Any]
) -> dict[str, Any]:
    runs = [run_control_seed(args, workdir, seed, prof) for seed in seeds]
    agg = {
        "tps": _agg([r["workload"]["tps"] for r in runs]),
        "read_tps": _agg([r["workload"]["read_tps"] for r in runs]),
        "write_tps": _agg([r["workload"]["write_tps"] for r in runs]),
        "p50_ms": _agg([r["workload"]["latency_ms"]["p50_ms"] for r in runs]),
        "p95_ms": _agg([r["workload"]["latency_ms"]["p95_ms"] for r in runs]),
        "p99_ms": _agg([r["workload"]["latency_ms"]["p99_ms"] for r in runs]),
        "error_rate": _agg([r["workload"]["error_rate"] for r in runs]),
    }
    return {
        "experiment": "control",
        "config": {
            "records": int(prof["records"]),
            "read_threads": int(prof["read_threads"]),
            "write_threads": int(prof["write_threads"]),
            "control_seconds": float(
                args.control_seconds
                if args.control_seconds is not None
                else prof["workload_seconds"]
            ),
            "workload_new_record_every": 7,
            "description": "E1 mixed reader/writer workload in S0 with no migration or backfill",
        },
        "seeds": list(seeds),
        "runs": runs,
        "aggregate": agg,
        "all_passed": all(r["passed"] for r in runs),
    }


# ---------------------------------------------------------------------------
# batch — stop-the-world alternative baseline
# ---------------------------------------------------------------------------
def run_batch_seed(
    args: argparse.Namespace, workdir: Path, seed: int, prof: dict[str, Any]
) -> dict[str, Any]:
    bdir = workdir / "batch" / f"seed{seed}"
    bdir.mkdir(parents=True, exist_ok=True)
    db_path = None if args.dsn else bdir / "batch.sqlite"
    storage = _make_storage(args.dsn, db_path)
    keystore = bdir / "batch_keystore.json"

    t0 = time.perf_counter()
    engine = ZeroDowntimeEngine.initialize(
        storage=storage,
        keystore_path=keystore,
        num_records=int(prof["batch_records"]),
        seed=seed,
    )
    init_ms = _ms_since(t0)

    record_ids = [r.record_id for r in storage.list_records()]
    pool = record_ids[: min(len(record_ids), 200)]
    gate = WorkloadGate()
    proxy = GateEngine(engine, gate)
    workload = ConcurrentWorkload(
        proxy,
        read_threads=int(prof["read_threads"]),
        write_threads=int(prof["write_threads"]),
        record_ids=pool,
        seed=seed + 7,
    )
    warm_s = float(prof["batch_warm_s"])
    post_s = float(prof["batch_post_s"])

    errors: list[str] = []
    phase: dict[str, float] = {}
    backfill: dict[str, Any] = {}
    verify_s2: dict[str, Any] | None = None
    verify_s4_locked: dict[str, Any] | None = None
    lock_info: dict[str, Any] = {
        "backend": storage.backend,
        "kind": "postgresql-table-lock" if args.dsn else "sqlite-write-gate",
        "mode": "ACCESS EXCLUSIVE" if args.dsn else "exclusive-write-gate",
        "sql": "BEGIN; LOCK TABLE qm_records IN ACCESS EXCLUSIVE MODE" if args.dsn else None,
        "acquired": False,
        "released": False,
        "error": None,
    }

    workload.start()
    time.sleep(warm_s)

    # --- maintenance window starts: close the workload gate, drain in-flight ops ----
    t_close = time.perf_counter()
    drain_ms = gate.close_and_drain()
    t_blocked_start = time.perf_counter()

    try:
        t = time.perf_counter()
        lock_info = _acquire_table_lock(engine)
        phase["lock_acquire_ms"] = _ms_since(t)

        t = time.perf_counter()
        engine.enter_dual_write("batch baseline: S0->S1 under exclusive lock")
        phase["S1_transition_ms"] = _ms_since(t)

        t = time.perf_counter()
        engine.start_backfill_phase("batch baseline: S1->S2 backfill under exclusive lock")
        phase["S2_transition_ms"] = _ms_since(t)

        t = time.perf_counter()
        backfill = engine.run_backfill(batch_size=128)
        phase["S2_backfill_ms"] = _ms_since(t)

        t = time.perf_counter()
        verify_s2 = engine.verify_all()
        phase["verify_S2_ms"] = _ms_since(t)

        t = time.perf_counter()
        engine.cutover("batch baseline: S2->S3 cutover under exclusive lock")
        phase["S3_transition_ms"] = _ms_since(t)

        t = time.perf_counter()
        engine.seal("batch baseline: commit S3 epoch seal")
        phase["S3_seal_ms"] = _ms_since(t)

        t = time.perf_counter()
        engine.shred_legacy_key("batch baseline: S3->S4 crypto-shred legacy key")
        phase["S4_transition_ms"] = _ms_since(t)

        t = time.perf_counter()
        verify_s4_locked = engine.verify_all()
        phase["verify_S4_ms"] = _ms_since(t)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"{type(exc).__name__}: {exc}")
        lock_info["error"] = True
    finally:
        t = time.perf_counter()
        try:
            _release_table_lock(engine, lock_info)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"lock release: {type(exc).__name__}: {exc}")
        phase["lock_release_ms"] = _ms_since(t)

    t_blocked_end = time.perf_counter()
    gate.open()  # --- maintenance window ends: traffic resumes -----------------------
    time.sleep(post_s)
    summary = workload.stop()
    gate_stats = gate.stats()

    expected = workload.expected_hashes()
    final_verify = engine.verify_all(expected_hashes=expected) if not errors else {}
    invariants = engine.verify_invariants()
    audit_ok, audit_msg = engine.km.audit.verify_chain()  # type: ignore[union-attr]
    epoch = engine.epoch_dict()

    downtime_ms = round((t_blocked_end - t_close) * 1000.0, 3)
    window_ms = round((t_blocked_end - t_blocked_start) * 1000.0, 3)
    window_s = max(1e-9, downtime_ms / 1000.0)
    available_s = max(1e-9, float(summary["window_s"]) - downtime_ms / 1000.0)
    total = int(final_verify.get("total", 0)) if final_verify else 0

    passed = bool(
        not errors
        and lock_info.get("acquired")
        and lock_info.get("released")
        and summary["errors"] == 0
        and backfill.get("verify_fail", 0) == 0
        and backfill.get("backfill_pending", 1) == 0
        and bool(verify_s2)
        and verify_s2.get("sha256_match") == verify_s2.get("total")
        and verify_s2.get("mismatch_count") == 0
        and verify_s2.get("error_count") == 0
        and bool(verify_s4_locked)
        and verify_s4_locked.get("sha256_match") == verify_s4_locked.get("total")
        and verify_s4_locked.get("mismatch_count") == 0
        and verify_s4_locked.get("error_count") == 0
        and final_verify.get("sha256_match") == total
        and final_verify.get("mismatch_count") == 0
        and final_verify.get("error_count") == 0
        and final_verify.get("external_mismatch_count") == 0
        and invariants["result"] == "PASS"
        and audit_ok
        and epoch["state"] == "S4"
    )

    result = {
        "experiment": "batch",
        "seed": seed,
        "backend": storage.backend,
        "config": {
            "records": int(prof["batch_records"]),
            "read_threads": int(prof["read_threads"]),
            "write_threads": int(prof["write_threads"]),
            "warm_s": warm_s,
            "post_s": post_s,
            "workload_new_record_every": 7,
        },
        "init_ms": init_ms,
        "lock_info": lock_info,
        "downtime_ms": downtime_ms,
        "lock_window_ms": window_ms,
        "downtime_breakdown_ms": {
            "drain_inflight_ms": round(drain_ms, 3),
            "lock_acquire_ms": phase.get("lock_acquire_ms"),
            "S1_transition_ms": phase.get("S1_transition_ms"),
            "S2_transition_ms": phase.get("S2_transition_ms"),
            "S2_backfill_ms": phase.get("S2_backfill_ms"),
            "verify_S2_ms": phase.get("verify_S2_ms"),
            "S3_transition_ms": phase.get("S3_transition_ms"),
            "S3_seal_ms": phase.get("S3_seal_ms"),
            "S4_transition_ms": phase.get("S4_transition_ms"),
            "verify_S4_ms": phase.get("verify_S4_ms"),
            "lock_release_ms": phase.get("lock_release_ms"),
        },
        "reencrypt_records_per_sec": backfill.get("records_per_sec"),
        "reencrypt_records_per_sec_wall": round(
            float(backfill.get("processed_this_run", 0)) / window_s, 2
        ),
        "workload_observed_tps": summary["tps"],
        "workload_available_time_tps": round(float(summary["total_ops"]) / available_s, 2)
        if summary["total_ops"]
        else 0.0,
        "blocked_ops": gate_stats["blocked_ops"],
        "blocked_wait_ms": gate_stats["blocked_wait_ms"],
        "backfill": backfill,
        "verify_S2_dual": verify_s2,
        "verify_S4_locked": verify_s4_locked,
        "final_verify_S4": final_verify,
        "workload": summary,
        "epoch": {
            "epoch_id": epoch["epoch_id"],
            "state": epoch["state"],
            "sealed": epoch["sealed"],
            "legacy_shredded": epoch["legacy_shredded"],
            "transition_count": epoch["transition_count"],
        },
        "invariants": invariants,
        "audit_chain": {"ok": bool(audit_ok), "message": audit_msg},
        "errors": errors,
        "passed": passed,
    }
    engine.close()
    _cleanup_sqlite(db_path)
    return result


def run_batch(
    args: argparse.Namespace, workdir: Path, seeds: list[int], prof: dict[str, Any]
) -> dict[str, Any]:
    runs = [run_batch_seed(args, workdir, seed, prof) for seed in seeds]
    agg = {
        "downtime_ms": _agg([r["downtime_ms"] for r in runs]),
        "lock_window_ms": _agg([r["lock_window_ms"] for r in runs]),
        "blocked_wait_p95_ms": _agg([r["blocked_wait_ms"]["p95_ms"] for r in runs]),
        "blocked_wait_p99_ms": _agg([r["blocked_wait_ms"]["p99_ms"] for r in runs]),
        "reencrypt_records_per_sec": _agg([r["reencrypt_records_per_sec"] for r in runs]),
        "workload_observed_tps": _agg([r["workload_observed_tps"] for r in runs]),
        "workload_available_time_tps": _agg([r["workload_available_time_tps"] for r in runs]),
        "workload_error_rate": _agg([r["workload"]["error_rate"] for r in runs]),
    }
    return {
        "experiment": "batch",
        "config": {
            "records": int(prof["batch_records"]),
            "read_threads": int(prof["read_threads"]),
            "write_threads": int(prof["write_threads"]),
            "warm_s": float(prof["batch_warm_s"]),
            "post_s": float(prof["batch_post_s"]),
            "workload_new_record_every": 7,
            "lock_mode": (
                "PostgreSQL: BEGIN; LOCK TABLE qm_records IN ACCESS EXCLUSIVE MODE "
                "(blocks reads and writes) | SQLite: in-process exclusive workload gate"
            ),
            "description": (
                "stop-the-world alternative baseline: traffic blocked for the whole "
                "S0->S4 migration (re-encrypt all rows in batch), then released"
            ),
        },
        "seeds": list(seeds),
        "runs": runs,
        "aggregate": agg,
        "all_passed": all(r["passed"] for r in runs),
    }


# ---------------------------------------------------------------------------
# scale — online migration at larger row counts
# ---------------------------------------------------------------------------
def run_scale_case(
    args: argparse.Namespace,
    workdir: Path,
    rows: int,
    seed: int,
    prof: dict[str, Any],
) -> dict[str, Any]:
    sdir = workdir / "scale" / f"rows{rows}_seed{seed}"
    sdir.mkdir(parents=True, exist_ok=True)
    db_path = None if args.dsn else sdir / "scale.sqlite"
    storage = _make_storage(args.dsn, db_path)
    keystore = sdir / "scale_keystore.json"

    sampler = RssSampler()
    sampler.start()

    t0 = time.perf_counter()
    engine = ZeroDowntimeEngine.initialize(
        storage=storage, keystore_path=keystore, num_records=int(rows), seed=seed
    )
    init_ms = _ms_since(t0)

    record_ids = [r.record_id for r in storage.list_records()]
    pool = record_ids[: min(len(record_ids), 200)]
    workload = ConcurrentWorkload(
        engine,
        read_threads=int(prof["read_threads"]),
        write_threads=int(prof["write_threads"]),
        record_ids=pool,
        seed=seed + 7,
    )
    warm = float(prof["scale_warm_s"])
    dwell = float(prof["scale_dwell_s"])

    errors: list[str] = []
    phase_timings: dict[str, float] = {}
    backfill: dict[str, Any] = {}
    migration_ms: float | None = None

    workload.start()
    time.sleep(warm)
    try:
        t_mig = time.perf_counter()
        t = time.perf_counter()
        engine.enter_dual_write("scale: S0->S1 enable dual-write")
        phase_timings["S1_transition_ms"] = _ms_since(t)
        time.sleep(dwell)

        t = time.perf_counter()
        engine.start_backfill_phase("scale: S1->S2 start online backfill")
        phase_timings["S2_transition_ms"] = _ms_since(t)
        t = time.perf_counter()
        backfill = engine.run_backfill(batch_size=128)
        phase_timings["S2_backfill_ms"] = _ms_since(t)

        t = time.perf_counter()
        engine.cutover("scale: S2->S3 cutover reads to PQC")
        phase_timings["S3_transition_ms"] = _ms_since(t)
        time.sleep(dwell)

        t = time.perf_counter()
        engine.seal("scale: commit S3 epoch seal")
        phase_timings["S3_seal_ms"] = _ms_since(t)
        time.sleep(dwell)

        t = time.perf_counter()
        engine.shred_legacy_key("scale: S3->S4 crypto-shred legacy key")
        phase_timings["S4_transition_ms"] = _ms_since(t)
        migration_ms = round((time.perf_counter() - t_mig) * 1000.0, 3)
        time.sleep(dwell)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"{type(exc).__name__}: {exc}")

    summary = workload.stop()
    expected = workload.expected_hashes()
    final_verify = engine.verify_all(expected_hashes=expected) if not errors else {}
    invariants = engine.verify_invariants()
    audit_ok, audit_msg = engine.km.audit.verify_chain()  # type: ignore[union-attr]
    epoch = engine.epoch_dict()
    memory = sampler.stop()
    ratio = latency_ratio_vs_s0(summary)
    total = int(final_verify.get("total", 0)) if final_verify else 0

    passed = bool(
        not errors
        and summary["errors"] == 0
        and backfill.get("verify_fail", 0) == 0
        and backfill.get("backfill_pending", 1) == 0
        and final_verify.get("sha256_match") == total
        and final_verify.get("mismatch_count") == 0
        and final_verify.get("error_count") == 0
        and final_verify.get("external_mismatch_count") == 0
        and invariants["result"] == "PASS"
        and audit_ok
        and epoch["state"] == "S4"
    )

    result = {
        "experiment": "scale",
        "rows": int(rows),
        "seed": seed,
        "backend": storage.backend,
        "config": {
            "records": int(rows),
            "read_threads": int(prof["read_threads"]),
            "write_threads": int(prof["write_threads"]),
            "warm_s": warm,
            "dwell_s": dwell,
            "workload_new_record_every": 7,
            "intermediate_verify": "skipped (final S4 verification only, to keep large-row runs bounded)",
        },
        "init_ms": init_ms,
        "migration_duration_ms": migration_ms,
        "phase_timings_ms": phase_timings,
        "backfill": backfill,
        "workload": summary,
        "latency_ratio_s2_over_s0": ratio,
        "final_verify_S4": final_verify,
        "memory": memory,
        "epoch": {
            "epoch_id": epoch["epoch_id"],
            "state": epoch["state"],
            "sealed": epoch["sealed"],
            "legacy_shredded": epoch["legacy_shredded"],
            "transition_count": epoch["transition_count"],
        },
        "invariants": invariants,
        "audit_chain": {"ok": bool(audit_ok), "message": audit_msg},
        "errors": errors,
        "passed": passed,
    }
    engine.close()
    _cleanup_sqlite(db_path)
    return result


def run_scale(
    args: argparse.Namespace,
    workdir: Path,
    scale_rows: list[int],
    seed: int,
    prof: dict[str, Any],
) -> dict[str, Any]:
    cases = [run_scale_case(args, workdir, rows, seed, prof) for rows in scale_rows]
    return {
        "experiment": "scale",
        "config": {
            "scale_rows": list(scale_rows),
            "seed": seed,
            "read_threads": int(prof["read_threads"]),
            "write_threads": int(prof["write_threads"]),
            "warm_s": float(prof["scale_warm_s"]),
            "dwell_s": float(prof["scale_dwell_s"]),
            "workload_new_record_every": 7,
            "description": "online S0->S4 migration at larger row counts with live mixed workload",
        },
        "cases": cases,
        "all_passed": all(c["passed"] for c in cases),
    }


# ---------------------------------------------------------------------------
# large_record — 1 MiB payload records through the online migration
# ---------------------------------------------------------------------------
def _large_payload(nbytes: int, seed: int, idx: int) -> bytes:
    head = f"qmigrate-is-large-record|seed={seed}|idx={idx}|bytes={nbytes}|".encode("utf-8")
    if len(head) >= nbytes:
        return head[:nbytes]
    rng = random.Random(seed * 100003 + idx)
    return head + rng.randbytes(nbytes - len(head))


def _overhead_block(rows: list[Any], plain_bytes: int) -> dict[str, Any]:
    pqc_sizes = [len((r.pqc_envelope or "").encode("utf-8")) for r in rows if r.pqc_envelope]
    legacy_sizes = [len((r.legacy_envelope or "").encode("utf-8")) for r in rows if r.legacy_envelope]

    def _size_stats(sizes: list[int]) -> dict[str, Any]:
        if not sizes:
            return {"n": 0, "mean_bytes": None, "min_bytes": None, "max_bytes": None}
        return {
            "n": len(sizes),
            "mean_bytes": round(sum(sizes) / len(sizes), 1),
            "min_bytes": min(sizes),
            "max_bytes": max(sizes),
        }

    def _pct_stats(sizes: list[int]) -> dict[str, Any]:
        if not sizes or plain_bytes <= 0:
            return {"n": 0, "mean_pct": None, "min_pct": None, "max_pct": None}
        pcts = [(s - plain_bytes) / float(plain_bytes) * 100.0 for s in sizes]
        return {
            "n": len(pcts),
            "mean_pct": round(sum(pcts) / len(pcts), 4),
            "min_pct": round(min(pcts), 4),
            "max_pct": round(max(pcts), 4),
        }

    pqc_size = _size_stats(pqc_sizes)
    legacy_size = _size_stats(legacy_sizes)
    ratio = None
    if pqc_size["mean_bytes"] and legacy_size["mean_bytes"]:
        ratio = round(pqc_size["mean_bytes"] / legacy_size["mean_bytes"], 4)
    return {
        "plaintext_bytes": int(plain_bytes),
        "formula": "(len(envelope_json_utf8_bytes) - plaintext_bytes) / plaintext_bytes * 100",
        "pqc_envelope_bytes": pqc_size,
        "legacy_envelope_bytes": legacy_size,
        "pqc_overhead_pct": _pct_stats(pqc_sizes),
        "legacy_overhead_pct": _pct_stats(legacy_sizes),
        "pqc_over_legacy_size_ratio": ratio,
    }


def run_large_record_seed(
    args: argparse.Namespace, workdir: Path, seed: int, prof: dict[str, Any]
) -> dict[str, Any]:
    ldir = workdir / "large_record" / f"seed{seed}"
    ldir.mkdir(parents=True, exist_ok=True)
    db_path = None if args.dsn else ldir / "large_record.sqlite"
    storage = _make_storage(args.dsn, db_path)
    keystore = ldir / "large_record_keystore.json"
    count = int(prof["large_record_count"])
    big_bytes = int(args.large_bytes)

    sampler = RssSampler()
    sampler.start()

    t0 = time.perf_counter()
    engine = ZeroDowntimeEngine.initialize(
        storage=storage, keystore_path=keystore, num_records=count, seed=seed
    )
    init_ms = _ms_since(t0)

    record_ids = [r.record_id for r in storage.list_records()]
    t = time.perf_counter()
    for idx, rid in enumerate(record_ids):
        engine.write_record(rid, _large_payload(big_bytes, seed, idx))
    large_write_ms = _ms_since(t)

    workload = ConcurrentWorkload(
        engine,
        read_threads=int(prof["large_read_threads"]),
        write_threads=0,  # read-only: keep every row at the full 1 MiB payload
        record_ids=record_ids,
        seed=seed + 7,
    )
    warm = float(prof["large_warm_s"])
    dwell = float(prof["large_dwell_s"])

    errors: list[str] = []
    phase_timings: dict[str, float] = {}
    backfill: dict[str, Any] = {}
    migration_ms: float | None = None

    workload.start()
    time.sleep(warm)
    try:
        t_mig = time.perf_counter()
        t = time.perf_counter()
        engine.enter_dual_write("large_record: S0->S1 enable dual-write")
        phase_timings["S1_transition_ms"] = _ms_since(t)
        time.sleep(dwell)

        t = time.perf_counter()
        engine.start_backfill_phase("large_record: S1->S2 start online backfill")
        phase_timings["S2_transition_ms"] = _ms_since(t)
        t = time.perf_counter()
        backfill = engine.run_backfill(batch_size=128)
        phase_timings["S2_backfill_ms"] = _ms_since(t)

        t = time.perf_counter()
        engine.cutover("large_record: S2->S3 cutover reads to PQC")
        phase_timings["S3_transition_ms"] = _ms_since(t)
        time.sleep(dwell)

        t = time.perf_counter()
        engine.seal("large_record: commit S3 epoch seal")
        phase_timings["S3_seal_ms"] = _ms_since(t)
        time.sleep(dwell)

        t = time.perf_counter()
        engine.shred_legacy_key("large_record: S3->S4 crypto-shred legacy key")
        phase_timings["S4_transition_ms"] = _ms_since(t)
        migration_ms = round((time.perf_counter() - t_mig) * 1000.0, 3)
        time.sleep(dwell)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"{type(exc).__name__}: {exc}")

    summary = workload.stop()
    final_verify = engine.verify_all() if not errors else {}
    invariants = engine.verify_invariants()
    audit_ok, audit_msg = engine.km.audit.verify_chain()  # type: ignore[union-attr]
    epoch = engine.epoch_dict()
    memory = sampler.stop()
    rows_after = storage.list_records()
    envelope = _overhead_block(rows_after, big_bytes)
    total = int(final_verify.get("total", 0)) if final_verify else 0

    passed = bool(
        not errors
        and summary["errors"] == 0
        and backfill.get("verify_fail", 0) == 0
        and backfill.get("backfill_pending", 1) == 0
        and final_verify.get("sha256_match") == total
        and final_verify.get("mismatch_count") == 0
        and final_verify.get("error_count") == 0
        and invariants["result"] == "PASS"
        and audit_ok
        and epoch["state"] == "S4"
        and envelope["pqc_envelope_bytes"]["n"] == len(rows_after)
        and len(rows_after) == count
    )

    result = {
        "experiment": "large_record",
        "seed": seed,
        "backend": storage.backend,
        "config": {
            "records": count,
            "large_bytes": big_bytes,
            "read_threads": int(prof["large_read_threads"]),
            "write_threads": 0,
            "warm_s": warm,
            "dwell_s": dwell,
            "workload_note": "read-only workload so every record keeps its full large payload",
        },
        "init_ms": init_ms,
        "large_write_ms": large_write_ms,
        "migration_duration_ms": migration_ms,
        "phase_timings_ms": phase_timings,
        "backfill": backfill,
        "workload": summary,
        "latency_ratio_s2_over_s0": latency_ratio_vs_s0(summary),
        "envelope": envelope,
        "final_verify_S4": final_verify,
        "memory": memory,
        "epoch": {
            "epoch_id": epoch["epoch_id"],
            "state": epoch["state"],
            "sealed": epoch["sealed"],
            "legacy_shredded": epoch["legacy_shredded"],
            "transition_count": epoch["transition_count"],
        },
        "invariants": invariants,
        "audit_chain": {"ok": bool(audit_ok), "message": audit_msg},
        "errors": errors,
        "passed": passed,
    }
    engine.close()
    _cleanup_sqlite(db_path)
    return result


def run_large_record(
    args: argparse.Namespace, workdir: Path, seeds: list[int], prof: dict[str, Any]
) -> dict[str, Any]:
    runs = [run_large_record_seed(args, workdir, seed, prof) for seed in seeds]
    agg = {
        "migration_duration_ms": _agg([r["migration_duration_ms"] for r in runs]),
        "backfill_records_per_sec": _agg([r["backfill"].get("records_per_sec") for r in runs]),
        "p50_ms": _agg([r["workload"]["latency_ms"]["p50_ms"] for r in runs]),
        "p95_ms": _agg([r["workload"]["latency_ms"]["p95_ms"] for r in runs]),
        "p99_ms": _agg([r["workload"]["latency_ms"]["p99_ms"] for r in runs]),
        "pqc_overhead_pct_mean": _agg(
            [r["envelope"]["pqc_overhead_pct"]["mean_pct"] for r in runs]
        ),
    }
    return {
        "experiment": "large_record",
        "config": {
            "records": int(prof["large_record_count"]),
            "large_bytes": int(args.large_bytes),
            "read_threads": int(prof["large_read_threads"]),
            "write_threads": 0,
            "warm_s": float(prof["large_warm_s"]),
            "dwell_s": float(prof["large_dwell_s"]),
            "workload_note": "read-only workload so every record keeps its full large payload",
        },
        "seeds": list(seeds),
        "runs": runs,
        "aggregate": agg,
        "all_passed": all(r["passed"] for r in runs),
    }


# ---------------------------------------------------------------------------
# Deterministic projection + checksum manifest
# ---------------------------------------------------------------------------
def _det_verify(v: dict[str, Any] | None) -> dict[str, Any]:
    if not v:
        return {"available": False}
    total = v.get("total")
    match = v.get("sha256_match")
    return {
        "all_verified": bool(
            total is not None
            and match == total
            and v.get("mismatch_count") == 0
            and v.get("error_count") == 0
            and v.get("external_mismatch_count") == 0
        ),
        "mismatch_count": v.get("mismatch_count"),
        "error_count": v.get("error_count"),
        "external_mismatch_count": v.get("external_mismatch_count"),
        "read_mode": v.get("read_mode"),
        "state": v.get("state"),
        "sealed": v.get("sealed"),
    }


def _det_inv(inv: dict[str, Any]) -> dict[str, Any]:
    return {
        "result": inv.get("result"),
        "violations": list(inv.get("violations") or []),
        "seal_ok": inv.get("seal_ok"),
    }


def _det_epoch(ep: dict[str, Any]) -> dict[str, Any]:
    return {
        "state": ep.get("state"),
        "sealed": ep.get("sealed"),
        "legacy_shredded": ep.get("legacy_shredded"),
        "transition_count": ep.get("transition_count"),
    }


def build_deterministic_summary(results: dict[str, Any]) -> dict[str, Any]:
    """Projection of the results that excludes all timing / wall-clock dependent fields."""
    meta = results["meta"]
    det: dict[str, Any] = {
        "schema": DETERMINISTIC_SCHEMA,
        "note": (
            "Deterministic projection of the IS rebuttal extras run: wall-clock, duration, "
            "latency, throughput, RSS and other timing-dependent fields are intentionally excluded. "
            "Raw measured output (including those fields) is is_extras_raw.json and is NOT hashed "
            "in SHA256SUMS_is_extras.txt."
        ),
        "profile": meta["profile"],
        "backend": meta["backend"],
        "git_commit": meta["git_commit"],
        "python": meta["python"],
        "platform": meta["platform"],
        "machine": meta["machine"],
        "cpu_count": meta["cpu_count"],
        "cryptography": meta["cryptography"],
        "kem_backend": meta["kem_backend"],
        "seeds_requested": meta["seeds_requested"],
        "seeds_used": meta["seeds_used"],
        "experiments_requested": meta["experiments_requested"],
        "scale_rows": meta["scale_rows"],
        "large_bytes": meta["large_bytes"],
        "experiments": {},
    }
    for name, exp in results["experiments"].items():
        if name == "control":
            runs = []
            for r in exp["runs"]:
                runs.append(
                    {
                        "seed": r["seed"],
                        "records": r["config"]["records"],
                        "read_threads": r["config"]["read_threads"],
                        "write_threads": r["config"]["write_threads"],
                        "control_seconds_target": r["config"]["control_seconds"],
                        "final_verify": _det_verify(r.get("final_verify")),
                        "epoch": _det_epoch(r["epoch"]),
                        "invariants": _det_inv(r["invariants"]),
                        "audit_ok": bool(r["audit_chain"]["ok"]),
                        "passed": bool(r["passed"]),
                    }
                )
            det["experiments"]["control"] = {
                "config": {
                    "records": exp["config"]["records"],
                    "read_threads": exp["config"]["read_threads"],
                    "write_threads": exp["config"]["write_threads"],
                    "control_seconds": exp["config"]["control_seconds"],
                    "workload_new_record_every": exp["config"]["workload_new_record_every"],
                },
                "seeds": exp["seeds"],
                "runs": runs,
                "all_passed": bool(exp["all_passed"]),
            }
        elif name == "batch":
            runs = []
            for r in exp["runs"]:
                runs.append(
                    {
                        "seed": r["seed"],
                        "records": r["config"]["records"],
                        "read_threads": r["config"]["read_threads"],
                        "write_threads": r["config"]["write_threads"],
                        "lock_info": {
                            k: r["lock_info"].get(k)
                            for k in ("backend", "kind", "mode", "sql", "acquired", "released")
                        },
                        "backfill_verify_fail": r["backfill"].get("verify_fail"),
                        "backfill_pending": r["backfill"].get("backfill_pending"),
                        "verify_S2": _det_verify(r.get("verify_S2_dual")),
                        "verify_S4_locked": _det_verify(r.get("verify_S4_locked")),
                        "final_verify": _det_verify(r.get("final_verify_S4")),
                        "epoch": _det_epoch(r["epoch"]),
                        "invariants": _det_inv(r["invariants"]),
                        "audit_ok": bool(r["audit_chain"]["ok"]),
                        "passed": bool(r["passed"]),
                    }
                )
            det["experiments"]["batch"] = {
                "config": {
                    "records": exp["config"]["records"],
                    "read_threads": exp["config"]["read_threads"],
                    "write_threads": exp["config"]["write_threads"],
                    "lock_mode": exp["config"]["lock_mode"],
                },
                "seeds": exp["seeds"],
                "runs": runs,
                "all_passed": bool(exp["all_passed"]),
            }
        elif name == "scale":
            cases = []
            for c in exp["cases"]:
                cases.append(
                    {
                        "rows": c["rows"],
                        "seed": c["seed"],
                        "read_threads": c["config"]["read_threads"],
                        "write_threads": c["config"]["write_threads"],
                        "backfill_verify_fail": c["backfill"].get("verify_fail"),
                        "backfill_pending": c["backfill"].get("backfill_pending"),
                        "final_verify": _det_verify(c.get("final_verify_S4")),
                        "epoch": _det_epoch(c["epoch"]),
                        "invariants": _det_inv(c["invariants"]),
                        "audit_ok": bool(c["audit_chain"]["ok"]),
                        "passed": bool(c["passed"]),
                    }
                )
            det["experiments"]["scale"] = {
                "config": {
                    "scale_rows": exp["config"]["scale_rows"],
                    "seed": exp["config"]["seed"],
                    "read_threads": exp["config"]["read_threads"],
                    "write_threads": exp["config"]["write_threads"],
                },
                "cases": cases,
                "all_passed": bool(exp["all_passed"]),
            }
        elif name == "large_record":
            runs = []
            for r in exp["runs"]:
                runs.append(
                    {
                        "seed": r["seed"],
                        "records": r["config"]["records"],
                        "large_bytes": r["config"]["large_bytes"],
                        "read_threads": r["config"]["read_threads"],
                        "envelope": r.get("envelope"),
                        "backfill_verify_fail": r["backfill"].get("verify_fail"),
                        "backfill_pending": r["backfill"].get("backfill_pending"),
                        "final_verify": _det_verify(r.get("final_verify_S4")),
                        "epoch": _det_epoch(r["epoch"]),
                        "invariants": _det_inv(r["invariants"]),
                        "audit_ok": bool(r["audit_chain"]["ok"]),
                        "passed": bool(r["passed"]),
                    }
                )
            det["experiments"]["large_record"] = {
                "config": {
                    "records": exp["config"]["records"],
                    "large_bytes": exp["config"]["large_bytes"],
                    "read_threads": exp["config"]["read_threads"],
                    "write_threads": exp["config"]["write_threads"],
                },
                "seeds": exp["seeds"],
                "runs": runs,
                "all_passed": bool(exp["all_passed"]),
            }
    return det


def write_outputs(results: dict[str, Any], out_dir: Path) -> dict[str, Path | str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_path = out_dir / RAW_FILENAME
    raw_path.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")

    det = build_deterministic_summary(results)
    det_bytes = (json.dumps(det, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode(
        "utf-8"
    )
    det_path = out_dir / DETERMINISTIC_FILENAME
    det_path.write_bytes(det_bytes)
    det_sha = hashlib.sha256(det_bytes).hexdigest()

    checksum_text = (
        "# Q-Migrate IS reviewer-defense extras - deterministic SHA-256 manifest\n"
        f"# hashed file : {DETERMINISTIC_FILENAME} (deterministic fields only; "
        "wall-clock/timing/throughput/RSS fields excluded)\n"
        f"# raw output  : {RAW_FILENAME} (raw measured output, includes wall-clock timings; "
        "intentionally NOT hashed here)\n"
        f"# profile={results['meta']['profile']} backend={results['meta']['backend']} "
        f"seeds_used={results['meta']['seeds_used']} commit={results['meta']['git_commit']}\n"
        f"{det_sha}  {DETERMINISTIC_FILENAME}\n"
    )
    checksum_path = out_dir / CHECKSUM_FILENAME
    checksum_path.write_text(checksum_text, encoding="utf-8")
    return {
        "raw": raw_path,
        "deterministic": det_path,
        "checksums": checksum_path,
        "deterministic_sha256": det_sha,
    }


# ---------------------------------------------------------------------------
# Console summary
# ---------------------------------------------------------------------------
def _print_summary(results: dict[str, Any], outputs: dict[str, Path | str]) -> None:
    meta = results["meta"]
    exps = results["experiments"]
    print("=" * 76)
    print("Q-Migrate IS reviewer-defense extras — 실행 요약")
    print("=" * 76)
    print(
        f"profile={meta['profile']} · backend={meta['backend']} · seeds_used={meta['seeds_used']} "
        f"· commit={str(meta['git_commit'])[:12]} · Python {meta['python']}"
    )
    if "control" in exps:
        e = exps["control"]
        a = e["aggregate"]
        print(
            f"[control] {'PASS' if e['all_passed'] else 'FAIL'} · seeds={len(e['seeds'])} · "
            f"TPS median={a['tps']['median']} · p50/p95/p99 median="
            f"{a['p50_ms']['median']}/{a['p95_ms']['median']}/{a['p99_ms']['median']} ms · "
            f"error_rate median={a['error_rate']['median']}"
        )
        for r in e["runs"]:
            w = r["workload"]
            print(
                f"     seed={r['seed']} ops={w['total_ops']} TPS={w['tps']} "
                f"p95={w['latency_ms']['p95_ms']} ms p99={w['latency_ms']['p99_ms']} ms "
                f"errors={w['errors']} invariants={r['invariants']['result']} "
                f"verify={r['final_verify']['sha256_match']}/{r['final_verify']['total']} "
                f"passed={r['passed']}"
            )
    if "batch" in exps:
        e = exps["batch"]
        a = e["aggregate"]
        print(
            f"[batch] {'PASS' if e['all_passed'] else 'FAIL'} · seeds={len(e['seeds'])} · "
            f"downtime median={a['downtime_ms']['median']} ms "
            f"(min={a['downtime_ms']['min']}, max={a['downtime_ms']['max']}) · "
            f"blocked p95/p99 median={a['blocked_wait_p95_ms']['median']}/"
            f"{a['blocked_wait_p99_ms']['median']} ms · "
            f"re-encrypt={a['reencrypt_records_per_sec']['median']} rec/s · "
            f"workload err median={a['workload_error_rate']['median']}"
        )
        for r in e["runs"]:
            print(
                f"     seed={r['seed']} lock={r['lock_info']['kind']} "
                f"downtime={r['downtime_ms']} ms blocked_ops={r['blocked_ops']} "
                f"blocked_p95={r['blocked_wait_ms']['p95_ms']} ms "
                f"re-encrypt={r['reencrypt_records_per_sec']} rec/s "
                f"workload_err={r['workload']['error_rate']} "
                f"invariants={r['invariants']['result']} passed={r['passed']}"
            )
    if "scale" in exps:
        e = exps["scale"]
        print(f"[scale] {'PASS' if e['all_passed'] else 'FAIL'} · rows={e['config']['scale_rows']}")
        for c in e["cases"]:
            ratio = c["latency_ratio_s2_over_s0"]
            mem = c["memory"]
            print(
                f"     rows={c['rows']} seed={c['seed']} "
                f"mig={c['migration_duration_ms']} ms init={c['init_ms']} ms "
                f"S2/S0 p95={ratio.get('ratio_S2_over_S0_p95')}x "
                f"err={c['workload']['error_rate']} "
                f"rss_peak={mem.get('peak_mb') if mem.get('available') else 'n/a'} MB "
                f"invariants={c['invariants']['result']} passed={c['passed']}"
            )
    if "large_record" in exps:
        e = exps["large_record"]
        a = e["aggregate"]
        print(
            f"[large_record] {'PASS' if e['all_passed'] else 'FAIL'} · "
            f"records={e['config']['records']} x {e['config']['large_bytes']} B · "
            f"seeds={len(e['seeds'])} · migration median={a['migration_duration_ms']['median']} ms · "
            f"p95 median={a['p95_ms']['median']} ms · "
            f"PQC envelope overhead mean={a['pqc_overhead_pct_mean']['median']}%"
        )
        for r in e["runs"]:
            w = r["workload"]
            print(
                f"     seed={r['seed']} mig={r['migration_duration_ms']} ms "
                f"backfill={r['backfill'].get('records_per_sec')} rec/s "
                f"p95={w['latency_ms']['p95_ms']} ms "
                f"pqc_overhead={r['envelope']['pqc_overhead_pct']['mean_pct']}% "
                f"invariants={r['invariants']['result']} "
                f"verify={r['final_verify_S4']['sha256_match']}/{r['final_verify_S4']['total']} "
                f"passed={r['passed']}"
            )
    print("=" * 76)
    print(f"raw (measured, timing included): {outputs['raw']}")
    print(f"deterministic summary           : {outputs['deterministic']}")
    print(f"checksum manifest               : {outputs['checksums']}")
    print(f"deterministic SHA-256           : {outputs['deterministic_sha256']}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _parse_int_list(text: str, *, name: str, positive: bool = False) -> list[int]:
    out: list[int] = []
    for tok in str(text).replace(" ", "").split(","):
        if not tok:
            continue
        try:
            v = int(tok)
        except ValueError as exc:
            raise ValueError(f"{name}: '{tok}' is not an integer") from exc
        if positive and v <= 0:
            raise ValueError(f"{name}: values must be positive integers (got {v})")
        if v < 0:
            raise ValueError(f"{name}: values must be >= 0 (got {v})")
        if v not in out:
            out.append(v)
    if not out:
        raise ValueError(f"{name}: at least one value is required")
    return out


def main(argv: list[str] | None = None) -> int:
    try:  # Windows consoles default to a legacy codepage; keep Korean labels readable
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        pass

    parser = argparse.ArgumentParser(
        description=(
            "IS reviewer-defense extra experiments for the zero-downtime PQC migration "
            "(control / batch / scale / large_record)"
        )
    )
    parser.add_argument(
        "--dsn",
        default=os.environ.get("QMIGRATE_TEST_DSN") or None,
        help="PostgreSQL DSN (e.g. from docker/docker-compose.yml); omitted = SQLite WAL",
    )
    parser.add_argument("--profile", choices=sorted(PROFILES), default="smoke")
    parser.add_argument(
        "--seeds",
        default=DEFAULT_SEEDS,
        help="comma-separated seeds (default 42,43,44,45,46); smoke uses the first seed only, full uses all",
    )
    parser.add_argument(
        "--experiments",
        default=",".join(EXPERIMENT_NAMES),
        help="comma-separated subset of: control,batch,scale,large_record",
    )
    parser.add_argument(
        "--scale-rows",
        default=None,
        help="comma-separated row counts for scale (default smoke 200,500; full 2000,10000,50000; 100000 opt-in)",
    )
    parser.add_argument("--large-bytes", type=int, default=1048576)
    parser.add_argument(
        "--control-seconds",
        type=float,
        default=None,
        help="override control workload duration (default: profile workload_seconds: smoke 1.5, full 20.0)",
    )
    parser.add_argument(
        "--out",
        default=str(POC_DIR / "out" / "is_rebuttal_extras"),
        help="output directory for is_extras_raw.json / is_extras_deterministic.json / SHA256SUMS_is_extras.txt",
    )
    parser.add_argument(
        "--workdir",
        default=str(POC_DIR / "out" / "is_rebuttal_extras_work"),
        help="scratch directory for SQLite files and keystores (poc/out is gitignored)",
    )
    args = parser.parse_args(argv)

    if args.large_bytes < 1:
        parser.error("--large-bytes must be >= 1")
    try:
        seeds_all = _parse_int_list(args.seeds, name="--seeds")
    except ValueError as exc:
        parser.error(str(exc))
    prof = dict(PROFILES[args.profile])
    seeds_used = seeds_all[:1] if args.profile == "smoke" else list(seeds_all)

    if args.scale_rows is None:
        scale_rows = list(prof["scale_rows"])
    else:
        try:
            scale_rows = _parse_int_list(args.scale_rows, name="--scale-rows", positive=True)
        except ValueError as exc:
            parser.error(str(exc))
    args.scale_rows = scale_rows

    experiments: list[str] = []
    for tok in str(args.experiments).split(","):
        name = tok.strip().lower()
        if not name:
            continue
        if name not in EXPERIMENT_NAMES:
            parser.error(
                f"unknown experiment '{name}' (choose from: {', '.join(EXPERIMENT_NAMES)})"
            )
        if name not in experiments:
            experiments.append(name)
    if not experiments:
        parser.error("--experiments must name at least one experiment")

    out_dir = Path(args.out)
    workdir = Path(args.workdir)
    out_dir.mkdir(parents=True, exist_ok=True)
    workdir.mkdir(parents=True, exist_ok=True)

    import cryptography

    git = _git_info()
    meta: dict[str, Any] = {
        "schema": SCHEMA,
        "started_at_kst": _now_kst(),
        "profile": args.profile,
        "backend": "postgresql" if args.dsn else "sqlite-wal",
        "dsn_hint": _public_dsn(args.dsn),
        "git_commit": git["commit"] or "unknown",
        "git_branch": git["branch"] or "unknown",
        "git_dirty": git["dirty"],
        "python": platform.python_version(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count(),
        "cryptography": cryptography.__version__,
        "kem_backend": kem.backend_info(),
        "seeds_requested": seeds_all,
        "seeds_used": seeds_used,
        "experiments_requested": experiments,
        "scale_rows": scale_rows,
        "scale_seed": seeds_used[0],
        "large_bytes": int(args.large_bytes),
        "control_seconds": float(
            args.control_seconds
            if args.control_seconds is not None
            else prof["workload_seconds"]
        ),
        "psutil": _psutil_version(),
        "rss_source": _rss_source(),
        "script": "poc/scripts/run_is_rebuttal_extras.py",
        "command": " ".join(sys.argv),
    }

    results: dict[str, Any] = {"meta": meta, "experiments": {}}
    for name in experiments:
        print(f"[run] {name} ...", flush=True)
        if name == "control":
            results["experiments"]["control"] = run_control(args, workdir, seeds_used, prof)
        elif name == "batch":
            results["experiments"]["batch"] = run_batch(args, workdir, seeds_used, prof)
        elif name == "scale":
            results["experiments"]["scale"] = run_scale(
                args, workdir, scale_rows, seeds_used[0], prof
            )
        elif name == "large_record":
            results["experiments"]["large_record"] = run_large_record(
                args, workdir, seeds_used, prof
            )

    meta["finished_at_kst"] = _now_kst()
    outputs = write_outputs(results, out_dir)
    _print_summary(results, outputs)
    ok = all(bool(exp.get("all_passed")) for exp in results["experiments"].values())
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
