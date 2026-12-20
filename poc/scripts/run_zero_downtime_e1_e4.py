#!/usr/bin/env python3
"""E1~E4 integrated smoke/full experiment runner for zero-downtime PQC migration.

Experiments
-----------
E1  Concurrent-workload online migration: live reads+writes keep flowing while the
    engine walks S0 -> S1 -> S2 (backfill) -> S3 (cutover/seal) -> S4 (shred).
    Reports TPS, p50/p95/p99 latency (overall and per phase), error rate.
E2  Fault injection: crash at 25% / 50% / 75% backfill progress and HSM timeout
    mid-backfill; automatic rollback S2 -> S1; RTO + RPO=0 verification.
E3  SoftHSM2 (PKCS#11) vs software ML-KEM-768 key-operation bottleneck comparison.
E4  Exhaustive state-space model check (``unreadable_states == 0``) + guard ablation.

Default storage backend is SQLite WAL (no external DB). Pass ``--dsn`` (for example
``postgresql://qmigrate:qmigrate_local_demo@localhost:5432/qmigrate`` from
``docker/docker-compose.yml``) to run the same experiments against PostgreSQL 16.

Run from ``poc/``::

    python3 scripts/run_zero_downtime_e1_e4.py --profile smoke
    python3 scripts/run_zero_downtime_e1_e4.py --dsn postgresql://... --profile full
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

POC_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = POC_DIR.parent
if str(POC_DIR) not in sys.path:
    sys.path.insert(0, str(POC_DIR))

from src import envelope as env  # noqa: E402
from src import kem  # noqa: E402
from src.key_manager import (  # noqa: E402
    LocalKeyManager,
    PassphraseMasterKeySealer,
    Pkcs11HsmSealer,
)
from src.zero_downtime import (  # noqa: E402
    ConcurrentWorkload,
    PostgresStorage,
    SQLiteStorage,
    ZeroDowntimeEngine,
    latency_stats,
    run_fault_scenario,
    run_model_check,
)
from src.zeroize import zeroize  # noqa: E402

KEY_ID = "appdb-policy"
E3_PASSPHRASE = "qmigrate-e3-bench-passphrase"

PROFILES: dict[str, dict[str, Any]] = {
    "smoke": {
        "records": 120,
        "workload_seconds": 1.5,
        "read_threads": 2,
        "write_threads": 1,
        "e2_records": 48,
        "e3_iterations": 80,
        "e2_fractions": [0.25, 0.50, 0.75],
    },
    "full": {
        "records": 2000,
        "workload_seconds": 20.0,
        "read_threads": 4,
        "write_threads": 4,
        "e2_records": 400,
        "e3_iterations": 300,
        "e2_fractions": [0.25, 0.50, 0.75],
    },
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def make_storage_factory(args: argparse.Namespace, db_path: Path | None):
    """Return a zero-arg callable creating fresh storage adapters for one scenario."""
    if args.dsn:
        return lambda: PostgresStorage(args.dsn)
    assert db_path is not None
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(db_path) + suffix)
        if p.exists():
            p.unlink()
    return lambda: SQLiteStorage(db_path)


def _us_stats(samples_ms: list[float]) -> dict[str, Any]:
    st = latency_stats(samples_ms)
    out: dict[str, Any] = {"n": st["n"]}
    for key in ("mean", "p50", "p95", "p99", "max"):
        out[f"{key}_us"] = round(float(st[f"{key}_ms"]) * 1000.0, 2)
    return out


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


def evaluate_h1(workload_summary: dict[str, Any]) -> dict[str, Any]:
    """Pre-registered H1 criterion (PLAN.md): error_rate == 0 and backfill-phase tail latency bounded."""
    per = workload_summary.get("per_phase", {})
    s0 = per.get("S0")
    s2 = per.get("S2")
    if not s0 or not s2:
        return {"accepted": None, "reason": "missing S0 or S2 phase samples"}
    base95 = float(s0["latency_ms"]["p95_ms"])
    base99 = float(s0["latency_ms"]["p99_ms"])
    s2_95 = float(s2["latency_ms"]["p95_ms"])
    s2_99 = float(s2["latency_ms"]["p99_ms"])
    lim95 = max(2.0 * base95, base95 + 5.0)
    lim99 = max(2.0 * base99, base99 + 5.0)
    zero_err = float(workload_summary.get("error_rate", 1.0)) == 0.0
    accepted = bool(zero_err and s2_95 <= lim95 and s2_99 <= lim99)
    return {
        "accepted": accepted,
        "error_rate": workload_summary.get("error_rate"),
        "baseline_S0_p95_ms": base95,
        "baseline_S0_p99_ms": base99,
        "backfill_S2_p95_ms": s2_95,
        "backfill_S2_p99_ms": s2_99,
        "limit_S2_p95_ms": round(lim95, 4),
        "limit_S2_p99_ms": round(lim99, 4),
        "ratio_S2_over_S0_p95": round(s2_95 / base95, 3) if base95 > 0 else None,
        "ratio_S2_over_S0_p99": round(s2_99 / base99, 3) if base99 > 0 else None,
    }


# ---------------------------------------------------------------------------
# E1 — concurrent-workload online migration
# ---------------------------------------------------------------------------
def run_e1(args: argparse.Namespace, workdir: Path) -> dict[str, Any]:
    e1_dir = workdir / "e1"
    e1_dir.mkdir(parents=True, exist_ok=True)
    db_path = None if args.dsn else e1_dir / "e1.sqlite"
    storage = make_storage_factory(args, db_path)()
    keystore = e1_dir / "e1_keystore.json"

    t0 = time.perf_counter()
    engine = ZeroDowntimeEngine.initialize(
        storage=storage,
        keystore_path=keystore,
        num_records=args.records,
        seed=args.seed,
    )
    init_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    record_ids = [r.record_id for r in storage.list_records()]
    pool = record_ids[: min(len(record_ids), 200)]
    workload = ConcurrentWorkload(
        engine,
        read_threads=args.read_threads,
        write_threads=args.write_threads,
        record_ids=pool,
        seed=args.seed + 7,
    )
    dwell_s = max(0.05, min(0.25, float(args.workload_seconds) / 10.0))
    warm_s = max(0.15, min(0.5, float(args.workload_seconds) * 0.15))

    workload.start()
    time.sleep(warm_s)

    errors: list[str] = []
    phase_timings: dict[str, float] = {}
    verify_s2: dict[str, Any] | None = None
    verify_s3: dict[str, Any] | None = None

    try:
        t = time.perf_counter()
        engine.enter_dual_write("E1: S0->S1 enable dual-write")
        phase_timings["S1_transition_ms"] = round((time.perf_counter() - t) * 1000.0, 3)
        time.sleep(dwell_s)

        t = time.perf_counter()
        engine.start_backfill_phase("E1: S1->S2 start online backfill")
        phase_timings["S2_transition_ms"] = round((time.perf_counter() - t) * 1000.0, 3)
        backfill = engine.run_backfill(batch_size=128)
        phase_timings["S2_backfill_ms"] = round((time.perf_counter() - t) * 1000.0, 3)
        verify_s2 = engine.verify_all()

        t = time.perf_counter()
        engine.cutover("E1: S2->S3 cutover reads to PQC")
        phase_timings["S3_transition_ms"] = round((time.perf_counter() - t) * 1000.0, 3)
        time.sleep(dwell_s)
        verify_s3 = engine.verify_all()

        t = time.perf_counter()
        engine.seal("E1: commit S3 epoch seal")
        phase_timings["S3_seal_ms"] = round((time.perf_counter() - t) * 1000.0, 3)
        time.sleep(dwell_s)

        t = time.perf_counter()
        engine.shred_legacy_key("E1: S3->S4 crypto-shred legacy key")
        phase_timings["S4_transition_ms"] = round((time.perf_counter() - t) * 1000.0, 3)
        time.sleep(dwell_s)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"{type(exc).__name__}: {exc}")
        backfill = {}

    summary = workload.stop()
    expected = workload.expected_hashes()
    final_verify = engine.verify_all(expected_hashes=expected) if not errors else {}
    invariants = engine.verify_invariants()
    audit_ok, audit_msg = engine.km.audit.verify_chain()  # type: ignore[union-attr]
    epoch = engine.epoch_dict()
    h1 = evaluate_h1(summary)
    total_records = final_verify.get("total", 0)

    result = {
        "experiment": "E1",
        "backend": storage.backend,
        "config": {
            "records": int(args.records),
            "read_threads": int(args.read_threads),
            "write_threads": int(args.write_threads),
            "workload_seconds_target": float(args.workload_seconds),
            "seed": int(args.seed),
        },
        "init_ms": init_ms,
        "phase_timings_ms": phase_timings,
        "backfill": backfill,
        "verify_S2_dual": verify_s2,
        "verify_S3_pqc_primary": verify_s3,
        "final_verify_S4": final_verify,
        "workload": summary,
        "h1": h1,
        "epoch": {
            "epoch_id": epoch["epoch_id"],
            "state": epoch["state"],
            "sealed": epoch["sealed"],
            "seal_digest": epoch["seal_digest"],
            "legacy_shredded": epoch["legacy_shredded"],
            "transition_count": epoch["transition_count"],
            "history": [
                {k: h.get(k) for k in ("seq", "from", "to", "kind", "reason", "at")}
                for h in epoch["history"]
            ],
        },
        "invariants": invariants,
        "audit_chain": {"ok": bool(audit_ok), "message": audit_msg},
        "errors": errors,
    }
    result["passed"] = bool(
        not errors
        and summary["errors"] == 0
        and final_verify.get("sha256_match") == total_records
        and final_verify.get("error_count") == 0
        and final_verify.get("mismatch_count") == 0
        and final_verify.get("external_mismatch_count") == 0
        and invariants["result"] == "PASS"
        and audit_ok
        and epoch["state"] == "S4"
    )
    engine.close()
    return result


# ---------------------------------------------------------------------------
# E2 — fault injection + automatic rollback (RPO=0 / RTO)
# ---------------------------------------------------------------------------
def run_e2(args: argparse.Namespace, workdir: Path) -> dict[str, Any]:
    e2_dir = workdir / "e2"
    e2_dir.mkdir(parents=True, exist_ok=True)
    scenarios: list[dict[str, Any]] = []

    plan: list[tuple[str, float]] = [("crash", f) for f in args.e2_fractions]
    plan.append(("hsm_timeout", 0.50))

    for fault, fraction in plan:
        tag = f"{fault}_{int(round(fraction * 100)):02d}"
        scen_dir = e2_dir / tag
        scen_dir.mkdir(parents=True, exist_ok=True)
        db_path = None if args.dsn else scen_dir / "zt.sqlite"
        factory = make_storage_factory(args, db_path)
        res = run_fault_scenario(
            storage_factory=factory,
            keystore_path=scen_dir / "keystore.json",
            fraction=fraction,
            fault=fault,
            num_records=args.e2_records,
            seed=args.seed,
            workload=not args.no_workload_e2,
            read_threads=1,
            write_threads=1,
        )
        res["tag"] = tag
        scenarios.append(res)

    rpos = [s["rpo_lost_records"] for s in scenarios]
    rtos = [s["rto_ms"] for s in scenarios]
    h2_accepted = all(
        s["passed"] and s["rpo_zero"] and s["rto_ms"] <= 5000.0 for s in scenarios
    )
    return {
        "experiment": "E2",
        "backend": "postgresql" if args.dsn else "sqlite-wal",
        "config": {
            "e2_records": int(args.e2_records),
            "fractions": args.e2_fractions,
            "workload": not args.no_workload_e2,
            "seed": int(args.seed),
        },
        "scenarios": scenarios,
        "summary": {
            "scenarios_run": len(scenarios),
            "all_passed": all(s["passed"] for s in scenarios),
            "max_rpo_lost_records": max(rpos) if rpos else None,
            "min_rpo_lost_records": min(rpos) if rpos else None,
            "max_rto_ms": max(rtos) if rtos else None,
            "mean_rto_ms": round(sum(rtos) / len(rtos), 3) if rtos else None,
            "max_rollback_ms": max(s["rollback_ms"] for s in scenarios) if scenarios else None,
        },
        "h2": {
            "accepted": bool(h2_accepted),
            "criterion": "all fault scenarios: injected, auto-rollback to S1, RPO lost == 0, SHA-256 100%, RTO <= 5000 ms",
        },
    }


# ---------------------------------------------------------------------------
# E3 — SoftHSM2 vs software ML-KEM-768 bottleneck comparison
# ---------------------------------------------------------------------------
def _benchmark_mlkem_keyops(
    base_dir: Path, *, sealer: Any, passphrase: str, iterations: int, tag: str
) -> dict[str, Any]:
    base_dir.mkdir(parents=True, exist_ok=True)
    keystore = base_dir / f"ks_{tag}.json"
    audit = base_dir / f"ks_{tag}.audit.jsonl"
    for p in (keystore, audit):
        if p.exists():
            p.unlink()
    t0 = time.perf_counter()
    km = LocalKeyManager.create(keystore, passphrase, audit, sealer=sealer)
    create_ms = (time.perf_counter() - t0) * 1000.0
    km.generate_key(KEY_ID, suite=env.SUITE_MLKEM768)
    dek = os.urandom(env.DEK_BYTES)
    wrap_ms: list[float] = []
    unwrap_ms: list[float] = []
    for _ in range(int(iterations)):
        t = time.perf_counter()
        version, wrapped = km.wrap_dek_for_key(KEY_ID, dek, audit=False)
        wrap_ms.append((time.perf_counter() - t) * 1000.0)
        t = time.perf_counter()
        out = km.unwrap_dek_for_key(KEY_ID, version, wrapped, audit=False)
        unwrap_ms.append((time.perf_counter() - t) * 1000.0)
        zeroize(out)
    km.lock()
    return {
        "keystore_create_ms": round(create_ms, 3),
        "wrap": _us_stats(wrap_ms),
        "unwrap": _us_stats(unwrap_ms),
        "combined_ops_per_s": round(2.0 * iterations / (sum(wrap_ms) + sum(unwrap_ms)) * 1000.0, 1)
        if (wrap_ms or unwrap_ms)
        else 0.0,
    }


def _mini_backfill_throughput(base_dir: Path, *, sealer: Any, passphrase: str, n: int = 16) -> dict[str, Any]:
    base_dir.mkdir(parents=True, exist_ok=True)
    db_path = base_dir / "zt.sqlite"
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(db_path) + suffix)
        if p.exists():
            p.unlink()
    storage = SQLiteStorage(db_path)
    engine = ZeroDowntimeEngine.initialize(
        storage=storage,
        keystore_path=base_dir / "keystore.json",
        passphrase=passphrase,
        num_records=n,
        seed=11,
        hsm_sealer=sealer,
    )
    engine.enter_dual_write("E3 mini backfill")
    engine.start_backfill_phase("E3 mini backfill")
    bf = engine.run_backfill(batch_size=16)
    ok = engine.verify_all()["sha256_match"]
    engine.close()
    return {
        "records": n,
        "elapsed_ms": bf["elapsed_ms"],
        "records_per_sec": bf["records_per_sec"],
        "verified": ok,
    }


def _find_softhsm2() -> tuple[str | None, str | None]:
    module = None
    for name in ("QMIGRATE_PKCS11_MODULE", "SOFTHSM2_LIB", "SOFTHSM2_LIBRARY"):
        val = os.environ.get(name)
        if val and Path(val).expanduser().is_file():
            module = str(Path(val).expanduser())
            break
    if module is None:
        module = Pkcs11HsmSealer.discover_soft_hsm2_module()
    util = os.environ.get("QMIGRATE_SOFTHSM2_UTIL")
    if util and Path(util).expanduser().is_file():
        util = str(Path(util).expanduser())
    else:
        util = shutil.which("softhsm2-util")
    return module, util


def _init_softtoken(
    base_dir: Path, util: str, module_path: str, label: str, pin: str, so_pin: str
) -> tuple[Path, float]:
    tokens = base_dir / "tokens"
    tokens.mkdir(parents=True, exist_ok=True)
    conf = base_dir / "softhsm2.conf"
    conf.write_text(
        f"directories.tokendir = {tokens}\n"
        "objectstore.backend = file\n"
        "log.level = ERROR\n"
        "slots.removable = false\n"
        "slots.mechanisms = ALL\n"
        "library.reset_on_fork = false\n",
        encoding="utf-8",
    )
    env_vars = dict(os.environ)
    env_vars["SOFTHSM2_CONF"] = str(conf)
    lib_dir = str(Path(module_path).parent)
    env_vars["LD_LIBRARY_PATH"] = lib_dir + (
        ":" + env_vars["LD_LIBRARY_PATH"] if env_vars.get("LD_LIBRARY_PATH") else ""
    )
    t0 = time.perf_counter()
    proc = subprocess.run(
        [
            util,
            "--module",
            module_path,
            "--init-token",
            "--free",
            "--label",
            label,
            "--pin",
            pin,
            "--so-pin",
            so_pin,
        ],
        capture_output=True,
        text=True,
        env=env_vars,
        timeout=60,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"softhsm2-util --init-token failed: {proc.stdout} {proc.stderr}")
    return conf, (time.perf_counter() - t0) * 1000.0


def _bench_token_aes_gcm(
    module_path: str, token_label: str, pin: str, iterations: int
) -> dict[str, Any]:
    """Raw per-operation PKCS#11 AES-GCM round-trips against the SoftHSM2 token."""
    import importlib

    pkcs11 = importlib.import_module("pkcs11")
    lib = pkcs11.lib(module_path)
    token = lib.get_token(token_label=token_label)
    enc_ms: list[float] = []
    dec_ms: list[float] = []
    with token.open(user_pin=pin, rw=True) as session:
        attr = pkcs11.Attribute
        key_label = "qmigrate-e3-token-bench"
        key = next(iter(session.get_objects({attr.LABEL: key_label})), None)
        if key is None:
            template = {
                attr.SENSITIVE: True,
                attr.EXTRACTABLE: False,
                attr.ENCRYPT: True,
                attr.DECRYPT: True,
            }
            key = session.generate_key(
                pkcs11.KeyType.AES,
                key_length=256,
                label=key_label,
                store=True,
                template=template,
            )
        plaintext = os.urandom(32)
        for _ in range(int(iterations)):
            nonce = os.urandom(12)
            params = Pkcs11HsmSealer._gcm_params(pkcs11, nonce)  # noqa: SLF001
            t = time.perf_counter()
            ct = Pkcs11HsmSealer._aes_gcm_encrypt(pkcs11, session, key, plaintext, params)  # noqa: SLF001
            enc_ms.append((time.perf_counter() - t) * 1000.0)
            params2 = Pkcs11HsmSealer._gcm_params(pkcs11, nonce)  # noqa: SLF001
            t = time.perf_counter()
            pt = Pkcs11HsmSealer._aes_gcm_decrypt(pkcs11, session, key, ct, params2)  # noqa: SLF001
            dec_ms.append((time.perf_counter() - t) * 1000.0)
            if bytes(pt) != plaintext:
                raise RuntimeError("SoftHSM2 AES-GCM round-trip mismatch")
    return {
        "round_trips": int(iterations),
        "encrypt": _us_stats(enc_ms),
        "decrypt": _us_stats(dec_ms),
        "combined_op_us": _us_stats(
            [e + d for e, d in zip(enc_ms, dec_ms)]
        ),
    }


def run_e3(args: argparse.Namespace, workdir: Path) -> dict[str, Any]:
    e3_dir = workdir / "e3"
    e3_dir.mkdir(parents=True, exist_ok=True)
    iters = int(args.e3_iterations)

    sw_ops = _benchmark_mlkem_keyops(
        e3_dir / "sw",
        sealer=PassphraseMasterKeySealer(),
        passphrase=E3_PASSPHRASE,
        iterations=iters,
        tag="sw",
    )
    sw_backfill = _mini_backfill_throughput(
        e3_dir / "sw_backfill", sealer=None, passphrase=E3_PASSPHRASE, n=16
    )

    result: dict[str, Any] = {
        "experiment": "E3",
        "config": {"iterations": iters, "mini_backfill_records": 16},
        "sw": {
            "sealer": "passphrase-scrypt",
            "mlkem768_keyops": sw_ops,
            "mini_backfill": sw_backfill,
        },
        "softhsm2": {"available": False, "reason": "not detected"},
        "comparison": {},
        "h3": {"accepted": None},
    }

    module, util = _find_softhsm2()
    has_pkcs11 = importlib.util.find_spec("pkcs11") is not None
    if not module or not util:
        result["softhsm2"]["reason"] = (
            "SoftHSM2 PKCS#11 module or softhsm2-util not found; set "
            "QMIGRATE_PKCS11_MODULE and QMIGRATE_SOFTHSM2_UTIL to include E3 HSM data"
        )
        return result
    if not has_pkcs11:
        result["softhsm2"]["reason"] = "python-pkcs11 is not installed (pip install python-pkcs11)"
        return result

    token_label = f"qmigrate-e3-{os.getpid()}"
    pin, so_pin = "1234", "12345678"
    prev_conf = os.environ.get("SOFTHSM2_CONF")
    try:
        conf, init_ms = _init_softtoken(e3_dir / "token", util, module, token_label, pin, so_pin)
        os.environ["SOFTHSM2_CONF"] = str(conf)
        hsm = Pkcs11HsmSealer(
            module_path=module,
            token_label=token_label,
            pin=pin,
            key_label="qmigrate-e3-master-kek",
        )
        if not hsm.is_available():
            result["softhsm2"]["reason"] = "Pkcs11HsmSealer.is_available() returned False"
            return result

        # HSM-sealed keystore: ML-KEM wrap/unwrap path (master KEK unsealed in memory)
        hsm_ops = _benchmark_mlkem_keyops(
            e3_dir / "hsm",
            sealer=hsm,
            passphrase=pin,
            iterations=iters,
            tag="hsm",
        )
        # Keystore unlock = one PKCS#11 AES-GCM decrypt of the sealed Master KEK
        ks_unlock = e3_dir / "hsm" / "ks_hsm.json"
        audit_unlock = e3_dir / "hsm" / "ks_hsm.audit.jsonl"
        km = LocalKeyManager.open(ks_unlock, passphrase=pin, audit_log_path=audit_unlock, sealer=hsm)
        unlock_ms: list[float] = []
        for _ in range(min(20, max(5, iters // 4))):
            km.lock()
            t = time.perf_counter()
            km.unlock(pin)
            unlock_ms.append((time.perf_counter() - t) * 1000.0)
        km.lock()

        token_ops = _bench_token_aes_gcm(module, token_label, pin, max(5, iters // 2))
        hsm_backfill = _mini_backfill_throughput(
            e3_dir / "hsm_backfill", sealer=hsm, passphrase=pin, n=16
        )

        sw_wrap_p50_us = sw_ops["wrap"]["p50_us"]
        hsm_unlock_p50_us = _us_stats(unlock_ms)["p50_us"]
        token_combined_p50_us = token_ops["combined_op_us"]["p50_us"]
        ratio_unlock = (
            round(hsm_unlock_p50_us / sw_wrap_p50_us, 2) if sw_wrap_p50_us > 0 else None
        )
        ratio_token = (
            round(token_combined_p50_us / sw_wrap_p50_us, 2) if sw_wrap_p50_us > 0 else None
        )
        # Pre-registered H3: per-operation SoftHSM2 PKCS#11 AES-GCM >= 3x SW ML-KEM-768 wrap p50
        h3_threshold = 3.0
        h3_accepted = bool(token_combined_p50_us >= h3_threshold * sw_wrap_p50_us)
        result["softhsm2"] = {
            "available": True,
            "module_path": module,
            "util_path": util,
            "token_init_ms": round(init_ms, 3),
            "keystore_unlock": _us_stats(unlock_ms),
            "mlkem768_keyops": hsm_ops,
            "token_aes_gcm": token_ops,
            "mini_backfill": hsm_backfill,
            "note": (
                "LocalKeyManager unseals the sealed Master KEK once at unlock via "
                "SoftHSM2 AES-GCM; per-record ML-KEM-768 wrap/unwrap then runs in "
                "software while the master key is resident in process memory."
            ),
        }
        result["comparison"] = {
            "sw_mlkem_wrap_p50_us": sw_wrap_p50_us,
            "sw_mlkem_unwrap_p50_us": sw_ops["unwrap"]["p50_us"],
            "hsm_keystore_unlock_p50_us": hsm_unlock_p50_us,
            "hsm_token_aes_gcm_combined_p50_us": token_combined_p50_us,
            "ratio_hsm_unlock_vs_sw_mlkem_wrap": ratio_unlock,
            "ratio_hsm_token_op_vs_sw_mlkem_wrap": ratio_token,
            "sw_mini_backfill_records_per_sec": sw_backfill["records_per_sec"],
            "hsm_sealed_mini_backfill_records_per_sec": hsm_backfill["records_per_sec"],
        }
        result["h3"] = {
            "accepted": h3_accepted,
            "criterion": (
                "SoftHSM2 per-operation PKCS#11 AES-GCM round-trip p50 "
                ">= 3x software ML-KEM-768 wrap p50"
            ),
            "observed_ratio": ratio_token,
            "threshold_ratio": h3_threshold,
        }
    except Exception as exc:  # noqa: BLE001
        result["softhsm2"] = {
            "available": False,
            "reason": f"SoftHSM2 benchmark failed: {type(exc).__name__}: {exc}",
        }
    finally:
        if prev_conf is None:
            os.environ.pop("SOFTHSM2_CONF", None)
        else:
            os.environ["SOFTHSM2_CONF"] = prev_conf
    return result


# ---------------------------------------------------------------------------
# E4 — exhaustive model checking
# ---------------------------------------------------------------------------
def run_e4(args: argparse.Namespace, workdir: Path) -> dict[str, Any]:  # noqa: ARG001
    return run_model_check(include_ablation=True)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def _print_summary(results: dict[str, Any]) -> None:
    print("=" * 72)
    print("Q-Migrate Zero-Downtime PQC Migration — E1~E4 실행 요약")
    print("=" * 72)
    meta = results["meta"]
    print(f"호스트: {meta['platform']} · Python {meta['python']} · backend={meta['backend']} · profile={meta['profile']}")
    exps = results["experiments"]
    if "E1" in exps:
        e1 = exps["E1"]
        wl = e1["workload"]
        print(
            f"[E1] {'PASS' if e1['passed'] else 'FAIL'} · ops={wl['total_ops']} "
            f"(R={wl['reads']}/W={wl['writes']}), TPS={wl['tps']}, errors={wl['errors']} "
            f"({wl['error_rate']:.4%}), p50/p95/p99={wl['latency_ms']['p50_ms']}/"
            f"{wl['latency_ms']['p95_ms']}/{wl['latency_ms']['p99_ms']} ms"
        )
        for ph, st in wl["per_phase"].items():
            print(
                f"     {ph:12s} ops={st['ops']:5d} err={st['errors']} "
                f"p95={st['latency_ms']['p95_ms']:7.3f} ms p99={st['latency_ms']['p99_ms']:7.3f} ms "
                f"~TPS={st['approx_tps']}"
            )
        bf = e1.get("backfill", {})
        if bf:
            print(
                f"     backfill {bf['processed_this_run']}건 · {bf['elapsed_ms']} ms · "
                f"{bf['records_per_sec']} rec/s · verify_fail={bf['verify_fail']}"
            )
        fv = e1["final_verify_S4"]
        print(
            f"     최종 SHA-256 {fv['sha256_match']}/{fv['total']} · "
            f"invariants={e1['invariants']['result']} · H1={e1['h1'].get('accepted')} "
            f"(S2/S0 p95={e1['h1'].get('ratio_S2_over_S0_p95')}x)"
        )
    if "E2" in exps:
        e2 = exps["E2"]
        s = e2["summary"]
        print(
            f"[E2] {'PASS' if s['all_passed'] else 'FAIL'} · scenarios={s['scenarios_run']} · "
            f"max RPO_lost={s['max_rpo_lost_records']} · RTO max/mean="
            f"{s['max_rto_ms']}/{s['mean_rto_ms']} ms · H2={e2['h2']['accepted']}"
        )
        for sc in e2["scenarios"]:
            print(
                f"     {sc['tag']:16s} fault={sc['fault']['type']:15s} "
                f"done={sc['backfill_done_at_fault']}/{sc['backfill_total']} -> "
                f"{sc['final_state']} · verify={sc['verification']['sha256_match']}/"
                f"{sc['verification']['total']} · RPO_lost={sc['rpo_lost_records']} · "
                f"RTO={sc['rto_ms']} ms · passed={sc['passed']}"
            )
    if "E3" in exps:
        e3 = exps["E3"]
        sw = e3["sw"]["mlkem768_keyops"]
        print(
            f"[E3] SW ML-KEM-768 wrap p50={sw['wrap']['p50_us']} us · "
            f"unwrap p50={sw['unwrap']['p50_us']} us · "
            f"backfill={e3['sw']['mini_backfill']['records_per_sec']} rec/s"
        )
        if e3["softhsm2"].get("available"):
            h = e3["softhsm2"]
            c = e3["comparison"]
            print(
                f"     SoftHSM2 unlock p50={c['hsm_keystore_unlock_p50_us']} us · "
                f"token AES-GCM round-trip p50={c['hsm_token_aes_gcm_combined_p50_us']} us · "
                f"ratio={c['ratio_hsm_token_op_vs_sw_mlkem_wrap']}x · H3={e3['h3']['accepted']}"
            )
        else:
            print(f"     SoftHSM2 미사용: {e3['softhsm2'].get('reason')}")
    if "E4" in exps:
        e4 = exps["E4"]
        print(
            f"[E4] {e4['result']} · states={e4['states_explored']} · "
            f"transitions={e4['transitions_explored']} · unreadable_states={e4['unreadable_states']} · "
            f"invariant_violations={e4['invariant_violations']} · "
            f"all_edges_covered={e4['all_edges_covered']} · "
            f"ablation_unreadable={e4['ablation']['unreadable_states']}"
        )
    print("=" * 72)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run E1~E4 zero-downtime PQC migration experiments")
    parser.add_argument("--dsn", default=os.environ.get("QMIGRATE_TEST_DSN") or None)
    parser.add_argument("--profile", choices=sorted(PROFILES), default="smoke")
    parser.add_argument("--records", type=int, default=None)
    parser.add_argument("--workload-seconds", type=float, default=None)
    parser.add_argument("--read-threads", type=int, default=None)
    parser.add_argument("--write-threads", type=int, default=None)
    parser.add_argument("--e2-records", type=int, default=None)
    parser.add_argument("--e3-iterations", type=int, default=None)
    parser.add_argument("--experiments", default="E1,E2,E3,E4")
    parser.add_argument("--workdir", default=str(POC_DIR / "out" / "zero_downtime"))
    parser.add_argument("--out", default=None)
    parser.add_argument("--seed", type=int, default=20261220)
    parser.add_argument("--no-workload-e2", action="store_true")
    args = parser.parse_args(argv)

    prof = PROFILES[args.profile]
    if args.records is None:
        args.records = prof["records"]
    if args.workload_seconds is None:
        args.workload_seconds = prof["workload_seconds"]
    if args.read_threads is None:
        args.read_threads = prof["read_threads"]
    if args.write_threads is None:
        args.write_threads = prof["write_threads"]
    if args.e2_records is None:
        args.e2_records = prof["e2_records"]
    if args.e3_iterations is None:
        args.e3_iterations = prof["e3_iterations"]
    args.e2_fractions = prof["e2_fractions"]

    workdir = Path(args.workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    selected = {e.strip().upper() for e in args.experiments.split(",") if e.strip()}

    import cryptography
    meta = {
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "profile": args.profile,
        "backend": "postgresql" if args.dsn else "sqlite-wal",
        "dsn_hint": _public_dsn(args.dsn),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count(),
        "python": platform.python_version(),
        "cryptography": cryptography.__version__,
        "kem_backend": kem.backend_info(),
        "seed": int(args.seed),
    }

    results: dict[str, Any] = {"meta": meta, "experiments": {}}
    if "E1" in selected:
        print("[run] E1 ...", flush=True)
        results["experiments"]["E1"] = run_e1(args, workdir)
    if "E2" in selected:
        print("[run] E2 ...", flush=True)
        results["experiments"]["E2"] = run_e2(args, workdir)
    if "E3" in selected:
        print("[run] E3 ...", flush=True)
        results["experiments"]["E3"] = run_e3(args, workdir)
    if "E4" in selected:
        print("[run] E4 ...", flush=True)
        results["experiments"]["E4"] = run_e4(args, workdir)

    results["meta"]["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    out_path = Path(args.out) if args.out else workdir / "e1_e4_results.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    _print_summary(results)
    print(f"결과 JSON: {out_path}")

    ok = True
    for name, exp in results["experiments"].items():
        if name == "E4":
            ok &= exp["result"] == "PASS"
        elif name == "E3":
            continue  # E3 is a measurement experiment; H3 may legitimately be rejected
        else:
            ok &= bool(exp.get("passed", False))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
