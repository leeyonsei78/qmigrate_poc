"""E2 fault-injection harness for rollback-safe PQC migration.

Fault models
------------
* ``SimulatedCrash``  — the backfill worker dies (process crash) once the
  persisted backfill progress reaches a target fraction (25% / 50% / 75%).
  The epoch checkpoint and counters were already saved, so a fresh process
  (``ZeroDowntimeEngine.reopen``) observes an S2 epoch with partial progress.
* ``HsmTimeoutError`` — a key operation (wrap/unwrap through the keystore)
  times out mid-backfill. The worker aborts at the persisted checkpoint.

Recovery contract (RPO = 0)
---------------------------
After either fault the harness closes the crashed engine, reopens it from the
persisted storage + keystore, calls ``recover_after_fault`` (S2 -> S1 automatic
rollback), and verifies that **every** committed record — seeded rows plus rows
written by the concurrent workload — still decrypts through the S1 legacy-read
path to the exact SHA-256 it had before the fault. Any missing, unreadable or
mismatched record counts as an RPO violation (``rpo_lost_records > 0``).
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Callable

from .engine import ConcurrentWorkload, DEFAULT_PASSPHRASE, ZeroDowntimeEngine
from .state_machine import MigrationState


class SimulatedCrash(RuntimeError):
    """Raised by :class:`FaultInjector` to model a hard process crash."""

    def __init__(
        self,
        message: str,
        *,
        fraction: float | None = None,
        backfill_done: int | None = None,
        backfill_total: int | None = None,
        record_id: str | None = None,
    ) -> None:
        super().__init__(message)
        self.fraction = fraction
        self.backfill_done = backfill_done
        self.backfill_total = backfill_total
        self.record_id = record_id


class HsmTimeoutError(TimeoutError):
    """Raised when an injected HSM key operation times out."""


class FaultInjector:
    """Deterministic fault injector for the E2 crash / HSM-timeout scenarios."""

    def __init__(
        self,
        *,
        crash_at_fraction: float | None = None,
        hsm_timeout_at_fraction: float | None = None,
        hsm_timeout_after_ops: int | None = None,
    ) -> None:
        for name, value in (
            ("crash_at_fraction", crash_at_fraction),
            ("hsm_timeout_at_fraction", hsm_timeout_at_fraction),
        ):
            if value is not None and not (0.0 < float(value) <= 1.0):
                raise ValueError(f"{name} must be in (0, 1], got {value!r}")
        if hsm_timeout_after_ops is not None and int(hsm_timeout_after_ops) <= 0:
            raise ValueError("hsm_timeout_after_ops must be a positive integer")
        self.crash_at_fraction = float(crash_at_fraction) if crash_at_fraction is not None else None
        self.hsm_timeout_at_fraction = (
            float(hsm_timeout_at_fraction) if hsm_timeout_at_fraction is not None else None
        )
        self.hsm_timeout_after_ops = (
            int(hsm_timeout_after_ops) if hsm_timeout_after_ops is not None else None
        )
        self.key_ops = 0
        self.triggered: str | None = None

    @staticmethod
    def _progress(engine: ZeroDowntimeEngine) -> tuple[float, int, int]:
        epoch = engine._epoch  # noqa: SLF001 - harness inspection
        if epoch is None:
            return 0.0, 0, 0
        total = int(epoch.backfill_total)
        done = int(epoch.backfill_done)
        frac = (done / total) if total > 0 else 0.0
        return frac, done, total

    def on_key_op(self, op: str, engine: ZeroDowntimeEngine | None = None) -> None:
        """Called by the engine key view before every wrap/unwrap."""
        self.key_ops += 1
        if self.triggered is not None:
            return
        if self.hsm_timeout_after_ops is not None and self.key_ops >= self.hsm_timeout_after_ops:
            self.triggered = f"hsm_timeout_after_ops:{self.hsm_timeout_after_ops}"
            raise HsmTimeoutError(
                f"injected HSM timeout during {op} after {self.key_ops} key operations"
            )
        if self.hsm_timeout_at_fraction is not None and engine is not None:
            frac, done, total = self._progress(engine)
            if total > 0 and frac >= self.hsm_timeout_at_fraction - 1e-12:
                self.triggered = f"hsm_timeout_at_fraction:{self.hsm_timeout_at_fraction}"
                raise HsmTimeoutError(
                    f"injected HSM timeout during {op} at backfill progress "
                    f"{done}/{total} ({frac:.2%})"
                )

    def maybe_crash(self, engine: ZeroDowntimeEngine, *, record_id: str | None = None) -> None:
        """Called after a row is backfilled and its checkpoint is persisted."""
        if self.triggered is not None or self.crash_at_fraction is None:
            return
        frac, done, total = self._progress(engine)
        if total > 0 and frac >= self.crash_at_fraction - 1e-12:
            self.triggered = f"crash_at_fraction:{self.crash_at_fraction}"
            raise SimulatedCrash(
                f"simulated crash after backfill progress {done}/{total} ({frac:.2%}) "
                f"at record {record_id}",
                fraction=self.crash_at_fraction,
                backfill_done=done,
                backfill_total=total,
                record_id=record_id,
            )


def run_fault_scenario(
    *,
    storage_factory: Callable[[], Any],
    keystore_path: str | Path,
    passphrase: str = DEFAULT_PASSPHRASE,
    fraction: float = 0.5,
    fault: str = "crash",
    num_records: int = 64,
    fixtures_dir: str | Path | None = None,
    seed: int = 20261220,
    workload: bool = True,
    read_threads: int = 1,
    write_threads: int = 1,
    keep_engine: bool = False,
) -> dict[str, Any]:
    """Run one E2 scenario: S0->S1->S2, inject fault mid-backfill, auto-rollback, verify RPO=0."""
    if fault not in ("crash", "hsm_timeout"):
        raise ValueError(f"unknown fault: {fault!r}")
    keystore_path = Path(keystore_path)

    storage1 = storage_factory()
    engine1 = ZeroDowntimeEngine.initialize(
        storage=storage1,
        keystore_path=keystore_path,
        passphrase=passphrase,
        num_records=num_records,
        fixtures_dir=fixtures_dir,
        seed=seed,
    )
    engine1.transition(MigrationState.S1_DUAL_WRITE, "E2 setup: enable dual-write")
    engine1.transition(MigrationState.S2_BACKFILL_VERIFY, "E2 setup: begin backfill")

    wl: ConcurrentWorkload | None = None
    if workload:
        ids = [f"rec-{i:06d}" for i in range(1, min(int(num_records), 24) + 1)]
        wl = ConcurrentWorkload(
            engine1,
            read_threads=read_threads,
            write_threads=write_threads,
            record_ids=ids,
            seed=seed + 3,
        )
        wl.start()
        time.sleep(0.03)

    injector = (
        FaultInjector(crash_at_fraction=fraction)
        if fault == "crash"
        else FaultInjector(hsm_timeout_at_fraction=fraction)
    )
    t_fault_start = time.perf_counter()
    fault_info: dict[str, Any] | None = None
    backfill_partial: dict[str, Any] | None = None
    try:
        backfill_partial = engine1.run_backfill(fault_injector=injector)
    except SimulatedCrash as exc:
        fault_info = {
            "type": "SimulatedCrash",
            "message": str(exc),
            "fraction": fraction,
            "record_id": exc.record_id,
            "backfill_done": exc.backfill_done,
            "backfill_total": exc.backfill_total,
        }
    except HsmTimeoutError as exc:
        fault_info = {
            "type": "HsmTimeoutError",
            "message": str(exc),
            "fraction": fraction,
            "triggered": injector.triggered,
        }
    except Exception as exc:  # noqa: BLE001
        fault_info = {"type": "UnexpectedError", "message": f"{type(exc).__name__}: {exc}"}
    fault_elapsed_ms = (time.perf_counter() - t_fault_start) * 1000.0
    if fault_info is None:
        fault_info = {
            "type": "NoFaultTriggered",
            "message": "backfill completed without hitting the injected fault",
            "fraction": fraction,
        }
        if backfill_partial is not None:
            fault_info["backfill"] = backfill_partial

    wl_summary: dict[str, Any] | None = None
    expected: dict[str, str] | None = None
    committed = 0
    if wl is not None:
        wl_summary = wl.stop()
        expected = wl.expected_hashes()
        committed = wl.committed_writes

    epoch_at_fault = engine1.epoch_dict()
    done_at_fault = int(epoch_at_fault["backfill_done"])
    total_at_fault = int(epoch_at_fault["backfill_total"])
    checkpoint_at_fault = epoch_at_fault.get("checkpoint_record_id")

    # --- process death: drop all in-memory state and connections --------------
    engine1.close()

    storage2 = storage_factory()
    t0 = time.perf_counter()
    engine2 = ZeroDowntimeEngine.reopen(
        storage=storage2,
        keystore_path=keystore_path,
        passphrase=passphrase,
        fixtures_dir=fixtures_dir,
    )
    recovery = engine2.recover_after_fault(
        reason=f"E2 automatic rollback after {fault_info['type']} @ {fraction:.2f}"
    )
    rollback_ms = (time.perf_counter() - t0) * 1000.0
    verification = engine2.verify_all(expected_hashes=expected)
    rto_ms = (time.perf_counter() - t0) * 1000.0

    missing = 0
    if expected:
        for rid in expected:
            if engine2.storage.get_record(rid) is None:
                missing += 1
    rpo_lost = (
        verification["mismatch_count"]
        + verification["error_count"]
        + verification["external_mismatch_count"]
        + missing
    )
    invariants = engine2.verify_invariants()
    audit_ok, audit_msg = engine2.km.audit.verify_chain()  # type: ignore[union-attr]

    final_epoch = engine2.epoch_dict()
    result: dict[str, Any] = {
        "experiment": "E2",
        "scenario": fault,
        "fraction": fraction,
        "num_records": int(num_records),
        "fault_injected": bool(fault_info["type"] in ("SimulatedCrash", "HsmTimeoutError")),
        "fault": fault_info,
        "fault_detection_ms": round(fault_elapsed_ms, 3),
        "backfill_done_at_fault": done_at_fault,
        "backfill_total": total_at_fault,
        "checkpoint_at_fault": checkpoint_at_fault,
        "recovery": recovery,
        "final_state": final_epoch["state"],
        "sealed": final_epoch["sealed"],
        "rollback_ms": round(rollback_ms, 3),
        "rto_ms": round(rto_ms, 3),
        "verification": verification,
        "workload": wl_summary,
        "committed_writes": committed,
        "missing_committed_records": missing,
        "rpo_lost_records": rpo_lost,
        "rpo_zero": rpo_lost == 0,
        "invariants": invariants,
        "audit_chain": {"ok": bool(audit_ok), "message": audit_msg},
    }
    result["passed"] = bool(
        result["fault_injected"]
        and result["final_state"] in ("S1", "S2")
        and result["rpo_zero"]
        and verification["sha256_match"] == verification["total"]
        and invariants["result"] == "PASS"
        and audit_ok
    )
    if keep_engine:
        result["_engine"] = engine2
    else:
        engine2.close()
    return result


def complete_migration(engine: ZeroDowntimeEngine, *, batch_size: int = 64) -> dict[str, Any]:
    """Drive an engine (S1/S2 after rollback) through backfill -> cutover -> seal -> shred."""
    if engine.state is MigrationState.S0_LEGACY:
        engine.enter_dual_write("resume: enable dual-write")
    if engine.state is MigrationState.S3_CUTOVER_SEAL and not engine.sealed:
        engine.rollback("resume: reopen cutover")
    if engine.state is not MigrationState.S2_BACKFILL_VERIFY:
        engine.start_backfill_phase("resume: start backfill")
    backfill = engine.run_backfill(batch_size=batch_size)
    verify_s2 = engine.verify_all()
    engine.cutover("resume: cut over reads to PQC")
    verify_s3 = engine.verify_all()
    engine.seal("resume: commit epoch seal")
    engine.shred_legacy_key("resume: crypto-shred legacy key after seal")
    final_verify = engine.verify_all()
    return {
        "backfill": backfill,
        "verify_s2": verify_s2,
        "verify_s3": verify_s3,
        "final_verify": final_verify,
        "epoch": engine.epoch_dict(),
        "invariants": engine.verify_invariants(),
    }


__all__ = [
    "SimulatedCrash",
    "HsmTimeoutError",
    "FaultInjector",
    "run_fault_scenario",
    "complete_migration",
]
