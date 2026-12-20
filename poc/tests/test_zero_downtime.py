"""Tests for the zero-downtime PQC migration skeleton (src/zero_downtime).

Covers
------
* state machine: legal/illegal edges, guards, rollback rules, seal digest, invariants
* storage adapter contract (SQLite WAL; optional PostgreSQL when QMIGRATE_TEST_DSN is set)
* engine: full S0->S4 lifecycle, rollback window, concurrent read/write workload
* E2 fault injection: crash at 25/50/75% + HSM timeout -> auto-rollback RPO=0
* E4 model checker: exhaustive exploration -> unreadable_states == 0 (+ guard ablation)
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from src.zero_downtime import (
    ConcurrentWorkload,
    FaultInjector,
    HsmTimeoutError,
    SimulatedCrash,
    SQLiteStorage,
    ZeroDowntimeEngine,
    PostgresStorage,
    complete_migration,
    run_fault_scenario,
    run_model_check,
)
from src.zero_downtime.state_machine import (
    EpochMetadata,
    GuardContext,
    GuardViolationError,
    IllegalTransitionError,
    MigrationState,
    READ_MODE_DUAL_VERIFY,
    READ_MODE_LEGACY_PRIMARY,
    READ_MODE_PQC_ONLY,
    READ_MODE_PQC_PRIMARY,
    ROLLBACK_EDGES,
    TRANSITIONS,
    WRITE_MODE_DUAL,
    WRITE_MODE_LEGACY_ONLY,
    WRITE_MODE_PQC_ONLY,
    apply_transition,
    check_invariants,
    read_mode_for,
    seal_epoch,
    write_mode_for,
)

S0 = MigrationState.S0_LEGACY
S1 = MigrationState.S1_DUAL_WRITE
S2 = MigrationState.S2_BACKFILL_VERIFY
S3 = MigrationState.S3_CUTOVER_SEAL
S4 = MigrationState.S4_LEGACY_SHRED


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _epoch(state: MigrationState = S0, **over) -> EpochMetadata:
    base = dict(
        epoch_id="epoch-test",
        state=state.value,
        legacy_key_id="appdb-policy",
        legacy_key_version=1,
        pqc_key_id="appdb-policy",
        pqc_key_version=2,
        suite="ML-KEM-768",
    )
    base.update(over)
    return EpochMetadata(**base)


def _ctx(**over) -> GuardContext:
    base = dict(
        total_records=10,
        legacy_copy_rows=10,
        pqc_copy_rows=10,
        backfill_total=10,
        backfill_done=10,
        backfill_verify_ok=10,
        backfill_verify_fail=0,
        legacy_key_alive=True,
        pqc_key_alive=True,
        sealed=False,
        grace_satisfied=True,
    )
    base.update(over)
    return GuardContext(**base)


def _fresh_engine(tmp_path: Path, name: str, num_records: int = 16, seed: int = 7):
    db_path = tmp_path / f"{name}.sqlite"
    storage = SQLiteStorage(db_path)
    engine = ZeroDowntimeEngine.initialize(
        storage=storage,
        keystore_path=tmp_path / f"{name}_keystore.json",
        num_records=num_records,
        seed=seed,
    )
    return engine, storage, db_path


# ---------------------------------------------------------------------------
# 1. state machine
# ---------------------------------------------------------------------------
def test_write_and_read_modes_by_state():
    assert write_mode_for(S0) == WRITE_MODE_LEGACY_ONLY
    assert write_mode_for(S1) == WRITE_MODE_DUAL
    assert write_mode_for(S2) == WRITE_MODE_DUAL
    assert write_mode_for(S3, sealed=False) == WRITE_MODE_DUAL
    assert write_mode_for(S3, sealed=True) == WRITE_MODE_PQC_ONLY
    assert write_mode_for(S4) == WRITE_MODE_PQC_ONLY

    assert read_mode_for(S0) == READ_MODE_LEGACY_PRIMARY
    assert read_mode_for(S1) == READ_MODE_LEGACY_PRIMARY
    assert read_mode_for(S2) == READ_MODE_DUAL_VERIFY
    assert read_mode_for(S3, sealed=False) == READ_MODE_PQC_PRIMARY
    assert read_mode_for(S3, sealed=True) == READ_MODE_PQC_ONLY
    assert read_mode_for(S4) == READ_MODE_PQC_ONLY


def test_state_machine_forward_edges_and_illegal_skips():
    edges = set(TRANSITIONS)
    assert (S0, S1) in edges and (S1, S2) in edges and (S2, S3) in edges and (S3, S4) in edges
    assert (S1, S0) in edges and (S2, S1) in edges and (S3, S2) in edges
    assert len(edges) == 7

    epoch = _epoch(S0)
    for bad_target in (S2, S3, S4):
        with pytest.raises(IllegalTransitionError):
            apply_transition(epoch, bad_target, _ctx())

    # S4 is absorbing
    epoch_s4 = _epoch(S4, sealed=True, legacy_shredded=True, seal_digest=None)
    for target in (S0, S1, S2, S3):
        with pytest.raises(IllegalTransitionError):
            apply_transition(epoch_s4, target, _ctx(legacy_key_alive=False, sealed=True))
    # rollback edge map does not include S4
    assert S4 not in ROLLBACK_EDGES


def test_state_machine_guards_and_rollbacks():
    # S1 -> S2 requires both keys alive
    with pytest.raises(GuardViolationError):
        apply_transition(_epoch(S1), S2, _ctx(pqc_key_alive=False))
    # S2 -> S3 blocked while backfill pending / verify failures / missing PQC copy
    with pytest.raises(GuardViolationError):
        apply_transition(
            _epoch(S2, backfill_total=10, backfill_done=4),
            S3,
            _ctx(backfill_total=10, backfill_done=4, pqc_copy_rows=4),
        )
    with pytest.raises(GuardViolationError):
        apply_transition(
            _epoch(S2, backfill_total=10, backfill_done=10, backfill_verify_fail=1),
            S3,
            _ctx(backfill_verify_fail=1),
        )
    with pytest.raises(GuardViolationError):
        apply_transition(
            _epoch(S2, backfill_total=10, backfill_done=10),
            S3,
            _ctx(pqc_copy_rows=9),
        )
    # S2 -> S3 allowed when complete + clean
    e3 = apply_transition(_epoch(S2, backfill_total=10, backfill_done=10), S3, _ctx())
    assert e3.state == S3.value and e3.sealed is False

    # S3 -> S4 blocked until sealed and grace elapsed
    with pytest.raises(GuardViolationError):
        apply_transition(e3, S4, _ctx())
    with pytest.raises(GuardViolationError):
        apply_transition(_epoch(S3, sealed=True, seal_digest="x"), S4, _ctx(grace_satisfied=False))
    # sealing closes the S3 -> S2 rollback window
    sealed = seal_epoch(e3, _ctx(sealed=True), reason="test seal")
    assert sealed.sealed is True and sealed.verify_seal()
    with pytest.raises(GuardViolationError):
        apply_transition(sealed, S2, _ctx(sealed=True))
    # S3 -> S4 allowed once sealed
    e4 = apply_transition(sealed, S4, _ctx(sealed=True))
    assert e4.state == S4.value and e4.legacy_shredded is True and e4.sealed is True

    # rollback edges: S2->S1 allowed; S1->S0 blocked after backfill progressed; allowed before
    rb = apply_transition(_epoch(S2, backfill_total=10, backfill_done=3), S1, _ctx(backfill_done=3))
    assert rb.state == S1.value
    with pytest.raises(GuardViolationError):
        apply_transition(rb, S0, _ctx(backfill_done=3))
    rb_clean = apply_transition(_epoch(S1, backfill_done=0), S0, _ctx(backfill_done=0))
    assert rb_clean.state == S0.value

    # entering S2 snapshots backfill_total = rows still needing backfill
    entered = apply_transition(_epoch(S1), S2, _ctx(total_records=10, pqc_copy_rows=4))
    assert entered.backfill_total == 6 and entered.backfill_done == 0


def test_epoch_seal_digest_and_invariants_detect_tamper():
    e = _epoch(S3)
    ctx = _ctx(sealed=True)
    sealed = seal_epoch(e, ctx, reason="seal test")
    assert sealed.verify_seal() is True
    assert check_invariants(sealed, ctx) == []

    tampered = sealed.copy()
    tampered.backfill_done += 1
    assert tampered.verify_seal() is False
    violations = check_invariants(tampered, ctx)
    assert any("INV-5" in v for v in violations)

    # INV-3: S3 entered without full PQC coverage
    bad_ctx = _ctx(sealed=True, pqc_copy_rows=9)
    assert any("INV-3" in v for v in check_invariants(sealed, bad_ctx))
    # INV-2: shred flag without seal
    unsealed_shred = _epoch(S4, legacy_shredded=True, sealed=False)
    assert any("INV-2" in v for v in check_invariants(unsealed_shred, _ctx(legacy_key_alive=False)))


# ---------------------------------------------------------------------------
# 2. storage adapter contract
# ---------------------------------------------------------------------------
def test_sqlite_storage_adapter_contract(tmp_path: Path):
    st = SQLiteStorage(tmp_path / "contract.sqlite")
    assert st.backend == "sqlite-wal"
    # WAL mode enabled
    mode = st._conn().execute("PRAGMA journal_mode").fetchone()[0]
    assert str(mode).lower() == "wal"

    st.insert_record("rec-000001", "legacy-1", None, "sha-1")
    st.insert_record("rec-000002", "legacy-2", None, "sha-2")
    st.insert_record("rec-000003", "legacy-3", None, "sha-3")
    assert st.count_records() == 3
    assert st.count_with_legacy() == 3 and st.count_with_pqc() == 0 and st.count_legacy_only() == 3

    page1 = st.list_legacy_only_after(None, 2)
    assert [r.record_id for r in page1] == ["rec-000001", "rec-000002"]
    page2 = st.list_legacy_only_after("rec-000002", 2)
    assert [r.record_id for r in page2] == ["rec-000003"]
    # full-cohort walk used by the backfill worker (all rows, bounded)
    assert [r.record_id for r in st.list_records_after(None, 2)] == ["rec-000001", "rec-000002"]
    assert [
        r.record_id for r in st.list_records_after("rec-000001", 10, "rec-000002")
    ] == ["rec-000002"]
    assert st.max_record_id() == "rec-000003"

    # conditional backfill update only lands once / only on matching hash
    assert st.set_pqc_if_missing("rec-000001", "pqc-1", "epoch-x", "sha-1") is True
    assert st.set_pqc_if_missing("rec-000001", "pqc-1b", "epoch-x", "sha-1") is False
    assert st.set_pqc_if_missing("rec-000002", "pqc-2", "epoch-x", "wrong-sha") is False
    row1 = st.get_record("rec-000001")
    assert row1.has_pqc and row1.pqc_envelope == "pqc-1" and row1.version == 2

    # workload upserts
    st.upsert_dual_record("rec-000002", "legacy-2b", "pqc-2b", "sha-2b", "epoch-x")
    r2 = st.get_record("rec-000002")
    assert r2.legacy_envelope == "legacy-2b" and r2.pqc_envelope == "pqc-2b"
    st.upsert_legacy_record("rec-000002", "legacy-2c", "sha-2c")
    r2 = st.get_record("rec-000002")
    assert r2.legacy_envelope == "legacy-2c" and r2.pqc_envelope is None
    st.upsert_pqc_record("rec-000004", "pqc-4", "sha-4", "epoch-x")
    r4 = st.get_record("rec-000004")
    assert r4.legacy_envelope is None and r4.pqc_envelope == "pqc-4"

    st.save_epoch('{"state":"S0"}')
    assert st.load_epoch() == '{"state":"S0"}'
    st.save_epoch('{"state":"S1"}')
    assert st.load_epoch() == '{"state":"S1"}'
    st.reset()
    assert st.count_records() == 0 and st.load_epoch() is None
    st.close()


@pytest.mark.skipif(
    not os.environ.get("QMIGRATE_TEST_DSN"),
    reason="QMIGRATE_TEST_DSN not set (PostgreSQL 16 via docker/docker-compose.yml)",
)
def test_postgres_storage_adapter_optional():
    dsn = os.environ["QMIGRATE_TEST_DSN"]
    st = PostgresStorage(dsn)
    st.reset()
    st.insert_record("rec-000001", "legacy-1", None, "sha-1")
    assert st.set_pqc_if_missing("rec-000001", "pqc-1", "epoch-x", "sha-1") is True
    assert st.set_pqc_if_missing("rec-000001", "pqc-1", "epoch-x", "sha-1") is False
    assert st.count_with_pqc() == 1
    st.save_epoch('{"state":"S1"}')
    assert st.load_epoch() == '{"state":"S1"}'
    st.close()


# ---------------------------------------------------------------------------
# 3. engine lifecycle + concurrent workload
# ---------------------------------------------------------------------------
def test_engine_full_lifecycle_sqlite_wal(tmp_path: Path):
    engine, storage, _ = _fresh_engine(tmp_path, "lifecycle", num_records=20, seed=42)
    try:
        assert engine.state is S0
        assert engine.verify_all()["sha256_match"] == 20
        plain0 = engine.read_record("rec-000001")

        # S0 write stays legacy-only
        engine.write_record("rec-000001", "updated in S0")
        row = storage.get_record("rec-000001")
        assert row.has_legacy and not row.has_pqc

        engine.enter_dual_write()
        assert engine.state is S1
        engine.write_record("rec-000002", "updated in S1 dual")
        row2 = storage.get_record("rec-000002")
        assert row2.has_legacy and row2.has_pqc

        engine.start_backfill_phase()
        epoch_s2 = engine.epoch_dict()
        assert epoch_s2["backfill_total"] == 19  # 20 seeded minus 1 already dual-written
        bf = engine.run_backfill(batch_size=8)
        assert bf["backfill_pending"] == 0 and bf["verify_fail"] == 0
        v_s2 = engine.verify_all()
        assert v_s2["sha256_match"] == 20 and v_s2["error_count"] == 0
        assert v_s2["read_mode"] == READ_MODE_DUAL_VERIFY

        engine.cutover()
        assert engine.state is S3 and engine.sealed is False
        assert engine.verify_all()["sha256_match"] == 20

        sealed_epoch = engine.seal()
        assert sealed_epoch["sealed"] is True and sealed_epoch["seal_digest"]
        assert engine.verify_invariants()["seal_ok"] is True

        engine.shred_legacy_key()
        assert engine.state is S4
        final_verify = engine.verify_all()
        assert final_verify["sha256_match"] == 20 and final_verify["error_count"] == 0
        assert final_verify["read_mode"] == READ_MODE_PQC_ONLY

        # legacy envelope is now undecryptable (crypto-shredded key)
        row = storage.get_record("rec-000003")
        assert row.legacy_envelope and row.pqc_envelope
        from src.app_crypto import DBCryptoService, DBCryptoError

        svc = DBCryptoService(engine.km)
        with pytest.raises(DBCryptoError):
            svc.decrypt_from_db(json.loads(row.legacy_envelope))
        # ...while PQC envelope still decrypts through the engine
        assert engine.read_record("rec-000003")

        inv = engine.verify_invariants()
        assert inv["result"] == "PASS"
        audit_ok, _ = engine.km.audit.verify_chain()
        assert audit_ok
        assert plain0  # original S0 plaintext was readable
    finally:
        engine.close()


def test_rollback_window_s3_unsealed_and_sealed(tmp_path: Path):
    engine, storage, _ = _fresh_engine(tmp_path, "rollback", num_records=12, seed=3)
    try:
        engine.enter_dual_write()
        engine.start_backfill_phase()
        engine.run_backfill()
        engine.cutover()
        assert engine.state is S3
        # unsealed S3 can roll back to S2; all rows still readable via legacy copies
        engine.rollback("cutover issues")
        assert engine.state is S2
        assert engine.verify_all()["sha256_match"] == 12
        # cutover again, seal, then rollback is blocked
        engine.cutover()
        engine.seal()
        with pytest.raises(GuardViolationError):
            engine.rollback("too late")
        assert engine.state is S3
        # writes in sealed S3 are PQC-only; reads PQC-only
        engine.write_record("rec-000001", "sealed write")
        row = storage.get_record("rec-000001")
        assert row.has_pqc
        assert engine.read_record("rec-000001") == b"sealed write"
        v = engine.verify_all()
        assert v["sha256_match"] == 12 and v["error_count"] == 0
    finally:
        engine.close()


def test_engine_concurrent_workload_zero_downtime(tmp_path: Path):
    engine, storage, _ = _fresh_engine(tmp_path, "concurrent", num_records=32, seed=11)
    ids = [r.record_id for r in storage.list_records()[:16]]
    workload = ConcurrentWorkload(
        engine, read_threads=2, write_threads=2, record_ids=ids, seed=11
    )
    workload.start()
    try:
        time.sleep(0.06)
        engine.enter_dual_write()
        time.sleep(0.03)
        engine.start_backfill_phase()
        bf = engine.run_backfill(batch_size=16)
        assert bf["verify_fail"] == 0
        time.sleep(0.03)
        engine.cutover()
        time.sleep(0.03)
        engine.seal()
        time.sleep(0.03)
        engine.shred_legacy_key()
        time.sleep(0.05)
    finally:
        summary = workload.stop()

    expected = workload.expected_hashes()
    final = engine.verify_all(expected_hashes=expected)
    try:
        assert summary["total_ops"] > 50
        assert summary["errors"] == 0, summary["error_samples"]
        assert summary["error_rate"] == 0.0
        assert summary["committed_writes"] > 0
        # every phase saw live traffic without errors
        assert {"S0", "S1", "S2", "S3-unsealed", "S4"} <= set(summary["per_phase"].keys())
        for ph, st in summary["per_phase"].items():
            assert st["errors"] == 0, ph
        assert final["error_count"] == 0
        assert final["mismatch_count"] == 0
        assert final["external_mismatch_count"] == 0
        assert final["sha256_match"] == final["total"]
        assert engine.state is S4
        assert engine.verify_invariants()["result"] == "PASS"
    finally:
        engine.close()


def test_no_plaintext_stored_in_columns(tmp_path: Path):
    engine, storage, _ = _fresh_engine(tmp_path, "noplain", num_records=6, seed=5)
    try:
        secret = "SYNTHETIC-SECRET-MARKER-0042"
        engine.write_record("rec-000001", secret)
        engine.enter_dual_write()
        engine.write_record("rec-000002", secret + "-dual")
        engine.start_backfill_phase()
        engine.run_backfill()
        for row in storage.list_records():
            blob = (row.legacy_envelope or "") + (row.pqc_envelope or "")
            assert secret not in blob
            assert row.plaintext_sha256 and len(row.plaintext_sha256) == 64
        stored = storage.get_record("rec-000001")
        assert secret not in stored.legacy_envelope
    finally:
        engine.close()


# ---------------------------------------------------------------------------
# 4. E2 fault injection / rollback
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("fraction", [0.25, 0.50, 0.75])
def test_e2_crash_rollback_rpo_zero(tmp_path: Path, fraction: float):
    workdir = tmp_path / f"crash_{int(fraction * 100)}"
    db_path = workdir / "zt.sqlite"
    result = run_fault_scenario(
        storage_factory=lambda: SQLiteStorage(db_path),
        keystore_path=workdir / "keystore.json",
        fraction=fraction,
        fault="crash",
        num_records=24,
        seed=21,
        workload=True,
        keep_engine=True,
    )
    engine = result.pop("_engine")
    try:
        assert result["fault"]["type"] == "SimulatedCrash"
        assert result["fault_injected"] is True
        assert result["backfill_done_at_fault"] == int(round(24 * fraction))
        assert result["checkpoint_at_fault"] is not None
        assert result["recovery"]["rollback_path"] == ["S2->S1"]
        assert result["final_state"] == "S1"
        assert result["rpo_lost_records"] == 0
        assert result["verification"]["error_count"] == 0
        assert result["verification"]["mismatch_count"] == 0
        assert result["verification"]["sha256_match"] == result["verification"]["total"]
        assert result["invariants"]["result"] == "PASS"
        assert result["audit_chain"]["ok"] is True
        assert result["passed"] is True

        # resume: S1 -> S2 -> S3 -> seal -> S4 completes with 100% verification
        resumed = complete_migration(engine)
        assert resumed["epoch"]["state"] == "S4"
        assert resumed["final_verify"]["error_count"] == 0
        assert resumed["final_verify"]["sha256_match"] == resumed["final_verify"]["total"]
        assert resumed["invariants"]["result"] == "PASS"
    finally:
        engine.close()


@pytest.mark.parametrize("fraction", [0.25, 0.50, 0.75])
def test_e2_crash_deterministic_when_concurrent_writes_cover_all_rows(
    tmp_path: Path, fraction: float
):
    """Regression: a fast concurrent writer that dual-writes every seeded row
    before the backfill worker reaches it must not starve the injected crash.

    On Windows the workload thread could cover all 24 rows during the startup
    window, leaving zero legacy-only rows; the old worker only listed legacy-only
    rows, so backfill_done stayed 0 and the fault became NoFaultTriggered.
    """
    engine, storage, _ = _fresh_engine(
        tmp_path, f"crash_race_{int(fraction * 100)}", num_records=24, seed=21
    )
    try:
        engine.enter_dual_write("race: S1")
        engine.start_backfill_phase("race: S2")
        # Deterministically simulate the concurrent workload winning the race:
        # every seeded row is dual-written (legacy + PQC) before backfill runs.
        for i in range(1, 25):
            engine.write_record(f"rec-{i:06d}", f"concurrent-{i}")
        assert storage.count_legacy_only() == 0

        inj = FaultInjector(crash_at_fraction=fraction)
        with pytest.raises(SimulatedCrash) as excinfo:
            engine.run_backfill(fault_injector=inj)
        expected_done = int(round(24 * fraction))
        assert excinfo.value.backfill_done == expected_done
        epoch = engine.epoch_dict()
        assert epoch["backfill_done"] == expected_done
        assert epoch["checkpoint_record_id"] is not None

        # automatic rollback S2 -> S1, RPO=0, resume completes to S4
        rec = engine.recover_after_fault("race rollback")
        assert rec["rollback_path"] == ["S2->S1"] and rec["state_after"] == "S1"
        v = engine.verify_all()
        assert v["error_count"] == 0 and v["mismatch_count"] == 0
        assert v["sha256_match"] == v["total"]
        resumed = complete_migration(engine)
        assert resumed["epoch"]["state"] == "S4"
        assert resumed["final_verify"]["sha256_match"] == resumed["final_verify"]["total"]
        assert resumed["invariants"]["result"] == "PASS"
    finally:
        engine.close()


def test_e2_hsm_timeout_rollback_rpo_zero(tmp_path: Path):
    workdir = tmp_path / "hsm_timeout"
    db_path = workdir / "zt.sqlite"
    result = run_fault_scenario(
        storage_factory=lambda: SQLiteStorage(db_path),
        keystore_path=workdir / "keystore.json",
        fraction=0.5,
        fault="hsm_timeout",
        num_records=24,
        seed=22,
        workload=True,
        keep_engine=True,
    )
    engine = result.pop("_engine")
    try:
        assert result["fault"]["type"] == "HsmTimeoutError"
        assert result["fault_injected"] is True
        assert result["backfill_done_at_fault"] == 12
        assert result["recovery"]["rollback_path"] == ["S2->S1"]
        assert result["final_state"] == "S1"
        assert result["rpo_lost_records"] == 0
        assert result["verification"]["error_count"] == 0
        assert result["verification"]["sha256_match"] == result["verification"]["total"]
        assert result["passed"] is True
        resumed = complete_migration(engine)
        assert resumed["epoch"]["state"] == "S4"
        assert resumed["final_verify"]["sha256_match"] == resumed["final_verify"]["total"]
    finally:
        engine.close()


def test_fault_injector_validation():
    with pytest.raises(ValueError):
        FaultInjector(crash_at_fraction=0.0)
    with pytest.raises(ValueError):
        FaultInjector(hsm_timeout_at_fraction=1.5)
    with pytest.raises(ValueError):
        FaultInjector(hsm_timeout_after_ops=0)
    inj = FaultInjector(hsm_timeout_after_ops=2)
    inj.on_key_op("wrap")
    with pytest.raises(HsmTimeoutError):
        inj.on_key_op("wrap")


# ---------------------------------------------------------------------------
# 5. E4 model checker
# ---------------------------------------------------------------------------
def test_model_checker_unreadable_states_zero_and_ablation():
    result = run_model_check(include_ablation=True)
    assert result["result"] == "PASS"
    assert result["unreadable_states"] == 0
    assert result["invariant_violations"] == 0
    assert result["all_edges_covered"] is True
    assert result["edges_missing"] == []
    assert result["states_explored"] >= 50
    assert result["transitions_explored"] >= result["states_explored"]
    # guard ablation must expose unreadable states (proves guards are load-bearing)
    assert result["ablation"]["ran"] is True
    assert result["ablation"]["unreadable_states"] > 0
    assert result["ablation"]["guard_necessary"] is True
    assert result["ablation"]["unreadable_example"] is not None
