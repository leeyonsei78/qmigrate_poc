"""E4 exhaustive state-transition model checker for the S0~S4 migration machine.

The checker builds a finite abstraction of the live system and explores every
reachable interleaving of:

* ``WRITE`` (state-dependent write path adds a row archetype, bounded multiplicity),
* ``ADVANCE`` (attempt the forward edge of the real state machine),
* ``BACKFILL_STEP`` (S2: convert one legacy-only row to dual-write),
* ``SEAL`` (S3: commit the epoch seal via the real ``seal_epoch`` guard),
* ``ROLLBACK`` (attempt the real rollback edge),
* ``CRASH`` / ``HSM_TIMEOUT`` (forced fault -> automatic rollback edge),
* ``INJECT_VERIFY_FAIL`` (corrupt a backfill verification result),
* ``SHRED_ATTEMPT`` (attempt legacy-key crypto-shredding from any state).

Every phase change goes through :func:`state_machine.apply_transition` and every
seal through :func:`state_machine.seal_epoch`, so the model executes the real
guards. For each reachable state the checker evaluates:

1. readability — every committed row archetype must be decryptable with an
   alive key (``legacy_only`` needs the legacy key, ``dual`` needs either,
   ``pqc_only`` needs the PQC key),
2. safety invariants INV-1..INV-5 via :func:`state_machine.check_invariants`.

The headline claim is ``unreadable_states == 0``. An optional ablation removes
the epoch-seal guard on S3 -> S4 (``ablate_shred_guard=True``); the checker then
must find unreadable states, demonstrating that the guard is necessary.
"""
from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, replace
from typing import Any

from .state_machine import (
    EpochMetadata,
    FORWARD_EDGES,
    GuardContext,
    GuardViolationError,
    IllegalTransitionError,
    MigrationState,
    ROLLBACK_EDGES,
    TRANSITIONS,
    WRITE_MODE_DUAL,
    WRITE_MODE_LEGACY_ONLY,
    apply_transition,
    check_invariants,
    compute_seal_digest,
    seal_epoch,
    write_mode_for,
)

MAX_ROWS = 2  # bounded multiplicity per row archetype (legacy_only, dual, pqc_only)

EVENTS: tuple[str, ...] = (
    "WRITE",
    "ADVANCE",
    "BACKFILL_STEP",
    "SEAL",
    "ROLLBACK",
    "CRASH",
    "HSM_TIMEOUT",
    "INJECT_VERIFY_FAIL",
    "SHRED_ATTEMPT",
)

KEY_ID = "appdb-policy"
SUITE = "ML-KEM-768"


@dataclass(frozen=True)
class ModelState:
    phase: str = MigrationState.S0_LEGACY.value
    sealed: bool = False
    seal_digest: str | None = None
    legacy_key_alive: bool = True
    pqc_key_alive: bool = True
    legacy_only: int = 0
    dual: int = 0
    pqc_only: int = 0
    backfill_total: int = 0
    backfill_done: int = 0
    verify_fail: bool = False
    legacy_shredded: bool = False


def _ctx(st: ModelState) -> GuardContext:
    total = st.legacy_only + st.dual + st.pqc_only
    return GuardContext(
        total_records=total,
        legacy_copy_rows=st.legacy_only + st.dual,
        pqc_copy_rows=st.dual + st.pqc_only,
        backfill_total=st.backfill_total,
        backfill_done=st.backfill_done,
        backfill_verify_ok=st.backfill_done if not st.verify_fail else 0,
        backfill_verify_fail=1 if st.verify_fail else 0,
        legacy_key_alive=st.legacy_key_alive,
        pqc_key_alive=st.pqc_key_alive,
        sealed=st.sealed,
        grace_satisfied=True,
    )


def _epoch(st: ModelState) -> EpochMetadata:
    return EpochMetadata(
        epoch_id="model-epoch",
        state=st.phase,
        legacy_key_id=KEY_ID,
        legacy_key_version=1,
        pqc_key_id=KEY_ID,
        pqc_key_version=2,
        suite=SUITE,
        created_at="model",
        updated_at="model",
        backfill_total=st.backfill_total,
        backfill_done=st.backfill_done,
        backfill_verify_ok=st.backfill_done if not st.verify_fail else 0,
        backfill_verify_fail=1 if st.verify_fail else 0,
        sealed=st.sealed,
        seal_digest=st.seal_digest,
        legacy_shredded=st.legacy_shredded,
    )


def _try_transition(st: ModelState, dst: MigrationState, reason: str) -> tuple[ModelState | None, str | None]:
    epoch = _epoch(st)
    ctx = _ctx(st)
    try:
        new_epoch = apply_transition(epoch, dst, ctx, reason)
    except (IllegalTransitionError, GuardViolationError) as exc:
        return None, f"{type(exc).__name__}: {exc}"
    new_state = ModelState(
        phase=new_epoch.state,
        sealed=bool(new_epoch.sealed),
        seal_digest=new_epoch.seal_digest,
        legacy_key_alive=False if dst is MigrationState.S4_LEGACY_SHRED else st.legacy_key_alive,
        pqc_key_alive=st.pqc_key_alive,
        legacy_only=st.legacy_only,
        dual=st.dual,
        pqc_only=st.pqc_only,
        backfill_total=int(new_epoch.backfill_total),
        backfill_done=int(new_epoch.backfill_done),
        verify_fail=False if dst is MigrationState.S2_BACKFILL_VERIFY else st.verify_fail,
        legacy_shredded=bool(new_epoch.legacy_shredded),
    )
    return new_state, None


def _ablation_force_sealed(st: ModelState) -> ModelState:
    epoch = _epoch(st)
    epoch.sealed = True
    return replace(st, sealed=True, seal_digest=compute_seal_digest(epoch))


def _ablation_shred(st: ModelState) -> ModelState:
    """Ablation: S3 -> S4 without guards (bypasses seal + coverage checks)."""
    epoch = _epoch(st)
    epoch.sealed = True
    epoch.legacy_shredded = True
    epoch.state = MigrationState.S4_LEGACY_SHRED.value
    return replace(
        st,
        phase=MigrationState.S4_LEGACY_SHRED.value,
        sealed=True,
        seal_digest=compute_seal_digest(epoch),
        legacy_key_alive=False,
        legacy_shredded=True,
    )


def _ablation_transition(st: ModelState, dst: MigrationState) -> ModelState:
    """Ablation: follow the state-machine edge while bypassing its guard."""
    if dst is MigrationState.S2_BACKFILL_VERIFY:
        return replace(st, phase=dst.value, backfill_total=st.legacy_only, backfill_done=0, verify_fail=False)
    if dst is MigrationState.S3_CUTOVER_SEAL:
        return replace(st, phase=dst.value, sealed=False, seal_digest=None)
    if dst is MigrationState.S4_LEGACY_SHRED:
        return _ablation_shred(st)
    return replace(st, phase=dst.value, sealed=False, seal_digest=None)


def _step(st: ModelState, event: str, *, ablate_guards: bool = False) -> tuple[ModelState | None, str]:
    """Apply one abstract event. Returns (next_state | None, status)."""
    phase = MigrationState.coerce(st.phase)

    if event == "WRITE":
        mode = write_mode_for(phase, st.sealed)
        if mode == WRITE_MODE_LEGACY_ONLY:
            return replace(st, legacy_only=min(MAX_ROWS, st.legacy_only + 1)), "mutated"
        if mode == WRITE_MODE_DUAL:
            return replace(st, dual=min(MAX_ROWS, st.dual + 1)), "mutated"
        return replace(st, pqc_only=min(MAX_ROWS, st.pqc_only + 1)), "mutated"

    if event == "ADVANCE":
        nxt = FORWARD_EDGES.get(phase)
        if nxt is None:
            return None, "blocked"
        if ablate_guards:
            return _ablation_transition(st, nxt), "moved"
        new_state, _ = _try_transition(st, nxt, "model advance")
        return (new_state, "moved") if new_state is not None else (None, "blocked")

    if event == "BACKFILL_STEP":
        if phase is MigrationState.S2_BACKFILL_VERIFY and st.legacy_only > 0:
            return (
                replace(
                    st,
                    legacy_only=st.legacy_only - 1,
                    dual=min(MAX_ROWS, st.dual + 1),
                    backfill_done=st.backfill_done + 1,
                ),
                "mutated",
            )
        return None, "blocked"

    if event == "SEAL":
        if phase is MigrationState.S3_CUTOVER_SEAL and not st.sealed:
            if ablate_guards:
                return _ablation_force_sealed(st), "mutated"
            try:
                new_epoch = seal_epoch(_epoch(st), _ctx(st), reason="model seal")
            except (GuardViolationError, IllegalTransitionError):
                return None, "blocked"
            return (
                replace(st, sealed=True, seal_digest=new_epoch.seal_digest),
                "mutated",
            )
        return None, "blocked"

    if event == "ROLLBACK":
        target = ROLLBACK_EDGES.get(phase)
        if target is None:
            return None, "blocked"
        if ablate_guards:
            return _ablation_transition(st, target), "moved"
        new_state, _ = _try_transition(st, target, "model operator rollback")
        return (new_state, "moved") if new_state is not None else (None, "blocked")

    if event in ("CRASH", "HSM_TIMEOUT"):
        if event == "HSM_TIMEOUT" and phase is not MigrationState.S2_BACKFILL_VERIFY:
            return None, "blocked"
        if phase is MigrationState.S3_CUTOVER_SEAL and st.sealed:
            return None, "blocked"
        target = ROLLBACK_EDGES.get(phase)
        if target is None:
            return None, "blocked"
        new_state, _ = _try_transition(st, target, f"model {event.lower()} auto-rollback")
        return (new_state, "moved") if new_state is not None else (None, "blocked")

    if event == "INJECT_VERIFY_FAIL":
        if phase is MigrationState.S2_BACKFILL_VERIFY and not st.verify_fail:
            return replace(st, verify_fail=True), "mutated"
        return None, "blocked"

    if event == "SHRED_ATTEMPT":
        if phase is MigrationState.S4_LEGACY_SHRED:
            return None, "blocked"
        if ablate_guards and phase is MigrationState.S3_CUTOVER_SEAL:
            return _ablation_shred(st), "moved"
        new_state, _ = _try_transition(st, MigrationState.S4_LEGACY_SHRED, "model shred attempt")
        return (new_state, "moved") if new_state is not None else (None, "blocked")

    raise ValueError(f"unknown event: {event}")


def unreadable_rows(st: ModelState) -> list[str]:
    """Return archetypes that cannot be decrypted in this state (empty == readable)."""
    bad: list[str] = []
    if st.legacy_only > 0 and not st.legacy_key_alive:
        bad.append(f"legacy_only:{st.legacy_only}")
    if st.dual > 0 and not (st.legacy_key_alive or st.pqc_key_alive):
        bad.append(f"dual:{st.dual}")
    if st.pqc_only > 0 and not st.pqc_key_alive:
        bad.append(f"pqc_only:{st.pqc_only}")
    return bad


def _path(parent: dict[ModelState, tuple[ModelState, str] | None], state: ModelState) -> list[str]:
    events: list[str] = []
    cur: ModelState | None = state
    while cur is not None and parent.get(cur) is not None:
        prev, ev = parent[cur]  # type: ignore[misc]
        events.append(f"{ev}->{cur.phase}")
        cur = prev
    events.reverse()
    return events


def _explore(*, ablate_guards: bool = False, max_states: int = 200_000) -> dict[str, Any]:
    initial = ModelState()
    visited: set[ModelState] = {initial}
    parent: dict[ModelState, tuple[ModelState, str] | None] = {initial: None}
    depth: dict[ModelState, int] = {initial: 0}
    queue: deque[ModelState] = deque([initial])

    transitions_explored = 0
    unreadable_states = 0
    invariant_violations = 0
    unreadable_example: dict[str, Any] | None = None
    invariant_example: dict[str, Any] | None = None
    guard_blocks: dict[str, int] = {}
    edges_used: set[tuple[str, str]] = set()
    sealed_states = 0
    absorbing_shred_states = 0
    max_depth = 0

    while queue:
        st = queue.popleft()
        max_depth = max(max_depth, depth[st])
        if st.sealed:
            sealed_states += 1
        if st.phase == MigrationState.S4_LEGACY_SHRED.value:
            absorbing_shred_states += 1
        # A state where a TARGET state is reached with illegal preconditions is caught by invariants.

        bad = unreadable_rows(st)
        if bad:
            unreadable_states += 1
            if unreadable_example is None:
                unreadable_example = {"state": st.phase, "rows": bad, "path": _path(parent, st)}
        violations = check_invariants(_epoch(st), _ctx(st))
        if violations:
            invariant_violations += 1
            if invariant_example is None:
                invariant_example = {
                    "state": st.phase,
                    "violations": violations,
                    "path": _path(parent, st),
                }

        for event in EVENTS:
            transitions_explored += 1
            nxt, status = _step(st, event, ablate_guards=ablate_guards)
            if status == "blocked" or nxt is None:
                guard_blocks[event] = guard_blocks.get(event, 0) + 1
                continue
            if nxt.phase != st.phase:
                edges_used.add((st.phase, nxt.phase))
            if nxt not in visited:
                if len(visited) >= max_states:
                    raise RuntimeError(f"model state space exceeded max_states={max_states}")
                visited.add(nxt)
                parent[nxt] = (st, event)
                depth[nxt] = depth[st] + 1
                queue.append(nxt)

    all_edges = {(r.from_state.value, r.to_state.value) for r in TRANSITIONS.values()}
    return {
        "states_explored": len(visited),
        "transitions_explored": transitions_explored,
        "max_depth": max_depth,
        "unreadable_states": unreadable_states,
        "unreadable_example": unreadable_example,
        "invariant_violations": invariant_violations,
        "invariant_example": invariant_example,
        "guard_blocks": guard_blocks,
        "blocked_transitions_total": sum(guard_blocks.values()),
        "edges_used": sorted(f"{a}->{b}" for a, b in edges_used),
        "edges_missing": sorted(f"{a}->{b}" for a, b in (all_edges - edges_used)),
        "all_edges_covered": all_edges <= edges_used,
        "sealed_states": sealed_states,
        "absorbing_shred_states": absorbing_shred_states,
        "row_archetype_bound": MAX_ROWS,
    }


def run_model_check(*, include_ablation: bool = True) -> dict[str, Any]:
    """Run E4: exhaustive exploration of the real-guard abstraction + seal-guard ablation."""
    t0 = time.perf_counter()
    main = _explore(ablate_guards=False)
    ablation = _explore(ablate_guards=True) if include_ablation else None
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    ablation_unreadable = ablation["unreadable_states"] if ablation else None
    ablation_ok = (ablation_unreadable is not None and ablation_unreadable > 0) if include_ablation else None

    passed = bool(
        main["unreadable_states"] == 0
        and main["invariant_violations"] == 0
        and main["all_edges_covered"]
        and (ablation_ok is not False)
    )
    return {
        "experiment": "E4",
        "result": "PASS" if passed else "FAIL",
        "method": "bounded exhaustive BFS over abstract state space using state_machine guards",
        "states_explored": main["states_explored"],
        "transitions_explored": main["transitions_explored"],
        "max_depth": main["max_depth"],
        "unreadable_states": main["unreadable_states"],
        "invariant_violations": main["invariant_violations"],
        "unreadable_example": main["unreadable_example"],
        "invariant_example": main["invariant_example"],
        "all_edges_covered": main["all_edges_covered"],
        "edges_used": main["edges_used"],
        "edges_missing": main["edges_missing"],
        "guard_blocks": main["guard_blocks"],
        "blocked_transitions_total": main["blocked_transitions_total"],
        "sealed_states": main["sealed_states"],
        "absorbing_shred_states": main["absorbing_shred_states"],
        "row_archetype_bound": main["row_archetype_bound"],
        "ablation": {
            "description": "all forward transition/seal/shred guards bypassed (edge structure only); checker must find unreadable states",
            "ran": include_ablation,
            "unreadable_states": ablation_unreadable,
            "invariant_violations": ablation["invariant_violations"] if ablation else None,
            "unreadable_example": ablation["unreadable_example"] if ablation else None,
            "guard_necessary": ablation_ok,
        },
        "elapsed_ms": elapsed_ms,
    }


__all__ = [
    "ModelState",
    "EVENTS",
    "MAX_ROWS",
    "unreadable_rows",
    "run_model_check",
]
