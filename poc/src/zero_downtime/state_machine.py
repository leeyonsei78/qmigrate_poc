"""Zero-downtime PQC migration state machine (S0~S4) for Q-Migrate v2.

State model (paper: "Zero-Downtime, Rollback-Safe Post-Quantum Cryptographic
Migration for Live Enterprise Databases and HSMs"):

    S0  Legacy                RSA-2048 envelope only (write=legacy, read=legacy)
    S1  Dual-Write/Legacy-Read new writes carry legacy + PQC copies; reads use legacy
    S2  Backfill/Dual-Verify  backfill re-wraps legacy rows to PQC; reads verify both
    S3  Cutover/Epoch-Seal    reads use PQC (legacy fallback until seal); writes keep
                              dual-writing until the epoch seal is committed
    S4  Legacy Crypto-Shred   legacy key destroyed (irreversible, absorbing state)

Allowed transitions::

    forward : S0 -> S1 -> S2 -> S3 -> S4
    rollback: S1 -> S0, S2 -> S1, S3 -> S2   (S3 -> S2 only while the epoch is NOT sealed)
    seal    : intra-state operation in S3 (sealed=False -> sealed=True), commits a
              SHA-256 digest over the epoch metadata; closes the rollback window.
    S4 is absorbing: no transition leaves S4 (crypto-shredding is irreversible).

Safety invariants (checked by :func:`check_invariants`):

    INV-1  Legacy key exists and is decryptable unless the epoch is in S4 with
           ``legacy_shredded`` recorded.
    INV-2  No premature crypto-shred: S4 requires a sealed epoch and a fully
           PQC-covered, verification-clean record set.
    INV-3  Cutover (S3/S4) requires every row to have a PQC copy and zero
           backfill verification failures.
    INV-4  Rollback-capable states (S0/S1/S2) keep a legacy copy of every row.
    INV-5  Once sealed, the epoch seal digest must match the canonical epoch metadata.

Liveness conditions (enforced by guards, see PLAN.md):

    L-1  S2 -> S3 is enabled as soon as backfill is complete and verified.
    L-2  S3 -> S4 is enabled as soon as the epoch is sealed and grace elapsed.
    L-3  Every state S0..S3 has at least one legal rollback/forward exit.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Callable


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class MigrationState(str, Enum):
    """Migration lifecycle states S0..S4."""

    S0_LEGACY = "S0"
    S1_DUAL_WRITE = "S1"
    S2_BACKFILL_VERIFY = "S2"
    S3_CUTOVER_SEAL = "S3"
    S4_LEGACY_SHRED = "S4"

    @classmethod
    def coerce(cls, value: "MigrationState | str") -> "MigrationState":
        if isinstance(value, cls):
            return value
        return cls(str(value))

    @property
    def ordinal(self) -> int:
        return STATE_ORDER.index(self)


STATE_ORDER: tuple[MigrationState, ...] = tuple(MigrationState)

STATE_LABELS: dict[str, str] = {
    "S0": "Legacy (RSA-2048 only)",
    "S1": "Dual-Write / Legacy-Read",
    "S2": "Backfill & Dual-Read Verify",
    "S3": "Cutover & Epoch Seal",
    "S4": "Legacy Key Crypto-Shred",
}

# Write / read modes derived from (state, sealed)
WRITE_MODE_LEGACY_ONLY = "legacy_only"
WRITE_MODE_DUAL = "dual_write"
WRITE_MODE_PQC_ONLY = "pqc_only"

READ_MODE_LEGACY_PRIMARY = "legacy_primary"
READ_MODE_DUAL_VERIFY = "dual_verify"
READ_MODE_PQC_PRIMARY = "pqc_primary_verify"
READ_MODE_PQC_ONLY = "pqc_only"


class TransitionError(Exception):
    """Base class for illegal state transitions or violated guards."""


class IllegalTransitionError(TransitionError):
    """The (from_state, to_state) edge does not exist in the state machine."""


class GuardViolationError(TransitionError):
    """The edge exists but a safety guard rejected the transition."""


def write_mode_for(state: "MigrationState | str", sealed: bool = False) -> str:
    """Return the write path mode for a (state, sealed) pair."""
    st = MigrationState.coerce(state)
    if st is MigrationState.S0_LEGACY:
        return WRITE_MODE_LEGACY_ONLY
    if st in (MigrationState.S1_DUAL_WRITE, MigrationState.S2_BACKFILL_VERIFY):
        return WRITE_MODE_DUAL
    if st is MigrationState.S3_CUTOVER_SEAL:
        return WRITE_MODE_PQC_ONLY if sealed else WRITE_MODE_DUAL
    return WRITE_MODE_PQC_ONLY


def read_mode_for(state: "MigrationState | str", sealed: bool = False) -> str:
    """Return the read path mode for a (state, sealed) pair."""
    st = MigrationState.coerce(state)
    if st in (MigrationState.S0_LEGACY, MigrationState.S1_DUAL_WRITE):
        return READ_MODE_LEGACY_PRIMARY
    if st is MigrationState.S2_BACKFILL_VERIFY:
        return READ_MODE_DUAL_VERIFY
    if st is MigrationState.S3_CUTOVER_SEAL:
        return READ_MODE_PQC_ONLY if sealed else READ_MODE_PQC_PRIMARY
    return READ_MODE_PQC_ONLY


@dataclass
class GuardContext:
    """Observable facts used to evaluate transition guards and invariants."""

    total_records: int = 0
    legacy_copy_rows: int = 0
    pqc_copy_rows: int = 0
    backfill_total: int = 0
    backfill_done: int = 0
    backfill_verify_ok: int = 0
    backfill_verify_fail: int = 0
    max_record_id: str | None = None
    legacy_key_alive: bool = True
    pqc_key_alive: bool = True
    sealed: bool = False
    grace_satisfied: bool = True

    @property
    def pending_backfill(self) -> int:
        return max(0, self.backfill_total - self.backfill_done)

    @property
    def all_rows_have_legacy_copy(self) -> bool:
        return self.legacy_copy_rows >= self.total_records

    @property
    def all_rows_have_pqc_copy(self) -> bool:
        return self.pqc_copy_rows >= self.total_records

    @property
    def backfill_complete(self) -> bool:
        return (
            self.pending_backfill == 0
            and self.backfill_verify_fail == 0
            and self.all_rows_have_pqc_copy
        )

    def snapshot(self) -> dict[str, Any]:
        return {
            "total_records": self.total_records,
            "legacy_copy_rows": self.legacy_copy_rows,
            "pqc_copy_rows": self.pqc_copy_rows,
            "backfill_total": self.backfill_total,
            "backfill_done": self.backfill_done,
            "backfill_verify_ok": self.backfill_verify_ok,
            "backfill_verify_fail": self.backfill_verify_fail,
            "legacy_key_alive": self.legacy_key_alive,
            "pqc_key_alive": self.pqc_key_alive,
            "sealed": self.sealed,
            "grace_satisfied": self.grace_satisfied,
        }


@dataclass
class EpochMetadata:
    """Durable migration epoch metadata (persisted as JSON by the engine)."""

    epoch_id: str
    state: str
    legacy_key_id: str
    legacy_key_version: int
    pqc_key_id: str
    pqc_key_version: int
    suite: str
    created_at: str = field(default_factory=utc_now)
    updated_at: str = field(default_factory=utc_now)
    backfill_total: int = 0
    backfill_done: int = 0
    backfill_verify_ok: int = 0
    backfill_verify_fail: int = 0
    checkpoint_record_id: str | None = None
    # Highest record_id that existed when S2 began: the backfill walk is bounded
    # to this cohort so rows created later by live traffic are not counted as
    # backfill progress.
    backfill_upper_bound: str | None = None
    sealed: bool = False
    seal_digest: str | None = None
    sealed_at: str | None = None
    legacy_shredded: bool = False
    shredded_at: str | None = None
    transition_count: int = 0
    history: list[dict[str, Any]] = field(default_factory=list)

    # ---- derived views ----------------------------------------------------
    @property
    def state_enum(self) -> MigrationState:
        return MigrationState.coerce(self.state)

    @property
    def write_mode(self) -> str:
        return write_mode_for(self.state, self.sealed)

    @property
    def read_mode(self) -> str:
        return read_mode_for(self.state, self.sealed)

    @property
    def seal_expected_digest(self) -> str:
        return compute_seal_digest(self)

    def verify_seal(self) -> bool:
        """True iff the epoch is sealed and its digest matches the metadata."""
        return bool(self.sealed) and self.seal_digest == compute_seal_digest(self)

    # ---- serialization ----------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EpochMetadata":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        clean = {k: v for k, v in data.items() if k in known}
        clean["state"] = MigrationState.coerce(clean.get("state", "S0")).value
        clean.setdefault("history", [])
        return cls(**clean)

    @classmethod
    def from_json(cls, text: str) -> "EpochMetadata":
        return cls.from_dict(json.loads(text))

    def copy(self) -> "EpochMetadata":
        data = self.to_dict()
        data["history"] = [dict(h) for h in self.history]
        return EpochMetadata.from_dict(data)


def compute_seal_digest(epoch: EpochMetadata) -> str:
    """SHA-256 over the canonical epoch identity + backfill outcome (S3 seal)."""
    body = {
        "epoch_id": epoch.epoch_id,
        "state": MigrationState.S3_CUTOVER_SEAL.value,
        "suite": epoch.suite,
        "legacy_key_id": epoch.legacy_key_id,
        "legacy_key_version": int(epoch.legacy_key_version),
        "pqc_key_id": epoch.pqc_key_id,
        "pqc_key_version": int(epoch.pqc_key_version),
        "backfill_total": int(epoch.backfill_total),
        "backfill_done": int(epoch.backfill_done),
        "backfill_verify_ok": int(epoch.backfill_verify_ok),
        "backfill_verify_fail": int(epoch.backfill_verify_fail),
    }
    raw = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


# ---------------------------------------------------------------------------
# Guards
# ---------------------------------------------------------------------------
def _guard_s0_to_s1(ctx: GuardContext) -> str | None:
    if not ctx.pqc_key_alive:
        return "target PQC key is not active/available"
    if not ctx.legacy_key_alive:
        return "legacy key is not available for dual-write"
    return None


def _guard_s1_to_s2(ctx: GuardContext) -> str | None:
    if not ctx.pqc_key_alive:
        return "target PQC key is not active/available"
    if not ctx.legacy_key_alive:
        return "legacy key is not available for dual-read verification"
    return None


def _guard_s2_to_s3(ctx: GuardContext) -> str | None:
    if ctx.backfill_verify_fail > 0:
        return f"backfill verification failures present: {ctx.backfill_verify_fail}"
    if ctx.pending_backfill > 0:
        return f"backfill incomplete: {ctx.backfill_done}/{ctx.backfill_total}"
    if not ctx.all_rows_have_pqc_copy:
        return (
            f"not all rows have a PQC copy: {ctx.pqc_copy_rows}/{ctx.total_records}"
        )
    if not ctx.pqc_key_alive:
        return "target PQC key is not active/available"
    return None


def _guard_s3_to_s4(ctx: GuardContext) -> str | None:
    if not ctx.sealed:
        return "epoch seal not committed; cutover rollback window is still open"
    if not ctx.all_rows_have_pqc_copy:
        return (
            f"not all rows have a PQC copy: {ctx.pqc_copy_rows}/{ctx.total_records}"
        )
    if ctx.backfill_verify_fail > 0:
        return f"backfill verification failures present: {ctx.backfill_verify_fail}"
    if not ctx.grace_satisfied:
        return "post-cutover grace window has not elapsed"
    if not ctx.legacy_key_alive:
        return "legacy key is already destroyed"
    if not ctx.pqc_key_alive:
        return "target PQC key is not active/available"
    return None


def _guard_s1_to_s0_rollback(ctx: GuardContext) -> str | None:
    if not ctx.legacy_key_alive:
        return "legacy key is not available"
    if ctx.backfill_done > 0:
        return f"backfill already processed {ctx.backfill_done} records; roll back to S1/S2 instead"
    if not ctx.all_rows_have_legacy_copy:
        return "rows without legacy copy exist; cannot return to legacy-only mode"
    return None


def _guard_s2_to_s1_rollback(ctx: GuardContext) -> str | None:
    if not ctx.legacy_key_alive:
        return "legacy key is not available"
    if not ctx.all_rows_have_legacy_copy:
        return "rows without legacy copy exist; cannot roll back to legacy-read mode"
    return None


def _guard_s3_to_s2_rollback(ctx: GuardContext) -> str | None:
    if ctx.sealed:
        return "epoch is already sealed; rollback window is closed"
    if not ctx.legacy_key_alive:
        return "legacy key was crypto-shredded"
    if not ctx.all_rows_have_legacy_copy:
        return "rows without legacy copy exist; cannot roll back from cutover"
    return None


@dataclass(frozen=True)
class TransitionRule:
    from_state: MigrationState
    to_state: MigrationState
    kind: str  # "forward" | "rollback"
    guard: Callable[[GuardContext], str | None]
    description: str


_FORWARD_RULES = (
    TransitionRule(
        MigrationState.S0_LEGACY,
        MigrationState.S1_DUAL_WRITE,
        "forward",
        _guard_s0_to_s1,
        "enable dual-write (new writes carry legacy + PQC copies; legacy-read)",
    ),
    TransitionRule(
        MigrationState.S1_DUAL_WRITE,
        MigrationState.S2_BACKFILL_VERIFY,
        "forward",
        _guard_s1_to_s2,
        "start checkpointed backfill with dual-read verification",
    ),
    TransitionRule(
        MigrationState.S2_BACKFILL_VERIFY,
        MigrationState.S3_CUTOVER_SEAL,
        "forward",
        _guard_s2_to_s3,
        "cut over reads to PQC after complete, verified backfill",
    ),
    TransitionRule(
        MigrationState.S3_CUTOVER_SEAL,
        MigrationState.S4_LEGACY_SHRED,
        "forward",
        _guard_s3_to_s4,
        "crypto-shred legacy key after epoch seal and grace window",
    ),
)

_ROLLBACK_RULES = (
    TransitionRule(
        MigrationState.S1_DUAL_WRITE,
        MigrationState.S0_LEGACY,
        "rollback",
        _guard_s1_to_s0_rollback,
        "disable dual-write before any backfill work",
    ),
    TransitionRule(
        MigrationState.S2_BACKFILL_VERIFY,
        MigrationState.S1_DUAL_WRITE,
        "rollback",
        _guard_s2_to_s1_rollback,
        "abort backfill; legacy copies remain authoritative",
    ),
    TransitionRule(
        MigrationState.S3_CUTOVER_SEAL,
        MigrationState.S2_BACKFILL_VERIFY,
        "rollback",
        _guard_s3_to_s2_rollback,
        "un-cutover while the epoch is not sealed",
    ),
)

TRANSITIONS: dict[tuple[MigrationState, MigrationState], TransitionRule] = {
    (r.from_state, r.to_state): r for r in (*_FORWARD_RULES, *_ROLLBACK_RULES)
}

FORWARD_EDGES: dict[MigrationState, MigrationState] = {
    r.from_state: r.to_state for r in _FORWARD_RULES
}

ROLLBACK_EDGES: dict[MigrationState, MigrationState] = {
    r.from_state: r.to_state for r in _ROLLBACK_RULES
}


def allowed_next_states(state: "MigrationState | str", sealed: bool = False) -> list[MigrationState]:
    """Legal outgoing transition targets from ``state`` given the seal flag."""
    st = MigrationState.coerce(state)
    out: list[MigrationState] = []
    fwd = FORWARD_EDGES.get(st)
    if fwd is not None:
        out.append(fwd)
    rb = ROLLBACK_EDGES.get(st)
    if rb is not None and not (st is MigrationState.S3_CUTOVER_SEAL and sealed):
        out.append(rb)
    return out


def check_transition(
    epoch: EpochMetadata, to_state: "MigrationState | str", ctx: GuardContext
) -> TransitionRule:
    """Validate an edge + guard; raises IllegalTransitionError / GuardViolationError."""
    src = MigrationState.coerce(epoch.state)
    dst = MigrationState.coerce(to_state)
    rule = TRANSITIONS.get((src, dst))
    if rule is None:
        raise IllegalTransitionError(
            f"illegal transition {src.value} -> {dst.value} "
            f"(allowed from {src.value}: {[s.value for s in allowed_next_states(src, epoch.sealed)]})"
        )
    reason = rule.guard(ctx)
    if reason:
        raise GuardViolationError(f"guard rejected {src.value} -> {dst.value}: {reason}")
    return rule


def apply_transition(
    epoch: EpochMetadata,
    to_state: "MigrationState | str",
    ctx: GuardContext,
    reason: str = "",
    *,
    now: str | None = None,
) -> EpochMetadata:
    """Return a NEW EpochMetadata with the transition applied (pure function)."""
    rule = check_transition(epoch, to_state, ctx)
    src = rule.from_state
    dst = rule.to_state
    at = now or utc_now()

    new = epoch.copy()
    new.state = dst.value
    new.updated_at = at
    new.transition_count += 1
    new.history.append(
        {
            "seq": new.transition_count,
            "from": src.value,
            "to": dst.value,
            "kind": rule.kind,
            "reason": reason,
            "at": at,
            "guard_snapshot": ctx.snapshot(),
        }
    )

    if dst is MigrationState.S2_BACKFILL_VERIFY:
        # Snapshot the set of rows still needing backfill at S2 entry.
        pending_rows = max(0, ctx.total_records - ctx.pqc_copy_rows)
        new.backfill_total = pending_rows
        new.backfill_done = 0
        new.backfill_verify_ok = 0
        new.backfill_verify_fail = 0
        new.checkpoint_record_id = None
        new.backfill_upper_bound = ctx.max_record_id
        new.sealed = False
        new.seal_digest = None
        new.sealed_at = None
    elif dst is MigrationState.S3_CUTOVER_SEAL:
        new.sealed = False
        new.seal_digest = None
        new.sealed_at = None
    elif dst is MigrationState.S4_LEGACY_SHRED:
        new.legacy_shredded = True
        new.shredded_at = at
        new.sealed = True  # S4 is only reachable from a sealed S3
    elif dst is MigrationState.S1_DUAL_WRITE:
        new.sealed = False
        new.seal_digest = None
        new.sealed_at = None
    elif dst is MigrationState.S0_LEGACY:
        new.backfill_total = 0
        new.backfill_done = 0
        new.backfill_verify_ok = 0
        new.backfill_verify_fail = 0
        new.checkpoint_record_id = None
        new.backfill_upper_bound = None
        new.sealed = False
        new.seal_digest = None
        new.sealed_at = None
    return new


def seal_epoch(epoch: EpochMetadata, ctx: GuardContext, *, now: str | None = None, reason: str = "") -> EpochMetadata:
    """Commit the epoch seal inside S3 (closes the S3->S2 rollback window)."""
    state = MigrationState.coerce(epoch.state)
    if state is not MigrationState.S3_CUTOVER_SEAL:
        raise GuardViolationError(f"epoch seal requires S3, current state is {state.value}")
    if epoch.sealed:
        raise GuardViolationError("epoch is already sealed")
    if ctx.backfill_verify_fail > 0:
        raise GuardViolationError(f"backfill verification failures present: {ctx.backfill_verify_fail}")
    if ctx.pending_backfill > 0:
        raise GuardViolationError(f"backfill incomplete: {ctx.backfill_done}/{ctx.backfill_total}")
    if not ctx.all_rows_have_pqc_copy:
        raise GuardViolationError(
            f"not all rows have a PQC copy: {ctx.pqc_copy_rows}/{ctx.total_records}"
        )
    if not ctx.pqc_key_alive:
        raise GuardViolationError("target PQC key is not active/available")

    at = now or utc_now()
    new = epoch.copy()
    new.sealed = True
    new.seal_digest = compute_seal_digest(new)
    new.sealed_at = at
    new.updated_at = at
    new.transition_count += 1
    new.history.append(
        {
            "seq": new.transition_count,
            "from": state.value,
            "to": state.value,
            "kind": "seal",
            "reason": reason or "epoch seal committed",
            "at": at,
            "seal_digest": new.seal_digest,
            "guard_snapshot": ctx.snapshot(),
        }
    )
    return new


def check_invariants(epoch: EpochMetadata, ctx: GuardContext) -> list[str]:
    """Return a list of violated safety invariants (empty == all hold)."""
    violations: list[str] = []
    state = MigrationState.coerce(epoch.state)

    # INV-1: legacy key alive unless S4 recorded shredding
    if not ctx.legacy_key_alive and not (state is MigrationState.S4_LEGACY_SHRED and epoch.legacy_shredded):
        violations.append("INV-1: legacy key unavailable outside sealed S4 crypto-shred state")

    # INV-2: no premature crypto-shred
    if epoch.legacy_shredded:
        if state is not MigrationState.S4_LEGACY_SHRED:
            violations.append("INV-2: legacy_shredded flag set outside S4")
        if not epoch.sealed:
            violations.append("INV-2: legacy key shredded without committed epoch seal")
        if not ctx.all_rows_have_pqc_copy:
            violations.append("INV-2: legacy key shredded while rows lack a PQC copy")
        if ctx.backfill_verify_fail > 0:
            violations.append("INV-2: legacy key shredded with backfill verification failures")

    # INV-3: cutover requires full PQC coverage + clean verification
    if state in (MigrationState.S3_CUTOVER_SEAL, MigrationState.S4_LEGACY_SHRED):
        if not ctx.all_rows_have_pqc_copy:
            violations.append(
                f"INV-3: {state.value} entered with PQC coverage {ctx.pqc_copy_rows}/{ctx.total_records}"
            )
        if ctx.backfill_verify_fail > 0:
            violations.append("INV-3: cutover entered with backfill verification failures")
        if ctx.pending_backfill > 0:
            violations.append(f"INV-3: cutover entered with pending backfill {ctx.pending_backfill}")

    # INV-4: rollback-capable states keep a legacy copy of every row
    if state in (
        MigrationState.S0_LEGACY,
        MigrationState.S1_DUAL_WRITE,
        MigrationState.S2_BACKFILL_VERIFY,
    ) and ctx.total_records > 0 and not ctx.all_rows_have_legacy_copy:
        violations.append(
            f"INV-4: {state.value} has rows without legacy copy "
            f"({ctx.legacy_copy_rows}/{ctx.total_records})"
        )

    # INV-5: epoch seal digest integrity
    if epoch.sealed:
        if not epoch.seal_digest:
            violations.append("INV-5: sealed epoch has no seal digest")
        elif epoch.seal_digest != compute_seal_digest(epoch):
            violations.append("INV-5: epoch seal digest mismatch (metadata tampered)")

    return violations


def apply_seal_to_epoch(epoch: EpochMetadata, ctx: GuardContext, **kwargs: Any) -> EpochMetadata:
    """Alias kept for callers that read like ``apply_transition``."""
    return seal_epoch(epoch, ctx, **kwargs)
