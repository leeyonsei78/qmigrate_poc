"""Zero-downtime PQC migration skeleton (Q-Migrate v2 core prototype).

Modules
-------
* :mod:`state_machine` — S0~S4 states, guards, epoch metadata, seal digest, invariants
* :mod:`storage`       — SQLite WAL + PostgreSQL storage adapters
* :mod:`engine`        — live-traffic migration engine + concurrent workload generator
* :mod:`fault_injection` — E2 crash / HSM-timeout injection + automatic rollback harness
* :mod:`model_checker` — E4 exhaustive state-space checker (``unreadable_states == 0``)
"""
from .engine import (
    ConcurrentWorkload,
    EngineError,
    EngineStateError,
    ReadUnavailableError,
    ReadVerificationError,
    ZeroDowntimeEngine,
    latency_stats,
    sha256_hex,
    synthesize_plaintext,
)
from .fault_injection import (
    FaultInjector,
    HsmTimeoutError,
    SimulatedCrash,
    complete_migration,
    run_fault_scenario,
)
from .model_checker import run_model_check
from .state_machine import (
    EpochMetadata,
    GuardContext,
    GuardViolationError,
    IllegalTransitionError,
    MigrationState,
    TransitionError,
    apply_transition,
    check_invariants,
    seal_epoch,
    write_mode_for,
    read_mode_for,
)
from .storage import (
    PostgresStorage,
    RecordRow,
    SQLiteStorage,
    StorageAdapter,
    StorageError,
    make_storage,
)

__all__ = [
    "ZeroDowntimeEngine",
    "ConcurrentWorkload",
    "EngineError",
    "EngineStateError",
    "ReadUnavailableError",
    "ReadVerificationError",
    "latency_stats",
    "sha256_hex",
    "synthesize_plaintext",
    "FaultInjector",
    "HsmTimeoutError",
    "SimulatedCrash",
    "complete_migration",
    "run_fault_scenario",
    "run_model_check",
    "EpochMetadata",
    "GuardContext",
    "GuardViolationError",
    "IllegalTransitionError",
    "MigrationState",
    "TransitionError",
    "apply_transition",
    "check_invariants",
    "seal_epoch",
    "write_mode_for",
    "read_mode_for",
    "SQLiteStorage",
    "PostgresStorage",
    "RecordRow",
    "StorageAdapter",
    "StorageError",
    "make_storage",
]
