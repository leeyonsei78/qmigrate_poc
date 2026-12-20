"""Zero-downtime PQC migration engine (Q-Migrate v2 core prototype).

The engine drives the S0~S4 state machine from :mod:`state_machine` over a
:class:`~zero_downtime.storage.StorageAdapter` while application traffic keeps
reading and writing:

* **Writes** (:meth:`ZeroDowntimeEngine.write_record`) follow the state write mode:
  legacy-only (S0), dual-write (S1/S2/S3-unsealed) or PQC-only (S3-sealed/S4).
* **Reads** (:meth:`ZeroDowntimeEngine.read_record`) follow the read mode:
  legacy-primary (S0/S1), dual-verify (S2), PQC-primary dual-verify (S3-unsealed)
  or PQC-only (S3-sealed/S4).
* **Backfill** (:meth:`ZeroDowntimeEngine.run_backfill`) is a resumable worker
  that walks legacy-only rows in ``record_id`` order, re-encrypts each row to
  the active ML-KEM-768 epoch key, verifies SHA-256 of the decrypted plaintext
  and writes the PQC envelope only if the row still lacks one (``set_pqc_if_missing``).
  Checkpoint + counters are persisted to the epoch metadata after every row so a
  crash at any point leaves a consistent S2 state that can resume or roll back.
* **Transitions / rollback** are serialized with an RW lock so an epoch
  transition never interleaves with an in-flight read/write, while the data
  path itself runs concurrently across threads.

All crypto primitives come from the existing PoC modules (``src.app_crypto``,
``src.key_manager``, ``src.envelope``). Per-row keystore audit entries are
suppressed on the hot path (the keystore audit log is O(n) per append); the
engine records epoch-level audit events instead.
"""
from __future__ import annotations

import hashlib
import json
import random
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .. import envelope as env
from ..app_crypto import DBCryptoError, DBCryptoService, envelope_to_json
from ..key_manager import ACTIVE, DECRYPT_ONLY, LocalKeyManager
from .state_machine import (
    EpochMetadata,
    GuardContext,
    GuardViolationError,
    MigrationState,
    READ_MODE_DUAL_VERIFY,
    READ_MODE_LEGACY_PRIMARY,
    READ_MODE_PQC_ONLY,
    ROLLBACK_EDGES,
    WRITE_MODE_DUAL,
    WRITE_MODE_LEGACY_ONLY,
    WRITE_MODE_PQC_ONLY,
    apply_transition,
    check_invariants,
    read_mode_for,
    seal_epoch,
    write_mode_for,
)

POC_DIR = Path(__file__).resolve().parents[2]
DEFAULT_KEY_ID = "appdb-policy"
DEFAULT_PASSPHRASE = "qmigrate-zero-downtime-demo-passphrase"
DEFAULT_FIXTURES = POC_DIR / "fixtures"


class EngineError(Exception):
    """Base engine error."""


class EngineStateError(EngineError):
    """Operation is not valid in the current migration state."""


class ReadUnavailableError(EngineError):
    """A committed record has no decryptable envelope in the current read mode."""


class ReadVerificationError(EngineError):
    """Dual-read verification found that legacy/PQC copies decrypt differently."""


# ---------------------------------------------------------------------------
# Small concurrency / crypto plumbing
# ---------------------------------------------------------------------------
class ReadWriteLock:
    """Writer-preferring readers-writer lock (many concurrent data ops, exclusive transitions)."""

    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._readers = 0
        self._writer = False
        self._waiting_writers = 0

    @contextmanager
    def read(self) -> Iterator[None]:
        with self._cond:
            while self._writer or self._waiting_writers > 0:
                self._cond.wait()
            self._readers += 1
        try:
            yield
        finally:
            with self._cond:
                self._readers -= 1
                if self._readers == 0:
                    self._cond.notify_all()

    @contextmanager
    def write(self) -> Iterator[None]:
        with self._cond:
            self._waiting_writers += 1
            try:
                while self._writer or self._readers > 0:
                    self._cond.wait()
                self._writer = True
            finally:
                self._waiting_writers -= 1
        try:
            yield
        finally:
            with self._cond:
                self._writer = False
                self._cond.notify_all()


class _NullAudit:
    """Swallows per-row keystore audit events on the hot path."""

    def append(self, event: str, **fields: Any) -> None:  # noqa: ARG002
        return None


class _EngineKeyView:
    """Proxy over :class:`LocalKeyManager` for the hot data path.

    * suppresses per-row audit entries (keystore audit stays for epoch events),
    * lets the engine's active fault injector intercept key operations
      (models an HSM timeout during wrap/unwrap).
    """

    def __init__(self, km: LocalKeyManager, engine: "ZeroDowntimeEngine") -> None:
        self._km = km
        self._engine = engine

    def wrap_dek_for_key(self, key_id: str, dek: Any, *, version: int | None = None, audit: bool = True):
        injector = self._engine.current_fault_injector()
        if injector is not None:
            injector.on_key_op("wrap", self._engine)
        return self._km.wrap_dek_for_key(key_id, dek, version=version, audit=False)

    def unwrap_dek_for_key(self, key_id: str, version: int, wrapped: bytes, *, audit: bool = True):
        injector = self._engine.current_fault_injector()
        if injector is not None:
            injector.on_key_op("unwrap", self._engine)
        km = self._km
        if version == self._engine.legacy_key_version and not km.is_locked:
            # Legacy RSA-2048 private-key PEM parsing costs ~36 ms per call; a
            # KMS/HSM holds the parsed key. Cache it while the key is alive,
            # and fall back to the key manager (which enforces destroyed/retired
            # state) whenever it is not usable.
            try:
                entry = km.get_key(key_id, version)
            except Exception:  # noqa: BLE001
                entry = None
            if (
                entry is not None
                and not entry.get("destroyed")
                and entry.get("status") in (ACTIVE, DECRYPT_ONLY)
            ):
                priv = self._engine._legacy_rsa_private_cached()
                if priv is not None:
                    try:
                        dek = env.rsa2048_oaep_decrypt_with_key(wrapped, priv)
                    except env.EnvelopeError:
                        raise
                    if len(dek) != env.DEK_BYTES:
                        raise env.EnvelopeError("unexpected DEK length")
                    return dek
        return km.unwrap_dek_for_key(key_id, version, wrapped, audit=False)

    @property
    def audit(self) -> _NullAudit:
        return _NullAudit()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._km, name)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _aad_for(record_id: str) -> str:
    return f"qmz|{record_id}"


def synthesize_plaintext(
    record_id: str,
    index: int,
    rng: random.Random,
    *,
    min_bytes: int = 96,
    max_bytes: int = 384,
) -> bytes:
    """Deterministic synthetic plaintext for seeded records (no real data)."""
    target = rng.randint(min_bytes, max_bytes) if max_bytes > min_bytes else min_bytes
    header = f"qmigrate-zero-downtime|record={record_id}|idx={index}|".encode("utf-8")
    alphabet = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
    body = bytearray()
    while len(header) + len(body) < target:
        body.extend(bytes([alphabet[rng.randrange(len(alphabet))]]))
    return header + bytes(body)


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return float(sorted_values[0])
    k = (len(sorted_values) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(sorted_values) - 1)
    if f == c:
        return float(sorted_values[f])
    return float(sorted_values[f] * (c - k) + sorted_values[c] * (k - f))


def latency_stats(values_ms: list[float]) -> dict[str, float | int]:
    """Return n / mean / p50 / p95 / p99 / max (ms) for latency samples."""
    if not values_ms:
        return {
            "n": 0,
            "mean_ms": 0.0,
            "p50_ms": 0.0,
            "p95_ms": 0.0,
            "p99_ms": 0.0,
            "max_ms": 0.0,
        }
    s = sorted(float(v) for v in values_ms)
    return {
        "n": len(s),
        "mean_ms": round(sum(s) / len(s), 4),
        "p50_ms": round(_percentile(s, 50), 4),
        "p95_ms": round(_percentile(s, 95), 4),
        "p99_ms": round(_percentile(s, 99), 4),
        "max_ms": round(s[-1], 4),
    }


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------
class ZeroDowntimeEngine:
    """Live-traffic-safe PQC migration engine (S0 -> S1 -> S2 -> S3 -> S4)."""

    def __init__(
        self,
        storage: Any,
        *,
        keystore_path: str | Path,
        passphrase: str = DEFAULT_PASSPHRASE,
        key_id: str = DEFAULT_KEY_ID,
        legacy_key_version: int = 1,
        pqc_key_version: int = 2,
        suite: str = env.SUITE_MLKEM768,
        fixtures_dir: str | Path | None = None,
        grace_satisfied: bool = True,
    ) -> None:
        self.storage = storage
        self.keystore_path = Path(keystore_path)
        self.audit_path = self.keystore_path.with_name(self.keystore_path.stem + ".audit.jsonl")
        self.passphrase = passphrase
        self.key_id = key_id
        self.legacy_key_version = legacy_key_version
        self.pqc_key_version = pqc_key_version
        self.suite = suite
        self.fixtures_dir = Path(fixtures_dir) if fixtures_dir else DEFAULT_FIXTURES
        self.grace_satisfied = grace_satisfied

        self.km: LocalKeyManager | None = None
        self._svc: DBCryptoService | None = None
        self._epoch: EpochMetadata | None = None
        self._lock = threading.RLock()
        self._rw = ReadWriteLock()
        self._fault_local = threading.local()
        self._closed = False
        self._legacy_rsa_cache: Any = None

    # ------------------------------------------------------------------ factory
    @classmethod
    def initialize(
        cls,
        *,
        storage: Any,
        keystore_path: str | Path,
        passphrase: str = DEFAULT_PASSPHRASE,
        num_records: int = 64,
        fixtures_dir: str | Path | None = None,
        legacy_pem: bytes | None = None,
        seed: int = 20261220,
        key_id: str = DEFAULT_KEY_ID,
        suite: str = env.SUITE_MLKEM768,
        hsm_sealer: Any = None,
        payload_min: int = 96,
        payload_max: int = 384,
        epoch_id: str | None = None,
    ) -> "ZeroDowntimeEngine":
        """Create a fresh workspace: keystore, legacy RSA key, PQC epoch key, seeded S0 rows."""
        keystore_path = Path(keystore_path)
        audit_path = keystore_path.with_name(keystore_path.stem + ".audit.jsonl")
        for p in (keystore_path, audit_path):
            if p.exists():
                p.unlink()
        storage.reset()

        km = LocalKeyManager.create(keystore_path, passphrase, audit_path, sealer=hsm_sealer)
        fixtures = Path(fixtures_dir) if fixtures_dir else DEFAULT_FIXTURES
        if legacy_pem is None:
            legacy_pem = (fixtures / "keys" / "legacy_rsa2048_envelope_private.pem").read_bytes()
        legacy_entry = km.import_legacy_rsa_key(
            key_id, legacy_pem, status=DECRYPT_ONLY, note="legacy pre-PQC epoch key (dual-read)"
        )
        pqc_entry = km.rotate_key(
            key_id, suite=suite, note="zero-downtime target epoch key (ML-KEM-768)"
        )
        legacy_version = int(legacy_entry["version"])
        pqc_version = int(pqc_entry["version"])

        engine = cls(
            storage,
            keystore_path=keystore_path,
            passphrase=passphrase,
            key_id=key_id,
            legacy_key_version=legacy_version,
            pqc_key_version=pqc_version,
            suite=suite,
            fixtures_dir=fixtures,
        )
        engine.km = km
        engine._svc = DBCryptoService(_EngineKeyView(km, engine))
        engine._epoch = EpochMetadata(
            epoch_id=epoch_id or ("epoch-" + uuid.uuid4().hex[:12]),
            state=MigrationState.S0_LEGACY.value,
            legacy_key_id=key_id,
            legacy_key_version=legacy_version,
            pqc_key_id=key_id,
            pqc_key_version=pqc_version,
            suite=suite,
        )

        # Seed S0 legacy rows (RSA-2048-OAEP wrapped DEK + AES-256-GCM payload).
        rng = random.Random(seed)
        for i in range(int(num_records)):
            rid = f"rec-{i + 1:06d}"
            plain = synthesize_plaintext(rid, i, rng, min_bytes=payload_min, max_bytes=payload_max)
            legacy_env = engine._svc.simulate_legacy_write(
                plain, key_id, legacy_version, aad=_aad_for(rid)
            )
            storage.insert_record(
                rid, envelope_to_json(legacy_env), None, sha256_hex(plain), None
            )
        engine._save_epoch()
        km.audit.append(
            "EPOCH_INITIALIZED",
            epoch_id=engine._epoch.epoch_id,
            state=engine._epoch.state,
            records=int(num_records),
            legacy_key_version=legacy_version,
            pqc_key_version=pqc_version,
            suite=suite,
        )
        return engine

    @classmethod
    def reopen(
        cls,
        *,
        storage: Any,
        keystore_path: str | Path,
        passphrase: str = DEFAULT_PASSPHRASE,
        fixtures_dir: str | Path | None = None,
        hsm_sealer: Any = None,
    ) -> "ZeroDowntimeEngine":
        """Reopen an existing workspace after a simulated process crash."""
        keystore_path = Path(keystore_path)
        audit_path = keystore_path.with_name(keystore_path.stem + ".audit.jsonl")
        km = LocalKeyManager.open(
            keystore_path, passphrase=passphrase, audit_log_path=audit_path, sealer=hsm_sealer
        )
        epoch_text = storage.load_epoch()
        if not epoch_text:
            raise EngineError("no persisted epoch metadata in storage; run initialize() first")
        epoch = EpochMetadata.from_json(epoch_text)
        engine = cls(
            storage,
            keystore_path=keystore_path,
            passphrase=passphrase,
            key_id=epoch.pqc_key_id,
            legacy_key_version=epoch.legacy_key_version,
            pqc_key_version=epoch.pqc_key_version,
            suite=epoch.suite,
            fixtures_dir=fixtures_dir,
        )
        engine.km = km
        engine._svc = DBCryptoService(_EngineKeyView(km, engine))
        engine._epoch = epoch
        return engine

    def current_fault_injector(self) -> Any:
        """Fault injector active on the calling thread (backfill worker only)."""
        return getattr(self._fault_local, "injector", None)

    def _legacy_rsa_private_cached(self) -> Any:
        """Parsed legacy RSA-2048 private key cached while the legacy key is alive."""
        if self._legacy_rsa_cache is not None:
            return self._legacy_rsa_cache
        if self.km is None:
            return None
        entry = self.km._find(self.key_id, self.legacy_key_version)  # noqa: SLF001
        material = self.km._unseal_private(entry)  # noqa: SLF001
        priv = env.load_rsa2048_private_key(material.rsa_private_pem)
        self._legacy_rsa_cache = priv
        return priv

    # ------------------------------------------------------------------ lifecycle
    def close(self) -> None:
        """Simulate process exit: lock keystore and close storage connections."""
        if self._closed:
            return
        self._closed = True
        self._legacy_rsa_cache = None
        if self.km is not None and not self.km.is_locked:
            try:
                self.km.lock()
            except Exception:  # noqa: BLE001
                pass
        try:
            self.storage.close()
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------------ metadata
    @property
    def state(self) -> MigrationState:
        assert self._epoch is not None
        return MigrationState.coerce(self._epoch.state)

    @property
    def sealed(self) -> bool:
        assert self._epoch is not None
        return bool(self._epoch.sealed)

    def phase_label(self) -> str:
        assert self._epoch is not None
        st = MigrationState.coerce(self._epoch.state)
        if st is MigrationState.S3_CUTOVER_SEAL:
            return "S3-sealed" if self._epoch.sealed else "S3-unsealed"
        return st.value

    def epoch_dict(self) -> dict[str, Any]:
        with self._lock:
            assert self._epoch is not None
            return self._epoch.to_dict()

    def _save_epoch(self) -> None:
        assert self._epoch is not None
        self.storage.save_epoch(self._epoch.to_json())

    def reload_epoch(self) -> dict[str, Any]:
        text = self.storage.load_epoch()
        if not text:
            raise EngineError("epoch metadata missing from storage")
        with self._lock:
            self._epoch = EpochMetadata.from_json(text)
            return self._epoch.to_dict()

    def _audit(self, event: str, **fields: Any) -> None:
        if self.km is not None:
            self.km.audit.append(event, **fields)

    # ------------------------------------------------------------------ keys / guards
    def _key_alive(self, version: int) -> bool:
        if self.km is None:
            return False
        try:
            entry = self.km.get_key(self.key_id, version)
        except Exception:  # noqa: BLE001
            return False
        if entry.get("destroyed"):
            return False
        return entry.get("status") in (ACTIVE, DECRYPT_ONLY) and bool(
            entry.get("has_sealed_private", True)
        )

    def guard_context(self) -> GuardContext:
        assert self._epoch is not None
        counts = self.storage.counts()
        return GuardContext(
            total_records=counts["total_records"],
            legacy_copy_rows=counts["legacy_copy_rows"],
            pqc_copy_rows=counts["pqc_copy_rows"],
            backfill_total=int(self._epoch.backfill_total),
            backfill_done=int(self._epoch.backfill_done),
            backfill_verify_ok=int(self._epoch.backfill_verify_ok),
            backfill_verify_fail=int(self._epoch.backfill_verify_fail),
            max_record_id=self.storage.max_record_id(),
            legacy_key_alive=self._key_alive(self.legacy_key_version),
            pqc_key_alive=self._key_alive(self.pqc_key_version),
            sealed=bool(self._epoch.sealed),
            grace_satisfied=bool(self.grace_satisfied),
        )

    def invariant_violations(self) -> list[str]:
        assert self._epoch is not None
        return check_invariants(self._epoch, self.guard_context())

    # ------------------------------------------------------------------ transitions
    def _transition_locked(self, to_state: MigrationState | str, reason: str) -> dict[str, Any]:
        assert self._epoch is not None
        dst = MigrationState.coerce(to_state)
        ctx = self.guard_context()
        new_epoch = apply_transition(self._epoch, dst, ctx, reason)
        if dst is MigrationState.S4_LEGACY_SHRED:
            assert self.km is not None
            # Guard already proved: sealed + full PQC coverage + legacy key alive.
            self.km.destroy_key(
                self.key_id,
                self.legacy_key_version,
                reason=reason or "epoch-sealed legacy key crypto-shred",
            )
            self._legacy_rsa_cache = None
        self._epoch = new_epoch
        self._save_epoch()
        self._audit(
            "EPOCH_TRANSITION",
            epoch_id=new_epoch.epoch_id,
            from_state=ctx_snapshot_state(new_epoch, back=True),
            to_state=dst.value,
            reason=reason,
            sealed=new_epoch.sealed,
            checkpoint=new_epoch.checkpoint_record_id,
            backfill_done=new_epoch.backfill_done,
            backfill_total=new_epoch.backfill_total,
        )
        return new_epoch.to_dict()

    def transition(self, to_state: MigrationState | str, reason: str = "") -> dict[str, Any]:
        """Apply a state-machine transition (forward or rollback) under the exclusive lock."""
        with self._rw.write():
            with self._lock:
                return self._transition_locked(to_state, reason)

    # Convenience forward helpers -------------------------------------------
    def enter_dual_write(self, reason: str = "enable dual-write") -> dict[str, Any]:
        return self.transition(MigrationState.S1_DUAL_WRITE, reason)

    def start_backfill_phase(self, reason: str = "start backfill and dual-read verify") -> dict[str, Any]:
        return self.transition(MigrationState.S2_BACKFILL_VERIFY, reason)

    def cutover(self, reason: str = "cut over reads to PQC") -> dict[str, Any]:
        return self.transition(MigrationState.S3_CUTOVER_SEAL, reason)

    def shred_legacy_key(self, reason: str = "crypto-shred legacy key after epoch seal") -> dict[str, Any]:
        return self.transition(MigrationState.S4_LEGACY_SHRED, reason)

    def seal(self, reason: str = "commit epoch seal") -> dict[str, Any]:
        """Commit the epoch seal inside S3 (closes the S3->S2 rollback window)."""
        with self._rw.write():
            with self._lock:
                assert self._epoch is not None
                ctx = self.guard_context()
                new_epoch = seal_epoch(self._epoch, ctx, reason=reason)
                self._epoch = new_epoch
                self._save_epoch()
                self._audit(
                    "EPOCH_SEALED",
                    epoch_id=new_epoch.epoch_id,
                    seal_digest=new_epoch.seal_digest,
                    backfill_done=new_epoch.backfill_done,
                    backfill_total=new_epoch.backfill_total,
                )
                return new_epoch.to_dict()

    def rollback(self, reason: str = "operator rollback") -> dict[str, Any]:
        """Apply the rollback edge for the current state (S3->S2, S2->S1, S1->S0)."""
        with self._rw.write():
            with self._lock:
                assert self._epoch is not None
                src = self.state
                target = ROLLBACK_EDGES.get(src)
                if target is None:
                    raise GuardViolationError(f"no rollback edge exists from {src.value}")
                return self._transition_locked(target, reason)

    def recover_after_fault(self, reason: str = "automatic fault recovery") -> dict[str, Any]:
        """Reload durable epoch state and automatically roll back to the last safe phase.

        Crash during S2 backfill -> S2 -> S1 (legacy copies remain authoritative).
        Unsealed cutover fault  -> S3 -> S2 (all rows were PQC-covered before cutover).
        S4 and sealed S3 are never rolled back.
        """
        with self._rw.write():
            with self._lock:
                self.reload_epoch()
                assert self._epoch is not None
                before = self._epoch.state
                t0 = time.perf_counter()
                path: list[str] = []
                while True:
                    st = self.state
                    if st is MigrationState.S2_BACKFILL_VERIFY:
                        target = MigrationState.S1_DUAL_WRITE
                    elif st is MigrationState.S3_CUTOVER_SEAL and not self._epoch.sealed:
                        target = MigrationState.S2_BACKFILL_VERIFY
                    else:
                        break
                    ctx = self.guard_context()
                    nxt = apply_transition(self._epoch, target, ctx, reason)
                    self._epoch = nxt
                    self._save_epoch()
                    path.append(f"{st.value}->{target.value}")
                    if target is MigrationState.S2_BACKFILL_VERIFY:
                        break
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                assert self._epoch is not None
                if path:
                    self._audit(
                        "EPOCH_AUTO_ROLLBACK",
                        epoch_id=self._epoch.epoch_id,
                        rollback_path=path,
                        reason=reason,
                        elapsed_ms=elapsed_ms,
                    )
                return {
                    "state_before": before,
                    "state_after": self._epoch.state,
                    "sealed_after": self._epoch.sealed,
                    "rollback_path": path,
                    "rollback_ms": elapsed_ms,
                    "checkpoint_record_id": self._epoch.checkpoint_record_id,
                    "backfill_done": self._epoch.backfill_done,
                    "backfill_total": self._epoch.backfill_total,
                }

    # ------------------------------------------------------------------ data path
    def write_record(self, record_id: str, plaintext: str | bytes) -> str:
        """Write a record through the state-appropriate write path; returns plaintext SHA-256."""
        plain = plaintext.encode("utf-8") if isinstance(plaintext, str) else bytes(plaintext)
        sha = sha256_hex(plain)
        with self._rw.read():
            assert self._epoch is not None and self._svc is not None
            state = MigrationState.coerce(self._epoch.state)
            sealed = bool(self._epoch.sealed)
            epoch_id = self._epoch.epoch_id
            mode = write_mode_for(state, sealed)
            aad = _aad_for(record_id)
            if mode == WRITE_MODE_LEGACY_ONLY:
                legacy_env = self._svc.simulate_legacy_write(
                    plain, self.key_id, self.legacy_key_version, aad=aad
                )
                self.storage.upsert_legacy_record(record_id, envelope_to_json(legacy_env), sha)
            elif mode == WRITE_MODE_DUAL:
                legacy_env = self._svc.simulate_legacy_write(
                    plain, self.key_id, self.legacy_key_version, aad=aad
                )
                pqc_env = self._svc.encrypt_for_db(plain, self.key_id, aad=aad)
                self.storage.upsert_dual_record(
                    record_id,
                    envelope_to_json(legacy_env),
                    envelope_to_json(pqc_env),
                    sha,
                    epoch_id,
                )
            elif mode == WRITE_MODE_PQC_ONLY:
                pqc_env = self._svc.encrypt_for_db(plain, self.key_id, aad=aad)
                self.storage.upsert_pqc_record(record_id, envelope_to_json(pqc_env), sha, epoch_id)
            else:  # pragma: no cover - defensive
                raise EngineStateError(f"unknown write mode: {mode}")
        return sha

    def _decrypt_envelope(self, envelope_text: str) -> bytes:
        assert self._svc is not None
        return self._svc.decrypt_from_db(json.loads(envelope_text))

    def _decrypt_row(self, row: Any, mode: str, sealed: bool) -> bytes:
        record_id = row.record_id
        legacy = row.legacy_envelope
        pqc = row.pqc_envelope

        if mode == READ_MODE_LEGACY_PRIMARY:
            if legacy:
                try:
                    return self._decrypt_envelope(legacy)
                except DBCryptoError:
                    if pqc is None:
                        raise
                    return self._decrypt_envelope(pqc)
            if pqc:
                return self._decrypt_envelope(pqc)
            raise ReadUnavailableError(f"record {record_id} has no envelope")

        if mode == READ_MODE_DUAL_VERIFY:
            if legacy and pqc:
                p_legacy = self._decrypt_envelope(legacy)
                p_pqc = self._decrypt_envelope(pqc)
                if sha256_hex(p_legacy) != sha256_hex(p_pqc):
                    raise ReadVerificationError(
                        f"dual-read verification mismatch for record {record_id}"
                    )
                return p_pqc
            if legacy:
                return self._decrypt_envelope(legacy)
            if pqc:
                return self._decrypt_envelope(pqc)
            raise ReadUnavailableError(f"record {record_id} has no envelope")

        # PQC-primary-verify (S3 unsealed) or PQC-only (S3 sealed / S4)
        if pqc:
            try:
                return self._decrypt_envelope(pqc)
            except DBCryptoError:
                if sealed or not legacy:
                    raise
                return self._decrypt_envelope(legacy)
        if not sealed and legacy:
            return self._decrypt_envelope(legacy)
        raise ReadUnavailableError(
            f"record {record_id} has no PQC envelope in {mode} mode"
        )

    def _read_row(self, record_id: str, mode: str, sealed: bool) -> bytes:
        row = self.storage.get_record(record_id)
        if row is None:
            raise KeyError(record_id)
        return self._decrypt_row(row, mode, sealed)

    def read_record(self, record_id: str) -> bytes:
        """Read a record through the state-appropriate read path."""
        with self._rw.read():
            assert self._epoch is not None
            mode = read_mode_for(self._epoch.state, bool(self._epoch.sealed))
            sealed = bool(self._epoch.sealed)
            return self._read_row(record_id, mode, sealed)

    # ------------------------------------------------------------------ backfill
    def run_backfill(
        self,
        *,
        batch_size: int = 64,
        fault_injector: Any = None,
        progress_callback: Any = None,
        max_records: int | None = None,
    ) -> dict[str, Any]:
        """Run the resumable backfill worker while in S2.

        The worker walks every record that existed when S2 began (up to
        ``backfill_upper_bound``) in ``record_id`` order. A legacy-only row is
        decrypted (legacy key), re-encrypted to the active PQC epoch key,
        verified (SHA-256 of the re-decrypted plaintext must equal the stored
        plaintext hash) and written with a conditional update. A row that a
        concurrent dual-write already covered is verified through its PQC
        envelope and counted as processed. Because each cohort row is visited
        exactly once regardless of thread scheduling, ``backfill_done`` advances
        deterministically (one per row) and checkpoint + counters are persisted
        after every row.
        """
        with self._lock:
            assert self._epoch is not None
            if self.state is not MigrationState.S2_BACKFILL_VERIFY:
                raise EngineStateError(
                    f"backfill requires S2, current state is {self.state.value}"
                )
            total_at_entry = int(self._epoch.backfill_total)
            if total_at_entry == 0:
                return {
                    "processed_this_run": 0,
                    "skipped_concurrent_updates": 0,
                    "backfill_done": int(self._epoch.backfill_done),
                    "backfill_total": int(self._epoch.backfill_total),
                    "backfill_pending": max(
                        0, int(self._epoch.backfill_total) - int(self._epoch.backfill_done)
                    ),
                    "verify_fail": int(self._epoch.backfill_verify_fail),
                    "checkpoint_record_id": self._epoch.checkpoint_record_id,
                    "elapsed_ms": 0.0,
                    "records_per_sec": 0.0,
                }
        assert self._svc is not None
        t0 = time.perf_counter()
        processed = 0
        skipped_existing = 0
        prev_injector = self.current_fault_injector()
        self._fault_local.injector = fault_injector if fault_injector is not None else prev_injector
        try:
            while True:
                if max_records is not None and processed >= max_records:
                    break
                with self._lock:
                    assert self._epoch is not None
                    checkpoint = self._epoch.checkpoint_record_id
                    upper_bound = self._epoch.backfill_upper_bound
                rows = self.storage.list_records_after(checkpoint, batch_size, upper_bound)
                if not rows:
                    break
                for row in rows:
                    if max_records is not None and processed >= max_records:
                        break
                    if row.pqc_envelope:
                        # A concurrent dual-write already supplied the PQC copy for
                        # this cohort row. Verify it and count the row as processed
                        # so progress does not depend on who wrote the copy first.
                        try:
                            pqc_plain = self._decrypt_envelope(row.pqc_envelope)
                            verify_ok = sha256_hex(pqc_plain) == row.plaintext_sha256
                        except DBCryptoError:
                            verify_ok = False
                        with self._lock:
                            assert self._epoch is not None
                            total = int(self._epoch.backfill_total)
                            self._epoch.backfill_done = min(total, self._epoch.backfill_done + 1)
                            if verify_ok:
                                self._epoch.backfill_verify_ok = min(
                                    total, self._epoch.backfill_verify_ok + 1
                                )
                            else:
                                self._epoch.backfill_verify_fail += 1
                            self._epoch.checkpoint_record_id = row.record_id
                            self._save_epoch()
                            done = int(self._epoch.backfill_done)
                        skipped_existing += 1
                        processed += 1
                        if progress_callback is not None:
                            progress_callback(done, total, row.record_id)
                        if fault_injector is not None:
                            fault_injector.maybe_crash(self, record_id=row.record_id)
                        continue
                    plain = self._decrypt_envelope(row.legacy_envelope or "")
                    legacy_ok = sha256_hex(plain) == row.plaintext_sha256
                    pqc_env = self._svc.encrypt_for_db(
                        plain, self.key_id, aad=_aad_for(row.record_id)
                    )
                    plain2 = self._svc.decrypt_from_db(pqc_env)
                    verify_ok = legacy_ok and sha256_hex(plain2) == row.plaintext_sha256
                    with self._lock:
                        assert self._epoch is not None
                        epoch_id = self._epoch.epoch_id
                    updated = self.storage.set_pqc_if_missing(
                        row.record_id, envelope_to_json(pqc_env), epoch_id, row.plaintext_sha256
                    )
                    with self._lock:
                        assert self._epoch is not None
                        total = int(self._epoch.backfill_total)
                        if updated:
                            self._epoch.backfill_done = min(total, self._epoch.backfill_done + 1)
                            if verify_ok:
                                self._epoch.backfill_verify_ok = min(
                                    total, self._epoch.backfill_verify_ok + 1
                                )
                            else:
                                self._epoch.backfill_verify_fail += 1
                        else:
                            # A concurrent dual-write refreshed both envelopes first.
                            skipped_existing += 1
                            current = self.storage.get_record(row.record_id)
                            if current is not None and current.pqc_envelope:
                                self._epoch.backfill_done = min(
                                    total, self._epoch.backfill_done + 1
                                )
                                try:
                                    cplain = self._decrypt_envelope(current.pqc_envelope)
                                    if sha256_hex(cplain) == current.plaintext_sha256:
                                        self._epoch.backfill_verify_ok = min(
                                            total, self._epoch.backfill_verify_ok + 1
                                        )
                                    else:
                                        self._epoch.backfill_verify_fail += 1
                                except DBCryptoError:
                                    self._epoch.backfill_verify_fail += 1
                        self._epoch.checkpoint_record_id = row.record_id
                        self._save_epoch()
                        done = int(self._epoch.backfill_done)
                    processed += 1
                    if progress_callback is not None:
                        progress_callback(done, total, row.record_id)
                    if fault_injector is not None:
                        fault_injector.maybe_crash(self, record_id=row.record_id)
        finally:
            self._fault_local.injector = prev_injector
        elapsed = time.perf_counter() - t0
        with self._lock:
            assert self._epoch is not None
            done = int(self._epoch.backfill_done)
            total = int(self._epoch.backfill_total)
            fail = int(self._epoch.backfill_verify_fail)
            checkpoint = self._epoch.checkpoint_record_id
        return {
            "processed_this_run": processed,
            "skipped_concurrent_updates": skipped_existing,
            "backfill_done": done,
            "backfill_total": total,
            "backfill_pending": max(0, total - done),
            "verify_fail": fail,
            "checkpoint_record_id": checkpoint,
            "elapsed_ms": round(elapsed * 1000.0, 3),
            "records_per_sec": round(processed / elapsed, 2) if elapsed > 0 else 0.0,
        }

    # ------------------------------------------------------------------ verification
    def verify_all(self, expected_hashes: dict[str, str] | None = None) -> dict[str, Any]:
        """Decrypt every committed record through the current read mode and verify SHA-256."""
        assert self._epoch is not None
        t0 = time.perf_counter()
        state = self._epoch.state
        sealed = bool(self._epoch.sealed)
        mode = read_mode_for(state, sealed)
        rows = self.storage.list_records()
        verified = 0
        mismatches: list[str] = []
        errors: list[dict[str, str]] = []
        expected_mismatch: list[str] = []
        expected = expected_hashes or {}
        for listed in rows:
            try:
                with self._rw.read():
                    row = self.storage.get_record(listed.record_id)
                    if row is None:
                        raise KeyError(listed.record_id)
                    plain = self._decrypt_row(row, mode, sealed)
                sha = sha256_hex(plain)
                if sha == row.plaintext_sha256:
                    verified += 1
                else:
                    mismatches.append(row.record_id)
                if row.record_id in expected and sha != expected[row.record_id]:
                    expected_mismatch.append(row.record_id)
            except Exception as exc:  # noqa: BLE001
                errors.append(
                    {"record_id": listed.record_id, "error": f"{type(exc).__name__}: {exc}"}
                )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        assert self._epoch is not None
        return {
            "state": self._epoch.state,
            "sealed": bool(self._epoch.sealed),
            "read_mode": mode,
            "total": len(rows),
            "verified": verified,
            "sha256_match": verified,
            "mismatch_count": len(mismatches),
            "mismatches": mismatches[:20],
            "error_count": len(errors),
            "errors": errors[:20],
            "external_mismatch_count": len(expected_mismatch),
            "external_mismatches": expected_mismatch[:20],
            "elapsed_ms": elapsed_ms,
        }

    def verify_invariants(self) -> dict[str, Any]:
        violations = self.invariant_violations()
        assert self._epoch is not None
        return {
            "result": "PASS" if not violations else "FAIL",
            "violations": violations,
            "seal_ok": self._epoch.verify_seal() if self._epoch.sealed else None,
            "seal_digest": self._epoch.seal_digest,
        }


def ctx_snapshot_state(epoch: EpochMetadata, back: bool = False) -> str:
    """Return the previous state from the epoch history (for transition audit logs)."""
    if back and len(epoch.history) >= 1:
        return str(epoch.history[-1].get("from", epoch.state))
    return epoch.state


# ---------------------------------------------------------------------------
# Concurrent workload generator (E1 / E2 RPO verification)
# ---------------------------------------------------------------------------
class ConcurrentWorkload:
    """Concurrent reader/writer threads applying live traffic to the engine."""

    def __init__(
        self,
        engine: ZeroDowntimeEngine,
        *,
        read_threads: int = 2,
        write_threads: int = 2,
        record_ids: list[str] | None = None,
        new_record_every: int = 7,
        seed: int = 7,
    ) -> None:
        self.engine = engine
        self.read_threads = max(0, int(read_threads))
        self.write_threads = max(0, int(write_threads))
        if record_ids is None:
            record_ids = [r.record_id for r in engine.storage.list_records()]
        self.record_ids = list(record_ids) if record_ids else ["wl-bootstrap-000001"]
        self.new_record_every = max(1, int(new_record_every))
        self.seed = int(seed)

        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._samples: list[tuple[str, str, float, bool, float]] = []
        self._errors: list[dict[str, Any]] = []
        self._expected: dict[str, str] = {}
        self._committed_writes = 0
        self._live_ids = list(self.record_ids)
        self._threads: list[threading.Thread] = []
        self._started_at: float | None = None
        self._stopped_at: float | None = None
        self._started = False

    def start(self) -> None:
        if self._started:
            return
        self._started = True
        self._started_at = time.perf_counter()
        for tid in range(self.write_threads):
            ids = self.record_ids[tid :: max(1, self.write_threads)]
            t = threading.Thread(
                target=self._writer, args=(tid, ids), name=f"zt-writer-{tid}", daemon=True
            )
            self._threads.append(t)
        for tid in range(self.read_threads):
            t = threading.Thread(
                target=self._reader, args=(tid,), name=f"zt-reader-{tid}", daemon=True
            )
            self._threads.append(t)
        for t in self._threads:
            t.start()

    def _record_sample(
        self,
        local: list[tuple[str, str, float, bool, float]],
        phase: str,
        op: str,
        latency_ms: float,
        ok: bool,
        t: float,
    ) -> None:
        local.append((phase, op, latency_ms, ok, t))

    def _writer(self, tid: int, ids: list[str]) -> None:
        rng = random.Random(self.seed * 100 + tid)
        local: list[tuple[str, str, float, bool, float]] = []
        seq = 0
        while not self._stop.is_set():
            if seq > 0 and seq % self.new_record_every == 0:
                rid = f"wl-{tid}-{seq:06d}"
                is_new = True
            else:
                rid = ids[seq % len(ids)]
                is_new = False
            payload = (
                f"workload|t={tid}|seq={seq}|rid={rid}|nonce={rng.getrandbits(64):016x}"
            ).encode("utf-8")
            phase = self.engine.phase_label()
            t0 = time.perf_counter()
            try:
                sha = self.engine.write_record(rid, payload)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                with self._lock:
                    self._expected[rid] = sha
                    self._committed_writes += 1
                    if is_new:
                        self._live_ids.append(rid)
                self._record_sample(local, phase, "write", elapsed_ms, True, time.perf_counter())
            except Exception as exc:  # noqa: BLE001
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                self._record_sample(local, phase, "write", elapsed_ms, False, time.perf_counter())
                with self._lock:
                    self._errors.append(
                        {
                            "op": "write",
                            "record_id": rid,
                            "phase": phase,
                            "error": f"{type(exc).__name__}: {exc}",
                        }
                    )
            seq += 1
            time.sleep(0)
        with self._lock:
            self._samples.extend(local)

    def _reader(self, tid: int) -> None:
        rng = random.Random(self.seed * 1000 + tid)
        local: list[tuple[str, str, float, bool, float]] = []
        while not self._stop.is_set():
            with self._lock:
                rid = self._live_ids[rng.randrange(len(self._live_ids))]
            phase = self.engine.phase_label()
            t0 = time.perf_counter()
            try:
                data = self.engine.read_record(rid)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                ok = bool(data)
                self._record_sample(local, phase, "read", elapsed_ms, ok, time.perf_counter())
            except Exception as exc:  # noqa: BLE001
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                self._record_sample(local, phase, "read", elapsed_ms, False, time.perf_counter())
                with self._lock:
                    self._errors.append(
                        {
                            "op": "read",
                            "record_id": rid,
                            "phase": phase,
                            "error": f"{type(exc).__name__}: {exc}",
                        }
                    )
            time.sleep(0)
        with self._lock:
            self._samples.extend(local)

    def stop(self, timeout: float = 60.0) -> dict[str, Any]:
        self._stop.set()
        for t in self._threads:
            t.join(timeout=timeout)
        self._stopped_at = time.perf_counter()
        return self.summary()

    def expected_hashes(self) -> dict[str, str]:
        with self._lock:
            return dict(self._expected)

    @property
    def committed_writes(self) -> int:
        with self._lock:
            return int(self._committed_writes)

    def summary(self) -> dict[str, Any]:
        with self._lock:
            samples = list(self._samples)
            errors = list(self._errors)
        started = self._started_at or time.perf_counter()
        stopped = self._stopped_at or time.perf_counter()
        window_s = max(1e-6, stopped - started)
        total_ops = len(samples)
        read_samples = [s for s in samples if s[1] == "read"]
        write_samples = [s for s in samples if s[1] == "write"]
        ok_samples = [s for s in samples if s[3]]

        def _stats(subset: list[tuple[str, str, float, bool, float]]) -> dict[str, Any]:
            lat = [s[2] for s in subset if s[3]]
            ok = sum(1 for s in subset if s[3])
            err = len(subset) - ok
            return {
                "ops": len(subset),
                "ok": ok,
                "errors": err,
                "error_rate": round(err / len(subset), 6) if subset else 0.0,
                "latency_ms": latency_stats(lat),
            }

        per_phase: dict[str, dict[str, Any]] = {}
        phases = sorted({s[0] for s in samples})
        for ph in phases:
            subset = [s for s in samples if s[0] == ph]
            st = _stats(subset)
            times = [s[4] for s in subset]
            span = max(1e-6, max(times) - min(times)) if len(times) > 1 else 1e-6
            st["window_s"] = round(span, 4)
            st["approx_tps"] = round(len(subset) / span, 2) if len(subset) > 1 else 0.0
            st["reads"] = sum(1 for s in subset if s[1] == "read")
            st["writes"] = sum(1 for s in subset if s[1] == "write")
            per_phase[ph] = st

        return {
            "window_s": round(window_s, 4),
            "total_ops": total_ops,
            "reads": len(read_samples),
            "writes": len(write_samples),
            "ok_ops": len(ok_samples),
            "errors": len(errors),
            "error_rate": round(len(errors) / total_ops, 6) if total_ops else 0.0,
            "tps": round(total_ops / window_s, 2),
            "read_tps": round(len(read_samples) / window_s, 2),
            "write_tps": round(len(write_samples) / window_s, 2),
            "committed_writes": self.committed_writes,
            "latency_ms": latency_stats([s[2] for s in ok_samples]),
            "read_latency_ms": latency_stats([s[2] for s in ok_samples if s[1] == "read"]),
            "write_latency_ms": latency_stats([s[2] for s in ok_samples if s[1] == "write"]),
            "per_phase": per_phase,
            "error_samples": errors[:20],
        }
