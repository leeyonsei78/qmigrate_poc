#!/usr/bin/env python3
"""E4-P4 — scale curve for the Q-Migrate offline pipeline (1k / 10k / 100k).

This runner reuses the *unmodified* record generator and legacy-envelope
builder of ``poc/scripts/bench_10k.py`` (same SEED, same Mode A/B record
shape, same suite alternation) but accepts any ``--count`` so that the
1,000 / 10,000 / 100,000 scale curve can be measured with one pipeline.

Differences from bench_10k.py
-----------------------------
* Mode A:B split is the same 7:3 ratio for every count
  (Mode A = round(count * 0.7), Mode B = rest) instead of a fixed
  7,000/3,000 boundary.  For count=10000 this is identical to bench_10k.py
  (7,000 / 3,000), and plaintext sizes are drawn from the same
  ``random.Random(SEED)`` sequence in the same call order, so the 10k run
  replays the same input record sequence as the official benchmark.
* Peak RSS: ``resource.getrusage(RUSAGE_SELF).ru_maxrss``.  On Linux
  ru_maxrss is in KiB, so MiB = ru_maxrss / 1024 (bench_10k.py's Unix
  fallback divides by 1024*1024, which would under-report on Linux).
* Sandbox accommodations (do not change the measured pipeline):
  - The measurement sandbox limits a process to RLIMIT_CPU=300 s and any
    single file to RLIMIT_FSIZE=512 MiB.  Output JSONL is therefore rotated
    into part files of PART_RECORDS=20,000 records each, and a long run can
    be executed in several invocations (``--max-seconds-per-invocation``):
    state is persisted to ``state.json`` and the next invocation resumes at
    the next record.  ``total_seconds`` is the sum of the per-record loops
    of all invocations (inter-invocation idle time and finalization are
    excluded); peak RSS is the maximum over invocations.  Each invocation
    is a fresh Python process, so the 300 s CPU limit applies per chunk.
  - Output files, the keystore and state are deleted after finalization
    (unless --keep-raw).

Usage:
    python exp/public_eval_20261231/p4_scale/bench_scale.py --count 1000 \
        --work-dir /workspace/tmp/qmig_p4 \
        --results exp/public_eval_20261231/p4_scale/results_1000.json

For count=100000 the same command is repeated until the output says DONE.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
import os
import platform
import random
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve()
REPO_ROOT = HERE.parents[3]
POC_DIR = REPO_ROOT / "poc"
SCRIPTS_DIR = POC_DIR / "scripts"
for _p in (str(POC_DIR), str(SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import bench_10k as b10  # noqa: E402  (unmodified generator / envelope builder)
from cryptography.hazmat.primitives import serialization  # noqa: E402

from src import envelope as env  # noqa: E402
from src.key_manager import LocalKeyManager  # noqa: E402
from src.migrator import Migrator, decrypt_migrated_record  # noqa: E402
from src.offline_guard import OfflineGuard  # noqa: E402

SEED = b10.SEED  # 20261219 — same seed as the official 10k benchmark
MODE_A_RATIO = 0.7
PART_RECORDS = 20_000
PASSPHRASE = "scale-passphrase-20261231"
STATE_SCHEMA = "qmigrate.e4-p4-scale-state/1"


def _rss_mb() -> float:
    """Peak RSS of this process in MiB (Linux ru_maxrss is KiB)."""
    import resource  # noqa: PLC0415

    value = float(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    if platform.system() == "Darwin":
        return value / (1024 * 1024)
    return value / 1024


def _mem_total_mb() -> float | None:
    try:
        with open("/proc/meminfo", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) / 1024
    except OSError:
        return None
    return None


def _cpu_model() -> str:
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def _sha256_file(path: Path, chunk: int = 8 * 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            block = handle.read(chunk)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def _sha256_concat(paths: list[Path]) -> str:
    """SHA-256 of the byte concatenation of the part files (in order)."""
    digest = hashlib.sha256()
    for path in paths:
        with path.open("rb") as handle:
            while True:
                block = handle.read(8 * 1024 * 1024)
                if not block:
                    break
                digest.update(block)
    return digest.hexdigest()


def _write_jsonl_line(handle, value: dict[str, Any]) -> None:
    handle.write(json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n")


def mode_split(count: int) -> int:
    """Number of Mode A records: 7:3 proportion (round half up)."""
    return int(math.floor(count * MODE_A_RATIO + 0.5))


def _part_name(kind: str, part: int) -> str:
    return f"{kind}_part{part:03d}.jsonl"


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _new_state(count: int, started_at: str, rss_start: float) -> dict[str, Any]:
    return {
        "schema": STATE_SCHEMA,
        "count": count,
        "split": mode_split(count),
        "seed": SEED,
        "next_index": 1,
        "started_at_utc": started_at,
        "chunks": [],
        "latency_samples_ms": [],
        "matched": 0,
        "failed_records": [],
        "mode_counts": {"A": 0, "B": 0},
        "suite_counts": {"ML-KEM-768": 0, "X25519+ML-KEM-768": 0},
        "min_bytes": None,
        "max_bytes": None,
        "rss_start_mb": rss_start,
        "peak_rss_mb": rss_start,
        "total_seconds": 0.0,
        "records_done": 0,
        "parts": [],
        "network_attempts_blocked": 0,
    }


def run_chunk(
    count: int,
    work_dir: Path,
    results_path: Path,
    *,
    max_seconds: float = 0.0,
    keep_raw: bool = False,
) -> dict[str, Any]:
    """Run the pipeline from state['next_index']; finalize when all records are done."""
    if count < 1:
        raise ValueError("count must be positive")
    run_dir = work_dir / f"bench_scale_{count}"
    run_dir.mkdir(parents=True, exist_ok=True)
    state_path = run_dir / "state.json"
    key_dir = run_dir / "keystore"
    keystore_path = key_dir / "keystore.json"
    audit_path = key_dir / "audit.jsonl"
    results_path.parent.mkdir(parents=True, exist_ok=True)

    if state_path.exists():
        state = json.loads(state_path.read_text(encoding="utf-8"))
        if state.get("count") != count:
            raise ValueError("state count mismatch")
    else:
        state = _new_state(count, _utc_now(), _rss_mb())

    split = state["split"]
    start_index = int(state["next_index"])
    chunk_started_at = _utc_now()
    chunk_start_perf = time.perf_counter()
    chunk_rss_start = _rss_mb()

    fixture_dir = POC_DIR / "fixtures"
    envelope_pem = (fixture_dir / "keys" / "legacy_rsa2048_envelope_private.pem").read_bytes()
    field_pem = (fixture_dir / "keys" / "legacy_rsa2048_field_private.pem").read_bytes()
    envelope_private = serialization.load_pem_private_key(envelope_pem, password=None)
    field_private = serialization.load_pem_private_key(field_pem, password=None)
    envelope_public = envelope_private.public_key()
    field_public = field_private.public_key()

    key_ids = {
        "A:ML-KEM-768": f"scale-{count}-a-mlkem",
        "A:X25519+ML-KEM-768": f"scale-{count}-a-hybrid",
        "B:ML-KEM-768": f"scale-{count}-b-mlkem",
        "B:X25519+ML-KEM-768": f"scale-{count}-b-hybrid",
    }
    if keystore_path.exists():
        km = LocalKeyManager.open(keystore_path, PASSPHRASE, audit_path)
    else:
        key_dir.mkdir(parents=True, exist_ok=True)
        km = LocalKeyManager.create(keystore_path, PASSPHRASE, audit_path)
        km.generate_key(key_ids["A:ML-KEM-768"], suite=env.SUITE_MLKEM768)
        km.generate_key(key_ids["A:X25519+ML-KEM-768"], suite=env.SUITE_HYBRID)
        km.generate_key(key_ids["B:ML-KEM-768"], suite=env.SUITE_MLKEM768)
        km.generate_key(key_ids["B:X25519+ML-KEM-768"], suite=env.SUITE_HYBRID)
    migrator = Migrator(km, fixture_dir)

    rng = random.Random(SEED)
    # Advance the RNG to the first record of this chunk (the size draw is the
    # first rng call of every record, in index order).
    for _ in range(1, start_index):
        rng.randint(64, 16 * 1024)

    latencies_ms: list[float] = []
    matched = 0
    failed_records: list[dict[str, Any]] = []
    mode_counts = {"A": 0, "B": 0}
    suite_counts = {"ML-KEM-768": 0, "X25519+ML-KEM-768": 0}
    min_bytes = state["min_bytes"] if state["min_bytes"] is not None else 2**31
    max_bytes = state["max_bytes"] if state["max_bytes"] is not None else 0
    peak_rss = max(state["peak_rss_mb"], chunk_rss_start)
    last_index_done = start_index - 1

    handles: dict[str, Any] = {}
    parts_touched: set[int] = set()

    def handle_for(kind: str, part: int):
        key = f"{kind}:{part}"
        if key not in handles:
            path = run_dir / _part_name(kind, part)
            mode = "a" if path.exists() and path.stat().st_size > 0 else "w"
            handles[key] = path.open(mode, encoding="utf-8", newline="\n")
        return handles[key]

    total_start = time.perf_counter_ns()
    try:
        with OfflineGuard() as guard:
            index = start_index
            while index <= count:
                if max_seconds and index > start_index and (time.perf_counter() - chunk_start_perf) >= max_seconds:
                    break
                mode = "A" if index <= split else "B"
                suite = env.SUITE_MLKEM768 if index % 2 else env.SUITE_HYBRID
                size = rng.randint(64, 16 * 1024)
                plaintext = b10._synthetic_plaintext(f"BENCH-{mode}-{index:05d}", size)
                expected_sha256 = hashlib.sha256(plaintext).hexdigest()
                record = b10._legacy_record(
                    index=index,
                    mode=mode,
                    suite=suite,
                    plaintext=plaintext,
                    legacy_public=envelope_public if mode == "A" else field_public,
                    expected_sha256=expected_sha256,
                )
                part = (index - 1) // PART_RECORDS
                parts_touched.add(part)
                _write_jsonl_line(handle_for("legacy_input", part), record)
                key_id = key_ids[f"{mode}:{suite}"]
                start = time.perf_counter_ns()
                if mode == "A":
                    migrated = migrator.migrate_mode_a(record, key_id, audit=False)
                else:
                    migrated = migrator.migrate_mode_b(record, key_id, audit=False)
                restored = decrypt_migrated_record(migrated, km, audit=False)
                digest = hashlib.sha256(restored).hexdigest()
                latency_ms = (time.perf_counter_ns() - start) / 1_000_000
                latencies_ms.append(latency_ms)
                if digest == expected_sha256 and len(restored) == size:
                    matched += 1
                else:
                    failed_records.append(
                        {"record_id": record["record_id"], "expected_sha256": expected_sha256, "actual_sha256": digest}
                    )
                _write_jsonl_line(handle_for("pqc_output", part), migrated)
                mode_counts[mode] += 1
                suite_counts[suite] += 1
                min_bytes = min(min_bytes, size)
                max_bytes = max(max_bytes, size)
                last_index_done = index
                if index % 1000 == 0:
                    peak_rss = max(peak_rss, _rss_mb())
                index += 1
            for handle in handles.values():
                handle.flush()
                os.fsync(handle.fileno())
            network_attempts = guard.attempt_count
    finally:
        for handle in handles.values():
            try:
                handle.close()
            except Exception:  # noqa: BLE001
                pass
        km.lock()

    chunk_seconds = (time.perf_counter_ns() - total_start) / 1_000_000_000
    chunk_wall_seconds = time.perf_counter() - chunk_start_perf
    peak_rss = max(peak_rss, _rss_mb())
    chunk_finished_at = _utc_now()

    state["latency_samples_ms"].extend(latencies_ms)
    state["matched"] += matched
    state["failed_records"].extend(failed_records)
    for k, v in mode_counts.items():
        state["mode_counts"][k] += v
    for k, v in suite_counts.items():
        state["suite_counts"][k] += v
    state["min_bytes"] = min_bytes
    state["max_bytes"] = max_bytes
    state["peak_rss_mb"] = peak_rss
    state["total_seconds"] += chunk_seconds
    state["records_done"] = last_index_done
    state["next_index"] = last_index_done + 1
    state["network_attempts_blocked"] += network_attempts
    chunk_no = len(state["chunks"]) + 1
    state["chunks"].append(
        {
            "chunk": chunk_no,
            "first_index": start_index,
            "last_index": last_index_done,
            "records": last_index_done - start_index + 1,
            "pipeline_seconds": chunk_seconds,
            "invocation_wall_seconds_incl_setup": chunk_wall_seconds,
            "rss_start_mb": chunk_rss_start,
            "peak_rss_mb": peak_rss,
            "started_at_utc": chunk_started_at,
            "finished_at_utc": chunk_finished_at,
            "python": sys.version.split()[0],
            "cryptography": __import__("cryptography").__version__,
        }
    )

    # Part file inventory (recomputed from disk each time; cheap).
    part_files = sorted(p.name for p in run_dir.glob("*.jsonl"))
    state["parts"] = [
        {"name": name, "bytes": (run_dir / name).stat().st_size}
        for name in part_files
    ]
    state["keystore_path"] = str(keystore_path)

    finished = state["next_index"] > count
    if not finished:
        _atomic_write_json(state_path, state)
        return {"status": "PARTIAL", "next_index": state["next_index"], "count": count, "chunks": len(state["chunks"])}

    # ---- finalize ---------------------------------------------------------
    legacy_parts = [run_dir / _part_name("legacy_input", int(n.split("part")[1].split(".")[0])) for n in part_files if n.startswith("legacy_input")]
    pqc_parts = [run_dir / _part_name("pqc_output", int(n.split("part")[1].split(".")[0])) for n in part_files if n.startswith("pqc_output")]
    legacy_parts.sort()
    pqc_parts.sort()
    legacy_size = sum(p.stat().st_size for p in legacy_parts)
    pqc_size = sum(p.stat().st_size for p in pqc_parts)
    increase = pqc_size - legacy_size
    legacy_sha = _sha256_concat(legacy_parts)
    pqc_sha = _sha256_concat(pqc_parts)

    latencies = state["latency_samples_ms"]
    total_seconds = state["total_seconds"]
    finished_at = _utc_now()

    raw_deleted = False
    if not keep_raw:
        for p in legacy_parts + pqc_parts:
            p.unlink(missing_ok=True)
        for p in (keystore_path, audit_path, state_path):
            p.unlink(missing_ok=True)
        try:
            key_dir.rmdir()
        except OSError:
            pass
        raw_deleted = not any(run_dir.glob("*.jsonl"))

    result: dict[str, Any] = {
        "schema": "qmigrate.e4-p4-scale/1",
        "experiment": "E4-P4 scale curve (protocol 2026-12-31)",
        "run": {
            "run_id": f"e4p4-scale-{count}-{state['started_at_utc'].replace('-', '').replace(':', '')}",
            "started_at_utc": state["started_at_utc"],
            "finished_at_utc": finished_at,
            "count": count,
            "seed": SEED,
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "cryptography": __import__("cryptography").__version__,
            "command": f"python exp/public_eval_20261231/p4_scale/bench_scale.py --count {count}",
        },
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "cpu_model": _cpu_model(),
            "cpu_count": os.cpu_count(),
            "mem_total_mb": _mem_total_mb(),
            "cryptography": __import__("cryptography").__version__,
        },
        "records": {
            "total": count,
            "mode_a": state["mode_counts"]["A"],
            "mode_b": state["mode_counts"]["B"],
            "mode_split_rule": "Mode A = round(count * 0.7) (7:3 proportion), Mode B = remainder",
            "mode_split_index": split,
            "plaintext_min_bytes": state["min_bytes"],
            "plaintext_max_bytes": state["max_bytes"],
            "suite_counts": state["suite_counts"],
            "generator": "poc/scripts/bench_10k.py (_synthetic_plaintext, _legacy_record) imported unmodified",
        },
        "integrity": {
            "total": count,
            "sha256_matches": state["matched"],
            "sha256_mismatches": len(state["failed_records"]),
            "sha256_match_rate": state["matched"] / count,
            "failed_records": state["failed_records"],
        },
        "performance": {
            "total_seconds": total_seconds,
            "records_per_second": count / total_seconds if total_seconds else 0.0,
            "ms_per_record_total": (total_seconds * 1000.0 / count) if count else 0.0,
            "latency_definition": "migration + migrated decrypt + SHA-256 verification per record",
            "quantile_method": "nearest-rank ceil(n*q)",
            "latency_ms": {
                "mean": sum(latencies) / len(latencies),
                "p50": b10._nearest_rank(latencies, 0.50),
                "p95": b10._nearest_rank(latencies, 0.95),
                "p99": b10._nearest_rank(latencies, 0.99),
                "min": min(latencies),
                "max": max(latencies),
            },
            "latency_samples_ms": latencies,
        },
        "memory": {
            "rss_start_mb": state["rss_start_mb"],
            "peak_rss_mb": state["peak_rss_mb"],
            "rss_delta_mb": state["peak_rss_mb"] - state["rss_start_mb"],
            "measurement": "resource.getrusage(RUSAGE_SELF).ru_maxrss (Linux KiB / 1024 = MiB); sampled every 1000 records and at chunk end; max over invocations",
        },
        "storage": {
            "legacy_input_bytes": legacy_size,
            "pqc_output_bytes": pqc_size,
            "increase_bytes": increase,
            "increase_percent": (increase / legacy_size * 100) if legacy_size else 0.0,
            "legacy_input_sha256": legacy_sha,
            "pqc_output_sha256": pqc_sha,
            "part_files": [p.name for p in legacy_parts + pqc_parts],
            "raw_outputs_deleted": raw_deleted,
            "raw_work_dir": str(run_dir),
        },
        "offline": {"network_attempts_blocked": state["network_attempts_blocked"], "network_calls_allowed": 0},
        "execution": {
            "invocations": len(state["chunks"]),
            "chunks": state["chunks"],
            "part_records": PART_RECORDS,
            "note": (
                "The measurement sandbox enforces RLIMIT_CPU=300 s per process and RLIMIT_FSIZE=512 MiB per file. "
                "The pipeline is unchanged: output JSONL is rotated into part files of 20,000 records, and a run that "
                "needs more than the per-invocation budget continues in a fresh process from state.json (same seed "
                "sequence, same persisted keystore). total_seconds is the sum of the per-record loops; "
                "inter-invocation idle time and finalization/hashing are excluded."
            ),
        },
    }
    results_path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {
        "status": "DONE",
        "results_path": str(results_path),
        "total_seconds": total_seconds,
        "records_per_second": result["performance"]["records_per_second"],
        "ms_per_record_total": result["performance"]["ms_per_record_total"],
        "latency_ms": result["performance"]["latency_ms"],
        "memory": result["memory"],
        "storage": {k: result["storage"][k] for k in ("legacy_input_bytes", "pqc_output_bytes", "increase_bytes", "increase_percent")},
        "integrity": {k: result["integrity"][k] for k in ("total", "sha256_matches", "sha256_mismatches", "sha256_match_rate")},
        "invocations": len(state["chunks"]),
    }


def _atomic_write_json(path: Path, value: dict[str, Any]) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(value, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, required=True, help="number of records (protocol: 1000, 10000, 100000)")
    parser.add_argument("--work-dir", type=Path, required=True, help="scratch directory for the large raw JSONL files (outside the repository)")
    parser.add_argument("--results", type=Path, default=None, help="results JSON path (default: p4_scale/results_<count>.json)")
    parser.add_argument("--max-seconds-per-invocation", type=float, default=0.0, help="stop cleanly after this many seconds of pipeline loop and save state; 0 = no limit")
    parser.add_argument("--keep-raw", action="store_true", help="keep the raw JSONL files, keystore and state (default: delete after finalization)")
    args = parser.parse_args()
    results_path = args.results or (HERE.parent / f"results_{args.count}.json")
    outcome = run_chunk(
        args.count,
        args.work_dir,
        results_path,
        max_seconds=args.max_seconds_per_invocation,
        keep_raw=args.keep_raw,
    )
    print(json.dumps(outcome, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
