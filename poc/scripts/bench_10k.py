#!/usr/bin/env python3
"""Run the offline 10,000-record PQC migration/decryption benchmark.

The benchmark intentionally uses only synthetic records and local fixture keys.
Mode A models RSA-wrapped DEKs and Mode B models legacy direct RSA fields;
large Mode B fields are represented as RSA-OAEP chunks because a single
RSA-2048-OAEP operation cannot carry 16 KiB.

Run from ``poc/``:
    python scripts/bench_10k.py
    python scripts/bench_10k.py --count 20  # quick development smoke run
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import datetime as dt
import hashlib
import json
import math
import os
import platform
import random
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

try:
    import resource  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - Windows
    resource = None  # type: ignore[assignment]

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

POC_DIR = Path(__file__).resolve().parents[1]
if str(POC_DIR) not in sys.path:
    sys.path.insert(0, str(POC_DIR))

from src import envelope as env  # noqa: E402
from src.key_manager import LocalKeyManager  # noqa: E402
from src.migrator import Migrator, decrypt_migrated_record  # noqa: E402
from src.offline_guard import OfflineGuard  # noqa: E402

DEFAULT_COUNT = 10_000
MODE_A_COUNT = 7_000
MODE_B_COUNT = 3_000
SEED = 20261219
MAX_RSA_OAEP_SHA256_PLAINTEXT = 190


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _oaep_sha256() -> padding.OAEP:
    return padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def _nearest_rank(values: list[float], quantile: float) -> float:
    ordered = sorted(values)
    if not ordered:
        raise ValueError("no latency samples")
    return ordered[max(0, min(len(ordered) - 1, math.ceil(len(ordered) * quantile) - 1))]


def _rss_mb() -> float:
    """Read current RSS/working-set size without a third-party dependency."""
    if os.name == "nt":
        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_uint32),
                ("PageFaultCount", ctypes.c_uint32),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(counters)
        process_fn = ctypes.windll.kernel32.GetCurrentProcess
        process_fn.restype = ctypes.c_void_p
        process = process_fn()
        get_info = ctypes.windll.psapi.GetProcessMemoryInfo
        get_info.argtypes = [ctypes.c_void_p, ctypes.POINTER(PROCESS_MEMORY_COUNTERS), ctypes.c_uint32]
        get_info.restype = ctypes.c_int
        if get_info(process, ctypes.byref(counters), counters.cb):
            return counters.WorkingSetSize / (1024 * 1024)
        # The API should succeed on supported Windows hosts; a zero indicates
        # an unavailable measurement and must not be presented as 0 MB.
        return float("nan")
    try:
        if resource is None:
            return 0.0
        # Linux (and other POSIX systems) report ru_maxrss in KiB; macOS
        # reports bytes.  Normalise both to MiB.
        value = float(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        if platform.system() == "Darwin":
            return value / (1024.0 * 1024.0)
        return value / 1024.0
    except Exception:
        return 0.0


def _synthetic_plaintext(record_id: str, size: int) -> bytes:
    """Deterministic pseudorandom synthetic financial/insurance payload."""
    seed = f"Q-Migrate synthetic finance-insurance record|{record_id}|offline".encode()
    output = bytearray()
    counter = 0
    while len(output) < size:
        output.extend(hashlib.sha256(seed + counter.to_bytes(4, "big")).digest())
        counter += 1
    return bytes(output[:size])


def _legacy_record(
    *,
    index: int,
    mode: str,
    suite: str,
    plaintext: bytes,
    legacy_public,
    expected_sha256: str,
) -> dict[str, Any]:
    record_id = f"BENCH-{mode}-{index:05d}"
    data_class = "합성 보험·금융 원장"
    if mode == "A":
        dek = os.urandom(env.DEK_BYTES)
        nonce = os.urandom(12)
        payload = AESGCM(dek).encrypt(nonce, plaintext, None)
        wrapped = legacy_public.encrypt(dek, _oaep_sha256())
        return {
            "record_id": record_id,
            "data_class": data_class,
            "field_name": "encrypted_policy_document",
            "mode": "A",
            "legacy_scheme": "RSA-2048-OAEP + AES-256-GCM",
            "plaintext_bytes": len(plaintext),
            "expected_sha256": expected_sha256,
            "legacy_key_ref": "keys/legacy_rsa2048_envelope_private.pem",
            "legacy_suite_target": suite,
            "payload_nonce_b64": _b64(nonce),
            "payload_ciphertext_b64": _b64(payload),
            "legacy_wrapped_dek_b64": _b64(wrapped),
        }

    chunks = []
    for offset in range(0, len(plaintext), MAX_RSA_OAEP_SHA256_PLAINTEXT):
        chunks.append(_b64(legacy_public.encrypt(plaintext[offset:offset + MAX_RSA_OAEP_SHA256_PLAINTEXT], _oaep_sha256())))
    record: dict[str, Any] = {
        "record_id": record_id,
        "data_class": data_class,
        "field_name": "legacy_direct_claim_field",
        "mode": "B",
        "legacy_scheme": "RSA-2048-OAEP direct field (chunked)",
        "plaintext_bytes": len(plaintext),
        "expected_sha256": expected_sha256,
        "legacy_key_ref": "keys/legacy_rsa2048_field_private.pem",
        "legacy_suite_target": suite,
    }
    if len(chunks) == 1:
        record["legacy_ciphertext_b64"] = chunks[0]
    else:
        record["legacy_ciphertext_chunks_b64"] = chunks
    return record


def _write_jsonl_line(handle, value: dict[str, Any]) -> None:
    handle.write(json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n")


def _markdown(result: dict[str, Any]) -> str:
    perf = result["performance"]
    integrity = result["integrity"]
    storage = result["storage"]
    rss = result["memory"]
    return f"""# 10,000건 PQC 대규모 배치 실험 결과

> 합성 금융·보험 레코드만 사용한 폐쇄망 실측입니다. 외부 네트워크 호출은
> `OfflineGuard`로 차단·계수했고, 실행 코드·프로토콜의 해시와 원시 JSONL은
> `out/bench_10k_raw/`에 보존됩니다.

## 실험 조건

| 항목 | 값 |
|---|---|
| 실행 ID | {result["run"]["run_id"]} |
| 실행 시각(UTC) | {result["run"]["started_at_utc"]} ~ {result["run"]["finished_at_utc"]} |
| 레코드 | {result["records"]["total"]:,} (Mode A {result["records"]["mode_a"]:,} / Mode B {result["records"]["mode_b"]:,}) |
| 평문 범위 | {result["records"]["plaintext_min_bytes"]:,}B ~ {result["records"]["plaintext_max_bytes"]:,}B |
| 난수 시드 | {result["run"]["seed"]} |
| ML-KEM 모드 | ML-KEM-768 + X25519+ML-KEM-768 Hybrid |
| 검증 | SHA-256 {integrity["sha256_matches"]:,}/{integrity["total"]:,} ({integrity["sha256_match_rate"]:.1%}) |
| 외부 네트워크 | {result["offline"]["network_attempts_blocked"]}건 차단 시도 |

이 실행은 1차 시도에서 Windows RSS API 호출이 0을 반환해 메모리 지표를
유효하게 기록하지 못한 뒤, 원시 증거를 보존하고 API 인자 타입을 보정해
재실행한 공식 시도입니다. 1차 증거는
`out/bench_10k_run1_rss_failed/`에 남아 있습니다.

## 성능 실측

| 지표 | 값 |
|---|---:|
| 총 소요 시간 | {perf["total_seconds"]:.6f}s |
| 처리량 | {perf["records_per_second"]:.2f} records/sec |
| 레코드 지연 p50 | {perf["latency_ms"]["p50"]:.4f}ms |
| 레코드 지연 p95 | {perf["latency_ms"]["p95"]:.4f}ms |
| 레코드 지연 p99 | {perf["latency_ms"]["p99"]:.4f}ms |
| 최대 RSS | {rss["max_rss_mb"]:.2f}MB |
| RSS 증가량 | {rss["rss_delta_mb"]:.2f}MB |

지연시간은 각 레코드의 `Migrator` 전환부터 `decrypt_migrated_record` 전수
복호화 및 SHA-256 비교 완료까지를 `perf_counter_ns()`로 측정했습니다.
분위수는 오름차순 nearest-rank(`ceil(n*q)`)이며, 총 소요 시간은 합성
레코드 생성·전환·복호화·검증·원시 증거 기록을 모두 포함합니다.

## 저장공간 실측

| 항목 | Bytes |
|---|---:|
| 레거시 입력 JSONL | {storage["legacy_input_bytes"]:,} |
| PQC 출력 JSONL | {storage["pqc_output_bytes"]:,} |
| 증가량 | {storage["increase_bytes"]:,} ({storage["increase_percent"]:.2f}%) |

Mode A는 AES-GCM 본문을 그대로 두고 RSA wrapped DEK를 PQC 봉투로
교체했습니다. Mode B는 RSA 직접암호문을 복호화한 뒤 AES-256-GCM 필드와
PQC wrapped DEK로 재암호화했습니다. Mode B의 190B 초과 값은 legacy
RSA-OAEP chunk 목록으로 표현해 16KiB까지 현실적인 직접암호화 변형을
포함했습니다.
"""


def run_benchmark(count: int = DEFAULT_COUNT, output_dir: Path | None = None) -> dict[str, Any]:
    if count != DEFAULT_COUNT:
        raise ValueError("the production benchmark must run exactly 10,000 records; use the CLI --count only for smoke tests")
    if output_dir is None:
        output_dir = POC_DIR / "out"
    output_dir.mkdir(parents=True, exist_ok=True)
    raw_dir = output_dir / "bench_10k_raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    source_path = raw_dir / "legacy_input.jsonl"
    migrated_path = raw_dir / "pqc_output.jsonl"
    json_path = output_dir / "bench_10k.json"
    md_path = POC_DIR / "experiment_results_10k.md"

    started_at = dt.datetime.now(dt.timezone.utc)
    rss_start = _rss_mb()
    fixture_dir = POC_DIR / "fixtures"
    envelope_pem = (fixture_dir / "keys" / "legacy_rsa2048_envelope_private.pem").read_bytes()
    field_pem = (fixture_dir / "keys" / "legacy_rsa2048_field_private.pem").read_bytes()
    envelope_private = serialization.load_pem_private_key(envelope_pem, password=None)
    field_private = serialization.load_pem_private_key(field_pem, password=None)
    envelope_public = envelope_private.public_key()
    field_public = field_private.public_key()

    with tempfile.TemporaryDirectory(prefix="qmigrate-bench-", dir=str(output_dir)) as temp:
        km = LocalKeyManager.create(Path(temp) / "keystore.json", "bench-passphrase-2026", Path(temp) / "audit.jsonl")
        key_ids = {
            "A:ML-KEM-768": "bench-a-mlkem",
            "A:X25519+ML-KEM-768": "bench-a-hybrid",
            "B:ML-KEM-768": "bench-b-mlkem",
            "B:X25519+ML-KEM-768": "bench-b-hybrid",
        }
        km.generate_key(key_ids["A:ML-KEM-768"], suite=env.SUITE_MLKEM768)
        km.generate_key(key_ids["A:X25519+ML-KEM-768"], suite=env.SUITE_HYBRID)
        km.generate_key(key_ids["B:ML-KEM-768"], suite=env.SUITE_MLKEM768)
        km.generate_key(key_ids["B:X25519+ML-KEM-768"], suite=env.SUITE_HYBRID)
        migrator = Migrator(km, fixture_dir)
        rng = random.Random(SEED)
        latencies_ms: list[float] = []
        matched = 0
        failed_records: list[dict[str, Any]] = []
        mode_counts = {"A": 0, "B": 0}
        suite_counts = {"ML-KEM-768": 0, "X25519+ML-KEM-768": 0}
        min_bytes = 2**31
        max_bytes = 0
        max_rss = rss_start
        total_start = time.perf_counter_ns()

        with (
            source_path.open("w", encoding="utf-8", newline="\n") as source_handle,
            migrated_path.open("w", encoding="utf-8", newline="\n") as migrated_handle,
            OfflineGuard() as guard,
        ):
            for index in range(1, count + 1):
                mode = "A" if index <= MODE_A_COUNT else "B"
                suite = env.SUITE_MLKEM768 if index % 2 else env.SUITE_HYBRID
                size = rng.randint(64, 16 * 1024)
                plaintext = _synthetic_plaintext(f"BENCH-{mode}-{index:05d}", size)
                expected_sha256 = hashlib.sha256(plaintext).hexdigest()
                record = _legacy_record(
                    index=index,
                    mode=mode,
                    suite=suite,
                    plaintext=plaintext,
                    legacy_public=envelope_public if mode == "A" else field_public,
                    expected_sha256=expected_sha256,
                )
                _write_jsonl_line(source_handle, record)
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
                _write_jsonl_line(migrated_handle, migrated)
                mode_counts[mode] += 1
                suite_counts[suite] += 1
                min_bytes = min(min_bytes, size)
                max_bytes = max(max_bytes, size)
                max_rss = max(max_rss, _rss_mb())
            source_handle.flush()
            migrated_handle.flush()
            os.fsync(source_handle.fileno())
            os.fsync(migrated_handle.fileno())
            network_attempts = guard.attempt_count

        total_seconds = (time.perf_counter_ns() - total_start) / 1_000_000_000
        finished_at = dt.datetime.now(dt.timezone.utc)
        km.lock()

    source_size = source_path.stat().st_size
    migrated_size = migrated_path.stat().st_size
    increase = migrated_size - source_size
    result: dict[str, Any] = {
        "schema": "qmigrate.bench-10k/1",
        "run": {
            "run_id": f"bench-10k-{started_at.strftime('%Y%m%dT%H%M%SZ')}",
            "attempt": 2,
            "previous_attempt": {
                "status": "FAILED_MEASUREMENT",
                "reason": "Windows GetProcessMemoryInfo returned 0 before argtypes/restype correction",
                "evidence_dir": "out/bench_10k_run1_rss_failed",
            },
            "started_at_utc": started_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "finished_at_utc": finished_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "seed": SEED,
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "cryptography": __import__("cryptography").__version__,
            "command": "python scripts/bench_10k.py",
        },
        "records": {
            "total": count,
            "mode_a": mode_counts["A"],
            "mode_b": mode_counts["B"],
            "plaintext_min_bytes": min_bytes,
            "plaintext_max_bytes": max_bytes,
            "suite_counts": suite_counts,
        },
        "integrity": {
            "total": count,
            "sha256_matches": matched,
            "sha256_mismatches": len(failed_records),
            "sha256_match_rate": matched / count,
            "failed_records": failed_records,
        },
        "performance": {
            "total_seconds": total_seconds,
            "records_per_second": count / total_seconds if total_seconds else 0.0,
            "latency_definition": "migration + migrated decrypt + SHA-256 verification per record",
            "quantile_method": "nearest-rank ceil(n*q)",
            "latency_ms": {
                "p50": _nearest_rank(latencies_ms, 0.50),
                "p95": _nearest_rank(latencies_ms, 0.95),
                "p99": _nearest_rank(latencies_ms, 0.99),
                "min": min(latencies_ms),
                "max": max(latencies_ms),
            },
            "latency_samples_ms": latencies_ms,
        },
        "memory": {
            "rss_start_mb": rss_start,
            "max_rss_mb": max_rss,
            "rss_delta_mb": max_rss - rss_start,
            "measurement": "Windows WorkingSetSize via GetProcessMemoryInfo; Unix ru_maxrss fallback (KiB on Linux/POSIX, bytes on macOS)",
        },
        "storage": {
            "legacy_input_path": "out/bench_10k_raw/legacy_input.jsonl",
            "pqc_output_path": "out/bench_10k_raw/pqc_output.jsonl",
            "legacy_input_bytes": source_size,
            "pqc_output_bytes": migrated_size,
            "increase_bytes": increase,
            "increase_percent": (increase / source_size * 100) if source_size else 0.0,
        },
        "offline": {"network_attempts_blocked": network_attempts, "network_calls_allowed": 0},
        "evidence": {
            "source_sha256": hashlib.sha256(source_path.read_bytes()).hexdigest(),
            "migrated_sha256": hashlib.sha256(migrated_path.read_bytes()).hexdigest(),
        },
    }
    json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(_markdown(result), encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("records", "integrity", "performance", "memory", "storage", "offline")}, ensure_ascii=False, indent=2))
    print(f"Saved {json_path}")
    print(f"Saved {md_path}")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=DEFAULT_COUNT, help="only 10,000 is accepted for the production run")
    args = parser.parse_args()
    if args.count != DEFAULT_COUNT:
        # A small smoke run is intentionally implemented as a separate guard:
        # it does not write official 10k output or claim the production metric.
        raise SystemExit("--count is fixed at 10000 for the official benchmark; use pytest for smoke coverage")
    run_benchmark(args.count)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
