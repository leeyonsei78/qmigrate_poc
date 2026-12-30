#!/usr/bin/env python3
"""E4-P3 — public-dataset record migration (UCI "Online Retail", CC BY 4.0).

Each sampled dataset record is JSON-serialised with its original fields and
wrapped in the legacy envelope (RSA-2048-OAEP wrapped DEK + AES-256-GCM
payload, Mode A of ``poc/scripts/bench_10k.py``).  The existing migrator
re-wraps the DEK into the PQC envelope (ML-KEM-768 / X25519+ML-KEM-768,
alternating by record index exactly like bench_10k.py) and the migrated
record is decrypted and SHA-256 compared with the original record bytes.

Protocol: documents/qmigrate_public_eval_protocol_20261231.md (E4-P3).
Run from the repository root:

    python exp/public_eval_20261231/p3_records/run_p3_records.py \
        --xlsx "/path/to/Online Retail.xlsx" --out-dir /tmp/p3_out

The raw JSONL outputs are written under ``--out-dir`` only; the committed
results.json holds aggregate numbers and SHA-256/size evidence.
"""
from __future__ import annotations

import argparse
import base64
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

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE = Path(__file__).resolve()
POC_DIR = HERE.parents[3] / "poc"
if str(POC_DIR) not in sys.path:
    sys.path.insert(0, str(POC_DIR))

from src import envelope as env  # noqa: E402
from src.key_manager import LocalKeyManager  # noqa: E402
from src.migrator import Migrator, decrypt_migrated_record  # noqa: E402
from src.offline_guard import OfflineGuard  # noqa: E402

DEFAULT_COUNT = 10_000
SEED = 20261231
DATASET_NAME = "UCI Machine Learning Repository — Online Retail (id=352)"
DATASET_DOI = "10.24432/C5BW33"
DATASET_LICENSE = "CC BY 4.0"
COLUMNS = ("InvoiceNo", "StockCode", "Description", "Quantity", "InvoiceDate", "UnitPrice", "CustomerID", "Country")
STRING_COLUMNS = ("InvoiceNo", "StockCode", "Description", "CustomerID", "Country")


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
    """Peak RSS of this process in MiB.

    Linux reports ru_maxrss in KiB (divide by 1024); macOS reports bytes.
    """
    import resource  # noqa: PLC0415

    value = float(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    if platform.system() == "Darwin":
        return value / (1024 * 1024)
    return value / 1024  # Linux: KiB -> MiB


def _cpu_model() -> str:
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def _mem_total_mb() -> float | None:
    try:
        with open("/proc/meminfo", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) / 1024
    except OSError:
        pass
    return None


def _normalise_cell(column: str, value: Any) -> Any:
    """Keep the original cell value; only make it JSON-serialisable.

    - datetime -> ISO-8601 string with second precision (the xlsx stores no
      sub-second component: all cells are minute precision)
    - None -> JSON null (missing Description / CustomerID cells exist in the
      source file)
    - numbers pass through unchanged (int / float)
    """
    if value is None:
        return None
    if isinstance(value, dt.datetime):
        return value.isoformat(timespec="seconds")
    if isinstance(value, (str, int, float, bool)):
        return value
    raise TypeError(f"unexpected cell type in {column}: {type(value).__name__}")


def load_records(xlsx_path: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    import openpyxl  # noqa: PLC0415

    wb = openpyxl.load_workbook(xlsx_path, read_only=True, data_only=True)
    sheet_names = list(wb.sheetnames)
    ws = wb[sheet_names[0]]
    rows = ws.iter_rows(values_only=True)
    header = tuple(next(rows))
    if header != COLUMNS:
        raise ValueError(f"unexpected header: {header}")
    records: list[dict[str, Any]] = []
    for row in rows:
        if row is None or all(v is None for v in row):
            continue
        if len(row) != len(COLUMNS):
            raise ValueError(f"row length {len(row)} != {len(COLUMNS)}")
        records.append({col: _normalise_cell(col, value) for col, value in zip(COLUMNS, row)})
    meta = {"sheet_names": sheet_names, "header": list(header), "data_rows": len(records)}
    return records, meta


def _record_stats(byte_lengths: list[int]) -> dict[str, Any]:
    ordered = sorted(byte_lengths)
    n = len(ordered)
    return {
        "count": n,
        "mean": sum(ordered) / n,
        "min": ordered[0],
        "p50": ordered[math.ceil(n * 0.50) - 1],
        "p95": ordered[math.ceil(n * 0.95) - 1],
        "p99": ordered[math.ceil(n * 0.99) - 1],
        "max": ordered[-1],
        "total": sum(ordered),
    }


def _field_profile(records: list[dict[str, Any]]) -> dict[str, Any]:
    profile: dict[str, Any] = {}
    for col in COLUMNS:
        values = [r[col] for r in records]
        nulls = sum(1 for v in values if v is None)
        texts = [str(v) for v in values if v is not None]
        lengths = [len(t.encode("utf-8")) for t in texts] or [0]
        types: dict[str, int] = {}
        for v in values:
            key = "null" if v is None else type(v).__name__
            types[key] = types.get(key, 0) + 1
        unique = len({json.dumps(v, ensure_ascii=False) for v in values})
        profile[col] = {
            "null_count": nulls,
            "null_rate": nulls / len(values),
            "type_counts": types,
            "unique_values": unique,
            "utf8_bytes_mean": sum(lengths) / len(lengths),
            "utf8_bytes_max": max(lengths),
        }
    return profile


def _legacy_mode_a_record(
    *,
    record_id: str,
    row_number: int,
    index: int,
    suite: str,
    plaintext: bytes,
    expected_sha256: str,
    legacy_public,
) -> dict[str, Any]:
    dek = os.urandom(env.DEK_BYTES)
    nonce = os.urandom(12)
    payload = AESGCM(dek).encrypt(nonce, plaintext, None)
    wrapped = legacy_public.encrypt(dek, _oaep_sha256())
    return {
        "record_id": record_id,
        "data_class": "공개 데이터셋 레코드(UCI Online Retail)",
        "field_name": "retail_invoice_line",
        "source_row": row_number,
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


def _jsonl_line(value: dict[str, Any]) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n"


def run(
    xlsx_path: Path,
    out_dir: Path,
    *,
    count: int = DEFAULT_COUNT,
    seed: int = SEED,
    results_path: Path | None = None,
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_dir = out_dir / "p3_raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    legacy_path = raw_dir / "legacy_input.jsonl"
    migrated_path = raw_dir / "pqc_output.jsonl"

    started_at = dt.datetime.now(dt.timezone.utc)
    rss_start = _rss_mb()
    t_load0 = time.perf_counter_ns()
    records, dataset_meta = load_records(xlsx_path)
    t_load_s = (time.perf_counter_ns() - t_load0) / 1e9
    total_rows = len(records)

    # Whole-dataset record byte profile (JSON serialisation of every row).
    all_bytes = [len(json.dumps(r, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) for r in records]
    dataset_profile = _record_stats(all_bytes)

    rng = random.Random(seed)
    sampled_indexes = sorted(rng.sample(range(total_rows), count))

    sampled_records = [records[idx] for idx in sampled_indexes]
    sampled_bytes = [all_bytes[idx] for idx in sampled_indexes]

    fixture_dir = POC_DIR / "fixtures"
    envelope_pem = (fixture_dir / "keys" / "legacy_rsa2048_envelope_private.pem").read_bytes()
    envelope_private = serialization.load_pem_private_key(envelope_pem, password=None)
    envelope_public = envelope_private.public_key()

    latencies_ms: list[float] = []
    gen_ms: list[float] = []
    migrate_ms: list[float] = []
    verify_ms: list[float] = []
    failures: list[dict[str, Any]] = []
    matched = 0
    suite_counts = {env.SUITE_MLKEM768: 0, env.SUITE_HYBRID: 0}
    samples: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="qmigrate-p3-", dir=str(out_dir)) as temp:
        km = LocalKeyManager.create(Path(temp) / "keystore.json", "p3-passphrase-20261231", Path(temp) / "audit.jsonl")
        key_ids = {
            env.SUITE_MLKEM768: "p3-retail-mlkem",
            env.SUITE_HYBRID: "p3-retail-hybrid",
        }
        km.generate_key(key_ids[env.SUITE_MLKEM768], suite=env.SUITE_MLKEM768)
        km.generate_key(key_ids[env.SUITE_HYBRID], suite=env.SUITE_HYBRID)
        migrator = Migrator(km, fixture_dir)

        source_handle = legacy_path.open("w", encoding="utf-8", newline="\n")
        migrated_handle = migrated_path.open("w", encoding="utf-8", newline="\n")
        guard = OfflineGuard()
        guard.install()
        total_start = time.perf_counter_ns()
        try:
            for pos, (idx, rec) in enumerate(zip(sampled_indexes, sampled_records)):
                index = pos + 1
                row_number = idx + 1  # 1-based data row of the sheet (header is row 1 of the file)
                record_id = f"UCI-ONLINE-RETAIL-{row_number:06d}"
                suite = env.SUITE_MLKEM768 if index % 2 else env.SUITE_HYBRID
                plaintext = json.dumps(rec, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                expected_sha256 = hashlib.sha256(plaintext).hexdigest()

                t0 = time.perf_counter_ns()
                legacy = _legacy_mode_a_record(
                    record_id=record_id,
                    row_number=row_number,
                    index=index,
                    suite=suite,
                    plaintext=plaintext,
                    expected_sha256=expected_sha256,
                    legacy_public=envelope_public,
                )
                t1 = time.perf_counter_ns()
                gen_ms.append((t1 - t0) / 1_000_000)
                source_handle.write(_jsonl_line(legacy))

                try:
                    t2 = time.perf_counter_ns()
                    migrated = migrator.migrate_mode_a(legacy, key_ids[suite], audit=False)
                    t3 = time.perf_counter_ns()
                    restored = decrypt_migrated_record(migrated, km, audit=False)
                    digest = hashlib.sha256(restored).hexdigest()
                    t4 = time.perf_counter_ns()
                    ok = digest == expected_sha256 and len(restored) == len(plaintext)
                    if ok:
                        migrated_handle.write(_jsonl_line(migrated))
                except Exception as exc:  # noqa: BLE001 - a failure is a measured result
                    failures.append({"record_id": record_id, "error": f"{type(exc).__name__}: {exc}"})
                    continue
                migrate_ms.append((t3 - t2) / 1_000_000)
                verify_ms.append((t4 - t3) / 1_000_000)
                latencies_ms.append((t4 - t2) / 1_000_000)
                if ok:
                    matched += 1
                else:
                    failures.append(
                        {
                            "record_id": record_id,
                            "expected_sha256": expected_sha256,
                            "actual_sha256": digest,
                            "expected_bytes": len(plaintext),
                            "actual_bytes": len(restored),
                        }
                    )
                suite_counts[suite] += 1
                if index <= 4:
                    samples.append(
                        {
                            "record_id": record_id,
                            "source_row": row_number,
                            "plaintext_json": plaintext.decode("utf-8"),
                            "legacy_envelope": legacy,
                            "migrated_envelope": migrated,
                        }
                    )
            source_handle.flush()
            migrated_handle.flush()
            os.fsync(source_handle.fileno())
            os.fsync(migrated_handle.fileno())
        finally:
            source_handle.close()
            migrated_handle.close()
            guard.uninstall()
        total_seconds = (time.perf_counter_ns() - total_start) / 1_000_000_000
        network_attempts = len(guard.attempts)
        finished_at = dt.datetime.now(dt.timezone.utc)
        km.lock()

    legacy_size = legacy_path.stat().st_size
    migrated_size = migrated_path.stat().st_size
    increase = migrated_size - legacy_size
    max_rss = _rss_mb()

    result: dict[str, Any] = {
        "schema": "qmigrate.e4-p3-records/1",
        "experiment": "E4-P3 public dataset record migration (protocol 2026-12-31)",
        "run": {
            "run_id": f"e4p3-{started_at.strftime('%Y%m%dT%H%M%SZ')}",
            "started_at_utc": started_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "finished_at_utc": finished_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "seed": seed,
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "cryptography": __import__("cryptography").__version__,
            "command": "python exp/public_eval_20261231/p3_records/run_p3_records.py --xlsx <Online Retail.xlsx> --out-dir <tmp>",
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
            "openpyxl": __import__("openpyxl").__version__,
        },
        "dataset": {
            "name": DATASET_NAME,
            "doi": DATASET_DOI,
            "license": DATASET_LICENSE,
            "source_url": "https://archive.ics.uci.edu/static/public/352/online+retail.zip",
            "landing_page": "https://archive.ics.uci.edu/dataset/352/online+retail",
            "file": "Online Retail.xlsx",
            "sheet_names": dataset_meta["sheet_names"],
            "columns": dataset_meta["header"],
            "data_rows": total_rows,
            "record_serialization": "json.dumps(row_dict, ensure_ascii=False, separators=(',',':')).encode('utf-8'); datetime -> ISO-8601 'YYYY-MM-DDTHH:MM:SS'; None -> null; numbers unchanged",
            "whole_dataset_record_bytes": dataset_profile,
        },
        "sample": {
            "count": count,
            "seed": seed,
            "method": "sorted(random.Random(seed).sample(range(data_rows), count)) -> dataset row order",
            "min_source_row": sampled_indexes[0] + 1,
            "max_source_row": sampled_indexes[-1] + 1,
            "record_bytes": _record_stats(sampled_bytes),
            "field_profile": _field_profile(sampled_records),
        },
        "pipeline": {
            "legacy_envelope": "Mode A: RSA-2048-OAEP(SHA-256) wrapped 32-byte DEK + AES-256-GCM payload (same as poc/scripts/bench_10k.py Mode A)",
            "migration": "poc/src/migrator.py Migrator.migrate_mode_a (DEK re-wrap, payload ciphertext byte-for-byte unchanged)",
            "pqc_suite_rule": "index odd -> ML-KEM-768, index even -> X25519+ML-KEM-768 (same alternation rule as bench_10k.py)",
            "suite_counts": suite_counts,
            "key_ids": key_ids,
            "invariant": "SHA-256(decrypt_migrated_record(migrate_mode_a(legacy))) == SHA-256(record JSON bytes) and restored length == plaintext length",
        },
        "integrity": {
            "total": count,
            "passed": matched,
            "failed": len(failures),
            "pass_rate": matched / count,
            "expected_pass_rate": 1.0,
            "failures": failures,
        },
        "timing": {
            "load_xlsx_and_profile_seconds": t_load_s,
            "total_pipeline_seconds": total_seconds,
            "records_per_second_pipeline": count / total_seconds if total_seconds else 0.0,
            "per_record_ms_migration_plus_decrypt_plus_sha256": {
                "mean": sum(latencies_ms) / len(latencies_ms) if latencies_ms else None,
                "p50": _nearest_rank(latencies_ms, 0.50) if latencies_ms else None,
                "p95": _nearest_rank(latencies_ms, 0.95) if latencies_ms else None,
                "p99": _nearest_rank(latencies_ms, 0.99) if latencies_ms else None,
                "min": min(latencies_ms) if latencies_ms else None,
                "max": max(latencies_ms) if latencies_ms else None,
            },
            "per_record_ms_migrate_only": {
                "mean": sum(migrate_ms) / len(migrate_ms) if migrate_ms else None,
            },
            "per_record_ms_decrypt_plus_sha256": {
                "mean": sum(verify_ms) / len(verify_ms) if verify_ms else None,
            },
            "per_record_ms_legacy_envelope_generation": {
                "mean": sum(gen_ms) / len(gen_ms) if gen_ms else None,
            },
            "definitions": {
                "pipeline": "legacy envelope generation + JSONL write + migrate_mode_a + decrypt_migrated_record + SHA-256 compare + migrated JSONL write (same scope as bench_10k total_seconds)",
                "latency": "migrate_mode_a + decrypt_migrated_record + SHA-256 compare per record, perf_counter_ns (same definition as bench_10k latency_ms)",
                "quantile_method": "nearest-rank ceil(n*q)",
            },
            "latency_samples_ms": latencies_ms,
        },
        "storage": {
            "legacy_input_bytes": legacy_size,
            "pqc_output_bytes": migrated_size,
            "increase_bytes": increase,
            "increase_percent": (increase / legacy_size * 100) if legacy_size else 0.0,
            "legacy_input_sha256": hashlib.sha256(legacy_path.read_bytes()).hexdigest(),
            "pqc_output_sha256": hashlib.sha256(migrated_path.read_bytes()).hexdigest(),
            "raw_outputs_committed": False,
            "raw_outputs_note": "out/p3_raw/*.jsonl (temporary, ~tens of MB) were deleted after hashing; only this JSON is kept",
        },
        "memory": {
            "rss_start_mb": rss_start,
            "peak_rss_mb": max_rss,
            "measurement": "resource.getrusage(RUSAGE_SELF).ru_maxrss (Linux KiB / 1024)",
        },
        "offline": {"network_attempts_blocked": network_attempts, "network_calls_allowed": 0},
        "samples": samples,
    }
    target = results_path or (out_dir / "results.json")
    target.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--xlsx", type=Path, required=True, help="path to 'Online Retail.xlsx'")
    parser.add_argument("--out-dir", type=Path, required=True, help="directory for raw JSONL and results.json")
    parser.add_argument("--results", type=Path, default=None, help="results JSON path (default: <out-dir>/results.json)")
    parser.add_argument("--count", type=int, default=DEFAULT_COUNT)
    parser.add_argument("--seed", type=int, default=SEED)
    args = parser.parse_args()
    result = run(args.xlsx, args.out_dir, count=args.count, seed=args.seed, results_path=args.results)
    print(
        json.dumps(
            {
                "integrity": result["integrity"],
                "sample_record_bytes": result["sample"]["record_bytes"],
                "timing": {k: v for k, v in result["timing"].items() if k not in ("latency_samples_ms", "definitions")},
                "storage": {k: result["storage"][k] for k in ("legacy_input_bytes", "pqc_output_bytes", "increase_bytes", "increase_percent")},
                "memory": result["memory"],
                "offline": result["offline"],
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
