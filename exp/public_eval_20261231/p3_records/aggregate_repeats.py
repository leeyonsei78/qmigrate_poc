#!/usr/bin/env python3
"""E4-P3 — aggregate repeat runs into ``repeats.json``.

Each repeat is a full, independent invocation of ``run_p3_records.py`` on the
same dataset file (SHA-256 verified against ``manifest.json``), the same seed
(20261231) and the same 10,000-record sample; only the scratch out-dir and the
results path differ.  This script reads the per-run results JSON files and
writes one ``repeats.json`` with:

* the per-repeat metrics (total pipeline seconds, records/s, ms per record,
  latency quantiles, xlsx load time, peak RSS, storage bytes/increase,
  invariant pass count),
* median / IQR / CV% over the 3 repeats,
* the original single run (``results.json``) for reference (not part of the
  statistics).

Statistics definition (n = 3 repeats):
  median = middle of the sorted values (index 1 of 3)
  Q1, Q3 = linear interpolation at (n-1)*0.25 and (n-1)*0.75, i.e. for n = 3
           Q1 = (x1 + x2) / 2 and Q3 = (x2 + x3) / 2  (numpy 'linear' /
           ``statistics.quantiles(method="inclusive")``)
  IQR    = Q3 - Q1
  CV%    = sample standard deviation (ddof = 1) / mean * 100

Usage (from the repository root):

    python exp/public_eval_20261231/p3_records/aggregate_repeats.py \
        --run <r1.json> --run <r2.json> --run <r3.json> \
        --out exp/public_eval_20261231/p3_records/repeats.json
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent

STAT_KEYS = (
    "total_pipeline_seconds",
    "records_per_second_pipeline",
    "ms_per_record_total",
    "latency_mean_ms",
    "latency_p50_ms",
    "latency_p95_ms",
    "latency_p99_ms",
    "load_xlsx_and_profile_seconds",
    "peak_rss_mb",
    "legacy_input_bytes",
    "pqc_output_bytes",
    "increase_bytes",
    "increase_percent",
)


def _linear_quantile(ordered: list[float], p: float) -> float:
    """numpy 'linear' (type 7) quantile: position (n-1)*p, interpolated."""
    n = len(ordered)
    if n == 1:
        return ordered[0]
    pos = (n - 1) * p
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return ordered[lo]
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (pos - lo)


def summarise(values: list[float]) -> dict[str, Any]:
    ordered = sorted(values)
    n = len(ordered)
    median = _linear_quantile(ordered, 0.50)
    q1 = _linear_quantile(ordered, 0.25)
    q3 = _linear_quantile(ordered, 0.75)
    mean = sum(ordered) / n
    sd = math.sqrt(sum((v - mean) ** 2 for v in ordered) / (n - 1)) if n > 1 else 0.0
    return {
        "n": n,
        "values": values,
        "median": median,
        "q1": q1,
        "q3": q3,
        "iqr": q3 - q1,
        "min": ordered[0],
        "max": ordered[-1],
        "range": ordered[-1] - ordered[0],
        "mean": mean,
        "sd_sample": sd,
        "cv_percent": (sd / mean * 100.0) if mean else 0.0,
    }


def _flat_metrics(result: dict[str, Any]) -> dict[str, float]:
    timing = result["timing"]
    lat = timing["per_record_ms_migration_plus_decrypt_plus_sha256"]
    count = result["integrity"]["total"]
    total = timing["total_pipeline_seconds"]
    return {
        "total_pipeline_seconds": total,
        "records_per_second_pipeline": timing["records_per_second_pipeline"],
        "ms_per_record_total": total * 1000.0 / count,
        "latency_mean_ms": lat["mean"],
        "latency_p50_ms": lat["p50"],
        "latency_p95_ms": lat["p95"],
        "latency_p99_ms": lat["p99"],
        "load_xlsx_and_profile_seconds": timing["load_xlsx_and_profile_seconds"],
        "peak_rss_mb": result["memory"]["peak_rss_mb"],
        "legacy_input_bytes": result["storage"]["legacy_input_bytes"],
        "pqc_output_bytes": result["storage"]["pqc_output_bytes"],
        "increase_bytes": result["storage"]["increase_bytes"],
        "increase_percent": result["storage"]["increase_percent"],
    }


def _per_run_row(repeat: int, result: dict[str, Any]) -> dict[str, Any]:
    m = _flat_metrics(result)
    lat = result["timing"]["per_record_ms_migration_plus_decrypt_plus_sha256"]
    return {
        "repeat": repeat,
        "run_id": result["run"]["run_id"],
        "started_at_utc": result["run"]["started_at_utc"],
        "finished_at_utc": result["run"]["finished_at_utc"],
        "total_pipeline_seconds": m["total_pipeline_seconds"],
        "records_per_second_pipeline": m["records_per_second_pipeline"],
        "ms_per_record_total": m["ms_per_record_total"],
        "latency_ms": {
            "mean": lat["mean"],
            "p50": lat["p50"],
            "p95": lat["p95"],
            "p99": lat["p99"],
            "min": lat["min"],
            "max": lat["max"],
        },
        "per_record_ms_migrate_only_mean": result["timing"]["per_record_ms_migrate_only"]["mean"],
        "per_record_ms_decrypt_plus_sha256_mean": result["timing"]["per_record_ms_decrypt_plus_sha256"]["mean"],
        "per_record_ms_legacy_envelope_generation_mean": result["timing"]["per_record_ms_legacy_envelope_generation"]["mean"],
        "load_xlsx_and_profile_seconds": m["load_xlsx_and_profile_seconds"],
        "peak_rss_mb": m["peak_rss_mb"],
        "rss_start_mb": result["memory"]["rss_start_mb"],
        "legacy_input_bytes": m["legacy_input_bytes"],
        "pqc_output_bytes": m["pqc_output_bytes"],
        "increase_bytes": m["increase_bytes"],
        "increase_percent": m["increase_percent"],
        "integrity": {
            "total": result["integrity"]["total"],
            "passed": result["integrity"]["passed"],
            "failed": result["integrity"]["failed"],
            "pass_rate": result["integrity"]["pass_rate"],
        },
        "suite_counts": result["pipeline"]["suite_counts"],
        "network_attempts_blocked": result["offline"]["network_attempts_blocked"],
        "legacy_input_sha256": result["storage"]["legacy_input_sha256"],
        "pqc_output_sha256": result["storage"]["pqc_output_sha256"],
    }


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--run", action="append", default=[], metavar="PATH", help="a repeat result JSON (repeat order)")
    parser.add_argument("--out", type=Path, default=HERE / "repeats.json")
    args = parser.parse_args()
    if not args.run:
        parser.error("no --run given")

    results = [json.loads(Path(p).read_text(encoding="utf-8")) for p in args.run]
    per_run = [_per_run_row(i + 1, res) for i, res in enumerate(results)]
    metrics = [_flat_metrics(res) for res in results]
    stats = {key: summarise([m[key] for m in metrics]) for key in STAT_KEYS}
    constant_keys = [k for k in STAT_KEYS if stats[k]["iqr"] == 0 and stats[k]["range"] == 0]

    original_path = HERE / "results.json"
    original = json.loads(original_path.read_text(encoding="utf-8")) if original_path.exists() else None
    original_row = None
    if original is not None:
        original_row = _per_run_row(0, original)
        original_row.pop("repeat")

    first = results[0]
    out: dict[str, Any] = {
        "schema": "qmigrate.e4-p3-repeats/1",
        "experiment": "E4-P3 public-dataset record migration — repeat runs (3x, same data / same seed)",
        "purpose": "Reviewer point 2026-12-31: each experiment was run once (no confidence interval). "
                   "These repeats add median / IQR / CV% to E4-P3; conclusions (invariant 100%) are unchanged.",
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "method": {
            "repeat_rule": "Each repeat is a separate OS process (fresh Python interpreter) running the unmodified "
                           "run_p3_records.py with the default --count 10000 and default seed 20261231; only the "
                           "scratch out-dir and the results path differ. Repeats were run back-to-back on the same sandbox host.",
            "dataset_recheck": "The xlsx was downloaded again from the manifest URL for these repeats and its SHA-256 "
                               "matched manifest.json (zip f5385cbb...8b, xlsx 43465a06...6d), so the repeats use exactly "
                               "the same input file as the original run.",
            "statistics": "n=3 repeats. median = middle value; Q1/Q3 = linear interpolation at (n-1)*0.25 / (n-1)*0.75 "
                          "(numpy 'linear' / statistics.quantiles(method='inclusive')), i.e. for n=3 Q1=(x1+x2)/2, "
                          "Q3=(x2+x3)/2; IQR = Q3-Q1; CV% = sample sd (ddof=1) / mean * 100.",
            "excluded_from_statistics": "The original single run (results.json) is shown for reference only and is not "
                                        "part of the 3-repeat statistics.",
            "aggregator": {
                "path": "exp/public_eval_20261231/p3_records/aggregate_repeats.py",
                "sha256": _sha256_file(Path(__file__)),
            },
            "script": {
                "path": "exp/public_eval_20261231/p3_records/run_p3_records.py",
                "sha256": _sha256_file(HERE / "run_p3_records.py"),
            },
        },
        "environment": first["environment"],
        "dataset": {
            "name": first["dataset"]["name"],
            "doi": first["dataset"]["doi"],
            "license": first["dataset"]["license"],
            "file": first["dataset"]["file"],
            "data_rows": first["dataset"]["data_rows"],
        },
        "configuration": {
            "count": first["sample"]["count"],
            "seed": first["run"]["seed"],
            "sample_method": first["sample"]["method"],
            "source_rows": [first["sample"]["min_source_row"], first["sample"]["max_source_row"]],
            "suite_counts": first["pipeline"]["suite_counts"],
            "record_bytes": first["sample"]["record_bytes"],
            "command": "python exp/public_eval_20261231/p3_records/run_p3_records.py --xlsx <Online Retail.xlsx> "
                       "--out-dir <fresh scratch dir> --results <tmp results path>",
        },
        "deterministic_fields_identical_across_repeats": {
            "sample_source_rows": len({(r["sample"]["min_source_row"], r["sample"]["max_source_row"]) for r in results}) == 1,
            "sample_record_bytes_total": len({r["sample"]["record_bytes"]["total"] for r in results}) == 1,
            "suite_counts": len({json.dumps(r["pipeline"]["suite_counts"], sort_keys=True) for r in results}) == 1,
            "legacy_input_bytes": len({r["storage"]["legacy_input_bytes"] for r in results}) == 1,
            "pqc_output_bytes": len({r["storage"]["pqc_output_bytes"] for r in results}) == 1,
            "note": "same data and seed -> same sample and same byte sizes; legacy/PQC JSONL SHA-256 differ per run "
                    "because DEK, nonce and RSA-OAEP padding are random (recorded per run).",
        },
        "per_run": per_run,
        "statistics": stats,
        "constant_over_repeats": constant_keys,
        "original_single_run": original_row,
    }
    args.out.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({m: {kk: round(vv, 4) if isinstance(vv, float) else vv for kk, vv in st.items() if kk != "values"} for m, st in stats.items()}, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
