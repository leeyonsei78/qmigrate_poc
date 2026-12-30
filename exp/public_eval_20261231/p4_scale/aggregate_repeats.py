#!/usr/bin/env python3
"""E4-P4 — aggregate repeat runs into ``repeats.json``.

Each repeat is a full, independent invocation of ``bench_scale.py`` with the
same count, seed and configuration; only the scratch work directory and the
results path differ.  This script reads the per-run results JSON files and
writes one ``repeats.json`` that holds, for every count:

* the per-repeat metrics (total_seconds, records/s, ms/record, latency
  quantiles, peak RSS, storage bytes/increase, integrity),
* median / IQR / CV% over the repeats,
* the original single run (``results_<count>.json``) for reference (not part
  of the statistics).

Statistics definition (n = 3 repeats):
  median = middle of the sorted values (index 1 of 3)
  Q1, Q3 = linear interpolation at (n-1)*0.25 and (n-1)*0.75, i.e. for n = 3
           Q1 = (x1 + x2) / 2 and Q3 = (x2 + x3) / 2  (numpy 'linear' /
           ``statistics.quantiles(method="inclusive")``)
  IQR    = Q3 - Q1
  CV%    = sample standard deviation (ddof = 1) / mean * 100

Usage (from the repository root):

    python exp/public_eval_20261231/p4_scale/aggregate_repeats.py \
        --run 1000=<r1.json> --run 1000=<r2.json> --run 1000=<r3.json> \
        --run 10000=<r1.json> --run 10000=<r2.json> --run 10000=<r3.json> \
        --out exp/public_eval_20261231/p4_scale/repeats.json
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
import platform
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]

STAT_KEYS = (
    "total_seconds",
    "records_per_second",
    "ms_per_record_total",
    "latency_mean_ms",
    "latency_p50_ms",
    "latency_p95_ms",
    "latency_p99_ms",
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
    perf = result["performance"]
    lat = perf["latency_ms"]
    return {
        "total_seconds": perf["total_seconds"],
        "records_per_second": perf["records_per_second"],
        "ms_per_record_total": perf["ms_per_record_total"],
        "latency_mean_ms": lat["mean"],
        "latency_p50_ms": lat["p50"],
        "latency_p95_ms": lat["p95"],
        "latency_p99_ms": lat["p99"],
        "peak_rss_mb": result["memory"]["peak_rss_mb"],
        "legacy_input_bytes": result["storage"]["legacy_input_bytes"],
        "pqc_output_bytes": result["storage"]["pqc_output_bytes"],
        "increase_bytes": result["storage"]["increase_bytes"],
        "increase_percent": result["storage"]["increase_percent"],
    }


def _per_run_row(repeat: int, result: dict[str, Any]) -> dict[str, Any]:
    m = _flat_metrics(result)
    lat = result["performance"]["latency_ms"]
    return {
        "repeat": repeat,
        "run_id": result["run"]["run_id"],
        "started_at_utc": result["run"]["started_at_utc"],
        "finished_at_utc": result["run"]["finished_at_utc"],
        "total_seconds": m["total_seconds"],
        "records_per_second": m["records_per_second"],
        "ms_per_record_total": m["ms_per_record_total"],
        "latency_ms": {
            "mean": lat["mean"],
            "p50": lat["p50"],
            "p95": lat["p95"],
            "p99": lat["p99"],
            "min": lat["min"],
            "max": lat["max"],
        },
        "peak_rss_mb": m["peak_rss_mb"],
        "rss_start_mb": result["memory"]["rss_start_mb"],
        "legacy_input_bytes": m["legacy_input_bytes"],
        "pqc_output_bytes": m["pqc_output_bytes"],
        "increase_bytes": m["increase_bytes"],
        "increase_percent": m["increase_percent"],
        "integrity": {
            "total": result["integrity"]["total"],
            "sha256_matches": result["integrity"]["sha256_matches"],
            "sha256_mismatches": result["integrity"]["sha256_mismatches"],
            "sha256_match_rate": result["integrity"]["sha256_match_rate"],
        },
        "invocations": result["execution"]["invocations"],
        "network_attempts_blocked": result["offline"]["network_attempts_blocked"],
        "legacy_input_sha256": result["storage"]["legacy_input_sha256"],
        "pqc_output_sha256": result["storage"]["pqc_output_sha256"],
    }


def _original_row(result: dict[str, Any]) -> dict[str, Any]:
    row = _per_run_row(0, result)
    row.pop("repeat")
    return row


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--run", action="append", default=[], metavar="COUNT=PATH", help="a repeat result JSON for COUNT")
    parser.add_argument("--out", type=Path, default=HERE / "repeats.json")
    args = parser.parse_args()

    grouped: dict[int, list[Path]] = {}
    for spec in args.run:
        count_s, _, path_s = spec.partition("=")
        grouped.setdefault(int(count_s), []).append(Path(path_s))
    if not grouped:
        parser.error("no --run given")

    runs_block: dict[str, Any] = {}
    all_metrics: dict[str, dict[str, list[float]]] = {}
    for count in sorted(grouped):
        paths = grouped[count]
        results = [json.loads(p.read_text(encoding="utf-8")) for p in paths]
        for res in results:
            if res["records"]["total"] != count:
                raise ValueError(f"{res['run']['run_id']} has total {res['records']['total']} != {count}")
        per_run = [_per_run_row(i + 1, res) for i, res in enumerate(results)]
        metrics = [_flat_metrics(res) for res in results]
        stats = {key: summarise([m[key] for m in metrics]) for key in STAT_KEYS}
        constant_keys = [k for k in STAT_KEYS if stats[k]["iqr"] == 0 and stats[k]["range"] == 0]

        original_path = HERE / f"results_{count}.json"
        original = json.loads(original_path.read_text(encoding="utf-8")) if original_path.exists() else None
        sample = results[0]
        runs_block[str(count)] = {
            "count": count,
            "repeats": len(results),
            "configuration": {
                "seed": sample["run"]["seed"],
                "mode_split_rule": sample["records"]["mode_split_rule"],
                "mode_a": sample["records"]["mode_a"],
                "mode_b": sample["records"]["mode_b"],
                "suite_counts": sample["records"]["suite_counts"],
                "plaintext_min_bytes": sample["records"]["plaintext_min_bytes"],
                "plaintext_max_bytes": sample["records"]["plaintext_max_bytes"],
                "command": f"python exp/public_eval_20261231/p4_scale/bench_scale.py --count {count} --work-dir <fresh scratch dir> --results <tmp results path>",
            },
            "deterministic_fields_identical_across_repeats": {
                "plaintext_min_bytes": len({r["records"]["plaintext_min_bytes"] for r in results}) == 1,
                "plaintext_max_bytes": len({r["records"]["plaintext_max_bytes"] for r in results}) == 1,
                "mode_counts": len({(r["records"]["mode_a"], r["records"]["mode_b"]) for r in results}) == 1,
                "suite_counts": len({json.dumps(r["records"]["suite_counts"], sort_keys=True) for r in results}) == 1,
                "legacy_input_bytes": len({r["storage"]["legacy_input_bytes"] for r in results}) == 1,
                "pqc_output_bytes": len({r["storage"]["pqc_output_bytes"] for r in results}) == 1,
                "note": "same seed and same generator call order -> same record sequence and byte sizes; "
                        "legacy/PQC SHA-256 differ per run because DEK/nonce/RSA-OAEP padding are random",
            },
            "per_run": per_run,
            "statistics": stats,
            "constant_over_repeats": constant_keys,
            "original_single_run": _original_row(original) if original else None,
        }
        all_metrics[str(count)] = {k: [m[k] for m in metrics] for k in STAT_KEYS}

    # 100k: kept at the single original run (sandbox time limit) - carry it for reference.
    for count in (1000, 10000, 100000):
        key = str(count)
        if key not in runs_block:
            original_path = HERE / f"results_{count}.json"
            if original_path.exists():
                original = json.loads(original_path.read_text(encoding="utf-8"))
                runs_block[key] = {
                    "count": count,
                    "repeats": 0,
                    "note": "not repeated: kept at the single original run (see README '한계')",
                    "original_single_run": _original_row(original),
                }

    env = json.loads((HERE / "results_1000.json").read_text(encoding="utf-8"))["environment"]
    out: dict[str, Any] = {
        "schema": "qmigrate.e4-p4-repeats/1",
        "experiment": "E4-P4 scale curve — repeat runs (3x for count=1000 and count=10000; 100000 kept at 1 run)",
        "purpose": "Reviewer point 2026-12-31: each experiment was run once (no confidence interval). "
                   "These repeats add median / IQR / CV% to the E4-P4 scale curve; conclusions are unchanged.",
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "method": {
            "repeat_rule": "Each repeat is a separate OS process (fresh Python interpreter) running the unmodified "
                           "bench_scale.py with the same --count and the same seed (SEED=20261219); only the scratch "
                           "work dir and the results path differ. Repeats were run back-to-back on the same sandbox host.",
            "statistics": "n=3 repeats. median = middle value; Q1/Q3 = linear interpolation at (n-1)*0.25 / (n-1)*0.75 "
                          "(numpy 'linear' / statistics.quantiles(method='inclusive')), i.e. for n=3 Q1=(x1+x2)/2, "
                          "Q3=(x2+x3)/2; IQR = Q3-Q1; CV% = sample sd (ddof=1) / mean * 100.",
            "excluded_from_statistics": "The original single run (results_<count>.json) is shown for reference only and "
                                        "is not part of the 3-repeat statistics.",
            "aggregator": {
                "path": "exp/public_eval_20261231/p4_scale/aggregate_repeats.py",
                "sha256": _sha256_file(Path(__file__)),
            },
            "benchmark_script": {
                "path": "exp/public_eval_20261231/p4_scale/bench_scale.py",
                "sha256": _sha256_file(HERE / "bench_scale.py"),
            },
        },
        "environment": env,
        "runs": runs_block,
    }
    args.out.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: {m: {kk: round(vv, 4) if isinstance(vv, float) else vv for kk, vv in st.items() if kk != "values"} for m, st in v["statistics"].items()} for k, v in runs_block.items() if v.get("statistics")}, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
