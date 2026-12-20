#!/usr/bin/env python3
"""Aggregate repeated E1~E4 runs into a median / IQR summary JSON.

The zero-downtime runner (``run_zero_downtime_e1_e4.py``) writes one result JSON
per invocation.  Pre-submission reinforcement (manuscript Section 7.4) asks for
at least five full-profile runs reported as median and interquartile range
(IQR).  This helper reads N such result JSONs and emits a single summary file
(``pg_full_5x_summary.json`` by default when called by ``run_5x_pg.ps1``) with:

* per-round flattened metrics and hypothesis verdicts,
* per-metric statistics over the rounds: n, median, Q1, Q3, IQR, mean, min, max,
* verdict counts (true / false / null) and an overall pass summary,
* SHA-256 of each input JSON for provenance.

Statistics use the linear-interpolation percentile (NumPy's default / R type 7):
``pos = (n - 1) * p / 100``; ``Q1 = percentile(25)``, ``median = percentile(50)``,
``Q3 = percentile(75)`` and ``IQR = Q3 - Q1``.  For n = 5, Q1/Q3 are the 2nd and
4th sorted values.

Usage (from ``poc/``)::

    python scripts/summarize_repeats.py \
        --inputs out/zero_downtime/repeats/pg_full_5x_round*_seed*.json \
        --out out/zero_downtime/repeats/pg_full_5x_summary.json --expected 5

    python scripts/summarize_repeats.py \
        --input-dir out/zero_downtime/repeats \
        --out out/zero_downtime/repeats/pg_full_5x_summary.json --expected 5 --strict

Exit codes: 0 = summary written; 1 = no valid input / I/O error;
3 = ``--strict`` and the rounds are incomplete or a round failed (summary is
still written so the partial result can be inspected).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Sequence

SCHEMA = "qmigrate-zero-downtime-q1/repeat-summary/1"

# ---------------------------------------------------------------------------
# Metric extraction specification: key -> dotted path inside a result JSON.
# Values that are absent (for example SoftHSM2 metrics on a host without the
# token) are recorded as None and excluded from the statistics (n < rounds).
# ---------------------------------------------------------------------------
SCENARIO_TAGS = ("crash_25", "crash_50", "crash_75", "hsm_timeout_50")

METRIC_PATHS: dict[str, tuple[str, ...]] = {
    # --- E1: concurrent workload + online migration -------------------------
    "e1.total_ops": ("experiments", "E1", "workload", "total_ops"),
    "e1.reads": ("experiments", "E1", "workload", "reads"),
    "e1.writes": ("experiments", "E1", "workload", "writes"),
    "e1.errors": ("experiments", "E1", "workload", "errors"),
    "e1.error_rate": ("experiments", "E1", "workload", "error_rate"),
    "e1.tps": ("experiments", "E1", "workload", "tps"),
    "e1.window_s": ("experiments", "E1", "workload", "window_s"),
    "e1.committed_writes": ("experiments", "E1", "workload", "committed_writes"),
    "e1.latency_mean_ms": ("experiments", "E1", "workload", "latency_ms", "mean_ms"),
    "e1.latency_p50_ms": ("experiments", "E1", "workload", "latency_ms", "p50_ms"),
    "e1.latency_p95_ms": ("experiments", "E1", "workload", "latency_ms", "p95_ms"),
    "e1.latency_p99_ms": ("experiments", "E1", "workload", "latency_ms", "p99_ms"),
    "e1.latency_max_ms": ("experiments", "E1", "workload", "latency_ms", "max_ms"),
    "e1.s0_ops": ("experiments", "E1", "workload", "per_phase", "S0", "ops"),
    "e1.s0_p50_ms": ("experiments", "E1", "workload", "per_phase", "S0", "latency_ms", "p50_ms"),
    "e1.s0_p95_ms": ("experiments", "E1", "workload", "per_phase", "S0", "latency_ms", "p95_ms"),
    "e1.s0_p99_ms": ("experiments", "E1", "workload", "per_phase", "S0", "latency_ms", "p99_ms"),
    "e1.s1_p95_ms": ("experiments", "E1", "workload", "per_phase", "S1", "latency_ms", "p95_ms"),
    "e1.s2_ops": ("experiments", "E1", "workload", "per_phase", "S2", "ops"),
    "e1.s2_reads": ("experiments", "E1", "workload", "per_phase", "S2", "reads"),
    "e1.s2_writes": ("experiments", "E1", "workload", "per_phase", "S2", "writes"),
    "e1.s2_p50_ms": ("experiments", "E1", "workload", "per_phase", "S2", "latency_ms", "p50_ms"),
    "e1.s2_p95_ms": ("experiments", "E1", "workload", "per_phase", "S2", "latency_ms", "p95_ms"),
    "e1.s2_p99_ms": ("experiments", "E1", "workload", "per_phase", "S2", "latency_ms", "p99_ms"),
    "e1.s2_max_ms": ("experiments", "E1", "workload", "per_phase", "S2", "latency_ms", "max_ms"),
    "e1.s3_unsealed_p95_ms": (
        "experiments", "E1", "workload", "per_phase", "S3-unsealed", "latency_ms", "p95_ms",
    ),
    "e1.s3_sealed_p95_ms": (
        "experiments", "E1", "workload", "per_phase", "S3-sealed", "latency_ms", "p95_ms",
    ),
    "e1.s4_p95_ms": ("experiments", "E1", "workload", "per_phase", "S4", "latency_ms", "p95_ms"),
    "e1.h1_ratio_s2_over_s0_p95": ("experiments", "E1", "h1", "ratio_S2_over_S0_p95"),
    "e1.h1_ratio_s2_over_s0_p99": ("experiments", "E1", "h1", "ratio_S2_over_S0_p99"),
    "e1.h1_limit_s2_p95_ms": ("experiments", "E1", "h1", "limit_S2_p95_ms"),
    "e1.h1_limit_s2_p99_ms": ("experiments", "E1", "h1", "limit_S2_p99_ms"),
    "e1.init_ms": ("experiments", "E1", "init_ms"),
    "e1.phase_s1_transition_ms": ("experiments", "E1", "phase_timings_ms", "S1_transition_ms"),
    "e1.phase_s2_transition_ms": ("experiments", "E1", "phase_timings_ms", "S2_transition_ms"),
    "e1.phase_s2_backfill_ms": ("experiments", "E1", "phase_timings_ms", "S2_backfill_ms"),
    "e1.phase_s3_transition_ms": ("experiments", "E1", "phase_timings_ms", "S3_transition_ms"),
    "e1.phase_s3_seal_ms": ("experiments", "E1", "phase_timings_ms", "S3_seal_ms"),
    "e1.phase_s4_transition_ms": ("experiments", "E1", "phase_timings_ms", "S4_transition_ms"),
    "e1.backfill_done": ("experiments", "E1", "backfill", "backfill_done"),
    "e1.backfill_total": ("experiments", "E1", "backfill", "backfill_total"),
    "e1.backfill_processed": ("experiments", "E1", "backfill", "processed_this_run"),
    "e1.backfill_skipped_concurrent_updates": (
        "experiments", "E1", "backfill", "skipped_concurrent_updates",
    ),
    "e1.backfill_pending": ("experiments", "E1", "backfill", "backfill_pending"),
    "e1.backfill_verify_fail": ("experiments", "E1", "backfill", "verify_fail"),
    "e1.backfill_elapsed_ms": ("experiments", "E1", "backfill", "elapsed_ms"),
    "e1.backfill_records_per_sec": ("experiments", "E1", "backfill", "records_per_sec"),
    "e1.verify_s2_total": ("experiments", "E1", "verify_S2_dual", "total"),
    "e1.verify_s2_sha256_match": ("experiments", "E1", "verify_S2_dual", "sha256_match"),
    "e1.verify_s2_elapsed_ms": ("experiments", "E1", "verify_S2_dual", "elapsed_ms"),
    "e1.verify_s3_total": ("experiments", "E1", "verify_S3_pqc_primary", "total"),
    "e1.verify_s3_sha256_match": ("experiments", "E1", "verify_S3_pqc_primary", "sha256_match"),
    "e1.verify_s3_elapsed_ms": ("experiments", "E1", "verify_S3_pqc_primary", "elapsed_ms"),
    "e1.final_verify_total": ("experiments", "E1", "final_verify_S4", "total"),
    "e1.final_verify_sha256_match": ("experiments", "E1", "final_verify_S4", "sha256_match"),
    "e1.final_verify_mismatch_count": ("experiments", "E1", "final_verify_S4", "mismatch_count"),
    "e1.final_verify_error_count": ("experiments", "E1", "final_verify_S4", "error_count"),
    "e1.final_verify_elapsed_ms": ("experiments", "E1", "final_verify_S4", "elapsed_ms"),
    # --- E2: fault injection and automatic rollback -------------------------
    "e2.scenarios_run": ("experiments", "E2", "summary", "scenarios_run"),
    "e2.max_rpo_lost_records": ("experiments", "E2", "summary", "max_rpo_lost_records"),
    "e2.min_rpo_lost_records": ("experiments", "E2", "summary", "min_rpo_lost_records"),
    "e2.max_rto_ms": ("experiments", "E2", "summary", "max_rto_ms"),
    "e2.mean_rto_ms": ("experiments", "E2", "summary", "mean_rto_ms"),
    "e2.max_rollback_ms": ("experiments", "E2", "summary", "max_rollback_ms"),
    # --- E3: HSM vs software ML-KEM-768 -------------------------------------
    "e3.sw_wrap_p50_us": ("experiments", "E3", "sw", "mlkem768_keyops", "wrap", "p50_us"),
    "e3.sw_wrap_p95_us": ("experiments", "E3", "sw", "mlkem768_keyops", "wrap", "p95_us"),
    "e3.sw_unwrap_p50_us": ("experiments", "E3", "sw", "mlkem768_keyops", "unwrap", "p50_us"),
    "e3.sw_unwrap_p95_us": ("experiments", "E3", "sw", "mlkem768_keyops", "unwrap", "p95_us"),
    "e3.sw_combined_ops_per_s": ("experiments", "E3", "sw", "mlkem768_keyops", "combined_ops_per_s"),
    "e3.sw_keystore_create_ms": ("experiments", "E3", "sw", "mlkem768_keyops", "keystore_create_ms"),
    "e3.sw_mini_backfill_records_per_sec": (
        "experiments", "E3", "sw", "mini_backfill", "records_per_sec",
    ),
    "e3.hsm_unlock_p50_us": ("experiments", "E3", "softhsm2", "keystore_unlock", "p50_us"),
    "e3.hsm_unlock_p95_us": ("experiments", "E3", "softhsm2", "keystore_unlock", "p95_us"),
    "e3.hsm_sealed_wrap_p50_us": (
        "experiments", "E3", "softhsm2", "mlkem768_keyops", "wrap", "p50_us",
    ),
    "e3.hsm_sealed_unwrap_p50_us": (
        "experiments", "E3", "softhsm2", "mlkem768_keyops", "unwrap", "p50_us",
    ),
    "e3.hsm_sealed_combined_ops_per_s": (
        "experiments", "E3", "softhsm2", "mlkem768_keyops", "combined_ops_per_s",
    ),
    "e3.hsm_token_aes_gcm_round_trip_p50_us": (
        "experiments", "E3", "softhsm2", "token_aes_gcm", "combined_op_us", "p50_us",
    ),
    "e3.hsm_mini_backfill_records_per_sec": (
        "experiments", "E3", "softhsm2", "mini_backfill", "records_per_sec",
    ),
    "e3.h3_observed_ratio": ("experiments", "E3", "h3", "observed_ratio"),
    "e3.h3_threshold_ratio": ("experiments", "E3", "h3", "threshold_ratio"),
    # --- E4: bounded model check + guard ablation ---------------------------
    "e4.states_explored": ("experiments", "E4", "states_explored"),
    "e4.transitions_explored": ("experiments", "E4", "transitions_explored"),
    "e4.max_depth": ("experiments", "E4", "max_depth"),
    "e4.unreadable_states": ("experiments", "E4", "unreadable_states"),
    "e4.invariant_violations": ("experiments", "E4", "invariant_violations"),
    "e4.blocked_transitions_total": ("experiments", "E4", "blocked_transitions_total"),
    "e4.sealed_states": ("experiments", "E4", "sealed_states"),
    "e4.absorbing_shred_states": ("experiments", "E4", "absorbing_shred_states"),
    "e4.ablation_unreadable_states": ("experiments", "E4", "ablation", "unreadable_states"),
    "e4.ablation_invariant_violations": ("experiments", "E4", "ablation", "invariant_violations"),
    "e4.elapsed_ms": ("experiments", "E4", "elapsed_ms"),
}

# Flat metrics extracted from each E2 scenario entry (matched by ``tag``).
for _tag in SCENARIO_TAGS:
    METRIC_PATHS[f"e2.{_tag}.rto_ms"] = ("scenario", _tag, "rto_ms")
    METRIC_PATHS[f"e2.{_tag}.rollback_ms"] = ("scenario", _tag, "rollback_ms")
    METRIC_PATHS[f"e2.{_tag}.fault_detection_ms"] = ("scenario", _tag, "fault_detection_ms")
    METRIC_PATHS[f"e2.{_tag}.rpo_lost_records"] = ("scenario", _tag, "rpo_lost_records")
    METRIC_PATHS[f"e2.{_tag}.verify_total"] = ("scenario", _tag, "verification", "total")
    METRIC_PATHS[f"e2.{_tag}.verify_sha256_match"] = (
        "scenario", _tag, "verification", "sha256_match",
    )

# Human-readable source path per metric (for provenance in the summary).
SOURCE_PATHS: dict[str, str] = {
    key: ".".join(path) for key, path in METRIC_PATHS.items() if path[0] != "scenario"
}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _get_path(obj: Any, path: Sequence[str], default: Any = None) -> Any:
    cur = obj
    for part in path:
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return default
    return cur


def _number(value: Any) -> float | int | None:
    """Return ints as ints and floats as floats; reject bools and non-numbers."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            return None
        return value
    return None


def percentile(values: Sequence[float], p: float) -> float:
    """Linear-interpolation percentile (NumPy default / R type 7)."""
    if not values:
        raise ValueError("percentile() of empty sequence")
    s = sorted(float(v) for v in values)
    if len(s) == 1:
        return s[0]
    pos = (len(s) - 1) * (float(p) / 100.0)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return s[lo]
    frac = pos - lo
    return s[lo] + (s[hi] - s[lo]) * frac


def _round(value: float | None, digits: int = 6) -> float | None:
    if value is None:
        return None
    return round(float(value), digits)


def summarize_values(values: Iterable[Any]) -> dict[str, Any]:
    """Statistics over the non-null numeric values across rounds."""
    vals = list(values)
    nums: list[float] = []
    nulls = 0
    for v in vals:
        n = _number(v)
        if n is None:
            nulls += 1
        else:
            nums.append(float(n))
    if not nums:
        return {
            "n": 0,
            "nulls": nulls,
            "median": None,
            "q1": None,
            "q3": None,
            "iqr": None,
            "mean": None,
            "min": None,
            "max": None,
            "values": [_number(v) for v in vals],
        }
    q1 = percentile(nums, 25.0)
    med = percentile(nums, 50.0)
    q3 = percentile(nums, 75.0)
    return {
        "n": len(nums),
        "nulls": nulls,
        "median": _round(med),
        "q1": _round(q1),
        "q3": _round(q3),
        "iqr": _round(q3 - q1),
        "mean": _round(sum(nums) / len(nums)),
        "min": _round(min(nums)),
        "max": _round(max(nums)),
        "values": [_number(v) for v in vals],
    }


def _parse_iso(ts: Any) -> datetime | None:
    if not isinstance(ts, str) or not ts:
        return None
    try:
        return datetime.fromisoformat(ts)
    except ValueError:
        return None


def _duration_s(started: Any, finished: Any) -> float | None:
    a, b = _parse_iso(started), _parse_iso(finished)
    if a is None or b is None:
        return None
    try:
        return round((b - a).total_seconds(), 3)
    except TypeError:  # naive vs aware mismatch
        return None


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Per-round extraction
# ---------------------------------------------------------------------------
def _scenario_index(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    scenarios = _get_path(result, ("experiments", "E2", "scenarios"), default=[]) or []
    for sc in scenarios:
        if isinstance(sc, dict) and isinstance(sc.get("tag"), str):
            out[sc["tag"]] = sc
    return out


def extract_round(result: dict[str, Any], name: str = "") -> dict[str, Any]:
    """Flatten one result JSON into ``{"meta", "metrics", "verdicts"}``."""
    if not isinstance(result, dict):
        raise ValueError(f"result JSON is not an object: {name or '<memory>'}")
    exp = result.get("experiments")
    if not isinstance(exp, dict) or not exp:
        raise ValueError(f"result JSON has no 'experiments' section: {name or '<memory>'}")

    meta = result.get("meta") if isinstance(result.get("meta"), dict) else {}
    scen = _scenario_index(result)

    metrics: dict[str, Any] = {}
    for key, path in METRIC_PATHS.items():
        if path[0] == "scenario":
            tag = path[1]
            sub = scen.get(tag)
            metrics[key] = _number(_get_path(sub, path[2:])) if sub else None
        else:
            metrics[key] = _number(_get_path(result, path))

    e1 = exp.get("E1") if isinstance(exp.get("E1"), dict) else {}
    e2 = exp.get("E2") if isinstance(exp.get("E2"), dict) else {}
    e3 = exp.get("E3") if isinstance(exp.get("E3"), dict) else {}
    e4 = exp.get("E4") if isinstance(exp.get("E4"), dict) else {}

    def _b(v: Any) -> bool | None:
        return v if isinstance(v, bool) else None

    verdicts: dict[str, Any] = {
        "E1_passed": _b(e1.get("passed")),
        "H1_accepted": _b(_get_path(e1, ("h1", "accepted"))),
        "E2_all_passed": _b(_get_path(e2, ("summary", "all_passed"))),
        "H2_accepted": _b(_get_path(e2, ("h2", "accepted"))),
        "H3_accepted": _b(_get_path(e3, ("h3", "accepted"))),
        "softhsm2_available": _b(_get_path(e3, ("softhsm2", "available"))),
        "E4_all_edges_covered": _b(e4.get("all_edges_covered")),
    }
    e4_result = e4.get("result")
    verdicts["E4_result"] = e4_result if isinstance(e4_result, str) else None
    verdicts["H4_accepted"] = (
        None
        if e4_result is None
        else bool(
            e4_result == "PASS"
            and _get_path(e4, ("unreadable_states",)) == 0
            and _get_path(e4, ("invariant_violations",)) == 0
            and _get_path(e4, ("all_edges_covered",)) is True
            and (_get_path(e4, ("ablation", "unreadable_states"), default=0) or 0) > 0
        )
    )
    for tag in SCENARIO_TAGS:
        sub = scen.get(tag)
        verdicts[f"E2_{tag}_passed"] = _b(sub.get("passed")) if sub else None

    # A round is "ok" when every executed experiment reports its pre-registered
    # pass state (E3 is a measurement experiment and may legitimately have
    # H3 rejected or null, so it does not gate the round).
    checks: list[bool] = []
    if e1:
        checks.append(e1.get("passed") is True)
    if e2:
        checks.append(_get_path(e2, ("summary", "all_passed")) is True)
    if e4:
        checks.append(e4_result == "PASS")
    verdicts["round_ok"] = all(checks) if checks else None

    missing = [name for name in ("E1", "E2", "E3", "E4") if not exp.get(name)]
    seed = meta.get("seed")
    return {
        "input": name,
        "meta": {
            "seed": seed if isinstance(seed, int) and not isinstance(seed, bool) else None,
            "profile": meta.get("profile"),
            "backend": meta.get("backend"),
            "platform": meta.get("platform"),
            "machine": meta.get("machine"),
            "cpu_count": meta.get("cpu_count"),
            "python": meta.get("python"),
            "cryptography": meta.get("cryptography"),
            "seed_header": seed,
            "started_at": meta.get("started_at"),
            "finished_at": meta.get("finished_at"),
            "duration_s": _duration_s(meta.get("started_at"), meta.get("finished_at")),
        },
        "missing_sections": missing,
        "metrics": metrics,
        "verdicts": verdicts,
    }


# ---------------------------------------------------------------------------
# Summary assembly
# ---------------------------------------------------------------------------
def _count_verdicts(values: Sequence[Any]) -> dict[str, Any]:
    t = sum(1 for v in values if v is True)
    f = sum(1 for v in values if v is False)
    n = sum(1 for v in values if v is None)
    return {"true": t, "false": f, "null": n, "all_true": bool(f == 0 and n == 0 and t > 0)}


def build_summary(
    results: Sequence[dict[str, Any]],
    input_names: Sequence[str] | None = None,
    input_paths: Sequence[Path | None] | None = None,
    expected: int | None = None,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Build the repeat-summary dict from already-parsed result JSON objects."""
    names = list(input_names) if input_names is not None else [
        f"round{i + 1}.json" for i in range(len(results))
    ]
    paths: list[Path | None] = (
        list(input_paths) if input_paths is not None else [None] * len(results)
    )
    extracted = [extract_round(r, names[i]) for i, r in enumerate(results)]

    # Sort rounds by seed (reproducible runs 42..46), then by file name.
    def _sort_key(item: tuple[int, dict[str, Any]]) -> tuple[int, int, str]:
        idx, ext = item
        seed = ext["meta"].get("seed")
        if isinstance(seed, int):
            return (0, seed, names[idx])
        return (1, idx, names[idx])

    order = [idx for idx, _ in sorted(enumerate(extracted), key=_sort_key)]
    rounds: list[dict[str, Any]] = []
    inputs: list[dict[str, Any]] = []
    for pos, idx in enumerate(order, start=1):
        ext = extracted[idx]
        p = paths[idx]
        inputs.append(
            {
                "round": pos,
                "path": str(p) if p is not None else names[idx],
                "name": names[idx],
                "sha256": _sha256_file(p) if p is not None and p.is_file() else None,
                "bytes": p.stat().st_size if p is not None and p.is_file() else None,
                "seed": ext["meta"].get("seed"),
                "started_at": ext["meta"].get("started_at"),
                "finished_at": ext["meta"].get("finished_at"),
            }
        )
        rounds.append(
            {
                "round": pos,
                "input": names[idx],
                "seed": ext["meta"].get("seed"),
                "meta": ext["meta"],
                "missing_sections": ext["missing_sections"],
                "verdicts": ext["verdicts"],
                "metrics": ext["metrics"],
            }
        )

    metrics_stats: dict[str, Any] = {}
    for key in METRIC_PATHS:
        metrics_stats[key] = summarize_values(r["metrics"].get(key) for r in rounds)

    verdict_names = ["E1_passed", "H1_accepted", "E2_all_passed", "H2_accepted",
                     "H3_accepted", "softhsm2_available", "E4_result", "E4_all_edges_covered",
                     "H4_accepted", "round_ok"]
    verdict_names += [f"E2_{tag}_passed" for tag in SCENARIO_TAGS]
    verdict_counts: dict[str, Any] = {}
    for vname in verdict_names:
        vals = [r["verdicts"].get(vname) for r in rounds]
        if vname == "E4_result":
            counts = _count_verdicts([True if v == "PASS" else (None if v is None else False) for v in vals])
            verdict_counts["E4_result_PASS"] = counts
        else:
            verdict_counts[vname] = _count_verdicts(vals)

    round_ok = [r["verdicts"].get("round_ok") for r in rounds]
    passed = sum(1 for v in round_ok if v is True)
    failed = sum(1 for v in round_ok if v is False)
    unknown = sum(1 for v in round_ok if v is None)

    n_rounds = len(rounds)
    return {
        "schema": SCHEMA,
        "title": "Repeated full-profile E1~E4 runs: per-round metrics and median / IQR summary",
        "generated_at": generated_at or datetime.now().astimezone().isoformat(timespec="seconds"),
        "aggregation": {
            "statistic_method": (
                "linear-interpolation percentile (NumPy default / R type 7): "
                "pos=(n-1)*p/100; Q1=p25, median=p50, Q3=p75, IQR=Q3-Q1"
            ),
            "n_rounds": n_rounds,
            "expected_rounds": expected,
            "rounds_complete": (expected is None) or (n_rounds == expected),
            "seeds": [r["seed"] for r in rounds],
            "null_handling": "missing/non-numeric values are excluded from statistics (nulls counted per metric)",
        },
        "pass_summary": {
            "rounds_passed": passed,
            "rounds_failed": failed,
            "rounds_unknown": unknown,
            "all_rounds_passed": bool(n_rounds > 0 and failed == 0 and unknown == 0),
        },
        "verdicts": verdict_counts,
        "inputs": inputs,
        "rounds": rounds,
        "metric_sources": SOURCE_PATHS,
        "metrics": metrics_stats,
    }


def collect_input_paths(
    inputs: Sequence[str] | None,
    input_dir: str | None,
    pattern: str,
) -> list[Path]:
    found: list[Path] = []
    if inputs:
        for item in inputs:
            p = Path(item)
            if p.is_dir():
                found.extend(sorted(q for q in p.glob(pattern) if q.is_file()))
            else:
                found.append(p)
    if input_dir:
        base = Path(input_dir)
        if not base.is_dir():
            raise FileNotFoundError(f"input directory not found: {base}")
        found.extend(sorted(q for q in base.glob(pattern) if q.is_file()))
    # De-duplicate while preserving discovery order.
    seen: set[str] = set()
    unique: list[Path] = []
    for p in found:
        key = str(p.resolve()) if p.exists() else str(p)
        if key not in seen:
            seen.add(key)
            unique.append(p)
    return unique


def summarize_files(
    paths: Sequence[Path],
    out_path: Path | None = None,
    expected: int | None = None,
    pattern: str = "*.json",
) -> dict[str, Any]:
    """Load result JSON files, build the summary and optionally write it."""
    selected: list[Path] = []
    for p in paths:
        if p.is_dir():
            selected.extend(sorted(q for q in p.glob(pattern) if q.is_file()))
        else:
            selected.append(p)
    if not selected:
        raise FileNotFoundError("no input result JSON files matched")
    results: list[dict[str, Any]] = []
    names: list[str] = []
    real_paths: list[Path] = []
    for p in selected:
        if not p.is_file():
            raise FileNotFoundError(f"input result JSON not found: {p}")
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON in {p}: {exc}") from exc
        results.append(data)
        names.append(p.name)
        real_paths.append(p)
    summary = build_summary(results, input_names=names, input_paths=real_paths, expected=expected)
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        summary["_written_to"] = str(out_path)
    return summary


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
_PRINT_ORDER = [
    ("e1.total_ops", "E1 total ops", ""),
    ("e1.errors", "E1 errors", ""),
    ("e1.error_rate", "E1 error rate", ""),
    ("e1.tps", "E1 TPS", ""),
    ("e1.latency_p95_ms", "E1 overall p95 (ms)", ""),
    ("e1.s0_p95_ms", "E1 S0 p95 (ms)", ""),
    ("e1.s2_p95_ms", "E1 S2 p95 (ms)", ""),
    ("e1.s2_p99_ms", "E1 S2 p99 (ms)", ""),
    ("e1.h1_ratio_s2_over_s0_p95", "E1 H1 p95 ratio (S2/S0)", ""),
    ("e1.backfill_records_per_sec", "E1 backfill (rec/s)", ""),
    ("e1.final_verify_sha256_match", "E1 final SHA-256 matches", ""),
    ("e2.max_rto_ms", "E2 max RTO (ms)", ""),
    ("e2.mean_rto_ms", "E2 mean RTO (ms)", ""),
    ("e2.max_rollback_ms", "E2 max rollback-only (ms)", ""),
    ("e2.max_rpo_lost_records", "E2 max RPO lost", ""),
    ("e3.sw_wrap_p50_us", "E3 SW ML-KEM wrap p50 (us)", ""),
    ("e3.hsm_unlock_p50_us", "E3 SoftHSM2 unlock p50 (us)", ""),
    ("e3.h3_observed_ratio", "E3 H3 observed ratio", ""),
    ("e4.states_explored", "E4 states explored", ""),
    ("e4.unreadable_states", "E4 unreadable states", ""),
    ("e4.ablation_unreadable_states", "E4 ablation unreadable", ""),
]


def _fmt(v: Any) -> str:
    if v is None:
        return "n/a"
    if isinstance(v, float):
        return f"{v:.6g}"
    return str(v)


def print_summary(summary: dict[str, Any], out_path: Path | None = None) -> None:
    agg = summary["aggregation"]
    ps = summary["pass_summary"]
    print("=" * 78)
    print("반복 실행 요약 — 중앙값 / IQR")
    print("=" * 78)
    print(
        f"라운드: n={agg['n_rounds']} (expected={agg['expected_rounds']}, "
        f"complete={agg['rounds_complete']}) · seeds={agg['seeds']}"
    )
    print(f"통과 라운드: {ps['rounds_passed']} / 실패 {ps['rounds_failed']} / 판정불가 {ps['rounds_unknown']}")
    print("-" * 78)
    print(f"{'metric':34s} {'median':>11s} {'Q1':>11s} {'Q3':>11s} {'IQR':>11s} {'n':>3s}")
    for key, label, _ in _PRINT_ORDER:
        st = summary["metrics"].get(key)
        if not st:
            continue
        print(
            f"{label:34s} {_fmt(st['median']):>11s} {_fmt(st['q1']):>11s} "
            f"{_fmt(st['q3']):>11s} {_fmt(st['iqr']):>11s} {st['n']:>3d}"
        )
    print("-" * 78)
    vc = summary["verdicts"]
    parts = []
    for name in ("H1_accepted", "H2_accepted", "H3_accepted", "H4_accepted", "E4_result_PASS"):
        c = vc.get(name)
        if c:
            parts.append(f"{name}={c['true']}/{agg['n_rounds']}")
    print("판정: " + " · ".join(parts))
    if out_path is not None:
        print(f"요약 JSON: {out_path}")
    print("=" * 78)


def _strict_ok(summary: dict[str, Any]) -> bool:
    return bool(summary["aggregation"]["rounds_complete"] and summary["pass_summary"]["all_rounds_passed"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Summarize repeated E1~E4 result JSONs (median / IQR) into one JSON."
    )
    parser.add_argument("--inputs", nargs="+", default=None,
                        help="result JSON files (or directories) to aggregate")
    parser.add_argument("--input-dir", default=None,
                        help="directory searched for result JSON files")
    parser.add_argument("--pattern", default="*.json",
                        help="glob used for directories / --input-dir (default: *.json)")
    parser.add_argument("--out", default=None,
                        help="summary JSON output path (default: <dir of first input>/repeat_summary.json)")
    parser.add_argument("--expected", type=int, default=None,
                        help="expected number of rounds (e.g. 5); mismatch is reported in the summary")
    parser.add_argument("--strict", action="store_true",
                        help="exit 3 if rounds are incomplete or any round failed (summary is still written)")
    args = parser.parse_args(argv)

    try:
        paths = collect_input_paths(args.inputs, args.input_dir, args.pattern)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    # Never feed a previous summary file back into the aggregation.
    paths = [
        p for p in paths
        if not (p.is_file() and p.name.endswith("_summary.json"))
    ]
    if not paths:
        print("error: no input result JSON files matched", file=sys.stderr)
        return 1

    out_path = Path(args.out) if args.out else paths[0].parent / "repeat_summary.json"
    try:
        summary = summarize_files(paths, out_path=out_path, expected=args.expected, pattern=args.pattern)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    _written = summary.pop("_written_to", None)
    print_summary(summary, out_path=out_path)
    if args.strict and not _strict_ok(summary):
        print("strict: 반복 라운드가 불완전하거나 일부 라운드가 실패했습니다.", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
