"""Tests for scripts/summarize_repeats.py (median / IQR repeat-run aggregator).

Uses the committed full-profile (PostgreSQL 16) and baseline smoke
(Linux SQLite WAL) result JSONs as real inputs, plus synthetic perturbed copies
to exercise five-round median/IQR statistics and the CLI.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path

import pytest

POC_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = POC_DIR.parent
SCRIPT_PATH = POC_DIR / "scripts" / "summarize_repeats.py"
PG_FULL = REPO_ROOT / "paper" / "zero_downtime_q1" / "pg_full_results.json"
SMOKE = REPO_ROOT / "paper" / "zero_downtime_q1" / "baseline_smoke_results.json"


def _load_module():
    spec = importlib.util.spec_from_file_location("summarize_repeats", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


sr = _load_module()


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Pure statistics
# ---------------------------------------------------------------------------
def test_percentile_linear_interpolation():
    vals = [1.0, 2.0, 3.0, 4.0, 5.0]
    assert sr.percentile(vals, 50) == pytest.approx(3.0)
    assert sr.percentile(vals, 25) == pytest.approx(2.0)
    assert sr.percentile(vals, 75) == pytest.approx(4.0)
    # n = 4 uses linear interpolation between order statistics (type 7)
    vals4 = [10.0, 20.0, 30.0, 40.0]
    assert sr.percentile(vals4, 25) == pytest.approx(17.5)
    assert sr.percentile(vals4, 75) == pytest.approx(32.5)
    # n = 1
    assert sr.percentile([7.5], 25) == pytest.approx(7.5)
    assert sr.percentile([7.5], 75) == pytest.approx(7.5)


def test_summarize_values_median_iqr_and_nulls():
    st = sr.summarize_values([9.0, 10.0, 11.0, 12.0, 100.0])
    assert st["n"] == 5
    assert st["median"] == pytest.approx(11.0)
    assert st["q1"] == pytest.approx(10.0)
    assert st["q3"] == pytest.approx(12.0)
    assert st["iqr"] == pytest.approx(2.0)
    assert st["min"] == pytest.approx(9.0)
    assert st["max"] == pytest.approx(100.0)
    assert st["mean"] == pytest.approx(28.4)

    single = sr.summarize_values([5.5])
    assert single["median"] == single["q1"] == single["q3"] == pytest.approx(5.5)
    assert single["iqr"] == pytest.approx(0.0)

    with_null = sr.summarize_values([1.0, None, 3.0])
    assert with_null["n"] == 2
    assert with_null["nulls"] == 1
    assert with_null["median"] == pytest.approx(2.0)

    empty = sr.summarize_values([None, None])
    assert empty["n"] == 0
    assert empty["median"] is None
    assert empty["iqr"] is None


# ---------------------------------------------------------------------------
# Real committed result JSONs
# ---------------------------------------------------------------------------
def test_single_pg_full_run_extraction():
    data = _load(PG_FULL)
    summary = sr.build_summary([data], input_names=[PG_FULL.name], expected=1)

    assert summary["schema"] == sr.SCHEMA
    assert summary["aggregation"]["n_rounds"] == 1
    assert summary["aggregation"]["rounds_complete"] is True
    assert summary["metrics"]["e1.total_ops"]["median"] == 150640
    assert summary["metrics"]["e1.errors"]["median"] == 0
    assert summary["metrics"]["e1.s2_p95_ms"]["median"] == pytest.approx(10.0993)
    assert summary["metrics"]["e1.s0_p95_ms"]["median"] == pytest.approx(6.4651)
    assert summary["metrics"]["e1.h1_ratio_s2_over_s0_p95"]["median"] == pytest.approx(1.562)
    assert summary["metrics"]["e1.s2_p95_ms"]["iqr"] == pytest.approx(0.0)
    assert summary["metrics"]["e1.final_verify_sha256_match"]["median"] == 9641
    assert summary["metrics"]["e1.backfill_records_per_sec"]["median"] == pytest.approx(88.37)
    assert summary["metrics"]["e2.max_rto_ms"]["median"] == pytest.approx(793.534)
    assert summary["metrics"]["e2.crash_50.rto_ms"]["median"] == pytest.approx(793.534)
    assert summary["metrics"]["e2.hsm_timeout_50.rto_ms"]["median"] == pytest.approx(730.384)
    assert summary["metrics"]["e2.max_rpo_lost_records"]["median"] == 0
    assert summary["metrics"]["e3.sw_wrap_p50_us"]["median"] == pytest.approx(96.3)
    # SoftHSM2 was not available on the Windows host -> null, excluded from stats
    assert summary["metrics"]["e3.hsm_unlock_p50_us"]["n"] == 0
    assert summary["metrics"]["e3.hsm_unlock_p50_us"]["median"] is None
    assert summary["metrics"]["e3.h3_observed_ratio"]["n"] == 0
    assert summary["metrics"]["e4.states_explored"]["median"] == 128
    assert summary["metrics"]["e4.unreadable_states"]["median"] == 0
    assert summary["metrics"]["e4.ablation_unreadable_states"]["median"] == 48

    round0 = summary["rounds"][0]
    assert round0["seed"] == 20261220
    assert round0["verdicts"]["H1_accepted"] is True
    assert round0["verdicts"]["H2_accepted"] is True
    assert round0["verdicts"]["H3_accepted"] is None
    assert round0["verdicts"]["H4_accepted"] is True
    assert round0["verdicts"]["E4_result"] == "PASS"
    assert round0["verdicts"]["round_ok"] is True
    assert summary["pass_summary"]["all_rounds_passed"] is True
    assert summary["verdicts"]["H1_accepted"] == {"true": 1, "false": 0, "null": 0, "all_true": True}
    assert summary["verdicts"]["H3_accepted"]["null"] == 1


def test_single_smoke_run_with_softhsm2():
    data = _load(SMOKE)
    summary = sr.build_summary([data], input_names=[SMOKE.name])

    assert summary["metrics"]["e1.s2_p95_ms"]["median"] == pytest.approx(2.0297)
    assert summary["metrics"]["e3.hsm_unlock_p50_us"]["median"] == pytest.approx(1367.6)
    assert summary["metrics"]["e3.hsm_token_aes_gcm_round_trip_p50_us"]["median"] == pytest.approx(63.0)
    assert summary["metrics"]["e3.h3_observed_ratio"]["median"] == pytest.approx(0.96)
    r0 = summary["rounds"][0]
    assert r0["verdicts"]["softhsm2_available"] is True
    assert r0["verdicts"]["H3_accepted"] is False
    assert r0["verdicts"]["round_ok"] is True  # H3 rejection does not fail the round
    assert summary["metrics"]["e1.s2_p95_ms"]["iqr"] == pytest.approx(0.0)


# ---------------------------------------------------------------------------
# Five repeated rounds (synthetic perturbations of the committed full run)
# ---------------------------------------------------------------------------
def _perturbed_rounds(base: dict) -> list[dict]:
    s2_p95 = [9.0, 10.0, 11.0, 12.0, 100.0]
    rto = [600.0, 650.0, 700.0, 750.0, 800.0]
    rounds = []
    for i in range(5):
        d = copy.deepcopy(base)
        d["meta"]["seed"] = 42 + i
        d["meta"]["started_at"] = f"2026-12-21T10:0{i}:00+0900"
        d["meta"]["finished_at"] = f"2026-12-21T10:0{i}:30+0900"
        d["experiments"]["E1"]["workload"]["per_phase"]["S2"]["latency_ms"]["p95_ms"] = s2_p95[i]
        d["experiments"]["E1"]["h1"]["backfill_S2_p95_ms"] = s2_p95[i]
        d["experiments"]["E2"]["summary"]["max_rto_ms"] = rto[i]
        d["experiments"]["E4"]["elapsed_ms"] = float(60 + i)
        rounds.append(d)
    return rounds


def test_five_rounds_median_and_iqr(tmp_path):
    base = _load(PG_FULL)
    rounds = _perturbed_rounds(base)
    paths = []
    # Write in reverse order to check seed-based sorting of rounds.
    for i in reversed(range(5)):
        p = tmp_path / f"pg_full_5x_round{i + 1}_seed{42 + i}.json"
        p.write_text(json.dumps(rounds[i], ensure_ascii=False), encoding="utf-8")
        paths.append(p)

    out = tmp_path / "pg_full_5x_summary.json"
    summary = sr.summarize_files(paths, out_path=out, expected=5)

    assert out.is_file()
    on_disk = json.loads(out.read_text(encoding="utf-8"))
    assert on_disk["schema"] == sr.SCHEMA
    assert on_disk["aggregation"]["n_rounds"] == 5
    assert on_disk["aggregation"]["rounds_complete"] is True
    assert on_disk["aggregation"]["seeds"] == [42, 43, 44, 45, 46]

    st = on_disk["metrics"]["e1.s2_p95_ms"]
    assert st["n"] == 5
    assert st["median"] == pytest.approx(11.0)
    assert st["q1"] == pytest.approx(10.0)
    assert st["q3"] == pytest.approx(12.0)
    assert st["iqr"] == pytest.approx(2.0)
    assert st["mean"] == pytest.approx(28.4)
    assert st["values"] == [9.0, 10.0, 11.0, 12.0, 100.0]

    rto = on_disk["metrics"]["e2.max_rto_ms"]
    assert rto["median"] == pytest.approx(700.0)
    assert rto["q1"] == pytest.approx(650.0)
    assert rto["q3"] == pytest.approx(750.0)
    assert rto["iqr"] == pytest.approx(100.0)

    # Unperturbed metrics stay constant across rounds -> IQR 0
    assert on_disk["metrics"]["e1.total_ops"]["median"] == 150640
    assert on_disk["metrics"]["e1.total_ops"]["iqr"] == 0.0
    assert on_disk["pass_summary"]["all_rounds_passed"] is True
    assert on_disk["verdicts"]["H1_accepted"]["true"] == 5
    assert on_disk["verdicts"]["E4_result_PASS"]["true"] == 5
    assert len(on_disk["inputs"]) == 5
    assert all(len(i["sha256"]) == 64 for i in on_disk["inputs"])
    assert summary["pass_summary"]["rounds_passed"] == 5


def test_cli_writes_summary_and_strict(tmp_path):
    base = _load(PG_FULL)
    rounds = _perturbed_rounds(base)
    paths = []
    for i in range(5):
        p = tmp_path / f"pg_full_5x_round{i + 1}_seed{42 + i}.json"
        p.write_text(json.dumps(rounds[i], ensure_ascii=False), encoding="utf-8")
        paths.append(p)
    out = tmp_path / "pg_full_5x_summary.json"

    rc = sr.main(["--inputs", *[str(p) for p in paths], "--out", str(out), "--expected", "5", "--strict"])
    assert rc == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["metrics"]["e1.s2_p95_ms"]["median"] == pytest.approx(11.0)

    # Expected-round mismatch under --strict -> exit 3, summary still written
    out2 = tmp_path / "partial_summary.json"
    rc2 = sr.main(["--inputs", *[str(p) for p in paths[:3]], "--out", str(out2), "--expected", "5", "--strict"])
    assert rc2 == 3
    data2 = json.loads(out2.read_text(encoding="utf-8"))
    assert data2["aggregation"]["n_rounds"] == 3
    assert data2["aggregation"]["rounds_complete"] is False

    # A failing round is flagged by --strict
    bad = copy.deepcopy(rounds[0])
    bad["experiments"]["E1"]["passed"] = False
    bad_path = tmp_path / "pg_full_5x_round6_seed47.json"
    bad_path.write_text(json.dumps(bad, ensure_ascii=False), encoding="utf-8")
    out3 = tmp_path / "bad_summary.json"
    rc3 = sr.main(["--inputs", *[str(p) for p in paths[:4]], str(bad_path), "--out", str(out3), "--expected", "5", "--strict"])
    assert rc3 == 3
    data3 = json.loads(out3.read_text(encoding="utf-8"))
    assert data3["pass_summary"]["rounds_failed"] == 1
    assert data3["pass_summary"]["all_rounds_passed"] is False
    assert data3["verdicts"]["E1_passed"]["false"] == 1


def test_input_dir_pattern_and_summary_excluded(tmp_path):
    base = _load(PG_FULL)
    rounds = _perturbed_rounds(base)
    for i in range(5):
        p = tmp_path / f"pg_full_5x_round{i + 1}_seed{42 + i}.json"
        p.write_text(json.dumps(rounds[i], ensure_ascii=False), encoding="utf-8")
    # A previous summary file in the same directory must not be swallowed as a round.
    (tmp_path / "pg_full_5x_summary.json").write_text("{}", encoding="utf-8")
    out = tmp_path / "pg_full_5x_summary.json"
    rc = sr.main(["--input-dir", str(tmp_path), "--pattern", "pg_full_5x_round*.json",
                  "--out", str(out), "--expected", "5"])
    assert rc == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["aggregation"]["n_rounds"] == 5


def test_missing_section_is_tolerated(tmp_path):
    base = _load(PG_FULL)
    d = copy.deepcopy(base)
    del d["experiments"]["E3"]
    p = tmp_path / "no_e3.json"
    p.write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")
    summary = sr.summarize_files([p], expected=1)
    r0 = summary["rounds"][0]
    assert r0["missing_sections"] == ["E3"]
    assert summary["metrics"]["e3.sw_wrap_p50_us"]["n"] == 0
    assert r0["verdicts"]["H3_accepted"] is None
    assert r0["verdicts"]["round_ok"] is True

    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    rc = sr.main(["--input-dir", str(empty_dir), "--out", str(tmp_path / "x.json")])
    assert rc == 1
