# Q-Migrate IST paper — 3-repeat benchmark runner for the Windows PC
# Run from the repository root (the folder that contains poc\ and paper\).
# Usage:  powershell -ExecutionPolicy Bypass -File paper\ist\pc_repeats.ps1
# Or copy-paste the whole file into a PowerShell window.

$ErrorActionPreference = "Stop"
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

$py = "python"

# 1) Make sure the working tree is on the paper branch and up to date.
git fetch origin paper/ist-submission
git checkout paper/ist-submission
git pull --ff-only origin paper/ist-submission
if ($LASTEXITCODE -ne 0) { throw "git update failed; fix local changes and rerun" }

$repeats = "paper\ist\repeats"
New-Item -ItemType Directory -Force -Path $repeats | Out-Null

Write-Host "=== 10,000-record batch: 3 repeats (same host, seed 20261219) ==="
for ($i = 1; $i -le 3; $i++) {
    Write-Host "--- bench_10k run $i / 3 ---"
    & $py "poc\scripts\bench_10k.py"
    if ($LASTEXITCODE -ne 0) { throw "bench_10k.py failed on run $i" }
    Copy-Item -LiteralPath "poc\out\bench_10k.json" -Destination (Join-Path $repeats "bench_10k_run$i.json") -Force
    Copy-Item -LiteralPath "poc\experiment_results_10k.md" -Destination (Join-Path $repeats "experiment_results_10k_run$i.md") -Force
}

Write-Host "=== Signature benchmark: 3 repeats ==="
for ($i = 1; $i -le 3; $i++) {
    Write-Host "--- bench_signing run $i / 3 ---"
    & $py "poc\scripts\bench_signing.py"
    if ($LASTEXITCODE -ne 0) { throw "bench_signing.py failed on run $i" }
    Copy-Item -LiteralPath "poc\out\signing_benchmark.json" -Destination (Join-Path $repeats "signing_benchmark_run$i.json") -Force
}

Write-Host "=== Summary: median / IQR over the 3 repeats ==="
$summaryScript = @'
import json, statistics, datetime
from pathlib import Path

rep = Path("paper/ist/repeats")

def iqr(vals):
    qs = statistics.quantiles(vals, n=4, method="inclusive")
    return {
        "median": statistics.median(vals),
        "q1": qs[0],
        "q3": qs[2],
        "iqr": qs[2] - qs[0],
        "min": min(vals),
        "max": max(vals),
    }

def get(d, path):
    cur = d
    for k in path.split("."):
        cur = cur[k]
    return cur

out = {
    "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "repeats": 3,
    "iqr_method": "statistics.quantiles(n=4, method='inclusive'); iqr = q3 - q1",
    "bench_10k": {},
    "signing": {},
}

runs = []
for i in (1, 2, 3):
    p = rep / f"bench_10k_run{i}.json"
    if not p.exists():
        raise SystemExit(f"missing {p}")
    runs.append(json.loads(p.read_text(encoding="utf-8")))

metrics = {
    "total_seconds": "performance.total_seconds",
    "records_per_second": "performance.records_per_second",
    "latency_p50_ms": "performance.latency_ms.p50",
    "latency_p95_ms": "performance.latency_ms.p95",
    "latency_p99_ms": "performance.latency_ms.p99",
    "max_rss_mb": "memory.max_rss_mb",
    "rss_delta_mb": "memory.rss_delta_mb",
    "storage_increase_bytes": "storage.increase_bytes",
    "storage_increase_percent": "storage.increase_percent",
    "sha256_matches": "integrity.sha256_matches",
    "network_attempts_blocked": "offline.network_attempts_blocked",
}
out["bench_10k"]["run_ids"] = [r["run"]["run_id"] for r in runs]
out["bench_10k"]["environments"] = [
    {"python": r["run"].get("python"), "platform": r["run"].get("platform"), "cryptography": r["run"].get("cryptography")}
    for r in runs
]
out["bench_10k"]["metrics"] = {k: iqr([float(get(r, p)) for r in runs]) for k, p in metrics.items()}

sruns = []
for i in (1, 2, 3):
    p = rep / f"signing_benchmark_run{i}.json"
    if not p.exists():
        raise SystemExit(f"missing {p}")
    sruns.append(json.loads(p.read_text(encoding="utf-8")))

smetrics = {
    "ecdsa_p256_der_bytes": "measurement.signature_bytes.ecdsa_p256_der",
    "ml_dsa_65_bytes": "measurement.signature_bytes.ml_dsa_65",
    "hybrid_packed_bytes": "measurement.signature_bytes.hybrid_packed",
    "ecdsa_verify_p50_ms": "measurement.latency_ms.ecdsa_verify_p50",
    "ml_dsa_verify_p50_ms": "measurement.latency_ms.ml_dsa_verify_p50",
    "ml_dsa_verify_p95_ms": "measurement.latency_ms.ml_dsa_verify_p95",
    "ml_dsa_verify_p99_ms": "measurement.latency_ms.ml_dsa_verify_p99",
    "hybrid_verify_p50_ms": "measurement.latency_ms.hybrid_verify_p50",
    "hybrid_verify_p95_ms": "measurement.latency_ms.hybrid_verify_p95",
    "hybrid_verify_p99_ms": "measurement.latency_ms.hybrid_verify_p99",
    "ml_dsa_sign_p50_ms": "measurement.latency_ms.ml_dsa_sign_p50",
}
out["signing"]["run_at_utc"] = [r.get("run_at_utc") for r in sruns]
out["signing"]["metrics"] = {k: iqr([float(get(r, p)) for r in sruns]) for k, p in smetrics.items()}

(rep / "summary.json").write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps(out, ensure_ascii=False, indent=2))
'@
$summaryScript | & $py -
if ($LASTEXITCODE -ne 0) { throw "summary script failed" }

Write-Host ""
Write-Host "Done. Repeat outputs are in $repeats"
Write-Host "1) Check summary.json: bench_10k.environments should show Windows 11 / CPython 3.13.x / cryptography 51.0.1,"
Write-Host "   and every bench_10k run should have integrity.sha256_matches = 10000 and network_attempts_blocked = 0."
Write-Host "2) Send the results back by either:"
Write-Host "   A) pasting the content of paper\ist\repeats\summary.json into the chat, or"
Write-Host "   B) running:"
Write-Host "      git add paper/ist/repeats"
Write-Host '      git commit -m "paper/ist: add 3-repeat 10k and signing benchmark results"'
Write-Host "      git push origin paper/ist-submission"
