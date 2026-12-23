# 집 PC(Windows) 3회 반복 실측 — 한 방에 돌리는 PowerShell 블록

_작성 2026-12-23 · 대상: `leeyonsei78/qmigrate_poc` 브랜치 `paper/ist-submission`_

> **완료(2026-12-23):** 이 안내대로 집 PC에서 3회 반복을 마쳐 `paper/ist/repeats/`(summary.json + run JSON 6개)가 커밋 `3e957de`로 푸시되었고, 원고의 3회 반복 수치도 반영되었습니다. 이 문서는 실행 기록으로 남겨 둡니다.

이 작업은 리눅스 워크스페이스에서 대신 실행할 수 없는 두 가지를 같은 Windows PC에서 확정하기 위한 것입니다.

1. 10,000건 배치 **3회 반복** → median/IQR 확정 (단일 실행 간 76.757 s ↔ 98.349 s 변동 정리, 원고 Table 10·초록에 반영 — 완료)
2. 서명 벤치마크 **3회 반복** → median/IQR 확정 (원고 Table 11에 반영 — 완료)

## 실행 전 준비

- 집 PC에 이 저장소가 이미 클론되어 있고, 그 폴더에서 PowerShell을 열 수 있으면 됩니다. (없으면 `git clone https://github.com/leeyonsei78/qmigrate_poc.git` 후 그 폴더에서 실행)
- Python 3.13 + `cryptography` 51.0.1 + `dilithium-py` 1.5.1 이 지난 12월 19일 10k 실측 때와 같은 환경이어야 합니다. (`python -c "import cryptography, sys; print(sys.version, cryptography.__version__)"` 로 확인)
- 백그라운드 앱(브라우저·동영상·다운로드 등)은 닫고, 전원을 연결한 상태에서 실행하세요. 예상 소요: 10k 3회 × 약 1.5~2분 + 서명 3회 × 수 초 + 요약.
- 스크립트가 먼저 `git fetch/checkout/pull` 로 `paper/ist-submission` 브랜치를 최신으로 맞춥니다. 로컬에 커밋 안 한 변경이 있으면 `git status` 로 확인 후 정리하세요.

## 한 방에 실행 — 아래 블록 전체를 PowerShell 창에 붙여넣기

```powershell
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

```

또는 위 파일을 그대로 실행:

```powershell
powershell -ExecutionPolicy Bypass -File paper\ist\pc_repeats.ps1
```

## 실행 후 무엇을 확인하나

1. 콘솔에 `Done. Repeat outputs are in paper\ist\repeats` 가 찍혔는지.
2. `paper\ist\repeats\summary.json` 의 `bench_10k.environments` 가 세 번 모두 `Windows 11` / CPython `3.13.x` / cryptography `51.0.1` 인지.
3. 각 `bench_10k_run{1,2,3}.json` 의 `integrity.sha256_matches` 가 `10000`, `offline.network_attempts_blocked` 가 `0` 인지.
   (요약 스크립트가 `sha256_matches`·`network_attempts_blocked` 를 median/min/max 로 보여 줍니다. 셋 다 10000/0 이어야 정상)
4. `bench_10k.metrics.total_seconds` 와 `records_per_second`, `latency_p50_ms/p95_ms/p99_ms`, `max_rss_mb` 의 `median`·`iqr`·`min`·`max` 값.
5. `signing.metrics` 의 `ml_dsa_verify_p50_ms` 등 `median`·`iqr` 값.

## 결과 전달 방법 (둘 중 하나)

- **A. 채팅에 붙여넣기**: `paper\ist\repeats\summary.json` 파일 전체 내용을 복사해 보내 주세요. 그 값으로 원고 Table 10·11과 초록의 3회 반복 수치를 채우고 패키지 검증을 다시 돌립니다.
- **B. 브랜치에 푸시**: PowerShell에서 아래 3줄을 실행하면 제가 다음 작업에서 바로 받습니다.

```powershell
git add paper/ist/repeats
git commit -m "paper/ist: add 3-repeat 10k and signing benchmark results"
git push origin paper/ist-submission
```

## 참고

- `paper/ist/repeats/` 는 `poc/out/` 과 달리 `.gitignore` 대상이 아니므로 그대로 커밋·푸시할 수 있습니다.
- 스크립트는 `poc\out\bench_10k.json`·`poc\experiment_results_10k.md`·`poc\out\signing_benchmark.json`(추적 중인 파일)을 각 실행마다 덮어씁니다. 각 회차 사본을 `paper\ist\repeats\` 에 남기므로 원자료는 보존됩니다.
- 실패한 회차가 있으면 스크립트가 그 자리에서 멈춥니다. 멈춘 경우 콘솔의 오류 메시지와 `git status` 를 그대로 보내 주세요.
- 이 블록은 `main` 을 건드리지 않고 `paper/ist-submission` 에서만 동작합니다.
