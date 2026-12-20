# 추가 실험 OpenCode 프롬프트 (COSE 리뷰 대응 — S0 대조, 단순 대안, 같은 PC SoftHSM2 E3)

> 대상: 집 PC `C:\work\qmigrate_poc` · Windows 11 / PowerShell
> 브랜치: `exp/zero-downtime-q1` (`main`은 절대 건드리지 않습니다.)
> 관련: `paper/zero_downtime_q1/PLAN.md`, `paper/zero_downtime_q1/repeats/pg_full_5x_summary.json`, `paper/zero_downtime_q1/pg_full_results.json`

---

## 한 줄 실행 예시

```text
git pull origin exp/zero-downtime-q1 후 paper/zero_downtime_q1/EXTRA_EXPERIMENTS_PROMPT.md 내용대로 추가 실험을 구현·실행해 줘.
```

---

## 붙여넣을 프롬프트

```text
당신은 `C:\work\qmigrate_poc` 저장소의 시니어 보안·암호공학 엔지니어입니다.
`exp/zero-downtime-q1` 브랜치에서 COSE 리뷰가 요구한 추가 실험을 구현하고 실행해 결과 JSON을 커밋·푸시한 뒤, 핵심 수치를 보고하세요.

[절대 규칙]
- `main`은 절대 수정하지 마세요. 모든 작업은 `exp/zero-downtime-q1`에서만 진행합니다.
- 기존 결과 파일(`pg_full_results.json`, `baseline_smoke_results.json`, `repeats/*`)과 기존 원고 파일은 수정하지 마세요. 새 결과는 `paper/zero_downtime_q1/extra_results/`에 저장합니다.
- 실패한 실험의 수치를 다른 값으로 채우거나 지어내지 마세요. 실패 원인·메시지 그대로 보고하세요.
- 새 코드는 `poc/scripts/`·`poc/src/`·`poc/tests/`에만 추가하고, 기존 테스트가 모두 통과하는지 확인하세요(`python -m pytest -q`).

[0. 저장소 최신화]
cd C:\work\qmigrate_poc
git fetch origin
git checkout exp/zero-downtime-q1
git pull origin exp/zero-downtime-q1

[1. 같은 PC에서 SoftHSM2 E3 재측정]
- SoftHSM2가 있는지 확인: `C:\Program Files\SoftHSM2\bin\softhsm2-util.exe`, `C:\Program Files\SoftHSM2\bin\softhsm2-x64.dll` (없으면 SoftHSM2 Windows 공식 배포본을 설치; 설치 후 다시 확인).
- 환경변수 설정:
    $env:QMIGRATE_SOFTHSM2_UTIL = "C:\Program Files\SoftHSM2\bin\softhsm2-util.exe"
    $env:QMIGRATE_PKCS11_MODULE = "C:\Program Files\SoftHSM2\bin\softhsm2-x64.dll"
    `python -c "import pkcs11"` 확인(없으면 `python -m pip install python-pkcs11`), `poc/scripts/softhsm2_init.ps1`이 있으면 실행해 토큰 초기화.
- Docker PostgreSQL 16을 `docker compose -f C:\work\qmigrate_poc\docker\docker-compose.yml up -d`로 띄우고 `healthy`까지 대기.
- `poc` 폴더에서 실행:
    python scripts\run_zero_downtime_e1_e4.py --dsn "postgresql://qmigrate:qmigrate_local_demo@localhost:5432/qmigrate" --profile full --experiments E3 --e3-iterations 300 --out ..\paper\zero_downtime_q1\extra_results\pg_e3_softhsm2.json
- 결과에서 `softhsm2.available`가 true인지 확인. SoftHSM2 설치가 불가능하면 이 항목은 실패로 남기고 이유를 보고하세요.

[2. S0 대조 실행 (R2): S2와 같은 길이의 무이전 정상 상태 측정]
- 목표: `repeats/pg_full_5x_summary.json`의 E1 S2 구간 길이(초)와 같은 시간 동안, 이전(백필·모드 전환) 없이 같은 워크로드(2,000 seed rows, reader 4 + writer 4, 같은 레코드 크기·쓰기 패턴·warm-up)를 돌려 p50/p95/p99와 ops/s를 잰다.
- 새 스크립트 `poc/scripts/run_zero_downtime_extra.py`를 만들어 `--experiment s0_control`로 실행 가능하게 하세요. 기존 `run_zero_downtime_e1_e4.py`의 워크로드 함수를 재사용할 수 있으면 재사용하세요.
- 출력 JSON: `paper/zero_downtime_q1/extra_results/s0_control.json` — 필드: duration_s, ops, throughput_tps, latency_ms{p50,p95,p99}, seed, note(어떤 S2 구간 길이를 사용했는지).
- 비교 보고: E1 5회 반복 S2 p95 중앙값 7.9784 ms(S0 p95 5.162 ms) 대비 control p95의 비율과 절대 증가량(ms).

[3. 단순 대안 비교 (R1): 최소 하나, 가능하면 둘 다]
- (a) `lock_bulk`: PostgreSQL에서 레코드 테이블에 `LOCK TABLE ... IN ACCESS EXCLUSIVE MODE`를 잡고 2,000개 row 전량을 ML-KEM-768로 재암호화하는 동안의 차단(중단) 시간을 측정. 동시에 writer를 하나 돌려 쓰기 대기(또는 실패)를 기록. 출력 `extra_results/alt_lock_bulk.json` (downtime_s, rows, blocked_ops, etc).
- (b) `naive_backfill`: E1의 dual-write + 백필 흐름에서 conditional update(`AND pqc_envelope IS NULL`)를 제거한(naive) 백필로 동시 쓰기와 경합시켰을 때 최종 SHA-256 불일치/유실 쓰기 수를 측정. 출력 `extra_results/alt_naive_backfill.json` (lost_writes, mismatches, rows, etc).
- 기존 엔진의 암호화·검증 함수를 재사용하고, 가짜 수치를 넣지 마세요. 측정이 불가능한 부분은 null과 이유를 기록하세요.
- 가능하면 각 실험은 3회 반복해 중앙값을 보고.

[4. (선택) 규모 sweep — 시간이 허락할 때만]
- `poc/scripts/run_zero_downtime_extra.py --experiment sweep`으로 `--records 500,1000,2000` (또는 배치 크기 32/128/512)에서 E1의 핵심 지표(ops, p95, RPO=0 등)를 측정해 `extra_results/sweep.json`에 저장. 10분 안에 끝나는 범위에서만.

[5. 마무리]
- `python -m pytest -q` 전체 통과 확인.
- 결과 JSON·스크립트·테스트를 `exp/zero-downtime-q1`에 커밋·푸시(`git push origin exp/zero-downtime-q1`).
- 최종 보고: 실행한 실험, 각 결과 JSON 경로, 핵심 수치 표, 실패·누락 항목과 이유, 커밋 해시.
```
