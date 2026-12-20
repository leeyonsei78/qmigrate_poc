# 집 PC 실행 안내 — `exp/zero-downtime-q1` (Q-Migrate v2 무중단 PQC 전환)

> 대상: 집 PC `C:\work\qmigrate_poc` · Windows 11 / PowerShell
> 브랜치: `exp/zero-downtime-q1` (`main`은 건드리지 않습니다.)
> 관련 문서: `paper/zero_downtime_q1/PLAN.md`, `docker/docker-compose.yml`

---

## 0. 한눈에 보는 순서

```powershell
# 1) 브랜치 받기
cd C:\work\qmigrate_poc
git fetch origin
git checkout exp/zero-downtime-q1
git pull origin exp/zero-downtime-q1

# 2) 기존 + 신규 테스트 전체 통과 확인
cd C:\work\qmigrate_poc\poc
python -m pytest -q

# 3) 로컬 스모크 (SQLite WAL · Docker/PostgreSQL 없이 즉시 실행)
python scripts\run_zero_downtime_e1_e4.py --profile smoke

# 4) PostgreSQL 16 본실험 (Docker Desktop 실행 중이어야 함)
docker compose -f C:\work\qmigrate_poc\docker\docker-compose.yml up -d
python scripts\run_zero_downtime_e1_e4.py --dsn "postgresql://qmigrate:qmigrate_local_demo@localhost:5432/qmigrate" --profile full --out out\zero_downtime\pg_full_results.json
docker compose -f C:\work\qmigrate_poc\docker\docker-compose.yml down
```

> 처음 받은 브랜치라면 `C:\work\qmigrate_poc`가 아니라 다른 폴더를 쓰고 있을 수 있습니다.
> `git rev-parse --abbrev-ref HEAD`로 현재 브랜치를 먼저 확인하세요.

---

## 1. 사전 준비

| 항목 | 확인 명령 | 비고 |
|---|---|---|
| Python 3.11+ | `python --version` | 기존 PoC 가상환경(`poc\.venv` 등) 사용 가능 |
| 필수 패키지 | `python -c "import cryptography, kyber_py, pytest"` | 기존 `poc\offline\install_offline.sh`/wheelhouse로 설치 가능 |
| PostgreSQL용 `psycopg` | `python -c "import psycopg; print(psycopg.__version__)"` | 없으면 `python -m pip install "psycopg[binary]"` (SQLite 스모크는 없어도 됨) |
| Docker Desktop | `docker version` | PostgreSQL 16 컨테이너용 |
| SoftHSM2(선택, E3) | 아래 2절 참고 | 없으면 E3는 `available:false`로 기록되고 나머지는 정상 실행 |

기존 `poc\tests`(66개)와 신규 `poc\tests\test_zero_downtime.py`(16개: PostgreSQL 선택 테스트 1개는 `QMIGRATE_TEST_DSN` 미설정 시 skip)가 모두 통과해야 합니다.

```powershell
cd C:\work\qmigrate_poc\poc
python -m pytest -q
# 예상: 기존 63개 통과(+SoftHSM2 환경 변수 설정 시 66개 통과) + 신규 15개 통과, PostgreSQL 선택 테스트 1개 skip
```

---

## 2. SoftHSM2(E3) 환경 변수 (선택)

SoftHSM2가 `C:\Program Files\SoftHSM2`에 설치되어 있고 `python-pkcs11`이 있으면 아래 환경 변수를 설정합니다.

```powershell
python -m pip install python-pkcs11
$env:QMIGRATE_SOFTHSM2_UTIL   = "C:\Program Files\SoftHSM2\bin\softhsm2-util.exe"
$env:QMIGRATE_PKCS11_MODULE   = "C:\Program Files\SoftHSM2\bin\softhsm2-x64.dll"
python scripts\run_zero_downtime_e1_e4.py --profile smoke --experiments E3
```

- 러너가 임시 폴더에 전용 토큰(`softhsm2.conf` + `tokens\`)을 만들고 `softhsm2-util --module <dll> --init-token --free ...`로 초기화하므로 기존 토큰은 건드리지 않습니다.
- 환경 변수를 설정하지 않으면 E3 결과에 `"available": false, "reason": ...`만 남고 E1·E2·E4는 그대로 진행됩니다.
- 기존 SoftHSM2 통합 테스트(`pytest tests/test_softhsm2_token.py -v`)도 같은 변수로 실제 토큰을 검증합니다.

---

## 3. 로컬 스모크 실행 (SQLite WAL)

```powershell
cd C:\work\qmigrate_poc\poc
python scripts\run_zero_downtime_e1_e4.py --profile smoke --out out\zero_downtime\smoke_results.json
```

- 기본 실행 시간: 약 5~15초(스모크: 레코드 120건, E2 시나리오 4개, E3 80회 반복).
- 콘솔에 E1~E4 요약이 출력되고, 전체 JSON이 `--out` 경로에 저장됩니다.
- 종료 코드 `0`이면 E1·E2·E4 PASS(E3는 측정 실험이므로 H3 기각이어도 0).

**스모크 주요 옵션**

| 옵션 | 기본(smoke) | 설명 |
|---|---|---|
| `--records N` | 120 | E1 초기 시드 레코드 수 |
| `--read-threads / --write-threads` | 2 / 1 | E1 동시 워크로드 스레드 수 |
| `--workload-seconds S` | 1.5 | E1 단계 체류 시간 계산 기준 |
| `--e2-records N` | 48 | E2 시나리오별 레코드 수 |
| `--e3-iterations N` | 80 | E3 키 연산 반복 수 |
| `--experiments E1,E2,E3,E4` | 전체 | 일부만 실행 |
| `--seed N` | 20261220 | 합성 평문·워크로드 시드 |
| `--no-workload-e2` | 꺼짐 | E2에서 동시 워크로드 생략 |
| `--workdir PATH` | `poc\out\zero_downtime` | 작업·결과 기본 폴더 |

---

## 4. PostgreSQL 16 본실험

### 4.1 컨테이너 기동

```powershell
cd C:\work\qmigrate_poc
docker compose -f docker\docker-compose.yml up -d
docker compose -f docker\docker-compose.yml ps
# STATUS가 healthy가 될 때까지 2~5초 대기 (healthcheck: pg_isready)
```

- 이미지: `postgres:16-alpine`, 포트 `5432:5432`, DB/user `qmigrate`, 비밀번호 `qmigrate_local_demo`(로컬 실험용 임시 값).
- 포트 5432가 이미 사용 중이면 `docker-compose.yml`에서 `- "5433:5432"`로 바꾸고 아래 DSN 포트도 5433으로 맞추세요.
- 데이터는 도커 볼륨 `qmigrate_pgdata`에 보관됩니다. 깨끗한 상태로 다시 하려면:
  ```powershell
  docker compose -f docker\docker-compose.yml down -v
  ```

### 4.2 본실험 실행

```powershell
cd C:\work\qmigrate_poc\poc
python scripts\run_zero_downtime_e1_e4.py --dsn "postgresql://qmigrate:qmigrate_local_demo@localhost:5432/qmigrate" --profile full --out out\zero_downtime\pg_full_results.json
```

- `--profile full`: E1 레코드 2,000건·읽기 4/쓰기 4 스레드·목표 20초, E2 레코드 400건 × 4 시나리오, E3 300회 반복. 실행 시간은 수 분입니다.
- PostgreSQL 선택 테스트도 같은 DSN으로 실행할 수 있습니다.
  ```powershell
  $env:QMIGRATE_TEST_DSN = "postgresql://qmigrate:qmigrate_local_demo@localhost:5432/qmigrate"
  python -m pytest tests\test_zero_downtime.py -q
  $env:QMIGRATE_TEST_DSN = $null   # 이후 SQLite 기본 실행으로 복귀
  ```
- 러너는 시나리오마다 `qm_records`·`qm_meta` 테이블을 `DROP/CREATE`(`storage.reset()`)하므로 같은 DB를 순차 재사용합니다. 다른 용도의 DB와 섞지 마세요.

### 4.3 종료

```powershell
docker compose -f C:\work\qmigrate_poc\docker\docker-compose.yml down
# 볼륨까지 삭제하려면: ... down -v
```

---

## 5. 결과 JSON에서 확인할 항목

| 실험 | JSON 경로 | 핵심 값 |
|---|---|---|
| E1 | `experiments.E1` | `passed`, `workload.error_rate`, `workload.tps`, `workload.latency_ms`, `workload.per_phase.{S0,S1,S2,S3-unsealed,S3-sealed,S4}`, `backfill.records_per_sec`, `final_verify_S4.sha256_match/total`, `h1.accepted`, `invariants.result`, `audit_chain.ok` |
| E2 | `experiments.E2.scenarios[]` | `tag`, `fault.type`, `backfill_done_at_fault/total`, `checkpoint_at_fault`, `recovery.rollback_path`, `final_state`, `rpo_lost_records`, `verification.sha256_match/total`, `rollback_ms`, `rto_ms`, `passed` |
| E3 | `experiments.E3` | `sw.mlkem768_keyops.wrap/unwrap.p50_us`, `softhsm2.available`, `softhsm2.keystore_unlock.p50_us`, `softhsm2.token_aes_gcm.combined_op_us.p50_us`, `comparison`, `h3.accepted` |
| E4 | `experiments.E4` | `result`, `states_explored`, `transitions_explored`, `unreadable_states`, `invariant_violations`, `all_edges_covered`, `ablation.unreadable_states` |
| 공통 | `meta` | `backend`, `platform`, `python`, `cryptography`, `kem_backend`, `seed`, `started_at/finished_at` |

**가설 판정(PLAN.md §6):** H1은 `E1.h1.accepted`, H2는 `E2.h2.accepted`, H3은 `E3.h3.accepted`(토큰 미탐지 시 `null`), H4는 `E4.result == "PASS"`로 자동 판정됩니다.

**원자료 보존(투고 전):** 결과 JSON과 `poc\tools\capture_repro.py` 실행 산출물(`repro_manifest.json`)을 함께 커밋할 예정입니다. 결과 JSON에는 호스트·버전·시드가 남으므로 다른 PC/백엔드 결과와 섞지 않도록 파일명에 `pg_full`/`smoke`를 구분하세요.

---

## 6. 문제 해결

| 증상 | 원인 · 조치 |
|---|---|
| `PostgreSQL DSN requested but neither 'psycopg' ...` | `python -m pip install "psycopg[binary]"` 후 재실행, 또는 `--dsn` 없이 SQLite 스모크 |
| `PostgreSQL connection failed` / connection refused | `docker compose ps`로 healthy 확인, 포트 5432 충돌 여부 확인, 방화벽 아님(로컬) |
| `docker: command not found` / daemon 오류 | Docker Desktop 실행 후 재시도 |
| E1 결과 JSON에 `dsn_hint`가 보이는데 비밀번호가 `***` | 정상(러너가 결과 파일에 비밀번호를 지움) |
| SoftHSM2 `--init-token failed` | `QMIGRATE_SOFTHSM2_UTIL`·`QMIGRATE_PKCS11_MODULE` 경로 확인(설치 폴더가 `C:\Program Files\SoftHSM2\bin`과 다를 수 있음), `python -c "import pkcs11"` 확인 |
| `pytest`에서 기존 테스트가 깨짐 | `git status`로 이번 브랜치 파일만 변경됐는지 확인. 기존 `src/`·`demo_web/`·`tests/`는 수정하지 않았습니다 |
| Windows 경로 이스케이프 | PowerShell에서는 `scripts\run_zero_downtime_e1_e4.py`, `out\zero_downtime\...`처럼 역슬래시 사용 가능 |

---

## 7. 브랜치 규칙

- 이 브랜치는 실험·설계용이며 **`main`에는 머지하지 않습니다.** 머지는 필요할 때 사용자가 판단합니다.
- 커밋 전 `cd C:\work\qmigrate_poc\poc && python -m pytest -q`로 기존·신규 테스트 전체를 확인합니다.
- 집 PC에서 본실험 결과를 커밋할 때는 `poc\out\`은 `.gitignore` 대상이므로, 보존할 결과 JSON은 `paper\zero_downtime_q1\results\` 등 추적 가능한 경로로 복사해 올립니다.
