# IS 리뷰 대응 추가 실험 런북 (`exp/is-rebuttal-extras`)

> 대상: 집 PC `C:\work\qmigrate_poc` · Windows 11 / PowerShell · Docker Desktop(PostgreSQL 16)
> 브랜치: `exp/is-rebuttal-extras` (원본 `paper/is-submission` · `main`은 수정하지 않습니다.)
> 스크립트: `poc\scripts\run_is_rebuttal_extras.py`
> 관련: `paper\zero_downtime_q1\PLAN.md`, `poc\scripts\run_zero_downtime_e1_e4.py`, `docker\docker-compose.yml`

---

## 0. 한눈에 보는 순서

```powershell
# 1) 브랜치 받기
cd C:\work\qmigrate_poc
git fetch origin
git checkout exp/is-rebuttal-extras
git pull --ff-only origin exp/is-rebuttal-extras

# 2) 로컬 스모크 (SQLite WAL · Docker 불필요 · 10~30초)
python poc\scripts\run_is_rebuttal_extras.py --profile smoke --out poc\out\is_extras_smoke

# 3) PostgreSQL 16 컨테이너 기동 (Docker Desktop 실행 중이어야 함)
docker compose -f docker\docker-compose.yml up -d
docker compose -f docker\docker-compose.yml ps
#   STATUS 열이 "(healthy)"가 될 때까지 몇 초 기다립니다.

# 4) PostgreSQL 16 본실험 (full · 약 20~30분)
python poc\scripts\run_is_rebuttal_extras.py --dsn "postgresql://qmigrate:qmigrate_local_demo@localhost:5432/qmigrate" --profile full --out paper\zero_downtime_q1\extra_results\is_rebuttal_full

# 5) 컨테이너 종료
docker compose -f docker\docker-compose.yml down

# 6) 결과 확인 · 커밋 · 푸시 (아래 5~6절 참고)
git add paper\zero_downtime_q1\extra_results\is_rebuttal_full
git commit -m "exp(is): IS reviewer-defense extra experiments (control, batch, scale, large_record) full PG16 results"
git push origin exp/is-rebuttal-extras
git rev-parse HEAD
```

> 현재 브랜치 확인이 필요하면 `git rev-parse --abbrev-ref HEAD` (출력이 `exp/is-rebuttal-extras`여야 함).
> `git checkout`에서 로컬 브랜치가 없다는 오류가 나면 `git checkout -b exp/is-rebuttal-extras origin/exp/is-rebuttal-extras`로 만듭니다.

---

## 1. 사전 준비

| 항목 | 확인 명령 | 비고 |
|---|---|---|
| Python 3.11+ | `python --version` | 기존 PoC 가상환경 사용 가능 |
| 필수 패키지 | `python -c "import cryptography, kyber_py, pytest"` | 스모크는 이걸로 충분 |
| PostgreSQL용 `psycopg` | `python -c "import psycopg; print(psycopg.__version__)"` | 없으면 `python -m pip install "psycopg[binary]"` (SQLite 스모크는 없어도 됨) |
| Docker Desktop | `docker version` | PostgreSQL 16 컨테이너용 |
| `psutil` (선택) | `python -c "import psutil"` | 없으면 Windows 기본 API(PSAPI)로 RSS 대체 측정. 둘 다 실패하면 `memory.available=false`로 기록 |
| SoftHSM2 | 필요 없음 | 이 4개 실험은 소프트웨어 키 제공자(`PassphraseMasterKeySealer`)만 사용합니다. E3 HSM 측정은 기존 `run_zero_downtime_e1_e4.py` 담당 |

스크립트는 `poc/` 폴더의 `src.zero_downtime` 엔진·스토리지·상태머신을 그대로 재사용하며, 라이브러리 코드·스키마·기존 테스트는 바꾸지 않았습니다.

---

## 2. 실험 4종 요약

`--experiments`로 골라 실행할 수 있습니다 (기본: 전부).

| 이름 | 무엇을 재나 | 결과 JSON 주요 필드 | PASS 조건 |
|---|---|---|---|
| `control` | E1과 **동일한** 혼합 읽기/쓰기 워크로드(`ConcurrentWorkload`, 200개 레코드 풀, 같은 스레드·시드)를 이전/백필 없이 S0에서 실행. full은 시드 42~46 5회. | `runs[].workload.{tps,latency_ms,error_rate,per_phase}`, `aggregate`(시드별 median/Q1/Q3), `invariants`, `final_verify` | 워크로드 오류 0, 최종 SHA-256 100%, 불변식 PASS, 감사 체인 OK, 상태 S0 유지(전이 0회) |
| `batch` | 단순 대안(정지-세계): 작업 게이트를 닫아 트래픽을 막고(배수 대기) → `qm_records` 테이블 잠금(PostgreSQL: `BEGIN; LOCK TABLE qm_records IN ACCESS EXCLUSIVE MODE` … `COMMIT`, SQLite: 프로세스 내 배타 게이트) → 잠금 상태에서 S0→S4 전체 마이그레이션(전 행 일괄 재암호화·검증) → 잠금 해제 → 트래픽 재개. | `downtime_ms`(트래픽 차단 총 벽시계), `lock_window_ms`, `downtime_breakdown_ms`, `blocked_wait_ms{p50,p95,p99,max}`, `blocked_ops`, `reencrypt_records_per_sec`, `workload_observed_tps`, `workload_available_time_tps`, `workload.error_rate`, `lock_info`, `invariants` | 잠금 획득·해제, 블로킹 중 오류 0, S2/S4 검증 100%, 최종 SHA-256 100%, 불변식 PASS, 감사 체인 OK, 최종 상태 S4 |
| `scale` | 더 큰 레코드 수에서 **온라인**(무중단) 마이그레이션. full 기본 `2000,10000,50000`(100000은 `--scale-rows`로 명시할 때만), 시드는 첫 번째 시드(42) 하나 사용. | `cases[].migration_duration_ms`, `phase_timings_ms`, `backfill.records_per_sec`, `latency_ratio_s2_over_s0{ratio_S2_over_S0_p95, e1_h1_accepted}`, `workload.error_rate`, `memory{peak_mb,source}`, `invariants`, `final_verify_S4` | 워크로드 오류 0, 백필 검증 실패 0·잔여 0, 최종 SHA-256 100%, 불변식 PASS, 감사 체인 OK, 최종 상태 S4 |
| `large_record` | 1 MiB 평문 레코드(기본 `--large-bytes 1048576`, full 50개 / smoke 10개)를 읽기 전용 워크로드와 함께 온라인 마이그레이션. | `migration_duration_ms`, `backfill.records_per_sec`, `workload.latency_ms`(p95), `envelope.pqc_overhead_pct{mean_pct,min_pct,max_pct}`, `envelope.legacy_overhead_pct`, `envelope.pqc_over_legacy_size_ratio`, `memory`, `invariants` | 워크로드 오류 0, 최종 SHA-256 100%, 불변식 PASS, 감사 체인 OK, 최종 상태 S4, 전 행 PQC 봉투 존재 |

참고:

- `envelope.pqc_overhead_pct` 공식: `(envelope JSON UTF-8 바이트 길이 − 평문 바이트 길이) / 평문 바이트 길이 × 100`. base64·JSON·AES-GCM 태그·ML-KEM 캡슐화가 모두 포함된 값이라 1 MiB 기준 약 **33.5%**가 나옵니다(같은 크기 평문이면 결정적).
- `batch`의 `blocked_wait_ms`가 "트래픽이 막힌 시간" 분포입니다. `workload.per_phase`의 `S0` 구간에는 게이트에서 기다린 작업이 섞여 들어가므로, 블로킹 대기는 `blocked_wait_ms`를 보세요.
- `control`·`batch`·`large_record`는 full에서 `--seeds` 전체(기본 42~46)를 돌리고, `smoke`는 빠른 확인을 위해 첫 시드(42)만 돌립니다. `scale`은 각 행 수마다 첫 시드(42) 1회입니다.
- `scale`의 중간 `verify_all`(S2/S3)은 수만 행에서 수 분이 걸려 생략했고, S4 최종 검증과 불변식으로 확인합니다. (S2→S3 전이 가드가 실제 DB의 PQC 커버리지 100%를 이미 검사합니다.)

---

## 3. 스모크 실행 (SQLite WAL)

```powershell
cd C:\work\qmigrate_poc
python poc\scripts\run_is_rebuttal_extras.py --profile smoke --out poc\out\is_extras_smoke
```

- 기대: 10~30초, 종료 코드 `0`, 콘솔에 `[control] PASS`, `[batch] PASS`, `[scale] PASS`, `[large_record] PASS`.
- `poc\out\`은 `.gitignore` 대상이라 커밋되지 않습니다(스크래치 전용).
- 선택 실행 예:
  ```powershell
  python poc\scripts\run_is_rebuttal_extras.py --profile smoke --experiments batch,large_record --out poc\out\is_extras_smoke
  python poc\scripts\run_is_rebuttal_extras.py --profile smoke --experiments scale --scale-rows 200,500 --out poc\out\is_extras_smoke
  ```

---

## 4. PostgreSQL 16 본실험 (full)

### 4.1 컨테이너 기동·확인

```powershell
cd C:\work\qmigrate_poc
docker compose -f docker\docker-compose.yml up -d
docker compose -f docker\docker-compose.yml ps
```

- 이미지 `postgres:16-alpine`, 포트 `5432:5432`, DB/사용자 `qmigrate`, 비밀번호 `qmigrate_local_demo`(로컬 실험용 임시 값).
- `STATUS`가 `Up ... (healthy)`인지 확인한 뒤 실행합니다.
- 포트 5432가 이미 쓰이면 `docker\docker-compose.yml`의 `ports`를 `"5433:5432"`로 바꾸고 DSN 포트도 `5433`으로 맞춥니다.

### 4.2 실행

```powershell
cd C:\work\qmigrate_poc
python poc\scripts\run_is_rebuttal_extras.py --dsn "postgresql://qmigrate:qmigrate_local_demo@localhost:5432/qmigrate" --profile full --out paper\zero_downtime_q1\extra_results\is_rebuttal_full
```

- 예상 소요: **약 20~30분**. 대부분 `scale`의 50,000행(`init` 약 2~3분 + 백필 약 7~8분 + 최종 검증)이 차지합니다. 작업 폴더(`poc\out\is_rebuttal_extras_work`)는 `.gitignore` 대상이고, SQLite 파일은 시나리오가 끝날 때 정리됩니다.
- 시간을 나눠 돌리고 싶으면(결과 파일은 각각 생성됨):
  ```powershell
  python poc\scripts\run_is_rebuttal_extras.py --dsn "postgresql://qmigrate:qmigrate_local_demo@localhost:5432/qmigrate" --profile full --experiments control,batch,large_record --out paper\zero_downtime_q1\extra_results\is_rebuttal_cbl
  python poc\scripts\run_is_rebuttal_extras.py --dsn "postgresql://qmigrate:qmigrate_local_demo@localhost:5432/qmigrate" --profile full --experiments scale --out paper\zero_downtime_q1\extra_results\is_rebuttal_scale
  ```
- 100,000행은 명시적 옵션:
  ```powershell
  python poc\scripts\run_is_rebuttal_extras.py --dsn "postgresql://qmigrate:qmigrate_local_demo@localhost:5432/qmigrate" --profile full --experiments scale --scale-rows "2000,10000,50000,100000" --out paper\zero_downtime_q1\extra_results\is_rebuttal_scale_100k
  ```
- 러너는 시나리오마다 `qm_records`·`qm_meta`를 `DROP/CREATE`(`storage.reset()`)하므로 이 DB 전용으로 쓰세요.

### 4.3 종료

```powershell
docker compose -f docker\docker-compose.yml down
# 볼륨까지 비우려면: docker compose -f docker\docker-compose.yml down -v
```

---

## 5. 결과 파일 읽기

`--out` 폴더에 3개 파일이 생깁니다.

| 파일 | 성격 |
|---|---|
| `is_extras_raw.json` | **원시 측정 결과**. 실행 시각(KST)·소요 시간·지연·TPS·RSS가 모두 들어 있음(재실행하면 달라짐) |
| `is_extras_deterministic.json` | **결정적 요약**. 설정·시드·통과 여부·불변식·검증 카운트·감사 체인 등 타이밍과 무관한 필드만 모음 |
| `SHA256SUMS_is_extras.txt` | 위 결정적 요약 파일의 SHA-256 매니페스트 (원시 결과는 타이밍이 있어 의도적으로 해시하지 않음) |

```powershell
Get-Content paper\zero_downtime_q1\extra_results\is_rebuttal_full\SHA256SUMS_is_extras.txt
Get-FileHash paper\zero_downtime_q1\extra_results\is_rebuttal_full\is_extras_deterministic.json -Algorithm SHA256
```

- `Get-FileHash`의 `Hash` 값이 `SHA256SUMS_is_extras.txt` 마지막 줄의 해시와 같아야 합니다(대소문자 무관).
- `is_extras_raw.json`의 `meta`에 `started_at_kst`/`finished_at_kst`, `git_commit`, `python`, `platform`, `cpu_count`, `backend`, `dsn_hint`(비밀번호 마스킹), `seeds_used`, `profile`, `cryptography`, `kem_backend`가 남습니다.
- 같은 프로필·시드·백엔드·커밋이면 `is_extras_deterministic.json`과 그 SHA-256은 재실행해도 같습니다(SQLite 스모크에서 2회 실행 동일 해시로 확인).

---

## 6. 커밋 & 푸시 (집 PC)

```powershell
cd C:\work\qmigrate_poc
git status
git add paper\zero_downtime_q1\extra_results\is_rebuttal_full
git commit -m "exp(is): IS reviewer-defense extra experiments (control, batch, scale, large_record) full PG16 results"
git push origin exp/is-rebuttal-extras
git rev-parse HEAD
```

- 커밋 대상은 `paper\zero_downtime_q1\extra_results\is_rebuttal_full\` 아래 3개 파일뿐입니다. 코드(`poc\scripts\run_is_rebuttal_extras.py`)와 이 문서는 이미 브랜치에 들어 있습니다.
- 결과 JSON에는 호스트·버전·시드가 남으므로 파일명/폴더에 백엔드(`pg_full`)를 구분해 두는 것이 좋습니다(위 경로는 `is_rebuttal_full`).
- `paper/is-submission`·`main` 등 다른 브랜치는 건드리지 않습니다. `git push origin exp/is-rebuttal-extras`만 합니다.

---

## 7. 문제 해결

| 증상 | 원인 · 조치 |
|---|---|
| `PostgreSQL DSN requested but neither 'psycopg' …` | `python -m pip install "psycopg[binary]"` 후 재실행, 또는 `--dsn` 없이 SQLite 스모크 |
| `PostgreSQL connection failed` / connection refused | `docker compose -f docker\docker-compose.yml ps`로 healthy 확인, 포트 5432 충돌 여부 확인 |
| `docker: command not found` / daemon 오류 | Docker Desktop 실행 후 재시도 |
| PowerShell에서 `python`이 안 잡힘 | `py -3 poc\scripts\run_is_rebuttal_extras.py ...` 또는 가상환경 `python` 사용 |
| 한글 요약이 깨져 보임 | 스크립트가 stdout을 UTF-8로 재설정하지만, 콘솔 코드페이지 문제면 `chcp 65001` 후 재실행 |
| `batch`의 `lock_info.kind`가 예상과 다름 | PostgreSQL이면 `postgresql-table-lock`, SQLite이면 `sqlite-write-gate`여야 정상. `dsn_hint`가 `null`이면 SQLite로 실행된 것 |
| 중간에 멈춘 것 같음 (`scale` 50,000행) | `init` 2~3분 + 백필 7~8분 + 최종 검증이 정상 소요입니다. 콘솔 `[run]` 줄과 `poc\out\is_rebuttal_extras_work` 파일 크기로 진행 확인 |
| `pytest`에서 기존 테스트가 깨짐 | `git status`로 이번 브랜치 파일만 바뀌었는지 확인. 라이브러리 코드·기존 테스트는 수정하지 않았습니다 |

---

## 8. 무엇이 어디서 검증되었나 (솔직한 범위)

- **검증됨 (샌드박스, SQLite WAL)**: `python3 poc/scripts/run_is_rebuttal_extras.py --profile smoke --out /tmp/is_extras_smoke` → 종료 코드 0, 4개 실험 모두 불변식 PASS·SHA-256 100%, 결정적 요약 해시 2회 동일. 기존 `poc/tests` 전체 통과(89 passed, 4 skipped: SoftHSM2 3건·PostgreSQL 선택 테스트 1건은 환경 미비로 skip).
- **검증 안 됨 (샌드박스에 Docker/PostgreSQL 서버 없음)**: PostgreSQL 16 `--dsn` 경로. 특히 `batch`의 `BEGIN; LOCK TABLE qm_records IN ACCESS EXCLUSIVE MODE; … COMMIT` 경로와 psycopg 연결은 코드 검토만 했습니다. 집 PC full 실행이 첫 실증이며, 결과의 `batch.runs[].lock_info`가 `kind="postgresql-table-lock"`, `acquired=true`, `released=true`, `passed=true`인지 확인해 주세요.
- **설계 메모 (batch의 PG 잠금)**: PostgreSQL에서는 배치 스레드의 연결이 잠금 트랜잭션을 잡고 그 안에서 S0→S4 전이·백필·검증을 수행한 뒤 `COMMIT`으로 해제합니다. 그 사이 워크로드 스레드는 프로세스 내 게이트에서 대기하므로(엔진의 읽기/쓰기 잠금과 교착하지 않음) `blocked_wait_ms`가 곧 서비스 차단 시간입니다. SQLite에서는 게이트 자체가 `LOCK TABLE`에 해당하는 배타 잠금입니다. 테이블 잠금은 `EXCLUSIVE`가 아니라 `ACCESS EXCLUSIVE`를 사용해 읽기까지 함께 막습니다(실제 정지-세계 유지보수 창과 동일).
- **소프트웨어 키 제공자만 사용**: 이 4개 실험은 HSM 없이 `PassphraseMasterKeySealer` + ML-KEM-768(`kem_backend`는 `meta.kem_backend`에 기록)로 실행됩니다. SoftHSM2/HSM 관련 수치는 기존 E3 결과를 인용하면 됩니다.
- **메모리**: `psutil`이 있으면 우선 사용, 없으면 Linux `/proc/self/statm` 또는 Windows `GetProcessMemoryInfo`(PSAPI)로 대체합니다. 둘 다 불가하면 `memory.available=false`로 남고 나머지 실험은 정상 진행합니다.
