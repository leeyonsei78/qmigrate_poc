# 집 PC OpenCode 일괄 실행 프롬프트 (PostgreSQL 16 본실험)

> 대상: 집 PC `C:\work\qmigrate_poc` · Windows 11 / PowerShell
> 브랜치: `exp/zero-downtime-q1` (`main`은 절대 건드리지 않습니다.)
> 관련 문서: `paper/zero_downtime_q1/PC_RUN_GUIDE.md`, `paper/zero_downtime_q1/PLAN.md`, `docker/docker-compose.yml`

---

## 한 줄 실행 예시

```text
git pull origin exp/zero-downtime-q1 후 paper/zero_downtime_q1/OPENCODE_RUN_PROMPT.md 내용대로 실행해 줘.
```

---

## 붙여넣을 프롬프트

```text
당신은 `C:\work\qmigrate_poc` 저장소의 시니어 보안·암호공학 엔지니어입니다.
`exp/zero-downtime-q1` 브랜치에서 Q-Migrate v2 무중단 PQC 전환 본실험(PostgreSQL 16, E1~E4)을 끝까지 실행하고, 결과 JSON을 커밋·푸시한 뒤 핵심 수치를 보고하세요.

[절대 규칙]
- `main` 브랜치는 절대 수정·체크아웃·머지하지 마세요. 모든 작업은 `exp/zero-downtime-q1` 브랜치에서만 진행합니다.
- 테스트가 실패하거나 실험 러너가 0이 아닌 종료 코드로 끝나면 임의로 수치를 고치거나 건너뛰지 말고, 실패한 테스트·메시지·원인을 그대로 보고하세요.

[실행 단계]

1. 저장소를 `exp/zero-downtime-q1` 최신 상태로 맞추세요.
   cd C:\work\qmigrate_poc
   git fetch origin
   git checkout exp/zero-downtime-q1
   git pull origin exp/zero-downtime-q1
   - `git rev-parse --abbrev-ref HEAD`로 현재 브랜치가 `exp/zero-downtime-q1`인지 확인하세요. (`main` 브랜치 절대 수정 금지)

2. Python 환경과 SoftHSM2(선택)를 준비하세요.
   - `python -c "import psycopg; print(psycopg.__version__)"`로 확인하고, `psycopg`가 없으면 `python -m pip install "psycopg[binary]"`로 설치하세요.
   - `C:\Program Files\SoftHSM2\bin\softhsm2-util.exe`와 `softhsm2-x64.dll`(같은 `bin` 폴더 또는 `lib` 폴더)이 있으면 PowerShell에서 아래 환경변수를 설정하세요. 없으면 이 블록은 건너뛰고 그대로 진행하세요.
       $env:QMIGRATE_SOFTHSM2_UTIL = "C:\Program Files\SoftHSM2\bin\softhsm2-util.exe"
       $env:QMIGRATE_PKCS11_MODULE = "C:\Program Files\SoftHSM2\bin\softhsm2-x64.dll"
     환경변수를 설정했다면 `python -c "import pkcs11"`도 확인하고, 없으면 `python -m pip install python-pkcs11`로 설치하세요.
     (SoftHSM2가 없으면 E3는 `available: false`로 기록되고 E1·E2·E4는 정상 실행됩니다.)

3. Docker로 PostgreSQL 16을 띄우고 `healthy` 상태가 될 때까지 기다리세요. (Docker Desktop이 꺼져 있으면 먼저 실행)
   docker compose -f C:\work\qmigrate_poc\docker\docker-compose.yml up -d
   docker compose -f C:\work\qmigrate_poc\docker\docker-compose.yml ps
   - `docker compose ... ps`의 STATUS가 `healthy`가 될 때까지 몇 초 간격으로 확인하세요. 포트 5432 충돌 등으로 기동하지 않으면 `paper\zero_downtime_q1\PC_RUN_GUIDE.md` 6절(문제 해결)을 참고해 조치하고, 해결되지 않으면 원인을 보고하세요.

4. `poc` 폴더에서 PostgreSQL 선택 테스트를 포함해 전체 테스트가 통과하는지 확인하세요.
   cd C:\work\qmigrate_poc\poc
   $env:QMIGRATE_TEST_DSN = "postgresql://qmigrate:qmigrate_local_demo@localhost:5432/qmigrate"
   python -m pytest -q
   - PostgreSQL 선택 테스트 1개가 skip되지 않고 통과해야 합니다. 실패한 테스트가 있으면 5단계로 넘어가지 말고 실패 내용을 보고하세요.

5. PostgreSQL 16 본실험(E1~E4, `--profile full`)을 실행하세요. `poc` 폴더에서 실행하며 수 분 걸립니다.
   python scripts\run_zero_downtime_e1_e4.py --dsn "postgresql://qmigrate:qmigrate_local_demo@localhost:5432/qmigrate" --profile full --out ..\paper\zero_downtime_q1\pg_full_results.json
   - 콘솔 요약과 종료 코드를 확인하고, 결과 JSON이 `paper\zero_downtime_q1\pg_full_results.json`에 저장됐는지 확인하세요.

6. 실행이 끝나면 PostgreSQL 컨테이너를 종료하세요. (볼륨 `qmigrate_pgdata`는 유지됨. 깨끗이 다시 하려면 같은 명령에 `-v` 추가)
   docker compose -f C:\work\qmigrate_poc\docker\docker-compose.yml down

7. 결과 파일을 점검한 뒤 `exp/zero-downtime-q1` 브랜치에 커밋하고 푸시하세요.
   - `paper\zero_downtime_q1\pg_full_results.json`에 개인 PC 경로(예: `C:\Users\<계정명>\...`), 호스트명, 토큰·비밀번호 같은 비밀값이 남아 있지 않은지 확인하세요. (러너가 DSN 비밀번호는 `***`로 지우지만 반드시 눈으로 확인) 남아 있으면 해당 값을 마스킹하고 무엇을 가렸는지 보고하세요.
   - `git status`로 현재 브랜치가 `exp/zero-downtime-q1`이고 변경 파일이 실험 결과뿐인지 확인하세요. `main`에는 아무것도 하지 마세요.
   - 커밋과 푸시:
       git add paper/zero_downtime_q1/pg_full_results.json
       git commit -m "exp: add PostgreSQL 16 full-run results (E1-E4) for zero-downtime Q1"
       git push origin exp/zero-downtime-q1
     (`poc\out\`는 `.gitignore` 대상이므로 보존할 결과는 추적되는 `paper\zero_downtime_q1\` 경로의 JSON만 커밋하면 됩니다.)

8. 끝나면 아래 항목을 정리해서 보고하세요.
   - 커밋 해시와 `git push` 결과
   - E1: 총 ops(`experiments.E1.workload.total_ops`), TPS(`tps`), 에러율(`error_rate`), 지연시간 p50/p95/p99(`latency_ms.p50_ms/p95_ms/p99_ms`), 최종 SHA-256 검증(`final_verify_S4.sha256_match`/`total`), H1 판정(`h1.accepted`), `invariants.result`, `audit_chain.ok`
   - E2: RPO(`summary.max_rpo_lost_records` 및 시나리오별 `rpo_lost_records`), 최대 RTO(`summary.max_rto_ms`), 시나리오 수·전체 통과(`summary.scenarios_run`, `summary.all_passed`), H2 판정(`h2.accepted`)
   - E3: 소프트웨어 ML-KEM-768 wrap/unwrap p50(µs) vs SoftHSM2(`softhsm2.available`, keystore unlock p50, token AES-GCM combined p50) 및 `comparison` 배율, H3 판정(`h3.accepted`)
   - E4: `result`, `unreadable_states`, `states_explored`, `invariant_violations`, `ablation.unreadable_states`
   - 메타: `meta.backend`(`postgresql`인지), `meta.profile`(`full`), `meta.platform`, `meta.seed`, `meta.started_at`/`finished_at`
```

---

## 참고

- 이 문서는 집 PC OpenCode에 통째로 붙여넣는 일괄 실행용입니다. 세부 옵션·문제 해결은 같은 폴더의 `PC_RUN_GUIDE.md`를 참고하세요.
- 실험은 `exp/zero-downtime-q1` 브랜치에서만 진행하며 `main`은 건드리지 않습니다.
- 결과 JSON은 호스트·버전·시드가 남으므로 다른 PC/백엔드 결과와 섞지 않도록 `pg_full_results.json` 파일명을 유지합니다.
