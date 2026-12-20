# Q1 논문·실험 설계서 — 운영 장벽 해소형 무중단 PQC 전환

> **확정 가제(A안, COSE 직격 · 운영 장벽 해소형)**
> **“Re-encrypting live databases without downtime or data loss: a guarded, auditable procedure for cryptographic key transition”**
>
> **저자:** Jongjae Lee · Independent Researcher · ORCID `0009-0001-2693-1482`
> **브랜치:** `exp/zero-downtime-q1` (저장소 `leeyonsei78/qmigrate_poc`, `main` 미수정)
> **연결 사업 코어:** `Q-Migrate v2` 상용 전환 엔진의 1차 설계·구현 뼈대
> **상태(2026-12-20):** 5회 반복 실측 완료 — Windows 11 · PostgreSQL 16 `--profile full` 본실험 5회(시드 42–46, `repeats/pg_full_5x_summary.json`, 5/5 통과)와 참조 단일 실행(`pg_full_results.json`, 커밋 `d6e9639`), Linux · SoftHSM2 E3 기준선(`baseline_smoke_results.json`) 반영. 사전 가설 최종 판정: **H1 채택(5/5) · H2 채택(5/5) · H3 기각(재정의, Windows 5/5 null) · H4 채택(5/5)**(§6.1, §9). 영문 초고 `manuscript_cose.md`(5회 중앙값·IQR 반영), 재현성 봉인 `repro_manifest.json`.


> **2026-12-20 저녁 개정 메모:** 2026-12-20 COSE 투고 전 리뷰(범위·pre-registered·형식·분량)를 반영해 `manuscript_cose.md`를 운영·보안 관리 프레임으로 재포지셔닝했다(제목·초록 245단어·키워드 7개·Table 재번호·보충자료 S1–S6 분리·선언 추가). 이 문서의 초록·프레임 서술은 낮까지의 기록이며, 현행 원고는 `manuscript_cose.md`와 `supplementary_cose.md`가 기준이다. 같은 날 밤 두 수정본을 합친 원고가 `paper/cose-rewrite` 브랜치에 있다(DB 변경관리 프레임, Word 기준 약 7,200단어, 보충자료 S1–S7, 그림 2개).
---

## 0. 한 줄 요지와 포지셔닝

기업은 PQC(ML-KEM)가 **느려서** 전환을 미루는 것이 아니다. **서비스를 멈출 수 없고, 실패 시 되돌릴 수 있다는 보장이 없고, 전환이 안전하다는 것을 운영자·감사자에게 증명할 수 없기 때문에** 미룬다. 본 논문은 이 **운영 장벽(operational barriers)** 을 정면으로 겨냥한다.

- **이론적 보안 성질의 운영화:** S0~S4 전이 불변식(INV-1~INV-5)과 전수 모델 체킹(E4)으로 “복호화 불가 상태 도달 불가”를 형식화하고, 그것을 **기업 실운영 DB(PostgreSQL) + HSM(SoftHSM2) 환경에서 기술적·운영적 장벽 없이 바로 쓸 수 있는 엔진**으로 구현한다.
- **제목이 곧 논지:** *Removing Operational Barriers to Post-Quantum Migration* — 기존 PQC 성능 벤치마크(“ML-KEM이 RSA보다 빠르다”)가 아니라, **라이브 트래픽 중 무중단 전환(Dual-Write → Online Backfill → Cutover/Seal → Crypto-Shred)** 과 **장애 시 무손실 롤백(RPO=0)** 이라는 운영 문제를 해결한다.
- **기여 요약(C1~C5):**
  - **C1. 형식화된 전환 상태 머신:** S0(Legacy) → S1(Dual-Write/Legacy-Read) → S2(Backfill & Dual-Read Verify) → S3(Cutover & Epoch Seal) → S4(Legacy Key Crypto-Shred), 허용 전이·롤백 전이·Epoch 봉인 다이제스트·Epoch 메타데이터·안전/활성 불변식.
  - **C2. 무중단 온라인 전환 엔진:** 동시 읽기/쓰기 트래픽과 체크포인트 백필 워커가 함께 도는 엔진. 쓰기/읽기 모드가 상태에 따라 원자적으로 바뀌고, 백필은 `set_pqc_if_missing` 조건부 갱신으로 동시 쓰기와 충돌 없이 진행된다.
  - **C3. 장애 주입 기반 롤백 보증:** 백필 25/50/75% 지점 강제 크래시와 HSM 타임아웃을 주입하고, 프로세스 재시작 후 자동 롤백(S2→S1)과 **RPO=0**(전수 복호화·SHA-256 100% 일치)을 실측한다.
  - **C4. 전수 상태 전이 모델 체킹:** 실제 가드 함수를 그대로 실행하는 유한 추상화를 BFS 전수 탐색하여 `unreadable_states == 0`을 확인하고, 가드 제거 어블레이션으로 가드의 필요성을 입증한다.
  - **C5. SoftHSM2 vs 소프트웨어 ML-KEM-768 병목 특성화:** PKCS#11 토큰 연산과 소프트웨어 랩/언랩 지연을 비교해, HSM 상주 키 구조에서 병목이 어디에 생기는지(마스터 KEK 언실 vs 레코드별 랩/언랩) 정량화한다.

---

## 1. 타깃 저널과 편집장 맞춤 포지셔닝

두 저널 모두 Elsevier **구독형(Subscription) 게재 시 게재료 $0** 하이브리드 저널이다(2026 JCR Q1 기준, 투고 전 최신 JCR·APC 표 재확인).

| 순위 | 저널 | Elsevier 약칭 | Editor-in-Chief | 구독형 APC | 논문 포지셔닝 프레임 |
|---|---|---|---|---|---|
| **1순위** | **Computers & Security** | **COSE** | **Steven Furnell** | $0 | “형식적 보안 성질(E4 불변식)을 기업 실운영 DB·HSM에서 **기술적·운영적 장벽 없이 쓰게 만든다**” — *usable security & security management* |
| **2순위** | **Future Generation Computer Systems** | **FGCS** | **Michela Taufer** | $0 | **대규모 동시 부하 처리량·p99 꼬리지연 모델링**, **장애 복구 시간(RTO) 최적화**, **완전 재현 아티팩트(`repro_manifest`)** |

### 1.1 1순위 COSE (EIC: Steven Furnell) — 운영 장벽 해소·관리 가능성 프레임

- **핵심 프레임:** COSE는 기술적 보안 문제와 **보안 관리·조직 운영·사용 가능성(usable security)** 을 함께 다루는 저널이다. 본 논문은 “ML-KEM이 빠르다”가 아니라, **감사자가 납득할 불변식(INV-1~INV-5)을 세우고(E4), 운영자가 서비스 중단·데이터 유실 없이 실행할 수 있는 절차(S0~S4, 롤백 규칙, Epoch 봉인)와 도구(Q-Migrate v2 엔진·실행 스크립트·Docker 재현 환경)를 제공하여 전환의 운영 장벽을 제거한다**는 점을 전면에 둔다.
- **초록/서론 도입 문장 방향:** “PQC 전환의 지배적 장벽은 알고리즘 성능이 아니라 운영 리스크(중단, 롤백 불가, 감사 증명 부재)다. 우리는 전환을 상태 머신과 불변식으로 형식화하고, 그 성질을 실운영 DB·HSM 위에서 장벽 없이 적용·검증·되돌릴 수 있게 만든다.”
- **실무 함의 절(Managerial & Operational Implications) 필수:** 전환 책임자(보안팀·DBA·HSM 운영팀)가 쓰는 체크리스트 — 전이별 진입/이탈 조건, 롤백 창구(S3 비봉인 구간), 키 파기 전 확인 항목, 감사 로그(Epoch 이력·seal digest·해시 체인) 보존.
- **보드 내 PQC/암호 관련 에디터 매칭 메모(투고 전 최신 편집위원회 명단 재확인):**
  - **Atefeh Mashatan** — usable security·프라이버시·PQC 응용/도입 쪽 매칭 후보. 운영 장벽·실무 적용·HCI/관리 관점의 리뷰어로 어울림(커버레터에서 “operational usability of formal migration guarantees” 강조).
  - **Willy Susilo** — 암호학·PQC(격자·서명·키 교환) 이론 쪽 매칭 후보. ML-KEM-768 랩/언랩, 키 계층(L0 Master KEK / L1 KEK / L2 DEK), Epoch seal 다이제스트의 암호학적 건전성 서술을 정확히 맞출 것.
  - **Seungwon Shin** — 시스템·네트워크 보안, 실환경 보안 아키텍처 쪽 매칭 후보. 동시성·장애 주입·롤백 엔진 구현과 시스템 평가 설계의 리뷰어로 어울림.
  - 커버레터에는 특정 에디터를 지목해 압박하기보다, 위 세 축(usable/manageable security · PQC cryptography · systems security)이 모두 논문의 기여(C1~C5)에 대응한다는 점을 간결히 적는다.
- **COSE 투고 체크리스트(예정):** AI 사용 선언, 데이터 가용성 성명(공개 GitHub + 재현 스크립트 + `repro_manifest`), 이해상충 없음, 독립 연구자 소속 표기, ORCID 등록.

### 1.2 2순위 FGCS (EIC: Michela Taufer) — 성능 모델링·RTO 최적화·재현 아티팩트 프레임

- **핵심 프레임:** FGCS는 분산·병렬·대규모 시스템의 **성능 모델링과 시스템 설계**를 중시한다. 본 논문의 E1(동시 부하 중 백필: 처리량 TPS, p50/p95/p99 꼬리지연, 단계별 열화)과 E2(장애 주입 후 **RTO** 분포·최적화: 체크포인트 단위, 롤백 경로 길이, 검증 비용)를 전면에 배치한다.
- **모델링 강조:** 백필 워커와 OLTP 트래픽의 경합 모델(SQLite WAL 락 vs PostgreSQL MVCC), 배치 크기·동시 스레드 수·레코드 크기에 따른 p99 꼬리지연/백필 처리량 트레이드오프, 체크포인트 빈도에 따른 RTO-오버헤드 곡선을 표·그래프로 제시한다.
- **재현 아티팩트 강조:** FGCS의 재현성 기대에 맞춰 **`repro_manifest`(환경·해시·시드·명령)** 를 저장소에 커밋한다: `poc/tools/capture_repro.py`로 생성하는 실행 매니페스트 + `paper/zero_downtime_q1/baseline_smoke_results.json` + Docker Compose + 단일 러너(`scripts/run_zero_downtime_e1_e4.py`) + `pytest` 결정적 테스트.
- **FGCS 적합성 보강(심사 대비):** 통계적 반복(≥5회 반복, 신뢰구간), 확장성 곡선(레코드 수 N=500/1,000/2,000/4,000), 체크포인트 간격 sweep, RTO 분해(재기동·롤백·전수 검증 시간) 표를 최종 투고본에 포함한다.

---

## 2. 초록·서론 프레임 (확정 제목 기준)

**Title (확정 가제):** *Removing Operational Barriers to Post-Quantum Migration: Formalized Zero-Downtime, Rollback-Safe Key Transition for Enterprise Databases and HSMs*

**Abstract (영문 초안, 최종 실측 수치는 PC/PostgreSQL 본실험 후 확정):**

> Enterprises are advised to migrate long-lived encrypted data to post-quantum cryptography (PQC) well before “harvest-now, decrypt-later” risk materializes, yet most databases remain on classical envelopes. The barrier is rarely raw algorithm speed: operators cannot stop production traffic, cannot guarantee that a failed migration is recoverable without data loss, and cannot demonstrate to auditors that the transition preserves decryptability in every intermediate state. We formalize zero-downtime PQC key transition as a five-state machine (S0 Legacy → S1 Dual-Write/Legacy-Read → S2 Backfill & Dual-Read Verify → S3 Cutover & Epoch Seal → S4 Legacy Key Crypto-Shred) with explicit guard conditions, rollback edges, an epoch-seal digest, and safety invariants that make “no unreadable state” a checkable property. We implement the Q-Migrate v2 engine over PostgreSQL 16 and SoftHSM2, supporting concurrent reads/writes, a checkpointed ML-KEM-768 backfill worker, conditional dual-write updates, and automatic rollback. Evaluation shows (E1) live traffic continues with zero errors during backfill; (E2) injected crashes at 25/50/75% backfill progress and HSM timeouts recover by automatic rollback with RPO=0 and 100% SHA-256 verification; (E4) exhaustive exploration of an abstract state space using the production guards yields zero unreadable states; and (E3) quantifies where HSM residency becomes the bottleneck. All artifacts, scripts, and manifests are released for reproduction.

**서론(Introduction) 프레임:**
1. HNDL 위험과 규제 압력은 커지는데 기업 DB 전환은 왜 멈춰 있는가 → **운영 장벽**(무중단, 손실 없는 롤백, 감사 가능한 안전 증명, 키 파기 시점).
2. 기존 연구·도구는 오프라인 배치 마이그레이션·알고리즘 벤치마크·재래핑 비용에 집중; 라이브 트래픽 동시 부하, 체크포인트 재개, 장애 롤백, 전이 안전성 형식 검증을 함께 다루는 연구가 드물다.
3. 본 논문의 접근: (i) 상태 머신·불변식으로 형식화, (ii) 그 불변식을 깨뜨리지 않는 엔진 구현, (iii) 실제 DB·HSM에서의 실측과 장애 주입, (iv) 형식 검증(전수 모델 체킹).
4. 기여 요약(C1~C5) 및 아티팩트 공개.

---

## 3. Novelty 정의 (기존 PQC 성능 벤치마크와의 차별점)

| 기존 연구/도구 유형 | 다루는 것 | 본 논문이 다루는 것(차별점) |
|---|---|---|
| PQC 알고리즘 벤치마크(키 교환·서명 지연/크기) | “ML-KEM이 RSA보다 빠르다”는 마이크로 성능 | **라이브 DB 동시 부하 중** 키 전환의 무중단성·꼬리지연·에러율(E1) |
| 오프라인 배치 마이그레이션/재암호화 | 정지 상태 일괄 변환 비용 | **체크포인트 백필 + Dual-Write + Dual-Read 검증 + Cutover/Seal** 상태 머신(C1·C2) |
| 키 로테이션/봉투 암호화 SDK | 정상 동작 중 키 회전 | **장애 주입 시 자동 롤백·RPO=0**(E2), **불변식·전수 모델 체킹**(E4) |
| HSM 성능 비교 | HSM vs 소프트웨어 연산 지연 | **어느 지점이 병목인지(언실 vs 레코드별 랩/언랩)와 무중단 백필에 대한 함의**(E3) |
| 보안 불변식 형식 검증 | 추상 모델만 검증하는 경우가 많음 | **실제 구현 가드 함수를 그대로 실행하는 추상화 + 가드 제거 어블레이션**으로 필요성까지 입증(C4) |

**Novelty 한 문장:** *To our knowledge, this is the first work that jointly formalizes and implements rollback-safe, zero-downtime PQC key transition for live enterprise databases and HSMs, verifies its safety exhaustively against the production guards, and validates it under concurrent traffic plus crash/HSM-timeout fault injection with RPO=0.*

---

## 4. S0~S4 상태 머신과 불변식

### 4.1 상태 정의 (구현: `poc/src/zero_downtime/state_machine.py`)

| 상태 | 이름 | 쓰기 모드 | 읽기 모드 | 핵심 행위 |
|---|---|---|---|---|
| **S0** | Legacy | `legacy_only` (RSA-2048 봉투) | `legacy_primary` | 기존 RSA-2048-OAEP(AES-256-GCM DEK) 운용 |
| **S1** | Dual-Write / Legacy-Read | `dual_write` (legacy + PQC 봉투 원자적 기록) | `legacy_primary` (실패 시 PQC 폴백) | 신규 쓰기 이중 기록 시작, 아직 백필 없음 |
| **S2** | Backfill & Dual-Read Verify | `dual_write` | `dual_verify` (두 봉투 복호화 결과 SHA-256 일치 확인) | 체크포인트 백필(legacy-only 행 → PQC), 검증 실패 카운트 |
| **S3** | Cutover & Epoch Seal | 비봉인: `dual_write` / **봉인 후: `pqc_only`** | 비봉인: `pqc_primary_verify` / **봉인 후: `pqc_only`** | 읽기 PQC 전환, 전수 검증, **Epoch Seal 커밋**(롤백 창구 닫힘) |
| **S4** | Legacy Key Crypto-Shred | `pqc_only` | `pqc_only` | 봉인·유예 확인 후 레거시 키 파기(되돌릴 수 없음, 흡수 상태) |

### 4.2 허용 전이와 가드

**전방 전이(forward):**

| 전이 | 가드 요약 | 의미 |
|---|---|---|
| S0 → S1 | PQC 키 active·사용 가능, 레거시 키 사용 가능 | 이중 쓰기 시작 |
| S1 → S2 | PQC 키·레거시 키 사용 가능 | 백필 단계 진입, 이 시점의 legacy-only 행 수를 `backfill_total`로 스냅샷 |
| S2 → S3 | `pending_backfill == 0`, `verify_fail == 0`, 전 행 PQC 사본 보유, PQC 키 사용 가능 | 검증 완료된 백필만 컷오버 |
| S3 → S4 | **`sealed == true`**, 전 행 PQC 사본 보유, `verify_fail == 0`, 유예 경과, 레거시 키 생존, PQC 키 사용 가능 | 봉인 후에만 레거시 키 파기 |

**롤백 전이(rollback):**

| 전이 | 가드 요약 | 의미 |
|---|---|---|
| S1 → S0 | 레거시 키 생존, `backfill_done == 0`, 전 행 레거시 사본 보유 | 백필 전이면 이중 쓰기 해제 |
| S2 → S1 | 레거시 키 생존, 전 행 레거시 사본 보유 | 백필 중단, 레거시 읽기 권위로 복귀(부분 백필 PQC 사본은 휴면) |
| S3 → S2 | **`sealed == false`**, 레거시 키 생존, 전 행 레거시 사본 보유 | 봉인 전 컷오버만 되돌림(봉인 후에는 차단) |
| S4 → (없음) | — | 키 파기는 비가역, 흡수 상태 |

**Epoch Seal(상태 내 연산, S3):** 전 행 PQC 사본·백필 완료·검증 실패 0을 확인한 뒤, Epoch 메타데이터(epoch_id, 상태=S3, suite, legacy/pqc 키 id·version, backfill_total/done/verify_ok/verify_fail)의 canonical JSON에 대한 **SHA-256 seal digest**를 커밋한다. 봉인 후 S3→S2 롤백은 가드에서 차단되며, INV-5가 메타데이터 변조를 탐지한다.

### 4.3 Epoch 메타데이터 (구현: `EpochMetadata`)

`epoch_id`, `state`, `legacy_key_id/version`, `pqc_key_id/version`, `suite`, `created_at/updated_at`, `backfill_total/done/verify_ok/verify_fail`, `checkpoint_record_id`, `sealed`, `seal_digest`, `sealed_at`, `legacy_shredded`, `shredded_at`, `transition_count`, `history[]`(전이별 from/to/kind/reason/at/guard_snapshot). 저장소의 `qm_meta(key='epoch')`에 모든 행 처리 후(체크포인트)마다 영속화되어 크래시 후 재기동이 이어서 복구/롤백할 수 있다.

### 4.4 안전 불변식(Safety) · 활성 조건(Liveness)

**Safety Invariants (`check_invariants`):**
- **INV-1 (Readability precondition):** 레거시 키는 살아 있어야 한다. 단 S4에서 `legacy_shredded`가 기록된 경우 예외.
- **INV-2 (No premature crypto-shred):** S4는 봉인된 Epoch, 전 행 PQC 사본, 검증 실패 0을 만족해야만 도달 가능.
- **INV-3 (Cutover completeness):** S3/S4는 전 행 PQC 사본 보유, 백필 잔여 0, 검증 실패 0.
- **INV-4 (Rollback capability):** S0/S1/S2의 모든 행은 레거시 사본을 보유(레거시 읽기·롤백 가능).
- **INV-5 (Epoch seal integrity):** 봉인된 Epoch의 `seal_digest`는 메타데이터로부터 재계산한 값과 일치해야 한다.

**Liveness:**
- **L-1:** S2에서 백필이 완료·검증되면 S2→S3가 활성화된다.
- **L-2:** S3가 봉인되고 유예가 경과하면 S3→S4가 활성화된다.
- **L-3:** S0~S3의 모든 상태는 최소 하나의 합법적 전방/롤백 출구를 가진다(S4만 흡수 상태).

**모델 체커의 판정 명제:** 위 전이·가드·이벤트(WRITE, ADVANCE, BACKFILL_STEP, SEAL, ROLLBACK, CRASH, HSM_TIMEOUT, INJECT_VERIFY_FAIL, SHRED_ATTEMPT)의 모든 도달 가능한 조합에서 **복호화 불가 상태(`unreadable_states`) = 0**. 각 상태의 읽기 가능성은 행 원형(archetype: legacy-only는 레거시 키, dual은 둘 중 하나, pqc-only는 PQC 키)으로 판정한다.

---

## 5. 실험 설계 (E1~E4)

### 공통 실험 환경

| 항목 | 로컬 스모크(CI/개발) — 기준선 실측 | 집 PC 본실험 — 완료(2026-12-20) |
|---|---|---|
| 호스트/OS | Linux 6.12 x86_64 · 4 CPU · Python 3.12.16 · cryptography 50.0.2 | **Windows 11 (10.0.26300) AMD64 · 12 CPU · Python 3.13.3 · cryptography 51.0.1** |
| 저장소 | SQLite WAL(스레드별 연결, busy_timeout, `ON CONFLICT` 원자 갱신) | **PostgreSQL 16** (`docker/docker-compose.yml`, `psycopg`, `synchronous_commit=on`) |
| 키 저장소 | `LocalKeyManager`(scrypt 봉인) 또는 SoftHSM2 `Pkcs11HsmSealer` | SW scrypt E3만 실행(해당 호스트에서 SoftHSM2 미탐지 → E3 `softhsm2.available=false`); HSM E3 실측은 Linux 기준선에서 확보 |
| PQC | ML-KEM-768 (`cryptography` 네이티브, kyber-py 폴백) | 동일 (`cryptography-native`, `mlkem_native_available=true`) |
| 레거시 | RSA-2048-OAEP 봉투 + AES-256-GCM | 동일 |
| 레코드 | 합성 평문 96~384B, 시드 고정 20261220, 120건 | 2,000건(동시 워크로드 중 신규 레코드 삽입 포함, 최종 9,641행) |
| 러너 | `poc/scripts/run_zero_downtime_e1_e4.py --profile smoke` | `--dsn ... --profile full --out out\zero_downtime\pg_full_results.json` |
| 반복 | 스모크 1회(기능 검증 기준선) | **본실험 5회 반복**(시드 42–46, 18:17–18:27 KST, 5/5 통과) + 참조 단일 실행 1회(2분 28초); 중앙값·IQR 주 수치는 §9.6 |

### E1 — PostgreSQL 동시 부하 중 무중단 백필

- **질문:** 라이브 읽기/쓰기 트래픽이 도는 동안 S0→S1→S2(백필)→S3(컷오버·봉인)→S4(파기)를 수행할 때 서비스 중단·에러가 없고 꼬리 지연은 얼마나 증가하는가?
- **절차:** 레코드 시드(S0) → `ConcurrentWorkload` 시작(읽기 스레드 R, 쓰기 스레드 W; 새 레코드 삽입 포함) → S0 워밍업 구간 샘플 → S1 전환·체류 → S2 전환·`run_backfill`(배치 128) → S2 전수 검증 → S3 컷오버·체류·전수 검증 → `seal` → S4 전환·체류 → 워크로드 정지 → 최종 전수 검증(워크로드가 기록한 모든 레코드의 기대 SHA-256 대조 포함).
- **지표:**
  - 전체·단계별(S0/S1/S2/S3-unsealed/S3-sealed/S4) **ops, TPS, p50/p95/p99/max 지연(ms), 에러율**.
  - 백필 처리량(rec/s), 전이 소요(ms), `verify_fail`, 전수 SHA-256 일치 수(N/N), 불변식 PASS, 감사 체인 무결성, Epoch seal digest.
- **합격 기준:** 에러율 `0.0000%`, 최종·중간 전수 검증 오류 0·불일치 0, `passed=true`.
- **분석 계획:** 백필 구간 p95/p99 열화 비율, 처리량-꼬리지연 트레이드오프(배치 크기·스레드 수 sweep), SQLite WAL vs PostgreSQL MVCC 비교(로컬 스모크 vs PC 본실험).

### E2 — 25/50/75% 강제 종료·HSM 타임아웃 장애 주입 및 자동 롤백 (RTO/RPO=0)

- **질문:** 백필 도중 프로세스가 강제 종료되거나 HSM이 타임아웃하면, 시스템은 손실 없이 롤백하고 서비스를 회복하는가?
- **장애 모델:**
  - **SimulatedCrash:** 영속화된 백필 진행률이 목표 비율(25/50/75%)에 도달한 레코드의 체크포인트 저장 직후 `SimulatedCrash` 예외로 프로세스 사망을 모사. 이후 `engine.close()`로 키·연결을 모두 해제하고 `ZeroDowntimeEngine.reopen()`으로 새 프로세스처럼 재기동.
  - **HsmTimeoutError:** 백필 워커의 키 연산(wrap/unwrap) 중 진행률 50% 지점에서 타임아웃 예외 주입(동시 워크로드 스레드는 주입 대상에서 제외하는 스레드-로컬 스코프).
- **절차:** S0→S1→S2 준비(+소규모 동시 워크로드로 커밋된 쓰기 존재) → 백필 중 장애 주입 → 크래시 시점 체크포인트·카운터 기록 → 재기동 → `recover_after_fault()` 자동 롤백(S2→S1) → 전수 복호화·SHA-256 검증(시드 행 + 워크로드가 커밋한 모든 행, 기대 해시 대조) → 불변식·감사 체인 확인 → (테스트) S1부터 재개해 S4 완주.
- **지표:** 장애 유형·시점(`backfill_done/total`), 체크포인트 레코드, 롤백 경로, 최종 상태, **RTO(재기동→롤백→전수 검증 완료, ms)** 및 롤백 단독 시간, **RPO 손실 레코드 수(=0)**, 검증 일치율(100%), 불변식 PASS, 감사 체인.
- **합격 기준:** 모든 시나리오에서 장애 주입 확인, 자동 롤백 완료(최종 S1), `rpo_lost_records == 0`, `sha256_match == total`, 불변식 PASS, RTO ≤ 5,000ms(레코드 ≤400건 기준).

### E3 — SoftHSM2 vs 소프트웨어 ML-KEM-768 병목 비교

- **질문:** 키가 HSM에 상주할 때 무중단 백필의 병목은 어디인가 — 마스터 KEK 언실(토큰 연산)인가, 레코드별 ML-KEM 랩/언랩인가?
- **절차:**
  1. 소프트웨어 기준선: `PassphraseMasterKeySealer` 키스토어에서 ML-KEM-768 `wrap_dek_for_key`/`unwrap_dek_for_key` 반복 측정(감사 로그 비활성), 미니 백필(16건) 처리량.
  2. SoftHSM2: 임시 토큰 초기화(`softhsm2-util --init-token --module <lib>`) → `Pkcs11HsmSealer` 키스토어 생성·언락(`km.unlock`) p50(토큰 AES-GCM 1회 복호화), ML-KEM 랩/언랩 반복, **원시 PKCS#11 AES-GCM 32B 암·복호화 왕복 지연**(토큰 상주 키), HSM 봉인 키스토어로 미니 백필 처리량.
- **지표(µs, p50/p95/p99):** SW ML-KEM wrap/unwrap, SoftHSM2 unlock, 토큰 AES-GCM encrypt/decrypt/round-trip, 비율(HSM/소프트웨어), SW vs HSM-봉인 키스토어 미니 백필 rec/s.
- **분석 계획:** 현 `Pkcs11HsmSealer`는 프로세스 기동/언락 시 마스터 KEK를 토큰으로 1회 언실하고 이후 레코드별 ML-KEM 연산은 프로세스 내 소프트웨어로 수행한다. 따라서 **매 키 연산을 HSM 왕복으로 강제하는 설계**와의 비용 차이를 정량화하고, 논문에서는 “HSM 상주형 키 계층에서의 배치·캐시·세션 전략”을 논의한다.

### E4 — 상태 전이 전수 모델 체킹 (복호화 불가 상태 도달 불가)

- **질문:** S0~S4 상태 머신의 모든 도달 가능한 조합(동시 요청·전이 시도·장애·롤백·검증 실패·조기 파기 시도)에서 복호화 불가 상태에 도달할 수 있는가?
- **모델:** `ModelState(phase, sealed, seal_digest, legacy_key_alive, pqc_key_alive, legacy_only, dual, pqc_only, backfill_total, backfill_done, verify_fail, legacy_shredded)`; 행 원형별 수는 0..2로 유계(포화 카운트). 모든 상태 전이는 실제 `apply_transition`, 봉인은 실제 `seal_epoch`, 불변식은 실제 `check_invariants`를 호출한다.
- **이벤트:** `WRITE`(상태별 쓰기 모드), `ADVANCE`, `BACKFILL_STEP`, `SEAL`, `ROLLBACK`, `CRASH`, `HSM_TIMEOUT`, `INJECT_VERIFY_FAIL`, `SHRED_ATTEMPT`(임의 상태에서 레거시 키 파기 시도).
- **절차:** 초기 상태 S0에서 BFS로 도달 가능한 전체 상태 그래프를 탐색, 각 상태에서 (a) 행 원형별 판독 가능성, (b) INV-1~INV-5를 평가하고, 허용 전이 7개(전방 4 + 롤백 3)가 모두 탐색되었는지 확인한다. 추가로 **어블레이션**: 전방 가드(백필 완료·봉인·유예)를 모두 제거한 모델을 탐색하여 `unreadable_states > 0`이 나타남을 확인(가드가 실제로 필요함을 입증).
- **지표:** `states_explored`, `transitions_explored`, `max_depth`, **`unreadable_states`**, `invariant_violations`, `all_edges_covered`, `guard_blocks`(가드가 차단한 시도 수), 어블레이션 `unreadable_states`, 반례 경로.
- **합격 기준:** 본 모델 `unreadable_states == 0`, `invariant_violations == 0`, `all_edges_covered == true`, 그리고 어블레이션 `unreadable_states > 0`.
- **한계 명시:** 유계 추상화(행 원형별 0..2)에 대한 전수 탐색이며 무한 상태 공간의 정리 증명은 아니다. 최종 논문에는 LTS/TLA+ 스타일 명세와의 대응 및 확장을 향후 과제로 적는다.

---

## 6. 사전 고정 가설 (Pre-registered Hypotheses H1~H4)

가설과 합격·기각 기준은 **PC/PostgreSQL 본실험 수행 전에 고정**하며, 러너가 동일 기준으로 자동 판정한다(`evaluate_h1`, E2 `h2`, E3 `h3`, E4 결과).

| ID | 가설(영문) | 합격 기준(고정) | 기각 조건 |
|---|---|---|---|
| **H1** (Zero-downtime) | *Under concurrent live read/write traffic, online backfill completes with zero errors, and read/write tail latency during S2 stays within twice the S0 baseline (or baseline + 5 ms for sub-5 ms baselines).* | E1: `error_rate == 0` AND `p95_S2 ≤ max(2·p95_S0, p95_S0+5ms)` AND `p99_S2 ≤ max(2·p99_S0, p99_S0+5ms)` AND 최종 전수 SHA-256 100% | 에러율 > 0 또는 S2 p95/p99가 한도를 초과 |
| **H2** (Rollback-safe, RPO=0) | *After a crash at any of 25/50/75% backfill progress, or an HSM timeout mid-backfill, automatic rollback restores a fully consistent S1 epoch with RPO=0 and completes within 5 s.* | E2: 모든 시나리오(25/50/75% 크래시 + 50% HSM 타임아웃)에서 장애 주입, S2→S1 자동 롤백, `rpo_lost_records == 0`, `sha256_match == total`, 불변식 PASS, `RTO ≤ 5000 ms` | 어느 시나리오든 데이터 손실·복호화 실패·RTO 초과 |
| **H3** (HSM bottleneck) | *If key operations are forced to HSM round-trips, SoftHSM2 becomes the bottleneck: a per-operation PKCS#11 AES-GCM round-trip p50 is at least 3× the software ML-KEM-768 DEK wrap p50.* | E3: `token_aes_gcm_round_trip_p50 ≥ 3 × sw_mlkem_wrap_p50` (토큰 미탐지 시 판정 불가로 별도 기록) | 비율 < 3 (또는 토큰 미탐지) — 이 경우에도 unlock 비율·미니 백필 처리량·병목 위치를 보고 |
| **H4** (Formal safety) | *Exhaustive exploration of the abstract transition system — executing the production guards — reaches zero unreadable states, covers every state-machine edge, and guard ablation exposes unreadable states.* | E4: `unreadable_states == 0` AND `invariant_violations == 0` AND `all_edges_covered` AND `ablation.unreadable_states > 0` | 복호화 불가 상태 ≥1, 불변식 위반 ≥1, 미탐색 전이, 또는 어블레이션에서도 위반 0 |

### 6.1 사전 가설 최종 판정 (2026-12-20, 기준 조작 없음)

| ID | 판정 | 실측 근거(출처 JSON) |
|---|---|---|
| **H1** (Zero-downtime) | **채택 (accepted=true)** | PostgreSQL 16 풀 실행: 에러율 **0.0** (150,640 ops / 에러 0), S0 p95 **6.4651ms** → 백필 S2 p95 **10.0993ms** = **1.562×** (한도 `max(2×6.4651, 6.4651+5)=12.9302ms` 이내), S2 p99 **12.1382ms** = S0 p99 **0.395×** (한도 61.52ms 이내), 최종 전수 SHA-256 **9,641/9,641** |
| **H2** (Rollback-safe, RPO=0) | **채택 (accepted=true)** | PostgreSQL 16 풀 실행 4개 시나리오(크래시 25/50/75% + HSM 타임아웃 50%): 전건 장애 주입·자동 롤백 S2→S1·`rpo_lost_records=0`·SHA-256 100%(427/427·456/456·484/484·456/456)·불변식 PASS. **최대 RTO 793.534ms**(평균 728.153ms, 롤백 단독 최대 68.001ms) ≤ 5,000ms |
| **H3** (HSM bottleneck) | **기각 · 재정의 (accepted=false)** | Linux 기준선 SoftHSM2 실측: 토큰 AES-GCM 왕복 p50 **63.0µs** vs 소프트웨어 ML-KEM-768 wrap p50 **65.4µs** → 비율 **0.96× < 3×** 기준 미달로 기각. 원인: 본 엔진은 레코드마다 PKCS#11 왕복을 하지 않고 **마스터 KEK를 세션 언락 시 SoftHSM2 AES-GCM으로 1회 언실**한 뒤 프로세스 메모리에서 레코드별 ML-KEM-768 랩/언랩을 수행한다. 병목은 레코드 연산이 아니라 **언락 1회(p50 1,367.6µs ≈ SW ML-KEM wrap의 20.91배)** 로 이동 → 가설을 “레코드당 연산 병목”에서 “세션 언락·상주 키 관리 병목”으로 재정의(§9.4). Windows 풀 실행의 E3는 해당 호스트에 SoftHSM2가 없어 `available=false`, `h3.accepted=null`(판정 불가)로 기록되고 SW 기준선만 확보(wrap p50 96.3µs, unwrap p50 245.9µs, 미니 백필 251.88 rec/s) |
| **H4** (Formal safety) | **채택 (accepted=true)** | E4(BFS 전수 탐색): 상태 **128**개·전이 시도 **1,152**회·최대 깊이 11, `unreadable_states=0`, `invariant_violations=0`, 허용 전이 7/7 탐색(`all_edges_covered=true`), 가드 차단 732회. 가드 제거 어블레이션: `unreadable_states=48`, `invariant_violations=724` → 가드 필요성 입증. 두 실행(PG 풀·Linux 스모크)에서 동일 결과 |

> **스모크 단계 관찰(참고, 부록 A):** H1·H2·H4는 로컬 SQLite WAL 스모크에서도 합격, H3는 Linux SoftHSM2 기준선(80회 반복)에서 0.96×로 기각되었다(SoftHSM2 2.6.1은 호스트 CPU를 쓰는 소프트웨어 토큰이므로 토큰 AES-GCM 왕복 63.0µs < 소프트웨어 ML-KEM wrap 65.4µs). H3 기준은 조작하지 않고 그대로 두었고, 본실험(PostgreSQL 16)에서 H1·H2·H4를 동일 기준으로 재판정해 모두 채택되었다.
>
> **5회 반복(시드 42–46) 확인:** H1·H2·H4 **5/5 채택**, H3는 Windows 호스트 SoftHSM2 미탐지로 **5/5 `null`**(`softhsm2_available=false`). 중앙값·IQR 주 수치: E1 총 ops **151,548**(IQR 934), S2/S0 p95 비율 **1.575**(IQR 0.109), 최종 검증 **9,623/9,623**(IQR 20); E2 최대 RTO **574.957ms**(IQR 35.267); E3 SW wrap p50 **66.0µs**(IQR 3.4)·unwrap p50 **182.3µs**(IQR 7.2); E4 구조 지표 5/5 동일(128상태·unreadable 0·어블레이션 48). 상세 표는 §9.6.

---

## 7. 논문 구성안 (투고본 목표)

1. **Introduction** — HNDL·규제 압력, 운영 장벽 4가지(무중단·롤백·감사 증명·키 파기), 기여(C1~C5).
2. **Related Work** — PQC 마이그레이션 전략(NIST IR 8547 등), DB 암호화·키 회전, 온라인 스키마/데이터 마이그레이션, HSM/PKCS#11 성능, 형식 검증(모델 체킹)과 보안 불변식.
3. **Threat Model & Requirements** — 기밀성(HNDL), 무결성, 가용성(무중단), 롤백 가능성(RPO=0), 감사 가능성, 키 파기(완전 삭제).
4. **S0~S4 State Machine & Invariants** — 정의, 전이/가드 표, 롤백 규칙, Epoch Seal, 불변식·활성 조건, 예시 타임라인 그림.
5. **Q-Migrate v2 Engine Design & Implementation** — 봉투 형식(Dual-Read SDK), 저장소 추상화(SQLite WAL/PostgreSQL), 조건부 백필 갱신, 체크포인트·복구, 동시성(RW 잠금·스레드 스코프 장애 주입), 키 계층(HSM 봉인), 감사 로그.
6. **Evaluation** — 실험 환경(하드웨어·버전·시드·반복), E1(표: 단계별 TPS·p95/p99·에러율; 그림: 시간축 지연), E2(표: 시나리오별 체크포인트·롤백 경로·RTO·RPO·일치율), E3(표: 키 연산 µs·비율·처리량), E4(표: 상태 수·전이 수·불변식·어블레이션), 가설 판정표, 확장성·민감도 분석.
7. **Discussion** — 운영 장벽 해소 관점(전환 런북·감사 보고서 템플릿), HSM 상주 설계 지침, 한계(N이 단일 호스트·합성 데이터, 추상 모델의 유계성, SoftHSM2 소프트 토큰).
8. **Threats to Validity & Conclusion** — 내적·외적 타당도, 재현성, 향후 과제(다중 노드·분산 DB, TLA+ 증명, 실제 HSM 벤더).
- **부록/보충자료:** Artifact Appendix(저장소·브랜치·커밋·실행 명령·`repro_manifest` 해시), 전체 결과 JSON.

---

## 8. 재현성 · 산출물 · 실행 계획

### 8.1 저장소 산출물(브랜치 `exp/zero-downtime-q1`)

```
poc/src/zero_downtime/
  state_machine.py     S0~S4, 가드, 롤백, EpochMetadata, seal digest, 불변식
  storage.py           StorageAdapter / SQLiteStorage(WAL) / PostgresStorage(psycopg)
  engine.py            ZeroDowntimeEngine, ConcurrentWorkload, 지연 통계
  fault_injection.py   FaultInjector, SimulatedCrash, HsmTimeoutError, E2 하네스, complete_migration
  model_checker.py     E4 전수 BFS 모델 체커 + 가드 어블레이션
poc/tests/test_zero_downtime.py
poc/scripts/run_zero_downtime_e1_e4.py
docker/docker-compose.yml            PostgreSQL 16 서비스
paper/zero_downtime_q1/PLAN.md       본 문서
paper/zero_downtime_q1/PC_RUN_GUIDE.md
paper/zero_downtime_q1/baseline_smoke_results.json   로컬 스모크 기준선 결과
paper/zero_downtime_q1/repeats/pg_full_5x_round1_seed42.json ~ round5_seed46.json   5회 반복 원본(시드 42–46)
paper/zero_downtime_q1/repeats/pg_full_5x_summary.json   5회 반복 중앙값·Q1·Q3·IQR 요약
poc/scripts/summarize_repeats.py      반복 결과 집계 스크립트
paper/zero_downtime_q1/run_5x_pg.ps1  5회 반복 원샷 스크립트
```

### 8.2 재현 명령 요약 (상세: `PC_RUN_GUIDE.md`)

```powershell
# 집 PC (C:\work\qmigrate_poc)
git fetch origin
git checkout exp/zero-downtime-q1
git pull origin exp/zero-downtime-q1
cd C:\work\qmigrate_poc\poc
python -m pytest -q
python scripts\run_zero_downtime_e1_e4.py --profile smoke
# PostgreSQL 16 본실험
docker compose -f C:\work\qmigrate_poc\docker\docker-compose.yml up -d
python scripts\run_zero_downtime_e1_e4.py --dsn postgresql://qmigrate:qmigrate_local_demo@localhost:5432/qmigrate --profile full --out out\zero_downtime\pg_full_results.json
docker compose -f C:\work\qmigrate_poc\docker\docker-compose.yml down
```

### 8.3 원자료·매니페스트 규칙

- 모든 결과 JSON에는 환경(`platform`, `python`, `cryptography`, `kem_backend`, `backend`, `seed`, 시작/종료 시각)이 기록된다.
- 결과 JSON·`poc/out/zero_downtime/` 원본은 `poc/tools/capture_repro.py` 기반 `repro_manifest`와 함께 커밋하여 해시로 고정한다(본실험 후).
- 실험 시드·레코드 수·스레드 수·배치 크기는 결과 JSON의 `config`에 남는다.
- 사내 실데이터·비밀값은 사용하지 않는다: 평문은 전부 결정적 합성 문자열, SoftHSM2 PIN·임시 비밀번호는 로컬 데모용 공개 값이다.

### 8.4 진행 상태와 남은 단계(2026-12-20 갱신)

- [x] Windows 11 집 PC·Docker PostgreSQL 16에서 `--profile full` 실행 → `pg_full_results.json` 커밋 `d6e9639`로 푸시(1회 실행, 2분 28초).
- [x] H1~H4 최종 판정 고정(§6.1, §9). H3는 Linux 기준선 SoftHSM2 실측으로 기각·재정의.
- [x] `paper/zero_downtime_q1/repro_manifest.json` 생성(코드·스크립트·결과 JSON SHA-256 봉인).
- [x] COSE 초고 `paper/zero_downtime_q1/manuscript_cose.md` 작성(제목·저자·비교표·RQ/H·형식 모델·E1~E4 실측 표·Threats to Validity).
- [x] ≥5회 반복 실행·중앙값/IQR 반영 — PostgreSQL 16 full 5회(시드 42–46) 전 회차 H1·H2·H4 채택, `repeats/pg_full_5x_summary.json` 커밋·푸시, 논문 Abstract·§6(Table 6a/8a/9a/11a)·§7.4·§8·Data Availability와 PLAN §9.6에 반영, `repro_manifest.json` 최종 봉인.
- [ ] (투고 전 보강) Windows 동일 호스트 SoftHSM2 E3 재측정(`--experiments E3 --e3-iterations 300`), 레코드 수/배치 크기/체크포인트 간격 sweep, 실제 하드웨어 HSM 벤더 검증, TLA+/LTS 명세 대조 — §9.7 참조.

---

## 9. 본실험 실측 결과 — PostgreSQL 16 풀 실행(참조 단일 + 5회 반복) + Linux SoftHSM2 E3 (2026-12-20)

### 9.1 데이터 검증과 민감정보 점검

- **원본:** `paper/zero_downtime_q1/pg_full_results.json` (커밋 `d6e9639`, SHA-256 `2661ff5e5bbbcc606cba8d4df85df9acf2037df0faa419d828cbdeae1c6829af`), `paper/zero_downtime_q1/baseline_smoke_results.json` (SHA-256 `244862ab3daae03fc4d613a030a62182a5c09c6860eba96980f5a4c3792b8d48`).
- **5회 반복 산출물:** `paper/zero_downtime_q1/repeats/pg_full_5x_round1_seed42.json` ~ `round5_seed46.json`(회차별 원본)과 `paper/zero_downtime_q1/repeats/pg_full_5x_summary.json`(중앙값·Q1·Q3·IQR 집계, 커밋 `d041267` 결과 파일). 리포지토리 LF 파일 기준 SHA-256은 §9.6 및 `repro_manifest.json`에 등재.
- **민감정보 점검:** `pg_full_results.json`·`baseline_smoke_results.json` 전체를 호스트명·로컬 경로(`C:\Users\...`, `/home/...`)·메일·비밀번호 패턴으로 검색해 **일치 0건** 확인. `meta.dsn_hint`는 이미 `postgresql://***@localhost:5432/qmigrate`로 마스킹되어 있고 사용자명·비밀번호·호스트 식별자 없음. 평문은 전부 결정적 합성 문자열. **추가로 5회 반복 원본 5개와 요약 JSON 전체를 같은 패턴(사용자 경로·호스트명·비밀번호·이메일·토큰)으로 검사해 민감정보 0건 확인** — 요약 JSON의 `inputs[].path`에는 작업 폴더 경로 `C:\work\qmigrate_poc\paper\zero_downtime_q1\repeats\...`만 있고 사용자명·호스트명은 없음(`token_aes_gcm` 등 `token` 문자열은 AES-GCM 토큰 지표명일 뿐 비밀값 아님). **실측 수치는 일절 수정하지 않음.**
- **정합성 검증(스크립트 대조):** E1 세 번의 전수 검증 모두 `verified == total == sha256_match`, mismatch/error/external_mismatch 0; E2 네 시나리오 모두 `sha256_match == total`, `rpo_lost_records=0`, `invariants=PASS`, `audit_chain.ok=true`; H1~H4 판정 필드가 기준식과 일치. 5회 반복은 `rounds_passed=5/5`, `all_rounds_passed=true`, `round_ok=true` 5/5.
- **환경·백엔드 구분(반드시 분리 표기):**

| 실행 | 호스트/OS | 저장소 백엔드 | 프로필 | Python / cryptography | E1·E2·E4 | E3 HSM |
|---|---|---|---|---|---|---|
| **5회 반복 본실험(주 수치, n=5)** | Windows 11 10.0.26300 AMD64 · 12 CPU | **PostgreSQL 16** (Docker `postgres:16-alpine`) | `full`, 시드 42–46 | 3.13.3 / 51.0.1 (`cryptography-native`) | 실측 5회(전 회차 통과) — 중앙값·IQR §9.6 | **미탐지 5/5(`softhsm2_available=false`) → SW 기준선만(null 5/5)** |
| **참조 단일 실행(n=1)** | Windows 11 10.0.26300 AMD64 · 12 CPU | **PostgreSQL 16** (Docker `postgres:16-alpine`) | `full`, 시드 20261220 | 3.13.3 / 51.0.1 (`cryptography-native`) | 실측 1회 — 상세 표 §9.2~9.5 | **미탐지(`softhsm2.available=false`) → SW 기준선만** |
| **기준선(보조)** | Linux 6.12 x86_64 · 4 CPU | SQLite WAL | `smoke` | 3.12.16 / 50.0.2 (`cryptography-native`) | 스모크(기능 검증) | **SoftHSM2 실측(80회 반복)** |

> 논문 표·본문에서는 PostgreSQL 16 풀 실측(E1·E2·E4 및 E3 소프트웨어 기준선)과 Linux SoftHSM2 실측(E3 HSM 부분)을 항상 출처와 함께 분리 표기한다. 두 실행의 하드웨어·백엔드가 달라 E3 비율은 같은 Linux 스모크 실행 내부의 짝지은 수치로만 계산한다. **논문 주 수치는 5회 반복(시드 42–46)의 중앙값·IQR(§9.6)이고, 참조 단일 실행(시드 20261220)은 §9.2~9.5의 상세 표·Epoch 증거용으로만 쓴다.**

### 9.2 E1 — PostgreSQL 16 동시 부하 중 무중단 백필 — 참조 단일 실행 (full, seed 20261220, 2026-12-20 17:52:56~17:55:24 KST)

설정: records 2,000 · read_threads 4 · write_threads 4 · workload_seconds_target 20.0 · seed 20261220 · batch_size 128. 총 워크로드 창 110.0132s, **150,640 ops**(읽기 97,139 / 쓰기 53,501, 커밋된 쓰기 53,501), 오류 0, 오류율 0.0, 전체 TPS 1,369.29(읽기 882.98 / 쓰기 486.31).

| 단계 | ops | 읽기 | 쓰기 | approx TPS | p50 (ms) | p95 (ms) | p99 (ms) | max (ms) | 창 (s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| S0 (Legacy) | 1,260 | 936 | 324 | 2,392.93 | 1.9996 | **6.4651** | **30.76** | 60.323 | 0.5266 |
| S1 (Dual-Write) | 471 | 331 | 140 | 1,674.73 | 3.4033 | 8.989 | 30.8675 | 39.0633 | 0.2812 |
| S2 (Backfill·Dual-Verify) | 100,930 | 63,213 | 37,717 | 1,326.06 | 5.6369 | **10.0993** | **12.1382** | 43.2775 | 76.1129 |
| S3 비봉인 (PQC-Primary) | 47,054 | 32,021 | 15,033 | 1,445.65 | 4.8022 | 10.6865 | 13.0774 | 55.1163 | 32.5488 |
| S3 봉인 (PQC-Only) | 459 | 318 | 141 | 1,567.63 | 3.723 | 9.2621 | 39.4534 | 45.5358 | 0.2928 |
| S4 (Crypto-Shred) | 466 | 320 | 146 | 1,828.73 | 3.6338 | 8.3773 | 10.3809 | 14.3625 | 0.2548 |

전체 지연(ms): mean 5.794 · p50 5.3848 · p95 10.2659 · p99 12.4988 · max 60.323 (읽기: mean 4.4928 / p95 7.4738 / p99 9.2411; 쓰기: mean 8.1566 / p95 11.6636 / p99 13.8626).

- **전이·백필:** init 7,680.544ms · S1 전이 25.296 · S2 전이 25.967 · **S2 백필 47,917.567ms**(백필 단독 경과 47,891.543ms) · S3 전이 24.381 · S3 봉인 21.525 · S4 전이 37.451ms. S2 진입 시점 legacy-only `backfill_total=1,924`, 완료 `backfill_done=1,924`, 잔여 0, `verify_fail=0`, `processed_this_run=4,232`, `skipped_concurrent_updates=2,384`, 체크포인트 `wl-3-000112`, **88.37 rec/s**.
- **전수 검증:** S2 dual-verify **5,435/5,435**(28,189.738ms) · S3 PQC-primary **7,469/7,469**(32,267.667ms) · 최종 S4 PQC-only **9,641/9,641**(10,543.282ms), 불일치·오류·외부 불일치 모두 0.
- **Epoch·불변식:** `epoch-93b0d295abb5`, 최종 상태 S4, `sealed=true`, `legacy_shredded=true`, `transition_count=5` (S0→S1 08:53:05.254490Z → S1→S2 08:53:05.529059Z → S2→S3 08:54:21.640926Z → S3 봉인 08:54:54.186314Z → S3→S4 08:54:54.463383Z), `seal_digest=9769f2a0cc11c3515da20f7f12d10fa6f91fb1874909776846b97458a919b585`, 불변식 PASS(`seal_ok=true`), 감사 체인 ok(10 entries, head `d611905fb7c5592b...`), `passed=true`.
- **H1 판정:** **채택** — 오류율 0, S2/S0 p95 = **1.562×**(≤2×, 한도 12.9302ms), S2/S0 p99 = **0.395×**(한도 61.52ms), 최종 SHA-256 100%.

### 9.3 E2 — 크래시(25/50/75%)·HSM 타임아웃(50%) 장애 주입 및 자동 롤백 — 참조 단일 실행 (PostgreSQL 16, 레코드 400건)

| 시나리오 | 주입된 장애 | 장애 시점 | 체크포인트 | 롤백 경로 | 롤백 단독(ms) | 재기동+롤백(ms) | **RTO(ms)** | 전수 검증 | 커밋된 쓰기/ops | RPO 손실 |
|---|---|---|---|---|---:|---:|---:|---|---:|---:|
| `crash_25` | `SimulatedCrash` | 100/400 (25.00%) | `rec-000100` | S2→S1 | 4.502 | 58.083 | **624.695** | 427/427 (0 err) | 193 / 699 | **0** |
| `crash_50` | `SimulatedCrash` | 200/400 (50.00%) | `rec-000200` | S2→S1 | 8.273 | 64.49 | **793.534** | 456/456 (0 err) | 395 / 1,438 | **0** |
| `crash_75` | `SimulatedCrash` | 300/400 (75.00%) | `rec-000300` | S2→S1 | 7.692 | 68.001 | **764.0** | 484/484 (0 err) | 592 / 2,074 | **0** |
| `hsm_timeout_50` | `HsmTimeoutError` (unwrap 중) | 200/400 (50.00%) | `rec-000200` | S2→S1 | 6.915 | 66.017 | **730.384** | 456/456 (0 err) | 398 / 1,427 | **0** |

- 장애 감지 시간(ms): 867.253 · 1,925.595 · 3,272.709 · 2,071.353. 롤백 후 최종 상태는 전건 S1, `sealed=false`, 불변식 PASS, 감사 체인 ok(각 9 entries).
- 요약: 4/4 `passed=true`, `max_rpo_lost_records=0`, `min_rpo_lost_records=0`, **최대 RTO 793.534ms · 평균 728.153ms · 최대 롤백 단독 68.001ms**.
- 장애 중 워크로드(1읽기/1쓰기 스레드) 지연: p95 5.1315 / 5.8294 / 6.1859 / 6.0249ms, p99 6.1395 / 6.425 / 7.3421 / 6.9022ms, 오류 0.
- **H2 판정:** **채택** — 4개 시나리오 전건 장애 주입·자동 롤백·RPO=0·SHA-256 100%·불변식 PASS·RTO ≤ 5,000ms.

### 9.4 E3 — SoftHSM2 vs 소프트웨어 ML-KEM-768 병목 비교 — 참조 단일 실행·Linux 기준선 (환경 분리 표기)

**(a) Windows 11 · PostgreSQL 16 풀 실행 — 소프트웨어 기준선만 (SoftHSM2 미탐지, 300회 반복)**

| 측정 항목 | n | mean (µs) | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) |
|---|---:|---:|---:|---:|---:|---:|
| ML-KEM-768 DEK wrap (SW) | 300 | 110.2 | **96.3** | 162.8 | 202.3 | 387.7 |
| ML-KEM-768 DEK unwrap (SW) | 300 | 272.5 | **245.9** | 375.8 | 451.2 | 540.7 |

- 키스토어 생성 48.559ms, SW wrap+unwrap 합산 5,226.4 ops/s, 미니 백필(16건) 63.523ms · **251.88 rec/s** · 검증 16/16.
- `softhsm2.available=false` (사유: PKCS#11 모듈/`softhsm2-util` 미발견), `comparison={}`, `h3.accepted=null` → 이 호스트 실행만으로는 H3 판정 불가.

**(b) Linux x86_64 · SQLite WAL 기준선 — SoftHSM2 실토큰 실측 (80회 반복, 40회 왕복)**

| 측정 항목 | n | mean (µs) | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) |
|---|---:|---:|---:|---:|---:|---:|
| ML-KEM-768 DEK wrap (SW, scrypt 키스토어) | 80 | 69.9 | **65.4** | 74.0 | 164.3 | 304.0 |
| ML-KEM-768 DEK unwrap (SW) | 80 | 143.4 | **140.6** | 163.9 | 187.1 | 187.9 |
| SoftHSM2 키스토어 unlock (마스터 KEK 1회 언실) | 20 | 1,371.7 | **1,367.6** | 1,492.8 | 1,670.8 | 1,715.3 |
| ML-KEM-768 DEK wrap (HSM-봉인 키스토어) | 80 | 70.5 | 65.8 | 80.6 | 144.4 | 327.9 |
| ML-KEM-768 DEK unwrap (HSM-봉인 키스토어) | 80 | 139.6 | 137.7 | 148.6 | 190.7 | 224.6 |
| PKCS#11 토큰 AES-GCM encrypt | 40 | 38.8 | 31.3 | 40.4 | 192.9 | 286.5 |
| PKCS#11 토큰 AES-GCM decrypt | 40 | 32.7 | 31.6 | 34.1 | 52.0 | 61.9 |
| PKCS#11 토큰 AES-GCM 왕복(enc+dec) | 40 | 71.5 | **63.0** | 76.8 | 243.9 | 348.4 |

- 토큰 초기화 20.618ms, HSM-봉인 키스토어 생성 87.584ms; SW 결합 9,375.1 ops/s vs HSM-봉인 키스토어 9,518.9 ops/s; 미니 백필(16건) SW 53.983ms · **296.39 rec/s** vs HSM-봉인 50.036ms · **319.77 rec/s** (각 verified 16/16).
- 비율(짝지은 스모크 실행): **토큰 AES-GCM 왕복 / SW ML-KEM wrap p50 = 0.96×**(63.0 / 65.4), **키스토어 unlock / SW ML-KEM wrap p50 = 20.91×**(1,367.6 / 65.4).
- **H3 판정:** **기각(observed_ratio 0.96 < threshold 3.0) · 재정의** — 본 엔진은 레코드마다 HSM 왕복을 하지 않는다. 마스터 KEK(L0)를 세션 언락 시 SoftHSM2 AES-GCM으로 1회 언실하고, 레코드별 ML-KEM-768 DEK 랩/언랩(L1 키)은 프로세스 메모리에 상주한 마스터 키로 소프트웨어에서 수행한다(`LocalKeyManager` 구조). 따라서 “레코드당 HSM 연산이 병목이 된다”는 H3의 전제 자체가 이 아키텍처에서는 성립하지 않으며, 병목은 **세션 언락 1회(20.91×)와 상주 키의 메모리 위험·키 회전 단위**로 이동한다. H3는 기각으로 솔직히 보고하고, 논문에서는 이를 “HSM 병목 제거 아키텍처의 대가와 전제(SoftHSM2는 소프트 토큰; 실제 하드웨어 HSM에서는 토큰 왕복·세션 비용이 달라질 수 있음)”로 논의한다.

### 9.5 E4 — 상태 전이 전수 모델 체킹 (BFS, 참조 단일 실행·기준선)

| 지표 | 본실험(PG 풀) | 기준선(Linux 스모크) |
|---|---:|---:|
| 탐색 상태 수 | **128** | 128 |
| 탐색 전이 시도 수 | **1,152** | 1,152 |
| 최대 깊이 | 11 | 11 |
| **`unreadable_states`** | **0** | 0 |
| `invariant_violations` | **0** | 0 |
| 허용 전이 7개 탐색(`all_edges_covered`) | true (누락 0) | true |
| 가드 차단 총계 | **732** | 732 |
| 봉인 상태 수 / 흡수 상태(S4) 수 | 36 / 18 | 36 / 18 |
| 행 원형 상한(`row_archetype_bound`) | 2 | 2 |
| 어블레이션 `unreadable_states` | **48** | 48 |
| 어블레이션 `invariant_violations` | **724** | 724 |
| 실행 시간(ms) | 78.808 | 60.351 |

- 가드 차단 세부: `BACKFILL_STEP` 112 · `SEAL` 122 · `ROLLBACK` 64 · `CRASH` 64 · `HSM_TIMEOUT` 100 · `INJECT_VERIFY_FAIL` 114 · `SHRED_ATTEMPT` 110 · `ADVANCE` 46.
- 어블레이션 반례: 상태 S4에 `legacy_only:1` 행, 경로 `WRITE->S0 → ADVANCE->S1 → ADVANCE->S2 → ADVANCE->S3 → ADVANCE->S4` → 가드 제거 시 복호화 불가 상태 도달 가능(`guard_necessary=true`).
- **H4 판정:** **채택** — `unreadable_states=0`, `invariant_violations=0`, 7/7 전이 탐색, 어블레이션 `unreadable_states=48 > 0`.

### 9.6 5회 반복(시드 42–46) 중앙값·IQR 요약 — 주 수치 (2026-12-20 18:17:14~18:27:11 KST)

- **산출물:** `repeats/pg_full_5x_round1_seed42.json` ~ `round5_seed46.json`(회차별 원본, 각 946줄), `repeats/pg_full_5x_summary.json`(집계, 3,095줄). 시드 42·43·44·45·46, 각 회차 `full` 프로필 · PostgreSQL 16 · Windows 11 · 12 CPU · Python 3.13.3 · cryptography 51.0.1 · `cryptography-native`.
- **판정 집계:** `rounds_passed=5`, `rounds_failed=0`, `rounds_unknown=0`, `all_rounds_passed=true`, `round_ok=true` 5/5. H1·H2·H4 **5/5 채택**, E4 `PASS`·`all_edges_covered=true` 5/5, E2 4개 시나리오 전건 통과 5/5, H3는 `H3_accepted=null` 5/5 · `softhsm2_available=false` 5/5.
- **통계 방법:** 선형 보간 백분위수(NumPy 기본 / R type 7): `pos=(n−1)·p/100`; 중앙값=p50, Q1=p25, Q3=p75, IQR=Q3−Q1. `null`(비수치) 값은 통계에서 제외하고 지표별 `nulls` 수를 기록(HSM 지표 9종은 전 회차 null → `n=0`, `nulls=5`).
- **단일 실행과의 관계:** §9.2~§9.5의 상세 표·Epoch 증거는 참조용 단일 실행(`pg_full_results.json`, seed 20261220)이고, **논문 주 수치는 이 5회 반복의 중앙값·IQR**이다(같은 `full` 설정·같은 호스트). 단일 실행 수치는 반복 범위 안에 들기도 하고(총 ops 150,640 vs 148,556–151,668, S2/S0 p95 1.562 vs 1.388–1.604, 최종 검증 9,641 vs 9,419–9,641), 반복 중앙값보다 느린 지표도 있다(전체 평균 지연 5.794ms vs 4.6859ms, 백필 88.37 vs 110.37 rec/s, E3 SW wrap p50 96.3µs vs 66.0µs).
- **해시(리포지토리 LF 파일 기준, `repro_manifest.json` `result_artifacts` 등재값):** round1_seed42 `920057b6de22796ec5dc9bd72af4653c504380c89ec9edba9cf17b8b2d798c02` (27,216 bytes) · round2_seed43 `e19959f7772f1382408547604270cf9087d1e184add7b85391c56ba6a9941a53` (27,217) · round3_seed44 `895870fd5dde9fdcf0a418da417bd3da6d55ec1f06d0389a6f2efdb1e63573b2` (27,221) · round4_seed45 `34b224bcdf358aa1adc405a2639778084187a3dfe957fac3a7112946aaec118c` (27,218) · round5_seed46 `e78afe44642647ba5e12ead62487e6f649a46ed7aa8d7298866e0dab4f4facc0c` (27,208) · summary `96dc144757a8aafe30f3d219570adeb8df3a033697c1958c8dd0c6a8d17c6f5a` (75,536). 요약 JSON 내부 `inputs[].sha256`은 Windows 작업 사본(CRLF) 기준 해시로 리포지토리 LF 파일 해시와는 줄바꿈(946줄, +945바이트)만큼 다르며, CRLF→LF 변환 시 두 해시가 정확히 일치함을 확인했다(실측 수치·요약 파일은 수정하지 않음).

**9.6.1 회차별 핵심 값**

| 회차 | 시드 | 시작–종료 (KST) | 총 ops | 오류 | S2/S0 p95 비율 | 최종 검증 | 최대 RTO (ms) | SW wrap p50 (µs) | SW unwrap p50 (µs) | E4 실행 (ms) | `round_ok` |
|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| 1 | 42 | 18:17:14–18:19:17 | 151,573 | 0 | 1.604 | 9,624 | 681.732 | 67.4 | 184.4 | 60.65 | true |
| 2 | 43 | 18:19:17–18:21:13 | 148,556 | 0 | 1.487 | 9,419 | 561.738 | 63.8 | 176.7 | 55.976 | true |
| 3 | 44 | 18:21:13–18:23:12 | 151,548 | 0 | 1.575 | 9,604 | 564.788 | 67.2 | 183.9 | 63.46 | true |
| 4 | 45 | 18:23:13–18:25:12 | 151,668 | 0 | 1.596 | 9,623 | 600.055 | 66.0 | 182.3 | 58.807 | true |
| 5 | 46 | 18:25:13–18:27:11 | 150,639 | 0 | 1.388 | 9,641 | 574.957 | 61.9 | 173.1 | 57.5 | true |

**9.6.2 중앙값·Q1·Q3·IQR 요약표** (출처: `repeats/pg_full_5x_summary.json`)

| 실험 | 지표 | 중앙값 | Q1 | Q3 | IQR | 최소–최대 |
|---|---|---:|---:|---:|---:|---:|
| E1 | 총 operations | 151,548 | 150,639 | 151,573 | 934 | 148,556–151,668 |
| E1 | 읽기 / 쓰기(=커밋된 쓰기) | 98,186 / 53,372 | 97,137 / 53,246 | 98,296 / 53,387 | 1,159 / 141 | 96,607–98,302 / 51,949–53,502 |
| E1 | 오류 / 오류율 | 0 / 0.0 | 0 / 0.0 | 0 / 0.0 | 0 | 5회 모두 0 |
| E1 | TPS | 1,695.48 | 1,693.4 | 1,699.78 | 6.38 | 1,664.05–1,723.56 |
| E1 | 워크로드 창 (s) | 89.2278 | 88.8472 | 89.4934 | 0.6462 | 86.1915–91.0871 |
| E1 | 전체 지연 mean / p50 (ms) | 4.6859 / 4.3617 | 4.672 / 4.3285 | 4.6899 / 4.386 | 0.0179 / 0.0575 | 4.6077–4.7727 / 4.2736–4.4378 |
| E1 | 전체 지연 p95 / p99 / max (ms) | 8.1472 / 9.9732 / 105.8556 | 8.1084 / 9.8346 / 54.058 | 8.2393 / 9.9738 / 115.9882 | 0.1309 / 0.1392 / 61.9302 | 8.0815–8.3782 / 9.7522–10.1655 / 51.2475–282.1304 |
| E1 | S0 ops | 1,558 | 1,538 | 1,598 | 60 | 1,507–1,708 |
| E1 | S0 p50 / p95 / p99 (ms) | 1.7242 / 5.162 / 18.6187 | 1.6755 / 5.1297 / 18.4993 | 1.7242 / 5.358 / 19.7018 | 0.0487 / 0.2283 / 1.2025 | 1.4885–1.7275 / 4.9749–5.7468 / 17.2903–22.2049 |
| E1 | S1 p95 (ms) | 5.9113 | 5.7894 | 5.9443 | 0.1549 | 5.7465–6.2476 |
| E1 | S2 ops / reads / writes | 101,117 / 63,289 / 37,576 | 100,387 / 62,834 / 37,553 | 101,169 / 63,541 / 37,612 | 782 / 707 / 59 | 99,367–101,212 / 62,391–63,600 / 36,976–37,880 |
| E1 | S2 p50 / p95 / p99 (ms) | 4.5807 / 7.9784 / 9.5803 | 4.5518 / 7.9684 / 9.5658 | 4.6042 / 8.1297 / 9.7823 | 0.0524 / 0.1613 / 0.2165 | 4.5438–4.7026 / 7.94–8.2303 / 9.5362–9.9061 |
| E1 | S2 max (ms) | 105.8556 | 31.2896 | 115.9882 | 84.6986 | 25.8263–282.1304 |
| E1 | S3 비봉인 / S3 봉인 / S4 p95 (ms) | 8.5246 / 6.9339 / 6.7463 | 8.4419 / 6.7735 / 6.5542 | 8.6886 / 7.0516 / 6.7812 | 0.2467 / 0.2781 / 0.227 | 8.3777–8.7164 / 6.7068–7.1105 / 6.4675–7.0228 |
| E1 | H1 S2/S0 p95 비율 | 1.575 | 1.487 | 1.596 | 0.109 | 1.388–1.604 |
| E1 | H1 S2/S0 p99 비율 | 0.512 | 0.503 | 0.518 | 0.015 | 0.431–0.566 |
| E1 | H1 S2 p95 / p99 한도 (ms) | 10.324 / 37.2374 | 10.2594 / 36.9986 | 10.716 / 39.4036 | 0.4566 / 2.405 | 9.9749–11.4936 / 34.5806–44.4098 |
| E1 | init (ms) | 6,352.207 | 6,293.781 | 6,443.322 | 149.541 | 6,272.014–6,517.673 |
| E1 | 전이 S1 / S2 / S3 (ms) | 17.691 / 15.259 / 19.331 | 16.197 / 15.14 / 18.06 | 18.041 / 16.435 / 20.491 | 1.844 / 1.295 / 2.431 | 15.976–19.03 / 14.612–17.081 / 17.42–21.004 |
| E1 | S3 seal / S4 전이 (ms) | 19.41 / 29.149 | 19.327 / 27.732 | 20.274 / 29.663 | 0.947 / 1.931 | 18.471–21.508 / 27.333–30.708 |
| E1 | S2 백필 구간 / 백필 호출 경과 (ms) | 38,448.534 / 38,433.359 | 38,133.424 / 38,118.781 | 38,941.12 / 38,925.829 | 807.696 / 807.048 | 37,869.524–39,220.345 / 37,853.057–39,203.045 |
| E1 | 백필 완료/총 · pending/verify_fail | 1,887 / 1,887 · 0 / 0 | 1,885 / 1,885 · 0 / 0 | 1,887 / 1,887 · 0 / 0 | 2 · 0 | 1,879–1,890 · 5회 모두 0 |
| E1 | processed_this_run / skipped_concurrent_updates | 4,245 / 2,390 | 4,242 / 2,386 | 4,265 / 2,406 | 23 / 20 | 4,242–4,268 / 2,381–2,412 |
| E1 | 백필 처리량 (rec/s) | 110.37 | 109.64 | 111.36 | 1.72 | 108.79–112.06 |
| E1 | S2 전수 검증 total(=matches) / 경과 (ms) | 5,457 / 23,265.853 | 5,448 / 22,789.981 | 5,476 / 23,283.397 | 28 / 493.416 | 5,445–5,479 / 22,410.858–24,125.732 |
| E1 | S3 PQC-primary 검증 total(=matches) / 경과 (ms) | 7,477 / 26,001.669 | 7,469 / 25,663.051 | 7,479 / 26,127.652 | 10 / 464.601 | 7,387–7,517 / 24,302.002–26,214.993 |
| E1 | 최종 S4 PQC-only 검증 total(=matches) / 경과 (ms) | 9,623 / 7,442.019 | 9,604 / 7,375.814 | 9,624 / 7,669.04 | 20 / 293.226 | 9,419–9,641 / 7,374.741–8,090.111 |
| E1 | 최종 mismatch / error count | 0 / 0 | 0 / 0 | 0 / 0 | 0 | 5회 모두 0 |
| E2 | `crash_25` / `crash_50` RTO (ms) | 516.759 / 545.753 | 510.711 / 539.119 | 525.369 / 546.302 | 14.658 / 7.183 | 508.396–558.994 / 537.692–582.81 |
| E2 | `crash_75` / `hsm_timeout_50` RTO (ms) | 574.957 / 564.788 | 561.738 / 561.105 | 600.055 / 588.482 | 38.317 / 27.377 | 559.229–602.142 / 551.876–681.732 |
| E2 | 최대 RTO / 평균 RTO / 최대 롤백 단독 (ms) | 574.957 / 555.533 / 59.567 | 564.788 / 549.626 / 57.895 | 600.055 / 558.656 / 60.688 | 35.267 / 9.03 / 2.793 | 561.738–681.732 / 544.827–595.861 / 55.604–70.809 |
| E2 | 시나리오별 검증 total(=matches) | 427 / 456 / 484 / 456 | 427 / 456 / 484 / 456 | 427 / 456 / 485 / 456 | 0 / 0 / 1 / 0 | 426–428 / 455–456 / 484–485 / 455–457 |
| E2 | RPO 손실 (전 시나리오) · 판정 | 0 · H2 채택 5/5 | 0 | 0 | 0 | 5회 모두 0 |
| E3 SW | wrap p50 / p95 (µs) | 66.0 / 130.9 | 63.8 / 107.1 | 67.2 / 132.8 | 3.4 / 25.7 | 61.9–67.4 / 105.2–150.3 |
| E3 SW | unwrap p50 / p95 (µs) | 182.3 / 291.8 | 176.7 / 283.3 | 183.9 / 298.3 | 7.2 / 15.0 | 173.1–184.4 / 226.4–337.4 |
| E3 SW | 결합 wrap+unwrap (ops/s) | 7,254.9 | 7,124.3 | 7,798.0 | 673.7 | 6,570.3–7,824.0 |
| E3 SW | 키스토어 생성 (ms) | 37.169 | 36.746 | 40.202 | 3.456 | 36.345–45.181 |
| E3 SW | 미니 백필 (rec/s) | 337.64 | 311.73 | 340.45 | 28.72 | 267.38–344.46 |
| E3 HSM | HSM 지표 9종 / `softhsm2_available` / `H3_accepted` | null (n=0, nulls=5) / false / null | — | — | — | 5회 모두 null·false·null |
| E4 | states / transitions / max_depth | 128 / 1,152 / 11 | 128 / 1,152 / 11 | 128 / 1,152 / 11 | 0 / 0 / 0 | 5회 모두 동일 |
| E4 | unreadable / invariant_violations / blocked | 0 / 0 / 732 | 0 / 0 / 732 | 0 / 0 / 732 | 0 / 0 / 0 | 5회 모두 동일 |
| E4 | sealed / absorbing S4 / ablation unreadable / ablation violations | 36 / 18 / 48 / 724 | 36 / 18 / 48 / 724 | 36 / 18 / 48 / 724 | 0 | 5회 모두 동일 |
| E4 | 실행 시간 (ms) · 판정 | 58.807 · PASS 5/5 | 57.5 | 60.65 | 3.15 | 55.976–63.46 |

- **H1 판정(5회):** **채택 5/5** — 오류율 0.0(전 회차), S2/S0 p95 비율 중앙값 **1.575**(IQR 0.109, 최대 1.604 < 2×), S2/S0 p99 비율 중앙값 **0.512**(IQR 0.015), 최종 검증 중앙값 **9,623/9,623**(IQR 20, 불일치 0).
- **H2 판정(5회):** **채택 5/5** — 4개 시나리오 전건 통과, RPO 손실 0, SHA-256 100%, 최대 RTO 중앙값 **574.957ms**(IQR 35.267, 최악 681.732ms ≪ 5,000ms).
- **H3 판정(5회):** Windows 호스트 SoftHSM2 미탐지로 **5/5 `null`** — 판정은 §9.4의 Linux SoftHSM2 기준선 실측(0.96× < 3× 기각·재정의)을 유지. 5회 SW 기준선(wrap p50 66.0µs, unwrap p50 182.3µs)은 Linux 기준선 SW 수치(65.4µs, 140.6µs)와 가깝다.
- **H4 판정(5회):** **채택 5/5** — 128상태·1,152전이·깊이 11·`unreadable_states=0`·`invariant_violations=0`·7/7 전이·차단 732·어블레이션 48/724가 5회 모두 동일, 실행 시간 중앙값 58.807ms(IQR 3.15).

### 9.7 한계와 투고 전 보강 목록

1. **반복 수(완료):** 5회 반복(시드 42–46) 완료 — 전 회차 H1·H2·H4 채택, 중앙값·IQR로 안정성 확인(§9.6). 기준선(E3 SoftHSM2 Linux 80회)과 참조 단일 실행(seed 20261220)은 1회 유지.
2. **E3 환경 분리(남은 과제):** SoftHSM2 실측은 Linux 4-CPU SQLite 스모크(80회)에서만 확보했고 Windows 풀 실행 5회 모두 미탐지였다. 동일 호스트에서 SoftHSM2를 켜고 `--experiments E3 --e3-iterations 300`으로 재측정하면 H3 기술통계의 짝지음 표를 통일할 수 있다.
3. **하드웨어 HSM:** SoftHSM2는 호스트 CPU를 쓰는 소프트웨어 토큰이다. 실제 PKCS#11 하드웨어 HSM(벤더 장비)에서 언락·왕복 비용과 레코드당 연산 강제 아키텍처 비교가 필요하다.
4. **단일 노드·합성 데이터:** 단일 노드 PostgreSQL 16 + 합성 레코드(96~384B). 다중 노드·복제 DB, 대용량 레코드/LOB, 실부하 trace는 향후 과제.
5. **추상 모델 유계성:** E4는 행 원형별 다중도 0..2로 유계한 128상태 추상화의 전수 탐색이며 무한 상태 공간의 정리 증명은 아니다. TLA+/LTS 명세 대조는 §3의 향후 과제.
6. **수치 고정:** 논문·표의 모든 수치는 `pg_full_5x_summary.json`(주 수치)·`pg_full_results.json`·`baseline_smoke_results.json`에서 읽은 값만 사용하고, 재현성 봉인은 `paper/zero_downtime_q1/repro_manifest.json`(코드·스크립트·테스트·결과 JSON·repeats SHA-256, 실행 명령, 환경 메타)에 기록한다.

---

## 부록 A. 로컬 스모크 기준선 (2026-12-20, 구현 직후 1회 — 본실험 수치 아님)

- 환경: Linux x86_64 · CPython 3.12.16 · cryptography 50.0.2 · ML-KEM 백엔드 `cryptography-native` · backend `sqlite-wal` · profile `smoke` · 시드 20261220.
- **E1:** records=120, R/W 스레드 2/1, ops 5,478(읽기 3,392/쓰기 2,086), 전체 TPS 2,667.38, 에러 0(0.0000%), p50/p95/p99 0.6601/1.6961/2.3660ms. 단계별 p95: S0 0.873 → S1 1.171 → S2 2.030 → S3-unsealed 1.598 → S3-sealed 0.855 → S4 0.906ms. S2 진입 시점 legacy-only 54건 백필 290.3ms(186.03 rec/s, 동시 갱신으로 1건 skip), 최종 SHA-256 417/417, 불변식 PASS, H1 합격(S2/S0 p95 비율 2.324×·p99 1.631×, 기준 한도 p95 `max(2×0.8732, 0.8732+5)=5.8732ms`·p99 `6.6295ms` 이내).
- **E2:** 4개 시나리오(크래시 25/50/75%, HSM 타임아웃 50%) 모두 PASS. 체크포인트 12/48·24/48·36/48·24/48, 자동 롤백 S2→S1, 검증 80/80·101/101·117/117·109/109(SHA-256 100%), RPO 손실 0, 롤백 단독 41.7·41.3·49.0·43.5ms, RTO 105.3·113.6·126.5·113.5ms(최대 126.53ms, 평균 114.74ms), H2 합격.
- **E3:** SW ML-KEM-768 wrap p50 65.4µs / unwrap p50 140.6µs; SoftHSM2 키스토어 unlock p50 1,367.6µs(≈20.9×), 토큰 AES-GCM 암 31.3µs·복 31.6µs·왕복 63.0µs(≈0.96×), 미니 백필 SW 296.4 rec/s vs HSM-봉인 319.8 rec/s → **H3 기각(비율 0.96× < 3× 기준)**.
- **E4:** 128개 상태·1,152개 전이 탐색, `unreadable_states=0`, `invariant_violations=0`, 모든 전이(7개) 탐색, 가드 차단 732회; 가드 제거 어블레이션에서 `unreadable_states=48`(가드 필요성 입증) → H4 합격.
- 원본: `paper/zero_downtime_q1/baseline_smoke_results.json` (민감정보 점검 결과 로컬 경로·호스트명·자격증명 없음 확인; E3 HSM 실측의 출처로 유지).
