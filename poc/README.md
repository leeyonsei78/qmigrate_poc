# Q-Migrate PoC — 폐쇄망(에어갭) PQC 전환 파이프라인 + DB 암·복호화 SDK

이 디렉터리는 「Q-Migrate(PQC-Migration Suite)」 사업계획서의 기술 실증용 PoC입니다.
**외부 인터넷·클라우드 API 호출 없이** 금융사 폐쇄망(온프레미스)에서 동작하도록 설계했고, 실행 중 소켓 가드로 네트워크 호출 0건을 검증합니다.

## 빠른 실행 (오프라인)

```bash
cd work/pqc_migration/poc

# 1) 오프라인 의존성 설치 (인터넷 불필요, wheelhouse 사용)
bash offline/install_offline.sh

# 2) 테스트 (기존 59개 + 데모 웹앱 3개 + SoftHSM2 토큰 3개 + 모듈 탐색 1개 = 66개; 토큰 미설치 시 3개 자동 skip)
python3 -m pytest -q

# 3) 1→2→3→4단계 + DB SDK E2E 전체 실행
python3 run_demo.py

# 4) 응용 앱 SQLite E2E 데모 단독 실행
python3 examples/app_db_roundtrip.py

# 5) 10,000건 대규모 전환·복호화 실측
python3 scripts/bench_10k.py

# 6) 정적 오프라인 감사 및 재현성 매니페스트
python3 tools/offline_audit.py
python3 tools/capture_repro.py

# 7) 실전 B2B 시연용 Dual-Read 무중단 조회 데모 웹앱 (표준 라이브러리 · 오프라인)
python3 demo_web/server.py            # 브라우저에서 http://127.0.0.1:8765/
```

## 구성

| 경로 | 역할 |
|---|---|
| `fixtures/` | 합성 금융·보험 자산(취약 레거시 코드·설정·DB 스키마·레코드 JSON·self-signed 테스트 인증서/키). `generate_fixtures.py`로 재생성 |
| `src/scanner.py` | **1단계** CBOM 스캐너 — Python/Java·Spring/C#·.NET 코드, 설정/SQL/레코드/PEM 인증서에서 양자 취약·폐기 암호 탐지 → `cbom.json` (CycloneDX 1.6 기반). 기존 기본 CBOM은 호환성을 위해 JVM/.NET 탐지를 opt-in |
| `src/prioritizer.py` | **2단계** HNDL 인식 WSPT 우선순위 — 보존기간 X·민감도·노출도·Mosca(X+Y>Z=2035) 가중치 w / 처리시간 추정 p → `wspt_score = w/p` → `out/priority_plan.json` |
| `src/migrator.py` | **3단계** 전환 엔진 — Mode A(DEK 재래핑: RSA-2048 → ML-KEM-768 / X25519+ML-KEM-768, 본문 AES-256-GCM 무변경), Mode B(레거시 RSA 직접 암호 필드 → ML-KEM-768+AES-256-GCM 재암호화) |
| `src/verifier.py` | **4단계** 복호화·무결성 검증(원문 SHA-256 일치), 변조 탐지 테스트 12종, 지연시간(p50/p95)·오버헤드 실측, `audit_report.json`·`experiment_results.md` 생성 |
| `src/envelope.py`, `src/kem.py` | 봉투 프리미티브: ML-KEM-768(`cryptography` 네이티브, `kyber-py` 폴백), Hybrid X25519+ML-KEM-768, HKDF-SHA256, AES-256-GCM 키 래핑, RSA-2048-OAEP(레거시) |
| `src/key_manager.py` | **폐쇄망 키 관리**: 마스터 패스프레이즈(scrypt) 봉인 키스토어, KEK 키 버전·상태(active/decrypt_only/retired), 무중단 로테이션, Crypto-Shredding(키 버전/행), `bytearray` zeroize, 해시 체인 감사 로그, python-pkcs11/SoftHSM2 AES-GCM 실키 연동과 명시적 `PassphraseKeySealer` 폴백 |
| `src/signing_migrator.py` | ECDSA P-256 서명을 ML-DSA-65 또는 ECDSA+ML-DSA 하이브리드 이중서명으로 전환·검증하고 서명 크기·지연시간 오버헤드 측정 |
| `scripts/bench_10k.py` | 합성 Mode A 7,000건 + Mode B 3,000건의 ML-KEM/Hybrid 일괄 전환·전수 복호화·SHA-256 검증 및 RSS/저장공간 실측 |
| `src/app_crypto.py` | **응용 앱 DB 암·복호화 SDK**: `encrypt_for_db(plaintext, key_id, aad=...)`, `decrypt_from_db(envelope)` — 레거시 RSA / 전환기 Hybrid / 신규 ML-KEM-768 세대 자동 판별(Dual-Read), 키 버전·알고리즘 메타데이터 포함 봉투 |
| `src/offline_guard.py` | 런타임 에어갭 가드 — `socket` 연결/DNS 차단·시도 횟수 기록 |
| `src/audit_log.py`, `src/zeroize.py` | 해시 체인 JSONL 감사 로그, 메모리 소거 유틸 |
| `examples/app_db_roundtrip.py` | 실제 SQLite에 저장→조회→복호화 E2E 데모(3세대 Dual-Read·로테이션·변조 거부·행/키 Crypto-Shredding·잠금/해제·감사 체인) |
| `demo_web/` | **실전 B2B 시연용 Dual-Read 무중단 조회 데모 웹앱** — `server.py`(표준 라이브러리 `http.server`, 기본 `127.0.0.1:8765`), `engine.py`(5단계 시연 상태 머신), `static/`(한국어 B2B 대시보드 HTML/CSS/JS, CDN·외부 호출 0건). 초기화 → CBOM/HNDL 우선순위 → 일부/전체 PQC 전환(혼재 상태) → Dual-Read 조회·신규 PQC 저장 → SHA-256 검증·1바이트 변조 탐지 |
| `docs/SOFTHSM2_GUIDE.md` | SoftHSM2 실토큰(PKCS#11/`python-pkcs11`) 연동·설치·토큰 초기화·문제 해결 가이드 |
| `scripts/softhsm2_init.sh`, `scripts/softhsm2_init.ps1` | Linux/macOS·Windows용 SoftHSM2 토큰 초기화 스크립트 |
| `tools/offline_audit.py` | 정적 네트워크 감사(AST import + 호출 패턴) + wheelhouse 인벤토리 |
| `offline/` | 오프라인 배포: `wheelhouse/`(9 휠), lock 파일, `build_wheelhouse.sh`, `install_offline.sh`, `README_OFFLINE.md` |
| `tests/` | 기존 회귀 51개 + Java/.NET·서명·PKCS#11 폴백 확장 9개 + 데모 웹앱 3개 + SoftHSM2 실토큰 3개 — 총 66개(토큰 미설치 시 3개 자동 skip) |

## 실행 산출물 (기본 경로: 이 디렉터리)

| 파일 | 내용 |
|---|---|
| `cbom.json` | 1단계 CBOM (컴포넌트 26 / 출현 35, 양자 취약 21) |
| `out/priority_plan.json` | 2단계 WSPT 우선순위 9건 (P1 4 / P2 3 / P3 2) |
| `out/migrated_records.json` | 3단계 변환 결과(pass1 ML-KEM-768 9건, pass2 Hybrid 6건) |
| `out/keystore.json`, `out/keystore.audit.jsonl` | 봉인 키스토어, 해시 체인 감사 로그 |
| `out/latency_samples.json` | 지연시간 원시 샘플(ns) |
| `out/app_db_demo/` | SQLite E2E 데모 DB·키스토어·감사 로그·`app_db_demo_summary.json` |
| `audit_report.json` | 4단계 감사 리포트(금감원·KISA 제출용 감사 증적 구조) |
| `experiment_results.md` | 실측 실험 결과 보고서(마크다운) |
| `out/bench_10k.json` | 10,000건 배치 실측 JSON(지연 p50/p95/p99, RSS, 저장공간, SHA-256) |
| `out/signing_benchmark.json` | ECDSA-P256 → ML-DSA-65/하이브리드 서명 크기·검증 지연 실측 |
| `experiment_results_10k.md` | 10,000건 배치 실험 요약 |
| `repro_manifest.json` | 실행 커밋·환경·패키지·산출물 해시 매니페스트 |
| `audit_manifest.sha256` | 산출물 SHA-256 분리 매니페스트 |

## 실측 요약 (현재 호스트: Linux x86_64, CPython 3.12.16, cryptography 50.0.2 네이티브 ML-KEM-768)

- CBOM: 11개 파일, **26 컴포넌트 / 35 출현** (양자 취약 21, 고전적 취약·폐기 14) — ground truth와 정확히 일치, 안전 참조 구현 오탐 0
- 우선순위: 9건, 1순위 `POL-2019-000412` (WSPT 1052.63, P1/CRITICAL), 로테이션 후 이전 버전 재조회 9/9
- 마이그레이션: pass1 ML-KEM-768 9건( Mode A 6 + Mode B 3) + pass2 Hybrid 6건, 키 로테이션 v1→v2
- 검증: SHA-256 일치 **15/15 (100%)**, Mode A 본문 암호문 동일 12/12, 변조 탐지 **12/12**
- 지연(ms, p50/p95): Mode A ML-KEM 변환 0.3359/0.3686 · 검증 0.1463/0.1571; Mode B 변환 0.3346/0.3854 · 검증 0.1410/0.1593; Mode A Hybrid 변환 0.4117/0.4613 · 검증 0.2153/0.2334
- 오버헤드: 래핑 DEK 256 B → 1148 B(ML-KEM, +892) / 1180 B(Hybrid, +924); Mode A 평균 봉투 1936.0 → 2828.0 B(+892 B, +62.76%)
- 에어갭: 차단된 외부 네트워크 시도 **0건**, 정적 감사 위반 0건, wheelhouse 9휠(6,851,234 B)
- DB SDK: Dual-Read 3세대 3/3, 회전·Crypto-Shredding·감사 체인 모두 통과

정확한 최신 수치는 `experiment_results.md`와 `audit_report.json`을 본다.

## 실전 B2B 데모 웹앱 (`demo_web/`)

외부 웹 프레임워크 없이 Python 표준 라이브러리(`http.server`)와 `sqlite3`만으로 동작하는
오프라인 시연 웹앱입니다. 저장소 루트든 `poc/` 든 한 줄로 실행합니다.

```bash
# 저장소 루트에서
python poc/demo_web/server.py
# 또는 poc/ 디렉터리에서
python3 demo_web/server.py --port 8765
```

브라우저에서 `http://127.0.0.1:8765/` 를 열면 한국어 B2B 대시보드에서 5단계를 버튼으로 시연합니다.

1. **초기화 / 레거시 상태** — RSA-2048-OAEP 래핑 DEK + AES-256-GCM 레거시 레코드 9건과 봉인 키스토어 생성
2. **CBOM 스캔 & HNDL 우선순위** — `src/scanner.py`·`src/prioritizer.py` 로 26컴포넌트/35출현, WSPT 9건 우선순위 표시
3. **무중단 PQC 전환** — 체크박스로 선택한 레코드만 또는 전체를 Mode A(DEK 재래핑)·Mode B(재암호화)로 ML-KEM-768 전환(일부만 전환해 혼재 상태 시연 가능)
4. **Dual-Read 무중단 조회 & 신규 PQC 저장** — 레거시·PQC 행을 한 테이블에서 자동 판별 복호화, 웹 폼 신규 고객은 `app_crypto.DBCryptoService`로 즉시 ML-KEM-768 암호화 저장
5. **SHA-256 무결성 검증 & 변조 탐지** — 원문 일치 검증, ‘1바이트 변조 테스트’로 DB 암호문 1비트 변조 시 즉시 차단·경고 및 해시 체인 감사 로그 기록

* 상태 파일: `poc/out/demo_web/` (`demo.sqlite`, `keystore.json`, `keystore.audit.jsonl`). `--workspace`, `--fixtures`, `--port`, `--host` 옵션 지원.
* 오프라인: 정적 자산에 CDN 폰트·스크립트·외부 URL 이 전혀 없고 CSP `default-src 'self'` 를 전송합니다.
* E2E 테스트: `tests/test_demo_web.py` (서버 API·5단계 전체 시나리오·입력 검증).

## SoftHSM2 실토큰 연동

`src/key_manager.py` 의 `Pkcs11HsmSealer` 를 실제 SoftHSM2 PKCS#11 토큰에 연결해 마스터 KEK 를 토큰 내부
비추출 AES-256 키로 봉인합니다. 설치는 [`docs/SOFTHSM2_GUIDE.md`](docs/SOFTHSM2_GUIDE.md) 를 참고하세요.

```bash
# 1) python-pkcs11 설치 (인터넷/내부 저장소)
pip install python-pkcs11
# 2) SoftHSM2 토큰 초기화 (Linux/macOS)
bash scripts/softhsm2_init.sh --label qmigrate-demo --pin 1234 --so-pin 12345678
# 3) 실토큰 통합 테스트 (환경변수는 스크립트가 안내)
export QMIGRATE_SOFTHSM2_UTIL=$(command -v softhsm2-util)
export QMIGRATE_PKCS11_MODULE=/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so
python3 -m pytest tests/test_softhsm2_token.py -v
```

Windows PowerShell 은 `scripts/softhsm2_init.ps1` 을 사용합니다. SoftHSM2·`python-pkcs11` 이 없는
환경에서도 토큰 테스트는 자동 skip 되고, 키 관리는 명시적 `PassphraseKeySealer`(scrypt) 폴백으로 동작합니다.

## 로컬 PC 파일럿 확장 실측

`experiment_results_10k.md` 기준 최신 실행은 Mode A 7,000건과 Mode B
3,000건을 모두 처리해 SHA-256 **10,000/10,000 (100%)**을 확인했습니다.
총 98.348894초, 101.68 records/sec, p50/p95/p99
1.3433/43.5416/53.6192ms, 최대 RSS 109.65MB, 저장공간 증가는
3,504,235B(2.73%), 외부 네트워크 시도 0건입니다.

> 이는 2026-12-19 2차 단일 실행(`bench-10k-20261219T015339Z`) 값입니다. 같은 PC·같은 코드의 1차 실행(`bench-10k-20261219T013353Z`)은 76.757초·130.28 records/sec였습니다(약 28% 변동). 대표값은 같은 Windows PC에서 3회 반복한 median/IQR로 확정합니다(미실시).
