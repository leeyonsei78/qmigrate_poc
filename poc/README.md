# Q-Migrate PoC — 폐쇄망(에어갭) PQC 전환 파이프라인 + DB 암·복호화 SDK

이 디렉터리는 「Q-Migrate(PQC-Migration Suite)」 사업계획서의 기술 실증용 PoC입니다.
**외부 인터넷·클라우드 API 호출 없이** 금융사 폐쇄망(온프레미스)에서 동작하도록 설계했고, 실행 중 소켓 가드로 네트워크 호출 0건을 검증합니다.

## 빠른 실행 (오프라인)

```bash
cd work/pqc_migration/poc

# 1) 오프라인 의존성 설치 (인터넷 불필요, wheelhouse 사용)
bash offline/install_offline.sh

# 2) 테스트 (기존 51개 + 확장 8개)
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
| `tools/offline_audit.py` | 정적 네트워크 감사(AST import + 호출 패턴) + wheelhouse 인벤토리 |
| `offline/` | 오프라인 배포: `wheelhouse/`(9 휠), lock 파일, `build_wheelhouse.sh`, `install_offline.sh`, `README_OFFLINE.md` |
| `tests/` | 기존 회귀 51개 + Java/.NET·서명·PKCS#11 폴백 확장 테스트 — 총 59개 |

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
- 지연(ms, p50/p95): Mode A ML-KEM 변환 0.2525/0.2688 · 검증 0.0994/0.1049; Mode B 변환 0.2552/0.2728 · 검증 0.0985/0.1046; Mode A Hybrid 변환 0.2966/0.3109 · 검증 0.1421/0.1516
- 오버헤드: 래핑 DEK 256 B → 1148 B(ML-KEM, +892) / 1180 B(Hybrid, +924); Mode A 평균 봉투 1936.0 → 2828.0 B(+892 B, +62.76%)
- 에어갭: 차단된 외부 네트워크 시도 **0건**, 정적 감사 위반 0건, wheelhouse 9휠(6,851,234 B)
- DB SDK: Dual-Read 3세대 3/3, 회전·Crypto-Shredding·감사 체인 모두 통과

정확한 최신 수치는 `experiment_results.md`와 `audit_report.json`을 본다.

## 로컬 PC 파일럿 확장 실측

`experiment_results_10k.md` 기준 최신 실행은 Mode A 7,000건과 Mode B
3,000건을 모두 처리해 SHA-256 **10,000/10,000 (100%)**을 확인했습니다.
총 98.348894초, 101.68 records/sec, p50/p95/p99
1.3433/43.5416/53.6192ms, 최대 RSS 109.65MB, 저장공간 증가는
3,504,235B(2.73%), 외부 네트워크 시도 0건입니다.
