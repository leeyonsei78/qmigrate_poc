# Q-Migrate PoC 실험 결과 (실측치)

- 생성 시각(UTC): 2026-12-23T02:13:03Z
- 실행 환경: Python 3.12.16 (CPython), Linux-6.12.123-guest-1.2-x86_64-with-glibc2.41, CPU 4논리코어, cryptography 50.0.2, ML-KEM 백엔드 `cryptography-native`
- 데이터: `fixtures/`의 **합성** 보험·금융 샘플만 사용(실고객 정보 없음)
- 배포 전제: **폐쇄망(온프레미스) 오프라인 실행** — 실행 중 소켓 가드가 네트워크 호출을 차단
- 재현: `cd work/pqc_migration/poc && python3 -m pytest -q && python3 run_demo.py`

## 요약 (실측)

| 항목 | 실측값 |
|---|---:|
| 스캔 파일 수 | 11 |
| CBOM 컴포넌트(파일×규칙) / 출현(occurrence) | 26 / 35 |
| 양자 취약(Shor) 출현 / 고전적 취약·폐기 출현 | 21 / 14 |
| 우선순위 산정 레코드 | 9건 (P1 4 / P2 3 / P3 2) |
| 복호화 SHA-256 일치율 (pass1+pass2 전체) | 15/15 (100.0%) |
| 변조 탐지 테스트 | 12/12 탐지 |
| 외부 네트워크 호출(차단 건수) | 0 |
| 키스토어 감사 체인 검증 | 통과 (ok (44 entries, head=29503aaee35164c1...)) |

## 1단계 — CBOM 스캔 (fixtures/, 결정론적 규칙 기반)

스캔 대상 파일 11개: `certs/legacy_ecdsa_p256_signing.pem`, `certs/legacy_rsa2048_sha1_tls.pem`, `certs/legacy_rsa2048_tls.pem`, `config/application.yml`, `config/crypto_policy.json`, `db/direct_field_records.json`, `db/envelope_records.json`, `db/schema.sql`, `legacy_code/insurance_claim_crypto.py`, `legacy_code/policy_enrollment_service.py`, `legacy_code/secure_reference_impl.py`

### 탐지 규칙별 집계

| 규칙 ID | 알고리즘 | 양자 취약 | 상태 | 컴포넌트 | 출현 | 권장 대체 |
|---|---|---:|---|---:|---:|---|
| QMIG-R01 | RSA-2048 | 예 | quantum-vulnerable | 8 | 15 | ML-KEM-768 (key encapsulation) / ML-DSA-65 (signature); hybrid X25519+ML-KEM-768 during transition |
| QMIG-R02 | ECDSA-P256 | 예 | quantum-vulnerable | 4 | 4 | ML-DSA-65; hybrid ECDSA-P256+ML-DSA-65 during transition |
| QMIG-R03 | AES-128-CBC | 아니오 | deprecated | 4 | 6 | AES-256-GCM (AEAD) |
| QMIG-R04 | SHA-1 | 아니오 | broken | 5 | 5 | SHA-256 or stronger (SHA-384 for long-lived signatures) |
| QMIG-R05 | MD5 | 아니오 | broken | 3 | 3 | SHA-256 or stronger |
| QMIG-R06 | TLS-ECDHE-RSA-AES128-CBC-SHA | 예 | quantum-vulnerable | 1 | 1 | TLS 1.3 with hybrid X25519MLKEM768 key exchange |
| QMIG-R07 | TLS-RSA-AES128-CBC-SHA256 | 예 | quantum-vulnerable | 1 | 1 | TLS 1.3 with hybrid X25519MLKEM768 key exchange |

- 합계: 컴포넌트 **26**, 출현 **35** (양자 취약 21, 고전적 취약·폐기 14)
- `legacy_code/secure_reference_impl.py`(AES-256-GCM·SHA-256·ML-KEM-768만 사용)에서는 오탐 0건 — `fixtures/ground_truth.json`과 정확히 일치.

## 2단계 — HNDL 인식 WSPT 우선순위

- 점수: `wspt_score = w / p_est` (Smith의 WSPT 법칙; 컴패니언 논문 Theorem 1)
- 위험 가중치 `w` = 0.45·보존기간 + 0.25·민감도 + 0.15·노출도 + 0.15·Mosca
- Mosca: X(보존연수) + Y(3년 전환 리드타임) > Z잔여(9년, 목표 2035년) → 위험권역
- 처리시간 추정 `p_est`: Mode A 0.95 ms, Mode B 1.05 ms (PoC 상수, 운영에서는 컴패니언 스케줄러의 실측 CPU service time으로 대체)

| 순위 | 레코드 | 모드 | 보존 X | 민감도 | 노출 | w | p_est(ms) | WSPT | X+Y>9 | 등급 | Tier |
|---:|---|---|---:|---|---|---:|---:|---:|:---:|:---:|:---:|
| 1 | POL-2019-000412 | A | 30 | high | external | 1.0000 | 0.95 | 1052.63 | 예 | CRITICAL | P1 |
| 2 | POL-2016-003118 | A | 30 | high | partner | 0.9700 | 0.95 | 1021.05 | 예 | CRITICAL | P1 |
| 3 | POL-2023-001775 | B | 30 | high | external | 1.0000 | 1.05 | 952.38 | 예 | CRITICAL | P1 |
| 4 | POL-2025-000903 | A | 30 | medium | internal | 0.8500 | 0.95 | 894.74 | 예 | HIGH | P1 |
| 5 | CLM-2021-002907 | B | 10 | high | internal | 0.7900 | 1.05 | 752.38 | 예 | HIGH | P2 |
| 6 | CLM-2024-005512 | B | 10 | high | internal | 0.7900 | 1.05 | 752.38 | 예 | HIGH | P2 |
| 7 | PAY-2024-001022 | A | 5 | medium | external | 0.6608 | 0.95 | 695.62 | 아니오 | MEDIUM | P2 |
| 8 | AGT-2025-000233 | A | 5 | low | internal | 0.5108 | 0.95 | 537.72 | 아니오 | MEDIUM | P3 |
| 9 | MKT-2024-000587 | A | 3 | low | external | 0.4400 | 0.95 | 463.16 | 아니오 | LOW | P3 |

## 3단계 — PQC 전환 (Mode A 재래핑 / Mode B 재암호화) 및 키 로테이션

| 패스 | 키 ID | 버전 | 스위트 | 레코드 수 | 성공 | 비고 |
|---|---|---:|---|---:|---:|---|
| pass1-mlkem768 | pipeline-envelope | 1 | ML-KEM-768 | 6 | 6 | Mode A DEK re-wrap; payload ciphertext unchanged |
| pass1-mlkem768 | pipeline-direct-field | 1 | ML-KEM-768 | 3 | 3 | Mode B legacy direct field -> ML-KEM-768 + AES-256-GCM |
| pass2-hybrid | pipeline-envelope | 2 | X25519+ML-KEM-768 | 6 | 6 | after key rotation; Mode A DEK re-wrap with hybrid suite |

### 래핑된 DEK · 봉투 크기 (실측)

| 항목 | RSA-2048-OAEP(레거시) | ML-KEM-768 | X25519+ML-KEM-768 | ML-KEM 증분 | Hybrid 증분 |
|---|---:|---:|---:|---:|---:|
| 래핑된 DEK (B) | 256 | 1148 | 1180 | +892 | +924 |

| 레코드 | 평문(B) | 레거시 봉투(B) | ML-KEM 봉투(B) | Hybrid 봉투(B) | 증분 ML-KEM(B / %) | 증분 Hybrid(B / %) |
|---|---:|---:|---:|---:|---:|---:|
| POL-2019-000412 | 2048 | 2320 | 3212 | 3244 | +892 / 38.45% | +924 / 39.83% |
| POL-2016-003118 | 4096 | 4368 | 5260 | 5292 | +892 / 20.42% | +924 / 21.15% |
| POL-2025-000903 | 1536 | 1808 | 2700 | 2732 | +892 / 49.34% | +924 / 51.11% |
| PAY-2024-001022 | 768 | 1040 | 1932 | 1964 | +892 / 85.77% | +924 / 88.85% |
| AGT-2025-000233 | 1024 | 1296 | 2188 | 2220 | +892 / 68.83% | +924 / 71.30% |
| MKT-2024-000587 | 512 | 784 | 1676 | 1708 | +892 / 113.78% | +924 / 117.86% |
| **평균** | — | 1936.0 | 2828.0 | 2860.0 | +892.0 / 62.76% | +924.0 / 65.01% |

Mode B(레거시 직접 암호화 필드 → ML-KEM-768 + AES-256-GCM 봉투):

| 레코드 | 평문(B) | 레거시 RSA 암호문(B) | 새 필드 암호문(B) | 새 래핑 DEK(B) | 새 봉투 합계(B) | 증분(B) | 배율 |
|---|---:|---:|---:|---:|---:|---:|---:|
| POL-2023-001775 | 14 | 256 | 30 | 1148 | 1178 | +922 | ×4.602 |
| CLM-2024-005512 | 14 | 256 | 30 | 1148 | 1178 | +922 | ×4.602 |
| CLM-2021-002907 | 14 | 256 | 30 | 1148 | 1178 | +922 | ×4.602 |
| **평균** | 14.0 | 256.0 | — | — | 1178.0 | +922.0 | ×4.602 |

### 키 크기 (바이트)

| 체계 | 공개키 | 비밀키 | 비고 |
|---|---:|---:|---|
| RSA-2048-OAEP | 294 | 1217 | SPKI DER public, PKCS#8 DER private (unencrypted) |
| ML-KEM-768 | 1184 | 64 | FIPS 203 raw encapsulation key / 64-byte decapsulation seed (cryptography native) |
| X25519+ML-KEM-768 | 1216 | 96 | ML-KEM-768 + X25519 recipient keys combined |

키 관리: sealer=passphrase-scrypt, keys=3, rotation v1→v2(X25519+ML-KEM-768), audit chain OK (44 entries)

## 4단계 — 복호화·무결성 검증

| 그룹 | 검증 건수 | SHA-256 일치 | 일치율 |
|---|---:|---:|---:|
| mode_A_ML-KEM-768 | 6 | 6 | 100.0% |
| mode_B_ML-KEM-768 | 3 | 3 | 100.0% |
| mode_A_X25519+ML-KEM-768 | 6 | 6 | 100.0% |
| **합계** | **15** | **15** | **100.0%** |

- Mode A 본문 암호문 바이트 동일(재암호화 없음): **12/12**
- 로테이션 후 이전 버전(decrypt_only) 봉투 재조회: **9/9** 정상 복호화(무중단 로테이션 확인)

### 변조 탐지 테스트

| 테스트 | 레코드 | 모드/스위트 | 변조 | 탐지 | 오류 |
|---|---|---|---|:---:|---|
| tamper_mlkem_ciphertext | POL-2019-000412 | A/ML-KEM-768 | flip 1 bit in ML-KEM-768 kem_ct | ✅ | DecryptionError: DEK unwrap failed: DEK unwrap failed: ML-KEM-768 DEK unwrap fai |
| tamper_mlkem_wrap_nonce | POL-2019-000412 | A/ML-KEM-768 | flip 1 bit in DEK-wrap GCM nonce | ✅ | DecryptionError: DEK unwrap failed: DEK unwrap failed: ML-KEM-768 DEK unwrap fai |
| tamper_mlkem_wrap_tag | POL-2019-000412 | A/ML-KEM-768 | flip 1 bit in DEK-wrap GCM tag | ✅ | DecryptionError: DEK unwrap failed: DEK unwrap failed: ML-KEM-768 DEK unwrap fai |
| tamper_mlkem_payload_ciphertext | POL-2019-000412 | A/ML-KEM-768 | flip 1 bit in AES-256-GCM payload ciphertext | ✅ | DecryptionError: migrated payload authentication failed |
| tamper_hybrid_ephemeral_public_key | POL-2019-000412 | A/X25519+ML-KEM-768 | flip 1 bit in X25519 ephemeral public key | ✅ | DecryptionError: DEK unwrap failed: DEK unwrap failed: hybrid DEK unwrap failed: |
| tamper_hybrid_kem_ciphertext | POL-2019-000412 | A/X25519+ML-KEM-768 | flip 1 bit in hybrid ML-KEM ct | ✅ | DecryptionError: DEK unwrap failed: DEK unwrap failed: hybrid DEK unwrap failed: |
| tamper_hybrid_payload_ciphertext | POL-2019-000412 | A/X25519+ML-KEM-768 | flip 1 bit in AES-256-GCM payload ciphertext | ✅ | DecryptionError: migrated payload authentication failed |
| tamper_mode_b_field_ciphertext | CLM-2024-005512 | B/ML-KEM-768 | flip 1 bit in Mode B AES-256-GCM field ciphertext | ✅ | DecryptionError: migrated field authentication failed |
| tamper_mode_b_wrapped_dek | CLM-2024-005512 | B/ML-KEM-768 | flip 1 bit in Mode B DEK-wrap tag | ✅ | DecryptionError: DEK unwrap failed: DEK unwrap failed: ML-KEM-768 DEK unwrap fai |
| wrong_key_for_record | CLM-2024-005512 | B/ML-KEM-768 | decrypt Mode B envelope with a different ML-KEM-768 key (pipeline-envelope v1) | ✅ | DecryptionError: DEK unwrap failed: DEK unwrap failed: ML-KEM-768 DEK unwrap fai |
| truncated_wrapped_dek | POL-2019-000412 | A/ML-KEM-768 | drop last 5 bytes of wrapped DEK | ✅ | DecryptionError: DEK unwrap failed: DEK unwrap failed: ML-KEM-768 wrapped DEK mu |
| zeroed_wrapped_dek_shred | POL-2019-000412 | A/X25519+ML-KEM-768 | replace wrapped DEK with zeros (crypto-shred simulation) | ✅ | DecryptionError: DEK unwrap failed: DEK unwrap failed: hybrid DEK unwrap failed: |

## 지연시간 실측 (현재 호스트, 워밍업 제외)

| 그룹 | 모드 | 스위트 | 레코드×반복 = 연산 수 | 변환 mean / p50 / p95 (ms) | 검증 복호화 mean / p50 / p95 (ms) |
|---|---|---|---|---|---|
| mode_a_mlkem768 | A | ML-KEM-768 | 6×100 = 600 | 0.3480 / 0.3359 / 0.3686 | 0.1475 / 0.1463 / 0.1571 |
| mode_b_mlkem768 | B | ML-KEM-768 | 3×100 = 300 | 0.3472 / 0.3346 / 0.3854 | 0.1433 / 0.1410 / 0.1593 |
| mode_a_hybrid | A | X25519+ML-KEM-768 | 6×100 = 600 | 0.4243 / 0.4117 / 0.4613 | 0.2182 / 0.2153 / 0.2334 |

### 프리미티브 마이크로벤치마크

| 연산 | n | mean (µs) | p50 (µs) | p95 (µs) |
|---|---:|---:|---:|---:|
| rsa2048_oaep_wrap_dek_32B | 200 | 32.90 | 32.70 | 33.49 |
| rsa2048_oaep_unwrap_dek_32B | 200 | 250.47 | 241.18 | 255.21 |
| legacy_rsa2048_pem_load_once | 20 | 35525.49 | 35118.54 | 38426.79 |
| mlkem768_keygen | 100 | 100.59 | 99.85 | 101.82 |
| mlkem768_encapsulate | 200 | 36.60 | 36.35 | 36.91 |
| mlkem768_decapsulate | 200 | 107.26 | 105.67 | 114.64 |
| mlkem768_wrap_dek_full | 200 | 42.92 | 42.58 | 43.58 |
| mlkem768_unwrap_dek_full | 200 | 114.51 | 113.84 | 116.06 |
| hybrid_wrap_dek_full | 200 | 110.12 | 109.55 | 111.42 |
| hybrid_unwrap_dek_full | 200 | 180.65 | 178.85 | 192.39 |
| aes256gcm_encrypt_2048B | 200 | 0.963 | 0.950 | 1.02 |
| aes256gcm_decrypt_2048B | 200 | 0.971 | 0.970 | 1.02 |

> 변환·검증 지연 측정에서는 레거시 RSA-2048 개인키를 실행 시작 시 1회 파싱해 메모리 캐시했다(운영 KMS/HSM 보유 키에 해당). PEM 파싱 비용은 `legacy_rsa2048_pem_load_once`로 별도 보고하며, 호스트에 따라 수십 ms로 변환 지연보다 커질 수 있다.

> 참고(컴패니언 논문 값, **다른 호스트**): 컴패니언 논문(보존기간 계층 재래핑·온체인 크립토슈레딩, under review)은 Windows/CPython 3.13.3에서 native ML-KEM-768 rewrap p50 92.8 µs(별도 calibration 130.75 µs), RSA-2048-OAEP rewrap p50 546.35 µs·p95 1049.085 µs, hybrid rewrap p50 198.9 µs·p95 379.625 µs, 래핑 DEK 1148 B(ML-KEM-768)·1180 B(hybrid)·256 B(RSA-2048)을 보고했다. 본 PoC 수치는 이 호스트 실측이므로 논문 값과 직접 비교하지 않는다.

## 응용 앱 DB 암·복호화 SDK + SQLite E2E (오프라인)

| 레코드 | 세대 | 키 버전 | 스위트 | 원문 일치 |
|---|---|---:|---|---|
| NOTE-LEGACY-001 | legacy-rsa2048 | 1 | RSA-2048-OAEP | ✅ |
| NOTE-HYBRID-002 | transition-x25519-mlkem768 | 2 | X25519+ML-KEM-768 | ✅ |
| NOTE-PQC-003 | pqc-mlkem768 | 3 | ML-KEM-768 | ✅ |

- 회전 후 신규 저장은 active 버전 사용: ✅
- 변조 봉투 거부: ✅
- 행 단위 Crypto-Shredding: 복호화 실패 ✅, 다른 행 정상 ✅
- 키 버전 단위 Crypto-Shredding: 파기 전 복호화 ✅, 파기 후 실패 ✅
- 잠금 상태 거부: ✅ / 해제 후 복호화: ✅
- 감사 로그 해시 체인: 통과 — ok (27 entries, head=d954601aa3def87d...)

## 폐쇄망(에어갭) 검증

- 런타임 소켓 가드: 활성, 차단된 외부 네트워크 시도 **0건**
- 오프라인 wheelhouse: `offline/wheelhouse/` — 9개 휠, 6851234 바이트
  - `cffi-2.1.1-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.whl`, `cryptography-50.0.2-cp311-abi3-manylinux_2_34_x86_64.whl`, `iniconfig-2.3.1-py3-none-any.whl`, `kyber_py-1.2.0-py3-none-any.whl`, `packaging-26.3-py3-none-any.whl`, `pluggy-1.7.0-py3-none-any.whl`, `pycparser-3.12-py3-none-any.whl`, `pygments-2.21.0-py3-none-any.whl`, `pytest-8.4.2-py3-none-any.whl`
- 정적 네트워크 사용 감사: 금지 모듈 사용 0건 (허용 예외: 소켓 가드 모듈 `src/offline_guard.py`)

## 규제 대응 매핑 (《IT와 법 연구》 3단계 규율·2035 로드맵 연계)

| 의무/항목 | 근거 | PoC 증적 | 산출물 |
|---|---|---|---|
| 암호자산 식별·목록 관리 (법률상 절차 의무) | 《IT와 법 연구》 v5 §VI.1~VI.2 3단계 규율(법률) — 전금법 제21조의○ 신설안 | CBOM 26개 컴포넌트 / 35개 출현 / 11개 파일 스캔, 양자 취약 출현 21개 | `cbom.json`, `out/priority_plan.json` |
| 보호기간·중요도를 고려한 전환계획 수립 (Mosca 기반 차등 기준) | 《IT와 법 연구》 v5 §VI.4 · Mosca 부등식 X+Y>Z (Z=2035) | WSPT 우선순위 9건 — 보존기간(X)·민감도·노출도·Mosca 위험으로 점수화, 위험권역(X+Y>9년) 6건 | `out/priority_plan.json`, `src/prioritizer.py` |
| 전환 이행·무결성 검증·감사 증적 (이사회 보고·감독 제출) | 《IT와 법 연구》 v5 §VI.2 이사회 보고 의무 · BaFin 11/2026 통지 2028 인벤토리·2029 위험평가 | SHA-256 일치율 15/15 (100.0%), 변조 탐지 12/12, 해시 체인 감사 로그 검증=True | `audit_report.json`, `experiment_results.md`, `audit_manifest.sha256`, `out/keystore.audit.jsonl` |
| 신규 시스템의 암호 교체 가능 구조(암호 민첩성) | 《IT와 법 연구》 v5 §VI.2 제2항 후단 (EU Quantum Act 제21조 제4항·G7 로드맵) | 동일 파이프라인에서 ML-KEM-768 ↔ X25519+ML-KEM-768 스위트 교체·키 버전 로테이션(v1→v2)으로 기존 봉투 무중단 복호화(Dual-Read) 확인 | `src/envelope.py`, `src/key_manager.py`, `src/app_crypto.py`, `out/keystore.json` |
| 단계별 전환 기한 대응 (1순위 2031, 나머지 2035) | 《IT와 법 연구》 v5 §VI.5 감독규정 예시 · NIST IR 8547(2030 사용 중단·2035 금지) · 국내 중요시스템 2031 목표 | 보존기간 30년·10년 자산 전부 위험권역(CRITICAL/HIGH), 5년 이하는 조건부 — 우선순위 P1 4건 | `out/priority_plan.json` |
| 폐쇄망(온프레미스) 운영 및 키 관리·폐기 통제 | 《IT와 법 연구》 v5 §VI.5 감독규정 단계 구체화 · 전금법 제21조·신용정보법 제19조 보안대책 | 외부 네트워크 호출 0건, 마스터 패스프레이즈 봉인 키스토어, 키 상태(active/decrypt_only/retired)·Crypto-Shredding 동작 확인 | `src/key_manager.py`, `offline/README_OFFLINE.md`, `tools/offline_audit.py` |

## 한계

- 합성 fixture만 사용했으며 실고객·실계약 데이터는 포함되지 않는다.
- 지연시간은 이 호스트(Linux x86_64, CPython 3.12.16, cryptography 50.0.2, ML-KEM 백엔드 cryptography-native)에서 실측했다. 컴패니언 논문 수치는 별도 Windows 호스트 실측이므로 직접 비교하지 않는다.
- DEK 재래핑은 이미 수확된 과거 사본을 되돌리지 못하고 미래 노출 창만 줄인다(컴패니언 논문 한계와 동일).
- Mode B는 행마다 새 봉투를 만들어 소형 필드의 상대 오버헤드가 크다. 운영에서는 행 단위 봉투(여러 컬럼 묶음)로 완화할 수 있다.
- 마스터 키는 PoC에서 마스터 패스프레이즈(scrypt) 봉인 파일 키스토어로 보호한다. HSM/PKCS#11 어댑터는 인터페이스와 가용성 점검만 제공하며 실제 토큰 연동은 운영 배포 단계다.
- Python/OpenSSL 내부 키 객체는 메모리에서 직접 zeroize할 수 없어, DEK·평문 비밀은 bytearray 버퍼로만 소거한다. 운영에서는 프로세스 격리·수명 최소화를 함께 적용해야 한다.
- 스캐너는 정규식·토큰·PEM 메타데이터 기반이며 컴파일된 바이너리나 런타임 암호 트래픽 탐지는 하지 않는다.
- 감사 로그 해시 체인은 로컬 변조 탐지용이며 외부 타임스탬프(TSA) 앵커링은 오프라인 환경 특성상 미포함이다.
- 오프라인 wheelhouse는 Linux x86_64·CPython 3.12(manylinux)용 휠로 구성되어 있다. 실제 폐쇄망 타깃 서버의 OS·Python 버전에 맞춰 재빌드해야 한다.
- 사업계획서의 시장 규모·단가·매출·지원금 금액은 검증된 실적이 아니라 명시된 가정에 기반한 목표/추정치다.

## 산출물 해시 (SHA-256)

| 파일 | SHA-256 |
|---|---|
| `cbom.json` | `a52cbe3f7024df31133ae44cfc0b945ecfc0bb1f9728f332e8a4c047711d6485` |
| `out/priority_plan.json` | `f66f094713c1ad18cedbb34b55e91f166fbbb8b433db2a97e53e48f1fcfee337` |
| `out/migrated_records.json` | `3ca51fcadfa2e1c70a7427d99055faf9bb6a679f426b232ec8a8470555da4d51` |
| `out/latency_samples.json` | `c0bbd8806f332a634ca05b667452c515ca5262b931386571686e933570ad6bfc` |
| `out/keystore.json` | `01414a80c8ed2f138f2ac893b606a09f60d624633f97858a43acbec6c4ec0878` |
| `out/keystore.audit.jsonl` | `6d2ce4c7972b832029ee5f825b38a10d87c8223b42c4e84c33132c09837f5780` |
| `out/app_db_demo/keystore.json` | `e1279631da6766f17d665aee5a563633ef0cad4e8a0c4abf1bec1fc33c7853ee` |
| `out/app_db_demo/audit_log.jsonl` | `5315d4844d980a6b8c653209da373f7305136cff1a496dae9ee9ee37f760efdc` |
| `out/app_db_demo/app_db_demo_summary.json` | `10b619b86b627808c8976f5f28f8a1162722285d6b91f24d9f7c7702efdd2e31` |
| `out/app_db_demo/app_db_demo.sqlite` | `a620be6e24509e3fd259e9395bbb4f26cd78e57edc811f106f945efb51e851ef` |
