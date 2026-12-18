# 합성 fixture 세트 (실고객 정보 없음)

`generate_fixtures.py`가 생성하는 **합성** 금융·보험 샘플 자산입니다. 실제 고객·계약·청구·인증서 데이터는 포함되지 않습니다.

| 경로 | 내용 |
|---|---|
| `legacy_code/insurance_claim_crypto.py` | 취약 레거시 코드(RSA-2048, AES-128-CBC, SHA-1) |
| `legacy_code/policy_enrollment_service.py` | 취약 레거시 코드(ECDSA P-256) |
| `legacy_code/secure_reference_impl.py` | 안전 구현 참조(AES-256-GCM·SHA-256·ML-KEM-768) — 오탐 0건 검증용 |
| `config/application.yml`, `config/crypto_policy.json` | 레거시 설정(토큰 스캔용) |
| `db/schema.sql` | 레거시 DB 스키마·컬럼 주석(암호 자산 토큰) |
| `db/envelope_records.json` | Mode A 봉투 레코드 6건 (RSA-2048-OAEP로 래핑된 DEK + AES-256-GCM 본문) |
| `db/direct_field_records.json` | Mode B 직접 암호화 필드 레코드 3건 (RSA-2048-OAEP 직접 암호문) |
| `certs/*.pem` | self-signed 테스트 인증서 3종(RSA-2048, ECDSA P-256, RSA-2048+SHA-1 서명) |
| `keys/*.pem` | **테스트 전용** 개인키/공개키 (운영 사용 금지) |
| `ground_truth.json` | 스캐너 정확도 테스트용 정답(컴포넌트 26 / 출현 35) |

재생성: `python3 fixtures/generate_fixtures.py` (SHA-1 인증서 1장은 로컬 `openssl` CLI로 생성; 생성 이후 런타임은 openssl 불필요)
