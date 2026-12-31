# Q-Migrate 현장 반입용 읽기 전용 스캐너 키트 (v1.0.1)

고객(또는 점검 대상) 사이트에서 **외부 네트워크 없이** 돌리는 암호 자산 조사 도구 모음이다.
Q-Migrate 4단계(S1 정적 코드 → S2 설정·인증서 → S3 DB 메타데이터 → S4 런타임 협상) 중
S1·S2·값 판정은 `scan_crypto_cli.py`, S3는 `s3_db_meta_scan.sql`, S4는 `s4_runtime_probe.sh`가 맡는다.

## 절대 원칙

| 원칙 | 이 키트에서의 의미 |
|---|---|
| **읽기 전용** | 대상 파일을 쓰지 않는다. DB는 `SELECT`만(세션도 `READ ONLY`). 네트워크 대상은 협상 메타데이터만 읽는다. |
| **외부 전송 0** | Python은 표준 라이브러리만(pip 의존성 0, 네트워크 모듈 import 없음). 셸 스크립트는 대상 호스트와의 연결 외에 아무것도 보내지 않는다. |
| **비밀값·평문 수집 금지** | `--value` 원문은 저장·출력하지 않는다(길이·지문만). 증거 스니펫의 긴 문자열 리터럴·토큰은 자동 마스킹. PEM 개인키 본문은 기록하지 않는다. DB 쿼리는 원문 값을 반환하지 않고 집계 템플릿만 주석으로 둔다. |
| **승인 범위 준수** | 승인받은 호스트·폴더·스키마에만 실행한다. 결과 파일에도 스키마·경로가 담기므로 반출은 고객 승인 후. |
| **자동 = 초안** | 모든 컴포넌트에 `needs_human_review: true`. 자동 판정은 "확정"이 아니라 사람 검수 전 초안이다(아래 한계 참조). |

## 구성 파일

| 파일 | 역할 |
|---|---|
| `scan_crypto_cli.py` | S1+S2 정적 스캔, `--value` 값 판정, CycloneDX 1.6 CBOM 초안 JSON 출력, `--self-test` |
| `s3_db_meta_scan.sql` | PostgreSQL / MySQL / Oracle 읽기 전용 메타데이터·프로시저 조회 쿼리 모음 |
| `s4_runtime_probe.sh` | TLS·SSH 런타임 협상 점검 명령 모음(openssl `s_client -brief`, `ssh -vvv`) |
| `examples/sample_target/` | 합성 예제 코드·설정·자체서명 인증서(데모·검증용, 실제 운영 코드 아님) |
| `workbench/index.html` | 스캐너 워크벤치 — 브라우저에서 여는 단일 HTML 화면(4단 스캐너·값 판정 / 탐지 결과·CBOM 검수 / 현장 명령어). 외부 호출 0 |
| `SHA256SUMS` | 키트 파일 무결성 확인용 |

요구 환경: Python 3.9+, bash, openssl 1.1.1+ (TLS 1.3 하이브리드 그룹 **X25519MLKEM768** 시험은 OpenSSL 3.5+), OpenSSH 9.9+ (`mlkem768x25519-sha256` KEX). Windows는 WSL 또는 Git Bash에서 실행한다.

## 1. 먼저 자체 점검

```bash
python3 scan_crypto_cli.py --self-test
```

합성 값 17종(`--value`)과 합성 폴더 스캔(`--path`)을 돌려 판정기·탐지 규칙·CBOM 구조·비밀값 마스킹을 확인한다. 모두 `PASS`면 정상이다.

## 2. S1·S2 정적 스캔 (`--path`)

```bash
# S1(소스·의존성 선언) + S2(설정·인증서)를 읽기 전용으로 스캔하고 CBOM 초안을 저장
python3 scan_crypto_cli.py --path ./src --path ./config --out cbom_draft.json

# 예제로 먼저 연습
python3 scan_crypto_cli.py --path examples/sample_target --out cbom_demo.json
```

- 읽는 대상: 소스(`.py .java .cs .js .ts .go .sql …`), 의존성 선언(`pom.xml build.gradle requirements.txt pyproject.toml package.json *.csproj go.mod`), 설정(`nginx.conf httpd.conf sshd_config ssh_config openssl.cnf java.security application.yml/.properties *.conf/.cfg/.ini/.yml/.yaml/.properties`), 인증서·키(`.pem .crt .cer .key`, 바이너리 `.der .p12 .pfx .jks`는 내용을 읽지 않고 존재만 알림).
- 건너뛰는 것: `.git node_modules vendor target build dist __pycache__ …`, 2MB 초과 파일, 바이너리, 심볼릭 링크.
- 출력: 콘솔 요약 + `--out` CycloneDX 1.6 CBOM 초안(컴포넌트마다 `layer`(S1/S2/VALUE_CHECK), `confidence`, `needs_human_review: true`, `properties`에 규칙ID·권고 대체 알고리즘·상태).

## 3. 값 판정기 (`--value`, `--value-prompt`)

```bash
# 셸 히스토리·프로세스 목록에 값이 남지 않게 가려서 입력(권장)
python3 scan_crypto_cli.py --value-prompt --out value_check.json

# 한 줄 판정(합성 예시 값)
python3 scan_crypto_cli.py --value "$2b$12$....................................................."   # 셸에서는 작은따옴표로 감쌀 것
```

> 셸에서 `$`가 들어간 값은 반드시 **작은따옴표**로 감싸거나 `--value-prompt`를 쓴다. 실운영 값은 원문을 채팅·문서·깃에 남기지 않는다.

### 값만 보고 판정 가능한 것 (레이블·규칙)

| 입력 형식 | 판정 | 근거 |
|---|---|---|
| `$2a$ / $2b$ / $2y$` + cost + 53자 | **bcrypt** (cost 추출, <10이면 보강 권고) | 식별자·길이 |
| `$argon2id$ v=19$ m=…,t=…,p=…$salt$hash` | **Argon2i/d/id** + 파라미터(OWASP 최소 m≥19456KiB·t≥2) | 식별자 |
| `$6$` (그 외 `$1$ $5$ $7$ $y$`, `pbkdf2_sha256$…`) | **SHA-512 crypt / Unix crypt / PBKDF2** | 식별자 |
| 16진수 32자 / 40자 / 64자(96·128자 포함) | **MD5 / SHA-1 / SHA-256 후보** — *후보(candidate)*, 확정 아님 | 길이 규칙 |
| `eyJ….….…` (JWS 3분절 / JWE 5분절) | **JWT** 헤더 `alg` 판독(RS/PS/ES/EdDSA → 양자 취약, HS → 대칭, `none` → 취약) | 헤더(서명 미검증) |
| `-----BEGIN …-----` | **PEM**: 인증서·CSR·공개키·개인키, OID 기반 키/서명 알고리즘(RSA-2048, P-256, Ed25519, ML-DSA 등) | 헤더+DER OID |
| `{"fmt":"qmigrate-db-envelope/…","suite":…,"key_version":…}` | **Q-Migrate 봉투**: `suite`(RSA-2048-OAEP legacy=양자 취약 / ML-KEM-768 / X25519+ML-KEM-768) + `wrapped_dek` 길이 정합성 | 헤더 |
| SQL·코드 스니펫 (예: Oracle `DBMS_CRYPTO`, `AES_ENCRYPT`) | S1/S2 규칙으로 걸린 암호 호출 목록 | 규칙 기반 |

### 값만으로는 절대 알 수 없는 것 (솔직히 명시)

- **순수 랜덤 암호문(Base64/Hex, 레이블 없음·고엔트로피)** → 판정 `undecidable`.
  - AES-128/256, ARIA-128/192/256, SEED-128, ChaCha20-Poly1305 중 무엇인지 **값만으로 확정 불가**.
  - 16바이트 배수면 "16B 블록 암호(AES/ARIA/SEED) 힌트"만 가능. 16/24/32바이트면 대칭키 자체일 수 있음.
  - → **S3 DB 컬럼명·길이 분포와 S1 코드 호출부·S2 키 관리 설정을 교차 매핑해야** 판정된다.
- 64자 hex처럼 길이가 해시와 같은 값도 256비트 랜덤 키·HMAC 결과와 구별 불가 → 후보로만 표시.
- 개인정보로 보이는 값(주민등록번호·Luhn 통과 카드번호)은 판정하지 않고 폐기 안내만 출력한다.

## 4. S3 DB 메타데이터 (`s3_db_meta_scan.sql`)

한 파일에 세 엔진이 있으므로 엔진별 섹션만 `awk`로 뽑아 실행한다. **읽기 전용 계정**으로 접속한다.

```bash
# PostgreSQL
awk '/^-- @engine:postgresql/{f=1;next} /^-- @engine:/{f=0} f' s3_db_meta_scan.sql \
  | psql "postgresql://ro_user@db-host:5432/dbname?sslmode=require" -v ON_ERROR_STOP=1 -o s3_pg.txt

# MySQL 8
awk '/^-- @engine:mysql/{f=1;next} /^-- @engine:/{f=0} f' s3_db_meta_scan.sql \
  | mysql -h db-host -u ro_user -p --database dbname --table > s3_mysql.txt

# Oracle
awk '/^-- @engine:oracle/{f=1;next} /^-- @engine:/{f=0} f' s3_db_meta_scan.sql \
  | sqlplus -S ro_user@//db-host:1521/SERVICE_NAME > s3_oracle.txt
```

찾는 것: 컬럼명 패턴(`enc`/`cipher`/`crypt`/`hash`/`digest`/`jumin`/`card`/`pw`…), `pgcrypto`, `DBMS_CRYPTO`/`DBMS_OBFUSCATION_TOOLKIT` 의존 객체, `AES_ENCRYPT`/`AES_DECRYPT`·`SHA1`/`MD5` 흔적이 있는 프로시저·함수·트리거·이벤트, MySQL `block_encryption_mode`(기본 `aes-128-ecb`), TDE 테이블스페이스·지갑, 암호 관련 확장 목록.
**실운영 값 샘플은 최소화·마스킹 필수**: 활성 쿼리는 카탈로그 메타데이터만 반환하고, 길이 분포는 집계 템플릿(주석)으로만 제공한다.

## 5. S4 런타임 협상 (`s4_runtime_probe.sh`)

```bash
chmod +x s4_runtime_probe.sh
./s4_runtime_probe.sh -o ./probe_out <host> [tls_port=443] [ssh_port=22]
# 환경변수: TLS_SNI, CONNECT_TIMEOUT(기본 8초), SSH_PROBE_USER(기본 qmigrate-probe 더미)
```

- TLS: 프로토콜별(1.3/1.2/1.1/1.0/SSL3) 협상 결과, TLS 1.3 하이브리드 그룹(`X25519MLKEM768`, `SecP256r1MLKEM768`, `MLKEM768`) 협상 시도, 서버 인증서 요약(서명 알고리즘·공개키·유효기간), 구 암호군(`AES128-SHA` 등) 수용 여부.
- SSH: `ssh -vvv`로 KEX·호스트키·암호·MAC 협상 결과 확인(**인증 없음** — `PreferredAuthentications=none`, 더미 사용자명, `UserKnownHostsFile=/dev/null`), `ssh-keyscan`+`ssh-keygen -lf` 호스트키 목록.
- 로컬 클라이언트가 그룹을 지원해야만 하이브리드 협상을 확인할 수 있다(openssl 3.5+ / OpenSSH 9.9+). 지원하지 않으면 "확인 불가"로 솔직히 표시한다.

## S1~S4 계층 요약

| 계층 | 하는 일 | 도구 | 자동화 수준 |
|---|---|---|---|
| S1 정적 코드 | 소스·의존성 선언의 암호 API·라이브러리 호출 | `scan_crypto_cli.py --path` | 규칙 기반 자동(초안) |
| S2 설정·인증서 | nginx/sshd/openssl/Java 정책, `.pem/.crt` | `scan_crypto_cli.py --path` | 규칙 기반 자동(초안) |
| S3 DB 메타데이터 | 컬럼·프로시저·트리거의 암호 흔적 | `s3_db_meta_scan.sql` | 수동 실행(읽기 전용 SQL) |
| S4 런타임 협상 | 실제 TLS/SSH 협상 결과 | `s4_runtime_probe.sh` | 수동 프로브(로드맵: 상시 자동 수집) |
| VALUE_CHECK | 값만으로 판정 가능/불가 구분 | `scan_crypto_cli.py --value` | 자동 + 교차 매핑 필요 표시 |

## 자동 탐지의 한계 (정직 고지)

이 키트의 S1/S2 규칙은 **규칙 기반 참조 구현**이다. 공개 데이터 평가에서 사전 기준(정밀도 85% / 재현율 70%)에 미달했다.

| 라운드 | 정밀도 | 재현율 | 비고 |
|---|---|---|---|
| E4-P1 | 78.0% | 0% (0/96) | 공개 코드 첫 평가 |
| E4-P1b | 83.0% | 61.0% | 규칙 1차 확장 |
| E4-P1c | **63.0%** | **51.9%** | 규칙 2차 확장, 새 코퍼스 20개 저장소 — P1b보다 하락, 규칙 동결 후 종료 |

원인은 오탐(테스트 벡터·문자열 리터럴 오적용)과 미탐(언어별 API 변형)이다. 그러므로:
- 자동 탐지 결과는 **확정이 아니라 초안**이며 `needs_human_review: true`다. 사람 검수 없이 CBOM을 확정 자산으로 쓰지 않는다.
- `--path`의 탐지 항목은 모두 `확정 / 수정 필요 / 제외` 검수를 거친다(스캐너 워크벤치 미니앱 탭 2).
- 바이너리(DER/JKS/P12)·커스텀 래퍼·동적 호출(리플렉션)·암호문의 알고리즘은 이 도구가 확정하지 못한다.

## CBOM JSON 메모

- `bomFormat: CycloneDX`, `specVersion: 1.6`, `components[].cryptoProperties.algorithmProperties`.
- 각 컴포넌트 **최상위에 `layer`, `confidence`, `needs_human_review` 3개 키**(초안 확장)를 두고, 같은 값을 `properties`(`qmigrate:layer`, `qmigrate:confidence`, `qmigrate:needsHumanReview`)에도 넣는다. 엄격한 CycloneDX 1.6 스키마 검증기에 넣을 때는 이 3개 최상위 키만 빼면 된다(Q-Migrate 본 스캐너는 properties만 사용).
- 값 판정 컴포넌트의 `qmigrate:verdict`는 `decidable`(값만으로 판정 가능) / `candidate`(길이 기반 후보) / `undecidable`(값만으로 판정 불가·교차 매핑 필요) / `not_crypto`.
- 원문 값·개인정보는 JSON에 없다. `qmigrate_scan.value_checks[].fingerprint12`는 상관용 해시 앞 12자다.

## 스캐너 워크벤치 (`workbench/index.html`)

브라우저에서 바로 여는 단일 HTML 파일이다(서버·설치·외부 호출 없음, 결과는 브라우저 `localStorage`에만 저장).
Pickle 앱의 미니앱과 같은 파일이며, 앱 없이도 열어 쓸 수 있다.

| 탭 | 내용 |
|---|---|
| ① 4단 스캐너·값 판정 | S1~S4 계층 안내와 값 입력창(원클릭 예시 6종). `--value`와 같은 판정을 화면에서 즉시 보여준다 |
| ② 탐지 결과·CBOM | 항목마다 `확정 / 수정 필요 / 제외` 검수 → CycloneDX 1.6 CBOM JSON 미리보기·복사 |
| ③ 현장 명령어 | 보안 체크리스트 5항 + 복사해 쓸 명령 7블록·핵심 스니펫 4블록 |

## 현장 보안 체크리스트

- [ ] 승인 범위(호스트·폴더·스키마)를 확인했고, 그 밖에는 실행하지 않는다.
- [ ] 반출 매체(USB 등)는 고객 규정에 따라 반입·검사받았다.
- [ ] 실운영 값·평문·개인정보는 어떤 파일·명령행·채팅에도 남기지 않는다(`--value-prompt` 사용).
- [ ] DB는 읽기 전용 계정·READ ONLY 세션으로만 조회하고, 값 샘플이 필요하면 마스킹한다.
- [ ] S4는 승인된 호스트에만, 인증 시도 없이 실행한다.
- [ ] 결과 파일(CBOM JSON·s3 결과·probe 출력)은 고객 승인 후 지정된 경로로만 반출한다.
- [ ] 모든 CBOM 항목을 사람이 `확정 / 수정 필요 / 제외`로 검수했고, 미검수 항목은 "unreviewed"로 남겼다.

## 무결성 확인

```bash
sha256sum -c SHA256SUMS
```

## 변경 이력

- v1.0.1 (2026-12-31) — `workbench/index.html`(스캐너 워크벤치 화면) 추가, `SHA256SUMS` 갱신.
- v1.0.0 (2026-12-31) — 초판: `scan_crypto_cli.py`(S1/S2/값 판정/CBOM/`--self-test`), `s3_db_meta_scan.sql`(PG/MySQL/Oracle), `s4_runtime_probe.sh`, 합성 예제.
