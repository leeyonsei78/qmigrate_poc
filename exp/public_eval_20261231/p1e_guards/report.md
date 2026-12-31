# E4-P1e 정밀도 가드(범용 FP 가드) — in-sample 영향 비교 리포트 (2026-12-31)

- 브랜치: `exp/e4-p1e-fp-guards` (기반 `exp/e4-p1d-holdout` @ `7b8fa43f6842`)
- 스캐너: `poc/src/scanner.py`, `include_extended_rules=True, include_p1e_guards=True` (가드 버전 `e4-p1e-v1`), SHA-256 `e24fbbab685bcbb4ae7a22a2cc51b87c914c3ceae1a370a1e98f43573486b48f`
- 결정적 요약 SHA-256: **`ff907f6d6d1769a49c8b92f8353893f721338a72d4098c23909dfe912e88acdd`**

## 0. 먼저 읽을 것 — 이 숫자의 지위 (in-sample)

- P1e 가드는 **E4-P1d held-out의 FP 19건 분석**에서 설계했다. 따라서 그 held-out 코퍼스(16 repo)는 이제 **in-sample(개발 세트)**이며,
  아래 개선치는 held-out 검증 결과가 **아니다**. 공개 코드에서의 실제 통과 여부는 기존 76개 저장소
  (E4-P1 20 + P1b 20 + P1c 20 = 60, P1d held-out 16)와 저장소·소유자가 겹치지 않는 **새 held-out v2 코퍼스로 1회**
  평가해야만 주장할 수 있다(§4, `docs/E4_P1E_RUNBOOK.md`).
- 기본 스캐너(`RULES`, `include_extended_rules=False`)와 P1d(`include_extended_rules=True, include_p1e_guards=False`)의
  동작·CBOM 출력은 바꾸지 않았다. P1e는 별도 opt-in 플래그로만 켜진다.
- P1d 경로 불변 확인: 같은 스캐너에서 `p1d_eval.py --profile smoke`를 다시 돌리면 커밋된 P1d smoke 결정적 요약과
  `scanner_sha256`(소스 파일 해시)만 다르고 모든 값이 같다(해시 `597f98ba220def0b2ae250f554962ba3e44f6eb9246b25908a1e69bda01db8b1`은 그 필드를 P1d 값으로 바꾸면 그대로 재현, 2026-12-31 샌드박스).
- 가드는 모두 **범용 패턴**이다(저장소·패키지·클래스 이름 하드코딩 없음).

## 1. P1d held-out 코퍼스(16 repo)에 P1e 적용 — **in-sample**

| 지표 | P1d (동결, 81.0% / 80.4%) | P1e 적용 후 (in-sample) |
|---|---:|---:|
| 정밀도 (같은 100건 라벨) | 81 TP / 19 FP = 81.0% | TP 81 / FP 0 (n=81) = **100.0%** (Wilson 95% 95.5–100.0%) |
| └ FP 19건 중 해소 | — | **19 / 19** |
| └ TP 81건 중 손실 | — | **0 / 81** |
| 재현율 (같은 97 사용 지점) | 78 / 97 = 80.4% | 78 / 97 = 80.4% (Wilson 95% 71.4–87.1%) |
| └ 사용 지점 손실 | — | **0** |
| 코퍼스 전체 occurrence | 474 | 403 (−71, +0) |

### 1.1 FP 19건 해소 내역 (가드별)

| 가드 | 해소 FP 수 | 해당 FP 표본 번호 |
|---|---:|---|
| `G1_devscripts_dir` | 5 | S008, S019, S020, S039, S052 |
| `G1_scripts_evaluation` | 1 | S050 |
| `G1_test_vector_wycheproof` | 2 | S031, S047 |
| `G2_class_name_literal` | 1 | S045 |
| `G2_clike_constructor_declaration` | 3 | S046, S075, S095 |
| `G2_python_isinstance_typecheck` | 1 | S079 |
| `G2_python_typing_literal` | 2 | S025, S035 |
| `G3_http_header_name_literal` | 1 | S090 |
| `G3_kebab_cli_option_literal` | 1 | S055 |
| `G3_metadata_field_getter` | 1 | S017 |
| `G3_serialization_annotation` | 1 | S029 |

FP 19건 전부가 해소됐고 TP 81건 손실은 0이다(같은 표본 라벨 기준). 재현율 사용 지점 97개 중 검출 78개도 그대로다.
표본 밖 삭제 52건은 판정 라벨이 없는 occurrence로, 모두 같은 가드 범주
(테스트·픽스처 경로, 생성자 선언부, 직렬화 어노테이션, `Literal[…]` 타입 힌트, 메타데이터 getter, CLI 옵션명 등)다.

### 1.2 코퍼스 전체 occurrence 변화 (가드별·원인별)

| 구분 | 건수 |
|---|---:|
| `G1_devscripts_dir` | 18 |
| `G1_scripts_evaluation` | 6 |
| `G1_test_vector_wycheproof` | 9 |
| `G2_class_name_literal` | 1 |
| `G2_clike_constructor_declaration` | 16 |
| `G2_python_isinstance_typecheck` | 2 |
| `G2_python_typing_literal` | 6 |
| `G3_http_header_name_literal` | 1 |
| `G3_kebab_cli_option_literal` | 3 |
| `G3_metadata_field_getter` | 2 |
| `G3_serialization_annotation` | 7 |
| **삭제 합계** | **71** (경로 제외 33 · 라인 마스킹 38) |
| 추가 | 0 |

| 규칙 | P1d occ | P1e occ |
|---|---:|---:|
| QMIG-R01 | 2 | 0 |
| QMIG-R02 | 10 | 7 |
| QMIG-R03 | 0 | 0 |
| QMIG-R04 | 62 | 47 |
| QMIG-R05 | 195 | 168 |
| QMIG-R06 | 0 | 0 |
| QMIG-R07 | 0 | 0 |
| QMIG-R08 | 97 | 83 |
| QMIG-R09 | 28 | 20 |
| QMIG-R10 | 20 | 18 |
| QMIG-R11 | 0 | 0 |
| QMIG-R12 | 60 | 60 |

- 경로 가드로 스캔에서 제외된 파일 161개 (P1d 스캔 파일 10,994 → P1e 10,833).
- 경로 제외 요약(전체 파일 목록은 `results_p1e_insample.json`의 `holdout_insample.path_excluded_files`):
  - `binarywang/WxJava` `scripts/ai-docs/evaluation/` — 127개 파일, `G1_scripts_evaluation`
  - `huahua132/skynet_fly` `3rd/openssl/wycheproof/java/com/google/security/wycheproof/` — 4개 파일, `G1_test_vector_wycheproof`
  - `mathiasertl/django-ca` `devscripts/` — 7개 파일, `G1_devscripts_dir`
  - `mathiasertl/django-ca` `devscripts/build/` — 2개 파일, `G1_devscripts_dir`
  - `mathiasertl/django-ca` `devscripts/commands/` — 10개 파일, `G1_devscripts_dir`
  - `mathiasertl/django-ca` `devscripts/files/` — 2개 파일, `G1_devscripts_dir`
  - `mathiasertl/django-ca` `devscripts/standalone/` — 4개 파일, `G1_devscripts_dir`
  - `mathiasertl/django-ca` `devscripts/validation/` — 5개 파일, `G1_devscripts_dir`

### 1.3 남겨야 할 한계

- 위 100.0%는 **in-sample**이다. 라벨을 보고 설계한 가드를 같은 표본에 다시 점수 매긴 값이다.
- 표본 밖에서 삭제된 52건은 판정 라벨이 없어 오탐 여부를 수치로 주장하지 않는다(육안상 전부 같은 FP 유형).
- 정밀도 표본 틀(스캐너 탐지 모집단에서 뽑음)과 단일 LLM 판정자 한계는 P1d held-out과 동일하다.
- 인접 리터럴이 있는 줄(예: 같은 줄에 실제 호출이 남는 경우)은 가드 후에도 검출된다(테스트로 보장).

## 2. P1d 개발 코퍼스(20 repo)에 P1e 적용 — 회귀 확인

P1c 검증 코퍼스(=P1d 개발 코퍼스, 20 repo·22,348파일)를 P1e로 다시 스캔해 기존 P1c/P1d 라벨 3종으로 회귀 여부를 확인했다.

| 라벨 세트 | P1d | P1e | 변화 |
|---|---|---|---|
| P1c 쌍대 정밀도 표본 100 (TP 63 / FP 37) | TP 유지 62 · FP 유지 0 · FP 해소 37 · TP 손실 1 | TP 유지 62 · FP 유지 0 · FP 해소 37 · TP 손실 1 | 변화 없음 |
| P1d 전체 모집단 표본 100 (TP 98 / FP 2) | 98 TP / 2 FP = 98.0% | TP 유지 97 · FP 유지 1 · FP 해소 1 · TP 손실 1 → 99.0% (n=98) | 정밀도 +1.0%p, TP 1건 손실 |
| P1c 재현율 사용 지점 185 | 185 / 185 | 185 / 185 | 손실 0건 |
| 코퍼스 전체 occurrence | 1214 | 1199 (−15, +0) | — |

### 2.1 개발 코퍼스에서 P1e가 삭제한 라벨 있는 항목

- **TP 손실** S032 `QMIG-R04` `mirkosertic/Bytecoder` `classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PBKDF2Core.java:168` — P1d 판정: PBKDF2Core.HmacSHA1 inner class constructor super("HmacSHA1")
- **FP 해소** S047 `QMIG-R05` `chillzhuang/blade-tool` `blade-starter-oss/src/main/java/org/springblade/core/oss/AliossTemplate.java:103` — P1d 판정: getContentMD5() is an OSS object metadata getter (Content-MD5 of the stored object, like a header value); the line sets hash metadata and performs no MD5 operation - md5-helper-name regex false match

TP 손실 1건은 JDK 내부 클래스 생성자 선언 `public HmacSHA1() {`이다. P1d 평가 때는 'HmacSHA1 내부 클래스 생성자(super("HmacSHA1"))'라며
TP로 판정했지만, P1d held-out에서는 같은 형태의 생성자 선언(`public CRAMMD5BindRequest(...)`)을 "클래스 이름에 MD5만 있고 연산은 없다"며 FP로 판정했다.
P1e는 held-out의 판정 기준을 그대로 적용했으므로 이 1건이 TP 손실로 남는다(과장·은폐 없이 기록).

### 2.2 개발 코퍼스에서 삭제된 occurrence (전체)

| # | rule | repo :: file:line | 가드 |
|---|---|---|---|
| 1 | QMIG-R05 | `chillzhuang/blade-tool` :: `blade-starter-oss/src/main/java/org/springblade/core/oss/AliossTemplate.java:103` | G3_metadata_field_getter |
| 2 | QMIG-R05 | `chillzhuang/blade-tool` :: `blade-starter-oss/src/main/java/org/springblade/core/oss/TencentCosTemplate.java:110` | G3_metadata_field_getter |
| 3 | QMIG-R05 | `mirkosertic/Bytecoder` :: `classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/HmacMD5.java:44` | G2_clike_constructor_declaration |
| 4 | QMIG-R05 | `mirkosertic/Bytecoder` :: `classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/HmacMD5KeyGenerator.java:52` | G2_clike_constructor_declaration |
| 5 | QMIG-R04 | `mirkosertic/Bytecoder` :: `classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/HmacSHA1.java:44` | G2_clike_constructor_declaration |
| 6 | QMIG-R05 | `mirkosertic/Bytecoder` :: `classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PBEKeyFactory.java:82` | G2_clike_constructor_declaration |
| 7 | QMIG-R05 | `mirkosertic/Bytecoder` :: `classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PBEKeyFactory.java:127` | G2_clike_constructor_declaration |
| 8 | QMIG-R05 | `mirkosertic/Bytecoder` :: `classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PBEWithMD5AndDESCipher.java:57` | G2_clike_constructor_declaration |
| 9 | QMIG-R05 | `mirkosertic/Bytecoder` :: `classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PBEWithMD5AndTripleDESCipher.java:67` | G2_clike_constructor_declaration |
| 10 | QMIG-R04 | `mirkosertic/Bytecoder` :: `classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PBKDF2Core.java:168` | G2_clike_constructor_declaration |
| 11 | QMIG-R04 | `mirkosertic/Bytecoder` :: `classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PBMAC1Core.java:196` | G2_clike_constructor_declaration |
| 12 | QMIG-R05 | `mirkosertic/Bytecoder` :: `classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/SslMacCore.java:201` | G2_clike_constructor_declaration |
| 13 | QMIG-R05 | `mirkosertic/Bytecoder` :: `classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/provider/MD5.java:68` | G2_clike_constructor_declaration |
| 14 | QMIG-R05 | `mirkosertic/Bytecoder` :: `classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/rsa/RSASignature.java:274` | G2_clike_constructor_declaration |
| 15 | QMIG-R04 | `mirkosertic/Bytecoder` :: `classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/sun/security/rsa/RSASignature.java:281` | G2_clike_constructor_declaration |

삭제 15건은 모두 생성자 선언부 13건(JDK `com.sun.crypto.provider.*`·`sun.security.*` 구현 클래스)과 메타데이터 getter 2건(`getContentMD5()`)이다.
경로 가드로 제외된 파일은 없다(P1d 개발 코퍼스에는 devscripts/evaluation/wycheproof 경로 occurrence가 없음).
추가된 occurrence는 0건이다(가드는 삭제만 한다).

## 3. 가드 설계 요약 (3계열)

| 계열 | 가드 ID | 무엇을 | held-out FP 대응 |
|---|---|---|---|
| G1 테스트·픽스처·개발 보조 경로 | `G1_devscripts_dir`·`G1_fixture_dir`·`G1_fixture_testdata_generator`·`G1_test_vector_wycheproof`·`G1_scripts_evaluation`·`G1_thirdparty_test` | 파일 단위 제외(스캔 안 함, CBOM summary에 기록) | 8건 (S008·S019·S020·S039·S052·S031·S047·S050) |
| G2 선언·타입 문맥 | `G2_clike_constructor_declaration`·`G2_python_typing_literal`·`G2_python_isinstance_typecheck`·`G2_class_name_literal` | 줄에서 비의미 구간을 공백 마스킹 후 **재매칭**(남은 호출이 있으면 검출 유지) | 7건 (S046·S075·S095·S025·S035·S079·S045) |
| G3 비암호 문자열 식별자/메타데이터 | `G3_serialization_annotation`·`G3_http_header_name_literal`·`G3_kebab_cli_option_literal`·`G3_metadata_field_getter` | 같은 방식(마스킹 후 재매칭) | 4건 (S029·S090·S055·S017) |

- 경로 가드는 **파일 전체**를 스캔하지 않는다(`scripts/` 전체가 아니라 `scripts/.../evaluation/` 조합만; `devscripts/`·픽스처 디렉터리·생성 스크립트·Wycheproof·서드파티 테스트 트리).
- 라인 가드는 같은 줄에 실제 호출(`Cipher.getInstance(...)`, `MessageDigest.getInstance(...)`, `hashes.SHA1()`, `ec.generate_private_key(...)`, `ec.ECDSA(...)`)이 있으면 그대로 검출한다.
- 구현: `poc/src/scanner.py`의 `_p1e_path_guard_reason`, `_apply_p1e_line_guards` 및 `_p1e_guard_*` 함수. 단위 테스트 `poc/tests/test_p1e_fp_guards.py`.

## 4. 재현성·파일

```
exp/public_eval_20261231/p1e_guards/
  p1e_eval.py                 평가 스크립트 (--corpus holdout|dev|both, --budget-seconds, --chunk-files)
  results_p1e_insample.json   지표 전량 + deterministic_summary + deterministic_summary_sha256
  occurrences_p1e_holdout.json / occurrences_p1e_dev.json   P1e occurrence 전량(정렬)
  report.md                   이 보고서
  SHA256SUMS_p1e.txt          이 폴더 커밋 파일의 SHA-256
docs/E4_P1E_RUNBOOK.md        노트북 실행 런북 (pytest + p1e_eval + 새 held-out v2 절차)
poc/tests/test_p1e_fp_guards.py   P1e 단위 테스트
```

실행(저장소 루트):
```
python exp/public_eval_20261231/p1e_guards/p1e_eval.py --corpus both --budget-seconds 240
python exp/public_eval_20261231/p1e_guards/p1e_eval.py --corpus both --budget-seconds 240   # 남은 청크 이어서
python exp/public_eval_20261231/p1e_guards/p1e_eval.py --corpus both --finalize-only   # 캐시로 집계만
```
- 청크 캐시: `_p1e_parts/` (git-ignored). 결정적 요약은 스캐너 SHA·파일 목록·라벨 파일에서만 계산하며 시간·절대경로를 뺀다.
- 청크 분할 동등성 확인: `mateaix/mateclaw`(1,727파일)를 1,500파일 청크 2개로 나눈 합집합과 한 번에 스캔한 결과가 동일(13 occurrences, 억제 0)이었다.
- `results_p1e_insample.json`의 `_occ`류는 파일에 쓰지 않는다(occurrences_p1e_*.json으로 분리).
