# E4-P1d — Q-Migrate Stage-1 스캐너 규칙·필터 정밀도/재현율 개선 (P1c 오류 분석 기반, 같은 코퍼스·같은 라벨 재평가, 2026-12-31)

프로토콜: `documents/qmigrate_public_eval_protocol_20261231.md` (E4-P1·P1b·P1c 절). 이 문서의 모든 수치는
`results.json`(full)·`results_smoke.json`(smoke)·`error_analysis_p1c.json`에서만 인용했다.

- 작업 브랜치: `exp/e4-p1d-rule-refinement` (base `exp/e4-p1c-rule-expansion-2` @ `8fde7eb`)
- 스캐너 변경: `poc/src/scanner.py`의 **opt-in 확장 모드**(`include_extended_rules=True`)만 수정. 기본 호출(`RULES`)·기본 CBOM 불변.
  - E4-P1c 동결 `scanner.py` SHA-256 `041209b57be3559d7a8bdcc75a222306afa218e080e6893018fb89c9bc0f5e79`
  - E4-P1d `scanner.py` SHA-256 `32bc6e9b53192a3e398e4e31024528167431f749ab6b3ee5cc25c10b397180da`
  - 기본 경로 확인: `pytest` **97 passed / 3 skipped** (기존 63 + P1d 신규 34), 기존 테스트 전부 통과

## 0. 먼저 읽을 것 — 이 숫자의 지위 (정직 표기)

- **같은 코퍼스·같은 라벨**: E4-P1d는 새 코퍼스를 수집하지 않았다. E4-P1c 검증 코퍼스(20개 저장소, 22,348파일)와
  E4-P1c 라벨(정밀도 표본 100건 판정, 재현율 표본 100파일·185 사용 지점)을 **그대로** 썼다.
- 따라서 P1c 검증 코퍼스·라벨은 이제 P1d에게 **개발(in-sample) 데이터**다. P1d 규칙은 이 라벨의 오류를 보고 설계했다.
  아래 개선 수치는 **held-out 검증이 아니라 in-sample 개선치**이며, "스캐너가 실제 공개 코드에서도 동작한다"는
  새 증거가 아니다. 그 주장을 하려면 P1d 규칙을 동결한 뒤 **새 코퍼스에서 1회** 재평가해야 한다(이 작업 범위 밖).
- 사전 기준(정밀도 ≥85%, 재현율 ≥70%)은 같은 기준으로 형식상 넘겼지만, 위 이유로 **기준 충족 판정은 하지 않는다.**

## 1. P1c 오류 분석 (`error_analysis_p1c.json`, `error_analysis_p1c.py`)

P1c 원시 라벨(`../p1c_rules/precision_verdicts_validation2.json`·`recall_verdicts_validation2.json`)만으로 분류했다(재스캔 없음).

### 1.1 정밀도 FP 37건 (표본 100건 중)

| 원인 코드 | 건수 | 무엇이 틀렸나 | 규칙 | 저장소 | P1d 대응 |
|---|---:|---|---|---|---|
| `test_vector_filename_string` | 28 | Wycheproof 테스트 벡터 **파일 이름** 문자열 `"wycheproof/ecdsa_secp256r1_sha256_p1363_test61.json"`이 R02 따옴표 패턴에 걸림(테스트 데이터). 코퍼스 전체로는 409 occurrences | R02 | besu `P256VerifyBenchmark.java` | C1(전체 리터럴·파일명 필터) |
| `test_code_path_tests_py` | 5 | 테스트 모듈 `jwcrypto/tests.py`(테스트 JWK 데이터·유닛테스트 호출). P1c 파일 선별은 `test_*.py`·`*_test.py`·`conftest.py`만 제외해 `tests.py`가 남음 | R02·R09 | jwcrypto | C4(테스트 경로 필터) |
| `test_code_path_test_support_dir` | 1 | 테스트 도우미 `src/test-support/SelfSignedP12Certificate.java`(테스트 인증서 생성) | R08 | besu | C4 |
| `message_text_quoted_token` | 1 | 오류 메시지 안의 인용 단어 `algorithm must be one of "rsa", "dsa", "ec"`(알고리즘 연산 아님) | R08 | asn1crypto | C1(전체 리터럴 일치) |
| `cli_option_name_string` | 1 | CLI 옵션 이름 `"--Xsecp256k1-native-enabled"` | R09 | besu | C2(옵션 리터럴 제외) |
| `type_declaration_only` | 1 | 타입 선언만 `private final SECP256K1.PublicKey pubKey;` | R09 | besu | C5(타입 참조 가드) |
| **합계** | **37** | | | | |

### 1.2 재현율 FN 89건 (사용 지점 185개 중 미검출)

| 원인 코드 | 건수 | 무엇을 놓쳤나 | 규칙 | 예 | P1d 대응 |
|---|---:|---|---|---|---|
| `ecdsa_name_map` | 67 | asn1crypto `algos.py` OID↔이름 맵의 `'<digest>_ecdsa'`, `'<digest>_ecdsa_plain'`, `'ecdsa'` 이름(한 파일에 67개) | R10 | `'sha256_ecdsa': 'ecdsa'` | C3(R10 ECDSA 이름 리터럴) |
| `ecdsa_bare_enum_or_string` | 9 | 따옴표 없는 `ECDSA` enum 상수, `ECDSA_*` 상수(`ECDSA_SIGN`·`ECDSA_FIXED_ECDH`), `"ECDSA"` 분기, `"ecdsa"` 설정값, `"WITHPLAIN-ECDSA"` | R10 | teku `enum Type { SECP256K1, ECDSA }`, `case ECDSA ->` | C3(R10 bare ECDSA·`ECDSA_*`) |
| `ecdsa_cross_class_constant` | 3 | `Signature.getInstance(JsseJce.SIGNATURE_ECDSA)`·`SIGNATURE_RAWECDSA` — 상수가 다른 클래스라 파일 내 상수 전파 불가 | R10 | JDK `ECDHServerKeyExchange` | C3(`getInstance(...ECDSA...)`) |
| `rsa_pkcs1_sha1_constant` | 2 | 따옴표 없는 enum 상수 `RSA_PKCS1_SHA1` | R08 | milo `SecurityPolicyProfiles` | C3(R08 `RSA_PKCS1_*`) |
| `oid_only_map_entry` | 2 | 이름 없는 OID만 있는 맵 항목 `'1.2.840.113549.1.1.1'`(rsaEncryption), `'1.3.14.3.2.26'`(id-sha1) | R08·R04 | asn1crypto `algos.py` | C3(OID 리터럴) |
| `sha1_static_import_call` | 2 | static import된 맨 `sha1(...)` 호출 | R04 | milo `FileBasedCertificateQuarantine` | C3(R04 `sha1(`) |
| `hmacsha1_inner_class` | 1 | `new PBKDF2Core.HmacSHA1()` | R04 | JDK `PBES2Core` | C3(R04 `HmacSHA1`) |
| `md5_helper_call` | 1 | 헬퍼 호출 `md5Hex(data)` | R05 | blade-tool `DigestUtil` | C3(R05 md5 이름 헬퍼 호출) |
| `sha_alias_string` | 1 | `MessageDigest.getInstance("SHA")`(JDK 별칭 SHA-1) | R04 | JDK `JavaKeyStore` | C3(`getInstance("SHA")`) |
| `secp256r1_static_call` | 1 | `SECP256R1.isNativeAvailable()`(곡선 클래스 정적 호출) | R02 | besu `BesuCommand` | C3(R02 `SECP256R1.<method>(`) |
| **합계** | **89** | 전부 규칙 누락(파일 형식 문제 0) | | | |

## 2. P1d 규칙/필터 변경 (`changes_vs_p1c.json`, `make_changes_json.py`)

변경은 위 오류 분석에 근거한 5개 묶음뿐이다. 패턴 수준 diff는 `changes_vs_p1c.json`의 `pattern_diff`에 기계 판독용으로 있다.

- **C1 전체 문자열 리터럴 일치**: `Rule.literal_patterns`를 새로 두고, 인용 패턴은 줄 전체가 아니라 **줄 위의 개별 문자열
  리터럴 전체**에 대해 `re.fullmatch`로만 맞춘다. Python은 `tokenize`의 STRING 토큰(주석·docstring 마스킹 유지), Java/C#은
  `_mask_c_like_pair`가 기록한 리터럴 span. 여러 줄 리터럴(삼중따옴표·텍스트 블록)은 후보가 아니다. 상수 전파
  (`_java_constant_hits`)도 `literal_patterns` 전체 일치로 바꿨다.
- **C2 파일명·경로·옵션 리터럴 제외**: `_looks_like_file_reference` — 백슬래시 포함, `-`로 시작(CLI 옵션), 마지막 경로
  조각이 알려진 파일 확장자(json·pem·der·java·py·xml…)인 리터럴은 건너뛴다. `"RSA/ECB/PKCS1Padding"`, xmldsig URI
  (`…#rsa-sha256`)처럼 확장자가 없는 알고리즘 문자열은 유지.
- **C3 미검출 패턴 추가**: R02 `SECP256R1.<method>(` / R04 `HmacSHA1`, `sha1(`, `MessageDigest.getInstance("SHA")`,
  id-sha1 OID / R05 md5 이름 헬퍼 호출(`md5Hex(` 등) / R08 `RSA_PKCS1_*`, rsaEncryption OID /
  R10 bare `ECDSA`, `ECDSA_*` 상수, `getInstance(...ECDSA...)`, 전체 리터럴 ECDSA 이름(`"ECDSA"`, `"ecdsa_sign"`,
  `"WITHPLAIN-ECDSA"`, `"<digest>_ecdsa"`, `"ecdsa"`).
- **C4 테스트 경로 필터**: 확장 모드에서 `_is_test_path`가 참인 파일은 스캔하지 않는다. 디렉터리 구성요소가 `test`로
  시작(`test`, `tests`, `testing`, `testFixtures`, `test-support`, `testfuzz`, `testutil`…)하거나 `test`/`tests`로 끝남
  (`androidTest`, `referenceTest`, `integration-test`, `iteratortest`…). `attestation`·`latest` 등 비테스트 단어는 제외하지 않음.
  파일명은 `test_*.py`·`tests*.py`·`*_test(s).py`·`conftest.py`, `Test*.java`·`*Test(s).java`·`*IT.java`·`*TestCase/TestUtil/TestFixture/TestHelper.java`.
  P1c 코퍼스 22,348파일 중 **541개**가 이 필터로 빠졌다(그중 P1c occurrence가 있던 파일은 7개·95 occurrences).
- **C5 타입 참조 가드**: R09의 `SECP256K1` 토큰 뒤에 `(?!\s*\.\s*(?:PublicKey|PrivateKey)\b(?!\s*\.))` — 타입 선언
  (`SECP256K1.PublicKey pubKey`)은 제외하되 `SECP256K1.PublicKey.fromBytes(...)` 호출은 유지.

## 3. 결과 — 같은 코퍼스·같은 라벨 재평가 (full, 20개 저장소)

### 3.1 스캔

| 항목 | P1c | P1d | 비고 |
|---|---:|---:|---|
| 저장소 / 선별 파일 | 20 / 22,348 | 20 / 22,348 | `files_scanned_validation2.json`의 파일 목록 그대로 |
| 스테이징 바이트 | 207,919,286 | 207,919,286 | `bytes_staged_equals_p1c_copied_bytes: true` |
| 스캔 파일 | 22,348 | **21,807** | P1d 스캐너의 테스트 경로 필터가 541파일 제외 |
| occurrences / lines | 1,380 / 1,354 | **1,214 / 1,168** | `p1d_occurrences_digest 4b1b7d55…` |
| 규칙별(P1d) | — | R01 1 · R02 37 · R03 2 · R04 294 · R05 125 · R08 283 · R09 118 · R10 243 · R12 111 | R06·R07·R11 0 |
| 스캔 시간(샌드박스) | 245.7 s | 252.1 s (+복사 27.4 s) | 단일 실행, 캐시 없음 |

### 3.2 정밀도 — 같은 100건 라벨과 쌍대 비교 (`precision_same_label_sample`)

P1c 표본 100건(모집단 1,380, seed 20261231)의 각 항목에 대해 P1d가 같은 repo:file:line에 같은 알고리즘 계열의 finding을 내는지 봤다.

| | 건수 |
|---|---:|
| P1c가 TP라 한 항목 중 P1d가 **여전히 검출** | **62** |
| P1c가 TP라 한 항목 중 P1d가 더 이상 안 냄 (TP lost) | **1** — S057 `testfuzz/P256VerifyFuzzTarget.java:80`, 테스트(퍼즈 타깃) 경로 필터로 제외 |
| P1c가 FP라 한 항목 중 P1d가 **해소** | **37 / 37** |
| P1c가 FP라 한 항목 중 P1d가 여전히 냄 | **0** |
| **짝지은 정밀도 (유지 TP / 유지 TP+유지 FP)** | **100% (62/62, Wilson 95% 94.17–100%)** |

- 해소된 FP 37건: 파일명 28 + `tests.py` 5 + test-support 1 + 메시지 1 + CLI 옵션 1 + 타입 선언 1 (원인 분류는 `error_categories_full.json`).
- 주의: 이 100%는 **라벨을 보고 고친 뒤 같은 표본에 다시 점수 매긴 값**이다. 새로 생긴 검출(아래 3.4)은 이 값에 들어 있지 않다.

### 3.3 재현율 — 같은 185 사용 지점 라벨 (`recall_same_labels`)

| | P1c | P1d |
|---|---:|---:|
| 사용 지점 | 185 (표본 100파일) | 185 |
| 검출 | 96 (51.9%, CI 44.7–59.0%) | **185 (100%, Wilson 95% 97.97–100%)** |
| 새로 검출(fixed) | — | **89** |
| 이전에 검출했는데 이제 놓침(regressed) | — | 0 |
| 남은 미검출 | 89 | 0 |

가족별(P1c→P1d): ECDSA 5→84/84 · SHA-1 47→52/52 · RSA 21→24/24 · AES-CBC 17→17/17 · MD5 5→6/6 · EC 1→2/2.

### 3.4 전체 모집단 정밀도 — 새 표본 100건 (`precision_fresh_population_sample`)

쌍대 지표만으로는 "새로 생긴 검출"의 정오를 알 수 없어, P1d의 **전체 finding 모집단(1,214 occurrences)**에서 P1c와 같은 방법으로
seed 20261231 무작위 100건을 뽑아 P1c와 같은 TP/FP 기준으로 판정했다(`precision_sample_p1d_full.json`, `precision_review_p1d_full.md`,
판정 원본 `precision_verdicts_p1d_full.json`). **단일 검수자(작성자)이며 in-sample이다.**

| | P1c (표본 100/1,380) | P1d (표본 100/1,214) |
|---|---:|---:|
| TP / FP | 63 / 37 | **98 / 2** |
| 정밀도 (Wilson 95%) | 63.0% (53.2–71.8%) | **98.0% (93.0–99.45%)** |
| 사전 기준 ≥85% | 미달 | 형식상 충족(in-sample) |
| 규칙별 TP/FP | R02 4/30, R08 24/2, R09 13/5, R04 16/0, R12 4/0, R05 1/0, R10 1/0 | R02 2/0, R04 29/0, R05 8/1, R08 25/0, R09 9/0, R10 18/0, R12 7/1 |

P1d 표본의 FP 2건(자세한 판정은 `precision_verdicts_p1d_full.json`):
- **S047** (R05) `chillzhuang/blade-tool` `AliossTemplate.java:103` `ossFile.setHash(stat.getContentMD5());` — OSS 개체 메타데이터
  getter(`getContentMD5()`=Content-MD5 헤더 값)라 MD5 연산이 아니다. 새 C3의 "md5 이름 헬퍼 호출" 패턴(`md5`가 이름에 든 호출)이
  `getContentMD5()`에 걸린 것.
- **S089** (R12) `mirkosertic/Bytecoder` `PBEWithMD5AndDESCipher.java:72` `!mode.equalsIgnoreCase("CBC")` — DES 계열 PBE 암호의 모드
  검사라 AES-CBC가 아니다(다른 알고리즘에 잘못 걸린 경우). P1c의 `"CBC"` 리터럴 패턴이 그대로 걸린 것(신규 아님).

### 3.5 Findings 변화 (P1c → P1d, 같은 코퍼스)

| | 줄 수 |
|---|---:|
| P1c occurrence 줄 (범위 내) | 1,354 |
| P1d occurrence 줄 | 1,168 |
| 유지(같은 줄·겹치는 알고리즘 계열) | 863 |
| 사라진 줄 | 491 — Wycheproof 파일명 리터럴 389 · jwcrypto `tests*.py` 81 · `testfuzz` 9 · `testFixtures` 1 · `test-support` 2 · 오류 메시지·디버그 템플릿 리터럴 4 · CLI 옵션 이름 2 · `DNSEntry` 타입 선언 3 |
| 새로 생긴 줄 | 305 — 그중 **89줄은 P1c 재현율 라벨의 사용 지점**(new_on_labeled_usage_lines) |
| 라벨 없는 새 줄 | 216 (milo 88, Bytecoder 87, blade-tool 20, mateclaw 6, 그 밖 15) — R10 117 · R04 43 · R05 40 · R08 16 |

라벨 없는 새 줄 216건 중 seed 20261231 무작위 100건 검수 시트를 `precision_new_findings_review_full.md`(±3줄 맥락)로 남겼다.
판정은 하지 않았고(위 3.4의 전체 모집단 표본이 이들을 포함해 뽑혔다), 요청이 있으면 같은 기준으로 검수해 넣는다.

## 4. 한계

- **in-sample**: P1d 규칙은 P1c 검증 코퍼스의 라벨을 보고 설계했다. 98.0%·100%는 개발 성능이다. 새 코퍼스 1회 검증 전까지
  "실코드에서도 동작" 주장에 새 증거로 쓸 수 없다. P1c 63.0%/51.9% 수치가 외부 검증 수치로 남는다.
- **단일 검수자**: 새 전체 모집단 표본 100건 판정도 작성자 1인이다. 검수자 간 일치도 없음.
- **새 FP 2건의 출처**: R05 "md5 이름 헬퍼 호출" 패턴은 `getContentMD5()` 같은 메타데이터 getter에도 걸린다(전체 모집단 표본 1건).
  고치려면 "md5로 시작하거나 md5(로 끝나는 이름" 등으로 좁히면 되지만, 이번에는 라벨을 본 뒤 규칙을 더 고치지 않고 기록만 한다.
- **테스트 경로 필터의 부작용**: P1c가 TP라 한 `testfuzz/…/P256VerifyFuzzTarget.java:80` 1건이 테스트 경로로 제외됐다.
  퍼즈 타깃을 테스트 코드로 보는 해석이며, 엄격히는 "globally TP 1건 손실"로 남긴다. 테스트 경로 제외 541파일에는
  P1c 코퍼스에서 한 번도 finding이 없던 파일이 대부분이다.
- **재현율 라벨 자체의 범위**: 185 사용 지점은 키워드 일치 줄에서 열거된 100파일 표본의 것이다(P1c와 동일). 새로 생긴 216줄처럼
  라벨 밖 사용 지점은 재현율 분모에 없다. 185/185는 "그 표본에서 P1c가 놓친 것까지 모두 검출"이지 전체 재현율의 전수 측정이 아니다.
- **결정적 요약 해시의 환경 의존**: 기준 해시는 샌드박스 CPython 3.12.16/Linux에서 계산했다. 노트북(CPython 3.13.4/Windows)에서
  `bytes_staged_equals_p1c_copied_bytes`가 true인데도 해시가 다르면 `tokenize`(f-string 토큰화) 등 인터프리터 차이를 먼저 의심하고
  두 해시를 모두 기록한다. 코퍼스는 고정 커밋 SHA로 받으며 git 체크아웃은 `core.autocrlf=false core.eol=lf`로 고정했다(줄바꿈 변환 방지).
- **상수 전파의 한계(유지)**: 다른 클래스·파일의 상수는 여전히 해석하지 못한다. R10은 `getInstance(...ECDSA...)` 이름 휴리스틱으로만 잡는다.

## 5. 샌드박스 검증

| 확인 | 결과 |
|---|---|
| `pytest` (poc/) | **97 passed, 3 skipped** (기존 63 passed 유지 + 신규 `tests/test_p1d_extended_scanner.py` 34) |
| `--profile smoke` 2회 | 결정적 요약 SHA-256 **동일** `597f98ba220def0b2ae250f554962ba3e44f6eb9246b25908a1e69bda01db8b1` (occurrences 파일 바이트 동일; results 파일은 소요 시간만 다름) |
| `--profile smoke` 값 | 같은 쌍대 정밀도(62 TP 유지·0 FP 유지·37 해소·1 TP 손실)와 재현율(185/185) — 라벨 100건·185지점이 모두 133파일 안에 있어 full과 같음. 133파일·16저장소·2.8 MB, 스캔 3.3초 |
| `--profile full` (샌드박스, 캐시 없음) | 20저장소·22,348파일·스캔 252.1초(+복사 27.4초). 결정적 요약 SHA-256 `e037e42aebb81f61e58250d8acdbaaa09358a08ebf56263a36b9c7f39067b501` |
| `--profile full` 2회(캐시) | 같은 결정적 요약 해시(캐시는 저장소별 결과를 재사용, 키=스캐너 SHA+커밋+파일목록 해시) |
| 노트북 full | **미실행 — 노트북에서 실행 예정**(`docs/E4_P1D_RUNBOOK.md`). 코퍼스가 없으면 고정 커밋으로 자동 수집한다 |

## 6. 파일 목록과 재현

```
exp/public_eval_20261231/p1d_rules/
  p1d_eval.py                          평가 스크립트 (--profile smoke|full; 같은 코퍼스·같은 라벨)
  error_analysis_p1c.py / error_analysis_p1c.json   P1c FP 37·FN 89 원인 분류(표 + 항목별)
  make_changes_json.py / changes_vs_p1c.json        P1c→P1d 규칙·패턴 diff 요약
  precision_sample_p1d_full.json        P1d 전체 모집단 정밀도 표본 100 (모집단 1,214, seed 20261231)
  precision_review_p1d_full.md          검수 시트(±3줄 맥락)
  precision_verdicts_p1d_full.json      위 100건 판정(TP 98 / FP 2) + occurrences_digest
  precision_new_findings_sample_full.json / precision_new_findings_review_full.md   라벨 없는 새 줄 305 중 100건 검수 시트(미판정)
  results.json                          full 최종 집계 + deterministic_summary + deterministic_summary_sha256
  results_full.json, results_smoke.json, occurrences_full.json, occurrences_smoke.json,
  files_scanned_full.json, files_scanned_smoke.json, error_categories_full.json, error_categories_smoke.json,
  precision_new_findings_*_smoke.*
docs/E4_P1D_RUNBOOK.md                  노트북 실행 런북
poc/tests/test_p1d_extended_scanner.py  신규 테스트 34개
```

재현(저장소 루트에서):
```
# 1) smoke — 라벨 133파일만 raw.githubusercontent 고정 커밋에서 내려받아 스캔 (수십 초)
python exp/public_eval_20261231/p1d_rules/p1d_eval.py --profile smoke
# 2) full — 20개 저장소를 고정 커밋으로 받아(없으면) 22,348파일 스캔 (스캔 약 4~5분 + 내려받기 시간)
python exp/public_eval_20261231/p1d_rules/p1d_eval.py --profile full
```
- 이미 코퍼스가 있으면 `--repos-dir <20개 클론이 든 폴더>`(레이아웃 `<owner__name>/…`)를 지정한다. 네트워크를 쓰지 않으려면 `--no-fetch`.
- 산출물은 기본으로 `p1d_rules/`에 덮어쓰고, 끝에 `DETERMINISTIC_SUMMARY_SHA256 <해시>`를 출력한다.
- full은 저장소별로 `_scan_parts_full/<owner__name>.json`에 캐시한다(중단 후 재실행하면 이어서 진행, `.gitignore`됨; 강제 재스캔 `--no-cache`).
