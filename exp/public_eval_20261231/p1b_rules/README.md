# E4-P1b — Q-Migrate Stage-1 스캐너 규칙 확장·재검증 (2026-12-31)

프로토콜: `documents/qmigrate_public_eval_protocol_20261231.md` (E4-P1b 절, 사전 고정 규칙).
이 문서의 모든 수치는 `results.json`(=`exp/public_eval_20261231/p1b_rules/results.json`)에서만 인용했다.

- 작업 브랜치: `exp/e4-p1b-rule-expansion` (base `exp/e4-p1-public-code` @ `c768f97`)
- 스캐너 변경: `poc/src/scanner.py` **opt-in 확장 플래그** `include_extended_rules=True` 추가.
  기본 호출(`scan_fixtures(...)` 그대로)은 기존 `RULES`·기존 코드 경로를 그대로 사용 → 기존 픽스처 CBOM 불변,
  `pytest` **63 passed / 3 skipped** (변경 후 재실행 확인). 변경 후 `scanner.py` SHA-256
  `aa8409dc35f84791a5395dcb896095d16603dce4d03756bfa18456200637e501` (E4-P1의 `b3b9477d…`와 다름; E4-P1 대비 추가).
- 개발 코퍼스(E4-P1의 20개 저장소)는 **규칙 설계에만** 사용했고, 검증 코퍼스는 규칙을 동결한 뒤 새로 수집·1회 평가했다.
  검증 코퍼스 결과를 본 뒤 규칙을 다시 고치지 않았다.

## 결론 요약 (검증 코퍼스 기준 판정)

| 지표 | 실측 | 사전 기준 | 판정 |
|---|---:|---:|---|
| 검증 코퍼스 저장소 | 20개 (Python 10, Java 10, E4-P1과 겹침 0) | 20개 | 충족 |
| 스캔 파일 | 32,139개 / 243,559,897 bytes (243.6 MB) | — | — |
| findings(occurrence) | **790건** (컴포넌트 350개, 20개 중 18개 저장소) | — | — |
| **정밀도(검증)** | **83.0%** (TP 83 / FP 17, 표본 100/790, Wilson 95% CI 74.5–89.1%) | ≥ 85% | **미달** |
| **재현율(검증)** | **61.0%** (검출 47 / 사용 지점 77, 표본 파일 100/739, Wilson 95% CI 49.9–71.2%) | ≥ 70% | **미달** |
| 스캔 시간 | 212.928 s (파일 복사 27.378 s 별도) | — | — |
| 읽기 실패 / 스캐너 스킵 / 비정규 파일 | 0 / 5 / 2 | — | — |

**판정: 두 사전 기준(precision ≥85%, recall ≥70%) 모두 미달 → E4-P1b는 규칙 확장 후에도 "실코드에서도 동작" 기준을 통과하지 못했다.**
E4-P1 대비로는 정밀도 78.0%→83.0%(+5.0%p), 재현율 0.0%(0/96)→61.0%(47/77)로 크게 개선됐지만, 통과 기준에는 못 미친다.
(개발 코퍼스 참고 수치: occurrence 175→3,060, E4-P1이 놓친 96개 사용 지점 중 96개가 이제 같은 줄에서 검출됨 — 아래 5절. 참고용이며 판정에 쓰지 않았다.)

---

## 1. 규칙 확장 (`poc/src/scanner.py`, opt-in `include_extended_rules=True`)

### 1.1 동작 방식
- 기본 모드(`include_extended_rules=False`)는 `RULES`(11개)와 기존 `_line_scan` 경로를 그대로 쓴다 → 기존 픽스처 CBOM·테스트 불변.
- 확장 모드(`include_extended_rules=True`)는 `EXTENDED_RULES`(12개 규칙)를 쓰고, 코드 파일(`.py`, `.java`, `.cs`)에 대해 **마스킹 후 매칭**한다:
  - **주석·Javadoc·docstring 마스킹**: Java/C# `//`, `/* */`(문자열·문자 리터럴 인식 상태기계), Python `#` 및 docstring/단독 문자열 문(`tokenize` 기반, 실패 시 라인 폴백). 줄 번호·컬럼 보존.
  - **문자열 리터럴 이중 표현**: (a) 주석/docstring만 지운 줄 — **따옴표를 포함한 패턴**(알고리즘 이름 문자열)용, (b) 문자열 내용까지 지운 줄(문자열 안의 글자를 공백 처리, f-string 리터럴 조각 포함) — **따옴표가 없는 패턴**(API 호출·OID·식별자)용. 이로써 메시지/설명/base64 속 단어에 API 패턴이 걸리지 않게 했다.
  - 규칙 패턴 분류는 패턴 문자열에 따옴표 문자가 있으면 (a), 없으면 (b)로 자동(별도 메타데이터 없음).
- 새 규칙 ID: **QMIG-R12**(AES-CBC). 기존 ID 중 R01·R02·R04·R05·R08·R09·R10은 확장 모드에서 코드 패턴을 교체(정밀도 FP 원인 제거 + 누락 유형 추가). R03(Java는 R12로) · R06 · R07 · R11은 기본 정의 유지.

### 1.2 규칙별 변경 목록 (확장 모드 코드 패턴 요약)

| rule | 알고리즘 | 확장 모드 주요 패턴(요약) | 노린 E4-P1 누락/FP |
|---|---|---|---|
| QMIG-R01 | RSA-2048 | `(?<![\w.])key_size\s*=\s*2048\b` | FP: `_fips_rsa_min_key_size=2048`·`_fips_dh_min_key_size=2048` 제외 |
| QMIG-R02 | ECDSA-P256 | `ec.SECP256R1`, `SECP256R1(`, lowercase `secp256r1`(코드 식별자/따옴표 문자열), `"P-256"`/`"NIST P-256"`, `prime256v1` | FP: 주석/Javadoc 제거, `CURVE_SECP256R1`·`SECP256R1_*` 상수 데이터표 제외 |
| QMIG-R03 | AES-128-CBC | 기존 `modes\.CBC\(` 유지 | — |
| QMIG-R04 | SHA-1 | `hashlib.sha1(`, `hashes.SHA1(`, `SHA1.new(`, `SHA1Digest(`, `MessageDigest.getInstance("SHA-1"\|"SHA1")`, 따옴표 토큰(≤60자, `sha-?1`, `SHA1PRNG` 제외), OID/식별자(`idSHA1`, `id_hmacWithSHA1`, `id_dsa_with_sha1`, `dsaWithSHA1`, `ecdsa_with_SHA1`, `SHA1withRSA`, `HMACSHA1`, `PBKDF2WITHHMACSHA1`), `CryptoHashAlgorithm.sha1`, `(, SHA1 ,)`, `new SHA1(` | Java `"SHA1"`/`SHA1Digest`/PBE·알고리즘 이름맵/OID/`HMACSHA1`/`PBKDF2WITHHMACSHA1` |
| QMIG-R05 | MD5 | `hashlib.md5(`, `hashes.MD5(`, `MD5.new(`, `MD5Digest(`, `MessageDigest.getInstance("MD5")`, 따옴표 토큰(`md5`), `MD5withRSA`/`HMACMD5`/`id_md5`, `.md5` OID, `CryptoHashAlgorithm.md5`, `(, MD5 ,)`, `new MD5(` | Java `"MD5"`/`MD5Digest`/PBE 이름맵/OID |
| QMIG-R06/07 | TLS suites | 변경 없음(토큰 패턴) | — |
| QMIG-R08 | RSA (legacy API) | 따옴표 RSA 토큰(단어경계·`withRSA` 허용·`RSASSA` 허용·≤60자: `"RSA"`, `"RSA/ECB/…"`, `"RSA/NONE/…"`, `"SSH-rsa"`, `"SHA256withRSA"` 등), `getInstance(…RSA…)`/`createCipher(…RSA…)`(상수 전달 `RSA_ECB_PKCS1_PADDING`, `KEY_ALGORITHM_RSA`), `RSA.construct/generate/generate_private_key/newkeys/import_key`, `rsa.*_key`, `RSAKeyPairGenerator(`, `.rsaEncryption`, `TYPE_RSA` | 96개 중 Java RSA 키생성·`KeyFactory`·상수 전달 Cipher·맵 항목, Python `RSA.construct`, pyOpenSSL `TYPE_RSA` |
| QMIG-R09 | EC (legacy API) | `KeyPairGenerator.getInstance("EC"…)`, `.getInstance("EC")`, `ECKeyPairGenerator(`, `ECDsa.Create(`, `ec.SECP384R1/521R1`, `ec.generate_private_key/derive_private_key(`, `TYPE_EC`, `secp384r1/521r1/256k1`(대소문자·따옴표·`SECP256K1`), `"P-384"/"P-521"`, `"secp256k1"`, 문맥 있는 `"EC"`(알고리즘/OID/KeyFactory/NamedGroup 문맥에서만) | `new ECKeyPairGenerator()`, `"P-256"`, `"NIST P-256"`, secp256k1 |
| QMIG-R10 | ECDSA (legacy API) | `Signature.getInstance("SHA256withECDSA")`, 따옴표 `SHA*withECDSA`/`ECDSAwithSHA*`/`*ecdsa*`(알고리즘 이름형), `ecdsa_with_*`·`id_ecdsa_with_*` OID, `ec.ECDSA(`, `new ECDSA*(` | Java ECDSA OID/AlgorithmIdentifier, `"SHA1WITHECDSA"` 등 이름맵 |
| QMIG-R11 | AESManaged (.NET) | 변경 없음 | — |
| **QMIG-R12 (신규)** | **AES-CBC** | 따옴표 `aes…cbc` 토큰(`"AES/CBC/PKCS5Padding"`, `"AES_256/CBC/…"`, `"…AES-CBC…"` PBE 이름), 따옴표 `"CBC"` 모드 문자열, `.MODE_CBC`(pycryptodome 등) | Java 변환 문자열 AES-CBC(15건+), PBE AES-CBC, pycryptodome `MODE_CBC`, `"CBC"` 모드 검사 |

이중 마스킹·정규식 세부는 `poc/src/scanner.py`의 `EXTENDED_RULES`·`_EXT_R02/R04/R05/R08/R09/R10`·`R12_AES_CBC`·`_mask_python_pair`·`_mask_c_like_pair` 참조.

### 1.3 개발 코퍼스에서의 전후 비교 (참고용, 판정에 사용 안 함)

| | E4-P1 (기본 규칙) | E4-P1b 확장 규칙 (개발 코퍼스) |
|---|---:|---:|
| occurrence (20개 저장소) | 175 | **3,060** |
| 규칙별 | R02 148, R04 15, R03 8, R01 2, R08 2 | R08 858, R04 789, R09 378, R10 347, R12 295, R05 265, R02 120, R03 8 |
| 정밀도 | 78.0% (78/100, 68.9–85.0%) | 정식 재판정 안 함(검증 코퍼스만 정식 판정; 스팟 체크에서 FP는 주로 헤더/프로퍼티 문자열·`Versatile` 부분 문자열·리스트 내 `"EC"` 등) |
| 재현율 | 0.0% (0/96) | **E4-P1 누락 96개 사용 지점 중 96개가 같은 줄·같은 계열로 검출** (프록시; `dev_calibration.py`) |

- 개발 코퍼스 스캔 시간 121.6 s (E4-P1 25.8 s; 규칙 수 증가·마스킹·이중 표현 때문).
- 개발 코퍼스에서 규칙을 만들며 고친 FP 예: `secp256r1` 상수 데이터표(`lcg_constants.py`), Javadoc/주석, `_fips_*_min_key_size = 2048`, `"…Versatile…"`(문자열 속 `rsa` 부분 문자열), `"EC"`(산업 코드), `SHA1PRNG`, `secp256k1` 에러 메시지.

---

## 2. 검증 코퍼스 수집 (규칙 동결 후 1회)

- 규칙 동결 시각의 `scanner.py` SHA-256: `aa8409dc…37e501`. 수집·클론·스캔·평가 동안 스캐너를 다시 고치지 않았다.
- 검색 시각(UTC): `manifest.json`의 `searched_at_utc` (2026-12-31). 컷오프 `pushed:>=2025-12-31`.

### 2.1 Python 10개 (E4-P1과 같은 질의)
`gh search repos cryptography language:python stars:>=500 pushed:>=2025-12-31 --sort stars --order desc --limit 100`
→ 25개 후보(E4-P1과 동일 목록) → 라이선스·push·archived/fork 필터 + **E4-P1 20개 full_name 제외** → 다음 accepted 상위 10개 선정:
pyca/pyopenssl, XTraceAI/cuhepy, binref/refinery, asdfgh1445/ctf-super-hub, blacklanternsecurity/badsecrets, Coldcard/firmware, KnifeXRage/Godot-Secure, nucypher/nucypher, ragibson/Steganography, JHUISI/charm.
(원시 결과 `raw/validation_search_python.json`, 후보·사유 `manifest.json`.)

### 2.2 Java 10개 (같은 질의 소진 → 문서화된 대체)
- E4-P1의 Java 질의 `javax.crypto in:readme language:java stars:>=200 pushed:>=2025-12-31` 재실행 → **12개 후보 그대로**(E4-P1 선정 10 + 무라이선스 2) → **신규 0개**. (`raw/validation_search_java_repo.json`)
- **변경 기록**: GitHub 저장소 검색은 코드 본문을 색인하지 않아 이 질의로는 더 이상 새 후보가 없다. 프로토콜 원안(`language:java "javax.crypto" stars:>=200`)의 취지를 살려 **코드 검색**으로 대체했다:
  고정 5개 키워드(`javax.crypto`, `javax.crypto.Cipher`, `javax.crypto.spec`, `javax.crypto.KeyGenerator`, `javax.crypto.CipherInputStream`) 각 `gh search code <q> --language=java --limit 1000` → 저장소 합집합 **2,464개** → GraphQL로 저장소 메타데이터 조회 → **동일 필터**(라이선스 있음, pushed≥2025-12-31, stars≥200, archived/fork 아님, E4-P1 20개 제외) → **43개 통과** → stars 내림차순 상위 10개:
  dbeaver/dbeaver, apache/spark, apache/hadoop, OWASP/mastg, apache/camel, M66B/FairEmail, apache/shiro, tidev/titanium-sdk, kaikramer/keystore-explorer, Taku-OS/taku-os.
- 원시 결과: `raw/validation_code_search_*.json`(5개), `raw/validation_repo_metadata_java.json`. 후보 2,464개와 사유는 `manifest.json`의 `candidates.java_code_search_union`.

### 2.3 선정 20개 (전부 clone 성공, 파일 선별 후 전부 유효 파일 존재 → 대체 없음)
커밋 SHA·날짜: `clones_validation.json` / `results.json`. 18개는 `git clone --depth 1 --single-branch`.
**변경 기록**: `apache/camel`, `Taku-OS/taku-os`는 `git clone`이 HTTP 413으로 실패 → GitHub codeload 타르볼(`refs/heads/main`)로 같은 HEAD 트리를 받고 커밋 SHA는 GitHub API에서 기록(`clone_method: tarball_fallback`).

| repo | lang | stars | license | commit | files | bytes | occ | comp | scan s |
|---|---|---:|---|---|---:|---:|---:|---:|---:|
| pyca/pyopenssl | python | 943 | apache-2.0 | `bb135c7497c5` | 10 | 204,367 | 7 | 4 | 0.186 |
| XTraceAI/cuhepy | python | 891 | apache-2.0 | `6a8fc29419b2` | 45 | 350,214 | 2 | 2 | 0.287 |
| binref/refinery | python | 886 | other | `73e184475ed3` | 881 | 13,726,347 | 79 | 48 | 11.233 |
| asdfgh1445/ctf-super-hub | python | 870 | other | `771571973857` | 8 | 31,071 | 0 | 0 | 0.029 |
| blacklanternsecurity/badsecrets | python | 846 | agpl-3.0 | `78176c21cf9b` | 31 | 182,684 | 65 | 28 | 0.154 |
| Coldcard/firmware | python | 780 | other | `8ba875bd8c25` | 166 | 2,100,452 | 23 | 11 | 1.787 |
| KnifeXRage/Godot-Secure | python | 711 | mit | `4f2af432d7eb` | 4 | 85,334 | 3 | 3 | 0.069 |
| nucypher/nucypher | python | 704 | agpl-3.0 | `fbec7ec2fe7e` | 150 | 886,092 | 4 | 2 | 0.788 |
| ragibson/Steganography | python | 672 | mit | `9bbed81fff23` | 6 | 24,455 | 0 | 0 | 0.020 |
| JHUISI/charm | python | 650 | lgpl-3.0 | `bf613cc70f9d` | 205 | 1,431,236 | 27 | 14 | 1.235 |
| dbeaver/dbeaver | java | 52861 | apache-2.0 | `a432f0094c8c` | 7,204 | 40,851,505 | 23 | 15 | 37.530 |
| apache/spark | java | 44880 | apache-2.0 | `5f75874227b3` | 907 | 5,171,206 | 13 | 8 | 4.230 |
| apache/hadoop | java | 15754 | apache-2.0 | `5c3734805005` | 8,158 | 59,022,779 | 48 | 37 | 54.740 |
| OWASP/mastg | java | 13445 | cc-by-sa-4.0 | `eecafaded767` | 50 | 259,315 | 6 | 3 | 0.168 |
| apache/camel | java | 6464 | apache-2.0 | `1b45704e5ec5` | 10,946 | 85,939,588 | 165 | 76 | 75.127 |
| M66B/FairEmail | java | 4933 | gpl-3.0 | `c8a528d7e152` | 815 | 12,451,887 | 49 | 26 | 9.596 |
| apache/shiro | java | 4468 | apache-2.0 | `cc8acc2408da` | 650 | 3,150,767 | 2 | 2 | 2.477 |
| tidev/titanium-sdk | java | 2806 | other | `337a645de80d` | 410 | 3,589,938 | 3 | 3 | 3.222 |
| kaikramer/keystore-explorer | java | 2087 | gpl-3.0 | `2680d0afc40f` | 540 | 4,247,241 | 264 | 63 | 3.377 |
| Taku-OS/taku-os | java | 2005 | apache-2.0 | `08c261467a0a` | 958 | 9,853,419 | 7 | 5 | 6.673 |

합계: 선별 대상 32,146 → 복사 32,144 (243,559,897 bytes) → 스캔 32,139 (스캐너 자체 `SKIP_FILES`·`keys` 경로 규칙으로 5개 스킵: dbeaver `…/keys/*.java` 5개; `Coldcard/firmware`의 깨진 심볼릭 링크 2개는 복사 제외). UTF-8 읽기 실패 0.

### 2.4 스캔 호출
`scan_fixtures(<tmp>, application_name="e4p1b-<repo>", include_extended_languages=(group=="java"), include_extended_rules=True)`
파일 선별은 E4-P1 primary와 동일(디렉터리 구성요소 `test, tests, testing, selftest, selftests, vendor, third_party, node_modules, examples, docs, generated` + 테스트 파일명 `test_*.py`/`*_test.py`/`conftest.py`, `Test*.java`/`*Test.java`/`*Tests.java`/`*IT.java`).

---

## 3. 결과 — 검증 코퍼스 findings

전체 **790 occurrences / 350 components**, 20개 중 **18개** 저장소에 검출. 양자취약 336건, 고전취약 454건.

| rule | algorithm | occurrences | components | 검출 저장소 수 |
|---|---|---:|---:|---:|
| QMIG-R04 | SHA-1 | 211 | 76 | 12 |
| QMIG-R08 | RSA (legacy API) | 198 | 73 | 12 |
| QMIG-R05 | MD5 | 158 | 101 | 11 |
| QMIG-R12 | AES-CBC | 85 | 32 | 8 |
| QMIG-R09 | EC (legacy API) | 75 | 40 | 9 |
| QMIG-R10 | ECDSA (legacy API) | 47 | 15 | 4 |
| QMIG-R02 | ECDSA-P256 | 16 | 13 | 6 |
| QMIG-R01 | RSA-2048 | 0 | 0 | 0 |
| QMIG-R03 | AES-128-CBC | 0 | 0 | 0 |
| QMIG-R06 | TLS-ECDHE-RSA-AES128-CBC-SHA | 0 | 0 | 0 |
| QMIG-R07 | TLS-RSA-AES128-CBC-SHA256 | 0 | 0 | 0 |
| QMIG-R11 | AESManaged (.NET) | 0 | 0 | 0 |

검출이 0인 저장소 2개: asdfgh1445/ctf-super-hub, ragibson/Steganography (유효 파일 8·6개).
많이 검출된 저장소: kaikramer/keystore-explorer 264, apache/camel 165, binref/refinery 79, blacklanternsecurity/badsecrets 65, M66B/FairEmail 49, apache/hadoop 48.
(참고: R04/R05/R08 findings의 상당수는 Java 라이브러리/앱의 알고리즘 enum·OID 이름맵·상수 문자열이다 — 정밀도 표본 판정 참조.)

---

## 4. 정밀도 (검증 코퍼스, seed 20261231)

- 모집단 790건 → `random.Random(20261231).sample(range(790), 100)` → 표본 100건, ±3줄 맥락 검수(`precision_review_sheet_validation.md`, 판정 `precision_verdicts_validation.json`).
- 판정 기준은 E4-P1과 동일하게 고정: **TP** = 실행 코드가 레거시 알고리즘/API를 실제로 사용·선택·구현·등록·매핑(OID/이름맵·enum·상수·설정 기본값 포함, 단 그 문자열이 알고리즘을 지칭할 때); **FP** = 주석·docstring, import, 알고리즘 연산이 아닌 문자열(HTTP 헤더·프로퍼티·리소스 키·파일 확장자·옵션 이름·매니페스트 속성명), 샘플/테스트 데이터, 다른 알고리즘에 잘못 걸린 경우.
- **결과: TP 83 / FP 17 → precision 83.0% (Wilson 95% CI 74.5–89.1%).** 기준 85% 미달.
- FP 17건 분류:
  - `string_identifier_not_algorithm` 13건: HTTP/GCS/SQS 헤더·속성·프로퍼티·리소스 키·파일 확장자·옵션 이름 문자열 (예: `"Content-MD5"` 헤더 상수 3건, `"x-ms-…-md5"` 헤더 2건, `"md5OfBody"`, `"imageMD5Digest"`, `".md5"`, `"Camel…ContentMD5"` 2건, `"OP_EPHEMERAL_RSA"`, `"MIDlet-Jar-RSA-SHA1"`, `".RSA"` 확장자, `…public.rsa.Modulus` 리소스 키)
  - `import_statement` 2건: `from charm.toolbox.eccurve import secp256k1`, `get_secp256k1_generator`(import 목록)
  - `rule_false_match` 1건: `DES.new(…, DES.MODE_CBC, iv)` (DES-CBC — R12는 AES-CBC)
  - `sample_data` 1건: UI 표 샘플 행의 `"RSA"` 문자열
- 규칙별 표본(참고): R08 25 TP/4 FP, R04 15/1, R05 12/9, R09 12/2, R12 10/1, R10 6/0, R02 3/0.
- 표본 구성: keystore-explorer 30, camel 24, Coldcard 8, hadoop 8, badsecrets 7, refinery 7, FairEmail 6, dbeaver 2, pyopenssl 2, charm 2, 나머지 4개 저장소 각 1. (R05 FP는 주로 hadoop/camel의 Content-MD5 헤더 문자열에서 나왔다.)

---

## 5. 재현율 (검증 코퍼스, seed 20261231)

- **파일 풀**: 스캔 파일 32,144개 중 E4-P1과 같은 광범위 키워드 정규식(`recall_sample_validation.json`의 `keyword_regex`: `hashlib`, `RSA/rsa`, `Cipher`, `MessageDigest`, `KeyPairGenerator`, `AES/Aes`, `SHA-1/SHA1/sha1`, `MD5/md5/Md5`, `CBC/MODE_CBC`, `ECDSA/ecdsa`, `secp256r1/…`, `P-256/prime256v1`, `ECGenParameterSpec`, `KeyAgreement`, `Signature.getInstance`, `getInstance("EC|RSA|AES|DES|DESede|3DES|RC4|Blowfish")`)에 걸린 **739개 파일**.
- `random.Random(20261231).sample(pool, 100)` → 표본 파일 100개 (camel 24, taku-os 12, refinery 11, hadoop 10, Coldcard 9, charm 8, keystore-explorer 5, spark 4, FairEmail 3, shiro 3, dbeaver 3, mastg 2, nucypher 2, 나머지 4개 저장소 각 1).
- **검수 방법(E4-P1과 동일)**: 표본 각 파일의 키워드 일치 줄 전부와 ±2줄 맥락(`recall_review_sheet_validation.md`)을 줄별로 판정. 사용 지점(usage site) 정의도 E4-P1 README 6절과 동일: 실행/설정 코드 한 줄이 대상 레거시 알고리즘(RSA, ECDSA/EC, AES-CBC, SHA-1, MD5)을 운영적으로 선택·호출·등록·매핑(① 암호 API 호출·파라미터(상수 전달 포함) ② 변환·알고리즘 이름 문자열 등록/맵/enum 항목 ③ OID·enum 상수·AlgorithmIdentifier 분기). 제외: 주석/Javadoc/docstring, import, 식별자·메서드·변수·클래스 이름, 오류/설명 메시지, 변수로 넘기는 제네릭 래퍼(`Cipher.getInstance(algorithm)`), 모드가 명시되지 않은 평문 `AES`(예: `AesCipherService`, `"AES"`, H2 `CIPHER AES`), 스코프 밖 알고리즘(GCM/CTR/ECB/CFB, SHA-256, Ed25519, X25519, ML-KEM/ML-DSA/FRODO/MAYO/SNOVA, RC4, DES, Twofish, IDEA, Salsa20, scrypt, BLAKE2 등), 헤더/프로퍼티/파일확장자 문자열.
- **결과: 표본 100개 파일 중 27개 파일에서 사용 지점 77개를 열거, 그중 스캐너 검출 47개 → 재현율 61.0% (47/77, Wilson 95% CI 49.9–71.2%).** 기준 70% 미달.
- 가족별: SHA-1 17/25, RSA 13/24, AES-CBC 9/15, MD5 8/10, ECDSA 0/3.
- 미검출 30건(전부 규칙 누락; 파일 형식 문제 0)의 원인:
  1. **Java enum 상수(따옴표 없음) 참조 9건**: `KeyPairType.RSA`(kse DSignCrl 2, DGenerateKeyPairCert 1), `OperationMode.CBC.name()`(shiro DefaultBlockCipherService 2), `CipherMode.CBC` 분기(`CBC.name`·`return CBC`·`case CBC`, spark ExpressionImplUtils 3), `DigestMethod.SHA1`(camel XmlSignerProcessor 1).
  2. **OpenSSL FFI `RSA_*` API 이름 6건**: pyopenssl `_lib.RSA_new()`·`RSA_generate_key_ex`·`EVP_PKEY_assign_RSA`·`EVP_PKEY_get1_RSA`(2)·`RSA_check_key`.
  3. **Python `hashlib` 함수를 참조/from-import한 호출 4건**: `hmac.new(..., hashlib.sha1)`(charm, 호출 괄호 없음) 2, `from hashlib import md5; md5(...)`(nucypher) 2.
  4. **`PBEWithSHAAnd…` 이름(PKCS#12, SHA-1)에 `SHA1` 토큰이 없는 경우 4건**: kse PasswordType `PBEWITHSHAAND{2,3}-KEYTRIPLEDES-CBC`·`…IDEA-CBC`·`…TWOFISH-CBC`.
  5. **상수/필드로 전달된 변환 문자열 3건**: `Cipher.getInstance(CIPHER_NAME)`(dbeaver, `CIPHER_NAME="AES/CBC/PKCS5Padding"`), `Cipher.getInstance(this.TRANSFORMATION)`(mastg, `RSA/ECB/PKCS1Padding` 조합) 2.
  6. **ECDSA xmldsig URI 이름 형식 3건**: `"…#ecdsa-sha256/384/512"` → ES256/384/512 맵 (badsecrets generic_jwt).
  7. **S3 체크섬 API 이름 1건**: `.checksumSHA1(response.checksumSHA1())` (hadoop S3ABlockOutputStream).
- 검출된 47건의 내역(예): Java `"AES/CBC/…"` 변환·PBE enum·`"CBC"` 모드·`MODE_CBC`(mastg `"AES/CBC/PKCS5Padding"`, spark CBC enum 항목, kse PasswordType의 MD5/AES-CBC PBE enum), `MessageDigest.getInstance("SHA-1"|"MD5")`, 따옴표 `"HmacSHA1"`/`"MD5"`/`"sha1"` 상수·맵 항목, `KeyPairGenerator.getInstance("RSA")`, `Signature.getInstance("SHA256withRSA")`, `hashlib.sha1`/`hashlib.md5` 호출, `RSA.construct`, `ecdsa-sha` URI가 아닌 `rsa-sha…` xmldsig URI 맵, `"secp256r1"` 커브 분기, PBE enum 등. (secp256k1 관련 사용 지점은 이번 키워드 풀에 `secp256k1`이 없어 표본 열거에는 나타나지 않았다.)

---

## 6. 한계

- **단일 검수자**: 정밀도·재현율 판정 모두 작성자 1인이 수행, 검수자 간 일치도 없음. 판정 기준과 각 표본의 사유를 `precision_verdicts_validation.json`·`recall_verdicts_validation.json`에 남겼다.
- **재현율 표본의 키워드 의존(E4-P1과 동일)**: 사용 지점은 키워드 일치 줄에서만 열거했다. 키워드가 없는 형태(예: `secp256k1`, `RSA_new` 같은 `\bRSA\b` 경계 밖 이름, `MessageDigest.getInstance`의 변수 인자, 다른 줄에서 정의된 상수)는 분모에서 빠질 수 있다. 반대로 키워드에 걸린 줄에서 "사용 지점"으로 볼지의 해석이 결과를 움직인다 — 아래에 이번에 적용한 해석을 적는다.
  - **모드 미명시 AES는 제외**: `new AesCipherService()`(shiro 2개 파일), `"AES"`, H2 `CIPHER AES`는 CBC가 줄에 명시되지 않아 AES-CBC 사용 지점으로 세지 않았다(포함하면 미검출이 늘어 재현율은 더 낮아진다).
  - **상수/필드로 전달된 변환은 포함**: E4-P1 R050(`Cipher.getInstance(RSA_ECB_PKCS1_PADDING)`) 선례에 따라 `Cipher.getInstance(CIPHER_NAME)`·`Cipher.getInstance(this.TRANSFORMATION)`도 사용 지점으로 셌다(3건 미검출).
  - **따옴표 없는 enum 상수 참조 포함**: `KeyPairType.RSA`, `OperationMode.CBC`, `CipherMode.CBC` 분기, `DigestMethod.SHA1`을 사용 지점으로 셌다(9건 미검출).
  - **`PBEWithSHAAnd…`는 SHA-1로 계수**: BC/PKCS#12 명명상 `PBEWithSHA`=SHA-1로 보아 사용 지점으로 셌다(4건 미검출). `PBEWithSHA…AES-CBC` 줄은 줄에 명시된 `AES-CBC` 가족으로, `PBEWithMD5…` 줄은 E4-P1 선례대로 MD5 가족으로 표기했다(둘 다 검출).
  - **S3 `checksumSHA1` API는 SHA-1 사용 지점으로 계수**(1건 미검출, 경계적).
  - **OpenSSL FFI `RSA_*`는 포함**(6건 미검출), 반면 `RSA_free`·`RSA_print`처럼 객체 관리/출력만 하는 호출과 `rsa.RSAPublicKey` 타입 참조·`isinstance` 목록은 제외했다.
- **정밀도 표본 쏠림**: 표본 100건 중 keystore-explorer 30 + camel 24 = 54%(OID·enum 이름맵 밀집 저장소). R05 FP 9건 중 대부분은 hadoop/camel의 `Content-MD5` 헤더 문자열이다. 저장소별·규칙별 정밀도는 표본이 적어 불확실하다.
- **R12와 다른 CBC**: `.MODE_CBC`는 알고리즘 비의존입니다. pycryptodome 코드의 `DES.new(…, DES.MODE_CBC)`도 R12(AES-CBC)로 잡혔다(FP 1건). 반대로 `AES/CBC` 문자열은 정확히 잡았다.
- **검증 코퍼스 대표성**: Java는 코드 검색으로 찾은 상위 stars 저장소(대형 앱 프레임워크·도구), Python은 E4-P1 질의의 다음 순위(암호/보안·CTF·펌웨어 스크립트)라 대표성이 제한된다. Python에는 대형 앱 코드가 적어 Java에 비해 findings가 적다(210 vs 580).
- **스캐너 자체 한계(E4-P1과 동일)**: `path.read_text(encoding="utf-8")`가 비UTF-8에 예외 → 하네스가 사전 제외(이번 0건). 스캐너의 `SKIP_FILES`/`keys` 경로 규칙으로 dbeaver `…/keys/*.java` 5개가 검사되지 않았다.
- **변경 기록 요약**: (1) Java 검증 코퍼스는 같은 질의가 소진(신규 0)되어 코드 검색 5개 키워드 + 동일 필터로 대체, (2) camel·taku-os는 git clone HTTP 413 → codeload 타르볼(같은 HEAD, SHA는 API로 기록), (3) 개발 코퍼스 정밀도는 정식 재판정하지 않음(판정은 검증 코퍼스만).

---

## 7. 파일 목록과 재현

```
exp/public_eval_20261231/p1b_rules/
  dev_calibration.py              개발 코퍼스(E4-P1 20개)에서 확장 규칙 스캔·96개 사용 지점 프록시 확인
  occurrences_dev_extended.json, results_dev_extended.json   개발 코퍼스 참고 수치
  01_collect_validation.py        검증 코퍼스 수집(검색·필터·선정·대체 코드검색) → manifest.json, raw/
  02_clone_validation.py          shallow clone 20개(413 시 codeload 폴백) + HEAD SHA → clones_validation.json
  03_scan_validation.py           파일 선별·임시 픽스처 복사·확장 스캐너 실행(재개 가능) → results_validation.json, occurrences_validation.json, files_scanned_validation.json, _scan_log_validation.txt
  04_sample_precision_validation.py  seed 20261231 정밀도 표본 100 + 검수 시트
  05_sample_recall_validation.py     키워드 풀 739·표본 파일 100 + 검수 시트
  06_finalize_validation.py          판정 병합·지표(Wilson CI)·결과 → results.json
  precision_verdicts_validation.json / recall_verdicts_validation.json   표본별 판정(검수 원본)
  precision_sample_validation.{json,csv}, recall_sample_validation.{json,csv}
  precision_review_sheet_validation.md, recall_review_sheet_validation.md
  results.json                    최종 집계(모든 인용 숫자의 출처)
  results_validation.json, occurrences_validation.json, files_scanned_validation.json, _scan_log_validation.txt
  manifest.json                   질의·필터·후보(2,464 Java + 25 Python)·선정·탈락 사유·검색 시각
  clones_validation.json          저장소별 URL·HEAD SHA·커밋 날짜·clone 방식
  raw/                            gh 검색 원시 출력(저장소 2건, 코드검색 5건, Java 메타데이터)
```

재현(작업 트리 `/workspace/wt/e4p1`, 브랜치 `exp/e4-p1b-rule-expansion`; 원본 저장소는 커밋하지 않고 `/workspace/.e4p1_public_eval/p1b_repos/`에 둔다):
```
cd exp/public_eval_20261231/p1b_rules
python3 dev_calibration.py          # 개발 코퍼스 참고 수치(선택)
python3 01_collect_validation.py && python3 02_clone_validation.py
python3 03_scan_validation.py       # 20개 저장소, 약 4분
python3 04_sample_precision_validation.py && python3 05_sample_recall_validation.py
python3 06_finalize_validation.py   # 커밋된 *_verdicts_validation.json을 병합
```
(04/05는 시트를 다시 만들고, 06은 사람이 작성한 판정 파일을 병합한다. 새 검수를 하려면 `*_verdicts_validation.json`을 갱신.)
