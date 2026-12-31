# E4-P1c — Q-Migrate Stage-1 스캐너 규칙 2차 확장·새 코퍼스 1회 검증 (2026-12-31)

프로토콜: `documents/qmigrate_public_eval_protocol_20261231.md` (E4-P1·E4-P1b 절), E4-P1c 작업 브리프(2026-12-31).
이 문서의 모든 수치는 `results.json`(=`exp/public_eval_20261231/p1c_rules/results.json`)에서만 인용했다.

- 작업 브랜치: `exp/e4-p1c-rule-expansion-2` (base `exp/e4-p1b-rule-expansion` @ `c150d38`)
- 스캐너 변경: `poc/src/scanner.py`의 **opt-in 확장 모드**(`include_extended_rules=True`)만 수정. 기본 호출(`RULES`)·기본 CBOM 불변.
  - 규칙 동결 시각 `2026-12-31T01:00:21Z`(`rule_freeze.json`), 동결 `scanner.py` SHA-256 `041209b57be3559d7a8bdcc75a222306afa218e080e6893018fb89c9bc0f5e79`
    (E4-P1b의 `aa8409dc…37e501`와 다름).
  - 기본 경로 확인: `pytest` **63 passed / 3 skipped**, `scan_fixtures('poc/fixtures')` 기본 CBOM이 커밋된 `poc/cbom.json`과 **동일**
    (26 components / 35 occurrences, timestamp·generated_at 제외 비교).
- 개발 코퍼스 = E4-P1 20개 + E4-P1b 검증 20개(이미 본 40개, 44,857파일)만 규칙 설계에 사용.
  검증 코퍼스는 규칙을 동결한 뒤 새로 수집·1회 평가했고, **결과를 본 뒤 규칙을 고치지 않았다.**

## 결론 요약 (검증 코퍼스 기준 판정)

| 지표 | 실측 | 사전 기준 | 판정 |
|---|---:|---:|---|
| 검증 코퍼스 저장소 | 20개 (Python 10, Java 10; 이전 40개와 겹침 0) | 20개 | 충족 |
| 스캔 파일 | 22,348개 / 207,919,286 bytes (207.9 MB) | — | — |
| findings(occurrence) | **1,380건** (컴포넌트 263개, 20개 중 15개 저장소) | — | — |
| **정밀도(검증)** | **63.0%** (TP 63 / FP 37, 표본 100/1,380, Wilson 95% CI 53.2–71.8%) | ≥ 85% | **미달** |
| **재현율(검증)** | **51.9%** (검출 96 / 사용 지점 185, 표본 파일 100/564, Wilson 95% CI 44.7–59.0%) | ≥ 70% | **미달** |
| 스캔 시간 | 245.739 s (파일 복사 7.614 s 별도) | — | — |
| 읽기 실패 / 스캐너 스킵 / 비정규 파일 | 0 / 0 / 0 | — | — |

**판정: 두 사전 기준(precision ≥85%, recall ≥70%) 모두 미달. 브리프대로 이번이 마지막 확장이며, 더 고치지 않고 한계로 기록한다.**
E4-P1b(83.0% / 61.0%) 대비 **정밀도 −20.0%p, 재현율 −9.1%p**. 개발 코퍼스에서는 E4-P1b가 놓친 30개 사용 지점이 모두 검출됐지만(77/77),
검증 코퍼스가 이전과 다른 성격의 저장소(besu 벤치마크의 Wycheproof 테스트 벡터 파일명 409건, jwcrypto `tests.py` 등)를 포함해
정밀도가 떨어졌고, 재현율은 `asn1crypto/algos.py`의 ECDSA OID/이름 맵(한 파일에서 67개 미검출)이 분모를 크게 키웠다.

---

## 1. 규칙 2차 확장 (`poc/src/scanner.py`, opt-in `include_extended_rules=True`)

### 1.1 동작 방식 (E4-P1b 위에 추가)
- 확장 규칙 `EXTENDED_RULES`는 그대로 **12개 규칙 ID(QMIG-R01~R12)**이며, 기본 `RULES`(11개)와 기존 코드 경로는 손대지 않았다.
- E4-P1b의 주석/Javadoc/docstring 마스킹, 문자열 리터럴 이중 표현(따옴표 패턴=문자열 유지 줄, 비따옴표 패턴=문자열 내용 지운 줄)을 유지하고 다음 파일 단위 문맥 처리를 추가했다:
  - **import 줄 제외**: Python `import`/`from … import` 문(괄호 멀티라인 포함, `tokenize` 기반), Java `import …;`·C# `using …;` 줄은 코드 매칭에서 제외(E4-P1에서 import가 FP로 판정된 기준과 일치).
  - **Python hashlib 별칭 추적**: `from hashlib import md5|sha1 [as X]` 뒤의 `md5(...)`/`sha1(...)` 호출, `import hashlib as h` 뒤의 `h.md5(...)`/`h.sha1(...)`을 해당 줄에 R05/R04로 추가.
  - **Java/C# 상수 전파**: 같은 파일의 문자열 상수·필드(`NAME = "…"`, `this.F = A + '/' + B …`, 리터럴 연결)를 간단히 평가해, `getInstance(CIPHER_NAME)`·`Cipher.getInstance(this.TRANSFORMATION)`처럼 **상수/필드로 전달된 변환 문자열**을 그 값에 대해 따옴표 패턴으로 매칭(모호하거나 미해석이면 미적용).

### 1.2 규칙별 변경 목록 (E4-P1b → E4-P1c)

| rule | E4-P1c에서 바뀐 점 | 노린 E4-P1b 미검출/FP 유형 |
|---|---|---|
| QMIG-R01 | 변경 없음 | — |
| QMIG-R02 | 변경 없음 | — |
| QMIG-R03 | 변경 없음 | — |
| QMIG-R04 SHA-1 | `hashlib\.sha1\b`(참조 허용: `hmac.new(…, hashlib.sha1)`), 따옴표 토큰에서 `midlet|manifest|header|x-ms|content`·확장자 모양 제외, **비따옴표 enum/상수** `X.SHA1`(예: `DigestMethod.SHA1`), **`PBEWithSHA(?![-_]?\d)…`**(PKCS#12 `PBEWithSHAAnd…`, SHA-256 변형 제외), **`checksumSHA1(`** | 미검출 2·3·4·7류 / FP: `MIDlet-Jar-RSA-SHA1` |
| QMIG-R05 MD5 | `hashlib\.md5\b`(참조 허용), 따옴표 토큰을 **알고리즘 모양 화이트리스트**로 축소(`"MD5"`, `"hmac-md5"`, `"MD5withRSA"`, `"PBEWithMD5…"`, `"md5"` 등), `.md5` OID는 **대문자 클래스 멤버** `X.md5`만(`PKCSObjectIdentifiers.md5`; `bs.md5` 필드 접근 제외), 비따옴표 enum `X.MD5`, `PBEWithMD5…` | FP 13건 중 Content-MD5 헤더·`md5OfBody`·`imageMD5Digest`·`.md5`·`Camel…ContentMD5`·`bs.md5` |
| QMIG-R06/R07 | 변경 없음 | — |
| QMIG-R08 RSA | 따옴표 토큰 **알고리즘 모양 화이트리스트**(`"RSA"`, `"RSA/ECB/…"`, `"SHA256withRSA"`, `"RSA-OAEP"`, `"ssh-rsa…"`, `"sha256-rsa-MGF1"`, `#rsa-sha256` URI 등), **OpenSSL FFI** `RSA_[a-z]…(`·`EVP_PKEY_*_RSA(`(pyOpenSSL `RSA_new`, `RSA_generate_key_ex`, `EVP_PKEY_assign_RSA`, `EVP_PKEY_get1_RSA`, `RSA_check_key`), **비따옴표 enum/상수** `X.RSA`(`KeyPairType.RSA`) | 미검출 1류(enum)·2류(OpenSSL FFI) / FP: `"OP_EPHEMERAL_RSA"`, `".RSA"`, 리소스 키 `DProperties…public.rsa.Modulus` |
| QMIG-R09 EC | 소문자 `secp256k1/384r1/521r1` 좌우 경계에 `_` 제외(`get_secp256k1_generator` 제외), import 줄 제외 | FP: charm import 목록 |
| QMIG-R10 ECDSA | 따옴표 토큰에 **xmldsig URI/SSH 이름 형식** `ecdsa-sha\d+`(`"…#ecdsa-sha256"`, `"ecdsa-sha2-nistp256"`) 추가 | 미검출 6류 |
| QMIG-R11 | 변경 없음 | — |
| QMIG-R12 AES-CBC | `.MODE_CBC`를 **비-AES 암호 클래스 제외**로 좁힘(`DES|DES3|Blowfish|ARC2|ARC4|CAST|IDEA|Camellia|SEED|SM4|ChaCha20|Salsa20|Twofish|RC2` 제외; `AES.MODE_CBC`, `ciphermod.MODE_CBC` 허용), **비따옴표 enum 참조** `OperationMode.CBC`·`CipherMode.CBC`·`CBC.name`·`return CBC;`·`case CBC` | 미검출 1류(`OperationMode.CBC.name()`, `CipherMode.CBC`, `case CBC`) / FP: `DES.new(…, DES.MODE_CBC, …)` |

그 밖에 파일 단위 처리(1.1절)로 미검출 3류(별칭 `md5(...)`)와 5류(`Cipher.getInstance(CIPHER_NAME)`, `Cipher.getInstance(this.TRANSFORMATION)`)를 잡는다.
정규식·구현 세부는 `poc/src/scanner.py`의 `_EXT_R04/_EXT_R05/_EXT_R08/_EXT_R09/_EXT_R10`·`R12_AES_CBC`·`_python_alias_hits`·`_resolve_java_constants`·`_java_constant_hits`·`_code_context_hits` 참조.

### 1.3 개발 코퍼스(40개, 이미 본 저장소)에서의 전후 비교 — 참고용, 판정에 사용 안 함

| | E4-P1 (기본 규칙, 20개) | E4-P1b 확장 v1 (40개 합산) | E4-P1c 확장 v2 (40개 합산) |
|---|---:|---:|---:|
| occurrence | 175 | 3,060 + 790 = 3,850 | **3,967** |
| 규칙별(v2) | — | — | R04 1,296 / R08 941 / R09 395 / R10 433 / R05 382 / R12 376 / R02 136 / R03 8 |
| E4-P1 누락 96개 사용 지점 | 0/96 | 96/96 (프록시) | **96/96** |
| E4-P1b 누락 30개 사용 지점 | — | 47/77 검출 | **77/77** (77개 전부 같은 줄·같은 계열 검출; `dev_p1c_checks.json`) |
| E4-P1b 표본 FP 17건 재검사 | — | 17건 발화 | **16건 해소, 1건 잔존**(`TableUtil.java:97` 샘플 UI 표 행의 `"RSA"`) |

- 개발 코퍼스 스캔 시간 411.5 s (40개·44,857파일). 개발 코퍼스 전수 정밀도 재판정은 하지 않았다(정식 판정은 검증 코퍼스만).

---

## 2. 검증 코퍼스 수집 (규칙 동결 후 1회)

- 검색 시각(UTC) `2026-12-31T01:00:45Z`, 컷오프 `pushed:>=2025-12-31`. 이전 40개(E4-P1 20 + E4-P1b 20)의 full_name·commit은 `manifest.json`의 `excluded_full_names_40`·`excluded_commits_40`.
- **Python 10개**:
  - 같은 질의 `cryptography language:python stars:>=500 pushed:>=2025-12-31` 재실행 → 25행, 40개 제외 후 accepted **4개**뿐(≥500 풀은 E4-P1·P1b에서 소진).
  - **변경 기록(질의 확장)**: 같은 질의의 별 개수 하한만 내린 `cryptography language:python stars:>=200 pushed:>=2025-12-31`(정렬 stars desc, 필터 동일: 라이선스·pushed·archived/fork 제외) → 46행 → 40개 제외 후 accepted 23개 → 상위 10개 선정. (남은 ≥500 후보 4개가 이 10개의 앞 4개다.)
  - 선정: lycheech33/chomper, Nour833/StegoForge, crocs-muni/javacard-curated-list, hdwallet-io/python-hdwallet, badkeys/badkeys, latchset/jwcrypto, mhostetter/galois, opentimestamps/opentimestamps-client, lschoe/mpyc, wbond/asn1crypto.
- **Java 10개**:
  - 같은 질의 `javax.crypto in:readme language:java stars:>=200 pushed:>=2025-12-31` → 12행(E4-P1 후보 그대로) → 신규 0 (E4-P1b과 동일).
  - E4-P1b과 같은 코드 검색 폴백: 고정 5개 키워드(`javax.crypto`, `javax.crypto.Cipher`, `javax.crypto.spec`, `javax.crypto.KeyGenerator`, `javax.crypto.CipherInputStream`) 각 `gh search code --language=java --limit 1000` → 저장소 합집합 2,466개 메타데이터(GraphQL) → 동일 필터(라이선스, pushed≥2025-12-31, stars≥200, archived/fork 제외) + 이전 40개 제외 → 43개 통과 → stars desc 상위 10개.
  - 선정: besu-eth/besu, chillzhuang/blade-tool, qi4L/JYso, eclipse-milo/milo, scholay-xsime/xsime, mateaix/mateclaw, apache/accumulo, yahoo/elide, mirkosertic/Bytecoder, Consensys-Incorporated/teku(대체 선정, 아래).
- **대체 1건(스캔 전 기록)**: stars 10위 `Reginer/aosp-android-jar`(785★)는 2.1 GB 체크아웃·`.java` 99,808개(Android 프레임워크 소스 9개 API 버전 복제 + jar)로,
  git clone HTTP 413·codeload 타르볼이 환경 단일 파일 한도(512 MiB) 초과, 단일 저장소 스캔이 호출당 시간 한도(300 s)와 코퍼스 대표성을 모두 해쳐
  **스캔 전에** 다음 accepted 순위 `Consensys-Incorporated/teku`(783★, apache-2.0)로 대체했다(`manifest.json`의 `substitutions`).
- **clone**: 20개 전부 성공. `mirkosertic/Bytecoder`, `Consensys-Incorporated/teku`는 `git clone` HTTP 413 → GitHub codeload 타르볼(같은 HEAD, commit SHA는 API로 기록, `clone_method: tarball_fallback`). 나머지 18개 `git clone --depth 1 --single-branch`.
- 원시 검색 결과: `raw/validation2_*.json` (저장소 검색 3건, 코드 검색 5건, Java 메타데이터).

| repo | lang | stars | license | commit | files | bytes | occ | comp | scan s |
|---|---|---:|---|---|---:|---:|---:|---:|---:|
| lycheech33/chomper | python | 648 | mit | `9b3e8f15b5b3` | 49 | 516,429 | 0 | 0 | 0.772 |
| Nour833/StegoForge | python | 628 | mit | `dc070ce1a582` | 90 | 556,168 | 0 | 0 | 0.722 |
| crocs-muni/javacard-curated-list | python | 568 | mit | `b694be514b3d` | 1 | 30,567 | 0 | 0 | 0.042 |
| hdwallet-io/python-hdwallet | python | 559 | mit | `e922c6ec0bab` | 406 | 1,435,770 | 7 | 5 | 1.888 |
| badkeys/badkeys | python | 482 | mit | `268ec5251e27` | 31 | 59,318 | 23 | 9 | 0.084 |
| latchset/jwcrypto | python | 478 | lgpl-3.0 | `8fa9e88b82eb` | 12 | 461,487 | 132 | 17 | 0.607 |
| mhostetter/galois | python | 474 | mit | `2bea0b067521` | 57 | 902,781 | 0 | 0 | 1.157 |
| opentimestamps/opentimestamps-client | python | 441 | other | `f3a9e92e4dcb` | 7 | 63,869 | 0 | 0 | 0.075 |
| lschoe/mpyc | python | 419 | mit | `926406f6de97` | 52 | 799,751 | 6 | 6 | 1.127 |
| wbond/asn1crypto | python | 364 | mit | `a767d2daa8ef` | 42 | 588,147 | 159 | 12 | 0.818 |
| besu-eth/besu | java | 1886 | apache-2.0 | `7c0b30589ebe` | 3,033 | 16,279,439 | 441 | 19 | 18.495 |
| chillzhuang/blade-tool | java | 1777 | lgpl-3.0 | `b2334bc7d5e6` | 425 | 1,427,055 | 5 | 4 | 1.802 |
| qi4L/JYso | java | 1759 | gpl-3.0 | `d6b60a2cb99f` | 181 | 620,149 | 2 | 1 | 0.677 |
| eclipse-milo/milo | java | 1399 | epl-2.0 | `fb9ef07fe492` | 2,683 | 30,566,723 | 71 | 32 | 38.489 |
| scholay-xsime/xsime | java | 1289 | apache-2.0 | `60b7eee97161` | 128 | 1,499,243 | 4 | 3 | 1.398 |
| mateaix/mateclaw | java | 1237 | apache-2.0 | `e745cb189049` | 1,727 | 12,126,865 | 7 | 5 | 13.074 |
| apache/accumulo | java | 1191 | apache-2.0 | `938a460d3a1a` | 1,489 | 17,063,141 | 6 | 3 | 20.654 |
| yahoo/elide | java | 1030 | other | `90d4f353f508` | 758 | 2,877,698 | 1 | 1 | 3.313 |
| mirkosertic/Bytecoder | java | 966 | apache-2.0 | `226cc4686346` | 7,666 | 101,621,314 | 508 | 139 | 121.041 |
| Consensys-Incorporated/teku | java | 783 | apache-2.0 | `92c457ef9cc8` | 3,511 | 18,423,372 | 8 | 7 | 19.504 |

합계: 선별 대상 30,212 → 복사·스캔 22,348 (207,919,286 bytes). UTF-8 읽기 실패 0, 스캐너 스킵 0, 비정규 파일 0.
파일 선별·호출은 E4-P1b primary와 동일: 디렉터리 구성요소 `test, tests, testing, selftest, selftests, vendor, third_party, node_modules, examples, docs, generated` + 테스트 파일명(`test_*.py`, `*_test.py`, `conftest.py`; `Test*.java`, `*Test.java`, `*Tests.java`, `*IT.java`) 제외,
`scan_fixtures(<tmp>, application_name="e4p1c-<repo>", include_extended_languages=(group=="java"), include_extended_rules=True)`.

---

## 3. 결과 — 검증 코퍼스 findings

전체 **1,380 occurrences / 263 components**, 20개 중 **15개** 저장소에 검출. 양자취약 938건, 고전취약 442건.

| rule | algorithm | occurrences | components | 검출 저장소 수 |
|---|---|---:|---:|---:|
| QMIG-R02 | ECDSA-P256 | 461 | 25 | 7 |
| QMIG-R08 | RSA (legacy API) | 301 | 64 | 9 |
| QMIG-R04 | SHA-1 | 245 | 57 | 7 |
| QMIG-R09 | EC (legacy API) | 149 | 49 | 11 |
| QMIG-R12 | AES-CBC | 111 | 20 | 7 |
| QMIG-R05 | MD5 | 84 | 36 | 5 |
| QMIG-R10 | ECDSA (legacy API) | 26 | 10 | 5 |
| QMIG-R03 | AES-128-CBC | 2 | 1 | 1 |
| QMIG-R01 | RSA-2048 | 1 | 1 | 1 |
| QMIG-R06/R07/R11 | TLS 2종 / AESManaged | 0 | 0 | 0 |

검출이 0인 저장소: lycheech33/chomper, Nour833/StegoForge, crocs-muni/javacard-curated-list, mhostetter/galois, opentimestamps/opentimestamps-client (5개).
많이 검출된 저장소: mirkosertic/Bytecoder 508 (JDK `java.base` 클래스 소스 포함), besu-eth/besu 441(그중 409가 P256VerifyBenchmark), wbond/asn1crypto 159, latchset/jwcrypto 132, eclipse-milo/milo 71.

**E4-P1c 규칙이 새로 잡은 것(개발 코퍼스 밖 검증 코퍼스 예)**: milo `AlgorithmParameters.getInstance("EC")`·`RSA_PKCS1_SHA1`,
besu `EvpSignature`/`NativeRequirement`, asn1crypto OID/이름 맵, Bytecoder JDK `SunJCE` 공급자 등록·`CipherSuite` 열거, jwcrypto `RSA-OAEP` 허용 목록, milo XMLDSIG `ecdsa-sha256` URI 등.
반대로 **E4-P1b에서 유지하던 R02 따옴표 패턴이 besu의 Wycheproof 테스트 벡터 파일명 문자열(`"wycheproof/ecdsa_secp256r1_sha256_p1363_testNN.json"`) 409줄에 걸려** 정밀도를 크게 끌어내렸다(아래 4절).

---

## 4. 정밀도 (검증 코퍼스, seed 20261231)

- 모집단 1,380건 → `random.Random(20261231).sample(range(1380), 100)` → 표본 100건, ±3줄 맥락 검수(`precision_review_sheet_validation2.md`, 판정 `precision_verdicts_validation2.json`).
- 판정 기준은 E4-P1/P1b와 동일하게 고정: **TP** = 실행 코드가 레거시 알고리즘/API를 실제로 사용·선택·구현·등록·매핑(OID/이름맵·enum·상수·설정 기본값 포함, 그 문자열이 알고리즘을 지칭할 때);
  **FP** = 주석·docstring, import, 알고리즘 연산이 아닌 문자열(헤더·프로퍼티·리소스 키·파일 확장자·옵션 이름·매니페스트 속성명·메시지), 테스트/테스트 데이터, 다른 알고리즘에 잘못 걸린 경우, 알고리즘 연산·선택이 없는 타입/식별자 참조.
- **결과: TP 63 / FP 37 → precision 63.0% (Wilson 95% CI 53.2–71.8%). 기준 85% 미달.**
- FP 37건 분류:
  - **Wycheproof 테스트 벡터 파일명 문자열 28건 (QMIG-R02)**: `P256VerifyBenchmark.java`의 `testCases.put("wycheproof/ecdsa_secp256r1_sha256[_p1363]_testNN.json", …)` — 파일/리소스 이름(테스트 데이터). E4-P1b의 R02 따옴표 패턴 `["']…secp256r1…["']`을 그대로 두어 걸렸다(규칙 동결 후에는 고치지 않음).
  - **테스트 코드 6건**: `latchset/jwcrypto`의 `jwcrypto/tests.py` 5건(테스트 JWK 데이터 `"crv": "P-256"/"P-521"/"secp256k1"` 및 테스트 안 `ec.SECP256R1()` 호출; 파일명 규칙 `test_*.py/*_test.py/conftest.py`에 걸리지 않는 `tests.py`), besu `src/test-support`의 `SelfSignedP12Certificate` 1건(`KeyPairGenerator.getInstance("RSA")`, 테스트 인증서 생성 도우미).
  - **알고리즘 연산이 아닌 것 3건**: 오류 메시지 문자열 asn1crypto `"algorithm must be one of \"rsa\", \"dsa\", \"ec\""`(S003), besu CLI 옵션 이름 `"--Xsecp256k1-native-enabled"`(S067), 타입 선언만 있는 `private final SECP256K1.PublicKey pubKey;`(S055).
- 규칙별 표본(TP/FP): R02 4/30, R08 24/2, R09 13/5, R04 16/0, R12 4/0, R05 1/0, R10 1/0.
- 표본 구성: mirkosertic/Bytecoder 34, besu-eth/besu 34, latchset/jwcrypto 10, wbond/asn1crypto 8, eclipse-milo/milo 7, badkeys/badkeys 4, mateclaw·python-hdwallet·teku 각 1.
- 참고: E4-P1b에서 FP였던 유형(헤더/옵션/파일확장자 문자열, import, DES.MODE_CBC 오적용)은 이번 표본에서 **재발하지 않았다**(해당 0건). 정밀도 하락은 새 코퍼스의 Wycheproof 파일명·`tests.py` 때문이다.

---

## 5. 재현율 (검증 코퍼스, seed 20261231)

- **파일 풀**: 스캔 파일 22,348개 중 E4-P1/P1b와 같은 광범위 키워드 정규식(`recall_sample_validation2.json`의 `keyword_regex`)에 걸린 **564개 파일**.
- `random.Random(20261231).sample(pool, 100)` → 표본 파일 100개 (Bytecoder 49, milo 10, mateclaw 8, besu 6, StegoForge 5, badkeys 4, teku 3, asn1crypto 3, mpyc 2, xsime 2, python-hdwallet 2, blade-tool 2, 나머지 4개 저장소 각 1).
- **검수 방법·사용 지점 정의는 E4-P1 README 6절 및 E4-P1b와 동일**: 키워드 일치 줄을 줄별로 판정(① 암호 API 호출·파라미터(상수 전달 포함) ② 변환·알고리즘 이름 문자열 등록/맵/enum 항목 ③ OID·enum 상수·AlgorithmIdentifier 분기; 주석·docstring, import, 식별자/클래스·메서드 이름, 오류·로그·설명 메시지, 변수로 넘기는 제네릭 래퍼, 모드 미명시 평문 `AES`, 스코프 밖 알고리즘(SHA-2/3, GCM/CTR/ECB/OFB/CFB, Ed25519, X25519/X448, DH, DSA, RC2/RC4/DES/Blowfish/ChaCha20 등), 헤더·프로퍼티·파일확장자·옵션 문자열 제외).
  - E4-P1b과 같은 해석: 따옴표 없는 enum 상수(`KeyPairType.RSA`, `OperationMode.CBC` 등), 상수 전달 변환(`SIGNATURE_ECDSA` 등), `PBEWithSHA`=SHA-1, S3 `checksumSHA1`을 사용 지점으로 셈. `MessageDigest.getInstance("SHA")`는 JDK에서 SHA-1의 별칭이므로 SHA-1로 셈.
  - 이번에 명시한 해석: ECDSA는 `<digest>_ecdsa` 꼴 OID/이름 맵 항목(`'sha256_ecdsa': …`, `'ecdsa': …`)과 `sigName.contains("ECDSA")` 같은 이름 분기도 ECDSA 사용 지점으로 셈(알고리즘 이름 맵·분기). OID 문자열만 있고 이름이 없는 `'1.2.840.113549.1.1.1'`(rsaEncryption)·`'1.3.14.3.2.26'`(id-sha1) 항목도 ③으로 셈.
- **결과: 표본 100개 파일 중 37개 파일에서 사용 지점 185개를 열거, 그중 스캐너 검출 96개 → 재현율 51.9% (96/185, Wilson 95% CI 44.7–59.0%). 기준 70% 미달.**
- 가족별: ECDSA 5/84, SHA-1 47/52, RSA 21/24, AES-CBC 17/17, MD5 5/6, EC 1/2(검출 1건은 `KeyPairGenerator.getInstance("EC")`, 미검출 1건은 `SECP256R1.isNativeAvailable()`).
- 미검출 89건(전부 규칙 누락; 파일 형식 문제 0):
  1. **ECDSA 이름/맵 형식 79건**
     - `wbond/asn1crypto` `asn1crypto/algos.py`의 OID↔이름 맵에서 **67건**: `'sha224_ecdsa'`, `'sha256_ecdsa_plain'`, `'ecdsa'` 처럼 `<digest>_ecdsa` 꼴 이름. R10 패턴은 `SHA…withECDSA`/`ECDSAwithSHA…`/`ecdsa_with_…`/`ecdsa-sha…`만 잡는다.
     - 따옴표 없는 `ECDSA` enum·문자열 9건: teku `enum Type { …, ECDSA }`(1), Bytecoder `ECDSA_SIGN`·`ECDSA_FIXED_ECDH` enum(2), `sigName.contains("ECDSA")` 2줄·`keyAlgorithm.equalsIgnoreCase("ECDSA")` 1줄(3), teku `case ECDSA ->`(1), hdwallet `USE == "ecdsa"`(1), milo `digestName + "WITHPLAIN-ECDSA"`(1).
     - 상수로 전달된 `Signature.getInstance(JsseJce.SIGNATURE_ECDSA)`(=`"SHA1withECDSA"`) 1건, `SIGNATURE_RAWECDSA`(=`"NONEwithECDSA"`) 2건: 상수가 **다른 클래스**(JsseJce)에 있어 파일 내 상수 전파로 해석되지 않았다.
     - (67 + 9 + 3 = 79건)
  2. **따옴표 없는 enum 상수 `RSA_PKCS1_SHA1` 2건** (milo `SecurityPolicyProfiles` 프로파일 등록).
  3. **OID만 있는 맵 항목 2건**: `'1.2.840.113549.1.1.1'`(rsaEncryption), `'1.3.14.3.2.26'`(id-sha1) — 이름 토큰이 없어 패턴 미적용.
  4. **static import된 `sha1(...)` 호출 2건** (milo `DigestUtil.sha1` 정적 import).
  5. **그 밖에 1건씩 3건**: `new PBKDF2Core.HmacSHA1()`(JDK 내부 클래스 참조, SHA-1), `MessageDigest.getInstance("SHA")`(별칭 "SHA", SHA-1), `md5Hex(data)`(헬퍼 메서드 호출, MD5).
  6. **`SECP256R1.isNativeAvailable()` 정적 호출 1건**(besu CLI, EC).
- 검출된 96건의 내역(예): JDK `SunJCE` 공급자 등록·`CipherSuite` 열거·`SignatureUtil` RSA/ECDSA 분기, asn1crypto `sha1/md5` 이름 맵, jwcrypto `RSA-OAEP` 허용 목록·`ec.SECP256R1()`, badkeys `kty == "RSA"`, milo `"secp256r1"`/`getInstance("EC")`/XMLDSIG `ecdsa-sha256` URI·`"CBC"`/`"SHA-1"` OAEP 기본값, Bytecoder `MessageDigest.getInstance("SHA1")`·`HmacSHA1` super 호출 등.

---

## 6. 한계

- **단일 검수자**: 정밀도·재현율 판정 모두 작성자 1인 수행, 검수자 간 일치도 없음. 판정 기준과 표본별 사유는 `precision_verdicts_validation2.json`·`recall_verdicts_validation2.json`에 남겼다.
- **검증 코퍼스 쏠림**: findings 1,380건 중 Bytecoder 508(JDK 클래스 소스 사본)·besu 441(그중 409가 Wycheproof 파일명)·asn1crypto 159·jwcrypto 132로 90%(1,240/1,380)가 4개 저장소에서 나왔다. 정밀도 표본의 68%가 Bytecoder+besu, 재현율 표본 파일의 49%가 Bytecoder다. 저장소별·규칙별 정밀도·재현율은 표본이 적어 불확실하다.
- **재현율 표본의 키워드 의존(E4-P1·P1b와 동일)**: 사용 지점은 키워드 일치 줄에서만 열거했다. 키워드가 닿지 않는 형태(예: `algos.py`의 `'sha1_rsa'` 같은 `_` 붙은 이름은 `sha1\b` 경계와 어긋나 풀에서 빠짐)는 분모에서 빠질 수 있다. 반대로 `'sha256_ecdsa'` 꼴 ECDSA 맵 항목을 ECDSA 사용 지점으로 세는 해석이 이번 재현율을 크게 낮췄다(한 파일에서 67건).
- **테스트 파일 제외 규칙의 구멍**: E4-P1부터 쓴 제외 규칙은 `test_*.py`, `*_test.py`, `conftest.py`만 빼므로 `jwcrypto/tests.py`(10건 표본 중 5건 FP)나 besu `src/test-support`(1건)는 남는다. 규칙 동결 후에는 바꾸지 않았다.
- **규칙 동결 후 미수정 원칙**: besu의 Wycheproof 파일명(409건)과 asn1crypto ECDSA 맵(67건 미검출)은 규칙만 고치면 해소되는 유형이지만, 검증 결과를 본 뒤에는 고치지 않았다(브리프).
- **Java 코드 검색 폴백의 한계(E4-P1b와 동일)**: 저장소 검색은 코드를 색인하지 않아 같은 질의가 소진됐고, 코드 검색(키워드 5개, 각 1,000건 상한) 합집합으로 후보를 만들었다. 대체 1건(aosp-android-jar→teku)은 스캔 전 환경 제약으로 기록했다.
- **스캐너 자체 한계**: `path.read_text(encoding="utf-8")`(비UTF-8 예외)는 하네스가 사전 제외(0건). 상수가 다른 클래스/다른 파일에 있으면 해석하지 못한다(JsseJce 상수 3건).
- **변경 기록 요약**: (1) Python 검증 질의는 `stars:>=500` 풀 소진(4개)으로 하한을 `>=200`으로 낮춰 확장, (2) Java는 E4-P1b과 같은 코드 검색 폴백, (3) `Reginer/aosp-android-jar`→`Consensys-Incorporated/teku` 대체(스캔 전 기록), (4) Bytecoder·teku는 codeload 타르볼 폴백.

---

## 7. 파일 목록과 재현

```
exp/public_eval_20261231/p1c_rules/
  rule_freeze.json                 규칙 동결 시각·scanner.py SHA-256·base 커밋
  dev_calibration_p1c.py           개발 코퍼스(40개) 스캔·검증(96/96, 77/77, FP 16/17 해소) → occurrences_dev_p1c.json, results_dev_p1c.json, dev_p1c_checks.json
  01_collect_validation2.py        검증 코퍼스 수집(검색·확장 질의·코드검색 폴백·필터·대체 기록) → manifest.json, raw/
  02_clone_validation2.py          shallow clone 20개(413 시 codeload 폴백) → clones_validation2.json
  03_scan_validation2.py           파일 선별·임시 픽스처 복사·확장 스캐너 실행(재개 가능) → results_validation2.json, occurrences_validation2.json, files_scanned_validation2.json, _scan_log_validation2.txt
  04_sample_precision_validation2.py  seed 20261231 정밀도 표본 100 + 검수 시트
  05_sample_recall_validation2.py     키워드 풀 564·표본 파일 100 + 검수 시트
  06_finalize_validation2.py          판정 병합·지표(Wilson CI)·결과 → results.json
  precision_verdicts_validation2.json / recall_verdicts_validation2.json   표본별 판정(검수 원본)
  precision_sample_validation2.{json,csv}, recall_sample_validation2.{json,csv}
  precision_review_sheet_validation2.md, recall_review_sheet_validation2.md
  results.json                     최종 집계(모든 인용 숫자의 출처)
  results_validation2.json, occurrences_validation2.json, files_scanned_validation2.json, _scan_log_validation2.txt
  manifest.json                    질의·필터·후보·선정·대체 사유·검색 시각·제외 40개
  clones_validation2.json          저장소별 URL·HEAD SHA·커밋 날짜·clone 방식
  raw/                             gh 검색 원시 출력(저장소 3건, 코드 검색 5건, Java 메타데이터)
```

재현(작업 트리 `/workspace/wt/e4p1`, 브랜치 `exp/e4-p1c-rule-expansion-2`; 원본 저장소는 커밋하지 않고 `/workspace/.e4p1_public_eval/p1c_repos/`에 둔다):
```
cd exp/public_eval_20261231/p1c_rules
python3 dev_calibration_p1c.py      # 개발 코퍼스 40개, 약 7분(중간 재개 가능)
python3 01_collect_validation2.py && python3 02_clone_validation2.py
python3 03_scan_validation2.py      # 20개 저장소, 약 4분
python3 04_sample_precision_validation2.py && python3 05_sample_recall_validation2.py
python3 06_finalize_validation2.py  # 커밋된 *_verdicts_validation2.json을 병합
```
(04/05는 시트를 다시 만들고, 06은 사람이 작성한 판정 파일을 병합한다. 새 검수를 하려면 `*_verdicts_validation2.json`을 갱신.)
