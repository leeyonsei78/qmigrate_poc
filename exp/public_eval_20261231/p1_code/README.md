# E4-P1 — Q-Migrate Stage-1 스캐너 공개 코드 실측 (2026-12-31)

프로토콜: `documents/qmigrate_public_eval_protocol_20261231.md` (E4-P1 절, 사전 고정 지표).
이 문서의 모든 숫자는 `results.json`(=`exp/public_eval_20261231/p1_code/results.json`)에서만 인용했다.
스캐너는 수정하지 않았다: `poc/src/scanner.py` version 0.2.0, SHA-256 `b3b9477d2df65c3d6f2d352310eeff303d05ea27f9e92c578d98d52c0a29fb9c`, worktree HEAD `6e1a36cfb08ea7bcdb22e946881021d1a5c5dcb6` (rules/RULES 무변경).

## 결론 요약

| 지표 | 실측 | 프로토콜 참고 기준 | 판정 |
|---|---:|---:|---|
| 표본 저장소 | 20개 (Python 10, Java 10) | 20개 | 충족 |
| 스캔 파일 | 12,718개 / 116,925,820 bytes (116.9 MB) | — | — |
| findings(occurrence) | **175건** (컴포넌트 74개, 10/20 저장소) | — | — |
| **정밀도(primary)** | **78.0%** (TP 78 / FP 22, 표본 100/175, Wilson 95% CI 68.9–85.0%) | ≥ 85% | **미달** |
| **재현율(primary)** | **0.0%** (검출 0 / 대상 사용 96, 표본 파일 100, Wilson 95% CI 0–3.85%) | ≥ 70% | **미달** |
| 정밀도(민감도 Run A) | 43.0% (TP 43 / FP 57, 표본 100/383) | — | 참고 |
| 스캔 시간 합계 | 25.771 s (copy 5.814 s 별도) | — | — |
| 읽기 실패 / 스캐너 스킵 / 스캔 오류 | 0 / 0 / 0 | — | — |

**해석**: 사전 고정 기준(정밀도 ≥85%, 재현율 ≥70%)을 둘 다 충족하지 못했다. 스캐너는 합성 픽스처 문법에 맞춘 좁은 정규식 규칙이라 실제 공개 코드에서 (1) 검출되는 것은 사실상 R02(ECDSA-P256)의 `SECP256R1`/`secp256r1` 문자열 매칭뿐이고, 그중 상당수가 주석·Javadoc·상수 데이터표에서 나오는 오탐이며(정밀도 78%), (2) 실제 레거시 사용(Java `Cipher.getInstance("AES/CBC/...")`, `MessageDigest.getInstance("SHA1")`, 상수로 전달된 `RSA/ECB/PKCS1Padding`, PBE/알고리즘 이름맵, OID, pycryptodome `MODE_CBC`, RsaCtfTool `RSA.construct` 등)은 100개 표본 파일의 96개 사용 지점 중 하나도 잡지 못했다(재현율 0%).

부수 결과: 파일 선별에서 경로 구성요소(`test`, `tests` 등)만 제외하고 테스트 파일명(`*_test.py`, `SelfTest/`, `*Test.java` 등)을 제외하지 않은 Run A에서는 383건 중 208건(54%)이 229개 테스트 파일에서 나와 정밀도가 43%로 떨어졌다. 프로토콜의 "테스트 파일 제외"를 충실히 구현한 **primary**를 주 결과로 삼고 Run A를 민감도로 병기한다(아래 '변경 기록' 참조).

---

## 1. 코퍼스 수집 (사전 규칙 + 기록된 변경)

### 검색 질의
| 그룹 | 프로토콜 질의 | 실제 실행 | 원시 결과 |
|---|---|---|---|
| Python | `language:python cryptography stars:>=500`, stars 정렬, 라이선스 있음, 최근 1년 push | `gh search repos cryptography language:python stars:>=500 pushed:>=2025-12-31 --sort stars --order desc --limit 100 --json ...` | `raw/search_python.json` 25개 후보 |
| Java | `language:java "javax.crypto" stars:>=200`, stars 정렬, 라이선스 있음, 최근 1년 push | `gh search repos 'javax.crypto in:readme' language:java stars:>=200 pushed:>=2025-12-31 --sort stars --order desc --limit 100 --json ...` | `raw/search_java_inreadme.json` 12개 후보 |

- "최근 1년 내 push"는 2026-12-31 기준 `pushed:>=2025-12-31`로 고정했다.
- **변경 기록 1 (Java 질의)**: 리터럴 프로토콜 질의 `javax.crypto language:java stars:>=200`는 GitHub 저장소 검색 API에서 **0건**이었다(`raw/search_java_api_empty.txt`). `gh search repos`는 이름·설명·토픽(+`in:readme`일 때 README)만 검색하고 **소스 코드 본문을 검색하지 않기 때문**이다. 대안으로 `gh search code javax.crypto --language=java`를 조사했으나 100건 결과가 61개 저장소에 흩어져 있고 legacy 코드 검색은 stars/라이선스 필터를 지원하지 않아(`raw/search_code_java_javaxcrypto.json`, 프로브로만 기록) 선정에 쓸 수 없었다. 그래서 같은 키워드를 README에서 요구하는 `javax.crypto in:readme` 질의로 실행했다(12개 후보).
- 필터: `license` 필드가 비어 있지 않을 것(`gh search repos`는 라이선스가 없으면 `{'key': '', ...}`를 반환), `pushedAt >= 2025-12-31`, archived 아님, fork 아님. stars 내림차순 상위 10개 선정.
- 탈락(후보 중): Python `epsylon/ufonet`(stars 2,567, 라이선스 없음); Java `ynsmroztas/AndroHunter`(476, 라이선스 없음), `licel/jcardsim`(280, 라이선스 없음). 그 밖의 상위 후보는 채택 인원(10개) 초과로 선택 대상에서 제외. 전체 후보·사유는 `manifest.json`의 `candidates`.
- 라이선스 표기는 GitHub 검색 결과를 그대로 기록했다: `other`(GitHub가 라이선스 파일은 감지했으나 SPDX 식별 불가, 예: `pyca/cryptography`, `Legrandin/pycryptodome`, `markqvist/Reticulum`, `ilscipio/scipio-erp`, `crypto101/book`). 대체 선정은 하지 않았다(규칙에 없음).

### 선정 20개 저장소 (shallow clone, HEAD commit은 `clones.json`·`results.json`)
| repo | lang | stars | license | commit | files | bytes | occ | comp | copy s | scan s |
|---|---|---:|---|---|---:|---:|---:|---:|---:|---:|
| OpenMined/PySyft | python | 10071 | apache-2.0 | `516e3a4f5fc7` | 384 | 2187895 | 0 | 0 | 0.021 | 0.444 |
| markqvist/Reticulum | python | 7981 | other | `88bbf939a8e2` | 94 | 2855211 | 8 | 1 | 0.009 | 0.433 |
| pyca/cryptography | python | 7908 | other | `9f5ed3c26ed0` | 114 | 551427 | 19 | 7 | 0.006 | 0.129 |
| RsaCtfTool/RsaCtfTool | python | 7275 | mit | `0f7bb57fdde4` | 97 | 417905 | 0 | 0 | 0.005 | 0.084 |
| crypto101/book | python | 3780 | other | `fdd5dbbb02eb` | 5 | 26818 | 0 | 0 | 0.001 | 0.006 |
| Legrandin/pycryptodome | python | 3309 | other | `1ad33f524904` | 138 | 1594094 | 1 | 1 | 0.01 | 0.311 |
| MetapriseAI/OrgKernel | python | 2601 | apache-2.0 | `b5a92dc25338` | 14 | 155257 | 0 | 0 | 0.001 | 0.031 |
| jvdsn/crypto-attacks | python | 1303 | mit | `d42a3df980bf` | 98 | 241368 | 0 | 0 | 0.005 | 0.054 |
| tlsfuzzer/python-ecdsa | python | 975 | other | `71e3fc7240cf` | 20 | 364522 | 0 | 0 | 0.001 | 0.078 |
| google/paranoid_crypto | python | 947 | apache-2.0 | `d0d9a95e9469` | 45 | 961909 | 33 | 7 | 0.004 | 0.13 |
| jwtk/jjwt | java | 11146 | apache-2.0 | `fb71496164c7` | 406 | 1772360 | 3 | 3 | 0.022 | 0.338 |
| baomidou/dynamic-datasource | java | 5191 | apache-2.0 | `23904d5585e4` | 131 | 559013 | 2 | 1 | 0.009 | 0.117 |
| bcgit/bc-java | java | 2726 | mit | `dbd56aeacc73` | 6368 | 36826074 | 91 | 39 | 5.151 | 12.223 |
| hierynomus/sshj | java | 2680 | apache-2.0 | `e2cfc0bc03b2` | 293 | 1194211 | 7 | 7 | 0.013 | 0.249 |
| apache/ofbiz-framework | java | 1194 | apache-2.0 | `a11e1dda2e9d` | 863 | 9302244 | 0 | 0 | 0.049 | 1.619 |
| nats-io/nats.java | java | 694 | apache-2.0 | `9e0cd09c00c4` | 266 | 2015169 | 1 | 1 | 0.012 | 0.398 |
| jdereg/java-util | java | 446 | apache-2.0 | `1ed02d27d84c` | 185 | 3540854 | 0 | 0 | 0.009 | 0.621 |
| ilscipio/scipio-erp | java | 374 | other | `48fe0957aff8` | 3062 | 51656092 | 0 | 0 | 0.478 | 8.356 |
| corretto/amazon-corretto-crypto-provider | java | 275 | apache-2.0 | `593200d59168` | 132 | 683329 | 10 | 7 | 0.007 | 0.145 |
| martinkasa/capacitor-secure-storage-plugin | java | 217 | mit | `2a6d70dbc521` | 3 | 20068 | 0 | 0 | 0.001 | 0.005 |

- 선정 20개 모두 clone 성공(실패 0). `git clone --quiet --depth 1 --single-branch <url>.git`, 기본 브랜치 HEAD.
- `pyca/cryptography`는 사전 속도 확인 때 이미 clone해 둔 체크아웃을 재사용해 `clones.json`에 `clone_seconds`가 없다(초기 수동 clone 약 7 s). clone 총 소요는 `clones.json`의 `clone_seconds` 합(약 51 s, 병렬 4).
- 원본 저장소는 커밋하지 않는다. 커밋 밖 경로: `/workspace/.e4p1_public_eval/repos/`.

## 2. 파일 선별 규칙

| 규칙 | 실행 정의 | 결과 |
|---|---|---|
| **primary** (주 결과) | 확장자 `.py`(Python 그룹) / `.java`(Java 그룹). 아래 디렉터리 구성요소(대소문자 무시) 제외: `test, tests, testing, selftest, selftests, vendor, third_party, node_modules, examples, docs, generated`. 추가로 표준 테스트 파일명 제외 — Python `test_*.py`, `*_test.py`, `conftest.py`; Java `Test*.java`, `*Test.java`, `*Tests.java`, `*IT.java`. `.git` 제외. | 12,718 파일 / 116,925,820 bytes (제외 4,213개) |
| **runA** (민감도) | 디렉터리 구성요소만 `test, tests, vendor, third_party, node_modules, examples, docs, generated` 제외(프로토콜 괄호 안 목록 그대로). 테스트 파일명 규칙 없음. | 12,947 파일 / 120,493,646 bytes (제외 3,984개) |

- **변경 기록 2 (테스트 파일 제외 구현)**: 프로토콜은 "벤더·테스트 파일(`test`, `tests`, ...) 제외"라고만 적었다. 처음에는 괄호 안 디렉터리 이름만으로 제외(Run A)했으나, Run A의 383 findings 중 208건(54%)이 `paranoid_crypto/*_test.py`, `pycryptodome/SelfTest/`, `python-ecdsa/test_keys.py` 같은 **테스트 파일명**에서 나와 정밀도를 지배했다(46/100 표본). "테스트 파일 제외"의 취지에 맞게 테스트 파일명 규칙·SelfTest류 디렉터리까지 제외한 primary를 주 결과로 채택하고, Run A도 숨기지 않고 민감도로 병기한다. 두 실행의 스크립트·결과·표본·판정은 모두 커밋했다.
- 비UTF-8 파일: 스캐너는 `path.read_text(encoding="utf-8")`로 엄격히 읽고 예외 처리가 없어 **한 파일만 UTF-8이 아니어도 저장소 전체 스캔이 중단된다**. 하네스가 파일별로 UTF-8 디코딩을 먼저 검사해 실패 파일은 복사하지 않고 `read_failures`에 기록하게 했다 → **0건**. 스캐너 자체의 이 취약점(파일 형식 문제로 스캔 실패)은 한계 절에 적는다.
- 스캐너가 자체적으로 건너뛰는 파일(`SKIP_FILES`의 `generate_fixtures.py`/`ground_truth.json`/`README.md`, 경로에 `keys`/`__pycache__` 포함)은 `copied_but_not_scanned`로 기록 → **0건**.

## 3. 스캔 실행

- 픽스처 임시 트리: `<tmp>/legacy_code/<owner>__<name>/<저장소 상대경로>` (복사 후 스캔, 스캔 뒤 삭제).
- 호출: `scan_fixtures(tmp, application_name="e4p1-<owner>__<name>", include_extended_languages=(group == "java"))` — Python 그룹 False, Java 그룹 True. `scanner.py`·`RULES` 무수정.
- 실행 스크립트: `03_scan.py primary`, `03_scan.py runA` (실행 로그 `_scan_log_primary.txt`, `_scan_log_runA.txt`).
- 시간: primary 스캔 25.771 s(복사 5.814 s), runA 27.599 s(복사 7.599 s). 가장 큰 bc-java(6,368 파일, 36.8 MB)가 12.223 s, scipio-erp(3,062 파일, 51.7 MB)가 8.356 s.

## 4. 결과 — 검출 수 (primary)

전체: **175 occurrences / 74 components**, 20개 중 10개 저장소에 검출. 양자취약 152건, 고전취약 23건.

| rule | algorithm | occurrences | components | 검출 저장소 수 |
|---|---|---:|---:|---:|
| QMIG-R02 | ECDSA-P256 | 148 | 63 | 7 |
| QMIG-R04 | SHA-1 | 15 | 8 | 4 |
| QMIG-R03 | AES-128-CBC | 8 | 1 | 1 |
| QMIG-R01 | RSA-2048 | 2 | 1 | 1 |
| QMIG-R08 | RSA (legacy API) | 2 | 1 | 1 |
| QMIG-R05 | MD5 | 0 | 0 | 0 |
| QMIG-R06 | TLS-ECDHE-RSA-AES128-CBC-SHA | 0 | 0 | 0 |
| QMIG-R07 | TLS-RSA-AES128-CBC-SHA256 | 0 | 0 | 0 |
| QMIG-R09 | EC (legacy API) | 0 | 0 | 0 |
| QMIG-R10 | ECDSA (legacy API) | 0 | 0 | 0 |
| QMIG-R11 | AESManaged (.NET) | 0 | 0 | 0 |

- 검출이 0인 저장소(10개): PySyft, RsaCtfTool, crypto101/book, OrgKernel, crypto-attacks, python-ecdsa, apache/ofbiz-framework, jdereg/java-util, ilscipio/scipio-erp, capacitor-secure-storage-plugin.
- 검출이 몰리는 곳: bc-java 91건(컴포넌트 39), paranoid_crypto 33건(7), pyca/cryptography 19건(7), corretto 10건(7), Reticulum 8건(1), sshj 7건(7), jjwt 3건(3), dynamic-datasource 2건(1), pycryptodome 1건(1), nats.java 1건(1).
- findings가 R02에 84.6%(148/175) 쏠려 있다. R02 코드 패턴 `SECP256R1|secp256r1|ec\.SECP256R1\(`가 대소문자 구분 문자열 매칭이라 Java 상수·enum 이름·switch 라벨·주석·테스트 데이터표까지 모두 잡기 때문이다. Java 전용 규칙(R08·R09·R10)은 `Cipher.getInstance("RSA/ECB/...")`, `KeyPairGenerator.getInstance("EC")`, `Signature.getInstance("SHA256withECDSA")` 리터럴만 매칭해 실제 저장소에서는 R08 2건(dynamic-datasource `CryptoUtils.java:176`, `Cipher.getInstance("RSA/ECB/PKCS1Padding")`) 외에 R09·R10은 0건이었다.

## 5. 정밀도 (seed 20261231)

- 모집단 = occurrence 전체 175건(파일:라인:규칙). `random.Random(20261231).sample(range(175), 100)` → 표본 100건. 각 표본의 소스 ±3줄 맥락을 검수(`precision_review_sheet_primary.md`, 판정 `precision_sample_primary.json`/`.csv`).
- **판정 기준**: TP = 그 줄이 실행 코드로서 규칙이 겨냥한 레거시 알고리즘/API를 실제로 사용·선택·구현(암호 연산, 키 생성/파싱, 커브/파라미터 정의, 알고리즘 식별자 매핑·레지스트리·분기 등); FP = 주석·Javadoc·docstring, 테스트 데이터, 파일명/메시지 문자열, 단순 상수 이름 목록·데이터표(암호 연산 없음), 규칙 패턴이 다른 알고리즘에 잘못 걸린 경우.
- **결과: TP 78 / FP 22 → precision 78.0% (Wilson 95% CI 68.9–85.0%).** 기준 85% 미달.
- FP 22건 분류: `constant_data_table` 11건(전부 paranoid_crypto `lcg_constants.py`의 `SECP256R1_*` 상수 키/`'curve': CURVE_SECP256R1` 데이터표), `comment_doc` 9건(주석·Javadoc·docstring의 `secp256r1` 언급), `rule_false_match` 2건(pyca/cryptography `backend.py`의 `_fips_rsa_min_key_size = 2048`·`_fips_dh_min_key_size = 2048` — R01 `key_size\s*=\s*2048`이 RSA 키 생성이 아닌 FIPS 정책 상수, 특히 DH 키 크기에 걸림).
- 규칙별 표본(정확도는 규칙별 표본이 적어 참고용): R02 TP 62 / FP 20, R04 TP 11 / FP 0, R03 TP 5 / FP 0, R01 TP 0 / FP 2.

### 민감도: Run A (경로 구성요소만 제외) — 같은 절차
- 모집단 383건 → 표본 100건. **TP 43 / FP 57 → precision 43.0% (Wilson 95% CI 33.7–52.8%).**
- FP 57건: `test_file` 46건(`paranoid_crypto/*_test.py`의 테스트 데이터 `CURVE_SECP256R1`, `pycryptodome/SelfTest/`, `python-ecdsa/test_keys.py`), `constant_data_table` 6건, `comment_doc` 4건, `rule_false_match` 1건(DH 키 크기).
- 참고(탐색적): Run A의 같은 100표본에서 테스트 파일 FP 46건만 빼면 43/54 = 79.6% — 테스트 파일을 제외한 primary의 78.0%와 일관된다.

## 6. 재현율 (seed 20261231, primary 코퍼스)

- **파일 풀**: primary 코퍼스 12,718개 파일 중 광범위 키워드 정규식(`recall_sample_primary.json`의 `keyword_regex`: `hashlib`, `RSA/rsa`, `Cipher`, `MessageDigest`, `KeyPairGenerator`, `AES/Aes`, `SHA-1/SHA1/sha1`, `MD5/md5/Md5`, `CBC/MODE_CBC`, `ECDSA/ecdsa`, `secp256r1/SECP256R1/SECP256r1`, `P-256/plain prime256v1`, `ECGenParameterSpec`, `KeyAgreement`, `Signature.getInstance`, `getInstance("EC|RSA|AES|DES|DESede|3DES|RC4|Blowfish")`)에 걸린 **1,587개 파일**. 저장소별 분포는 bc-java 1,139개(71.8%)로 쏠려 있다.
- `random.Random(20261231).sample(pool, 100)` → **표본 파일 100개**(bc-java 68, pycryptodome 9, crypto-attacks 3, ofbiz 3, RsaCtfTool 3, corretto 3, sshj 2, pyca/cryptography 2, 나머지 7개 저장소 각 1).
- **검수 방법**: 표본 각 파일의 키워드 일치 줄 전부(100파일 합계 746줄)와 ±2줄 맥락을 `recall_review_sheet_primary.md`로 만들어 줄별로 판정. 키워드 일치 줄을 후보로 삼아 "스캐너 규칙이 잡아야 할 레거시 알고리즘 사용"을 열거했다(키워드에 걸리지 않은 줄은 열거 대상에서 제외 — 한계 참조).
- **사용 지점(usage site) 정의**: 실행 코드 한 줄이 스캐너 규칙표가 대상으로 삼는 레거시 알고리즘(RSA, ECDSA/EC, AES-CBC, SHA-1, MD5)을 운영적으로 선택·호출·등록·매핑한 곳. 구체적으로는 ① 레거시 알고리즘을 지정하는 암호 API 호출·파라미터(예: `MessageDigest.getInstance("SHA1")`, `Cipher.getInstance(RSA_ECB_PKCS1_PADDING)`, `crypto.createDigest(CryptoHashAlgorithm.sha1)`, `ciphermod.new(..., MODE_CBC, ...)`, `KeyPairGenerator.getInstance(KEY_ALGORITHM_RSA, ...)`, `RSA.construct(...)`, `new ECKeyPairGenerator()`), ② 변환 문자열·알고리즘 이름 문자열의 등록/맵 항목(예: `"AES/CBC/PKCS7Padding"`, `"RSA/ECB/PKCS1Padding"`, `"SHA1WITHECDSA"`, `"HMACSHA1"`, `"PBKDF2WITHHMACSHA1"`, PBE `super("PBEwithSHA1and...", SHA1, ...)`), ③ 알고리즘 식별자(OID·enum 상수)의 연산적 분기·AlgorithmIdentifier 구성. 제외: 주석/Javadoc/docstring, import/package, 키워드를 포함한 식별자·클래스·변수 이름(예: `MessageImprintDigest`, `MLDSAKeyPairGenerator`), 오류 메시지, 변수 알고리즘을 그대로 넘기는 제네릭 래퍼(`Cipher.getInstance(algorithm)`), 좌변 상수 정의·enum 상수 정의(`md5 = 1`, `MODE_CBC = 2`), 단순 속성표(해시 길이·보안강도 표), 스코프 밖 알고리즘(AES-CCM/KWP/XTS/CTR/GCM, CFB, Camellia, XTEA/TEA/CAST6/GOST, DH, ChaCha20, X25519/X448, Ed25519, ML-KEM/ML-DSA/LMS/HSS/SNOVA 등).
- **결과: 표본 100개 파일 중 21개 파일에서 사용 지점 96개를 열거, 그중 스캐너 검출 0개 → 재현율 0.0% (0/96, Wilson 95% CI 0–3.85%).** 기준 70% 크게 미달.
- 가족별: SHA-1 29개(검출 0), AES-CBC 22(0), RSA 16(0), ECDSA 14(0), MD5 9(0), EC 6(0).
- 미검출 분류: **규칙 누락(rule gap) 96건 / 파일 형식 문제 0건** (표본 파일은 모두 UTF-8이고 스캔되었으므로 형식 문제는 0; 스캐너가 스스로 건너뛴 파일도 0). 규칙 누락의 주된 유형:
  - Java에 AES-CBC 변환 문자열 규칙 없음(R03 코드 패턴은 Python `modes.CBC(`뿐) — 15건 + PBE의 `...AES-CBC...` 3건 + AesCbcSpi의 `"CBC"` 모드 검사 1건 등
  - Java SHA-1/MD5 규칙이 `MessageDigest.getInstance("SHA-1")`·`hashlib.md5(` 같은 리터럴 호출만 매칭 — `"SHA1"`(하이픈 없음), `SHA1Digest()`, `MD5Digest()`, PBE/알고리즘 이름맵, OID, `PBKDF2WITHHMACSHA1` 미검출
  - Java RSA 키 생성·키 변환 규칙 없음(R01은 Python `key_size=2048`, R08은 `Cipher.getInstance("RSA/ECB/..."` 리터럴만) — `KeyPairGenerator.getInstance("RSA", ...)`, `implGeneratePrivate("RSA", ...)`, 상수로 넘긴 `Cipher.getInstance(RSA_ECB_PKCS1_PADDING)` 4건, `helper.createCipher("RSA/NONE/...")`, 맵 항목 `"RSA/ECB/PKCS1Padding"`
  - Python 쪽: RsaCtfTool `RSA.construct((n, e))` 3건(R01은 `key_size=2048`뿐), pycryptodome `MODE_CBC` 2건(`modes.CBC(`만), pycryptodome 해시 이름 팩토리 `SHA1` 분기 1건
  - EC: `"P-256"`/`ECKeyPairGenerator` 미검출(R02는 `SECP256R1` 계열 철자만)
- 표본 100개 파일 중 스캐너 finding이 나온 파일은 1개(`paranoid_crypto/ec_single_checks.py`)뿐이었고 2건 모두 docstring의 `secp256r1` 언급(R02)으로 FP였다. 코퍼스 전체로는 71개 파일이 finding을 보유(모두 키워드 풀에 속함)하지만 시드 20261231 표본에는 그 1개 파일만 뽑혔다(기대값 약 4.5개; 표본 추출의 우연).
- 참고: 스캐너가 코퍼스 전체에서 낸 175 occurrence 중 정밀도 표본 기준 TP 비율(78%)을 적용하면 약 136건이 실제 사용 위치로 추정되지만, 12,718개 파일 중 71개 파일(0.56%)에만 존재한다. 즉 코퍼스 전역에서도 파일 수 기준 커버리지는 매우 낮다(추정치, 실측 아님).

## 7. 실패·제외·누락

- clone 실패 0/20, 스캔 오류 0/20, UTF-8 읽기 실패 0건, 스캐너 스킵 0건.
- 파일 선별 제외(primary 4,213개, runA 3,984개)는 규칙에 따른 의도적 제외. primary에서 테스트 파일명 규칙으로 추가 제외된 파일은 229개.
- 검색 후보 탈락: 라이선스 없음 3개(`epsylon/ufonet`, `ynsmroztas/AndroHunter`, `licel/jcardsim`), 그 외는 상위 10개 밖.
- 프로토콜의 성공 참고 기준을 충족하지 못했다. 이를 결과로 뒤집지 않도록 그대로 보고한다.

## 8. 한계

- **단일 검수자**: 정밀도·재현율 판정 모두 작성자 보조 1인이 수행, 검수자 간 일치도 없음. 판정 기준을 위에 문서화했고 표본별 한 줄 사유를 남겼다.
- **정밀도 표본 쏠림**: 모집단 175건 중 R02가 148건(85%)이라 표본 100건도 R02가 82건. R01·R03·R04·R08의 규칙별 정밀도는 표본 수가 적어(각 1~11건) 불확실하다. 또한 R02 판정은 "실행 코드의 기능적 P-256 참조(enum·레지스트리·상수 포함)"를 TP로 본 다소 관대한 기준이며, "실제 암호 연산 호출만 TP"로 좁히면 정밀도는 더 낮아진다.
- **재현율 표본의 키워드 의존**: 사용 지점은 광범위 키워드에 걸린 줄에서만 열거했다. 키워드가 없는 형태(예: `ECDH`만 있는 줄, `calculateSHA1Hash`처럼 키워드 경계가 안 맞는 메서드명)는 열거에서 빠질 수 있어 재현율 분모가 누락될 수 있다. 사용 지점 정의(상수·이름맵·OID 포함)는 해석이 들어가며, 더 좁게 정의하면 재현율은 여전히 0%대(분모만 감소), 더 넓게 잡으면 더 낮아진다.
- **표본 수와 우연**: 0/96의 95% 상한은 3.85%로 추정치의 불확실성이 크다. 표본 파일 100개 중 finding 보유 파일은 1개(기대 4.5개)뿐이었고 그마저 FP였다.
- **코퍼스 대표성**: stars 상위 정렬이라 암호 라이브러리(bc-java 6,368파일, pycryptodome, pyca/cryptography, paranoid_crypto 등)가 다수를 차지한다. 재현율 파일 풀의 72%가 bc-java다. 애플리케이션 코드 중심 코퍼스라면 결과가 달라질 수 있다.
- **테스트 제외 규칙의 해석**: primary의 테스트 파일명 패턴(`Test*.java` 등)은 보수적으로 넓게 잡은 것이라 `TestUtil.java` 같은 비테스트 유틸 1개도 제외됐다. Run A와 primary 두 결과를 모두 남겼다.
- **스캐너의 파일 처리**: 스캐너는 UTF-8 디코딩 예외를 처리하지 않는다(비UTF-8 파일 1개면 저장소 전체 스캔 중단). 이번 코퍼스에는 해당 파일이 없어(0건) 드러나지 않았지만 실사용 시 파일 형식 문제로 재현율이 0이 될 수 있다.
- **언어 범위**: Java는 `include_extended_languages=True`로 `.java`(+`.cs` 경로가 있으나 코퍼스엔 없음)만; Python은 `.py`만. `.kt`/`.scala`/`.js` 등은 처음부터 제외.

## 9. 파일 목록과 재현

```
exp/public_eval_20261231/p1_code/
  01_collect.py           검색 원시 JSON → 후보 평가·선정 (manifest.json)
  02_clone.py             shallow clone 20개 + HEAD SHA (clones.json)  [기본 경로 /workspace/.e4p1_public_eval/repos]
  03_scan.py primary|runA 파일 선별·픽스처 복사·scan_fixtures 실행 (results_<tag>.json, occurrences_<tag>.json, files_scanned_<tag>.json)
  04_sample_precision.py <tag>  시드 20261231 정밀도 표본 추출 + 검수 시트 생성
  05_sample_recall.py primary   키워드 풀·재현율 파일 표본 추출 + 검수 시트 생성
  06_finalize.py          판정 병합·지표 계산 → results.json (최종 집계)
  precision_verdicts_primary.json / precision_verdicts_runA.json   표본별 TP/FP·사유(검수 원본)
  recall_verdicts_primary.json                                     파일별 사용 지점·미검출 사유(검수 원본)
  precision_sample_primary.{json,csv}, precision_sample_runA.{json,csv}
  recall_sample_primary.{json,csv}
  precision_review_sheet_{primary,runA}.md, recall_review_sheet_primary.md   검수용 시트(±3줄/±2줄 맥락)
  results.json            최종 집계(모든 인용 숫자의 출처)
  results_primary.json, results_runA.json, occurrences_*.json, files_scanned_*.json, _scan_log_*.txt
  manifest.json           질의·필터·후보 25+12개와 채택/탈락 사유·선정 목록
  clones.json             저장소별 URL·HEAD SHA·커밋 날짜·clone 시간
  raw/                    gh search 원시 출력(JSON·빈 결과 증거·코드검색 프로브)
```

재현(작업 트리 `/workspace/wt/e4p1`, 브랜치 `exp/e4-p1-public-code`):
```
cd exp/public_eval_20261231/p1_code
python3 01_collect.py && python3 02_clone.py
python3 03_scan.py primary && python3 03_scan.py runA
python3 04_sample_precision.py primary && python3 04_sample_precision.py runA
python3 05_sample_recall.py primary
python3 06_finalize.py
```
(04/05는 검수 시트를 다시 만들고, 06은 이미 커밋된 판정 파일을 병합한다. 새 검수를 하려면 `*_verdicts_*.json`을 갱신.)

## 변경 기록 (프로토콜 대비)

1. **Java 검색 질의**: `language:java "javax.crypto" stars:>=200`(repo search 0건 — 코드 본문 미검색) → `javax.crypto in:readme language:java stars:>=200 pushed:>=2025-12-31`. Python 질의는 프로토콜 문구 그대로 실행하고 `pushed:>=2025-12-31`만 명시적으로 붙였다.
2. **테스트 파일 제외 구현(primary vs Run A)**: 디렉터리 구성요소만 제외한 Run A(12,947파일, 383 findings, 정밀도 43%)와 테스트 파일명 규칙까지 제외한 primary(12,718파일, 175 findings, 정밀도 78%)를 둘 다 산출하고 primary를 주 결과로 삼았다. 변경 사유: Run A findings의 54%가 테스트 파일명에서 나와 프로토콜의 "테스트 파일 제외" 취지가 구현되지 않았기 때문.
3. **비UTF-8 파일 처리**: 스캐너가 예외로 전체 스캔을 중단하므로 하네스가 사전 검사해 `read_failures`에 기록하고 제외(0건).
4. **재현율 usage 단위**: "스캐너 규칙이 잡아야 할 레거시 알고리즘 사용"을 줄 단위 사용 지점으로 정의하고 상세 기준을 위 6절에 고정했다. 파일 형식 문제 0건, 미검출 전부 규칙 누락.
