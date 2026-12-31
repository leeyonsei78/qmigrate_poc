# E4-P1e held-out v2 평가 — 동결된 P1e 스캐너(확장 규칙 + 범용 FP 가드)의 새 공개 저장소 1회 검증 (2026-12-31)

프로토콜: `holdout_v2_protocol.md` (사전 등록) · 스캐너: `poc/src/scanner.py` 확장 규칙 v3 + P1e 가드 `e4-p1e-v1`, `include_extended_rules=True, include_p1e_guards=True`, SHA-256 `e24fbbab685bcbb4ae7a22a2cc51b87c914c3ceae1a370a1e98f43573486b48f` **동결(무수정)**

## 0. 결론 요약 (한 눈에)

| 실험 | 정밀도 (Wilson 95% CI) | 재현율 (Wilson 95% CI) | 사전 기준 (≥85% / ≥70%) 판정 |
|---|---|---|---|
| E4-P1c 외부검증 (20 repo, 기본 확장규칙 v2) | 63.0% (63/100) · CI 53.2–71.8% | 51.9% (96/185) · CI 44.7–59.0% | — |
| E4-P1d held-out (16 repo, 확장규칙 v3) | 81.0% (81/100) · CI 72.2–87.5% | 80.4% (78/97) · CI 71.4–87.1% | — |
| E4-P1e in-sample (같은 P1d held-out 16 repo, 확장규칙+P1e 가드 — 라벨 설계에 사용) | 100.0% (81/81) · CI 95.5–100.0% | 80.4% (78/97) · CI 71.4–87.1% | — |
| **E4-P1e held-out v2 (이번, 새 16 repo)** | **70.0% (70/100) · Wilson 95% CI 60.4–78.1%** | **62.3% (33/53) · Wilson 95% CI 48.8–74.1%** | 정밀도 미달 / 재현율 미달 |

- **이번 held-out v2 판정: 정밀도 기준 미달 (≥85%), 재현율 기준 미달 (≥70%)** — 사전에 정한 기준을 그대로 적용했고 결과를 보고 기준을 바꾸지 않았다.
- 규칙·가드·필터·스캐너 소스는 수정하지 않았고, 판정은 스캐너 탐지 대조 전에 봉인(`precision_verdicts_holdout_v2_blind.json`, `recall_verdicts_holdout_v2_blind.json`; 봉인 해시를 `results_holdout_v2.json`에서 재검증).
- 결정적 요약 SHA-256: **`d8a1e9764865832a2782dfab37aea1fb8402908d07483b93e34207b5bf24e2ca`**
- 코퍼스 비겹침 확인: 선택 16개 저장소의 저장소명·소유자(org) 겹침 각각 0건 / 0건 (기존 76개 대비).

## 1. held-out v2 코퍼스 (새 저장소, 기존 76개와 저장소·소유자·파일 비겹침)

선택 규칙은 `holdout_v2_protocol.md` §2에 사전 등록: Python 8 + Java 8, 소유자(org) 단위까지 이전 E4-P1/P1b/P1c/P1d held-out 76개 저장소와 비겹침, 고정 커밋 SHA, 파일·바이트 상한(사전), 테스트/벡터·암호 라이브러리 구현체·메타도구 제외(사유 기록).

| lang | repo | stars | license | commit | in-scope files | bytes | scanned | P1e 경로제외 | P1e 억제 | occurrences |
|---|---|---:|---|---|---:|---:|---:|---:|---:|---:|
| python | darnitdevorg/darnit | 108 | apache-2.0 | `cb02e77af81e` | 210 | 2,672,797 | 210 | 0 | 0 | 1 |
| python | HathorNetwork/hathor-core | 92 | apache-2.0 | `4c66c73c428f` | 765 | 3,777,135 | 704 | 0 | 0 | 23 |
| python | Hamidooh/witness-vault | 84 | mit | `825f6f3243ab` | 5 | 41,846 | 5 | 0 | 0 | 0 |
| python | Sega757/Chronos-V3-the-Architecture-of-Conjunctive-Transparency-C-T- | 84 | mit | `c1cff33ee9ec` | 24 | 78,251 | 24 | 0 | 0 | 0 |
| python | Aryan-20-04/mdrap | 81 | mit | `19ea1b3fd8ad` | 241 | 4,182,667 | 240 | 0 | 0 | 0 |
| python | Kyros-494/kyros-ai | 60 | apache-2.0 | `4a632184edd9` | 80 | 578,649 | 80 | 0 | 0 | 0 |
| python | SimpleLegal/pocket_protector | 56 | apache-2.0 | `7d7c8fd29a98` | 6 | 37,879 | 6 | 0 | 0 | 0 |
| python | c0r0n3r/cryptolyzer | 55 | mpl-2.0 | `989e1ff62e57` | 85 | 841,061 | 85 | 0 | 0 | 59 |
| java | mhoeher/opentodolist | 283 | gpl-3.0 | `385572e45439` | 5 | 17,394 | 5 | 0 | 0 | 3 |
| java | inspectIT/inspectit-ocelot | 222 | apache-2.0 | `642470a05f2f` | 541 | 1,853,866 | 531 | 0 | 0 | 2 |
| java | GravitLauncher/Launcher | 162 | gpl-3.0 | `71cc94e4e44a` | 537 | 1,571,776 | 537 | 0 | 0 | 28 |
| java | pgcodekeeper/pgcodekeeper | 148 | apache-2.0 | `f2c59bc2da79` | 268 | 1,461,868 | 260 | 0 | 0 | 1 |
| java | neow3j/neow3j | 143 | apache-2.0 | `7ecdc013f3bd` | 429 | 1,822,626 | 418 | 0 | 0 | 9 |
| java | cojen/TuplDB | 128 | agpl-3.0 | `4da677d8922a` | 611 | 6,242,464 | 611 | 0 | 0 | 0 |
| java | toolgood/ToolGood.Algorithm | 115 | other | `78c19fa4e98c` | 760 | 2,580,947 | 760 | 0 | 4 | 69 |
| java | Peergos/web-ui | 112 | gpl-3.0 | `fdee2ac8fd95` | 25 | 269,278 | 9 | 0 | 0 | 0 |
| | **합계** | | | | **4,592** | **28,030,504** | **4,485** | **0** | **4** | **195** |

- 스캔 파일 4,485 (스캐너 스킵 107, P1e 경로 가드 제외 0), UTF-8 실패 0, 비정규 파일 0, 스캔 35.44s
- **P1e 가드 억제**: 경로 가드로 제외된 파일 0개, 라인 가드로 억제된 occurrence 4건 — `G2_clike_constructor_declaration` 4
- 대체(substitutions, 스캔 전 기록 6건): Horace-Maxwell/Horosa-Windows→mhoeher/opentodolist (pre-clone size screen (GitHub API size 564024 KiB > 307200 KiB, cf. E4-P1c aosp-android-jar exclusion): too large to checkout in the sandbox); bndtools/bnd→inspectIT/inspectit-ocelot (pre-clone size screen (GitHub API size 789300 KiB > 307200 KiB, cf. E4-P1c aosp-android-jar exclusion): too large to checkout in the sandbox); tsantalis/RefactoringMiner→GravitLauncher/Launcher (pre-clone size screen (GitHub API size 1195079 KiB > 307200 KiB, cf. E4-P1c aosp-android-jar exclusion): too large to checkout in the sandbox); gchq/stroom→pgcodekeeper/pgcodekeeper (pre-registered size cap exceeded before scanning: in_scope_files 8003 > 6000); mzmine/mzmine→neow3j/neow3j (pre-clone size screen (GitHub API size 900879 KiB > 307200 KiB, cf. E4-P1c aosp-android-jar exclusion): too large to checkout in the sandbox); atgreen/openldk→cojen/TuplDB (pre-registered size cap exceeded before scanning: in_scope_files 7548 > 6000)
- 별 수 하한 하향(사전 규칙, 클론 전): Python `[100, 75, 50]`(≥50부터 `--limit 300`으로 포화 창 확장), Java `[200, 175, 150, 125, 100]` — 상세는 `manifest.json`의 `queries`/`search_attempts`.
- 클론 전 수동 bias 검토 제외 18건(자동 키워드 규칙에 안 걸린 라이브러리 구현체·공격 도구·테스트 데이터·JDK 원본·튜토리얼 등) — 근거는 `manifest.json`의 `pre_clone_bias_review`.
- 규칙별 occurrence: QMIG-R01 0, QMIG-R02 3, QMIG-R03 0, QMIG-R04 41, QMIG-R05 57, QMIG-R06 0, QMIG-R07 0, QMIG-R08 23, QMIG-R09 9, QMIG-R10 45, QMIG-R11 0, QMIG-R12 17

## 2. 정밀도 (held-out v2, seed 20270201, 모집단 195건 중 100건)

- **TP 70 / FP 30 → 정밀도 70.0% (Wilson 95% CI 60.4–78.1%)**
- 판정 기준은 E4-P1c/P1d와 동일(TP=실제 레거시 알고리즘 사용/선택/등록/맵/구현, FP=주석·임포트·식별자/타입뿐인 줄·메시지/표시 문자열·테스트 데이터·다른 알고리즘 등). 단일 판정자(규칙을 아는 LLM 저자)이며, 생성 파서 플러밍·함수 이름 표시 문자열·메서드 선언은 FP로, 실제 호출·알고리즘 상수·등록/디스패치 맵은 TP로 일관되게 판정했다(상세 사유는 `precision_verdicts_holdout_v2_blind.json`).
- FP가 몰린 곳: `toolgood/ToolGood.Algorithm`(Excel 수식 엔진의 ANTLR 생성 파서 플러밍: 토큰 ID 상수, literal-name 어휘 배열, TerminalNode 접근자, IsFunctionHead/IsParameter2 플래그, `Name()` 표시 문자열, 메서드 선언)이 27건, `cryptolyzer`의 Triple-DES-CBC 1건(잘못된 알고리즘 매칭), `GravitLauncher` 파일경로 문자열 1건, `hathor-core` `__all__` 내보내기 이름 1건.

| 규칙 | TP | FP |
|---|---:|---:|
| QMIG-R02 | 1 | 0 |
| QMIG-R04 | 11 | 8 |
| QMIG-R05 | 18 | 19 |
| QMIG-R08 | 10 | 1 |
| QMIG-R09 | 3 | 0 |
| QMIG-R10 | 24 | 1 |
| QMIG-R12 | 3 | 1 |

### FP 30건

| # | rule | repo :: file:line | 사유 |
|---|---|---|---|
| S001 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/fast/FastToken.java:295` | FastToken parser flag table: IsFunctionHead[HMACMD5] = true marks the token as a function head; token metadata only, no algorithm operation |
| S004 | QMIG-R10 | HathorNetwork/hathor-core :: `hathor/__init__.py:64` | __all__ export list string 'verify_ecdsa' (module export name, no algorithm operation) |
| S005 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:1825` | generated ANTLR parser TerminalNode accessor MD5() -> getToken (parser plumbing, identifier only) |
| S006 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathLexer.java:95` | ANTLR lexer literal-name vocabulary array listing Excel function names incl. HMACMD5 (parser display strings) |
| S010 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_HMACMD5.java:28` | Function Name() returns display string "HmacMD5" used in error messages; no algorithm operation |
| S012 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathLexer.java:39` | ANTLR lexer token ID constant HMACMD5=137 (parser token numbering, no algorithm operation) |
| S016 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_MD5.java:39` | method declaration GetMd5String(byte[]) - MD5 only in method name; the MessageDigest call is on the next line |
| S017 | QMIG-R04 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:1830` | generated ANTLR parser TerminalNode accessor HMACSHA1() -> getToken (parser plumbing) |
| S019 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_HMACMD5.java:46` | method declaration GetHmacMd5String(byte[], String) - MD5 only in method name, no algorithm operation on this line |
| S020 | QMIG-R04 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:486` | generated ANTLR parser TerminalNode accessor HMACSHA1() -> getToken (parser plumbing) |
| S029 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/fast/FastToken.java:37` | FastToken constant definition HMACMD5=137 (token numbering identifier, no algorithm operation) |
| S030 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:151` | ANTLR parser literal-name vocabulary array listing "MD5" among Excel function names (display strings) |
| S035 | QMIG-R04 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:39` | ANTLR parser token ID constants HMACMD5=137, HMACSHA1=138 (parser token numbering) |
| S042 | QMIG-R04 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:159` | ANTLR parser literal-name vocabulary array listing "SHA1" among Excel function names (display strings) |
| S043 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_HMACMD5.java:28` | Function Name() returns display string "HmacMd5" used in error messages; no algorithm operation |
| S044 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathLexer.java:198` | ANTLR lexer literal-name vocabulary array listing "MD5" among Excel function names (display strings) |
| S046 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathLexer.java:101` | ANTLR lexer literal-name vocabulary array listing "MD5" among Excel function names (display strings) |
| S056 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:485` | generated ANTLR parser TerminalNode accessor HMACMD5() -> getToken (parser plumbing) |
| S057 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/fast/FastToken.java:572` | FastToken parser parameter-count flag: IsParameter2[HMACMD5] = true (token metadata only) |
| S065 | QMIG-R08 | GravitLauncher/Launcher :: `components/launchserver/src/main/java/pro/gravit/launchserver/manangers/KeyAgreementManager.java:55` | file path literals "rsa_id.pub"/"rsa_id" and identifier names; no algorithm operation |
| S069 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:1486` | ANTLR generated parser grammar case label case HMACMD5: (token/grammar plumbing, no algorithm operation) |
| S074 | QMIG-R04 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathLexer.java:109` | ANTLR lexer literal-name vocabulary array listing "SHA1" among Excel function names (display strings) |
| S075 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:144` | ANTLR parser literal-name vocabulary array listing "HMACMD5" among Excel function names (display strings) |
| S082 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_MD5.java:39` | method declaration GetMd5String(byte[]) - MD5 only in method name (fast variant); call is on next line |
| S084 | QMIG-R12 | c0r0n3r/cryptolyzer :: `cryptolyzer/ike/crypto.py:1115` | Triple-DES-CBC descriptor (BlockCipher.TRIPLE_DES_168 + CBC), not AES-CBC - wrong-algorithm match |
| S085 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_HMACMD5.java:46` | method declaration GetHmacMd5String(byte[], String) (fast variant) - MD5 in method name only |
| S091 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_MD5.java:26` | Function Name() returns display string "MD5" used in error messages; no algorithm operation |
| S094 | QMIG-R04 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_HMACSHA1.java:28` | Function Name() returns display string "HmacSHA1" used in error messages; no algorithm operation |
| S095 | QMIG-R04 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/fast/FastToken.java:573` | FastToken parser parameter-count flag: IsParameter2[HMACSHA1] = true (token metadata only) |
| S099 | QMIG-R04 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_SHA1.java:26` | Function Name() returns display string "SHA1" used in error messages; no algorithm operation |

FP 범주: parser_or_generated_plumbing 18, name_or_message_string 6, identifier_or_type_only 4, file_name_string 1, wrong_algorithm 1

## 3. 재현율 (held-out v2, seed 20270202)

- 후보 풀: 스캐너 산출과 무관하게 E4-P1c/P1d와 같은 광범위 키워드 정규식으로 in-scope 4,592파일 중 **185파일**이 풀에 들어갔고, 그중 **100파일**을 무작위 표본 추출.
- 표본 파일에서 블라인드로 열거한 사용 지점 **53개**(사용 지점이 있는 파일 23개), 그중 동결 스캐너 검출 **33개** → **재현율 62.3% (Wilson 95% CI 48.8–74.1%)**.

| 가족 | 사용 지점 | 검출 |
|---|---:|---:|
| EC | 6 | 1 |
| ECDSA | 21 | 13 |
| MD5 | 6 | 4 |
| RSA | 13 | 9 |
| SHA-1 | 7 | 6 |

### 미검출 20건 (요약)

- R026 `GravitLauncher/Launcher` `components/launcher-api/src/main/java/pro/gravit/launcher/base/request/RequestFeatureHttpAPIImpl.java:265` [ECDSA] SecurityHelper.toPrivateECDSAKey(...) ECDSA private key decode helper call
- R026 `GravitLauncher/Launcher` `components/launcher-api/src/main/java/pro/gravit/launcher/base/request/RequestFeatureHttpAPIImpl.java:266` [ECDSA] SecurityHelper.toPublicECDSAKey(...) ECDSA public key decode helper call
- R028 `GravitLauncher/Launcher` `components/launchserver/src/main/java/pro/gravit/launchserver/auth/core/openid/OpenIDAuthCoreProvider.java:120` [ECDSA] JWTs.builder().signWith(ecdsaPrivateKey) JWT signing with ECDSA key
- R028 `GravitLauncher/Launcher` `components/launchserver/src/main/java/pro/gravit/launchserver/auth/core/openid/OpenIDAuthCoreProvider.java:128` [ECDSA] Jwts.parser().verifyWith(ecdsaPublicKey) JWT verification with ECDSA key
- R033 `GravitLauncher/Launcher` `components/launchserver/src/main/java/pro/gravit/launchserver/manangers/KeyAgreementManager.java:42` [ECDSA] SecurityHelper.toPublicECDSAKey(...) ECDSA key parse call
- R033 `GravitLauncher/Launcher` `components/launchserver/src/main/java/pro/gravit/launchserver/manangers/KeyAgreementManager.java:43` [ECDSA] SecurityHelper.toPrivateECDSAKey(...) ECDSA key parse call
- R035 `GravitLauncher/Launcher` `components/launchserver/src/main/java/pro/gravit/launchserver/socket/response/update/LauncherResponse.java:69` [ECDSA] .signWith(ecdsaPrivateKey, SignatureAlgorithm.ES256) JWT ES256 (ECDSA) signing
- R035 `GravitLauncher/Launcher` `components/launchserver/src/main/java/pro/gravit/launchserver/socket/response/update/LauncherResponse.java:79` [ECDSA] .verifyWith(ecdsaPublicKey) JWT verification with ECDSA key
- R084 `mhoeher/opentodolist` `src/android/src/net/rpdev/OpenTodoList/CryptoUtils.java:103` [RSA] cipher.init(Cipher.DECRYPT_MODE, privateKey) RSA cipher init
- R084 `mhoeher/opentodolist` `src/android/src/net/rpdev/OpenTodoList/CryptoUtils.java:171` [RSA] new KeyPairGeneratorSpec.Builder(context) AndroidKeyStore RSA key generation spec
- R084 `mhoeher/opentodolist` `src/android/src/net/rpdev/OpenTodoList/CryptoUtils.java:179` [RSA] KeyPairGenerator.getInstance("RSA", "AndroidKeyStore") call
- R084 `mhoeher/opentodolist` `src/android/src/net/rpdev/OpenTodoList/CryptoUtils.java:205` [RSA] cipher.init(Cipher.ENCRYPT_MODE, publicKey) RSA cipher init
- R085 `neow3j/neow3j` `core/src/main/java/io/neow3j/crypto/Bip32ECKeyPair.java:131` [EC] NeoConstants.secp256r1DomainParams() curve domain params in BIP32 key derivation
- R086 `neow3j/neow3j` `core/src/main/java/io/neow3j/crypto/ECKeyPair.java:103` [EC] NeoConstants.secp256r1DomainParams() curve params argument to ECPrivateKeyParameters
- R086 `neow3j/neow3j` `core/src/main/java/io/neow3j/crypto/ECKeyPair.java:331` [EC] NeoConstants.secp256r1CurveParams().getCurve() curve check
- R086 `neow3j/neow3j` `core/src/main/java/io/neow3j/crypto/ECKeyPair.java:347` [EC] NeoConstants.secp256r1CurveParams().getCurve().decodePoint(publicKey)
- R086 `neow3j/neow3j` `core/src/main/java/io/neow3j/crypto/ECKeyPair.java:432` [EC] NeoConstants.secp256r1CurveParams().getCurve().decodePoint(...)
- R094 `toolgood/ToolGood.Algorithm` `java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_MD5.java:42` [MD5] md5.digest(buffer) digest call
- R098 `toolgood/ToolGood.Algorithm` `java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_MD5.java:42` [MD5] md5.digest(buffer) digest call
- R099 `toolgood/ToolGood.Algorithm` `java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_SHA1.java:42` [SHA-1] sha1.digest(buffer) digest call

## 4. P1c · P1d held-out · P1e in-sample · P1e held-out v2 비교 — 무엇이 달라졌나

| 실험 | 코퍼스 | 정밀도 | 재현율 | 비고 |
|---|---|---|---|---|
| E4-P1c 외부검증 | 새 20 repo (22,348파일) | 63.0% (63/100) | 51.9% (96/185) | 확장 규칙 v2, 라벨 설계에 사용 → 이후 in-sample |
| E4-P1d held-out | 새 16 repo (11,151파일) | 81.0% (81/100) | 80.4% (78/97) | 확장 규칙 v3, FP 19건 → P1e 가드 설계 재료 |
| E4-P1e in-sample | P1d held-out 16 repo | 100.0% (81/81) | 80.4% (78/97) | P1d held-out 라벨로 가드를 설계한 뒤 같은 표본 재채점 — held-out 증거 아님 |
| **E4-P1e held-out v2 (이번)** | **새 16 repo (4,592파일, 28.0 MB)** | **70.0% (70/100)** | **62.3% (33/53)** | 규칙·가드 동결 후 처음 보는 새 코드 |

- P1e in-sample의 100.0%는 P1d held-out FP 19건을 보고 만든 가드를 같은 표본에 다시 점수 매긴 값이다. 이번 v2는 규칙·가드를 한 글자도 고치지 않고 새 저장소에서 한 번만 측정한 값이며, 정밀도는 in-sample보다 크게 낮다.
- 이번 v2 정밀도 하락의 주 원인은 새 코퍼스의 구성이다: `ToolGood.Algorithm`(Excel 수식 엔진)이 전체 occurrence 195건 중 69건을 차지하고 정밀도 표본 100건 중 45건을 차지했는데, 그중 27건이 실제 암호 호출이 아닌 생성 파서 플러밍·표시 문자열·메서드 선언이었다. `cryptolyzer`(프로토콜 분석기)도 59건 중 표본 27건이 알고리즘 enum/프로브 상수였다.
- P1e 가드의 경로 가드(테스트·fixture·devscripts 경로 제외)는 이 코퍼스에서 한 번도 발동하지 않았고(경로 제외 0파일), 라인 가드 `G2_clike_constructor_declaration`만 4건(`ToolGood.Algorithm`의 `Function_MD5`/`Function_HMACMD5` 생성자 선언)을 억제했다.
- 재현율은 P1d held-out과 비슷한 수준(사용 지점 대부분이 `ec.ECDSA(...)` 서명·검증 호출과 RSA/ECDSA 키·프로토콜 enum)이었다. 미검출은 ECDSA 키 헬퍼 호출(`toPrivateECDSAKey`/`toPublicECDSAKey`), `ecdsaPrivateKey` 필드 기반 JWT `signWith`/`verifyWith`, `KeyPairGeneratorSpec` 빌더, `secp256r1DomainParams()`·`KeyPairGenerator.getInstance('ECDSA', ...)` 같은 형태 등이다.

## 5. 정직한 한계

- **단일 LLM 판정자**: 정밀도·재현율 라벨 모두 작성자 1인(스캐너 규칙과 P1e 가드 계열을 아는 LLM)이 판정. 검수자 간 일치도 없음. 판정자 비맹(rules-aware) 편향 가능.
- **판정 해석의 주관성**: 생성 파서 플러밍(토큰 ID, literal-name 배열, TerminalNode 접근자, 플래그 테이블)과 `Name()` 표시 문자열을 FP로, 디스패치 맵(`case FastToken.MD5 -> new Function_MD5`)과 키워드 맵을 TP로 판정했다. 이 경계는 `ToolGood.Algorithm` 같은 수식 엔진에서 정밀도를 크게 좌우한다(해석 규칙은 `precision_verdicts_holdout_v2_blind.json`에 기록).
- **정밀도 표본의 틀**: 표본 추출틀이 스캐너가 이미 탐지한 occurrence 모집단이므로(면접 표본), 스캐너가 아예 놓친 유형의 오탐은 이 지표에 나타나지 않는다.
- **재현율 후보 풀의 한계**: 키워드 정규식이 닿지 않는 형태의 사용 지점(예: `private_key.sign(prehashed_msg)`처럼 키워드가 없는 호출)은 분모에서 빠진다. 한 줄에 두 계열이 있으면 2건으로 셌다(이번 표본에는 해당 없음).
- **표본 크기**: 정밀도 n=100(±약 9%p), 재현율 사용 지점 n=53. 가족별 소표본은 신뢰구간이 매우 넓다.
- **코퍼스 규모·대표성**: 사전 상한(레포당 6,000파일·50 MiB, pre-clone API size 300 MiB)과 bias 제외, 별 수 하한 하향(사전 규칙) 때문에 최종 코퍼스는 4,592파일·28.0 MB로 P1d held-out(11,151파일·65.0 MB)보다도 작다. 16개 저장소는 비무작위 표본이며, 결과는 이 작은 코퍼스의 구성(특히 ToolGood.Algorithm의 비중)에 민감하다.
- **검색 질의 시점 차이**: 같은 GitHub 검색 질의를 나중에 다시 실행하면 후보가 달라질 수 있다. 선정은 커밋 SHA로 고정했다.
- **결정적 요약 해시**: 고정 커밋·고정 파일목록·고정 판정 파일에서 계산된다(시간·절대경로 제외).

## 6. 다음 후보 (규칙·가드는 고치지 않고 아이디어만 — 고치면 이 v2도 in-sample이 되므로 새 held-out v3가 필요)

1. 코드 생성 파서/어휘 파일(ANTLR 생성 파서·lexer의 literal-name 배열, 토큰 ID 상수, TerminalNode 접근자) 제외 또는 별도 등급: 이번 FP 30건 중 18건이 생성 파서 플러밍 유형이다.
2. 함수 이름 표시 문자열(`Name() { return "MD5"; }`가 오류 메시지에 쓰이는 형태, FP 5건·내보내기 이름 1건)과 메서드 선언부 라인(FP 4건) 필터.
3. `BlockCipherMode.CBC` 같은 모드 enum 참조가 비-AES 암호(Triple-DES 등)와 결합된 경우를 걸러내는 문맥 확인(이번 FP 1건).
4. ECDSA 키 헬퍼 호출(`*ECDSAKey(...)`), JWT `signWith`/`verifyWith`의 ECDSA 키 필드, `KeyPairGenerator.getInstance("ECDSA", ...)` 다중행 호출을 잡는 패턴 보강 — 새 held-out v3에서만 평가.
5. Windows 노트북 재현 시 `core.autocrlf=false`로 체크아웃해 `scanner_sha256`(작업트리 bytes 해시)과 `SHA256SUMS` 검증값이 LF 기준과 같아지게 할 것.

## 7. LF vs CRLF (재현성 주의)

- 커밋된 산출물(JSON·마크다운·스크립트)은 Git에서 LF로 저장된다. Windows에서 `core.autocrlf=true`로 체크아웃하면 작업트리의 파일 bytes가 CRLF로 바뀌어 `sha256sum`/`SHA256SUMS_p1e_holdout_v2.txt` 검증값이 달라질 수 있다(같은 커밋의 Git blob 해시는 LF 기준으로 동일).
- 클론은 `core.autocrlf=false, core.eol=lf`로 수행했으므로 스캔 대상 파일 bytes와 줄 번호는 LF 기준이다. `deterministic_summary` 해시는 파일 목록(경로)·occurrence의 (repo, file, line, rule_id)·판정 파일에서 계산되며 파일 내용 bytes 해시가 아니다. 다만 `scanner_sha256`은 `poc/src/scanner.py`의 작업트리 bytes 해시이므로 CRLF 체크아웃에서는 달라질 수 있다 — 재현 시 `core.autocrlf=false`로 체크아웃하거나 blob 기준으로 해시하길 권한다.

## 8. 파일과 재현

```
exp/public_eval_20261231/p1e_holdout_v2/
  holdout_v2_protocol.md   사전 등록 프로토콜(선택 규칙·표본·판정 기준·LF/CRLF 주의)
  manifest.json            질의·필터·후보·선정·대체·bias 제외·수동 bias 검토 기록
  01_collect_holdout.py   후보 수집·선정 (raw/holdout_v2_*.json)
  02_clone_holdout.py     고정 커밋 shallow clone + 크기 상한(대체 기록)
  03_scan_holdout.py      파일 선별·스테이징·동결 P1e 스캐너(include_p1e_guards=True) 실행 → occurrences_holdout_v2.json, files_scanned_holdout_v2.json, results_scan.json
  04_sample_precision_holdout.py  정밀도 표본(seed 20270201)·검수 시트
  05_sample_recall_holdout.py     독립 키워드 후보 풀(seed 20270202)·블라인드 검수 시트
  precision_verdicts_holdout_v2_blind.json / recall_verdicts_holdout_v2_blind.json  봉인 판정(스캐너 대조 전)
  sealed_blind_manifest_v2.json   봉인 해시
  06_finalize_holdout_v2.py 결과 집계 → results_holdout_v2.json, report.md, SHA256SUMS_p1e_holdout_v2.txt
```
재현: `python3 01_collect_holdout.py && python3 02_clone_holdout.py && python3 03_scan_holdout.py && python3 04_sample_precision_holdout.py && python3 05_sample_recall_holdout.py`
(이후 06은 봉인 판정 파일을 그대로 병합한다. 표본·판정을 새로 하려면 판정 파일을 다시 작성하고 봉인해야 한다.)

