# E4-P1f in-sample 재평가 — P1f 가드·래퍼 재현율 패턴을 v2 held-out · P1d held-out · 개발 20 repo에 적용 (2026-12-31)

- 브랜치: `exp/e4-p1f-fp-recall-v3` (기반 `exp/e4-p1e-holdout-v2` @ `d80df822f466`)
- 스캐너: `poc/src/scanner.py`, `include_extended_rules=True, include_p1e_guards=True, include_p1f_guards=True` (P1f 가드 `e4-p1f-v1`), SHA-256 `40f9df1a8240623734d15b5da92734a966a21404f32f932d438b26f48d698ed4`
- 결정적 요약 SHA-256: **`a6f177e7f051bbe4a07a012c1878a4780b061fab330f5410d094cfee2dfd5b57`**

## 0. 먼저 읽을 것 — 이 숫자의 지위 (전부 in-sample)

- P1f는 **E4-P1e held-out v2의 오류 분석(FP 30건, 미검출 20건)** 을 보고 설계했다. 따라서 v2 held-out 16 repo는 이제 **in-sample**이고,
  P1d held-out·개발 20 repo도 이전 라운드부터 in-sample이다. 아래 개선치는 held-out 검증 결과가 **아니다**.
- 실제 검증은 새 held-out v3 코퍼스(기존 92개 저장소와 저장소·소유자 비겹침, 16 repo)에서 **한 번만** 평가한다
  (`exp/public_eval_20261231/p1f_holdout_v3/holdout_v3_protocol.md`). 이 폴더의 v3는 아직 수집·프로토콜만 있고 스캔·채점하지 않았다.
- 기본 스캐너(`include_extended_rules=False`), P1d(`include_p1e_guards=False`), P1e(`include_p1f_guards=False`) 경로는 바꾸지 않았다.
- P1f는 모두 **범용 패턴**이다(저장소·패키지·파일·클래스 이름 하드코딩 없음). 가드는 비의미 구간을 공백 마스킹한 뒤 **재매칭**하므로
  같은 줄에 실제 호출이 남아 있으면 그대로 검출한다.

## 1. 한 눈에 — P1e(동결) 대비 P1f in-sample 변화

| 코퍼스 | 라벨 세트 | 이전 기준(동결 라운드) | P1f in-sample | TP 손실 | FP 해소 |
|---|---|---|---|---:|---:|
| v2 held-out 16 repo | 봉인 정밀도 표본 100 (seed 20270201) | 70 TP / 30 FP = 70.0% | TP 70 / FP 0 (n=70) = **100.0%** (Wilson 95% 94.8–100.0%) | 0 | 30 / 30 |
| v2 held-out 16 repo | 봉인 사용 지점 53 (seed 20270202) | 33 / 53 = 62.3% | 53 / 53 = **100.0%** (Wilson 95% 93.2–100.0%) | 손실 0 | 회복 20 |
| P1d held-out 16 repo | 봉인 정밀도 표본 100 (seed 20270101) | 81 TP / 19 FP = 81.0% | TP 80 / FP 0 (n=80) = **100.0%** (Wilson 95% 95.4–100.0%) | 1 | 19 / 19 |
| P1d held-out 16 repo | 봉인 사용 지점 97 (seed 20270102) | 78 / 97 = 80.4% | 78 / 97 = **80.4%** (Wilson 95% 71.4–87.1%) | 손실 0 | 회복 0 |
| 개발 20 repo | P1c 쌍대 표본 100 | TP 유지 62 · FP 유지 0 · FP 해소 37 · TP 손실 1 | TP 유지 62 · FP 유지 0 · FP 해소 37 · TP 손실 1 | 1 | 37 |
| 개발 20 repo | P1d 전체 모집단 표본 100 (seed 20261231) | 98 TP / 2 FP = 98.0% | TP 96 / FP 1 (n=97) = **99.0%** | 2 | 1 |
| 개발 20 repo | P1c 사용 지점 185 | 185 / 185 = 100.0% | 185 / 185 = **100.0%** | 손실 0 | 회복 0 |

> 위 표의 P1f 값은 모두 **in-sample**이다. 특히 v2의 정밀도는 라벨을 본 뒤 만든 가드를 같은 표본에 다시 점수 매긴 값이라 held-out 증거가 아니다.

### 1.1 P1e in-sample → P1f in-sample (같은 봉인 라벨, 직전 라운드와 직접 비교)

| 코퍼스 | 라벨 | P1e in-sample | P1f in-sample | 변화 |
|---|---|---|---|---|
| P1d held-out 16 repo | 봉인 정밀도 표본 100 | TP 81 / FP 0 (n=81) = 100.0% | TP 80 / FP 0 (n=80) = 100.0% | TP -1, FP 해소 +0 |
| P1d held-out 16 repo | 봉인 사용 지점 97 | 78/97 = 80.4% | 78/97 = 80.4% | +0 (손실 0) |
| 개발 20 repo | P1c 쌍대 표본 100 | TP 유지 62 · FP 유지 0 · FP 해소 37 · TP 손실 1 | TP 유지 62 · FP 유지 0 · FP 해소 37 · TP 손실 1 | 변화 없음 |
| 개발 20 repo | P1d 전체 모집단 표본 100 | TP 97 / FP 1 (n=98) = 98.98% | TP 96 / FP 1 (n=97) = 98.97% | TP -1 |
| 개발 20 repo | P1c 사용 지점 185 | 185/185 | 185/185 | +0 |

- v2는 P1e가 held-out으로 평가된 코퍼스라 P1e in-sample 값이 없다(§2가 P1e 동결 값 70.0%/62.3%와의 비교다).
- P1d held-out·개발 코퍼스의 TP 손실 1건(개발은 2건)은 대부분 F3 메서드 선언 가드가 낳은 것으로, P1d 라운드에서 TP로 라벨된 헬퍼 메서드 선언 줄이 v2 라운드의 판정 기준(메서드 선언=FP)과 충돌한 것이다.

## 2. v2 held-out 16 repo — P1f in-sample

- 봉인 표본 100건: P1e 70 TP / 30 FP → P1f **TP 70 / FP 0 (FP 해소 30, TP 손실 0)**.
- 봉인 사용 지점 53개: P1e 33 검출 → P1f **53 검출** (회복 20, 손실 0).
- 코퍼스 occurrence: P1e 195 → P1f 203 (−47, +55); 파일 경로 제외 4개(`F1_generated_parser_file` 4), 라인 가드 억제 29건.
- 파일: 스테이징 4,592 → 스캔 4,481 (생성 파서 파일 제외).

### 2.1 P1f가 해소한 FP (봉인 표본 100건 중)

| # | rule | repo :: file:line | 해소 가드 |
|---|---|---|---|
| S001 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/fast/FastToken.java:295` | F2_parser_token_flag_table |
| S004 | QMIG-R10 | HathorNetwork/hathor-core :: `hathor/__init__.py:64` | F6_python_all_export_string |
| S005 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:1825` | F1_generated_parser_file |
| S006 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathLexer.java:95` | F1_generated_parser_file |
| S010 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_HMACMD5.java:28` | F3_display_name_accessor_string |
| S012 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathLexer.java:39` | F1_generated_parser_file |
| S016 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_MD5.java:39` | F3_method_declaration_name |
| S017 | QMIG-R04 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:1830` | F1_generated_parser_file |
| S019 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_HMACMD5.java:46` | F3_method_declaration_name |
| S020 | QMIG-R04 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:486` | F1_generated_parser_file |
| S029 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/fast/FastToken.java:37` | F2_parser_token_id_constant |
| S030 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:151` | F1_generated_parser_file |
| S035 | QMIG-R04 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:39` | F1_generated_parser_file |
| S042 | QMIG-R04 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:159` | F1_generated_parser_file |
| S043 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_HMACMD5.java:28` | F3_display_name_accessor_string |
| S044 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathLexer.java:198` | F1_generated_parser_file |
| S046 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathLexer.java:101` | F1_generated_parser_file |
| S056 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:485` | F1_generated_parser_file |
| S057 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/fast/FastToken.java:572` | F2_parser_token_flag_table |
| S065 | QMIG-R08 | GravitLauncher/Launcher :: `components/launchserver/src/main/java/pro/gravit/launchserver/manangers/KeyAgreementManager.java:55` | F5_path_argument_literal |
| S069 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:1486` | F1_generated_parser_file |
| S074 | QMIG-R04 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathLexer.java:109` | F1_generated_parser_file |
| S075 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathParser.java:144` | F1_generated_parser_file |
| S082 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_MD5.java:39` | F3_method_declaration_name |
| S084 | QMIG-R12 | c0r0n3r/cryptolyzer :: `cryptolyzer/ike/crypto.py:1115` | F4_non_aes_cbc_context |
| S085 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_HMACMD5.java:46` | F3_method_declaration_name |
| S091 | QMIG-R05 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_MD5.java:26` | F3_display_name_accessor_string |
| S094 | QMIG-R04 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_HMACSHA1.java:28` | F3_display_name_accessor_string |
| S095 | QMIG-R04 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/fast/FastToken.java:573` | F2_parser_token_flag_table |
| S099 | QMIG-R04 | toolgood/ToolGood.Algorithm :: `java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_SHA1.java:26` | F3_display_name_accessor_string |

### 2.2 P1f가 회복한 사용 지점 (봉인 라벨 수정 없음)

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

손실 사용 지점: 0건.

### 2.3 규칙별 occurrence 변화 (v2)

| 규칙 | P1e | P1f |
|---|---:|---:|
| QMIG-R01 | 0 | 0 |
| QMIG-R02 | 3 | 23 |
| QMIG-R03 | 0 | 0 |
| QMIG-R04 | 41 | 25 |
| QMIG-R05 | 57 | 35 |
| QMIG-R06 | 0 | 0 |
| QMIG-R07 | 0 | 0 |
| QMIG-R08 | 23 | 27 |
| QMIG-R09 | 9 | 9 |
| QMIG-R10 | 45 | 69 |
| QMIG-R11 | 0 | 0 |
| QMIG-R12 | 17 | 15 |

### 2.4 가드별 억제 (v2, 표본 밖 포함)

| 가드 | 건수 |
|---|---:|
| `F2_parser_token_flag_table` | 4 |
| `F2_parser_token_id_constant` | 2 |
| `F3_display_name_accessor_string` | 8 |
| `F3_method_declaration_name` | 10 |
| `F4_non_aes_cbc_context` | 2 |
| `F5_path_argument_literal` | 2 |
| `F6_python_all_export_string` | 1 |
| 경로 제외 파일 (`F1_generated_parser_file`) | 4 |

## 3. P1d held-out 16 repo — P1f in-sample (회귀 확인)

- 봉인 표본 100건: P1d 기준 81 TP / 19 FP → P1f **TP 80 / FP 0 (FP 해소 19, TP 손실 1)** → 100.0%.
- 봉인 사용 지점 97개: P1d 기준 78 검출 → P1f **78 검출** (회복 0, 손실 0).
- 코퍼스 occurrence: 474 → 404 (−85, +15); 파일 제외 0개, 라인 억제 14건.

TP 손실 항목:
- **TP 손실** S056 `QMIG-R05` `skydeadpeng/hongguo-android-cast` `android/app/src/tvbox/java/io/github/jackotom/hongguo/android/TvBoxJsEngine.java:975` — md5Hex() helper method wrapping digestHex("MD5", s)

### 3.1 가드별 억제 (P1d held-out)

| 가드 | 건수 |
|---|---:|
| `F3_method_declaration_name` | 14 |

## 4. 개발 20 repo (P1c 검증 코퍼스) — P1f in-sample

- P1c 쌍대 표본 100: P1f TP 유지 62 · FP 유지 0 · FP 해소 37 · TP 손실 1 (P1d 기준: TP 유지 62 · FP 유지 0 · FP 해소 37 · TP 손실 1).
- P1d 전체 모집단 표본 100: 98 TP / 2 FP (98.0%) → TP 96 / FP 1 (n=97) = 99.0%; TP 손실 2, FP 해소 1.
- P1c 사용 지점 185: P1d 185 → P1f **185** (회복 0, 손실 0).
- 코퍼스 occurrence: 1214 → 1207 (−31, +24); 파일 제외 1개, 라인 억제 16건.

TP 손실 항목:
- **TP 손실** `QMIG-R02` `besu-eth/besu` `testfuzz/src/main/java/org/hyperledger/besu/testfuzz/P256VerifyFuzzTarget.java:80` — SECNamedCurves.getByName("secp256r1") curve parameter fetch in p256verify fuzz target
- **TP 손실** `QMIG-R04` `mirkosertic/Bytecoder` `classlib/java.base/src/main/resources/META-INF/modules/java.base/classes/com/sun/crypto/provider/PBKDF2Core.java:168` — PBKDF2Core.HmacSHA1 inner class constructor super("HmacSHA1")
- **TP 손실** `QMIG-R05` `chillzhuang/blade-tool` `blade-core-tool/src/main/java/org/springblade/core/tool/utils/Func.java:913` — md5Hex helper method definition delegating to DigestUtil.md5Hex (MD5 digest helper)

### 4.1 가드별 억제 (개발 코퍼스)

| 가드 | 건수 |
|---|---:|
| `F3_method_declaration_name` | 16 |

## 5. P1f 설계 요약 (가드·패턴 모두 범용)

| 종류 | ID | 무엇을 |
|---|---|---|
| F1 파일 제외 | `F1_generated_parser_file` | 파서 생성기(ANTLR·JavaCC·JFlex 등) 출력 파일(헤더 또는 생성 파서 런타임 구조) — 파일 전체 제외 |
| F2 파서 플러밍 | `F2_parser_token_id_constant` · `F2_parser_vocabulary_array` · `F2_terminalnode_accessor` · `F2_parser_token_flag_table` · `F2_parser_grammar_case_label` | 토큰 ID 숫자 상수표, literal-name 어휘 배열 줄, `TerminalNode X() { return getToken(...); }`, `Flag[TOKEN] = true;`, 문법 `case TOKEN:` |
| F3 표시 문자열·선언 | `F3_display_name_accessor_string` · `F3_method_declaration_name` | 표시 이름 접근자(`String Name() { return "MD5"; }`)의 맨 알고리즘 이름 문자열, Java/C# 메서드 선언부 이름에만 알고리즘 토큰이 있는 줄 |
| F4 교차 확인 | `F4_non_aes_cbc_context` | 비-AES 암호 토큰(TRIPLE_DES·DESede·Blowfish 등)과 같은 줄의 CBC 모드 enum은 AES-CBC가 아님 |
| F5 경로 리터럴 | `F5_path_argument_literal` | `resolve("rsa_id")`처럼 경로·파일 API의 직접 인자로 쓰인 문자열 |
| F6 Python 내보내기 | `F6_python_all_export_string` | `__all__ = [...]` 내보내기 이름 문자열 |
| 재현율 R02 | 패턴 추가 | `secp256r1*Param*(` 커브 헬퍼 이름 |
| 재현율 R04/R05 | 패턴 추가 | `<변수명에 md5/sha1>.digest(...)` 호출 |
| 재현율 R08 | 패턴·문맥 추가 | `KeyPairGeneratorSpec`·`RSAKeyGenParameterSpec` 빌더; RSA 변환으로 만든 `Cipher` 변수의 `cipher.init(Cipher.*_MODE, ...)` 줄; 알고리즘 리터럴이 다음 줄에 있는 다중행 `getInstance(...)` 호출 줄 |
| 재현율 R10 | 패턴 추가 | 이름에 ECDSA…Key가 든 키 헬퍼 호출(`toPrivateECDSAKey(`·`genECDSAKeyPair(`), JWT `.signWith/.verifyWith(...ecdsa...)` |

- 구현: `poc/src/scanner.py`의 `E4-P1f` 절(`_p1f_is_generated_parser_file`, `_p1f_build_file_context`, `_apply_p1f_line_guards`, `P1F_EXTRA_CODE_PATTERNS`). 단위 테스트 `poc/tests/test_p1f_guards.py`.
- v2에서 P1f가 새로 추가한 occurrence(모집단 변화 +55)는 봉인 표본 프레임(모집단 195) 밖이라 위 정밀도에 반영돼 있지 않다 — 다음 v3에서는 P1f 모집단 전체에서 새로 표본을 뽑는다.

## 6. 정직한 한계

- **전부 in-sample**: P1f의 가드·패턴은 v2의 FP 30건과 미검출 20건을 보고 만들었다. v2 100%는 held-out 증거가 아니다.
- **단일 LLM 판정자**: 이전 라운드의 봉인 라벨을 그대로 썼고, 판정자 1인(규칙을 아는 LLM 저자)이라는 한계도 그대로다.
- **표본 틀**: 정밀도 표본은 P1e 모집단(195건)에서 뽑은 것이라, P1f가 새로 추가한 occurrence의 정밀도는 이 표본으로 측정되지 않는다.
- **P1d/개발 코퍼스와의 라벨 규칙 차이**: P1d 개발 코퍼스에서 TP로 라벨된 `md5Hex` 헬퍼 메서드 선언 줄이 v2 기준(메서드 선언=FP)의 F3 가드로 억제되면 TP 손실로 기록된다(§4).
- **규모·대표성**: 세 코퍼스 모두 작은 비무작위 표본이다. 진짜 판정은 v3 1회 평가에서만 한다.

## 7. 파일과 재현

```
exp/public_eval_20261231/p1f_guards_v2/
  p1f_eval.py                     평가 스크립트 (--corpus v2|p1d|dev|all, --budget-seconds, --finalize-only)
  stratified_sampling.py          사전 등록 층화 표본 규칙(저장소별 상한 20%) — v3 프로토콜과 공유
  stratified_v2_reference.py      참고: 층화 규칙을 v2에 사후 적용(§8, 사후 분석 — 통과 수치 아님)
  stratified_v2_reference_posthoc.json  위 참고 분석 결과
  results_p1f_insample.json       지표 전량 + deterministic_summary + deterministic_summary_sha256
  occurrences_p1f_v2.json / occurrences_p1f_p1d.json / occurrences_p1f_dev.json   P1f occurrence 전량
  report.md                       이 보고서
  SHA256SUMS_p1f_guards_v2.txt    이 폴더 커밋 파일 SHA-256
```

실행(저장소 루트):
```
python exp/public_eval_20261231/p1f_guards_v2/p1f_eval.py --corpus all --budget-seconds 240
python exp/public_eval_20261231/p1f_guards_v2/p1f_eval.py --corpus all --finalize-only   # 캐시로 집계만
```

## 8. 참고: 사전 등록 층화 표본 규칙을 v2에 적용해 보면 (사후 분석 — 통과 수치 아님)

- `holdout_v3_protocol.md` §4의 **저장소별 상한 20% 층화 표본** 규칙을 v2 P1f 모집단(203건)에 사후 적용해 본 참고값이다(`stratified_v2_reference.py` → `stratified_v2_reference_posthoc.json`, 시드 20270301).
- **사후 분석이다**: 규칙은 v3용으로 사전 등록했지만 v2는 P1f를 설계한 코퍼스이고, 층화 표본 100건 중 36건만 봉인 v2 판정을 재사용했고 나머지 64건은 작성자(단일 LLM)가 스캐너 산출을 본 뒤 비블라인드로 TP로 판정했다. **통과 수치로 쓰지 않는다.**
- 참고 정밀도: TP 100/100 = 100.0% (Wilson 95% 96.3–100.0%) — 봉인 재사용 36건(TP 36/FP 0) + 사후 판정 64건(TP 64).
- 규칙의 효과(구성): 원래 균등 표본(seed 20270201, P1e 모집단)에서는 `toolgood/ToolGood.Algorithm`이 100건 중 45건(그리고 그 27건이 FP)을 차지했지만, 상한 20이 걸리면 저장소별 최대 20건으로 잘려 Launcher 20, cryptolyzer 20, neow3j 20, ToolGood.Algorithm 20, hathor-core 12, opentodolist 5, inspectit-ocelot 2, darnit 1 구성이 된다.
- 재현율 쪽 층화 추출(시드 20270302, 풀 185파일 중 100파일, 저장소별 상한 20): 봉인 v2 표본과 겹치는 파일 58개, 새 파일 42개 — 새 파일은 블라인드 사용 지점 열거를 다시 해야 해서 **재현율 참고값은 계산하지 않았다**(분포만 기록).

