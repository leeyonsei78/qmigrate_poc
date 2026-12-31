# E4-P1d held-out 평가 — 동결된 P1d 스캐너의 새 공개 저장소 1회 검증 (2026-12-31)

프로토콜: `holdout_protocol.md` (사전 등록) · 스캐너: `poc/src/scanner.py` 확장 규칙 v3, `include_extended_rules=True`, SHA-256 `32bc6e9b53192a3e398e4e31024528167431f749ab6b3ee5cc25c10b397180da` **동결(무수정)**

## 0. 결론 요약 (한 눈에)

| 지표 | E4-P1c 외부검증(20 repo) | E4-P1d in-sample(같은 20 repo) | **P1d held-out (이번, 새 16 repo)** | 사전 기준 |
|---|---:|---:|---:|---:|
| 정밀도 | 63.0% (63/100) | 98.0% (98/100) | **81.0%** (TP 81 / FP 19, n=100; Wilson 95% 72.2–87.5%) | ≥85% |
| 재현율 | 51.9% (96/185) | 100% (185/185) | **80.4%** (78/97, 표본 100파일; Wilson 95% 71.4–87.1%) | ≥70% |

- held-out 정밀도 판정: **기준 미달** (≥85%). held-out 재현율 판정: **기준 충족** (≥70%).
- 규칙·필터·스캐너 소스는 수정하지 않았고, 판정은 스캐너 탐지 대조 전에 봉인(`precision_verdicts_holdout_blind.json`, `recall_verdicts_holdout_blind.json`; 봉인 해시를 `results_holdout.json`에서 재검증).
- 결정적 요약 SHA-256: **`1c54cf8feb353ff6d4b94e5ab6d4bd359f20e95cc2f28c2e50d81a333cba63d5`**

## 1. held-out 코퍼스 (새 저장소, 기존 60개와 저장소·소유자·파일 비겹침)

선택 규칙은 `holdout_protocol.md` §2에 사전 등록: Python 8 + Java 8, 소유자(org) 단위까지 이전 E4-P1/P1b/P1c 60개 저장소와 비겹침, 고정 커밋 SHA, 파일·바이트 상한(사전), 테스트/벡터·암호 라이브러리 구현체·메타도구 제외(사유 기록).

| lang | repo | stars | license | commit | in-scope files | bytes | occurrences |
|---|---|---:|---|---|---:|---:|---:|
| python | dhondta/python-codext | 307 | gpl-3.0 | `10bff205dc59` | 225 | 1,394,460 | 32 |
| python | m32/endesive | 279 | mit | `77b38207729b` | 44 | 318,437 | 25 |
| python | priyansh-anand/steganographer | 171 | mit | `af19a5ddca70` | 14 | 72,993 | 1 |
| python | kpdyer/fteproxy | 158 | mit | `eb5c80e3a49c` | 11 | 96,498 | 0 |
| python | mathiasertl/django-ca | 156 | gpl-3.0 | `1f62ad9b1441` | 159 | 1,398,126 | 68 |
| python | izcoser/stegpy | 140 | mit | `b98b44b820a4` | 7 | 50,305 | 0 |
| python | GianisTsol/python-p2p | 125 | gpl-3.0 | `6c9d5edbd52d` | 7 | 35,044 | 5 |
| python | katvio/fractum | 115 | apache-2.0 | `b34670d2f84a` | 16 | 88,542 | 0 |
| java | binarywang/WxJava | 33257 | apache-2.0 | `79373278f036` | 5,956 | 15,335,698 | 79 |
| java | skydeadpeng/hongguo-android-cast | 570 | gpl-3.0 | `445e14348f19` | 207 | 4,484,434 | 93 |
| java | huahua132/skynet_fly | 540 | mit | `616fc16cb450` | 4 | 38,651 | 9 |
| java | scalar-labs/btm | 429 | apache-2.0 | `385b9a9af266` | 150 | 922,576 | 0 |
| java | pingidentity/ldapsdk | 377 | other | `36f7cd639a8e` | 1,483 | 24,329,431 | 115 |
| java | binjr/binjr | 372 | apache-2.0 | `67d5da280c2d` | 344 | 2,088,848 | 2 |
| java | HoloInsight/holoinsight | 352 | apache-2.0 | `aac23b0c2b09` | 1,811 | 12,061,140 | 38 |
| java | neo4j/neo4j-java-driver | 347 | apache-2.0 | `3b3fcfa01b35` | 713 | 2,326,898 | 7 |
| | **합계** | | | | **11,151** | **65,042,081** | **474** |

- 스캔 파일 10,994 (스캐너 스킵 157, 테스트 경로 제외 등), UTF-8 실패 0, 비정규 파일 0, 스캔 83.263s
- 대체(substitutions, 스캔 전 기록): Horace-Maxwell/Horosa-Windows→skydeadpeng/hongguo-android-cast (pre-clone size screen (GitHub API size 564024 KiB > 307200 KiB, cf. E4-P1c aosp-android-jar exclusion): too large to checkout in the sandbox); bndtools/bnd→huahua132/skynet_fly (pre-clone size screen (GitHub API size 789300 KiB > 307200 KiB, cf. E4-P1c aosp-android-jar exclusion): too large to checkout in the sandbox); tsantalis/RefactoringMiner→scalar-labs/btm (pre-clone size screen (GitHub API size 1195079 KiB > 307200 KiB, cf. E4-P1c aosp-android-jar exclusion): too large to checkout in the sandbox); gchq/stroom→pingidentity/ldapsdk (pre-registered size cap exceeded before scanning: in_scope_files 8003 > 6000)
- 규칙별 occurrence: QMIG-R01 2, QMIG-R02 10, QMIG-R03 0, QMIG-R04 62, QMIG-R05 195, QMIG-R06 0, QMIG-R07 0, QMIG-R08 97, QMIG-R09 28, QMIG-R10 20, QMIG-R11 0, QMIG-R12 60

## 2. 정밀도 (held-out, seed 20270101, 모집단 474건 중 100건)

- **TP 81 / FP 19 → 정밀도 81.0% (Wilson 95% CI 72.2–87.5%)**
- 판정 기준은 E4-P1c와 동일(TP=실제 레거시 알고리즘 사용/선택/등록/맵, FP=주석·메시지·헤더·옵션·식별자/타입뿐·테스트/픽스처 데이터·다른 알고리즘).

| 규칙 | TP | FP |
|---|---:|---:|
| QMIG-R02 | 2 | 1 |
| QMIG-R04 | 10 | 5 |
| QMIG-R05 | 38 | 6 |
| QMIG-R08 | 13 | 4 |
| QMIG-R09 | 4 | 2 |
| QMIG-R10 | 2 | 1 |
| QMIG-R12 | 12 | 0 |

### FP 19건

| # | rule | repo :: file:line | 사유 |
|---|---|---|---|
| S008 | QMIG-R05 | mathiasertl/django-ca :: `devscripts/recreate_fixtures_helpers.py:208` | test-fixture helper (devscripts/recreate_fixtures_helpers.py recreates test fixture data); MD5 fingerprint only for stored fixture metadata |
| S017 | QMIG-R05 | binarywang/WxJava :: `weixin-java-cp/src/main/java/me/chanjar/weixin/cp/api/impl/WxCpMeetingServiceImpl.java:1672` | MD5 hex-format validation of request metadata field imageMd5 (metadata/field check, no MD5 computation) |
| S019 | QMIG-R08 | mathiasertl/django-ca :: `devscripts/recreate_fixtures_helpers.py:235` | test-fixture helper (recreate_fixtures_helpers.py): key_type="RSA" for regenerated test fixtures |
| S020 | QMIG-R02 | mathiasertl/django-ca :: `devscripts/recreate_fixtures_helpers.py:101` | test-fixture helper (recreate_fixtures_helpers.py): EC P-256 key generation for regenerated test fixtures |
| S025 | QMIG-R08 | mathiasertl/django-ca :: `ca/django_ca/utils.py:472` | type annotation only: key_type: typing.Literal["RSA"] in @typing.overload signature |
| S029 | QMIG-R05 | binarywang/WxJava :: `weixin-java-cp/src/main/java/me/chanjar/weixin/cp/bean/oa/wedrive/WxCpFileList.java:110` | JSON field mapping only: @SerializedName("md5") private String md5 |
| S031 | QMIG-R09 | huahua132/skynet_fly :: `3rd/openssl/wycheproof/java/com/google/security/wycheproof/EcUtil.java:44` | Wycheproof test-utility EcUtil (bundled test-vector helper, test-support code) |
| S035 | QMIG-R08 | mathiasertl/django-ca :: `ca/django_ca/utils.py:358` | type annotation only: key_type: typing.Literal["DSA", "RSA"] in @typing.overload signature |
| S039 | QMIG-R08 | mathiasertl/django-ca :: `devscripts/standalone/create-testdata.py:160` | test-data script (devscripts/standalone/create-testdata.py creates data for integration/update tests) |
| S045 | QMIG-R04 | pingidentity/ldapsdk :: `src/com/unboundid/ldap/sdk/SCRAMSHA1BindRequest.java:246` | class-name literal "SCRAMSHA1BindRequest" in ToCodeHelper method-call generator (identifier only, no algorithm operation) |
| S046 | QMIG-R05 | pingidentity/ldapsdk :: `src/com/unboundid/ldap/sdk/CRAMMD5BindRequest.java:230` | constructor declaration of CRAMMD5BindRequest (class name contains MD5 only; no algorithm operation on this line) |
| S047 | QMIG-R09 | huahua132/skynet_fly :: `3rd/openssl/wycheproof/java/com/google/security/wycheproof/EcUtil.java:492` | Wycheproof test-utility EcUtil KeyPairGenerator.getInstance("EC") (bundled test-support code) |
| S050 | QMIG-R04 | binarywang/WxJava :: `scripts/ai-docs/evaluation/TradeBillAcceptance.java:169` | test/evaluation script (Mockito when(...)) setting bill hashType "sha1" for a test case |
| S052 | QMIG-R04 | mathiasertl/django-ca :: `devscripts/recreate_fixtures_helpers.py:530` | test-fixture helper (recreate_fixtures_helpers.py): hashes.SHA1() for OCSP test fixture |
| S055 | QMIG-R04 | pingidentity/ldapsdk :: `src/com/unboundid/util/ssl/cert/ManageCertificates.java:4407` | CLI option name string "allow-sha1-signature-for-issuer-certificates" |
| S075 | QMIG-R05 | pingidentity/ldapsdk :: `src/com/unboundid/ldap/sdk/DIGESTMD5BindRequestProperties.java:137` | constructor declaration of DIGESTMD5BindRequestProperties (class name contains MD5 only; no algorithm operation) |
| S079 | QMIG-R10 | mathiasertl/django-ca :: `ca/django_ca/pydantic/certificate.py:55` | type check isinstance(value, ec.ECDSA) in pydantic model validator (type handling, no algorithm operation) |
| S090 | QMIG-R04 | binarywang/WxJava :: `weixin-java-pay/src/main/java/com/github/binarywang/wxpay/v3/auth/WxPayValidator.java:85` | HTTP header name string "Wechatpay-Statement-Sha1" |
| S095 | QMIG-R05 | pingidentity/ldapsdk :: `src/com/unboundid/ldap/sdk/CRAMMD5BindRequest.java:172` | constructor declaration of CRAMMD5BindRequest (class name contains MD5 only; no algorithm operation) |

FP 범주: test_code_or_test_data 8, identifier_or_type_only 7, string_identifier_not_algorithm 4

## 3. 재현율 (held-out, seed 20270102)

- 후보 풀: 스캐너 산출과 무관하게 E4-P1c와 같은 광범위 키워드 정규식으로 in-scope 11,151파일 중 **313파일**이 풀에 들어갔고, 그중 **100파일**을 무작위 표본 추출.
- 표본 파일에서 블라인드로 열거한 사용 지점 **97개**(사용 지점이 있는 파일 43개), 그중 동결 스캐너 검출 **78개** → **재현율 80.4% (Wilson 95% CI 71.4–87.1%)**.

| 가족 | 사용 지점 | 검출 |
|---|---:|---:|
| AES-CBC | 19 | 19 |
| EC | 5 | 5 |
| ECDSA | 2 | 2 |
| MD5 | 28 | 22 |
| RSA | 22 | 21 |
| SHA-1 | 21 | 9 |

### 미검출 19건 (요약)

- R007 `binarywang/WxJava` `weixin-java-common/src/main/java/me/chanjar/weixin/common/util/crypto/WxCryptUtil.java:185` [SHA-1] SHA1.gen(...) message signature
- R007 `binarywang/WxJava` `weixin-java-common/src/main/java/me/chanjar/weixin/common/util/crypto/WxCryptUtil.java:208` [SHA-1] SHA1.gen(...) message signature
- R007 `binarywang/WxJava` `weixin-java-common/src/main/java/me/chanjar/weixin/common/util/crypto/WxCryptUtil.java:313` [SHA-1] SHA1.gen(...) content signature check
- R014 `binarywang/WxJava` `weixin-java-miniapp/src/main/java/cn/binarywang/wx/miniapp/api/impl/BaseWxMaServiceImpl.java:262` [SHA-1] SHA1.gen(...) checkSignature
- R016 `binarywang/WxJava` `weixin-java-mp/src/main/java/me/chanjar/weixin/mp/api/impl/BaseWxMpServiceImpl.java:197` [SHA-1] SHA1.gen(...) checkSignature
- R016 `binarywang/WxJava` `weixin-java-mp/src/main/java/me/chanjar/weixin/mp/api/impl/BaseWxMpServiceImpl.java:252` [SHA-1] SHA1.genWithAmple(...) jsapi signature
- R017 `binarywang/WxJava` `weixin-java-open/src/main/java/me/chanjar/weixin/open/api/impl/WxOpenComponentServiceImpl.java:142` [SHA-1] SHA1.gen(...) checkSignature
- R033 `binarywang/WxJava` `weixin-java-qidian/src/main/java/me/chanjar/weixin/qidian/api/impl/BaseWxQidianServiceImpl.java:56` [SHA-1] SHA1.gen(...) checkSignature
- R033 `binarywang/WxJava` `weixin-java-qidian/src/main/java/me/chanjar/weixin/qidian/api/impl/BaseWxQidianServiceImpl.java:110` [SHA-1] SHA1.genWithAmple(...) jsapi signature
- R034 `binarywang/WxJava` `weixin-java-store/src/main/java/com/binarywang/wxjava/store/api/impl/BaseWxStoreServiceImpl.java:86` [SHA-1] SHA1.gen(...) checkSignature
- R077 `pingidentity/ldapsdk` `src/com/unboundid/util/CommandLineToolInteractiveModeProcessor.java:907` [MD5] "mech=cram-md5" SASL mechanism option branch
- R077 `pingidentity/ldapsdk` `src/com/unboundid/util/CommandLineToolInteractiveModeProcessor.java:911` [MD5] "mech=digest-md5" SASL mechanism option branch
- R077 `pingidentity/ldapsdk` `src/com/unboundid/util/CommandLineToolInteractiveModeProcessor.java:953` [MD5] args "mech=CRAM-MD5"
- R077 `pingidentity/ldapsdk` `src/com/unboundid/util/CommandLineToolInteractiveModeProcessor.java:960` [MD5] args "mech=CRAM-MD5"
- R077 `pingidentity/ldapsdk` `src/com/unboundid/util/CommandLineToolInteractiveModeProcessor.java:983` [MD5] args "mech=DIGEST-MD5"
- R077 `pingidentity/ldapsdk` `src/com/unboundid/util/CommandLineToolInteractiveModeProcessor.java:987` [MD5] args "mech=DIGEST-MD5"
- R083 `pingidentity/ldapsdk` `src/com/unboundid/util/ssl/cert/X509Certificate.java:656` [RSA] switch case RSA (public key algorithm)
- R083 `pingidentity/ldapsdk` `src/com/unboundid/util/ssl/cert/X509Certificate.java:1334` [SHA-1] CryptoHelper.getMessageDigest(SUBJECT_KEY_IDENTIFIER_DIGEST_ALGORITHM="SHA-1")
- R083 `pingidentity/ldapsdk` `src/com/unboundid/util/ssl/cert/X509Certificate.java:1456` [SHA-1] CryptoHelper.getMessageDigest(SUBJECT_KEY_IDENTIFIER_DIGEST_ALGORITHM="SHA-1")

## 4. P1c·P1d와의 비교 — 무엇이 달라졌나

- P1c(63.0%/51.9%)와 이번 held-out은 **다른 코퍼스**다. 같은 사전 기준(≥85%/≥70%)을 그대로 적용했고, 결과를 보고 기준을 바꾸지 않았다.
- P1d의 98.0%/100%는 P1c 라벨을 보고 규칙을 고친 **in-sample** 값이다. 이번 held-out 값은 규칙을 본 적 없는 새 코드에서의 값이다.
- held-out FP 19건의 상당수는 (a) django-ca `devscripts`의 테스트 픽스처 생성 코드(FP 5건: S008·S019·S020·S039·S052), (b) skynet_fly에 번들된 Wycheproof 테스트 유틸(EcUtil, FP 2건: S031·S047)처럼 **테스트/픽스처 지원 코드**와 (c) 메서드/생성자 선언·타입 힌트·`isinstance` 타입 검사 같은 **식별자/타입 참조**(FP 7건)에서 나왔다.
- 미검출 19건의 유형: WxJava의 자체 SHA-1 헬퍼 `SHA1.gen(...)`/`SHA1.genWithAmple(...)` 호출 10건(규칙 패턴 밖), ldapsdk SASL mechanism 문자열(`mech=CRAM-MD5`·`mech=DIGEST-MD5`) 6건, `switch case RSA` 라벨 1건, 다른 클래스 상수(`SUBJECT_KEY_IDENTIFIER_DIGEST_ALGORITHM`="SHA-1") 전달 2건.

## 5. 정직한 한계

- **단일 LLM 판정자**: 정밀도·재현율 라벨 모두 작성자 1인(스캐너 규칙을 아는 LLM)이 판정. 검수자 간 일치도 없음. 판정자 비맹(rules-aware) 편향 가능.
- **정밀도 표본의 틀**: 표본 추출틀이 스캐너가 이미 탐지한 occurrence 모집단이므로(면접 표본), 스캐너가 아예 놓친 유형의 오탐은 이 지표에 나타나지 않는다.
- **재현율 후보 풀의 한계**: 키워드 정규식이 닿지 않는 형태의 사용 지점(예: 난독화·약어·상수 전파 너머)은 분모에서 빠진다. 또 한 줄에 두 계열이 있는 경우만 예외적으로 2건으로 셌다(1건: R089 L58).
- **후보 풀 정의**: 사용 지점 라벨은 '스캐너가 잡아야 할 레거시 사용'을 P1c 정의로 열거한 것. 테스트/픽스처 지원 코드와 generic variable-driven wrapper는 제외하는 해석을 P1c와 동일하게 적용했다(그 해석 자체가 주관).
- **표본 크기**: 정밀도 n=100(±약 8%p), 재현율 사용 지점 n=97. 가족별(ECDSA/EC 등) 소표본은 신뢰구간이 매우 넓다.
- **코퍼스 대표성/규모**: 인기(stars) 순위 선택이라 편향이 있고, 사전 상한(레포당 6,000파일·50MiB, pre-clone API size 300MiB)으로 대형 저장소를 제외해 규모가 P1c(22,348파일·207.9MB)보다 작다(11151파일·65.0MB). 16개 저장소는 비무작위 표본.
- **경계 사례**: skynet_fly는 in-scope Java 4파일이 모두 번들된 Wycheproof 유틸이었고(저장소 수준 필터의 한계), django-ca `devscripts`의 픽스처/테스트데이터 스크립트가 표본에 들어와 FP·미검출 판정에 영향을 줬다. 규칙 동결 원칙에 따라 사후 제거하지 않았다.
- **결정적 요약 해시**: 이 값은 고정 커밋·고정 파일목록·고정 판정 파일에서 계산된다(시간·절대경로 제외).

## 6. 다음 후보 (규칙은 고치지 않고 아이디어만)

1. 테스트·픽스처 생성 스크립트(`devscripts/…fixture`, `create-testdata`, `_tutorial`, `3rd/…wycheproof`)를 스캔 제외하거나 별도 등급으로 분리.
2. 메서드/생성자 선언부, 타입 힌트(`Literal[…]`), `isinstance` 타입 검사 라인에서 인용 패턴이 걸리지 않도록 선언 문맥 가드.
3. 메타데이터 필드(`imageMd5`, `contentMD5`)·HTTP 헤더(`…Sha1`)·CLI 옵션 문자열에 대한 리터럴 필터 강화.
4. `devscripts` 등 개발 보조 디렉터리를 기본 스캔 범위에서 제외하는 옵션.
5. ECDSA/EC·AES-CBC의 held-out 미검출 유형(상세는 `results_holdout.json`)에 대한 패턴 보강 — 단, 새 held-out 코퍼스 없이 다시 튜닝하면 in-sample이 되므로 별도 검증 코퍼스가 필요.

## 7. 파일과 재현

```
exp/public_eval_20261231/p1d_holdout/
  holdout_protocol.md    사전 등록 프로토콜(선택 규칙·표본·판정 기준)
  manifest.json          질의·필터·후보·선정·대체·bias 제외 기록
  01_collect_holdout.py  후보 수집·선정 (raw/holdout_*.json)
  02_clone_holdout.py    고정 커밋 shallow clone + 크기 상한(대체 기록)
  03_scan_holdout.py     파일 선별·스테이징·동결 스캐너 실행 → occurrences_holdout.json, files_scanned_holdout.json, results_scan.json
  04_sample_precision_holdout.py  정밀도 표본(seed 20270101)·검수 시트
  05_sample_recall_holdout.py     독립 키워드 후보 풀(seed 20270102)·블라인드 검수 시트
  precision_verdicts_holdout_blind.json / recall_verdicts_holdout_blind.json  봉인 판정(스캐너 대조 전)
  sealed_blind_manifest.json      봉인 해시
  06_finalize_holdout.py 결과 집계 → results_holdout.json, report.md, SHA256SUMS_p1d_holdout.txt
```
재현: `python3 01_collect_holdout.py && python3 02_clone_holdout.py && python3 03_scan_holdout.py && python3 04_sample_precision_holdout.py && python3 05_sample_recall_holdout.py`
(이후 06은 봉인 판정 파일을 그대로 병합한다. 표본·판정을 새로 하려면 판정 파일을 다시 작성해야 한다.)

