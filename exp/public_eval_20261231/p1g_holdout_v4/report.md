# E4-P1g held-out v4 평가 — 동결된 P1g 스캐너(P1e/P1f 가드 + P1g 재현 보강)의 새 공개 저장소 1회 검증 (2027-01-02)

프로토콜: `holdout_v4_protocol.md` (사전 등록) · 스캐너: `poc/src/scanner.py` 확장 규칙 v3 + P1e 가드 `e4-p1e-v1` + P1f 가드/패턴 `e4-p1f-v1` + P1g 재현 보강 `e4-p1g-v1`, `include_extended_rules=True, include_p1e_guards=True, include_p1f_guards=True, include_p1g_guards=True`, SHA-256 `463d2bb9aef5994007a01d84da5ef3a3dde62975ff10332614b8ec80d5b2e0bd` **동결(무수정)**

## 0. 결론 요약 (한 눈에)

| 실험 | 정밀도 (Wilson 95% CI) | 재현율 (Wilson 95% CI) | 사전 기준 (≥85% / ≥70%) 판정 |
|---|---|---|---|
| E4-P1c 외부검증 (새 20 repo, 확장규칙 v2) | 63.0% (63/100) · CI 53.2–71.8% | 51.9% (96/185) · CI 44.7–59.0% | — |
| E4-P1d held-out (새 16 repo, 확장규칙 v3) | 81.0% (81/100) · CI 72.2–87.5% | 80.4% (78/97) · CI 71.4–87.1% | — |
| E4-P1e held-out v2 (새 16 repo, 확장규칙 v3 + P1e 가드) | 70.0% (70/100) · CI 60.4–78.1% | 62.3% (33/53) · CI 48.8–74.1% | — |
| E4-P1f in-sample (P1e held-out v2의 같은 봉인 표본 재채점 — 라벨 설계에 사용, held-out 증거 아님) | 100.0% (70/70) · CI 94.8–100.0% | 100.0% (53/53) · CI 93.2–100.0% | — |
| E4-P1f held-out v3 (새 16 repo, 확장규칙 v3 + P1e/P1f 가드) | 98.0% (98/100) · CI 93.0–99.4% | 90.5% (86/95) · CI 83.0–94.9% | — |
| **E4-P1g held-out v4 (이번, 새 20 repo)** | **96.0% (96/100) · Wilson 95% CI 90.2–98.4%** | **95.8% (69/72) · Wilson 95% CI 88.5–98.6%** | 정밀도 충족 / 재현율 충족 |

- **이번 held-out v4 판정: 정밀도 기준 충족 (≥85%), 재현율 기준 충족 (≥70%) → 종합 PASS** — 사전에 정한 기준을 그대로 적용했고 결과를 보고 기준을 바꾸지 않았다.
- 규칙·가드·필터·스캐너 소스는 수정하지 않았고, 판정은 스캐너 탐지 대조 전에 봉인했다(`precision_verdicts_holdout_v4_blind.json`, `recall_verdicts_holdout_v4_blind.json`; 봉인 해시는 `sealed_blind_manifest_v4.json`에 기록되고 이 스크립트가 재검증).
- 결정적 요약 SHA-256: **`097408fceaad5c447ccf8a65600718468c2a5a03f6a49f44b476d6b956d261ef`**
- 코퍼스 비겹침 확인: 선택 20개 저장소의 저장소명·소유자(org) 겹침 각각 0건 / 0건 (기존 108개 대비).
- P1g가 새로 추가한 occurrence: **8건** — `P1G1_aes_cbc_cipher_init` 8 (P1f 동결 스캐너였다면 이 줄들은 탐지되지 않았다).
- P1g 추가분의 판정: 정밀도 표본 100건 중 P1g 추가 occurrence가 표본에 든 것은 **3건(TP 3 / FP 0)** — S013 TP SEMOSS/Semoss:139, S015 TP SEMOSS/Semoss:182, S061 TP jimvixx/ShortMessageSecure:203. 나머지 5건은 표본에 뽑히지 않아 판정 대상이 아니므로 TP/FP를 추정하지 않는다. 재현율 쪽에서 P1g 추가분에 직접 검출(가족 일치)된 사용 지점은 0개다.
- **교차 플랫폼 차이(투명 기록)**: 노트북 산출물의 결정적 해시 4개가 준비 단계의 Linux 샌드박스 기준값(`expected_hashes_holdout_v4.json`)과 달랐다(occurrence 331 vs 332, recall 후보 풀 365 vs 369, 스캔 파일 9,384 동일). 원인은 `muc111/OTRv4Plus`의 심볼릭 링크 4개가 Linux에서는 대상 내용으로, Windows에서는 링크 경로 문자열 파일로 체크아웃된 것 — 차이 1건은 같은 줄의 별칭 중복이다(§7.1). 채점은 사전 등록한 노트북 실행 산출물로 했다.

## 1. held-out v4 코퍼스 (새 저장소, 기존 108개와 저장소·소유자·파일 비겹침)

선택 규칙은 `holdout_v4_protocol.md` §2에 사전 등록: Python 10 + Java 10, 소유자(org) 단위까지 이전 E4-P1/P1b/P1c/P1d held-out/P1e held-out v2/P1f held-out v3 108개 저장소와 비겹침, 고정 커밋 SHA, 파일·바이트 상한(사전), 테스트/벡터·암호 라이브러리 구현체·메타도구·중복 미러 제외(사유 기록).

| lang | repo | stars | license | commit | in-scope files | bytes | scanned | P1e 경로제외 | P1e 억제 | P1f 경로제외 | P1f 억제 | P1g 추가 | occurrences |
|---|---|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| python | Delta-Sec/StegX | 37 | mit | `77ab32ebdd8e` | 28 | 213,927 | 28 | 0 | 0 | 0 | 0 | 0 | 1 |
| python | MuradIsazade777/CryptoTracker | 31 | other | `0652f76d1fac` | 18 | 10,900 | 18 | 0 | 0 | 0 | 0 | 0 | 0 |
| python | Tethik/burn-after-reading | 31 | mit | `6639938a31fb` | 8 | 12,826 | 8 | 0 | 0 | 0 | 0 | 0 | 0 |
| python | arn-c0de/GPG-Meister | 31 | mit | `7400a26c2461` | 110 | 747,219 | 100 | 0 | 0 | 0 | 0 | 0 | 8 |
| python | wrogistefan/desktop-2fa | 30 | apache-2.0 | `49e952f32fa2` | 117 | 716,906 | 117 | 0 | 3 | 0 | 0 | 0 | 15 |
| python | mr-grj/ciphermoth | 28 | mit | `d0d5db8e6961` | 80 | 578,471 | 79 | 0 | 0 | 0 | 0 | 0 | 3 |
| python | krishnakanthb13/password_generator | 25 | other | `f41b7cde1fb3` | 36 | 193,310 | 36 | 0 | 0 | 0 | 0 | 0 | 5 |
| python | muc111/OTRv4Plus | 25 | other | `fe172f3cef37` | 157 | 3,901,762 | 157 | 0 | 0 | 0 | 0 | 0 | 6 |
| python | bitdust-io/devel | 24 | agpl-3.0 | `2832bca4795e` | 502 | 6,533,043 | 501 | 0 | 0 | 0 | 0 | 0 | 139 |
| python | mattijsmoens/sovereign-shield | 21 | other | `1e4bb91b1001` | 23 | 283,862 | 23 | 0 | 0 | 0 | 0 | 0 | 1 |
| java | ThinkOffApp/tensorfold-android | 176 | agpl-3.0 | `feeed0ec64f2` | 238 | 3,117,519 | 238 | 0 | 0 | 0 | 0 | 0 | 0 |
| java | Osiris-Team/AutoPlug-Client | 66 | mit | `c8a2bd6dc39a` | 289 | 2,800,300 | 289 | 0 | 0 | 0 | 5 | 0 | 42 |
| java | SEMOSS/Semoss | 59 | apache-2.0 | `e82e01c648ea` | 3,787 | 35,602,907 | 3,540 | 0 | 0 | 247 | 0 | 2 | 14 |
| java | cryostatio/cryostat | 59 | other | `7a58a498779d` | 210 | 1,616,515 | 210 | 0 | 0 | 0 | 0 | 0 | 0 |
| java | Webforgelabs-projects/Notes | 53 | agpl-3.0 | `c21489116500` | 24 | 525,330 | 24 | 0 | 0 | 0 | 0 | 0 | 0 |
| java | mbleron/ExcelTable | 48 | mit | `3d54a2e10200` | 28 | 78,641 | 28 | 0 | 0 | 0 | 0 | 0 | 0 |
| java | boltcard/bolt-nfc-android-app | 45 | mit | `2f269a562204` | 11 | 80,795 | 11 | 0 | 0 | 0 | 0 | 1 | 14 |
| java | eclipse-scout/scout.rt | 45 | epl-2.0 | `d5347c19c41d` | 3,210 | 12,914,982 | 3,159 | 0 | 0 | 0 | 0 | 0 | 15 |
| java | molecule-dev/molecule | 45 | apache-2.0 | `79711705fea2` | 335 | 2,167,479 | 335 | 0 | 0 | 0 | 0 | 0 | 37 |
| java | jimvixx/ShortMessageSecure | 43 | gpl-3.0 | `fef4e78c4882` | 493 | 3,290,263 | 483 | 0 | 0 | 0 | 0 | 5 | 31 |
| | **합계** | | | | **9,704** | **75,386,957** | **9,384** | **0** | **3** | **247** | **5** | **8** | **331** |

- 스캔 파일 9,384 (스캐너 스킵 73, P1e 경로 가드 제외 0파일, P1f 경로 가드 제외 247파일), UTF-8 실패 3, 비정규 파일 0, 스캔 327.426s
- **P1e 가드 억제**: 경로 가드 0파일, 라인 가드 3건 — `G2_python_typing_literal` 3
- **P1f 가드 억제**: 경로 가드 247파일, 라인 가드 5건 — `F3_method_declaration_name` 5
- **P1g 재현 보강 추가**: 8건 — `P1G1_aes_cbc_cipher_init` 8
- 대체(substitutions, 스캔 전 기록 0건): 없음 — 선정 20개 저장소가 그대로 스캔됨
- 별 수 하한 하향(사전 규칙, 클론 전): Python `[100, 75, 50, 25, 0]`, Java `[200, 175, 150, 125, 100, 75, 50, 25]` — 상세는 `manifest.json`의 `queries`/`search_attempts`.
- 클론 전 수동 bias 검토 제외 65건(v2/v3 재검토 38 + v4 신규 27; 중복 프로젝트 미러 규칙 포함) — 근거는 `manifest.json`의 `pre_clone_bias_review`.
- 규칙별 occurrence: QMIG-R01 4, QMIG-R02 3, QMIG-R03 0, QMIG-R04 133, QMIG-R05 40, QMIG-R06 0, QMIG-R07 0, QMIG-R08 85, QMIG-R09 3, QMIG-R10 28, QMIG-R11 0, QMIG-R12 35
- 양자취약 123건 / 고전적 취약 208건 (스캐너 분류).

## 2. 정밀도 (held-out v4, seed 20270401, 모집단 331건 중 100건 표본, 저장소 층화 상한 10/저장소)

- **TP 96 / FP 4 → 정밀도 96.0% (Wilson 95% CI 90.2–98.4%)**
- 표본 100건은 상위 5개 저장소에 50건(최대 단일 저장소 10건) — 저장소별 상한 10건. 상위 5개 저장소: Osiris-Team/AutoPlug-Client 10, SEMOSS/Semoss 10, bitdust-io/devel 10, boltcard/bolt-nfc-android-app 10, eclipse-scout/scout.rt 10.
- 판정 기준은 E4-P1c/P1d/P1e/P1f와 동일(TP=실제 레거시 알고리즘 사용/선택/등록/맵/구현, FP=주석·임포트·식별자/타입뿐인 줄·메시지/표시 문자열·문서 예시·헤더 이름·테스트 데이터·다른 알고리즘 등).
- 판정은 규칙과 무관하게 두 검수 시트(`precision_review_sheet_holdout_v4.md`, `recall_review_sheet_holdout_v4_blind.md`)만 읽고 내린 단일 LLM 판정자의 블라인드 판정이다(§5 한계 참조).

### 규칙별

| 규칙 | 이름 | TP | FP |
|---|---|---:|---:|
| QMIG-R01 | RSA-2048 | 0 | 1 |
| QMIG-R02 | ECDSA-P256 | 2 | 0 |
| QMIG-R03 | AES-128-CBC | 0 | 0 |
| QMIG-R04 | SHA-1 | 35 | 3 |
| QMIG-R05 | MD5 | 10 | 0 |
| QMIG-R06 | TLS-ECDHE-RSA-AES128-CBC-SHA | 0 | 0 |
| QMIG-R07 | TLS-RSA-AES128-CBC-SHA256 | 0 | 0 |
| QMIG-R08 | RSA (legacy API) | 22 | 0 |
| QMIG-R09 | EC (legacy API) | 2 | 0 |
| QMIG-R10 | ECDSA (legacy API) | 11 | 0 |
| QMIG-R11 | AESManaged (.NET) | 0 | 0 |
| QMIG-R12 | AES-CBC | 14 | 0 |

### 저장소별 (표본에 포함된 저장소)

| repo | TP | FP | 정밀도 |
|---|---:|---:|---:|
| Osiris-Team/AutoPlug-Client | 10 | 0 | 100.0% (10/10) |
| SEMOSS/Semoss | 10 | 0 | 100.0% (10/10) |
| bitdust-io/devel | 9 | 1 | 90.0% (9/10) |
| boltcard/bolt-nfc-android-app | 10 | 0 | 100.0% (10/10) |
| eclipse-scout/scout.rt | 10 | 0 | 100.0% (10/10) |
| jimvixx/ShortMessageSecure | 10 | 0 | 100.0% (10/10) |
| molecule-dev/molecule | 10 | 0 | 100.0% (10/10) |
| wrogistefan/desktop-2fa | 9 | 1 | 90.0% (9/10) |
| arn-c0de/GPG-Meister | 8 | 0 | 100.0% (8/8) |
| krishnakanthb13/password_generator | 5 | 0 | 100.0% (5/5) |
| muc111/OTRv4Plus | 4 | 1 | 80.0% (4/5) |
| mr-grj/ciphermoth | 1 | 1 | 50.0% (1/2) |

### FP 4건

| # | rule | repo :: file:line | 범주 | 사유 |
|---|---|---|---|---|
| S038 | QMIG-R04 | bitdust-io/devel :: `regress/lib/hashes.py:82` | test_code_or_test_data | bitdust regress/ 회귀 테스트 하네스의 해시 헬퍼 사본(regress/README: BitDust Regression tests) — 테스트 지원 코드 |
| S085 | QMIG-R01 | mr-grj/ciphermoth :: `desktop/harness/update.py:36` | test_code_or_test_data | desktop/harness/update.py — QA 테스트 하네스가 일회용 테스트 CA 인증서용으로 만드는 RSA-2048 키(docstring: 'disposable updater test', 'QA process') — 테스트 지원 코드 |
| S087 | QMIG-R04 | muc111/OTRv4Plus :: `android_bridge/server_proof.py:42` | name_or_message_string | 진단 기록 검증용 SASL 메커니즘 이름 화이트리스트의 표시 문자열('SCRAM-SHA-1','DIGEST-MD5') — 메시지·이름 문자열, 알고리즘 연산 아님 |
| S091 | QMIG-R04 | wrogistefan/desktop-2fa :: `native/tools/check_lifecycle.py:44` | test_code_or_test_data | native/tools/check_lifecycle.py의 합성(Synthetic/synthetic) 계정 OFFER 테스트 입력 데이터의 "algorithm":"SHA1" — 테스트 데이터 |

FP 범주: test_code_or_test_data 3, name_or_message_string 1

## 3. 재현율 (held-out v4, seed 20270402)

- 후보 풀: 스캐너 산출과 무관하게 E4-P1c/P1d/v2/v3와 같은 광범위 키워드 정규식으로 in-scope 9,704파일 중 **365파일**이 풀에 들어갔고, 그중 **100파일**을 저장소 층화 규칙(상한 10/저장소)으로 추출.
- 표본 파일에서 블라인드로 열거한 사용 지점 **72개**(사용 지점이 있는 파일 26개), 그중 동결 스캐너 검출 **69개** → **재현율 95.8% (Wilson 95% CI 88.5–98.6%)**.
- 검출 판정은 저장소·파일·줄이 정확히 같고 규칙 가족이 라벨 가족과 일치하는 occurrence가 있는지로 계산(v2/v3와 동일한 방식).

### 가족별

| 가족 | 사용 지점 | 검출 | 미검출 |
|---|---:|---:|---:|
| AES-CBC | 2 | 2 | 0 |
| EC | 1 | 1 | 0 |
| ECDSA | 6 | 6 | 0 |
| MD5 | 7 | 6 | 1 |
| RSA | 24 | 22 | 2 |
| SHA-1 | 32 | 32 | 0 |

### 저장소별 (사용 지점이 있는 저장소)

| repo | 사용 지점 | 검출 | 재현율 |
|---|---:|---:|---:|
| molecule-dev/molecule | 21 | 19 | 90.5% |
| bitdust-io/devel | 14 | 14 | 100.0% |
| Osiris-Team/AutoPlug-Client | 12 | 12 | 100.0% |
| jimvixx/ShortMessageSecure | 10 | 10 | 100.0% |
| wrogistefan/desktop-2fa | 8 | 8 | 100.0% |
| muc111/OTRv4Plus | 3 | 3 | 100.0% |
| SEMOSS/Semoss | 2 | 1 | 50.0% |
| arn-c0de/GPG-Meister | 2 | 2 | 100.0% |

### 미검출 3건

- R013 `SEMOSS/Semoss` `src/prerna/auth/utils/reactors/admin/AdminMigrateImagesToCouchReactor.java:188` [MD5] md5Instance.digest(...)로 MD5 계산 + "md5-" 접두 Couch 첨부 다이제스트 구성
- R070 `molecule-dev/molecule` `java/core/src/main/java/dev/molecule/JsonWebToken.java:340` [RSA] instanceof RSAPrivateKey + 2048비트 검사 — RSA 키 정책 분기(경계)
- R070 `molecule-dev/molecule` `java/core/src/main/java/dev/molecule/JsonWebToken.java:356` [RSA] instanceof RSAPublicKey + 2048비트 검사 — RSA 키 정책 분기(경계)

## 4. P1c · P1d held-out · P1e held-out v2 · P1f held-out v3 · P1f in-sample · P1g held-out v4 비교 — 무엇이 달라졌나

| 실험 | 코퍼스 | 정밀도 | 재현율 | 비고 |
|---|---|---|---|---|
| E4-P1c 외부검증 | 새 20 repo (22,348파일) | 63.0% (63/100) | 51.9% (96/185) | 확장 규칙 v2, 라벨 설계에 사용 → 이후 in-sample |
| E4-P1d held-out | 새 16 repo (11,151파일) | 81.0% (81/100) | 80.4% (78/97) | 확장 규칙 v3, FP 19건 → P1e 가드 설계 재료 |
| E4-P1e held-out v2 | 새 16 repo (4,592파일) | 70.0% (70/100) | 62.3% (33/53) | P1e 가드 적용, FP 30건·미검출 20곳 → P1f 가드/패턴 설계 재료 |
| E4-P1f in-sample (v2 표본) | P1e held-out v2의 같은 봉인 표본 재채점 | 100.0% (70/70) | 100.0% (53/53) | v2 라벨을 보고 만든 P1f를 같은 표본에 재점수 — held-out 증거 아님 |
| E4-P1f held-out v3 | 새 16 repo (7,020파일, 61.0 MB) | 98.0% (98/100) | 90.5% (86/95) | P1f 동결 스캐너의 단일 held-out. 미검출 9건 → P1g 패턴 설계 재료(v3는 이제 P1g에 in-sample) |
| **E4-P1g held-out v4 (이번)** | **새 20 repo (9,704파일, 75.4 MB)** | **96.0% (96/100)** | **95.8% (69/72)** | P1g 동결 스캐너: 규칙·가드 동결 후 처음 보는 새 코드 |

- P1g는 v3에서 미검출된 9개 사용 지점(AES-CBC `cipher.init` 5, `isinstance(..., ec.SECP256R1)` 2, `md5.update` 1, JWK `"crv":"P-256"` 1)을 보고 설계했으므로 **v3·v2·P1d held-out·개발 코퍼스는 전부 P1g에 in-sample**이다. 이 v4 한 번만이 P1g의 held-out 측정이다.
- v4에서는 저장소 수를 20개로 늘리고 층화 상한을 10건/저장소(v3 20건)로 낮춰 저장소 쏠림을 줄였다. 이번 표본의 상위 5개 저장소 몫은 50/100건(최대 단일 10건, 표본에 포함된 저장소 12개)이다. v3에서는 상위 5개 저장소가 82/100건(최대 단일 20건, 표본 저장소 11개)이었다 — 쏠림은 82% → 50%로 줄었고 최대 단일 저장소 몫은 20건 → 10건이다.
- 이번 실행에서 P1g 패턴이 추가한 occurrence는 8건이다(`P1G1_aes_cbc_cipher_init` 8).
- 코퍼스가 다르므로 이전 라운드와의 정밀도·재현율 차이를 직접 인과로 읽으면 안 된다(별 수 하한이 Python 0·Java 25까지 내려간 저별 저장소 풀).

## 5. 정직한 한계

- **단일 LLM 판정자·비맹(rules-aware) 편향**: 정밀도·재현율 라벨 모두 작성자 1인(스캐너 규칙과 P1e/P1f/P1g 가드를 아는 AI)이 판정했고 검수자 간 일치도가 없다. 판정 순서는 봉인 절차를 지켰지만(두 검수 시트만 읽음), 규칙 계열을 아는 판정자의 해석 편향 가능성은 남는다.
- **경계 사례 해석**: v3 프로토콜의 해석 기준을 그대로 쓴다 — 알고리즘 이름 상수·enum 매핑, 키 타입→이름 매핑과 JWK/otpauth의 알고리즘 식별 문자열(`"kty":"EC"`, `"crv":"P-256"`), TLS named group 설정 배열의 `P-256`/`P-384`, in-scope Cipher의 `init` 줄(RSA/AES-CBC), 암호 알고리즘을 지정하는 `setBlockModes(BLOCK_MODE_CBC)`, `isinstance(curve, ec.SECP256R1)` 곡선 타입 분기는 TP/사용 지점으로 본다. 반대로 주석·docstring·임포트, 에러/로그 메시지, `MessageDigest.isEqual`, 알고리즘을 변수로 받는 범용 래퍼, 이름뿐인 식별자, AES-GCM/CTR/CFB/OFB/ECB·DES·Ed25519·X25519·SHA-2/3 사용은 FP/제외로 본다.
- **v4에서 경계로 판정한 유형(각 판정 사유에 표시)**: (1) 매니페스트/API 해시 객체의 알고리즘 이름 키로 체크섬을 골라 실제 해시 검증에 넘기는 줄(`hashField(file, "sha1")`, `hashes.get("sha1")`, `server.get("sha1")`, `jarInfo.getString("md5")`), (2) 앱 HTTPS `setIncludeCipherSuites`의 TLS 1.2 암호군 문자열(ECDSA/ECDHE_RSA/AES-CBC — scout.rt), (3) SASL 메커니즘 허용 목록의 `SCRAM-SHA-1`(실제 `mech.use_mechs` 제한에 쓰임 — OTRv4Plus), (4) 알고리즘 검증 화이트리스트·함수 기본 인자·UI 선택 항목의 `SHA1`(desktop-2fa, password_generator), (5) 키 타입/키 길이 정책 분기(`instanceof RSAPrivateKey`, `KeyAlgorithm.RSA`, `"RSA".equals(jwk.get("kty"))`), (6) 번들된 libsignal 사본(`libs/…`, settings.gradle에 include된 모듈)은 TP·사용 지점으로 봤다. 반대로 진단 기록용 SASL 메커니즘 이름 표시 목록(`server_proof.py`), 회귀·QA 테스트 하네스(`regress/`, `desktop/harness/`), 합성 테스트 입력(`native/tools/check_lifecycle.py`), 타입 주석만 있는 줄(TypedDict 필드·Literal cast)은 FP·비사용으로 봤다.
- **정밀도 표본의 틀**: 표본 추출틀이 스캐너가 이미 탐지한 occurrence 모집단이므로(면접 표본), 스캐너가 아예 놓친 유형의 오탐은 이 지표에 나타나지 않는다. 층화 상한 덕에 저장소 쏠림은 줄었지만, 한 저장소에 같은 패턴이 반복되면 표본이 그 저장소 최대 10건까지 차지할 수 있다.
- **재현율 후보 풀의 한계**: 키워드 정규식이 닿지 않는 형태는 분모에서 빠진다. 또한 같은 파일에서 여러 줄이 같은 사용 하나를 구성하는 경우(예: `getInstance`→`init`→`update`/`digest`) 줄마다 따로 셌기 때문에, 스캐너가 대표 줄 하나만 탐지하면 미검출로 집계된다.
- **표본 크기**: 정밀도 n=100, 재현율 사용 지점 n=72(사용 지점이 있는 파일 26개). 가족별 소표본은 신뢰구간이 매우 넓고, 가족별 수치는 참고용이다.
- **코퍼스 규모·대표성**: 사전 상한(레포당 6,000파일·50 MiB, pre-clone API size 300 MiB)과 bias 제외, 별 수 하한가 Python 0·Java 25까지 내려간 풀에서 뽑은 20개 저장소는 비무작위 표본이며 별 수가 낮은 저장소가 많다. 최종 코퍼스는 9,704파일·75.4 MB, occurrence 331건이다.
- **검색 질의 시점 차이**: 같은 GitHub 검색 질의를 나중에 다시 실행하면 후보가 달라질 수 있다. 선정은 커밋 SHA로 고정했고 대체(substitution)는 위에 기록했다.
- **결정적 요약 해시**: 고정 커밋·고정 파일목록·고정 판정 파일에서 계산된다(시간·절대경로 제외).
- **실행 환경**: 클론·스캔·표본 생성은 사용자 노트북(Windows, `C:\work\qmigrate_poc`)에서, 봉인·채점은 같은 고정 커밋의 리눅스 작업트리에서 수행했다. 스캔 산출물 바이트는 커밋된 LF 기준이며 `poc/src/scanner.py` 해시가 동결값과 일치함을 채점 스크립트가 확인했다.

## 6. 다음 후보 (규칙·가드는 고치지 않고 아이디어만 — 고치면 이 v4도 in-sample이 되므로 새 held-out v5가 필요)

1. 이번 v4의 미검출·FP 유형을 오류 분석해 새 패턴·가드 후보를 정리한다(다음 라운드에서만 적용).
2. 표본 설계: 저장소별 반복 패턴(같은 파일·같은 규칙)을 하나의 항목으로 묶는 클러스터 표본 또는 규칙별 층화는 사전 등록 후보로 검토한다.
3. 코퍼스 규모: 108개 제외 뒤 남는 공개 저장소 풀에서 별 수 하한이 낮아졌으므로, 다음 라운드는 코드 검색 기반 후보 수집 비중을 늘리는 방안을 사전 등록 후보로 검토한다.

## 7. LF vs CRLF (재현성 주의)

- 커밋된 산출물(JSON·마크다운·스크립트)은 Git에서 LF로 저장된다. Windows에서 `core.autocrlf=true`로 체크아웃하면 작업트리의 파일 bytes가 CRLF로 바뀌어 `sha256sum`/`SHA256SUMS_holdout_v4.txt` 검증값이 달라질 수 있다(같은 커밋의 Git blob 해시는 LF 기준).
- 클론은 `core.autocrlf=false, core.eol=lf`로 수행했고, 이번 봉인·채점 작업트리도 `core.autocrlf=false`로 체크아웃했다. `deterministic_summary` 해시는 파일 목록(경로)·occurrence의 (repo, file, line, rule_id)·판정 파일에서 계산되며 파일 내용 bytes 해시가 아니다. `scanner_sha256`은 `poc/src/scanner.py`의 작업트리 bytes 해시이므로 CRLF 체크아웃에서는 달라질 수 있다.

### 7.1 Windows 노트북 실행(331) vs Linux 샌드박스 기준 실행(332) — 차이 1건의 원인 (심볼릭 링크)

노트북 산출물의 결정적 해시 4개가 준비 단계의 Linux 샌드박스 기준값(`expected_hashes_holdout_v4.json`)과 모두 달랐다. 봉인·채점 뒤 같은 고정 커밋·같은 스캐너 해시로 Linux 샌드박스에서 `03_scan_holdout_v4.py`를 다시 실행해 대조한 결과는 다음과 같다.

- Linux 재실행 산출물 해시가 기준값과 **정확히 일치**했다: `occurrences_holdout_v4.json` `cbff06d8…61643`, `files_scanned_holdout_v4.json` `72e3ff48…79119` (332건, 9,384파일).
- 노트북 331건과의 차이는 **정확히 1건**: `muc111/OTRv4Plus` `otrv4plus_xmpp.py:3329` QMIG-R04 (Linux에만 있음). 나머지 331건은 (repo, file, line, rule_id) 집합이 동일하고, 20개 저장소의 파일 목록·스캔 파일 수·가드 억제 수·저장소별 occurrence(OTRv4Plus 제외)도 모두 같다.
- 원인은 줄바꿈(CRLF)·인코딩·정규식 차이가 아니라 그 저장소의 **심볼릭 링크 4개**다(고정 커밋 `fe172f3c…`에 존재).

| 링크 경로 | 링크 대상 | Linux(링크 체크아웃 → 링크를 따라 읽음) | Windows(core.symlinks=false → 링크 경로 문자열 파일) |
|---|---|---:|---:|
| `otrv4+.py` | `client/otrv4+.py` | 225,849 | 16 |
| `client/otrv4plus.py` | `otrv4+.py` | 225,849 | 9 |
| `client/otrv4_.py` | `otrv4+.py` | 225,849 | 9 |
| `otrv4plus_xmpp.py` | `client/otrv4plus_xmpp.py` | 168,935 | 24 |
| 합계 | | **846,482** | **58** |

- `03_scan_holdout_v4.py`의 파일 선별은 `Path.is_file()`(심볼릭 링크를 따라가 참)과 `read_bytes()`(대상 내용을 읽음)를 쓰므로, Linux 체크아웃에서는 이 4개 링크가 대상 파일 내용을 가진 별도 파일로 스테이징된다. Windows 체크아웃(기본 `core.symlinks=false`)에서는 링크가 대상 경로 한 줄짜리 일반 파일이 된다.
- 바이트 검산: OTRv4Plus in-scope 바이트 Linux 4,748,186 vs 노트북 3,901,762 → 차이 846,424 = 846,482 − 58. 나머지 19개 저장소는 in-scope 파일 수·바이트 합계가 모두 정확히 일치한다. 파일 수는 양쪽 157개로 같다.
- occurrence 1건 차이의 정체: 링크 `otrv4plus_xmpp.py`가 가리키는 `client/otrv4plus_xmpp.py`의 3329번 줄(`"SCRAM-SHA-1-PLUS", "SCRAM-SHA-1",`, QMIG-R04)이 Linux에서는 원본 경로와 링크 경로 양쪽에서 검출되어 1건 더 잡힌다 — **같은 코드 줄의 별칭 중복**이다. 나머지 세 링크가 가리키는 `client/otrv4+.py`에는 occurrence가 없어 차이가 없다. Linux에서 OTRv4Plus만 따로 스캔해 확인: 7건(노트북 6건 + 링크 별칭 1건).
- recall 후보 풀 차이 4파일: 같은 4개 링크 경로가 Linux에서는 대상 내용(키워드 포함)을 읽어 풀에 들어가고(369), Windows에서는 링크 경로 문자열뿐이라 키워드가 없어 빠진다(365). 두 풀 모두 100파일 표본(시드 20270402)을 뽑았으며, 채점은 노트북 풀(365)의 표본으로 했다.
- 채택: 사전 등록한 단일 평가 실행은 노트북 실행이므로 채점은 노트북 산출물(모집단 331, 표본 100)로 한다. Linux 기준 실행의 332는 심볼릭 링크가 만든 같은 줄의 별칭 중복 1건이라 정본 모집단으로 채택하지 않는다. 332를 모집단으로 썼다면 시드 20270401 표본 자체가 달라졌을 것이며, 그 표본은 별도로 뽑거나 채점하지 않았다.
- 다음 라운드 개선 제안(규칙·스캐너는 동결 유지): 파일 선별에서 심볼릭 링크를 제외(`not p.is_symlink()`)하거나 realpath 기준으로 중복을 제거하면 플랫폼 간 결정적 산출물이 일치한다. 이번 준비 단계의 기대 해시 대조가 MISMATCH로 나온 것도 이 때문이다.

## 8. 파일과 재현

```
exp/public_eval_20261231/p1g_holdout_v4/
  holdout_v4_protocol.md   사전 등록 프로토콜(선택 규칙·표본·판정 기준·봉인 절차)
  manifest.json            질의·필터·후보·선정·대체·bias 제외·수동 bias 검토·고정 커밋 기록
  01_collect_holdout_v4.py   후보 수집·선정 (raw/holdout_v4_*.json)
  02_clone_holdout_v4.py     고정 커밋 shallow clone + 크기 상한(대체 기록)
  03_scan_holdout_v4.py      파일 선별·스테이징·동결 P1g 스캐너 실행 → occurrences_holdout_v4.json, files_scanned_holdout_v4.json, results_scan.json
  04_sample_precision_holdout_v4.py  정밀도 표본(seed 20270401, 저장소 층화 상한 10)·검수 시트
  05_sample_recall_holdout_v4.py     독립 키워드 후보 풀(seed 20270402, 층화 상한 10)·블라인드 검수 시트
  precision_review_sheet_holdout_v4.md / recall_review_sheet_holdout_v4_blind.md  블라인드 검수 시트
  precision_verdicts_holdout_v4_blind.json / recall_verdicts_holdout_v4_blind.json  봉인 판정(스캐너 대조 전)
  sealed_blind_manifest_v4.json   봉인 해시(sealed_at_utc, 4개 SHA-256)
  06_seal_holdout_v4_blind.py    봉인 스크립트
  07_finalize_holdout_v4.py 채점 → results_holdout_v4.json, report.md, SHA256SUMS_holdout_v4.txt
  run_p1g_v4_laptop.py       노트북 원샷 오케스트레이터(02→05 + 해시 요약 + 선택적 commit/push)
```
재현(채점만): `python3 exp/public_eval_20261231/p1g_holdout_v4/07_finalize_holdout_v4.py`
(02~05는 노트북에서 실행해 커밋된 산출물이며, 06 봉인 뒤 판정 파일은 수정하지 않았다. 표본·판정을 새로 하려면 판정 파일을 다시 작성하고 봉인해야 한다.)

