# E4-P1f held-out v3 평가 — 동결된 P1f 스캐너(P1e 가드 + P1f 가드/재현 패턴)의 새 공개 저장소 1회 검증 (2027-01-01)

프로토콜: `holdout_v3_protocol.md` (사전 등록) · 스캐너: `poc/src/scanner.py` 확장 규칙 v3 + P1e 가드 `e4-p1e-v1` + P1f 가드/패턴 `e4-p1f-v1`, `include_extended_rules=True, include_p1e_guards=True, include_p1f_guards=True`, SHA-256 `40f9df1a8240623734d15b5da92734a966a21404f32f932d438b26f48d698ed4` **동결(무수정)**

## 0. 결론 요약 (한 눈에)

| 실험 | 정밀도 (Wilson 95% CI) | 재현율 (Wilson 95% CI) | 사전 기준 (≥85% / ≥70%) 판정 |
|---|---|---|---|
| E4-P1c 외부검증 (새 20 repo, 확장규칙 v2) | 63.0% (63/100) · CI 53.2–71.8% | 51.9% (96/185) · CI 44.7–59.0% | — |
| E4-P1d held-out (새 16 repo, 확장규칙 v3) | 81.0% (81/100) · CI 72.2–87.5% | 80.4% (78/97) · CI 71.4–87.1% | — |
| E4-P1e held-out v2 (새 16 repo, 확장규칙 v3 + P1e 가드) | 70.0% (70/100) · CI 60.4–78.1% | 62.3% (33/53) · CI 48.8–74.1% | — |
| E4-P1f in-sample (P1e held-out v2의 같은 봉인 표본 재채점 — 라벨 설계에 사용, held-out 증거 아님) | 100.0% (70/70) · CI 94.8–100.0% | 100.0% (53/53) · CI 93.2–100.0% | — |
| E4-P1f in-sample (P1d held-out의 같은 봉인 표본 재채점 — in-sample) | 100.0% (80/80) · CI 95.4–100.0% | 80.4% (78/97) · CI 71.4–87.1% | — |
| **E4-P1f held-out v3 (이번, 새 16 repo)** | **98.0% (98/100) · Wilson 95% CI 93.0–99.4%** | **90.5% (86/95) · Wilson 95% CI 83.0–94.9%** | 정밀도 충족 / 재현율 충족 |

- **이번 held-out v3 판정: 정밀도 기준 충족 (≥85%), 재현율 기준 충족 (≥70%) → 종합 PASS** — 사전에 정한 기준을 그대로 적용했고 결과를 보고 기준을 바꾸지 않았다.
- 규칙·가드·필터·스캐너 소스는 수정하지 않았고, 판정은 스캐너 탐지 대조 전에 봉인했다(`precision_verdicts_holdout_v3_blind.json`, `recall_verdicts_holdout_v3_blind.json`; 봉인 해시는 `sealed_blind_manifest_v3.json`에 기록되고 이 스크립트가 재검증).
- 결정적 요약 SHA-256: **`fd3e94129b0c892437d5ab681e7b5fb93f359a440628ba73965b20590b968ca1`**
- 코퍼스 비겹침 확인: 선택 16개 저장소의 저장소명·소유자(org) 겹침 각각 0건 / 0건 (기존 92개 대비).

## 1. held-out v3 코퍼스 (새 저장소, 기존 92개와 저장소·소유자·파일 비겹침)

선택 규칙은 `holdout_v3_protocol.md` §2에 사전 등록: Python 8 + Java 8, 소유자(org) 단위까지 이전 E4-P1/P1b/P1c/P1d held-out/P1e held-out v2 92개 저장소와 비겹침, 고정 커밋 SHA, 파일·바이트 상한(사전), 테스트/벡터·암호 라이브러리 구현체·메타도구 제외(사유 기록).

| lang | repo | stars | license | commit | in-scope files | bytes | scanned | P1e 경로제외 | P1e 억제 | P1f 경로제외 | P1f 억제 | occurrences |
|---|---|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| python | karan51ngh/RedditRefresh | 54 | gpl-3.0 | `b95ca4356247` | 6 | 13,598 | 6 | 0 | 0 | 0 | 0 | 0 |
| python | dispel/jak | 51 | apache-2.0 | `61427bbecf6c` | 12 | 43,152 | 12 | 0 | 0 | 0 | 0 | 1 |
| python | microsoft/scitt-ccf-ledger | 51 | mit | `833d3f7298a0` | 25 | 188,808 | 25 | 0 | 4 | 0 | 0 | 18 |
| python | techlinn/WhatThePy | 48 | mit | `9bcf1b6eedbc` | 18 | 88,726 | 18 | 0 | 0 | 0 | 0 | 0 |
| python | Anish-M-code/pqcrypt | 45 | mit | `3e4254890f2b` | 1 | 37,732 | 1 | 0 | 0 | 0 | 0 | 16 |
| python | tmo1/fidovault | 43 | gpl-3.0 | `99bbea49e014` | 1 | 18,621 | 1 | 0 | 0 | 0 | 0 | 0 |
| python | frispete/keyrings.cryptfile | 42 | mit | `9b60e4657229` | 8 | 29,446 | 8 | 0 | 0 | 0 | 0 | 0 |
| python | Omophagos/International-Dollar | 40 | mit | `8c36817251d4` | 87 | 1,962,067 | 87 | 0 | 0 | 0 | 0 | 1 |
| java | seqra/opentaint | 184 | apache-2.0 | `b6a965110406` | 272 | 367,252 | 272 | 0 | 0 | 0 | 0 | 0 |
| java | sysoppl/Calendar-CE | 108 | agpl-3.0 | `848255812d13` | 64 | 428,586 | 63 | 0 | 0 | 0 | 0 | 6 |
| java | dora4/dora | 101 | apache-2.0 | `9b91346c4ebb` | 110 | 764,625 | 110 | 0 | 0 | 0 | 2 | 18 |
| java | harimoradiya/androidtvremote | 95 | apache-2.0 | `16c68f0bb9d2` | 211 | 2,938,988 | 211 | 0 | 0 | 0 | 0 | 6 |
| java | enkan/enkan | 88 | epl-2.0 | `dc69ed1d2367` | 388 | 1,277,487 | 388 | 0 | 0 | 0 | 0 | 24 |
| java | marcocorvi/topodroid | 82 | gpl-3.0 | `8723c707bdeb` | 750 | 8,950,789 | 750 | 0 | 0 | 0 | 0 | 2 |
| java | FgForrest/evitaDB | 71 | other | `8d60bcb74239` | 4,653 | 41,502,099 | 4,270 | 2 | 0 | 12 | 0 | 3 |
| java | philterd/philter | 69 | apache-2.0 | `b8df61b5cc95` | 414 | 2,352,851 | 414 | 0 | 0 | 0 | 0 | 16 |
| | **합계** | | | | **7,020** | **60,964,827** | **6,636** | **2** | **4** | **12** | **2** | **111** |

- 스캔 파일 6,636 (스캐너 스킵 370, P1e 경로 가드 제외 2파일, P1f 경로 가드 제외 12파일), UTF-8 실패 0, 비정규 파일 0, 스캔 290.087s
- **P1e 가드 억제**: 경로 가드 2파일, 라인 가드 4건 — `G2_python_isinstance_typecheck` 4
- **P1f 가드 억제**: 경로 가드 12파일, 라인 가드 2건 — `F3_method_declaration_name` 2
- 대체(substitutions, 스캔 전 기록 0건): 없음 — 선정 16개 저장소가 그대로 스캔됨
- 별 수 하한 하향(사전 규칙, 클론 전): Python `[100, 75, 50, 25]`, Java `[200, 175, 150, 125, 100, 75, 50]` — 상세는 `manifest.json`의 `queries`/`search_attempts`.
- 클론 전 수동 bias 검토 제외 38건 중 v3 신규 20건 + v2 재검토 18건 — 근거는 `manifest.json`의 `pre_clone_bias_review`.
- 규칙별 occurrence: QMIG-R01 1, QMIG-R02 10, QMIG-R03 0, QMIG-R04 7, QMIG-R05 23, QMIG-R06 0, QMIG-R07 0, QMIG-R08 36, QMIG-R09 15, QMIG-R10 13, QMIG-R11 0, QMIG-R12 6
- 양자취약 75건 / 고전적 취약 36건 (스캐너 분류).

## 2. 정밀도 (held-out v3, seed 20270301, 모집단 111건 중 100건 표본, 저장소 층화 상한 20/저장소)

- **TP 98 / FP 2 → 정밀도 98.0% (Wilson 95% CI 93.0–99.4%)**
- 판정 기준은 E4-P1c/P1d/P1e와 동일(TP=실제 레거시 알고리즘 사용/선택/등록/맵/구현, FP=주석·임포트·식별자/타입뿐인 줄·메시지/표시 문자열·문서 예시·헤더 이름·테스트 데이터·다른 알고리즘 등).
- 판정은 규칙과 무관하게 두 검수 시트(`precision_review_sheet_holdout_v3.md`, `recall_review_sheet_holdout_v3_blind.md`)만 읽고 내린 단일 LLM 판정자의 블라인드 판정이다(§5 한계 참조).

### 규칙별

| 규칙 | 이름 | TP | FP |
|---|---|---:|---:|
| QMIG-R01 | RSA-2048 | 1 | 0 |
| QMIG-R02 | ECDSA-P256 | 8 | 1 |
| QMIG-R03 | AES-128-CBC | 0 | 0 |
| QMIG-R04 | SHA-1 | 7 | 0 |
| QMIG-R05 | MD5 | 19 | 1 |
| QMIG-R06 | TLS-ECDHE-RSA-AES128-CBC-SHA | 0 | 0 |
| QMIG-R07 | TLS-RSA-AES128-CBC-SHA256 | 0 | 0 |
| QMIG-R08 | RSA (legacy API) | 32 | 0 |
| QMIG-R09 | EC (legacy API) | 14 | 0 |
| QMIG-R10 | ECDSA (legacy API) | 11 | 0 |
| QMIG-R11 | AESManaged (.NET) | 0 | 0 |
| QMIG-R12 | AES-CBC | 6 | 0 |

### 저장소별 (표본에 포함된 저장소)

| repo | TP | FP | 정밀도 |
|---|---:|---:|---:|
| enkan/enkan | 19 | 1 | 95.0% (19/20) |
| microsoft/scitt-ccf-ledger | 17 | 0 | 100.0% (17/17) |
| dora4/dora | 16 | 0 | 100.0% (16/16) |
| philterd/philter | 14 | 1 | 93.3% (14/15) |
| Anish-M-code/pqcrypt | 14 | 0 | 100.0% (14/14) |
| sysoppl/Calendar-CE | 6 | 0 | 100.0% (6/6) |
| harimoradiya/androidtvremote | 5 | 0 | 100.0% (5/5) |
| FgForrest/evitaDB | 3 | 0 | 100.0% (3/3) |
| marcocorvi/topodroid | 2 | 0 | 100.0% (2/2) |
| Omophagos/International-Dollar | 1 | 0 | 100.0% (1/1) |
| dispel/jak | 1 | 0 | 100.0% (1/1) |

### FP 2건

| # | rule | repo :: file:line | 범주 | 사유 |
|---|---|---|---|---|
| S045 | QMIG-R05 | enkan/enkan :: `enkan-web/src/main/java/enkan/web/collection/Headers.java:21` | string_identifier_not_algorithm | HTTP 헤더 키워드 목록의 문자열 "MD5"(Content-MD5 헤더 이름) — 알고리즘 연산이 아닌 헤더 이름 문자열 |
| S080 | QMIG-R02 | philterd/philter :: `src/main/java/ai/philterd/philter/config/ApiDocumentationConfig.java:99` | name_or_message_string | OpenAPI 문서 스키마의 example("P-256") — API 문서화용 예시 문자열(알고리즘 연산 아님) |

FP 범주: string_identifier_not_algorithm 1, name_or_message_string 1

## 3. 재현율 (held-out v3, seed 20270302)

- 후보 풀: 스캐너 산출과 무관하게 E4-P1c/P1d/v2와 같은 광범위 키워드 정규식으로 in-scope 7,020파일 중 **84파일**이 풀에 들어갔고, 그중 **84파일**을 저장소 층화 규칙(상한 17/저장소)으로 추출(풀 전체가 표본이 됨).
- 표본 파일에서 블라인드로 열거한 사용 지점 **95개**(사용 지점이 있는 파일 22개), 그중 동결 스캐너 검출 **86개** → **재현율 90.5% (Wilson 95% CI 83.0–94.9%)**.
- 검출 판정은 저장소·파일·줄이 정확히 같고 규칙 가족이 라벨 가족과 일치하는 occurrence가 있는지로 계산(v2와 동일한 방식).

### 가족별

| 가족 | 사용 지점 | 검출 | 미검출 |
|---|---:|---:|---:|
| AES-CBC | 11 | 6 | 5 |
| EC | 21 | 18 | 3 |
| ECDSA | 6 | 6 | 0 |
| MD5 | 23 | 22 | 1 |
| RSA | 28 | 28 | 0 |
| SHA-1 | 6 | 6 | 0 |

### 저장소별 (사용 지점이 있는 저장소)

| repo | 사용 지점 | 검출 | 재현율 |
|---|---:|---:|---:|
| dora4/dora | 20 | 18 | 90.0% |
| Anish-M-code/pqcrypt | 16 | 16 | 100.0% |
| microsoft/scitt-ccf-ledger | 15 | 13 | 86.7% |
| philterd/philter | 15 | 14 | 93.3% |
| enkan/enkan | 11 | 11 | 100.0% |
| marcocorvi/topodroid | 5 | 2 | 40.0% |
| FgForrest/evitaDB | 4 | 3 | 75.0% |
| harimoradiya/androidtvremote | 4 | 4 | 100.0% |
| sysoppl/Calendar-CE | 4 | 4 | 100.0% |
| dispel/jak | 1 | 1 | 100.0% |

### 미검출 9건

- R006 `FgForrest/evitaDB` `evita_common/src/main/java/io/evitadb/utils/StringUtils.java:404` [MD5] MD5 MessageDigest.update 호출
- R028 `dora4/dora` `dora-mvvm/src/main/java/dora/util/CryptoUtils.java:195` [AES-CBC] AES-CBC Cipher init(ENCRYPT_MODE, AES key, iv)
- R028 `dora4/dora` `dora-mvvm/src/main/java/dora/util/CryptoUtils.java:235` [AES-CBC] AES-CBC Cipher init(DECRYPT_MODE, AES key, iv)
- R057 `marcocorvi/topodroid` `src/com/topodroid/util/TDKey.java:35` [AES-CBC] KeyGenParameterSpec.setBlockModes(KeyProperties.BLOCK_MODE_CBC) — AES 키에 CBC 모드 지정
- R057 `marcocorvi/topodroid` `src/com/topodroid/util/TDKey.java:50` [AES-CBC] AES-CBC Cipher init(ENCRYPT_MODE, sk)
- R057 `marcocorvi/topodroid` `src/com/topodroid/util/TDKey.java:70` [AES-CBC] AES-CBC Cipher init(DECRYPT_MODE, sk, iv)
- R058 `microsoft/scitt-ccf-ledger` `pyscitt/pyscitt/crypto.py:103` [EC] isinstance(curve, ec.SECP256R1) 분기
- R058 `microsoft/scitt-ccf-ledger` `pyscitt/pyscitt/crypto.py:383` [EC] isinstance(key.curve, ec.SECP256R1) 분기
- R065 `philterd/philter` `src/main/java/ai/philterd/philter/data/services/StoredSigningKeyDataService.java:313` [EC] JWK 문자열의 "kty":"EC","crv":"P-256" 식별자

## 4. P1c · P1d held-out · P1e held-out v2 · P1f in-sample · P1f held-out v3 비교 — 무엇이 달라졌나

| 실험 | 코퍼스 | 정밀도 | 재현율 | 비고 |
|---|---|---|---|---|
| E4-P1c 외부검증 | 새 20 repo (22,348파일) | 63.0% (63/100) | 51.9% (96/185) | 확장 규칙 v2, 라벨 설계에 사용 → 이후 in-sample |
| E4-P1d held-out | 새 16 repo (11,151파일) | 81.0% (81/100) | 80.4% (78/97) | 확장 규칙 v3, FP 19건 → P1e 가드 설계 재료 |
| E4-P1e held-out v2 | 새 16 repo (4,592파일) | 70.0% (70/100) | 62.3% (33/53) | P1e 가드 적용, FP 30건·미검출 20곳 → P1f 가드/패턴 설계 재료 |
| E4-P1f in-sample (v2 표본) | P1e held-out v2의 같은 봉인 표본 재채점 | 100.0% (70/70) | 100.0% (53/53) | v2 라벨을 보고 만든 P1f를 같은 표본에 재점수 — held-out 증거 아님 |
| E4-P1f in-sample (P1d 표본) | P1d held-out의 같은 봉인 표본 재채점 | 100.0% (80/80) | 80.4% (78/97) | in-sample |
| **E4-P1f held-out v3 (이번)** | **새 16 repo (7,020파일, 61.0 MB)** | **98.0% (98/100)** | **90.5% (86/95)** | 규칙·가드 동결 후 처음 보는 새 코드 |

- P1f in-sample의 100.0%는 v2의 FP 30건·미검출 20곳을 보고 만든 가드·패턴을 같은 표본에 다시 점수 매긴 값이다. 이번 v3는 규칙·가드를 한 글자도 고치지 않고 새 저장소에서 한 번만 측정한 값이다.
- 이번 v3 정밀도 98.0%는 P1e held-out v2(70.0%)·P1d held-out(81.0%)보다 높지만, 코퍼스가 다르므로 직접 인과로 읽으면 안 된다. v3 코퍼스는 별 수 하한이 25/50까지 내려간 작은 풀에서 뽑혀 P1e v2(4,592파일, 195 occurrence)보다 훨씬 작고(111 occurrence), 표본 100건의 대부분이 5개 저장소(enkan 20, scitt-ccf-ledger 17, dora 16, philter 15, pqcrypt 14)에 집중됐다. pqcrypt 한 파일의 `hashlib.md5(public_key)` 반복 14건이 전부 TP가 되면서 정밀도를 크게 끌어올렸다.
- 재현율 90.5%는 P1e v2(62.3%)·P1d(80.4%)보다 높다. 다만 v3의 미검출 9건은 대부분 AES-CBC `cipher.init(...)` 줄, `isinstance(curve, ec.SECP256R1)` 타입 분기, JWK 문자열, `md5.update()` 같은 형태로, 스캐너가 '변환 선택 줄(getInstance 등)'만 잡고 그 실행 줄은 잡지 않는 경향을 보여준다.

## 5. 정직한 한계

- **단일 LLM 판정자·비맹(rules-aware) 편향**: 정밀도·재현율 라벨 모두 작성자 1인(스캐너 규칙과 P1f 가드를 아는 AI)이 판정했고 검수자 간 일치도가 없다. 판정 순서는 봉인 절차를 지켰지만(두 검수 시트만 읽음), 규칙 계열을 아는 판정자의 해석 편향 가능성은 남는다.
- **경계 사례 해석(봉인 판정 파일에 사유 기록)**: 아래 유형은 TP/사용 지점으로 판정했다 — ① 알고리즘 이름 상수·enum 매핑(`RSA`,`AES/CBC/PKCS5Padding`, `ECDSA_P256_SHA256`, `HMAC_ALGORITHM="HmacSHA1"`), ② 키 타입→이름 매핑(`return "rsa"`)과 JWK/otpauth의 알고리즘 식별 문자열(`"kty":"RSA"`, `algorithm=SHA1`), ③ TLS named group 설정 배열의 `P-256`/`P-384`, ④ in-scope Cipher의 `init` 줄(RSA/AES-CBC), ⑤ 생성자 기본 인자 `mode=AES.MODE_CBC`. 반대로 FP/제외로 판정한 유형 — HTTP 헤더 키워드 목록의 `"MD5"`(S045), OpenAPI 문서 `example("P-256")`(S080), 주석·docstring·임포트, 에러/로그 메시지, `MessageDigest.isEqual`, 알고리즘을 변수로 받는 범용 래퍼(`getInstance(cryptoParams.H)`, `Signature.getInstance(algorithm.jcaName())`), 이름뿐인 식별자(`ecdsa` 필드·메서드명), AES-GCM/CTR/CFB/OFB/ECB·DES·Ed25519·X25519·SHA-2/3 사용.
- **정밀도 표본의 틀**: 표본 추출틀이 스캐너가 이미 탐지한 occurrence 모집단이므로(면접 표본), 스캐너가 아예 놓친 유형의 오탐은 이 지표에 나타나지 않는다. 또한 v3 모집단 111건 중 pqcrypt 16건·enkan 24건처럼 소수 저장소·단일 패턴이 큰 비중을 차지해, TP/FP 비율이 저장소 구성에 민감하다(n=100, Wilson CI 반폭 약 ±3%p).
- **재현율 후보 풀의 한계**: 키워드 정규식이 닿지 않는 형태(예: `private_key.sign(...)`처럼 키워드 없는 호출)는 분모에서 빠진다. 또한 같은 파일에서 여러 줄이 같은 사용 하나를 구성하는 경우(예: `getInstance`→`init`→`update`/`digest`) 줄마다 따로 셌기 때문에, 스캐너가 대표 줄 하나만 탐지하면 미검출로 집계된다(이번 미검출 9건 중 5건이 이 유형). 한 줄에 두 규칙이 걸린 경우(S095/S096, S099/S100)는 정밀도 표본에서 각각 한 항목으로 계산했다.
- **표본 크기**: 정밀도 n=100, 재현율 사용 지점 n=95(사용 지점이 있는 파일 22개). 가족별 소표본(AES-CBC 11, ECDSA 6, SHA-1 6)은 신뢰구간이 매우 넓고, 가족별 수치는 참고용이다.
- **코퍼스 규모·대표성**: 사전 상한(레포당 6,000파일·50 MiB, pre-clone API size 300 MiB)과 bias 제외, 별 수 하한 대폭 하향(Python 25, Java 50) 때문에 최종 코퍼스는 7,020파일·61.0 MB(111 occurrence)로 P1d held-out(11,151파일)·P1e v2(4,592파일)보다 작다. 16개 저장소는 비무작위 표본이며 별 수가 낮은 저장소가 많다(최고 184, 최저 40).
- **검색 질의 시점 차이**: 같은 GitHub 검색 질의를 나중에 다시 실행하면 후보가 달라질 수 있다. 선정은 커밋 SHA로 고정했고 대체(substitution)는 없었다.
- **결정적 요약 해시**: 고정 커밋·고정 파일목록·고정 판정 파일에서 계산된다(시간·절대경로 제외).
- **이번 실행의 재현 환경 차이**: 클론·스캔·표본 생성은 사용자 PC(Windows, `C:\work\qmigrate_poc`)에서 이뤄졌고, 봉인·채점은 같은 고정 커밋의 별도 리눅스 작업트리에서 수행했다. 스캔 산출물 바이트는 커밋된 LF 기준이며 `poc/src/scanner.py` 해시가 동결값과 일치함을 채점 스크립트가 확인했다.

## 6. 다음 후보 (규칙·가드는 고치지 않고 아이디어만 — 고치면 이 v3도 in-sample이 되므로 새 held-out v4가 필요)

1. AES-CBC `cipher.init(...)`·`Mac.getInstance(HMAC_ALGORITHM)`처럼 실제 실행 줄을 놓치는 `init`/실행 줄 패턴 보강 검토(이번 미검출의 다수).
2. `KeyFactory.getInstance("EC")`·`generate_ec_keypair(... or "P-256")`는 잡혔지만 `isinstance(curve, ec.SECP256R1)`·`isinstance(key.curve, ec.SECP256R1)` 타입 분기와 JWK 문자열(`kty`/`crv`)은 놓쳤다 — 곡선 타입 분기 패턴 후보.
3. 정밀도 쪽에서는 새 FP 유형이 이번 표본에 거의 없었다(2건: 헤더 키워드 목록, OpenAPI 문서 예시). 새 v4에서 다른 코퍼스 유형(생성 파서·데이터 파일 등)이 나오면 그때 재검토.
4. 표본 설계: 모집단이 작아 저장소 층화 상한이 표본의 대부분을 5개 저장소에 몰아넣는다. v4에서는 저장소당 상한 축소 또는 규칙별 층화를 사전 등록 후보로 검토.

## 7. LF vs CRLF (재현성 주의)

- 커밋된 산출물(JSON·마크다운·스크립트)은 Git에서 LF로 저장된다. Windows에서 `core.autocrlf=true`로 체크아웃하면 작업트리의 파일 bytes가 CRLF로 바뀌어 `sha256sum`/`SHA256SUMS_holdout_v3.txt` 검증값이 달라질 수 있다(같은 커밋의 Git blob 해시는 LF 기준).
- 클론은 `core.autocrlf=false, core.eol=lf`로 수행했고, 이번 봉인·채점 작업트리도 `core.autocrlf=false`로 체크아웃했다. `deterministic_summary` 해시는 파일 목록(경로)·occurrence의 (repo, file, line, rule_id)·판정 파일에서 계산되며 파일 내용 bytes 해시가 아니다. `scanner_sha256`은 `poc/src/scanner.py`의 작업트리 bytes 해시이므로 CRLF 체크아웃에서는 달라질 수 있다.

## 8. 파일과 재현

```
exp/public_eval_20261231/p1f_holdout_v3/
  holdout_v3_protocol.md   사전 등록 프로토콜(선택 규칙·표본·판정 기준·봉인 절차)
  manifest.json            질의·필터·후보·선정·대체·bias 제외·수동 bias 검토·고정 커밋 기록
  01_collect_holdout_v3.py   후보 수집·선정 (raw/holdout_v3_*.json)
  02_clone_holdout_v3.py     고정 커밋 shallow clone + 크기 상한(대체 기록)
  03_scan_holdout_v3.py      파일 선별·스테이징·동결 P1f 스캐너 실행 → occurrences_holdout_v3.json, files_scanned_holdout_v3.json, results_scan.json
  04_sample_precision_holdout_v3.py  정밀도 표본(seed 20270301, 저장소 층화)·검수 시트
  05_sample_recall_holdout_v3.py     독립 키워드 후보 풀(seed 20270302)·블라인드 검수 시트
  precision_review_sheet_holdout_v3.md / recall_review_sheet_holdout_v3_blind.md  블라인드 검수 시트
  precision_verdicts_holdout_v3_blind.json / recall_verdicts_holdout_v3_blind.json  봉인 판정(스캐너 대조 전)
  sealed_blind_manifest_v3.json   봉인 해시(sealed_at_utc, 4개 SHA-256)
  07_finalize_holdout_v3.py 채점 → results_holdout_v3.json, report.md, SHA256SUMS_holdout_v3.txt
```
재현(채점만): `python3 exp/public_eval_20261231/p1f_holdout_v3/07_finalize_holdout_v3.py`
(01~05는 Windows PC에서 실행해 커밋된 산출물이며, 06 봉인 뒤 판정 파일은 수정하지 않았다. 표본·판정을 새로 하려면 판정 파일을 다시 작성하고 봉인해야 한다.)

