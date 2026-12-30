# E4-P2 — 공개 인증서 코퍼스(CCADB) 실측

- 프로토콜: `documents/qmigrate_public_eval_protocol_20261231.md` — E4-P2 절 (지표 사전 고정, 변경 없음)
- 실행일: 2026-12-31 (KST) · 브랜치 `exp/e4-p2-public-certs` (base `6e1a36c`)
- 스캔 대상 코드: `poc/src/scanner.py` (`SCANNER_VERSION 0.2.0`) — `_scan_cert(rel, path)` 경로
- 환경: Python 3.12.16 · cryptography 50.0.2 · OpenSSL 3.5.10

모든 수치는 이 디렉터리의 JSON 산출물에서만 인용했다: `results.json`(본 실험), `crosscheck_openssl.json`(독립 교차검증 1), `crosscheck_ccadb_v5.json`(교차검증 2).

## 1. 데이터와 라이선스

| 항목 | 값 |
|---|---|
| 원천 | Mozilla CCADB → 현재 Common CA Database (Linux Foundation), <https://www.ccadb.org/resources> |
| 사용 조건 | CCADB Data Usage Terms — **CDLA-Permissive-2.0**, 재배포/파생 시 CCADB 출처 표기 필요 (<https://www.ccadb.org/rootstores/usage#ccadb-data-usage-terms>, 2026-12-31 확인) |
| 원본(커밋 안 함) | `AllCertificatePEMsCSVFormat?NotBeforeDecade=2010`(컬럼 `SHA-256 Fingerprint`, `X.509 Certificate (PEM)`) |
| 다운로드 | 2026-12-30T22:59:25Z→22:59:27Z (2.12 s, HTTP 200, 단일 스트리밍 요청 curl exit 0) |
| 크기·해시 | **9,882,790 bytes**, SHA-256 `30f6c8db28e7df5bc32dcce30cbec87d4e560b1822da2990622b29f6a6a5f095` |
| 행 수 | **4,759행** (전량). 상한(cap) 미적용·잘림 없음 — 파일이 완전한 `END CERTIFICATE` 레코드로 끝남을 확인 |
| 중복 | SHA-256 지문 기준 고유 **4,754장**(4개 지문이 중복 → 5행 초과). N=4,759는 행 기준 |
| 구성 | CCADB가 보관하는 **루트·중간 CA 인증서**만(유효기간 시작 2010–2019년대). V5 메타데이터 조인 기준 중간 4,477행 / 루트 282행. 말단(leaf)·TLS 서버 인증서는 포함되지 않음 |
| 교차확인용 2차 자료 | `AllCertificateRecordsCSVFormatV5` — 11,637,177 bytes, SHA-256 `127f8807191164411ca34fab8fc61e3465dd4015668f9d742d60061533bf8f4b`, 10,507행(그중 Valid From 2010–2019: 4,774레코드·4,769 고유 지문) |

원본 CSV는 CDLA 조건과 저장소 크기 때문에 커밋하지 않았다(`manifest.json`에 URL·시각·바이트·SHA-256·행 수 기록). 무작위 표본이 아니라 **보고서 전량**이므로 "다운로드 순서 앞부분" 한계는 해당 없음.

## 2. 결과 요약

### 2.1 규칙별 검출 수 (스캐너 `_scan_cert`, N=4,759)

| 규칙 | 알고리즘 | 검출 | N 대비 | cryptography 오라클 | OpenSSL 교차검증 |
|---|---|---:|---:|---:|---:|
| QMIG-R01 | RSA-2048 공개키 | **3,208** | 67.41% | 3,208 | 3,217 (포함: 스캐너 파싱 실패 9건) |
| QMIG-R02 | ECDSA P-256(secp256r1) 공개키 | **223** | 4.69% | 223 | 223 |
| QMIG-R04 | SHA-1 인증서 서명 | **994** | 20.89% | 994 | 994 |
| **≥1개 규칙** | | **3,546** | **74.51%** | 3,546 | — |

규칙 조합별: R01만 2,329 · **R01+R04 879** · R02만 223 · R04만 115 · **해당 없음 1,213 (25.49%)**

규칙 미해당 1,213건의 내역(규칙 범위 밖이 대부분):
- RSA-4096(비-SHA-1) 986 (sha256 813, sha384 114, sha512 59)
- EC P-384 205 (ecdsa-SHA384 154, ecdsa-SHA256 22, sha384WithRSA 18, sha256WithRSA 11)
- RSA-3072 7 · EC P-521 3 · RSA-2045 1(비표준 키 길이) · **파싱 실패 11**

→ "규칙 해당 없음"은 안전을 뜻하지 않는다. RSA-4096·EC P-384 등은 양자 취약하지만 규칙셋(R01=정확히 2048, R02=secp256r1, R04=SHA-1 서명) 범위 밖이다.

### 2.2 키·서명 분포 (cryptography 파싱 성공 4,748장 기준)

**공개키 알고리즘**: RSA 4,317 (90.92%) · EC 431 (9.08%)

**공개키 파라미터**

| 키 | 장 수 | 비율 |
|---|---:|---:|
| RSA-2048 | 3,208 | 67.57% |
| RSA-4096 | 1,099 | 23.15% |
| EC P-256 (secp256r1) | 223 | 4.70% |
| EC P-384 (secp384r1) | 205 | 4.32% |
| RSA-3072 | 7 | 0.15% |
| EC P-521 (secp521r1) | 3 | 0.06% |
| RSA-1024 | 2 | 0.04% |
| RSA-2045 | 1 | 0.02% |

**서명 해시**: sha256 3,051 (64.26%) · sha1 994 (20.94%) · sha384 633 (13.33%) · sha512 70 (1.47%)

**서명 알고리즘 OID**: sha256WithRSAEncryption 2,965 · sha1WithRSAEncryption 994 · sha384WithRSAEncryption 349 · ecdsa-with-SHA384 284 · ecdsa-with-SHA256 86 · sha512WithRSAEncryption 67 · ecdsa-with-SHA512 3
(공개키 주체와 서명 알고리즘은 독립이다. 예: EC P-256 키를 RSA CA가 sha256WithRSA로 서명한 인증서 35장.)

**유효기간 시작 연도**: 2010년 369 … 2019년 566 — 보고서 조건(2010년대)과 일치.

## 3. 독립 오라클과의 일치 (프로토콜 §E4-P2)

오라클: `cryptography`로 X.509를 따로 파싱해 규칙을 재계산(R01 = RSA key_size==2048, R02 = EC curve secp256r1, R04 = signature_hash_algorithm.name == sha1).

| 지표 | 값 |
|---|---|
| 인증서 단위 완전 일치 | **4,759 / 4,759 (100.00%)** — 불일치 0 |
| 규칙×인증서 이진 셀 정확도 | 14,277 / 14,277 (100.00%) · TP 4,425 · FP 0 · FN 0 · TN 9,852 |
| 규칙별 precision / recall | R01 1.000 / 1.000 · R02 1.000 / 1.000 · R04 1.000 / 1.000 |
| 파싱 실패 | 11장 (0.23%) — 스캐너·오라클 모두 예외 → 빈 결과로만 "일치" (아래 §4) |

**주의(해석)**: 이 오라클은 스캐너와 같은 `cryptography` 파서·같은 규칙 정의를 재서술한 것이라 규칙 구현의 내부 일관성 검사에 가깝다. 파서 독립성은 §5의 OpenSSL 교차검증으로 보완했다.

## 4. 발견 사항 — 스캐너 `_scan_cert`가 파싱하지 못하는 인증서 11장

`_scan_cert`는 `x509.load_pem_x509_certificate` 예외를 잡지 않는다. 이 실험 하네스는 예외를 잡아 오류로 세었다(스캐너 자체는 수정하지 않음).

| 원인(ASN.1 위치) | 장 수 | 행 번호 | OpenSSL 3.5.10 |
|---|---:|---|---|
| `Extension::critical` EncodedDefault | 6 | 3920–3925 | 파싱됨 · 전부 RSA-2048 + sha256WithRSAEncryption → R01 대상 |
| `AttributeValue::PrintableString` | 3 | 3639, 3658, 3672 | 파싱됨 · 전부 RSA-2048 + sha256WithRSAEncryption → R01 대상 |
| `Validity::not_before` UtcTime (비정상 UTCTime — 초 누락 등) | 2 | 0(StartCom CA G2), 763(Certum CA) | **파싱 실패** |

→ 스캐너는 실공개 코퍼스에서 0.23%를 조용히(예외로) 놓친다. 그중 9장은 OpenSSL로는 정상 파싱되는 RSA-2048 인증서라 **R01 미검출(재현율 손실)**로 이어진다.

## 5. 독립 교차검증 — OpenSSL CLI (보조)

같은 4,759장을 `openssl x509 -noout -text`로 프로파일링(OpenSSL 3.5.10, 8 workers). 서명 알고리즘은 바깥 `Certificate.signatureAlgorithm` 값(TBS 필드가 아님) 사용.

| 지표 | 값 |
|---|---|
| OpenSSL 파싱 | 4,757 / 4,759 (실패 2장 = §4의 UTCTime 2장) |
| 비교 가능 | 4,757장 |
| 인증서 단위 완전 일치 | **4,748 / 4,757 = 99.81%** |
| 불일치 | **9건 — 전부 "QMIG-R01 스캐너 누락"**(§4의 파싱 예외 9장) |
| QMIG-R01 | TP 3,208 · FN 9 · FP 0 → recall 99.72% · precision 100% |
| QMIG-R02 | TP 223 · FP 0 · FN 0 → 100% / 100% |
| QMIG-R04 | TP 994 · FP 0 · FN 0 → 100% / 100% |
| TBS↔바깥 서명 알고리즘 불일치 인증서 | 3장(행 1113·1172·1234: 바깥 sha1WithRSAEncryption, TBS sha384WithRSAEncryption) — 두 도구 모두 바깥 값을 사용해 R04로 일치 |
| OpenSSL 분포 | 키: RSA-2048 3,217 · RSA-4096 1,099 · EC-P-256 223 · EC-P-384 205 · RSA-3072 7 · EC-P-521 3 · RSA-1024 2 · RSA-2045 1 / 서명: sha256WithRSA 2,974 · sha1WithRSA 994 · sha384WithRSA 349 · ecdsa-with-SHA384 284 · ecdsa-with-SHA256 86 · sha512WithRSA 67 · ecdsa-with-SHA512 3 |

## 6. 교차확인 — CCADB V5 메타데이터 조인 (보조, 프로토콜 5단계)

V5 리포트에는 키 크기·서명 알고리즘 컬럼이 없어 **서명 알고리즘 교차확인용으로는 쓸 수 없다**. 대신 코퍼스 동일성·유효기간을 확인했다.

- PEM 4,759행 **전부** V5의 Valid From 2010–2019 레코드에서 지문으로 발견(미발견 0).
- 반대로 V5 2010–2019 고유 지문 4,769개 중 PEM에 없는 것 15개.
- 파싱 성공 4,748장에서 인증서 `notBefore` 날짜 == V5 `Valid From (GMT)` **4,748/4,748 일치(불일치 0)**, `notAfter` == `Valid To`도 4,748/4,748. (파싱 실패 11장은 비교 불가)
- PEM 내 지문 일치 검증: DER SHA-256 == CSV 지문 컬럼 4,748/4,748, 불일치 0(11장은 파싱 실패로 검증 불가).

## 7. 처리량·소요 시간 (단일 실행, 페이지 캐시 웜 상태)

| 단계 | 시간 | 처리량 |
|---|---:|---:|
| PEM 4,759개 임시파일 쓰기 + DER 지문 검증 | 0.1976 s | — |
| **스캐너 `_scan_cert` 4,759회** | **0.1670 s** | **28,489 장/초 · 0.0351 ms/장** |
| cryptography 오라클 파싱 | 0.1657 s | 28,723 장/초 |
| OpenSSL CLI(참고, 프로세스 4,759회, 8 workers) | 11.657 s | 408 장/초 |
| 다운로드(네트워크) | 2.12 s | 4.65 MB/s |

(같은 스크립트를 두 번 돌렸을 때 스캔 처리량은 28,878 → 28,489 장/초, OpenSSL 은 8.65 → 11.66 s 로 조금씩 달라졌으며, 표는 `results.json`/`crosscheck_openssl.json`에 저장된 최종 실행값이다.)

## 8. 한계

1. **모집단**: CCADB의 루트·중간 CA 인증서 중 유효기간 시작이 2010–2019년대인 것만. 말단(leaf)·TLS 서버 인증서·2020년대 발급 CA는 빠져 "공개 웹 인증서 분포"로 일반화할 수 없다.
2. **규칙 범위**: R01은 RSA 2048만, R02는 secp256r1만, R04는 SHA-1 서명만 잡는다. RSA-4096 1,099장·EC P-384 205장 등도 양자 취약하지만 "미해당"으로 남는다 — 이는 규칙 설계 한계이지 스캐너 오류가 아니다.
3. **오라클 독립성**: 프로토콜의 주 오라클은 스캐너와 같은 `cryptography` 라이브러리라 100% 일치는 구조적이다. 독립 구현(OpenSSL CLI)에서 99.81%, 불일치 9건이 드러났고 전부 §4 파싱 경계에서 비롯됐다.
4. **처리량**: 단일 장비·단일 실행·웜 캐시. 반복 측정과 분산 없음. 파일 쓰기(0.198 s) + 스캔(0.167 s) + 오라클 파싱(0.166 s) 합계 약 0.53 s.
5. **스냅샷**: CCADB는 수시 갱신된다. 이 결과는 SHA-256으로 고정된 2026-12-31 스냅샷 한 시점이다.
6. **중복**: 보고서에 같은 지문이 2~3번 나오는 행이 5개(고유 4,754장). N은 행 기준으로 셌다.
7. 파싱 예외를 잡아 오류로 기록하는 것은 실험 하네스의 처리이며 스캐너 코드는 변경하지 않았다. 실제 파이프라인에서는 미검출로 이어질 수 있다(§4).

## 9. 파일

| 파일 | 내용 |
|---|---|
| `run_p2_certs.py` → `results.json` | 본 실험: `_scan_cert` vs cryptography 오라클, 혼동행렬, 분포, 처리량 |
| `crosscheck_openssl.py` → `crosscheck_openssl.json` | OpenSSL CLI 독립 오라클 교차검증 |
| `crosscheck_ccadb_v5.py` → `crosscheck_ccadb_v5.json` | CCADB V5 메타데이터 조인(지문·유효기간·레코드 유형) |
| `manifest.json` | 다운로드 URL·일시·바이트·SHA-256·행 수, 라이선스, 소프트웨어 버전 |
| `run_all.sh` | 재현 스크립트(다운로드 명령은 주석에 포함) |
