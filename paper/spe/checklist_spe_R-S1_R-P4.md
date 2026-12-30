# SPE 투고 전 체크리스트 자체 점검 (R-S1~R-P4)

- **대상**: *"Offline Post-Quantum Record Migration in Air-Gapped Enterprises: Design, Implementation, and Invariant Checking of a Four-Stage Pipeline"* — `qmigrate_poc` `paper/spe-submission` (artifact snapshot `8973691`, tag `artifact-v1`)
- **저널**: Software: Practice and Experience (Wiley, ScholarOne `mc.manuscriptcentral.com/spe`), JCR 2025 IF 3.5 · SE 43/128 **Q2**, 하이브리드 **구독형 `$0`**
- **점검일**: 2026-12-30 · 보강 후 재게이트(self-check)
- **근거 문서**: `documents/qmigrate_ist_q2_journal_gate_20261230.md` §3.1·§5, `documents/논문-투고-전-체크리스트.md`

## 0. 3대 하드 게이트

| 게이트 | 판정 | 근거 |
|---|---|---|
| **하드 게이트 1 · 스콥 실증 (R-S1·R-S3)** | **PASS** | ① 초록 수준 적합 근거: SPE aims & scope 원문 — "practical experience with new and established techniques and tool for both software systems and applications", "novel contribution from which other researchers and practitioners engaged in the design and/or implementation of software might benefit", "Detailed accounts of completed software projects that can serve as 'how-to-do-it' models" · ② 최근 3년 SPE 게재 사례 10편 DOI (아래 R-F1 목록). 2024 SPE PQC 사례: Soni et al. `10.1002/spe.3336` |
| **하드 게이트 2 · 데스크 리젝트 위험 (R-S4)** | **하 (재게이트 자체 판정)** | 보강 7항목 전부 반영: SE 문헌 포지셔닝(§2.2), SPE 논문 10편 논증 인용, 비교표 Table 1(7편), 반론·방어 §6.7(4개), ablation·민감도 Table 13, V&V 단어 회피(제목·초록 무사용, Stage 4=Invariant checking), 합성 데이터 의도성 §7.2 + 실무 교훈 §7.1, Figure 1 실제 제작, 흔적 0건, AMA·250단어·키워드 7·30쪽 |
| **하드 게이트 3 · 저널 쿨다운 (R-N3)** | **PASS** | SPE 리젝트 이력 없음(6개월 내 동일 저널 데스크 리젝트 0건) |

## 1. 세부 규칙

| 규칙 | 판정 | 근거 / 조치 |
|---|---|---|
| R-S2 제출 당일 스콥 재확인 | **제출 당일 확인 필요** | 2026-12-30 미러·저널 페이지 기준 확인. 투고 당일 `onlinelibrary.wiley.com/journal/1097024X` aims & scope 원문을 다시 열어 날짜를 기록할 것 |
| R-N1 gap→new (초록·서론 첫 두 문장) | **PASS** | 서론 1문장: "…we are not aware of an openly available software artifact that implements the whole path — discovery, prioritization, transformation with key lifecycle management, and record-level integrity checks…" → 2문장: "This paper reports the design, implementation and practical experience of Q-Migrate… that makes that path executable, auditable and reproducible". 초록 첫 문장도 gap→제시로 구성 |
| R-N2 novelty audit + 비교표 + 반론 | **PASS** | 비교표 **Table 1** (CycloneDX 1.6, NIST IR 8589, BF-CBOM, QED, Cryptoscope, Calchas, S-CAG vs Q-Migrate; 미보고 항목은 `Not reported`로 표기). 예상 반론 4개와 1문장 답: §6.7 (합성 데이터 / 표준 암호 조합 / 9건·단일 호스트 / V&V 스콥) |
| R-N3 동일 저널 6개월 리젝트 | **PASS** | 해당 없음 |
| R-N4 측정 논문 4종(보안 저널 아님, 권장 보강) | **보강함** | ① 범위·위협 모형 §3.1·§3.3·§6.6 ② 명세 §4.4.1(봉투 wire format)·§4.4.4(키 계층) ③ 정량 비교표 ≥5 (Table 1: 7편 + 본 연구) ④ 공격–방어 매트릭스 = Table 13C(변조 12종 → 검출 계층) |
| R-F1 저널 논문 3~5편 논증 인용 | **PASS — 10편** | 아래 목록 참조 |
| R-F2 저널 기여 유형 어휘로 초록 | **PASS** | 초록에 "design, implementation and practical experience", "how-to-do-it lessons for practitioners" 사용. §7.1 'Practical lessons: a how-to-do-it checklist', §7.3 "For practitioners and researchers engaged in the design and implementation of software…" |
| R-T1 기술점검 5항목 | **PASS** | ① 교신저자 이메일 `privat@naver.com` 명시 ② 단독 저자 `Jongjae Lee`, 소속 `Independent Researcher` — 대학 소속 표기 0건 ③ 표 잘림: PDF 30쪽 렌더링에서 Table 1~15 확인 ④ 초록 **237단어**(≤250), 키워드 **7개**(≤7) ⑤ 참고문헌 **AMA** 54편, Figure 1 PNG 300 dpi·PDF·SVG 삽입 |
| R-O1 프리스크리닝 | 해당 없음 | 통상 편집 데스크 스크리닝 |
| R-P1 ('중' 이상 추천 금지) | **PASS** | 보강 후 '하' |
| R-P2 게이트 예측 기록 | **원장 기록 필요** | 예측: "보강 완료 → 데스크 리젝트 위험 '하', 정상 심사 진입 기대". 결과 도착 시 원장에 채점 |
| R-P3 재투고 제한 | **PASS** | SPE 제한 없음 |
| R-P4 오판·회피 목록 | **PASS** | SPE는 회피 목록에 없음 |

## 2. R-F1 — SPE 논문 인용 10편 (논증 내 실제 인용, Crossref 2026-12-30 확인)

| # | 인용 | DOI | 논증 위치 |
|---|---|---|---|
| 1 | Soni L, Chandra H, Gupta DS. 2024;54(11):2170-2190 | `10.1002/spe.3336` | §1, §2.6 (PQC 도메인 사례) |
| 2 | Nguyen HT, Usman M, Buyya R. iQuantum. 2024;54(6):1141-1171 | `10.1002/spe.3331` | §1, §2.6 (시뮬레이션 툴킷·합성 워크로드 평가) |
| 3 | Aderaldo CM et al. ResilienceBench. 2025;55(1):170-192 | `10.1002/spe.3368` | §1, §2.6 (통제 평가 벤치마크 도구) |
| 4 | Soldani J et al. yRCA. 2025;55(5):809-828 | `10.1002/spe.3400` | §1, §2.6 (프로토타입+결함 주입 실험) |
| 5 | Yoo S et al. enCloud. 2024;54(12):2454-2480 | `10.1002/spe.3357` | §1, §2.6 (마이그레이션 프레임워크 구현) |
| 6 | Kim D et al. Panacea. 2025;55(6):1106-1126 | `10.1002/spe.3411` | §1, §2.2, §2.6 (데이터 마이그레이션 프레임워크) |
| 7 | Fritzsch J et al. 2026;56(6):658-686 | `10.1002/spe.70062` | §1, §2.2, §2.6 (마이그레이션 프레임워크 설계과학) |
| 8 | Campos GN et al. 2026;56(8):1034-1062 | `10.1002/spe.70083` | §2.2 (데이터 스키마 진화 매핑 연구) |
| 9 | Song X et al. 2025;55(10):1696-1710 | `10.1002/spe.70003` | §1, §2.6 (정적 분석 도구) |
| 10 | Samanta R et al. AgentR. 2026 (early view) | `10.1002/spe.70136` | §1, §2.6 (감사 가능 워크플로 아키텍처) |

## 3. SE 문헌 포지셔닝 보강 (직전 데스크 리젝트의 문헌 지적 대응, 신규 인용)

- software evolution/maintenance: Lehman 1980 (`10.1109/PROC.1980.11805`), Bennett & Rajlich 2000 (`10.1145/336512.336534`), Chapin et al. 2001 (`10.1002/smr.220`) — §1, §2.2
- runtime verification / dependability invariants: Leucker & Schallhart 2009 (`10.1016/j.jlap.2008.08.004`), Avižienis et al. 2004 (`10.1109/TDSC.2004.2`) — §2.2
- online schema change / live migration: Curino et al. PRISM 2009 (`10.1109/ICDE.2009.46`), Rae et al. F1 2013, de Jong et al. 2017, Bhattacherjee et al. BullFrog 2021 (`10.1145/3448016.3452842`), SPL-DB-Sync 2025, Campos et al. 2026, Panacea 2025, Fritzsch et al. 2026 — §2.2
- 도구 비교: BF-CBOM (`10.1145/3794763.3794831`), QED (`10.1109/ACCESS.2024.3524309`), Cryptoscope (`arXiv:2503.19531`), Calchas (`10.1109/TNSM.2026.3759802`) — §2.3, Table 1

## 4. SPE 스콥 정합 재서술 점검

- 제목: "Verified Migration" 제거 → "Design, Implementation, and Invariant Checking of a Four-Stage Pipeline"
- 초록: "verification"/"verified" 0회. 기여 문장에 "design, implementation and practical experience" 사용
- 본문: Stage 4 제목 "Invariant checking and audit report". 남은 "verification"은 서명 검증(signature verification)·문헌 용어(runtime verification)·스크립트 이름(`verify_package_spe.py`)·§6.7 반론 4의 스콥 해명 문장뿐
- §3.3·§6.7에 "validation and verification 방법론을 제안하지 않는다" 명시

## 5. 흔적 0건 (grep 검증)

`verify_package_spe.py`가 패키지 텍스트 파일(`manuscript_spe.md`, `.docx` 문서 XML, `.pdf` 추출 텍스트, `cover_letter_spe.md`, `declarations_spe.md`, `claims.json`, `README.md`, `ablation_results.json` 등)에서 이전 저널명(풀네임·약어), 이전 패키지 경로(`paper/` + 이전 저널 약어), 이전 원고 파일명, 이전 리젝트 접수번호, 활성 companion 저널명 직접 노출, 대학명 표기를 대소문자 구분·단어 경계로 검사해 **0건**을 확인한다(검사 스크립트 자체의 패턴 목록은 검사에서 제외).

참고: 참고문헌의 저널명은 AMA 약어(`Inf Softw Technol`, `J Syst Softw`, `J Softw Maint Evol Res Pract`)로 표기되며, 인용으로 존재한다(체크리스트 §4: 인용은 흔적이 아님). 잔존 1건: `poc/repro_manifest.json`의 `git_branch` 필드는 2026-12-23 capture 당시 브랜치명을 사실 기록으로 보존한 아티팩트 메타데이터이며(해시 봉인 대상 아님, 편집하지 않음), 투고 패키지 텍스트에는 포함되지 않는다.

## 6. 형식 실측

| 항목 | 실측 | 기준 |
|---|---|---|
| 초록 단어 수 | **237** | ≤250 |
| 키워드 | **7** | ≤7 |
| PDF 쪽수 | **30** (Figure 1·Table 1~15 포함) | ≤40 |
| 표 / 그림 | 15 / 1 | — |
| 참고문헌 | 54편, AMA, 번호 1..54 연속·전원 본문 인용 | AMA |
| 본문 단어 수 | 14,682 (전체 17,294) | — |
| 저자 | Jongjae Lee, Independent Researcher (단독) | 단독 저자 |

## 7. 남은 미확인 사항 (투고 화면에서 확인)

1. **심사 익명 방식**: SPE 정규호의 single/double anonymized 정책은 아직 확인하지 못했다(과거 특집호 CfP는 double blind 표기). 제출 화면·Guide for Authors에서 확인해 필요 시 제목페이지 분리 익명본을 준비한다.
2. **제출 화면 필드**: Article type(Research Article 권장), Special Issue 여부, 제출 시 입력하는 키워드·영역 선택, 제안 심사자(선택), ORCID 연결.
3. **비OA(구독형) 경로 확인**: ScholarOne 제출 단계에서 Open Access 미선택 시 APC $0임을 화면에서 확인.
4. **원장 기록(R-P2)**: 게이트 예측·투고일을 `documents/논문_투고_원장_2026-12-21.md`에 기록하는 일은 main agent가 수행.
5. 실제 제출(Submit)·계정 생성·메일 발송은 이 작업에서 하지 않았다.
