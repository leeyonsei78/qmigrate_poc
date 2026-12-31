# ASE 투고 전 체크리스트 자체 점검 (R-S1~R-P4)

> **갱신 알림 (2026-12-31 Q3 revision).** 이 문서는 ASE 게이트 시점(`paper/ase-submission` @ `cd57f5a`)의 자체 점검 기록이다. Q3 revision 브랜치(`paper/q3-submission`)에서는 E4 공개 데이터 절(§6.5·Table 13)이 추가되어 초록 245단어·표 16개·참고문헌 61편·PDF 37쪽이 되었고 스캐너 정확도 주장은 철회되었다. 이 체크리스트의 수치(248단어·31쪽·표 1~15·59편)는 Q3 저널 확정 후 별도 단계에서 다시 작성한다.

- **대상**: *"Automating Post-Quantum Migration of Legacy Software Artifacts: Design and Implementation of the Q-Migrate Four-Stage Pipeline for Air-Gapped Enterprises"* — `qmigrate_poc` `paper/ase-submission` (artifact snapshot `8973691`, tag `artifact-v1`)
- **저널**: Automated Software Engineering (Springer, ISSN 0928-8910 / 1573-7535), JCR 2025 IF 3.9 · COMPUTER SCIENCE, SOFTWARE ENGINEERING 37/128 **Q2** · JCI Q1, 하이브리드 **구독형 `$0`** (OA APC $3,390 선택)
- **점검일**: 2026-12-31 · 보강 후 재게이트(self-check)
- **근거 문서**: `documents/qmigrate_ist_q2_journal_gate_20261230.md` §3.2·§5, `documents/논문-투고-전-체크리스트.md`
- **참고**: 2026-12-30 게이트에서 ASE는 데스크 리젝트 위험 **'중'** 이었고, 이번 패키지는 그 '중'을 '하'로 낮추기 위한 보강(ASE 스콥 재포지셔닝, ASE 게재 논문 5편 논증 인용, author–date 변환, AI 사용 문단 추가, 익명 대비본, Figure 1 포함)을 반영한 것이다.

## 0. 3대 하드 게이트

| 게이트 | 판정 | 근거 |
|---|---|---|
| **하드 게이트 1 · 스콥 실증 (R-S1·R-S3)** | **PASS** | ① 초록 수준 적합 근거: ASE aims & scope 원문 — "publishing research, tutorial papers, survey and accounts of significant industrial experience in the foundations, techniques, tools and applications of automated software engineering technology", "techniques for constructing, understanding, adapting, and modelling software artifacts and processes", topics: "tools and environments to support software development; … software evolution and maintenance; … reverse engineering and program understanding" · ② 최근 3년 ASE 게재 사례 5편 DOI (아래 §2). $0 경로: Springer "How to publish with us" — "Authors can also choose to publish under the subscription publishing model (no APC charges apply)"; 가이드 FAQ — "The journal does not charge a submission fee or publication fee." |
| **하드 게이트 2 · 데스크 리젝트 위험 (R-S4)** | **하 (재게이트 자체 판정)** | 보강 전 '중' → 아래 6가지를 반영: ① 제목·초록·서론·기여를 "automated software engineering" 어휘로 재작성 ② ASE 게재 논문 5편을 논증에 실제 인용(R-F1) ③ 압축된 이전 저널 포지셔닝 문단 삭제·ASE 앵커 문단으로 교체 ④ author–date(Springer)·초록 248단어·키워드 6개(4–6) ⑤ §5.5 "Use of AI tools" 문단 추가 + Declarations 유지 ⑥ 익명 대비본·제목페이지 분리본·커버레터·Figure 1 완비. 단, 공식 가이드 페이지 현재 빈 페이지(§7)와 LaTeX 필수 요구는 제출 전 확인 항목으로 남음 |
| **하드 게이트 3 · 저널 쿨다운 (R-N3)** | **PASS** | ASE 리젝트 이력 없음(6개월 내 동일 저널 데스크 리젝트 0건) |

## 1. 세부 규칙

| 규칙 | 판정 | 근거 / 조치 |
|---|---|---|
| R-S2 제출 당일 스콥 재확인 | **제출 당일 확인 필요** | 2026-12-31 `link.springer.com/journal/10515/aims-and-scope` 원문 확인. 투고 당일 다시 열어 날짜 기록 |
| R-N1 gap→new (초록·서론 첫 두 문장) | **PASS** | 서론 1문장: "…we are not aware of an openly available software artifact that implements the whole path — automated discovery, prioritisation, transformation with key lifecycle management, and record-level invariant checking…" → 2문장: "This paper reports the design, implementation and evaluation of Q-Migrate … that automates cryptographic discovery, prioritisation, transformation and invariant checking for legacy software artifacts…". 초록도 문제→자동화 파이프라인 제시 |
| R-N2 novelty audit + 비교표 + 반론 | **PASS** | 비교표 **Table 1** (CycloneDX 1.6, NIST IR 8589, BF-CBOM, QED, Cryptoscope, Calchas, S-CAG vs Q-Migrate; 미보고 항목은 `Not reported`). 예상 반론 4개와 1문장 답 §6.7 — 4번은 이전 저널 스콥 방어 문장을 ASE용 반론("scanner is a set of regular expressions, not a program analysis")으로 교체 |
| R-N3 동일 저널 6개월 리젝트 | **PASS** | 해당 없음 |
| R-N4 측정 논문 4종(권장 보강) | **보강함** | ① 범위·위협 모형 §3.1·§3.3·§6.6 ② 명세 §4.4.1(봉투 wire format)·§4.4.4(키 계층) ③ 정량 비교표 ≥5 (Table 1: 7편 + 본 연구) ④ 공격–방어 매트릭스 = Table 13C(변조 12종 → 검출 계층) |
| R-F1 저널 논문 3~5편 논증 인용 | **PASS — 5편** | 아래 §2 목록 |
| R-F2 저널 기여 유형 어휘로 초록 | **PASS** | 초록 기여 문장: "automates cryptographic discovery, prioritisation, transformation and invariant checking for legacy software artifacts"; 서론 "automates … so that the path becomes executable, auditable and repeatable"; 기여 1 "artifact-driven automated pipeline for air-gapped software estates" |
| R-T1 기술점검 5항목 | **PASS** | ① 교신저자 이메일 `privat@naver.com` 명시(본문·제목페이지·커버레터) ② 단독 저자 `Jongjae Lee`, 소속 `Independent Researcher` ③ 표 잘림: PDF 31쪽 렌더링에서 Table 1~15 확인 ④ 초록 **248단어**(150–250), 키워드 **6개**(4–6) ⑤ 참고문헌 Springer author–date 59편, Figure 1 PNG 300 dpi·PDF·SVG 삽입 |
| R-O1 프리스크리닝 | 해당 없음 | 통상 편집 데스크 스크리닝 |
| R-P1 ('중' 이상 추천 금지) | **PASS(재게이트 자체 판정 '하')** | 단, 공식 가이드 페이지 공백과 LaTeX 요구가 해소되어야 제출 가능(§7) |
| R-P2 게이트 예측 기록 | **원장 기록 필요** | 예측: "보강 완료 → 데스크 리젝트 위험 '하', 정상 심사 진입 기대". 결과 도착 시 원장에 채점 |
| R-P3 재투고 제한 | **PASS** | ASE 제한 없음 |
| R-P4 오판·회피 목록 | **PASS** | ASE는 회피 목록에 없음 |

## 2. R-F1 — ASE 게재 논문 5편 (논증 내 실제 인용, Crossref 2026-12-31 확인)

| # | 인용 | DOI | 논증 위치 |
|---|---|---|---|
| 1 | Dakhama A, Even-Mendoza K, Langdon WB, Menéndez HD, Petke J. Enhancing search-based testing with LLMs for finding bugs in system simulators. Autom Softw Eng 32(2):63 (2025) | `10.1007/s10515-025-00531-7` | §1 ASE 앵커 문단, §2.6 (도구 프로토타입+시뮬레이터 평가 사례) |
| 2 | Cai C-H. MP: motion program synthesis with machine learning interpretability and knowledge graph analogy. Autom Softw Eng 32(1):21 (2025) | `10.1007/s10515-025-00495-8` | §1 ASE 앵커 문단, §2.6 |
| 3 | Lano K, Siala H. Using model-driven engineering to automate software language translation. Autom Softw Eng 31(1):20 (2024) | `10.1007/s10515-024-00419-y` | §1 ASE 앵커 문단 (자동 변환·이식 사례) |
| 4 | Ayub M, Khan MW, Janjua MU. Sound analysis and migration of data from Ethereum smart contracts. Autom Softw Eng 31(1):21 (2024) | `10.1007/s10515-024-00422-3` | §1, §2.2 (정적 분석 기반 상태 마이그레이션 + soundness 검증) |
| 5 | Sarkar A. Automated quantum software engineering. Autom Softw Eng 31(1):36 (2024) | `10.1007/s10515-024-00436-x` | §1 ASE 앵커 문단 (양자 소프트웨어 자동화 의제) |

Crossref 확인: 위 5편의 제목·저자·권/호·문서번호·연도(2024–2025)·DOI를 2026-12-31 조회로 확인했다.

## 3. ASE 스콥 정합 재서술 점검

- **제목**: "Verified Migration" 없음 → "Automating Post-Quantum Migration of Legacy Software Artifacts: Design and Implementation of the Q-Migrate Four-Stage Pipeline for Air-Gapped Enterprises"
- **초록**: 자동화 어휘("automates cryptographic discovery, prioritisation, transformation and invariant checking for legacy software artifacts") 사용, "verification"/"verified" 0회, 248단어
- **이전 저널 전용 문단 삭제**: "…has long published …"로 시작하는 이전 저널 전용 포지셔닝 문단을 ASE 앵커 문단으로 교체. 이전 저널 게재 논문 10편은 일반 문헌 인용으로만 유지(§2.2·§2.6·§1)
- **이전 저널 어휘 제거**: 실무 지침(‘하는 법’) 문구가 §7.1 제목을 포함해 0건 — §7.1 "Adoption lessons for automating an air-gapped migration", 기여 5 "adoption lessons"
- **§6.7 반론 2·4**: 이전 저널 독자·스콥을 가리키던 문장을 ASE용으로 교체(반론 4 = 정규식 스캐너 비판에 대한 방어)
- **§3.3·§6.7**: "새 검증 방법론을 제안하지 않는다"는 입장은 유지(문헌 용어 runtime verification과 구현 수준 불변식 검사를 구분)
- **AI 사용 문단**: §5.5 "Use of AI tools" 신설 — Springer LLM 정책("Use of an LLM should be properly documented in the Methods section")에 따라 Claude (Anthropic) 초안·수정·언어편집·수치 대조, OpenCode·Claude Code 실험/분석 스크립트 실행, 저자 검토·책임을 사실만 기술. Declarations의 "Declaration of generative AI and AI-assisted technologies…" 문단도 유지

## 4. 형식 실측 (ASE 공식 지침 = 2026-03-07 아카이브 사본 기준)

| 항목 | 실측 | 기준 |
|---|---|---|
| 초록 단어 수 | **248** | 150–250 |
| 키워드 | **6** | 4–6 |
| PDF 쪽수 | **31** (전체본·익명본 동일, Fig. 1·Table 1~15 포함) | 쪽수 상한 없음 |
| 표 / 그림 | 15 / 1 | Fig. 1 캡션 "**Fig. 1**" 형식 |
| 참고문헌 | **59편**, Springer author–date, 알파벳순, 번호 없음, DOI는 `https://doi.org/…` 전체 링크(컴패니언 원고 2편 제외 전원 링크 있음) | Springer author–date |
| 본문 인용 스타일 | "(Lehman 1980)", "(Chapin et al. 2001; Curino et al. 2009)" | name–year in parentheses |
| 본문 단어 수 | 16,066 (참고문헌 제외) / 전체 18,053 | — |
| 저자 | Jongjae Lee, Independent Researcher (단독) | — |
| ASE 논문 인용 | 5편 | R-F1 ≥3 |
| 이전 저널 논문 인용 | 10편 (`Softw. Pract. Exp.` 약어, 일반 문헌) | 흔적 아님(인용) |

## 5. 흔적 0건 (grep 검증)

`verify_package_ase.py`가 패키지 텍스트 파일(`manuscript_ase.md`, `manuscript_ase_anonymised.md`, `title_page_ase.md`, `cover_letter_ase.md`, `declarations_ase.md`, `checklist_ase_R-S1_R-P4.md`, `README.md`, `references_ase.json`, `claims.json`, `ablation_results.json`, `.py`), `.docx` 문서 XML, `.pdf` 추출 텍스트에서 이전 저널명(풀네임·약어), 이전 패키지 경로·파일명, 이전 저널 검증 스크립트명 , 이전 패키지의 실무 지침 문구, 투고 시스템 상표명, 투고 주제·범위 양식 문구, 번호형 참고문헌 표기(예: "doi:10."), 이전 리젝트 접수번호, 컴패니언 활성 저널명, 대학명 표기를 대소문자·단어 경계로 검사해 **0건**을 확인한다(검사 스크립트 자체의 패턴 목록은 검사에서 제외).

- 이전 제출 패키지 트리(`paper/` 아래 구 패키지)는 이 브랜치에 수정 없이 보존되어 있고, 저장소 전체 스캔에서 제외한다.
- 잔존 1건: `poc/repro_manifest.json`의 `git_branch` 필드는 2026-12-23 capture 당시 브랜치명을 사실 기록으로 보존한 아티팩트 메타데이터이며(해시 봉인 대상 아님, 편집하지 않음), 투고 패키지 텍스트에는 포함되지 않는다.
- 이전 저널 게재 논문 10편은 참고문헌에 `Softw. Pract. Exp.`로 남아 있으며, 이는 **인용으로 존재하는 것**이지 흔적이 아니다(체크리스트 §4). 본문에서 이 저널을 "이 저널/저명한 학술지"로 가리키는 문장은 0건.

## 6. 익명·제출 경로

- **공식 지침 원문(아카이브 2026-03-07)**: "**This journal follows a single-blind reviewing procedure.**" → 심사자는 저자를 보는 **단일 맹검**이 공식 문구. 따라서 **`manuscript_ase.docx` / `.pdf` (저자 블록 포함 전체본)** 이 이 경로의 제출 본이다.
- 제3자 자료의 "double anonymous" 표기는 공식 지침과 상충하므로, 만약 제출 화면이 이중 익명을 요구할 경우를 대비해 **익명 대비본** `manuscript_ase_anonymised.docx` / `.pdf`(저자·소속·ORCID·이메일·"Independent Researcher"·저장소 URL·컴패니언 자기인용 제거, 참고문헌 57편)을 함께 준비했다.
- **제목페이지 분리본** `title_page_ase.docx`(제목, 저자, 소속, ORCID, 교신 이메일, 키워드, 단어수, CRediT) 준비.

## 7. 남은 미확인 사항·제출 전 확인 (투고 화면/당일)

1. **공식 가이드 페이지 상태**: `link.springer.com/journal/10515/submission-guidelines`는 2026-12-31에도 제목만 있는 빈 페이지(Springer 장애 복구 중)였다. 이 패키지의 형식 규칙은 **2026-03-07 Wayback 아카이브 사본**에서 확인했으며, 제출 당일 라이브 페이지가 복구되면 초록·키워드·참고문헌·AI 문단·익명 규정을 원문과 다시 대조해야 한다.
2. **투고 포털 변경(중요)**: `editorialmanager.com/ause/`는 2026-12-31 현재 "This journal has moved to our new editorial submission system. Do not submit new submissions on this site. Please click here…" 공지를 띄우며, 링크는 Springer Nature 새 투고 시스템 `https://submission.nature.com/new-submission/10515/3` (SNAPP)로 연결된다. 이 링크는 2026-12-31 07:40 KST 기준 **HTTP 404**("Some services on this site are currently unavailable")였다. → 제출 전 SNAPP 복구 확인 필요. 2026-12-30 게이트의 "ASE는 Editorial Manager라 SNAPP 무관" 판단은 **정정**한다.
3. **LaTeX 필수 요구**: 아카이브 지침 원문 — "Manuscripts must be submitted in LaTeX. We require authors to use the Springer Nature LaTeX template … The submission must be generated via LaTeX using the header `\documentclass{sn-jnl}`." / "PDF submission only. The submission should be generated via LaTeX using the header `\documentclass{sn-jnl}`." → 현 작업 환경에 TeX 툴체인이 없어 `sn-jnl` LaTeX 원본을 컴파일·검증하지 못했다. 이 패키지의 DOCX/PDF는 심사용 렌더링이며, 제출 시 LaTeX 원본이 필요하면 `sn-jnl` 템플릿으로 변환·컴파일해야 한다.
4. **제출 화면 입력값**: Article type(예: Original Paper), 컬렉션/특집호 해당 없음, 제출 시 키워드·분야 선택, 제안 심사자(선택), ORCID 연결.
5. **비OA(구독형) 경로**: 제출 단계에서 Open Access 미선택 시 APC $0임을 화면에서 확인(출판사 페이지 "no APC charges apply").
6. **원장 기록(R-P2)**: 게이트 예측·투고일을 `documents/논문_투고_원장_2026-12-21.md`에 기록하는 일은 main agent가 수행.
7. 실제 제출(Submit)·계정 생성·메일 발송은 이 작업에서 하지 않았다.
