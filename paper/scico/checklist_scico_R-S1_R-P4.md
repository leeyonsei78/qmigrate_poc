# SCICO 투고 전 체크리스트 자체 점검 (R-S1~R-P4)

- **대상**: *"Automating Post-Quantum Migration of Legacy Software Artifacts: Design and Implementation of the Q-Migrate Four-Stage Pipeline for Air-Gapped Enterprises"* — `qmigrate_poc` `paper/scico-submission` (직전 Q3 리비전 커밋 `74abb34`에서 분기) · 아티팩트 스냅샷 `8973691` (tag `artifact-v1`) · 단독 저자 Jongjae Lee, Independent Researcher, Seoul, ORCID 0009-0001-2693-1482, privat@naver.com
- **저널**: Science of Computer Programming (Elsevier, ISSN 0167-6423 / 1872-7964) · JCR 2025 IF 1.6 · COMPUTER SCIENCE, SOFTWARE ENGINEERING **90/128 Q3** · SCIE · 하이브리드 **구독형 `$0`** (OA 선택 시 APC USD 2,600)
- **투고 포털**: Editorial Manager `https://www.editorialmanager.com/scico/default.aspx` (2026-12-31 HTTP 200) · Article type **Research Paper** (Research Papers Track — Experimental software technology)
- **점검일**: 2026-12-31 · **보강 후 재게이트(self-check)**
- **근거 문서**: `documents/qmigrate_q3_journal_gate_20261231.md` §3(SCICO 카드)·§7(공통 보강), 이번 패키지 지시 plan
- **자체 검증**: `python paper/scico/verify_package_scico.py` → **89 checks passed, 0 failed** · `pytest` (poc/) → 64 passed, 3 skipped (SoftHSM2 토큰 없음, 정상) · 67 tests collected · 3-repeat 재계산 22개 지표 일치 · ablation 재실행 byte-identical · References DOI 57건 Crossref/DataCite 2026-12-31 전수 resolve
- **참고**: 이 패키지는 게이트 §7의 E4 공개 데이터 반영·스캐너 정확도 주장 철회를 이미 담은 직전 리비전(`74abb34`)에서 분기해, SCICO 문헌 인용(R-F1)·번호형 참조 변환·흔적 제거·Highlights·AI 선언·커버레터·체크리스트를 SCICO 기준으로 재작성한 것이다. 수치·주장은 불변이다.

## 0. 3대 하드 게이트

| 게이트 | 판정 | 근거 |
|---|---|---|
| **하드 게이트 1 · 스콥 실증 (R-S1·R-S3)** | **PASS** | ① 스콥 원문(게이트 §3.2, Elsevier Shop 2026-12-31): "maintenance, metrics and renovation of software", "Programming environments, development tools…", "aspects of industrial practice", Research Papers Track "**Experimental software technology** is open for expositions on implementations of and experiments with novel … systems and methods" → 서론 첫째·둘째 문단과 Article type 행에 반영 ② 최근 3년 SCICO 게재 사례 6편 + 고전 선례 1편 = **7편 DOI**를 References에 추가하고 서론·§2.2·§2.3·§2.6·§7.3에서 실제 논증 인용 ③ `$0`: 하이브리드 — 구독형 선택 시 APC 없음(journalcompass 2026-12-28 "charged only for open-access articles") |
| **하드 게이트 2 · 데스크 리젝트 위험 (R-S4)** | **하 (재게이트 자체 판정)** | 게이트 §3.4의 '중' → '하' 조건을 모두 반영: E4 공개 데이터 절(§6.5·Table 13, `74abb34`에 이미 포함), 스캐너 정확도 주장 철회, SCICO 문헌 7편 논증 인용, 섹션 번호 구조(1–8), Elsevier 번호형 참조, Highlights 5줄(각 ≤85자), AI 선언(References 바로 앞), 이전 저널·패키지 흔적 0건, 커버레터(구독형 비OA·컴패니언 경계·이전 지적 대응) |
| **하드 게이트 3 · 저널 쿨다운 (R-N3)** | **PASS** | SCICO 리젝트 이력 없음 · 같은 저널 활성 원고 0건 · SCICO는 R-P4 회피 목록에 없음 |

## 1. 세부 규칙

| 규칙 | 판정 | 근거 / 조치 |
|---|---|---|
| R-S1 스콥 실증(원문 2 + 최근 3년 DOI 2) | **PASS** | 스콥 원문 4구절 + SCICO DOI 7편(아래 §2) |
| R-S2 제출 당일 스콥 재확인 | **제출 당일 확인 필요** | ScienceDirect Guide for Authors 라이브 페이지 2026-12-31 자동 fetch HTTP 302 → 투고 당일 Editorial Manager/저널 페이지 원문 재확인·날짜 기록(§7) |
| R-S3 인접 분야 12개월 사례 | **PASS** | 2026년 `10.1016/j.scico.2026.103535`(C→verifiable Rust 마이그레이션) 등 최근 사례 |
| R-S4 위험 '하'까지 보강 | **PASS(자체 판정 '하')** | 위 하드 게이트 2 |
| R-N1 gap→new (서론 첫 두 문장) | **PASS** | 서론 첫 문장: "…we are not aware of an openly available software artifact that implements the whole path…" → 둘째 문장: "This paper reports the design, implementation and evaluation of Q-Migrate…" (유지) + Table 1의 "Not reported" 열 |
| R-N2 novelty audit + 비교표 + 반론 | **PASS** | Table 1(7종 + 본 연구 비교), 기여 5개에 "표준 알고리즘은 입력, 기여는 자동화·불변식·실측" 명시, §6.8 예상 반론 4개와 응답 |
| R-N3 동일 저널 6개월 리젝트 | **PASS** | 해당 없음 |
| R-N4 측정 논문 4종 | 해당 없음(보안 저널 아님) | 위협모형·한계 절(§3.1, §3.3, §6.7) 유지 |
| R-F1 저널 논문 3~5편 논증 인용 | **PASS — 7편** | 아래 §2 (6편 최신 + Veerman 2005) |
| R-F2 저널 기여 어휘로 초록 | **PASS** | "design, implementation and evaluation", "maintenance and renovation of legacy software artifacts", "implementations of and experiments with" 어휘; Article type "Experimental software technology" |
| R-T1 기술점검 5항목 | **PASS** | ① 교신저자 이메일 `privat@naver.com`(본문·제목페이지·커버레터) ② 단독 저자 `Jongjae Lee`, `Independent Researcher` ③ 표 잘림: PDF 38쪽에서 Table 1~16 렌더링 확인 ④ 초록 **247단어**(≤250), 키워드 **6개**(1–7), Highlights 5줄(84/66/63/63/75자, 3–5) ⑤ 참고문헌 **68편** Elsevier 번호형(인용순, `[1]`–`[68]`, DOI 링크), Figure 1 PNG 300 dpi·PDF·SVG 삽입 |
| R-O1 프리스크리닝 | 해당 없음 | 편집자 데스크 스크리닝 |
| R-P1 ('중' 이상 추천 금지) | **PASS(재게이트 자체 판정 '하')** | 투고 당일 가이드 원문 재확인(§7) 조건 |
| R-P2 게이트 예측 기록 | **원장 기록 필요** | 예측: "E4 반영 + SCICO 서식·문헌 보강 → 데스크 리젝트 위험 '하', 정상 심사 진입 기대(심사 2인)". 결과 도착 시 원장에 채점 |
| R-P3 재투고 제한 | **PASS** | SCICO 리젝트·제한 없음 |
| R-P4 오판·회피 목록 | **PASS** | SCICO는 회피 목록에 없음 |

## 2. R-F1 — SCICO 게재 논문 7편 (논증 내 실제 인용, Crossref 2026-12-31)

| # | 인용 (Elsevier 번호형 References) | DOI | 번호 | 논증 위치 |
|---|---|---|---|---|
| 1 | N. Veerman, Towards lightweight checks for mass maintenance transformations, Sci. Comput. Program. 57 (2005) 129–163 | `10.1016/j.scico.2005.01.001` | [11] | 서론(스콥 앵커), §2.2(계보) |
| 2 | W. Ji, L. Bo, Y. Yuan, X. Sun, TDFix: A lightweight tool for fixing deadlocks based on templates, Sci. Comput. Program. 233 (2024) 103073 | `10.1016/j.scico.2023.103073` | [12] | 서론, §2.3(변환 도구), §2.6(도구 논문 평가) |
| 3 | H. Arshad, R. Horne, C. Johansen, O. Owe, T.A.C. Willemse, XACML2mCRL2: Automatic transformation of XACML policies into mCRL2 specifications, Sci. Comput. Program. 232 (2024) 103046 | `10.1016/j.scico.2023.103046` | [13] | 서론, §2.3(변환 도구) |
| 4 | N. Chondamrongkul, J. Sun, Software evolutionary architecture: Automated planning for functional changes, Sci. Comput. Program. 230 (2023) 102978 | `10.1016/j.scico.2023.102978` | [14] | 서론, §2.2(계보), §7.3 |
| 5 | P. Collet, J. Mortara, Y. Brault, A.-M. Dery-Pinna, The VariCity ecosystem: City visualization of object-oriented variability in Java and TypeScript, Sci. Comput. Program. 240 (2025) 103210 | `10.1016/j.scico.2024.103210` | [15] | 서론, §2.6, §7.3 |
| 6 | V. Castiglioni, M. Loreti, S. Tini, Stark: A tool for the analysis of CPSs robustness, Sci. Comput. Program. 236 (2024) 103134 | `10.1016/j.scico.2024.103134` | [16] | 서론, §2.6, §7.3 |
| 7 | S. Xia, Y. Ou, C. Su, Y. Guo, Y. Li, L. Chen, From C to verifiable Rust: Towards practical migration of code and specifications, Sci. Comput. Program. 254 (2026) 103535 | `10.1016/j.scico.2026.103535` | [17] | 서론, §2.2(계보), §2.3(변환 도구) |

- **Crossref 확인(2026-12-31)**: 위 7편의 제목·저자·권·연도(2005·2023–2026)·문서번호·DOI를 `api.crossref.org/works/<DOI>`로 직접 조회해 일치 확인. 권·문서번호: 254/103535(2026.10), 230/102978(2023.8), 240/103210(2025.2), 233/103073(2024.3), 236/103134(2024.9), 232/103046(2024.1), 57(2)/129–163(2005.8).
- **전수 DOI 재확인**: References 68편 중 DOI 보유 57건(Crossref 56 + UCI DataCite 1)을 2026-12-31 `api.crossref.org` / `api.datacite.org`로 전수 조회 → **57/57 resolve**. 나머지 11건은 컴패니언 원고 2(under review), URL형 웹·데이터셋·도구 9(CCADB 포함).

## 3. SCICO 스콥 정합 재서술 점검

- **제목**: 유지 — "Automating Post-Quantum Migration of Legacy Software Artifacts: Design and Implementation of the Q-Migrate Four-Stage Pipeline for Air-Gapped Enterprises"
- **초록(247단어)**: "This paper reports the design, implementation and evaluation of Q-Migrate, an offline four-stage pipeline **for the maintenance and renovation of legacy software artifacts** that automates cryptographic discovery, prioritisation, transformation and invariant checking…" — "verification/verified" 0회, 스캐너 미달 수치와 철회 문구 유지
- **Article type 행**: 이전 저널의 Original Paper 표기를 → `**Article type:** Research Paper (Research Papers Track — Experimental software technology), *Science of Computer Programming*`
- **Package status 문단**: SCICO 제출 패키지 기준으로 교체(`paper/scico-submission`, Elsevier 번호형·Highlights·단일 익명·AI 선언 위치)
- **서론 4문단**: 이전 저널 게재 연구를 소개하던 문단을 스콥 원문 앵커 문단("Science of Computer Programming is dedicated to software systems development, use and maintenance… its Research Papers Track includes Experimental software technology…")으로 교체하고, Veerman→TDFix/XACML2mCRL2/evolutionary planning/VariCity/Stark/C-to-verifiable-Rust 계보 문단을 넣었다. 기존 자동화 연구(SearchSYS·MP·Lano·Ayub·Sarkar) 인용은 "Recent automation research follows the same tool-building line…" 문장으로 유지(참고문헌 전원 인용 유지).
- **§2.2**: 이전 저널 이름을 넣어 쓰던 문장("In the … literature, Ayub et al.") → "In the **software-engineering** literature, Ayub et al." + Veerman·Xia·Chondamrongkul & Sun 계보 문장 추가
- **§2.3**: 변환 도구 문단 추가 — XACML2mCRL2·TDFix·C→verifiable Rust와 Q-Migrate 차이(무엇을 변환하는가: 프로그램·정책이 아니라 저장된 암호 봉투·키·서명; 변환마다 실행 가능한 불변식 검사)
- **§2.6**: 이전 저널 논문을 소개하던 문장 → "A tool or prototype evaluated under a controlled protocol is an established form of contribution in software-engineering journals. Recent examples **in this journal** include TDFix…, Stark…, and VariCity…; elsewhere, SearchSYS…, and MP…"
- **§5.5**: "as required by the journal's policy on large language models" → "in line with the publisher's policy on generative AI and AI-assisted technologies; the same use is declared in the Declaration … immediately before the References"
- **§7.3**: VariCity·Stark·Chondamrongkul & Sun을 도구 논문의 가치(구현·평가·한계 공개) 논증으로 추가
- **§7.6·Data availability·Appendix A**: 이전 패키지 경로·이전 브랜치명·이전 검증 스크립트 이름을 `paper/scico/…`, `paper/scico-submission`, `verify_package_scico.py`로 교체
- **Statements**: Elsevier 형식으로 재구성 — CRediT / Declaration of competing interest / Funding / Ethics statement / Related manuscripts / Data availability / **Declaration of generative AI and AI-assisted technologies in the manuscript preparation process**(References 바로 앞, Elsevier 표준 문장 "After using these tools, the author reviewed and edited the content as needed and takes full responsibility for the content of the published article.")

## 4. 형식 실측 (SCICO = Elsevier Guide for Authors + journalcompass 2026-12-28)

| 항목 | 실측 | 기준 |
|---|---|---|
| 초록 단어 수 | **247** | ≤ 250 (unstructured) |
| 키워드 | **6** | 1–7 |
| Highlights | **5줄**, 84 / 66 / 63 / 63 / 75자 | 3–5줄, 각 ≤ 85자 (별도 파일 필수) |
| PDF 쪽수 | **38** (A4) | 상한 없음 |
| 표 / 그림 | 16 numbered captions (Word 표 24개) / 1 | — |
| 참고문헌 | **68편**, Elsevier 번호형, 인용순 `[1]`–`[68]`, 전원 `https://doi.org/` 또는 URL (컴패니언 2편 예외) | Numbered, in order of citation |
| 본문 인용 스타일 | `[1,2]`, `[3]`, `[12,17]` (번호는 첫 등장 순) | square brackets |
| SCICO 논문 인용 | **7편** (`Sci. Comput. Program.`) | R-F1 ≥ 3 |
| 본문 단어 수 | 18,565 (Sections 1–8, 표·캡션 포함) / 19,553 (참고문헌 제외) / 22,133 (전체) | — |
| 저자 | Jongjae Lee, Independent Researcher (단독) | — |
| 익명 방식 | **single anonymized** → 저자 블록 포함 전체본이 제출본, 익명본 불필요 | — |
| AI 선언 | References 바로 앞 전용 섹션, Elsevier 표준 문장 | 필수 |
| DOI | 57건 Crossref/DataCite 2026-12-31 전수 resolve | — |

## 5. 흔적 0건 (grep 검증)

`verify_package_scico.py`가 패키지 텍스트 파일(`manuscript_scico.md`, `manuscript_scico_source.md`, `highlights_scico.*`, `title_page_scico.md`, `cover_letter_scico.md`, `declarations_scico.md`, `checklist_scico_R-S1_R-P4.md`, `README.md`, `references_scico.json`, `claims.json`, `ablation_results.json`, `.py`), `.docx` 문서 XML, `.pdf` 추출 텍스트, 저장소 작업 트리(이전 패키지 트리와 `poc/repro_manifest.json` 봉인 메타데이터 제외)에서 이전 저널명(풀네임·약어), 이전 패키지 경로·파일명, 이전 브랜치명, 투고 시스템·양식 이름, 이전 리젝트 접수번호, 대학명 표기를 대소문자·단어 경계로 검사해 **0건**을 확인한다(검사 스크립트 자체의 패턴 목록은 검사에서 제외).

- **참고문헌 서지로만 남는 문자열(흔적 아님, 별도 집계)**: 인용된 문헌의 약어 저널명 `Autom. Softw. Eng.` 5편, `Softw. Pract. Exp.` 10편, `Inf. Softw. Technol.` 3편, `J. Syst. Softw.` 1편; `Springer, Cham` 1편(Everspaugh et al., CRYPTO 2017 논문집 출판사). 본문·메타데이터에는 `Springer` 0건, 저널 풀네임 0건.
- **이전 패키지 트리**(직전 두 저널 패키지 폴더)는 이 브랜치에 수정 없이 보존되어 있고 저장소 전체 스캔에서 제외한다. 직전 리비전 브랜치도 불변.
- 컴패니언 문단의 "under review" 5건은 유지(관계 공개 요구사항). 커버레터·declarations에 컴패니언 A(Information Systems, `INFOSYS-D-26-01453` 심사 중)·B(JNSM v2 심사 중)를 명시하고 "not under consideration elsewhere"를 선언.
- 잔존 1건: `poc/repro_manifest.json`의 `git_branch` 필드는 2026-12-23 capture 당시 브랜치명을 사실 기록으로 보존한 아티팩트 메타데이터(해시 봉인 대상 아님, 편집하지 않음).

## 6. 익명·제출 경로

- **공개 요약(2026-12-28)**: "The journal uses single anonymized peer review, typically with a minimum of two reviewers" (single anonymous peer review; reviewers anonymous, authors known). → **`manuscript_scico.docx` / `.pdf` (저자 블록·ORCID·이메일 포함 전체본)** 이 이 경로의 제출 본. 익명 대비본은 만들지 않았다.
- **Highlights 별도 파일**: `highlights_scico.docx` (`.md`·`.txt` 동봉) — 5줄, 각 ≤ 85자.
- **제목페이지**: `title_page_scico.docx`(제목·저자·소속·ORCID·교신 이메일·키워드·Article type·Highlights·단어수·CRediT·이해상충·심사 모델).
- **제출 순서(투고 당일)**: Editorial Manager(scico) 로그인 → Article type **Research Paper** (Research Papers Track — Experimental software technology) → 파일 업로드(본문 `manuscript_scico.docx`/`.pdf`, `highlights_scico.docx`, `cover_letter_scico.docx`, `Figure1.png`, `declarations_scico.docx`) → **Subscription(OA 아님)** 확인 → 사용자가 최종 제출.

## 7. 남은 미확인 사항·제출 전 확인 (투고 화면/당일)

1. **Guide for Authors 라이브 원문**: ScienceDirect 가이드 페이지가 2026-12-31 자동 fetch에 HTTP 302를 반환해 원문을 직접 열람하지 못했다. 서식 규칙은 Elsevier 일반 규정(3–5 Highlights ≤85자, 번호형 참조, AI 선언 위치)과 journalcompass SCICO 페이지(2026-12-28, 출판사 웹사이트 모델 추출 요약: 초록 ≤250·키워드 1–7·Numbered in order of citation·Highlights required·single anonymized) 및 게이트 §3.1에서 확인했다. **투고 당일 Editorial Manager/저널 페이지 원문 재확인·날짜 기록(R-S2)** 이 필요하다.
2. **투고 화면 입력값**: Article type 선택(Research Paper), Research Papers Track(Experimental software technology) 지정 여부, Highlights 업로드 필드, 제안 심사자(선택), ORCID 연결.
3. **비OA(구독형) 경로**: 제출 단계에서 Open Access 미선택(Subscription) 시 APC `$0`임을 화면에서 확인(OA 선택 시 USD 2,600).
4. **LaTeX(elsarticle) 여부**: Elsevier는 Word 허용이므로 DOCX/PDF로 제출 가능. 이 환경에 TeX 툴체인이 없어 `elsarticle` LaTeX 원본은 만들지 않았다. 제출 화면이 LaTeX을 요구하면 Overleaf 등에서 변환 필요.
5. **원장 기록(R-P2)**·**실제 Submit**·계정 로그인·메일 발송은 이 작업에서 하지 않았다(main agent/사용자 몫).
