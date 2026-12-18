# Q-Migrate (PQC-Migration Suite) — 사업계획서 + 실행 PoC

폐쇄망 우선 양자내성암호(PQC) 전환 사업의 **사업계획서**와 **실제 동작하는 PoC 프로그램**을 한 폴더에 담았습니다. PoC는 외부 인터넷·클라우드 API 호출 없이 동작하며, 실행 산출물(감사 리포트·실험 결과)의 수치를 사업계획서에 그대로 반영했습니다.

## 문서

| 파일 | 내용 |
|---|---|
| `PQC_전환_사업계획서.md` | 사업계획서 마스터(마크다운). Ⅰ~Ⅸ장 + 부록 A~D |
| `PQC_전환_사업계획서.docx` | Word 완성본(A4, 표지·목차·각주 숫자·페이지 번호). `build_plan_docx.py`로 생성 |
| `build_plan_docx.py` | md → docx 빌드 스크립트 (`python3 build_plan_docx.py [src.md] [out.docx]`) |

### 사업계획서 구성

- **Ⅰ 사업 개요** — 문제(HNDL·규제 공백·실행 수단 부재), 4단계 해결, 3개년 목표
- **Ⅱ 시장 기회 및 규제 근거** — Mosca 민감도(864조합), 국내 규제 공백 6종, **3단계 규율 구조**, 해외·국내 타임라인(NIST·BaFin·MAS·BoE·G7·국내 2031), 시장 규모(TAM/SAM/SOM, 가정 명시), 타겟 고객
- **Ⅲ 제품 아키텍처** — 4단계 파이프라인, DB 암·복호화 SDK, **폐쇄망 키 관리 아키텍처(3.7)**, 오프라인 배포, 보안 설계 원칙
- **Ⅳ 경쟁 분석** — 5개 경쟁 범주, 12축 차별점 매트릭스, 방어 논리
- **Ⅴ 수익 모델** — 6개 수익원, 단가 가설, **Phase 1(폐쇄망 0~12개월) → Phase 2(클라우드 12~24개월) 확장 로드맵**
- **Ⅵ 정부 지원사업 대응** — 정책·법제 부합성, 혁신성·선행 실증, 단계별 KPI·WBS, **사업비 24억 목표안**, 기대효과, 지원사업별 매트릭스
- **Ⅶ 12주 PoC/파일럿** — 주차별 WBS, KPI 합격 기준, 필요 자원
- **Ⅷ 리스크**, **Ⅸ 부록**(실측 요약·산출물·약어·가정과 한계)

## PoC

```
poc/
├── run_demo.py              # 1→2→3→4단계 + DB SDK E2E + 에어갭 검증 일괄 실행
├── src/
│   ├── scanner.py           # ① CBOM 스캐너 (코드·설정·SQL·레코드·PEM)
│   ├── prioritizer.py       # ② HNDL 인식 WSPT·Mosca 우선순위
│   ├── migrator.py          # ③ Mode A(DEK 재래핑) / Mode B(재암호화)
│   ├── verifier.py          # ④ SHA-256 검증·변조 탐지·지연 측정·감사 리포트
│   ├── envelope.py, kem.py  # ML-KEM-768 / Hybrid 봉투, RSA-2048 레거시
│   ├── key_manager.py       # 폐쇄망 키 관리(봉인 키스토어·버전·로테이션·Crypto-Shredding)
│   ├── app_crypto.py        # 응용 앱 DB 암·복호화 SDK (Dual-Read)
│   ├── offline_guard.py     # 런타임 에어갭 가드
│   ├── audit_log.py, zeroize.py
├── examples/app_db_roundtrip.py   # SQLite 저장→조회→복호화 E2E
├── tools/offline_audit.py         # 정적 네트워크 감사 + wheelhouse 인벤토리
├── offline/                       # wheelhouse(9휠)·lock·설치 스크립트·안내
├── fixtures/                      # 합성 자산·정답·생성기
└── tests/                         # 51개 테스트
```

### 실행

```bash
cd poc
bash offline/install_offline.sh   # 오프라인 설치(인터넷 불필요)
python3 -m pytest -q              # 51 passed
python3 run_demo.py               # 전체 파이프라인 실행
python3 examples/app_db_roundtrip.py
```

### 산출물

`poc/cbom.json` · `poc/out/priority_plan.json` · `poc/out/migrated_records.json` · `poc/out/keystore.json`(+`.audit.jsonl`) · `poc/out/app_db_demo/` · `poc/audit_report.json` · `poc/experiment_results.md` · `poc/audit_manifest.sha256`

## 핵심 실측 (2026-12-19, 이 호스트)

| 항목 | 값 |
|---|---|
| 환경 | Linux x86_64 · CPython 3.12.16 · cryptography 50.0.2 · ML-KEM 백엔드 `cryptography-native`(kyber-py 폴백 보유) |
| CBOM | 11파일 · **26 컴포넌트 / 35 출현**(양자 취약 21), 정답 대조 100% |
| 우선순위 | 9건 (P1 4 / P2 3 / P3 2) |
| 전환 | pass1 ML-KEM-768 9건 + pass2 Hybrid 6건, 키 로테이션 v1→v2 |
| 무결성 | **SHA-256 15/15 (100%)**, 본문 동일 12/12, 로테이션 후 재조회 9/9 |
| 변조 탐지 | **12/12** |
| 지연(ms, p50/p95) | Mode A ML-KEM 0.257/0.326(변환) · 0.102/0.120(검증) |
| 래핑 DEK | 256 B → 1,148 B(ML-KEM, +892) / 1,180 B(Hybrid, +924) |
| 에어갭 | 외부 네트워크 시도 **0건**, wheelhouse 9휠 |

> 시장 규모·단가·매출·지원금은 모두 **목표/추정**이며, 논문(CSI) 수치는 다른 호스트 실측이므로 PoC 실측과 섞지 않았습니다.
