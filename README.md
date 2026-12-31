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
- **Ⅲ 제품 아키텍처** — 4단계 파이프라인, DB 암·복호화 SDK, **폐쇄망 키 관리 아키텍처(3.7)**, **전송·네트워크 계층 연동(QKD·PQC·QRNG 하이브리드 VPN, 3.10)**, 오프라인 배포, 보안 설계 원칙
- **Ⅳ 경쟁 분석** — 5개 경쟁 범주 + 양자VPN·NGFW 보완·연동 파트너(4.4), 12축 차별점 매트릭스, 방어 논리
- **Ⅴ 수익 모델** — 6개 수익원, 단가 가설, **Phase 1(폐쇄망 0~12개월) → Phase 2(클라우드 12~24개월) 확장 로드맵**(개방형 양자 테스트베드 실증·TTA 시험성적서 트랙 포함)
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
│   ├── key_manager.py       # 폐쇄망 키 관리 + PKCS#11/SoftHSM2 및 안전한 폴백
│   ├── signing_migrator.py  # ECDSA-P256 → ML-DSA-65/하이브리드 서명 전환
│   ├── app_crypto.py        # 응용 앱 DB 암·복호화 SDK (Dual-Read)
│   ├── offline_guard.py     # 런타임 에어갭 가드
│   ├── audit_log.py, zeroize.py
├── examples/app_db_roundtrip.py   # SQLite 저장→조회→복호화 E2E
├── demo_web/                      # 실전 B2B 시연용 Dual-Read 무중단 조회 데모 웹앱(오프라인)
│   ├── server.py                  # 표준 라이브러리 http.server (기본 127.0.0.1:8765)
│   ├── engine.py                  # 5단계 시연 상태 머신 (SQLite + app_crypto/key_manager/migrator/scanner)
│   └── static/                    # 한국어 B2B 대시보드 HTML/CSS/JS (CDN·외부 호출 0건)
├── docs/SOFTHSM2_GUIDE.md         # SoftHSM2 실토큰(PKCS#11/python-pkcs11) 연동 가이드
├── tools/offline_audit.py         # 정적 네트워크 감사 + wheelhouse 인벤토리
├── offline/                       # wheelhouse(9휠)·lock·설치 스크립트·안내
├── fixtures/                      # 합성 자산·정답·생성기
├── scripts/                       # bench_10k.py·bench_signing.py, softhsm2_init.sh/.ps1
└── tests/                         # 기존 51개 + 확장·데모 웹앱·SoftHSM2 토큰 테스트 (총 66개)
```

### 실행

```bash
cd poc
bash offline/install_offline.sh   # 오프라인 설치(인터넷 불필요)
python3 -m pytest -q              # 총 66개 (SoftHSM2 미설치 시 토큰 테스트 3개 자동 skip)
python3 run_demo.py               # 전체 파이프라인 실행
python3 examples/app_db_roundtrip.py
python3 demo_web/server.py        # Dual-Read 무중단 전환 데모 웹앱 → http://127.0.0.1:8765/
python3 scripts/bench_10k.py      # 10,000건 실측
python3 tools/offline_audit.py    # 정적 네트워크 감사
python3 tools/capture_repro.py    # 환경·산출물 해시
```

### 데모 웹앱 · SoftHSM2

* **데모 웹앱 (`poc/demo_web/`)**: 저장소 루트에서 `python poc/demo_web/server.py` 한 줄로 실행합니다(표준 라이브러리
  `http.server` + `sqlite3`, 외부 웹 프레임워크·CDN 없음). 브라우저에서 ① 레거시 상태 초기화 → ② CBOM/HNDL
  우선순위 → ③ 일부/전체 PQC 전환(혼재 상태) → ④ Dual-Read 조회·신규 PQC 저장 → ⑤ SHA-256 무결성 검증·
  1바이트 변조 탐지 5단계를 버튼으로 시연합니다. 자세한 내용은 `poc/README.md` 참고.
* **SoftHSM2 실토큰**: `pip install python-pkcs11` 후 `poc/scripts/softhsm2_init.sh`(Windows는 `.ps1`)로
  토큰을 초기화하고 `python3 -m pytest tests/test_softhsm2_token.py -v` 로 검증합니다. 설치·환경변수·문제 해결은
  `poc/docs/SOFTHSM2_GUIDE.md` 에 정리했습니다.

### 산출물

`poc/cbom.json` · `poc/out/priority_plan.json` · `poc/out/migrated_records.json` · `poc/out/keystore.json`(+`.audit.jsonl`) · `poc/out/app_db_demo/` · `poc/audit_report.json` · `poc/experiment_results.md` · `poc/out/bench_10k.json` · `poc/experiment_results_10k.md` · `poc/repro_manifest.json`

`bench_10k.py`는 합성 Mode A 7,000건과 Mode B 3,000건을 ML-KEM-768 및
X25519+ML-KEM-768 Hybrid로 전환하고, 전수 복호화 후 SHA-256 일치를
검증합니다. Java/Spring·C#/.NET CBOM 규칙은 기존 기본 CBOM 호환성을
유지하면서 `include_extended_languages=True`로 활성화할 수 있습니다.
`signing_migrator.py`는 네이티브 ML-DSA가 없을 때 승인된 `dilithium-py`
폴백을 사용해 ECDSA-P256→ML-DSA-65/하이브리드 서명 오버헤드를
`poc/out/signing_benchmark.json`에 기록합니다.

### 로컬 PC 파일럿 실측

최근 Windows 11 / CPython 3.13.3 실행에서 10,000건 SHA-256 검증은
**10,000/10,000 (100%)**, 총 98.348894초, 101.68 records/sec,
p50/p95/p99 **1.3433/43.5416/53.6192ms**, 최대 RSS **109.65MB**,
저장공간 증가 **3,504,235B (2.73%)**, 네트워크 시도 0건이었습니다.

### 스캐너 키트 · 워크벤치 (`scanner_kit/`)

현장 반입용 **읽기 전용** 스캐너 키트입니다. Python 표준 라이브러리만 쓰는(pip 0, 네트워크 모듈 import 없음)
`scan_crypto_cli.py`(S1 정적 코드 · S2 설정·인증서 · 값 판정 · CycloneDX 1.6 CBOM 초안), DB 메타데이터 조회
`s3_db_meta_scan.sql`(PostgreSQL/MySQL/Oracle), TLS·SSH 협상 점검 `s4_runtime_probe.sh`, 그리고 브라우저에서
바로 여는 단일 HTML 화면 `workbench/index.html`(4단 스캐너·값 판정 / 탐지 결과·CBOM 검수 / 현장 명령어)이
들어 있습니다. 사용법·한계·보안 체크리스트는 `scanner_kit/README.md`를 참고하세요.

```bash
cd scanner_kit
python3 scan_crypto_cli.py --self-test
python3 scan_crypto_cli.py --path examples/sample_target --out cbom_demo.json
```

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
