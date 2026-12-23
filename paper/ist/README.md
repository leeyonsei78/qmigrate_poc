# IST submission package — Q-Migrate offline four-stage pipeline

_브랜치 `paper/ist-submission` · 작성 2026-12-23 · 대상 저널: Information and Software Technology (Elsevier, SCIE Q1, 하이브리드 구독형 `$0`)_

## 이 폴더의 파일

| 파일 | 내용 |
|---|---|
| `manuscript_ist.md` | IST Research Paper 초안 (구조화 초록 249단어, 키워드 7, Table 1–13, References 36, Declarations, Appendix A–B) |
| `highlights_ist.md` | Highlights 5개 (각 69–83자, 85자 이내) |
| `cover_letter_ist.md` | Cover Letter (컴패니언 관계 공개·경쟁이익·AI 고지·독립연구자 문구 포함) |
| `title_options.md` | 제목 3안 + 추천 (최종 선택은 저자) |
| `figures_tables.md` | 그림·표 목록, 출처 산출물, 상태 |
| `claims.json` | 원고 수치 ↔ 저장소 산출물 매핑 (검증 스크립트 입력) |
| `verify_package.py` | 패키지 검증 스크립트 (형식·흔적·인용·수치·매니페스트·테스트 수·3회 반복 재계산) |
| `pc_repeats.ps1` | 집 Windows PC용 3회 반복 러너 (10k ×3, signing ×3, median/IQR 요약) |
| `PC_RUN_GUIDE.md` | 위 블록 실행·확인·전달 안내 (한국어, 2026-12-23 실행 완료 기록) |
| `repeats/` | 2026-12-23 Windows 3회 반복 원자료: `summary.json` + `bench_10k_run{1,2,3}.json` + `signing_benchmark_run{1,2,3}.json` (+ `experiment_results_10k_run{1,2,3}.md`) |

## 현재 상태 (2026-12-23)

완료:
- 소스·문서·산출물의 예전 투고처 표기 제거, `run_demo.py`/`capture_repro.py` 재실행으로 `cbom.json`·`audit_report.json`·`experiment_results.md`·`audit_manifest.sha256`·`repro_manifest.json` 재생성 (커밋 `8973691`, 매니페스트 커밋 `e39c6cf`)
- `bench_10k.py` Unix RSS 단위 버그 수정(Linux KiB → /1024, macOS bytes → /1024²) + `tests/test_bench_rss.py` 추가
- `LICENSE`(MIT, Copyright (c) 2026 Jongjae Lee) 추가 — `poc/` 코드·산출물 대상, 사업계획서 문서는 제외 명시
- 사업계획서 `PQC_전환_사업계획서.md`·`.docx`에 76.757 s 수치 정정 각주(†) 추가 + docx 재빌드
- 원고 초안, 초록(249단어), Highlights, Cover Letter, 제목안, 표 13개, 참고문헌 36개 작성
- **집 PC 3회 반복 실측 및 원고 반영 완료(2026-12-23)**: `paper/ist/repeats/summary.json` + 개별 run JSON 6개 커밋(`3e957de`). `[TBD-3RUN]` 18곳을 실제 median/IQR/min–max로 채움(초록, §6.1 Repeatability note, §6.4, Table 10·11, RQ3 답, §6.5 Threats, §7.3, §8). Table 10·11에 3-repeat 열 추가, `claims.json` 181개(반복 통계 76개 추가), `verify_package.py` 54개 검사 통과.
- `verify_package.py` 통과 (아래 "검증" 참고)

아직 남음(투고 전):
1. **그림 1·2(·3)** 제작 (`figures_tables.md` 참고). 그림 2 원자료 `paper/ist/repeats/bench_10k_run{1,2,3}.json`의 `latency_samples_ms`(회차당 10,000개)는 준비됨.
2. **제목 확정**(`title_options.md`), **라이선스 확정**(MIT 제안 — 사업계획서 제외 범위 확인), 저자 연락처·ORCID 최종 확인.
3. **사업계획서 사본 반영 여부 확정**: `PQC_전환_사업계획서.md`·`.docx`의 76.757 s 수치는 아직 2026-12-19 1차 단일 실행값(정정 각주 포함)이며, 3회 반복 median 93.393 s(IQR 0.400 s)로 갱신할지는 저자 확인 후 진행.
4. **IST 공식 Guide for Authors 재확인**: 구조화 초록 단어 수(현재 249 ≤ 250; 스콥 보고서 기준 IST는 ≤300), 본문 15,000단어 이내, Highlights 85자, 번호 인용, Single anonymized review, Editorial Manager 제출 항목.
5. 최종 원고 Word/LaTeX 변환(선택) 후 사용자가 Editorial Manager에서 직접 Submit (본 작업은 투고하지 않음).

## 쪽수 추정

- main body(§1–§8, 표 포함) 약 10,400단어, 파일 전체 약 12,450단어 (검증 스크립트가 매번 계산).
- 12pt 단일 간격·표 포함 대략 20–24쪽; Elsevier 이중 간격 원고 기준 대략 38–44쪽 (템플릿·그림에 따라 달라짐). 리뷰어용 본문 15,000단어 한도까지는 여유가 있음.

## 참고문헌 확인 상태

- 36개 항목 모두 Crossref/공식 페이지에서 2026-12-23 확인:
  - Crossref DOI 확인(1–5, 8–11, 13–30): NIST FIPS 203/204, NIST IR 8547(초안), SP 800-57 Pt1r5, SP 800-38D, Mosca 2018, Marchesi 2025, Herrera 2026, Bifolco 2025, ICPC 2026 BF-CBOM, IR 8589(초안), TNSM Calchas(Crossref 권 24·2027), S-CAG(early access), SECRYPT 2026, Computers 2025, RFC 7696/8017/7748/5869/8446, Everspaugh CRYPTO 2017, Smith 1956, Journal of Systems and Software 2025 SPL-DB-Sync, ICSE-SEIP 2017, VLDB 2013, SPE 2024.
  - 공식 웹 페이지 확인(6, 7, 12): EU Recommendation (EU) 2024/1101, NCSC PQC migration timelines(2025), CycloneDX 1.6/ECMA-424.
  - 소프트웨어 저장소(31–34): pyca/cryptography, SoftHSM2, kyber-py, dilithium-py (버전은 산출물에 기록된 값).
  - 컴패니언(35–36): 제목만, "under review", 저널명 미기재.
- 주의: [3] NIST IR 8547·[14] NIST IR 8589는 Initial Public Draft 기준 표기(최종본 공개 여부 투고 전 재확인), [15] Crossref 발행연도 2027(온라인 2026), [16] early access.

## 검증

```
python paper/ist/verify_package.py
```

검증 항목: 패키지 파일 존재, 초록 ≤250단어·5개 소제목, 키워드 1–7, Highlights 3–5개·85자 이내, 본문 ≤15,000단어, Declarations 6종, Table 1–13 순서, 투고 흔적 토큰 0건(`verify_package.py`의 `FORBIDDEN_TRACES` 참고), 참고문헌 1–36 연속·전건 인용, claims.json 181개 수치-산출물 매핑(반복 통계 76개 포함), 확장 스캐너 재계산(14파일/33컴포넌트/42출현/26·16), pytest 수집 67개·파일별 일치, `audit_manifest.sha256` 12개·`repro_manifest.json` 8개 해시, `[TBD-3RUN]` 0개, 3회 반복 `summary.json` 자체 검증(6개 run JSON 존재·3회 환경 동일 Windows 11/CPython 3.13.3/cryptography 51.0.1·전 run SHA-256 10000·네트워크 시도 0·22개 지표 median/IQR을 원자료에서 재계산해 일치).

> 새 클론에서 실행하면 `poc/out/` 아래 `run_demo.py`가 만드는 gitignore 대상 산출물 9개(audit_manifest)·1개(repro_manifest: `out/latency_samples.json`)는 아직 없으므로 `generated-not-in-git skipped`로 표시됩니다. 커밋된 산출물(`cbom.json`·`audit_report.json`·`experiment_results.md`·`bench_10k.json`·`signing_benchmark.json`·매니페스트)은 그대로 해시 검증됩니다. 생성 산출물까지 검증하려면 클론에서 `cd poc && python run_demo.py`를 한 번 실행하세요(단, 새 실행은 새 매니페스트를 만들므로 커밋된 해시와는 별개의 재현 실행이 됩니다).
