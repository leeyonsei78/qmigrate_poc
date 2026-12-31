# E4-P1D RUNBOOK — Q-Migrate 스캐너 규칙·필터 개선(P1d)을 노트북에서 재현하기

브랜치 `exp/e4-p1d-rule-refinement` · 평가 스크립트 `exp/public_eval_20261231/p1d_rules/p1d_eval.py`
관련 문서: `exp/public_eval_20261231/p1d_rules/README.md` (오류 분석·변경·결과), `changes_vs_p1c.json`, `error_analysis_p1c.json`

## 1. 무엇을 하나

2026-12-31 E4-P1c(검증 코퍼스 20개 저장소·22,348파일, 정밀도 63.0%·재현율 51.9%)의 **FP 37건·FN 89건 오류 분석**에 근거해
확장 스캐너(`poc/src/scanner.py`, `include_extended_rules=True`)의 규칙·필터만 고치고(P1d), **같은 코퍼스·같은 라벨**로 다시 채점한다.
새 코퍼스는 수집하지 않는다. 기본 스캐너(`RULES`)와 기본 CBOM은 그대로다.

## 2. 왜 노트북에서 다시 돌리나

- 샌드박스(Linux·CPython 3.12.16)에서 이미 full까지 돌려 결과를 커밋했지만, **노트북(Windows 11·CPython 3.13.4)에서 같은 결정적 요약
  SHA-256이 나오는지**를 확인해 재현성을 봉인한다(다른 OS·인터프리터에서 같은 산출물).
- 노트북에는 P1c 코퍼스가 없다. 스크립트가 고정 커밋 SHA로 코퍼스를 스스로 내려받는다(없을 때만).
- P1d 규칙은 P1c 라벨을 보고 설계했으므로 이 결과는 **in-sample 개선치**다. 새 held-out 증거가 아니다(README §0).

## 3. 어떻게 (PowerShell, 저장소 루트 `C:\work\qmigrate_poc` 기준)

### 3.1 브랜치 · 환경

```powershell
cd C:\work\qmigrate_poc
git fetch origin
git checkout exp/e4-p1d-rule-refinement
git pull --ff-only
# 처음 클론하는 경우:
# git clone -b exp/e4-p1d-rule-refinement https://github.com/leeyonsei78/qmigrate_poc.git C:\work\qmigrate_poc

.\.venv\Scripts\Activate.ps1
# .venv가 없으면:  python -m venv .venv;  .\.venv\Scripts\Activate.ps1
python -m pip install -r poc\offline\requirements-lock.txt -r poc\offline\requirements-dev-lock.txt
#   (또는 최소: python -m pip install cryptography pytest kyber-py)
```

### 3.2 테스트

```powershell
cd C:\work\qmigrate_poc\poc
python -m pytest -q
cd C:\work\qmigrate_poc
```
기대: **97 passed, 3 skipped** (SoftHSM2 토큰 테스트 3개는 라이브러리 없으면 skip). 기존 63개 + P1d 신규 34개(`tests/test_p1d_extended_scanner.py`).

### 3.3 smoke (2회) — 같은 해시 확인

```powershell
python exp\public_eval_20261231\p1d_rules\p1d_eval.py --profile smoke
python exp\public_eval_20261231\p1d_rules\p1d_eval.py --profile smoke
```
- 라벨에 쓰인 133파일(2.8 MB)만 `raw.githubusercontent.com`에서 고정 커밋으로 내려받아(`.e4p1d_cache\smoke_files\`) 스캔한다.
- 두 번의 마지막 줄 `DETERMINISTIC_SUMMARY_SHA256 ...`가 **같아야** 한다.
  샌드박스 기준값: `597f98ba220def0b2ae250f554962ba3e44f6eb9246b25908a1e69bda01db8b1`
- 기대 수치(스크립트 출력): `TP_kept 62 / FP_kept 0 / FP_resolved 37 / TP_lost 1`, `precision_paired 1.0 (0.9417–1.0)`,
  `p1d_detected 185 / usages_total 185`, `recall 1.0 (0.9797–1.0)`, `fixed 89`, `regressed 0`, `still_missed 0`.
- 예상 소요: 내려받기 포함 약 30초~1분, 스캔 자체는 3초 남짓.

### 3.4 full — 같은 코퍼스 전체(22,348파일)

```powershell
python exp\public_eval_20261231\p1d_rules\p1d_eval.py --profile full
```
- 코퍼스가 없으면 20개 저장소를 고정 커밋 SHA로 받는다(`.e4p1d_cache\repos\<owner__name>\`, 약 1.2 GB). `git fetch --depth 1 origin <sha>`
  실패(413 등) 시 codeload 타르볼로 같은 커밋을 받는다. 줄바꿈 변환을 막도록 `core.autocrlf=false core.eol=lf`로 체크아웃한다.
- 스캔은 저장소별로 `exp\public_eval_20261231\p1d_rules\_scan_parts_full\<owner__name>.json`에 캐시된다(중단 후 다시 실행하면 이어서 진행,
  강제 재스캔은 `--no-cache`). 캐시는 `.gitignore`되어 커밋되지 않는다.
- 예상 소요: 내려받기(네트워크에 따라 3~15분) + 스캔 약 4~5분(샌드박스 실측 252초 + 복사 27초). 저장 공간 약 1.5 GB.
- 마지막 줄 `DETERMINISTIC_SUMMARY_SHA256 ...` — 샌드박스 기준값 **`e037e42aebb81f61e58250d8acdbaaa09358a08ebf56263a36b9c7f39067b501`**.
- 기대 수치: `files_in_scope 22348 · files_scanned 21807 · test_path_excluded_files 541 · bytes_staged 207919286 ·
  bytes_staged_equals_p1c_copied_bytes true · p1d_occurrences 1214 · p1d_occurrence_lines 1168`,
  `precision paired 62/0/37/1 → 1.0`, `recall 185/185 → 1.0 (fixed 89)`,
  `fresh full-population sample: TP 98 / FP 2 → 0.98 (0.93–0.9945)`.

### 3.5 해시가 샌드박스와 다를 때

1. 먼저 `results_full.json`의 `deterministic_summary.corpus.bytes_staged_equals_p1c_copied_bytes`가 `true`인지 본다.
   `false`면 `WARNING: staged bytes ... != P1c copied_bytes`가 떴을 것 → 체크아웃 줄바꿈/파일 누락 문제다.
   해당 저장소를 지우고(`.e4p1d_cache\repos\<owner__name>`) 다시 `--profile full --no-cache`로 받는다.
2. true인데도 해시가 다르면 CPython 버전 차이(3.13 vs 3.12: `tokenize`의 f-string 토큰화 등)일 수 있다.
   이때는 **두 해시를 모두 그대로 기록**한다(과장·은폐 금지). `occurrences_full.json`의 줄 수·`p1d_by_rule`이 위 기대 수치와 같은지로 영향 범위를 적는다.
3. 어느 경우든 결과 파일은 덮어써지므로 `git diff --stat`으로 달라진 파일을 확인하고 그대로 커밋한다.

## 4. 산출물

`exp/public_eval_20261231/p1d_rules/`에 덮어쓴다(폴더 변경 없음):

| 파일 | 내용 |
|---|---|
| `results.json` = `results_full.json` | full 집계 + `deterministic_summary` + `deterministic_summary_sha256` |
| `results_smoke.json` | smoke 집계(같은 구조) |
| `occurrences_full.json` / `occurrences_smoke.json` | P1d finding 전량(정렬) |
| `files_scanned_full.json` / `files_scanned_smoke.json` | 저장소별 스테이징·스캔·테스트 경로 제외·바이트·시간 |
| `error_categories_full.json` / `_smoke.json` | P1c 원인 분류별 잔여 FP·미검출 FN |
| `precision_sample_p1d_full.json` / `precision_review_p1d_full.md` / `precision_verdicts_p1d_full.json` | 전체 모집단(1,214) 표본 100 + 판정(TP 98/FP 2) |
| `precision_new_findings_*_full.*` / `_smoke.*` | 라벨 없는 새 줄 검수 시트(미판정) |
| `changes_vs_p1c.json`, `error_analysis_p1c.json` | 규칙 diff 요약, P1c 오류 분석(정적 산출물, 다시 만들려면 `make_changes_json.py`, `error_analysis_p1c.py`) |

## 5. 커밋 · 푸시 (노트북 실행 뒤)

```powershell
cd C:\work\qmigrate_poc
git status --short
git add exp/public_eval_20261231/p1d_rules docs/E4_P1D_RUNBOOK.md
git commit -m "exp(E4-P1d): laptop full run (Windows 11, CPython 3.13) — deterministic summary <SHA 앞 12자>"
git push origin exp/e4-p1d-rule-refinement
git log -1 --format="%H %s"
```
- `main`·`paper/*` 브랜치는 건드리지 않는다. 다른 브랜치로 force push 하지 않는다.
- 커밋 뒤 GitHub에서 커밋 SHA와 `results.json`의 `deterministic_summary_sha256`을 확인한다.
