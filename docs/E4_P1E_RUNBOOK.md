# E4-P1E RUNBOOK — Q-Migrate P1e 범용 FP 가드를 노트북에서 재현하고 새 held-out v2를 준비하기

브랜치 `exp/e4-p1e-fp-guards` · 평가 스크립트 `exp/public_eval_20261231/p1e_guards/p1e_eval.py`
관련 문서: `exp/public_eval_20261231/p1e_guards/report.md` (비교 리포트), `exp/public_eval_20261231/p1d_holdout/report.md` (P1d held-out 원본),
`poc/src/scanner.py`의 `E4-P1e` 절, 단위 테스트 `poc/tests/test_p1e_fp_guards.py`

## 1. 무엇을 하나

E4-P1d held-out(정밀도 81.0%, FP 19건)의 오류 분석에서 나온 **범용 FP 가드 14종(P1e)** 을
`scan_fixtures(..., include_extended_rules=True, include_p1e_guards=True)` 로만 켜지는 **opt-in** 기능으로 추가하고,
① P1d held-out 코퍼스(16 repo) ② P1d 개발 코퍼스(20 repo = P1c 검증 코퍼스)에 다시 적용해 영향을 측정한다.

- 기본 스캐너(`RULES`, `include_extended_rules=False`)와 P1d(`include_extended_rules=True, include_p1e_guards=False`)의 동작·CBOM 기본 출력은 그대로다.
- **주의(정직 표기)**: P1d held-out 라벨로 가드를 설계했으므로 이제 그 코퍼스는 **in-sample(개발 세트)** 다.
  아래 수치는 held-out 통과 증거가 아니다. 실제 검증은 §4의 **새 held-out v2 코퍼스 1회 평가**로만 한다.

## 2. 왜 노트북에서 다시 돌리나

- 샌드박스(Linux·CPython 3.12)에서 이미 두 코퍼스 스캔·집계를 커밋했지만, **노트북(Windows 11·CPython 3.13)에서 같은 결정적 요약
  SHA-256이 나오는지**를 확인해 재현성을 봉인한다.
- 노트북에는 P1d 평가 때 받아 둔 개발 코퍼스(`.e4p1d_cache\repos\<owner__name>`, 20 repo)가 있을 수 있다. 있으면 그대로 쓴다.
- held-out 코퍼스(16 repo)는 저장소에 커밋되지 않는다(샌드박스 캐시 `/workspace/.e4p1_public_eval/p1d_holdout_repos`). 노트북에서 받는 방법은 §3.3.

## 3. 어떻게 (PowerShell, 저장소 루트 `C:\work\qmigrate_poc` 기준)

### 3.1 브랜치 · 환경

```powershell
cd C:\work\qmigrate_poc
git fetch origin
git checkout exp/e4-p1e-fp-guards
git pull --ff-only

.\.venv\Scripts\Activate.ps1
# .venv가 없으면:  python -m venv .venv;  .\.venv\Scripts\Activate.ps1
python -m pip install -r poc\offline\requirements-lock.txt -r poc\offline\requirements-dev-lock.txt
```

### 3.2 테스트

```powershell
cd C:\work\qmigrate_poc\poc
python -m pytest -q
cd C:\work\qmigrate_poc
```
기대: **136 passed, 3 skipped** (기존 97 = 63 baseline + P1d 34 유지, P1e 신규 39 `tests/test_p1e_fp_guards.py`).
SoftHSM2 토큰 테스트 3건은 라이브러리가 없으면 skip.

### 3.3 P1e 평가 — 기존 두 코퍼스(in-sample)

**개발 코퍼스(20 repo·22,348파일)** 는 P1d full 실행 때 받아 둔 `.e4p1d_cache\repos\<owner__name>` 를 그대로 쓴다.
없으면 코퍼스만 먼저 채운다(커밋된 `p1d_rules` 산출물을 덮어쓰지 않도록 `--out-dir` 을 임시 폴더로):

```powershell
python exp\public_eval_20261231\p1d_rules\p1d_eval.py --profile full --out-dir C:\work\qmigrate_poc\.e4p1e_cache\p1d_out_tmp
```

**held-out 코퍼스(16 repo·11,151파일)** 를 노트북에 새로 받으려면(선택, 공개 저장소 16개 고정 커밋):

```powershell
$manifest = Get-Content exp\public_eval_20261231\p1d_holdout\manifest.json -Raw | ConvertFrom-Json
$clones   = Get-Content exp\public_eval_20261231\p1d_holdout\clones_holdout.json -Raw | ConvertFrom-Json
$dest = "C:\work\qmigrate_poc\.e4p1e_cache\holdout_repos"
New-Item -ItemType Directory -Force $dest | Out-Null
foreach ($name in (@($manifest.selected.python) + @($manifest.selected.java))) {
  $sha = $clones.$name.commit_sha
  $dir = Join-Path $dest ($name -replace '/','__')
  if (-not (Test-Path $dir)) {
    git clone --no-checkout "https://github.com/$name.git" $dir
    git -C $dir -c core.autocrlf=false -c core.eol=lf fetch --depth 1 origin $sha
    git -C $dir -c core.autocrlf=false -c core.eol=lf checkout FETCH_HEAD
  }
}
```

**평가 실행** (한 번에 300초를 넘기지 않도록 `--budget-seconds`로 청크 사이에 멈춘다. `PARTIAL`이 나오면 같은 명령을 `DONE`까지 반복):

```powershell
python exp\public_eval_20261231\p1e_guards\p1e_eval.py --corpus both `
    --dev-repos-dir .e4p1d_cache\repos `
    --holdout-repos-dir .e4p1e_cache\holdout_repos `
    --budget-seconds 240
# -> PARTIAL 이면 같은 명령을 다시. 캐시(_p1e_parts\)가 이어서 진행한다.
```

- held-out 코퍼스가 노트북에 없으면 dev 코퍼스만 따로(결과는 임시 폴더로; 커밋된 결과를 덮어쓰지 않게):

```powershell
python exp\public_eval_20261231\p1e_guards\p1e_eval.py --corpus dev --dev-repos-dir .e4p1d_cache\repos `
    --budget-seconds 240 --out-dir C:\work\qmigrate_poc\.e4p1e_cache\dev_only_out
```

- 기대 출력(마지막 줄):
  - `HOLDOUT_INSAMPLE precision: TP_kept=81 FP_kept=0 FP_resolved=19 TP_lost=0 precision_after=1.0 | recall 78/97`
  - `DEV paired p1c: TP_kept=62 FP_kept=0 FP_resolved=37 TP_lost=1 | fresh: TP_kept=97 FP_kept=1 FP_resolved=1 TP_lost=1 | recall 185/185`
  - `DETERMINISTIC_SUMMARY_SHA256 ff907f6d6d1769a49c8b92f8353893f721338a72d4098c23909dfe912e88acdd`
- 샌드박스 기준 스캐너 SHA-256: `e24fbbab685bcbb4ae7a22a2cc51b87c914c3ceae1a370a1e98f43573486b48f` (`poc/src/scanner.py`)
- 예상 소요: 개발 코퍼스 스캔 약 5~6분(청크 31개) + held-out 약 2분. `--budget-seconds` 없이 돌리면 300초 제한 도구에서는 중간에 끊길 수 있어 240초 권장.
- 유용한 옵션: `--finalize-only` (캐시로 집계만 다시 → report/SHA256SUMS 재생성), `--no-cache` (강제 재스캔), `--chunk-files N`.
- 캐시는 `exp/public_eval_20261231/p1e_guards/_p1e_parts/` (`.gitignore`됨). 청크는 파일 목록을 순서대로 1500개씩 나눈 것이라, 스캐너에 파일 간 상태가 없는 만큼 청크 합집합 = 한 번에 스캔한 결과다.

### 3.4 해시가 샌드박스와 다를 때

1. `_p1e_parts/`가 전부 있는지, `results_p1e_insample.json`의 `holdout_insample.corpus.files_staged_p1e`(11,151)·`dev_corpus.corpus.files_staged_p1e`(22,348)가 스코프와 같은지 본다.
2. 같으면 CPython 버전 차이(3.13 vs 3.12: `tokenize`의 f-string 토큰화 등)일 수 있다. 이때는 **두 해시를 모두 그대로 기록**하고 `TP_kept/FP_resolved/TP_lost`·rerun 수치가 같은지로 영향 범위를 적는다.
3. 결과 파일(`results_p1e_insample.json`·`occurrences_p1e_*.json`·`report.md`·`SHA256SUMS_p1e.txt`)은 덮어써지므로 `git diff --stat`으로 달라진 파일을 확인하고 그대로 커밋한다.

### 3.5 P1d 경로 불변 확인 (선택)

P1e는 opt-in이므로 `include_p1e_guards=False`는 P1d와 같아야 한다. 샌드박스에서 확인한 방법:

```powershell
python exp\public_eval_20261231\p1d_rules\p1d_eval.py --profile smoke --repos-dir .e4p1d_cache\repos --no-fetch --out-dir C:\work\qmigrate_poc\.e4p1e_cache\p1d_smoke_check
```

커밋된 P1d smoke 결정적 요약과 **`scanner_sha256` 필드만 다르고 모든 값이 같다**(그 필드를 P1d 값으로 되돌리면 `597f98ba220def0b2ae250f554962ba3e44f6eb9246b25908a1e69bda01db8b1`이 그대로 나온다).

### 3.6 무조건 지킬 것

- P1d held-out in-sample 라벨을 보고 **가드를 더 고치지 않는다**. 고치면 다시 in-sample이 되고 새 held-out v2가 필요해진다.
- 이 in-sample 수치를 "held-out 통과"라고 쓰지 않는다. 기준(정밀도 ≥85%·재현율 ≥70%)의 실제 판정은 §4의 v2 1회 평가로만 한다.

## 4. 새 held-out v2 코퍼스 1회 평가 (다음 단계 — 아직 하지 않음)

**왜**: 지금까지 쓴 공개 저장소 76개(E4-P1 20 + P1b 20 + P1c 20 = 60, P1d held-out 16)는 모두 개발·설계에 쓰였다.
P1e를 검증하려면 이 76개와 **저장소·소유자(org) 단위로 겹치지 않는** 새 저장소 16개(Python 8 + Java 8)를 규칙 동결 후 수집해 **한 번만** 평가한다.

**동결**: 평가 전에 `sha256sum poc/src/scanner.py` = `e24fbbab685bcbb4ae7a22a2cc51b87c914c3ceae1a370a1e98f43573486b48f` 를 기록하고, v2 평가 중·후에는
규칙·가드·스캐너를 수정하지 않는다(개선 아이디어는 report의 "next candidates"로만).

**절차** (`p1d_holdout` 스크립트를 새 폴더 `p1d_holdout_v2/`로 복사해 재사용하는 것을 전제로 한다):

1. `01_collect_holdout.py`: 제외 목록에 p1d_holdout의 `manifest.json` `selected` 16개 저장소와 그 owner를 **추가**해 76개로 만들고,
   시드를 새로 바꾼다(예: 정밀도 `20270201`, 재현율 `20270202`). 질의·필터·bias 제외·크기 상한 규칙은 그대로 사전 등록한다.
2. `02_clone_holdout.py`: 고정 커밋으로 새 저장소를 받는다(`E4P1D_HOLDOUT_REPOS_DIR`를 새 폴더로).
3. `03_scan_holdout.py`: 스캔 호출 한 곳만 P1e로 바꾼다 —
   `scan_fixtures(..., include_extended_languages=(group == "java"), include_extended_rules=True, include_p1e_guards=True)`.
   `manifest.json`의 `rule_freeze.scanner_sha256`을 P1e SHA로 기록한다.
4. `04/05`로 표본·블라인드 검수 시트를 만들고, 판정은 스캐너 산출을 대조하기 전에 봉인한다(`sealed_blind_manifest.json`).
5. `06_finalize_holdout.py`: 같은 기준(정밀도 ≥85%, 재현율 ≥70%)으로 채점·집계 → `report.md`. 결과를 본 뒤 규칙을 고치지 않는다.

- 이번 작업 범위에는 v2 코퍼스 수집·블라인드 라벨링을 포함하지 않았다(네트워크 수집과 별도 라운드가 필요). 위 절차는 재현 가능한 다음 단계의 안내다.
- v2 평가 전 노트북 사전 점검: §3.2 `pytest`(136 passed, 3 skipped) + §3.3의 in-sample 기준값 확인.

## 5. 산출물

| 파일 | 내용 |
|---|---|
| `exp/public_eval_20261231/p1e_guards/p1e_eval.py` | 평가 스크립트 |
| `exp/public_eval_20261231/p1e_guards/results_p1e_insample.json` | 지표 전량 + `deterministic_summary` + `deterministic_summary_sha256` |
| `exp/public_eval_20261231/p1e_guards/occurrences_p1e_holdout.json` / `occurrences_p1e_dev.json` | P1e occurrence 전량(정렬) |
| `exp/public_eval_20261231/p1e_guards/report.md` | in-sample 비교 리포트 |
| `exp/public_eval_20261231/p1e_guards/SHA256SUMS_p1e.txt` | 위 폴더 커밋 파일 SHA-256 |
| `docs/E4_P1E_RUNBOOK.md` | 이 문서 |
| `poc/tests/test_p1e_fp_guards.py` | P1e 단위 테스트 39개 |

## 6. 커밋 · 푸시 (노트북 실행 뒤)

```powershell
cd C:\work\qmigrate_poc
git status --short
git add exp/public_eval_20261231/p1e_guards docs/E4_P1E_RUNBOOK.md
git commit -m "exp(E4-P1e): laptop in-sample run (Windows 11, CPython 3.13) — deterministic summary <SHA 앞 12자>"
git push origin exp/e4-p1e-fp-guards
git log -1 --format="%H %s"
```
- `main`·`paper/*`·`exp/e4-p1d-rule-refinement`·`exp/e4-p1d-holdout` 브랜치는 건드리지 않는다. force push 하지 않는다.
- 커밋 뒤 원격 SHA를 GitHub API로 확인한다.
