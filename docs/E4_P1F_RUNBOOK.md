# E4-P1F RUNBOOK — Q-Migrate P1f 가드·래퍼 패턴을 노트북에서 재현하고 held-out v3를 1회 평가하기

브랜치 `exp/e4-p1f-fp-recall-v3` (기반 `exp/e4-p1e-holdout-v2` @ `d80df822f466`)
관련: `poc/src/scanner.py`의 `E4-P1f` 절, `poc/tests/test_p1f_guards.py`,
`exp/public_eval_20261231/p1f_guards_v2/report.md`(in-sample 재평가),
`exp/public_eval_20261231/p1f_holdout_v3/holdout_v3_protocol.md`(v3 사전 등록),
`exp/public_eval_20261231/p1e_holdout_v2/report.md`(v2 원본)

## 1. 무엇을 하나

E4-P1e held-out v2의 오류 분석(FP 30건, 미검출 20건)에서 나온 개선을
`scan_fixtures(..., include_extended_rules=True, include_p1e_guards=True, include_p1f_guards=True)`
로만 켜지는 **opt-in P1f**(가드 `e4-p1f-v1` + 기존 규칙의 래퍼 재현율 패턴)로 추가했다.
기본 스캐너(`include_extended_rules=False`), P1d(`include_p1e_guards=False`),
P1e(`include_p1f_guards=False`) 동작은 그대로다(플래그를 끄면 P1d/P1e 경로 불변).

- **가드(제거만)**: F1 생성 파서 파일 제외(ANTLR 등 헤더·생성 파서 런타임 구조), F2 파서 플러밍
  (토큰 ID 숫자 상수표·literal-name 어휘 배열·TerminalNode 접근자·토큰 플래그 테이블·문법 case),
  F3 표시 이름 접근자 문자열(`String Name() { return "MD5"; }`)·Java/C# 메서드 선언 이름,
  F4 비-AES 암호 옆의 CBC 모드 enum, F5 경로 API의 파일명 인자 리터럴(`resolve("rsa_id")`),
  F6 Python `__all__` 내보내기 문자열.
- **재현율 패턴(추가)**: R02 `secp256r1*Param*` 커브 헬퍼, R04/R05 `<md5|sha1 변수>.digest(...)`,
  R08 `KeyPairGeneratorSpec`/`RSAKeyGenParameterSpec`·RSA 변환으로 만든 `Cipher`의
  `cipher.init(Cipher.*_MODE, ...)`·다중행 `getInstance(...)` 호출 줄,
  R10 ECDSA 키 헬퍼 호출(`toPrivateECDSAKey(`·`genECDSAKeyPair(`)·JWT `.signWith/.verifyWith(...ecdsa...)`.
- **층화 표본 규칙**(`exp/public_eval_20261231/p1f_guards_v2/stratified_sampling.py`): 저장소별
  상한 `ceil(0.20 × n)`(n=100 → 20), 상한에 닿은 저장소 몫은 다른 저장소로 재할당. v3 시드
  정밀도 `20270301`·재현율 `20270302`.
- **주의(정직 표기)**: P1f는 v2 오류를 보고 설계했으므로 v2·P1d held-out·개발 코퍼스 재평가는
  **전부 in-sample**이다. 실제 판정은 v3 1회 평가(§5)로만 한다.

## 2. 브랜치 · 환경 (PowerShell, 저장소 루트 `C:\work\qmigrate_poc` 기준)

```powershell
cd C:\work\qmigrate_poc
git fetch origin
git checkout exp/e4-p1f-fp-recall-v3
git pull --ff-only
git -c core.autocrlf=false config core.autocrlf false

.\.venv\Scripts\Activate.ps1
# .venv가 없으면:  python -m venv .venv;  .\.venv\Scripts\Activate.ps1
python -m pip install -r poc\offline\requirements-lock.txt -r poc\offline\requirements-dev-lock.txt
```

LF/CRLF: `core.autocrlf=false`로 체크아웃해야 작업트리 bytes가 LF로 유지되어 아래 SHA-256이
샌드박스와 같아진다(§6).

## 3. 테스트

```powershell
cd C:\work\qmigrate_poc\poc
python -m pytest -q
cd C:\work\qmigrate_poc
```

기대: **156 passed, 3 skipped** — 기존 136(63 baseline + P1d 34 + P1e 39) + P1f 신규 20
(`tests/test_p1f_guards.py`; 커밋된 P1f 결과 일관성 테스트 1개 포함). SoftHSM2 테스트 3건은
라이브러리가 없으면 skip.

## 4. P1f in-sample 재평가 재현 (v2 · P1d held-out · 개발 20 repo)

코퍼스는 저장소에 커밋되지 않는다. 노트북에 이미 받아 둔 캐시를 쓴다:
개발 20 repo = `.e4p1d_cache\repos\<owner__name>`, P1d held-out 16 repo = P1e 런북 §3.3에서
받아 둔 `.e4p1e_cache\holdout_repos\<owner__name>`, v2 held-out 16 repo =
`exp\public_eval_20261231\p1e_holdout_v2\clones_holdout_v2.json`의 고정 커밋으로 새로 받은 폴더.

```powershell
# (선택) v2 held-out 16 repo를 노트북에 받기 — 고정 커밋 SHA 체크아웃
$clones = Get-Content exp\public_eval_20261231\p1e_holdout_v2\clones_holdout_v2.json -Raw | ConvertFrom-Json
$dest = "C:\work\qmigrate_poc\.e4p1f_cache\v2_repos"
New-Item -ItemType Directory -Force $dest | Out-Null
$names = @('darnitdevorg/darnit','HathorNetwork/hathor-core','Hamidooh/witness-vault','Sega757/Chronos-V3-the-Architecture-of-Conjunctive-Transparency-C-T-','Aryan-20-04/mdrap','Kyros-494/kyros-ai','SimpleLegal/pocket_protector','c0r0n3r/cryptolyzer','mhoeher/opentodolist','inspectIT/inspectit-ocelot','GravitLauncher/Launcher','pgcodekeeper/pgcodekeeper','neow3j/neow3j','cojen/TuplDB','toolgood/ToolGood.Algorithm','Peergos/web-ui')
foreach ($name in $names) {
  $sha = $clones.$name.commit_sha
  $dir = Join-Path $dest ($name -replace '/','__')
  if (-not (Test-Path $dir)) {
    git init --quiet $dir
    git -C $dir remote add origin "https://github.com/$name.git"
    git -C $dir -c core.autocrlf=false -c core.eol=lf fetch --quiet --depth 1 origin $sha
    git -C $dir -c core.autocrlf=false -c core.eol=lf checkout --quiet FETCH_HEAD
  }
}
```

캐시 정리(필요할 때): P1f 평가 캐시는 `exp\public_eval_20261231\p1f_guards_v2\_p1f_parts\`(git-ignored),
v3 스캔 캐시는 `exp\public_eval_20261231\p1f_holdout_v3\_scan_parts_holdout_v3\` 이다. 스캐너가
바뀐 뒤 낡은 캐시가 남아 혼동될 때는 해당 폴더를 지우고 다시 돌린다(아래는 전체 캐시 삭제 예):

```powershell
Remove-Item -Recurse -Force exp\public_eval_20261231\p1f_guards_v2\_p1f_parts -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force exp\public_eval_20261231\p1f_holdout_v3\_scan_parts_holdout_v3 -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force exp\public_eval_20261231\p1f_holdout_v3\_scan_parts_* -ErrorAction SilentlyContinue
```

평가 실행(저장소 루트; 한 번에 300초를 넘기지 않도록 `--budget-seconds`로 청크 사이에 멈춘다.
`PARTIAL`이 나오면 같은 명령을 `DONE`까지 반복):

```powershell
python exp\public_eval_20261231\p1f_guards_v2\p1f_eval.py --corpus all `
    --dev-repos-dir .e4p1d_cache\repos `
    --p1d-repos-dir .e4p1e_cache\holdout_repos `
    --v2-repos-dir .e4p1f_cache\v2_repos `
    --budget-seconds 240
# -> PARTIAL 이면 같은 명령을 다시. 캐시(_p1f_parts\)가 이어서 진행한다.
python exp\public_eval_20261231\p1f_guards_v2\p1f_eval.py --corpus all --finalize-only
```

- 기대 출력(마지막 요약; 샌드박스 CPython 3.12 기준):
  - `v2   heldout_v2_sealed_sample         TP_kept=70 FP_kept=0 FP_resolved=30 TP_lost=0 n=70 precision=1.0`
  - `v2   recall after=53/53 before=33 lost=0 recovered=20 recall=1.0`
  - `p1d  p1d_holdout_sealed_sample        TP_kept=80 FP_kept=0 FP_resolved=19 TP_lost=1 n=80 precision=1.0`
  - `p1d  recall after=78/97 before=78 lost=0 recovered=0 recall=0.8041`
  - `dev  p1c_paired_sample                TP_kept=62 FP_kept=0 FP_resolved=37 TP_lost=1 n=62 precision=1.0`
  - `dev  p1d_fresh_sample                 TP_kept=96 FP_kept=1 FP_resolved=1 TP_lost=2 n=97 precision=0.9897`
  - `dev  recall after=185/185 before=185 lost=0 recovered=0 recall=1.0`
  - `SCANNER_SHA256 40f9df1a8240623734d15b5da92734a966a21404f32f932d438b26f48d698ed4`
  - `DETERMINISTIC_SUMMARY_SHA256 a6f177e7f051bbe4a07a012c1878a4780b061fab330f5410d094cfee2dfd5b57`
- 이 수치는 전부 **in-sample**이며 held-out 통과 증거가 아니다.

## 5. held-out v3 1회 평가 (내일 — 아직 클론·스캔·채점 안 함)

### 5.1 지금 상태

`exp\public_eval_20261231\p1f_holdout_v3\` 에는 **수집·프로토콜만** 있다:
`manifest.json`(질의·후보·수동 bias 검토 38건·선정 16개·`pinned_commits` 16개 SHA),
`raw\`, `holdout_v3_protocol.md`, 스크립트 `01`–`06`. 저장소는 아직 클론되지 않았고 스캔·표본·채점은
하지 않았다. **v3에서는 이 준비 라운드에서 스캔·채점을 절대 하지 않는다(내일 1회만).**

```powershell
# 확인: 선정 16개와 고정 커밋(스캔 아님)
$m = Get-Content exp\public_eval_20261231\p1f_holdout_v3\manifest.json -Raw | ConvertFrom-Json
@($m.selected.python) + @($m.selected.java)
```

### 5.2 클론 (고정 커밋 SHA, 크기 상한 재확인 → 초과 시 다음 후보로 대체 기록)

```powershell
$env:E4P1F_HOLDOUT_V3_REPOS_DIR = "C:\work\qmigrate_poc\.e4p1f_cache\holdout_v3_repos"
$env:E4P1F_HOLDOUT_V3_CLONE_WORKERS = "3"
python exp\public_eval_20261231\p1f_holdout_v3\02_clone_holdout_v3.py
```

- 각 저장소는 `manifest.json["pinned_commits"]`의 SHA를 `git fetch --depth 1 origin <sha>`로 받아
  체크아웃한다(`core.autocrlf=false, core.eol=lf`). `clones_holdout_v3.json`에 `commit_sha`,
  `pinned_sha_ok`가 기록된다.
- 클론 실패·크기 상한(6,000 in-scope 파일 / 50 MiB) 초과 시 `search_attempts.*.next_candidate_if_substitution_needed`
  순서(이미 bias 검토·사전 크기 화면을 통과한 후보)로 대체하고 `manifest.json["substitutions"]`에 남긴다.

### 5.3 동결 P1f 스캔

```powershell
python exp\public_eval_20261231\p1f_holdout_v3\03_scan_holdout_v3.py
```

- `manifest.json["rule_freeze"]["scanner_sha256"]`(= `40f9df1a…98ed4`)와 현재 `poc\src\scanner.py`
  해시가 다르면 스크립트가 멈춘다. **스캐너를 고치지 않는다.**
- 산출: `occurrences_holdout_v3.json`, `files_scanned_holdout_v3.json`, `results_scan.json`,
  `_scan_log_holdout_v3.txt`. 실패하면 `03_scan_holdout_v3.py`를 `.e4p1f_cache\`의 임시 폴더로
  복사해 `REPOS_DIR`만 바꿔 돌린다(커밋된 파일을 덮지 않게).

### 5.4 층화 블라인드 표본 (시드 20270301 / 20270302, 저장소별 상한 20)

```powershell
python exp\public_eval_20261231\p1f_holdout_v3\04_sample_precision_holdout_v3.py
python exp\public_eval_20261231\p1f_holdout_v3\05_sample_recall_holdout_v3.py
```

- `04` → `precision_sample_holdout_v3.json` + `precision_review_sheet_holdout_v3.md`
- `05` → `recall_candidates_holdout_v3_blind.json` + `recall_review_sheet_holdout_v3_blind.md`
  (스캐너 산출은 시트에 넣지 않는다)

### 5.5 블라인드 판정 · 봉인 (순서 고정)

1. 시트만 보고 `precision_verdicts_holdout_v3_blind.json`·`recall_verdicts_holdout_v3_blind.json`을
   작성한다(스캐너 탐지 대조·집계 전). 형식은 `06_seal_holdout_v3_blind.py` 머리말 참고.
2. 판정 파일 머리에 `sample_sha256`을 적는다:

```powershell
(Get-FileHash exp\public_eval_20261231\p1f_holdout_v3\precision_sample_holdout_v3.json -Algorithm SHA256).Hash.ToLower()
(Get-FileHash exp\public_eval_20261231\p1f_holdout_v3\recall_candidates_holdout_v3_blind.json -Algorithm SHA256).Hash.ToLower()
```

3. 봉인(샘플 2개 + 판정 2개의 SHA-256을 `sealed_blind_manifest_v3.json`에 기록):

```powershell
python exp\public_eval_20261231\p1f_holdout_v3\06_seal_holdout_v3_blind.py
```

`sealed_blind_manifest_v3.json`의 해시와 판정 파일 머리의 `sample_sha256`이 맞지 않으면 멈춘다.

판정 파일은 PowerShell 히어스트링(`@'...'@ | Set-Content -Encoding UTF8`)으로 쓴다 — `python -c`
인라인 따옴표는 쓰지 않는다:

```powershell
@'
{
  "run_tag": "p1f_holdout_v3",
  "sample_sha256": "<위에서 구한 precision_sample_holdout_v3.json 의 sha256>",
  "verdicts": {
    "S001": ["TP", "reason written from the review sheet only"],
    "S002": ["FP", "reason written from the review sheet only"]
  }
}
'@ | Set-Content -Encoding UTF8 exp\public_eval_20261231\p1f_holdout_v3\precision_verdicts_holdout_v3_blind.json
```

```powershell
@'
{
  "run_tag": "p1f_holdout_v3",
  "sample_sha256": "<위에서 구한 recall_candidates_holdout_v3_blind.json 의 sha256>",
  "verdicts": {
    "R001": [{"line": 10, "family": "RSA", "desc": "written from the blind sheet only"}]
  }
}
'@ | Set-Content -Encoding UTF8 exp\public_eval_20261231\p1f_holdout_v3\recall_verdicts_holdout_v3_blind.json
```


### 5.6 채점 · 리포트

`p1e_holdout_v2\06_finalize_holdout_v2.py`를 복사해 v3용(`06_finalize_holdout_v3.py`)으로
다듬는다: 파일명 `*_holdout_v3*`, 시드 `20270301`/`20270302`, 기준 정밀도 ≥85%·재현율 ≥70%,
`load_baselines()`의 비교 행(v2 70.0/62.3 포함), 봉인 해시 재검증. 리포트에 "층화 표본이라
원 표본과 다르다"는 문장과 Wilson 95% CI를 넣는다.

```powershell
python exp\public_eval_20261231\p1f_holdout_v3\06_finalize_holdout_v3.py
```

### 5.7 정리 · 커밋

스캔 캐시(커밋 금지) 삭제:

```powershell
Remove-Item -Recurse -Force exp\public_eval_20261231\p1f_holdout_v3\_scan_parts_holdout_v3 -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force exp\public_eval_20261231\p1f_holdout_v3\_scan_parts_* -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force exp\public_eval_20261231\p1f_guards_v2\_p1f_parts -ErrorAction SilentlyContinue
git status --short
git add exp\public_eval_20261231\p1f_holdout_v3 docs\E4_P1F_RUNBOOK.md
git commit -m "exp(E4-P1f holdout v3): single-shot evaluation on frozen P1f scanner (stratified sample)"
git push origin exp/e4-p1f-fp-recall-v3
git ls-remote origin refs/heads/exp/e4-p1f-fp-recall-v3
```

## 6. 해시가 샌드박스와 다를 때 / LF vs CRLF

- 커밋 산출물은 LF다. Windows에서 `core.autocrlf=true`로 체크아웃하면 작업트리 bytes가 CRLF가 되어
  `sha256sum`·`SHA256SUMS_*.txt`·`scanner_sha256`이 달라진다. `git -c core.autocrlf=false checkout ...`
  또는 blob 기준 해시를 쓰면 같아진다.
- `_p1f_parts\` 캐시가 전부 있는지, `results_p1f_insample.json`의 청크 수와 파일 수를 확인한다.
  같으면 CPython 버전 차이(3.13 vs 3.12의 `tokenize` 등)일 수 있다 — 이때는 두 해시를 모두 기록하고
  수치(TP/FP/손실/회복)가 같은지로 영향을 적는다.

## 7. 무조건 지킬 것

- 동결 스캐너 SHA `40f9df1a…98ed4`를 평가 중·후에 바꾸지 않는다. 고치면 v3도 in-sample이 된다.
- v3 결과를 보기 전에는 어떤 규칙·가드·패턴·표본 규칙도 바꾸지 않는다.
- in-sample 수치를 "held-out 통과"라고 쓰지 않는다. 기준 판정은 v3 1회 결과로만 한다.
- `main`·`paper/*`·기존 `exp/e4-p1d-*`·`exp/e4-p1e-*` 브랜치는 건드리지 않는다(force push 금지).
