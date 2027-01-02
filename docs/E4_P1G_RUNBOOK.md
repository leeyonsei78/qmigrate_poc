# E4-P1G RUNBOOK — Q-Migrate P1g 재현 보강(P1G1~P1G5)과 노트북 held-out v4 1회 평가

브랜치 `exp/e4-p1g-recall-v4` (기반 `exp/e4-p1f-fp-recall-v3` @ `bd07d5b64860d8e80792134ed6fe53ebb041c841`)
관련: `poc/src/scanner.py`의 `E4-P1g` 절, `poc/tests/test_p1g_guards.py`,
`exp/public_eval_20261231/p1g_holdout_v4/holdout_v4_protocol.md`(v4 사전 등록),
`exp/public_eval_20261231/p1g_holdout_v4/manifest.json`,
`exp/public_eval_20261231/p1f_holdout_v3/report.md`(v3 원본, P1g 설계 재료),
`documents/qmigrate_p1g_v4_laptop_cmd_20270102.md`(한국어 노트북 안내)

## 1. 무엇을 하나

E4-P1f held-out v3의 오류 분석(재현율 90.5%, 86/95; 미검출 9건)에서 나온 재현 보강을
`scan_fixtures(..., include_extended_rules=True, include_p1e_guards=True, include_p1f_guards=True, include_p1g_guards=True)`
로만 켜지는 **opt-in P1g**(`e4-p1g-v1`)로 추가했다. P1g는 **추가만 한다(제거 없음)** — 기본 스캐너,
P1d(`include_p1e_guards=False`), P1e(`include_p1f_guards=False`), P1f(`include_p1g_guards=False`) 경로는
플래그를 끄면 바이트 그대로 같다.

- **P1G1** AES-CBC `cipher.init(...)`: 같은 파일에서 `cipher = Cipher.getInstance(...)`의 변환 문자열(리터럴 또는
  상수 전파)이 `AES/CBC/...`일 때, 그 변수의 `cipher.init(Cipher.*_MODE, ...)` 줄 → `QMIG-R12`
  (P1f의 RSA init 문맥 → `QMIG-R08`과 대칭). 변수 재할당 줄에서 문맥을 멈춘다.
- **P1G2** Android Keystore CBC 지정: `setBlockModes(...BLOCK_MODE_CBC)`가 AES 키 문맥
  (`KEY_ALGORITHM_AES` 또는 `KeyGenerator.getInstance("AES")`가 ±12줄 안)에 있을 때 → `QMIG-R12`.
- **P1G3** Python 곡선 타입 분기: `isinstance(x, ec.SECP256R1)`/`issubclass(..., SECP256R1)` —
  P1e G2 `isinstance` 타입 가드가 마스킹하던 것을 `QMIG-R02`로 복원.
- **P1G4** `<md5변수>.update(...)`: 변수 이름에 `md5`가 든 `.update(` 호출 → `QMIG-R05` (P1f `.digest(`와 대칭).
- **P1G5** JWK 곡선 식별자: `"crv": "P-256"` (Java 탈출 따옴표 `\"crv\":\"P-256\"`, Python dict 포함) → `QMIG-R02`.

P1g가 새로 만든 occurrence는 CBOM 요약 `qmigrate_summary.p1g_refinement`
(`added_occurrences`, `added_count`, `added_by_pattern`)에 기록된다. 대응 단위 테스트는 `poc/tests/test_p1g_guards.py`
(18개)이며, 전체 `pytest`는 **174 passed, 3 skipped**(기존 156 + P1g 18; SoftHSM2 3건은 라이브러리 없어 skip).

동결 스캐너 SHA-256: `463d2bb9aef5994007a01d84da5ef3a3dde62975ff10332614b8ec80d5b2e0bd` (`poc/src/scanner.py`).

- **주의(정직 표기)**: P1g는 v3의 미검출 9건을 보고 설계했으므로 v3·v2·P1d held-out·개발 코퍼스 재평가는
  전부 **in-sample**이다. P1g의 held-out 증거는 v4 1회 평가로만 만든다.
- 참고(in-sample 잔디 검사, 판정 아님): v2 16 repo에서 P1g 추가 2건(둘 다 AES-CBC `cipher.init`),
  P1d held-out 16 repo에서 33건 추가(P1G1 26, P1G4 7). 추가 줄 표본 확인 결과 모두 실제 사용이었다.

## 2. 브랜치 · 환경 (PowerShell, 저장소 루트 `C:\work\qmigrate_poc` 기준)

```powershell
cd C:\work\qmigrate_poc
git config core.autocrlf false
git fetch origin
git checkout -B exp/e4-p1g-recall-v4 origin/exp/e4-p1g-recall-v4
git pull --ff-only origin exp/e4-p1g-recall-v4

.\.venv\Scripts\Activate.ps1
# .venv가 없으면:  python -m venv .venv;  .\.venv\Scripts\Activate.ps1
python -m pip install -r poc\offline\requirements-lock.txt -r poc\offline\requirements-dev-lock.txt
```

LF/CRLF: `core.autocrlf=false`로 체크아웃해야 작업트리 bytes가 LF로 유지되어 `scanner_sha256`과 산출물 해시가
샌드박스 기대값과 같아진다(§5).

## 3. 한 방 실행 (권장) — 노트북 CPU 전용

```powershell
cd C:\work\qmigrate_poc; git config core.autocrlf false; git fetch origin; git checkout -B exp/e4-p1g-recall-v4 origin/exp/e4-p1g-recall-v4; .\.venv\Scripts\Activate.ps1; python exp\public_eval_20261231\p1g_holdout_v4\run_p1g_v4_laptop.py --commit-push
```

`run_p1g_v4_laptop.py`가 순서대로 한다:
1. `poc/src/scanner.py` SHA-256 == manifest의 동결값 확인(다르면 즉시 중단)
2. `poc\`에서 `python -m pytest -q`(실패하면 중단; `--skip-tests`로 생략 가능)
3. `02_clone_holdout_v4.py` → `.e4p1g_cache\holdout_v4_repos`(고정 커밋 SHA shallow clone; HTTP 413이면 같은
   SHA의 codeload tarball로 대체; 재실행 시 캐시 재사용)
4. `03_scan_holdout_v4.py` → 동결 P1g 스캔(저장소별 캐시 `_scan_parts_holdout_v4`, 재실행 시 이어서 진행)
5. `04_sample_precision_holdout_v4.py` → 정밀도 표본(seed 20270401, 저장소 상한 10) + 검수 시트
6. `05_sample_recall_holdout_v4.py` → 재현율 후보 풀(seed 20270402, 저장소 상한 10) + 블라인드 검수 시트
7. **`================ P1G V4 LAPTOP SUMMARY`** 블록 출력(+ `laptop_run_summary_holdout_v4.json`)
8. `--commit-push`: 캐시 삭제, 이 폴더만 `git add`, 커밋, `git push origin exp/e4-p1g-recall-v4`, 커밋 SHA·원격 ref 출력

- 한 번에 290초를 넘기면 중간에 끊길 수 있다. **같은 명령을 다시 실행하면 캐시에서 이어서 진행**한다.
- **06(봉인)·07(채점)은 이 스크립트가 실행하지 않는다.** 검수 시트만 보고 판정 파일을 작성·봉인하는 것은 다음 단계다.

## 4. 단계별 수동 실행(같은 내용)

```powershell
$env:E4P1G_HOLDOUT_V4_REPOS_DIR = "C:\work\qmigrate_poc\.e4p1g_cache\holdout_v4_repos"
$env:E4P1G_HOLDOUT_V4_CLONE_WORKERS = "3"
python exp\public_eval_20261231\p1g_holdout_v4\02_clone_holdout_v4.py
python exp\public_eval_20261231\p1g_holdout_v4\03_scan_holdout_v4.py
python exp\public_eval_20261231\p1g_holdout_v4\04_sample_precision_holdout_v4.py
python exp\public_eval_20261231\p1g_holdout_v4\05_sample_recall_holdout_v4.py
```

## 5. 기대값 (샌드박스 CPython 3.12 검증 실행)

- 동결 스캐너 SHA-256 `463d2bb9aef5994007a01d84da5ef3a3dde62975ff10332614b8ec80d5b2e0bd`
- 20 repo (Python 10 + Java 10), 고정 SHA 20/20, 대체 0, 파일 9,384, occurrence 332, **P1g 추가 8건 전부 P1G1**
- 정밀도 표본 100/332 (상한 10/repo, capacity 105), 재현율 풀 369 → 표본 100 (capacity 147)
- 결정적 산출물 SHA-256 (`expected_hashes_holdout_v4.json`; 다르면 MISMATCH로 출력·기록):
  - `occurrences_holdout_v4.json` `cbff06d8b1d7ac7bd79c2a0aa0d656c9ea594bc53f43973bacf664aafdb61643`
  - `files_scanned_holdout_v4.json` `72e3ff484807d2c62f61f1d1bca0a08f3b926be06daa4490d2858d2d06c79119`
  - `precision_sample_holdout_v4.json` `529ea382784094e2a218023e2d268354d8c085856533697eb779e975669e31fa`
  - `recall_candidates_holdout_v4_blind.json` `070f24ee5585516688fadb47fff6564811e22a21343647a941c44182cfe0a279`
- 해시가 다르면 `core.autocrlf`·캐시 잔여물·CPython 버전 차이를 의심하고, 실제 값과 차이를 숨기지 말고 기록한다.

## 6. 다음 단계 (블라인드 판정·봉인·채점 — 이 라운드에서 하지 않음)

1. 검수 시트만 읽고 `precision_verdicts_holdout_v4_blind.json`·`recall_verdicts_holdout_v4_blind.json` 작성
   (스캐너 탐지 대조 전; 각 파일 머리에 `sample_sha256` 기록).
2. `python exp\public_eval_20261231\p1g_holdout_v4\06_seal_holdout_v4_blind.py` → `sealed_blind_manifest_v4.json`
3. `python exp\public_eval_20261231\p1g_holdout_v4\07_finalize_holdout_v4.py` → `results_holdout_v4.json`,
   `report.md`, `SHA256SUMS_holdout_v4.txt`

## 7. 무조건 지킬 것

- 동결 스캐너 SHA `463d2bb9…2e0bd`를 평가 중·후에 바꾸지 않는다. 고치면 v4도 in-sample이 된다.
- v4 결과를 보기 전에는 어떤 규칙·가드·패턴·표본 규칙도 바꾸지 않는다.
- in-sample 수치(v2/p1d/dev/v3)를 "held-out 통과"라고 쓰지 않는다. 기준 판정은 v4 1회 결과로만 한다.
- `main`·`paper/*`·기존 `exp/*` 브랜치는 건드리지 않는다(force push 금지).
- 노트북 실행 산출물의 `_scan_parts_holdout_v4` 캐시는 커밋하지 않는다(스크립트가 삭제).
