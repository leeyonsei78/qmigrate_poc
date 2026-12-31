# E4-P1e held-out v2 evaluation — pre-registered protocol (2026-12-31)

Written **before** any held-out v2 corpus file was collected, cloned or scanned. The P1e scanner
(`poc/src/scanner.py`, extended rules v3 + P1e generic FP guards `e4-p1e-v1`,
`include_extended_rules=True, include_p1e_guards=True`, SHA-256
`e24fbbab685bcbb4ae7a22a2cc51b87c914c3ceae1a370a1e98f43573486b48f`, branch `exp/e4-p1e-fp-guards`
@ `81e1c428bcb7a9fb3445ace1d251182ab8690eb9`) is **frozen**: no rule, guard, filter or scanner
source change is allowed during or after this evaluation. Any improvement idea goes to the
report's "next candidates" section only.

This evaluation is executed on branch `exp/e4-p1e-holdout-v2` (created from `exp/e4-p1e-fp-guards`).

## 1. Purpose

P1e guards were designed from the P1d held-out FP analysis, so the P1d held-out corpus (16 repos)
is no longer held-out: the P1e in-sample figures (precision 100.0% n=81, recall 80.4% = 78/97)
are not held-out evidence. The P1d held-out figures (81.0% / 80.4%) and the P1c external
validation (63.0% / 51.9%) were measured on the same 20-repo validation corpus plus the 16-repo
P1d held-out corpus. This evaluation measures the frozen P1e scanner **once** on a **new public
repository corpus** whose repositories, owners and files do not overlap with any of the 76
repositories used by E4-P1 (20), E4-P1b (20), E4-P1c (20) or E4-P1d held-out (16).

## 2. Corpus selection rule (fixed before collection; same as P1d held-out)

- **Overlap exclusion (76 repos)**: no repository from E4-P1 (20) + E4-P1b (20) + E4-P1c (20) +
  E4-P1d held-out (16) = 76 used repositories, and **no owner/organisation already present** in
  those 76 (owner-level exclusion, case-insensitive), so no file or org can overlap. Checked by
  `full_name` and owner, and (post-clone) commit SHA.
- **Cutoff**: `pushed:>=2025-12-31` (same 1-year cutoff as E4-P1c/P1d), license present, not
  archived, not a fork.
- **Python group (8 repos)**: `gh search repos cryptography language:python stars:>=100
  pushed:>=2025-12-31 --sort stars --order desc --limit 100`. The >=500, >=200 and >=100 pools were
  used by E4-P1/P1b/P1c/P1d; the same query with the star floor at >=100 is executed again and only
  unused owners pass (the >=100 query returns the top 100 by stars; if fewer than 8 acceptable new
  candidates remain after the 76-repo exclusion, the star floor is lowered in documented steps of
  25 and each step is recorded in `manifest.json` `queries`/`search_attempts` **before any clone**).
- **Java group (8 repos)**: same code-search fallback as E4-P1c/P1d: five fixed keywords
  (`javax.crypto`, `javax.crypto.Cipher`, `javax.crypto.spec`, `javax.crypto.KeyGenerator`,
  `javax.crypto.CipherInputStream`), `gh search code <kw> --language=java --limit 1000` → repository
  union → GraphQL metadata → same filters with `stars:>=200` + unused owner + bias exclusion →
  sorted stars desc → top 8.
- **Star-floor fallback (pre-registered, applied before any clone)**: if fewer than 8 acceptable
  unused candidates remain at the P1d floor (Python >=100 / Java >=200), the floor is lowered in
  documented steps of 25 (Python 100→75→50→25→0; Java 200→175→…→0) until at least 8 accepted
  candidates exist. When the `--limit 100` result window is saturated (100 rows returned and every
  row is above the floor, so lowering the floor changes nothing), the same sorted query is requested
  with `--limit 300` to reach the next candidates. Every floor/limit tried (query args, raw file,
  accepted count) is recorded in `manifest.json` (`queries`, `search_attempts`).
- **Bias exclusions (§2.1)**: repositories that are primarily (i) cryptographic algorithm /
  library implementations, bindings or wrappers; (ii) test-vector / CTF / writeup / awesome /
  book / course / attack / brute-force collections; (iii) specification documents, infrastructure-
  as-code modules, agent skills, or crypto-inventory/migration meta-tools. Reason: the target is
  **application/service/tool codebases that call legacy crypto APIs**; algorithm implementations
  and test vectors would bias precision and recall. Every rejected candidate and the matched
  reason is recorded in `manifest.json` (`candidates`, `bias_rules`).
- **Size caps**: after clone and file selection (before scanning), a selected repository whose
  in-scope source files exceed **6,000 files** or **50 MiB** is replaced by the next accepted
  candidate in stars order (recorded as a substitution). Pre-clone screen: GitHub API `size` above
  **300 MiB** is skipped/replaced (same as P1d held-out; recorded). Target scale: 16 repos,
  ~10k–20k files.
- **Commit pinning**: every repository is cloned shallow at the default-branch HEAD at collection
  time; the commit SHA is recorded in `clones_holdout_v2.json` and never changed afterwards.
  Clones are made with `core.autocrlf=false, core.eol=lf` so line endings are LF.

### 2.1 Bias exclusion categories (reused verbatim from P1d held-out)

The keyword rules (`BIAS_RULES` in `01_collect_holdout.py`) and their categories
(`crypto_library_implementation`, `test_vector_or_collection`, `spec_infra_or_meta_tool`) are the
same as P1d held-out, including its pre-scan clarifications: standard-library source copies (JDK
source dumps), Android framework jar dumps and algorithm practice/tutorial repositories count as
bias exclusions. Every candidate's matched bias rules are recorded in `manifest.json`.

## 3. Scanner call and file selection (identical to E4-P1c/P1d)

- `.py` (Python group) / `.java` (Java group) source files; directory components
  `test, tests, testing, selftest, selftests, vendor, third_party, node_modules, examples, docs,
  generated` and test file names (`test_*.py`, `*_test.py`, `conftest.py`; `Test*.java`,
  `*Test.java`, `*Tests.java`, `*IT.java`) excluded; UTF-8 strictly; non-regular files excluded.
- `scan_fixtures(<tmp>, application_name='e4p1e-holdout-v2-<owner__name>',
  include_extended_languages=(group == "java"), include_extended_rules=True,
  include_p1e_guards=True)` — the frozen P1e scanner, untouched.
- P1e path guards exclude whole files from scanning; those files and the line-level P1e guard
  suppressions are recorded per repo in `results_scan.json` (`p1e_guards` counts).

## 4. Measurements (same definitions as E4-P1c/P1d)

1. **Precision** — population = all held-out v2 occurrences of the frozen P1e scanner (sorted
   `repo, file, line, rule_id`). Sample `min(100, N)` drawn with
   `random.Random(20270201).sample(range(N), k)`; review sheet with ±3 lines of source context;
   each sampled finding judged **TP / FP** by the E4-P1c rubric (§4.1) and reason. Sealed in
   `precision_verdicts_holdout_v2_blind.json` before any per-rule/per-repo summary or aggregate
   was computed. Precision = TP/(TP+FP), Wilson 95% CI.
2. **Recall** — an **independent candidate pool** built with the same broad keyword regex as
   E4-P1c/P1d (`RECALL_KEYWORDS` in `05_sample_recall_holdout_v2.py`; grep over in-scope files;
   no scanner output used). Pool files sampled:
   `random.Random(20270202).sample(pool_sorted, min(100, len(pool)))` (pool sorted by `repo, path`;
   sampled file list sorted by `repo, path` for numbering). Every keyword-matching line in the
   sampled files is a candidate usage site; each is labelled using the E4-P1c usage-site definition
   (§4.1) into `recall_verdicts_holdout_v2_blind.json` **before** the scanner's detection on those
   lines is looked up. Then the frozen scanner's occurrences are matched to labelled usage sites
   (same rule-family map as E4-P1c/P1d `06_finalize`: R01→RSA, R02→{ECDSA,EC}, R03→AES-CBC,
   R04→SHA-1, R05→MD5, R06/R07→TLS, R08→RSA, R09→{EC,ECDSA}, R10→{ECDSA,EC}, R11→NET, R12→AES-CBC).
   Recall = detected / labelled usages, Wilson 95% CI.
3. **Criteria (same as the public-eval protocol, not changed after results)**: precision ≥85%,
   recall ≥70%.

### 4.1 Rubric (reused verbatim from E4-P1c/P1d)

- **TP**: executable code actually uses / selects / implements / registers / maps a legacy
  algorithm or API (OID/name maps, enum constants, config defaults included when the string names
  the algorithm).
- **FP**: comments/docstrings, imports, strings that are not algorithm operations (headers,
  properties, resource keys, file extensions, option names, manifest attributes, messages),
  test/test-data, wrong-algorithm matches, type/identifier references with no algorithm operation.
- **Usage site (recall)**: ① crypto API call/parameter (incl. constant argument) ② transformation/
  algorithm-name string registration/map/enum item ③ OID/enum constant/AlgorithmIdentifier branch;
  excluded: comments/docstrings, imports, identifier/class/method names, error/log/description
  messages, generic wrappers, plain `AES` without mode, out-of-scope algorithms (SHA-2/3,
  GCM/CTR/ECB/OFB/CFB, Ed25519, X25519/X448, DH, DSA, RC2/RC4/DES/Blowfish/ChaCha20 etc.),
  header/property/file-extension/option strings. Unquoted enum constants, constant-indirected
  transformations, `PBEWithSHA`=SHA-1, `MessageDigest.getInstance("SHA")`=SHA-1, `<digest>_ecdsa`
  ECDSA map names count (same interpretations as E4-P1c).

## 5. Honest limitations stated in advance

- Single judge (the same LLM author who knows the P1e/P1d rules): the judge is not blind to the
  rule set or the P1e guard families, so verdicts may be biased toward the rules' intended
  semantics. No inter-rater agreement.
- The precision sample frame is the scanner's own occurrence population (as in E4-P1c/P1d), so the
  sampled lines are, by construction, lines the scanner already flagged.
- Keyword-based recall pool misses usages whose keyword the regex does not reach.
- Stars-sorted repository selection = popularity bias; 16 repos are a small, non-random sample.
- Bias exclusions deliberately narrow the target population to application/service/tool code.
- Re-running the same search query at a later date can return different candidates (the search is
  not a frozen snapshot); the selected repositories are pinned by commit SHA in
  `clones_holdout_v2.json`.

## 6. 사전 확정 변경 기록

(결과를 보기 전에 기록하는 용량·필터·수집 사유. 스캔·탐지 결과와 무관한 항목만.)

- **수집 시점** 2026-12-31 (KST). `manifest.json`의 `searched_at_utc` 참조.
- **별 수 하한 하향(사전 규칙대로, 클론 전)**: P1d와 같은 질의(76개 저장소 제외)로는 Python 8개를 채울 수
  없었다(>=100에서 4개, 수동 bias 검토 후 1개). 사전 규칙에 따라 25 단위로 낮추어 Python은 >=75
  (accepted 5), >=50에서 accepted 11로 8개를 넘겼다. >=50부터는 `--limit 100` 창이 포화(100행 전부가
  하한 이상)여서 같은 정렬 질의를 `--limit 300`으로 한 번 더 요청해 다음 후보 115행을 받았다.
  Java는 code-search 메타데이터(2,468 repo)를 별 수 하한만 낮춰 다시 필터링했고, accepted 8개 이상이
  **API size <=300 MiB + in-scope 파일 추정 <=6,000**인 조합을 만족하는 하한이 >=100이었다
  (200:2, 175:2, 150:3, 125:6, 100:10). 각 단계의 질의 인자·행 수·수락 수는 `manifest.json`의
  `queries`/`search_attempts`에 있다.
- **사전(클론 전) 수동 bias 검토 18건 제외**: 자동 BIAS_RULES 키워드에 걸리지 않았지만 설명·토픽·README·
  파일 트리가 사전 등록한 bias 범주(i 암호 알고리즘/라이브러리 구현·바인딩, ii 테스트벡터/CTF/강좌/
  훈련·공격 도구, iii 스펙/IaC/메타도구)에 명백히 해당하는 수락 후보를 클론·스캔 전에 제외했다.
  예: `cher-nov/cryptg`(Telegram AES-IGE wrapper library), `mysto/python-fpe`(FF3 FPE 구현),
  `fmerg/pymerkle`(Merkle-tree 구현), `daedalus/BreakingECDSAwithLLL`(ECDSA 공격),
  `IETF-Hackathon/pqc-certificates`(X.509 PQC 인증서 테스트 데이터),
  `trailofbits/cryptogrep`(crypto API 감사 메타도구), `dev-sire/AlgoPython`(알고리즘 연습 모음),
  `secure-systems-lab/securesystemslib`(암호 루틴 라이브러리), `Tencent/TencentKona-17`·`openjdk/zgc`
  (JDK 원본 복사본), `aws-samples/aws-saas-factory-serverless-workshop`(워크숍/랩 교재).
  전체 목록·근거는 `manifest.json["pre_clone_bias_review"]`.
- **크기 화면(클론 전)**: GitHub API `size` > 300 MiB 저장소는 클론하지 않고 다음 수락 후보로 대체
  (P1d와 같은 취지). 추가로 GitHub tree API로 사전 등록 in-scope 규칙을 적용한 파일 수를 추정해
  6,000개를 넘는 후보(예: `gchq/stroom` 8,003, `atgreen/openldk` 7,561)를 클론 전에 후보 순서에서 제외
  했다. 02_clone_holdout.py는 클론 뒤 같은 규칙으로 다시 측정해 최종 대체를 기록한다.
- **실제 선정·대체·규모**: Python 8개(darnitdevorg/darnit, HathorNetwork/hathor-core, Hamidooh/witness-vault, Sega757/Chronos-V3-the-Architecture-of-Conjunctive-Transparency-C-T-, Aryan-20-04/mdrap, Kyros-494/kyros-ai, SimpleLegal/pocket_protector, c0r0n3r/cryptolyzer) + Java 8개(mhoeher/opentodolist, inspectIT/inspectit-ocelot, GravitLauncher/Launcher, pgcodekeeper/pgcodekeeper, neow3j/neow3j, cojen/TuplDB, toolgood/ToolGood.Algorithm, Peergos/web-ui). Java에서 사전 API size >300 MiB 5건(Horosa-Windows, bnd, RefactoringMiner, mzmine, OpenJML), in-scope 파일 수 상한 초과 2건(gchq/stroom 8,003, atgreen/openldk 7,548)을 클론 전/클론 직후 크기 상한으로 대체했다. 최종 in-scope **4,592파일 / 28,030,504 bytes (28.0 MB)** — 목표(16 repo, 10k–20k파일)보다 작다(사유: bias 제외·별 수 하한 하향·상한). 상세는 `manifest.json`의 `substitutions`, `clones_holdout_v2.json`, `report.md` 참조.

## 7. LF vs CRLF (재현성 주의)

- 커밋되는 산출물(JSON·마크다운·스크립트)은 Git에서 LF로 저장된다. Windows 노트북에서
  `core.autocrlf=true`로 체크아웃하면 작업트리의 파일 bytes가 CRLF로 바뀌어 `sha256sum` /
  `SHA256SUMS` 검증값이 달라질 수 있다(같은 커밋의 blob 해시는 LF 기준으로 동일).
- 클론은 `core.autocrlf=false, core.eol=lf`로 수행하므로 스캔 대상 파일 bytes와 줄 번호는 LF
  기준이다. `deterministic_summary`의 해시는 파일 목록(경로)·occurrence의 (repo, file, line,
  rule_id)·판정 파일에서 계산되며 파일 내용 bytes 해시가 아니다. 다만 `scanner_sha256`은
  `poc/src/scanner.py`의 작업트리 bytes 해시이므로 CRLF 체크아웃 상태에서는 달라질 수 있다 —
  재현 시 `core.autocrlf=false`로 체크아웃하거나 blob 기준으로 해시하길 권한다.

## 8. Deterministic summary

`results_holdout_v2.json["deterministic_summary"]` contains only deterministic values (corpus
file list digests, occurrence digest, P1e guard counts, metrics, verdict digests; no wall-clock
times or absolute paths); its SHA-256 (canonical JSON: sorted keys, no spaces) is
`deterministic_summary_sha256`.
