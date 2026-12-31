# E4-P1d held-out evaluation — pre-registered protocol (2026-12-31)

Written **before** any held-out corpus file was cloned or scanned. The P1d scanner
(`poc/src/scanner.py`, extended rules v3, `include_extended_rules=True`, SHA-256
`32bc6e9b53192a3e398e4e31024528167431f749ab6b3ee5cc25c10b397180da`) is **frozen**: no rule, filter
or scanner source change is allowed during or after this evaluation. Any improvement idea goes to
the report's "next candidates" section only.

## 1. Purpose

P1c/P1d figures (P1c external: precision 63.0% / recall 51.9%; P1d in-sample: 98.0% / 100%) were all
measured on the same 20-repo validation corpus (and P1d rules were designed from its labels). This
evaluation measures the frozen P1d scanner **once** on a **new public-repository corpus** whose
repositories, owners and files do not overlap with any of the 60 repositories used by E4-P1, E4-P1b
or E4-P1c.

## 2. Corpus selection rule (fixed before collection)

- **Overlap exclusion**: no repository from E4-P1 (20) + E4-P1b (20) + E4-P1c (20) = 60 used
  repositories, and **no owner/organisation already present** in those 60 (owner-level exclusion),
  so no file or org can overlap. Checked by `full_name`, owner and (post-clone) commit SHA.
- **Cutoff**: `pushed:>=2025-12-31` (same 1-year cutoff as E4-P1c), license present, not archived,
  not a fork.
- **Python group (8 repos)**: `gh search repos cryptography language:python stars:>=100
  pushed:>=2025-12-31 --sort stars --order desc --limit 100`. The >=500 and >=200 pools were
  exhausted by E4-P1/P1b/P1c; the same query with the star floor at >=100 is the documented
  extension. Filter as above + unused owner + bias exclusion (§2.1) → top 8 by stars.
- **Java group (8 repos)**: same code-search fallback as E4-P1c: five fixed keywords
  (`javax.crypto`, `javax.crypto.Cipher`, `javax.crypto.spec`, `javax.crypto.KeyGenerator`,
  `javax.crypto.CipherInputStream`), `gh search code <kw> --language=java --limit 1000` → repository
  union → GraphQL metadata → same filters with `stars:>=200` + unused owner + bias exclusion →
  sorted stars desc → top 8.
- **Bias exclusions (§2.1)**: repositories that are primarily (i) cryptographic algorithm /
  library implementations, bindings or wrappers; (ii) test-vector / CTF / writeup / awesome /
  book / course / attack / brute-force collections; (iii) specification documents, infrastructure-
  as-code modules, agent skills, or crypto-inventory/migration meta-tools. Reason: the target is
  **application/service/tool codebases that call legacy crypto APIs**; algorithm implementations
  and test vectors would bias precision and recall. Every rejected candidate and the matched
  reason is recorded in `manifest.json` (`bias_exclusions`).
- **Size caps**: after clone and file selection (before scanning), a selected repository whose
  in-scope source files exceed **6,000 files** or **50 MiB** is replaced by the next accepted
  candidate in stars order (recorded as a substitution). Target scale: 16 repos, ~20k files, ~200 MB
  (same order as E4-P1c's 20 repos / 22,348 files / 207.9 MB).
- **Commit pinning**: every repository is cloned shallow at the default-branch HEAD at collection
  time; the commit SHA is recorded in `clones_holdout.json` and never changed afterwards
  (re-fetched by exact SHA on reconstruction, LF line endings).

## 3. Scanner call and file selection (identical to E4-P1c)

- `.py` (Python group) / `.java` (Java group) source files; directory components
  `test, tests, testing, selftest, selftests, vendor, third_party, node_modules, examples, docs,
  generated` and test file names (`test_*.py`, `*_test.py`, `conftest.py`; `Test*.java`,
  `*Test.java`, `*Tests.java`, `*IT.java`) excluded; UTF-8 strictly; non-regular files excluded.
- `scan_fixtures(<tmp>, application_name='e4p1d-holdout-<owner__name>',
  include_extended_languages=(group == "java"), include_extended_rules=True)` — the frozen P1d
  scanner, untouched.

## 4. Measurements (same definitions as E4-P1c)

1. **Precision** — population = all holdout occurrences (sorted `repo, file, line, rule_id`).
   Sample `min(100, N)` drawn with `random.Random(20270101).sample(range(N), k)`; review sheet with
   ±3 lines of source context; each sampled finding judged **TP / FP** by the E4-P1c rubric (§4.1)
   and reason. Sealed in `precision_verdicts_holdout_blind.json` (all 100 verdicts written before
   any per-rule/per-repo summary or aggregate was computed). Precision = TP/(TP+FP), Wilson 95% CI.
2. **Recall** — an **independent candidate pool** built with the same broad keyword regex as
   E4-P1c's `recall_sample_validation2.json` (grep over in-scope files; no scanner output used).
   Pool files sampled: `random.Random(20270102).sample(pool, min(100, len(pool)))` (sorted by
   `repo, path`). Every keyword-matching line in the sampled files is a candidate usage site; each
   is labelled using the E4-P1c usage-site definition (§4.1) into `recall_verdicts_holdout_blind.json`
   **before** the scanner's detection on those lines is looked up. Then the frozen scanner's
   occurrences are matched to labelled usage sites (same rule-family map as E4-P1c `06_finalize`:
   R01→RSA, R02→{ECDSA,EC}, R03→AES-CBC, R04→SHA-1, R05→MD5, R06/R07→TLS, R08→RSA, R09→{EC,ECDSA},
   R10→{ECDSA,EC}, R11→NET, R12→AES-CBC). Recall = detected / labelled usages, Wilson 95% CI.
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

- Single judge (the same LLM author who knows the P1d rules): the judge is not blind to the rule
  set, so verdicts may be biased toward the rules' intended semantics. No inter-rater agreement.
- The precision sample frame is the scanner's own occurrence population (as in E4-P1c), so the
  sampled lines are, by construction, lines the scanner already flagged.
- Keyword-based recall pool misses usages whose keyword the regex does not reach.
- Stars-sorted repository selection = popularity bias; 16 repos are a small, non-random sample.
- Bias exclusions deliberately narrow the target population to application/service/tool code.

## 6. 사전 확정 변경 기록 (스캔·탐지 결과를 보기 전에 기록; 모두 결과와 무관한 용량·필터 사유)

- **선별 bias 규칙 세분화(스캔 전)**: 후보 메타데이터(설명·저장소명)에 대해 사전에 정한 제외 범주를 키워드로 판정하면서, "표준 라이브러리 소스 복사본(JDK source dump)", "Android framework jar 덤프(android.jar)", "알고리즘 연습/튜토리얼 저장소"도 같은 취지의 bias 제외로 명시했다(예: zxiaofan/JDK, Reginer/aosp-android-jar, codemistic/Data-Structures-and-Algorithms, QQxiaoming/quard_star_tutorial 제외). 모든 후보의 제외 사유를 `manifest.json`에 기록.
- **pre-clone 크기 화면(스캔 전)**: GitHub API `size`가 300 MiB를 넘는 저장소는 샌드박스 체크아웃 한도(E4-P1c의 aosp-android-jar 제외와 같은 취지)로 clone 전에 제외하고 다음 순위 후보로 대체했다.
- **대체 4건(모두 스캔 전)**: Horace-Maxwell/Horosa-Windows→skydeadpeng/hongguo-android-cast, bndtools/bnd→huahua132/skynet_fly, tsantalis/RefactoringMiner→scalar-labs/btm (이상 API size 화면), gchq/stroom→pingidentity/ldapsdk (in-scope 8,003파일 > 6,000 상한). 상세는 `manifest.json`의 `substitutions`.
- **실제 규모**: 16 repo, in-scope **11,151파일 / 65,042,081 bytes (65.0 MB)**, 스캔 10,994파일 — 목표(20k파일·200MB 안팎)보다 작다. 사전 상한과 pre-clone 화면으로 대형 저장소가 제외됐기 때문이며, 규모를 결과 해석의 한계로 적는다.
- **표본 번호 순서(재현성)**: recall 표본은 `random.Random(20270102).sample(pool, 100)` 결과를 `(repo, path)`로 정렬해 R001~R100 번호를 붙였다(표본 추출 자체는 정렬 전 풀 기준).

## 7. Deterministic summary

`results_holdout.json["deterministic_summary"]` contains only deterministic values (corpus file
list digests, occurrence digest, metrics, verdict digests; no wall-clock times or absolute paths);
its SHA-256 (canonical JSON: sorted keys, no spaces) is `deterministic_summary_sha256`.
