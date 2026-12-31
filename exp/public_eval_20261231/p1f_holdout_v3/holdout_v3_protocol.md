# E4-P1f held-out v3 evaluation — pre-registered protocol (2026-12-31)

Written **before** any held-out v3 repository was cloned, scanned or sampled. The corpus was
**collected and metadata-screened only** (no clone, no scan, no sample, no score) on 2026-12-31;
the single evaluation run happens afterwards (notebook, see `docs/E4_P1F_RUNBOOK.md`).

Frozen scanner: `poc/src/scanner.py`, extended rules v3 + P1e generic guards `e4-p1e-v1` + P1f
guards/recall patterns `e4-p1f-v1`, called with
`include_extended_rules=True, include_p1e_guards=True, include_p1f_guards=True`,
SHA-256 `40f9df1a8240623734d15b5da92734a966a21404f32f932d438b26f48d698ed4`
(branch `exp/e4-p1f-fp-recall-v3`, base `exp/e4-p1e-holdout-v2` @ `d80df822f466`). **No rule,
guard, filter or scanner source change is allowed during or after this evaluation.** Improvement
ideas go to the report's "next candidates" section only.

## 1. Purpose

P1f guards and recall patterns were designed from the E4-P1e held-out v2 error analysis (30 FP,
20 missed usage sites), so v2 (16 repos), P1d held-out (16) and dev (20) are all in-sample for
P1f. This evaluation measures the frozen P1f scanner **once** on a **new public-repository
corpus** whose repositories, owners and files do not overlap with any of the **92** repositories
used by E4-P1 (20), E4-P1b (20), E4-P1c (20), E4-P1d held-out (16) and E4-P1e held-out v2 (16).

## 2. Corpus selection rule (fixed before collection; same as P1d held-out / v2)

- **Overlap exclusion (92 repos)**: no repository from the 92 used repositories, and **no
  owner/organisation already present** in them (owner-level exclusion, case-insensitive), checked
  by `full_name` and owner against `manifest.json["excluded_full_names_92"]` /
  `["excluded_owners_92"]` (verified: repo overlap 0, owner overlap 0).
- **Cutoff**: `pushed:>=2025-12-31`, license present, not archived, not a fork.
- **Python group (8 repos)**: `gh search repos cryptography language:python stars:>=FLOOR
  pushed:>=2025-12-31 --sort stars --order desc --limit 100` (the `--limit 300` variant when the
  100-row window is saturated, i.e. floor ≤ 50), accepted unused owners/filters, top 8 by stars.
- **Java group (8 repos)**: five fixed code-search keywords (`javax.crypto`,
  `javax.crypto.Cipher`, `javax.crypto.spec`, `javax.crypto.KeyGenerator`,
  `javax.crypto.CipherInputStream`), `gh search code <kw> --language=java --limit 1000` →
  repository union → GraphQL metadata → same filters → top 8 by stars.
- **Star-floor fallback (pre-registered)**: the floor starts at the P1d floor (Python ≥100 /
  Java ≥200) and is lowered in 25-star steps only until at least 8 accepted candidates exist that
  also pass the pre-clone size screen. Recorded per floor in `manifest.json` (`queries`,
  `search_attempts`). Floors actually tried: Python `[100, 75, 50, 25]` (floor 25: 171 rows, 19
  accepted after filters, 17 passing the screen; the 8 selected are the top 8 by stars among
  them); Java `[200, 175, 150, 125, 100, 75, 50]` (floor 50: 25 accepted, 15 size-ok, 12 passing
  the file-cap screen).
- **Bias exclusions (§2.1)**: `BIAS_RULES` keyword rules (same list as v2) plus a **pre-clone
  manual bias review** of accepted candidates whose description/topics/README clearly matches one
  of the three pre-registered categories. 38 exclusions are recorded in
  `manifest.json["pre_clone_bias_review"]` with evidence: the 18 repositories that the v2 round
  had already reviewed (the same candidates reappear because the v2-selected 16 are now in the
  92-repo exclusion list) plus 20 newly reviewed candidates for v3, including the substitution
  pool (e.g. `certbot/josepy` JOSE library, `drobotun/gostcrypto` GOST library,
  `Santandersecurityresearch/CryptoMon` crypto-inventory monitor, `kamalx06/TornadoC2` C2
  framework, `FiloSottile/mldsa-py` ML-DSA implementation, `Quantova/QCore.py` binding).
- **Size caps (pre-clone, metadata only — no clone)**: GitHub API `size` above **300 MiB** or a
  **tree-API in-scope file estimate above 6,000** (same file-selection rule as the scan) is
  skipped/replaced before selection. After clone the same caps are re-checked (6,000 in-scope
  files / 50 MiB) and the next screened candidate (stars order, `next_candidate_if_substitution_needed`)
  is substituted; the substitution is recorded in `manifest.json["substitutions"]`.
- **Commit pinning**: the default-branch HEAD commit SHA of every selected repository was pinned
  at collection time (`manifest.json["pinned_commits"]`, 16 × 40-hex SHA + commit date). The
  clone step (`02_clone_holdout_v3.py`) checks out exactly that SHA (shallow
  `git fetch --depth 1 origin <sha>`), so the corpus cannot drift. Clones use
  `core.autocrlf=false, core.eol=lf` (LF line endings).

### 2.1 Bias exclusion categories (reused verbatim from P1d / v2)

(i) cryptographic algorithm / library implementations, bindings or wrappers; (ii) test-vector /
CTF / writeup / awesome / book / course / workshop / attack / brute-force collections; (iii)
specification documents, infrastructure-as-code modules, agent skills, or crypto-inventory /
migration meta-tools. Reason: the target is **application/service/tool codebases that call legacy
crypto APIs**.

### 2.2 Selected held-out v3 corpus (16 repos, 8 Python + 8 Java)

| lang | repo | stars | license | pinned commit SHA | commit date | API size KiB | in-scope files est. |
|---|---|---:|---|---|---|---:|---:|
| python | karan51ngh/RedditRefresh | 54 | gpl-3.0 | `b95ca4356247e0a58560a784275c76863e4e812c` | 2026-01-13 | 110 | 6 |
| python | dispel/jak | 51 | apache-2.0 | `61427bbecf6c2740efb475c4a6513641daca9836` | 2026-12-09 | 749 | 12 |
| python | microsoft/scitt-ccf-ledger | 51 | mit | `833d3f7298a0f620b8916cf7df024fb7affec384` | 2026-12-30 | 2024 | 25 |
| python | techlinn/WhatThePy | 48 | mit | `9bcf1b6eedbce7bea8e7bfc12b583c6bf1596202` | 2026-07-18 | 280 | 18 |
| python | Anish-M-code/pqcrypt | 45 | mit | `3e4254890f2b7a2ec0ae2a873d0700cd90cb7901` | 2026-03-07 | 179 | 1 |
| python | tmo1/fidovault | 43 | gpl-3.0 | `99bbea49e014e911f86a6ac212c0347d0f20a8b5` | 2026-12-24 | 121 | 1 |
| python | frispete/keyrings.cryptfile | 42 | mit | `9b60e4657229cbb4f378ef38cc60d0dac9547287` | 2026-12-07 | 124 | 8 |
| python | Omophagos/International-Dollar | 40 | mit | `8c36817251d4b17b40fd09ca3c1e8369d4c6591d` | 2026-06-30 | 14692 | 87 |
| java | seqra/opentaint | 184 | apache-2.0 | `b6a965110406fba5d1356075c663a22780294d76` | 2026-12-23 | 129695 | 272 |
| java | sysoppl/Calendar-CE | 108 | agpl-3.0 | `848255812d13ba3fab178c87a5f0e6a5fb3f5e5d` | 2026-12-22 | 45710 | 64 |
| java | dora4/dora | 101 | apache-2.0 | `9b91346c4ebb01ce06488699232739b227a1ea9a` | 2026-10-28 | 45066 | 110 |
| java | harimoradiya/androidtvremote | 95 | apache-2.0 | `16c68f0bb9d23f929ee8240f105fdb9000262d85` | 2026-09-29 | 25432 | 211 |
| java | enkan/enkan | 88 | epl-2.0 | `dc69ed1d2367839f5808e377c6a5b0c8ff518c2a` | 2026-07-10 | 3200 | 388 |
| java | marcocorvi/topodroid | 82 | gpl-3.0 | `8723c707bdeb035bf2414cd07a8ee50ba6ffb3c7` | 2026-12-31 | 104293 | 750 |
| java | FgForrest/evitaDB | 71 | other | `8d60bcb742399123077c72f32fdfd424fdc24836` | 2026-12-30 | 258571 | 4723 |
| java | philterd/philter | 69 | apache-2.0 | `b8df61b5cc95b5e6b04174f3deb52ec1d0abd82a` | 2026-12-29 | 71113 | 414 |

- Collection timestamp (UTC): `2026-12-31T13:44:42Z` (`manifest.json["searched_at_utc"]`).
- Note: the pool is small and low-star (floor lowered to 25 / 50 after the 92-repo exclusion);
  corpus size will be far smaller than P1d held-out. Reported honestly in the v3 report.
- Substitution pool after the same screening and bias review:
  Python `Delta-Sec/StegX`, `Crescent-Ao/FinSec`, `MuradIsazade777/CryptoTracker`,
  `Tethik/burn-after-reading`, `arn-c0de/GPG-Meister`, `wrogistefan/desktop-2fa`,
  `mr-grj/ciphermoth`, `krishnakanthb13/password_generator`, …; Java `Osiris-Team/AutoPlug-Client`,
  `SEMOSS/Semoss`, `cryostatio/cryostat`, `Webforgelabs-projects/Notes`.

## 3. File selection and scanner call (identical to P1c/P1d/v2)

- `.py` (Python group) / `.java` (Java group); directory components
  `test, tests, testing, selftest, selftests, vendor, third_party, node_modules, examples, docs,
  generated` and test file names (`test_*.py`, `*_test.py`, `conftest.py`; `Test*.java`,
  `*Test.java`, `*Tests.java`, `*IT.java`) excluded; UTF-8 strictly; non-regular files excluded.
- `scan_fixtures(<tmp>, application_name='e4p1f-holdout-v3-<owner__name>',
  include_extended_languages=(group == "java"), include_extended_rules=True,
  include_p1e_guards=True, include_p1f_guards=True)` — frozen P1f scanner.
- P1f path guard (`F1_generated_parser_file`) excludes whole generated parser files; P1e/P1f
  line-guard suppressions and path exclusions are recorded per repo in `results_scan.json`.

## 4. Measurements and the pre-registered **repository-stratified sampling** rule

1. **Precision** — population = all held-out v3 occurrences of the frozen P1f scanner, sorted by
   `(repo, file, line, rule_id)`. **Sample n = min(100, N) drawn under the repository-stratified
   rule** (`exp/public_eval_20261231/p1f_guards_v2/stratified_sampling.py`,
   `stratified_sample`):
   - per-repository cap `cap = max(1, ceil(0.20 * n))` (n = 100 → **20 items per repository**);
   - `rng = random.Random(20270301)`; `remaining = list(range(N))`;
     while `len(selected) < n` and `remaining` is not empty:
     `j = rng.randrange(len(remaining))`; `i = remaining[j]`; if `counts[repo(i)] >= cap`:
     remove all remaining items of that repository (its share is reassigned to other
     repositories); else accept `i`, `counts[repo(i)] += 1`, `remaining.pop(j)`;
   - selected indices are returned sorted ascending and numbered S001… in sampling order.
   - If the total capacity `Σ_repo min(count_repo, cap)` is below `n`, the sample is smaller than
     `n` (effective sample size reported).
   - Review sheet with ±3 lines of source context; each sampled finding judged **TP / FP** by the
     rubric in §4.1 and a reason.
2. **Recall** — an **independent candidate pool** built with the same broad keyword regex as
   P1c/P1d/v2 (`RECALL_KEYWORDS` in `05_sample_recall_holdout_v3.py`; grep over in-scope files; no
   scanner output used). Pool files are sorted by `(repo, path)` and sampled with the **same
   repository-stratified rule** (n = min(100, |pool|), cap 20 files per repository, seed
   **20270302**). Every keyword-matching line in the sampled files is a candidate usage site,
   labelled with the §4.1 usage-site definition; recall = detected / labelled usages, Wilson 95% CI.
   Rule-family map identical to v2 (R01→RSA, R02→{ECDSA,EC}, R03→AES-CBC, R04→SHA-1, R05→MD5,
   R06/R07→TLS, R08→RSA, R09→{EC,ECDSA}, R10→{ECDSA,EC}, R11→NET, R12→AES-CBC).
3. **Criteria (same as every earlier round, not changed after results)**: precision ≥85%,
   **recall ≥70%**.

### 4.1 Rubric (reused verbatim from P1c/P1d/v2)

- **TP**: executable code actually uses / selects / implements / registers / maps a legacy
  algorithm or API (OID/name maps, enum constants, config defaults included when the string names
  the algorithm).
- **FP**: comments/docstrings, imports, strings that are not algorithm operations (headers,
  properties, resource keys, file extensions, option names, manifest attributes, messages),
  test/test-data, wrong-algorithm matches, type/identifier references with no algorithm operation,
  generated parser plumbing (token-ID constants, literal-name vocabulary arrays, TerminalNode
  accessors, flag tables, grammar case labels), display-name strings, method-declaration lines.
- **Usage site (recall)**: ① crypto API call/parameter ② transformation/algorithm-name string
  registration/map/enum item ③ OID/enum constant/AlgorithmIdentifier branch; excluded:
  comments/docstrings, imports, identifier/class/method names, error/log/description messages,
  generic wrappers, plain `AES` without mode, out-of-scope algorithms (SHA-2/3, GCM/CTR/ECB/OFB/
  CFB, Ed25519, X25519/X448, DH, DSA, RC2/RC4/DES/Blowfish/ChaCha20 etc.),
  header/property/file-extension/option strings.

## 5. Blind sealing procedure (order is mandatory)

1. `03_scan_holdout_v3.py` → `occurrences_holdout_v3.json`, `files_scanned_holdout_v3.json`,
   `results_scan.json` (summary counts only; no per-rule/per-repo precision/recall is looked at).
2. `04_sample_precision_holdout_v3.py` (seed 20270301, stratified) → `precision_sample_holdout_v3.json`
   + `precision_review_sheet_holdout_v3.md`; `05_sample_recall_holdout_v3.py` (seed 20270302,
   stratified) → `recall_candidates_holdout_v3_blind.json` +
   `recall_review_sheet_holdout_v3_blind.md` (no scanner findings shown).
3. The labeller reads **only the review sheets** and writes
   `precision_verdicts_holdout_v3_blind.json` (`{"verdicts": {"S001": ["TP"|"FP", "reason"], …}}`,
   `sample_sha256` = sha256 of the sample file) and
   `recall_verdicts_holdout_v3_blind.json` (`{"verdicts": {"R001": [{"line", "family", "desc"}, …], …}}`,
   `sample_sha256` = sha256 of the candidate file) **before** comparing with scanner detections
   or computing any aggregate.
4. Sealing: compute the SHA-256 of the sample file, the candidate file and both verdict files and
   write `sealed_blind_manifest_v3.json` (`sealed_at_utc`, four hashes). The verdict files are
   not edited afterwards; the finalize step re-checks the hashes and aborts on mismatch.
5. Only then merge verdicts with detections and compute precision / recall (the finalize script
   is adapted from `p1e_holdout_v2/06_finalize_holdout_v2.py`: stratified draw description,
   seeds 20270301/20270302, criteria 85/70, `deterministic_summary_sha256`).

## 6. What was done in this preparation round (2026-12-31) and what remains

Done: candidate collection (`01_collect_holdout_v3.py` → `manifest.json`, `raw/`), metadata-only
bias review + size screen, commit-SHA pinning, this protocol, script skeletons `02`–`05`.
**NOT done (must not be done before the single evaluation run)**: clone, scan, file selection,
sampling, labelling, scoring. `02_clone_holdout_v3.py` was written but **not executed**.

Remaining (notebook, one round): run `02` (clone at pinned SHAs, in-scope size re-check) →
`03` (frozen P1f scan) → `04`/`05` (stratified blind sheets) → independent blind labelling and
sealing → finalize (precision/recall, criteria, report). After the run no rule, guard, pattern
or filter may be changed.

## 7. LF vs CRLF (reproducibility note)

Committed artefacts (JSON/MD/scripts) are stored with LF. If a Windows checkout uses
`core.autocrlf=true`, working-tree bytes (and byte hashes such as `SHA256SUMS` or
`scanner_sha256`) differ although Git blob hashes are identical. Clones use
`core.autocrlf=false, core.eol=lf`, so scanned bytes and line numbers are LF. Check out with
`core.autocrlf=false` (or hash the blob) when verifying hashes.

## 8. Deterministic summary

`results_holdout_v3.json["deterministic_summary"]` will contain only deterministic values
(corpus file list digest, occurrence digest, P1e/P1f guard counts, metrics, verdict digests; no
wall-clock times or absolute paths); its SHA-256 (canonical JSON: sorted keys, no spaces) is
`deterministic_summary_sha256`.
