# E4-P1g held-out v4 evaluation — pre-registered protocol (2027-01-02)

Written **before** any held-out v4 repository was cloned, scanned or sampled. The corpus was
**collected and metadata-screened only** (no clone, no scan, no sample, no score) on 2027-01-02;
the single evaluation run happens afterwards (notebook, see `docs/E4_P1G_RUNBOOK.md`).

Frozen scanner: `poc/src/scanner.py`, extended rules v3 + P1e generic guards `e4-p1e-v1` + P1f
guards/recall patterns `e4-p1f-v1` + P1g recall refinement `e4-p1g-v1`, called with
`include_extended_rules=True, include_p1e_guards=True, include_p1f_guards=True,
include_p1g_guards=True`, SHA-256 `463d2bb9aef5994007a01d84da5ef3a3dde62975ff10332614b8ec80d5b2e0bd`
(branch `exp/e4-p1g-recall-v4`, base `exp/e4-p1f-fp-recall-v3` @ `bd07d5b64860d8e80792134ed6fe53ebb041c841`).
**No rule, guard, filter or scanner source change is allowed during or after this evaluation.**
Improvement ideas go to the report's "next candidates" section only.

## 1. Purpose

P1g adds five recall patterns designed from the E4-P1f held-out v3 error analysis (recall 90.5%,
86/95; 9 missed usage sites: AES-CBC `cipher.init` 5, `isinstance(..., ec.SECP256R1)` 2, `md5.update`
1, JWK `"crv":"P-256"` 1). Because those v3 labels were used to design P1g, **v3 (16 repos),
v2 (16), P1d held-out (16) and dev (20) are all in-sample for P1g**. This protocol measures the
frozen P1g scanner **once** on a **new public-repository corpus** whose repositories, owners and
files do not overlap with any of the **108** repositories used by E4-P1 (20), E4-P1b (20),
E4-P1c (20), E4-P1d held-out (16), E4-P1e held-out v2 (16) and E4-P1f held-out v3 (16).

v4 also changes the sample design to reduce repository concentration (the v3 limitation: the top
5 repositories held 82 of the 100 precision sample items): the corpus is **20 repositories**
(Python 10 + Java 10 instead of 8 + 8) and the pre-registered repository-stratified sampling cap is
**ceil(0.10 × n) = 10 items per repository** (v3: 20).

## 2. Corpus selection rule (fixed before collection; same as P1d held-out / v2 / v3 except where noted)

- **Overlap exclusion (108 repos)**: no repository from the 108 used repositories, and **no
  owner/organisation already present** in them (owner-level exclusion, case-insensitive), checked
  by `full_name` and owner against `manifest.json["excluded_full_names_108"]` /
  `["excluded_owners_108"]` (verified: repo overlap 0, owner overlap 0).
- **Cutoff**: `pushed:>=2025-12-31`, license present, not archived, not a fork (same as v2/v3).
- **Python group (10 repos)**: `gh search repos cryptography language:python stars:>=FLOOR
  pushed:>=2025-12-31 --sort stars --order desc --limit L` → filters → top 10 by stars.
  Limits: `L=100` at floors 100/75, `L=300` at floors ≤50 (pre-registered saturation handling:
  when the previous floor returned `rows == L`, the next floor is queried with `L=300`; at
  floor 0 the 300-row window was saturated and only those top-300 rows were retrieved).
- **Java group (10 repos)**: five fixed code-search keywords (`javax.crypto`,
  `javax.crypto.Cipher`, `javax.crypto.spec`, `javax.crypto.KeyGenerator`,
  `javax.crypto.CipherInputStream`), `gh search code <kw> --language=java --limit 1000` →
  repository union (2,470 repos) → GraphQL metadata → same filters → top 10 by stars.
- **Star-floor fallback (pre-registered)**: the floor starts at the P1d floor (Python ≥100 /
  Java ≥200) and is lowered in 25-star steps only until at least 10 accepted candidates exist that
  also pass the pre-clone size screen. Recorded per floor in `manifest.json` (`queries`,
  `search_attempts`). Floors actually tried: Python `[100, 75, 50, 25, 0]` (floor 25: 11 accepted,
  9 size-ok; floor 0: 68 accepted, 63 size-ok); Java `[200, 175, 150, 125, 100, 75, 50, 25]`
  (floor 25: 41 accepted, 24 size-ok, 21 passing the file-cap screen). The low star floors are
  reported honestly as a corpus-scale limitation (v4 repositories are low-star).
- **Bias exclusions (§2.1)**: `BIAS_RULES` keyword rules (same list as v2/v3) plus a **pre-clone
  manual bias review** of accepted candidates whose description/topics/README clearly matches one
  of the three pre-registered categories. **65** exclusions are recorded in
  `manifest.json["pre_clone_bias_review"]` with evidence: the 38 repositories that the v2/v3 rounds
  had already reviewed (the same candidates reappear because v3's selected 16 are now in the
  108-repo exclusion list) plus **27 newly reviewed candidates for v4** (e.g. `Crescent-Ao/FinSec`
  LLM training/eval code with a crypto-audit agent, `SkyShannonProver/shannon-prover` EasyCrypt
  proof agent, `x13a/py-minisign` signature implementation, `NiobiumInc/niobium-client` FHE
  toolchain, `merkle-japan/advanced-cryptography-2026` course exercises, `SEG-UNIBE/BF-CBOM` and
  `qubitac/AC-Scanner` CBOM meta-tools, `adafruit/Adafruit_CircuitPython_ATECC` crypto-co-processor
  driver library, `tencentyun/cos-snippets` vendor snippet collection,
  `ThalesGroup/CipherTrust_Application_Protection` vendor sample collection,
  `openssl-projects/openssl-jostle` OpenSSL Java bindings, …).
- **Duplicate-project-mirror rule (new in v4, pre-registered)**: if two accepted repositories of
  the same owner are mirrors of the same project codebase, only the development repository is kept
  and the other mirror is excluded so that one codebase is not counted twice. Applied to
  `bitdust-io/public` (excluded; mirror of `bitdust-io/devel`, same README/owner/branch).
- **Size caps (pre-clone, metadata only — no clone)**: GitHub API `size` above **300 MiB** or a
  **tree-API in-scope file estimate above 6,000** (same file-selection rule as the scan) is
  skipped/replaced before selection. After clone the same caps are re-checked (6,000 in-scope
  files / 50 MiB) and the next screened candidate (stars order,
  `next_candidate_if_substitution_needed`) is substituted; the substitution is recorded in
  `manifest.json["substitutions"]`.
- **Pinned-SHA tarball fallback (pre-registered)**: if `git fetch --depth 1 origin <pinned_sha>` fails with HTTP 413 (pack too large), the immutable codeload archive `https://codeload.github.com/<full_name>/tar.gz/<pinned_sha>` is downloaded instead and a marker records the pinned SHA so reruns reuse the checkout; the method is recorded per repo in `clones_holdout_v4.json`.
- **Commit pinning**: the default-branch HEAD commit SHA of every selected repository was pinned
  at collection time (`manifest.json["pinned_commits"]`, 20 × 40-hex SHA + commit date). The clone
  step (`02_clone_holdout_v4.py`) checks out exactly that SHA (shallow
  `git fetch --depth 1 origin <sha>`), so the corpus cannot drift. Clones use
  `core.autocrlf=false, core.eol=lf` (LF line endings). Note: `mbleron/ExcelTable`'s default-branch
  HEAD commit is dated 2024-01-18 although its repository `pushedAt` metadata passes the cutoff
  (recorded; the pinned SHA is what is scanned).

### 2.1 Bias exclusion categories (the three v2/v3 categories + the v4 mirror rule)

(i) cryptographic algorithm / library implementations, bindings or wrappers; (ii) test-vector /
CTF / writeup / awesome / book / course / workshop / attack / brute-force / vendor-sample
collections; (iii) specification documents, agent skills, protocol specifications, or crypto-inventory /
migration meta-tools; (iv) duplicate-project mirror of another selected repository. Reason: the
target is **application/service/tool codebases that call legacy crypto APIs**.

### 2.2 Selected held-out v4 corpus (20 repos, 10 Python + 10 Java)

| lang | repo | stars | license | pinned commit SHA | commit date |
|---|---|---:|---|---|---|
| python | Delta-Sec/StegX | 37 | mit | `77ab32ebdd8e924d9d3311047726d949cf32d58f` | 2026-06-14 |
| python | MuradIsazade777/CryptoTracker | 31 | other | `0652f76d1facd1e0c18fe9f628ef9d6a8313e840` | 2026-05-13 |
| python | Tethik/burn-after-reading | 31 | mit | `6639938a31fb38a8239da86c9de47f5f72d5eadc` | 2026-11-02 |
| python | arn-c0de/GPG-Meister | 31 | mit | `7400a26c24617dc89829979901865f3caf0b8e4b` | 2027-01-01 |
| python | wrogistefan/desktop-2fa | 30 | apache-2.0 | `49e952f32fa2d1a3ae19efed6e126d7268df7531` | 2026-12-10 |
| python | mr-grj/ciphermoth | 28 | mit | `d0d5db8e6961b03a8dcbaa28df4b129da42d5fcc` | 2026-12-04 |
| python | krishnakanthb13/password_generator | 25 | other | `f41b7cde1fb37bd1016d87c860ef398d8a412746` | 2026-02-11 |
| python | muc111/OTRv4Plus | 25 | other | `fe172f3cef37d376d3e622bcd7ed8c040e9ec0c2` | 2026-12-19 |
| python | bitdust-io/devel | 24 | agpl-3.0 | `2832bca4795ed841b44a2cb7b28faec7ebf6cb21` | 2026-02-20 |
| python | mattijsmoens/sovereign-shield | 21 | other | `1e4bb91b1001e46fc4dee956c40446fca4b95feb` | 2026-12-29 |
| java | ThinkOffApp/tensorfold-android | 176 | agpl-3.0 | `feeed0ec64f270fa69efc16fe688071b1db505f1` | 2027-01-01 |
| java | Osiris-Team/AutoPlug-Client | 66 | mit | `c8a2bd6dc39a1be7d0d6d98288c57278b1b68d42` | 2026-12-31 |
| java | SEMOSS/Semoss | 59 | apache-2.0 | `e82e01c648ea48a1b13c28fa0caf9ecb16af7c64` | 2027-01-02 |
| java | cryostatio/cryostat | 59 | other | `7a58a498779d7abf3a8409c2fb37d0c4c030aca6` | 2026-12-08 |
| java | Webforgelabs-projects/Notes | 53 | agpl-3.0 | `c214891165005285b43c565561f8b17d6187f6e2` | 2026-12-11 |
| java | mbleron/ExcelTable | 48 | mit | `3d54a2e102009760506cbdcde2160807d452b338` | 2024-01-18 |
| java | boltcard/bolt-nfc-android-app | 45 | mit | `2f269a562204f30dbe19a75c3db1269fd1afc86f` | 2026-08-12 |
| java | eclipse-scout/scout.rt | 45 | epl-2.0 | `d5347c19c41dc7e8c661c1a8fc430c1d84547c96` | 2026-12-18 |
| java | molecule-dev/molecule | 45 | apache-2.0 | `79711705fea2b41031769a0757a257a861aacdb0` | 2027-01-01 |
| java | jimvixx/ShortMessageSecure | 43 | gpl-3.0 | `fef4e78c4882887fe832422d9fa4e79d634db2bf` | 2026-12-31 |

(Full 40-hex commit SHAs, commit subjects and API sizes are in `manifest.json["pinned_commits"]`
and `["candidates"]`.)

- Collection timestamp (UTC): `2027-01-02T00:53:21Z` (`manifest.json["searched_at_utc"]`).
- Substitution pool after the same screening and bias review:
  Python `hatgit/BIP39-Mnemonic-Tools`, `mk-fg/acme-cert-tool`, `Sparkleeop/Stashify`,
  `Phon3x/phon3x-art`, `ansible/ansible-sign`, `free2z/zuu`, …; Java `OpenVnmrJ/OpenVnmrJ`,
  `superdaobo/mini-hbut`, `InfinityLoop1308/PipePipeExtractor`, `BSNDA/PCNGateway-Java-SDK`,
  `MasterFlomaster1/JFXCrypto`, `naftiko/ikanos-mcp-framework`, ….

## 3. File selection and scanner call (identical to P1c/P1d/v2/v3)

- `.py` (Python group) / `.java` (Java group); directory components
  `test, tests, testing, selftest, selftests, vendor, third_party, node_modules, examples, docs,
  generated` and test file names (`test_*.py`, `*_test.py`, `conftest.py`; `Test*.java`,
  `*Test.java`, `*Tests.java`, `*IT.java`) excluded; UTF-8 strictly; non-regular files excluded.
- `scan_fixtures(<tmp>, application_name='e4p1g-holdout-v4-<owner__name>',
  include_extended_languages=(group == "java"), include_extended_rules=True,
  include_p1e_guards=True, include_p1f_guards=True, include_p1g_guards=True)` — frozen P1g scanner.
- P1f path guard (`F1_generated_parser_file`) excludes whole generated parser files; P1e/P1f
  line-guard suppressions and path exclusions, and the P1g additions
  (`p1g_refinement.added_occurrences` / `added_by_pattern`) are recorded per repo in
  `results_scan.json`.

## 4. Measurements and the pre-registered **repository-stratified sampling** rule

1. **Precision** — population = all held-out v4 occurrences of the frozen P1g scanner, sorted by
   `(repo, file, line, rule_id)`. **Sample n = min(100, N) drawn under the repository-stratified
   rule** (`exp/public_eval_20261231/p1f_guards_v2/stratified_sampling.py`,
   `stratified_sample(..., cap_fraction=0.10)` — call with the v4 cap fraction):
   - per-repository cap `cap = max(1, ceil(0.10 * n))` (n = 100 → **10 items per repository**);
   - `rng = random.Random(20270401)`; `remaining = list(range(N))`;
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
   P1c/P1d/v2/v3 (`RECALL_KEYWORDS` in `05_sample_recall_holdout_v4.py`; grep over in-scope files;
   no scanner output used). Pool files are sorted by `(repo, path)` and sampled with the **same
   repository-stratified rule** (n = min(100, |pool|), cap 10 files per repository, seed
   **20270402**). Every keyword-matching line in the sampled files is a candidate usage site,
   labelled with the §4.1 usage-site definition; recall = detected / labelled usages, Wilson 95% CI.
   Rule-family map identical to v2/v3 (R01→RSA, R02→{ECDSA,EC}, R03→AES-CBC, R04→SHA-1, R05→MD5,
   R06/R07→TLS, R08→RSA, R09→{EC,ECDSA}, R10→{ECDSA,EC}, R11→NET, R12→AES-CBC).
3. **Criteria (same as every earlier round, not changed after results)**: precision ≥85%,
   **recall ≥70%**.

### 4.1 Rubric (reused verbatim from P1c/P1d/v2/v3)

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

1. `03_scan_holdout_v4.py` → `occurrences_holdout_v4.json`, `files_scanned_holdout_v4.json`,
   `results_scan.json` (summary counts only; no per-rule/per-repo precision/recall is looked at).
2. `04_sample_precision_holdout_v4.py` (seed 20270401, stratified, cap 10/repo) →
   `precision_sample_holdout_v4.json` + `precision_review_sheet_holdout_v4.md`;
   `05_sample_recall_holdout_v4.py` (seed 20270402, stratified, cap 10/repo) →
   `recall_candidates_holdout_v4_blind.json` + `recall_review_sheet_holdout_v4_blind.md`
   (no scanner findings shown).
3. The labeller reads **only the review sheets** and writes
   `precision_verdicts_holdout_v4_blind.json` (`{"verdicts": {"S001": ["TP"|"FP", "reason"], …}}`,
   `sample_sha256` = sha256 of the sample file) and
   `recall_verdicts_holdout_v4_blind.json` (`{"verdicts": {"R001": [{"line", "family", "desc"}, …], …}}`,
   `sample_sha256` = sha256 of the candidate file) **before** comparing with scanner detections
   or computing any aggregate.
4. Sealing: compute the SHA-256 of the sample file, the candidate file and both verdict files and
   write `sealed_blind_manifest_v4.json` (`sealed_at_utc`, four hashes). The verdict files are
   not edited afterwards; the finalize step re-checks the hashes and aborts on mismatch.
5. Only then merge verdicts with detections and compute precision / recall (the finalize script
   is adapted from `p1f_holdout_v3/07_finalize_holdout_v3.py`: stratified draw description,
   seeds 20270401/20270402, cap 10/repo, criteria 85/70, `deterministic_summary_sha256`).

## 6. What was done in this preparation round (2027-01-02) and what remains

Done: candidate collection (`01_collect_holdout_v4.py` → `manifest.json`, `raw/`), metadata-only
bias review + size screen, commit-SHA pinning, this protocol, script skeletons `02`–`07` and the
laptop orchestrator `run_p1g_v4_laptop.py`. The sandbox also ran the same pipeline on a scratch
copy only to verify the scripts parse/run (outputs are NOT committed; no labels were written).
**NOT done (must not be done before the single evaluation run)**: the committed clone, scan, file
selection and sampling outputs; labelling; scoring.

Remaining (notebook, one round): run `run_p1g_v4_laptop.py` (or `02`→`05` by hand) → blind
labelling from the sheets and sealing → finalize (precision/recall, criteria, report). After the
run no rule, guard, pattern or filter may be changed.

## 7. LF vs CRLF (reproducibility note)

Committed artefacts (JSON/MD/scripts) are stored with LF. If a Windows checkout uses
`core.autocrlf=true`, working-tree bytes (and byte hashes such as `SHA256SUMS` or
`scanner_sha256`) differ although Git blob hashes are identical. Clones use
`core.autocrlf=false, core.eol=lf`, so scanned bytes and line numbers are LF. Check out with
`core.autocrlf=false` (or hash the blob) when verifying hashes.

## 8. Deterministic summary

`results_holdout_v4.json["deterministic_summary"]` will contain only deterministic values
(corpus file list digest, occurrence digest, P1e/P1f/P1g guard counts, metrics, verdict digests; no
wall-clock times or absolute paths); its SHA-256 (canonical JSON: sorted keys, no spaces) is
`deterministic_summary_sha256`. The laptop summary block prints the SHA-256 of the deterministic
artifacts (`occurrences_holdout_v4.json`, `files_scanned_holdout_v4.json`,
`precision_sample_holdout_v4.json`, `recall_candidates_holdout_v4_blind.json`).
