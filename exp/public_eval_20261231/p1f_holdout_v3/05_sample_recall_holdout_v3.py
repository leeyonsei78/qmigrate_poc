#!/usr/bin/env python3
"""E4-P1f held-out v3 step 5 — independent recall candidate pool and repository-stratified blind
review sheet.

The pool is built WITHOUT any scanner output: the same broad legacy-crypto keyword regex as
E4-P1c/P1d/v2 is grepped over the in-scope files of the held-out v3 corpus
(files_scanned_holdout_v3.json copied_files).

  Universe : in-scope source files (copied_files of files_scanned_holdout_v3.json).
  Pool     : files containing at least one keyword match, sorted by (repo, path).
  Sample   : pre-registered repository-stratified draw (seed 20270302), n = min(100, len(pool)),
             at most ceil(0.20 * n) files per repository (see stratified_sampling.py).
  Sheet    : every keyword-matching line of each sampled file with +/-2 lines of context; NO
             scanner findings are shown (blind labelling).

Outputs: recall_candidates_holdout_v3_blind.json, recall_review_sheet_holdout_v3_blind.md
"""
from __future__ import annotations

import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "p1f_guards_v2"))
import stratified_sampling  # noqa: E402

REPOS_DIR = Path(os.environ.get("E4P1F_HOLDOUT_V3_REPOS_DIR", "/workspace/.e4p1_public_eval/p1f_holdout_v3_repos"))
SEED = stratified_sampling.SEED_RECALL_V3  # 20270302
SAMPLE_N = stratified_sampling.SAMPLE_N    # 100
CONTEXT = 2

# Identical to E4-P1c 05_sample_recall_validation2.RECALL_KEYWORDS (itself identical to E4-P1).
RECALL_KEYWORDS = re.compile(
    r"hashlib"
    r"|\bRSA\b|\brsa\b"
    r"|\bCipher\b"
    r"|MessageDigest"
    r"|KeyPairGenerator"
    r"|\bAES\b|\bAes\b"
    r"|SHA-?1\b|\bSHA1\b|sha1\b"
    r"|\bMD5\b|\bmd5\b|\bMd5\b"
    r"|\bCBC\b|MODE_CBC"
    r"|\bECDSA\b|ecdsa"
    r"|secp256r1|SECP256R1|SECP256r1"
    r"|\bP-256\b|prime256v1"
    r"|\bECGenParameterSpec\b"
    r"|\bKeyAgreement\b"
    r"|Signature\.getInstance"
    r'|getInstance\s*\(\s*"(EC|RSA|AES|DES|DESede|3DES|RC4|Blowfish)"'
)
KEYWORD_LIST = [
    "hashlib", "RSA/rsa", "Cipher", "MessageDigest", "KeyPairGenerator", "AES/Aes", "SHA-1/SHA1/sha1",
    "MD5/md5/Md5", "CBC/MODE_CBC", "ECDSA/ecdsa", "secp256r1/SECP256R1/SECP256r1", "P-256/prime256v1",
    "ECGenParameterSpec", "KeyAgreement", "Signature.getInstance", 'getInstance("EC|RSA|AES|DES|DESede|3DES|RC4|Blowfish")',
]


def main() -> None:
    fs = json.loads((HERE / "files_scanned_holdout_v3.json").read_text(encoding="utf-8"))
    pool: list[tuple[str, str]] = []
    for repo in sorted(fs):
        root = REPOS_DIR / repo.replace("/", "__")
        for rel in fs[repo]["copied_files"]:
            text = (root / rel).read_text(encoding="utf-8")
            if RECALL_KEYWORDS.search(text):
                pool.append((repo, rel))
    pool.sort()
    res = stratified_sampling.stratified_recall_sample(pool, SEED, SAMPLE_N)
    sample = res.pop("selected_files")
    sample.sort()

    records = []
    sheet = [f"# Recall review sheet (p1f holdout v3, BLIND — no scanner findings) — seed {SEED}, pool {len(pool)} files, sample {len(sample)}, cap {res['cap']}/repo", ""]
    for no, (repo, rel) in enumerate(sample, start=1):
        root = REPOS_DIR / repo.replace("/", "__")
        lines = (root / rel).read_text(encoding="utf-8").splitlines()
        hits = [i for i, l in enumerate(lines, start=1) if RECALL_KEYWORDS.search(l)]
        rec = {
            "sample_no": no,
            "repo": repo,
            "group": fs[repo]["group"],
            "file": rel,
            "n_lines": len(lines),
            "keyword_lines": hits,
            "usages": [],
        }
        records.append(rec)
        sheet.append(f"## R{no:03d} | {repo} :: {rel} | {len(lines)} lines | kw_lines={len(hits)}")
        sheet.append("```")
        shown_until = 0
        for h in hits:
            lo = max(1, h - CONTEXT)
            hi = min(len(lines), h + CONTEXT)
            if lo <= shown_until:
                lo = shown_until + 1
            for j in range(lo, hi + 1):
                mark = ">>" if j == h else "  "
                sheet.append(f"{mark}{j:>5}| {lines[j-1][:200]}")
            shown_until = hi
            sheet.append("   ---")
        sheet.append("```")
    doc = {
        "run_tag": "p1f_holdout_v3",
        "seed": SEED,
        "universe_files": sum(len(v["copied_files"]) for v in fs.values()),
        "pool_size": len(pool),
        "sample_size": len(sample),
        "strata": {k: res[k] for k in ("cap_fraction", "cap", "capacity", "per_repo_counts", "draw")},
        "keyword_regex": RECALL_KEYWORDS.pattern,
        "keyword_list": KEYWORD_LIST,
        "draw": res["draw"] + "; sampled file list then sorted by (repo, path) for numbering",
        "blinding": "no scanner occurrences are included in this file or in the review sheet",
        "records": records,
    }
    (HERE / "recall_candidates_holdout_v3_blind.json").write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    (HERE / "recall_review_sheet_holdout_v3_blind.md").write_text("\n".join(sheet) + "\n", encoding="utf-8")
    print(f"recall pool={len(pool)} universe={doc['universe_files']} sample={len(sample)} cap={res['cap']} capacity={res['capacity']}")
    print("per repo:", Counter(r["repo"] for r in records))
    print("sheet lines:", len(sheet))


if __name__ == "__main__":
    main()
