#!/usr/bin/env python3
"""E4-P1 step 5 — draw the recall review sample and build the review sheet.

Universe : all source files in the scanned corpus of the given run (files_scanned_<tag>.json).
Pool     : files containing at least one broad legacy-crypto keyword (RECALL_KEYWORDS) —
           deliberately much broader than the scanner's own code patterns.
Sample   : random.Random(20261231).sample over the pool file list (sorted), up to 100 files.
Sheet    : every keyword-matching line of each sampled file with ±2 lines of context and the
           scanner findings already recorded on each line (so "detected" can be checked).
"""
from __future__ import annotations

import json
import os
import random
import re
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPOS_DIR = Path(os.environ.get("E4P1_REPOS_DIR", "/workspace/.e4p1_public_eval/repos"))
SEED = 20261231
SAMPLE_N = 100
CONTEXT = 2

# Broad keyword set (case variants included because code identifiers vary).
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
    tag = sys.argv[1] if len(sys.argv) > 1 else "primary"
    fs = json.loads((HERE / f"files_scanned_{tag}.json").read_text(encoding="utf-8"))
    occ = json.loads((HERE / f"occurrences_{tag}.json").read_text(encoding="utf-8"))
    findings_by_file: dict[tuple[str, str], list[dict]] = {}
    for o in occ:
        findings_by_file.setdefault((o["repo"], o["file"]), []).append(o)

    pool: list[tuple[str, str]] = []
    for repo in sorted(fs):
        root = REPOS_DIR / repo.replace("/", "__")
        for rel in fs[repo]["copied_files"]:
            text = (root / rel).read_text(encoding="utf-8")
            if RECALL_KEYWORDS.search(text):
                pool.append((repo, rel))
    pool.sort()
    rng = random.Random(SEED)
    k = min(SAMPLE_N, len(pool))
    sample = rng.sample(pool, k)

    records = []
    sheet = [f"# Recall review sheet ({tag}) — seed {SEED}, pool {len(pool)} files, sample {k}", ""]
    for no, (repo, rel) in enumerate(sample, start=1):
        root = REPOS_DIR / repo.replace("/", "__")
        lines = (root / rel).read_text(encoding="utf-8").splitlines()
        hits = [i for i, l in enumerate(lines, start=1) if RECALL_KEYWORDS.search(l)]
        file_findings = findings_by_file.get((repo, rel), [])
        fl = {f["line"]: f for f in file_findings}
        rec = {
            "sample_no": no,
            "repo": repo,
            "group": fs[repo]["group"],
            "file": rel,
            "n_lines": len(lines),
            "keyword_lines": hits,
            "scanner_findings": [{"line": f["line"], "rule_id": f["rule_id"], "algorithm": f["algorithm"]} for f in file_findings],
            "usages": [],  # to be filled by adjudication
        }
        records.append(rec)
        sheet.append(f"## R{no:03d} | {repo} :: {rel} | {len(lines)} lines | kw_lines={len(hits)} | findings={[(f['line'], f['rule_id']) for f in file_findings]}")
        sheet.append("```")
        shown_until = 0
        for h in hits:
            lo = max(1, h - CONTEXT)
            hi = min(len(lines), h + CONTEXT)
            if lo <= shown_until:
                lo = shown_until + 1
            for j in range(lo, hi + 1):
                mark = ">>" if j == h else "  "
                tagf = f"   <<{fl[j]['rule_id']}" if j in fl else ""
                sheet.append(f"{mark}{j:>5}| {lines[j-1][:200]}{tagf}")
            shown_until = hi
            if h in fl:
                pass
            sheet.append("   ---")
        sheet.append("```")
    doc = {
        "run_tag": tag,
        "seed": SEED,
        "universe_files": sum(len(v["copied_files"]) for v in fs.values()),
        "pool_size": len(pool),
        "sample_size": k,
        "keyword_regex": RECALL_KEYWORDS.pattern,
        "keyword_list": KEYWORD_LIST,
        "draw": "random.Random(seed).sample(pool, min(100, len(pool))); pool sorted by (repo, path)",
        "records": records,
    }
    (HERE / f"recall_sample_{tag}.json").write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    (HERE / f"recall_review_sheet_{tag}.md").write_text("\n".join(sheet) + "\n", encoding="utf-8")
    print(f"[{tag}] pool={len(pool)} universe={doc['universe_files']} sample={k}; repos={Counter(r['repo'] for r in records)}")
    print("sheet lines:", len(sheet))


if __name__ == "__main__":
    main()
