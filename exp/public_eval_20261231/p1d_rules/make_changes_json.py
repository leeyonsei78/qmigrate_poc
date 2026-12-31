#!/usr/bin/env python3
"""Generate changes_vs_p1c.json — pattern-level diff of the scanner's EXTENDED_RULES between the
E4-P1c base commit (exp/e4-p1c-rule-expansion-2, 8fde7eb) and the E4-P1d working tree, plus the
list of hand-written changes and their grounding in the P1c error analysis.

Run: python3 make_changes_json.py   (needs the git history of this repository)
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
BASE_COMMIT = "8fde7eb"  # exp/e4-p1c-rule-expansion-2 tip (E4-P1c rules frozen at 041209b5...)


def _load_module(name: str, source: str, path: Path):
    p = path
    p.write_text(source, encoding="utf-8")
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


CHANGES = [
    {"id": "C1", "title": "quoted-token patterns match a WHOLE string literal",
     "where": "poc/src/scanner.py: Rule.literal_patterns + Rule.matches_code_extended + _mask_python_pair/_mask_c_like_pair literal extraction",
     "grounding": "P1c FP message_text_quoted_token (S003, 1/37): a quoted word inside an error message (\"rsa\") fired the line-level quoted pattern",
     "effect": "literal_patterns are re.fullmatch'ed against each single-line string literal of the line; multi-line literals yield no candidate; _java_constant_hits resolves constants against literal_patterns with fullmatch"},
    {"id": "C2", "title": "file-name / path / CLI-option literals are skipped",
     "where": "_looks_like_file_reference(literal_text) applied to every literal_patterns match",
     "grounding": "P1c FP test_vector_filename_string (28/37 sampled; 409 occurrences in P1c, 389 lines in scope) and cli_option_name_string (S067, 1/37)",
     "effect": "literal containing a backslash, starting with '-', or whose last path segment has a known file extension is skipped; \"RSA/ECB/PKCS1Padding\" and xmldsig URIs (no extension) are kept"},
    {"id": "C3", "title": "recall patterns for the P1c FN causes (EC/RSA/SHA-1/MD5/ECDSA)",
     "where": "EXTENDED_RULES _EXT_R02/_EXT_R04/_EXT_R05/_EXT_R08/_EXT_R10 additions",
     "grounding": "P1c FN 89/89: ecdsa_name_map 67, ecdsa_bare_enum_or_string 9, ecdsa_cross_class_constant 3, rsa_pkcs1_sha1_constant 2, oid_only_map_entry 2, sha1_static_import_call 2, hmacsha1_inner_class 1, md5_helper_call 1, sha_alias_string 1, secp256r1_static_call 1",
     "effect": "R10: bare ECDSA, ECDSA_* constants, getInstance(...ECDSA...) identifier, whole-literal ECDSA names (<digest>_ecdsa, ecdsa_sign, WITHPLAIN-ECDSA, \"ECDSA\", \"ecdsa\"); R02: SECP256R1.<method>(...); R04: HmacSHA1, sha1(...), getInstance(\"SHA\"), id-sha1 OID 1.3.14.3.2.26; R05: md5-named helper calls; R08: RSA_PKCS1_*, rsaEncryption OID 1.2.840.113549.1.1.1"},
    {"id": "C4", "title": "test-code path filter in extended mode",
     "where": "scan_fixtures(..., include_extended_rules=True): _is_test_path(rel_path) skips the file",
     "grounding": "P1c FP test_code_path_tests_py (5/37, jwcrypto/tests.py) and test_code_path_test_support_dir (1/37, besu src/test-support); 95 of the 96 P1c occurrences in test-like paths (jwcrypto tests*.py 83, test-support 2, testfuzz 9, testFixtures 1)",
     "effect": "dir components starting with 'test' or ending with 'test'/'tests' (not 'attestation'/'latest' ...) and test file names (test_*.py, tests*.py, *_test.py, conftest.py; Test*.java, *Test(s).java, *IT.java, *TestCase/TestUtil/TestFixture/TestHelper) are skipped; 541 of 22,348 P1c corpus files are skipped"},
    {"id": "C5", "title": "narrow guards for non-operation identifiers",
     "where": "R09: (?!\\s*\\.\\s*(?:PublicKey|PrivateKey)\\b(?!\\s*\\.)) after the SECP token",
     "grounding": "P1c FP type_declaration_only (S055, 1/37): 'private final SECP256K1.PublicKey pubKey;'",
     "effect": "type references to SECP256K1.PublicKey/PrivateKey are skipped while SECP256K1.PublicKey.fromBytes(...) calls are kept"},
]


def main() -> None:
    base_src = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "show", f"{BASE_COMMIT}:poc/src/scanner.py"],
        capture_output=True, text=True, check=True,
    ).stdout
    new_src = (REPO_ROOT / "poc" / "src" / "scanner.py").read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory() as td:
        base = _load_module("scanner_p1c_base", base_src, Path(td) / "scanner_p1c_base.py")
        cur_src_sys_path = list(sys.path)
        sys.path.insert(0, str(REPO_ROOT / "poc"))
        spec = importlib.util.spec_from_file_location("scanner_p1d_cur", REPO_ROOT / "poc" / "src" / "scanner.py")
        cur = importlib.util.module_from_spec(spec)
        sys.modules["scanner_p1d_cur"] = cur
        spec.loader.exec_module(cur)
        sys.path[:] = cur_src_sys_path

        base_rules = {r.rule_id: r for r in base.EXTENDED_RULES}
        cur_rules = {r.rule_id: r for r in cur.EXTENDED_RULES}
        diff = {}
        for rid in sorted(cur_rules):
            b, c = base_rules[rid], cur_rules[rid]
            added_code = [p for p in c.code_patterns if p not in b.code_patterns]
            removed_code = [p for p in b.code_patterns if p not in c.code_patterns]
            added_lit = [p for p in c.literal_patterns if p not in getattr(b, "literal_patterns", ())]
            moved_to_lit = [p for p in b.code_patterns if p in c.literal_patterns]
            removed_lit = [p for p in getattr(b, "literal_patterns", ()) if p not in c.literal_patterns]
            if added_code or removed_code or added_lit or moved_to_lit or removed_lit:
                diff[rid] = {
                    "algorithm": c.algorithm,
                    "code_patterns_added": added_code,
                    "code_patterns_removed": removed_code,
                    "moved_from_code_to_literal_patterns": moved_to_lit,
                    "literal_patterns_added": added_lit,
                    "literal_patterns_removed": removed_lit,
                    "code_pattern_count": [len(b.code_patterns), len(c.code_patterns)],
                    "literal_pattern_count": [len(getattr(b, "literal_patterns", ())), len(c.literal_patterns)],
                }
    doc = {
        "base_commit": BASE_COMMIT,
        "base_branch": "exp/e4-p1c-rule-expansion-2",
        "scanner_sha256_p1c": hashlib.sha256(base_src.encode("utf-8")).hexdigest(),
        "scanner_sha256_p1d": hashlib.sha256(new_src.encode("utf-8")).hexdigest(),
        "default_rules_unchanged": True,
        "default_rules_note": "RULES (default, include_extended_rules=False) is byte-for-byte unchanged; all P1d edits are confined to the extended-mode rules/helpers",
        "changes": CHANGES,
        "pattern_diff": diff,
    }
    out = HERE / "changes_vs_p1c.json"
    out.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("scanner sha p1c:", doc["scanner_sha256_p1c"])
    print("scanner sha p1d:", doc["scanner_sha256_p1d"])
    for rid, d in diff.items():
        print(rid, "+code", len(d["code_patterns_added"]), "-code", len(d["code_patterns_removed"]),
              "+lit", len(d["literal_patterns_added"]), "moved", len(d["moved_from_code_to_literal_patterns"]))


if __name__ == "__main__":
    main()
