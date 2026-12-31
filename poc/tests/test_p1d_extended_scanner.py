"""E4-P1d extended-scanner refinements (rule v3): precision guards and recall recovery."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

from src import scanner

REPO_ROOT = Path(__file__).resolve().parents[2]
P1D_DIR = REPO_ROOT / "exp" / "public_eval_20261231" / "p1d_rules"
P1C_DIR = REPO_ROOT / "exp" / "public_eval_20261231" / "p1c_rules"


def _scan(tmp_path: Path, files: dict[str, str]) -> list[dict]:
    """Stage files under tmp_path/legacy_code/ and run the extended scanner."""
    fx = tmp_path / "fx"
    for rel, text in files.items():
        p = fx / "legacy_code" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    cbom = scanner.scan_fixtures(
        fx, application_name="p1d-test", include_extended_languages=True, include_extended_rules=True
    )
    out = []
    for comp in cbom["components"]:
        props = {p["name"]: p["value"] for p in comp["properties"]}
        for occ in comp["evidence"]["occurrences"]:
            out.append({"rule_id": props["qmigrate:ruleId"], "file": props["qmigrate:file"], "line": occ.get("line"),
                        "snippet": occ.get("snippet", "")})
    return out


def _rules_at(occs: list[dict], line: int, file_suffix: str = "") -> set[str]:
    return {o["rule_id"] for o in occs if o["line"] == line and (not file_suffix or o["file"].endswith(file_suffix))}


# ---------------------------------------------------------------------------
# help functions
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("literal,expected", [
    ('"wycheproof/ecdsa_secp256r1_sha256_p1363_test61.json"', True),
    ('"certs/server.pem"', True),
    ('"--Xsecp256k1-native-enabled"', True),
    ('"C:\\\\keys\\\\a.pem"', True),
    ('"secp256r1"', False),
    ('"RSA/ECB/PKCS1Padding"', False),
    ('"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"', False),
    ('"com.sun.crypto.provider.PBEKeyFactory$PBEWithSHA1AndRC2_128"', False),
    ('"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"', False),
    ('"SHA256withECDSA"', False),
])
def test_looks_like_file_reference(literal, expected):
    assert scanner._looks_like_file_reference(literal) is expected


@pytest.mark.parametrize("rel,expected", [
    ("legacy_code/owner__repo/jwcrypto/tests.py", True),
    ("legacy_code/owner__repo/pkg/tests-cookbook.py", True),
    ("legacy_code/owner__repo/tests/test_x.py", True),
    ("legacy_code/owner__repo/src/test-support/Foo.java", True),
    ("legacy_code/owner__repo/src/testFixtures/Foo.java", True),
    ("legacy_code/owner__repo/testfuzz/Fuzz.java", True),
    ("legacy_code/owner__repo/FooTest.java", True),
    ("legacy_code/owner__repo/FooTests.java", True),
    ("legacy_code/owner__repo/FooIT.java", True),
    ("legacy_code/owner__repo/jwcrypto/jwk.py", False),
    ("legacy_code/owner__repo/ethereum/spec/Attestation.java", False),
    ("legacy_code/owner__repo/latest/Config.java", False),
    ("legacy_code/owner__repo/../../test_hidden.py", True),
])
def test_is_test_path(rel, expected):
    assert scanner._is_test_path(Path(rel)) is expected


# ---------------------------------------------------------------------------
# precision guards (P1c FP causes)
# ---------------------------------------------------------------------------

def test_wycheproof_file_name_literal_is_not_reported(tmp_path: Path):
    java = (
        'class P256VerifyBenchmark {\n'
        '  void t() {\n'
        '    testCases.put("wycheproof/ecdsa_secp256r1_sha256_p1363_test61.json", new byte[0]);\n'
        '    String curve = "secp256r1";\n'
        '  }\n'
        '}\n'
    )
    occs = _scan(tmp_path, {"bench/P256VerifyBenchmark.java": java})
    assert _rules_at(occs, 3) == set()
    assert "QMIG-R02" in _rules_at(occs, 4)


def test_error_message_quoted_words_are_not_reported(tmp_path: Path):
    py = (
        "def f(algorithm):\n"
        "    raise ValueError(unwrap(\n"
        "        '''\n"
        '        algorithm must be one of "rsa", "dsa", "ec", not %s\n'
        "        ''',\n"
        "        repr(algorithm),\n"
        "    ))\n"
    )
    java = (
        "class Err {\n"
        '  void f() { throw new IllegalArgumentException("algorithm must be one of \\"rsa\\", \\"ec\\", not x"); }\n'
        "}\n"
    )
    occs = _scan(tmp_path, {"pkg/keys.py": py, "pkg/Err.java": java})
    assert all(o["rule_id"] not in ("QMIG-R08", "QMIG-R09", "QMIG-R10") for o in occs)
    assert _rules_at(occs, 4, "keys.py") == set()
    assert _rules_at(occs, 2, "Err.java") == set()


def test_cli_option_name_and_type_declaration_are_not_reported(tmp_path: Path):
    java = (
        "class NativeLibraryOptions {\n"
        '  String[] names = {"--Xsecp-native-enabled", "--Xsecp256k1-native-enabled"};\n'
        "  private final SECP256K1.PublicKey pubKey;\n"
        "  private final SECP256K1.Signature sig;\n"
        "  Object decode(byte[] b) {\n"
        "    return SECP256K1.PublicKey.fromBytes(b);\n"
        "  }\n"
        "}\n"
    )
    occs = _scan(tmp_path, {"pkg/NativeLibraryOptions.java": java})
    assert _rules_at(occs, 2) == set()
    assert _rules_at(occs, 3) == set()  # type declaration only
    assert "QMIG-R09" in _rules_at(occs, 4)  # SECP256K1.Signature type reference still matched (only PublicKey/PrivateKey type decls guarded)
    assert "QMIG-R09" in _rules_at(occs, 6)  # SECP256K1.PublicKey.fromBytes(...) is a call


def test_test_path_files_are_skipped_in_extended_mode(tmp_path: Path):
    body = 'class A {\n  void f() { javax.crypto.Cipher.getInstance("RSA/ECB/PKCS1Padding"); }\n}\n'
    py = 'import hashlib\nh = hashlib.md5(b"x")\n'
    occs = _scan(tmp_path, {
        "owner__repo/src/main/A.java": body,
        "owner__repo/src/test-support/A.java": body,
        "owner__repo/testfuzz/B.java": body,
        "owner__repo/jwcrypto/tests.py": py,
        "owner__repo/jwcrypto/jwk.py": 'import hashlib\nh = hashlib.sha1(b"x")\n',
    })
    files = {o["file"] for o in occs}
    assert "legacy_code/owner__repo/src/main/A.java" in files
    assert "legacy_code/owner__repo/src/test-support/A.java" not in files
    assert "legacy_code/owner__repo/testfuzz/B.java" not in files
    assert "legacy_code/owner__repo/jwcrypto/tests.py" not in files
    assert "legacy_code/owner__repo/jwcrypto/jwk.py" in files


def test_default_paths_unchanged_by_p1d(tmp_path: Path):
    """Default (no extended flags) scanning must not skip test paths or use literal patterns."""
    py = 'import hashlib\nh = hashlib.md5(b"x")\n'
    fx = tmp_path / "fx"
    for rel in ("legacy_code/tests.py", "legacy_code/app.py"):
        p = fx / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(py, encoding="utf-8")
    cbom = scanner.scan_fixtures(fx)  # default rules: both files scanned
    assert cbom["qmigrate_summary"]["files_scanned_count"] == 2
    assert cbom["qmigrate_summary"]["occurrences_total"] == 2


# ---------------------------------------------------------------------------
# recall recovery (P1c FN causes) — the P1c validation lines that were missed
# ---------------------------------------------------------------------------

def test_ecdsa_enum_and_name_forms_are_recovered(tmp_path: Path):
    java = (
        "class E {\n"
        "  enum Type { SECP256K1, ECDSA }\n"
        "  void f() {\n"
        '    ECDSA_SIGN ((byte)0x40, "ecdsa_sign",\n'
        "    switch (t) {\n"
        "      case ECDSA -> g();\n"
        "    }\n"
        '    if (sigName.contains("ECDSA")) { }\n'
        '    String s = "WITHPLAIN-ECDSA";\n'
        "    signer = Signature.getInstance(JsseJce.SIGNATURE_ECDSA);\n"
        "    signer = Signature.getInstance(JsseJce.SIGNATURE_RAWECDSA);\n"
        "  }\n"
        "}\n"
    )
    py = (
        "M = {\n"
        "    '1.2.840.10045.4.3.2': 'sha256_ecdsa',\n"
        "    '0.4.0.127.0.7.1.1.4.1.3': 'sha256_ecdsa_plain',\n"
        "    '1.2.840.10045.4': 'ecdsa',\n"
        "}\n"
        'USE = "ecdsa"\n'
    )
    occs = _scan(tmp_path, {"pkg/E.java": java, "pkg/algos.py": py})
    for line in (2, 4, 6, 8, 9, 10, 11):
        assert "QMIG-R10" in _rules_at(occs, line, "E.java"), f"line {line}"
    for line in (2, 3, 4, 6):
        assert "QMIG-R10" in _rules_at(occs, line, "algos.py"), f"py line {line}"


def test_sha1_md5_rsa_ec_recovery_forms(tmp_path: Path):
    java = (
        "class H {\n"
        "  RSA_PKCS1_SHA1,\n"
        "  kdf = new PBKDF2Core.HmacSHA1();\n"
        "  thumb = ByteString.of(sha1(certificate.getEncoded()));\n"
        "  thumb2 = DigestUtil.sha1(data);\n"
        '  MessageDigest md = MessageDigest.getInstance("SHA");\n'
        "  return sha1(md5Hex(data));\n"
        "  if (SECP256R1.isNativeAvailable()) { }\n"
        "}\n"
    )
    py = (
        "D = {\n"
        "    '1.2.840.113549.1.1.1': 'rsa',\n"
        "    '1.3.14.3.2.26': 'sha1',\n"
        "}\n"
    )
    occs = _scan(tmp_path, {"pkg/H.java": java, "pkg/oids.py": py})
    assert "QMIG-R08" in _rules_at(occs, 2, "H.java")  # RSA_PKCS1_SHA1
    assert "QMIG-R04" in _rules_at(occs, 3, "H.java")  # HmacSHA1
    assert "QMIG-R04" in _rules_at(occs, 4, "H.java")  # sha1(...)
    assert "QMIG-R04" in _rules_at(occs, 5, "H.java")  # DigestUtil.sha1(...)
    assert "QMIG-R04" in _rules_at(occs, 6, "H.java")  # getInstance("SHA")
    assert {"QMIG-R04", "QMIG-R05"} <= _rules_at(occs, 7, "H.java")  # sha1(md5Hex(...))
    assert "QMIG-R02" in _rules_at(occs, 8, "H.java")  # SECP256R1.isNativeAvailable()
    assert "QMIG-R08" in _rules_at(occs, 2, "oids.py")  # rsaEncryption OID
    assert "QMIG-R04" in _rules_at(occs, 3, "oids.py")  # id-sha1 OID


def test_legitimate_quoted_tokens_still_detected(tmp_path: Path):
    java = (
        "class Q {\n"
        '  String a = "RSA/ECB/PKCS1Padding";\n'
        '  String b = "SHA256withRSA";\n'
        '  String c = "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384";\n'
        '  String d = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";\n'
        '  String e = "PBEWithSHA1AndRC2_40";\n'
        '  String f = "P-256";\n'
        '  String g = "CBC";\n'
        '  String h = "com.sun.crypto.provider.PBEKeyFactory$PBEWithHmacSHA1AndAES_256";\n'
        "}\n"
    )
    occs = _scan(tmp_path, {"pkg/Q.java": java})
    assert "QMIG-R08" in _rules_at(occs, 2)
    assert "QMIG-R08" in _rules_at(occs, 3)
    assert {"QMIG-R12", "QMIG-R10"} <= _rules_at(occs, 4)
    assert "QMIG-R10" in _rules_at(occs, 5)
    assert "QMIG-R04" in _rules_at(occs, 6)
    assert "QMIG-R02" in _rules_at(occs, 7)
    assert "QMIG-R12" in _rules_at(occs, 8)
    assert "QMIG-R04" in _rules_at(occs, 9)


def test_extended_rules_v3_keep_default_rule_count_and_ids():
    assert [r.rule_id for r in scanner.RULES] == [f"QMIG-R{i:02d}" for i in range(1, 12)]
    assert [r.rule_id for r in scanner.EXTENDED_RULES] == [f"QMIG-R{i:02d}" for i in range(1, 13)]
    # default RULES carry no literal patterns
    assert all(not r.literal_patterns for r in scanner.RULES)


def test_eval_taxonomy_matches_p1c_labels():
    spec = importlib.util.spec_from_file_location("p1d_eval", P1D_DIR / "p1d_eval.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    pv = json.loads((P1C_DIR / "precision_verdicts_validation2.json").read_text(encoding="utf-8"))
    fp_keys = {k for k, v in pv.items() if v[0] == "FP"}
    assert fp_keys == set(mod.FP_CAUSE_BY_SAMPLE)
    rv = json.loads((P1C_DIR / "recall_verdicts_validation2.json").read_text(encoding="utf-8"))
    from collections import Counter
    fn_causes = Counter()
    for usages in rv.values():
        for u in usages:
            if u.get("miss_detail"):
                fn_causes[mod.classify_fn(u)] += 1
    assert sum(fn_causes.values()) == 89
    assert fn_causes["ecdsa_name_map"] == 67
    assert fn_causes["ecdsa_bare_enum_or_string"] == 9
    assert fn_causes["ecdsa_cross_class_constant"] == 3
    assert "other" not in fn_causes
    assert mod.wilson(63, 100)[0] == pytest.approx(0.532, abs=0.002)


def test_committed_p1d_results_are_internally_consistent():
    # E4-P1d results are the record of the frozen P1d scanner.  E4-P1e (opt-in
    # include_p1e_guards=True, default off) changed poc/src/scanner.py afterwards, so the
    # committed P1d scanner SHA is a fixed constant rather than the live file hash.
    p1d_frozen_scanner_sha256 = "32bc6e9b53192a3e398e4e31024528167431f749ab6b3ee5cc25c10b397180da"
    full = json.loads((P1D_DIR / "results.json").read_text(encoding="utf-8"))
    smoke = json.loads((P1D_DIR / "results_smoke.json").read_text(encoding="utf-8"))
    for res in (full, smoke):
        s = res["deterministic_summary"]
        digest = hashlib.sha256(
            json.dumps(s, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        assert digest == res["deterministic_summary_sha256"]
        assert s["scanner_sha256"] == p1d_frozen_scanner_sha256
        p = s["precision_same_label_sample"]
        assert p["TP_kept"] + p["FP_kept"] + p["FP_resolved"] + p["TP_lost"] == 100
        r = s["recall_same_labels"]
        assert r["p1d_detected"] + r["still_missed"] == r["usages_total"]
    assert full["precision_fresh_population_sample"]["status"] == "merged"
    assert full["precision_fresh_population_sample"]["sample_size"] == 100
