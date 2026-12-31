"""E4-P1e generic false-positive guards (opt-in ``include_p1e_guards=True``).

Three guard families, all generic patterns (no repository / package / class name hard-coded):

  G1  development-support paths  — file-level exclusion (devscripts/, fixture dirs, fixture /
      test-data generator files, bundled test vectors (Wycheproof), scripts/.../evaluation/,
      test trees inside vendored third-party directories).
  G2  declaration / type context — Java/C# constructor declarations, Python typing.Literal[...]
      annotations, isinstance()/issubclass() type checks, class-name-shaped string literals.
  G3  non-crypto string identifiers — serialization annotations, HTTP header names, kebab-case
      CLI option names, metadata field getters (getImageMd5()).

Guards only remove matches: the line is re-matched after the non-semantic span is blanked, so a
real operation on the same line is still reported.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from src import scanner

REPO_ROOT = Path(__file__).resolve().parents[2]
P1D_DIR = REPO_ROOT / "exp" / "public_eval_20261231" / "p1d_rules"
P1E_DIR = REPO_ROOT / "exp" / "public_eval_20261231" / "p1e_guards"
P1D_HOLDOUT_DIR = REPO_ROOT / "exp" / "public_eval_20261231" / "p1d_holdout"

P1D_FROZEN_SCANNER_SHA256 = "32bc6e9b53192a3e398e4e31024528167431f749ab6b3ee5cc25c10b397180da"
# E4-P1e was evaluated on the P1e-only scanner file (before the opt-in P1f block was added).
# The P1f addition is opt-in; with include_p1f_guards=False the P1e path is unchanged.
P1E_FROZEN_SCANNER_SHA256 = "e24fbbab685bcbb4ae7a22a2cc51b87c914c3ceae1a370a1e98f43573486b48f"


def _scan(tmp_path: Path, files: dict[str, str], *, p1e: bool = True) -> tuple[list[dict], dict]:
    """Stage files under tmp_path/fx/legacy_code/ and run the extended scanner (+ P1e guards)."""
    fx = tmp_path / "fx"
    for rel, text in files.items():
        p = fx / "legacy_code" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    cbom = scanner.scan_fixtures(
        fx,
        application_name="p1e-test",
        include_extended_languages=True,
        include_extended_rules=True,
        include_p1e_guards=p1e,
    )
    out = []
    for comp in cbom["components"]:
        props = {p["name"]: p["value"] for p in comp["properties"]}
        for occ in comp["evidence"]["occurrences"]:
            out.append({
                "rule_id": props["qmigrate:ruleId"], "file": props["qmigrate:file"],
                "line": occ.get("line"), "snippet": occ.get("snippet", ""),
            })
    return out, cbom


def _rules_at(occs: list[dict], file_suffix: str) -> list[set[str]]:
    lines: dict[int, set[str]] = {}
    for o in occs:
        if o["file"].endswith(file_suffix):
            lines.setdefault(o["line"], set()).add(o["rule_id"])
    return [lines[k] for k in sorted(lines)]


# ---------------------------------------------------------------------------
# flag contract — P1e is opt-in, default and P1d paths are unchanged
# ---------------------------------------------------------------------------

def test_p1e_requires_extended_rules(tmp_path: Path):
    fx = tmp_path / "fx"
    (fx / "legacy_code").mkdir(parents=True)
    with pytest.raises(ValueError):
        scanner.scan_fixtures(fx, include_p1e_guards=True)


def test_guard_ids_are_unique_and_documented():
    assert len(scanner.P1E_GUARD_IDS) == len(set(scanner.P1E_GUARD_IDS)) == 14
    assert scanner.P1E_GUARDS_VERSION == "e4-p1e-v1"


def test_p1d_mode_still_reports_the_fp_lines_that_p1e_suppresses(tmp_path: Path):
    files = {
        "o__r/java/Foo.java": (
            "class Foo {\n"
            "  @SerializedName(\"md5\")\n"
            "  public CRAMMD5BindRequest(@NotNull final String authenticationID,\n"
            "  Header[] headers = response.getHeaders(\"Wechatpay-Statement-Sha1\");\n"
            "  options.add(\"allow-sha1-signature-for-issuer-certificates\", true);\n"
            "  if (image.getImageMd5() == null) {}\n"
            "}\n"
        ),
        "o__r/python/types.py": (
            "key_type: typing.Literal[\"RSA\"],\n"
            "if isinstance(value, ec.ECDSA):\n"
        ),
        "o__r/devscripts/recreate_fixtures_helpers.py": (
            "key = ec.generate_private_key(ec.SECP256R1())\n"
        ),
    }
    p1d, cbom_p1d = _scan(tmp_path / "a", files, p1e=False)
    p1e, cbom_p1e = _scan(tmp_path / "b", files, p1e=True)
    assert len(p1d) == 9  # P1d behaviour unchanged: every FP line is still reported
    assert p1e == []
    assert "p1e_guards" not in cbom_p1d["qmigrate_summary"]
    assert "p1e_guards" in cbom_p1e["qmigrate_summary"]
    # P1d CBOM has no P1e summary key; the P1e one records the file-level exclusion
    assert cbom_p1e["qmigrate_summary"]["p1e_guards"]["path_excluded_count"] == 1


def test_default_scanner_output_is_unchanged():
    """Default RULES (include_extended_rules=False) never use the P1e code path."""
    cbom = scanner.scan_fixtures(REPO_ROOT / "poc" / "fixtures")
    assert "p1e_guards" not in cbom["qmigrate_summary"]
    assert len(scanner.RULES) == 11
    assert len(scanner.EXTENDED_RULES) == 12


# ---------------------------------------------------------------------------
# G1 — development-support path guard
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("rel,expected", [
    ("legacy_code/owner__repo/devscripts/recreate_fixtures_helpers.py", "G1_devscripts_dir"),
    ("legacy_code/owner__repo/dev_scripts/gen.py", "G1_devscripts_dir"),
    ("legacy_code/owner__repo/pkg/fixtures/certs.py", "G1_fixture_dir"),
    ("legacy_code/owner__repo/pkg/fixture/data.py", "G1_fixture_dir"),
    ("legacy_code/owner__repo/tools/create-testdata.py", "G1_fixture_testdata_generator"),
    ("legacy_code/owner__repo/tools/recreate_fixtures_helpers.py", "G1_fixture_testdata_generator"),
    ("legacy_code/owner__repo/tools/make_test_data.py", "G1_fixture_testdata_generator"),
    ("legacy_code/owner__repo/tools/CreateTestData.py", "G1_fixture_testdata_generator"),
    ("legacy_code/owner__repo/3rd/openssl/wycheproof/java/EcUtil.java", "G1_test_vector_wycheproof"),
    ("legacy_code/owner__repo/testvectors/ecdsa.py", "G1_test_vector_wycheproof"),
    ("legacy_code/owner__repo/scripts/ai-docs/evaluation/TradeBillAcceptance.java", "G1_scripts_evaluation"),
    ("legacy_code/owner__repo/scripts/eval/run.py", "G1_scripts_evaluation"),
    ("legacy_code/owner__repo/3rd/openssl/test/Foo.java", "G1_thirdparty_test"),
    # negatives — production code and plain scripts/ trees are NOT excluded
    ("legacy_code/owner__repo/scripts/release/publish.py", None),
    ("legacy_code/owner__repo/scripts/deploy/helper.java", None),
    ("legacy_code/owner__repo/evaluation/bench.py", None),
    ("legacy_code/owner__repo/src/main/java/com/example/CryptoUtil.java", None),
    ("legacy_code/owner__repo/pkg/fixture_utils/prod.py", None),
    ("legacy_code/owner__repo/src/3rdparty_integration/Foo.java", None),
    ("legacy_code/owner__repo/pkg/updater.py", None),
])
def test_p1e_path_guard_reason(rel, expected):
    assert scanner._p1e_path_guard_reason(Path(rel)) == expected


def test_path_guard_excludes_file_but_not_same_content_in_production_path(tmp_path: Path):
    code = "def f(cert):\n    return cert.get_fingerprint(hashes.MD5())\n"
    files = {
        "owner__repo/devscripts/recreate_fixtures_helpers.py": code,
        "owner__repo/3rd/openssl/wycheproof/EcUtil.java": "class EcUtil { void f() { KeyPairGenerator.getInstance(\"EC\"); } }\n",
        "owner__repo/src/crypto.py": code,
    }
    p1e, cbom = _scan(tmp_path, files, p1e=True)
    scanned = [o["file"] for o in p1e]
    assert all("devscripts" not in f and "wycheproof" not in f for f in scanned)
    assert any(f.endswith("owner__repo/src/crypto.py") for f in scanned)
    g = cbom["qmigrate_summary"]["p1e_guards"]
    excluded = {e["file"] for e in g["path_excluded_files"]}
    assert "legacy_code/owner__repo/devscripts/recreate_fixtures_helpers.py" in excluded
    assert "legacy_code/owner__repo/3rd/openssl/wycheproof/EcUtil.java" in excluded
    assert g["path_excluded_count"] == 2

    p1d, _ = _scan(tmp_path / "b", files, p1e=False)
    assert any("devscripts" in o["file"] for o in p1d)
    assert any("wycheproof" in o["file"] for o in p1d)


# ---------------------------------------------------------------------------
# G2 — declaration / type-context guards
# ---------------------------------------------------------------------------

def test_python_typing_literal_annotations_are_not_reported(tmp_path: Path):
    files = {
        "o__r/python/types.py": (
            "import typing\n"
            "def f(key_type: typing.Literal[\"RSA\"]) -> None: ...\n"
            "def g(key_type: Literal[\"DSA\", \"RSA\"]): ...\n"
            "SignatureHashAlgorithmNameWithLegacy = Literal[\"MD5\", \"SHA1\"] | Other\n"
        ),
    }
    p1e, _ = _scan(tmp_path / "a", files, p1e=True)
    p1d, _ = _scan(tmp_path / "b", files, p1e=False)
    assert p1e == []
    assert {o["rule_id"] for o in p1d} == {"QMIG-R08", "QMIG-R04", "QMIG-R05"}


def test_python_typing_guard_keeps_real_operation_on_the_same_line(tmp_path: Path):
    files = {
        "o__r/python/mix.py": (
            "key_type: typing.Literal[\"RSA\"]; key = rsa.generate_private_key(65537, 2048)\n"
            "T = Literal[\"MD5\"]; h = hashlib.md5(b\"x\")\n"
        ),
    }
    p1e, _ = _scan(tmp_path, files, p1e=True)
    by_line: dict[int, set[str]] = {}
    for o in p1e:
        by_line.setdefault(o["line"], set()).add(o["rule_id"])
    assert "QMIG-R08" in by_line.get(1, set())
    assert "QMIG-R05" in by_line.get(2, set())


def test_python_isinstance_type_check_is_not_reported_but_real_ecdsa_call_is(tmp_path: Path):
    files = {
        "o__r/python/check.py": (
            "if isinstance(value, ec.ECDSA):\n"
            "if isinstance(value, (ec.ECDSA, rsa.RSAPublicKey)):\n"
            "sig = ec.ECDSA(hashes.SHA256())\n"
            "if isinstance(v, ec.ECDSA) and ec.ECDSA(hashes.SHA256()):\n"
        ),
    }
    p1e, _ = _scan(tmp_path, files, p1e=True)
    by_line: dict[int, set[str]] = {}
    for o in p1e:
        if o["file"].endswith("check.py"):
            by_line.setdefault(o["line"], set()).add(o["rule_id"])
    assert 1 not in by_line
    assert 2 not in by_line
    assert "QMIG-R10" in by_line.get(3, set())
    assert "QMIG-R10" in by_line.get(4, set())


def test_clike_constructor_declaration_is_not_reported(tmp_path: Path):
    files = {
        "o__r/java/CRAMMD5BindRequest.java": (
            "public class CRAMMD5BindRequest {\n"
            "  public CRAMMD5BindRequest(@NotNull final String authenticationID,\n"
            "  public DIGESTMD5BindRequestProperties(@NotNull final String authenticationID,\n"
            "  protected SCRAMSHA1BindRequest(\n"
            "}\n"
        ),
    }
    p1e, cbom = _scan(tmp_path / "a", files, p1e=True)
    p1d, _ = _scan(tmp_path / "b", files, p1e=False)
    assert p1e == []
    assert p1d  # P1d reports the constructor declarations
    suppressed = cbom["qmigrate_summary"]["p1e_guards"]["suppressed_occurrences"]
    assert suppressed and all("G2_clike_constructor_declaration" in s["guards"] for s in suppressed)


def test_clike_constructor_guard_keeps_method_helpers_and_same_line_calls(tmp_path: Path):
    files = {
        "o__r/java/DigestUtil.java": (
            "  private static String md5Hex(String s) {\n"
            "  MessageDigest getMD5()\n"
            "  public MD5() { digest = MessageDigest.getInstance(\"MD5\"); }\n"
            "  SECP256K1(\"1.3.132.0.10\", \"secP256k1\"),\n"
        ),
    }
    p1e, _ = _scan(tmp_path, files, p1e=True)
    by_line: dict[int, set[str]] = {}
    for o in p1e:
        if o["file"].endswith("DigestUtil.java"):
            by_line.setdefault(o["line"], set()).add(o["rule_id"])
    assert "QMIG-R05" in by_line.get(1, set())  # md5Hex helper declaration is a real helper
    assert "QMIG-R05" in by_line.get(2, set())  # getMD5() accessor declaration
    assert "QMIG-R05" in by_line.get(3, set())  # MessageDigest.getInstance("MD5") stays
    assert "QMIG-R09" in by_line.get(4, set())  # enum constant / curve registry stays


def test_class_name_literal_is_not_reported_but_algorithm_names_are(tmp_path: Path):
    files = {
        "o__r/java/ToCodeHelper.java": (
            "  names = new String[] {\"SCRAMSHA1BindRequest\", requestID + \"Request\", \"CRAMMD5BindRequest\"};\n"
        ),
        "o__r/java/AlgoNames.java": (
            "  a = \"SHA256withECDSA\";\n"
            "  b = \"SHA1withRSA\";\n"
            "  c = \"MD5withRSA\";\n"
            "  d = \"HmacSHA1\";\n"
            "  e = \"PBKDF2WithHmacSHA1\";\n"
            "  f = \"SHA384withRSA\";\n"
        ),
    }
    p1e, _ = _scan(tmp_path, files, p1e=True)
    # the class-name literals are gone; "+ \"Request\"" alone is not an algorithm token
    assert [o for o in p1e if o["file"].endswith("ToCodeHelper.java")] == []
    algo_lines = {}
    for o in p1e:
        if o["file"].endswith("AlgoNames.java"):
            algo_lines.setdefault(o["line"], set()).add(o["rule_id"])
    assert set(algo_lines) == {1, 2, 3, 4, 5, 6}


# ---------------------------------------------------------------------------
# G3 — non-crypto string identifiers / metadata guards
# ---------------------------------------------------------------------------

def test_serialization_annotations_are_not_reported(tmp_path: Path):
    files = {
        "o__r/java/WxCpFileList.java": (
            "    @SerializedName(\"md5\")\n"
            "    @JsonProperty(\"md5\")\n"
            "    @JsonField(name = \"sha1\")\n"
            "    private String md5;\n"
        ),
    }
    p1e, _ = _scan(tmp_path / "a", files, p1e=True)
    p1d, _ = _scan(tmp_path / "b", files, p1e=False)
    assert p1e == []
    assert {o["rule_id"] for o in p1d} == {"QMIG-R05", "QMIG-R04"}
    # the field declaration itself never matched, and an annotation line with a real call still matches
    files2 = {
        "o__r/java/WxCpFileList.java": (
            "    @SerializedName(\"md5\") private String key = DigestUtils.md5Hex(mchKey);\n"
        ),
    }
    p1e2, _ = _scan(tmp_path / "c", files2, p1e=True)
    assert {o["rule_id"] for o in p1e2} == {"QMIG-R05"}


def test_http_header_name_literal_is_not_reported_but_hmac_sha1_is(tmp_path: Path):
    files = {
        "o__r/java/WxPayValidator.java": (
            "    Header[] headers = response.getHeaders(\"Wechatpay-Statement-Sha1\");\n"
            "    Header h2 = response.getHeaders(\"X-Signature-Sha1\");\n"
            "    String alg = \"hmac-sha1\";\n"
        ),
    }
    p1e, _ = _scan(tmp_path, files, p1e=True)
    by_line: dict[int, set[str]] = {}
    for o in p1e:
        if o["file"].endswith("WxPayValidator.java"):
            by_line.setdefault(o["line"], set()).add(o["rule_id"])
    assert 1 not in by_line and 2 not in by_line
    assert "QMIG-R04" in by_line.get(3, set())


def test_kebab_cli_option_literal_is_not_reported_but_cipher_name_is(tmp_path: Path):
    files = {
        "o__r/java/ManageCertificates.java": (
            "    options.add(\"allow-sha1-signature-for-issuer-certificates\", true);\n"
            "    Cipher c = Cipher.getInstance(\"aes-128-cbc\");\n"
        ),
    }
    p1e, _ = _scan(tmp_path, files, p1e=True)
    by_line: dict[int, set[str]] = {}
    for o in p1e:
        if o["file"].endswith("ManageCertificates.java"):
            by_line.setdefault(o["line"], set()).add(o["rule_id"])
    assert 1 not in by_line
    assert "QMIG-R12" in by_line.get(2, set())


def test_metadata_field_getter_is_not_reported_but_md5_helpers_are(tmp_path: Path):
    files = {
        "o__r/java/WxCpMeetingServiceImpl.java": (
            "      if (image == null || image.getImageMd5() == null\n"
            "      || !image.getImageMd5().matches(\"[a-fA-F0-9]{32}\")) {\n"
            "      ossFile.setHash(stat.getContentMD5());\n"
            "      String d = MD5Hash.getMD5(source.executorSelector);\n"
            "      String k = DigestUtils.md5Hex(mchKey);\n"
        ),
        "o__r/python/oss.py": (
            "    d = get_content_md5(stat)\n"
            "    h = get_md5(blob)\n"
        ),
    }
    p1e, _ = _scan(tmp_path, files, p1e=True)
    java_lines: dict[int, set[str]] = {}
    py_lines: dict[int, set[str]] = {}
    for o in p1e:
        if o["file"].endswith("WxCpMeetingServiceImpl.java"):
            java_lines.setdefault(o["line"], set()).add(o["rule_id"])
        if o["file"].endswith("oss.py"):
            py_lines.setdefault(o["line"], set()).add(o["rule_id"])
    assert 1 not in java_lines and 2 not in java_lines and 3 not in java_lines
    assert "QMIG-R05" in java_lines.get(4, set())
    assert "QMIG-R05" in java_lines.get(5, set())
    assert 1 not in py_lines  # get_content_md5() metadata getter is suppressed
    # get_md5(blob): the whole word after the prefix is the algorithm token -> real helper call, stays
    assert "QMIG-R05" in py_lines.get(2, set())


# ---------------------------------------------------------------------------
# guard mechanics — blanking, re-matching, summary, determinism
# ---------------------------------------------------------------------------

def test_line_guards_only_mask_the_non_semantic_span(tmp_path: Path):
    """A guard fires on a line but the line still carries a real crypto call -> still reported."""
    keep = 'public CRAMMD5BindRequest(@NotNull final String id, String x) { Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding"); }'
    lits = ['"RSA/ECB/PKCS1Padding"']
    g_keep, g_nostr, g_lits, fired = scanner._apply_p1e_line_guards("x/Foo.java", keep, keep, lits)
    assert "G2_clike_constructor_declaration" in fired
    assert "CRAMMD5BindRequest" not in g_keep
    assert 'Cipher.getInstance("RSA/ECB/PKCS1Padding")' in g_keep
    assert scanner.EXTENDED_RULES_BY_ID["QMIG-R08"].matches_code_extended(g_keep, g_nostr, g_lits)


def test_literal_guard_reason_helper():
    assert scanner._p1e_literal_guard_reason('"SCRAMSHA1BindRequest"') == "G2_class_name_literal"
    assert scanner._p1e_literal_guard_reason('"Wechatpay-Statement-Sha1"') == "G3_http_header_name_literal"
    assert scanner._p1e_literal_guard_reason('"allow-sha1-signature-for-issuer-certificates"') == "G3_kebab_cli_option_literal"
    for keep in ('"SHA256withECDSA"', '"SHA1withRSA"', '"MD5withRSA"', '"HmacSHA1"', '"PBKDF2WithHmacSHA1"',
                 '"hmac-sha1"', '"aes-128-cbc"', '"RSA/ECB/PKCS1Padding"', '"SHA-1"', '"MD5"'):
        assert scanner._p1e_literal_guard_reason(keep) is None


def test_p1e_summary_is_deterministic(tmp_path: Path):
    files = {"o__r/java/A.java": "  @SerializedName(\"md5\")\n  public CRAMMD5BindRequest(\n"}
    _, cbom1 = _scan(tmp_path / "a", files, p1e=True)
    _, cbom2 = _scan(tmp_path / "b", files, p1e=True)
    assert cbom1["qmigrate_summary"]["p1e_guards"] == cbom2["qmigrate_summary"]["p1e_guards"]
    g = cbom1["qmigrate_summary"]["p1e_guards"]
    assert g["version"] == scanner.P1E_GUARDS_VERSION
    assert g["suppressed_count"] == 2
    assert set(g["suppressed_by_guard"]) == {"G3_serialization_annotation", "G2_clike_constructor_declaration"}


# ---------------------------------------------------------------------------
# committed P1e evaluation artefacts
# ---------------------------------------------------------------------------

def test_committed_p1e_results_are_internally_consistent():
    res = json.loads((P1E_DIR / "results_p1e_insample.json").read_text(encoding="utf-8"))
    s = res["deterministic_summary"]
    digest = hashlib.sha256(
        json.dumps(s, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert digest == res["deterministic_summary_sha256"]
    assert res["meta"]["scanner_sha256"] == P1E_FROZEN_SCANNER_SHA256
    assert s["scanner_sha256"] == res["meta"]["scanner_sha256"]
    assert res["meta"]["p1e_guards_version"] == scanner.P1E_GUARDS_VERSION
    assert "IN-SAMPLE" in res["meta"]["in_sample_warning"]

    ho = res["holdout_insample"]
    p = s["holdout_insample"]["precision"]
    assert p["TP_kept"] + p["FP_kept"] + p["FP_resolved"] + p["TP_lost"] == 100
    assert p["FP_resolved"] == len(p["fp_resolved_ids"])
    assert p["TP_lost"] == len(p["tp_lost_ids"])
    assert ho["precision_insample"]["after_p1e"]["precision"] == round(p["TP_kept"] / (p["TP_kept"] + p["FP_kept"]), 4)
    c = s["holdout_insample"]
    assert c["p1d_occurrences"] - c["p1e_occurrences"] == c["removed"] - c["added"]
    assert c["added"] == 0  # guards only remove
    r = s["holdout_insample"]["recall"]
    assert r["detected_after_p1e"] <= r["detected_before_p1d"] <= r["usage_sites"]
    assert r["lost_sites"] == []

    dv = s["dev_corpus"]
    assert dv["p1d_occurrences"] - dv["p1e_occurrences"] == dv["removed"] - dv["added"]
    assert dv["added"] == 0
    assert dv["precision_p1c_paired"]["TP_kept"] + dv["precision_p1c_paired"]["FP_kept"] == 62
    assert dv["precision_p1c_paired_changed_vs_p1d"] is False
    assert dv["recall"]["detected_after_p1e"] == 185

    # occurrences file matches the summary digest
    occ = json.loads((P1E_DIR / "occurrences_p1e_holdout.json").read_text(encoding="utf-8"))
    assert len(occ) == c["p1e_occurrences"]
    occ_digest = hashlib.sha256(
        json.dumps([[o["repo"], o["file"], o["line"], o["rule_id"]] for o in occ], sort_keys=True,
                   ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert occ_digest == c["occurrences_digest_p1e"]

