"""E4-P1g opt-in recall refinement (``include_p1g_guards=True``, requires P1f).

P1g sits on top of the frozen P1f scanner (``include_p1f_guards=True``).  It only ADDS
occurrence hits on existing rules (nothing is removed); every occurrence that exists only
because of P1g is recorded in the CBOM summary under ``p1g_refinement``:

  P1G1  AES-CBC ``cipher.init(Cipher.*_MODE, ...)`` after a Cipher variable was created
        from an AES/CBC transformation (literal or resolved constant) -> QMIG-R12
  P1G2  Android Keystore ``setBlockModes(...BLOCK_MODE_CBC)`` in an AES key context
        (KEY_ALGORITHM_AES / KeyGenerator.getInstance("AES") nearby) -> QMIG-R12
  P1G3  Python ``isinstance(x, ec.SECP256R1)`` curve type check (masked by the P1e
        isinstance type guard) restored -> QMIG-R02
  P1G4  ``<md5var>.update(...)`` calls whose variable name carries md5 -> QMIG-R05
  P1G5  JWK curve identifier ``"crv": "P-256"`` (escaped or plain quotes) -> QMIG-R02
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from src import scanner

REPO_ROOT = Path(__file__).resolve().parents[2]
V4_DIR = REPO_ROOT / "exp" / "public_eval_20261231" / "p1g_holdout_v4"


def _scan(tmp_path: Path, files: dict[str, str], *, p1f: bool = True, p1g: bool = True) -> tuple[list[dict], dict]:
    """Stage files under tmp_path/fx/legacy_code/ and run the extended scanner."""
    fx = tmp_path / "fx"
    for rel, text in files.items():
        p = fx / "legacy_code" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    cbom = scanner.scan_fixtures(
        fx,
        application_name="p1g-test",
        include_extended_languages=True,
        include_extended_rules=True,
        include_p1e_guards=True,
        include_p1f_guards=p1f,
        include_p1g_guards=p1g,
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


def _lines_of(occs: list[dict], file_suffix: str) -> dict[int, set[str]]:
    lines: dict[int, set[str]] = {}
    for o in occs:
        if o["file"].endswith(file_suffix):
            lines.setdefault(o["line"], set()).add(o["rule_id"])
    return lines


# ---------------------------------------------------------------------------
# flag contract / version
# ---------------------------------------------------------------------------

def test_p1g_requires_p1f_guards(tmp_path: Path):
    fx = tmp_path / "fx"
    (fx / "legacy_code").mkdir(parents=True)
    with pytest.raises(ValueError):
        scanner.scan_fixtures(fx, include_extended_rules=True, include_p1e_guards=True, include_p1g_guards=True)
    with pytest.raises(ValueError):
        scanner.scan_fixtures(fx, include_extended_rules=True, include_p1g_guards=True)
    with pytest.raises(ValueError):
        scanner.scan_fixtures(fx, include_p1g_guards=True)


def test_p1g_pattern_ids_are_unique_and_versioned():
    assert len(scanner.P1G_PATTERN_IDS) == len(set(scanner.P1G_PATTERN_IDS)) == 5
    assert scanner.P1G_VERSION == "e4-p1g-v1"


def test_p1f_mode_has_no_p1g_summary_and_p1g_is_additive(tmp_path: Path):
    files = {
        "o__r/java/Hash.java": (
            "class Hash {\n"
            "    void f(byte[] data) {\n"
            "        MessageDigest md5 = MessageDigest.getInstance(\"MD5\");\n"
            "        md5.update(data);\n"
            "    }\n"
            "}\n"
        ),
        "o__r/python/curve.py": (
            "from cryptography.hazmat.primitives.asymmetric import ec\n"
            "def name(curve):\n"
            "    if isinstance(curve, ec.SECP256R1):\n"
            "        return \"P-256\"\n"
        ),
    }
    p1f, cbom_p1f = _scan(tmp_path / "a", files, p1g=False)
    p1g, cbom_p1g = _scan(tmp_path / "b", files, p1g=True)
    assert "p1g_refinement" not in cbom_p1f["qmigrate_summary"]
    # P1g only adds: every P1f occurrence is still present at the same (file, line, rule)
    base = {(o["file"], o["line"], o["rule_id"]) for o in p1f}
    assert base <= {(o["file"], o["line"], o["rule_id"]) for o in p1g}
    ref = cbom_p1g["qmigrate_summary"]["p1g_refinement"]
    assert ref["version"] == scanner.P1G_VERSION
    assert ref["added_count"] == len(ref["added_occurrences"]) == 2
    assert ref["added_by_pattern"] == {"P1G3_python_isinstance_secp256r1": 1, "P1G4_md5_update_call": 1}
    # P1e/P1f summaries are still present
    assert "p1e_guards" in cbom_p1g["qmigrate_summary"]
    assert "p1f_guards" in cbom_p1g["qmigrate_summary"]


def test_default_and_p1f_rules_are_untouched():
    assert len(scanner.RULES) == 11
    assert len(scanner.EXTENDED_RULES) == 12
    assert scanner.P1F_GUARDS_VERSION == "e4-p1f-v1"
    assert scanner.P1E_GUARDS_VERSION == "e4-p1e-v1"


# ---------------------------------------------------------------------------
# P1G1 — AES-CBC cipher.init
# ---------------------------------------------------------------------------

def test_aes_cbc_cipher_init_literal_transformation_is_reported(tmp_path: Path):
    files = {
        "o__r/java/TDKey.java": (
            "class TDKey {\n"
            "    void encrypt(SecretKey sk, byte[] plain) throws Exception {\n"
            "        Cipher cipher = Cipher.getInstance(\"AES/CBC/PKCS7Padding\");\n"
            "        cipher.init(Cipher.ENCRYPT_MODE, sk);\n"
            "        cipher.doFinal(plain);\n"
            "    }\n"
            "}\n"
        ),
    }
    off, _ = _scan(tmp_path / "a", files, p1g=False)
    on, cbom = _scan(tmp_path / "b", files, p1g=True)
    lines_off = _lines_of(off, "TDKey.java")
    lines_on = _lines_of(on, "TDKey.java")
    assert "QMIG-R12" in lines_off.get(3, set())  # getInstance literal was already reported by P1f
    assert "QMIG-R12" not in lines_off.get(4, set())
    assert "QMIG-R12" in lines_on.get(3, set())
    assert "QMIG-R12" in lines_on.get(4, set())
    assert "QMIG-R12" not in lines_off.get(4, set())
    ref = cbom["qmigrate_summary"]["p1g_refinement"]
    assert [x["pattern"] for x in ref["added_occurrences"]] == ["P1G1_aes_cbc_cipher_init"]


def test_aes_cbc_cipher_init_resolved_constant_transformation_is_reported(tmp_path: Path):
    files = {
        "o__r/java/CryptoUtils.java": (
            "public final class CryptoUtils {\n"
            "    public static final String AES_CBC_PKCS5 = \"AES/CBC/PKCS5Padding\";\n"
            "    public static String encrypt(String secretKey, IvParameterSpec iv, String data) {\n"
            "        Cipher cipher = Cipher.getInstance(AES_CBC_PKCS5);\n"
            "        cipher.init(Cipher.ENCRYPT_MODE, getSecretKey(secretKey, AES), iv);\n"
            "        return null;\n"
            "    }\n"
            "}\n"
        ),
    }
    on, _ = _scan(tmp_path, files, p1g=True)
    lines = _lines_of(on, "CryptoUtils.java")
    assert "QMIG-R12" in lines.get(5, set())


def test_aes_cbc_cipher_init_guard_does_not_fire_for_gcm_or_rsa(tmp_path: Path):
    files = {
        "o__r/java/Other.java": (
            "class Other {\n"
            "    void gcm(SecretKey sk) throws Exception {\n"
            "        Cipher gcm = Cipher.getInstance(\"AES/GCM/NoPadding\");\n"
            "        gcm.init(Cipher.ENCRYPT_MODE, sk);\n"
            "        Cipher rsa = Cipher.getInstance(\"RSA/ECB/PKCS1Padding\");\n"
            "        rsa.init(Cipher.DECRYPT_MODE, privateKey);\n"
            "    }\n"
            "}\n"
        ),
    }
    on, cbom = _scan(tmp_path, files, p1g=True)
    lines = _lines_of(on, "Other.java")
    assert 4 not in lines  # AES-GCM init is not AES-CBC
    assert "QMIG-R08" in lines.get(6, set())  # the P1f RSA init context is unchanged
    assert "QMIG-R12" not in lines.get(6, set())
    assert cbom["qmigrate_summary"]["p1g_refinement"]["added_count"] == 0


def test_aes_cbc_cipher_init_stops_at_reassignment(tmp_path: Path):
    files = {
        "o__r/java/Reassign.java": (
            "class Reassign {\n"
            "    void f() throws Exception {\n"
            "        Cipher cipher = Cipher.getInstance(\"AES/CBC/PKCS5Padding\");\n"
            "        cipher = other.init();\n"
            "        cipher.init(Cipher.ENCRYPT_MODE, sk);\n"
            "    }\n"
            "}\n"
        ),
    }
    on, cbom = _scan(tmp_path, files, p1g=True)
    lines = _lines_of(on, "Reassign.java")
    assert "QMIG-R12" not in lines.get(5, set())
    assert cbom["qmigrate_summary"]["p1g_refinement"]["added_count"] == 0


# ---------------------------------------------------------------------------
# P1G2 — setBlockModes(BLOCK_MODE_CBC) in AES key context
# ---------------------------------------------------------------------------

def test_set_block_modes_cbc_in_aes_key_context_is_reported(tmp_path: Path):
    files = {
        "o__r/java/TDKey.java": (
            "class TDKey {\n"
            "    void checkKey() throws Exception {\n"
            "        KeyGenerator kg = KeyGenerator.getInstance( KeyProperties.KEY_ALGORITHM_AES, \"AndroidKeyStore\" );\n"
            "        kg.init( new KeyGenParameterSpec.Builder( ALIAS, KeyProperties.PURPOSE_ENCRYPT )\n"
            "            .setBlockModes( KeyProperties.BLOCK_MODE_CBC )\n"
            "            .setEncryptionPaddings( KeyProperties.ENCRYPTION_PADDING_PKCS7 )\n"
            "            .build() );\n"
            "    }\n"
            "}\n"
        ),
    }
    on, cbom = _scan(tmp_path, files, p1g=True)
    lines = _lines_of(on, "TDKey.java")
    assert "QMIG-R12" in lines.get(5, set())
    ref = cbom["qmigrate_summary"]["p1g_refinement"]
    assert [x["pattern"] for x in ref["added_occurrences"]] == ["P1G2_aes_setblockmodes_cbc"]


def test_set_block_modes_cbc_without_aes_context_is_not_reported(tmp_path: Path):
    files = {
        "o__r/java/NoAes.java": (
            "class NoAes {\n"
            "    void checkKey() throws Exception {\n"
            "        KeyGenerator kg = KeyGenerator.getInstance( KeyProperties.KEY_ALGORITHM_HMAC_SHA256 );\n"
            "        kg.init( new KeyGenParameterSpec.Builder( ALIAS, KeyProperties.PURPOSE_SIGN )\n"
            "            .setBlockModes( KeyProperties.BLOCK_MODE_CBC )\n"
            "            .build() );\n"
            "    }\n"
            "}\n"
        ),
        "o__r/java/GcmOnly.java": (
            "class GcmOnly {\n"
            "    void checkKey() throws Exception {\n"
            "        KeyGenerator kg = KeyGenerator.getInstance( KeyProperties.KEY_ALGORITHM_AES );\n"
            "        kg.init( new KeyGenParameterSpec.Builder( ALIAS, KeyProperties.PURPOSE_ENCRYPT )\n"
            "            .setBlockModes( KeyProperties.BLOCK_MODE_GCM )\n"
            "            .build() );\n"
            "    }\n"
            "}\n"
        ),
    }
    on, cbom = _scan(tmp_path, files, p1g=True)
    assert _lines_of(on, "NoAes.java").get(5) is None
    assert _lines_of(on, "GcmOnly.java").get(5) is None
    assert cbom["qmigrate_summary"]["p1g_refinement"]["added_count"] == 0


# ---------------------------------------------------------------------------
# P1G3 — Python isinstance(..., ec.SECP256R1)
# ---------------------------------------------------------------------------

def test_python_isinstance_secp256r1_is_restored(tmp_path: Path):
    files = {
        "o__r/python/crypto.py": (
            "from cryptography.hazmat.primitives.asymmetric import ec\n"
            "def cose_curve_from_ec(curve):\n"
            "    if isinstance(curve, ec.SECP256R1):\n"
            "        return (\"P-256\", P256)\n"
            "    elif isinstance(curve, ec.SECP384R1):\n"
            "        return (\"P-384\", P384)\n"
            "    if isinstance(key.curve, ec.SECP256R1):\n"
            "        return \"ES256\"\n"
            "    if isinstance(curve, (ec.SECP256R1, ec.SECP384R1)):\n"
            "        return \"P-256\"\n"
        ),
    }
    off, _ = _scan(tmp_path / "a", files, p1g=False)
    on, cbom = _scan(tmp_path / "b", files, p1g=True)
    off_lines = _lines_of(off, "crypto.py")
    on_lines = _lines_of(on, "crypto.py")
    # P1f/P1e masked the isinstance type argument -> not reported before P1g
    for ln in (3, 7, 9):
        assert "QMIG-R02" not in off_lines.get(ln, set())
        assert "QMIG-R02" in on_lines.get(ln, set()), ln
    # SECP384R1 type check stays out of the P-256 rule
    assert "QMIG-R02" not in on_lines.get(5, set())
    ref = cbom["qmigrate_summary"]["p1g_refinement"]
    assert ref["added_by_pattern"] == {"P1G3_python_isinstance_secp256r1": 3}


def test_python_isinstance_non_curve_types_are_not_added(tmp_path: Path):
    files = {
        "o__r/python/util.py": (
            "def f(x):\n"
            "    if isinstance(x, str):\n"
            "        return x\n"
            "    return SECP256R1Helper(x)\n"
        ),
    }
    on, cbom = _scan(tmp_path, files, p1g=True)
    assert _lines_of(on, "util.py").get(2) is None
    # a bare type-name-like identifier outside isinstance is not a P1G3 hit
    patterns = [a["pattern"] for a in cbom["qmigrate_summary"]["p1g_refinement"]["added_occurrences"]]
    assert patterns == []


# ---------------------------------------------------------------------------
# P1G4 — md5.update(...)
# ---------------------------------------------------------------------------

def test_md5_update_variable_call_is_reported(tmp_path: Path):
    files = {
        "o__r/java/StringUtils.java": (
            "class StringUtils {\n"
            "    public static String hashChars(String string) {\n"
            "        final MessageDigest md5 = MessageDigest.getInstance(\"MD5\");\n"
            "        md5.update(string.getBytes(StandardCharsets.UTF_8));\n"
            "        return HexFormat.of().formatHex(md5.digest());\n"
            "    }\n"
            "}\n"
        ),
    }
    off, _ = _scan(tmp_path / "a", files, p1g=False)
    on, cbom = _scan(tmp_path / "b", files, p1g=True)
    assert "QMIG-R05" not in _lines_of(off, "StringUtils.java").get(4, set())
    on_lines = _lines_of(on, "StringUtils.java")
    assert "QMIG-R05" in on_lines.get(4, set())
    assert "QMIG-R05" in on_lines.get(5, set())  # md5.digest() stays from P1f
    ref = cbom["qmigrate_summary"]["p1g_refinement"]
    assert [x["pattern"] for x in ref["added_occurrences"]] == ["P1G4_md5_update_call"]


def test_md5_update_does_not_fire_on_other_update_calls(tmp_path: Path):
    files = {
        "o__r/python/other.py": (
            "items.update(more)\n"
            "hasher.update(data)\n"
            "sha1.update(buffer)\n"
        ),
    }
    on, cbom = _scan(tmp_path, files, p1g=True)
    assert cbom["qmigrate_summary"]["p1g_refinement"]["added_count"] == 0
    assert _lines_of(on, "other.py").get(1) is None


# ---------------------------------------------------------------------------
# P1G5 — JWK crv P-256 identifier
# ---------------------------------------------------------------------------

def test_jwk_crv_p256_identifier_is_reported(tmp_path: Path):
    files = {
        "o__r/java/StoredSigningKeyDataService.java": (
            "class StoredSigningKeyDataService {\n"
            "    private static String toJwk(String kid) {\n"
            "        return \"{\\\"kid\\\":\\\"\" + kid + \"\\\",\\\"kty\\\":\\\"EC\\\",\\\"crv\\\":\\\"P-256\\\",\\\"x\\\":\\\"\" + x + \"\\\"}\";\n"
            "    }\n"
            "}\n"
        ),
        "o__r/python/jwk.py": (
            "def to_jwk(x):\n"
            "    return {\"kty\": \"EC\", \"crv\": \"P-256\", \"x\": x}\n"
        ),
    }
    on, cbom = _scan(tmp_path, files, p1g=True)
    assert "QMIG-R02" in _lines_of(on, "StoredSigningKeyDataService.java").get(3, set())
    # the plain Python dict literal "P-256" was already reported by P1f's literal pattern
    assert "QMIG-R02" in _lines_of(on, "jwk.py").get(2, set())
    ref = cbom["qmigrate_summary"]["p1g_refinement"]
    assert ref["added_by_pattern"] == {"P1G5_jwk_crv_p256": 1}
    assert ref["added_occurrences"][0]["file"].endswith("StoredSigningKeyDataService.java")


def test_jwk_crv_other_curve_and_comment_are_not_reported(tmp_path: Path):
    files = {
        "o__r/python/jwk.py": (
            "# \"crv\": \"P-256\"\n"
            "def to_jwk(x):\n"
            "    return {\"kty\": \"EC\", \"crv\": \"P-384\", \"x\": x}\n"
        ),
        "o__r/java/Jwk.java": (
            "class Jwk {\n"
            "    // \"crv\":\"P-256\"\n"
            "    String s = \"{\\\"crv\\\":\\\"P-384\\\"}\";\n"
            "}\n"
        ),
    }
    on, cbom = _scan(tmp_path, files, p1g=True)
    assert cbom["qmigrate_summary"]["p1g_refinement"]["added_count"] == 0
    assert "QMIG-R02" not in _lines_of(on, "jwk.py").get(3, set())
    assert "QMIG-R02" not in _lines_of(on, "Jwk.java").get(3, set())


# ---------------------------------------------------------------------------
# summary determinism / committed manifest consistency
# ---------------------------------------------------------------------------

def test_p1g_summary_is_deterministic(tmp_path: Path):
    files = {"o__r/python/c.py": "isinstance(curve, ec.SECP256R1)\nmd5.update(data)\n"}
    _, cbom1 = _scan(tmp_path / "a", files, p1g=True)
    _, cbom2 = _scan(tmp_path / "b", files, p1g=True)
    assert cbom1["qmigrate_summary"]["p1g_refinement"] == cbom2["qmigrate_summary"]["p1g_refinement"]
    assert cbom1["qmigrate_summary"]["p1g_refinement"]["version"] == scanner.P1G_VERSION


def test_p1g_holdout_v4_manifest_matches_frozen_scanner():
    import hashlib

    manifest = json.loads((V4_DIR / "manifest.json").read_text(encoding="utf-8"))
    sha = hashlib.sha256((REPO_ROOT / "poc" / "src" / "scanner.py").read_bytes()).hexdigest()
    assert manifest["rule_freeze"]["scanner_sha256"] == sha
    assert manifest["rule_freeze"]["p1g_version"] == scanner.P1G_VERSION
    assert manifest["rule_freeze"]["frozen_before_collection"] is True
    # 108 previously used repositories are excluded (P1 20 + P1b 20 + P1c 20 + P1d 16 + v2 16 + v3 16)
    assert len(manifest["excluded_full_names_108"]) == 108
    sel = manifest["selected"]["python"] + manifest["selected"]["java"]
    assert len(sel) == 20 and len(set(sel)) == 20
    all_excluded = set(manifest["excluded_full_names_108"])
    excluded_owners = set(manifest["excluded_owners_108"])
    for name in sel:
        assert name not in all_excluded
        assert name.split("/", 1)[0].lower() not in excluded_owners
    # every selected repository has a pinned 40-hex commit SHA
    for name in sel:
        assert len(manifest["pinned_commits"][name]["commit_sha"]) == 40
