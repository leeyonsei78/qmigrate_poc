"""Stage 1 — CBOM scanner for legacy crypto assets (offline, fixture-driven).

Scans legacy source code, configuration files, DB schema/records and PEM
certificates to detect quantum-vulnerable and classically deprecated
cryptography, then emits a CycloneDX-1.6-flavoured CBOM (``cbom.json``).

Detection is deterministic and rule-based so the PoC can measure extraction
accuracy against ``fixtures/ground_truth.json``.
"""
from __future__ import annotations

import bisect
import datetime as dt
import io
import json
import re
import tokenize
import uuid
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

SCANNER_VERSION = "0.2.0"

INCLUDE_DIRS = ("legacy_code", "config", "db", "certs")
SKIP_FILES = {"generate_fixtures.py", "ground_truth.json", "README.md"}


@dataclass(frozen=True)
class Rule:
    rule_id: str
    algorithm: str
    primitive: str
    parameter_set: str
    category: str  # asymmetric | symmetric | hash | tls
    quantum_vulnerable: bool
    classical_status: str  # quantum-vulnerable | deprecated | broken
    classical_security_level: int
    nist_quantum_security_level: int
    crypto_functions: tuple[str, ...]
    reason: str
    recommended_replacement: str
    code_patterns: tuple[str, ...] = ()
    token_patterns: tuple[str, ...] = ()
    # E4-P1d: patterns matched against an ENTIRE string literal (quotes included) rather than a
    # line, so a quoted word inside a longer message (e.g. an error text naming "rsa") cannot fire.
    literal_patterns: tuple[str, ...] = ()

    def matches_code(self, line: str) -> bool:
        return any(re.search(p, line) for p in self.code_patterns)

    def matches_code_extended(
        self, line_keep_strings: str, line_no_strings: str, literals: tuple[str, ...] | list[str] = ()
    ) -> bool:
        """Extended mode: ``literal_patterns`` are matched against whole string literals found on
        the line (file-name / path-shaped literals are skipped), patterns containing quote
        characters match the line with comments/docstrings masked, and all other patterns match
        the variant whose string-literal contents are blanked, so they cannot fire on words
        inside messages."""
        for p in self.literal_patterns:
            for lit in literals:
                if _looks_like_file_reference(lit):
                    continue
                if re.fullmatch(p, lit):
                    return True
        for p in self.code_patterns:
            target = line_keep_strings if ('"' in p or "'" in p) else line_no_strings
            if re.search(p, target):
                return True
        return False

    def matches_token(self, line: str) -> bool:
        return any(re.search(p, line) for p in self.token_patterns)


RULES: tuple[Rule, ...] = (
    Rule(
        rule_id="QMIG-R01",
        algorithm="RSA-2048",
        primitive="pke",
        parameter_set="2048-bit",
        category="asymmetric",
        quantum_vulnerable=True,
        classical_status="quantum-vulnerable",
        classical_security_level=112,
        nist_quantum_security_level=0,
        crypto_functions=("keyencipher", "decrypt", "sign", "verify"),
        reason="Shor's algorithm breaks RSA; ciphertext/wrapped DEKs harvested today are HNDL-exposed.",
        recommended_replacement="ML-KEM-768 (key encapsulation) / ML-DSA-65 (signature); hybrid X25519+ML-KEM-768 during transition",
        code_patterns=(r"key_size\s*=\s*2048\b",),
        token_patterns=(r"RSA-2048",),
    ),
    Rule(
        rule_id="QMIG-R02",
        algorithm="ECDSA-P256",
        primitive="signature",
        parameter_set="P-256 (secp256r1)",
        category="asymmetric",
        quantum_vulnerable=True,
        classical_status="quantum-vulnerable",
        classical_security_level=128,
        nist_quantum_security_level=0,
        crypto_functions=("sign", "verify"),
        reason="Shor's algorithm breaks the elliptic-curve discrete logarithm on P-256.",
        recommended_replacement="ML-DSA-65; hybrid ECDSA-P256+ML-DSA-65 during transition",
        code_patterns=(r"SECP256R1|secp256r1|ec\.SECP256R1\(",),
        token_patterns=(r"ECDSA-P256",),
    ),
    Rule(
        rule_id="QMIG-R03",
        algorithm="AES-128-CBC",
        primitive="block-cipher",
        parameter_set="128-bit key / CBC mode",
        category="symmetric",
        quantum_vulnerable=False,
        classical_status="deprecated",
        classical_security_level=128,
        nist_quantum_security_level=1,
        crypto_functions=("encrypt", "decrypt"),
        reason="CBC without AEAD is padding-oracle prone and 128-bit keys give only ~64-bit quantum margin (Grover).",
        recommended_replacement="AES-256-GCM (AEAD)",
        code_patterns=(r"modes\.CBC\(",),
        token_patterns=(r"AES-128-CBC",),
    ),
    Rule(
        rule_id="QMIG-R04",
        algorithm="SHA-1",
        primitive="hash",
        parameter_set="160-bit",
        category="hash",
        quantum_vulnerable=False,
        classical_status="broken",
        classical_security_level=0,
        nist_quantum_security_level=0,
        crypto_functions=("digest",),
        reason="Practical collision attacks exist (SHAttered); must not be used for signatures or integrity.",
        recommended_replacement="SHA-256 or stronger (SHA-384 for long-lived signatures)",
        code_patterns=(
            r"hashlib\.sha1\(",
            r"hashes\.SHA1\(",
            r'MessageDigest\.getInstance\s*\(\s*"SHA-1"\s*\)',
        ),
        token_patterns=(r"SHA-?1\b|SHA1withRSA",),
    ),
    Rule(
        rule_id="QMIG-R05",
        algorithm="MD5",
        primitive="hash",
        parameter_set="128-bit",
        category="hash",
        quantum_vulnerable=False,
        classical_status="broken",
        classical_security_level=0,
        nist_quantum_security_level=0,
        crypto_functions=("digest",),
        reason="Collision attacks are trivial; unsuitable for integrity or audit fingerprints.",
        recommended_replacement="SHA-256 or stronger",
        code_patterns=(r"hashlib\.md5\(",),
        token_patterns=(r"\bMD5\b",),
    ),
    Rule(
        rule_id="QMIG-R06",
        algorithm="TLS-ECDHE-RSA-AES128-CBC-SHA",
        primitive="other",
        parameter_set="TLS 1.2 cipher suite",
        category="tls",
        quantum_vulnerable=True,
        classical_status="quantum-vulnerable",
        classical_security_level=112,
        nist_quantum_security_level=0,
        crypto_functions=("key-agree", "encrypt", "decrypt"),
        reason="ECDHE/RSA key exchange falls to Shor; AES-128-CBC and SHA-1 are deprecated.",
        recommended_replacement="TLS 1.3 with hybrid X25519MLKEM768 key exchange",
        token_patterns=(r"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA\b",),
    ),
    Rule(
        rule_id="QMIG-R07",
        algorithm="TLS-RSA-AES128-CBC-SHA256",
        primitive="other",
        parameter_set="TLS 1.2 cipher suite",
        category="tls",
        quantum_vulnerable=True,
        classical_status="quantum-vulnerable",
        classical_security_level=112,
        nist_quantum_security_level=0,
        crypto_functions=("keyencipher", "encrypt", "decrypt"),
        reason="Static RSA key exchange falls to Shor and has no forward secrecy; CBC is deprecated.",
        recommended_replacement="TLS 1.3 with hybrid X25519MLKEM768 key exchange",
        token_patterns=(r"TLS_RSA_WITH_AES_128_CBC_SHA256\b",),
    ),
    Rule(
        rule_id="QMIG-R08",
        algorithm="RSA (legacy API)",
        primitive="pke",
        parameter_set="provider/API default",
        category="asymmetric",
        quantum_vulnerable=True,
        classical_status="quantum-vulnerable",
        classical_security_level=112,
        nist_quantum_security_level=0,
        crypto_functions=("keyencipher", "decrypt", "sign", "verify"),
        reason="Legacy Java/.NET RSA APIs expose RSA key transport or direct encryption to Shor's algorithm.",
        recommended_replacement="ML-KEM-768 / hybrid X25519+ML-KEM-768 for key encapsulation",
        code_patterns=(
            r'Cipher\.getInstance\s*\(\s*"RSA/ECB/[^"]+"',
            r"\bRSACryptoServiceProvider\b",
        ),
    ),
    Rule(
        rule_id="QMIG-R09",
        algorithm="EC (legacy API)",
        primitive="key-agreement",
        parameter_set="provider/API default",
        category="asymmetric",
        quantum_vulnerable=True,
        classical_status="quantum-vulnerable",
        classical_security_level=128,
        nist_quantum_security_level=0,
        crypto_functions=("key-agree", "sign", "verify"),
        reason="Generic Java/.NET elliptic-curve key generation is vulnerable to Shor's algorithm.",
        recommended_replacement="ML-KEM-768; hybrid X25519+ML-KEM-768 during transition",
        code_patterns=(
            r'KeyPairGenerator\.getInstance\s*\(\s*"EC"\s*\)',
            r"\bECDsa\.Create\s*\(",
        ),
    ),
    Rule(
        rule_id="QMIG-R10",
        algorithm="ECDSA (legacy API)",
        primitive="signature",
        parameter_set="provider/API default",
        category="asymmetric",
        quantum_vulnerable=True,
        classical_status="quantum-vulnerable",
        classical_security_level=128,
        nist_quantum_security_level=0,
        crypto_functions=("sign", "verify"),
        reason="ECDSA signatures are broken by a sufficiently capable quantum computer.",
        recommended_replacement="ML-DSA-65; hybrid ECDSA-P256+ML-DSA-65 during transition",
        code_patterns=(r'Signature\.getInstance\s*\(\s*"SHA256withECDSA"\s*\)',),
    ),
    Rule(
        rule_id="QMIG-R11",
        algorithm="AESManaged (.NET)",
        primitive="block-cipher",
        parameter_set="provider/API default",
        category="symmetric",
        quantum_vulnerable=False,
        classical_status="deprecated",
        classical_security_level=128,
        nist_quantum_security_level=1,
        crypto_functions=("encrypt", "decrypt"),
        reason="AesManaged is a legacy .NET API and does not by itself guarantee an authenticated modern mode.",
        recommended_replacement="AES-256-GCM (AEAD) through the platform-approved provider",
        code_patterns=(r"\bAesManaged\b",),
    ),
)

RULES_BY_ID = {r.rule_id: r for r in RULES}


# ---------------------------------------------------------------------------
# Extended rules (E4-P1b, opt-in via scan_fixtures(..., include_extended_rules=True))
# ---------------------------------------------------------------------------
# The default RULES tuple above is left byte-for-byte unchanged so the original
# fixture CBOM and the 63-test baseline are unaffected.  With
# ``include_extended_rules=True`` the scanner uses ``EXTENDED_RULES``:
#   * broadened/tightened code patterns for the existing rule IDs
#     (R01, R02, R04, R05, R08, R09, R10);
#   * one new rule ID, QMIG-R12, for AES-CBC as written in JCA
#     transformation strings / mode constants (R03 stays Python-only
#     ``modes.CBC(`` and is labelled AES-128-CBC);
#   * comment / Javadoc / docstring masking on code files before matching;
#     patterns containing quote characters run against text whose comments and
#     docstrings are blanked (string literals kept, because algorithm names are
#     usually passed as strings), while all other patterns run against a variant
#     whose string-literal contents are also blanked so identifiers/APIs cannot
#     fire on words hidden inside messages or base64 blobs.


def _ext(rule_id: str, **changes: Any) -> Rule:
    """Derive an extended-mode Rule from a base rule (same metadata/ID)."""
    return replace(RULES_BY_ID[rule_id], **changes)


# ---------------------------------------------------------------------------
# E4-P1d refinement (third extended rule set, still opt-in)
# ---------------------------------------------------------------------------
# Every change below is grounded in the E4-P1c validation error analysis
# (exp/public_eval_20261231/p1d_rules/error_analysis_p1c.json):
#   precision (FP -> removed)
#     * quoted-token patterns now match an ENTIRE string literal
#       (``literal_patterns``) instead of any quoted substring of a line, so a
#       quoted word inside an error message cannot fire (P1c FP S003);
#     * literals that look like file names / paths (known extension, backslash)
#       are skipped, so test-vector file names such as
#       "wycheproof/ecdsa_secp256r1_sha256_p1363_test61.json" cannot fire
#       (P1c FP: 28 sampled, 409 occurrences in total);
#     * test code paths/dirs are skipped in extended mode
#       (jwcrypto/tests.py, besu src/test-support, testFixtures, testfuzz ...):
#       P1c FP 6 sampled (test code), 95 occurrences in total.
#   recall (FN -> recovered)
#     * R10: bare ECDSA enum constants, ECDSA_* constants, quoted "ECDSA" /
#       "<digest>_ecdsa" / "ecdsa_sign" / "WITHPLAIN-ECDSA" tokens, and
#       getInstance(...ECDSA...) constant-indirected calls cross-class (R050,
#       R063); R02: static call on the SECP256R1 class (SECP256R1.isNativeAvailable());
#     * R04: HmacSHA1 identifier, bare sha1(...) helper call, the JDK "SHA"
#       alias of SHA-1, and the id-sha1 OID 1.3.14.3.2.26;
#     * R05: md5-named helper calls (md5Hex(...));
#     * R08: RSA_PKCS1_* constants (RSA_PKCS1_SHA1) and the rsaEncryption OID
#       1.2.840.113549.1.1.1.

_FILE_EXTENSIONS = frozenset(
    """
    json pem der crt cer p12 pfx jks keystore txt xml html htm yml yaml properties ini cfg conf toml
    java kt kts groovy gradle scala py pyc pyi js mjs cjs ts tsx jsx md rst csv tsv sql sig key pub
    class jar war ear zip gz tgz tar bz2 xz bin dat so dll dylib exe cs go rs c h cc cpp hpp rb php
    sh bash bat ps1 cmd lock log bak tmp out patch diff jsonl ndjson pb proto avro parquet
    """.split()
)


def _looks_like_file_reference(literal_text: str) -> bool:
    """True when a quoted literal looks like a file name / path / CLI option, not an algorithm name.

    P1c false positives were Wycheproof test-vector file names such as
    "wycheproof/ecdsa_secp256r1_sha256_p1363_test61.json" and the CLI option
    "--Xsecp256k1-native-enabled".  Algorithm names that contain a slash
    ("RSA/ECB/PKCS1Padding", xmldsig URIs) have no file extension and are kept.
    """
    inner = literal_text[1:-1] if len(literal_text) >= 2 else literal_text
    if not inner:
        return False
    if inner.startswith("-"):
        return True
    if "\\" in inner:
        return True
    last = inner.rsplit("/", 1)[-1]
    if "." in last:
        ext = last.rsplit(".", 1)[1].lower()
        if ext in _FILE_EXTENSIONS:
            return True
    return False


_EXT_R02 = _ext(
    "QMIG-R02",
    code_patterns=(
        r"\bec\.SECP256R1\b",
        r"\bSECP256R1\s*\(",
        r"(?<![A-Za-z0-9])secp256r1(?![A-Za-z0-9])",
        r"\bprime256v1\b",
        # E4-P1d: static call on the SECP256R1 class (besu SECP256R1.isNativeAvailable())
        r"\bSECP256R1\s*\.\s*[A-Za-z_]\w*\s*\(",
    ),
    literal_patterns=(
        r'["\'][^"\'\s]{0,60}?secp256r1[^"\'\s]{0,60}?["\']',
        r"[\"'](?:NIST[ _])?P-256[\"']",
    ),
)

_EXT_R04 = _ext(
    "QMIG-R04",
    code_patterns=(
        # E4-P1c: hashlib.sha1 as a call OR as a reference (e.g. hmac.new(..., hashlib.sha1))
        r"\bhashlib\.sha1\b",
        r"\bhashes\.SHA1\s*\(",
        r"\bSHA1\s*\.\s*new\s*\(",
        r"\bSHA1Digest\s*\(",
        r"MessageDigest\.getInstance\s*\(\s*[\"']SHA-?1[\"']",
        r"\b(?:idSHA1|id_sha1|id_hmacWithSHA1|id_dsa_with_sha1|dsaWithSHA1|ecdsa_with_SHA1|dsa_with_sha1)\b",
        r"\b(?:SHA1withRSA|HMACSHA1|PBKDF2WITHHMACSHA1)\b",
        r"CryptoHashAlgorithm\.(?:sha1|SHA1)\b",
        r"[(,]\s*SHA1\s*[,)]",
        r"\bnew\s+SHA1\s*\(",
        # E4-P1c additions
        r"\b[A-Z][A-Za-z0-9_]*\s*\.\s*SHA1\b(?!\s*\()",  # Java enum/constant: DigestMethod.SHA1
        r"(?i)\bPBEWithSHA(?![-_]?\d)[A-Za-z0-9_-]*",  # PKCS#12 PBEWithSHA[And...] (SHA-1, no SHA1 token)
        r"\bchecksumSHA1\s*\(",  # AWS S3 SDK checksum API
        # E4-P1d additions (P1c FN)
        r"\bHmacSHA1\b",  # new PBKDF2Core.HmacSHA1()
        r"MessageDigest\.getInstance\s*\(\s*[\"']SHA[\"']",  # JDK alias "SHA" of SHA-1
        r"\bsha1\s*\(",  # bare / static-imported sha1(...) helper call (milo DigestUtil.sha1)
    ),
    literal_patterns=(
        # quoted algorithm-name token; E4-P1c: exclude header/manifest/extension-shaped identifiers
        r'(?i)["\'](?!(?:\.(?:[A-Za-z0-9]{1,8})|midlet|manifest|header|x-ms|content))[^"\'\s]{0,60}?sha-?1(?!prng)[^"\'\s]{0,60}?["\']',
        r'(?i)["\'][^"\'\s]{0,80}?pbewithsha(?![-_]?\d)[^"\'\s]{0,80}?["\']',
        # E4-P1d: id-sha1 OID map entry '1.3.14.3.2.26'
        r"[\"']1\.3\.14\.3\.2\.26[\"']",
    ),
)

_EXT_R05 = _ext(
    "QMIG-R05",
    code_patterns=(
        # E4-P1c: call OR reference (from hashlib import md5 is handled file-level in _code_context_hits)
        r"\bhashlib\.md5\b",
        r"\bhashes\.MD5\s*\(",
        r"\bMD5\s*\.\s*new\s*\(",
        r"\bMD5Digest\s*\(",
        r"MessageDigest\.getInstance\s*\(\s*[\"']MD5[\"']",
        r"\b(?:MD5withRSA|HMACMD5|id_md5)\b",
        # E4-P1c: OID/helper member ``X.md5`` on a class (PKCSObjectIdentifiers.md5, DigestUtils.md5); field access ``bs.md5`` is not a usage
        r"\b[A-Z][A-Za-z0-9_]*\s*\.\s*md5\b",
        r"CryptoHashAlgorithm\.(?:md5|MD5)\b",
        r"[(,]\s*MD5\s*[,)]",
        r"\bnew\s+MD5\s*\(",
        # E4-P1c additions
        r"\b[A-Z][A-Za-z0-9_]*\s*\.\s*MD5\b(?!\s*\()",  # Java enum/constant: DigestMethod.MD5
        r"(?i)\bPBEWithMD5[A-Za-z0-9_-]*",
        # E4-P1d: MD5 helper calls such as md5Hex(data) (P1c FN R086)
        r"(?:[a-z][A-Za-z0-9_]*)?[mM][dD]5[A-Za-z0-9_]*\s*\(",
    ),
    literal_patterns=(
        # E4-P1c: algorithm-shaped quoted tokens only (drops Content-MD5 headers, md5OfBody, ".md5" ...)
        r'(?i)["\'](?:md5|hmac[-_]?md5|md5[-_]?hmac|md5withrsa(?:encryption)?|md5withecdsa|rsa[-_]with[-_]md5|ecdsa[-_]with[-_]md5|pbe[-_]?with[-_]?md5[a-z0-9_-]*|pbe[-_]?md5[a-z0-9_-]*|md5[-_]?prng)["\']',
    ),
)

_EXT_R08 = _ext(
    "QMIG-R08",
    code_patterns=(
        r"getInstance\s*\(\s*(?:[A-Za-z_][\w.]*\s*\.\s*)?[A-Za-z0-9_]*RSA[A-Za-z0-9_]*\s*[,)]",
        r"createCipher\s*\(\s*(?:[A-Za-z_][\w.]*\s*\.\s*)?[A-Za-z0-9_]*RSA[A-Za-z0-9_]*\s*[,)]",
        r"\b(?:RSA|rsa)\s*\.\s*(?:construct|generate|generate_private_key|newkeys|import_key|importKey)\s*\(",
        r"\bRSAKeyPairGenerator\s*\(",
        r"\.\s*rsaEncryption\b",
        r"\bTYPE_RSA\b",
        # E4-P1c additions: OpenSSL FFI API names and unquoted Java enum/constant references
        r"\bRSA_[a-z][a-z0-9_]*\s*\(",
        r"\bEVP_PKEY_(?:assign|get1|set1|get0)_RSA\s*\(",
        r"\b[A-Z][A-Za-z0-9_]*\s*\.\s*RSA\b(?!\s*\()",  # KeyPairType.RSA
        # E4-P1d: RSA_PKCS1_* constants (milo SecurityPolicyProfiles RSA_PKCS1_SHA1; P1c FN R021)
        r"\bRSA_PKCS1_[A-Z0-9_]+\b",
    ),
    literal_patterns=(
        # E4-P1c: algorithm-shaped quoted tokens only (drops "OP_EPHEMERAL_RSA", ".RSA", resource keys ...)
        r'(?i)["\'](?:rsa|rsa/[a-z0-9/_-]+|rsa(?:es|ssa)?[-_][a-z0-9][a-z0-9_-]*|(?:sha-?\d*|md5|ecdsa|dsa)?withrsa[a-z0-9]*|sha-?\d+[-_]?with[-_]?rsa[a-z0-9]*|(?:sha-?\d+|md5)[-_]rsa(?:[-_][a-z0-9]+)*|ssh-rsa[a-z0-9-]*|rsaencryption|[^"\'\s]*(?:#|/)(?:rsa[-_]sha\d*|sha-?\d+[-_]rsa[a-z0-9_-]*))["\']',
        # E4-P1d: rsaEncryption OID map entry '1.2.840.113549.1.1.1'
        r"[\"']1\.2\.840\.113549\.1\.1\.1[\"']",
    ),
)

_EXT_R09 = _ext(
    "QMIG-R09",
    code_patterns=(
        r"KeyPairGenerator\.getInstance\s*\(\s*[\"']EC[\"']",
        r"\.getInstance\s*\(\s*[\"']EC[\"']\s*[,)]",
        r"\bECKeyPairGenerator\s*\(",
        r"\bECDsa\.Create\s*\(",
        r"\bec\.SECP(?:384R1|521R1)\b",
        r"\bec\.(?:generate_private_key|derive_private_key)\s*\(",
        r"\bTYPE_EC\b",
        r"(?<![A-Za-z0-9_])secp(?:384r1|521r1|256k1)(?![A-Za-z0-9_])(?!\s*\.\s*(?:PublicKey|PrivateKey)\b(?!\s*\.))",
        r"(?<![A-Za-z0-9_])SECP(?:256K1|384R1|521R1)(?![A-Za-z0-9_])(?!\s*\.\s*(?:PublicKey|PrivateKey)\b(?!\s*\.))",
        r"(?<![A-Za-z0-9_])SECP256k1(?![A-Za-z0-9_])(?!\s*\.\s*(?:PublicKey|PrivateKey)\b(?!\s*\.))",
        r'^(?=.*(?:ObjectIdentifier|id_ec|getInstance|KeyPair|KeyFactory|Algorithm|Provider|register|addService|addAlgorithm|NamedGroup|secp)).*["\']EC["\']\s*[,)]',
    ),
    literal_patterns=(
        r'["\'][^"\'\s]{0,60}?secp(?:384r1|521r1|256k1)[^"\'\s]{0,60}?["\']',
        r"[\"'](?:NIST[ _])?P-(?:384|521)[\"']",
        r"[\"']secp256k1[\"']",
    ),
)

_EXT_R10 = _ext(
    "QMIG-R10",
    code_patterns=(
        r'Signature\.getInstance\s*\(\s*["\']SHA256withECDSA["\']',
        r"\becdsa_with_[A-Za-z0-9_]+\b",
        r"\bid_ecdsa_with_[A-Za-z0-9_]+\b",
        r"\bec\.ECDSA\s*\(",
        r"\bnew\s+ECDSA\w*\s*\(",
        # E4-P1d additions (P1c FN: ECDSA enum/name forms, 76 sampled usage sites)
        r"\bECDSA\b",  # bare enum constant / switch case (teku enum Type { ECDSA }, case ECDSA)
        r"\bECDSA_[A-Z0-9_]+\b",  # enum constants ECDSA_SIGN, ECDSA_FIXED_ECDH, ECDSA_SHA1 ...
        r"getInstance\s*\(\s*(?:[A-Za-z_][\w.]*\s*\.\s*)?[A-Za-z0-9_]*ECDSA[A-Za-z0-9_]*\s*[,)]",  # JsseJce.SIGNATURE_ECDSA (constant in another class)
    ),
    literal_patterns=(
        r'(?i)["\'][^"\'\s]{0,60}?(?:SHA\d*withECDSA|ECDSAwithSHA\d*)[^"\'\s]{0,60}?["\']',
        r'(?i)["\'][^"\'\s]{0,80}?ecdsa[-_]sha\d+[^"\'\s]{0,40}?["\']',  # xmldsig URI ecdsa-sha256 / SSH ecdsa-sha2-…
        # E4-P1d: whole-literal ECDSA names such as "ECDSA", "ecdsa_sign", "WITHPLAIN-ECDSA", "sha256_ecdsa", "sha256_ecdsa_plain"
        r'(?i)["\'](?:[a-z0-9_.-]*[-_])?ecdsa(?:[-_][a-z0-9_.-]+)?["\']',
    ),
)

R12_AES_CBC = Rule(
    rule_id="QMIG-R12",
    algorithm="AES-CBC",
    primitive="block-cipher",
    parameter_set="CBC mode (JCA transformation string / cipher mode constant)",
    category="symmetric",
    quantum_vulnerable=False,
    classical_status="deprecated",
    classical_security_level=128,
    nist_quantum_security_level=1,
    crypto_functions=("encrypt", "decrypt"),
    reason="CBC without AEAD is padding-oracle prone and deprecated for new designs.",
    recommended_replacement="AES-256-GCM (AEAD)",
    code_patterns=(
        # E4-P1c: MODE_CBC on a cipher module/class, excluding non-AES ciphers (DES.MODE_CBC is DES-CBC)
        r"(?<![A-Za-z0-9_])(?!(?:DES|DES3|Blowfish|ARC2|ARC4|CAST|IDEA|Camellia|SEED|SM4|ChaCha20|Salsa20|Twofish|RC2)\s*\.)(?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*\s*\.\s*MODE_CBC\b",
        # E4-P1c: unquoted enum references (OperationMode.CBC, CipherMode.CBC, CBC.name, return CBC, case CBC)
        r"\b(?:OperationMode|CipherMode|BlockCipherMode|BlockMode|AESMode|Mode)\s*\.\s*CBC\b",
        r"\bCBC\s*\.\s*name\b",
        r"\breturn\s+CBC\s*;",
        r"\bcase\s+CBC\b",
    ),
    literal_patterns=(
        r'(?i)["\'][^"\'\s]{0,60}?aes[^"\'\s]{0,60}?cbc[^"\'\s]{0,60}?["\']',
        r'(?i)["\']\s*cbc\s*["\']',
    ),
)

EXTENDED_RULES: tuple[Rule, ...] = (
    _ext("QMIG-R01", code_patterns=(r"(?<![\w.])key_size\s*=\s*2048\b",)),
    _EXT_R02,
    RULES_BY_ID["QMIG-R03"],
    _EXT_R04,
    _EXT_R05,
    RULES_BY_ID["QMIG-R06"],
    RULES_BY_ID["QMIG-R07"],
    _EXT_R08,
    _EXT_R09,
    _EXT_R10,
    RULES_BY_ID["QMIG-R11"],
    R12_AES_CBC,
)

EXTENDED_RULES_BY_ID = {r.rule_id: r for r in EXTENDED_RULES}


def _blank_span(chars: list[str], start: int, end: int) -> None:
    for i in range(start, min(end, len(chars))):
        if chars[i] != "\n":
            chars[i] = " "


_STRING_TOKEN_PREFIX = re.compile(r"^[rRbBuUfF]*([\"']{1,3})")
_FALLBACK_LITERAL_RX = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')


def _python_literal_candidate(raw: str) -> str | None:
    """Normalize a single-line Python string token to a double-quoted literal candidate."""
    if "\n" in raw or "\r" in raw:
        return None
    m = _STRING_TOKEN_PREFIX.match(raw)
    if not m:
        return None
    quote = m.group(1)
    rest = raw[m.end():]
    if len(rest) < len(quote) or not rest.endswith(quote):
        return None
    return '"' + rest[: -len(quote)] + '"'


def _mask_python_pair(text: str) -> tuple[str, str, dict[int, list[str]]]:
    """Return (comments/docstrings masked, string literals kept), (same, string literals blanked),
    and the single-line string literal candidates per 1-based line number.

    Line/column positions are preserved.  The first variant is used by patterns that look for
    algorithm-name string literals; the second hides string contents so identifier/API patterns
    do not fire on words inside messages or base64 blobs.  E4-P1d: literal candidates are whole
    literals (quotes included, normalized to double quotes); a multi-line literal (triple-quoted
    block) yields no candidate, so words inside it cannot be taken for standalone algorithm names.
    """
    keep = list(text)
    nostr = list(text)
    literals: dict[int, list[str]] = {}
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(text).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        out = []
        for line in text.splitlines(keepends=True):
            idx = line.find("#")
            if idx >= 0:
                body, tail = line[:idx], line[idx:]
                out.append(body + "".join("\n" if ch == "\n" else " " for ch in tail))
            else:
                out.append(line)
        fallback = "".join(out)
        for lineno, line in enumerate(fallback.splitlines(), start=1):
            cands = _FALLBACK_LITERAL_RX.findall(line)
            if cands:
                literals[lineno] = ['"' + c[1:-1].replace('"', "") + '"' for c in cands]
        return fallback, fallback, literals
    lines = text.splitlines(keepends=True)
    offsets = [0]
    for ln in lines:
        offsets.append(offsets[-1] + len(ln))

    def mask(chars: list[str], srow: int, scol: int, erow: int, ecol: int) -> None:
        for row in range(srow, erow + 1):
            base = offsets[row - 1]
            cs = scol if row == srow else 0
            ce = ecol if row == erow else (offsets[row] - offsets[row - 1])
            _blank_span(chars, base + cs, base + ce)

    significant = [t for t in tokens if t.type not in (tokenize.NL, tokenize.COMMENT, tokenize.ENCODING)]
    for tok in tokens:
        if tok.type == tokenize.COMMENT:
            mask(keep, *tok.start, *tok.end)
            mask(nostr, *tok.start, *tok.end)
    docstring_ids: set[int] = set()
    for i, tok in enumerate(significant):
        if tok.type != tokenize.STRING:
            continue
        prev = significant[i - 1] if i > 0 else None
        at_start = prev is None or prev.type in (tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT)
        if not at_start:
            continue
        j = i + 1
        while j < len(significant) and significant[j].type == tokenize.STRING:
            j += 1
        after = significant[j] if j < len(significant) else None
        if after is None or after.type in (tokenize.NEWLINE, tokenize.ENDMARKER):
            for k in range(i, j):
                docstring_ids.add(id(significant[k]))
    fstring_middle = getattr(tokenize, "FSTRING_MIDDLE", -1)
    for tok in tokens:
        if tok.type == tokenize.STRING:
            if id(tok) in docstring_ids:
                mask(keep, *tok.start, *tok.end)
                mask(nostr, *tok.start, *tok.end)
            else:
                mask(nostr, *tok.start, *tok.end)
                cand = _python_literal_candidate(tok.string)
                if cand is not None:
                    literals.setdefault(tok.start[0], []).append(cand)
        elif fstring_middle != -1 and tok.type == fstring_middle:
            mask(nostr, *tok.start, *tok.end)
    return "".join(keep), "".join(nostr), literals


def _mask_c_like_pair(text: str) -> tuple[str, str, dict[int, list[str]]]:
    """Return (comments masked, strings kept), (comments masked, string/char contents blanked),
    and the single-line string literal candidates per 1-based line number.

    Handles // line comments, /* */ block comments, double/single-quoted literals with escapes
    and triple-double-quote text blocks / raw strings (Java 15+, C#).  Newlines are never removed
    so line numbers stay aligned.  E4-P1d: one candidate per single-line literal (quotes kept);
    text blocks spanning lines yield no candidate.
    """
    keep = list(text)
    nostr = list(text)
    n = len(text)
    i = 0
    state = "code"
    spans: list[tuple[int, int]] = []
    str_start = 0
    char_start = 0
    tb_start = 0

    def blank(chars: list[str], idx: int) -> None:
        if chars[idx] != "\n":
            chars[idx] = " "

    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if state == "code":
            if c == "/" and nxt == "/":
                blank(keep, i)
                blank(keep, i + 1)
                blank(nostr, i)
                blank(nostr, i + 1)
                state = "line_comment"
                i += 2
                continue
            if c == "/" and nxt == "*":
                blank(keep, i)
                blank(keep, i + 1)
                blank(nostr, i)
                blank(nostr, i + 1)
                state = "block_comment"
                i += 2
                continue
            if c == '"':
                if text[i:i + 3] == '"""':
                    tb_start = i
                    for k in range(3):
                        blank(nostr, i + k)
                    state = "text_block"
                    i += 3
                    continue
                str_start = i
                state = "string"
                i += 1
                continue
            if c == "'":
                char_start = i
                state = "char"
                i += 1
                continue
            i += 1
            continue
        if state == "line_comment":
            if c == "\n":
                state = "code"
            else:
                blank(keep, i)
                blank(nostr, i)
            i += 1
            continue
        if state == "block_comment":
            if c == "*" and nxt == "/":
                blank(keep, i)
                blank(keep, i + 1)
                blank(nostr, i)
                blank(nostr, i + 1)
                state = "code"
                i += 2
                continue
            if c != "\n":
                blank(keep, i)
                blank(nostr, i)
            i += 1
            continue
        if state == "string":
            if c == "\\":
                blank(nostr, i)
                if i + 1 < n:
                    blank(nostr, i + 1)
                i += 2
                continue
            if c == '"':
                spans.append((str_start, i + 1))
                state = "code"
                i += 1
                continue
            if c == "\n":
                state = "code"
                i += 1
                continue
            blank(nostr, i)
            i += 1
            continue
        if state == "char":
            if c == "\\":
                blank(nostr, i)
                if i + 1 < n:
                    blank(nostr, i + 1)
                i += 2
                continue
            if c == "'":
                spans.append((char_start, i + 1))
                state = "code"
                i += 1
                continue
            if c == "\n":
                state = "code"
                i += 1
                continue
            blank(nostr, i)
            i += 1
            continue
        # text_block
        if text[i:i + 3] == '"""':
            for k in range(3):
                blank(nostr, i + k)
            spans.append((tb_start, i + 3))
            state = "code"
            i += 3
            continue
        blank(nostr, i)
        i += 1

    literals: dict[int, list[str]] = {}
    nl = [m.start() for m in re.finditer("\n", text)]
    for s, e in spans:
        span = text[s:e]
        if "\n" in span:
            continue
        if span.startswith('"""') and span.endswith('"""') and len(span) >= 6:
            cand = '"' + span[3:-3] + '"'
        else:
            cand = span
        lineno = bisect.bisect_left(nl, s) + 1
        literals.setdefault(lineno, []).append(cand)
    return "".join(keep), "".join(nostr), literals


def _mask_code_comments(rel: str, text: str) -> tuple[str, str, dict[int, list[str]]]:
    lower = rel.lower()
    if lower.endswith(".py"):
        return _mask_python_pair(text)
    if lower.endswith((".java", ".cs")):
        return _mask_c_like_pair(text)
    return text, text, {}


def _python_import_lines(text: str) -> set[int]:
    """Line numbers that are part of a Python import statement (E4-P1c: import lines are not usages)."""
    lines: set[int] = set()
    try:
        toks = list(tokenize.generate_tokens(io.StringIO(text).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        for i, line in enumerate(text.splitlines(), start=1):
            if re.match(r"^\s*(?:import\s+\S|from\s+\S+\s+import\b)", line):
                lines.add(i)
        return lines
    at_start = True
    in_import = False
    for tok in toks:
        if tok.type in (tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT, tokenize.ENCODING, tokenize.ENDMARKER):
            at_start = True
            in_import = False
            continue
        if tok.type in (tokenize.NL, tokenize.COMMENT):
            continue
        if at_start:
            at_start = False
            if tok.type == tokenize.NAME and tok.string in ("import", "from"):
                in_import = True
        if in_import:
            for row in range(tok.start[0], tok.end[0] + 1):
                lines.add(row)
    return lines


def _clike_import_lines(keep_lines: list[str]) -> set[int]:
    """Import/using lines (Java ``import ...;`` or C# ``using X;``)."""
    out: set[int] = set()
    for i, line in enumerate(keep_lines, start=1):
        if re.match(r"^\s*import\s+(?:static\s+)?[\w.*]+\s*;\s*$", line):
            out.add(i)
        elif re.match(r"^\s*using\s+(?:static\s+)?[A-Za-z_][\w.]*\s*;\s*$", line):
            out.add(i)
    return out


def _python_alias_hits(text: str, nostr_lines: list[str]) -> dict[int, set[str]]:
    """E4-P1c: ``from hashlib import md5`` / ``sha1`` (or aliases) then a bare call on another line."""
    md5_aliases: set[str] = set()
    sha1_aliases: set[str] = set()
    module_aliases: set[str] = set()
    for m in re.finditer(r"\bfrom\s+hashlib\s+import\s+(?:\(([^)]*)\)|([^\n;]+))", text, re.S):
        block = m.group(1) if m.group(1) is not None else (m.group(2) or "")
        for item in block.split(","):
            mm = re.match(r"^\s*([A-Za-z_]\w*)(?:\s+as\s+([A-Za-z_]\w*))?\s*$", item)
            if not mm:
                continue
            orig, alias = mm.group(1), mm.group(2) or mm.group(1)
            if orig == "md5":
                md5_aliases.add(alias)
            elif orig == "sha1":
                sha1_aliases.add(alias)
    for m in re.finditer(r"\bimport\s+hashlib\s+as\s+([A-Za-z_]\w*)", text):
        module_aliases.add(m.group(1))
    if not (md5_aliases or sha1_aliases or module_aliases):
        return {}
    mod = "|".join(re.escape(a) for a in sorted(module_aliases)) if module_aliases else None
    md5_rx = [r"(?<![.\w])(?:" + "|".join(re.escape(a) for a in sorted(md5_aliases)) + r")\s*\("] if md5_aliases else []
    sha1_rx = [r"(?<![.\w])(?:" + "|".join(re.escape(a) for a in sorted(sha1_aliases)) + r")\s*\("] if sha1_aliases else []
    if mod:
        md5_rx.append(r"(?<![.\w])(?:" + mod + r")\s*\.\s*md5\s*\(")
        sha1_rx.append(r"(?<![.\w])(?:" + mod + r")\s*\.\s*sha1\s*\(")
    hits: dict[int, set[str]] = {}
    for idx, line in enumerate(nostr_lines, start=1):
        if md5_rx and any(re.search(p, line) for p in md5_rx):
            hits.setdefault(idx, set()).add("QMIG-R05")
        if sha1_rx and any(re.search(p, line) for p in sha1_rx):
            hits.setdefault(idx, set()).add("QMIG-R04")
    return hits


def _split_java_concat(expr: str) -> list[tuple[str, str]] | None:
    """Split a Java string expression into ('lit', text) / ('id', identifier) parts; None if not simple."""
    parts: list[tuple[str, str]] = []
    i, n = 0, len(expr)
    while i < n:
        c = expr[i]
        if c == '"':
            j = i + 1
            buf: list[str] = []
            while j < n and expr[j] != '"':
                if expr[j] == "\\" and j + 1 < n:
                    esc = expr[j + 1]
                    buf.append({"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", '"': '"', "'": "'", "\\": "\\", "0": "\0"}.get(esc, esc))
                    j += 2
                else:
                    buf.append(expr[j])
                    j += 1
            if j >= n:
                return None
            parts.append(("lit", "".join(buf)))
            i = j + 1
            continue
        if c == "'":
            if i + 2 < n and expr[i + 1] != "\\" and expr[i + 2] == "'":
                parts.append(("lit", expr[i + 1]))
                i += 3
                continue
            if i + 3 < n and expr[i + 1] == "\\" and expr[i + 3] == "'":
                parts.append(("lit", expr[i + 2]))
                i += 4
                continue
            return None
        if c in "+ \t":
            i += 1
            continue
        m = re.match(r"[A-Za-z_][\w.]*", expr[i:])
        if m:
            ident = m.group(0)
            if ident.startswith("this."):
                ident = ident[5:]
            elif "." in ident:
                ident = ident.split(".")[-1]
            parts.append(("id", ident))
            i += len(m.group(0))
            continue
        return None
    return parts


def _resolve_java_constants(keep_lines: list[str]) -> dict[str, str]:
    """E4-P1c: simple constant propagation for Java/C# string constants and fields."""
    assigns: list[tuple[str, list[tuple[str, str]]]] = []
    for line in keep_lines:
        for m in re.finditer(r"(?:String\s+)?(?:this\.)?([A-Za-z_]\w*)\s*=\s*([^;]+);", line):
            name, rhs = m.group(1), m.group(2)
            if '"' not in rhs and "'" not in rhs:
                continue
            parts = _split_java_concat(rhs)
            if parts is None:
                continue
            assigns.append((name, parts))
    env: dict[str, str] = {}
    ambiguous: set[str] = set()
    for _ in range(6):
        changed = False
        for name, parts in assigns:
            if name in ambiguous:
                continue
            vals: list[str] = []
            ok = True
            for kind, val in parts:
                if kind == "lit":
                    vals.append(val)
                elif val in env:
                    vals.append(env[val])
                else:
                    ok = False
                    break
            if not ok:
                continue
            value = "".join(vals)
            if name not in env:
                env[name] = value
                changed = True
            elif env[name] != value:
                ambiguous.add(name)
        if not changed:
            break
    for name in ambiguous:
        env.pop(name, None)
    return env


_INDIRECT_ARG = re.compile(
    r"\b(?:getInstance|createCipher)\s*\(\s*((?:this\s*\.\s*)?[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)?)\s*[,)]"
)


def _java_constant_hits(keep_lines: list[str], nostr_lines: list[str], rules: list[Rule]) -> dict[int, set[str]]:
    """E4-P1c: resolve ``Cipher.getInstance(CIPHER_NAME)`` / ``this.TRANSFORMATION`` to its constant value."""
    env = _resolve_java_constants(keep_lines)
    if not env:
        return {}
    # E4-P1d: the resolved value is a whole literal, matched with the rule's literal_patterns
    quote_pats = [(r.rule_id, r.literal_patterns) for r in rules if r.literal_patterns]
    hits: dict[int, set[str]] = {}
    for idx, line in enumerate(nostr_lines, start=1):
        for m in _INDIRECT_ARG.finditer(line):
            raw = re.sub(r"\s+", "", m.group(1))
            name = raw.split(".")[-1]
            val = env.get(name)
            if not val:
                continue
            syn = '"' + val + '"'
            if _looks_like_file_reference(syn):
                continue
            for rid, pats in quote_pats:
                if any(re.fullmatch(p, syn) for p in pats):
                    hits.setdefault(idx, set()).add(rid)
    return hits


def _code_context_hits(
    rel: str, text: str, keep_lines: list[str], nostr_lines: list[str], rules: list[Rule]
) -> tuple[dict[int, set[str]], set[int]]:
    """File-level extra hits (import aliases, constant-indirected transformations) and import lines."""
    lower = rel.lower()
    extra: dict[int, set[str]] = {}
    if lower.endswith(".py"):
        import_lines = _python_import_lines(text)
        for idx, rids in _python_alias_hits(text, nostr_lines).items():
            extra.setdefault(idx, set()).update(rids)
        return extra, import_lines
    if lower.endswith((".java", ".cs")):
        import_lines = _clike_import_lines(keep_lines)
        for idx, rids in _java_constant_hits(keep_lines, nostr_lines, rules).items():
            extra.setdefault(idx, set()).update(rids)
        return extra, import_lines
    return extra, set()


@dataclass
class Occurrence:
    file: str
    line: int | None
    column: int | None
    evidence: str
    source_type: str
    detail: dict[str, Any] = field(default_factory=dict)

    @property
    def location(self) -> str:
        return f"{self.file}:{self.line}" if self.line is not None else self.file


def _line_scan(
    rel: str,
    text: str,
    source_type: str,
    rules: list[Rule],
    matcher: str,
    *,
    mask_comments: bool = False,
    p1e_guards: bool = False,
    p1f_guards: bool = False,
    p1g_guards: bool = False,
    suppressed_out: list[dict[str, Any]] | None = None,
    p1g_added_out: list[dict[str, Any]] | None = None,
) -> list[tuple[Rule, Occurrence]]:
    out: list[tuple[Rule, Occurrence]] = []
    orig_lines = text.splitlines()
    keep_lines: list[str] = orig_lines
    nostr_lines: list[str] = orig_lines
    extra_hits: dict[int, set[str]] = {}
    import_lines: set[int] = set()
    literals_by_line: dict[int, list[str]] = {}
    if mask_comments and source_type == "code":
        keep_text, nostr_text, literal_map = _mask_code_comments(rel, text)
        keep_split = keep_text.splitlines()
        nostr_split = nostr_text.splitlines()
        if len(keep_split) == len(orig_lines) and len(nostr_split) == len(orig_lines):
            keep_lines, nostr_lines = keep_split, nostr_split
            literals_by_line = literal_map
            extra_hits, import_lines = _code_context_hits(rel, text, keep_lines, nostr_lines, rules)
    p1f_ctx: _P1fFileContext | None = None
    if p1f_guards and mask_comments and source_type == "code":
        p1f_ctx = _p1f_build_file_context(rel, text, keep_lines, nostr_lines, rules)
        for p1f_idx, p1f_rids in p1f_ctx.extra_hits.items():
            extra_hits.setdefault(p1f_idx, set()).update(p1f_rids)
    extra_hits_no_p1g: dict[int, set[str]] = {k: set(v) for k, v in extra_hits.items()}
    p1g_ctx: _P1gFileContext | None = None
    if p1g_guards and p1f_guards and mask_comments and source_type == "code":
        p1g_ctx = _p1g_build_file_context(rel, text, keep_lines, nostr_lines)
        for p1g_idx, p1g_rid_map in p1g_ctx.extra_hits.items():
            extra_hits.setdefault(p1g_idx, set()).update(p1g_rid_map)
    guard_active = p1e_guards and mask_comments and source_type == "code"
    for idx, (orig_line, keep_line, nostr_line) in enumerate(zip(orig_lines, keep_lines, nostr_lines), start=1):
        stripped = orig_line.strip()
        line_literals = literals_by_line.get(idx, ())
        guard_changed = False
        g_keep, g_nostr, g_lits = keep_line, nostr_line, line_literals
        fired: set[str] = set()
        if guard_active:
            g_keep, g_nostr, g_lits, fired = _apply_p1e_line_guards(rel, keep_line, nostr_line, list(line_literals))
            guard_changed = bool(fired)
        if p1f_ctx is not None:
            g_keep, g_nostr, g_lits, p1f_fired = _apply_p1f_line_guards(p1f_ctx, idx, g_keep, g_nostr, list(g_lits))
            fired |= p1f_fired
            guard_changed = bool(fired)
        for rule in rules:
            extra_other = False
            if matcher == "code":
                if import_lines and idx in import_lines:
                    ok = False
                elif mask_comments:
                    extra = rule.rule_id in extra_hits.get(idx, ())
                    extra_other = rule.rule_id in extra_hits_no_p1g.get(idx, ())
                    if guard_changed and not extra:
                        # P1e: match the guarded (masked) line only; a hit that disappears was suppressed
                        ok = rule.matches_code_extended(g_keep, g_nostr, g_lits)
                        if not ok and rule.matches_code_extended(keep_line, nostr_line, line_literals):
                            if suppressed_out is not None:
                                suppressed_out.append({
                                    "file": rel, "line": idx, "rule_id": rule.rule_id,
                                    "guards": sorted(fired),
                                })
                    else:
                        ok = rule.matches_code_extended(keep_line, nostr_line, line_literals) or extra
                else:
                    ok = rule.matches_code(orig_line)
            else:
                ok = rule.matches_token(orig_line)
            if ok:
                if p1g_ctx is not None and p1g_added_out is not None and rule.rule_id in p1g_ctx.extra_hits.get(idx, {}):
                    if extra_other:
                        ok_without_p1g = True
                    elif guard_changed:
                        ok_without_p1g = rule.matches_code_extended(g_keep, g_nostr, g_lits)
                    else:
                        ok_without_p1g = rule.matches_code_extended(keep_line, nostr_line, line_literals)
                    if not ok_without_p1g:
                        p1g_added_out.append({
                            "file": rel, "line": idx, "rule_id": rule.rule_id,
                            "pattern": p1g_ctx.extra_hits[idx][rule.rule_id],
                        })
                out.append(
                    (
                        rule,
                        Occurrence(
                            file=rel,
                            line=idx,
                            column=orig_line.find(rule.algorithm.split("-")[0]) + 1 if rule.algorithm.split("-")[0] in orig_line else None,
                            evidence=stripped[:200],
                            source_type=source_type,
                        ),
                    )
                )
    return out


def _scan_cert(rel: str, path: Path) -> list[tuple[Rule, Occurrence]]:
    data = path.read_bytes()
    cert = x509.load_pem_x509_certificate(data)
    pub = cert.public_key()
    subject = cert.subject.rfc4514_string()
    sig_oid_name = getattr(cert.signature_algorithm_oid, "_name", str(cert.signature_algorithm_oid))
    try:
        sig_hash = cert.signature_hash_algorithm.name
    except Exception:  # noqa: BLE001
        sig_hash = "unknown"
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
    detail = {
        "subject": subject,
        "serial_hex": hex(cert.serial_number),
        "not_after": not_after.isoformat(),
        "signature_algorithm": sig_oid_name,
        "signature_hash": sig_hash,
        "public_key_algorithm": type(pub).__name__,
    }
    out: list[tuple[Rule, Occurrence]] = []
    if isinstance(pub, rsa.RSAPublicKey) and pub.key_size == 2048:
        out.append(
            (
                RULES_BY_ID["QMIG-R01"],
                Occurrence(
                    file=rel,
                    line=None,
                    column=None,
                    evidence=f"certificate {subject}: RSA-2048 public key (sig={sig_oid_name})",
                    source_type="certificate",
                    detail={**detail, "key_size": pub.key_size},
                ),
            )
        )
    elif isinstance(pub, ec.EllipticCurvePublicKey) and pub.curve.name == "secp256r1":
        out.append(
            (
                RULES_BY_ID["QMIG-R02"],
                Occurrence(
                    file=rel,
                    line=None,
                    column=None,
                    evidence=f"certificate {subject}: ECDSA P-256 public key (sig={sig_oid_name})",
                    source_type="certificate",
                    detail={**detail, "curve": pub.curve.name},
                ),
            )
        )
    if sig_hash == "sha1":
        out.append(
            (
                RULES_BY_ID["QMIG-R04"],
                Occurrence(
                    file=rel,
                    line=None,
                    column=None,
                    evidence=f"certificate {subject}: SHA-1 signature ({sig_oid_name})",
                    source_type="certificate",
                    detail={**detail, "usage": "certificate_signature_hash"},
                ),
            )
        )
    return out


def _source_type_for(rel_path: Path, include_extended_languages: bool = False) -> str | None:
    parts = rel_path.parts
    if len(parts) < 2:
        return None
    top = parts[0]
    if top == "legacy_code" and rel_path.suffix == ".py":
        return "code"
    # The original PoC deliberately scanned only Python code by default.  The
    # opt-in flag keeps its 51-test baseline and generated CBOM stable while
    # allowing the same scanner to audit JVM/.NET source during a staged rollout.
    if include_extended_languages and top == "legacy_code" and rel_path.suffix.lower() in (".java", ".cs"):
        return "code"
    if top == "config" and rel_path.suffix in (".yml", ".yaml", ".json"):
        return "config"
    if top == "db" and rel_path.suffix == ".sql":
        return "db_schema"
    if top == "db" and rel_path.suffix == ".json":
        return "db_records"
    if top == "certs" and rel_path.suffix == ".pem":
        return "certificate"
    return None


# E4-P1d: test-code paths skipped in extended mode (P1c FP: jwcrypto/tests.py, besu
# src/test-support/SelfSignedP12Certificate.java, teku testFixtures, testfuzz ...).
_NON_TEST_WORDS = frozenset(
    "latest attest attestation attestations contest protest digest suggest request forest interest harvest honest modest manifest guest nest rest".split()
)


def _is_test_component(comp: str) -> bool:
    low = comp.lower()
    if low in _NON_TEST_WORDS:
        return False
    if low.startswith("test"):
        return True
    if low.endswith("tests"):
        return True
    if low.endswith("test") or low.endswith("-test") or low.endswith("_test"):
        return True
    return False


def _is_test_path(rel_path: Path) -> bool:
    """True when a fixture-relative path is test code or test fixtures.

    Directory components: names starting with ``test`` (test, tests, testing, testFixtures,
    test-support, testfuzz, testutil, testcases ...) or ending with ``test``/``tests``
    (androidTest, referenceTest, integration-test, iteratortest ...).  File names: Python
    ``test_*.py`` / ``tests*.py`` / ``*_test(s).py`` / ``conftest.py``; Java/C# ``Test*.java`` /
    ``*Test(s).java`` / ``*IT.java`` / ``*TestCase.java`` / ``*TestUtil(s).java`` /
    ``*TestFixture(s).java`` / ``*TestHelper(s).java``.
    """
    parts = rel_path.parts
    if not parts:
        return False
    dirs = parts[:-1]
    for i, comp in enumerate(dirs):
        if comp == "legacy_code":
            continue
        # fixture layout: legacy_code/<owner__name application slug>/<repo-relative path>
        if i > 0 and dirs[i - 1] == "legacy_code" and "__" in comp:
            continue
        if _is_test_component(comp):
            return True
    name = parts[-1]
    low = name.lower()
    if low.endswith(".py"):
        return bool(re.match(r"^(?:test_.*|tests?\.py|tests?[-_].*|conftest\.py|.*_tests?\.py)$", low))
    if low.endswith((".java", ".cs")):
        stem = name[: -5] if low.endswith(".java") else name[:-3]
        return bool(
            re.match(r"^(?:Test.*|.*(?:Test|Tests|IT|TestCase|TestUtil|TestUtils|TestFixture|TestFixtures|TestHelper|TestHelpers))$", stem)
        )
    return False


# ---------------------------------------------------------------------------
# E4-P1e — opt-in generic false-positive guards (include_p1e_guards=True)
# ---------------------------------------------------------------------------
# Grounded in the E4-P1d held-out error analysis (precision 81.0%; 19 FP of 100 in three
# families).  Every guard is a generic pattern; no repository, package or class name is
# hard-coded.  Guards only REMOVE matches: a line is re-matched after the non-semantic span
# is blanked, so a real operation on the same line (e.g. Cipher.getInstance(...) beside a
# declaration, hashes.SHA1() beside a type hint) is still reported.
#
#   G1  development-support paths (file-level exclusion, recorded in the CBOM summary)
#         devscripts/ trees, fixture directories, fixture / test-data generator scripts,
#         bundled test vectors (Wycheproof ...), scripts/.../evaluation/ trees and
#         test trees inside a vendored third-party directory.
#   G2  declaration / type context (line-level, masked then re-matched)
#         Java/C# constructor declarations whose class name carries the algorithm token,
#         Python typing.Literal[...] annotations, isinstance()/issubclass() type checks,
#         and string literals shaped like a class name (PascalCase + class suffix).
#   G3  non-crypto string identifiers / metadata (line-level)
#         serialization annotations (@SerializedName("md5"), @JsonProperty("md5") ...),
#         HTTP header names (Wechatpay-Statement-Sha1), kebab-case CLI option names
#         (allow-sha1-signature-for-...) and metadata field getters (getImageMd5()).

P1E_GUARDS_VERSION = "e4-p1e-v1"

_G1_DEVSCRIPTS = "G1_devscripts_dir"
_G1_FIXTURE_DIR = "G1_fixture_dir"
_G1_FIXTURE_GEN = "G1_fixture_testdata_generator"
_G1_TEST_VECTOR = "G1_test_vector_wycheproof"
_G1_SCRIPTS_EVAL = "G1_scripts_evaluation"
_G1_THIRDPARTY_TEST = "G1_thirdparty_test"
_G2_PY_LITERAL = "G2_python_typing_literal"
_G2_PY_ISINSTANCE = "G2_python_isinstance_typecheck"
_G2_CLIKE_CTOR = "G2_clike_constructor_declaration"
_G2_CLASS_LITERAL = "G2_class_name_literal"
_G3_SER_ANNOT = "G3_serialization_annotation"
_G3_HEADER_LITERAL = "G3_http_header_name_literal"
_G3_KEBAB_FLAG = "G3_kebab_cli_option_literal"
_G3_META_GETTER = "G3_metadata_field_getter"

P1E_GUARD_IDS: tuple[str, ...] = (
    _G1_DEVSCRIPTS, _G1_FIXTURE_DIR, _G1_FIXTURE_GEN, _G1_TEST_VECTOR, _G1_SCRIPTS_EVAL,
    _G1_THIRDPARTY_TEST, _G2_PY_LITERAL, _G2_PY_ISINSTANCE, _G2_CLIKE_CTOR, _G2_CLASS_LITERAL,
    _G3_SER_ANNOT, _G3_HEADER_LITERAL, _G3_KEBAB_FLAG, _G3_META_GETTER,
)

_P1E_ALG_TOKEN_RX = re.compile(r"(?:md5|sha-?1|sha_1|rsa|dsa|ecdsa|aes|cbc|hmac)", re.I)


def _p1e_has_alg_token(text: str) -> bool:
    return _P1E_ALG_TOKEN_RX.search(text) is not None


# --- G1: development-support path guard ------------------------------------

_P1E_DEVSCRIPT_DIRS = frozenset({"devscripts", "dev_scripts", "dev-scripts"})
_P1E_FIXTURE_DIRS = frozenset({"fixtures", "fixture"})
_P1E_TEST_VECTOR_DIRS = frozenset(
    {"wycheproof", "testvectors", "test_vectors", "test-vectors", "testvector", "test_vector"}
)
_P1E_EVAL_DIRS = frozenset({"evaluation", "evaluations", "eval", "evals"})
_P1E_THIRDPARTY_DIRS = frozenset(
    {"3rd", "3rdparty", "3rd-party", "3rd_party", "thirdparty", "third-party", "third_party",
     "vendor", "vendored", "extern", "external", "deps", "submodules"}
)
_P1E_FIXTURE_GEN_RX = re.compile(
    r"^(?:(?:re-?)?creat(?:e|ing)|mak(?:e|ing)|generat(?:e|ing)|gen|build(?:ing)?|updat(?:e|ing)|refresh(?:ing)?)"
    r"[-_]?(?:test[-_]?data|fixtures?)(?:[-_].*)?$"
)
_P1E_FIXTURE_SUFFIX_RX = re.compile(
    r"^(?:.*[-_])?(?:test[-_]?data|fixtures?)[-_]?(?:factory|generator|builder|helper|helpers|creator|maker)$"
)


def _p1e_repo_relative_parts(rel_path: Path) -> tuple[list[str], str]:
    """Split a fixture-relative path into (repo-relative directory components, file name).

    Fixture layout is ``legacy_code/<owner__name>/<repo-relative path>``; a single
    application slug (component containing ``__``) directly below ``legacy_code`` is skipped.
    """
    parts = list(rel_path.parts)
    if "legacy_code" in parts:
        parts = parts[parts.index("legacy_code") + 1:]
        if parts and "__" in parts[0]:
            parts = parts[1:]
    if not parts:
        return [], ""
    return parts[:-1], parts[-1]


def _p1e_path_guard_reason(rel_path: Path) -> str | None:
    """G1: reason id when a fixture-relative path is development-support / fixture code."""
    dirs, name = _p1e_repo_relative_parts(rel_path)
    if not name:
        return None
    low_dirs = [d.lower() for d in dirs]
    low_name = name.lower()
    stem = low_name.rsplit(".", 1)[0] if "." in low_name else low_name
    if any(d in _P1E_DEVSCRIPT_DIRS for d in low_dirs):
        return _G1_DEVSCRIPTS
    if any(d in _P1E_FIXTURE_DIRS for d in low_dirs):
        return _G1_FIXTURE_DIR
    if any(d in _P1E_TEST_VECTOR_DIRS for d in low_dirs) or "wycheproof" in low_name:
        return _G1_TEST_VECTOR
    if "scripts" in low_dirs:
        k = low_dirs.index("scripts")
        if any(d in _P1E_EVAL_DIRS for d in low_dirs[k + 1:]):
            return _G1_SCRIPTS_EVAL
    for k, d in enumerate(low_dirs):
        if d in _P1E_THIRDPARTY_DIRS:
            tail = low_dirs[k + 1:]
            if any(t in _P1E_TEST_VECTOR_DIRS or _is_test_component(t) for t in tail):
                return _G1_THIRDPARTY_TEST
            break
    if _P1E_FIXTURE_GEN_RX.match(stem) or _P1E_FIXTURE_SUFFIX_RX.match(stem):
        return _G1_FIXTURE_GEN
    return None


# --- G2/G3: line-level guards ----------------------------------------------

_LITERAL_IN_SPAN_RX = re.compile(r'"((?:\\.|[^"\\])*)"|\'((?:\\.|[^\'\\])*)\'')


def _p1e_find_close(text: str, i: int, open_ch: str, close_ch: str) -> int:
    """Index of the bracket matching ``text[i]`` (quoting-aware); -1 when unbalanced."""
    depth = 0
    quote = ""
    n = len(text)
    while i < n:
        c = text[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = ""
            i += 1
            continue
        if c in ('"', "'"):
            quote = c
            i += 1
            continue
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _p1e_blank(chars_keep: list[str], chars_nostr: list[str], start: int, end: int) -> None:
    for chars in (chars_keep, chars_nostr):
        for i in range(max(0, start), min(end, len(chars))):
            if chars[i] not in ("\n", "\r"):
                chars[i] = " "


def _p1e_remove_literals_in_spans(literals: list[str], keep_line: str, spans: list[tuple[int, int]]) -> list[str]:
    """Drop literal candidates whose text lies inside a blanked span."""
    drop: list[str] = []
    for s, e in spans:
        for m in _LITERAL_IN_SPAN_RX.finditer(keep_line[s:e]):
            content = m.group(1) if m.group(1) is not None else m.group(2)
            drop.append('"' + content.replace('"', "") + '"')
    if not drop:
        return literals
    out = list(literals)
    for d in drop:
        try:
            out.remove(d)
        except ValueError:
            pass
    return out


_P1E_PY_LITERAL_RX = re.compile(r"\bLiteral\s*\[")
_P1E_PY_ISINSTANCE_RX = re.compile(r"\b(?:isinstance|issubclass)\s*\(")


def _p1e_guard_python_typing(keep: str, nostr: str, lits: list[str]) -> tuple[str, str, list[str], set[str]]:
    """G2: mask Python typing.Literal[...] annotations and isinstance()/issubclass() type args."""
    fired: set[str] = set()
    spans: list[tuple[int, int]] = []
    kchars, nchars = list(keep), list(nostr)
    for m in _P1E_PY_LITERAL_RX.finditer(nostr):
        open_idx = m.end() - 1
        close = _p1e_find_close(nostr, open_idx, "[", "]")
        if close < 0:
            continue
        spans.append((m.start(), close + 1))
        _p1e_blank(kchars, nchars, m.start(), close + 1)
        fired.add(_G2_PY_LITERAL)
    for m in _P1E_PY_ISINSTANCE_RX.finditer(nostr):
        open_idx = m.end() - 1
        close = _p1e_find_close(nostr, open_idx, "(", ")")
        if close < 0:
            continue
        depth = 0
        comma = -1
        for i in range(open_idx + 1, close):
            c = nostr[i]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
            elif c == "," and depth == 0:
                comma = i
                break
        if comma < 0:
            continue
        spans.append((comma + 1, close))
        _p1e_blank(kchars, nchars, comma + 1, close)
        fired.add(_G2_PY_ISINSTANCE)
    if spans:
        lits = _p1e_remove_literals_in_spans(lits, keep, spans)
    return "".join(kchars), "".join(nchars), lits, fired


# Java/C# constructor declaration: modifiers directly followed by the class identifier and '('.
# A method declaration has a return type before the name, so it is NOT matched (e.g.
# "private static String md5Hex(...)" stays reported: helper methods are real usages).
_P1E_CLIKE_CTOR_RX = re.compile(
    r"^\s*(?:@[A-Za-z_]\w*(?:\s*\([^)]*\))?\s+)*"
    r"(?:(?:public|protected|private)\s+)+"
    r"([A-Z][A-Za-z0-9_]*)\s*\("
)

_P1E_SER_ANNOT_RX = re.compile(
    r"@(?:SerializedName|JsonProperty|JsonAlias|JsonField|JSONField|JsonName|JsonGetter|JsonSetter|"
    r"XmlElement|XmlAttribute|XmlElementRef|XmlValue|XmlAccessorType|Column)\b"
)


def _p1e_guard_clike_constructor(keep: str, nostr: str, lits: list[str]) -> tuple[str, str, list[str], set[str]]:
    """G2: mask the class identifier of a Java/C# constructor declaration line."""
    fired: set[str] = set()
    m = _P1E_CLIKE_CTOR_RX.match(nostr)
    if not m or not _p1e_has_alg_token(m.group(1)):
        return keep, nostr, lits, fired
    kchars, nchars = list(keep), list(nostr)
    _p1e_blank(kchars, nchars, m.start(1), m.end(1))
    fired.add(_G2_CLIKE_CTOR)
    return "".join(kchars), "".join(nchars), lits, fired


def _p1e_guard_serialization_annotations(keep: str, nostr: str, lits: list[str]) -> tuple[str, str, list[str], set[str]]:
    """G3: mask serialization/binding annotation arguments (@SerializedName("md5") ...)."""
    fired: set[str] = set()
    spans: list[tuple[int, int]] = []
    kchars, nchars = list(keep), list(nostr)
    for m in _P1E_SER_ANNOT_RX.finditer(nostr):
        j = m.end()
        while j < len(nostr) and nostr[j] in " \t":
            j += 1
        if j >= len(nostr) or nostr[j] != "(":
            continue
        close = _p1e_find_close(nostr, j, "(", ")")
        if close < 0:
            continue
        spans.append((m.start(), close + 1))
        _p1e_blank(kchars, nchars, m.start(), close + 1)
        fired.add(_G3_SER_ANNOT)
    if spans:
        lits = _p1e_remove_literals_in_spans(lits, keep, spans)
    return "".join(kchars), "".join(nchars), lits, fired


# String-literal guards ------------------------------------------------------

_P1E_CLASS_LITERAL_RX = re.compile(r"^[A-Z][A-Za-z0-9]*$")
_P1E_CLASS_SUFFIXES = (
    "Request", "RequestProperties", "Properties", "Exception", "Error", "Handler", "Factory",
    "Builder", "Helper", "Helpers", "Util", "Utils", "Client", "Service", "ServiceImpl", "Config",
    "Configuration", "Context", "Provider", "Manager", "Codec", "Token", "Payload", "Header",
    "Entry", "Item", "Info", "Result", "Response", "Event", "Listener", "Filter", "Validator",
    "Verifier", "Signer", "Generator", "Processor", "Converter", "Translator", "Mapper",
    "Source", "Sink", "Tester", "Fixture",
)
# HTTP header name: >=3 hyphen-separated tokens, starts upper-case, ends with -Sha1/-Md5.
_P1E_HEADER_LITERAL_RX = re.compile(
    r"^[A-Z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+-(?:Sha-?1|SHA-?1|Md5|MD5)$"
)
# kebab-case CLI option: lower-case tokens, >=3 of them, begins with a flag verb/word.
_P1E_KEBAB_RX = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+){2,}$")
_P1E_FLAG_WORDS = frozenset(
    "allow disallow enable disable enabled disabled forbid force permit deny require prefer skip ignore "
    "insecure legacy strict verbose use no non min max".split()
)


def _p1e_literal_guard_reason(cand: str) -> str | None:
    """G2/G3 guards on a whole string literal candidate (quotes included)."""
    if len(cand) < 2 or cand[0] not in "\"'" or cand[-1] != cand[0]:
        return None
    inner = cand[1:-1]
    if not inner:
        return None
    # G2 class-name-shaped literal: PascalCase identifier ending in a class-like suffix
    # (e.g. "SCRAMSHA1BindRequest", "CRAMMD5BindRequest").  Algorithm names such as
    # "SHA256withECDSA" / "MD5withRSA" / "HmacSHA1" do not end in one of these suffixes.
    if _P1E_CLASS_LITERAL_RX.match(inner) and any(c.islower() for c in inner) and any(c.isupper() for c in inner):
        if inner.endswith(_P1E_CLASS_SUFFIXES) and _p1e_has_alg_token(inner):
            return _G2_CLASS_LITERAL
    # G3 HTTP header name (mixed case, >=3 hyphenated tokens, -Sha1/-Md5 suffix)
    if inner != inner.upper() and _P1E_HEADER_LITERAL_RX.match(inner) and _p1e_has_alg_token(inner):
        return _G3_HEADER_LITERAL
    # G3 kebab-case CLI option name (lower-case, >=3 tokens, starts with a flag word)
    if _P1E_KEBAB_RX.match(inner) and inner.split("-", 1)[0] in _P1E_FLAG_WORDS and _p1e_has_alg_token(inner):
        return _G3_KEBAB_FLAG
    return None


def _p1e_guard_literal_candidates(lits: list[str]) -> tuple[list[str], set[str]]:
    fired: set[str] = set()
    if not lits:
        return lits, fired
    out: list[str] = []
    for cand in lits:
        reason = _p1e_literal_guard_reason(cand)
        if reason is None:
            out.append(cand)
        else:
            fired.add(reason)
    return out, fired


# Metadata field getter: JavaBean getter / Python snake getter whose name ends in the
# algorithm token after another word (getImageMd5(), getContentMD5() ...).  A helper whose
# whole name after the prefix is the algorithm token (getMD5(), getMD5(x)) is NOT matched.
_P1E_META_GETTER_JAVA_RX = re.compile(r"\b((?:get|is|has|set)[A-Z][A-Za-z0-9_]*?(?:Md5|MD5))\s*\(")
_P1E_META_GETTER_PY_RX = re.compile(r"\b((?:get|is|has|set)_[a-z0-9_]+_md5)\s*\(")


def _p1e_guard_metadata_getters(keep: str, nostr: str) -> tuple[str, str, set[str]]:
    """G3: mask metadata field getter identifiers (imageMd5, contentMD5 ...)."""
    fired: set[str] = set()
    spans: list[tuple[int, int]] = []
    for rx in (_P1E_META_GETTER_JAVA_RX, _P1E_META_GETTER_PY_RX):
        for m in rx.finditer(nostr):
            spans.append((m.start(1), m.end(1)))
            fired.add(_G3_META_GETTER)
    if not spans:
        return keep, nostr, fired
    kchars, nchars = list(keep), list(nostr)
    for s, e in spans:
        _p1e_blank(kchars, nchars, s, e)
    return "".join(kchars), "".join(nchars), fired


def _apply_p1e_line_guards(
    rel: str, keep_line: str, nostr_line: str, literals: list[str]
) -> tuple[str, str, list[str], set[str]]:
    """Return (guarded keep line, guarded nostr line, remaining literals, fired guard ids)."""
    fired: set[str] = set()
    keep, nostr, lits = keep_line, nostr_line, list(literals)
    lower = rel.lower()
    if lower.endswith(".py"):
        keep, nostr, lits, f = _p1e_guard_python_typing(keep, nostr, lits)
        fired |= f
    elif lower.endswith((".java", ".cs")):
        keep, nostr, lits, f = _p1e_guard_clike_constructor(keep, nostr, lits)
        fired |= f
        keep, nostr, lits, f = _p1e_guard_serialization_annotations(keep, nostr, lits)
        fired |= f
    lits, f = _p1e_guard_literal_candidates(lits)
    fired |= f
    keep, nostr, f = _p1e_guard_metadata_getters(keep, nostr)
    fired |= f
    return keep, nostr, lits, fired


# ---------------------------------------------------------------------------
# E4-P1f — opt-in generic refinement (include_p1f_guards=True, requires P1e)
# ---------------------------------------------------------------------------
# Grounded in the E4-P1e held-out v2 error analysis (precision 70.0%, recall 62.3%).
# Every guard/pattern below is generic: no repository, package, file or class name is
# hard-coded.  The flag is opt-in; with it off the P1d and P1e paths are byte-for-byte
# unchanged.  P1f does two things on top of P1e:
#
#   FP guards (only remove matches; a line is masked and re-matched, so a real call on
#   the same line is still reported):
#     F1  parser-generator output files (ANTLR/JavaCC/JFlex/... header, or generated-parser
#         runtime structure) — file-level exclusion, recorded in the CBOM summary.
#     F2  parser plumbing structure in hand-written token tables: numeric token-ID constant
#         tables, literal-name vocabulary arrays, TerminalNode accessors, boolean token-flag
#         tables and grammar case labels inside parser-structure files.
#     F3  display-name accessor strings (String Name() { return "MD5"; }) and Java/C# method
#         declaration lines whose algorithm token is only the declared method name.
#     F4  wrong-algorithm cross-check: a CBC mode enum beside a non-AES cipher token (e.g.
#         TRIPLE_DES + BlockCipherMode.CBC) is not AES-CBC.
#     F5  string literals that are file-name/path arguments of path APIs (resolve("rsa_id")).
#     F6  Python ``__all__`` export-name string lists.
#
#   Recall wrapper patterns (extra code patterns on existing rules):
#     R02  curve helper names carrying the curve (secp256r1*Params...)
#     R04/R05  ``<hashvar>.digest(...)`` calls where the variable name carries the hash
#     R08  Android KeyPairGeneratorSpec / RSAKeyGenParameterSpec key-spec builders; a
#          ``cipher.init(Cipher.*_MODE, ...)`` line inside a file with RSA algorithm context;
#          a multi-line ``getInstance(`` call whose algorithm literal is on a later line
#     R10  ECDSA key-helper calls (<verb>ECDSA...Key...( ...)) and JWT
#          ``signWith/verifyWith(...ecdsa...)`` calls

P1F_GUARDS_VERSION = "e4-p1f-v1"

_F1_GENERATED_PARSER = "F1_generated_parser_file"
_F2_TOKEN_ID_CONSTANT = "F2_parser_token_id_constant"
_F2_VOCABULARY_ARRAY = "F2_parser_vocabulary_array"
_F2_TERMINALNODE_ACCESSOR = "F2_terminalnode_accessor"
_F2_TOKEN_FLAG_TABLE = "F2_parser_token_flag_table"
_F2_GRAMMAR_CASE_LABEL = "F2_parser_grammar_case_label"
_F3_DISPLAY_NAME_STRING = "F3_display_name_accessor_string"
_F3_METHOD_DECLARATION = "F3_method_declaration_name"
_F4_NON_AES_CBC = "F4_non_aes_cbc_context"
_F5_PATH_ARGUMENT_LITERAL = "F5_path_argument_literal"
_F6_PY_ALL_EXPORT = "F6_python_all_export_string"

P1F_GUARD_IDS: tuple[str, ...] = (
    _F1_GENERATED_PARSER, _F2_TOKEN_ID_CONSTANT, _F2_VOCABULARY_ARRAY, _F2_TERMINALNODE_ACCESSOR,
    _F2_TOKEN_FLAG_TABLE, _F2_GRAMMAR_CASE_LABEL, _F3_DISPLAY_NAME_STRING, _F3_METHOD_DECLARATION,
    _F4_NON_AES_CBC, _F5_PATH_ARGUMENT_LITERAL, _F6_PY_ALL_EXPORT,
)

# --- F1: parser-generator output files -------------------------------------

_P1F_PARSER_GENERATORS = (
    r"(?:ANTLR|JavaCC|JJTree|JFlex|SableCC|CUP|Bison|Yacc|Flex|re2c|Ragel|Pest|LALRPOP|Goyacc|Tree-sitter)"
)
_P1F_PARSER_GEN_HEADER_RX = re.compile(
    r"(?:Generated\s+from\s+\S+.*\s+by\s+" + _P1F_PARSER_GENERATORS + r"\b"
    r"|Generated\s+by\s+" + _P1F_PARSER_GENERATORS + r"\b"
    r"|Code\s+generated\s+by\s+" + _P1F_PARSER_GENERATORS + r"\b)",
    re.I,
)
_P1F_PARSER_CLASS_RX = re.compile(
    r"(?:\bextends\s+(?:Parser|Lexer)\b|\bclass\s+\w+\s*\(\s*(?:Parser|Lexer)\s*\)"
    r"|\bclass\s+\w+\s*:\s*(?:Parser|Lexer)\b)"
)


def _p1f_is_generated_parser_file(rel: str, text: str) -> bool:
    """F1: True when a code file is generated parser/lexer output."""
    lower = rel.lower()
    if not lower.endswith((".java", ".cs", ".py")):
        return False
    head = "\n".join(text.splitlines()[:40])
    if _P1F_PARSER_GEN_HEADER_RX.search(head):
        return True
    probe = text[:6000].lower()
    if ("antlr" in probe) and _P1F_PARSER_CLASS_RX.search(text):
        return True
    return False


# --- F2: parser plumbing structure ------------------------------------------

_P1F_PARSER_SUPPORT_RX = re.compile(
    r"\b_LITERAL_NAMES\b|\b_SYMBOLIC_NAMES\b|\bgetVocabulary\s*\(|\bTerminalNode\b|\bVocabularyImpl\b|org\.antlr\.|Antlr4\.Runtime"
)
_P1F_GENERATED_HEADER_RX = re.compile(
    r"<auto-generated>|@generated|DO NOT EDIT|Code generated by|Automatically generated"
    r"|This file (?:was|is) (?:auto)?generated|Generated by|Generated from",
    re.I,
)
_P1F_TOKEN_ID_TOKEN_RX = re.compile(r"\b[A-Z][A-Z0-9_]*\s*=\s*-?\d+")


def _p1f_is_parser_support_file(text: str) -> bool:
    """F2: True when a file is parser-structure code (generated parser runtime or token table).

    Either an ANTLR/parser-generator runtime structure is present, or the file carries a
    generated-file header AND defines a token-ID table (>= 20 numeric uppercase constants).
    A plain file that merely has a few ``static final int`` constants is NOT parser support.
    """
    if _P1F_PARSER_SUPPORT_RX.search(text):
        return True
    head = "\n".join(text.splitlines()[:20])
    if _P1F_GENERATED_HEADER_RX.search(head):
        return len(_P1F_TOKEN_ID_TOKEN_RX.findall(text)) >= 20
    return False
_P1F_TOKEN_ID_LINE_RX = re.compile(
    r"^\s*(?:(?:public|private|protected|static|final|internal)\s+)*(?:int\s+)?"
    r"[A-Z][A-Z0-9_]*\s*=\s*-?\d+\s*(?:,\s*[A-Z][A-Z0-9_]*\s*=\s*-?\d+\s*)*(?:,|;)?\s*$"
)
_P1F_TERMINALNODE_RX = re.compile(
    r"^\s*(?:(?:public|protected|private|static|final)\s+)*TerminalNode\s+[A-Za-z_]\w*\s*\(\s*\)\s*\{\s*return\s+getToken\s*\("
)
_P1F_TOKEN_FLAG_TABLE_RX = re.compile(
    r"^\s*[A-Za-z_]\w*\s*\[\s*([A-Z][A-Z0-9_]*)\s*\]\s*=\s*(?:true|false)\s*;\s*$"
)
_P1F_GRAMMAR_CASE_RX = re.compile(r"^\s*case\s+([A-Z][A-Z0-9_]*)\s*:\s*$")
_P1F_QUOTED_LITERAL_RX = re.compile(r'"[^"\n]*"|\'[^\'\n]*\'')


def _p1f_is_vocabulary_array_line(keep_line: str) -> bool:
    """True when a line is only a comma-separated list of quoted string literals (>=2)."""
    s = keep_line.strip()
    if s.startswith("{"):
        s = s[1:]
    if s.endswith("},") or s.endswith("}"):
        s = s[:-2] if s.endswith("} ,") else s.rstrip(",")[:-1]
    parts = [p.strip() for p in s.split(",") if p.strip()]
    if len(parts) < 2:
        return False
    for p in parts:
        if not re.fullmatch(r'"[^"\n]*"|\'[^\'\n]*\'', p):
            return False
    return True


# --- F3: display-name accessor strings / method declaration names -----------

_P1F_BARE_ALG_NAME_RX = re.compile(r"^(?:hmac[-_]?)?(?:md5|sha-?\d+|rsa|dsa|ecdsa|aes\d*)$", re.I)
_P1F_DISPLAY_ACCESSOR_RX = re.compile(
    r"\b(?:String|CharSequence|string)\s+(?:Name|getName|DisplayName|getDisplayName|Title|getTitle|Label|getLabel"
    r"|Description|getDescription|Alias|getAlias)\s*\(\s*\)\s*(?:throws\s+[\w.,\s]+)?\{?\s*$"
)
_P1F_METHOD_MODS_RX = re.compile(
    r"^\s*(?:@\w+(?:\([^)]*\))?\s+)*"
    r"(?:(?:public|protected|private|static|final|abstract|synchronized|native|default|internal|virtual|override|async|extern|unsafe|new)\s+)*"
)
# A method declaration has a return type before the name (constructors are handled by the P1e
# constructor guard; on purpose they are NOT masked here).
_P1F_METHOD_DECL_REST_RX = re.compile(
    r"^(?:[\w.$<>\[\],?]+\s+)+"
    r"([A-Za-z_]\w*)\s*\([^;{}]*\)\s*(?:throws\s+[\w.,\s]+)?\{\s*$"
)
_P1F_CONTROL_LINE_RX = re.compile(r"^\s*(?:if|for|while|switch|catch|else|try|do|return|throw|new|case|synchronized)\b")


def _p1f_method_decl_name_span(nostr: str) -> tuple[int, int] | None:
    """(start, end) of the declared method-name identifier on a Java/C# method declaration line."""
    if _P1F_CONTROL_LINE_RX.match(nostr):
        return None
    m_mods = _P1F_METHOD_MODS_RX.match(nostr)
    rest_start = m_mods.end() if m_mods else 0
    m = _P1F_METHOD_DECL_REST_RX.match(nostr[rest_start:])
    if not m:
        return None
    return rest_start + m.start(1), rest_start + m.end(1)


# --- F4: non-AES cipher context for CBC mode enums --------------------------

_P1F_NON_AES_CIPHER_RX = re.compile(
    r"\b(?:TRIPLE_?DES\w*|3DES\w*|DESede\w*|DES_?EDE\w*|DES\d*\b|BLOWFISH\w*|Blowfish\w*|RC2\w*|RC4\w*|ARC4\w*"
    r"|CAST\d*\w*|IDEA\w*|CAMELLIA\w*|Camellia\w*|SM4\w*|CHACHA20\w*|ChaCha20\w*|SALSA20\w*|TWOFISH\w*|Twofish\w*)"
)
_P1F_AES_TOKEN_RX = re.compile(r"AES|Aes")


# --- F5: path/file-name argument literals -----------------------------------

_P1F_PATH_CALL_RX = re.compile(
    r"(?:\.\s*)?\b(?:resolve|resolveSibling|getPath|Path\.of|Paths\.get|new\s+File|File|FileInputStream"
    r"|FileOutputStream|open|join|joinpath|Path|path)\s*\(\s*$"
)


def _p1f_literal_in_path_call(keep_line: str, cand: str) -> bool:
    """F5: True when the quoted literal candidate is a direct argument of a path-like call."""
    if len(cand) < 2 or cand[0] not in "\"'":
        return False
    inner = cand[1:-1]
    if not inner:
        return False
    rx = re.compile(r"[\"']" + re.escape(inner) + r"[\"']")
    for m in rx.finditer(keep_line):
        if _P1F_PATH_CALL_RX.search(keep_line[:m.start()]):
            return True
    return False


# --- F6: Python __all__ export lists ----------------------------------------


def _p1f_python_all_lines(lines: list[str]) -> set[int]:
    """1-based line numbers covered by a module-level ``__all__ = [...]`` assignment."""
    out: set[int] = set()
    i, n = 0, len(lines)
    while i < n:
        if re.match(r"^\s*__all__\s*(?::\s*[^=]+)?=\s*[\[\(]", lines[i]):
            depth = lines[i].count("[") + lines[i].count("(") - lines[i].count("]") - lines[i].count(")")
            out.add(i + 1)
            j = i
            while depth > 0 and j + 1 < n:
                j += 1
                out.add(j + 1)
                depth += lines[j].count("[") + lines[j].count("(") - lines[j].count("]") - lines[j].count(")")
                if depth <= 0:
                    break
            i = j + 1
        else:
            i += 1
    return out


# --- P1f recall wrapper patterns (extra code patterns on existing rules) ----

P1F_EXTRA_CODE_PATTERNS: dict[str, tuple[str, ...]] = {
    "QMIG-R02": (
        r"\bsecp256r1[A-Za-z0-9_]*Param[A-Za-z0-9_]*\b",
        r"\bSECP256R1[A-Za-z0-9_]*Param[A-Za-z0-9_]*\b",
    ),
    "QMIG-R04": (
        r"(?i)\b[A-Za-z0-9_]*sha-?1[A-Za-z0-9_]*\s*\.\s*digest\s*\(",
    ),
    "QMIG-R05": (
        r"(?i)\b[A-Za-z0-9_]*md5[A-Za-z0-9_]*\s*\.\s*digest\s*\(",
    ),
    "QMIG-R08": (
        r"\bKeyPairGeneratorSpec\b",
        r"\bRSAKeyGenParameterSpec\b",
    ),
    "QMIG-R10": (
        # ECDSA key helper: <verb>ECDSA<...>Key<...>(  e.g. toPrivateECDSAKey(, genECDSAKeyPair(, newECDSAKeyFactory(
        r"\b[A-Za-z_][A-Za-z0-9_]*ECDSA[A-Za-z0-9_]*Key[A-Za-z0-9_]*\s*\(",
        r"(?i)\.\s*(?:signWith|verifyWith)\s*\([^)]*\becdsa\w*",
    ),
}


# --- P1f file context (cross-line context, per-file precompute) -------------

_P1F_CIPHER_INIT_RX = re.compile(
    r"\b[A-Za-z_]\w*\s*\.\s*init\s*\(\s*(?:javax\.crypto\.)?Cipher\s*\.\s*"
    r"(?:ENCRYPT|DECRYPT|WRAP|UNWRAP|PRIVATE|PUBLIC|SECRET)_MODE\b"
)
_P1F_GETINSTANCE_OPEN_RX = re.compile(r"\bgetInstance\s*\(\s*$")
_P1F_RSA_TRANSFORMATION_RX = re.compile(r"(?i)[\"']RSA(?:/[A-Za-z0-9/._-]+)?[\"']")
_P1F_CIPHER_ASSIGN_RX = re.compile(
    r"([A-Za-z_]\w*)\s*=\s*(?:javax\.crypto\.)?Cipher\s*\.\s*getInstance\s*\(\s*([^)]*)\)"
)
_P1F_STRING_LITERAL_RX = re.compile(r'"((?:\\.|[^"\\])*)"')


def _p1f_first_string_literal(expr: str) -> str | None:
    m = re.search(r'"(?:\\.|[^"\\])*"', expr)
    return m.group(0) if m else None


@dataclass
class _P1fFileContext:
    clike: bool
    parser_support: bool
    display_accessor_lines: set[int]
    python_all_lines: set[int]
    extra_hits: dict[int, set[str]]


def _p1f_build_file_context(
    rel: str, text: str, keep_lines: list[str], nostr_lines: list[str], rules: list[Rule]
) -> _P1fFileContext:
    lower = rel.lower()
    clike = lower.endswith((".java", ".cs"))
    parser_support = _p1f_is_parser_support_file(text)
    display_lines: set[int] = set()
    extra: dict[int, set[str]] = {}
    if clike:
        n = len(nostr_lines)
        for i, line in enumerate(nostr_lines):
            if "{" in line and _P1F_DISPLAY_ACCESSOR_RX.search(line):
                depth = 0
                for j in range(i, min(n, i + 25)):
                    depth += nostr_lines[j].count("{") - nostr_lines[j].count("}")
                    display_lines.add(j + 1)
                    if depth <= 0:
                        break
        # P1f context: cipher.init(Cipher.*_MODE, ...) on a Cipher variable created from an RSA
        # transformation (the transformation literal is on the assignment line or a resolved constant)
        env = _resolve_java_constants(keep_lines)
        for i in range(n):
            m_assign = _P1F_CIPHER_ASSIGN_RX.search(keep_lines[i])
            if not m_assign:
                continue
            var, arg = m_assign.group(1), m_assign.group(2).strip()
            lit = _p1f_first_string_literal(arg)
            if lit is None:
                ident = re.sub(r"\s+", "", arg).split(".")[-1]
                val = env.get(ident)
                if val is not None:
                    lit = '"' + val + '"'
            if not (lit and _P1F_RSA_TRANSFORMATION_RX.fullmatch(lit)):
                continue
            for j in range(i + 1, min(n, i + 25)):
                if re.match(r"^\s*(?:[A-Za-z_][\w<>\[\],.]*\s+)?" + re.escape(var) + r"\s*=", nostr_lines[j]):
                    break
                if re.search(
                    r"\b" + re.escape(var) + r"\s*\.\s*init\s*\(\s*(?:javax\.crypto\.)?Cipher\s*\.\s*"
                    r"(?:ENCRYPT|DECRYPT|WRAP|UNWRAP|PRIVATE|PUBLIC|SECRET)_MODE\b",
                    nostr_lines[j],
                ):
                    extra.setdefault(j + 1, set()).add("QMIG-R08")
        # P1f context: multi-line getInstance( ... ) call whose algorithm literal is on a later line
        for i, line in enumerate(nostr_lines):
            if not _P1F_GETINSTANCE_OPEN_RX.search(line):
                continue
            hits: set[str] = set()
            for j in range(i + 1, min(n, i + 7)):
                for m in _P1F_STRING_LITERAL_RX.finditer(keep_lines[j]):
                    lit = '"' + m.group(1) + '"'
                    if _looks_like_file_reference(lit):
                        continue
                    for rule in rules:
                        if any(re.fullmatch(p, lit) for p in rule.literal_patterns):
                            hits.add(rule.rule_id)
                if ")" in nostr_lines[j]:
                    break
            if hits:
                extra.setdefault(i + 1, set()).update(hits)
    py_all = _p1f_python_all_lines(text.splitlines()) if lower.endswith(".py") else set()
    return _P1fFileContext(
        clike=clike, parser_support=parser_support, display_accessor_lines=display_lines,
        python_all_lines=py_all, extra_hits=extra,
    )


def _p1f_blank_out(kchars: list[str], nchars: list[str], start: int, end: int) -> None:
    for chars in (kchars, nchars):
        for i in range(max(0, start), min(end, len(chars))):
            if chars[i] not in ("\n", "\r"):
                chars[i] = " "


def _apply_p1f_line_guards(
    ctx: _P1fFileContext | None, idx: int, keep_line: str, nostr_line: str, literals: list[str]
) -> tuple[str, str, list[str], set[str]]:
    """Return (guarded keep line, guarded nostr line, remaining literals, fired guard ids)."""
    fired: set[str] = set()
    if ctx is None:
        return keep_line, nostr_line, list(literals), fired
    keep, nostr, lits = keep_line, nostr_line, list(literals)
    kchars, nchars = list(keep), list(nostr)
    # F6: Python __all__ export-name string list
    if idx in ctx.python_all_lines and lits:
        for m in _LITERAL_IN_SPAN_RX.finditer(keep):
            _p1f_blank_out(kchars, nchars, m.start(), m.end())
        lits = []
        fired.add(_F6_PY_ALL_EXPORT)
        keep, nostr = "".join(kchars), "".join(nchars)
        kchars, nchars = list(keep), list(nostr)
    # F3: display-name accessor returning a bare algorithm name string
    if idx in ctx.display_accessor_lines and lits:
        kept: list[str] = []
        for cand in lits:
            inner = cand[1:-1] if len(cand) >= 2 else cand
            if _P1F_BARE_ALG_NAME_RX.match(inner):
                fired.add(_F3_DISPLAY_NAME_STRING)
            else:
                kept.append(cand)
        lits = kept
    # F2: TerminalNode accessor (self-identifying generated-parser plumbing)
    blank_line = bool(_P1F_TERMINALNODE_RX.match(nostr))
    if blank_line:
        fired.add(_F2_TERMINALNODE_ACCESSOR)
    elif ctx.parser_support:
        if _P1F_TOKEN_ID_LINE_RX.match(nostr) and _p1e_has_alg_token(nostr):
            blank_line = True
            fired.add(_F2_TOKEN_ID_CONSTANT)
        else:
            m_flag = _P1F_TOKEN_FLAG_TABLE_RX.match(nostr)
            m_case = _P1F_GRAMMAR_CASE_RX.match(nostr)
            if m_flag and _p1e_has_alg_token(m_flag.group(1)):
                blank_line = True
                fired.add(_F2_TOKEN_FLAG_TABLE)
            elif m_case and _p1e_has_alg_token(m_case.group(1)):
                blank_line = True
                fired.add(_F2_GRAMMAR_CASE_LABEL)
            elif _p1e_has_alg_token(keep) and _p1f_is_vocabulary_array_line(keep):
                blank_line = True
                fired.add(_F2_VOCABULARY_ARRAY)
    if blank_line:
        _p1f_blank_out(kchars, nchars, 0, len(keep))
        return "".join(kchars), "".join(nchars), [], fired
    # F3: Java/C# method declaration (return type + name): the declared name is masked
    # unconditionally and the line is re-matched afterwards, so a real call in the same line's
    # body is still reported.  Constructors are left to the P1e constructor guard.
    if ctx.clike and idx not in ctx.display_accessor_lines:
        span = _p1f_method_decl_name_span(nostr)
        if span is not None:
            _p1f_blank_out(kchars, nchars, span[0], span[1])
            fired.add(_F3_METHOD_DECLARATION)
    # F4: CBC mode enum beside a non-AES cipher token (wrong-algorithm cross-check)
    if _P1F_NON_AES_CIPHER_RX.search(nostr) and not _P1F_AES_TOKEN_RX.search(nostr):
        hit = False
        for i2 in range(len(nostr) - 2):
            if nostr[i2:i2 + 3] == "CBC":
                before = nostr[i2 - 1] if i2 > 0 else " "
                after = nostr[i2 + 3] if i2 + 3 < len(nostr) else " "
                if not (before.isalnum() or before == "_") and not (after.isalnum() or after == "_"):
                    _p1f_blank_out(kchars, nchars, i2, i2 + 3)
                    hit = True
        if hit:
            fired.add(_F4_NON_AES_CBC)
    # F5: file-name / path argument string literals
    if lits:
        kept = []
        for cand in lits:
            if _p1f_literal_in_path_call(keep, cand):
                fired.add(_F5_PATH_ARGUMENT_LITERAL)
            else:
                kept.append(cand)
        lits = kept
    return "".join(kchars), "".join(nchars), lits, fired


# ---------------------------------------------------------------------------
# E4-P1g — opt-in recall refinement (include_p1g_guards=True, requires P1f)
# ---------------------------------------------------------------------------
# Grounded in the E4-P1f held-out v3 error analysis (recall 90.5%; 9 missed usage sites
# in three families).  Every pattern is generic: no repository, package, file or class
# name is hard-coded.  The flag is opt-in; with it off the P1d/P1e/P1f paths are
# byte-for-byte unchanged.  P1g only ADDS occurrence hits on existing rules (nothing is
# removed); each occurrence that exists only because of P1g is recorded in the CBOM
# summary under ``p1g_refinement``:
#
#   P1G1  AES-CBC cipher init: ``cipher.init(Cipher.*_MODE, ...)`` in the same file after
#         the cipher variable was created from an AES/CBC transformation (literal or
#         resolved constant) -> QMIG-R12 (mirrors the P1f RSA init context -> QMIG-R08).
#   P1G2  Android Keystore CBC block mode: ``setBlockModes(...BLOCK_MODE_CBC)`` inside an
#         AES key context (KEY_ALGORITHM_AES / KeyGenerator.getInstance("AES") nearby)
#         -> QMIG-R12.
#   P1G3  Python curve type check: ``isinstance(x, ec.SECP256R1)`` — the P1e isinstance
#         type guard masks the type argument — restored as a QMIG-R02 hit.
#   P1G4  ``<md5var>.update(...)`` calls whose variable name carries md5 -> QMIG-R05.
#   P1G5  JWK curve identifier ``"crv": "P-256"`` (escaped or plain quotes, or
#         secp256r1) -> QMIG-R02.

P1G_VERSION = "e4-p1g-v1"
P1G_PATTERN_IDS: tuple[str, ...] = (
    "P1G1_aes_cbc_cipher_init",
    "P1G2_aes_setblockmodes_cbc",
    "P1G3_python_isinstance_secp256r1",
    "P1G4_md5_update_call",
    "P1G5_jwk_crv_p256",
)

_P1G_AES_CBC_TRANSFORMATION_RX = re.compile(r"(?i)[\"']AES/CBC(?:/[A-Za-z0-9]+)?[\"']")
_P1G_CIPHER_INIT_RX = (
    r"\b{var}\s*\.\s*init\s*\(\s*(?:javax\.crypto\.)?Cipher\s*\.\s*"
    r"(?:ENCRYPT|DECRYPT|WRAP|UNWRAP|PRIVATE|PUBLIC|SECRET)_MODE\b"
)
_P1G_SET_BLOCK_MODES_RX = re.compile(r"\bsetBlockModes\s*\([^)]*\bBLOCK_MODE_CBC\b")
_P1G_AES_KEY_CONTEXT_RX = re.compile(
    r"\bKEY_ALGORITHM_AES\b"
    r"|(?:\bKeyGenerator\s*\.\s*getInstance|\bCipher\s*\.\s*getInstance)\s*\(\s*[\"']AES(?:/[A-Za-z0-9]+)?[\"']"
)
_P1G_SECP256R1_TYPE_RX = re.compile(r"\b(?:ec\.)?SECP256R1\b")
_P1G_MD5_UPDATE_RX = re.compile(r"(?i)\b[A-Za-z0-9_]*md5[A-Za-z0-9_]*\s*\.\s*update\s*\(")
_P1G_JWK_CRV_P256_RX = re.compile(
    r"\\?[\"']crv\\?[\"']\s*:\s*\\?[\"'](?:P-256|secp256r1)\\?[\"']", re.I
)


@dataclass
class _P1gFileContext:
    extra_hits: dict[int, dict[str, str]]  # 1-based line -> {rule_id: pattern_id}


def _p1g_isinstance_secp256r1(nostr_line: str) -> bool:
    """True when an isinstance()/issubclass() type argument names the P-256 curve class."""
    for m in _P1E_PY_ISINSTANCE_RX.finditer(nostr_line):
        open_idx = m.end() - 1
        close = _p1e_find_close(nostr_line, open_idx, "(", ")")
        if close < 0:
            continue
        depth = 0
        comma = -1
        for i in range(open_idx + 1, close):
            c = nostr_line[i]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
            elif c == "," and depth == 0:
                comma = i
                break
        if comma < 0:
            continue
        if _P1G_SECP256R1_TYPE_RX.search(nostr_line[comma + 1:close]):
            return True
    return False


def _p1g_build_file_context(
    rel: str, text: str, keep_lines: list[str], nostr_lines: list[str]
) -> _P1gFileContext:
    lower = rel.lower()
    extra: dict[int, dict[str, str]] = {}
    n = min(len(keep_lines), len(nostr_lines))
    if lower.endswith((".java", ".cs")):
        env = _resolve_java_constants(keep_lines)
        for i in range(n):
            # P1G1: cipher.init(Cipher.*_MODE, ...) on a Cipher made from an AES/CBC transformation
            m_assign = _P1F_CIPHER_ASSIGN_RX.search(keep_lines[i])
            if m_assign:
                var, arg = m_assign.group(1), m_assign.group(2).strip()
                lit = _p1f_first_string_literal(arg)
                if lit is None:
                    ident = re.sub(r"\s+", "", arg).split(".")[-1]
                    val = env.get(ident)
                    if val is not None:
                        lit = '"' + val + '"'
                if lit and _P1G_AES_CBC_TRANSFORMATION_RX.fullmatch(lit):
                    init_rx = re.compile(_P1G_CIPHER_INIT_RX.format(var=re.escape(var)))
                    for j in range(i + 1, min(n, i + 25)):
                        if re.match(
                            r"^\s*(?:[A-Za-z_][\w<>\[\],.]*\s+)?" + re.escape(var) + r"\s*=",
                            nostr_lines[j],
                        ):
                            break
                        if init_rx.search(nostr_lines[j]):
                            extra.setdefault(j + 1, {})["QMIG-R12"] = "P1G1_aes_cbc_cipher_init"
            # P1G2: setBlockModes(...BLOCK_MODE_CBC) in an AES key context
            if _P1G_SET_BLOCK_MODES_RX.search(nostr_lines[i]):
                lo, hi = max(0, i - 12), min(n, i + 13)
                if any(_P1G_AES_KEY_CONTEXT_RX.search(keep_lines[k]) for k in range(lo, hi)):
                    extra.setdefault(i + 1, {})["QMIG-R12"] = "P1G2_aes_setblockmodes_cbc"
    elif lower.endswith(".py"):
        for i in range(n):
            if _p1g_isinstance_secp256r1(nostr_lines[i]):
                extra.setdefault(i + 1, {})["QMIG-R02"] = "P1G3_python_isinstance_secp256r1"
    if lower.endswith((".java", ".cs", ".py")):
        for i in range(n):
            if _P1G_MD5_UPDATE_RX.search(nostr_lines[i]):
                extra.setdefault(i + 1, {})["QMIG-R05"] = "P1G4_md5_update_call"
            if _P1G_JWK_CRV_P256_RX.search(keep_lines[i]):
                extra.setdefault(i + 1, {})["QMIG-R02"] = "P1G5_jwk_crv_p256"
    return _P1gFileContext(extra_hits=extra)


def scan_fixtures(
    fixtures_dir: str | Path,
    application_name: str = "legacy-insurance-core-fixtures",
    *,
    include_extended_languages: bool = False,
    include_extended_rules: bool = False,
    include_p1e_guards: bool = False,
    include_p1f_guards: bool = False,
    include_p1g_guards: bool = False,
) -> dict[str, Any]:
    """Scan fixtures and return a deterministic CBOM document.

    ``include_extended_languages`` enables Java/Spring and C#/.NET source
    scanning.  It is intentionally opt-in for backward compatibility with the
    original 51-test PoC and its baseline CBOM; production callers can enable
    it for a full JVM/.NET inventory.

    ``include_extended_rules`` switches the code rules to ``EXTENDED_RULES``
    (broadened algorithm-name/OID/transformation matching plus comment and
    docstring masking).  It is also opt-in so the default fixture CBOM stays
    byte-for-byte reproducible.

    ``include_p1e_guards`` (requires ``include_extended_rules=True``) adds the
    E4-P1e generic false-positive guards (development-support path exclusion,
    declaration/type-context masking and non-crypto string-identifier filtering).
    With the flag off, scanning behaviour is identical to E4-P1d.

    ``include_p1f_guards`` (requires ``include_p1e_guards=True``) adds the E4-P1f
    opt-in refinement: parser-generator / parser-plumbing / display-string / wrong-
    algorithm / path-literal / ``__all__`` guards and the generic wrapper-recall
    patterns.  With the flag off, P1d and P1e behaviour is unchanged.

    ``include_p1g_guards`` (requires ``include_p1f_guards=True``) adds the E4-P1g
    opt-in recall refinement (AES-CBC cipher.init / setBlockModes CBC, Python
    isinstance(..., ec.SECP256R1), md5.update, JWK crv P-256).  It only adds hits;
    with the flag off, P1f behaviour is byte-for-byte unchanged.
    """
    if include_p1e_guards and not include_extended_rules:
        raise ValueError("include_p1e_guards=True requires include_extended_rules=True")
    if include_p1f_guards and not include_p1e_guards:
        raise ValueError("include_p1f_guards=True requires include_p1e_guards=True")
    if include_p1g_guards and not include_p1f_guards:
        raise ValueError("include_p1g_guards=True requires include_p1f_guards=True")
    rules = list(EXTENDED_RULES) if include_extended_rules else list(RULES)
    if include_p1f_guards:
        rules = [
            replace(rule, code_patterns=rule.code_patterns + P1F_EXTRA_CODE_PATTERNS.get(rule.rule_id, ()))
            for rule in rules
        ]
    rules_by_id = {r.rule_id: r for r in rules} if include_extended_rules else RULES_BY_ID
    root = Path(fixtures_dir)
    if not root.is_dir():
        raise FileNotFoundError(f"fixtures directory not found: {root}")

    findings: dict[tuple[str, str], list[Occurrence]] = {}
    files_scanned: list[str] = []
    p1e_path_excluded: list[dict[str, str]] = []
    p1e_suppressed: list[dict[str, Any]] = []
    p1f_path_excluded: list[dict[str, str]] = []
    p1g_added: list[dict[str, Any]] = []

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel_path = path.relative_to(root)
        if any(part in ("keys", "__pycache__") for part in rel_path.parts):
            continue
        if path.name in SKIP_FILES:
            continue
        if include_extended_rules and _is_test_path(rel_path):
            continue
        source_type = _source_type_for(rel_path, include_extended_languages)
        if source_type is None:
            continue
        if include_p1e_guards:
            guard_reason = _p1e_path_guard_reason(rel_path)
            if guard_reason is not None:
                p1e_path_excluded.append({"file": rel_path.as_posix(), "guard": guard_reason})
                continue
        rel = rel_path.as_posix()
        file_text: str | None = None
        if include_p1f_guards and source_type == "code":
            file_text = path.read_text(encoding="utf-8")
            if _p1f_is_generated_parser_file(rel, file_text):
                p1f_path_excluded.append({"file": rel, "guard": _F1_GENERATED_PARSER})
                continue
        files_scanned.append(rel)

        if source_type == "certificate":
            pairs = _scan_cert(rel, path)
        elif source_type == "code":
            pairs = _line_scan(
                rel,
                file_text if file_text is not None else path.read_text(encoding="utf-8"),
                source_type,
                rules,
                "code",
                mask_comments=include_extended_rules,
                p1e_guards=include_p1e_guards,
                p1f_guards=include_p1f_guards,
                p1g_guards=include_p1g_guards,
                suppressed_out=p1e_suppressed,
                p1g_added_out=p1g_added,
            )
        else:
            pairs = _line_scan(rel, path.read_text(encoding="utf-8"), source_type, rules, "token")

        for rule, occ in pairs:
            findings.setdefault((rule.rule_id, rel), []).append(occ)

    # Deterministic ordering: by file, then rule id.
    ordered_keys = sorted(findings.keys(), key=lambda k: (k[1], k[0]))

    components: list[dict[str, Any]] = []
    by_algorithm: dict[str, dict[str, Any]] = {}
    by_rule: dict[str, dict[str, Any]] = {}
    total_occurrences = 0
    qv_occurrences = 0

    for idx, (rule_id, rel) in enumerate(ordered_keys, start=1):
        rule = rules_by_id[rule_id]
        occs = findings[(rule_id, rel)]
        bom_ref = f"qmig-cbom-{idx:04d}"
        total_occurrences += len(occs)
        if rule.quantum_vulnerable:
            qv_occurrences += len(occs)

        comp = {
            "type": "cryptographic-asset",
            "bom-ref": bom_ref,
            "name": f"{rule.algorithm} @ {rel}",
            "description": rule.reason,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": rule.primitive,
                    "parameterSetIdentifier": rule.parameter_set,
                    "cryptoFunctions": list(rule.crypto_functions),
                    "classicalSecurityLevel": rule.classical_security_level,
                    "nistQuantumSecurityLevel": rule.nist_quantum_security_level,
                },
            },
            "evidence": {
                "occurrences": [
                    {
                        "location": o.location,
                        "line": o.line,
                        "snippet": o.evidence,
                        **({"detail": o.detail} if o.detail else {}),
                    }
                    for o in occs
                ]
            },
            "properties": [
                {"name": "qmigrate:ruleId", "value": rule.rule_id},
                {"name": "qmigrate:algorithm", "value": rule.algorithm},
                {"name": "qmigrate:category", "value": rule.category},
                {"name": "qmigrate:file", "value": rel},
                {"name": "qmigrate:sourceType", "value": occs[0].source_type},
                {"name": "qmigrate:quantumVulnerable", "value": "true" if rule.quantum_vulnerable else "false"},
                {"name": "qmigrate:classicalStatus", "value": rule.classical_status},
                {"name": "qmigrate:recommendedReplacement", "value": rule.recommended_replacement},
            ],
        }
        components.append(comp)

        alg = by_algorithm.setdefault(
            rule.algorithm,
            {
                "algorithm": rule.algorithm,
                "rule_id": rule.rule_id,
                "category": rule.category,
                "quantum_vulnerable": rule.quantum_vulnerable,
                "classical_status": rule.classical_status,
                "components": 0,
                "occurrences": 0,
                "recommended_replacement": rule.recommended_replacement,
            },
        )
        alg["components"] += 1
        alg["occurrences"] += len(occs)

        rl = by_rule.setdefault(
            rule.rule_id,
            {
                "rule_id": rule.rule_id,
                "algorithm": rule.algorithm,
                "quantum_vulnerable": rule.quantum_vulnerable,
                "classical_status": rule.classical_status,
                "components": 0,
                "occurrences": 0,
            },
        )
        rl["components"] += 1
        rl["occurrences"] += len(occs)

    classically_weak_occurrences = total_occurrences - qv_occurrences
    generated_at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, 'qmigrate:' + application_name + ':' + str(total_occurrences))}",
        "version": 1,
        "metadata": {
            "timestamp": generated_at,
            "tools": {
                "components": [
                    {"type": "application", "name": "Q-Migrate CBOM Scanner", "version": SCANNER_VERSION}
                ]
            },
            "component": {"type": "application", "name": application_name, "version": "0.1.0-synthetic"},
        },
        "components": components,
        "dependencies": [],
        "qmigrate_summary": {
            "generated_at": generated_at,
            "scanner": {"name": "Q-Migrate CBOM Scanner", "version": SCANNER_VERSION},
            "files_scanned": files_scanned,
            "files_scanned_count": len(files_scanned),
            "components_total": len(components),
            "occurrences_total": total_occurrences,
            "quantum_vulnerable_occurrences": qv_occurrences,
            "classically_weak_occurrences": classically_weak_occurrences,
            "by_algorithm": dict(sorted(by_algorithm.items())),
            "by_rule": dict(sorted(by_rule.items())),
        },
    }
    if include_p1e_guards:
        p1e_only = p1e_suppressed
        if include_p1f_guards:
            p1e_only = [s for s in p1e_suppressed if any(g.startswith("G") for g in s["guards"])]
        by_guard: dict[str, int] = {}
        for s in p1e_only:
            for g in s["guards"]:
                if g.startswith("G"):
                    by_guard[g] = by_guard.get(g, 0) + 1
        cbom["qmigrate_summary"]["p1e_guards"] = {
            "version": P1E_GUARDS_VERSION,
            "path_excluded_files": p1e_path_excluded,
            "path_excluded_count": len(p1e_path_excluded),
            "suppressed_occurrences": p1e_only,
            "suppressed_count": len(p1e_only),
            "suppressed_by_guard": dict(sorted(by_guard.items())),
        }
    if include_p1f_guards:
        p1f_only = [s for s in p1e_suppressed if any(g.startswith("F") for g in s["guards"])]
        p1f_by_guard: dict[str, int] = {}
        for s in p1f_only:
            for g in s["guards"]:
                if g.startswith("F"):
                    p1f_by_guard[g] = p1f_by_guard.get(g, 0) + 1
        cbom["qmigrate_summary"]["p1f_guards"] = {
            "version": P1F_GUARDS_VERSION,
            "path_excluded_files": p1f_path_excluded,
            "path_excluded_count": len(p1f_path_excluded),
            "suppressed_occurrences": p1f_only,
            "suppressed_count": len(p1f_only),
            "suppressed_by_guard": dict(sorted(p1f_by_guard.items())),
        }
    if include_p1g_guards:
        p1g_by_pattern: dict[str, int] = {}
        for s in p1g_added:
            p1g_by_pattern[s["pattern"]] = p1g_by_pattern.get(s["pattern"], 0) + 1
        cbom["qmigrate_summary"]["p1g_refinement"] = {
            "version": P1G_VERSION,
            "added_occurrences": p1g_added,
            "added_count": len(p1g_added),
            "added_by_pattern": dict(sorted(p1g_by_pattern.items())),
        }
    return cbom


def write_cbom(cbom: dict[str, Any], path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(cbom, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return p


def load_cbom(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


if __name__ == "__main__":  # pragma: no cover
    import sys

    src = sys.argv[1] if len(sys.argv) > 1 else str(Path(__file__).resolve().parent.parent / "fixtures")
    out = sys.argv[2] if len(sys.argv) > 2 else str(Path(__file__).resolve().parent.parent / "cbom.json")
    doc = scan_fixtures(src)
    write_cbom(doc, out)
    s = doc["qmigrate_summary"]
    print(
        f"CBOM written to {out}: {s['components_total']} components / {s['occurrences_total']} occurrences "
        f"({s['quantum_vulnerable_occurrences']} quantum-vulnerable)"
    )
