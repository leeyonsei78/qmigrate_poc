"""Stage 1 — CBOM scanner for legacy crypto assets (offline, fixture-driven).

Scans legacy source code, configuration files, DB schema/records and PEM
certificates to detect quantum-vulnerable and classically deprecated
cryptography, then emits a CycloneDX-1.6-flavoured CBOM (``cbom.json``).

Detection is deterministic and rule-based so the PoC can measure extraction
accuracy against ``fixtures/ground_truth.json``.
"""
from __future__ import annotations

import datetime as dt
import json
import re
import uuid
from dataclasses import dataclass, field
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

    def matches_code(self, line: str) -> bool:
        return any(re.search(p, line) for p in self.code_patterns)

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


def _line_scan(rel: str, text: str, source_type: str, rules: list[Rule], matcher: str) -> list[tuple[Rule, Occurrence]]:
    out: list[tuple[Rule, Occurrence]] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        for rule in rules:
            ok = rule.matches_code(line) if matcher == "code" else rule.matches_token(line)
            if ok:
                out.append(
                    (
                        rule,
                        Occurrence(
                            file=rel,
                            line=idx,
                            column=line.find(rule.algorithm.split("-")[0]) + 1 if rule.algorithm.split("-")[0] in line else None,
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


def scan_fixtures(
    fixtures_dir: str | Path,
    application_name: str = "legacy-insurance-core-fixtures",
    *,
    include_extended_languages: bool = False,
) -> dict[str, Any]:
    """Scan fixtures and return a deterministic CBOM document.

    ``include_extended_languages`` enables Java/Spring and C#/.NET source
    scanning.  It is intentionally opt-in for backward compatibility with the
    original 51-test PoC and its baseline CBOM; production callers can enable
    it for a full JVM/.NET inventory.
    """
    root = Path(fixtures_dir)
    if not root.is_dir():
        raise FileNotFoundError(f"fixtures directory not found: {root}")

    findings: dict[tuple[str, str], list[Occurrence]] = {}
    files_scanned: list[str] = []

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel_path = path.relative_to(root)
        if any(part in ("keys", "__pycache__") for part in rel_path.parts):
            continue
        if path.name in SKIP_FILES:
            continue
        source_type = _source_type_for(rel_path, include_extended_languages)
        if source_type is None:
            continue
        rel = rel_path.as_posix()
        files_scanned.append(rel)

        if source_type == "certificate":
            pairs = _scan_cert(rel, path)
        elif source_type == "code":
            pairs = _line_scan(rel, path.read_text(encoding="utf-8"), source_type, list(RULES), "code")
        else:
            pairs = _line_scan(rel, path.read_text(encoding="utf-8"), source_type, list(RULES), "token")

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
        rule = RULES_BY_ID[rule_id]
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
