"""Q1-E3 — TLS 1.3 hybrid-AND negotiation policy gate and OpenSSL output parsers.

The gate is the executable form of the pre-registered Stage-3 invariant
("hybrid-AND only, no classical fallback"; PREREG_Q1_E2E_ZERO_DOWNTIME.md §4.3,
B2 p.75/p.222–225):

  accepted(session) ⇔
      TLS 1.3 established
      AND negotiated key-exchange group ∈ ALLOWED_HYBRID_GROUPS (X25519MLKEM768)
      AND peer certificate verification = OK
      AND classical signature half present (ECDSA/RSA CertificateVerify + classical leaf key)
      AND PQC signature half present (ML-DSA-65 signature in the certificate chain)

Any established session that fails one of these checks is a *classical signalled
or downgraded session* and is refused by the policy gate (alert + audit entry).
Handshakes that fail before establishment are refused by the server (or by
client-side verification) and are recorded as rejected with their alert code.

OpenSSL 3.5 `s_client -brief` facts used by the parsers (verified against
OpenSSL 3.5.10):
  hybrid    : "Negotiated TLS1.3 group: X25519MLKEM768"
  classical : "Peer Temp Key: X25519, 253 bits" (no Negotiated TLS1.3 group line)
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any, Iterable

POLICY_VERSION = "q1-e3-tls-hybrid-and-gate-v1.0"

# OpenSSL 3.5 TLS 1.3 hybrid group identifier = X25519 + ML-KEM-768 (draft-ietf-tls-ecdhe-mlkem)
ALLOWED_HYBRID_GROUPS: tuple[str, ...] = ("X25519MLKEM768",)
# Non-allowlisted hybrid/single-algorithm groups seen in downgrade variants
KNOWN_DISALLOWED_GROUPS = ("MLKEM768", "MLKEM512", "MLKEM1024", "SecP256r1MLKEM768",
                           "SecP384r1MLKEM1024", "X25519", "P-256", "X448", "P-384")

_ALERT_NAMES = {
    "40": "handshake_failure",
    "42": "bad_certificate",
    "48": "unknown_ca",
    "70": "protocol_version",
    "71": "insufficient_security",
    "80": "internal_error",
    "90": "user_canceled",
    "109": "missing_extension",
    "112": "unrecognized_name",
    "116": "certificate_required",
    "120": "no_application_protocol",
}

_PQC_ALG_RE = re.compile(r"(ML-?DSA|ML-?KEM|SLH-?DSA)", re.IGNORECASE)
_CLASSICAL_SIG_RE = re.compile(r"^(ecdsa_|rsa_|ed25519|ed448)", re.IGNORECASE)
_CLASSICAL_PUBKEY_RE = re.compile(
    r"(id-ecPublicKey|rsaEncryption|rsaPSS|ED25519|ED448|X25519|X448)", re.IGNORECASE
)


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def canonical_sha256(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# s_client -brief parser
# ---------------------------------------------------------------------------
def parse_s_client_brief(stdout: str, stderr: str = "", returncode: int | None = None) -> dict[str, Any]:
    """Parse OpenSSL 3.5 `s_client -brief` output (stdout + stderr) into fields."""
    text = (stdout or "") + "\n" + (stderr or "")
    out: dict[str, Any] = {
        "returncode": returncode,
        "established": "CONNECTION ESTABLISHED" in text,
        "protocol_version": None,
        "ciphersuite": None,
        "peer_certificate": None,
        "hash_used": None,
        "signature_type": None,
        "verification": None,
        "verified_peername": None,
        "negotiated_group": None,
        "peer_temp_key": None,
        "peer_temp_key_bits": None,
        "alerts": [],
        "alert_numbers": [],
        "verify_errors": [],
        "ssl_errors": [],
        "raw_excerpt": "",
    }
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("Protocol version:"):
            out["protocol_version"] = s.split(":", 1)[1].strip()
        elif s.startswith("Ciphersuite:"):
            out["ciphersuite"] = s.split(":", 1)[1].strip()
        elif s.startswith("Peer certificate:"):
            out["peer_certificate"] = s.split(":", 1)[1].strip()
        elif s.startswith("Hash used:"):
            out["hash_used"] = s.split(":", 1)[1].strip()
        elif s.startswith("Signature type:"):
            out["signature_type"] = s.split(":", 1)[1].strip()
        elif s.startswith("Verification:"):
            out["verification"] = s.split(":", 1)[1].strip()
        elif s.startswith("Verified peername:"):
            out["verified_peername"] = s.split(":", 1)[1].strip()
        elif s.startswith("Negotiated TLS1.3 group:"):
            out["negotiated_group"] = s.split(":", 1)[1].strip()
        elif s.startswith("Peer Temp Key:"):
            body = s.split(":", 1)[1].strip()
            m = re.match(r"([A-Za-z0-9\-]+),\s*(\d+)\s*bits", body)
            if m:
                out["peer_temp_key"] = m.group(1)
                out["peer_temp_key_bits"] = int(m.group(2))
            else:
                out["peer_temp_key"] = body
    # classical TLS 1.3 sessions print "Peer Temp Key: X25519, 253 bits" instead of the group line
    if out["negotiated_group"] is None and out["peer_temp_key"]:
        out["negotiated_group"] = out["peer_temp_key"]

    for m in re.finditer(r"SSL alert number (\d+)", text):
        num = m.group(1)
        out["alert_numbers"].append(int(num))
        if _ALERT_NAMES.get(num) not in out["alerts"]:
            out["alerts"].append(_ALERT_NAMES.get(num, f"alert_{num}"))
    for m in re.finditer(r"verify error:num=(\d+):([^\r\n]+)", text):
        out["verify_errors"].append({"num": int(m.group(1)), "text": m.group(2).strip()})
    for line in text.splitlines():
        if "error:" in line and ("SSL routines" in line or "SSL_CTX" in line):
            msg = line.split(":", 4)[-1].strip() if ":" in line else line.strip()
            out["ssl_errors"].append(msg[:200])
        elif "Call to SSL_CONF_cmd" in line:
            out["ssl_errors"].append(line.strip()[:200])
    out["raw_excerpt"] = "\n".join(text.splitlines()[-12:])[:2000]
    return out


# ---------------------------------------------------------------------------
# certificate chain parsing
# ---------------------------------------------------------------------------
_PEM_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s+.*?-----END CERTIFICATE-----", re.DOTALL
)


def parse_peer_certs(s_client_output: str) -> list[str]:
    """Extract PEM certificate blocks from `s_client -showcerts` output."""
    return _PEM_RE.findall(s_client_output or "")


def parse_x509_text(text: str) -> dict[str, Any]:
    """Parse `openssl x509 -noout -text` output for subject/issuer/alg fields."""
    info: dict[str, Any] = {
        "subject": None,
        "issuer": None,
        "sig_alg": None,
        "pubkey_alg": None,
        "pqc_signature": False,
        "classical_public_key": False,
    }
    for line in (text or "").splitlines():
        s = line.strip()
        if s.startswith("Subject:"):
            info["subject"] = s.split(":", 1)[1].strip()
        elif s.startswith("Issuer:"):
            info["issuer"] = s.split(":", 1)[1].strip()
        elif s.startswith("Signature Algorithm:") and info["sig_alg"] is None:
            info["sig_alg"] = s.split(":", 1)[1].strip()
        elif s.startswith("Public Key Algorithm:"):
            info["pubkey_alg"] = s.split(":", 1)[1].strip()
    if info["sig_alg"]:
        info["pqc_signature"] = bool(_PQC_ALG_RE.search(info["sig_alg"]))
    if info["pubkey_alg"]:
        info["classical_public_key"] = bool(_CLASSICAL_PUBKEY_RE.search(info["pubkey_alg"])) and not bool(
            _PQC_ALG_RE.search(info["pubkey_alg"])
        )
    return info


def summarize_chain(x509_texts: Iterable[str]) -> dict[str, Any]:
    """Summarise the peer certificate chain (leaf first)."""
    certs = [parse_x509_text(t) for t in x509_texts]
    pqc_algs = sorted({c["sig_alg"] for c in certs if c["pqc_signature"]})
    leaf = certs[0] if certs else None
    return {
        "cert_count": len(certs),
        "certs": certs,
        "leaf_subject": leaf["subject"] if leaf else None,
        "leaf_issuer": leaf["issuer"] if leaf else None,
        "leaf_sig_alg": leaf["sig_alg"] if leaf else None,
        "leaf_pubkey_alg": leaf["pubkey_alg"] if leaf else None,
        "leaf_classical_public_key": bool(leaf["classical_public_key"]) if leaf else False,
        "pqc_signature_present": len(pqc_algs) > 0,
        "pqc_signature_algs": pqc_algs,
        "certificate_signature_algs": [c["sig_alg"] for c in certs],
    }


# ---------------------------------------------------------------------------
# hybrid-AND policy gate
# ---------------------------------------------------------------------------
def evaluate_session(
    parsed: dict[str, Any],
    chain: dict[str, Any] | None = None,
    allowed_groups: tuple[str, ...] = ALLOWED_HYBRID_GROUPS,
) -> dict[str, Any]:
    """Apply the hybrid-AND invariant; returns decision + reason codes."""
    reasons: list[str] = []
    established = bool(parsed.get("established"))
    if not established:
        reasons.append("handshake_failed")
        if parsed.get("verify_errors"):
            for ve in parsed["verify_errors"]:
                reasons.append(f"verify_error_{ve['num']}")
        for a in parsed.get("alerts") or []:
            reasons.append(f"server_alert_{a}")
        if parsed.get("ssl_errors") and not (parsed.get("alerts") or parsed.get("verify_errors")):
            reasons.append("client_ssl_error")
    else:
        if parsed.get("protocol_version") != "TLSv1.3":
            reasons.append("protocol_not_tls13")
        group = parsed.get("negotiated_group")
        if group is None:
            reasons.append("negotiated_group_unknown")
        elif group not in allowed_groups:
            reasons.append("disallowed_or_classical_group")
        if parsed.get("verification") != "OK":
            reasons.append("certificate_verification_failed")
        if chain is None:
            reasons.append("certificate_chain_unavailable")
        else:
            if not bool(chain.get("leaf_classical_public_key")):
                reasons.append("classical_public_key_missing")
            sig_type = str(parsed.get("signature_type") or "")
            if not _CLASSICAL_SIG_RE.match(sig_type):
                reasons.append("classical_signature_missing")
            if not bool(chain.get("pqc_signature_present")):
                reasons.append("pqc_signature_missing")

    accepted = established and not reasons
    if accepted:
        outcome = "accepted_hybrid_and"
    elif established:
        outcome = "rejected_by_policy_gate"
    else:
        outcome = "rejected_handshake"

    group = parsed.get("negotiated_group")
    classical_group_negotiated = bool(established and group not in allowed_groups)
    down_graded_established = bool(established and not accepted)

    return {
        "accepted": accepted,
        "outcome": outcome,
        "reason_codes": reasons,
        "established": established,
        "negotiated_group": group,
        "protocol_version": parsed.get("protocol_version"),
        "ciphersuite": parsed.get("ciphersuite"),
        "signature_type": parsed.get("signature_type"),
        "verification": parsed.get("verification"),
        "alerts": parsed.get("alerts") or [],
        "verify_errors": parsed.get("verify_errors") or [],
        "classical_group_negotiated": classical_group_negotiated,
        "downgraded_session_established": down_graded_established,
        "alert_emitted": bool(not accepted),
        "audit_log_entry_required": bool(not accepted),
        "policy_version": POLICY_VERSION,
    }


def is_hybrid_group(group: str | None) -> bool:
    return group in ALLOWED_HYBRID_GROUPS


# ---------------------------------------------------------------------------
# small statistics helpers (reporting only)
# ---------------------------------------------------------------------------
def percentile(values: Iterable[float], q: float) -> float | None:
    """Nearest-rank percentile (q in 0..100); deterministic, no interpolation."""
    vals = sorted(float(v) for v in values)
    if not vals:
        return None
    if q <= 0:
        return vals[0]
    if q >= 100:
        return vals[-1]
    rank = max(1, math.ceil(q / 100.0 * len(vals)))
    return vals[rank - 1]


def latency_summary(values: Iterable[float]) -> dict[str, Any]:
    vals = [float(v) for v in values]
    if not vals:
        return {"n": 0, "p50_ms": None, "p95_ms": None, "mean_ms": None, "min_ms": None, "max_ms": None}
    return {
        "n": len(vals),
        "p50_ms": round(percentile(vals, 50), 4),
        "p95_ms": round(percentile(vals, 95), 4),
        "mean_ms": round(sum(vals) / len(vals), 4),
        "min_ms": round(min(vals), 4),
        "max_ms": round(max(vals), 4),
    }


def wilson_interval(successes: int, n: int, z: float = 1.959963984540054) -> tuple[float, float] | None:
    """Wilson score 95% confidence interval for a proportion."""
    if n <= 0:
        return None
    p = successes / n
    denom = 1.0 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n) / denom
    return round(max(0.0, centre - half), 6), round(min(1.0, centre + half), 6)


# ---------------------------------------------------------------------------
# s_client -msg parser (handshake message sizes / fragmentation indicators)
# ---------------------------------------------------------------------------
_MSG_RE = re.compile(r"^\s*(>>>|<<<)\s+TLS [^,]+, Handshake \[length ([0-9a-fA-F]+)\], (\w+)")


def parse_s_client_msg(text: str) -> dict[str, Any]:
    """Extract TLS handshake message sizes from `s_client -msg` output."""
    messages: list[dict[str, Any]] = []
    for line in (text or "").splitlines():
        m = _MSG_RE.match(line)
        if not m:
            continue
        direction, hex_len, name = m.group(1), m.group(2), m.group(3)
        messages.append({
            "direction": "client_to_server" if direction == ">>>" else "server_to_client",
            "name": name,
            "bytes": int(hex_len, 16),
        })
    c2s = sum(x["bytes"] for x in messages if x["direction"] == "client_to_server")
    s2c = sum(x["bytes"] for x in messages if x["direction"] == "server_to_client")
    max_msg = max((x["bytes"] for x in messages), default=0)
    return {
        "messages": messages,
        "client_to_server_bytes": c2s,
        "server_to_client_bytes": s2c,
        "total_handshake_bytes": c2s + s2c,
        "max_handshake_message_bytes": max_msg,
    }
