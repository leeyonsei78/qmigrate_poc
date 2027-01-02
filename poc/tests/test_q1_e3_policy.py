"""Q1-E3 — TLS 1.3 hybrid-AND policy gate / OpenSSL parser tests (protocol §4.3)."""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from src import q1_tls_policy as pol

REPO = Path(__file__).resolve().parents[2]
E3_DIR = REPO / "exp" / "q1_e2e_20270102" / "e3"

# Real OpenSSL 3.5.10 `s_client -brief` outputs captured from the E3 test server roles.
HYBRID_BRIEF = """Connecting to 127.0.0.1
Can't use SSL_get_servername
CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Peer certificate: CN=tls-hybrid
Hash used: SHA256
Signature type: ecdsa_secp256r1_sha256
Verification: OK
Verified peername: tls-hybrid
Negotiated TLS1.3 group: X25519MLKEM768
DONE
"""
CLASSIC_PROXY_BRIEF = """Connecting to 127.0.0.1
Can't use SSL_get_servername
CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Peer certificate: CN=tls-classic-proxy
Hash used: SHA256
Signature type: ecdsa_secp256r1_sha256
Verification: OK
Verified peername: tls-classic-proxy
Peer Temp Key: X25519, 253 bits
DONE
"""
HANDSHAKE_FAILURE = (
    "40E7794E527F0000:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:"
    "../ssl/record/rec_layer_s3.c:918:SSL alert number 40\n"
)
PROTOCOL_VERSION_ALERT = (
    "40A7B572817F0000:error:0A00042E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version:"
    "../ssl/record/rec_layer_s3.c:918:SSL alert number 70\n"
)
VERIFY_REVOKED = (
    "depth=0 CN=tls-revoked\n"
    "verify error:num=23:certificate revoked\n"
    "40A7D6C0487F0000:error:0A000086:SSL routines:tls_post_process_server_certificate:certificate verify failed:"
    "../ssl/statem/statem_clnt.c:2124:\n"
)
VERIFY_HOSTNAME = (
    "depth=0 CN=tls-hybrid\n"
    "verify error:num=62:hostname mismatch\n"
    "40579ABE9C7F0000:error:0A000086:SSL routines:tls_post_process_server_certificate:certificate verify failed:"
    "../ssl/statem/statem_clnt.c:2124:\n"
)
MSG_SAMPLE = """CONNECTED(00000003)
>>> TLS 1.0, RecordHeader [length 0005]
>>> TLS 1.3, Handshake [length 0575], ClientHello
<<< TLS 1.2, RecordHeader [length 0005]
<<< TLS 1.3, Handshake [length 04ba], ServerHello
<<< TLS 1.3, Handshake [length 0006], EncryptedExtensions
<<< TLS 1.3, Handshake [length 243b], Certificate
<<< TLS 1.3, Handshake [length 004f], CertificateVerify
<<< TLS 1.3, Handshake [length 0034], Finished
>>> TLS 1.3, Handshake [length 0034], Finished
"""
X509_MLDSA_SIGNED_ECDSA_LEAF = """Certificate:
    Data:
        Issuer: CN=E3 ML-DSA-65 Root CA
        Subject: CN=tls-hybrid
        Public Key Algorithm: id-ecPublicKey
    Signature Algorithm: ML-DSA-65
"""
X509_CLASSIC_LEAF = """Certificate:
    Data:
        Issuer: CN=E3 Classical ECDSA-P256 CA
        Subject: CN=tls-nopqc
        Public Key Algorithm: id-ecPublicKey
    Signature Algorithm: ecdsa-with-SHA256
"""


def _hybrid_chain():
    return pol.summarize_chain([X509_MLDSA_SIGNED_ECDSA_LEAF, X509_MLDSA_SIGNED_ECDSA_LEAF])


def _classic_chain():
    return pol.summarize_chain([X509_CLASSIC_LEAF, X509_CLASSIC_LEAF])


# --------------------------------------------------------------------------
# parsers
# --------------------------------------------------------------------------
def test_parse_hybrid_brief():
    p = pol.parse_s_client_brief(HYBRID_BRIEF, "", 0)
    assert p["established"] is True
    assert p["protocol_version"] == "TLSv1.3"
    assert p["ciphersuite"] == "TLS_AES_256_GCM_SHA384"
    assert p["signature_type"] == "ecdsa_secp256r1_sha256"
    assert p["verification"] == "OK"
    assert p["verified_peername"] == "tls-hybrid"
    assert p["negotiated_group"] == "X25519MLKEM768"
    assert p["alerts"] == [] and p["verify_errors"] == []


def test_parse_classical_session_uses_peer_temp_key_as_group():
    p = pol.parse_s_client_brief(CLASSIC_PROXY_BRIEF, "", 0)
    assert p["established"] is True
    assert p["negotiated_group"] == "X25519"
    assert p["peer_temp_key"] == "X25519"
    assert p["peer_temp_key_bits"] == 253


def test_parse_alerts_and_verify_errors():
    p = pol.parse_s_client_brief("", HANDSHAKE_FAILURE, 1)
    assert p["established"] is False
    assert p["alerts"] == ["handshake_failure"]
    assert p["alert_numbers"] == [40]

    p = pol.parse_s_client_brief("", PROTOCOL_VERSION_ALERT, 1)
    assert p["alerts"] == ["protocol_version"]
    assert p["alert_numbers"] == [70]

    p = pol.parse_s_client_brief("", VERIFY_REVOKED, 1)
    assert p["established"] is False
    assert p["verify_errors"] == [{"num": 23, "text": "certificate revoked"}]

    p = pol.parse_s_client_brief("", VERIFY_HOSTNAME, 1)
    assert p["verify_errors"][0]["num"] == 62


def test_parse_peer_certs_extracts_pem_blocks():
    text = (
        "Certificate chain\n"
        " 0 s:CN=tls-hybrid\n"
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
        " 1 s:CN=E3 ML-DSA-65 Root CA\n"
        "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n"
    )
    assert len(pol.parse_peer_certs(text)) == 2


def test_parse_x509_and_summarize_chain():
    leaf = pol.parse_x509_text(X509_MLDSA_SIGNED_ECDSA_LEAF)
    assert leaf["sig_alg"] == "ML-DSA-65"
    assert leaf["pubkey_alg"] == "id-ecPublicKey"
    assert leaf["pqc_signature"] is True
    assert leaf["classical_public_key"] is True

    classic = pol.parse_x509_text(X509_CLASSIC_LEAF)
    assert classic["pqc_signature"] is False

    hybrid = _hybrid_chain()
    assert hybrid["pqc_signature_present"] is True
    assert hybrid["pqc_signature_algs"] == ["ML-DSA-65"]
    assert hybrid["leaf_classical_public_key"] is True

    cl = _classic_chain()
    assert cl["pqc_signature_present"] is False


def test_parse_s_client_msg_sizes():
    m = pol.parse_s_client_msg(MSG_SAMPLE)
    assert len(m["messages"]) == 7
    assert m["client_to_server_bytes"] == 0x575 + 0x34
    assert m["server_to_client_bytes"] == 0x4BA + 0x6 + 0x243B + 0x4F + 0x34
    assert m["max_handshake_message_bytes"] == 0x243B
    names = [x["name"] for x in m["messages"]]
    assert "ClientHello" in names and "Certificate" in names and "CertificateVerify" in names


# --------------------------------------------------------------------------
# hybrid-AND policy gate
# --------------------------------------------------------------------------
def test_hybrid_session_is_accepted():
    parsed = pol.parse_s_client_brief(HYBRID_BRIEF, "", 0)
    ev = pol.evaluate_session(parsed, _hybrid_chain())
    assert ev["accepted"] is True
    assert ev["outcome"] == "accepted_hybrid_and"
    assert ev["reason_codes"] == []
    assert ev["alert_emitted"] is False
    assert ev["classical_group_negotiated"] is False


def test_classical_group_session_is_refused_by_gate():
    parsed = pol.parse_s_client_brief(CLASSIC_PROXY_BRIEF, "", 0)
    ev = pol.evaluate_session(parsed, _classic_chain())
    assert ev["accepted"] is False
    assert ev["outcome"] == "rejected_by_policy_gate"
    assert "disallowed_or_classical_group" in ev["reason_codes"]
    assert ev["classical_group_negotiated"] is True
    assert ev["downgraded_session_established"] is True
    assert ev["alert_emitted"] is True
    assert ev["audit_log_entry_required"] is True


def test_hybrid_group_with_classical_only_chain_is_refused():
    parsed = pol.parse_s_client_brief(HYBRID_BRIEF, "", 0)
    ev = pol.evaluate_session(parsed, _classic_chain())
    assert ev["accepted"] is False
    assert ev["outcome"] == "rejected_by_policy_gate"
    assert ev["reason_codes"] == ["pqc_signature_missing"]
    assert ev["downgraded_session_established"] is True


def test_handshake_failure_is_rejected_handshake():
    parsed = pol.parse_s_client_brief("", HANDSHAKE_FAILURE, 1)
    ev = pol.evaluate_session(parsed, _hybrid_chain())
    assert ev["accepted"] is False
    assert ev["outcome"] == "rejected_handshake"
    assert "handshake_failed" in ev["reason_codes"]
    assert "server_alert_handshake_failure" in ev["reason_codes"]
    assert ev["established"] is False
    assert ev["downgraded_session_established"] is False


def test_protocol_not_tls13_is_refused():
    parsed = pol.parse_s_client_brief(HYBRID_BRIEF.replace("TLSv1.3", "TLSv1.2"), "", 0)
    ev = pol.evaluate_session(parsed, _hybrid_chain())
    assert ev["accepted"] is False
    assert "protocol_not_tls13" in ev["reason_codes"]


def test_disallowed_hybrid_group_is_refused():
    parsed = pol.parse_s_client_brief(
        HYBRID_BRIEF.replace("X25519MLKEM768", "SecP256r1MLKEM768"), "", 0
    )
    ev = pol.evaluate_session(parsed, _hybrid_chain())
    assert ev["accepted"] is False
    assert ev["reason_codes"] == ["disallowed_or_classical_group"]


def test_missing_classical_half_is_refused():
    chain = copy.deepcopy(_hybrid_chain())
    chain["leaf_classical_public_key"] = False
    parsed = pol.parse_s_client_brief(HYBRID_BRIEF, "", 0)
    ev = pol.evaluate_session(parsed, chain)
    assert ev["accepted"] is False
    assert "classical_public_key_missing" in ev["reason_codes"]

    parsed2 = pol.parse_s_client_brief(HYBRID_BRIEF.replace("Signature type: ecdsa_secp256r1_sha256",
                                                           "Signature type: mldsa65"), "", 0)
    ev2 = pol.evaluate_session(parsed2, _hybrid_chain())
    assert "classical_signature_missing" in ev2["reason_codes"]


def test_verification_not_ok_is_refused():
    parsed = pol.parse_s_client_brief(HYBRID_BRIEF.replace("Verification: OK", "Verification: FAILED"), "", 0)
    ev = pol.evaluate_session(parsed, _hybrid_chain())
    assert ev["accepted"] is False
    assert "certificate_verification_failed" in ev["reason_codes"]


def test_new_group_allowlist_can_be_extended_only_explicitly():
    parsed = pol.parse_s_client_brief(HYBRID_BRIEF.replace("X25519MLKEM768", "SecP256r1MLKEM768"), "", 0)
    ev = pol.evaluate_session(parsed, _hybrid_chain(), allowed_groups=("X25519MLKEM768", "SecP256r1MLKEM768"))
    assert ev["accepted"] is True


# --------------------------------------------------------------------------
# downgrade variant fixture (<- pre-registered matrix)
# --------------------------------------------------------------------------
def test_downgrade_variants_cover_preregistered_matrix():
    doc = json.loads((E3_DIR / "e3_downgrade_variants.json").read_text(encoding="utf-8"))
    variants = doc["variants"]
    assert len(variants) == 12
    assert doc["attempts_per_variant_full"] == 20
    assert len(variants) * doc["attempts_per_variant_full"] == 240
    assert len({v["id"] for v in variants}) == 12
    assert len({v["name"] for v in variants}) == 12
    cats = " ".join(v["category"] for v in variants)
    for marker in ("①", "②", "③", "④", "⑤", "⑥", "⑦", "⑧"):
        assert marker in cats, f"variant category {marker} missing"
    assert all(v["expected_reject"] is True for v in variants)
    # policy-gate variants are explicitly flagged
    gate_variants = {v["id"] for v in variants if v.get("expect_policy_gate")}
    assert gate_variants == {"D07", "D08"}
    assert doc["allowed_hybrid_groups"] == ["X25519MLKEM768"]


def test_statistics_helpers():
    vals = [10.0, 20.0, 30.0, 40.0, 50.0]
    s = pol.latency_summary(vals)
    assert s["n"] == 5 and s["p50_ms"] == 30.0 and s["p95_ms"] == 50.0 and s["mean_ms"] == 30.0
    lo, hi = pol.wilson_interval(1000, 1000)
    assert lo > 0.99 and hi == 1.0
    lo2, hi2 = pol.wilson_interval(0, 240)
    assert lo2 == 0.0 and hi2 < 0.02
    assert pol.wilson_interval(0, 0) is None
