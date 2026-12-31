#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Q-Migrate 현장 반입용 읽기 전용 암호 자산 스캐너 (offline · Python 3 표준 라이브러리만 사용).

절대 원칙
  - 읽기 전용: 대상 파일을 수정·삭제·이동하지 않는다.
  - 외부 네트워크 전송 0: 네트워크 모듈을 import 하지 않으며 아무것도 전송하지 않는다.
  - 실운영 평문·비밀값 수집 금지: 값 원문·키 본문은 화면·JSON 어디에도 남기지 않는다.

모드
  --path <dir>     S1 정적 코드(소스, 의존성 선언) + S2 설정·인증서(nginx/sshd/openssl/Java, .pem/.crt) 스캔
  --value <text>   값만 보고 판정 가능한 것(레이블·형식)과 값만으로 절대 알 수 없는 것을 구분
  --value-prompt   위와 같지만 표준 입력에서 가려서(echo off) 받아 셸 히스토리에 남기지 않음
  --out <file>     CycloneDX 1.6 CBOM 초안 JSON 출력 (각 컴포넌트에 layer / confidence / needs_human_review)
  --self-test      내장 합성 샘플로 판정기·스캔·CBOM 구조 자체 점검

계층
  S1  정적 코드 스캔            (이 스크립트 --path)
  S2  설정·인증서 스캔          (이 스크립트 --path)
  S3  DB 메타데이터             (s3_db_meta_scan.sql, 읽기 전용 SELECT)
  S4  런타임 협상               (s4_runtime_probe.sh, openssl/ssh)
  VC  값 판정 (VALUE_CHECK)     (이 스크립트 --value)

정직한 한계
  규칙 기반 참조 구현이다. 공개 데이터 E4 평가에서 정밀도 63.0% · 재현율 51.9%
  (P1b 83.0%/61.0%) 로 사전 기준(85%/70%)에 미달했다. 모든 결과는 사람 검수 전제 초안이다.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import getpass
import hashlib
import json
import math
import os
import re
import sys
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

SCANNER_NAME = "Q-Migrate Field Scan CLI"
SCANNER_VERSION = "1.0.0"
CBOM_SPEC_VERSION = "1.6"

LIMITATIONS = (
    "S1/S2 자동 탐지는 정규식 규칙 기반 참조 구현이다. 공개 데이터 E4-P1c 평가 정밀도 63.0%·재현율 51.9%"
    "(P1b 83.0%/61.0%)로 사전 기준(85%/70%)에 미달 — 모든 항목은 사람 검수(needs_human_review=true) 전제의 초안이다.",
    "S3(DB 컬럼·프로시저 메타데이터)는 s3_db_meta_scan.sql, S4(런타임 TLS·SSH 협상)는 s4_runtime_probe.sh로 "
    "별도 확인한다. 이 CLI는 DB·네트워크에 접속하지 않는다.",
    "--value 판정은 형식·레이블 기반이다. 레이블이 없는 랜덤 암호문은 AES-128/256·ARIA·SEED·ChaCha20 등을 "
    "값만으로 확정할 수 없어 S1 코드·S3 컬럼과의 교차 매핑이 필요하다.",
    "외부 네트워크 통신 0건(Python 표준 라이브러리만 사용), 원본 파일 수정 없음(읽기 전용). "
    "입력값·비밀값 원문은 화면·JSON에 기록하지 않는다.",
)

# ---------------------------------------------------------------------------
# 공통 유틸
# ---------------------------------------------------------------------------

def _now_utc() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _value_fingerprint(value: str) -> str:
    """원문 대신 상관용 짧은 지문만 남긴다."""
    return hashlib.sha256(("qmigrate-value-check|" + value).encode("utf-8", "replace")).hexdigest()[:12]


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return round(ent, 2)


_REDACT_Q_RE = re.compile(r"([\"'])([^\"'\n]{12,})\1")


def redact_snippet(text: str, limit: int = 180) -> str:
    """증거 스니펫에서 긴 문자열 리터럴·긴 16진/Base64 토큰을 가린다(비밀값 수집 금지)."""
    s = text.strip()

    def _q(m: re.Match) -> str:
        lit = m.group(2)
        return f'"{lit[:4]}…<redacted:{len(lit)}>"' if len(lit) >= 12 else m.group(0)

    s = _REDACT_Q_RE.sub(_q, s)
    s = re.sub(r"\b[A-Za-z0-9+/_-]{32,}={0,2}\b", lambda m: f"<token:{len(m.group(0))}>", s)
    s = re.sub(r"\b[0-9a-fA-F]{32,}\b", lambda m: f"<hex:{len(m.group(0))}>", s)
    if len(s) > limit:
        s = s[: limit - 1] + "…"
    return s


# ---------------------------------------------------------------------------
# 값 판정기 (VALUE_CHECK)
# ---------------------------------------------------------------------------

OID_RSA = "1.2.840.113549.1.1.1"
OID_RSAES_OAEP = "1.2.840.113549.1.1.7"
OID_RSA_PSS = "1.2.840.113549.1.1.10"
OID_MGF1 = "1.2.840.113549.1.1.8"
OID_EC = "1.2.840.10045.2.1"
OID_P256 = "1.2.840.10045.3.1.7"
OID_P384 = "1.3.132.0.34"
OID_P521 = "1.3.132.0.35"
OID_ED25519 = "1.3.101.112"
OID_ED448 = "1.3.101.113"
OID_X25519 = "1.3.101.110"
OID_X448 = "1.3.101.111"

OID_LABELS = {
    OID_RSA: "rsaEncryption (RSA)",
    OID_RSAES_OAEP: "id-RSAES-OAEP",
    OID_RSA_PSS: "id-RSASSA-PSS",
    OID_EC: "id-ecPublicKey (EC)",
    OID_P256: "prime256v1 (P-256)",
    OID_P384: "secp384r1 (P-384)",
    OID_P521: "secp521r1 (P-521)",
    OID_ED25519: "Ed25519",
    OID_ED448: "Ed448",
    OID_X25519: "X25519",
    OID_X448: "X448",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption (SHA-1 서명)",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption (MD5 서명)",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
OID_PQC = {
    "2.16.840.1.101.3.4.4.1": ("ML-KEM-512", "kem", False),
    "2.16.840.1.101.3.4.4.2": ("ML-KEM-768", "kem", False),
    "2.16.840.1.101.3.4.4.3": ("ML-KEM-1024", "kem", False),
    "2.16.840.1.101.3.4.3.17": ("ML-DSA-44", "signature", False),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA-65", "signature", False),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA-87", "signature", False),
}
OID_CURVE = {OID_P256: "P-256", OID_P384: "P-384", OID_P521: "P-521"}

VERDICT_LABELS = {
    "decidable": "값만으로 판정 가능",
    "candidate": "후보 판정(형식·길이 기반) — 확정 아님",
    "undecidable": "값만으로 판정 불가 — 교차 매핑 필요",
    "not_crypto": "암호값 아님 / 판정 대상 아님",
}

QM_SUITES = {
    "RSA-2048-OAEP": ("legacy", True, "RSA-2048-OAEP (HNDL 취약)"),
    "ML-KEM-768": ("pqc", False, "ML-KEM-768 (FIPS 203)"),
    "X25519+ML-KEM-768": ("pqc-hybrid", False, "X25519+ML-KEM-768 하이브리드"),
}
QM_WRAP_BYTES = {"RSA-2048-OAEP": 256, "ML-KEM-768": 1148, "X25519+ML-KEM-768": 1180}


def _der_read_tlv(data: bytes, offset: int):
    if offset >= len(data):
        return None
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        return None
    length = data[offset]
    offset += 1
    if length & 0x80:
        nbytes = length & 0x7F
        if nbytes == 0 or nbytes > 4 or offset + nbytes > len(data):
            return None
        length = int.from_bytes(data[offset:offset + nbytes], "big")
        offset += nbytes
    if offset + length > len(data):
        return None
    return tag, data[offset:offset + length], offset + length


def _tlv_children(data: bytes) -> list[tuple[int, bytes]]:
    out: list[tuple[int, bytes]] = []
    off = 0
    while off < len(data):
        tlv = _der_read_tlv(data, off)
        if tlv is None:
            break
        tag, val, nxt = tlv
        out.append((tag, val))
        off = nxt
    return out


def _oid_to_str(val: bytes) -> str:
    if not val:
        return ""
    first = val[0]
    parts = [str(first // 40), str(first % 40)]
    acc = 0
    for b in val[1:]:
        acc = (acc << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(str(acc))
            acc = 0
    return ".".join(parts)


def _der_collect_oids(data: bytes, depth: int = 0, out: Optional[list[str]] = None) -> list[str]:
    if out is None:
        out = []
    if depth > 14:
        return out
    off = 0
    while off < len(data):
        tlv = _der_read_tlv(data, off)
        if tlv is None:
            break
        tag, val, off = tlv
        if tag == 0x06:
            out.append(_oid_to_str(val))
        elif tag & 0x20:
            _der_collect_oids(val, depth + 1, out)
    return out


def _first_oid(seq_der: bytes) -> Optional[str]:
    for tag, val in _tlv_children(seq_der):
        if tag == 0x06:
            return _oid_to_str(val)
    return None


def _int_bits(val: bytes) -> int:
    v = val.lstrip(b"\x00")
    if not v:
        return 0
    return (len(v) - 1) * 8 + v[0].bit_length()


def _fill_spki(info: dict[str, Any], spki_der: bytes) -> None:
    children = _tlv_children(spki_der)
    if len(children) < 2:
        return
    alg = _tlv_children(children[0][1])
    if alg and alg[0][0] == 0x06:
        info["key_alg_oid"] = _oid_to_str(alg[0][1])
    if info.get("key_alg_oid") == OID_RSA and children[1][0] == 0x03:
        bs = children[1][1]
        if bs:
            inner = _tlv_children(bs[1:])
            if inner and inner[0][0] == 0x30:
                rc = _tlv_children(inner[0][1])
                if rc and rc[0][0] == 0x02:
                    info["key_bits"] = _int_bits(rc[0][1])


def _parse_pem_der(der: bytes, label: str) -> dict[str, Any]:
    info: dict[str, Any] = {"oids": sorted(set(_der_collect_oids(der))), "key_alg_oid": None,
                            "key_bits": None, "sig_oid": None}
    top = _tlv_children(der)
    if not top:
        return info
    tag0, val0 = top[0]
    if label in ("CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE") and tag0 == 0x30:
        children = _tlv_children(val0)
        if children and children[0][0] == 0x30:
            tbs = _tlv_children(children[0][1])
            idx = 1 if (tbs and tbs[0][0] == 0xA0) else 0
            if len(tbs) > idx + 5:
                info["sig_oid"] = _first_oid(tbs[idx + 1][1])
                _fill_spki(info, tbs[idx + 5][1])
        return info
    if tag0 != 0x30:
        return info
    children = _tlv_children(val0)
    if label in ("RSA PUBLIC KEY",) and children and children[0][0] == 0x02:
        info["key_alg_oid"] = OID_RSA
        info["key_bits"] = _int_bits(children[0][1])
        return info
    if label in ("RSA PRIVATE KEY",) and len(children) >= 2 and children[1][0] == 0x02:
        info["key_alg_oid"] = OID_RSA
        info["key_bits"] = _int_bits(children[1][1])
        return info
    if len(children) >= 2 and children[0][0] == 0x30 and children[1][0] == 0x03:
        _fill_spki(info, der)
        return info
    if len(children) >= 3 and children[0][0] == 0x02 and children[1][0] == 0x30 and children[2][0] == 0x04:
        # PKCS#8 PrivateKeyInfo
        info["key_alg_oid"] = _first_oid(children[1][1])
        if info["key_alg_oid"] == OID_RSA:
            inner = _tlv_children(children[2][1])
            if inner and inner[0][0] == 0x30:
                rc = _tlv_children(inner[0][1])
                if len(rc) >= 2 and rc[1][0] == 0x02:
                    info["key_bits"] = _int_bits(rc[1][1])
        return info
    return info


def _assess_pem(raw: str) -> Optional[dict[str, Any]]:
    m = re.search(r"-----BEGIN ([A-Z0-9 ]+)-----", raw)
    if not m:
        return None
    label = m.group(1).strip()
    body_m = re.search(r"-----BEGIN [A-Z0-9 ]+-----(.*?)-----END [A-Z0-9 ]+-----", raw, re.S)
    body = re.sub(r"[^A-Za-z0-9+/=]", "", body_m.group(1)) if body_m else ""
    der = b""
    try:
        der = base64.b64decode(body, validate=False) if body else b""
    except Exception:  # noqa: BLE001
        der = b""
    parsed = _parse_pem_der(der, label) if der else {"oids": [], "key_alg_oid": None, "key_bits": None, "sig_oid": None}
    oids: list[str] = parsed["oids"]
    key_oid = parsed.get("key_alg_oid")
    bits = parsed.get("key_bits")
    sig_oid = parsed.get("sig_oid")

    is_private = "PRIVATE KEY" in label and "PUBLIC" not in label
    is_cert = "CERTIFICATE" in label and "REQUEST" not in label
    is_csr = "CERTIFICATE REQUEST" in label
    is_public = ("PUBLIC KEY" in label) or ("DH PARAMETERS" in label)

    notes: list[str] = []
    algorithm = "미상"
    primitive = "other"
    qv: Optional[bool] = None
    status = "unknown"
    level: Optional[int] = None
    nist_level: Optional[int] = None
    replacement = "openssl로 세부 알고리즘 확인(s4_runtime_probe.sh)"
    reason = f"PEM({label}) 형식은 값만으로 식별 가능."
    confidence = "medium"

    pqc_oid = next((o for o in ([key_oid, sig_oid] + oids) if o in OID_PQC), None)
    if pqc_oid:
        pname, pprim, _ = OID_PQC[pqc_oid]
        algorithm = pname
        primitive = pprim
        qv, status, nist_level = False, "ok", 3
        replacement = "유지 (이미 양자 내성 — FIPS 203/204)"
        confidence = "high" if key_oid == pqc_oid or sig_oid == pqc_oid else "medium"
    elif key_oid == OID_RSA or label.startswith("RSA "):
        if bits:
            algorithm = f"RSA-{bits}"
        else:
            algorithm = "RSA (키 길이 미상)"
        primitive = "pke"
        qv = True
        status = "quantum-vulnerable"
        level = 112 if (bits or 0) >= 2048 else (80 if (bits or 0) >= 1024 else 0)
        nist_level = 0
        replacement = "ML-KEM-768(키 캡슐화) / ML-DSA-65(서명), 전환기 하이브리드 X25519+ML-KEM-768 또는 ECDSA-P256+ML-DSA-65"
        reason = "RSA는 샤르 알고리즘으로 붕괴 — 오늘 수확한 암호문도 HNDL 노출."
        if bits and bits < 2048:
            status, level = "broken", 0
            notes.append(f"RSA 키 길이 {bits}비트 — 고전적으로도 취약.")
            algorithm = f"RSA-{bits} (취약)"
        confidence = "high" if bits else "medium"
    elif key_oid == OID_EC or any(o in OID_CURVE for o in oids) or label == "EC PRIVATE KEY":
        curve = next((OID_CURVE[o] for o in oids if o in OID_CURVE), None)
        algorithm = f"ECDSA/ECDH {curve}" if curve else "EC (곡선 미상)"
        primitive = "signature" if is_cert or is_csr else "key-agree"
        qv, status, level, nist_level = True, "quantum-vulnerable", 128, 0
        replacement = "ML-DSA-65(서명) / ML-KEM-768(키 합의)"
        reason = "타원곡선 이산로그는 샤르 알고리즘으로 붕괴."
        confidence = "high" if curve else "medium"
    elif key_oid in (OID_ED25519, OID_ED448, OID_X25519, OID_X448) or any(o in (OID_ED25519, OID_ED448, OID_X25519, OID_X448) for o in oids):
        oname = {"1.3.101.112": "Ed25519", "1.3.101.113": "Ed448", "1.3.101.110": "X25519", "1.3.101.111": "X448"}
        algorithm = next((oname[o] for o in ([key_oid] + oids) if o in oname), "EdDSA/XDH")
        primitive = "signature" if algorithm.startswith("Ed") else "key-agree"
        qv, status, level, nist_level = True, "quantum-vulnerable", 128, 0
        replacement = "ML-DSA-65(서명) / ML-KEM-768(키 합의)"
        reason = "Ed25519/X25519 등 타원곡선 계열은 샤르 취약."
    elif "DH PARAMETERS" in label:
        algorithm, primitive, qv, status, level, nist_level = "DH (고전 키교환)", "key-agree", True, "quantum-vulnerable", 112, 0
        replacement = "ML-KEM-768 / 하이브리드 X25519+ML-KEM-768"
        reason = "유한체 이산로그 DH는 샤르 취약."

    if algorithm == "미상":
        algorithm = f"PEM {label} (알고리즘 미상)"
        confidence = "low"
        notes.append("OID에서 키·서명 알고리즘을 식별하지 못했다(DER 비표준·잘림 가능) — openssl로 확인.")
    sig_label = OID_LABELS.get(sig_oid) if sig_oid else None
    if sig_oid in ("1.2.840.113549.1.1.5", "1.2.840.10045.4.1"):
        notes.append(f"서명 해시가 SHA-1이다({sig_label}) — 고전적으로도 폐기 대상.")
    if sig_oid == "1.2.840.113549.1.1.4":
        notes.append("서명 해시가 MD5다 — 즉시 교체 대상.")

    if is_private:
        notes.insert(0, "개인키 본문은 판정 대상이며 출력에 기록하지 않았다. 이 파일 자체를 외부로 반출하지 말고, 노출이 의심되면 폐기·회전 대상.")
    if not der:
        notes.append("PEM 본문을 해석하지 못했다(잘림·비표준 DER 가능) — openssl로 확인.")
        confidence = "low"
    if is_csr:
        notes.append("CSR(인증서 서명 요청) — 서명 알고리즘이 곧 발급 인증서의 서명 키.")
    elif is_cert:
        notes.append("인증서 만료·체인·서명 검증은 s4_runtime_probe.sh의 openssl 명령으로 확인.")

    kind = "pem_private_key" if is_private else ("pem_certificate" if is_cert else ("pem_csr" if is_csr else ("pem_public_key" if is_public else "pem")))
    ev = {
        "pem_label": label,
        "key_algorithm": algorithm,
        "key_bits": bits,
        "signature_algorithm": sig_label,
        "oids_recognized": [OID_LABELS.get(o, f"OID {o}") for o in oids][:16],
    }
    if not is_private and der:
        ev["pem_sha256_prefix"] = hashlib.sha256(der).hexdigest()[:16]
    return {
        "kind": kind,
        "verdict": "decidable",
        "algorithm": algorithm,
        "primitive": primitive,
        "parameter_set": (f"{bits}-bit" if bits else (algorithm if algorithm != "미상" else "")),
        "quantum_vulnerable": qv,
        "classical_status": status,
        "classical_security_level": level,
        "nist_quantum_security_level": nist_level,
        "confidence": confidence,
        "replacement": replacement,
        "reason": reason,
        "notes": notes,
        "evidence": ev,
    }


def _assess_qm_envelope(raw: str) -> Optional[dict[str, Any]]:
    obj = None
    if raw.startswith("{") and raw.endswith("}"):
        try:
            obj = json.loads(raw)
        except Exception:  # noqa: BLE001
            obj = None
    suite = None
    fmt = None
    key_version = None
    key_id = None
    fields: dict[str, Any] = {}
    if isinstance(obj, dict):
        fmt = obj.get("fmt") if isinstance(obj.get("fmt"), str) else None
        suite = obj.get("suite") if isinstance(obj.get("suite"), str) else None
        key_version = obj.get("key_version")
        key_id = obj.get("key_id")
        fields = obj
        looks_qm = bool((fmt and "qmigrate" in fmt.lower()) or (suite in QM_SUITES))
        if not looks_qm:
            return None
    else:
        m_suite = re.search(r"suite\s*[=:]\s*([A-Za-z0-9+._\-]+)", raw)
        m_fmt = re.search(r"fmt\s*[=:]\s*([A-Za-z0-9+._\-/]+)", raw)
        m_ver = re.search(r"key_version\s*[=:]\s*(\d+)", raw)
        if not (m_suite and m_fmt and "qmigrate" in m_fmt.group(1).lower()):
            return None
        suite = m_suite.group(1)
        fmt = m_fmt.group(1)
        key_version = m_ver.group(1) if m_ver else None

    notes: list[str] = []
    if suite not in QM_SUITES:
        return {
            "kind": "qmigrate_envelope_unknown_suite",
            "verdict": "decidable",
            "algorithm": f"Q-Migrate 봉투 (미등록 suite: {str(suite)[:40]})",
            "primitive": "other",
            "parameter_set": f"fmt={fmt}",
            "quantum_vulnerable": None,
            "classical_status": "unknown",
            "classical_security_level": None,
            "nist_quantum_security_level": None,
            "confidence": "medium",
            "replacement": "헤더 suite 값과 SDK 버전 확인 필요",
            "reason": "Q-Migrate 봉투 헤더(fmt/suite)는 식별됐으나 알려진 suite 목록에 없다.",
            "notes": notes,
            "evidence": {"fmt": fmt, "suite": suite, "key_version": key_version},
        }
    gen, qv, desc = QM_SUITES[suite]
    algorithm = f"{suite} 봉투 (Q-Migrate {gen})"
    primitive = "kem" if "KEM" in suite else "pke"
    if suite == "RSA-2048-OAEP":
        level, nist_level, status = 112, 0, "quantum-vulnerable"
        replacement = "Mode A/B 전환으로 ML-KEM-768 또는 하이브리드 X25519+ML-KEM-768 봉투로 재래핑(re-wrap)"
        reason = "구세대(0-legacy) 봉투: DEK가 RSA-2048-OAEP로 래핑되어 HNDL(수확 후 복호화) 노출."
    elif suite == "ML-KEM-768":
        level, nist_level, status = 192, 3, "ok"
        replacement = "유지 (양자 내성)"
        reason = "PQC 봉투: ML-KEM-768 + AES-256-GCM."
    else:
        level, nist_level, status = 192, 3, "ok"
        replacement = "유지 (하이브리드 전환 세대 — 최종 목표는 PQC 단독이어도 무방)"
        reason = "전환 세대 봉투: X25519+ML-KEM-768 결합 + AES-256-GCM."

    if isinstance(fields, dict):
        wd = fields.get("wrapped_dek_b64")
        if isinstance(wd, str) and wd:
            try:
                nbytes = len(base64.b64decode(wd + "=" * (-len(wd) % 4)))
                expected = QM_WRAP_BYTES.get(suite)
                if expected and nbytes != expected:
                    notes.append(f"wrapped_dek 길이 {nbytes}B가 suite 기대값 {expected}B와 다르다 — 헤더와 본문 불일치, 사람 확인 필요.")
                else:
                    notes.append(f"wrapped_dek 길이 {nbytes}B = {suite} 기대값 일치.")
            except Exception:  # noqa: BLE001
                notes.append("wrapped_dek_b64를 Base64로 해석하지 못했다.")
        alg_meta = fields.get("algorithms")
        if isinstance(alg_meta, dict):
            data_alg = alg_meta.get("data")
            if data_alg and data_alg != "AES-256-GCM":
                notes.append(f"본문 암호가 AES-256-GCM이 아니다({str(data_alg)[:30]}).")
        if fields.get("aad_b64"):
            notes.append("AAD가 바인딩된 봉투다(AES-GCM 태그가 fmt|key_id|key_version|suite를 덮음).")
        notes.append(f"key_version={key_version} · status={str(fields.get('status'))[:20]}")
    notes.append("헤더는 값만으로 읽었다(복호화·서명 검증 없음). 헤더 변조 여부는 SDK의 AAD 바인딩 구현으로 확인.")
    return {
        "kind": "qmigrate_envelope",
        "verdict": "decidable",
        "algorithm": algorithm,
        "primitive": primitive,
        "parameter_set": f"fmt={fmt}; suite={suite}; key_version={key_version}",
        "quantum_vulnerable": qv,
        "classical_status": status,
        "classical_security_level": level,
        "nist_quantum_security_level": nist_level,
        "confidence": "high",
        "replacement": replacement,
        "reason": reason,
        "notes": notes,
        "evidence": {"fmt": fmt, "suite": suite, "key_version": key_version,
                     "key_id": (str(key_id)[:48] if key_id is not None else None)},
    }


_JWT_ALG = {
    "RS256": ("RSA + SHA-256 서명 (PKCS#1 v1.5)", "signature", True, "quantum-vulnerable", 112),
    "RS384": ("RSA + SHA-384 서명", "signature", True, "quantum-vulnerable", 128),
    "RS512": ("RSA + SHA-512 서명", "signature", True, "quantum-vulnerable", 128),
    "PS256": ("RSA-PSS + SHA-256 서명", "signature", True, "quantum-vulnerable", 112),
    "PS384": ("RSA-PSS + SHA-384 서명", "signature", True, "quantum-vulnerable", 128),
    "PS512": ("RSA-PSS + SHA-512 서명", "signature", True, "quantum-vulnerable", 128),
    "ES256": ("ECDSA P-256 + SHA-256 서명", "signature", True, "quantum-vulnerable", 128),
    "ES384": ("ECDSA P-384 + SHA-384 서명", "signature", True, "quantum-vulnerable", 192),
    "ES512": ("ECDSA P-521 + SHA-512 서명", "signature", True, "quantum-vulnerable", 256),
    "EdDSA": ("Ed25519/Ed448 서명", "signature", True, "quantum-vulnerable", 128),
    "HS256": ("HMAC-SHA256", "mac", False, "ok", 128),
    "HS384": ("HMAC-SHA384", "mac", False, "ok", 192),
    "HS512": ("HMAC-SHA512", "mac", False, "ok", 256),
    "none": ("서명 없음(alg=none)", "other", False, "broken", 0),
}
_JWT_KW = {
    "RSA-OAEP": ("RSA-OAEP 키 래핑", True), "RSA-OAEP-256": ("RSA-OAEP-256 키 래핑", True),
    "RSA1_5": ("RSA1_5 키 래핑", True), "ECDH-ES": ("ECDH-ES 키 합의", True),
    "A128KW": ("AES-128 키 래핑 (대칭)", False), "A192KW": ("AES-192 키 래핑 (대칭)", False),
    "A256KW": ("AES-256 키 래핑 (대칭)", False), "A128GCMKW": ("AES-128-GCM 키 래핑 (대칭)", False),
    "A256GCMKW": ("AES-256-GCM 키 래핑 (대칭)", False), "dir": ("직접 대칭키 (dir)", False),
    "PBES2-HS256+A128KW": ("PBES2 비밀번호 기반 키 래핑", False),
}


def _b64url_json(seg: str) -> Optional[dict[str, Any]]:
    try:
        data = base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))
        obj = json.loads(data.decode("utf-8", "replace"))
        return obj if isinstance(obj, dict) else None
    except Exception:  # noqa: BLE001
        return None


def _assess_jwt(raw: str) -> Optional[dict[str, Any]]:
    if not re.fullmatch(r"eyJ[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*(\.[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]*)?", raw):
        return None
    parts = raw.split(".")
    header = _b64url_json(parts[0])
    if header is None:
        return None
    notes: list[str] = []
    is_jwe = len(parts) == 5
    alg = str(header.get("alg", "")).strip()
    notes.append("JWT 헤더의 alg는 서명 검증 없이 신뢰할 수 없다(alg 혼동·alg=none 공격) — 서버의 허용 alg 고정(allowlist)을 함께 확인.")
    if is_jwe:
        enc = str(header.get("enc", ""))
        k = _JWT_KW.get(alg)
        if alg in ("RSA-OAEP", "RSA-OAEP-256", "RSA1_5", "ECDH-ES") or alg.startswith("ECDH-ES"):
            qv, status, reason = True, "quantum-vulnerable", "JWE 키 래핑/합의가 RSA·ECDH — 샤르 취약."
        elif alg.startswith("A") or alg == "dir":
            qv, status, reason = False, "ok", "JWE 대칭 키 래핑 — 샤르 영향 없음(Grover로 키 길이 절반)."
        else:
            qv, status, reason = None, "unknown", "알 수 없는 JWE alg."
        desc = (k[0] if k else f"JWE alg={alg[:24]}")
        return {
            "kind": "jwe",
            "verdict": "decidable",
            "algorithm": f"JWE ({desc}; enc={enc[:24] or '미상'})",
            "primitive": "key-wrap",
            "parameter_set": f"alg={alg[:24]}; enc={enc[:24]}",
            "quantum_vulnerable": qv,
            "classical_status": status,
            "classical_security_level": None,
            "nist_quantum_security_level": None,
            "confidence": "high" if alg in _JWT_KW else "medium",
            "replacement": "ML-KEM-768 키 래핑 또는 ML-DSA-65 서명(JWS 전환)" if qv else "유지(대칭) — 키 길이 256 권장",
            "reason": reason,
            "notes": notes + ["JWE는 암호화 토큰이다(5분절). 페이로드 내용은 읽지·기록하지 않았다."],
            "evidence": {"jwt_header_alg": alg[:32], "typ": str(header.get("typ", ""))[:24], "parts": 5},
        }
    ent = _JWT_ALG.get(alg)
    if ent is None:
        return {
            "kind": "jwt",
            "verdict": "decidable",
            "algorithm": f"JWT (미등록 alg: {alg[:24] or '없음'})",
            "primitive": "signature",
            "parameter_set": f"alg={alg[:24]}",
            "quantum_vulnerable": None,
            "classical_status": "unknown",
            "classical_security_level": None,
            "nist_quantum_security_level": None,
            "confidence": "medium",
            "replacement": "alg를 JWS 등록 알고리즘으로 고정하고 ML-DSA-65 전환 검토",
            "reason": "JWT 헤더는 읽혔으나 알려진 alg가 아니다.",
            "notes": notes,
            "evidence": {"jwt_header_alg": alg[:32], "parts": len(parts)},
        }
    desc, prim, qv, status, level = ent
    if alg == "none":
        replacement = "즉시 서명 필수로 변경 — alg=none 토큰 수용 금지"
        reason = "서명 없는 JWT(alg=none) — 인증 우회 위험(취약)."
    elif qv:
        replacement = "ML-DSA-65 서명 JWS로 전환(전환기 하이브리드: ECDSA-P256+ML-DSA-65)"
        reason = f"{desc.split(' ')[0]} 서명은 샤르 알고리즘으로 위조 가능."
    else:
        replacement = "유지(대칭 MAC) — 키 256비트 권장. 서명·부인방지가 필요하면 ML-DSA-65."
        reason = "HMAC은 샤르의 직접 표적이 아니다(Grover로 유효 보안강도 절반)."
    payload_seg = parts[1]
    if payload_seg:
        payload = _b64url_json(payload_seg)
        if isinstance(payload, dict):
            notes.append("페이로드 필드 존재만 확인: exp=" + ("있음" if "exp" in payload else "없음") +
                         ", iat=" + ("있음" if "iat" in payload else "없음") + " (값은 읽지·기록하지 않음)")
    return {
        "kind": "jwt",
        "verdict": "decidable",
        "algorithm": f"JWT {alg} ({desc})",
        "primitive": prim,
        "parameter_set": f"alg={alg}",
        "quantum_vulnerable": qv,
        "classical_status": status,
        "classical_security_level": level,
        "nist_quantum_security_level": (0 if qv else (2 if alg == "HS256" else 3)),
        "confidence": "high",
        "replacement": replacement,
        "reason": reason,
        "notes": notes + ["서명은 검증하지 않았다(키·네트워크 없음)."],
        "evidence": {"jwt_header_alg": alg, "typ": str(header.get("typ", ""))[:24], "parts": len(parts)},
    }


def _assess_password_hash(raw: str) -> Optional[dict[str, Any]]:
    m = re.fullmatch(r"\$2([abxy])\$(\d{2})\$[./A-Za-z0-9]{53}", raw)
    if m:
        cost = int(m.group(2))
        status = "ok" if cost >= 10 else "deprecated"
        notes = ["비밀번호 해시는 일방향 KDF — 샤르 영향 없음(PQC 전환 대상 아님)."]
        if cost < 10:
            notes.append(f"bcrypt cost={cost}는 낮다 — cost≥12 권장.")
        return {
            "kind": "bcrypt", "verdict": "decidable", "algorithm": "bcrypt",
            "primitive": "key-derivation", "parameter_set": f"$2{m.group(1)}$ cost={cost}",
            "quantum_vulnerable": False, "classical_status": status,
            "classical_security_level": None, "nist_quantum_security_level": None,
            "confidence": "high", "replacement": "유지 — cost≥12 권장(Argon2id 전환은 선택)",
            "reason": "bcrypt 해시 식별자($2a$/$2b$/$2y$)와 cost로 값만 판정 가능.",
            "notes": notes, "evidence": {"prefix": f"$2{m.group(1)}${m.group(2)}$", "hash_chars": 60},
        }
    m = re.fullmatch(r"\$argon2(id|i|d)\$(v=\d+\$)?m=(\d+),t=(\d+),p=(\d+)\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+", raw)
    if m:
        variant, m_kib, t, p = m.group(1), int(m.group(3)), int(m.group(4)), int(m.group(5))
        params_ok = m_kib >= 19456 and t >= 2
        notes = ["Argon2 식별자($argon2id$ 등)와 파라미터는 값만 판정 가능. 비밀번호 KDF — PQC 전환 대상 아님."]
        if not params_ok:
            notes.append("파라미터가 OWASP 최소 권장(m≥19456KiB, t≥2) 미만 — 보강 권장.")
        return {
            "kind": "argon2", "verdict": "decidable", "algorithm": f"Argon2{variant}",
            "primitive": "key-derivation", "parameter_set": f"m={m_kib}KiB t={t} p={p}",
            "quantum_vulnerable": False, "classical_status": "ok" if params_ok else "deprecated",
            "classical_security_level": None, "nist_quantum_security_level": None,
            "confidence": "high", "replacement": "유지 — Argon2id, m≥19456KiB·t≥2 권장",
            "reason": "Argon2 해시 레이블로 값만 판정 가능.",
            "notes": notes, "evidence": {"variant": variant, "m_kib": m_kib, "t": t, "p": p},
        }
    m = re.fullmatch(r"\$(1|5|6|7|y)\$(rounds=\d+\$)?[^\s$]+(\$[^\s]+)+", raw)
    if m:
        scheme = {"1": "md5crypt ($1$)", "5": "SHA-256 crypt ($5$)", "6": "SHA-512 crypt ($6$)",
                  "7": "scrypt ($7$)", "y": "yescrypt ($y$)"}[m.group(1)]
        broken = m.group(1) == "1"
        return {
            "kind": "unix_crypt", "verdict": "decidable", "algorithm": scheme,
            "primitive": "key-derivation", "parameter_set": scheme,
            "quantum_vulnerable": False, "classical_status": "broken" if broken else "deprecated",
            "classical_security_level": 0 if broken else None,
            "nist_quantum_security_level": None if broken else 2,
            "confidence": "high",
            "replacement": "Argon2id 또는 yescrypt(bcrypt 계열)로 교체 — 비밀번호 KDF는 PQC 전환 대상 아님",
            "reason": "Unix crypt 식별자($1$/$5$/$6$/$7$/$y$)로 값만 판정 가능.",
            "notes": ["해시 레이블 판정이며 원문은 기록하지 않았다.",
                      "SHA-512 crypt($6$)는 고전적으로 폐기 추세(느린 KDF 권장), 샤르 영향은 아니다."],
            "evidence": {"prefix": f"${m.group(1)}$", "rounds": m.group(2) or None},
        }
    m = re.fullmatch(r"(pbkdf2_(sha1|sha256))\$(\d+)\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+", raw)
    if m:
        alg = m.group(1)
        iters = int(m.group(3))
        weak = m.group(2) == "sha1"
        return {
            "kind": "pbkdf2", "verdict": "decidable", "algorithm": f"PBKDF2-HMAC-{m.group(2).upper()}",
            "primitive": "key-derivation", "parameter_set": f"iterations={iters}",
            "quantum_vulnerable": False, "classical_status": "deprecated" if weak else "ok",
            "classical_security_level": None, "nist_quantum_security_level": None,
            "confidence": "high", "replacement": "Argon2id 권장, PBKDF2 유지 시 SHA-256 이상·반복≥600k",
            "reason": "PBKDF2 해시 레이블로 값만 판정 가능.",
            "notes": ["SHA-1 기반 PBKDF2는 폐기 권장." if weak else "PBKDF2-HMAC-SHA256 확인."],
            "evidence": {"algorithm": alg, "iterations": iters},
        }
    return None


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def classify_value(raw: str) -> dict[str, Any]:
    """값 원문을 받아 판정 결과 dict를 돌려준다. 원문은 결과에 넣지 않는다."""
    if raw is None:
        raw = ""
    v = raw.strip()
    length = len(v)
    fp = _value_fingerprint(v)
    base = {"length": length, "fingerprint12": fp}

    def _ret(res: dict[str, Any]) -> dict[str, Any]:
        res.setdefault("quantum_vulnerable", None)
        res.setdefault("classical_status", "unknown")
        res.setdefault("classical_security_level", None)
        res.setdefault("nist_quantum_security_level", None)
        res.setdefault("primitive", "other")
        res.setdefault("parameter_set", "")
        res.setdefault("confidence", "low")
        res.setdefault("replacement", "")
        res.setdefault("reason", "")
        res.setdefault("notes", [])
        res.setdefault("evidence", {})
        res["needs_human_review"] = True
        res["verdict_label"] = VERDICT_LABELS.get(res["verdict"], res["verdict"])
        res.update(base)
        return res

    if not v:
        return _ret({"kind": "empty", "verdict": "not_crypto", "algorithm": "빈 입력", "reason": "값이 비어 있다."})

    # 개인정보성 값은 판정하지 않고 즉시 폐기 안내
    digits = re.sub(r"[\s\-]", "", v)
    if re.fullmatch(r"\d{6}-?\d{7}", v.strip()) and len(digits) == 13:
        return _ret({"kind": "pii_rrn_candidate", "verdict": "not_crypto", "algorithm": "주민등록번호 형식(개인정보)",
                     "reason": "개인정보 형식으로 보여 판정하지 않았다. 기록·전송하지 말고 즉시 폐기."})
    if 13 <= len(digits) <= 19 and re.fullmatch(r"\d+", digits) and _luhn(digits):
        return _ret({"kind": "pii_card_candidate", "verdict": "not_crypto", "algorithm": "카드번호 형식(개인정보, Luhn 통과)",
                     "reason": "개인정보 형식으로 보여 판정하지 않았다. 기록·전송하지 말고 즉시 폐기."})
    if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", v):
        return _ret({"kind": "uuid", "verdict": "not_crypto", "algorithm": "UUID", "reason": "UUID 형식 — 암호값이 아니다."})

    # 1) PEM (인증서·키)
    if "-----BEGIN " in v:
        res = _assess_pem(v)
        if res:
            return _ret(res)

    # 2) Q-Migrate 봉투
    res = _assess_qm_envelope(v)
    if res:
        return _ret(res)

    # 3) JWT / JWE
    res = _assess_jwt(v)
    if res:
        return _ret(res)

    # 4) 비밀번호 해시 레이블
    res = _assess_password_hash(v)
    if res:
        return _ret(res)

    # 5) 16진수
    hexnorm = re.sub(r"[\s:_\-]", "", v)
    if v.lower().startswith("0x"):
        hexnorm = v[2:].strip()
        hexnorm = re.sub(r"[\s:_\-]", "", hexnorm)
    if re.fullmatch(r"[0-9a-fA-F]+", hexnorm) and len(hexnorm) >= 16:
        n_hex = len(hexnorm)
        candidates = {32: ("MD5 후보", "MD5", "broken", 0, 0),
                      40: ("SHA-1 후보", "SHA-1", "broken", 0, 0),
                      48: ("SHA-384 후보(48자 hex 없음 — 192비트 랜덤/키 후보)", None, "unknown", None, None),
                      64: ("SHA-256 후보", "SHA-256", "ok", 128, 2),
                      96: ("SHA-384 후보", "SHA-384", "ok", 192, 4),
                      128: ("SHA-512 후보", "SHA-512", "ok", 256, 5)}
        if n_hex in candidates and n_hex != 48:
            desc, alg_name, status, level, nist = candidates[n_hex]
            notes = []
            if n_hex == 32:
                notes.append("32자 hex는 랜덤 128비트 값(AES-128 키·UUID 계열)·MD5 해시와 구별 불가 — 확정 아님.")
                repl = "MD5라면 SHA-256+로 교체(무결성) / Argon2id·bcrypt(비밀번호)"
            elif n_hex == 40:
                notes.append("40자 hex는 랜덤 160비트 값·HMAC-SHA1과 구별 불가 — 확정 아님.")
                repl = "SHA-1이라면 SHA-256/384로 교체 — 서명·무결성에 사용 금지"
            elif n_hex == 64:
                notes.append("64자 hex는 SHA-256 해시·HMAC-SHA256·256비트 랜덤 키(AES-256)와 구별 불가 — 확정 아님.")
                repl = "SHA-256이라면 유지 가능(무결성). 양자 내성 해시(≥384) 권장, 서명엔 ML-DSA-65"
            else:
                notes.append("길이만으로 해시 후보로 본다 — 랜덤 값과 구별 불가.")
                repl = "유지 가능 — 서명·무결성 용도 확인"
            return _ret({
                "kind": f"hex_{n_hex}",
                "verdict": "candidate",
                "algorithm": f"{desc} ({n_hex}자 hex)",
                "primitive": "hash",
                "parameter_set": f"{n_hex} hex chars ({n_hex * 4} bits)",
                "quantum_vulnerable": False if alg_name else None,
                "classical_status": status,
                "classical_security_level": level,
                "nist_quantum_security_level": nist,
                "confidence": "low" if n_hex in (32, 40, 64) else "low",
                "replacement": repl,
                "reason": "길이 규칙으로 해시 후보를 판정했다. 값만으로는 해시·랜덤·키를 확정할 수 없다.",
                "notes": notes + ["해시 후보 판정은 S1 코드·S3 컬럼명과 교차 확인 필요."],
                "evidence": {"hex_chars": n_hex, "alg_candidate": alg_name},
            })
        # 그 밖의 hex → 랜덤 값/암호문 판정 불가
        nbytes = n_hex // 2 if n_hex % 2 == 0 else None
        return _ret({
            "kind": "hex_random",
            "verdict": "undecidable",
            "algorithm": "미확정(고엔트로피 hex 값)",
            "primitive": "other",
            "parameter_set": f"{n_hex} hex chars" + (f" ({nbytes}B)" if nbytes else ""),
            "quantum_vulnerable": None,
            "classical_status": "unknown",
            "confidence": "low",
            "replacement": "S1 코드 호출부·S3 DB 컬럼명과 교차 매핑 후 판정",
            "reason": "표준 해시 길이(32/40/64/96/128자)가 아닌 hex 값 — AES-128/256·ARIA·SEED·ChaCha20·랜덤 토큰 어느 것도 값만으로 확정 불가.",
            "notes": ["블록 암호 힌트: 16바이트 배수" + ("이다." if (nbytes or 0) % 16 == 0 else "가 아니다(스트림·해시 가능)."),
                      "16/24/32바이트면 대칭키(AES-128/192/256) 자체일 수 있다 — 반출 금지."],
            "evidence": {"hex_chars": n_hex, "bytes": nbytes},
        })

    # 6) Base64 (고엔트로피 랜덤 값/암호문)
    b64 = re.sub(r"\s", "", v)
    if len(b64) >= 16 and re.fullmatch(r"[A-Za-z0-9+/_\-]+={0,2}", b64):
        padded = b64.replace("-", "+").replace("_", "/")
        padded += "=" * (-len(padded) % 4)
        try:
            data = base64.b64decode(padded, validate=True)
        except Exception:  # noqa: BLE001
            data = None
        if data is not None and len(data) >= 8:
            ent = _shannon_entropy(data)
            printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13)) / max(1, len(data))
            if printable > 0.95 and ent < 5.0:
                return _ret({
                    "kind": "base64_text", "verdict": "not_crypto",
                    "algorithm": "Base64 인코딩 일반 텍스트",
                    "reason": "디코딩하면 사람이 읽는 텍스트다 — 암호값이 아니다.",
                    "evidence": {"bytes": len(data), "entropy_bits_per_byte": ent},
                })
            n = len(data)
            block = (n % 16 == 0)
            cand = ["AES-128-CBC/GCM", "AES-192/CBC/GCM", "AES-256-CBC/GCM", "ARIA-128/192/256", "SEED-128", "ChaCha20-Poly1305"]
            notes = []
            if block:
                notes.append(f"길이 {n}B = 16바이트 배수 → 블록 암호(AES/ARIA/SEED, 128비트 블록) 힌트만 가능.")
            else:
                notes.append(f"길이 {n}B (16바이트 배수 아님) → 스트림형(AES-GCM·ChaCha20-Poly1305) 또는 인코딩된 토큰 가능.")
            if n in (16, 24, 32):
                notes.append(f"{n}B는 대칭키(AES-{'128' if n == 16 else ('192' if n == 24 else '256')}) 자체 길이와 일치 — 키일 수 있으니 반출 금지.")
            notes.append("값만으로는 알고리즘·키 길이·모드 확정 불가 → S3 DB 컬럼명(enc/cipher/…)·S1 코드 호출부와 교차 매핑 필요.")
            return _ret({
                "kind": "base64_random",
                "verdict": "undecidable",
                "algorithm": "미확정(고엔트로피 Base64 값)",
                "primitive": "other",
                "parameter_set": f"{n}B (entropy {ent} bits/byte)",
                "quantum_vulnerable": None,
                "classical_status": "unknown",
                "confidence": "low",
                "replacement": "S1 코드 호출부·S3 DB 컬럼명과 교차 매핑 후 판정 — 확정 전까지 AES-128/256·ARIA·SEED·ChaCha20 후보로 남김",
                "reason": "레이블 없는 랜덤 암호문은 값만으로 알고리즘을 확정할 수 없다. 16바이트 배수면 블록 암호 힌트만 가능.",
                "notes": notes,
                "evidence": {"bytes": n, "block_multiple_16": block, "entropy_bits_per_byte": ent,
                             "candidate_algorithms": cand},
                "candidates": cand,
                "cross_mapping": "S3 DB 컬럼(substr/길이 분포)·S1 코드(cipher/enc 호출부)·S2 키관리 설정과 교차 매핑 필요",
            })

    # 7) 코드·설정 스니펫이면 S1/S2 규칙으로 판정
    if len(v) >= 8 and ("\n" in v or re.search(r"[();{}]", v) or re.search(r"(?i)ssl_|cipher|kex", v)):
        hits: list[Finding] = []
        hits += scan_code_text("value_snippet.sql", v)
        hits += scan_config_text("value_snippet.conf", v)
        seen = set()
        uniq: list[Finding] = []
        for h in hits:
            k = (h.rule_id, h.line)
            if k not in seen:
                seen.add(k)
                uniq.append(h)
        if uniq:
            prim = uniq[0]
            others = uniq[1:]
            alg = prim.meta["algorithm"] + (f" 외 {len(others)}건" if others else "")
            notes = [f"[{h.layer}] {h.rule_id} (줄 {h.line}): {h.meta['algorithm']} → {h.meta['replacement'][:120]}" for h in uniq[:8]]
            notes.append("코드·설정 스니펫 판정은 규칙 기반 초안이다 — 사람 검수 필요.")
            return _ret({
                "kind": "code_snippet",
                "verdict": "decidable",
                "algorithm": alg,
                "primitive": prim.meta.get("primitive", "other"),
                "parameter_set": prim.meta.get("parameter_set", ""),
                "quantum_vulnerable": prim.meta.get("quantum_vulnerable"),
                "classical_status": prim.meta.get("classical_status", "unknown"),
                "classical_security_level": prim.meta.get("classical_security_level"),
                "nist_quantum_security_level": prim.meta.get("nist_quantum_security_level"),
                "confidence": prim.meta.get("confidence", "medium"),
                "replacement": prim.meta.get("replacement", ""),
                "reason": "코드·설정 스니펫에서 S1/S2 규칙에 걸린 암호 호출·설정을 찾았다(규칙 기반 초안).",
                "notes": notes,
                "evidence": {"matches": [{"layer": h.layer, "rule_id": h.rule_id, "algorithm": h.meta["algorithm"], "line": h.line} for h in uniq[:12]]},
            })

    # 8) 그 밖의 일반 문자열
    return _ret({
        "kind": "plain_text", "verdict": "not_crypto", "algorithm": "일반 문자열(암호값 아님)",
        "reason": "해시·JWT·PEM·Q-Migrate 봉투 등 알려진 암호 형식과 일치하지 않는다. 알고리즘 이름만 적힌 라벨이면 S1/S2 코드·설정 스캔으로 확인.",
        "notes": ["입력값 원문은 저장하지 않았다."],
    })


# ---------------------------------------------------------------------------
# S1 / S2 규칙
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Rule:
    rule_id: str
    layer: str
    patterns: tuple[str, ...]
    algorithm: str
    primitive: str
    parameter_set: str
    category: str
    quantum_vulnerable: Optional[bool]
    classical_status: str
    classical_security_level: Optional[int]
    nist_quantum_security_level: Optional[int]
    crypto_functions: tuple[str, ...]
    replacement: str
    reason: str
    confidence: str
    exts: Optional[tuple[str, ...]] = None


CODE_RULES: tuple[Rule, ...] = (
    Rule("QMIG-S1-RSA-API", "S1",
         (r"KeyPairGenerator\s*\.\s*getInstance\(\s*[\"']RSA[\"']", r"\bRSACryptoServiceProvider\b",
          r"\bRSA\.Create\s*\(", r"rsa\.generate_private_key\s*\(", r"\bRSA\.generate\s*\(",
          r"openssl_pkey_new\s*\(", r"\bRSA_generate_key"),
         "RSA (legacy API)", "pke", "키 길이 코드에서 미확인", "asymmetric", True, "quantum-vulnerable", 112, 0,
         ("keyencipher", "decrypt", "sign", "verify"),
         "ML-KEM-768(키 캡슐화) / ML-DSA-65(서명), 전환기 하이브리드 X25519+ML-KEM-768",
         "RSA 키 생성·사용 API — 샤르 알고리즘으로 붕괴(HNDL 노출).", "medium"),
    Rule("QMIG-S1-RSA-2048", "S1",
         (r"key_size\s*=\s*2048\b", r"KeySize\s*=\s*2048\b", r'"RSA"\s*,\s*2048\b', r"generateRSAKeyPair\(\s*2048\b"),
         "RSA-2048", "pke", "2048-bit", "asymmetric", True, "quantum-vulnerable", 112, 0,
         ("keyencipher", "decrypt", "sign", "verify"),
         "ML-KEM-768 / ML-DSA-65 (하이브리드 X25519+ML-KEM-768)", "2048비트 RSA 파라미터 명시.", "high"),
    Rule("QMIG-S1-RSA-WEAK", "S1",
         (r"key_size\s*=\s*(512|1024)\b", r"KeySize\s*=\s*(512|1024)\b"),
         "RSA-1024/512 (취약)", "pke", "≤1024-bit", "asymmetric", True, "broken", 0, 0,
         ("keyencipher", "decrypt", "sign", "verify"),
         "즉시 제거 — ML-KEM-768 / ML-DSA-65", "1024비트 이하 RSA 키 — 고전적으로도 취약.", "high"),
    Rule("QMIG-S1-EC", "S1",
         (r"secp256r1|SECP256R1|prime256v1|P-256|secp384r1|secp521r1|P-384|P-521",
          r"ECDsa\.Create\s*\(", r"ec\.generate_private_key\s*\(", r"EllipticCurvePublicKey|EllipticCurvePrivateKey",
          r"KeyPairGenerator\s*\.\s*getInstance\(\s*[\"']EC[\"']", r"elliptic\.P256", r"createECDH\s*\("),
         "ECDSA/ECDH (P-256/P-384/P-521)", "signature", "NIST P-256/384/521", "asymmetric", True,
         "quantum-vulnerable", 128, 0, ("sign", "verify", "key-agree"),
         "ML-DSA-65(서명) / ML-KEM-768(키 합의, 하이브리드 X25519+ML-KEM-768)",
         "타원곡선 이산로그 — 샤르 알고리즘으로 붕괴.", "medium"),
    Rule("QMIG-S1-DH", "S1",
         (r"DHParameterSpec", r"KeyPairGenerator\s*\.\s*getInstance\(\s*[\"']DH[\"']", r"dh\.generate_parameters\s*\(",
          r"EVP_PKEY_DH\b", r"\bDiffieHellmanParameters\b"),
         "DH (고전 키교환)", "key-agree", "유한체 DH", "asymmetric", True, "quantum-vulnerable", 112, 0,
         ("key-agree",), "ML-KEM-768 / 하이브리드 X25519+ML-KEM-768",
         "유한체 이산로그 DH — 샤르 취약.", "medium"),
    Rule("QMIG-S1-DSA", "S1",
         (r"KeyPairGenerator\s*\.\s*getInstance\(\s*[\"']DSA[\"']", r"\bDSA\.Create\s*\(", r"SHA1withDSA",
          r"ssh-dss", r"\bDSAKey"),
         "DSA", "signature", "DSA (1024/2048)", "asymmetric", True, "broken", 0, 0,
         ("sign", "verify"), "ML-DSA-65", "DSA — 고전적으로도 폐기·양자 취약.", "medium"),
    Rule("QMIG-S1-AES-CBC", "S1",
         (r"modes\.CBC\s*\(", r"AES/CBC/", r"aes-\d+-cbc", r"createCipheriv\(\s*[\"']aes-\d+-cbc",
          r"CipherMode\.CBC", r"AesModeOfOperation\.CBC"),
         "AES-CBC (비AEAD)", "block-cipher", "CBC 모드(키 길이 미확인)", "symmetric", False, "deprecated", 128, 1,
         ("encrypt", "decrypt"), "AES-256-GCM (AEAD)",
         "CBC는 패딩 오라클에 취약하고 무결성(AEAD)이 없다. 128비트 키는 Grover 여유가 작다.", "high"),
    Rule("QMIG-S1-AES-ECB", "S1",
         (r"AES/ECB/", r"modes\.ECB\s*\(", r"aes-\d+-ecb", r"CipherMode\.ECB", r"AesModeOfOperation\.ECB"),
         "AES-ECB", "block-cipher", "ECB 모드", "symmetric", False, "broken", 0, 0,
         ("encrypt", "decrypt"), "AES-256-GCM (AEAD)", "ECB는 패턴 누출 — 사용 금지.", "high"),
    Rule("QMIG-S1-AES-GCM256", "S1",
         (r"aes-256-gcm", r"AES/GCM/", r"modes\.GCM\s*\(", r"AES256_GCM", r"\bAesGcm\b", r"aes_256_gcm"),
         "AES-256-GCM", "block-cipher", "256-bit / GCM", "symmetric", False, "ok", 256, 5,
         ("encrypt", "decrypt"), "유지(대칭). 키 래핑을 PQC(ML-KEM-768)로 옮기는 것이 전환 핵심",
         "AEAD·256비트 키 — 양자 내성 목표에 부합.", "high"),
    Rule("QMIG-S1-AES-GCM128", "S1",
         (r"aes-128-gcm", r"AES128_GCM", r"AES/GCM/NoPadding[\"']?\s*\)?\s*[^\n]{0,40}128"),
         "AES-128-GCM", "block-cipher", "128-bit / GCM", "symmetric", False, "ok", 128, 1,
         ("encrypt", "decrypt"), "장기 보존(10년+) 데이터는 AES-256-GCM 권장",
         "AEAD이지만 128비트 키는 Grover로 유효 64비트 — 장기 기밀성 여유가 작다.", "medium"),
    Rule("QMIG-S1-CHACHA20", "S1",
         (r"ChaCha20|chacha20-poly1305|XChaCha20",),
         "ChaCha20-Poly1305", "stream-cipher", "256-bit", "symmetric", False, "ok", 256, 5,
         ("encrypt", "decrypt"), "유지(대칭)", "AEAD 스트림 암호 — 양자 내성 목표에 부합.", "medium"),
    Rule("QMIG-S1-3DES", "S1",
         (r"\bDESede\b|\bTripleDES\b|\bDESCryptoServiceProvider\b|Cipher\.getInstance\(\s*[\"']DES/",
          r"modes\.DES\b|\bdes-ede", r"\bTDEA\b"),
         "3DES/DES", "block-cipher", "64-bit 블록", "symmetric", False, "broken", 0, 0,
         ("encrypt", "decrypt"), "AES-256-GCM (또는 국내 규정용 ARIA-256-GCM)", "3DES/DES — 고전적으로 붕괴.", "high"),
    Rule("QMIG-S1-RC4", "S1",
         (r"\bRC4\b|\bARCFOUR\b|arcfour|\bBlowfish\b|Cipher\.getInstance\(\s*[\"']RC4",),
         "RC4/Blowfish", "stream-cipher", "가변 키", "symmetric", False, "broken", 0, 0,
         ("encrypt", "decrypt"), "AES-256-GCM / ChaCha20-Poly1305", "RC4/Blowfish — 고전적으로 붕괴.", "high"),
    Rule("QMIG-S1-ARIA-SEED", "S1",
         (r"ARIA/(CBC|ECB|CTR|GCM)|SEED/(CBC|ECB)|Cipher\.getInstance\(\s*[\"'](ARIA|SEED)",
          r"KISA_SEED|SEED_CBC|ARIA_CBC"),
         "ARIA/SEED (국내 블록 암호)", "block-cipher", "128-bit 블록", "symmetric", False, "unknown", 128, 1,
         ("encrypt", "decrypt"), "AES-256-GCM 또는 ARIA-256-GCM(검증된 AEAD 모드) — SEED는 전환 권장",
         "국내 암호 ARIA/SEED 등장 — 모드(CBC/ECB)와 키 길이는 사람 확인 필요. 샤르 영향은 없으나 128비트 키·CBC는 보강 대상.", "medium"),
    Rule("QMIG-S1-MD5", "S1",
         (r"hashlib\.md5\s*\(", r"MessageDigest\.getInstance\(\s*[\"']MD5[\"']", r"MD5\.Create\s*\(",
          r"createHash\(\s*[\"']md5[\"']", r"\bmd5\.New\s*\(", r"\bMD5\s*\("),
         "MD5", "hash", "128-bit", "hash", False, "broken", 0, 0, ("digest",),
         "SHA-256+(무결성) / Argon2id·bcrypt(비밀번호)", "MD5 충돌 공격 자명 — 사용 금지.", "medium"),
    Rule("QMIG-S1-SHA1", "S1",
         (r"hashlib\.sha1\s*\(", r"MessageDigest\.getInstance\(\s*[\"']SHA-?1[\"']", r"SHA1\.Create\s*\(",
          r"createHash\(\s*[\"']sha1[\"']", r"\bsha1\.New\s*\(", r"hashes\.SHA1\s*\(", r"SHA1withRSA",
          r"Signature\.getInstance\(\s*[\"']SHA1"),
         "SHA-1", "hash", "160-bit", "hash", False, "broken", 0, 0, ("digest",),
         "SHA-256/384(무결성) / ML-DSA-65(서명)", "SHA-1 — 충돌 공격 실증(SHAttered).", "high"),
    Rule("QMIG-S1-SHA256", "S1",
         (r"hashlib\.sha256\s*\(", r"SHA256\.Create\s*\(", r"MessageDigest\.getInstance\(\s*[\"']SHA-256[\"']", r"\bSHA-256\b"),
         "SHA-256", "hash", "256-bit", "hash", False, "ok", 128, 2, ("digest",),
         "유지 — 서명·장기 무결성은 SHA-384+ 또는 ML-DSA-65", "현행 표준 해시.", "medium"),
    Rule("QMIG-S1-KDF-WEAK", "S1",
         (r"PBKDF2WithHmacSHA1", r"pbkdf2_hmac\(\s*[\"']sha1", r"pbkdf2_sha1", r"Rfc2898DeriveBytes\s*\("),
         "PBKDF2-HMAC-SHA1 / 레거시 PBKDF", "key-derivation", "iterations 미확인", "hash", False,
         "deprecated", None, None, ("keyderive",), "Argon2id 또는 PBKDF2-HMAC-SHA256(반복≥600k)",
         "SHA-1 기반·레거시 PBKDF — 비밀번호 KDF는 양자 전환 대상은 아니나 보강 필요.", "medium"),
    Rule("QMIG-S1-KDF-GOOD", "S1",
         (r"BCryptPasswordEncoder|bcrypt\.hashpw|\bargon2\b|Argon2PasswordEncoder|\bscrypt\b",),
         "bcrypt/Argon2/scrypt (비밀번호 KDF)", "key-derivation", "파라미터 코드 확인", "hash", False, "ok",
         None, None, ("keyderive",), "유지(파라미터 cost/m/t 확인)", "현대 비밀번호 KDF — 양자 전환 대상 아님.", "medium"),
    Rule("QMIG-S1-JWT-ASYM", "S1",
         (r"[\"']?(?:alg|algorithm|Algorithm)Name?[\"']?\s*[:=]\s*[\"'](RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|EdDSA)[\"']",),
         "JWT 비대칭 서명(RS/PS/ES/EdDSA)", "signature", "JWS alg", "asymmetric", True, "quantum-vulnerable", 128, 0,
         ("sign", "verify"), "ML-DSA-65 JWS(전환기 하이브리드 ECDSA-P256+ML-DSA-65)",
         "RSA/ECDSA 기반 JWS 서명 — 샤르 취약.", "high"),
    Rule("QMIG-S1-JWT-SYM", "S1",
         (r"[\"']?(?:alg|algorithm|Algorithm)Name?[\"']?\s*[:=]\s*[\"'](HS256|HS384|HS512)[\"']",),
         "JWT 대칭 서명(HMAC)", "mac", "JWS alg", "symmetric", False, "ok", 128, 2,
         ("sign", "verify"), "유지(대칭, HS512 권장) — 서명·부인방지 필요 시 ML-DSA-65",
         "HMAC JWS — 샤르 직접 표적 아님.", "high"),
    Rule("QMIG-S1-JWT-NONE", "S1",
         (r"[\"']?(?:alg|algorithm)[\"']?\s*[:=]\s*[\"']none[\"']", r"VerifySignature\s*=\s*false"),
         "JWT alg=none / 서명 검증 비활성", "other", "alg=none", "asymmetric", False, "broken", 0, 0,
         ("verify",), "즉시 서명 검증 필수로 변경", "서명 검증 우회 — 인증 취약.", "high"),
    Rule("QMIG-S1-TLS-OLD", "S1",
         (r"\bSSLv3\b|\bTLSv1_0\b|\bTLSv1_1\b|PROTOCOL_TLSv1\b|SslProtocols\.(Ssl3|Tls)\b|"
          r"setEnabledProtocols\(\s*new String\[\]\s*\{\s*\"TLSv1", r"\"TLSv1\"\s*\)|\"TLSv1\.0\"|\"TLSv1\.1\""),
         "TLS 1.0/1.1 이하", "other", "TLS 프로토콜 버전", "tls", True, "deprecated", 0, 0,
         ("key-agree", "encrypt"), "TLS 1.2 최소 + TLS 1.3, 하이브리드 키교환 X25519MLKEM768",
         "구 TLS 프로토콜 — 고전적으로도 폐기, 키교환은 양자 취약.", "medium"),
    Rule("QMIG-S1-TLS13", "S1",
         (r"TLSv1\.3|TLSv1_3|Tls13|PROTOCOL_TLS\b|TLS_AES_\d+_GCM", r"TLS 1\.3"),
         "TLS 1.3 사용", "other", "TLS 1.3", "tls", None, "unknown", None, None,
         ("key-agree", "encrypt"), "유지 — X25519MLKEM768 하이브리드 그룹 협상 여부를 S4로 확인",
         "TLS 1.3 활성 — 다만 키교환 기본값(X25519 등)은 양자 취약, 하이브리드 그룹 확인 필요.", "low"),
    Rule("QMIG-S1-PQC", "S1",
         (r"\bML-?KEM\b|\bML-?DSA\b|\bmlkem|\bml_kem|\bml_dsa|\bpqcrypto\b|\bdilithium\b|\bkyber\b|\bSPHINCS\b|\bSLH-?DSA\b|"
          r"liboqs|org\.bouncycastle\.pqc|\bMLKEM768\b|\bMLDSA65\b",),
         "PQC (ML-KEM / ML-DSA 등)", "kem", "FIPS 203/204 계열", "asymmetric", False, "ok", None, 3,
         ("encapsulate", "decapsulate", "sign", "verify"), "유지 — 이미 양자 내성",
         "PQC 알고리즘·라이브러리 사용 흔적.", "medium"),
    Rule("QMIG-S1-WEAK-RANDOM", "S1",
         (r"java\.util\.Random\b|Math\.random\s*\(|new\s+Random\(\s*\)", r"\brandom\.randint\s*\(|\brandom\.choice\s*\("),
         "비암호 난수 PRNG", "prng", "PRNG", "other", None, "deprecated", None, None, ("keygen",),
         "SecureRandom / secrets.token_bytes / crypto.randomBytes",
         "키·IV·토큰 생성에 쓰이면 예측 가능 — 사람 검수(용도 확인).", "low"),
    Rule("QMIG-S1-DB-CRYPTO", "S1",
         (r"AES_ENCRYPT\s*\(|AES_DECRYPT\s*\(", r"PGP_SYM_ENCRYPT|pgp_sym_encrypt\s*\(|PGP_PUB_ENCRYPT|pgp_pub_encrypt",
          r"pgp_crypt_symmetric|DBMS_CRYPTO|DBMS_OBFUSCATION_TOOLKIT"),
         "DB 내장 암호화 (AES_ENCRYPT / pgcrypto / DBMS_CRYPTO)", "other", "알고리즘·모드 인자에서 확인",
         "symmetric", None, "unknown", None, None, ("encrypt", "decrypt"),
         "AES-256-GCM(또는 DB TDE·HSM 키관리)으로 정리 — MySQL AES_ENCRYPT 기본은 AES-128-ECB",
         "DB 함수 기반 암호화 — 모드·키 관리(키가 코드/설정에 상수로 있는 경우 많음) 사람 확인 필요.", "medium",
         (".sql", ".pks", ".pkb", ".pls", ".plsql", ".py", ".java", ".cs")),
    Rule("QMIG-S1-DB-WEAKHASH", "S1",
         (r"HASHBYTES\(\s*[\"'](MD5|SHA1)[\"']", r"\bSHA1\s*\(", r"\bMD5\s*\("),
         "DB 해시 함수(SHA1/MD5)", "hash", "SQL", "hash", False, "broken", 0, 0, ("digest",),
         "HASHBYTES('SHA2_256'+) / SHA-256", "SQL 내 취약 해시 — 무결성·비밀번호에 사용 금지.", "medium",
         (".sql", ".pks", ".pkb", ".pls", ".plsql")),
    Rule("QMIG-S1-SSH-LIB", "S1",
         (r"SSHClient\s*\(|JSch\b|paramiko\.|ssh2\.connect|SshClient\b",),
         "SSH 클라이언트 라이브러리 사용", "other", "SSH", "other", None, "unknown", None, None,
         ("key-agree",), "KexAlgorithms·HostKeyAlgorithms에서 하이브리드 PQC(mlkem768x25519-sha256) 확인 — S2/S4",
         "SSH 연결 코드 — 협상 알고리즘은 설정(S2)·런타임(S4)에서 확인.", "low"),
)

_COMPILED: dict[str, tuple[re.Pattern, ...]] = {
    r.rule_id: tuple(re.compile(p) for p in r.patterns) for r in CODE_RULES
}

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "vendor", "__pycache__", ".venv", "venv", "env",
             "dist", "build", "target", "out", ".idea", ".gradle", "coverage", ".pytest_cache",
             ".mypy_cache", ".tox", "bower_components", "bin", "obj"}
CODE_EXTS = {".py", ".java", ".kt", ".kts", ".cs", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
             ".go", ".rb", ".php", ".scala", ".groovy", ".c", ".h", ".cc", ".cpp", ".hpp", ".swift",
             ".sql", ".pks", ".pkb", ".pls", ".sh", ".ps1", ".vb"}
CONFIG_SUFFIXES = {".conf", ".cnf", ".cfg", ".ini", ".properties", ".yml", ".yaml", ".toml", ".xml", ".env"}
CONFIG_NAMES = {"nginx.conf", "httpd.conf", "apache2.conf", "ssl.conf", "sshd_config", "ssh_config",
                "openssl.cnf", "java.security", "security.properties", "web.config", ".env", "application.yml",
                "application.yaml", "application.properties", "bootstrap.yml", "bootstrap.properties"}
CERT_SUFFIXES = {".pem", ".crt", ".cer", ".key", ".pub", ".der", ".p12", ".pfx", ".jks", ".p8", ".p7b"}
MANIFEST_NAMES = {"pom.xml", "build.gradle", "build.gradle.kts", "requirements.txt", "requirements-dev.txt",
                  "pyproject.toml", "setup.cfg", "setup.py", "package.json", "go.mod", "packages.config",
                  "gradle.lockfile", "poetry.lock"}
MAX_FILE_BYTES = 2_000_000


@dataclass
class Finding:
    layer: str
    rule_id: str
    rel: str
    line: Optional[int]
    snippet: str
    meta: dict[str, Any]
    group_extra: str = ""

    def group_key(self) -> tuple:
        return (self.layer, self.rule_id, self.meta.get("algorithm", ""), self.rel, self.group_extra)


def _rule_meta(rule: Rule, **over: Any) -> dict[str, Any]:
    meta = {
        "algorithm": rule.algorithm, "primitive": rule.primitive, "parameter_set": rule.parameter_set,
        "category": rule.category, "quantum_vulnerable": rule.quantum_vulnerable,
        "classical_status": rule.classical_status, "classical_security_level": rule.classical_security_level,
        "nist_quantum_security_level": rule.nist_quantum_security_level,
        "crypto_functions": list(rule.crypto_functions), "replacement": rule.replacement,
        "reason": rule.reason, "confidence": rule.confidence, "verdict": None,
    }
    meta.update(over)
    return meta


def _meta(algorithm: str, primitive: str, parameter_set: str, qv: Optional[bool], status: str,
          level: Optional[int], nist_level: Optional[int], functions: tuple[str, ...], replacement: str,
          reason: str, confidence: str) -> dict[str, Any]:
    return {"algorithm": algorithm, "primitive": primitive, "parameter_set": parameter_set,
            "quantum_vulnerable": qv, "classical_status": status, "classical_security_level": level,
            "nist_quantum_security_level": nist_level, "crypto_functions": list(functions),
            "replacement": replacement, "reason": reason, "confidence": confidence}


def scan_code_text(rel: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    ext = Path(rel).suffix.lower()
    for idx, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        for rule in CODE_RULES:
            if rule.exts and ext not in rule.exts:
                continue
            for rx in _COMPILED[rule.rule_id]:
                if rx.search(line):
                    out.append(Finding("S1", rule.rule_id, rel, idx, redact_snippet(line), _rule_meta(rule)))
                    break
    return out


# ---- 의존성 선언(매니페스트) ------------------------------------------------

_LIB_KEYWORD = re.compile(
    r"(?i)crypto|cipher|bcrypt|argon|scrypt|jwt|jose|jws|jwe|bouncycastle|bcprov|bcpkix|tink|sodium|nacl|"
    r"openssl|ssl|tls|ssh|rsa|ecdsa|ed25519|hmac|hash|aes|gpg|pgp|yubico|pkcs|tpm|hsm|keycloak|jasypt|"
    r"shiro|oauth|passlib|paramiko|pycryptodome|mlkem|ml-kem|kyber|dilithium|oqs|pqc|sphincs|slh|circl|noble|forge|node-rsa"
)
_PQC_LIB = re.compile(r"(?i)mlkem|ml-kem|kyber|dilithium|pqcrypto|liboqs|oqs|sphincs|slh|circl|post-quantum|@noble/post-quantum")


def _dep_finding(rel: str, line: int, snippet: str, name: str, version: str) -> Finding:
    pqc = bool(_PQC_LIB.search(name))
    alg = f"library: {name} {version}".strip()
    meta = _meta(alg, "library", version or "버전 미상", None, "unknown", None, None, (),
                 "라이브러리 자체는 중립 — 사용 알고리즘은 S1 호출 규칙으로 판정" + (" · PQC 라이브러리 포함(보강)" if pqc else ""),
                 "의존성 선언에서 암호 관련 라이브러리를 식별했다.", "medium")
    meta["category"] = "library"
    return Finding("S1", "QMIG-S1-DEP", rel, line, redact_snippet(snippet), meta)


def scan_manifest(rel: str, text: str) -> list[Finding]:
    name = Path(rel).name.lower()
    out: list[Finding] = []
    lines = text.splitlines()

    def _line_of(needle: str) -> int:
        for i, ln in enumerate(lines, start=1):
            if needle and needle in ln:
                return i
        return 1

    try:
        if name == "package.json":
            obj = json.loads(text)
            for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                deps = obj.get(section) if isinstance(obj, dict) else None
                if isinstance(deps, dict):
                    for dep, ver in deps.items():
                        if _LIB_KEYWORD.search(dep):
                            out.append(_dep_finding(rel, _line_of(f'"{dep}"'), f'"{dep}": "{ver}"', dep, str(ver)))
        elif name == "requirements.txt" or name.startswith("requirements-"):
            for i, ln in enumerate(lines, 1):
                s = ln.strip()
                if not s or s.startswith("#"):
                    continue
                m = re.match(r"^([A-Za-z0-9_.\-]+)\s*(==|>=|~=|<=|>|<)?\s*([^\s#;]*)", s)
                if m and _LIB_KEYWORD.search(m.group(1)):
                    out.append(_dep_finding(rel, i, s, m.group(1), (m.group(2) or "") + (m.group(3) or "")))
        elif name == "pyproject.toml":
            try:
                import tomllib  # type: ignore
                obj = tomllib.loads(text)
            except Exception:  # noqa: BLE001
                obj = None
            deps: list[str] = []
            if isinstance(obj, dict):
                proj = obj.get("project", {})
                deps.extend(proj.get("dependencies", []) or [])
                for grp in (proj.get("optional-dependencies", {}) or {}).values():
                    deps.extend(grp or [])
                poetry = obj.get("tool", {}).get("poetry", {}).get("dependencies", {}) or {}
                for k, v in poetry.items():
                    deps.append(f"{k} {v}")
            if not deps:
                deps = [ln.strip().strip('",') for ln in lines if _LIB_KEYWORD.search(ln)]
            for d in deps:
                m = re.match(r"^([A-Za-z0-9_.\-]+)", str(d).strip())
                if m and _LIB_KEYWORD.search(m.group(1)):
                    out.append(_dep_finding(rel, _line_of(m.group(1)), str(d), m.group(1), str(d)[len(m.group(1)):].strip(" =<>~^!\"',")))
        elif name == "pom.xml":
            for m in re.finditer(r"<dependency>(.*?)</dependency>", text, re.S):
                block = m.group(1)
                a = re.search(r"<artifactId>\s*([^<\s]+)\s*</artifactId>", block)
                v = re.search(r"<version>\s*([^<\s]+)\s*</version>", block)
                if a and _LIB_KEYWORD.search(a.group(1)):
                    out.append(_dep_finding(rel, _line_of(a.group(1)), f"{a.group(1)} {v.group(1) if v else ''}",
                                            a.group(1), v.group(1) if v else ""))
        elif name in ("build.gradle", "build.gradle.kts", "setup.py", "setup.cfg"):
            for i, ln in enumerate(lines, 1):
                for m in re.finditer(r"[\"']([A-Za-z0-9_.\-]+:[A-Za-z0-9_.\-]+(?::[A-Za-z0-9_.\-]+)?)[\"']", ln):
                    coord = m.group(1)
                    art = coord.split(":")[1] if len(coord.split(":")) > 1 else coord
                    if _LIB_KEYWORD.search(coord):
                        out.append(_dep_finding(rel, i, ln.strip(), art, coord.split(":")[-1] if coord.count(":") >= 2 else ""))
        elif name in ("packages.config",) or name.endswith(".csproj"):
            for m in re.finditer(r"<PackageReference[^>]*Include=[\"']([^\"']+)[\"'][^>]*?(?:Version=[\"']([^\"']+)[\"'])?", text):
                if _LIB_KEYWORD.search(m.group(1)):
                    out.append(_dep_finding(rel, _line_of(m.group(1)), m.group(0)[:160], m.group(1), m.group(2) or ""))
            for m in re.finditer(r"<package[^>]*id=[\"']([^\"']+)[\"'][^>]*version=[\"']([^\"']+)[\"']", text):
                if _LIB_KEYWORD.search(m.group(1)):
                    out.append(_dep_finding(rel, _line_of(m.group(1)), m.group(0)[:160], m.group(1), m.group(2)))
        elif name == "go.mod":
            for i, ln in enumerate(lines, 1):
                m = re.match(r"^\s*([A-Za-z0-9_.\-/]+)\s+(v[0-9][^\s]*)", ln)
                if m and _LIB_KEYWORD.search(m.group(1)):
                    out.append(_dep_finding(rel, i, ln.strip(), m.group(1), m.group(2)))
    except Exception:  # noqa: BLE001
        pass
    return out


# ---- S2 설정·인증서 ---------------------------------------------------------

def _split_tokens(value: str) -> list[str]:
    v = value.strip().strip("\"'").strip(";").strip()
    return [t for t in re.split(r"[\s,:]+", v) if t]


def _analyze_protocols(value: str):
    toks = [t.upper() for t in _split_tokens(value) if not t.startswith(("@", "!", "-", "+"))]
    old = [t for t in toks if t in ("SSLV2", "SSLV3", "SSL3", "TLS1", "TLSV1", "TLSV1.0", "TLSV1_0", "TLS1_0", "TLSV1.1", "TLSV1_1", "TLS1_1", "TLS10", "TLS11", "PROTOCOL_SSLV3")]
    has13 = any("1.3" in t or "1_3" in t or t == "TLS13" for t in toks)
    has12 = any("1.2" in t or "1_2" in t or t == "TLS12" for t in toks)
    res = []
    if old:
        res.append(("QMIG-S2-TLS-PROTO-OLD", _meta(
            "TLS 1.1 이하 / SSLv3 허용", "other", "프로토콜 정책", True, "deprecated", 0, 0, ("key-agree", "encrypt"),
            "TLS 1.2 최소 + TLS 1.3, 하이브리드 키교환 X25519MLKEM768", "구 TLS 프로토콜이 허용 목록에 있다.", "high")))
    elif has13 and has12:
        res.append(("QMIG-S2-TLS-PROTO-POLICY", _meta(
            "TLS 1.2/1.3 프로토콜 정책", "other", "프로토콜 정책", None, "unknown", None, None, ("key-agree", "encrypt"),
            "유지 — 키교환 하이브리드(X25519MLKEM768) 협상 여부는 S4로 확인", "프로토콜 버전은 현행. 다만 키교환 그룹은 설정만으로 확정 불가.", "low")))
    elif has13:
        res.append(("QMIG-S2-TLS-PROTO-POLICY", _meta(
            "TLS 1.3 전용 정책", "other", "프로토콜 정책", None, "unknown", None, None, ("key-agree", "encrypt"),
            "유지 — X25519MLKEM768 하이브리드 그룹을 Groups에 추가하고 S4로 확인",
            "TLS 1.3 전용 — 기본 그룹(X25519/P-256)은 샤르 취약, 하이브리드 그룹 설정 확인 필요.", "low")))
    elif has12:
        res.append(("QMIG-S2-TLS-PROTO-POLICY", _meta(
            "TLS 1.2 정책(TLS 1.3 미포함)", "other", "프로토콜 정책", True, "deprecated", 112, 0, ("key-agree", "encrypt"),
            "TLS 1.3 활성화 + 하이브리드 키교환", "TLS 1.3이 없다 — 키교환·서명 모두 고전 알고리즘.", "medium")))
    return res


def _analyze_tls_ciphers(value: str):
    raw_tokens = _split_tokens(value)
    tokens = [t for t in raw_tokens if not t.startswith(("@", "!", "-", "+"))]
    upper = [t.upper() for t in tokens]
    res = []
    broken_tokens = [t for t, u in zip(tokens, upper)
                     if re.search(r"RC4|3DES|(^|[-_])DES([-_]|$)|IDEA|RC2|SEED|EXPORT|NULL|ANON|MD5", u)]
    cbc_tokens = [t for t, u in zip(tokens, upper) if "CBC" in u]
    sha1_tokens = [t for t, u in zip(tokens, upper) if re.search(r"SHA(?!256|384|512|1\b)", u) and "CBC" not in u and not re.search(r"CCM|GCM|POLY1305", u)]
    pqc_tokens = [t for t, u in zip(tokens, upper) if re.search(r"MLKEM|ML-KEM|KYBER|MLKEM768", u)]
    kex_classic = [t for t, u in zip(tokens, upper) if re.search(r"ECDHE|DHE|ECDH|^EXP|^ADH|^AECDH", u)]
    tls13_only = bool(upper) and all(u.startswith("TLS_") for u in upper)
    aead_tokens = [t for t, u in zip(tokens, upper) if re.search(r"GCM|CHACHA20|CCM", u)]
    if broken_tokens:
        res.append(("QMIG-S2-CIPHER-BROKEN", _meta(
            "취약 암호군 포함: " + ", ".join(broken_tokens[:4]), "block-cipher", "cipher list", False, "broken", 0, 0,
            ("encrypt", "decrypt"), "RC4/3DES/DES/NULL/EXPORT/MD5 제거 — AES-GCM·ChaCha20만 허용",
            f"취약 토큰 {len(broken_tokens)}개가 암호군 목록에 있다.", "high")))
    if cbc_tokens:
        res.append(("QMIG-S2-CIPHER-CBC", _meta(
            "CBC 모드 암호군 허용", "block-cipher", "cipher list", False, "deprecated", 128, 1,
            ("encrypt", "decrypt"), "CBC 제거 — AEAD(GCM/ChaCha20-Poly1305)만 허용",
            f"CBC 토큰 {len(cbc_tokens)}개 — 패딩 오라클·무결성 없음.", "high")))
    if sha1_tokens:
        res.append(("QMIG-S2-CIPHER-SHA1", _meta(
            "SHA-1 MAC/해시 암호군", "hash", "cipher list", False, "deprecated", 0, 0,
            ("mac",), "SHA-256+ AEAD로 교체", f"SHA-1 기반 토큰 {len(sha1_tokens)}개.", "medium")))
    if pqc_tokens:
        res.append(("QMIG-S2-KEX-PQC", _meta(
            "하이브리드 PQC 키교환 허용: " + ", ".join(pqc_tokens[:3]), "key-agree", "hybrid KEM group", False, "ok", None, 3,
            ("key-agree", "encapsulate"), "유지 — 클라이언트 우선순위·S4 협상 결과로 실제 사용 확인",
            "하이브리드 PQC 그룹이 목록에 있다.", "medium")))
    else:
        if kex_classic:
            res.append(("QMIG-S2-KEX-CLASSIC", _meta(
                "고전 키교환만 허용(ECDHE/DHE)", "key-agree", "cipher list", True, "quantum-vulnerable", 112, 0,
                ("key-agree",), "TLS 1.3 + X25519MLKEM768(OpenSSL 3.5+/nginx 1.27+) 또는 하이브리드 KEM 그룹 추가",
                "키교환이 전부 고전(ECDHE/DHE) — 샤르로 복호화 가능(HNDL).", "medium")))
        elif tls13_only:
            res.append(("QMIG-S2-TLS13-GROUP-UNCONFIRMED", _meta(
                "TLS 1.3 암호군만 설정(그룹 미확인)", "key-agree", "TLS 1.3 cipher suite", None, "unknown", None, None,
                ("key-agree",), "Groups에 X25519MLKEM768을 추가하고 S4 협상으로 확인",
                "TLS 1.3 암호군만 나열되어 키교환 그룹(하이브리드 여부)은 설정만으로 확정 불가.", "low")))
        elif upper and not raw_tokens == [] and not any(u.startswith("@") or u.startswith("!") for u in upper):
            if aead_tokens and not broken_tokens and not cbc_tokens:
                res.append(("QMIG-S2-CIPHER-AEAD-OK", _meta(
                    "AEAD 암호군(GCM/ChaCha20)", "block-cipher", "cipher list", None, "unknown", 256, 5,
                    ("encrypt", "decrypt"), "유지 — 키교환(PQC 하이브리드)만 별도 확인",
                    "AEAD 암호군은 현행. 키교환 알고리즘은 목록에서 판단 불가.", "low")))
    return res


def _analyze_ssh_kex(value: str):
    toks = [t for t in _split_tokens(value) if not t.startswith(("+", "-"))]
    low = [t.lower() for t in toks]
    res = []
    weak = [t for t in low if re.search(r"group1-sha1|group14-sha1|group-exchange-sha1|gss-group1-sha1", t)]
    pqc = [t for t in low if re.search(r"mlkem|sntrup|kyber", t)]
    classic = [t for t in low if t not in weak and re.search(r"curve25519|ecdh-sha2|diffie-hellman-group(14|16|18)", t)]
    if weak:
        res.append(("QMIG-S2-SSH-KEX-WEAK", _meta(
            "SSH 취약 KEX: " + ", ".join(weak[:3]), "key-agree", "ssh KexAlgorithms", True, "broken", 0, 0,
            ("key-agree",), "group1/group14-sha1 제거", "1024/2048비트 DH + SHA-1 KEX — 취약.", "high")))
    if pqc:
        res.append(("QMIG-S2-SSH-KEX-PQC", _meta(
            "SSH 하이브리드 PQC KEX 포함: " + ", ".join(pqc[:3]), "key-agree", "ssh KexAlgorithms", False, "ok", None, 3,
            ("key-agree", "encapsulate"), "유지 — 클라이언트 우선순위·S4 협상 결과 확인",
            "하이브리드 PQC KEX(mlkem768x25519-sha256 / sntrup761x25519)가 허용 목록에 있다.", "medium")))
    if classic:
        res.append(("QMIG-S2-SSH-KEX-CLASSIC", _meta(
            "SSH 고전 키교환 허용: " + ", ".join(classic[:3]), "key-agree", "ssh KexAlgorithms", True,
            "quantum-vulnerable", 128, 0, ("key-agree",),
            "KexAlgorithms에 mlkem768x25519-sha256(OpenSSH 9.9+) / sntrup761x25519-sha512@openssh.com 우선 배치",
            "X25519/ECDH/DH 키교환 — 샤르 취약(HNDL).", "medium")))
    return res


def _analyze_ssh_ciphers(value: str):
    toks = [t.lower() for t in _split_tokens(value) if not t.startswith(("+", "-"))]
    res = []
    weak = [t for t in toks if re.search(r"3des-cbc|arcfour|blowfish|cast128|^aes\d+-cbc", t)]
    ok = [t for t in toks if re.search(r"chacha20-poly1305|aes\d+-gcm|aes\d+-ctr", t)]
    if weak:
        res.append(("QMIG-S2-SSH-CIPHER-WEAK", _meta(
            "SSH 취약 암호: " + ", ".join(weak[:3]), "block-cipher", "ssh Ciphers", False, "deprecated", 0, 0,
            ("encrypt", "decrypt"), "3DES/ARC4/CBC 제거 — chacha20-poly1305@openssh.com 또는 aes256-gcm@openssh.com",
            "SSH에서 취약·폐기 대칭 암호가 허용되어 있다.", "high")))
    if ok:
        res.append(("QMIG-S2-SSH-CIPHER-OK", _meta(
            "SSH 현행 암호(AEAD/CTR): " + ", ".join(ok[:4]), "block-cipher", "ssh Ciphers", False, "ok", 256, 5,
            ("encrypt", "decrypt"), "유지 — 키교환(PQC 하이브리드)이 전환 핵심",
            "SSH 대칭 암호는 현행(chacha20-poly1305/AES-GCM/CTR).", "medium")))
    return res


def _analyze_ssh_macs(value: str):
    toks = [t.lower() for t in _split_tokens(value) if not t.startswith(("+", "-"))]
    res = []
    weak = [t for t in toks if re.search(r"hmac-md5|hmac-sha1", t)]
    ok = [t for t in toks if re.search(r"hmac-sha2-|umac-", t)]
    if weak:
        res.append(("QMIG-S2-SSH-MAC-WEAK", _meta(
            "SSH 취약 MAC: " + ", ".join(weak[:3]), "mac", "ssh MACs", False, "deprecated", 0, 0,
            ("mac",), "hmac-md5/hmac-sha1 제거 — hmac-sha2-256-etm@openssh.com 등",
            "MD5/SHA-1 기반 MAC 허용.", "high")))
    if ok:
        res.append(("QMIG-S2-SSH-MAC-OK", _meta(
            "SSH 현행 MAC(SHA-2): " + ", ".join(ok[:4]), "mac", "ssh MACs", False, "ok", 192, 4,
            ("mac",), "유지", "SHA-2/UMAC 기반 MAC.", "low")))
    return res


def _analyze_ssh_hostkeys(value: str):
    toks = [t.lower() for t in _split_tokens(value) if not t.startswith(("+", "-"))]
    res = []
    weak = [t for t in toks if re.search(r"^ssh-rsa$|^ssh-dss$", t)]
    pqc = [t for t in toks if re.search(r"^ssh-mldsa|ml-dsa|^ssh-sphincs|slh-dsa", t)]
    classic = [t for t in toks if re.search(r"ecdsa-sha2|^ssh-ed25519|^sk-ssh-ed25519@|rsa-sha2-(256|512)", t)]
    if weak:
        res.append(("QMIG-S2-SSH-HOSTKEY-WEAK", _meta(
            "SSH 취약 호스트키: " + ", ".join(weak[:3]), "signature", "ssh HostKeyAlgorithms", True, "broken", 0, 0,
            ("sign", "verify"), "ssh-rsa(SHA-1)/ssh-dss를 HostKeyAlgorithms에서 제거, rsa-sha2-256/512로",
            "ssh-rsa는 SHA-1 서명 — 고전적으로 폐기.", "high")))
    if classic:
        res.append(("QMIG-S2-SSH-HOSTKEY-CLASSIC", _meta(
            "SSH 고전 호스트키(ECDSA/Ed25519/RSA): " + ", ".join(classic[:4]), "signature", "ssh HostKeyAlgorithms", True,
            "quantum-vulnerable", 128, 0, ("sign", "verify"),
            "ML-DSA 호스트키(ssh-mldsa44/65/87, OpenSSH 지원 버전 확인)로 전환 준비 — rsa-sha2-*는 키 자체가 RSA라 HNDL 위험",
            "호스트키 서명 알고리즘이 모두 고전(RSA/ECDSA/Ed25519) — 샤르 취약.", "medium")))
    if pqc:
        res.append(("QMIG-S2-SSH-HOSTKEY-PQC", _meta(
            "SSH PQC 호스트키: " + ", ".join(pqc[:3]), "signature", "ssh HostKeyAlgorithms", False, "ok", None, 3,
            ("sign", "verify"), "유지", "ML-DSA/SLH-DSA 계열 호스트키가 목록에 있다.", "medium")))
    return res


_PROTO_KEYS = {"ssl_protocols", "sslprotocol", "sslprotocols", "minprotocol", "tls_version", "tls.protocols",
               "server.ssl.enabled-protocols", "enabled-protocols", "ssl-enabled-protocols", "tls.min.version",
               "ssl.protocol", "tls-protocols", "tlsversions", "tls.versions", "server.ssl.protocol", "ssl.protocols"}
_CIPHER_KEYS = {"ssl_ciphers", "sslciphersuite", "sslciphersuites", "ciphers", "cipherstring", "cipher_suite",
                "server.ssl.ciphers", "ssl-ciphers", "tls.ciphers", "ciphersuites", "ssl.ciphers",
                "ssl-cipher-suite", "ssl.ciphersuites"}
_KEX_KEYS = {"kexalgorithms", "kex"}
_MAC_KEYS = {"macs", "macalgorithms"}
_HOSTKEY_KEYS = {"hostkeyalgorithms", "pubkeyacceptedalgorithms", "hostbasedacceptedalgorithms"}
_POLICY_KEYS = {"jdk.tls.disabledalgorithms", "jdk.certpath.disabledalgorithms"}
_KEYSTORE_KEYS = {"server.ssl.key-store", "server.ssl.key-store-type", "keystore", "keystoretype", "ssl_certificate",
                  "ssl_certificate_key", "server.ssl.key-store-password", "key-store", "key-store-type"}
_KV_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9_.\-]*)\s*(?:=|:|\s)\s*(.*?)\s*;?\s*$")


def scan_config_text(rel: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    name = Path(rel).name.lower()
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "--", ";")):
            continue
        m = _KV_RE.match(line)
        if not m:
            continue
        key = m.group(1).lower()
        value = m.group(2).strip()
        if not value:
            continue
        snippet = redact_snippet(line)

        # 키-값이 한 줄에 붙은 Java properties (key=value) 도 _KV_RE가 처리
        results: list[tuple[str, dict[str, Any]]] = []
        if key in _PROTO_KEYS:
            results += _analyze_protocols(value)
        elif key in _CIPHER_KEYS:
            low = value.lower()
            is_ssh = bool(re.search(r"@openssh\.com|aes\d+-(ctr|gcm|cbc)|3des-cbc|arcfour", low)) and "ecdhe" not in low
            if key == "ciphers" or is_ssh:
                results += _analyze_ssh_ciphers(value)
            else:
                results += _analyze_tls_ciphers(value)
        elif key in _KEX_KEYS:
            results += _analyze_ssh_kex(value)
        elif key in _MAC_KEYS:
            results += _analyze_ssh_macs(value)
        elif key in _HOSTKEY_KEYS:
            results += _analyze_ssh_hostkeys(value)
        elif key in _POLICY_KEYS:
            vlow = value.lower()
            has_old = any(t in vlow for t in ("sslv3", "tlsv1,", "tlsv1 ", "tlsv1.0", "tlsv1.1", "sha1", "md5", "rc4", "3des"))
            results.append(("QMIG-S2-JAVA-POLICY", _meta(
                "Java TLS/CertPath 비활성화 정책(disabledAlgorithms)", "other", "java.security 정책", None, "unknown",
                None, None, ("key-agree",), "정책 문구를 검토해 ECDHE/ECDSA/RSA(양자 취약) 허용 여부 확인 — TLS1.3·하이브리드 시험은 S4",
                "Java 보안 정책 줄 — 구 알고리즘은 비활성일 수 있으나 양자 취약 키교환은 여전히 허용 목록이다."
                + (" (구 알고리즘 비활성 문구 포함)" if has_old else ""), "low")))
        elif key in _KEYSTORE_KEYS:
            if "password" in key:
                snippet = redact_snippet(re.sub(r"=\s*.*", "=<redacted>", line))
            results.append(("QMIG-S2-KEYSTORE", _meta(
                "키 저장소·인증서 경로 설정", "other", key, None, "unknown", None, None, (),
                "키 저장소 유형(PKCS12/JKS/PKCS#11 HSM)과 키 보호 수준 확인 — HSM(PKCS#11)이면 키 재래핑 경로를 HSM 내부로",
                "키 저장소 위치·유형은 전환 시 키 이동 범위를 좌우한다.", "low")))
        elif key == "security.provider" or key.startswith("security.provider."):
            results.append(("QMIG-S2-JAVA-PROVIDER", _meta(
                "Java 보안 프로바이더: " + value[:60], "library", "java.security", None, "unknown", None, None, (),
                "BouncyCastle 등 PQC 프로바이더 포함 여부 확인(ML-KEM/ML-DSA)", "Java 프로바이더 설정 줄.", "low")))
        elif key in ("groups", "signaturealgorithms") and ("openssl" in name or "ssl" in name):
            results.append(("QMIG-S2-OPENSSL-GROUPS", _meta(
                "OpenSSL 그룹/서명 정책: " + value[:60], "key-agree", key, None, "unknown", None, None, ("key-agree",),
                "X25519MLKEM768 그룹 포함 여부 확인(OpenSSL 3.5+)", "OpenSSL 설정의 키교환 그룹·서명 알고리즘 정책.", "low")))
        for rule_id, meta in results:
            out.append(Finding("S2", rule_id, rel, idx, snippet, meta))
    return out


def _pem_finding_from_text(rel: str, text: str) -> list[Finding]:
    res = classify_value(text)
    if res.get("kind", "").startswith("pem") or res.get("evidence", {}).get("pem_label"):
        meta = {
            "algorithm": res["algorithm"], "primitive": res["primitive"], "parameter_set": res.get("parameter_set", ""),
            "quantum_vulnerable": res.get("quantum_vulnerable"), "classical_status": res.get("classical_status", "unknown"),
            "classical_security_level": res.get("classical_security_level"),
            "nist_quantum_security_level": res.get("nist_quantum_security_level"),
            "crypto_functions": ["keygen"] if res["kind"] == "pem_private_key" else ["sign", "verify"],
            "replacement": res.get("replacement", ""), "reason": "; ".join([res.get("reason", "")] + res.get("notes", [])),
            "confidence": res.get("confidence", "medium"), "verdict": None,
        }
        label = res.get("evidence", {}).get("pem_label", "PEM")
        snippet = f"PEM {label}: key={res.get('evidence', {}).get('key_algorithm')} bits={res.get('evidence', {}).get('key_bits')} sig={res.get('evidence', {}).get('signature_algorithm')}"
        return [Finding("S2", "QMIG-S2-" + str(res.get("kind", "pem")).upper().replace("_", "-"), rel, 1, snippet, meta)]
    return []


def scan_cert_file(rel: str, path: Path, max_bytes: int) -> list[Finding]:
    suffix = path.suffix.lower()
    if suffix in (".p12", ".pfx", ".jks", ".der", ".p8", ".p7b"):
        meta = _meta("키 저장소/바이너리 인증서 (" + suffix + ")", "other", suffix, None, "unknown", None, None, (),
                     "openssl pkcs12 / keytool -list -v 로 알고리즘 확인(s4_runtime_probe.sh 참고 명령)",
                     "바이너리 키 저장소·인증서 — 이 CLI는 내용을 읽지 않는다(Python 표준 라이브러리만 사용).", "low")
        return [Finding("S2", "QMIG-S2-KEYSTORE-BINARY", rel, None, f"{path.name} ({path.stat().st_size}B)", meta)]
    try:
        if path.stat().st_size > max_bytes:
            return []
        data = path.read_bytes()
    except OSError:
        return []
    if b"\x00" in data[:4096]:
        meta = _meta("바이너리 인증서/키 파일", "other", suffix, None, "unknown", None, None, (),
                     "openssl x509 -inform der -in <file> -noout -text 로 확인", "이 CLI는 DER 바이너리를 해석하지 않는다.", "low")
        return [Finding("S2", "QMIG-S2-KEYSTORE-BINARY", rel, None, path.name, meta)]
    text = data.decode("utf-8", "replace")
    if "-----BEGIN " not in text:
        return []
    return _pem_finding_from_text(rel, text)


def scan_pem_direct(rel: str, text: str) -> list[Finding]:
    return _pem_finding_from_text(rel, text)


# ---------------------------------------------------------------------------
# 디렉터리 스캔
# ---------------------------------------------------------------------------

@dataclass
class ScanStats:
    files_scanned: int = 0
    files_skipped: int = 0
    bytes_scanned: int = 0
    skipped_reasons: dict[str, int] = field(default_factory=dict)

    def skip(self, reason: str) -> None:
        self.files_skipped += 1
        self.skipped_reasons[reason] = self.skipped_reasons.get(reason, 0) + 1


def scan_directory(root: Path, max_bytes: int = MAX_FILE_BYTES, include_hidden: bool = False) -> tuple[list[Finding], ScanStats]:
    stats = ScanStats()
    findings: list[Finding] = []
    if not root.exists():
        raise FileNotFoundError(f"스캔 대상이 없다: {root}")
    if root.is_file():
        files = [root]
        base = root.parent
    else:
        files = []
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and (include_hidden or not d.startswith(".")))
            for fn in sorted(filenames):
                if not include_hidden and fn.startswith(".") and fn not in (".env",):
                    continue
                files.append(Path(dirpath) / fn)
        base = root

    for path in files:
        try:
            if path.is_symlink() or not path.is_file():
                stats.skip("symlink_or_special")
                continue
        except OSError:
            stats.skip("stat_error")
            continue
        rel = path.relative_to(base).as_posix() if root.is_dir() else path.name
        lname = path.name.lower()
        suffix = path.suffix.lower()
        is_cert = suffix in CERT_SUFFIXES
        is_manifest = lname in MANIFEST_NAMES or lname.endswith(".csproj")
        is_code = suffix in CODE_EXTS and not is_manifest
        is_config = (lname in CONFIG_NAMES or suffix in CONFIG_SUFFIXES) and not is_cert
        if not (is_cert or is_manifest or is_code or is_config):
            stats.skip("unsupported_type")
            continue
        try:
            size = path.stat().st_size
        except OSError:
            stats.skip("stat_error")
            continue
        if is_cert:
            before = len(findings)
            findings += scan_cert_file(rel, path, max_bytes) if path.exists() else []
            stats.files_scanned += 1 if len(findings) > before or suffix not in (".p12", ".pfx", ".jks", ".der", ".p8", ".p7b") else 1
            stats.bytes_scanned += min(size, max_bytes)
            continue
        if size > max_bytes:
            stats.skip("too_large")
            continue
        try:
            data = path.read_bytes()
        except OSError:
            stats.skip("read_error")
            continue
        if b"\x00" in data[:4096]:
            stats.skip("binary")
            continue
        stats.files_scanned += 1
        stats.bytes_scanned += len(data)
        text = data.decode("utf-8", "replace")
        if is_manifest:
            findings += scan_manifest(rel, text)
        if is_code:
            findings += scan_code_text(rel, text)
        if is_config:
            findings += scan_config_text(rel, text)
    return findings, stats


# ---------------------------------------------------------------------------
# CBOM 초안 (CycloneDX 1.6)
# ---------------------------------------------------------------------------

def _component(idx: int, layer: str, rule_id: str, meta: dict[str, Any], occurrences: list[dict[str, Any]],
               name: str, extra_props: Optional[list[dict[str, str]]] = None) -> dict[str, Any]:
    prefix = "qmig-vc" if layer == "VALUE_CHECK" else f"qmig-{layer.lower()}"
    qv = meta.get("quantum_vulnerable")
    qv_str = "unknown" if qv is None else ("true" if qv else "false")
    algo_props: dict[str, Any] = {
        "primitive": meta.get("primitive") or "other",
        "parameterSetIdentifier": meta.get("parameter_set") or "",
        "cryptoFunctions": list(meta.get("crypto_functions") or []),
    }
    if meta.get("classical_security_level") is not None:
        algo_props["classicalSecurityLevel"] = meta["classical_security_level"]
    if meta.get("nist_quantum_security_level") is not None:
        algo_props["nistQuantumSecurityLevel"] = meta["nist_quantum_security_level"]
    props = [
        {"name": "qmigrate:ruleId", "value": rule_id},
        {"name": "qmigrate:layer", "value": layer},
        {"name": "qmigrate:confidence", "value": meta.get("confidence", "low")},
        {"name": "qmigrate:needsHumanReview", "value": "true"},
        {"name": "qmigrate:quantumVulnerable", "value": qv_str},
        {"name": "qmigrate:classicalStatus", "value": meta.get("classical_status", "unknown")},
        {"name": "qmigrate:recommendedReplacement", "value": meta.get("replacement", "")},
        {"name": "qmigrate:reviewStatus", "value": "unreviewed"},
    ]
    if meta.get("verdict"):
        props += [
            {"name": "qmigrate:verdict", "value": meta["verdict"]},
            {"name": "qmigrate:verdictLabel", "value": VERDICT_LABELS.get(meta["verdict"], meta["verdict"])},
        ]
    for p in (extra_props or []):
        props.append(p)
    comp = {
        "type": "cryptographic-asset",
        "bom-ref": f"{prefix}-{idx:04d}",
        "name": name,
        "description": meta.get("reason", ""),
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": algo_props},
        "evidence": {"occurrences": occurrences},
        # --- 초안 확장 필드 (CycloneDX 1.6 정식 스키마에는 없는 3개 키) ---
        "layer": layer,
        "confidence": meta.get("confidence", "low"),
        "needs_human_review": True,
        "properties": props,
    }
    return comp


def build_cbom(findings: list[Finding], value_results: list[dict[str, Any]], target_name: str,
               mode: str, stats: Optional[ScanStats], target_display: str) -> dict[str, Any]:
    groups: dict[tuple, list[Finding]] = {}
    order: list[tuple] = []
    for f in sorted(findings, key=lambda x: (x.layer, x.rel, x.line or 0, x.rule_id)):
        k = f.group_key()
        if k not in groups:
            groups[k] = []
            order.append(k)
        groups[k].append(f)
    components: list[dict[str, Any]] = []
    for i, k in enumerate(order, start=1):
        items = groups[k]
        meta = dict(items[0].meta)
        layer, rule_id, _alg, rel, _extra = k
        occ = []
        for it in items[:25]:
            o: dict[str, Any] = {"location": f"{it.rel}:{it.line}" if it.line else it.rel, "line": it.line,
                                 "snippet": it.snippet}
            occ.append(o)
        if len(items) > 25:
            occ.append({"location": rel, "line": None, "snippet": f"… 외 {len(items) - 25}건 동일 위치 생략"})
        name = f"{meta.get('algorithm', rule_id)} @ {rel}"
        components.append(_component(i, layer, rule_id, meta, occ, name))

    for j, vr in enumerate(value_results, start=1):
        meta = {
            "primitive": vr.get("primitive", "other"), "parameter_set": vr.get("parameter_set", ""),
            "crypto_functions": vr.get("crypto_functions", []),
            "quantum_vulnerable": vr.get("quantum_vulnerable"), "classical_status": vr.get("classical_status", "unknown"),
            "classical_security_level": vr.get("classical_security_level"),
            "nist_quantum_security_level": vr.get("nist_quantum_security_level"),
            "confidence": vr.get("confidence", "low"), "replacement": vr.get("replacement", ""),
            "reason": vr.get("reason", ""), "verdict": vr.get("verdict", ""),
        }
        occ = [{"location": f"value[{j}]", "line": None,
                "snippet": f"kind={vr.get('kind')} len={vr.get('length')} fingerprint={vr.get('fingerprint12')} (원문 미기록)"}]
        extra = [{"name": "qmigrate:candidates", "value": ", ".join(vr.get("candidates", []) or [])}]
        if vr.get("cross_mapping"):
            extra.append({"name": "qmigrate:crossMappingHint", "value": vr["cross_mapping"]})
        if vr.get("evidence"):
            extra.append({"name": "qmigrate:valueEvidence", "value": json.dumps(vr["evidence"], ensure_ascii=False)[:900]})
        name = f"{vr.get('algorithm', '값 판정')} @ value:{vr.get('fingerprint12')}"
        components.append(_component(j, "VALUE_CHECK", "QMIG-VC-" + str(vr.get("kind", "value")).upper().replace("_", "-"),
                                     meta, occ, name, extra))

    by_layer: dict[str, int] = {}
    by_status: dict[str, int] = {}
    qv_count = 0
    for c in components:
        p = {x["name"]: x["value"] for x in c.get("properties", [])}
        by_layer[p.get("qmigrate:layer", "?")] = by_layer.get(p.get("qmigrate:layer", "?"), 0) + 1
        st = p.get("qmigrate:classicalStatus", "unknown")
        by_status[st] = by_status.get(st, 0) + 1
        if p.get("qmigrate:quantumVulnerable") == "true":
            qv_count += 1

    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": CBOM_SPEC_VERSION,
        "serialNumber": "urn:uuid:" + str(uuid.uuid4()),
        "version": 1,
        "metadata": {
            "timestamp": _now_utc(),
            "tools": {"components": [{"type": "application", "name": SCANNER_NAME, "version": SCANNER_VERSION}]},
            "component": {"type": "application", "name": target_name, "version": "draft"},
            "properties": [
                {"name": "qmigrate:draft", "value": "true"},
                {"name": "qmigrate:needsHumanReview", "value": "true"},
                {"name": "qmigrate:offline", "value": "true"},
                {"name": "qmigrate:readOnly", "value": "true"},
            ],
        },
        "components": components,
        "dependencies": [],
        "qmigrate_scan": {
            "scan_mode": mode,
            "target": target_display,
            "files_scanned": stats.files_scanned if stats else 0,
            "files_skipped": stats.files_skipped if stats else 0,
            "bytes_scanned": stats.bytes_scanned if stats else 0,
            "skipped_reasons": dict(stats.skipped_reasons) if stats else {},
            "summary": {
                "components_total": len(components),
                "by_layer": by_layer,
                "by_classical_status": by_status,
                "quantum_vulnerable_components": qv_count,
                "value_checks": len(value_results),
                "all_components_need_human_review": True,
            },
            "value_checks": [
                {k: v for k, v in vr.items() if k not in ("evidence",)} for vr in value_results
            ],
            "limitations": list(LIMITATIONS),
            "scanner": {"name": SCANNER_NAME, "version": SCANNER_VERSION, "rule_based": True,
                        "offline": True, "read_only": True, "network_used": False, "pip_dependencies": 0},
            "draft_extensions": ["layer", "confidence", "needs_human_review (컴포넌트 최상위 3개 키 — CycloneDX 1.6 정식 스키마에는 properties로만 존재)"],
        },
    }
    return cbom


# ---------------------------------------------------------------------------
# 콘솔 출력
# ---------------------------------------------------------------------------

def print_report(cbom: dict[str, Any], out_path: Optional[str]) -> None:
    scan = cbom["qmigrate_scan"]
    print("=" * 72)
    print("Q-Migrate 현장 스캔 결과 (읽기 전용 · 오프라인 · 규칙 기반 초안)")
    print("=" * 72)
    print(f"대상      : {scan['target']}")
    print(f"모드      : {scan['scan_mode']} · 파일 {scan['files_scanned']}개 스캔, {scan['files_skipped']}개 건너뜀")
    s = scan["summary"]
    by_layer = s.get("by_layer", {})
    print(f"컴포넌트  : {s['components_total']}건  (S1 {by_layer.get('S1', 0)} · S2 {by_layer.get('S2', 0)} · VALUE_CHECK {by_layer.get('VALUE_CHECK', 0)})")
    print(f"상태      : 양자취약 {s['quantum_vulnerable_components']} · " +
          " · ".join(f"{k} {v}" for k, v in sorted(s.get("by_classical_status", {}).items())))
    print("-" * 72)
    for c in cbom["components"]:
        p = {x["name"]: x["value"] for x in c.get("properties", [])}
        loc = c["evidence"]["occurrences"][0]["location"]
        print(f"[{c['layer']}] [{c['confidence']}] {p.get('qmigrate:ruleId')} · {c['name']}")
        print(f"      상태={p.get('qmigrate:classicalStatus')} · 양자취약={p.get('qmigrate:quantumVulnerable')} · 위치 {loc}")
        rep = p.get("qmigrate:recommendedReplacement")
        if rep:
            print(f"      → 권고: {rep[:150]}")
        if p.get("qmigrate:verdictLabel"):
            print(f"      ★ {p.get('qmigrate:verdictLabel')}")
        for pr in c.get("properties", []):
            if pr["name"] in ("qmigrate:crossMappingHint",) and pr["value"]:
                print(f"      ↳ {pr['value']}")
    vcs = scan.get("value_checks", [])
    if vcs:
        print("-" * 72)
        print("값 판정 상세 (원문·비밀값은 기록하지 않음):")
        for i, v in enumerate(vcs, 1):
            print(f"  {i}) [{v.get('verdict')}] {v.get('verdict_label')} · {v.get('algorithm')}")
            print(f"     kind={v.get('kind')} len={v.get('length')} confidence={v.get('confidence')} · 양자취약={v.get('quantum_vulnerable')}")
            for n in (v.get("notes") or [])[:6]:
                print(f"     - {n}")
    print("-" * 72)
    print("한계(정직 고지):")
    for lim in scan.get("limitations", []):
        print(f"  - {lim}")
    print("-" * 72)
    if out_path:
        print(f"CycloneDX 1.6 CBOM 초안 저장: {out_path}")
    print("모든 컴포넌트 needs_human_review=true — 자동 결과는 '확정'이 아니라 '검수 전 초안'이다.")


# ---------------------------------------------------------------------------
# 셀프 테스트
# ---------------------------------------------------------------------------

def _sample_jwt(alg: str) -> str:
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": alg, "typ": "JWT"}).encode()).rstrip(b"=").decode()
    pay = base64.urlsafe_b64encode(json.dumps({"sub": "synthetic-test", "exp": 0}).encode()).rstrip(b"=").decode()
    return f"{hdr}.{pay}.c3ludGhldGlj"


def self_test() -> int:
    ok = True

    def check(name: str, cond: bool, detail: str = "") -> None:
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + name + (f" — {detail}" if detail and not cond else ""))
        if not cond:
            ok = False

    print("== [1] --value 합성 샘플 판정 ==")
    b64_random = base64.b64encode(bytes.fromhex(
        "9f3a7c41d2e85b60a1c4f7e93d28b56107e6c9a2f4d1b8e35c7092a6d4f1e8b2")).decode()
    samples = [
        ("bcrypt", "$2b$12$" + "a" * 53, "bcrypt", "decidable", "high"),
        ("argon2id", "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$" + "a" * 43, "Argon2id", "decidable", "high"),
        ("sha512crypt", "$6$rounds=5000$saltsalt$" + "a" * 86, "SHA-512 crypt", "decidable", "high"),
        ("hex32(MD5 후보)", "d41d8cd98f00b204e9800998ecf8427e", "MD5", "candidate", "low"),
        ("hex40(SHA-1 후보)", "da39a3ee5e6b4b0d3255bfef95601890afd80709", "SHA-1", "candidate", "low"),
        ("hex64(SHA-256 후보)", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "SHA-256", "candidate", "low"),
        ("JWT RS256", _sample_jwt("RS256"), "RS256", "decidable", "high"),
        ("JWT ES256", _sample_jwt("ES256"), "ES256", "decidable", "high"),
        ("JWT HS256", _sample_jwt("HS256"), "HS256", "decidable", "high"),
        ("JWT none", _sample_jwt("none"), "none", "decidable", "high"),
        ("Q-Migrate 봉투 legacy", json.dumps({"fmt": "qmigrate-db-envelope/0-legacy", "key_id": "k", "key_version": 1,
                                              "suite": "RSA-2048-OAEP", "wrapped_dek_b64": base64.b64encode(b"x" * 256).decode()}),
         "RSA-2048-OAEP", "decidable", "high"),
        ("Q-Migrate 봉투 pqc", json.dumps({"fmt": "qmigrate-db-envelope/1", "key_id": "k", "key_version": 3,
                                           "suite": "X25519+ML-KEM-768", "wrapped_dek_b64": base64.b64encode(b"x" * 1180).decode()}),
         "X25519+ML-KEM-768", "decidable", "high"),
        ("순수 랜덤 Base64 32B", b64_random, "미확정", "undecidable", "low"),
        ("순수 랜덤 hex 48자", "ab" * 24, "미확정", "undecidable", "low"),
        ("PEM 인증서(합성 DER 없음)", "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----", "PEM", "decidable", "low"),
        ("카드번호(PII)", "4532-0151-1283-0366", "카드번호", "not_crypto", "low"),
        ("일반 문자열", "hello-qmigrate", "일반 문자열", "not_crypto", "low"),
    ]
    for label, value, expect_a, expect_v, expect_c in samples:
        r = classify_value(value)
        good = (expect_a in r["algorithm"]) and r["verdict"] == expect_v and r["confidence"] == expect_c
        check(f"--value {label}", good, f"got algorithm={r['algorithm']!r} verdict={r['verdict']} conf={r['confidence']}")
        if value in json.dumps(r, ensure_ascii=False):
            check(f"--value {label} 원문 미기록", False, "원문이 결과에 들어갔다")
    # JWT/봉투 상태
    r = classify_value(_sample_jwt("RS256"))
    check("JWT RS256 양자취약 True", r["quantum_vulnerable"] is True)
    r = classify_value(_sample_jwt("HS256"))
    check("JWT HS256 양자취약 False", r["quantum_vulnerable"] is False)
    r = classify_value(json.dumps({"fmt": "qmigrate-db-envelope/0-legacy", "suite": "RSA-2048-OAEP"}))
    check("봉투 legacy 양자취약 True", r["quantum_vulnerable"] is True)
    r = classify_value(json.dumps({"fmt": "qmigrate-db-envelope/1", "suite": "ML-KEM-768"}))
    check("봉투 ML-KEM-768 양자취약 False", r["quantum_vulnerable"] is False)
    r = classify_value(b64_random)
    check("랜덤 Base64 16바이트 배수 힌트", any("16바이트 배수" in n for n in r["notes"]))
    check("랜덤 Base64 교차 매핑 안내", "S3" in (r.get("cross_mapping") or ""))

    print("== [2] --path 합성 폴더 스캔 ==")
    with tempfile.TemporaryDirectory(prefix="qmigrate-selftest-") as td:
        root = Path(td)
        (root / "src").mkdir()
        (root / "src" / "LegacyPayment.java").write_text(
            'import javax.crypto.Cipher;\n'
            'Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");\n'
            'KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");\n'
            'MessageDigest md = MessageDigest.getInstance("SHA-1");\n', encoding="utf-8")
        (root / "src" / "app.py").write_text(
            'import hashlib\n'
            'h = hashlib.md5(b"x").hexdigest()\n'
            'key = "this-is-a-hardcoded-secret-value-1234567890"\n'
            'from pqcrypto.kem import ml_kem_768\n', encoding="utf-8")
        (root / "pom.xml").write_text(
            '<project><dependencies><dependency><groupId>org.bouncycastle</groupId>'
            '<artifactId>bcprov-jdk18on</artifactId><version>1.78</version></dependency></dependencies></project>',
            encoding="utf-8")
        (root / "nginx.conf").write_text(
            'server {\n  ssl_protocols TLSv1.1 TLSv1.2;\n'
            '  ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA:3DES;\n}\n', encoding="utf-8")
        (root / "sshd_config").write_text(
            'KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1\n'
            'Ciphers aes256-ctr,3des-cbc\n'
            'HostKeyAlgorithms ssh-ed25519,ssh-rsa\n', encoding="utf-8")
        (root / "schema.sql").write_text(
            "SELECT DBMS_CRYPTO.ENCRYPT(...);\nSELECT AES_ENCRYPT(card_no, 'k');\n", encoding="utf-8")
        findings, stats = scan_directory(root)
        ids = {f.rule_id for f in findings}
        for need in ("QMIG-S1-AES-CBC", "QMIG-S1-RSA-API", "QMIG-S1-SHA1", "QMIG-S1-MD5", "QMIG-S1-PQC",
                     "QMIG-S1-DEP", "QMIG-S2-TLS-PROTO-OLD", "QMIG-S2-KEX-CLASSIC", "QMIG-S2-CIPHER-BROKEN",
                     "QMIG-S2-SSH-KEX-WEAK", "QMIG-S2-SSH-CIPHER-WEAK", "QMIG-S2-SSH-HOSTKEY-CLASSIC",
                     "QMIG-S1-DB-CRYPTO"):
            check(f"--path 탐지 {need}", need in ids, f"missing; got {sorted(ids)}")
        hard = [f for f in findings if "hardcoded-secret" in f.snippet]
        check("스니펫 비밀값 마스킹", not hard, "긴 문자열 리터럴이 스니펫에 남았다")
        cbom = build_cbom(findings, [classify_value(_sample_jwt("RS256"))], root.name, "path+value", stats, str(root))
        check("CBOM bomFormat/specVersion", cbom["bomFormat"] == "CycloneDX" and cbom["specVersion"] == "1.6")
        checks = all(
            c.get("layer") in ("S1", "S2", "VALUE_CHECK") and "confidence" in c and c.get("needs_human_review") is True
            for c in cbom["components"])
        check("컴포넌트 layer/confidence/needs_human_review", checks)
        json.dumps(cbom, ensure_ascii=False)
        check("CBOM JSON 직렬화", True)
    print("== 결과:", "ALL PASS" if ok else "FAIL 있음", "==")
    return 0 if ok else 1


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def _read_secret_values() -> list[str]:
    vals: list[str] = []
    interactive = sys.stdin.isatty()
    print("값을 한 줄씩 입력하세요(화면에 표시되지 않음, 빈 줄로 종료, 최대 10개). 원문은 저장·출력하지 않습니다.")
    for i in range(10):
        try:
            if interactive:
                v = getpass.getpass(f"[{i + 1}] value> ")
            else:
                v = sys.stdin.readline()
                if not v:
                    break
                v = v.rstrip("\n")
        except (EOFError, KeyboardInterrupt):
            break
        if not v.strip():
            break
        vals.append(v)
    return vals


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="scan_crypto_cli.py",
        description="Q-Migrate 현장 반입용 읽기 전용 암호 자산 스캐너(S1/S2 정적 + 값 판정, 오프라인·표준 라이브러리만).")
    ap.add_argument("--path", action="append", metavar="DIR", help="읽기 전용 정적 스캔 대상 디렉터리/파일(반복 가능)")
    ap.add_argument("--value", action="append", metavar="TEXT", help="값만으로 판정할 암호값/해시/JWT/봉투(반복 가능)")
    ap.add_argument("--value-prompt", action="store_true", help="표준 입력에서 가려서 받아 판정(셸 히스토리·프로세스 목록에 남기지 않음)")
    ap.add_argument("--out", metavar="FILE.json", help="CycloneDX 1.6 CBOM 초안 JSON 출력 경로")
    ap.add_argument("--max-file-bytes", type=int, default=MAX_FILE_BYTES, help="파일당 최대 읽기 바이트(기본 2,000,000)")
    ap.add_argument("--include-hidden", action="store_true", help="숨김 파일/디렉터리 포함(기본 제외)")
    ap.add_argument("--self-test", action="store_true", help="내장 합성 샘플로 자체 점검")
    ap.add_argument("--version", action="version", version=f"{SCANNER_NAME} {SCANNER_VERSION}")
    args = ap.parse_args(argv)

    if args.self_test:
        return self_test()

    values: list[str] = list(args.value or [])
    if args.value_prompt:
        values += _read_secret_values()

    if not args.path and not values:
        ap.error("--path 또는 --value / --value-prompt 중 하나 이상이 필요하다(또는 --self-test).")

    findings: list[Finding] = []
    stats: Optional[ScanStats] = None
    targets: list[str] = []
    for p in (args.path or []):
        root = Path(p).expanduser()
        try:
            f, st = scan_directory(root, max_bytes=args.max_file_bytes, include_hidden=args.include_hidden)
        except FileNotFoundError as exc:
            print(f"[오류] {exc}", file=sys.stderr)
            return 2
        findings += f
        if stats is None:
            stats = ScanStats()
        stats.files_scanned += st.files_scanned
        stats.files_skipped += st.files_skipped
        stats.bytes_scanned += st.bytes_scanned
        for k, v in st.skipped_reasons.items():
            stats.skipped_reasons[k] = stats.skipped_reasons.get(k, 0) + v
        targets.append(str(root))

    value_results = [classify_value(v) for v in values]
    if args.path and values:
        mode = "path+value"
    elif args.path:
        mode = "path"
    else:
        mode = "value"
    target_display = " ; ".join(targets) if targets else "value-check (파일 없음)"
    target_name = Path(targets[0]).name if targets else "value-check"
    cbom = build_cbom(findings, value_results, target_name, mode, stats, target_display)

    out_path: Optional[str] = None
    if args.out:
        out_path = str(Path(args.out).expanduser())
        try:
            Path(out_path).parent.mkdir(parents=True, exist_ok=True)
            Path(out_path).write_text(json.dumps(cbom, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"[오류] 출력 파일을 쓸 수 없다: {exc}", file=sys.stderr)
            return 2

    print_report(cbom, out_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
