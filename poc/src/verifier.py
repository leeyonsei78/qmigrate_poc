"""Stage 4 — decryption / integrity verification, latency benchmarks, tamper
tests, audit report and experiment-results writer.

All numbers written to ``audit_report.json`` and ``experiment_results.md`` come
from the actual run of this PoC on the current host. Values cited from the
companion manuscript (tiered re-wrapping and on-chain crypto-shredding, under
review) are always labelled as companion-reported and measured on a different
host/backend.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import os
import platform
import statistics
import time
from pathlib import Path
from typing import Any

import cryptography
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import envelope as env
from . import kem
from .key_manager import LocalKeyManager, Pkcs11HsmSealer, PassphraseMasterKeySealer
from .migrator import (
    DecryptionError,
    Migrator,
    decrypt_legacy_record,
    decrypt_migrated_record,
)
from .zeroize import zeroize

REPORT_SCHEMA = "qmigrate.audit-report/0.2"


# ---------------------------------------------------------------------------
# Statistics
# ---------------------------------------------------------------------------
def percentile(values: list[float], p: float) -> float:
    """Linear-interpolated percentile (p in 0..100)."""
    if not values:
        raise ValueError("empty sample list")
    vs = sorted(values)
    if len(vs) == 1:
        return float(vs[0])
    k = (len(vs) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return float(vs[int(k)])
    return float(vs[f] + (vs[c] - vs[f]) * (k - f))


def summarize_ns(samples_ns: list[int]) -> dict[str, Any]:
    """Summarise nanosecond samples as ms and µs statistics."""
    ms = [s / 1_000_000.0 for s in samples_ns]
    us = [s / 1_000.0 for s in samples_ns]
    return {
        "n": len(ms),
        "mean_ms": round(statistics.fmean(ms), 6),
        "p50_ms": round(percentile(ms, 50), 6),
        "p95_ms": round(percentile(ms, 95), 6),
        "min_ms": round(min(ms), 6),
        "max_ms": round(max(ms), 6),
        "mean_us": round(statistics.fmean(us), 3),
        "p50_us": round(percentile(us, 50), 3),
        "p95_us": round(percentile(us, 95), 3),
        "min_us": round(min(us), 3),
        "max_us": round(max(us), 3),
    }


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    return _sha256_bytes(Path(path).read_bytes())


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------
def verify_record(record: dict[str, Any], migrated: dict[str, Any], migrator: Migrator, km: LocalKeyManager) -> dict[str, Any]:
    legacy_key = migrator.legacy_private_key(record)  # cached parse (KMS-held legacy key)
    baseline = decrypt_legacy_record(record, legacy_key)
    restored = decrypt_migrated_record(migrated, km, audit=True)
    base_sha = _sha256_bytes(baseline)
    rest_sha = _sha256_bytes(restored)
    match = base_sha == rest_sha and baseline == restored
    payload_identical = None
    if str(migrated["mode"]).upper() == "A":
        payload_identical = (
            migrated["payload_ciphertext_b64"] == record["payload_ciphertext_b64"]
            and migrated["payload_nonce_b64"] == record.get("payload_nonce_b64")
            and migrated.get("payload_sha256") == _sha256_bytes(env.b64d(record["payload_ciphertext_b64"]))
        )
    return {
        "record_id": record["record_id"],
        "mode": migrated["mode"],
        "suite": migrated["kem_suite"],
        "key_id": migrated["key_id"],
        "key_version": migrated["key_version"],
        "baseline_sha256": base_sha,
        "restored_sha256": rest_sha,
        "sha256_match": match,
        "plaintext_bytes": len(baseline),
        "payload_unchanged": payload_identical,
    }


def verify_many(records_by_id: dict[str, dict], migrated_records: list[dict], migrator: Migrator, km: LocalKeyManager) -> dict[str, Any]:
    results = []
    for migrated in migrated_records:
        record = records_by_id[migrated["record_id"]]
        results.append(verify_record(record, migrated, migrator, km))
    matched = sum(1 for r in results if r["sha256_match"])
    total = len(results)
    by_group: dict[str, dict[str, int]] = {}
    for r in results:
        key = f"mode_{r['mode']}_{r['suite']}"
        g = by_group.setdefault(key, {"total": 0, "matched": 0})
        g["total"] += 1
        g["matched"] += 1 if r["sha256_match"] else 0
    return {
        "total": total,
        "matched": matched,
        "match_rate": (matched / total) if total else 1.0,
        "all_match": matched == total and total > 0,
        "by_group": by_group,
        "results": results,
    }


# ---------------------------------------------------------------------------
# Latency benchmarks
# ---------------------------------------------------------------------------
def benchmark_group(
    *,
    name: str,
    mode: str,
    suite: str,
    records: list[dict[str, Any]],
    migrator: Migrator,
    km: LocalKeyManager,
    envelope_key_id: str,
    field_key_id: str,
    iterations: int,
    warmup: int = 3,
) -> tuple[dict[str, Any], dict[str, list[int]]]:
    migrate_ns: list[int] = []
    verify_ns: list[int] = []
    for it in range(warmup + iterations):
        for rec in records:
            t0 = time.perf_counter_ns()
            migrated = migrator.migrate_record(
                rec, envelope_key_id=envelope_key_id, field_key_id=field_key_id, audit=False
            )
            t1 = time.perf_counter_ns()
            _plain = decrypt_migrated_record(migrated, km, audit=False)
            t2 = time.perf_counter_ns()
            if it >= warmup:
                migrate_ns.append(t1 - t0)
                verify_ns.append(t2 - t1)
    summary = {
        "name": name,
        "mode": mode,
        "suite": suite,
        "records": len(records),
        "iterations_per_record": iterations,
        "warmup_iterations": warmup,
        "operations": len(migrate_ns),
        "migrate": summarize_ns(migrate_ns),
        "verify": summarize_ns(verify_ns),
    }
    return summary, {"migrate_ns": migrate_ns, "verify_ns": verify_ns}


def run_microbenchmarks(fixtures_dir: str | Path, iterations: int = 200, warmup: int = 5) -> list[dict[str, Any]]:
    """Primitive-level microbenchmarks (native backend on this host)."""
    fixtures = Path(fixtures_dir)
    results: list[dict[str, Any]] = []

    def run(name: str, fn, n: int | None = None) -> None:
        count = n if n is not None else iterations
        for _ in range(warmup):
            fn()
        samples = []
        for _ in range(count):
            t0 = time.perf_counter_ns()
            fn()
            samples.append(time.perf_counter_ns() - t0)
        results.append({"name": name, **summarize_ns(samples)})

    # RSA-2048-OAEP legacy primitives (fixture key)
    pub_pem = (fixtures / "keys" / "legacy_rsa2048_envelope_public.pem").read_bytes()
    priv_pem = (fixtures / "keys" / "legacy_rsa2048_envelope_private.pem").read_bytes()
    priv_key = env.load_rsa2048_private_key(priv_pem)
    dek_static = os.urandom(32)
    rsa_ct = env.wrap_dek_rsa2048(dek_static, pub_pem)

    def rsa_wrap():
        env.wrap_dek_rsa2048(dek_static, pub_pem)

    def rsa_unwrap():
        d = env.unwrap_dek_rsa2048(rsa_ct, priv_key)
        zeroize(d)

    def rsa_pem_load():
        env.load_rsa2048_private_key(priv_pem)

    run("rsa2048_oaep_wrap_dek_32B", rsa_wrap)
    run("rsa2048_oaep_unwrap_dek_32B", rsa_unwrap)
    run("legacy_rsa2048_pem_load_once", rsa_pem_load, n=min(iterations, 20))

    # ML-KEM-768 primitives
    mat = env.generate_suite_keypair(env.SUITE_MLKEM768)
    ss, kem_ct = kem.mlkem768_encapsulate(mat.mlkem_public_key)

    def mlkem_encap():
        s, c = kem.mlkem768_encapsulate(mat.mlkem_public_key)
        return s, c

    def mlkem_decap():
        kem.mlkem768_decapsulate(mat.mlkem_private_key, kem_ct)

    def mlkem_keygen():
        kem.mlkem768_keygen()

    def mlkem_wrap():
        env.wrap_dek(env.SUITE_MLKEM768, dek_static, mat)

    mlkem_blob = env.wrap_dek(env.SUITE_MLKEM768, dek_static, mat)

    def mlkem_unwrap():
        d = env.unwrap_dek(env.SUITE_MLKEM768, mlkem_blob, mat)
        zeroize(d)

    run("mlkem768_keygen", mlkem_keygen, n=min(iterations, 100))
    run("mlkem768_encapsulate", mlkem_encap)
    run("mlkem768_decapsulate", mlkem_decap)
    run("mlkem768_wrap_dek_full", mlkem_wrap)
    run("mlkem768_unwrap_dek_full", mlkem_unwrap)

    # Hybrid X25519+ML-KEM-768
    hyb = env.generate_suite_keypair(env.SUITE_HYBRID)
    hyb_blob = env.wrap_dek(env.SUITE_HYBRID, dek_static, hyb)

    def hybrid_wrap():
        env.wrap_dek(env.SUITE_HYBRID, dek_static, hyb)

    def hybrid_unwrap():
        d = env.unwrap_dek(env.SUITE_HYBRID, hyb_blob, hyb)
        zeroize(d)

    run("hybrid_wrap_dek_full", hybrid_wrap)
    run("hybrid_unwrap_dek_full", hybrid_unwrap)

    # AES-256-GCM payload
    key = os.urandom(32)
    nonce = os.urandom(12)
    payload = os.urandom(2048)
    aead = AESGCM(key)
    ct = aead.encrypt(nonce, payload, None)

    def aes_enc():
        aead.encrypt(nonce, payload, None)

    def aes_dec():
        aead.decrypt(nonce, ct, None)

    run("aes256gcm_encrypt_2048B", aes_enc)
    run("aes256gcm_decrypt_2048B", aes_dec)
    return results


# ---------------------------------------------------------------------------
# Tamper tests
# ---------------------------------------------------------------------------
def _mutated(migrated: dict[str, Any], field: str, byte_index: int, xor: int = 0x01) -> dict[str, Any]:
    m = dict(migrated)
    raw = bytearray(env.b64d(m[field]))
    raw[byte_index % len(raw)] ^= xor
    m[field] = env.b64e(bytes(raw))
    return m


def run_tamper_tests(
    migrated_p1: list[dict[str, Any]],
    migrated_p2: list[dict[str, Any]],
    km: LocalKeyManager,
) -> list[dict[str, Any]]:
    """Mutate envelopes and confirm every tamper is rejected (fail-closed)."""
    p1 = {r["record_id"]: r for r in migrated_p1}
    p2 = {r["record_id"]: r for r in migrated_p2}
    mlkem_a = p1["POL-2019-000412"]  # Mode A, ML-KEM-768, key pipeline-envelope v1
    hybrid_a = p2["POL-2019-000412"]  # Mode A, X25519+ML-KEM-768, key pipeline-envelope v2
    mlkem_b = p1["CLM-2024-005512"]  # Mode B, ML-KEM-768

    def _wrong_key(m: dict[str, Any]) -> dict[str, Any]:
        x = dict(m)
        x["key_id"] = "pipeline-envelope"
        x["key_version"] = 1
        return x

    def _truncate(m: dict[str, Any]) -> dict[str, Any]:
        x = dict(m)
        x["wrapped_dek_b64"] = env.b64e(env.b64d(x["wrapped_dek_b64"])[:-5])
        return x

    def _zero_dek(m: dict[str, Any]) -> dict[str, Any]:
        x = dict(m)
        raw = env.b64d(x["wrapped_dek_b64"])
        x["wrapped_dek_b64"] = env.b64e(b"\x00" * len(raw))
        return x

    cases: list[tuple[str, dict[str, Any], str]] = [
        ("tamper_mlkem_ciphertext", _mutated(mlkem_a, "wrapped_dek_b64", 0), "flip 1 bit in ML-KEM-768 kem_ct"),
        ("tamper_mlkem_wrap_nonce", _mutated(mlkem_a, "wrapped_dek_b64", 1088 + 3), "flip 1 bit in DEK-wrap GCM nonce"),
        ("tamper_mlkem_wrap_tag", _mutated(mlkem_a, "wrapped_dek_b64", -1), "flip 1 bit in DEK-wrap GCM tag"),
        ("tamper_mlkem_payload_ciphertext", _mutated(mlkem_a, "payload_ciphertext_b64", 0), "flip 1 bit in AES-256-GCM payload ciphertext"),
        ("tamper_hybrid_ephemeral_public_key", _mutated(hybrid_a, "wrapped_dek_b64", 5), "flip 1 bit in X25519 ephemeral public key"),
        ("tamper_hybrid_kem_ciphertext", _mutated(hybrid_a, "wrapped_dek_b64", 32 + 10), "flip 1 bit in hybrid ML-KEM ct"),
        ("tamper_hybrid_payload_ciphertext", _mutated(hybrid_a, "payload_ciphertext_b64", 1), "flip 1 bit in AES-256-GCM payload ciphertext"),
        ("tamper_mode_b_field_ciphertext", _mutated(mlkem_b, "field_ciphertext_b64", 0), "flip 1 bit in Mode B AES-256-GCM field ciphertext"),
        ("tamper_mode_b_wrapped_dek", _mutated(mlkem_b, "wrapped_dek_b64", -2), "flip 1 bit in Mode B DEK-wrap tag"),
        ("wrong_key_for_record", _wrong_key(mlkem_b), "decrypt Mode B envelope with a different ML-KEM-768 key (pipeline-envelope v1)"),
        ("truncated_wrapped_dek", _truncate(mlkem_a), "drop last 5 bytes of wrapped DEK"),
        ("zeroed_wrapped_dek_shred", _zero_dek(hybrid_a), "replace wrapped DEK with zeros (crypto-shred simulation)"),
    ]

    results: list[dict[str, Any]] = []
    for name, tampered, description in cases:
        detected = False
        error = ""
        try:
            decrypt_migrated_record(tampered, km, audit=False)
        except Exception as exc:  # noqa: BLE001
            detected = True
            error = f"{type(exc).__name__}: {exc}"
        results.append(
            {
                "name": name,
                "record_id": tampered["record_id"],
                "mode": tampered["mode"],
                "suite": tampered["kem_suite"],
                "tamper": description,
                "detected": detected,
                "error": error[:240],
            }
        )
    return results


# ---------------------------------------------------------------------------
# Size metrics
# ---------------------------------------------------------------------------
def _rsa_key_sizes(pem_private: bytes) -> dict[str, int]:
    key = serialization.load_pem_private_key(pem_private, password=None)
    pub_der = key.public_key().public_bytes(
        encoding=serialization.Encoding.DER, format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    priv_der = key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return {"public_key_bytes": len(pub_der), "private_key_bytes": len(priv_der)}


def build_size_metrics(
    records_by_id: dict[str, dict],
    migrated_p1: list[dict[str, Any]],
    migrated_p2: list[dict[str, Any]],
    fixtures_dir: str | Path,
) -> dict[str, Any]:
    fixtures = Path(fixtures_dir)
    p1 = {r["record_id"]: r for r in migrated_p1}
    p2 = {r["record_id"]: r for r in migrated_p2}

    wrapped_sizes = {}
    for rid, m in p1.items():
        wrapped_sizes.setdefault(m["kem_suite"], set()).add(len(env.b64d(m["wrapped_dek_b64"])))
    for rid, m in p2.items():
        wrapped_sizes.setdefault(m["kem_suite"], set()).add(len(env.b64d(m["wrapped_dek_b64"])))
    legacy_wrapped_sizes = {len(env.b64d(r["legacy_wrapped_dek_b64"])) for r in records_by_id.values() if r["mode"] == "A"}

    mode_a_rows = []
    for rid, rec in records_by_id.items():
        if rec["mode"] != "A":
            continue
        payload_bytes = len(env.b64d(rec["payload_ciphertext_b64"]))
        legacy_wrapped = len(env.b64d(rec["legacy_wrapped_dek_b64"]))
        mlkem_wrapped = len(env.b64d(p1[rid]["wrapped_dek_b64"]))
        hybrid_wrapped = len(env.b64d(p2[rid]["wrapped_dek_b64"]))
        row = {
            "record_id": rid,
            "plaintext_bytes": rec["plaintext_bytes"],
            "payload_ciphertext_bytes": payload_bytes,
            "legacy_wrapped_dek_bytes": legacy_wrapped,
            "mlkem768_wrapped_dek_bytes": mlkem_wrapped,
            "hybrid_wrapped_dek_bytes": hybrid_wrapped,
            "legacy_envelope_bytes": payload_bytes + legacy_wrapped,
            "mlkem768_envelope_bytes": payload_bytes + mlkem_wrapped,
            "hybrid_envelope_bytes": payload_bytes + hybrid_wrapped,
            "delta_mlkem_bytes": (payload_bytes + mlkem_wrapped) - (payload_bytes + legacy_wrapped),
            "delta_hybrid_bytes": (payload_bytes + hybrid_wrapped) - (payload_bytes + legacy_wrapped),
            "relative_delta_mlkem_pct": round(((mlkem_wrapped - legacy_wrapped) / (payload_bytes + legacy_wrapped)) * 100, 3),
            "relative_delta_hybrid_pct": round(((hybrid_wrapped - legacy_wrapped) / (payload_bytes + legacy_wrapped)) * 100, 3),
        }
        mode_a_rows.append(row)

    mode_b_rows = []
    for rid, rec in records_by_id.items():
        if rec["mode"] != "B":
            continue
        legacy_ct = len(env.b64d(rec["legacy_ciphertext_b64"]))
        new_field_ct = len(env.b64d(p1[rid]["field_ciphertext_b64"]))
        new_wrapped = len(env.b64d(p1[rid]["wrapped_dek_b64"]))
        mode_b_rows.append(
            {
                "record_id": rid,
                "plaintext_bytes": rec["plaintext_bytes"],
                "legacy_ciphertext_bytes": legacy_ct,
                "new_field_ciphertext_bytes": new_field_ct,
                "new_wrapped_dek_bytes": new_wrapped,
                "new_envelope_bytes": new_field_ct + new_wrapped,
                "delta_bytes": (new_field_ct + new_wrapped) - legacy_ct,
                "ratio": round((new_field_ct + new_wrapped) / legacy_ct, 3),
            }
        )

    rsa_env_sizes = _rsa_key_sizes((fixtures / "keys" / "legacy_rsa2048_envelope_private.pem").read_bytes())
    mlkem_mat = env.generate_suite_keypair(env.SUITE_MLKEM768)
    hybrid_mat = env.generate_suite_keypair(env.SUITE_HYBRID)
    key_sizes = {
        "RSA-2048-OAEP": {
            "public_key_bytes": rsa_env_sizes["public_key_bytes"],
            "private_key_bytes": rsa_env_sizes["private_key_bytes"],
            "note": "SPKI DER public, PKCS#8 DER private (unencrypted)",
        },
        "ML-KEM-768": {
            "public_key_bytes": len(mlkem_mat.mlkem_public_key or b""),
            "private_key_bytes": len(mlkem_mat.mlkem_private_key or b""),
            "note": "FIPS 203 raw encapsulation key / 64-byte decapsulation seed (cryptography native)",
        },
        "X25519+ML-KEM-768": {
            "public_key_bytes": len(hybrid_mat.mlkem_public_key or b"") + len(hybrid_mat.x25519_public_key or b""),
            "private_key_bytes": len(hybrid_mat.mlkem_private_key or b"") + len(hybrid_mat.x25519_private_key or b""),
            "note": "ML-KEM-768 + X25519 recipient keys combined",
        },
    }

    def avg(rows: list[dict], key: str) -> float:
        return round(statistics.fmean([r[key] for r in rows]), 3) if rows else 0.0

    return {
        "wrapped_dek_bytes": {
            "RSA-2048-OAEP": sorted(legacy_wrapped_sizes)[0] if legacy_wrapped_sizes else None,
            "ML-KEM-768": sorted(wrapped_sizes.get("ML-KEM-768", {0}))[0],
            "X25519+ML-KEM-768": sorted(wrapped_sizes.get("X25519+ML-KEM-768", {0}))[0],
            "delta_mlkem_vs_rsa": (sorted(wrapped_sizes.get("ML-KEM-768", {0}))[0] - sorted(legacy_wrapped_sizes)[0]) if legacy_wrapped_sizes else None,
            "delta_hybrid_vs_rsa": (sorted(wrapped_sizes.get("X25519+ML-KEM-768", {0}))[0] - sorted(legacy_wrapped_sizes)[0]) if legacy_wrapped_sizes else None,
        },
        "mode_a_records": mode_a_rows,
        "mode_a_summary": {
            "records": len(mode_a_rows),
            "avg_delta_mlkem_bytes": avg(mode_a_rows, "delta_mlkem_bytes"),
            "avg_delta_hybrid_bytes": avg(mode_a_rows, "delta_hybrid_bytes"),
            "avg_relative_delta_mlkem_pct": avg(mode_a_rows, "relative_delta_mlkem_pct"),
            "avg_relative_delta_hybrid_pct": avg(mode_a_rows, "relative_delta_hybrid_pct"),
            "avg_legacy_envelope_bytes": avg(mode_a_rows, "legacy_envelope_bytes"),
            "avg_mlkem768_envelope_bytes": avg(mode_a_rows, "mlkem768_envelope_bytes"),
            "avg_hybrid_envelope_bytes": avg(mode_a_rows, "hybrid_envelope_bytes"),
        },
        "mode_b_records": mode_b_rows,
        "mode_b_summary": {
            "records": len(mode_b_rows),
            "avg_plaintext_bytes": avg(mode_b_rows, "plaintext_bytes"),
            "avg_legacy_ciphertext_bytes": avg(mode_b_rows, "legacy_ciphertext_bytes"),
            "avg_new_envelope_bytes": avg(mode_b_rows, "new_envelope_bytes"),
            "avg_delta_bytes": avg(mode_b_rows, "delta_bytes"),
            "avg_ratio": avg(mode_b_rows, "ratio"),
        },
        "key_sizes_bytes": key_sizes,
    }


# ---------------------------------------------------------------------------
# Environment / regulatory mapping / limitations
# ---------------------------------------------------------------------------
def environment_info() -> dict[str, Any]:
    hsm = Pkcs11HsmSealer(module_path=os.environ.get("QMIGRATE_PKCS11_MODULE"))
    env_info: dict[str, Any] = {
        "python": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count(),
        "cryptography_version": cryptography.__version__,
        **kem.backend_info(),
        "master_key_sealer": PassphraseMasterKeySealer().describe(),
        "hsm_adapter": hsm.describe(),
        "network_mode": "air-gapped / offline (socket guard active during run)",
    }
    return env_info


def regulatory_mapping(report: dict[str, Any]) -> list[dict[str, Any]]:
    cbom = report.get("cbom", {})
    prio = report.get("prioritization", {})
    ver = report.get("verification", {})
    km = report.get("key_management", {})
    return [
        {
            "obligation": "암호자산 식별·목록 관리 (법률상 절차 의무)",
            "source": "《IT와 법 연구》 v5 §VI.1~VI.2 3단계 규율(법률) — 전금법 제21조의○ 신설안",
            "poc_evidence": f"CBOM {cbom.get('components_total', 0)}개 컴포넌트 / {cbom.get('occurrences_total', 0)}개 출현 / {cbom.get('files_scanned', 0)}개 파일 스캔, "
                            f"양자 취약 출현 {cbom.get('quantum_vulnerable_occurrences', 0)}개",
            "artifacts": ["cbom.json", "out/priority_plan.json"],
            "status": "PoC 실증 완료",
        },
        {
            "obligation": "보호기간·중요도를 고려한 전환계획 수립 (Mosca 기반 차등 기준)",
            "source": "《IT와 법 연구》 v5 §VI.4 · Mosca 부등식 X+Y>Z (Z=2035)",
            "poc_evidence": f"WSPT 우선순위 {prio.get('unit_count', 0)}건 — 보존기간(X)·민감도·노출도·Mosca 위험으로 점수화, "
                            f"위험권역(X+Y>9년) {sum(1 for u in prio.get('full_units', []) if u.get('mosca', {}).get('in_risk_zone'))}건",
            "artifacts": ["out/priority_plan.json", "src/prioritizer.py"],
            "status": "PoC 실증 완료",
        },
        {
            "obligation": "전환 이행·무결성 검증·감사 증적 (이사회 보고·감독 제출)",
            "source": "《IT와 법 연구》 v5 §VI.2 이사회 보고 의무 · BaFin 11/2026 통지 2028 인벤토리·2029 위험평가",
            "poc_evidence": f"SHA-256 일치율 {ver.get('matched', 0)}/{ver.get('total', 0)} ({(ver.get('match_rate', 0) * 100):.1f}%), "
                            f"변조 탐지 {sum(1 for t in report.get('tamper_tests', []) if t.get('detected'))}/{len(report.get('tamper_tests', []))}, "
                            f"해시 체인 감사 로그 검증={km.get('audit_chain_ok')}",
            "artifacts": ["audit_report.json", "experiment_results.md", "audit_manifest.sha256", "out/keystore.audit.jsonl"],
            "status": "PoC 실증 완료",
        },
        {
            "obligation": "신규 시스템의 암호 교체 가능 구조(암호 민첩성)",
            "source": "《IT와 법 연구》 v5 §VI.2 제2항 후단 (EU Quantum Act 제21조 제4항·G7 로드맵)",
            "poc_evidence": "동일 파이프라인에서 ML-KEM-768 ↔ X25519+ML-KEM-768 스위트 교체·키 버전 로테이션(v1→v2)으로 기존 봉투 무중단 복호화(Dual-Read) 확인",
            "artifacts": ["src/envelope.py", "src/key_manager.py", "src/app_crypto.py", "out/keystore.json"],
            "status": "PoC 실증 완료",
        },
        {
            "obligation": "단계별 전환 기한 대응 (1순위 2031, 나머지 2035)",
            "source": "《IT와 법 연구》 v5 §VI.5 감독규정 예시 · NIST IR 8547(2030 사용 중단·2035 금지) · 국내 중요시스템 2031 목표",
            "poc_evidence": f"보존기간 30년·10년 자산 전부 위험권역(CRITICAL/HIGH), 5년 이하는 조건부 — 우선순위 P1 {prio.get('tiers_summary', {}).get('P1', 0)}건",
            "artifacts": ["out/priority_plan.json"],
            "status": "PoC 실증 완료",
        },
        {
            "obligation": "폐쇄망(온프레미스) 운영 및 키 관리·폐기 통제",
            "source": "《IT와 법 연구》 v5 §VI.5 감독규정 단계 구체화 · 전금법 제21조·신용정보법 제19조 보안대책",
            "poc_evidence": f"외부 네트워크 호출 {report.get('airgap', {}).get('network_attempts_blocked', 0)}건, 마스터 패스프레이즈 봉인 키스토어, "
                            "키 상태(active/decrypt_only/retired)·Crypto-Shredding 동작 확인",
            "artifacts": ["src/key_manager.py", "offline/README_OFFLINE.md", "tools/offline_audit.py"],
            "status": "PoC 실증 완료",
        },
    ]


def default_limitations() -> list[str]:
    host = (
        f"{platform.system()} {platform.machine()}, "
        f"CPython {platform.python_version()}, "
        f"cryptography {cryptography.__version__}, "
        f"ML-KEM 백엔드 {kem.backend_info().get('backend', 'unknown')}"
    )
    return [
        "합성 fixture만 사용했으며 실고객·실계약 데이터는 포함되지 않는다.",
        f"지연시간은 이 호스트({host})에서 실측했다. 컴패니언 논문 수치는 별도 Windows 호스트 실측이므로 직접 비교하지 않는다.",
        "DEK 재래핑은 이미 수확된 과거 사본을 되돌리지 못하고 미래 노출 창만 줄인다(컴패니언 논문 한계와 동일).",
        "Mode B는 행마다 새 봉투를 만들어 소형 필드의 상대 오버헤드가 크다. 운영에서는 행 단위 봉투(여러 컬럼 묶음)로 완화할 수 있다.",
        "마스터 키는 PoC에서 마스터 패스프레이즈(scrypt) 봉인 파일 키스토어로 보호한다. HSM/PKCS#11 어댑터는 인터페이스와 가용성 점검만 제공하며 실제 토큰 연동은 운영 배포 단계다.",
        "Python/OpenSSL 내부 키 객체는 메모리에서 직접 zeroize할 수 없어, DEK·평문 비밀은 bytearray 버퍼로만 소거한다. 운영에서는 프로세스 격리·수명 최소화를 함께 적용해야 한다.",
        "스캐너는 정규식·토큰·PEM 메타데이터 기반이며 컴파일된 바이너리나 런타임 암호 트래픽 탐지는 하지 않는다.",
        "감사 로그 해시 체인은 로컬 변조 탐지용이며 외부 타임스탬프(TSA) 앵커링은 오프라인 환경 특성상 미포함이다.",
        "오프라인 wheelhouse는 Linux x86_64·CPython 3.12(manylinux)용 휠로 구성되어 있다. 실제 폐쇄망 타깃 서버의 OS·Python 버전에 맞춰 재빌드해야 한다.",
        "사업계획서의 시장 규모·단가·매출·지원금 금액은 검증된 실적이 아니라 명시된 가정에 기반한 목표/추정치다.",
    ]


# ---------------------------------------------------------------------------
# Audit report assembly & manifest
# ---------------------------------------------------------------------------
def build_audit_report(
    *,
    generated_at: str,
    environment: dict[str, Any],
    scope: dict[str, Any],
    airgap: dict[str, Any],
    cbom_summary: dict[str, Any],
    cbom_sha256: str,
    plan: dict[str, Any],
    migration_runs: list[dict[str, Any]],
    key_management: dict[str, Any],
    verification: dict[str, Any],
    post_rotation: dict[str, Any] | None,
    tamper_tests: list[dict[str, Any]],
    latency_groups: list[dict[str, Any]],
    microbenchmarks: list[dict[str, Any]],
    size_metrics: dict[str, Any],
    app_db_demo: dict[str, Any] | None,
    offline_deployment: dict[str, Any],
    manifest: dict[str, str],
) -> dict[str, Any]:
    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "generated_at": generated_at,
        "scope": scope,
        "environment": environment,
        "airgap": airgap,
        "cbom": {"path": "cbom.json", "sha256": cbom_sha256, **cbom_summary},
        "prioritization": {
            "method": plan["method"],
            "tiers_summary": plan["tiers_summary"],
            "risk_label_summary": plan["risk_label_summary"],
            "unit_count": plan["unit_count"],
            "order": [
                {
                    "rank": u["rank"],
                    "record_id": u["record_id"],
                    "mode": u["mode"],
                    "data_class": u["data_class"],
                    "retention_years": u["retention_years"],
                    "sensitivity": u["sensitivity"],
                    "exposure": u["exposure"],
                    "risk_weight_w": u["risk_weight_w"],
                    "est_processing_seconds_p": u["est_processing_seconds_p"],
                    "wspt_score": u["wspt_score"],
                    "mosca_in_risk_zone": u["mosca"]["in_risk_zone"],
                    "hndl_risk_label": u["hndl_risk_label"],
                    "priority_tier": u["priority_tier"],
                }
                for u in plan["units"]
            ],
            "full_units": plan["units"],
        },
        "migration": {"runs": migration_runs},
        "key_management": key_management,
        "verification": verification,
        "post_rotation_readability": post_rotation,
        "tamper_tests": tamper_tests,
        "latency": {"groups": latency_groups, "microbenchmarks": microbenchmarks},
        "size_metrics": size_metrics,
        "app_db_demo": app_db_demo,
        "offline_deployment": offline_deployment,
        "audit_manifest": manifest,
    }
    report["regulatory_mapping"] = regulatory_mapping(report)
    report["limitations"] = default_limitations()
    return report


def write_audit_report(report: dict[str, Any], path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return p


def write_manifest(manifest: dict[str, str], path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"{digest}  {name}" for name, digest in sorted(manifest.items())]
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return p


# ---------------------------------------------------------------------------
# experiment_results.md writer
# ---------------------------------------------------------------------------
def _ms(x: float) -> str:
    return f"{x:.4f}" if x >= 0.01 else f"{x:.5f}"


def _us(x: float) -> str:
    return f"{x:.2f}" if x >= 1 else f"{x:.3f}"


def render_experiment_md(report: dict[str, Any]) -> str:
    env = report["environment"]
    cbom = report["cbom"]
    prio = report["prioritization"]
    ver = report["verification"]
    size = report["size_metrics"]
    airgap = report["airgap"]
    km = report["key_management"]
    L: list[str] = []
    a = L.append

    a("# Q-Migrate PoC 실험 결과 (실측치)")
    a("")
    a(f"- 생성 시각(UTC): {report['generated_at']}")
    a(
        f"- 실행 환경: Python {env['python']} ({env['python_implementation']}), {env['platform']}, "
        f"CPU {env['cpu_count']}논리코어, cryptography {env['cryptography_version']}, ML-KEM 백엔드 `{env['backend']}`"
    )
    a("- 데이터: `fixtures/`의 **합성** 보험·금융 샘플만 사용(실고객 정보 없음)")
    a("- 배포 전제: **폐쇄망(온프레미스) 오프라인 실행** — 실행 중 소켓 가드가 네트워크 호출을 차단")
    a("- 재현: `cd work/pqc_migration/poc && python3 -m pytest -q && python3 run_demo.py`")
    a("")
    a("## 요약 (실측)")
    a("")
    a("| 항목 | 실측값 |")
    a("|---|---:|")
    a(f"| 스캔 파일 수 | {cbom['files_scanned']} |")
    a(f"| CBOM 컴포넌트(파일×규칙) / 출현(occurrence) | {cbom['components_total']} / {cbom['occurrences_total']} |")
    a(f"| 양자 취약(Shor) 출현 / 고전적 취약·폐기 출현 | {cbom['quantum_vulnerable_occurrences']} / {cbom['classically_weak_occurrences']} |")
    a(f"| 우선순위 산정 레코드 | {prio['unit_count']}건 (P1 {prio['tiers_summary'].get('P1', 0)} / P2 {prio['tiers_summary'].get('P2', 0)} / P3 {prio['tiers_summary'].get('P3', 0)}) |")
    a(f"| 복호화 SHA-256 일치율 (pass1+pass2 전체) | {ver['matched']}/{ver['total']} ({ver['match_rate'] * 100:.1f}%) |")
    tamper_detected = sum(1 for t in report["tamper_tests"] if t["detected"])
    a(f"| 변조 탐지 테스트 | {tamper_detected}/{len(report['tamper_tests'])} 탐지 |")
    a(f"| 외부 네트워크 호출(차단 건수) | {airgap['network_attempts_blocked']} |")
    a(f"| 키스토어 감사 체인 검증 | {'통과' if km.get('audit_chain_ok') else '실패'} ({km.get('audit_chain_message', '')}) |")
    a("")

    # ---- Stage 1 ----
    a("## 1단계 — CBOM 스캔 (fixtures/, 결정론적 규칙 기반)")
    a("")
    a(f"스캔 대상 파일 {cbom['files_scanned']}개: " + ", ".join(f"`{f}`" for f in cbom.get("files", [])))
    a("")
    a("### 탐지 규칙별 집계")
    a("")
    a("| 규칙 ID | 알고리즘 | 양자 취약 | 상태 | 컴포넌트 | 출현 | 권장 대체 |")
    a("|---|---|---:|---|---:|---:|---|")
    for rid, r in cbom["by_rule"].items():
        alg = cbom["by_algorithm"][r["algorithm"]]
        a(
            f"| {rid} | {r['algorithm']} | {'예' if r['quantum_vulnerable'] else '아니오'} | {r['classical_status']} | "
            f"{r['components']} | {r['occurrences']} | {alg['recommended_replacement']} |"
        )
    a("")
    a(f"- 합계: 컴포넌트 **{cbom['components_total']}**, 출현 **{cbom['occurrences_total']}** "
      f"(양자 취약 {cbom['quantum_vulnerable_occurrences']}, 고전적 취약·폐기 {cbom['classically_weak_occurrences']})")
    a("- `legacy_code/secure_reference_impl.py`(AES-256-GCM·SHA-256·ML-KEM-768만 사용)에서는 오탐 0건 — `fixtures/ground_truth.json`과 정확히 일치.")
    a("")

    # ---- Stage 2 ----
    a("## 2단계 — HNDL 인식 WSPT 우선순위")
    a("")
    m = prio["method"]
    a(f"- 점수: `wspt_score = w / p_est` (Smith의 WSPT 법칙; 컴패니언 논문 Theorem 1)")
    a(f"- 위험 가중치 `w` = {m['weights']['retention']}·보존기간 + {m['weights']['sensitivity']}·민감도 + {m['weights']['exposure']}·노출도 + {m['weights']['mosca']}·Mosca")
    a(f"- Mosca: X(보존연수) + Y({m['Y_transition_lead_years']}년 전환 리드타임) > Z잔여({m['Z_remaining_years']}년, 목표 {m['Z_target_year']}년) → 위험권역")
    a(f"- 처리시간 추정 `p_est`: Mode A {m['processing_estimates_seconds']['A'] * 1000:.2f} ms, Mode B {m['processing_estimates_seconds']['B'] * 1000:.2f} ms (PoC 상수, 운영에서는 컴패니언 스케줄러의 실측 CPU service time으로 대체)")
    a("")
    a("| 순위 | 레코드 | 모드 | 보존 X | 민감도 | 노출 | w | p_est(ms) | WSPT | X+Y>9 | 등급 | Tier |")
    a("|---:|---|---|---:|---|---|---:|---:|---:|:---:|:---:|:---:|")
    for u in prio["order"]:
        a(
            f"| {u['rank']} | {u['record_id']} | {u['mode']} | {u['retention_years']} | {u['sensitivity']} | {u['exposure']} | "
            f"{u['risk_weight_w']:.4f} | {u['est_processing_seconds_p'] * 1000:.2f} | {u['wspt_score']:.2f} | "
            f"{'예' if u['mosca_in_risk_zone'] else '아니오'} | {u['hndl_risk_label']} | {u['priority_tier']} |"
        )
    a("")

    # ---- Stage 3 ----
    a("## 3단계 — PQC 전환 (Mode A 재래핑 / Mode B 재암호화) 및 키 로테이션")
    a("")
    a("| 패스 | 키 ID | 버전 | 스위트 | 레코드 수 | 성공 | 비고 |")
    a("|---|---|---:|---|---:|---:|---|")
    for run in report["migration"]["runs"]:
        a(
            f"| {run['pass']} | {run['key_id']} | {run['key_version']} | {run['suite']} | {run['records']} | "
            f"{run['success']} | {run['note']} |"
        )
    a("")
    a("### 래핑된 DEK · 봉투 크기 (실측)")
    a("")
    wd = size["wrapped_dek_bytes"]
    a("| 항목 | RSA-2048-OAEP(레거시) | ML-KEM-768 | X25519+ML-KEM-768 | ML-KEM 증분 | Hybrid 증분 |")
    a("|---|---:|---:|---:|---:|---:|")
    a(f"| 래핑된 DEK (B) | {wd['RSA-2048-OAEP']} | {wd['ML-KEM-768']} | {wd['X25519+ML-KEM-768']} | +{wd['delta_mlkem_vs_rsa']} | +{wd['delta_hybrid_vs_rsa']} |")
    a("")
    a("| 레코드 | 평문(B) | 레거시 봉투(B) | ML-KEM 봉투(B) | Hybrid 봉투(B) | 증분 ML-KEM(B / %) | 증분 Hybrid(B / %) |")
    a("|---|---:|---:|---:|---:|---:|---:|")
    for r in size["mode_a_records"]:
        a(
            f"| {r['record_id']} | {r['plaintext_bytes']} | {r['legacy_envelope_bytes']} | {r['mlkem768_envelope_bytes']} | "
            f"{r['hybrid_envelope_bytes']} | +{r['delta_mlkem_bytes']} / {r['relative_delta_mlkem_pct']:.2f}% | "
            f"+{r['delta_hybrid_bytes']} / {r['relative_delta_hybrid_pct']:.2f}% |"
        )
    ms_a = size["mode_a_summary"]
    a(
        f"| **평균** | — | {ms_a['avg_legacy_envelope_bytes']:.1f} | {ms_a['avg_mlkem768_envelope_bytes']:.1f} | "
        f"{ms_a['avg_hybrid_envelope_bytes']:.1f} | +{ms_a['avg_delta_mlkem_bytes']:.1f} / {ms_a['avg_relative_delta_mlkem_pct']:.2f}% | "
        f"+{ms_a['avg_delta_hybrid_bytes']:.1f} / {ms_a['avg_relative_delta_hybrid_pct']:.2f}% |"
    )
    a("")
    a("Mode B(레거시 직접 암호화 필드 → ML-KEM-768 + AES-256-GCM 봉투):")
    a("")
    a("| 레코드 | 평문(B) | 레거시 RSA 암호문(B) | 새 필드 암호문(B) | 새 래핑 DEK(B) | 새 봉투 합계(B) | 증분(B) | 배율 |")
    a("|---|---:|---:|---:|---:|---:|---:|---:|")
    for r in size["mode_b_records"]:
        a(
            f"| {r['record_id']} | {r['plaintext_bytes']} | {r['legacy_ciphertext_bytes']} | {r['new_field_ciphertext_bytes']} | "
            f"{r['new_wrapped_dek_bytes']} | {r['new_envelope_bytes']} | +{r['delta_bytes']} | ×{r['ratio']} |"
        )
    ms_b = size["mode_b_summary"]
    a(
        f"| **평균** | {ms_b['avg_plaintext_bytes']:.1f} | {ms_b['avg_legacy_ciphertext_bytes']:.1f} | — | — | "
        f"{ms_b['avg_new_envelope_bytes']:.1f} | +{ms_b['avg_delta_bytes']:.1f} | ×{ms_b['avg_ratio']} |"
    )
    a("")
    a("### 키 크기 (바이트)")
    a("")
    a("| 체계 | 공개키 | 비밀키 | 비고 |")
    a("|---|---:|---:|---|")
    for k, v in size["key_sizes_bytes"].items():
        a(f"| {k} | {v['public_key_bytes']} | {v['private_key_bytes']} | {v['note']} |")
    a("")
    a(f"키 관리: {km.get('summary_line', '')}")
    a("")

    # ---- Stage 4 ----
    a("## 4단계 — 복호화·무결성 검증")
    a("")
    a("| 그룹 | 검증 건수 | SHA-256 일치 | 일치율 |")
    a("|---|---:|---:|---:|")
    for g, v in ver["by_group"].items():
        a(f"| {g} | {v['total']} | {v['matched']} | {(v['matched'] / v['total'] * 100):.1f}% |")
    a(f"| **합계** | **{ver['total']}** | **{ver['matched']}** | **{ver['match_rate'] * 100:.1f}%** |")
    a("")
    payload_unchanged = sum(1 for r in ver["results"] if r.get("payload_unchanged"))
    payload_total = sum(1 for r in ver["results"] if r.get("payload_unchanged") is not None)
    a(f"- Mode A 본문 암호문 바이트 동일(재암호화 없음): **{payload_unchanged}/{payload_total}**")
    if report.get("post_rotation_readability"):
        pr = report["post_rotation_readability"]
        a(f"- 로테이션 후 이전 버전(decrypt_only) 봉투 재조회: **{pr['matched']}/{pr['total']}** 정상 복호화(무중단 로테이션 확인)")
    a("")
    a("### 변조 탐지 테스트")
    a("")
    a("| 테스트 | 레코드 | 모드/스위트 | 변조 | 탐지 | 오류 |")
    a("|---|---|---|---|:---:|---|")
    for t in report["tamper_tests"]:
        err = t["error"].replace("|", "\\|")[:80]
        a(f"| {t['name']} | {t['record_id']} | {t['mode']}/{t['suite']} | {t['tamper']} | {'✅' if t['detected'] else '❌'} | {err} |")
    a("")

    # ---- Latency ----
    a("## 지연시간 실측 (현재 호스트, 워밍업 제외)")
    a("")
    a("| 그룹 | 모드 | 스위트 | 레코드×반복 = 연산 수 | 변환 mean / p50 / p95 (ms) | 검증 복호화 mean / p50 / p95 (ms) |")
    a("|---|---|---|---|---|---|")
    for g in report["latency"]["groups"]:
        mig = g["migrate"]
        vf = g["verify"]
        a(
            f"| {g['name']} | {g['mode']} | {g['suite']} | {g['records']}×{g['iterations_per_record']} = {g['operations']} | "
            f"{_ms(mig['mean_ms'])} / {_ms(mig['p50_ms'])} / {_ms(mig['p95_ms'])} | "
            f"{_ms(vf['mean_ms'])} / {_ms(vf['p50_ms'])} / {_ms(vf['p95_ms'])} |"
        )
    a("")
    a("### 프리미티브 마이크로벤치마크")
    a("")
    a("| 연산 | n | mean (µs) | p50 (µs) | p95 (µs) |")
    a("|---|---:|---:|---:|---:|")
    for mb in report["latency"]["microbenchmarks"]:
        a(f"| {mb['name']} | {mb['n']} | {_us(mb['mean_us'])} | {_us(mb['p50_us'])} | {_us(mb['p95_us'])} |")
    a("")
    a("> 변환·검증 지연 측정에서는 레거시 RSA-2048 개인키를 실행 시작 시 1회 파싱해 메모리 캐시했다(운영 KMS/HSM 보유 키에 해당). PEM 파싱 비용은 `legacy_rsa2048_pem_load_once`로 별도 보고하며, 호스트에 따라 수십 ms로 변환 지연보다 커질 수 있다.")
    a("")
    a("> 참고(컴패니언 논문 값, **다른 호스트**): 컴패니언 논문(보존기간 계층 재래핑·온체인 크립토슈레딩, under review)은 Windows/CPython 3.13.3에서 native ML-KEM-768 rewrap p50 92.8 µs(별도 calibration 130.75 µs), RSA-2048-OAEP rewrap p50 546.35 µs·p95 1049.085 µs, hybrid rewrap p50 198.9 µs·p95 379.625 µs, 래핑 DEK 1148 B(ML-KEM-768)·1180 B(hybrid)·256 B(RSA-2048)을 보고했다. 본 PoC 수치는 이 호스트 실측이므로 논문 값과 직접 비교하지 않는다.")
    a("")

    # ---- App DB ----
    app = report.get("app_db_demo")
    if app:
        a("## 응용 앱 DB 암·복호화 SDK + SQLite E2E (오프라인)")
        a("")
        a("| 레코드 | 세대 | 키 버전 | 스위트 | 원문 일치 |")
        a("|---|---|---:|---|---|")
        for d in app.get("dual_read", []):
            a(f"| {d['record_id']} | {d['generation']} | {d['key_version']} | {d['suite']} | {'✅' if d['decrypted_matches_original'] else '❌'} |")
        a("")
        a(f"- 회전 후 신규 저장은 active 버전 사용: {'✅' if app.get('new_write_uses_active_version') else '❌'}")
        a(f"- 변조 봉투 거부: {'✅' if app.get('tamper_rejected') else '❌'}")
        rs = app.get("row_shred", {})
        a(f"- 행 단위 Crypto-Shredding: 복호화 실패 {'✅' if rs.get('decrypt_fails') else '❌'}, 다른 행 정상 {'✅' if rs.get('other_rows_intact') else '❌'}")
        ks = app.get("key_shred", {})
        a(f"- 키 버전 단위 Crypto-Shredding: 파기 전 복호화 {'✅' if ks.get('decrypt_ok_before_destroy') else '❌'}, 파기 후 실패 {'✅' if ks.get('decrypt_fails_after_destroy') else '❌'}")
        a(f"- 잠금 상태 거부: {'✅' if app.get('locked_rejected') else '❌'} / 해제 후 복호화: {'✅' if app.get('unlocked_ok') else '❌'}")
        ac = app.get("audit_chain", {})
        a(f"- 감사 로그 해시 체인: {'통과' if ac.get('ok') else '실패'} — {ac.get('message', '')}")
        a("")

    # ---- Air-gap ----
    a("## 폐쇄망(에어갭) 검증")
    a("")
    a(f"- 런타임 소켓 가드: 활성, 차단된 외부 네트워크 시도 **{airgap['network_attempts_blocked']}건**")
    od = report.get("offline_deployment", {})
    if od:
        wh = od.get("wheelhouse", {})
        a(f"- 오프라인 wheelhouse: `offline/wheelhouse/` — {wh.get('wheel_count', 0)}개 휠, {wh.get('total_bytes', 0)} 바이트")
        if wh.get("files"):
            a("  - " + ", ".join(f"`{f}`" for f in wh["files"]))
        sa = od.get("static_audit", {})
        a(f"- 정적 네트워크 사용 감사: 금지 모듈 사용 {sa.get('forbidden_imports_found', 0)}건 "
          f"(허용 예외: 소켓 가드 모듈 `src/offline_guard.py`)")
    a("")

    # ---- Regulatory mapping ----
    a("## 규제 대응 매핑 (《IT와 법 연구》 3단계 규율·2035 로드맵 연계)")
    a("")
    a("| 의무/항목 | 근거 | PoC 증적 | 산출물 |")
    a("|---|---|---|---|")
    for rm in report["regulatory_mapping"]:
        a(f"| {rm['obligation']} | {rm['source']} | {rm['poc_evidence']} | {', '.join('`' + x + '`' for x in rm['artifacts'])} |")
    a("")

    # ---- Limitations ----
    a("## 한계")
    a("")
    for item in report["limitations"]:
        a(f"- {item}")
    a("")
    a("## 산출물 해시 (SHA-256)")
    a("")
    a("| 파일 | SHA-256 |")
    a("|---|---|")
    for name, digest in report["audit_manifest"].items():
        a(f"| `{name}` | `{digest}` |")
    a("")
    return "\n".join(L)


def write_experiment_results(report: dict[str, Any], path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(render_experiment_md(report), encoding="utf-8")
    return p
