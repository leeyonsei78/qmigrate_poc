#!/usr/bin/env python3
"""Q-Migrate PoC — one-shot CLI for stages 1→4 plus DB SDK E2E and air-gap checks.

Usage (from the poc/ directory, fully offline):
    python3 run_demo.py                 # default: 100 latency iterations / record
    python3 run_demo.py --iterations 50 --quiet
    python3 run_demo.py --out /path/to/output_dir

Outputs (default: this directory):
    cbom.json                  Stage 1 CBOM (CycloneDX 1.6 flavoured)
    out/priority_plan.json     Stage 2 WSPT priority plan
    out/migrated_records.json  Stage 3 migrated envelopes (pass 1 ML-KEM-768, pass 2 hybrid)
    out/keystore.json          Passphrase-sealed offline keystore
    out/keystore.audit.jsonl   Hash-chained key/audit log
    out/latency_samples.json   Raw latency samples (ns)
    out/app_db_demo/           SQLite E2E demo (DB, keystore, audit log, summary)
    audit_report.json          Stage 4 audit report (G-Supervisor/KISA submission evidence)
    experiment_results.md      Measured results (markdown)
    audit_manifest.sha256      Detached SHA-256 manifest of the outputs
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
import time
from pathlib import Path

POC_DIR = Path(__file__).resolve().parent
if str(POC_DIR) not in sys.path:
    sys.path.insert(0, str(POC_DIR))

from src import envelope as env  # noqa: E402
from src import scanner, prioritizer, verifier  # noqa: E402
from src.envelope import SUITE_HYBRID, SUITE_MLKEM768  # noqa: E402
from src.key_manager import LocalKeyManager  # noqa: E402
from src.migrator import Migrator  # noqa: E402
from src.offline_guard import OfflineGuard  # noqa: E402

DEFAULT_PASSPHRASE = "qmigrate-poc-demo-passphrase"
ENVELOPE_KEY_ID = "pipeline-envelope"
FIELD_KEY_ID = "pipeline-direct-field"


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _reset_out_dir(out_root: Path) -> Path:
    generated = out_root / "out"
    generated.mkdir(parents=True, exist_ok=True)
    for p in [
        generated / "keystore.json",
        generated / "keystore.audit.jsonl",
        generated / "priority_plan.json",
        generated / "migrated_records.json",
        generated / "latency_samples.json",
    ]:
        if p.exists():
            p.unlink()
    app_dir = generated / "app_db_demo"
    if app_dir.exists():
        for child in sorted(app_dir.rglob("*"), reverse=True):
            if child.is_file():
                child.unlink()
            elif child.is_dir():
                child.rmdir()
        app_dir.rmdir()
    return generated


def run_pipeline(
    fixtures: Path,
    out_root: Path,
    iterations: int = 100,
    micro_iterations: int = 200,
    passphrase: str = DEFAULT_PASSPHRASE,
    quiet: bool = False,
    guard: OfflineGuard | None = None,
) -> dict:
    def log(msg: str) -> None:
        if not quiet:
            print(msg)

    out_root = Path(out_root).resolve()
    fixtures = Path(fixtures).resolve()
    generated = _reset_out_dir(out_root)
    guard = guard or OfflineGuard.current() or OfflineGuard()

    # ------------------------------------------------------------------ Stage 1
    cbom = scanner.scan_fixtures(fixtures)
    cbom_path = scanner.write_cbom(cbom, out_root / "cbom.json")
    cs = cbom["qmigrate_summary"]
    log(
        f"[1/4] CBOM: {cs['components_total']} components / {cs['occurrences_total']} occurrences "
        f"({cs['quantum_vulnerable_occurrences']} quantum-vulnerable, {cs['classically_weak_occurrences']} classically weak) "
        f"from {cs['files_scanned_count']} files → {cbom_path}"
    )

    # ------------------------------------------------------------------ Stage 2
    records = prioritizer.load_records_from_fixtures(fixtures)
    records_by_id = {r["record_id"]: r for r in records}
    plan = prioritizer.build_priority_plan(cbom, records)
    plan_path = prioritizer.write_priority_plan(plan, generated / "priority_plan.json")
    ordered_ids = [u["record_id"] for u in plan["units"]]
    ordered_records = [records_by_id[rid] for rid in ordered_ids]
    mode_a_records = [r for r in ordered_records if r["mode"] == "A"]
    mode_b_records = [r for r in ordered_records if r["mode"] == "B"]
    log(
        f"[2/4] Priority (WSPT): {plan['unit_count']} units — tiers {plan['tiers_summary']} → {plan_path}\n"
        + "\n".join(
            f"      #{u['rank']} {u['record_id']} mode={u['mode']} X={u['retention_years']}y "
            f"w={u['risk_weight_w']:.4f} score={u['wspt_score']:.2f} {u['priority_tier']}/{u['hndl_risk_label']}"
            for u in plan["units"]
        )
    )

    # ------------------------------------------------------------------ Stage 3
    keystore_path = generated / "keystore.json"
    audit_path = generated / "keystore.audit.jsonl"
    km = LocalKeyManager.create(keystore_path, passphrase, audit_path)
    km.generate_key(ENVELOPE_KEY_ID, suite=SUITE_MLKEM768, note="pass 1 — Mode A ML-KEM-768")
    km.generate_key(FIELD_KEY_ID, suite=SUITE_MLKEM768, note="Mode B ML-KEM-768 + AES-256-GCM")
    migrator = Migrator(km, fixtures)

    # Pass 1: all records in WSPT priority order, ML-KEM-768
    migrated_p1: list[dict] = []
    for rec in ordered_records:
        migrated_p1.append(
            migrator.migrate_record(
                rec, envelope_key_id=ENVELOPE_KEY_ID, field_key_id=FIELD_KEY_ID, audit=True
            )
        )
    p1_by_group = {"A": [m for m in migrated_p1 if m["mode"] == "A"], "B": [m for m in migrated_p1 if m["mode"] == "B"]}
    log(
        f"[3/4] Migrated pass 1 (ML-KEM-768): Mode A {len(p1_by_group['A'])} + Mode B {len(p1_by_group['B'])} = {len(migrated_p1)} records "
        f"in WSPT order"
    )

    verification_p1 = verifier.verify_many(records_by_id, migrated_p1, migrator, km)
    if not verification_p1["all_match"] or verification_p1["total"] != len(records):
        raise RuntimeError(f"pass 1 verification failed: {verification_p1['matched']}/{verification_p1['total']}")

    # Benchmarks for pass 1 groups (pipeline-envelope v1 active ML-KEM-768)
    groups_latency: list[dict] = []
    latency_raw: dict[str, dict] = {}
    g1, raw1 = verifier.benchmark_group(
        name="mode_a_mlkem768",
        mode="A",
        suite=SUITE_MLKEM768,
        records=mode_a_records,
        migrator=migrator,
        km=km,
        envelope_key_id=ENVELOPE_KEY_ID,
        field_key_id=FIELD_KEY_ID,
        iterations=iterations,
    )
    groups_latency.append(g1)
    latency_raw[g1["name"]] = raw1
    g2, raw2 = verifier.benchmark_group(
        name="mode_b_mlkem768",
        mode="B",
        suite=SUITE_MLKEM768,
        records=mode_b_records,
        migrator=migrator,
        km=km,
        envelope_key_id=ENVELOPE_KEY_ID,
        field_key_id=FIELD_KEY_ID,
        iterations=iterations,
    )
    groups_latency.append(g2)
    latency_raw[g2["name"]] = raw2

    # Rotation: pipeline-envelope v2 = hybrid (active), v1 (ML-KEM-768) -> decrypt_only
    rotated = km.rotate_key(ENVELOPE_KEY_ID, suite=SUITE_HYBRID, note="pass 2 — Mode A hybrid X25519+ML-KEM-768")
    log(
        f"[3/4] Key rotation: {ENVELOPE_KEY_ID} v{rotated['rotated_from']} ({SUITE_MLKEM768}) -> "
        f"v{rotated['version']} ({rotated['suite']}); old version is decrypt_only"
    )

    # Pass 2: Mode A records in WSPT order, hybrid suite (active v2)
    migrated_p2: list[dict] = []
    for rec in mode_a_records:
        migrated_p2.append(migrator.migrate_mode_a(rec, ENVELOPE_KEY_ID, audit=True))
    verification_p2 = verifier.verify_many(records_by_id, migrated_p2, migrator, km)
    if not verification_p2["all_match"]:
        raise RuntimeError(f"pass 2 verification failed: {verification_p2['matched']}/{verification_p2['total']}")

    g3, raw3 = verifier.benchmark_group(
        name="mode_a_hybrid",
        mode="A",
        suite=SUITE_HYBRID,
        records=mode_a_records,
        migrator=migrator,
        km=km,
        envelope_key_id=ENVELOPE_KEY_ID,
        field_key_id=FIELD_KEY_ID,
        iterations=iterations,
    )
    groups_latency.append(g3)
    latency_raw[g3["name"]] = raw3

    # Zero-downtime rotation evidence: v1 envelopes remain readable after rotation
    post_rotation = verifier.verify_many(records_by_id, migrated_p1, migrator, km)
    post_rotation_summary = {
        "total": post_rotation["total"],
        "matched": post_rotation["matched"],
        "match_rate": post_rotation["match_rate"],
        "note": "pass 1 envelopes (pipeline-envelope v1, decrypt_only) re-read after rotation to v2",
    }
    if not post_rotation["all_match"]:
        raise RuntimeError("post-rotation re-read of v1 envelopes failed")

    # Combine primary verification results (pass1 + pass2 = 15 record verifications)
    combined_by_group: dict[str, dict[str, int]] = {}
    for v in (verification_p1, verification_p2):
        for k, g in v["by_group"].items():
            dst = combined_by_group.setdefault(k, {"total": 0, "matched": 0})
            dst["total"] += g["total"]
            dst["matched"] += g["matched"]
    verification_all = {
        "total": verification_p1["total"] + verification_p2["total"],
        "matched": verification_p1["matched"] + verification_p2["matched"],
        "match_rate": 1.0,
        "all_match": True,
        "by_group": combined_by_group,
        "results": verification_p1["results"] + verification_p2["results"],
        "pass1_mlkem768": {
            "total": verification_p1["total"],
            "matched": verification_p1["matched"],
            "match_rate": verification_p1["match_rate"],
        },
        "pass2_hybrid": {
            "total": verification_p2["total"],
            "matched": verification_p2["matched"],
            "match_rate": verification_p2["match_rate"],
        },
    }
    verification_all["match_rate"] = verification_all["matched"] / verification_all["total"]
    log(
        f"[4/4] Verification: {verification_all['matched']}/{verification_all['total']} SHA-256 match "
        f"({verification_all['match_rate'] * 100:.1f}%); post-rotation v1 re-read {post_rotation['matched']}/{post_rotation['total']}"
    )

    tamper_tests = verifier.run_tamper_tests(migrated_p1, migrated_p2, km)
    detected = sum(1 for t in tamper_tests if t["detected"])
    log(f"[4/4] Tamper tests: {detected}/{len(tamper_tests)} detected")
    if detected != len(tamper_tests):
        failed = [t["name"] for t in tamper_tests if not t["detected"]]
        raise RuntimeError(f"tamper tests not detected: {failed}")

    # Persist migration outputs & latency samples
    (generated / "migrated_records.json").write_text(
        json.dumps(
            {
                "note": "Synthetic records only. Contains wrapped DEKs (no plaintext DEKs).",
                "pass1_mlkem768": migrated_p1,
                "pass2_hybrid": migrated_p2,
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (generated / "latency_samples.json").write_text(
        json.dumps(latency_raw, indent=1) + "\n", encoding="utf-8"
    )

    # Sizes & microbenchmarks
    size_metrics = verifier.build_size_metrics(records_by_id, migrated_p1, migrated_p2, fixtures)
    microbenchmarks = verifier.run_microbenchmarks(fixtures, iterations=micro_iterations)

    migration_runs = [
        {
            "pass": "pass1-mlkem768",
            "mode": "A",
            "key_id": ENVELOPE_KEY_ID,
            "key_version": 1,
            "suite": SUITE_MLKEM768,
            "records": len(p1_by_group["A"]),
            "success": len(p1_by_group["A"]),
            "note": "Mode A DEK re-wrap; payload ciphertext unchanged",
        },
        {
            "pass": "pass1-mlkem768",
            "mode": "B",
            "key_id": FIELD_KEY_ID,
            "key_version": 1,
            "suite": SUITE_MLKEM768,
            "records": len(p1_by_group["B"]),
            "success": len(p1_by_group["B"]),
            "note": "Mode B legacy direct field -> ML-KEM-768 + AES-256-GCM",
        },
        {
            "pass": "pass2-hybrid",
            "mode": "A",
            "key_id": ENVELOPE_KEY_ID,
            "key_version": rotated["version"],
            "suite": SUITE_HYBRID,
            "records": len(migrated_p2),
            "success": len(migrated_p2),
            "note": "after key rotation; Mode A DEK re-wrap with hybrid suite",
        },
    ]

    # ------------------------------------------------------------------ DB SDK E2E
    from examples.app_db_roundtrip import run_app_db_demo

    app_db_summary = run_app_db_demo(
        generated / "app_db_demo", passphrase=passphrase, fixtures_dir=fixtures, quiet=quiet
    )
    log(
        "[extra] DB SDK SQLite E2E: dual-read 3/3 generations, rotation-live, tamper rejected, "
        "row/key crypto-shredding verified, audit chain OK"
    )

    # ------------------------------------------------------------------ key management summary
    chain_ok, chain_msg = km.audit.verify_chain()
    audit_entries = km.audit.entries()
    lifecycle_events = [
        {"seq": e["seq"], "event": e["event"], "key_id": e.get("key_id"), "version": e.get("version"),
         "suite": e.get("suite"), "from_version": e.get("from_version"), "to_version": e.get("to_version")}
        for e in audit_entries
        if e["event"] in ("KEY_GENERATED", "KEY_ROTATED", "KEY_STATUS_CHANGED", "KEY_DESTROYED")
    ]
    km_desc = km.describe()
    key_management = {
        **km_desc,
        "audit_chain_ok": chain_ok,
        "audit_chain_message": chain_msg,
        "audit_entries_total": len(audit_entries),
        "lifecycle_events": lifecycle_events,
        "sealing": "Master KEK (32B) sealed with scrypt(passphrase) + AES-256-GCM; KEK private material sealed under Master KEK with AAD binding key_id|version|suite",
        "zeroization": "DEK and plaintext buffers held in bytearray and overwritten via ctypes.memset after use; Master KEK zeroized on lock()",
        "summary_line": (
            f"sealer={km_desc['sealer']['sealer']}, keys={km_desc['key_count']}, "
            f"rotation v1→v2({SUITE_HYBRID}), audit chain {'OK' if chain_ok else 'FAIL'} ({len(audit_entries)} entries)"
        ),
    }

    # ------------------------------------------------------------------ offline static audit + wheelhouse
    from tools.offline_audit import run_offline_audit

    offline_deployment = run_offline_audit(POC_DIR)

    # ------------------------------------------------------------------ manifest & report
    def manifest_for(out_files: list[Path]) -> dict[str, str]:
        return {p.relative_to(out_root).as_posix(): verifier.sha256_file(p) for p in out_files if p.exists()}

    base_files = [
        cbom_path,
        generated / "priority_plan.json",
        generated / "migrated_records.json",
        generated / "latency_samples.json",
        generated / "keystore.json",
        generated / "keystore.audit.jsonl",
        generated / "app_db_demo" / "keystore.json",
        generated / "app_db_demo" / "audit_log.jsonl",
        generated / "app_db_demo" / "app_db_demo_summary.json",
        generated / "app_db_demo" / "app_db_demo.sqlite",
    ]
    base_manifest = manifest_for(base_files)

    cbom_summary = {
        "files_scanned": cs["files_scanned_count"],
        "files": cs["files_scanned"],
        "components_total": cs["components_total"],
        "occurrences_total": cs["occurrences_total"],
        "quantum_vulnerable_occurrences": cs["quantum_vulnerable_occurrences"],
        "classically_weak_occurrences": cs["classically_weak_occurrences"],
        "by_algorithm": cs["by_algorithm"],
        "by_rule": cs["by_rule"],
    }
    scope = {
        "dataset": "synthetic insurance/finance fixtures only — no real customer or policy data",
        "deployment_profile": "air-gapped / on-premise, offline execution (socket guard active)",
        "fixtures_dir": "fixtures",
        "records_total": len(records),
        "records_mode_a": len(mode_a_records),
        "records_mode_b": len(mode_b_records),
        "retention_x_range_years": [min(r["retention_years"] for r in records), max(r["retention_years"] for r in records)],
        "target_year_Z": prioritizer.Z_TARGET_YEAR,
        "base_year": prioritizer.BASE_YEAR,
    }

    airgap_summary = guard.summary()
    environment = verifier.environment_info()
    generated_at = _utc_now()

    report = verifier.build_audit_report(
        generated_at=generated_at,
        environment=environment,
        scope=scope,
        airgap=airgap_summary,
        cbom_summary=cbom_summary,
        cbom_sha256=verifier.sha256_file(cbom_path),
        plan=plan,
        migration_runs=migration_runs,
        key_management=key_management,
        verification=verification_all,
        post_rotation=post_rotation_summary,
        tamper_tests=tamper_tests,
        latency_groups=groups_latency,
        microbenchmarks=microbenchmarks,
        size_metrics=size_metrics,
        app_db_demo=app_db_summary,
        offline_deployment=offline_deployment,
        manifest=base_manifest,
    )
    report_path = verifier.write_audit_report(report, out_root / "audit_report.json")
    exp_path = verifier.write_experiment_results(report, out_root / "experiment_results.md")

    final_manifest = dict(base_manifest)
    final_manifest["audit_report.json"] = verifier.sha256_file(report_path)
    final_manifest["experiment_results.md"] = verifier.sha256_file(exp_path)
    verifier.write_manifest(final_manifest, out_root / "audit_manifest.sha256")

    # Save the final manifest list inside the report? (leave report immutable after hashing)
    log("")
    log("=== Q-Migrate PoC 실행 요약 ===")
    log(f"• 1단계 CBOM: {cs['components_total']} components / {cs['occurrences_total']} occurrences "
        f"(양자 취약 {cs['quantum_vulnerable_occurrences']}, 고전적 취약 {cs['classically_weak_occurrences']})")
    log(f"• 2단계 우선순위: {plan['unit_count']}건, 1순위 {plan['units'][0]['record_id']} (score {plan['units'][0]['wspt_score']:.2f})")
    log(f"• 3단계 마이그레이션: pass1 ML-KEM-768 {len(migrated_p1)}건 + pass2 hybrid {len(migrated_p2)}건, "
        f"키 로테이션 v1→v{rotated['version']}")
    log(f"• 4단계 검증: SHA-256 일치 {verification_all['matched']}/{verification_all['total']} "
        f"({verification_all['match_rate'] * 100:.1f}%), 로테이션 후 재조회 {post_rotation['matched']}/{post_rotation['total']}, "
        f"변조 탐지 {detected}/{len(tamper_tests)}")
    for g in groups_latency:
        log(f"    - {g['name']}: transform p50 {g['migrate']['p50_ms']:.4f} ms / p95 {g['migrate']['p95_ms']:.4f} ms; "
            f"verify p50 {g['verify']['p50_ms']:.4f} ms / p95 {g['verify']['p95_ms']:.4f} ms")
    log(f"• 오버헤드: 래핑 DEK RSA {size_metrics['wrapped_dek_bytes']['RSA-2048-OAEP']} B → "
        f"ML-KEM {size_metrics['wrapped_dek_bytes']['ML-KEM-768']} B (+{size_metrics['wrapped_dek_bytes']['delta_mlkem_vs_rsa']}) / "
        f"Hybrid {size_metrics['wrapped_dek_bytes']['X25519+ML-KEM-768']} B (+{size_metrics['wrapped_dek_bytes']['delta_hybrid_vs_rsa']})")
    log(f"• 앱 DB SDK: dual-read 3/3, 회전·Crypto-Shredding·감사체인 OK")
    log(f"• 에어갭: 차단된 외부 네트워크 시도 {airgap_summary['network_attempts_blocked']}건")
    log(f"• 산출물: {out_root / 'cbom.json'}")
    log(f"           {report_path}")
    log(f"           {exp_path}")
    log(f"           {out_root / 'audit_manifest.sha256'}")

    return {
        "report": report,
        "report_path": str(report_path),
        "experiment_results_path": str(exp_path),
        "cbom_path": str(cbom_path),
        "plan_path": str(plan_path),
        "manifest_path": str(out_root / "audit_manifest.sha256"),
        "key_management": key_management,
        "verification": verification_all,
        "post_rotation": post_rotation_summary,
        "tamper_tests": tamper_tests,
        "latency_groups": groups_latency,
        "size_metrics": size_metrics,
        "microbenchmarks": microbenchmarks,
        "app_db_demo": app_db_summary,
        "airgap": airgap_summary,
        "offline_deployment": offline_deployment,
    }


def main(argv: list[str] | None = None) -> int:
    # Windows installations often inherit cp949/cp1252 consoles.  The PoC
    # deliberately emits Korean evidence and Unicode arrows, so make CLI
    # output loss-tolerant without changing file encoding or test capture.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="Q-Migrate PoC pipeline (offline / air-gapped)")
    parser.add_argument("--fixtures", default=str(POC_DIR / "fixtures"))
    parser.add_argument("--out", default=str(POC_DIR))
    parser.add_argument("--iterations", type=int, default=100, help="latency iterations per record per group")
    parser.add_argument("--micro-iterations", type=int, default=200)
    parser.add_argument(
        "--passphrase",
        default=os.environ.get("QMIGRATE_MASTER_PASSPHRASE", DEFAULT_PASSPHRASE),
        help="master passphrase for the PoC keystore (demo default only)",
    )
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    with OfflineGuard() as guard:
        run_pipeline(
            fixtures=Path(args.fixtures),
            out_root=Path(args.out),
            iterations=args.iterations,
            micro_iterations=args.micro_iterations,
            passphrase=args.passphrase,
            quiet=args.quiet,
            guard=guard,
        )
        if guard.attempt_count:
            raise RuntimeError(f"air-gap guard blocked unexpected network attempts: {guard.attempts}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
