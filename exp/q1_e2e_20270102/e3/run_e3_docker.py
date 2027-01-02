#!/usr/bin/env python3
"""Q1-E3 — host-side Docker driver: build, start testbed, run client harness, seal outputs.

    python exp/q1_e2e_20270102/e3/run_e3_docker.py --mode smoke
    python exp/q1_e2e_20270102/e3/run_e3_docker.py --mode full

Steps
  1. `docker compose -f docker-compose.yml -p q1e3 up -d --build pki tls-hybrid ...`
  2. `docker compose ... run --rm --no-deps e3-client`  (harness writes out/results_e3_<tag>.json
     and out/alerts_audit_<tag>.jsonl into the bind-mounted ./out directory)
  3. `docker compose ... down -v --remove-orphans`
  4. writes out/repro_manifest_e3_<tag>.json (host + Docker + image digests + file hashes)
     and SHA256SUMS_e3.txt (paths relative to this e3 folder)
  5. prints the summary block to copy back.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
OUT = HERE / "out"
COMPOSE = HERE / "docker-compose.yml"
PROJECT = "q1e3"
SERVICES = ["pki", "tls-hybrid", "tls-nopqc", "tls-classic-proxy", "tls-rogue", "tls-revoked"]
SEAL_FILES = [
    "Dockerfile",
    "docker-compose.yml",
    "e3_pki_setup.sh",
    "e3_server.sh",
    "e3_harness.py",
    "e3_downgrade_variants.json",
    "run_e3_docker.py",
]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run(cmd: list[str], timeout: float = 3600.0, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=str(HERE), env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          timeout=timeout)


def decode(b: bytes | None) -> str:
    return (b or b"").decode("utf-8", errors="replace")


def compose_cmd(*args: str) -> list[str]:
    return ["docker", "compose", "-f", str(COMPOSE), "-p", PROJECT, *args]


def docker_available() -> tuple[bool, str]:
    if shutil.which("docker") is None:
        return False, "docker executable not found on PATH"
    try:
        v = run(["docker", "version", "--format", "{{.Server.Version}}"], timeout=30)
        if v.returncode != 0:
            return False, decode(v.stdout).strip()
        c = run(["docker", "compose", "version", "--short"], timeout=30)
        if c.returncode != 0:
            return False, decode(c.stdout).strip()
        return True, f"docker {decode(v.stdout).strip()} / compose {decode(c.stdout).strip()}"
    except Exception as exc:  # pragma: no cover
        return False, repr(exc)


def host_info() -> dict:
    return {
        "platform": platform.platform(),
        "system": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "machine": platform.machine(),
        "python_version": platform.python_version(),
        "cpu_count": os.cpu_count(),
        "hostname": platform.node(),
        "collected_utc": utcnow(),
    }


def docker_info() -> dict:
    info: dict = {}
    for key, cmd in {
        "docker_version": ["docker", "version", "--format", "{{.Server.Version}}"],
        "compose_version": ["docker", "compose", "version", "--short"],
        "docker_server_os": ["docker", "info", "--format", "{{.OSType}}/{{.Architecture}}"],
        "docker_operating_system": ["docker", "info", "--format", "{{.OperatingSystem}}"],
        "built_image_id": ["docker", "image", "inspect", "q1-e3-tls:local", "--format", "{{.Id}}"],
        "alpine_3122_image_id": ["docker", "image", "inspect", "alpine:3.22", "--format", "{{.Id}}"],
        "alpine_3122_repo_digest": ["docker", "image", "inspect", "alpine:3.22", "--format", "{{index .RepoDigests 0}}"],
        "openssl_in_image": ["docker", "run", "--rm", "q1-e3-tls:local", "openssl", "version"],
    }.items():
        try:
            r = run(cmd, timeout=120)
            info[key] = decode(r.stdout).strip() if r.returncode == 0 else f"ERROR(rc={r.returncode}): {decode(r.stdout).strip()[:300]}"
        except Exception as exc:  # pragma: no cover
            info[key] = f"ERROR: {exc!r}"
    return info


def write_manifest_and_sums(tag: str, mode: str, results_path: Path, audit_path: Path, log_path: Path,
                            compose_rc: int, compose_log_tail: str) -> tuple[Path, Path]:
    results = json.loads(results_path.read_text(encoding="utf-8"))
    manifest = {
        "schema": "q1.e3.repro_manifest.v1",
        "experiment": "Q1-E3 Docker TLS 1.3 hybrid-AND / downgrade / MTU",
        "protocol": results.get("protocol"),
        "run_mode": mode,
        "tag": tag,
        "data_label": results.get("data_label"),
        "host": host_info(),
        "docker": docker_info(),
        "artifact_hashes": {
            results_path.name: sha256_file(results_path),
            audit_path.name: sha256_file(audit_path),
            log_path.name: sha256_file(log_path),
        },
        "script_hashes": {rel: sha256_file(HERE / rel) for rel in SEAL_FILES if (HERE / rel).exists()},
        "policy_module_sha256": sha256_file(REPO / "poc" / "src" / "q1_tls_policy.py"),
        "deterministic_summary_sha256": results.get("deterministic_summary_sha256"),
        "compose_exit_code": compose_rc,
        "compose_log_tail": compose_log_tail[-1500:],
        "sealed_utc": utcnow(),
    }
    manifest_path = OUT / f"repro_manifest_e3_{tag}.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")

    lines = []
    for rel in SEAL_FILES:
        p = HERE / rel
        if p.exists():
            lines.append(f"{sha256_file(p)}  {rel}")
    for p in sorted(OUT.glob("*")):
        if p.is_file() and p.name != "SHA256SUMS_e3.txt":
            lines.append(f"{sha256_file(p)}  out/{p.name}")
    sums_path = HERE / "SHA256SUMS_e3.txt"
    sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return manifest_path, sums_path


def run_mode(mode: str, tag: str, hybrid_n: int | None, variant_n: int | None, no_build: bool) -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["E3_MODE"] = mode
    env["E3_TAG"] = tag
    if hybrid_n is not None:
        env["E3_HYBRID_N"] = str(hybrid_n)
    if variant_n is not None:
        env["E3_VARIANT_N"] = str(variant_n)

    up_args = ["up", "-d"]
    if not no_build:
        up_args.append("--build")
    up_args += SERVICES
    print(f"[E3] docker compose {' '.join(up_args)}")
    up = run(compose_cmd(*up_args), env=env, timeout=1200)
    log = decode(up.stdout)
    if up.returncode != 0:
        print(log[-4000:])
        print(f"[E3] ERROR: compose up failed rc={up.returncode}")
        return 1

    rc = 1
    client_log = ""
    try:
        print(f"[E3] docker compose run --rm --no-deps e3-client (mode={mode}, tag={tag})")
        cli = run(compose_cmd("run", "--rm", "--no-deps", "e3-client"), env=env, timeout=7200)
        rc = cli.returncode
        client_log = decode(cli.stdout)
        print(client_log[-6000:])
    finally:
        down = run(compose_cmd("down", "-v", "--remove-orphans"), env=env, timeout=300)
        if down.returncode != 0:
            print(decode(down.stdout)[-1000:])

    results_path = OUT / f"results_e3_{tag}.json"
    audit_path = OUT / f"alerts_audit_{tag}.jsonl"
    if not results_path.exists() or not audit_path.exists():
        print(f"[E3] ERROR: expected outputs missing: {results_path} / {audit_path}")
        return 1

    log_path = OUT / f"e3_compose_{tag}.log"
    log_path.write_text(client_log + "\n--- up ---\n" + log, encoding="utf-8", newline="\n")
    manifest_path, sums_path = write_manifest_and_sums(tag, mode, results_path, audit_path, log_path,
                                                       rc, client_log)
    results = json.loads(results_path.read_text(encoding="utf-8"))
    gates = results.get("gates", {})
    lines = [
        "================ Q1 E3 LAPTOP SUMMARY (copy this block back) ================",
        f"RUN_MODE {mode} TAG {tag} DATA_LABEL {results.get('data_label')}",
        f"OPENSSL_IMAGE {results.get('environment_container', {}).get('openssl_version')}",
        f"IMAGE_ID {json.loads(manifest_path.read_text(encoding='utf-8'))['docker'].get('built_image_id')}",
        f"ALPINE_BASE_DIGEST {json.loads(manifest_path.read_text(encoding='utf-8'))['docker'].get('alpine_3122_repo_digest')}",
        f"HYBRID_TOTAL {gates.get('hybrid_total')}",
    ]
    for r in results.get("mtu_runs", []):
        lines.append(
            f"MTU {r['mtu_requested']} observed={r['observed_path_mtu']} accepted={r['hybrid_accepted']}/{r['hybrid_attempts']} "
            f"rate={r['hybrid_success_rate']:.6f} p50={r['latency_ms']['p50_ms']}ms p95={r['latency_ms']['p95_ms']}ms "
            f"hs_total_mean={r['handshake_size_sample'].get('total_handshake_bytes_mean')}B"
        )
    tot = results.get("downgrade_matrix", {}).get("totals", {})
    lines += [
        f"DOWNGRADE {tot.get('rejected')}/{tot.get('attempts')} rejected (accepted={tot.get('accepted')}; "
        f"policy_gate={tot.get('policy_gate_rejections')}; server={tot.get('server_handshake_rejections')}; "
        f"client_verify={tot.get('client_verification_failures')})",
        f"DOWNGRADED_TLS_SESSIONS_REFUSED_BY_GATE {gates.get('downgraded_tls_sessions_refused_by_gate')}",
        f"ALERTS_AUDIT {gates.get('downgrade_refusals_with_alert_and_audit')}",
        f"DETERMINISTIC_SUMMARY_SHA256 {results.get('deterministic_summary_sha256')}",
        f"SMOKE_PASS {gates.get('smoke_pass')} FULL_SCALE {gates.get('full_scale_requirement_met')} GATE {'PASS' if gates.get('gate_pass') else 'FAIL'}",
        f"SHA256 {results_path.name} {sha256_file(results_path)}",
        f"SHA256 {audit_path.name} {sha256_file(audit_path)}",
        f"SHA256 {manifest_path.name} {sha256_file(manifest_path)}",
        f"SHA256 SHA256SUMS_e3.txt {sha256_file(sums_path)}",
        "=============================================================================",
    ]
    print("\n".join(lines))
    return 0 if gates.get("gate_pass") else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--mode", choices=["smoke", "full"], default="smoke")
    ap.add_argument("--tag", default="")
    ap.add_argument("--hybrid-n", type=int, default=None, help="override hybrid attempts per MTU")
    ap.add_argument("--variant-n", type=int, default=None, help="override downgrade attempts per variant")
    ap.add_argument("--no-build", action="store_true")
    args = ap.parse_args()
    ok, msg = docker_available()
    if not ok:
        print(f"[E3] ERROR: Docker unavailable: {msg}")
        return 2
    print(f"[E3] {msg}")
    return run_mode(args.mode, args.tag or args.mode, args.hybrid_n, args.variant_n, args.no_build)


if __name__ == "__main__":
    raise SystemExit(main())
