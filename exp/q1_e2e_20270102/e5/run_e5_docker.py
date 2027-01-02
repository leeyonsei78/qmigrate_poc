#!/usr/bin/env python3
"""Build, execute and seal Q1-E5 in Docker."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import platform
import shutil
import subprocess
import sys
from pathlib import Path


HERE = Path(__file__).resolve().parent
OUT = HERE / "out"
COMPOSE = HERE / "docker-compose.yml"
PROJECT = "q1e5"
CODE_FILES = ["Dockerfile", "docker-compose.yml", "e5_harness.py", "run_e5_docker.py"]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(args: list[str], timeout: float = 3600) -> subprocess.CompletedProcess:
    return subprocess.run(args, cwd=str(HERE), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)


def out(proc: subprocess.CompletedProcess) -> str:
    return (proc.stdout or b"").decode("utf-8", errors="replace")


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-build", action="store_true")
    args = parser.parse_args()
    if shutil.which("docker") is None:
        print("Docker unavailable")
        return 2
    OUT.mkdir(parents=True, exist_ok=True)
    if not args.no_build:
        build = run(["docker", "compose", "-f", str(COMPOSE), "-p", PROJECT, "build"], timeout=1800)
        if build.returncode:
            print(out(build)[-5000:])
            return 1
    client = run(["docker", "compose", "-f", str(COMPOSE), "-p", PROJECT, "run", "--rm", "e5-client"], timeout=1800)
    print(out(client)[-5000:])
    result_path = OUT / "results_e5.json"
    if not result_path.exists():
        print("E5 result file missing")
        return 1
    result = json.loads(result_path.read_text(encoding="utf-8"))
    log_path = OUT / "e5_docker.log"
    log_path.write_text(out(client), encoding="utf-8", newline="\n")
    manifest = {
        "schema": "q1.e5.repro_manifest.v1",
        "experiment": result["experiment"],
        "protocol": result["protocol"],
        "host": {"platform": platform.platform(), "python_version": platform.python_version()},
        "docker": {},
        "artifact_hashes": {},
        "code_hashes": {name: sha256(HERE / name) for name in CODE_FILES},
        "deterministic_summary_sha256": result["deterministic_summary_sha256"],
        "sealed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    for key, command in {
        "docker_version": ["docker", "version", "--format", "{{.Server.Version}}"],
        "compose_version": ["docker", "compose", "version", "--short"],
        "e5_image_id": ["docker", "image", "inspect", "q1-e5-softhsm:local", "--format", "{{.Id}}"],
    }.items():
        proc = run(command, timeout=120)
        manifest["docker"][key] = out(proc).strip() if proc.returncode == 0 else f"ERROR: {out(proc).strip()}"
    for path in sorted(OUT.glob("*")):
        if path.is_file() and path.name != "SHA256SUMS_e5.txt":
            manifest["artifact_hashes"][path.name] = sha256(path)
    (OUT / "repro_manifest_e5.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    lines = [f"{sha256(HERE / name)}  {name}" for name in CODE_FILES]
    for path in sorted(OUT.glob("*")):
        if path.is_file() and path.name != "SHA256SUMS_e5.txt":
            lines.append(f"{sha256(path)}  out/{path.name}")
    (HERE / "SHA256SUMS_e5.txt").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"E5_GATE {'PASS' if result['gates']['gate_pass'] else 'FAIL'} SOFTHSM={result['soft_hsm2']['status']} AUDIT={result['audit_chain']['clean_chain_ok']}")
    return 0 if client.returncode == 0 and result["gates"]["gate_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
