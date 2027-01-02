#!/usr/bin/env python3
"""Build, execute and seal the Q1-E4 Docker experiment."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import platform
import shutil
import subprocess
from pathlib import Path


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
OUT = HERE / "out"
COMPOSE = HERE / "docker-compose.yml"
PROJECT = "q1e4"
CODE_FILES = ["Dockerfile", "docker-compose.yml", "e4_netem_probe.py", "e4_app.py", "e4_supervisor.py", "e4_harness.py", "run_e4_docker.py"]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(args: list[str], timeout: float = 3600) -> subprocess.CompletedProcess:
    return subprocess.run(args, cwd=str(HERE), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)


def text(proc: subprocess.CompletedProcess) -> str:
    return (proc.stdout or b"").decode("utf-8", errors="replace")


def compose(*args: str) -> list[str]:
    return ["docker", "compose", "-f", str(COMPOSE), "-p", PROJECT, *args]


def seal(compose_log: str, probe_log: str) -> None:
    result_path = OUT / "results_e4_full.json"
    result = json.loads(result_path.read_text(encoding="utf-8"))
    (OUT / "e4_compose_full.log").write_text(probe_log + "\n--- compose ---\n" + compose_log, encoding="utf-8", newline="\n")
    manifest = {
        "schema": "q1.e4.repro_manifest.v1",
        "experiment": result["experiment"],
        "protocol": result["protocol"],
        "host": {"platform": platform.platform(), "python_version": platform.python_version(), "cpu_count": __import__("os").cpu_count()},
        "docker": {},
        "artifact_hashes": {},
        "code_hashes": {name: sha256(HERE / name) for name in CODE_FILES},
        "e3_policy_reference": sha256(REPO / "poc" / "src" / "q1_tls_policy.py"),
        "deterministic_summary_sha256": result["deterministic_summary_sha256"],
        "sealed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    for key, command in {
        "docker_version": ["docker", "version", "--format", "{{.Server.Version}}"],
        "compose_version": ["docker", "compose", "version", "--short"],
        "postgres_image_id": ["docker", "image", "inspect", "postgres:16-alpine", "--format", "{{.Id}}"],
        "e4_image_id": ["docker", "image", "inspect", "q1-e4-app:local", "--format", "{{.Id}}"],
    }.items():
        proc = run(command, timeout=120)
        manifest["docker"][key] = text(proc).strip() if proc.returncode == 0 else f"ERROR: {text(proc).strip()}"
    for path in sorted(OUT.glob("*")):
        if path.is_file() and path.name != "SHA256SUMS_e4.txt":
            manifest["artifact_hashes"][path.name] = sha256(path)
    manifest_path = OUT / "repro_manifest_e4_full.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    lines = []
    for name in CODE_FILES:
        lines.append(f"{sha256(HERE / name)}  {name}")
    for path in sorted(OUT.glob("*")):
        if path.is_file() and path.name != "SHA256SUMS_e4.txt":
            lines.append(f"{sha256(path)}  out/{path.name}")
    (HERE / "SHA256SUMS_e4.txt").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-build", action="store_true")
    args = parser.parse_args()
    if shutil.which("docker") is None:
        print("Docker unavailable")
        return 2
    OUT.mkdir(parents=True, exist_ok=True)
    build_args = ["build"] if not args.no_build else []
    if build_args:
        built = run(compose("build"), timeout=1800)
        if built.returncode:
            print(text(built)[-5000:])
            return 1
    # This is deliberately the first E4 container action. F1/F2 cannot run
    # before the native netem capability result has been written.
    probe = run(compose("run", "--rm", "--no-deps", "e4-client", "python3", "/work/e4_netem_probe.py", "--output", "/work/out/netem_probe.json"), timeout=300)
    probe_text = text(probe)
    print(probe_text[-3000:])
    if probe.returncode:
        return 1
    up = run(compose("up", "-d", "postgres", "pki", "tls-hybrid", "dual-read-app"), timeout=600)
    if up.returncode:
        print(text(up)[-5000:])
        return 1
    client = subprocess.CompletedProcess([], 1, b"", None)
    try:
        client = run(compose("run", "--rm", "--no-deps", "e4-client"), timeout=3600)
        print(text(client)[-5000:])
    finally:
        down = run(compose("down", "-v", "--remove-orphans"), timeout=300)
        if down.returncode:
            print(text(down)[-1000:])
    if not (OUT / "results_e4_full.json").exists():
        print("E4 result file missing")
        return 1
    seal(text(up), probe_text + "\n" + text(client))
    result = json.loads((OUT / "results_e4_full.json").read_text(encoding="utf-8"))
    print(f"E4_GATE {'PASS' if result['gates']['gate_pass'] else 'FAIL'} RUNS={result['summary']['runs']} NETEM={result['netem_probe']['selected_mode']} RTO_P95_MS={result['summary']['rto_p95_ms']}")
    return 0 if client.returncode == 0 and result["gates"]["gate_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
