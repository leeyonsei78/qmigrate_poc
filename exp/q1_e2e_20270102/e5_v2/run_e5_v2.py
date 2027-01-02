#!/usr/bin/env python3
"""Build, execute, and seal E5v2 in the real SoftHSM2 Docker image."""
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
OUT = HERE / "out"
COMPOSE = HERE / "docker-compose.yml"
PROJECT = "q1e5v2"
CODE_FILES = ["Dockerfile", "docker-compose.yml", "e5_harness.py", "run_e5_v2.py"]


def run(command: list[str], timeout: float = 1800.0) -> subprocess.CompletedProcess:
    return subprocess.run(command, cwd=str(HERE), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)


def text(proc: subprocess.CompletedProcess) -> str:
    return (proc.stdout or b"").decode("utf-8", errors="replace")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def seal(log: str, result: dict[str, object]) -> tuple[int, int]:
    (OUT / "e5_v2_docker.log").write_text(log, encoding="utf-8", newline="\n")
    manifest = {
        "schema": "q1.e5_v2.repro_manifest.v1",
        "experiment": result.get("experiment", "Q1-E5v2 real SoftHSM2 re-encryption and rotation"),
        "environment": {"platform": platform.platform(), "python_version": platform.python_version()},
        "code_hashes": {name: sha256(HERE / name) for name in CODE_FILES},
        "artifact_hashes": {},
        "sealed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    for path in sorted(OUT.glob("*")):
        if path.is_file():
            manifest["artifact_hashes"][path.name] = sha256(path)
    (OUT / "repro_manifest_e5_v2.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    lines = [f"{sha256(HERE / name)}  {name}" for name in CODE_FILES]
    for path in sorted(OUT.glob("*")):
        if path.is_file() and path.name != "SHA256SUMS_e5_v2.txt":
            lines.append(f"{sha256(path)}  out/{path.name}")
    sums_path = HERE / "SHA256SUMS_e5_v2.txt"
    sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    good = 0
    total = 0
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        expected, relative = line.split("  ", 1)
        total += 1
        target = HERE / relative
        if target.is_file() and sha256(target) == expected:
            good += 1
    return good, total


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-build", action="store_true")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    if shutil.which("docker") is None:
        result = {"schema": "q1.e5_v2.results.v1", "status": "unsupported", "stderr": "Docker executable is unavailable"}
        (OUT / "results_e5_v2.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
        good, total = seal("Docker executable is unavailable", result)
        return 2 if good != total else 0
    logs: list[str] = []
    if not args.no_build:
        built = run(["docker", "compose", "-f", str(COMPOSE), "-p", PROJECT, "build"], timeout=1800)
        logs.append(text(built))
        if built.returncode:
            result = {"schema": "q1.e5_v2.results.v1", "status": "unsupported", "stderr": text(built)}
            (OUT / "results_e5_v2.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
            good, total = seal("\n".join(logs), result)
            return 2 if good != total else 1
    client = run(["docker", "compose", "-f", str(COMPOSE), "-p", PROJECT, "run", "--rm", "client"], timeout=1800)
    logs.append(text(client))
    result_path = OUT / "results_e5_v2.json"
    if not result_path.exists():
        result = {"schema": "q1.e5_v2.results.v1", "status": "unsupported", "stderr": "E5v2 harness produced no result file"}
        result_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    result = json.loads(result_path.read_text(encoding="utf-8"))
    good, total = seal("\n".join(logs), result)
    print(json.dumps({"gate": result.get("gates", {}).get("gate_pass", False), "status": result.get("status", "measured"), "sha256": f"{good}/{total}"}, sort_keys=True))
    return 0 if client.returncode == 0 and result.get("gates", {}).get("gate_pass") is True and good == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
