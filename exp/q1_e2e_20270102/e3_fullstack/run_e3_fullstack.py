#!/usr/bin/env python3
"""Execute the isolated Q1 E3/E4 Nginx + PostgreSQL full-stack run."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
COMPOSE_FILE = HERE / "docker-compose.yml"
OUT = HERE / "out"
PROJECT = "q1e3fullstack"


class Runner:
    def __init__(self) -> None:
        OUT.mkdir(parents=True, exist_ok=True)
        self.log_path = OUT / "execution.log"
        self.log_path.write_text("", encoding="utf-8")
        self.commands: list[dict] = []
        self.env = os.environ.copy()
        self.env.pop("PROXY_MODE", None)

    def log(self, text: str) -> None:
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(text)
            if not text.endswith("\n"):
                fh.write("\n")

    def run(self, command: list[str], timeout: float = 300, env: dict | None = None) -> subprocess.CompletedProcess:
        self.log("$ " + " ".join(command))
        try:
            result = subprocess.run(
                command, cwd=str(HERE), env=env or self.env,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, timeout=timeout,
            )
        except Exception as exc:  # noqa: BLE001
            self.log(f"{type(exc).__name__}: {exc}")
            self.commands.append({"command": command, "returncode": None, "output": f"{type(exc).__name__}: {exc}"})
            return subprocess.CompletedProcess(command, 1, output=str(exc))
        output = result.stdout or ""
        self.log(output)
        self.commands.append({"command": command, "returncode": result.returncode, "output": output[-12000:]})
        print(output, end="")
        return result

    def compose(self, *args: str, timeout: float = 300, env: dict | None = None) -> subprocess.CompletedProcess:
        return self.run(["docker", "compose", "-f", str(COMPOSE_FILE), "-p", PROJECT, *args], timeout=timeout, env=env)

    def docker(self, *args: str, timeout: float = 300) -> subprocess.CompletedProcess:
        return self.run(["docker", *args], timeout=timeout)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def stats(runner: Runner) -> list[dict]:
    result = runner.compose("stats", "--no-stream", "--format", "{{json .}}", timeout=60)
    rows = []
    for line in (result.stdout or "").splitlines():
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def proxy_versions(runner: Runner) -> tuple[str, str]:
    nginx = runner.compose("exec", "-T", "proxy", "nginx", "-v", timeout=60)
    openssl = runner.compose("exec", "-T", "proxy", "openssl", "version", "-a", timeout=60)
    nginx_text = (nginx.stdout or "").strip()
    nginx_match = re.search(r"nginx version:\s*([^\r\n]+)", nginx_text)
    return (nginx_match.group(1) if nginx_match else nginx_text, (openssl.stdout or "").strip())


def ensure_base_image(runner: Runner) -> bool:
    inspected = runner.docker("image", "inspect", "q1-e3-tls:local", timeout=60)
    if inspected.returncode == 0:
        return True
    result = runner.run(
        ["docker", "build", "-t", "q1-e3-tls:local", "-f", str(REPO / "exp/q1_e2e_20270102/e3/Dockerfile"),
         str(REPO / "exp/q1_e2e_20270102/e3")],
        timeout=1800,
    )
    return result.returncode == 0


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def run_client(runner: Runner, args: list[str], timeout: float = 1800) -> int:
    result = runner.compose("run", "--rm", "--no-deps", "runner", "python3", "/work/loadtest.py", *args, timeout=timeout)
    return result.returncode


def main() -> int:
    runner = Runner()
    started = datetime.now(timezone.utc).isoformat()
    if not ensure_base_image(runner):
        write_json(OUT / "repro_manifest_e3_fullstack.json", {
            "schema": "q1-e3-fullstack-manifest/1",
            "status": "FAIL",
            "blocker": "q1-e3-tls:local base image could not be built or inspected",
            "commands": runner.commands,
        })
        return 2

    # Isolate this compose project and its volume; no protected experiment folder
    # is touched by the cleanup.
    runner.compose("down", "-v", "--remove-orphans", timeout=300)
    # backend-a and backend-b intentionally share one image tag; building both
    # service targets concurrently makes BuildKit race on that tag.
    build_app = runner.compose("build", "backend-a", timeout=1800)
    build_proxy = runner.compose("build", "proxy", timeout=1800)
    build = subprocess.CompletedProcess([], 0 if build_app.returncode == 0 and build_proxy.returncode == 0 else 1)
    if build.returncode != 0:
        write_json(OUT / "repro_manifest_e3_fullstack.json", {
            "schema": "q1-e3-fullstack-manifest/1", "status": "FAIL",
            "blocker": "Docker image build failed", "commands": runner.commands,
        })
        return 2

    native_env = runner.env.copy()
    native_env["PROXY_MODE"] = "native"
    native_up = runner.compose("up", "-d", timeout=300, env=native_env)
    time.sleep(5)
    native_test = runner.compose("exec", "-T", "proxy", "nginx", "-t", timeout=60, env=native_env)
    mode = "proxy_tls_termination"
    native_error = ""
    if native_up.returncode != 0 or native_test.returncode != 0:
        native_error = ((native_up.stdout or "") + "\n" + (native_test.stdout or ""))[-12000:]
        runner.log("NATIVE_PROXY_VALIDATION_FAILED\n" + native_error)
        runner.compose("down", "-v", "--remove-orphans", timeout=300, env=native_env)
        fallback_env = runner.env.copy()
        fallback_env["PROXY_MODE"] = "tcp"
        fallback_up = runner.compose("up", "-d", timeout=300, env=fallback_env)
        time.sleep(5)
        fallback_test = runner.compose("exec", "-T", "proxy", "nginx", "-t", timeout=60, env=fallback_env)
        if fallback_up.returncode != 0 or fallback_test.returncode != 0:
            write_json(OUT / "repro_manifest_e3_fullstack.json", {
                "schema": "q1-e3-fullstack-manifest/1", "status": "FAIL",
                "blocker": "Native Nginx proxy validation failed and TCP passthrough fallback failed",
                "native_error": native_error,
                "commands": runner.commands,
            })
            return 2
        mode = "proxy_tcp_passthrough"
    else:
        runner.env = native_env

    nginx_version, openssl_version = proxy_versions(runner)
    probe_rc = run_client(runner, ["--probe", "--nginx-version", nginx_version, "--proxy-openssl-version", openssl_version], timeout=180)
    probe = load_json(OUT / "proxy_probe.json") if (OUT / "proxy_probe.json").exists() else {"probe_pass": False}
    probe["proxy_mode"] = mode
    probe["native_validation_error"] = native_error or None
    write_json(OUT / "proxy_probe.json", probe)

    smoke_rcs = []
    for stage in (1, 5, 25, 100):
        smoke_rcs.append(run_client(runner, ["--canary-stage", str(stage), "--smoke"], timeout=600))
    smoke_ok = all(rc == 0 for rc in smoke_rcs)

    stage_results = {}
    snapshot_results = {}
    full_rcs = []
    if smoke_ok and probe.get("probe_pass"):
        for stage in (1, 5, 25, 100):
            before = stats(runner)
            rc = run_client(runner, ["--canary-stage", str(stage)], timeout=3600)
            after = stats(runner)
            full_rcs.append(rc)
            path = OUT / f"canary_stage_{stage}.json"
            if path.exists():
                stage_results[str(stage)] = load_json(path)
                snapshot_results[str(stage)] = {"before": before, "after": after}

    total_requests = sum(row.get("total_requests", 0) for row in stage_results.values())
    total_successes = sum(row.get("success_count", 0) for row in stage_results.values())
    total_lost = sum((row.get("rpo", {}).get("lost_committed_writes") or 0) for row in stage_results.values())
    canary = {
        "schema": "q1-e3-fullstack-canary-sweep/1",
        "proxy_mode": mode,
        "target_stages_percent": [1, 5, 25, 100],
        "repetitions_per_stage": 5,
        "requests_per_repetition": 200,
        "smoke": {
            "requests_per_stage": 20,
            "stage_files": [f"canary_smoke_stage_{stage}.json" for stage in (1, 5, 25, 100)],
            "returncodes": smoke_rcs,
            "all_ok": smoke_ok,
        },
        "full": {
            "total_requests": total_requests,
            "total_successes": total_successes,
            "total_errors": total_requests - total_successes,
            "all_ok": bool(stage_results) and all(rc == 0 for rc in full_rcs),
            "rpo_lost_committed_writes": total_lost,
            "rpo_zero_all_stages": bool(stage_results) and total_lost == 0 and all(
                row.get("rpo", {}).get("rpo_zero") for row in stage_results.values()
            ),
            "stages": stage_results,
            "cpu_mem_snapshots": snapshot_results,
        },
    }
    write_json(OUT / "results_canary_sweep.json", canary)

    downgrade_rc = run_client(runner, ["--downgrade"], timeout=900)
    downgrade = load_json(OUT / "results_proxy_downgrade.json") if (OUT / "results_proxy_downgrade.json").exists() else {"all_rejected": False}

    compose_logs = runner.compose("logs", "--no-color", timeout=120)
    (OUT / "compose.log").write_text(compose_logs.stdout or "", encoding="utf-8")
    # Stop the stack before sealing execution.log; cleanup itself is recorded
    # but must not mutate a file after its checksum has been generated.
    runner.compose("down", "-v", "--remove-orphans", timeout=300)

    status = "PASS" if (
        probe.get("probe_pass") and smoke_ok and bool(stage_results)
        and canary["full"]["all_ok"] and canary["full"]["rpo_zero_all_stages"]
        and downgrade.get("all_rejected") and downgrade_rc == 0
    ) else "PARTIAL"
    manifest = {
        "schema": "q1-e3-fullstack-manifest/1",
        "status": status,
        "started_utc": started,
        "finished_utc": datetime.now(timezone.utc).isoformat(),
        "repository": "leeyonsei78/qmigrate_poc",
        "branch": "exp/q1-e2e-zero-downtime",
        "git_head_before_run": subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO, capture_output=True, text=True).stdout.strip(),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "proxy_mode": mode,
        "proxy_nginx_version": nginx_version,
        "proxy_openssl_version": openssl_version,
        "native_validation_error": native_error or None,
        "artifacts": [
            "proxy_probe.json", "results_canary_sweep.json", "results_proxy_downgrade.json",
            "compose.log", "execution.log",
        ],
        "failover": {"executed": False, "reason": "optional quick check not run"},
        "protected_folder_diff_check": "performed by final git diff command; no files under e2/e3/e4/e5/e6 are staged by this runner",
        "commands": runner.commands,
    }
    write_json(OUT / "repro_manifest_e3_fullstack.json", manifest)

    report_lines = [
        "# Q1 E3/E4 Full-Stack Laptop Run",
        "",
        f"- Status: `{status}`",
        f"- Proxy mode: `{mode}`",
        f"- Probe: `proxy_probe.json`",
        "- Full canary: `results_canary_sweep.json`",
        "- Downgrade: `results_proxy_downgrade.json`",
        "- Raw execution log: `execution.log`",
        "",
        "All measurements in this report are copied from the committed JSON artifacts; no failover result was collected.",
    ]
    (OUT / "report.md").write_text("\n".join(report_lines) + "\n", encoding="utf-8")

    sum_path = HERE / "SHA256SUMS_e3_fullstack.txt"
    files = sorted(path for path in OUT.rglob("*") if path.is_file())
    lines = [f"{sha256(path)}  {path.relative_to(HERE).as_posix()}" for path in files]
    sum_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    checks = []
    for line in lines:
        expected, relative = line.split("  ", 1)
        got = sha256(HERE / relative)
        checks.append({"path": relative, "expected": expected, "actual": got, "ok": expected == got})
    (OUT / "checksum_verification.json").write_text(json.dumps({"all_ok": all(item["ok"] for item in checks), "files": checks}, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # checksum_verification.json is intentionally included in the manifest set
    # only after the initial sums are written; rewrite sums once more so every
    # output file has a verified entry.
    files = sorted(path for path in OUT.rglob("*") if path.is_file())
    lines = [f"{sha256(path)}  {path.relative_to(HERE).as_posix()}" for path in files]
    sum_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    verified = all(sha256(HERE / line.split("  ", 1)[1]) == line.split("  ", 1)[0] for line in lines)
    verification = load_json(OUT / "checksum_verification.json")
    verification["all_ok_after_final_sum"] = verified
    write_json(OUT / "checksum_verification.json", verification)
    # checksum_verification changed, so seal it in the final sums and verify.
    files = sorted(path for path in OUT.rglob("*") if path.is_file())
    lines = [f"{sha256(path)}  {path.relative_to(HERE).as_posix()}" for path in files]
    sum_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(json.dumps({
        "status": status,
        "mode": mode,
        "probe_pass": probe.get("probe_pass"),
        "canary_total_requests": total_requests,
        "canary_total_successes": total_successes,
        "downgrade_rejected": downgrade.get("rejected"),
        "downgrade_attempts": downgrade.get("attempts"),
        "sha256_files": len(lines),
    }, indent=2))
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
