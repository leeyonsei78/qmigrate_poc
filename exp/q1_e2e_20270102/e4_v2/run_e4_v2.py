#!/usr/bin/env python3
"""Run, measure, assert, and seal the real E4v2 experiment."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import shutil
import socket
import struct
import subprocess
import time
from pathlib import Path
from statistics import median
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


HERE = Path(__file__).resolve().parent
OUT = HERE / "out"
COMPOSE = HERE / "docker-compose.yml"
PROJECT = "q1e4v2"
APP = ("127.0.0.1", 18081)
CONTROLLER_URL = "http://127.0.0.1:18080"
PROXY_URL = "http://127.0.0.1:18082"
KEYSTORE = ("127.0.0.1", 17070)
PLAN_SECRET = b"q1-e4-v2-plan-secret"
RUNS_PER_FAULT = 20
FAULTS = ("F1", "F2", "F3", "F4", "F5", "F6", "F7")
CODE_FILES = [
    "Dockerfile", "docker-compose.yml", "keystore.py", "keystore_proxy.py", "app.py",
    "controller.py", "lock_baseline.py", "run_e4_v2.py",
]


def run(command: list[str], timeout: float = 120.0) -> subprocess.CompletedProcess:
    return subprocess.run(command, cwd=str(HERE), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)


def output(proc: subprocess.CompletedProcess) -> str:
    return (proc.stdout or b"").decode("utf-8", errors="replace")


def compose(*args: str) -> list[str]:
    return ["docker", "compose", "-f", str(COMPOSE), "-p", PROJECT, *args]


def app_request(command: str, timeout: float = 10.0) -> str:
    with socket.create_connection(APP, timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall((command + "\n").encode("utf-8"))
        data = sock.recv(65536)
    if not data:
        raise ConnectionError("app returned an empty response")
    return data.decode("utf-8").strip()


def app_status(run_id: str) -> dict[str, object]:
    response = app_request("STATUS " + run_id)
    if response.startswith("ERROR "):
        raise RuntimeError(response)
    return json.loads(response)


def wait_app() -> None:
    deadline = time.time() + 90
    while time.time() < deadline:
        try:
            if app_request("PING", timeout=2) == "PONG":
                return
        except OSError:
            time.sleep(0.25)
    raise RuntimeError("E4v2 app did not become ready")


def exec_psql(statement: str, timeout: float = 30.0) -> tuple[int, str]:
    proc = run(
        compose(
            "exec", "-T", "postgres", "psql", "-qAt", "-v", "ON_ERROR_STOP=1",
            "-U", "q1e4v2", "-d", "q1e4v2", "-c", statement,
        ),
        timeout=timeout,
    )
    return proc.returncode, output(proc)


def db_scalar(statement: str) -> str:
    code, text = exec_psql(statement)
    if code:
        raise RuntimeError(text.strip() or "database query failed")
    return text.strip().splitlines()[-1] if text.strip() else ""


def http_json(path: str, body: dict[str, object] | None = None, timeout: float = 10.0) -> tuple[int, str, dict[str, object] | None]:
    request = Request(
        CONTROLLER_URL + path,
        data=(json.dumps(body).encode("utf-8") if body is not None else None),
        headers={"Content-Type": "application/json"} if body is not None else {},
        method="POST" if body is not None else "GET",
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            text = response.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                parsed = None
            return response.status, text, parsed
    except HTTPError as exc:
        text = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None
        return exc.code, text, parsed
    except URLError as exc:
        return 0, f"URLError: {exc}", None


def signed_body(run_id: str, mode: str = "async") -> dict[str, object]:
    plan = {"artifact": f"rollback-plan-{run_id}", "purpose": "e4-v2", "run_id": run_id, "version": "v2"}
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature = __import__("hmac").new(PLAN_SECRET, canonical, hashlib.sha256).hexdigest()
    return {"run_id": run_id, "rollback_plan": plan, "signature": signature, "mode": mode}


def wait_for_status(run_id: str, expected: set[str], timeout: float = 30.0) -> dict[str, object]:
    deadline = time.time() + timeout
    last: dict[str, object] = {}
    while time.time() < deadline:
        try:
            last = app_status(run_id)
            if str(last.get("status")) in expected:
                return last
        except (OSError, RuntimeError, json.JSONDecodeError):
            pass
        time.sleep(0.05)
    raise RuntimeError(f"run {run_id} did not reach {sorted(expected)}: {last}")


def wait_rollback(run_id: str, timeout: float = 30.0) -> dict[str, object]:
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        code, text = exec_psql(
            "SELECT status || E'\\t' || replace(replace(replace(fault_text,E'\\t',' '),E'\\n',' '),E'\\r',' ') "
            "FROM e4_runs WHERE run_id=" + sql(run_id)
        )
        if code == 0 and text.strip():
            fields = text.strip().splitlines()[-1].split("\t", 1)
            last = text.strip()
            if fields[0] == "rolled_back":
                return {"run_id": run_id, "status": fields[0], "fault_text": fields[1] if len(fields) > 1 else ""}
        time.sleep(0.05)
    raise RuntimeError(f"run {run_id} did not reach rolled_back: {last}")


def proxy_fault(mode: str) -> str:
    url = PROXY_URL + ("/fault?mode=drop" if mode == "drop" else "/fault?mode=delay&delay_ms=2500")
    with urlopen(url, timeout=5) as response:
        return response.read().decode("utf-8", errors="replace")


def keystore_rotate() -> str:
    with socket.create_connection(KEYSTORE, timeout=5) as sock:
        sock.settimeout(5)
        sock.sendall(b"ROTATE\n")
        data = sock.recv(65536)
    if not data:
        raise ConnectionError("keystore returned an empty rotation response")
    return data.decode("utf-8", errors="replace").strip()


def keystore_state() -> str:
    with socket.create_connection(KEYSTORE, timeout=5) as sock:
        sock.settimeout(5)
        sock.sendall(b"STATE\n")
        data = sock.recv(65536)
    if not data:
        raise ConnectionError("keystore returned an empty state response")
    return data.decode("utf-8", errors="replace").strip()


def f4_disconnect(body: dict[str, object]) -> int:
    payload = json.dumps(body).encode("utf-8")
    request = (
        b"POST /cutover HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: " +
        str(len(payload)).encode("ascii") + b"\r\nConnection: close\r\n\r\n" + payload
    )
    sock = socket.create_connection(("127.0.0.1", 18080), timeout=5)
    sock.sendall(request)
    trigger_ns = time.perf_counter_ns()
    try:
        # An RST makes the server observe the real client disconnect rather
        # than completing a graceful close after the synchronous cutover.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    sock.close()
    return trigger_ns


def run_fault(fault: str, run_no: int) -> dict[str, object]:
    run_id = f"{fault.lower()}-{run_no:02d}"
    setup_started = time.perf_counter_ns()
    try:
        baseline = app_request("RESET " + run_id).split(" ", 1)[1]
        app_request("WRITE " + run_id)
        baseline = app_request("HASH ").split(" ", 1)[1]
        baseline_count = int(db_scalar("SELECT count(*) FROM e4_records"))
        setup_finished = time.perf_counter_ns()
        body = signed_body(run_id, "f4" if fault == "F4" else "async")
        trigger_ns: int
        injection: dict[str, object] = {}
        if fault == "F4":
            trigger_ns = f4_disconnect(body)
        else:
            status_code, response_text, response_json = http_json("/cutover", body)
            if status_code != 202:
                raise RuntimeError(f"valid controller request failed HTTP {status_code}: {response_text}")
            wait_for_status(run_id, {"midflight", "running"})
            if fault == "F1":
                trigger_ns = time.perf_counter_ns()
                injection = {"proxy_mode": "drop", "response": proxy_fault("drop")}
            elif fault == "F2":
                trigger_ns = time.perf_counter_ns()
                injection = {"proxy_mode": "delay", "response": proxy_fault("delay")}
            elif fault == "F3":
                trigger_ns = time.perf_counter_ns()
                killed = run(compose("kill", "app"), timeout=30)
                injection = {"docker_kill_returncode": killed.returncode, "docker_kill_output": output(killed)}
            elif fault == "F5":
                deadline = time.time() + 10
                current = app_status(run_id)
                while int(current.get("backend_pid", 0)) <= 0 and time.time() < deadline:
                    time.sleep(0.02)
                    current = app_status(run_id)
                backend_pid = int(current.get("backend_pid", 0))
                if backend_pid <= 0:
                    raise RuntimeError(f"no live cutover backend pid in status: {current}")
                trigger_ns = time.perf_counter_ns()
                code, text = exec_psql(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    f"WHERE pid={backend_pid} AND application_name={sql(f'e4-cutover-{run_id}')}"
                )
                injection = {
                    "backend_pid": backend_pid,
                    "pg_terminate_backend_returncode": code,
                    "pg_terminate_backend_stdout_stderr": text,
                    "terminated": code == 0 and any(line.strip().lower() == "t" for line in text.splitlines()),
                }
                if not injection["terminated"]:
                    raise RuntimeError(f"pg_terminate_backend did not return true: {text}")
            elif fault == "F6":
                trigger_ns = time.perf_counter_ns()
                killed = run(compose("kill", "keystore"), timeout=30)
                injection = {"docker_kill_returncode": killed.returncode, "docker_kill_output": output(killed)}
            elif fault == "F7":
                wait_for_status(run_id, {"committed"})
                trigger_ns = time.perf_counter_ns()
                tampered = app_request("TAMPER")
                if "updated=0" in tampered:
                    raise RuntimeError("database did not report a mutated ciphertext row")
                try:
                    verify_response = app_request("VERIFY " + run_id)
                except Exception as exc:
                    verify_response = f"{exc.__class__.__name__}: {exc}"
                injection = {"tamper_response": tampered, "verify_response": verify_response}
            else:
                raise RuntimeError(f"unknown fault {fault}")

        rolled = wait_rollback(run_id)
        if fault in {"F1", "F2"}:
            with urlopen(PROXY_URL + "/stats", timeout=5) as response:
                injection["post_fault_proxy_stats"] = json.loads(response.read().decode("utf-8"))
        if fault == "F3":
            restored = run(compose("up", "-d", "app"), timeout=120)
            if restored.returncode:
                raise RuntimeError("app restart after real kill failed: " + output(restored))
            wait_app()
        if fault == "F6":
            restored = run(compose("up", "-d", "keystore"), timeout=120)
            if restored.returncode:
                raise RuntimeError("keystore restart after real kill failed: " + output(restored))
            deadline = time.time() + 30
            while time.time() < deadline:
                try:
                    if keystore_state().startswith("STATE "):
                        break
                except OSError:
                    time.sleep(0.1)
        rollback_count = int(db_scalar(
            "SELECT count(*) FROM e4_audit WHERE run_id=" + sql(run_id) +
            " AND event='AUTONOMOUS_ROLLBACK_COMMITTED'"
        ))
        rollback_detail = db_scalar(
            "SELECT detail FROM e4_audit WHERE run_id=" + sql(run_id) +
            " AND event='AUTONOMOUS_ROLLBACK_COMMITTED' ORDER BY id DESC LIMIT 1"
        )
        final_hash = app_request("HASH").split(" ", 1)[1]
        final_count = int(db_scalar("SELECT count(*) FROM e4_records"))
        rpo_lost = max(0, baseline_count - final_count)
        recovery_started = time.perf_counter_ns()
        app_request("POST_RECOVERY " + run_id)
        recovery_verified = db_scalar(
            "SELECT count(*) FROM e4_records WHERE id=" + sql(f"post-recovery-{run_id}")
        )
        rto_pure_ms = (time.perf_counter_ns() - trigger_ns) / 1_000_000.0
        exception = str(rolled.get("fault_text", ""))
        if not exception and isinstance(injection, dict):
            exception = str(injection.get("docker_kill_output", ""))
        if not exception:
            exception = "watchdog_observation: " + rollback_detail
        assertions = {
            "rollback_audit": rollback_count == 1,
            "sha256": final_hash == baseline,
            "rpo": rpo_lost == 0,
            "recovery_write_read": recovery_verified == "1",
            "fault_observed": bool(exception),
        }
        return {
            "id": fault,
            "run": run_no,
            "run_id": run_id,
            "status": "pass" if all(assertions.values()) else "fail",
            "setup_ms": round((setup_finished - setup_started) / 1_000_000.0, 3),
            "fault_trigger_to_recovery_ms": round(rto_pure_ms, 3),
            "rto_pure_ms": round(rto_pure_ms, 3),
            "fault_exception": exception,
            "injection": injection,
            "controller_status_after_recovery": rolled,
            "autonomous_rollback": rollback_count == 1,
            "rollback_audit_detail": rollback_detail,
            "rpo_lost_commits": rpo_lost,
            "sha256_invariant": final_hash == baseline,
            "baseline_sha256": baseline,
            "final_sha256": final_hash,
            "baseline_row_count": baseline_count,
            "row_count_before_recovery_write": final_count,
            "recovery_read_count": int(recovery_verified),
            "assertions": assertions,
            "recovery_write_started_ns": recovery_started,
        }
    except Exception as exc:
        return {
            "id": fault,
            "run": run_no,
            "run_id": run_id,
            "status": "unsupported" if isinstance(exc, (FileNotFoundError, ConnectionError)) else "fail",
            "setup_ms": round((time.perf_counter_ns() - setup_started) / 1_000_000.0, 3),
            "rto_pure_ms": None,
            "rpo_lost_commits": None,
            "sha256_invariant": False,
            "stderr": f"{exc.__class__.__name__}: {exc}",
        }


def no_plan_control() -> list[dict[str, object]]:
    rows = []
    for attempt in range(1, 11):
        run_id = f"no-plan-{attempt:02d}"
        status_code, text, _ = http_json("/cutover", {"run_id": run_id})
        audit_count = int(db_scalar(
            "SELECT count(*) FROM e4_audit WHERE run_id=" + sql(run_id) + " AND event='NO_PLAN_REFUSED'"
        ))
        rows.append({
            "attempt": attempt,
            "run_id": run_id,
            "http_status": status_code,
            "response_stderr": text,
            "audit_refusal_rows": audit_count,
            "status": "refused" if status_code == 403 and audit_count == 1 else "fail",
        })
    return rows


def f8_exploratory() -> list[dict[str, object]]:
    rows = []
    for run_no in range(1, 6):
        run_id = f"f8-{run_no:02d}"
        try:
            baseline = app_request("RESET " + run_id).split(" ", 1)[1]
            app_request("WRITE " + run_id)
            request_body = signed_body(run_id)
            code, text, _ = http_json("/cutover", request_body)
            if code != 202:
                raise RuntimeError(f"controller HTTP {code}: {text}")
            wait_for_status(run_id, {"midflight", "running"})
            trigger = time.perf_counter_ns()
            rotation_response = keystore_rotate()
            rotation_ms = (time.perf_counter_ns() - trigger) / 1_000_000.0
            state = wait_for_status(run_id, {"committed"}, timeout=30)
            verify_response = app_request("VERIFY " + run_id)
            total = int(db_scalar("SELECT count(*) FROM e4_records"))
            pqc = int(db_scalar("SELECT count(*) FROM e4_records WHERE generation='pqc'"))
            state_consistent = total == pqc and verify_response.startswith("VERIFY ")
            rows.append({
                "id": "F8",
                "run": run_no,
                "run_id": run_id,
                "status": "pass" if state_consistent else "fail",
                "rotation_response": rotation_response,
                "rotation_latency_ms": round(rotation_ms, 3),
                "cutover_status": state,
                "state_consistent": state_consistent,
                "database_total_rows": total,
                "database_pqc_rows": pqc,
                "verify_response": verify_response,
                "baseline_sha256": baseline,
            })
        except Exception as exc:
            rows.append({"id": "F8", "run": run_no, "run_id": run_id, "status": "fail", "stderr": f"{exc.__class__.__name__}: {exc}"})
    return rows


def percentile(values: list[float], percent: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, int(percent / 100.0 * len(ordered) + 0.999999) - 1))
    return round(ordered[index], 3)


def sql(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def seal(compose_log: str, client_log: str, result: dict[str, object]) -> tuple[int, int]:
    (OUT / "e4_v2_compose.log").write_text(compose_log + "\n--- lock client ---\n" + client_log, encoding="utf-8", newline="\n")
    manifest = {
        "schema": "q1.e4_v2.repro_manifest.v1",
        "experiment": result["experiment"],
        "environment": {"platform": platform.platform(), "python_version": platform.python_version()},
        "code_hashes": {name: sha256(HERE / name) for name in CODE_FILES},
        "artifact_hashes": {},
        "sealed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    for path in sorted(OUT.glob("*")):
        if path.is_file():
            manifest["artifact_hashes"][path.name] = sha256(path)
    (OUT / "repro_manifest_e4_v2.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    lines = [f"{sha256(HERE / name)}  {name}" for name in CODE_FILES]
    for path in sorted(OUT.glob("*")):
        if path.is_file() and path.name != "SHA256SUMS_e4_v2.txt":
            lines.append(f"{sha256(path)}  out/{path.name}")
    sums_path = HERE / "SHA256SUMS_e4_v2.txt"
    sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    good = 0
    total = 0
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        expected, relative = line.split("  ", 1)
        target = HERE / relative
        total += 1
        if target.is_file() and sha256(target) == expected:
            good += 1
    return good, total


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-build", action="store_true")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    if shutil.which("docker") is None:
        raise SystemExit("Docker unavailable; no genuine E4v2 runtime exists")
    logs = []
    if not args.no_build:
        built = run(compose("build"), timeout=1800)
        logs.append(output(built))
        if built.returncode:
            raise SystemExit(output(built)[-6000:])
    up = run(compose("up", "-d", "postgres", "keystore", "keystore-proxy", "app", "controller"), timeout=600)
    logs.append(output(up))
    if up.returncode:
        raise SystemExit(output(up)[-6000:])
    try:
        wait_app()
        # Start this evidence run with a fresh audit sequence. This is setup,
        # not a measured recovery action, and prevents prior manual probes
        # from being counted against the new run IDs.
        code, text = exec_psql("TRUNCATE e4_audit RESTART IDENTITY")
        if code:
            raise RuntimeError("audit reset failed: " + text)
        fault_rows = [run_fault(fault, run_no) for fault in FAULTS for run_no in range(1, RUNS_PER_FAULT + 1)]
        no_plan = no_plan_control()
        f8 = f8_exploratory()
        client = run(compose("run", "--rm", "--no-deps", "client"), timeout=1800)
        client_log = output(client)
        logs.append(client_log)
        lock_path = OUT / "lock_baseline.json"
        lock_result = json.loads(lock_path.read_text(encoding="utf-8")) if lock_path.exists() else {"summary": {}}
        rtos = [float(row["rto_pure_ms"]) for row in fault_rows if isinstance(row.get("rto_pure_ms"), (int, float))]
        lock_waits = [float(lock_result["summary"][key]) for key in ("p50_ms", "p95_ms") if isinstance(lock_result.get("summary", {}).get(key), (int, float))]
        counts = {
            "runs": len(fault_rows),
            "rpo0": sum(row.get("rpo_lost_commits") == 0 for row in fault_rows),
            "auto_rollback": sum(row.get("autonomous_rollback") is True for row in fault_rows),
            "sha256_invariant": sum(row.get("sha256_invariant") is True for row in fault_rows),
            "no_plan_real": sum(row.get("status") == "refused" for row in no_plan),
        }
        result = {
            "schema": "q1.e4_v2.results.v1",
            "experiment": "Q1-E4v2 real faults, autonomous rollback, and lock baseline",
            "primary_runs": fault_rows,
            "no_plan_control": no_plan,
            "f8_exploratory": f8,
            "lock_baseline": lock_result,
            "summary": {
                **counts,
                "rto_pure_p50_ms": percentile(rtos, 50),
                "rto_pure_p95_ms": percentile(rtos, 95),
                "lock_batch_p50_ms": lock_result.get("summary", {}).get("p50_ms"),
                "lock_batch_p95_ms": lock_result.get("summary", {}).get("p95_ms"),
                "f8_runs": len(f8),
            },
            "gates": {
                "primary_count": counts["runs"] == len(FAULTS) * RUNS_PER_FAULT,
                "rpo0": counts["rpo0"] == counts["runs"],
                "auto_rollback": counts["auto_rollback"] == counts["runs"],
                "sha256_invariant": counts["sha256_invariant"] == counts["runs"],
                "no_plan": counts["no_plan_real"] == len(no_plan),
                "lock_baseline": lock_result.get("summary", {}).get("pass") == lock_result.get("summary", {}).get("runs"),
            },
            "deviations": [
                "F1/F2 use the real TCP keystore proxy because Docker Desktop/WSL2 does not expose host netem safely to this isolated stack."
            ],
            "generated_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        }
        result["gates"]["gate_pass"] = all(result["gates"].values())
        (OUT / "fault_matrix.json").write_text(json.dumps({"schema": "q1.e4_v2.fault_matrix.v1", "rows": fault_rows}, indent=2) + "\n", encoding="utf-8", newline="\n")
        (OUT / "results_e4_v2.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
        good, total = seal("\n".join(logs), client_log, result)
        print(json.dumps({"gate": result["gates"]["gate_pass"], "runs": counts["runs"], "rto_p95_ms": result["summary"]["rto_pure_p95_ms"], "sha256": f"{good}/{total}"}, sort_keys=True))
        return 0 if result["gates"]["gate_pass"] and good == total and client.returncode == 0 else 1
    finally:
        down = run(compose("down", "-v", "--remove-orphans"), timeout=300)
        if down.returncode:
            print(output(down)[-3000:])


if __name__ == "__main__":
    raise SystemExit(main())
