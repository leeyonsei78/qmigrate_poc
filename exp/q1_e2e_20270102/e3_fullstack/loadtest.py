#!/usr/bin/env python3
"""Probe and exercise the Q1 E3/E4 full-stack HTTPS testbed."""
from __future__ import annotations

import argparse
import http.client
import json
import math
import os
import re
import socket
import ssl
import subprocess
import time
from collections import Counter
from pathlib import Path
from statistics import quantiles
from urllib.parse import quote


OUT = Path(os.environ.get("FULLSTACK_OUT", "/work/out"))
CA_MLDSA = "/pki/ca_mldsa.pem"
CA_BOTH = "/pki/ca_both.pem"
HOST = "proxy"
STAGE_PORTS = {1: 8443, 5: 8445, 25: 8446, 100: 8447}


def wilson(successes: int, total: int) -> list[float]:
    if not total:
        return [0.0, 0.0]
    z = 1.959963984540054
    p = successes / total
    d = 1.0 + z * z / total
    centre = (p + z * z / (2.0 * total)) / d
    half = z * math.sqrt(p * (1.0 - p) / total + z * z / (4.0 * total * total)) / d
    return [round(max(0.0, centre - half), 6), round(min(1.0, centre + half), 6)]


def percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    if len(values) == 1:
        return round(values[0], 3)
    return round(quantiles(values, n=100, method="inclusive")[int(q * 100) - 1], 3)


def json_or_text(data: bytes):
    try:
        return json.loads(data.decode("utf-8"))
    except Exception:  # noqa: BLE001
        return data.decode("utf-8", errors="replace")


def https_request(port: int, method: str, path: str, timeout: float = 10.0) -> dict:
    # Connect to the Docker service name but verify the certificate as localhost,
    # which is present in the sealed E3 SAN list.
    context = ssl.create_default_context(cafile=CA_BOTH)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    raw = socket.create_connection((HOST, port), timeout=timeout)
    tls = context.wrap_socket(raw, server_hostname="localhost")
    conn = http.client.HTTPConnection(HOST, port, timeout=timeout)
    conn.sock = tls
    conn.auto_open = False
    try:
        conn.request(method, path, headers={"Connection": "close"})
        response = conn.getresponse()
        payload = response.read()
        return {
            "status": response.status,
            "body": json_or_text(payload),
            "backend": response.getheader("X-Backend-ID"),
        }
    finally:
        conn.close()


def timed_request(port: int, method: str, path: str) -> dict:
    start = time.perf_counter()
    try:
        result = https_request(port, method, path)
        result["latency_ms"] = (time.perf_counter() - start) * 1000.0
        result["error"] = None if result["status"] == 200 and isinstance(result["body"], dict) and result["body"].get("ok") else "HTTP or application failure"
        return result
    except Exception as exc:  # noqa: BLE001
        return {
            "status": None,
            "body": None,
            "backend": None,
            "latency_ms": (time.perf_counter() - start) * 1000.0,
            "error": f"{type(exc).__name__}: {exc}",
        }


def probe(proxy_nginx_version: str, proxy_openssl_version: str) -> int:
    command = [
        "openssl", "s_client", "-connect", "proxy:8444", "-servername", "localhost",
        "-groups", "X25519MLKEM768", "-tls1_3", "-CAfile", CA_MLDSA,
        "-verify_return_error", "-brief",
    ]
    try:
        proc = subprocess.run(
            command,
            input=b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
        )
        raw = (proc.stdout + b"\n" + proc.stderr).decode("utf-8", errors="replace")
    except Exception as exc:  # noqa: BLE001
        proc = None
        raw = f"{type(exc).__name__}: {exc}"
    protocol = re.search(r"Protocol version:\s*(.+)", raw)
    group = re.search(r"(?:Server Temp Key|Peer Temp Key|Negotiated TLS1\.3 group):\s*([^,\r\n]+)", raw)
    verification = re.search(r"Verification(?::| error:)\s*(.+)", raw)
    ping = timed_request(8444, "GET", "/ping")
    result = {
        "schema": "q1-e3-fullstack-proxy-probe/1",
        "proxy_mode": os.environ.get("PROXY_MODE", "native"),
        "proxy_nginx_version": proxy_nginx_version,
        "proxy_openssl_version": proxy_openssl_version,
        "client_openssl_version": subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.strip(),
        "command": command,
        "openssl_returncode": None if proc is None else proc.returncode,
        "negotiated_protocol": protocol.group(1).strip() if protocol else None,
        "negotiated_group": group.group(1).strip() if group else None,
        "certificate_verification": verification.group(1).strip() if verification else None,
        "certificate_verify_ok": bool(verification and verification.group(1).strip() == "OK"),
        "hybrid_group_ok": bool(group and "X25519MLKEM768" in group.group(1)),
        "https_ping": ping,
        "probe_pass": bool(
            proc is not None and proc.returncode == 0
            and protocol and protocol.group(1).strip() == "TLSv1.3"
            and group and "X25519MLKEM768" in group.group(1)
            and verification and verification.group(1).strip() == "OK"
            and ping.get("status") == 200
        ),
        "openssl_transcript": raw[-6000:],
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "proxy_probe.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0 if result["probe_pass"] else 1


def one_rep(stage: int, repetition: int, request_count: int) -> dict:
    port = STAGE_PORTS[stage]
    run_id = f"stage{stage}-rep{repetition}-{time.time_ns()}"
    reset = timed_request(port, "POST", "/reset?run_id=" + quote(run_id, safe=""))
    prefix = "cutover-" + run_id + "-"
    successes = 0
    errors = []
    writes_ok = []
    latencies = []
    backend_counts: Counter[str] = Counter()
    start = time.perf_counter()
    for index in range(request_count):
        if index % 2 == 0:
            arg = f"{run_id}-{index}"
            result = timed_request(port, "POST", "/write?arg=" + quote(arg, safe=""))
            if result["status"] == 200 and result["error"] is None:
                writes_ok.append("cutover-" + arg)
        else:
            result = timed_request(port, "GET", "/hash")
        if result["status"] == 200 and result["error"] is None:
            successes += 1
            latencies.append(result["latency_ms"])
            if result["backend"]:
                backend_counts[result["backend"]] += 1
        else:
            errors.append({"index": index, "method": "write" if index % 2 == 0 else "hash", "result": result})
    elapsed_s = time.perf_counter() - start
    verify = timed_request(port, "GET", "/verify?prefix=" + quote(prefix, safe=""))
    committed_count = None
    if isinstance(verify.get("body"), dict):
        committed_count = verify["body"].get("committed_count")
    lost = None if committed_count is None else max(0, len(writes_ok) - int(committed_count))
    return {
        "stage_percent": stage,
        "repetition": repetition,
        "target_requests": request_count,
        "reset": reset,
        "success_count": successes,
        "error_count": request_count - successes,
        "errors": errors,
        "latencies_ms": [round(v, 6) for v in latencies],
        "latency_ms": {
            "p50": percentile(latencies, 0.50),
            "p95": percentile(latencies, 0.95),
            "p99": percentile(latencies, 0.99),
        },
        "duration_ms": round(elapsed_s * 1000.0, 3),
        "throughput_req_s": round(request_count / elapsed_s, 6) if elapsed_s else None,
        "backend_counts": dict(sorted(backend_counts.items())),
        "hybrid_backend_requests": backend_counts.get("hybrid-b", 0),
        "hybrid_share": round(backend_counts.get("hybrid-b", 0) / successes, 6) if successes else None,
        "rpo": {
            "successful_write_count": len(writes_ok),
            "committed_count_observed": committed_count,
            "lost_committed_writes": lost,
            "verified": committed_count is not None,
        },
        "verify": verify,
    }


def canary(stage: int, repetitions: int, request_count: int, output_name: str) -> int:
    reps = [one_rep(stage, i + 1, request_count) for i in range(repetitions)]
    total = repetitions * request_count
    success_count = sum(row["success_count"] for row in reps)
    errors = total - success_count
    all_latencies = [value for row in reps for value in row["latencies_ms"]]
    all_backends = Counter()
    for row in reps:
        all_backends.update(row["backend_counts"])
    lost_values = [row["rpo"]["lost_committed_writes"] for row in reps]
    verified = all(row["rpo"]["verified"] for row in reps)
    duration_ms = sum(row["duration_ms"] for row in reps)
    summary = {
        "schema": "q1-e3-fullstack-canary-stage/1",
        "stage_percent": stage,
        "target_weight_percent": stage,
        "repetitions": repetitions,
        "requests_per_repetition": request_count,
        "total_requests": total,
        "success_count": success_count,
        "error_count": errors,
        "success_rate": round(success_count / total, 6) if total else None,
        "success_wilson_95_ci": wilson(success_count, total),
        "latency_ms": {
            "p50": percentile(all_latencies, 0.50),
            "p95": percentile(all_latencies, 0.95),
            "p99": percentile(all_latencies, 0.99),
        },
        "throughput_req_s": round(total / (duration_ms / 1000.0), 6) if duration_ms else None,
        "backend_counts": dict(sorted(all_backends.items())),
        "hybrid_backend_requests": all_backends.get("hybrid-b", 0),
        "hybrid_share": round(all_backends.get("hybrid-b", 0) / success_count, 6) if success_count else None,
        "hybrid_share_target_error": round(all_backends.get("hybrid-b", 0) / success_count - stage / 100.0, 6) if success_count else None,
        "rpo": {
            "lost_committed_writes": None if not verified else sum(lost_values),
            "rpo_zero": bool(verified and all(value == 0 for value in lost_values)),
            "verified_repetitions": sum(1 for row in reps if row["rpo"]["verified"]),
        },
        "repetitions_detail": reps,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / output_name).write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0 if success_count == total and summary["rpo"]["rpo_zero"] else 1


def downgrade(attempts: int) -> int:
    rows = []
    for index in range(attempts):
        command = [
            "openssl", "s_client", "-connect", "proxy:8444", "-servername", "localhost",
            "-groups", "X25519", "-tls1_3", "-CAfile", CA_BOTH,
            "-verify_return_error", "-brief",
        ]
        try:
            proc = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
            text = (proc.stdout + b"\n" + proc.stderr).decode("utf-8", errors="replace")
            accepted = proc.returncode == 0 and "Protocol version: TLSv1.3" in text
            rows.append({
                "attempt": index + 1,
                "returncode": proc.returncode,
                "accepted": accepted,
                "rejected": not accepted,
                "transcript": text[-2000:],
            })
        except Exception as exc:  # noqa: BLE001
            rows.append({"attempt": index + 1, "returncode": None, "accepted": False, "rejected": True, "transcript": f"{type(exc).__name__}: {exc}"})
    rejected = sum(1 for row in rows if row["rejected"])
    result = {
        "schema": "q1-e3-fullstack-proxy-downgrade/1",
        "route": "strict-hybrid-only-front-proxy-listener-8444",
        "client_group": "X25519",
        "attempts": attempts,
        "rejected": rejected,
        "accepted": attempts - rejected,
        "rejection_rate": round(rejected / attempts, 6) if attempts else None,
        "all_rejected": rejected == attempts,
        "attempt_details": rows,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "results_proxy_downgrade.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0 if rejected == attempts else 1


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--probe", action="store_true")
    parser.add_argument("--canary-stage", type=int, choices=sorted(STAGE_PORTS))
    parser.add_argument("--repetitions", type=int, default=5)
    parser.add_argument("--requests", type=int, default=200)
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--downgrade", action="store_true")
    parser.add_argument("--nginx-version", default="unknown")
    parser.add_argument("--proxy-openssl-version", default="unknown")
    args = parser.parse_args()
    if args.probe:
        return probe(args.nginx_version, args.proxy_openssl_version)
    if args.downgrade:
        return downgrade(20)
    if args.canary_stage is not None:
        repetitions = 1 if args.smoke else args.repetitions
        requests = 20 if args.smoke else args.requests
        name = f"canary_smoke_stage_{args.canary_stage}.json" if args.smoke else f"canary_stage_{args.canary_stage}.json"
        return canary(args.canary_stage, repetitions, requests, name)
    parser.error("one of --probe, --downgrade, or --canary-stage is required")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
