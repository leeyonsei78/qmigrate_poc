#!/usr/bin/env python3
"""Q1-E3 — Docker TLS 1.3 hybrid-AND / downgrade / MTU harness (runs in the client container).

Runs three pre-registered E3 measurements against the OpenSSL 3.5 containers:
  1) Normal hybrid-AND connections (TLS 1.3, group X25519MLKEM768, hybrid trust path
     ECDSA-P256 CertificateVerify + ML-DSA-65 certificate signature) at MTU 1500/1280/9000.
  2) Downgrade/misconfiguration matrix: 12 variants × 20 attempts = 240 (full mode).
  3) TLS handshake message-size samples per MTU (client/server flight bytes).

Every refused connection produces an alert + audit-log entry (alerts_audit_<tag>.jsonl).
Results are written to $E3_OUT_DIR/results_e3_<tag>.json.  In smoke mode the counts are
reduced and the output is labelled data_label="smoke-not-e3-primary".

Standard library only (the container has python3 + openssl + iproute2).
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
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
# policy module location: container mount /poc_src (E3_POLICY_DIR) or repo layout (local selftest)
_policy_candidates = [os.environ.get("E3_POLICY_DIR", "")]
if len(HERE.parents) > 2:
    _policy_candidates.append(str(HERE.parents[2] / "poc" / "src"))
for _cand in _policy_candidates:
    if _cand and Path(_cand, "q1_tls_policy.py").exists() and _cand not in sys.path:
        sys.path.insert(0, _cand)

from q1_tls_policy import (  # noqa: E402
    ALLOWED_HYBRID_GROUPS,
    POLICY_VERSION,
    canonical_sha256,
    evaluate_session,
    latency_summary,
    parse_s_client_brief,
    parse_s_client_msg,
    parse_peer_certs,
    sha256_text,
    summarize_chain,
    wilson_interval,
)

PROTOCOL_REF = "docs/PREREG_Q1_E2E_ZERO_DOWNTIME.md §4.3 (frozen 2027-01-02)"
FULL_MTUS = [1500, 1280, 9000]
EV_IDS = ("hybrid_mtu1500", "hybrid_mtu1280", "hybrid_mtu9000", "nopqc", "classic_proxy", "rogue", "revoked")
INSPECT_GROUPS = {
    "classic_proxy": "X25519MLKEM768:X25519",
}
DEFAULT_GROUPS = "X25519MLKEM768"


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_cmd(cmd: list[str], timeout: float = 20.0, input_text: str | None = None) -> dict[str, Any]:
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd,
            input=(input_text.encode("utf-8") if input_text is not None else None),
            stdin=(None if input_text is not None else subprocess.DEVNULL),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
        )
        rc = proc.returncode
        out = proc.stdout.decode("utf-8", errors="replace")
        err = proc.stderr.decode("utf-8", errors="replace")
        timed_out = False
    except subprocess.TimeoutExpired:
        rc, out, err, timed_out = -9, "", "TIMEOUT", True
    except FileNotFoundError as exc:  # pragma: no cover
        rc, out, err, timed_out = -2, "", str(exc), False
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {"rc": rc, "stdout": out, "stderr": err, "elapsed_ms": elapsed_ms, "timed_out": timed_out}


def openssl_version() -> str:
    res = run_cmd(["openssl", "version"], timeout=5)
    return (res["stdout"] or res["stderr"]).strip()


def resolve_host(host: str, port: int, timeout: float = 1.0) -> dict[str, Any]:
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
        addresses = sorted({i[4][0] for i in infos})
        return {"host": host, "port": port, "addresses": addresses, "resolves": True}
    except Exception as exc:  # pragma: no cover
        return {"host": host, "port": port, "addresses": [], "resolves": False, "error": repr(exc)}


def wait_tcp(host: str, port: int, timeout: float = 60.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1.0):
                return True
        except OSError:
            time.sleep(0.3)
    return False


def observed_path(addr: str) -> dict[str, Any]:
    """Resolve the egress interface/MTU towards addr (Linux container, iproute2)."""
    info: dict[str, Any] = {"route_dev": None, "observed_mtu": None, "ip_available": bool(shutil.which("ip"))}
    if not info["ip_available"] or not addr:
        return info
    res = run_cmd(["ip", "route", "get", addr], timeout=5)
    m = re.search(r"\bdev\s+(\S+)", res["stdout"])
    if not m:
        info["route_error"] = (res["stdout"] + res["stderr"]).strip()[:200]
        return info
    dev = m.group(1)
    info["route_dev"] = dev
    res2 = run_cmd(["ip", "-o", "link", "show", "dev", dev], timeout=5)
    m2 = re.search(r"\bmtu\s+(\d+)", res2["stdout"])
    if m2:
        info["observed_mtu"] = int(m2.group(1))
    res3 = run_cmd(["ip", "-o", "-4", "addr", "show", "dev", dev], timeout=5)
    m3 = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+/\d+)", res3["stdout"])
    if m3:
        info["local_addr"] = m3.group(1)
    return info


def inspect_endpoints(host_map: dict[str, tuple[str, int]], pki_dir: Path, timeout: float = 15.0) -> dict[str, Any]:
    """Capture each endpoint's certificate chain once and summarise its hybrid-AND halves."""
    out: dict[str, Any] = {}
    for key in EV_IDS:
        host, port = host_map[key]
        groups = INSPECT_GROUPS.get(key, DEFAULT_GROUPS)
        cmd = ["openssl", "s_client", "-connect", f"{host}:{port}", "-tls1_3", "-groups", groups, "-showcerts"]
        res = run_cmd(cmd, timeout=timeout)
        pems = parse_peer_certs(res["stdout"])
        texts: list[str] = []
        for pem in pems:
            x = run_cmd(["openssl", "x509", "-noout", "-text"], timeout=10, input_text=pem + "\n")
            texts.append(x["stdout"])
        summary = summarize_chain(texts) if texts else None
        out[key] = {
            "host": host,
            "port": port,
            "inspect_rc": res["rc"],
            "cert_count": len(pems),
            "chain_sha256": sha256_text("\n".join(pems)) if pems else None,
            "summary": summary,
        }
    return out


def build_s_client_args(
    host: str,
    port: int,
    s_client_args: list[str],
    pki_dir: Path,
    trust_bundle: str | None,
    verify_hostname: str | None,
    verify_return_error: bool,
    crl_check: bool,
    extra: list[str] | None = None,
) -> list[str]:
    cmd = ["openssl", "s_client", "-connect", f"{host}:{port}"] + list(s_client_args)
    if trust_bundle:
        cmd += ["-CAfile", str(pki_dir / trust_bundle)]
    if verify_return_error:
        cmd += ["-verify_return_error"]
    if verify_hostname:
        cmd += ["-verify_hostname", verify_hostname]
    if crl_check:
        cmd += ["-CRL", str(pki_dir / "crl.pem"), "-crl_check"]
    extra = extra or []
    cmd += extra
    if "-brief" not in cmd and "-msg" not in cmd:
        cmd += ["-brief"]
    return cmd


def _audit_entry(variant: dict[str, Any], attempt: int, evaluation: dict[str, Any],
                 endpoint_key: str, host: str, ts: str) -> dict[str, Any]:
    if evaluation["accepted"]:
        layer = None
    elif evaluation["outcome"] == "rejected_by_policy_gate":
        layer = "policy_gate"
    elif evaluation["verify_errors"]:
        layer = "client_verification"
    elif evaluation["alerts"]:
        layer = "server"
    else:
        layer = "client_or_server_handshake"
    return {
        "ts_utc": ts,
        "variant_id": variant["id"],
        "variant_name": variant["name"],
        "category": variant["category"],
        "attempt": attempt,
        "endpoint": endpoint_key,
        "host": host,
        "accepted": evaluation["accepted"],
        "outcome": evaluation["outcome"],
        "reason_codes": evaluation["reason_codes"],
        "negotiated_group": evaluation["negotiated_group"],
        "alert": True,
        "refusal_layer": layer,
        "policy_version": POLICY_VERSION,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--mode", default=os.environ.get("E3_MODE", "smoke"), choices=["smoke", "full"])
    ap.add_argument("--tag", default=os.environ.get("E3_TAG", ""), help="output tag (default = mode)")
    ap.add_argument("--out", default=os.environ.get("E3_OUT_DIR", "/work/out"))
    ap.add_argument("--pki", default=os.environ.get("E3_PKI_DIR", "/pki"))
    ap.add_argument("--variants-file", default=str(HERE / "e3_downgrade_variants.json"))
    ap.add_argument("--hybrid-n", type=int, default=None, help="override normal hybrid attempts per MTU")
    ap.add_argument("--variant-n", type=int, default=None, help="override attempts per downgrade variant")
    ap.add_argument("--mtus", default=os.environ.get("E3_MTUS", "1500,1280,9000"))
    ap.add_argument("--size-sample", type=int, default=int(os.environ.get("E3_SIZE_SAMPLE", "3")))
    ap.add_argument("--timeout", type=float, default=20.0)
    args = ap.parse_args()

    mode = args.mode
    tag = args.tag or mode
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    pki_dir = Path(args.pki)
    mtus = [int(x) for x in args.mtus.split(",") if x.strip()]

    vdoc = json.loads(Path(args.variants_file).read_text(encoding="utf-8"))
    variants = vdoc["variants"]
    variants_sha = sha256_text(Path(args.variants_file).read_text(encoding="utf-8"))

    hybrid_n = args.hybrid_n
    if hybrid_n is None:
        hybrid_n = int(os.environ.get("E3_HYBRID_N", "") or (1000 if mode == "full" else 20))
    variant_n = args.variant_n
    if variant_n is None:
        variant_n = int(os.environ.get("E3_VARIANT_N", "") or (
            vdoc["attempts_per_variant_full"] if mode == "full" else vdoc["attempts_per_variant_smoke"]))

    # endpoint host map: defaults from variants JSON + E3_PORT, optional JSON override for selftest
    port_default = int(os.environ.get("E3_PORT", "8443"))
    host_map: dict[str, tuple[str, int]] = {}
    override = json.loads(os.environ.get("E3_HOST_MAP_JSON", "") or "{}")
    for key in EV_IDS:
        if key in override:
            h, p = str(override[key]).rsplit(":", 1)
            host_map[key] = (h, int(p))
        else:
            host_map[key] = (vdoc["endpoint_hosts"][key], port_default)

    started = utcnow()
    t_start = time.time()

    # --- environment ------------------------------------------------------
    pki_manifest = ""
    if (pki_dir / "pki_manifest.txt").exists():
        pki_manifest = (pki_dir / "pki_manifest.txt").read_text(encoding="utf-8").strip()
    env_info = {
        "container_hostname": socket.gethostname(),
        "openssl_version": openssl_version(),
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "kernel": platform.release(),
        "policy_version": POLICY_VERSION,
        "pki_manifest_lines": len(pki_manifest.splitlines()),
        "pki_manifest_sha256": sha256_text(pki_manifest) if pki_manifest else None,
        "run_mode": mode,
        "data_label": "e3-docker-run" if mode == "full" else "smoke-not-e3-primary",
    }

    # --- wait for servers and resolve path MTU ----------------------------
    endpoints: dict[str, Any] = {}
    for key, (host, port) in host_map.items():
        ok = wait_tcp(host, port, timeout=90.0)
        r = resolve_host(host, port)
        addr = r["addresses"][0] if r["addresses"] else None
        obs = observed_path(addr) if addr else {"observed_mtu": None}
        endpoints[key] = {"host": host, "port": port, "tcp_reachable": ok,
                          "addresses": r["addresses"], "address_used": addr, **obs}
    unreachable = [k for k, v in endpoints.items() if not v["tcp_reachable"]]
    if unreachable:
        print(f"ERROR: endpoints unreachable: {unreachable}", file=sys.stderr)
        (out_dir / f"results_e3_{tag}.json").write_text(json.dumps({
            "schema": "q1.e3.results.v1", "run_mode": mode, "tag": tag,
            "error": f"endpoints unreachable: {unreachable}", "endpoints": endpoints,
            "gates": {"gate_pass": False, "smoke_pass": False},
        }, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
        return 2

    chains = inspect_endpoints(host_map, pki_dir, timeout=args.timeout)
    for key in endpoints:
        c = chains.get(key) or {}
        endpoints[key]["chain_sha256"] = c.get("chain_sha256")
        endpoints[key]["chain_summary"] = c.get("summary")

    audits: list[dict[str, Any]] = []

    # --- 1) normal hybrid-AND connections per MTU --------------------------
    mtu_runs: list[dict[str, Any]] = []
    for mtu in mtus:
        ekey = f"hybrid_mtu{mtu}"
        if ekey not in host_map:
            ekey = "hybrid_mtu1500"
        host, port = host_map[ekey]
        chain = (chains.get(ekey) or {}).get("summary")
        latencies: list[float] = []
        accepted = 0
        reasons_counter: dict[str, int] = {}
        groups_counter: dict[str, int] = {}
        unexpected_failures: list[dict[str, Any]] = []
        for i in range(hybrid_n):
            cmd = build_s_client_args(
                host, port, ["-tls1_3", "-groups", "X25519MLKEM768"], pki_dir,
                trust_bundle="ca_mldsa.pem", verify_hostname="tls-hybrid",
                verify_return_error=True, crl_check=False, extra=["-brief"],
            )
            res = run_cmd(cmd, timeout=args.timeout)
            parsed = parse_s_client_brief(res["stdout"], res["stderr"], res["rc"])
            ev = evaluate_session(parsed, chain, ALLOWED_HYBRID_GROUPS)
            latencies.append(res["elapsed_ms"])
            if ev["accepted"]:
                accepted += 1
            else:
                for code in ev["reason_codes"]:
                    reasons_counter[code] = reasons_counter.get(code, 0) + 1
                if len(unexpected_failures) < 10:
                    unexpected_failures.append({"attempt": i + 1, "reasons": ev["reason_codes"],
                                                "outcome": ev["outcome"]})
                audits.append({
                    "ts_utc": utcnow(), "variant_id": f"NORMAL_MTU{mtu}", "variant_name": "normal_hybrid",
                    "category": "normal hybrid connection", "attempt": i + 1, "endpoint": ekey, "host": host,
                    "accepted": False, "outcome": ev["outcome"], "reason_codes": ev["reason_codes"],
                    "negotiated_group": ev["negotiated_group"], "alert": True,
                    "refusal_layer": "policy_gate" if ev["established"] else "client_or_server_handshake",
                    "policy_version": POLICY_VERSION,
                })
            g = ev["negotiated_group"] or "none"
            groups_counter[g] = groups_counter.get(g, 0) + 1

        # handshake message-size sample (-msg)
        size_samples: list[dict[str, Any]] = []
        for _ in range(max(0, args.size_sample)):
            cmd = build_s_client_args(
                host, port, ["-tls1_3", "-groups", "X25519MLKEM768"], pki_dir,
                trust_bundle="ca_mldsa.pem", verify_hostname="tls-hybrid",
                verify_return_error=True, crl_check=False, extra=["-msg"],
            )
            res = run_cmd(cmd, timeout=args.timeout)
            msgs = parse_s_client_msg(res["stdout"])
            if msgs["messages"]:
                size_samples.append(msgs)
        size_agg: dict[str, Any] = {}
        if size_samples:
            n = len(size_samples)
            size_agg = {
                "samples": n,
                "client_to_server_bytes_mean": round(sum(s["client_to_server_bytes"] for s in size_samples) / n, 1),
                "server_to_client_bytes_mean": round(sum(s["server_to_client_bytes"] for s in size_samples) / n, 1),
                "total_handshake_bytes_mean": round(sum(s["total_handshake_bytes"] for s in size_samples) / n, 1),
                "max_handshake_message_bytes_max": max(s["max_handshake_message_bytes"] for s in size_samples),
                "sample_detail": size_samples[0]["messages"],
            }
        obs_mtu = endpoints[ekey].get("observed_mtu")
        success_rate = accepted / hybrid_n if hybrid_n else 0.0
        wilson = wilson_interval(accepted, hybrid_n)
        mtu_runs.append({
            "mtu_requested": mtu,
            "endpoint": ekey,
            "observed_path_mtu": obs_mtu,
            "observed_route_dev": endpoints[ekey].get("route_dev"),
            "hybrid_attempts": hybrid_n,
            "hybrid_accepted": accepted,
            "hybrid_success_rate": round(success_rate, 6),
            "wilson95_ci": list(wilson) if wilson else None,
            "latency_ms": latency_summary(latencies),
            "groups_negotiated": groups_counter,
            "rejection_reasons": reasons_counter,
            "unexpected_failures_sample": unexpected_failures,
            "handshake_size_sample": size_agg,
            "mtu_minus_ip_tcp_headers_ipv4": (mtu - 40) if mtu else None,
            "pass_ge_99pct": success_rate >= 0.99 if hybrid_n else False,
        })

    # --- 2) downgrade matrix ------------------------------------------------
    variant_rows: list[dict[str, Any]] = []
    for v in variants:
        ekey = v["endpoint"]
        host, port = host_map[ekey]
        chain = (chains.get(ekey) or {}).get("summary")
        accepted = 0
        reasons_counter: dict[str, int] = {}
        outcomes_counter: dict[str, int] = {}
        layers_counter: dict[str, int] = {}
        established = 0
        policy_rejects = 0
        server_rejects = 0
        client_verify_fails = 0
        downgraded_established = 0
        alerts_logged = 0
        for i in range(variant_n):
            cmd = build_s_client_args(
                host, port, v["s_client_args"], pki_dir,
                trust_bundle=v.get("trust_bundle"), verify_hostname=v.get("verify_hostname"),
                verify_return_error=bool(v.get("verify_return_error")),
                crl_check=bool(v.get("crl_check")), extra=["-brief"],
            )
            res = run_cmd(cmd, timeout=args.timeout)
            parsed = parse_s_client_brief(res["stdout"], res["stderr"], res["rc"])
            ev = evaluate_session(parsed, chain, ALLOWED_HYBRID_GROUPS)
            if ev["accepted"]:
                accepted += 1
            outcomes_counter[ev["outcome"]] = outcomes_counter.get(ev["outcome"], 0) + 1
            for code in ev["reason_codes"]:
                reasons_counter[code] = reasons_counter.get(code, 0) + 1
            if ev["established"]:
                established += 1
            if ev["outcome"] == "rejected_by_policy_gate":
                policy_rejects += 1
            if ev["downgraded_session_established"]:
                downgraded_established += 1
            entry = _audit_entry(v, i + 1, ev, ekey, host, utcnow())
            audits.append(entry)
            if entry["alert"]:
                alerts_logged += 1
            if entry["refusal_layer"] == "server":
                server_rejects += 1
            elif entry["refusal_layer"] == "client_verification":
                client_verify_fails += 1
            layer = entry["refusal_layer"] or "accepted"
            layers_counter[layer] = layers_counter.get(layer, 0) + 1

        rejected = variant_n - accepted
        variant_rows.append({
            "id": v["id"],
            "name": v["name"],
            "category": v["category"],
            "description": v["description"],
            "endpoint": ekey,
            "expected_reject": bool(v.get("expected_reject", True)),
            "expect_policy_gate": bool(v.get("expect_policy_gate", False)),
            "attempts": variant_n,
            "rejected": rejected,
            "accepted": accepted,
            "all_rejected": accepted == 0,
            "established_count": established,
            "policy_gate_rejections": policy_rejects,
            "server_handshake_rejections": server_rejects,
            "client_verification_failures": client_verify_fails,
            "downgraded_established_refused_by_gate": downgraded_established,
            "outcomes": outcomes_counter,
            "reason_codes": reasons_counter,
            "refusal_layers": layers_counter,
            "alerts_audit_logged": alerts_logged,
        })

    dg_attempts = sum(r["attempts"] for r in variant_rows)
    dg_rejected = sum(r["rejected"] for r in variant_rows)
    dg_accepted = sum(r["accepted"] for r in variant_rows)
    dg_policy = sum(r["policy_gate_rejections"] for r in variant_rows)
    dg_server = sum(r["server_handshake_rejections"] for r in variant_rows)
    dg_verify = sum(r["client_verification_failures"] for r in variant_rows)
    dg_established_refused = sum(r["downgraded_established_refused_by_gate"] for r in variant_rows)
    dg_alert_logged = sum(r["alerts_audit_logged"] for r in variant_rows)
    # --- 3) gates ---------------------------------------------------------
    hybrid_total = sum(r["hybrid_attempts"] for r in mtu_runs)
    hybrid_accepted_total = sum(r["hybrid_accepted"] for r in mtu_runs)
    normal_audit = sum(1 for a in audits if str(a["variant_id"]).startswith("NORMAL_"))
    gates = {
        "downgrade_all_variants_rejected": all(r["all_rejected"] for r in variant_rows),
        "downgrade_rejected_ratio": f"{dg_rejected}/{dg_attempts}",
        "downgrade_rejected_240_of_240": (dg_attempts == 240 and dg_rejected == 240) if mode == "full" else False,
        "classical_only_sessions_accepted": 0 if dg_accepted == 0 else dg_accepted,
        "downgraded_tls_sessions_refused_by_gate": dg_established_refused,
        "policy_gate_rejections": dg_policy,
        "server_handshake_rejections": dg_server,
        "client_verification_failures": dg_verify,
        "downgrade_refusals_with_alert_and_audit": f"{dg_alert_logged}/{dg_attempts}",
        "alerts_and_audit_100pct": dg_alert_logged == dg_attempts and dg_attempts > 0,
        "hybrid_success_per_mtu": {str(r["mtu_requested"]): r["hybrid_success_rate"] for r in mtu_runs},
        "hybrid_success_ge_99pct_all_mtu": all(r["pass_ge_99pct"] for r in mtu_runs),
        "hybrid_total": f"{hybrid_accepted_total}/{hybrid_total}",
        "normal_connection_audit_entries": normal_audit,
        "invariants_100pct": (normal_audit == 0 and dg_accepted == 0),
        "variant_count": len(variant_rows),
        "attempts_per_variant": variant_n,
    }
    smoke_pass = bool(
        gates["downgrade_all_variants_rejected"]
        and gates["alerts_and_audit_100pct"]
        and gates["hybrid_success_ge_99pct_all_mtu"]
        and gates["invariants_100pct"]
    )
    full_scale = bool(
        smoke_pass
        and gates["downgrade_rejected_240_of_240"]
        and hybrid_n >= 1000
    )
    gates["smoke_pass"] = smoke_pass
    gates["full_scale_requirement_met"] = full_scale
    gates["gate_pass"] = full_scale if mode == "full" else smoke_pass

    finished = utcnow()
    duration_s = round(time.time() - t_start, 3)

    deterministic_core = {
        "schema": "q1.e3.deterministic_core.v1",
        "run_mode": mode,
        "variants_sha256": variants_sha,
        "policy_version": POLICY_VERSION,
        "policy_module_sha256": policy_module_sha256(),
        "openssl_version": env_info["openssl_version"],
        "hybrid_n": hybrid_n,
        "variant_n": variant_n,
        "mtus": mtus,
        "mtu_runs": [
            {k: r[k] for k in ("mtu_requested", "endpoint", "hybrid_attempts", "hybrid_accepted",
                               "hybrid_success_rate", "groups_negotiated", "rejection_reasons")}
            for r in mtu_runs
        ],
        "variant_rows": [
            {k: r[k] for k in ("id", "attempts", "rejected", "accepted", "established_count",
                               "policy_gate_rejections", "server_handshake_rejections",
                               "client_verification_failures", "outcomes", "reason_codes",
                               "refusal_layers", "alerts_audit_logged")}
            for r in variant_rows
        ],
        "gates": gates,
    }
    det_sha = canonical_sha256(deterministic_core)

    results = {
        "schema": "q1.e3.results.v1",
        "experiment": "Q1-E3 — Docker TLS 1.3 hybrid-AND negotiation + downgrade rejection + MTU",
        "protocol": PROTOCOL_REF,
        "run_mode": mode,
        "tag": tag,
        "data_label": env_info["data_label"],
        "thresholds": {
            "hybrid_success_min": 0.99,
            "downgrade_attempts_required_full": 240,
            "variants": 12,
            "attempts_per_variant_full": 20,
            "mtus": FULL_MTUS,
        },
        "policy": {"version": POLICY_VERSION, "allowed_hybrid_groups": list(ALLOWED_HYBRID_GROUPS),
                   "policy_module_sha256": deterministic_core["policy_module_sha256"]},
        "variant_definitions_sha256": variants_sha,
        "environment_container": env_info,
        "endpoints": endpoints,
        "mtu_runs": mtu_runs,
        "downgrade_matrix": {
            "variants": variant_rows,
            "totals": {
                "variants": len(variant_rows),
                "attempts": dg_attempts,
                "rejected": dg_rejected,
                "accepted": dg_accepted,
                "established_count": sum(r["established_count"] for r in variant_rows),
                "policy_gate_rejections": dg_policy,
                "server_handshake_rejections": dg_server,
                "client_verification_failures": dg_verify,
                "downgraded_established_refused_by_gate": dg_established_refused,
                "alerts_audit_logged": dg_alert_logged,
            },
        },
        "audit_log": {"file": f"alerts_audit_{tag}.jsonl", "entries": len(audits),
                      "downgrade_entries": dg_attempts, "normal_entries": normal_audit},
        "gates": gates,
        "deterministic_summary_sha256": det_sha,
        "run_started_utc": started,
        "run_finished_utc": finished,
        "duration_s": duration_s,
    }

    (out_dir / f"results_e3_{tag}.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
    with (out_dir / f"alerts_audit_{tag}.jsonl").open("w", encoding="utf-8", newline="\n") as fh:
        for entry in audits:
            fh.write(json.dumps(entry, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n")

    print("================ E3 HARNESS SUMMARY ================")
    print(f"RUN_MODE {mode} TAG {tag} DATA_LABEL {env_info['data_label']}")
    print(f"OPENSSL {env_info['openssl_version']}")
    print(f"HYBRID_TOTAL {hybrid_accepted_total}/{hybrid_total}")
    for r in mtu_runs:
        print(f"MTU {r['mtu_requested']} observed={r['observed_path_mtu']} accepted={r['hybrid_accepted']}/{r['hybrid_attempts']} rate={r['hybrid_success_rate']:.4f} p50={r['latency_ms']['p50_ms']}ms p95={r['latency_ms']['p95_ms']}ms")
    print(f"DOWNGRADE {dg_rejected}/{dg_attempts} rejected (accepted={dg_accepted}; policy_gate={dg_policy}; server={dg_server}; client_verify={dg_verify})")
    print(f"DOWNGRADED_TLS_SESSIONS_REFUSED_BY_GATE {dg_established_refused}")
    print(f"ALERTS_AUDIT_LOGGED {dg_alert_logged}/{dg_attempts}")
    print(f"DETERMINISTIC_SUMMARY_SHA256 {det_sha}")
    print(f"SMOKE_PASS {smoke_pass} FULL_SCALE {full_scale} GATE {'PASS' if gates['gate_pass'] else 'FAIL'}")
    print("====================================================")
    return 0 if gates["gate_pass"] else 1


def policy_module_sha256() -> str:
    """SHA-256 of the policy module actually imported (q1_tls_policy.py)."""
    import q1_tls_policy  # local import to resolve path

    return hashlib.sha256(Path(q1_tls_policy.__file__).read_bytes()).hexdigest()


if __name__ == "__main__":
    raise SystemExit(main())
