#!/usr/bin/env python3
"""E4-P2 supplementary cross-check — independent OpenSSL CLI oracle.

The protocol's oracle re-derives the rule set with the same `cryptography`
library the scanner uses.  To rule out a shared-parser blind spot, this script
re-derives key algorithm/size/curve and the signature hash with the OpenSSL
CLI (`openssl x509 -noout -text`, OpenSSL 3.x) for every certificate and
compares the resulting rule set with `scanner._scan_cert`.

Rules mirrored (same definitions as the protocol):
  QMIG-R01 RSA public key, 2048 bit
  QMIG-R02 EC public key on P-256 / prime256v1
  QMIG-R04 certificate signature hash SHA-1
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import re
import subprocess
import sys
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
sys.path.insert(0, str(REPO_ROOT / "poc" / "src"))
import scanner  # noqa: E402

CERT_RULES = ("QMIG-R01", "QMIG-R02", "QMIG-R04")

RE_SIGALG = re.compile(r"^\s*Signature Algorithm:\s*(\S+)", re.M)
RE_PUBALG = re.compile(r"^\s*Public Key Algorithm:\s*(\S+)", re.M)
RE_KEYBITS = re.compile(r"^\s*Public-Key:\s*\((\d+) bit\)", re.M)
RE_ASN1OID = re.compile(r"^\s*ASN1 OID:\s*(\S+)", re.M)
RE_NISTCURVE = re.compile(r"^\s*NIST CURVE:\s*(\S+)", re.M)


def openssl_profile(path: Path) -> dict:
    """Run `openssl x509 -noout -text` and extract the fields the rules depend on."""
    proc = subprocess.run(
        ["openssl", "x509", "-in", str(path), "-noout", "-text"],
        capture_output=True, timeout=30,
    )
    stderr = proc.stderr.decode("utf-8", errors="replace")
    if proc.returncode != 0:
        return {"ok": False, "error": stderr.strip().splitlines()[-1][:200] if stderr.strip() else f"rc={proc.returncode}"}
    txt = proc.stdout.decode("utf-8", errors="replace")
    sig_algs = RE_SIGALG.findall(txt)
    pub_alg = (RE_PUBALG.search(txt) or [None, None])[1]
    key_bits = RE_KEYBITS.search(txt)
    asn1_oid = RE_ASN1OID.search(txt)
    nist = RE_NISTCURVE.search(txt)
    # `openssl x509 -text` prints two "Signature Algorithm" lines: the TBS field
    # (inside Data:) first, then the outer Certificate.signatureAlgorithm right
    # before "Signature Value:".  The outer one is the certificate signature (QMIG-R04).
    sig_alg = sig_algs[-1] if sig_algs else None
    tbs_sig_alg = sig_algs[0] if sig_algs else None
    rules: set[str] = set()
    key_desc = None
    if pub_alg == "rsaEncryption" and key_bits:
        bits = int(key_bits.group(1))
        key_desc = f"RSA-{bits}"
        if bits == 2048:
            rules.add("QMIG-R01")
    elif pub_alg in ("id-ecPublicKey", "ecPublicKey"):
        curve = nist.group(1) if nist else (asn1_oid.group(1) if asn1_oid else None)
        oid = asn1_oid.group(1) if asn1_oid else None
        key_desc = f"EC-{curve}"
        if curve in ("P-256", "prime256v1") or oid == "prime256v1":
            rules.add("QMIG-R02")
        elif curve is None:
            return {"ok": False, "error": "EC curve not reported by openssl"}
    elif pub_alg:
        key_desc = pub_alg
    if sig_alg and "sha1" in sig_alg.lower():
        rules.add("QMIG-R04")
    return {
        "ok": True,
        "signature_algorithm": sig_alg,
        "tbs_signature_algorithm": tbs_sig_alg,
        "tbs_signature_algorithm_consistent": len(set(sig_algs)) <= 1,
        "public_key_algorithm": pub_alg,
        "key": key_desc,
        "rules": sorted(rules),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--examples", type=int, default=25)
    args = ap.parse_args()

    text = args.csv.read_bytes().decode("utf-8-sig")
    reader = csv.reader(io.StringIO(text, newline=""))
    next(reader)
    rows = [(r[0].strip(), r[1]) for r in reader if len(r) == 2]

    tmp = tempfile.TemporaryDirectory(prefix="e4p2_openssl_")
    tmpdir = Path(tmp.name)
    paths: list[Path] = []
    for idx, (_fp, pem) in enumerate(rows):
        p = tmpdir / f"cert_{idx:05d}.pem"
        p.write_text(pem + "\n", encoding="ascii")
        paths.append(p)

    # OpenSSL (parallel subprocesses) — wall time measured, not summed CPU time.
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        openssl_res = list(ex.map(openssl_profile, paths))
    t_openssl = time.perf_counter() - t0

    # Scanner path (same call as run_p2_certs.py).
    t0 = time.perf_counter()
    scanner_sets: list[set[str]] = []
    scanner_err_rows: list[int] = []
    for idx, p in enumerate(paths):
        try:
            pairs = scanner._scan_cert(f"certs/cert_{idx:05d}.pem", p)
            scanner_sets.append({rule.rule_id for rule, _ in pairs})
        except Exception:  # noqa: BLE001
            scanner_err_rows.append(idx)
            scanner_sets.append(set())
    t_scanner = time.perf_counter() - t0

    n = len(rows)
    oracle_sets = [set(r["rules"]) if r.get("ok") else None for r in openssl_res]
    ossl_fail = [i for i, r in enumerate(openssl_res) if not r.get("ok")]

    per_rule = {}
    for rid in CERT_RULES:
        tp = fp = fn = tn = 0
        for i in range(n):
            if oracle_sets[i] is None:
                continue  # openssl cannot judge this cert -> excluded from rule cells
            in_s, in_o = rid in scanner_sets[i], rid in oracle_sets[i]
            if in_s and in_o:
                tp += 1
            elif in_s and not in_o:
                fp += 1
            elif in_o and not in_s:
                fn += 1
            else:
                tn += 1
        per_rule[rid] = {
            "scanner_hits": tp + fp, "openssl_hits": tp + fn,
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(tp / (tp + fp), 6) if (tp + fp) else None,
            "recall": round(tp / (tp + fn), 6) if (tp + fn) else None,
        }

    comparable = [i for i in range(n) if oracle_sets[i] is not None]
    mismatches = []
    for i in comparable:
        if scanner_sets[i] != oracle_sets[i]:
            mismatches.append({
                "row": i, "fingerprint": rows[i][0], "openssl": openssl_res[i],
                "scanner": sorted(scanner_sets[i]),
                "missed_by_scanner": sorted(oracle_sets[i] - scanner_sets[i]),
                "extra_in_scanner": sorted(scanner_sets[i] - oracle_sets[i]),
            })

    # Certs the scanner errored on, but OpenSSL can still profile (scanner recall loss).
    scanner_err_but_openssl_ok = [
        {
            "row": i, "fingerprint": rows[i][0],
            "openssl_key": openssl_res[i].get("key"),
            "openssl_sigalg": openssl_res[i].get("signature_algorithm"),
            "openssl_rules": openssl_res[i].get("rules"),
        }
        for i in scanner_err_rows if openssl_res[i].get("ok")
    ]

    op = Counter(r.get("key") for r in openssl_res if r.get("ok"))
    osig = Counter(r.get("signature_algorithm") for r in openssl_res if r.get("ok"))

    results = {
        "experiment": "E4-P2 (supplementary cross-check)",
        "oracle": "OpenSSL CLI `openssl x509 -noout -text` (OpenSSL " + subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.strip() + ")",
        "executed_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "N": n,
        "openssl_parsed": n - len(ossl_fail),
        "openssl_parse_failed": len(ossl_fail),
        "openssl_parse_failed_rows": [
            {"row": i, "fingerprint": rows[i][0], "error": openssl_res[i].get("error")} for i in ossl_fail[: args.examples]
        ],
        "scanner_errors": len(scanner_err_rows),
        "scanner_errors_with_openssl_profile": scanner_err_but_openssl_ok[: args.examples],
        "tbs_signature_disagreements": sum(1 for r in openssl_res if r.get("ok") and not r.get("tbs_signature_algorithm_consistent")),
        "tbs_signature_disagreement_examples": [
            {"row": i, "fingerprint": rows[i][0],
             "tbs_signature_algorithm": openssl_res[i].get("tbs_signature_algorithm"),
             "outer_signature_algorithm": openssl_res[i].get("signature_algorithm")}
            for i in range(n) if openssl_res[i].get("ok") and not openssl_res[i].get("tbs_signature_algorithm_consistent")
        ][: args.examples],
        "comparison": {
            "comparable_certs": len(comparable),
            "exact_match": len(comparable) - len(mismatches),
            "exact_match_pct": round(100.0 * (len(comparable) - len(mismatches)) / len(comparable), 4) if comparable else None,
            "mismatch_count": len(mismatches),
            "mismatch_examples": mismatches[: args.examples],
            "mismatch_types": dict(Counter(
                (",".join(m["missed_by_scanner"]) or "-") + " / " + (",".join(m["extra_in_scanner"]) or "-")
                for m in mismatches
            )),
        },
        "per_rule_confusion": per_rule,
        "openssl_distribution": {
            "key_parameter": dict(op.most_common()),
            "signature_algorithm": dict(osig.most_common()),
        },
        "timing": {
            "openssl_wall_s": round(t_openssl, 3),
            "openssl_workers": args.workers,
            "openssl_throughput_certs_per_s": round(n / t_openssl, 2) if t_openssl else None,
            "scanner_scan_s": round(t_scanner, 4),
        },
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.cleanup()
    print(json.dumps({
        "N": n,
        "openssl_parsed": results["openssl_parsed"],
        "openssl_parse_failed": results["openssl_parse_failed"],
        "scanner_errors": len(scanner_err_rows),
        "comparable": len(comparable),
        "exact_match_pct": results["comparison"]["exact_match_pct"],
        "mismatches": len(mismatches),
        "mismatch_types": results["comparison"]["mismatch_types"],
        "per_rule": per_rule,
        "openssl_wall_s": results["timing"]["openssl_wall_s"],
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
