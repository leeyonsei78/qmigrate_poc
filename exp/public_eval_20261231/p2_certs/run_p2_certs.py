#!/usr/bin/env python3
"""E4-P2 — Public certificate corpus measurement for Q-Migrate's certificate scan path.

Protocol (pre-registered 2026-12-31, documents/qmigrate_public_eval_protocol_20261231.md, E4-P2):
  * Data: Mozilla CCADB "AllCertificatePEMsCSVFormat?NotBeforeDecade=2010" (public, CDLA-2.0 Permissive).
  * For every certificate, run the production scanner path ``scanner._scan_cert(rel, path)``.
  * Independent oracle: re-derive the expected rule set directly from the X.509 structure
    (public-key type/size/curve, signature hash) and build a confusion matrix against the scanner.
  * Report distributions (key algorithm/size, signature hash), per-rule hits, agreement rate,
    throughput.

Usage:
  python3 run_p2_certs.py --csv /path/to/AllCertificatePEMsReport.csv --out results.json
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import platform
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

import cryptography
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, rsa
from cryptography.hazmat.primitives.serialization import Encoding

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
sys.path.insert(0, str(REPO_ROOT / "poc" / "src"))
import scanner  # noqa: E402

CERT_RULES = ("QMIG-R01", "QMIG-R02", "QMIG-R04")


def _sig_hash_name(cert: x509.Certificate) -> str:
    try:
        h = cert.signature_hash_algorithm
        return h.name if h is not None else "none"
    except Exception:  # noqa: BLE001 — e.g. Ed25519 has no separate hash
        return "none"


def _key_profile(pub) -> tuple[str, str]:
    """(key algorithm, key parameter label) of a public key."""
    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA", f"RSA-{pub.key_size}"
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return "EC", f"EC-{pub.curve.name}"
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", "Ed25519"
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", "Ed448"
    if isinstance(pub, dsa.DSAPublicKey):
        return "DSA", f"DSA-{pub.key_size}"
    return type(pub).__name__, type(pub).__name__


def oracle_expected(cert: x509.Certificate) -> set[str]:
    """Expected rule set, derived independently from X.509 fields (protocol §E4-P2).

    QMIG-R01: RSA public key with key_size == 2048
    QMIG-R02: EC public key on secp256r1 (P-256)
    QMIG-R04: certificate signature hash is SHA-1
    """
    pub = cert.public_key()
    expected: set[str] = set()
    if isinstance(pub, rsa.RSAPublicKey) and pub.key_size == 2048:
        expected.add("QMIG-R01")
    elif isinstance(pub, ec.EllipticCurvePublicKey) and pub.curve.name == "secp256r1":
        expected.add("QMIG-R02")
    if _sig_hash_name(cert) == "sha1":
        expected.add("QMIG-R04")
    return expected


def load_rows(csv_path: Path) -> tuple[list[tuple[str, str]], dict]:
    raw = csv_path.read_bytes()
    sha256 = hashlib.sha256(raw).hexdigest()
    text = raw.decode("utf-8-sig")
    reader = csv.reader(io.StringIO(text, newline=""))
    header = next(reader)
    rows: list[tuple[str, str]] = []
    malformed = 0
    for row in reader:
        if len(row) != 2:
            malformed += 1
            continue
        rows.append((row[0].strip(), row[1]))
    meta = {
        "csv_path": str(csv_path),
        "csv_bytes": len(raw),
        "csv_sha256": sha256,
        "csv_header": header,
        "rows_parsed": len(rows),
        "malformed_rows": malformed,
    }
    return rows, meta


def pct(num: int, den: int) -> float | None:
    return round(100.0 * num / den, 4) if den else None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--limit", type=int, default=0, help="0 = all rows")
    ap.add_argument("--examples", type=int, default=25)
    args = ap.parse_args()

    rows, csv_meta = load_rows(args.csv)
    if args.limit:
        rows = rows[: args.limit]

    # ---- 1) Materialise PEMs to a temp directory (as files on disk, like a cert store) ----
    tmp = tempfile.TemporaryDirectory(prefix="e4p2_certs_")
    tmpdir = Path(tmp.name)
    paths: list[Path] = []
    fp_mismatch_rows: list[dict] = []
    unparsed_rows: list[dict] = []
    fp_verified = 0
    t0 = time.perf_counter()
    for idx, (fp_col, pem) in enumerate(rows):
        rel = f"certs/cert_{idx:05d}.pem"
        p = tmpdir / f"cert_{idx:05d}.pem"
        p.write_text(pem, encoding="ascii")
        paths.append(p)
        try:
            der = x509.load_pem_x509_certificate(pem.encode("ascii")).public_bytes(Encoding.DER)
        except Exception as e:  # noqa: BLE001 — malformed / out-of-range X.509 time etc.
            unparsed_rows.append({"row": idx, "fingerprint": fp_col, "error": f"{type(e).__name__}: {e}"})
            continue
        fp_calc = hashlib.sha256(der).hexdigest().upper()
        if fp_calc != fp_col.upper():
            fp_mismatch_rows.append({"row": idx, "csv_fingerprint": fp_col, "pem_sha256": fp_calc})
        else:
            fp_verified += 1
    t_materialise = time.perf_counter() - t0

    # ---- 2) Production scanner path: scanner._scan_cert(rel, path) ----
    scanner_hits: list[set[str]] = []
    scanner_errors: list[dict] = []
    t0 = time.perf_counter()
    for idx, p in enumerate(paths):
        rel = f"certs/cert_{idx:05d}.pem"
        try:
            pairs = scanner._scan_cert(rel, p)
            scanner_hits.append({rule.rule_id for rule, _ in pairs})
        except Exception as e:  # noqa: BLE001
            scanner_errors.append({"row": idx, "error": f"{type(e).__name__}: {e}"})
            scanner_hits.append(set())
    t_scan = time.perf_counter() - t0

    # ---- 3) Independent oracle + distributions ----
    oracle_hits: list[set[str]] = []
    oracle_errors: list[dict] = []
    key_alg = Counter()
    key_param = Counter()
    sig_hash = Counter()
    sig_oid = Counter()
    combo = Counter()
    not_before_year = Counter()
    not_after_year = Counter()
    per_cert_detail: list[dict] = []
    t0 = time.perf_counter()
    for idx, p in enumerate(paths):
        try:
            cert = x509.load_pem_x509_certificate(p.read_bytes())
            pub = cert.public_key()
            ka, kp = _key_profile(pub)
            sh = _sig_hash_name(cert)
            so = getattr(cert.signature_algorithm_oid, "_name", str(cert.signature_algorithm_oid))
            key_alg[ka] += 1
            key_param[kp] += 1
            sig_hash[sh] += 1
            sig_oid[so] += 1
            combo[f"{kp} | {so}"] += 1
            nb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
            na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
            not_before_year[str(nb.year)] += 1
            not_after_year[str(na.year)] += 1
            exp = oracle_expected(cert)
            oracle_hits.append(exp)
            per_cert_detail.append({"key": kp, "sig_oid": so, "sig_hash": sh, "subject": cert.subject.rfc4514_string()})
        except Exception as e:  # noqa: BLE001
            oracle_errors.append({"row": idx, "error": f"{type(e).__name__}: {e}"})
            oracle_hits.append(set())
            per_cert_detail.append({"key": "unparsed", "sig_oid": "unparsed", "sig_hash": "unparsed", "subject": ""})
    t_oracle = time.perf_counter() - t0

    n = len(rows)

    # ---- 4) Confusion matrix: scanner vs oracle ----
    per_rule = {}
    for rid in CERT_RULES:
        tp = fp = fn = tn = 0
        for s, o in zip(scanner_hits, oracle_hits):
            in_s, in_o = rid in s, rid in o
            if in_s and in_o:
                tp += 1
            elif in_s and not in_o:
                fp += 1
            elif in_o and not in_s:
                fn += 1
            else:
                tn += 1
        prec = tp / (tp + fp) if (tp + fp) else None
        rec = tp / (tp + fn) if (tp + fn) else None
        f1 = (2 * prec * rec / (prec + rec)) if (prec and rec) else None
        per_rule[rid] = {
            "algorithm": scanner.RULES_BY_ID[rid].algorithm,
            "scanner_hits": tp + fp,
            "oracle_hits": tp + fn,
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(prec, 6) if prec is not None else None,
            "recall": round(rec, 6) if rec is not None else None,
            "f1": round(f1, 6) if f1 is not None else None,
        }

    exact_match = sum(1 for s, o in zip(scanner_hits, oracle_hits) if s == o)
    mismatches: list[dict] = []
    for idx, (s, o) in enumerate(zip(scanner_hits, oracle_hits)):
        if s != o:
            d = per_cert_detail[idx]
            mismatches.append({
                "row": idx,
                "fingerprint": rows[idx][0],
                "subject": d["subject"],
                "key": d["key"],
                "sig_oid": d["sig_oid"],
                "sig_hash": d["sig_hash"],
                "scanner": sorted(s),
                "oracle": sorted(o),
                "missed_by_scanner": sorted(o - s),
                "extra_in_scanner": sorted(s - o),
            })

    tp_all = sum(v["tp"] for v in per_rule.values())
    fp_all = sum(v["fp"] for v in per_rule.values())
    fn_all = sum(v["fn"] for v in per_rule.values())
    tn_all = sum(v["tn"] for v in per_rule.values())

    scanner_pos = sum(1 for s in scanner_hits if s)
    oracle_pos = sum(1 for o in oracle_hits if o)
    hits_per_cert_scanner = Counter(len(s) for s in scanner_hits)
    hits_per_cert_oracle = Counter(len(o) for o in oracle_hits)
    rule_sets = Counter("+".join(sorted(s)) if s else "none" for s in scanner_hits)

    # Breakdown of certs with no rule hit (by key parameter | signature algorithm).
    no_rule_breakdown = Counter()
    for s, d in zip(scanner_hits, per_cert_detail):
        if not s:
            no_rule_breakdown[f"{d['key']} | {d['sig_oid']}"] += 1

    # Scanner parse-error taxonomy: (exception type, failing ASN.1 location).
    def _err_kind(msg: str) -> str:
        import re as _re
        loc = _re.search(r'location: (.+?) \}', msg)
        head = msg.split(":", 1)[0]
        return f"{head} @ {loc.group(1) if loc else '?'}"
    error_types = Counter(_err_kind(e["error"]) for e in scanner_errors)

    results = {
        "experiment": "E4-P2",
        "title": "Q-Migrate certificate scan path on the public CCADB certificate corpus",
        "protocol": "documents/qmigrate_public_eval_protocol_20261231.md (E4-P2)",
        "executed_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "cryptography": cryptography.__version__,
            "scanner_version": scanner.SCANNER_VERSION,
            "scanner_entry": "poc/src/scanner.py::_scan_cert",
        },
        "data": {
            **csv_meta,
            "fingerprint_column_matches_pem_der": {
                "matched": fp_verified,
                "mismatched": len(fp_mismatch_rows),
                "not_verifiable_parse_error": len(unparsed_rows),
                "examples": fp_mismatch_rows[:10],
                "parse_error_examples": unparsed_rows[:10],
            },
        },
        "N": n,
        "scanner": {
            "errors": len(scanner_errors),
            "error_type_counts": dict(error_types.most_common()),
            "error_examples": scanner_errors[: args.examples],
            "rule_detections": {rid: v["scanner_hits"] for rid, v in per_rule.items()},
            "rule_detection_rate_pct": {rid: pct(v["scanner_hits"], n) for rid, v in per_rule.items()},
            "certs_with_at_least_one_rule": scanner_pos,
            "certs_with_at_least_one_rule_pct": pct(scanner_pos, n),
            "rules_per_cert_histogram": {str(k): v for k, v in sorted(hits_per_cert_scanner.items())},
            "rule_set_combinations": dict(rule_sets.most_common()),
            "no_rule_breakdown_key_x_sigalg": dict(no_rule_breakdown.most_common()),
        },
        "oracle": {
            "description": (
                "cryptography x509 re-derivation: QMIG-R01 = RSA key_size==2048; "
                "QMIG-R02 = EC curve secp256r1; QMIG-R04 = signature_hash_algorithm == sha1"
            ),
            "errors": len(oracle_errors),
            "rule_hits": {rid: v["oracle_hits"] for rid, v in per_rule.items()},
            "certs_with_at_least_one_rule": oracle_pos,
            "certs_with_at_least_one_rule_pct": pct(oracle_pos, n),
            "rules_per_cert_histogram": {str(k): v for k, v in sorted(hits_per_cert_oracle.items())},
        },
        "agreement": {
            "per_certificate_exact_match": exact_match,
            "per_certificate_exact_match_pct": pct(exact_match, n),
            "mismatch_count": len(mismatches),
            "per_rule_binary_decisions": {
                "total_cells": tp_all + fp_all + fn_all + tn_all,
                "correct_cells": tp_all + tn_all,
                "accuracy_pct": pct(tp_all + tn_all, tp_all + fp_all + fn_all + tn_all),
                "tp": tp_all, "fp": fp_all, "fn": fn_all, "tn": tn_all,
                "micro_precision": round(tp_all / (tp_all + fp_all), 6) if (tp_all + fp_all) else None,
                "micro_recall": round(tp_all / (tp_all + fn_all), 6) if (tp_all + fn_all) else None,
            },
            "mismatch_examples": mismatches[: args.examples],
            "mismatch_types": dict(Counter(
                (",".join(m["missed_by_scanner"]) or "-") + " / " + (",".join(m["extra_in_scanner"]) or "-")
                for m in mismatches
            )),
        },
        "per_rule_confusion": per_rule,
        "distribution": {
            "key_algorithm": dict(key_alg.most_common()),
            "key_parameter": dict(key_param.most_common()),
            "signature_hash": dict(sig_hash.most_common()),
            "signature_algorithm_oid": dict(sig_oid.most_common()),
            "key_x_signature_combo_top30": dict(combo.most_common(30)),
            "not_before_year": dict(sorted(not_before_year.items())),
            "not_after_year": dict(sorted(not_after_year.items())),
        },
        "timing": {
            "materialise_pem_files_s": round(t_materialise, 4),
            "scanner_scan_s": round(t_scan, 4),
            "oracle_parse_s": round(t_oracle, 4),
            "scanner_throughput_certs_per_s": round(n / t_scan, 2) if t_scan else None,
            "oracle_throughput_certs_per_s": round(n / t_oracle, 2) if t_oracle else None,
            "scanner_ms_per_cert": round(1000 * t_scan / n, 4) if n else None,
        },
        "notes": [
            "Scanner rules only flag RSA keys of exactly 2048 bits (QMIG-R01), EC keys on secp256r1 (QMIG-R02), and SHA-1 certificate signatures (QMIG-R04); larger RSA keys, other EC curves and SHA-1-free legacy algorithms are outside the rule set.",
            "The oracle is a re-derivation of the rule definitions using the same cryptography library, not an independent cryptographic implementation.",
        ],
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    tmp.cleanup()

    print(json.dumps({
        "N": n,
        "csv_bytes": csv_meta["csv_bytes"],
        "csv_sha256": csv_meta["csv_sha256"],
        "scanner_rule_hits": results["scanner"]["rule_detections"],
        "scanner_any_pct": results["scanner"]["certs_with_at_least_one_rule_pct"],
        "oracle_rule_hits": results["oracle"]["rule_hits"],
        "exact_match_pct": results["agreement"]["per_certificate_exact_match_pct"],
        "mismatches": results["agreement"]["mismatch_count"],
        "micro_acc_pct": results["agreement"]["per_rule_binary_decisions"]["accuracy_pct"],
        "throughput": results["timing"]["scanner_throughput_certs_per_s"],
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
