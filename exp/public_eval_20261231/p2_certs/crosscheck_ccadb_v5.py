#!/usr/bin/env python3
"""E4-P2 supplementary cross-check — CCADB V5 metadata join (protocol step 5).

Joins the PEM corpus (`AllCertificatePEMsCSVFormat?NotBeforeDecade=2010`) with the
CCADB certificate metadata report (`AllCertificateRecordsCSVFormatV5`) by SHA-256
fingerprint and checks:
  * coverage: every PEM row exists in the V5 2010-2019 records and vice versa,
  * duplicate fingerprints inside the PEM report,
  * validity date agreement: certificate notBefore (UTC date) vs V5 "Valid From (GMT)",
  * record-type mix (Root / Intermediate) of the joined records.

The V5 metadata report carries no key-size / signature-algorithm column, so it is used
only for corpus identity and validity-date verification; the OpenSSL CLI cross-check
(crosscheck_openssl.py) is the independent signature/key oracle.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import time
from collections import Counter, defaultdict
from pathlib import Path

from cryptography import x509


def read_csv(path: Path) -> tuple[list[str], list[list[str]]]:
    raw = path.read_bytes()
    reader = csv.reader(io.StringIO(raw.decode("utf-8-sig"), newline=""))
    header = next(reader)
    rows = [r for r in reader if len(r) == len(header)]
    return header, rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pem-csv", required=True, type=Path)
    ap.add_argument("--v5-csv", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--examples", type=int, default=15)
    args = ap.parse_args()

    pem_raw = args.pem_csv.read_bytes()
    v5_raw = args.v5_csv.read_bytes()
    p_hdr, p_rows = read_csv(args.pem_csv)
    v_hdr, v_rows = read_csv(args.v5_csv)
    v_idx = {n: i for i, n in enumerate(v_hdr)}

    fp_col = "SHA-256 Fingerprint"
    vf_col = "Valid From (GMT)"
    vt_col = "Valid To (GMT)"
    rt_col = "Certificate Record Type"

    v5_2010s = [r for r in v_rows if r[v_idx[vf_col]][:4].isdigit() and 2010 <= int(r[v_idx[vf_col]][:4]) <= 2019]
    v5_by_fp: dict[str, list[list[str]]] = defaultdict(list)
    for r in v5_2010s:
        v5_by_fp[r[v_idx[fp_col]].upper()].append(r)

    pem_fps = [r[0].strip().upper() for r in p_rows]
    pem_fp_count = Counter(pem_fps)
    dup_pem = {fp: c for fp, c in pem_fp_count.items() if c > 1}

    in_v5 = sum(1 for fp in pem_fps if fp in v5_by_fp)
    not_in_v5 = [fp for fp in pem_fps if fp not in v5_by_fp]
    v5_only = sorted(set(v5_by_fp) - set(pem_fps))

    # Validity date agreement for certificates that cryptography can parse.
    date_match = date_mismatch = date_unparsed = 0
    mismatch_examples = []
    rec_type = Counter()
    v5_valid_to_vs_cert_not_after_match = 0
    v5_valid_to_mismatch = 0
    for (fp_col_val, pem) in p_rows:
        fp = fp_col_val.strip().upper()
        recs = v5_by_fp.get(fp)
        if not recs:
            continue
        rec = recs[0]
        rec_type[rec[v_idx[rt_col]]] += 1
        try:
            cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
            nb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
            na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
        except Exception:  # noqa: BLE001
            date_unparsed += 1
            continue
        vf_date = rec[v_idx[vf_col]].replace(".", "-")
        vt_date = rec[v_idx[vt_col]].replace(".", "-")
        if nb.strftime("%Y-%m-%d") == vf_date:
            date_match += 1
        else:
            date_mismatch += 1
            if len(mismatch_examples) < args.examples:
                mismatch_examples.append({
                    "fingerprint": fp, "cert_not_before": nb.isoformat(), "v5_valid_from": rec[v_idx[vf_col]],
                })
        if na.strftime("%Y-%m-%d") == vt_date:
            v5_valid_to_vs_cert_not_after_match += 1
        else:
            v5_valid_to_mismatch += 1

    results = {
        "experiment": "E4-P2 (supplementary cross-check, CCADB V5 metadata join)",
        "executed_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "sources": {
            "pem_csv": {
                "url": "https://ccadb.my.salesforce-sites.com/ccadb/AllCertificatePEMsCSVFormat?NotBeforeDecade=2010",
                "bytes": len(pem_raw), "sha256": hashlib.sha256(pem_raw).hexdigest(), "rows": len(p_rows),
            },
            "v5_csv": {
                "url": "https://ccadb.my.salesforce-sites.com/ccadb/AllCertificateRecordsCSVFormatV5",
                "bytes": len(v5_raw), "sha256": hashlib.sha256(v5_raw).hexdigest(),
                "rows_all": len(v_rows),
                "rows_valid_from_2010_2019": len(v5_2010s),
                "unique_fingerprints_2010_2019": len(v5_by_fp),
            },
        },
        "join": {
            "pem_rows": len(p_rows),
            "pem_unique_fingerprints": len(pem_fp_count),
            "pem_duplicate_fingerprint_rows": sum(c - 1 for c in dup_pem.values()),
            "pem_duplicate_fingerprints": [{"fingerprint": fp, "count": c} for fp, c in dup_pem.items()],
            "pem_rows_found_in_v5_2010s": in_v5,
            "pem_rows_not_found_in_v5": len(not_in_v5),
            "v5_2010s_unique_fps_absent_from_pem": len(v5_only),
            "v5_2010s_absent_examples": v5_only[: args.examples],
            "record_type_of_joined": dict(rec_type.most_common()),
        },
        "date_agreement": {
            "not_before_date_equals_v5_valid_from": date_match,
            "not_before_date_mismatch": date_mismatch,
            "not_parseable_by_cryptography": date_unparsed,
            "mismatch_examples": mismatch_examples,
            "not_after_date_equals_v5_valid_to": v5_valid_to_vs_cert_not_after_match,
            "not_after_date_mismatch": v5_valid_to_mismatch,
        },
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(results, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
