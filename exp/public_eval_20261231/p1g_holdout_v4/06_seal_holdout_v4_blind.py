#!/usr/bin/env python3
"""E4-P1g held-out v4 — blind sealing step (run AFTER the blind verdict files are written, BEFORE
any scanner-detection comparison or aggregate).

It records the SHA-256 of the two sample files and the two blind verdict files in
``sealed_blind_manifest_v4.json`` (with ``sealed_at_utc``).  The finalize step must re-check
these hashes and abort if any verdict file changed after sealing (protocol §5).

Expected verdict file formats (same as v2):
  precision_verdicts_holdout_v4_blind.json : {"verdicts": {"S001": ["TP"|"FP", "reason"], ...},
                                               "sample_sha256": "<sha256 of precision_sample_holdout_v4.json>"}
  recall_verdicts_holdout_v4_blind.json    : {"verdicts": {"R001": [{"line": int, "family": str, "desc": str}, ...], ...},
                                               "sample_sha256": "<sha256 of recall_candidates_holdout_v4_blind.json>"}
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent

FILES = {
    "precision_sample": "precision_sample_holdout_v4.json",
    "recall_candidates": "recall_candidates_holdout_v4_blind.json",
    "precision_verdicts": "precision_verdicts_holdout_v4_blind.json",
    "recall_verdicts": "recall_verdicts_holdout_v4_blind.json",
}


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main() -> None:
    out = {"run_tag": "p1g_holdout_v4", "sealed_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    for key, name in FILES.items():
        p = HERE / name
        if not p.is_file():
            raise SystemExit(f"missing {name}")
        out[key] = {"file": name, "sha256": sha(p)}
    pv = json.loads((HERE / FILES["precision_verdicts"]).read_text(encoding="utf-8"))
    rv = json.loads((HERE / FILES["recall_verdicts"]).read_text(encoding="utf-8"))
    if pv.get("sample_sha256") != out["precision_sample"]["sha256"]:
        raise SystemExit("precision verdict sample_sha256 does not match the sample file")
    if rv.get("sample_sha256") != out["recall_candidates"]["sha256"]:
        raise SystemExit("recall verdict sample_sha256 does not match the candidate file")
    out["precision_sample"]["n_records"] = len(json.loads((HERE / FILES["precision_sample"]).read_text(encoding="utf-8"))["records"])
    out["precision_verdicts"]["n_verdicts"] = len(pv["verdicts"])
    out["recall_candidates"]["n_records"] = len(json.loads((HERE / FILES["recall_candidates"]).read_text(encoding="utf-8"))["records"])
    out["recall_verdicts"]["n_files_with_usages"] = len(rv["verdicts"])
    (HERE / "sealed_blind_manifest_v4.json").write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("sealed:", json.dumps({k: v["sha256"][:16] for k, v in out.items() if isinstance(v, dict) and "sha256" in v}))


if __name__ == "__main__":
    main()
