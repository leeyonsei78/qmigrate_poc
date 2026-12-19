#!/usr/bin/env python3
"""Measure local ECDSA-P256, ML-DSA-65, and hybrid signature overhead."""
from __future__ import annotations

import datetime as dt
import json
import platform
import sys
from pathlib import Path

POC_DIR = Path(__file__).resolve().parents[1]
if str(POC_DIR) not in sys.path:
    sys.path.insert(0, str(POC_DIR))

from src.signing_migrator import backend_info, benchmark_signature_overhead  # noqa: E402


def main() -> int:
    private_pem = (POC_DIR / "fixtures" / "keys" / "legacy_ecdsa_p256_private.pem").read_bytes()
    payload = b"synthetic financial settlement canonical payload for offline benchmark"
    result = {
        "schema": "qmigrate.signing-benchmark/1",
        "run_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "backend_probe": backend_info(),
        "payload_bytes": len(payload),
        "measurement": benchmark_signature_overhead(payload, private_pem, iterations=32),
    }
    out = POC_DIR / "out" / "signing_benchmark.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    print(f"Saved {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
