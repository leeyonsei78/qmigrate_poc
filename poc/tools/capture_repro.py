#!/usr/bin/env python3
"""Capture environment, package versions, git state, and SHA-256 hashes for reproducibility."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import platform
import subprocess
import sys
from pathlib import Path

POC_DIR = Path(__file__).resolve().parent.parent
REPO_DIR = POC_DIR.parent

TARGET_FILES = [
    "cbom.json",
    "audit_report.json",
    "experiment_results.md",
    "experiment_results_10k.md",
    "out/bench_10k.json",
    "out/signing_benchmark.json",
    "audit_manifest.sha256",
    "out/latency_samples.json",
]


def _run(cmd: list[str], cwd: Path) -> str:
    try:
        out = subprocess.check_output(cmd, cwd=str(cwd), stderr=subprocess.DEVNULL, text=True)
        return out.strip()
    except Exception:
        return "unknown"


def _sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    pip_freeze = _run([sys.executable, "-m", "pip", "freeze"], POC_DIR)
    packages = [line for line in pip_freeze.splitlines() if line.strip()] if pip_freeze != "unknown" else []

    hashes = {}
    for rel in TARGET_FILES:
        digest = _sha256(POC_DIR / rel)
        if digest is not None:
            hashes[rel] = digest

    manifest = {
        "captured_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git_commit": _run(["git", "rev-parse", "HEAD"], REPO_DIR),
        "git_branch": _run(["git", "rev-parse", "--abbrev-ref", "HEAD"], REPO_DIR),
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "python_version": platform.python_version(),
        },
        "packages": packages,
        "output_sha256": hashes,
    }

    out_path = POC_DIR / "repro_manifest.json"
    out_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Saved reproducibility manifest: {out_path}")
    print(f"  git_commit : {manifest['git_commit']}")
    print(f"  python     : {manifest['platform']['python_version']} ({manifest['platform']['system']})")
    print(f"  packages   : {len(packages)} entries")
    print(f"  hashed     : {len(hashes)} files")


if __name__ == "__main__":
    main()
