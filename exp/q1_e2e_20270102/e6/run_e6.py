#!/usr/bin/env python3
"""Run and seal Q1-E6 after E3, E4 and E5 outputs exist."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path


HERE = Path(__file__).resolve().parent


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    proc = subprocess.run([sys.executable, str(HERE / "generate_audit.py")], cwd=str(HERE), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(proc.stdout.decode("utf-8", errors="replace"))
    out = HERE / "out"
    if not (out / "results_e6.json").exists():
        return 1
    sums = []
    for path in sorted(out.glob("*")):
        if path.is_file() and path.name != "SHA256SUMS_e6.txt":
            sums.append(f"{sha256(path)}  out/{path.name}")
    code_files = ["generate_audit.py", "run_e6.py"]
    sums = [f"{sha256(HERE / name)}  {name}" for name in code_files] + sums
    (HERE / "SHA256SUMS_e6.txt").write_text("\n".join(sums) + "\n", encoding="utf-8", newline="\n")
    result = json.loads((out / "results_e6.json").read_text(encoding="utf-8"))
    print(f"E6_GATE {'PASS' if result['gate']['gate_pass'] else 'FAIL'} ITEMS={result['items_filled']}/{result['items_required']} C26_AUTO_PCT={result['guide_c_coverage']['automatic_pct']} REGEN={result['regeneration']['regeneration_match']} TAMPER={result['regeneration']['tamper_detection']['detected']}")
    return 0 if result["gate"]["gate_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
