#!/usr/bin/env python3
"""Probe tc netem in the Docker client namespace before F1/F2 execution."""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def run(*args: str) -> tuple[int, str]:
    proc = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return proc.returncode, proc.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    tc = shutil.which("tc")
    record = {
        "schema": "q1.e4.netem_probe.v1",
        "probe_location": "Docker client container namespace",
        "tested_before_f1_f2": True,
        "tested_utc": datetime.now(timezone.utc).isoformat(),
        "tc_path": tc,
        "tc_version": None,
        "add_command": ["tc", "qdisc", "add", "dev", "eth0", "root", "netem", "loss", "1%"],
        "native_netem": False,
        "fallback": "userspace_tcp_fault_proxy",
        "probe_output": "",
        "deviation": None,
    }
    if tc is None:
        record["deviation"] = "tc executable is not present in the Docker image"
    else:
        _, record["tc_version"] = run(tc, "-V")
        rc, output = run(tc, "qdisc", "add", "dev", "eth0", "root", "netem", "loss", "1%")
        record["probe_output"] = output
        if rc == 0:
            record["native_netem"] = True
            run(tc, "qdisc", "del", "dev", "eth0", "root")
        else:
            record["deviation"] = (
                "Docker/WSL2 kernel rejected tc netem (sch_netem unavailable); "
                "F1/F2 use the declared userspace TCP fault proxy"
            )
    record["selected_mode"] = "native" if record["native_netem"] else "userspace_proxy"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(record, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
