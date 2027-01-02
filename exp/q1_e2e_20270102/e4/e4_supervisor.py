#!/usr/bin/env python3
"""Fast local supervisor so an injected worker kill has a bounded recovery."""
from __future__ import annotations

import subprocess
import time


def main() -> None:
    while True:
        child = subprocess.Popen(["python3", "/work/e4_app.py"])
        code = child.wait()
        if code == 0:
            return
        time.sleep(0.05)


if __name__ == "__main__":
    main()
