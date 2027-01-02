#!/usr/bin/env python3
"""Q1-E2 + Q1-E3 laptop one-shot runner (CPU only, no GPU / no LLM).

    python exp\\q1_e2e_20270102\\run_q1_e2_e3_laptop.py --commit-push

Steps
  1. E2 cross-machine verification: recompute the 30-profile B2 scorecard adapter and
     compare its deterministic summary hash with the committed out/results_e2.json.
  2. `pytest -q` in poc/ (regression + Q1-E2/E3 unit tests).
  3. E3 Docker smoke run (20 hybrid per MTU, 2 per downgrade variant).
  4. E3 Docker full run (1000 hybrid per MTU x MTU 1500/1280/9000, 12 variants x 20 = 240).
  5. With --commit-push: commit & push the E3 outputs (out/, SHA256SUMS_e3.txt) on the
     current branch (exp/q1-e2e-zero-downtime).

Exit codes: 0 all pass; 1 a gate failed; 2 Docker unavailable (E2 + pytest still reported).
"""
from __future__ import annotations

import argparse
import json
import platform
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
E2_RUN = HERE / "e2" / "run_e2_adapter.py"
E3_RUN = HERE / "e3" / "run_e3_docker.py"
BRANCH = "exp/q1-e2e-zero-downtime"


def run(cmd: list[str], cwd: Path, timeout: float = 7200.0) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)


def decode(b: bytes | None) -> str:
    return (b or b"").decode("utf-8", errors="replace")


def git(*args: str) -> subprocess.CompletedProcess:
    return run(["git", *args], REPO, timeout=120)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--commit-push", action="store_true", help="commit and push E3 outputs to origin")
    ap.add_argument("--skip-tests", action="store_true")
    ap.add_argument("--skip-full", action="store_true", help="only E2 + pytest + E3 smoke")
    ap.add_argument("--skip-smoke", action="store_true", help="skip smoke, run E2 + pytest + E3 full")
    args = ap.parse_args()

    print(f"REPO {REPO}")
    print(f"HOST {platform.platform()} | Python {platform.python_version()}")
    br = git("rev-parse", "--abbrev-ref", "HEAD")
    hd = git("rev-parse", "HEAD")
    print(f"GIT_BRANCH {decode(br.stdout).strip()} HEAD {decode(hd.stdout).strip()}")

    overall = {"e2_match": None, "pytest": None, "e3_smoke": None, "e3_full": None}

    # ---- 1) E2 cross-machine verification --------------------------------
    print("\n[1/4] E2 — B2 9-indicator scorecard adapter (cross-machine verify, no writes)")
    r = run([sys.executable, str(E2_RUN), "--verify-committed"], REPO, timeout=300)
    out = decode(r.stdout)
    print(out)
    overall["e2_match"] = ("E2_REFERENCE_MATCH MATCH" in out) and ("E2_GATE PASS" in out)
    if not overall["e2_match"]:
        print("[ABORT] E2 verification failed (deterministic summary mismatch or gate FAIL).")
        print("[HINT] ensure `git config core.autocrlf false` and re-checkout the fixtures "
              "(exp/q1_e2e_20270102/e2/e2_profiles_30.json etc.) with LF line endings.")
        return 1

    # ---- 2) pytest -------------------------------------------------------
    if not args.skip_tests:
        print("\n[2/4] pytest -q (poc/)")
        r = run([sys.executable, "-m", "pytest", "-q"], REPO / "poc", timeout=1800)
        out = decode(r.stdout)
        print(out[-2500:])
        overall["pytest"] = r.returncode == 0
        if not overall["pytest"]:
            print("[ABORT] pytest failed.")
            return 1
    else:
        print("\n[2/4] pytest skipped (--skip-tests)")

    # ---- 3/4) E3 Docker smoke + full -------------------------------------
    if not args.skip_smoke:
        print("\n[3/4] E3 Docker smoke run")
        r = run([sys.executable, str(E3_RUN), "--mode", "smoke", "--tag", "smoke"], REPO, timeout=1800)
        print(decode(r.stdout)[-8000:])
        overall["e3_smoke"] = r.returncode == 0
        if r.returncode == 2:
            print("[DOCKER UNAVAILABLE] E2 cross-verify and pytest finished; E3 pending Docker.")
            return 2
        if r.returncode != 0:
            print("[ABORT] E3 smoke failed — full run skipped.")
            return 1
    else:
        print("\n[3/4] E3 smoke skipped (--skip-smoke)")

    if not args.skip_full:
        print("\n[4/4] E3 Docker FULL run (1000 hybrid/MTU x 3 MTU + 12x20 downgrade)")
        r = run([sys.executable, str(E3_RUN), "--mode", "full", "--tag", "full"], REPO, timeout=7200)
        print(decode(r.stdout)[-8000:])
        overall["e3_full"] = r.returncode == 0
        if r.returncode == 2:
            print("[DOCKER UNAVAILABLE] E2 cross-verify and pytest finished; E3 pending Docker.")
            return 2
    else:
        print("\n[4/4] E3 full skipped (--skip-full)")

    # ---- optional commit + push ------------------------------------------
    commit_sha = None
    remote_ref = None
    if args.commit_push:
        print("\n[commit] staging E3 outputs")
        paths = [
            "exp/q1_e2e_20270102/e3/out",
            "exp/q1_e2e_20270102/e3/SHA256SUMS_e3.txt",
        ]
        existing = [p for p in paths if (REPO / p).exists()]
        st = git("status", "--porcelain", "--", *existing)
        print(decode(st.stdout) or "(nothing new)")
        if decode(st.stdout).strip():
            git("add", "--", *existing)
            msg = ("exp(Q1-E2E E3): laptop Docker TLS 1.3 hybrid-AND / downgrade 240 / MTU run "
                   "(smoke + full, SHA-256 sealed)")
            c = git("-c", "user.name=leeyonsei78", "-c", "user.email=leeyonsei78@users.noreply.github.com",
                    "commit", "-m", msg)
            print(decode(c.stdout)[-1500:])
            if c.returncode != 0:
                print("[ERROR] git commit failed")
                return 1
            p = git("push", "origin", BRANCH)
            print(decode(p.stdout)[-1000:], decode(p.stderr)[-1000:] if p.stderr else "")
            if p.returncode != 0:
                print("[ERROR] git push failed")
                return 1
            commit_sha = decode(git("rev-parse", "HEAD").stdout).strip()
            ls = git("ls-remote", "origin", f"refs/heads/{BRANCH}")
            m = re.match(r"([0-9a-f]{40})", decode(ls.stdout))
            remote_ref = m.group(1) if m else None
        else:
            commit_sha = decode(git("rev-parse", "HEAD").stdout).strip()
            ls = git("ls-remote", "origin", f"refs/heads/{BRANCH}")
            m = re.match(r"([0-9a-f]{40})", decode(ls.stdout))
            remote_ref = m.group(1) if m else None

    print("\n================ Q1 E2+E3 LAPTOP RUN SUMMARY (copy this block back) ================")
    print(f"E2_CROSS_MACHINE_MATCH {overall['e2_match']}")
    print(f"PYTEST_PASS {overall['pytest']}")
    print(f"E3_SMOKE_PASS {overall['e3_smoke']}")
    print(f"E3_FULL_PASS {overall['e3_full']}")
    if commit_sha:
        print(f"COMMIT_SHA {commit_sha}")
        print(f"REMOTE_REF {remote_ref}")
    print("=====================================================================================")

    if all(v is not False for v in (overall["e2_match"], overall["pytest"], overall["e3_smoke"], overall["e3_full"])):
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
