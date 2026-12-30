#!/usr/bin/env python3
"""E4-P1 step 2 — shallow-clone the 20 selected repositories and record HEAD commit SHAs.

Clones are placed OUTSIDE the git worktree (default /workspace/.e4p1_public_eval/repos) and are
never committed; this script writes exp/public_eval_20261231/p1_code/clones.json with the
provenance (url, commit SHA, commit date, checkout size, clone seconds, errors).
Re-runnable: already-cloned repos are skipped.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPOS_DIR = Path(os.environ.get("E4P1_REPOS_DIR", "/workspace/.e4p1_public_eval/repos"))
CLONES_JSON = HERE / "clones.json"
WORKERS = int(os.environ.get("E4P1_CLONE_WORKERS", "4"))
PER_CLONE_TIMEOUT = int(os.environ.get("E4P1_CLONE_TIMEOUT", "240"))


def slug(full_name: str) -> str:
    return full_name.replace("/", "__")


def clone_one(full_name: str, url: str) -> dict:
    dest = REPOS_DIR / slug(full_name)
    rec = {"full_name": full_name, "url": url, "dir": str(dest), "clone_ok": False}
    if (dest / ".git").exists():
        rec["clone_ok"] = True
        rec["reused_existing_checkout"] = True
    else:
        t0 = time.perf_counter()
        try:
            p = subprocess.run(
                ["git", "clone", "--quiet", "--depth", "1", "--single-branch", f"{url}.git", str(dest)],
                capture_output=True, text=True, timeout=PER_CLONE_TIMEOUT,
            )
            rec["clone_seconds"] = round(time.perf_counter() - t0, 2)
            if p.returncode != 0:
                rec["error"] = (p.stderr or p.stdout).strip()[-800:]
                return rec
            rec["clone_ok"] = True
        except subprocess.TimeoutExpired:
            rec["clone_seconds"] = round(time.perf_counter() - t0, 2)
            rec["error"] = f"timeout after {PER_CLONE_TIMEOUT}s"
            # remove partial checkout so a later run retries cleanly
            subprocess.run(["rm", "-rf", str(dest)], capture_output=True)
            return rec
    try:
        rec["commit_sha"] = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
        rec["commit_date"] = subprocess.run(["git", "-C", str(dest), "log", "-1", "--format=%cI"], capture_output=True, text=True, check=True).stdout.strip()
        rec["commit_subject"] = subprocess.run(["git", "-C", str(dest), "log", "-1", "--format=%s"], capture_output=True, text=True, check=True).stdout.strip()[:200]
        rec["checkout_bytes"] = int(subprocess.run(["du", "-sb", str(dest)], capture_output=True, text=True).stdout.split()[0])
    except Exception as e:  # noqa: BLE001
        rec["error"] = f"post-clone inspect failed: {e}"
        rec["clone_ok"] = False
    return rec


def main() -> None:
    manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    targets = []
    for group in ("python", "java"):
        for name in manifest["selected"][group]:
            c = next(x for x in manifest["candidates"][group] if x["full_name"] == name)
            targets.append((group, c["full_name"], c["url"]))
    REPOS_DIR.mkdir(parents=True, exist_ok=True)
    out: dict[str, dict] = {}
    if CLONES_JSON.exists():
        out = json.loads(CLONES_JSON.read_text(encoding="utf-8"))
    todo = [(g, n, u) for g, n, u in targets if not (out.get(n, {}).get("clone_ok"))]
    only = set(sys.argv[1:])
    if only:
        todo = [t for t in todo if t[1] in only]
    print(f"to clone: {len(todo)} (already ok: {len(targets) - len(todo)})", flush=True)
    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        futs = {ex.submit(clone_one, n, u): (g, n) for g, n, u in todo}
        for fut in as_completed(futs):
            g, n = futs[fut]
            rec = fut.result()
            rec["language"] = g
            out[n] = rec
            print(f"  {'OK ' if rec.get('clone_ok') else 'ERR'} {n} {rec.get('commit_sha','')[:12]} {rec.get('clone_seconds','')}s {rec.get('checkout_bytes',0)//1048576}MB {rec.get('error','')[:120]}", flush=True)
            CLONES_JSON.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("done", flush=True)


if __name__ == "__main__":
    main()
