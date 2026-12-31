#!/usr/bin/env python3
"""E4-P1c step 2 — shallow-clone the 20 validation repositories and record HEAD commit SHAs.

Clones live OUTSIDE the git worktree (default /workspace/.e4p1_public_eval/p1c_repos) and are
never committed.  Output: clones_validation2.json (url, commit SHA, commit date, size, seconds,
errors).  Re-runnable: an existing checkout is reused (recorded).
"""
from __future__ import annotations

import json
import os
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPOS_DIR = Path(os.environ.get("E4P1C_REPOS_DIR", "/workspace/.e4p1_public_eval/p1c_repos"))
CLONES_JSON = HERE / "clones_validation2.json"
WORKERS = int(os.environ.get("E4P1C_CLONE_WORKERS", "3"))
PER_CLONE_TIMEOUT = int(os.environ.get("E4P1C_CLONE_TIMEOUT", "900"))


def slug(full_name: str) -> str:
    return full_name.replace("/", "__")


def _tarball_fallback(full_name: str, default_branch: str, dest: Path) -> dict:
    """Fallback when git clone fails with HTTP 413: GitHub codeload tarball of the branch HEAD.

    The tree is the same single commit checkout as `git clone --depth 1`; the commit SHA is read
    from the GitHub API instead of from .git.
    """
    import tarfile
    import urllib.request

    rec: dict = {"method": "tarball_fallback (codeload; git clone returned HTTP 413)"}
    t0 = time.perf_counter()
    url = f"https://codeload.github.com/{full_name}/tar.gz/refs/heads/{default_branch}"
    tmp = dest.parent / (dest.name + ".tar.gz")
    try:
        urllib.request.urlretrieve(url, tmp)
        dest.mkdir(parents=True, exist_ok=True)
        with tarfile.open(tmp, "r:gz") as tf:
            tf.extractall(dest.parent / (dest.name + ".extract"))
        sub = next((dest.parent / (dest.name + ".extract")).iterdir())
        sub.rename(dest)
    finally:
        tmp.unlink(missing_ok=True)
        (dest.parent / (dest.name + ".extract")).rmdir() if (dest.parent / (dest.name + ".extract")).exists() and not any((dest.parent / (dest.name + ".extract")).iterdir()) else None
    rec["clone_seconds"] = round(time.perf_counter() - t0, 2)
    rec["tarball_url"] = url
    p = subprocess.run(["gh", "api", f"repos/{full_name}/commits/{default_branch}"], capture_output=True, text=True, timeout=60)
    if p.returncode == 0:
        c = json.loads(p.stdout)
        rec["commit_sha"] = c.get("sha")
        rec["commit_date"] = (c.get("commit", {}).get("committer") or {}).get("date")
        rec["commit_subject"] = ((c.get("commit", {}).get("message") or "").splitlines() or [""])[0][:200]
    rec["clone_ok"] = True
    rec["checkout_bytes"] = sum(f.stat().st_size for f in dest.rglob("*") if f.is_file())
    return rec


def clone_one(full_name: str, url: str, default_branch: str = "main") -> dict:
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
                err = (p.stderr or p.stdout).strip()[-800:]
                rec["error"] = err
                subprocess.run(["rm", "-rf", str(dest)], capture_output=True)
                if "413" in err:
                    fb = _tarball_fallback(full_name, default_branch, dest)
                    rec.update(fb)
                    return rec
                return rec
            rec["clone_ok"] = True
        except subprocess.TimeoutExpired:
            rec["clone_seconds"] = round(time.perf_counter() - t0, 2)
            rec["error"] = f"timeout after {PER_CLONE_TIMEOUT}s"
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
            if group == "python":
                c = next(x for x in manifest["candidates"]["python_expanded_200"] if x["full_name"] == name)
            else:
                c = next(x for x in manifest["candidates"]["java_code_search_union"] if x["full_name"] == name)
            targets.append((group, c["full_name"], c["url"], c.get("default_branch") or "main"))
    REPOS_DIR.mkdir(parents=True, exist_ok=True)
    out: dict[str, dict] = {}
    if CLONES_JSON.exists():
        out = json.loads(CLONES_JSON.read_text(encoding="utf-8"))
    todo = [(g, n, u, b) for g, n, u, b in targets if not out.get(n, {}).get("clone_ok")]
    print(f"to clone: {len(todo)} (already ok: {len(targets) - len(todo)})", flush=True)
    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        futs = {ex.submit(clone_one, n, u, b): (g, n) for g, n, u, b in todo}
        for fut in as_completed(futs):
            g, n = futs[fut]
            rec = fut.result()
            rec["language"] = g
            out[n] = rec
            print(f"  {'OK ' if rec.get('clone_ok') else 'ERR'} {n} {rec.get('commit_sha', '')[:12]} {rec.get('clone_seconds', '')}s {rec.get('checkout_bytes', 0) // 1048576}MB {rec.get('error', '')[:120]}", flush=True)
            CLONES_JSON.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("done", flush=True)


if __name__ == "__main__":
    main()
