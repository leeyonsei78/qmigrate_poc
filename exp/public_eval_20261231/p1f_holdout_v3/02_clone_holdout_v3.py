#!/usr/bin/env python3
"""E4-P1f held-out v3 step 2 — clone the selected held-out v3 repositories at the commit SHAs pinned
in manifest.json["pinned_commits"] (collection time), and apply the pre-registered per-repo size
cap (6,000 in-scope files / 50 MiB) before scanning.  NOT RUN during the collection/protocol round.

Clones live OUTSIDE the worktree (default /workspace/.e4p1_public_eval/p1f_holdout_v3_repos) and
are never committed.  Output: clones_holdout_v3.json (url, commit SHA, commit date, size, method).
If a selected repository exceeds the size cap, the next accepted candidate (stars order) from
manifest.json is substituted; the substitution is recorded in manifest["substitutions"].

LF vs CRLF: clones use `git -c core.autocrlf=false -c core.eol=lf`, so scanned bytes/line numbers
are LF; a Windows checkout with core.autocrlf=true would change working-tree bytes (and byte
hashes) without changing line-based results.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPOS_DIR = Path(os.environ.get("E4P1F_HOLDOUT_V3_REPOS_DIR", "/workspace/.e4p1_public_eval/p1f_holdout_v3_repos"))
CLONES_JSON = HERE / "clones_holdout_v3.json"
WORKERS = int(os.environ.get("E4P1F_HOLDOUT_V3_CLONE_WORKERS", "3"))
PER_CLONE_TIMEOUT = int(os.environ.get("E4P1F_HOLDOUT_V3_CLONE_TIMEOUT", "900"))
SUFFIX = {"python": ".py", "java": ".java"}
DIR_NAMES = sorted({
    "test", "tests", "testing", "selftest", "selftests", "vendor", "third_party",
    "node_modules", "examples", "docs", "generated",
})
FILE_TEST_PATTERNS = {
    "python": [r"^test_.*\.py$", r".*_test\.py$", r"^conftest\.py$"],
    "java": [r"^Test.*\.java$", r".*(Test|Tests|IT)\.java$"],
}
MAX_FILES = 6000
MAX_BYTES = 50 * 1024 * 1024
MAX_REPO_API_SIZE_KB = 300 * 1024  # pre-clone screen: GitHub API `size` (KiB) > 300 MiB is not clonable here


def repo_api_size_kb(full_name: str) -> int | None:
    p = subprocess.run(["gh", "api", f"repos/{full_name}", "--jq", ".size"], capture_output=True, text=True, timeout=60)
    try:
        return int(p.stdout.strip())
    except Exception:  # noqa: BLE001
        return None


def _valid_checkout(dest: Path) -> bool:
    if not (dest / ".git").exists():
        return False
    p = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True)
    return p.returncode == 0


def slug(full_name: str) -> str:
    return full_name.replace("/", "__")


def select_files(repo_root: Path, group: str) -> list[Path]:
    """Same file selection rule as E4-P1c 03_scan_validation2.select_files (in-scope files only)."""
    suffix = SUFFIX[group]
    dir_names = {d.lower() for d in DIR_NAMES}
    pats = [re.compile(p) for p in FILE_TEST_PATTERNS[group]]
    eligible: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        rel_dir = Path(dirpath).relative_to(repo_root)
        parts = rel_dir.parts
        if ".git" in parts:
            dirnames[:] = []
            continue
        if any(p.lower() in dir_names for p in parts if p != "."):
            dirnames[:] = []
            continue
        for f in filenames:
            if not f.endswith(suffix) or any(rx.search(f) for rx in pats):
                continue
            eligible.append((rel_dir / f) if str(rel_dir) != "." else Path(f))
    eligible.sort(key=lambda p: p.as_posix())
    return eligible


def in_scope_metrics(full_name: str, group: str) -> dict:
    root = REPOS_DIR / slug(full_name)
    files = select_files(root, group)
    sizes = []
    non_utf8 = 0
    for rel in files:
        p = root / rel
        if not p.is_file():
            continue
        data = p.read_bytes()
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            non_utf8 += 1
            continue
        sizes.append(len(data))
    return {"in_scope_files": len(sizes), "in_scope_bytes": sum(sizes), "non_utf8_files": non_utf8}


def _tarball_fallback(full_name: str, default_branch: str, dest: Path) -> dict:
    import tarfile
    import urllib.request

    rec: dict = {"method": "tarball_fallback (codeload; git clone returned HTTP 413)"}
    t0 = time.perf_counter()
    url = f"https://codeload.github.com/{full_name}/tar.gz/refs/heads/{default_branch}"
    tmp = dest.parent / (dest.name + ".tar.gz")
    ex = dest.parent / (dest.name + ".extract")
    urllib.request.urlretrieve(url, tmp)
    ex.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tmp, "r:gz") as tf:
        try:
            tf.extractall(ex, filter="tar")
        except TypeError:  # pragma: no cover
            tf.extractall(ex)
    sub = next(ex.iterdir())
    sub.rename(dest)
    tmp.unlink(missing_ok=True)
    ex.rmdir()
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


def clone_one(full_name: str, url: str, default_branch: str, pinned_sha: str | None = None) -> dict:
    dest = REPOS_DIR / slug(full_name)
    rec = {"full_name": full_name, "url": url, "dir": str(dest), "clone_ok": False, "pinned_sha": pinned_sha}
    if _valid_checkout(dest):
        rec["clone_ok"] = True
        rec["reused_existing_checkout"] = True
    else:
        if dest.exists():
            subprocess.run(["rm", "-rf", str(dest)], capture_output=True)
        t0 = time.perf_counter()
        try:
            if pinned_sha:
                # Check out exactly the commit SHA pinned at collection time (shallow fetch by SHA).
                dest.mkdir(parents=True, exist_ok=True)
                subprocess.run(["git", "-C", str(dest), "init", "--quiet"], capture_output=True, text=True, timeout=120, check=True)
                subprocess.run(["git", "-C", str(dest), "remote", "add", "origin", f"{url}.git"], capture_output=True, text=True, timeout=120, check=True)
                p = subprocess.run(
                    ["git", "-C", str(dest), "-c", "core.autocrlf=false", "-c", "core.eol=lf", "fetch", "--quiet", "--depth", "1", "origin", pinned_sha],
                    capture_output=True, text=True, timeout=PER_CLONE_TIMEOUT,
                )
                if p.returncode == 0:
                    p = subprocess.run(
                        ["git", "-C", str(dest), "-c", "core.autocrlf=false", "-c", "core.eol=lf", "checkout", "--quiet", "FETCH_HEAD"],
                        capture_output=True, text=True, timeout=PER_CLONE_TIMEOUT,
                    )
                rec["clone_seconds"] = round(time.perf_counter() - t0, 2)
                if p.returncode != 0:
                    err = (p.stderr or p.stdout).strip()[-800:]
                    rec["error"] = err
                    subprocess.run(["rm", "-rf", str(dest)], capture_output=True)
                    return rec
                rec["clone_ok"] = True
                rec["method"] = "git init + fetch --depth 1 origin <pinned_sha> + checkout FETCH_HEAD"
            else:
                p = subprocess.run(
                    ["git", "-c", "core.autocrlf=false", "-c", "core.eol=lf", "clone", "--quiet", "--depth", "1", "--single-branch", f"{url}.git", str(dest)],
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
                rec["method"] = "git clone --depth 1 --single-branch (default-branch HEAD; substitution candidate without a pinned SHA)"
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
        rec["pinned_sha_ok"] = (pinned_sha is None) or (rec["commit_sha"] == pinned_sha)
    except Exception as e:  # noqa: BLE001
        rec["error"] = f"post-clone inspect failed: {e}"
        rec["clone_ok"] = False
    return rec


def candidate_map(manifest: dict) -> dict[str, dict]:
    out = {}
    for g in ("python", "java"):
        for c in manifest["candidates"][g]:
            out[c["full_name"]] = c
    return out


def main() -> None:
    manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    cmap = candidate_map(manifest)
    REPOS_DIR.mkdir(parents=True, exist_ok=True)
    out: dict[str, dict] = json.loads(CLONES_JSON.read_text(encoding="utf-8")) if CLONES_JSON.exists() else {}

    for group in ("python", "java"):
        queue = []
        # selected + accepted next candidates in stars order (for substitution if over cap)
        sel = manifest["selected"][group]
        pool = [c["full_name"] for c in manifest["candidates"][group]
                if c["decision"] == "accepted" and c.get("pre_clone_size_ok") and c.get("pre_clone_file_cap_ok")]
        pool.sort(key=lambda n: (-(cmap[n]["stars"] or 0), n))
        ordered = list(sel) + [n for n in pool if n not in sel]
        accepted_final: list[str] = []
        dropped: list[str] = []
        for name in ordered:
            if len(accepted_final) >= 8:
                break
            c = cmap[name]
            api_kb = repo_api_size_kb(name)
            if api_kb is not None and api_kb > MAX_REPO_API_SIZE_KB:
                out.setdefault(name, {"full_name": name, "url": c["url"], "language": group})
                out[name].update({"clone_ok": False, "size_cap_violation": [f"github api size {api_kb} KiB > {MAX_REPO_API_SIZE_KB} KiB"],
                                  "clone_skipped": True})
                if name in manifest["selected"][group]:
                    dropped.append(name)
                    manifest["substitutions"].append({
                        "group": group, "dropped": name,
                        "reason": f"pre-clone size screen (GitHub API size {api_kb} KiB > {MAX_REPO_API_SIZE_KB} KiB, cf. E4-P1c aosp-android-jar exclusion): too large to checkout in the sandbox",
                        "replacement": None,
                    })
                print(f"  PRE-CLONE SIZE EXCEEDED {name}: api size {api_kb} KiB -> substitute", flush=True)
                CLONES_JSON.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                continue
            if name in out and out[name].get("clone_ok"):
                rec = out[name]
            else:
                print(f"cloning {name} ({c.get('default_branch')}) ...", flush=True)
                pinned_sha = (manifest.get("pinned_commits") or {}).get(name, {}).get("commit_sha")
                rec = clone_one(name, c["url"], c.get("default_branch") or "main", pinned_sha=pinned_sha)
                rec["language"] = group
                out[name] = rec
                print(f"  {'OK ' if rec.get('clone_ok') else 'ERR'} {name} {rec.get('commit_sha', '')[:12]} {rec.get('clone_seconds', '')}s {rec.get('checkout_bytes', 0) // 1048576}MB {rec.get('error', '')[:150]}", flush=True)
                CLONES_JSON.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            if not rec.get("clone_ok"):
                raise SystemExit(f"clone failed for {name}: {rec.get('error')}")
            metrics = in_scope_metrics(name, group)
            rec.update(metrics)
            over = []
            if metrics["in_scope_files"] > MAX_FILES:
                over.append(f"in_scope_files {metrics['in_scope_files']} > {MAX_FILES}")
            if metrics["in_scope_bytes"] > MAX_BYTES:
                over.append(f"in_scope_bytes {metrics['in_scope_bytes']} > {MAX_BYTES}")
            rec["size_cap_ok"] = not over
            if over:
                rec["size_cap_violation"] = over
                if name in manifest["selected"][group]:
                    dropped.append(name)
                    manifest["substitutions"].append({
                        "group": group, "dropped": name, "reason": "pre-registered size cap exceeded before scanning: " + "; ".join(over),
                        "replacement": None,
                    })
                print(f"  SIZE CAP EXCEEDED {name}: {over} -> substitute", flush=True)
                CLONES_JSON.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                continue
            print(f"  in-scope {name}: files={metrics['in_scope_files']} bytes={metrics['in_scope_bytes']} nonutf8={metrics['non_utf8_files']}", flush=True)
            accepted_final.append(name)
            # this accepted candidate fills the slot of the earliest dropped repository
            if dropped:
                d = dropped.pop(0)
                for s in manifest["substitutions"]:
                    if s["group"] == group and s["dropped"] == d and s["replacement"] is None:
                        s["replacement"] = name
        manifest["selected"][group] = accepted_final
        CLONES_JSON.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (HERE / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print("selected:", json.dumps(manifest["selected"], ensure_ascii=False))
    print("substitutions:", json.dumps(manifest["substitutions"], ensure_ascii=False))


if __name__ == "__main__":
    main()
