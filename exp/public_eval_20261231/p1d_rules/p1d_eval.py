#!/usr/bin/env python3
"""E4-P1d evaluation — re-run the P1d-refined extended scanner on the SAME E4-P1c validation corpus
and score it against the SAME E4-P1c labels.

Two profiles
------------
``--profile smoke``
    Scans only the 133 files referenced by the E4-P1c precision sample (100 findings) and recall
    sample (100 files -> 185 usage sites): 2.8 MB.  All 100 precision-labelled occurrences and all
    185 recall-labelled usage sites live in these files, so smoke reports the same paired
    precision/recall as full; only the corpus-wide totals / new-finding counts are a subset.
    Missing files are downloaded from raw.githubusercontent.com at the pinned commit SHAs.
``--profile full``
    Scans all 22,348 files of the 20-repository E4-P1c validation corpus (same file list as
    ``files_scanned_validation2.json``; same scanner call as E4-P1c with ``include_extended_rules=True``).
    Missing repositories are fetched at the pinned commit SHAs (shallow git fetch, codeload tarball
    fallback), so the corpus can be reconstructed from scratch.

What is measured (same corpus, same labels)
-------------------------------------------
precision (paired, same 100 labels)
    Every occurrence of the E4-P1c precision sample (seed 20261231, 100 of 1,380) carries a P1c
    TP/FP verdict.  P1d is re-run and, for each sampled occurrence, we record whether P1d still
    emits a finding of the same algorithm family on that repo:file:line.  The paired precision is
    TP_kept / (TP_kept + FP_kept); FP_resolved / TP_lost are reported separately with the reason.
recall (same 185 usage labels)
    Every usage site enumerated in the E4-P1c recall sample (100 files, 185 sites) is checked for a
    P1d finding on the same line whose rule family matches the usage family (same rule-family map
    as E4-P1c 06_finalize).  fixed / regressed / still_missed are reported.
new findings (unlabelled)
    Occurrence lines P1d emits beyond the P1c occurrence set are counted, grouped and a seeded
    review sample (+-3 lines of source) is written for optional human adjudication.  They are NOT
    folded into the paired precision figure (they are unlabelled), and the results say so.

Outputs (written into this directory, or --out-dir)
---------------------------------------------------
occurrences_{profile}.json            all P1d occurrences in scope
files_scanned_{profile}.json          per-repo staged/scanned/test-excluded counts, bytes, seconds
results_{profile}.json                metrics + deterministic_summary + deterministic_summary_sha256
error_categories_{profile}.json       FP causes (P1c taxonomy) / residual FN causes
precision_new_findings_sample_{profile}.json / .md   seeded review sample of unlabelled new findings
results.json / occurrences_full.json / ...             (full only: also copied to the un-suffixed names)

The deterministic summary excludes all wall-clock timings and absolute paths: two runs on the same
scanner, corpus and labels produce the same ``deterministic_summary_sha256``.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
P1C = HERE.parent / "p1c_rules"
sys.path.insert(0, str(REPO_ROOT / "poc"))
from src import scanner  # noqa: E402

SEED = 20261231
SAMPLE_N = 100

# Same rule-family map as E4-P1c 06_finalize_validation2.py
RULE_FAMILY = {
    "QMIG-R01": {"RSA"},
    "QMIG-R02": {"ECDSA", "EC"},
    "QMIG-R03": {"AES-CBC"},
    "QMIG-R04": {"SHA-1"},
    "QMIG-R05": {"MD5"},
    "QMIG-R06": {"TLS"},
    "QMIG-R07": {"TLS"},
    "QMIG-R08": {"RSA"},
    "QMIG-R09": {"EC", "ECDSA"},
    "QMIG-R10": {"ECDSA", "EC"},
    "QMIG-R11": {"NET"},
    "QMIG-R12": {"AES-CBC"},
}
RULE_IDS = [
    ("QMIG-R01", "RSA-2048"), ("QMIG-R02", "ECDSA-P256"), ("QMIG-R03", "AES-128-CBC"),
    ("QMIG-R04", "SHA-1"), ("QMIG-R05", "MD5"), ("QMIG-R06", "TLS-ECDHE-RSA-AES128-CBC-SHA"),
    ("QMIG-R07", "TLS-RSA-AES128-CBC-SHA256"), ("QMIG-R08", "RSA (legacy API)"),
    ("QMIG-R09", "EC (legacy API)"), ("QMIG-R10", "ECDSA (legacy API)"), ("QMIG-R11", "AESManaged (.NET)"),
    ("QMIG-R12", "AES-CBC"),
]


# ---------------------------------------------------------------------------
# P1c error taxonomy (E4-P1c FP 37 / FN 89), reused to classify P1d residuals
# ---------------------------------------------------------------------------

FP_CAUSE_BY_SAMPLE = {
    # Wycheproof test-vector file name string matched by the R02 quoted pattern (28)
    **{f"S{n:03d}": "test_vector_filename_string" for n in
       (7, 10, 11, 12, 22, 24, 25, 27, 28, 32, 33, 40, 41, 42, 49, 53, 54, 58, 61, 64, 70, 76, 80, 83, 87, 89, 96, 98)},
    # test code that the P1c selection rule did not exclude: jwcrypto/tests.py (5)
    **{f"S{n:03d}": "test_code_path_tests_py" for n in (9, 20, 36, 50, 90)},
    # besu src/test-support/SelfSignedP12Certificate.java (1)
    "S059": "test_code_path_test_support_dir",
    # error message text that quotes algorithm names as words (1)
    "S003": "message_text_quoted_token",
    # CLI option name (1)
    "S067": "cli_option_name_string",
    # type declaration only (1)
    "S055": "type_declaration_only",
}

FP_CAUSE_META = {
    "test_vector_filename_string": {
        "description": "Wycheproof test-vector file-name string (e.g. \"wycheproof/ecdsa_secp256r1_sha256_p1363_test61.json\") in a benchmark table; the R02 quoted pattern matched any quoted token containing secp256r1 (test data, not an algorithm use)",
        "rule_ids": ["QMIG-R02"], "repos": ["besu-eth/besu"], "p1d_response": "C1 whole-literal + file-reference literal filter",
    },
    "test_code_path_tests_py": {
        "description": "test module jwcrypto/tests.py (test JWK data / unit-test calls); P1c selection excluded test_*.py, *_test.py, conftest.py but not tests.py",
        "rule_ids": ["QMIG-R02", "QMIG-R09"], "repos": ["latchset/jwcrypto"], "p1d_response": "C4 test-path filter",
    },
    "test_code_path_test_support_dir": {
        "description": "test helper in besu src/test-support (SelfSignedP12Certificate); directory name not in the P1c exclusion list",
        "rule_ids": ["QMIG-R08"], "repos": ["besu-eth/besu"], "p1d_response": "C4 test-path filter",
    },
    "message_text_quoted_token": {
        "description": "error message literal 'algorithm must be one of \"rsa\", \"dsa\", \"ec\"' — a quoted word inside a longer message, not an algorithm operation",
        "rule_ids": ["QMIG-R08"], "repos": ["wbond/asn1crypto"], "p1d_response": "C1 whole-literal matching",
    },
    "cli_option_name_string": {
        "description": "CLI option name \"--Xsecp256k1-native-enabled\" — an option string, not an algorithm operation",
        "rule_ids": ["QMIG-R09"], "repos": ["besu-eth/besu"], "p1d_response": "C5 R09 literal token must be a curve name (not a --option)",
    },
    "type_declaration_only": {
        "description": "type declaration `private final SECP256K1.PublicKey pubKey;` — identifier/type reference with no algorithm operation",
        "rule_ids": ["QMIG-R09"], "repos": ["besu-eth/besu"], "p1d_response": "none (accepted residual; would need type-vs-call analysis)",
    },
}

FN_CAUSES = [
    ("ecdsa_name_map", "ECDSA OID/name map entries in asn1crypto/algos.py: '<digest>_ecdsa', '<digest>_ecdsa_plain', 'ecdsa' (67 sites in one file)",
     ["QMIG-R10"], "C2 R10 whole-literal ECDSA name forms"),
    ("ecdsa_bare_enum_or_string", "bare ECDSA enum constant (teku enum/case), ECDSA_* constants (ECDSA_SIGN, ECDSA_FIXED_ECDH), quoted \"ECDSA\" dispatch, quoted \"ecdsa\", \"WITHPLAIN-ECDSA\" (9 sites)",
     ["QMIG-R10"], "C2 R10 bare ECDSA / ECDSA_* constants + quoted ECDSA name forms"),
    ("ecdsa_cross_class_constant", "Signature.getInstance(JsseJce.SIGNATURE_ECDSA / SIGNATURE_RAWECDSA): constant defined in another class, so file-local constant propagation cannot resolve it (3 sites)",
     ["QMIG-R10"], "C2 R10 getInstance(...ECDSA...) identifier argument"),
    ("rsa_pkcs1_sha1_constant", "unquoted enum constant RSA_PKCS1_SHA1 in milo SecurityPolicyProfiles (2 sites)",
     ["QMIG-R08"], "C2 R08 RSA_PKCS1_* constants"),
    ("oid_only_map_entry", "OID-only map entries '1.2.840.113549.1.1.1' (rsaEncryption) and '1.3.14.3.2.26' (id-sha1) with no algorithm-name token (2 sites)",
     ["QMIG-R08", "QMIG-R04"], "C2 R08/R04 OID literals"),
    ("sha1_static_import_call", "static-imported bare sha1(...) helper call in milo (2 sites)",
     ["QMIG-R04"], "C2 R04 bare sha1(...) call"),
    ("hmacsha1_inner_class", "new PBKDF2Core.HmacSHA1() (JDK inner class reference, SHA-1) (1 site)",
     ["QMIG-R04"], "C2 R04 HmacSHA1 identifier"),
    ("md5_helper_call", "md5Hex(data) helper call in blade-tool DigestUtil (1 site)",
     ["QMIG-R05"], "C2 R05 md5-named helper call"),
    ("sha_alias_string", "MessageDigest.getInstance(\"SHA\") — JDK alias of SHA-1 (1 site)",
     ["QMIG-R04"], "C2 R04 MessageDigest.getInstance(\"SHA\")"),
    ("secp256r1_static_call", "SECP256R1.isNativeAvailable() static call on the curve class in besu CLI (1 site)",
     ["QMIG-R02"], "C2 R02 SECP256R1.<method>(...)"),
]


def classify_fn(usage: dict) -> str:
    md = (usage.get("miss_detail") or "").lower()
    desc = (usage.get("desc") or "").lower()
    both = md + " " + desc
    if "oid map name form" in md or "<digest>_ecdsa" in md:
        return "ecdsa_name_map"
    if "constant-indirected" in md:
        return "ecdsa_cross_class_constant"
    if "rsa_pkcs1_sha1" in both:
        return "rsa_pkcs1_sha1_constant"
    if "oid string without" in md:
        return "oid_only_map_entry"
    if "static-imported" in md:
        return "sha1_static_import_call"
    if "hmacsha1" in both:
        return "hmacsha1_inner_class"
    if "md5hex" in both:
        return "md5_helper_call"
    if "alias" in md and "sha" in md:
        return "sha_alias_string"
    if "secp256r1" in both:
        return "secp256r1_static_call"
    if "ecdsa" in both:
        return "ecdsa_bare_enum_or_string"
    return "other"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def wilson(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def slug(full_name: str) -> str:
    return full_name.replace("/", "__")


def sha256_json(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()


def load_p1c() -> dict:
    def rd(name: str):
        return json.loads((P1C / name).read_text(encoding="utf-8"))
    return {
        "manifest": rd("manifest.json"),
        "clones": rd("clones_validation2.json"),
        "p1c_occurrences": rd("occurrences_validation2.json"),
        "p1c_files": rd("files_scanned_validation2.json"),
        "p1c_results": rd("results.json"),
        "precision_sample": rd("precision_sample_validation2.json"),
        "precision_verdicts": rd("precision_verdicts_validation2.json"),
        "recall_sample": rd("recall_sample_validation2.json"),
        "recall_verdicts": rd("recall_verdicts_validation2.json"),
    }


def repo_order(p1c: dict) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for group in ("python", "java"):
        for name in p1c["manifest"]["selected"][group]:
            out.append((group, name))
    return out


def scope_files(p1c: dict, profile: str) -> tuple[dict[str, list[str]], dict[str, str], dict[str, str]]:
    """Return (files per repo, group per repo, commit per repo) for the profile's corpus."""
    groups = {name: g for g, name in repo_order(p1c)}
    commits = {name: p1c["clones"][name]["commit_sha"] for _, name in repo_order(p1c)}
    files: dict[str, list[str]] = {}
    if profile == "full":
        for _, name in repo_order(p1c):
            files[name] = sorted(p1c["p1c_files"][name]["copied_files"])
    else:
        wanted: dict[str, set[str]] = defaultdict(set)
        for r in p1c["precision_sample"]["records"]:
            wanted[r["repo"]].add(r["file"])
        for r in p1c["recall_sample"]["records"]:
            wanted[r["repo"]].add(r["file"])
        for name in groups:
            if name in wanted:
                files[name] = sorted(wanted[name])
    return files, groups, commits


# ---------------------------------------------------------------------------
# Corpus acquisition (pinned commit SHAs from clones_validation2.json)
# ---------------------------------------------------------------------------

def _run(cmd: list[str], timeout: int = 900) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def _fetch_repo(full_name: str, url: str, commit: str, dest: Path) -> dict:
    """Fetch one repository at the pinned commit: shallow git fetch by SHA, codeload tarball fallback."""
    t0 = time.perf_counter()
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.parent / (dest.name + ".tmp")
    if tmp.exists():
        shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    rec = {"repo": full_name, "commit_sha": commit, "dest": str(dest)}
    try:
        git_url = url if url.endswith(".git") else url + ".git"
        r1 = _run(["git", "-c", "core.autocrlf=false", "-c", "core.eol=lf", "-c", "core.longpaths=true", "-C", str(tmp), "init", "-q"])
        r2 = _run(["git", "-c", "core.autocrlf=false", "-c", "core.eol=lf", "-c", "core.longpaths=true", "-C", str(tmp), "remote", "add", "origin", git_url])
        r3 = _run(["git", "-c", "core.autocrlf=false", "-c", "core.eol=lf", "-c", "core.longpaths=true", "-C", str(tmp), "fetch", "--depth", "1", "--quiet", "origin", commit])
        ok = r1.returncode == 0 and r2.returncode == 0 and r3.returncode == 0
        if ok:
            r4 = _run(["git", "-c", "core.autocrlf=false", "-c", "core.eol=lf", "-c", "core.longpaths=true", "-C", str(tmp), "checkout", "--quiet", "FETCH_HEAD"])
            head = _run(["git", "-C", str(tmp), "rev-parse", "HEAD"]).stdout.strip()
            ok = r4.returncode == 0 and head == commit
        if ok:
            shutil.rmtree(dest, ignore_errors=True)
            tmp.rename(dest)
            (dest / ".p1d_complete").write_text(commit + "\n", encoding="utf-8")
            rec.update({"method": "git fetch --depth 1 origin <sha>", "ok": True, "seconds": round(time.perf_counter() - t0, 2)})
            return rec
        rec["git_error"] = (r3.stderr or r3.stdout or "git fetch failed").strip()[-400:]
    except Exception as e:  # noqa: BLE001
        rec["git_error"] = f"{type(e).__name__}: {e}"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    # codeload tarball of the exact commit
    tar_url = f"https://codeload.github.com/{full_name}/tar.gz/{commit}"
    tgz = dest.parent / (dest.name + ".tar.gz")
    ex = dest.parent / (dest.name + ".extract")
    try:
        req = urllib.request.Request(tar_url, headers={"User-Agent": "qmigrate-e4p1d-eval/1.0"})
        with urllib.request.urlopen(req, timeout=600) as resp, open(tgz, "wb") as fh:
            shutil.copyfileobj(resp, fh)
        if ex.exists():
            shutil.rmtree(ex, ignore_errors=True)
        ex.mkdir(parents=True)
        with tarfile.open(tgz, "r:gz") as tf:
            try:
                tf.extractall(ex, filter="tar")  # CPython 3.12+: no deprecation warning; safe member filter
            except TypeError:  # pragma: no cover - older CPython
                tf.extractall(ex)
        inner = next(ex.iterdir())
        shutil.rmtree(dest, ignore_errors=True)
        inner.rename(dest)
        (dest / ".p1d_complete").write_text(commit + "\n", encoding="utf-8")
        rec.update({"method": "codeload tarball at commit sha", "tarball_url": tar_url, "ok": True, "seconds": round(time.perf_counter() - t0, 2)})
    except Exception as e:  # noqa: BLE001
        rec.update({"ok": False, "tarball_error": f"{type(e).__name__}: {e}", "seconds": round(time.perf_counter() - t0, 2)})
    finally:
        tgz.unlink(missing_ok=True)
        shutil.rmtree(ex, ignore_errors=True)
    return rec


def _fetch_raw(full_name: str, commit: str, rel: str, dest: Path) -> None:
    url = f"https://raw.githubusercontent.com/{full_name}/{commit}/{urllib.parse.quote(rel, safe='/')}"
    req = urllib.request.Request(url, headers={"User-Agent": "qmigrate-e4p1d-eval/1.0"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        data = resp.read()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)


def _repo_present(dest: Path) -> bool:
    return dest.is_dir() and ((dest / ".git").exists() or (dest / ".p1d_complete").exists() or any(dest.iterdir()))


def ensure_corpus(profile: str, files: dict[str, list[str]], groups: dict[str, str], commits: dict[str, str],
                  repos_dir: Path, smoke_dir: Path, fetch: bool) -> dict:
    """Make sure every file in scope exists locally; fetch what is missing at the pinned commit."""
    log: dict = {"fetched_repos": [], "fetched_raw_files": 0, "missing_files": []}
    if profile == "full":
        missing_repos = []
        for name in files:
            dest = repos_dir / slug(name)
            if not _repo_present(dest):
                missing_repos.append(name)
        if missing_repos:
            if not fetch:
                raise SystemExit(f"corpus repositories missing and --no-fetch given: {missing_repos}")
            print(f"fetching {len(missing_repos)} repositories at pinned commits ...", flush=True)
            with ThreadPoolExecutor(max_workers=3) as ex:
                futs = {ex.submit(_fetch_repo, n, p1c_urls[n], commits[n], repos_dir / slug(n)): n for n in missing_repos}
                for fut in as_completed(futs):
                    n = futs[fut]
                    rec = fut.result()
                    log["fetched_repos"].append(rec)
                    print(f"  {'OK ' if rec.get('ok') else 'ERR'} {n} {rec.get('method', rec.get('git_error', ''))[:60]} {rec.get('seconds', '')}s", flush=True)
                    if not rec.get("ok"):
                        raise SystemExit(f"failed to fetch {n}: {rec}")
        for name in files:
            for rel in files[name]:
                if not (repos_dir / slug(name) / rel).is_file() and not (smoke_dir / slug(name) / rel).is_file():
                    log["missing_files"].append({"repo": name, "file": rel})
        if log["missing_files"]:
            raise SystemExit(f"{len(log['missing_files'])} corpus files missing after fetch, e.g. {log['missing_files'][:3]}")
    else:
        missing: list[tuple[str, str]] = []
        for name in files:
            for rel in files[name]:
                if not (repos_dir / slug(name) / rel).is_file() and not (smoke_dir / slug(name) / rel).is_file():
                    missing.append((name, rel))
        if missing:
            if not fetch:
                raise SystemExit(f"{len(missing)} files missing and --no-fetch given")
            print(f"fetching {len(missing)} labelled-subset files from raw.githubusercontent.com ...", flush=True)
            for name, rel in missing:
                _fetch_raw(name, commits[name], rel, smoke_dir / slug(name) / rel)
                log["fetched_raw_files"] += 1
    return log


p1c_urls: dict[str, str] = {}


def _locator(repos_dir: Path, smoke_dir: Path, name: str, mode: str):
    def locate(rel: str) -> Path:
        a = repos_dir / slug(name) / rel
        b = smoke_dir / slug(name) / rel
        if mode == "smoke":
            if b.is_file():
                return b
            if a.is_file():
                return a
            raise FileNotFoundError(str(b))
        if a.is_file():
            return a
        return b if b.is_file() else a
    return locate


# ---------------------------------------------------------------------------
# Scan
# ---------------------------------------------------------------------------

def _part_cache_path(profile: str, name: str) -> Path:
    return HERE / f"_scan_parts_{profile}" / f"{slug(name)}.json"


def scan_repo(profile: str, name: str, group: str, files: list[str], locator, scanner_sha: str, commit: str, no_cache: bool) -> dict:
    cache = _part_cache_path(profile, name)
    key = hashlib.sha256(json.dumps({"scanner_sha256": scanner_sha, "commit": commit, "files": files}, sort_keys=True).encode()).hexdigest()
    if profile == "full" and not no_cache and cache.exists():
        try:
            part = json.loads(cache.read_text(encoding="utf-8"))
            if part.get("key") == key:
                part["cached"] = True
                return part
        except Exception:  # noqa: BLE001
            pass
    tmp_root = Path(tempfile.mkdtemp(prefix="e4p1d_"))
    slug_name = slug(name)
    fx = tmp_root / slug_name
    base = fx / "legacy_code" / slug_name
    staged_bytes = 0
    copy0 = time.perf_counter()
    for rel in files:
        src = locator(rel)
        dst = base / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        staged_bytes += dst.stat().st_size
    copy_seconds = round(time.perf_counter() - copy0, 3)
    t0 = time.perf_counter()
    cbom = scanner.scan_fixtures(
        fx,
        application_name=f"e4p1d-{profile}-{slug_name}",
        include_extended_languages=(group == "java"),
        include_extended_rules=True,
    )
    scan_seconds = round(time.perf_counter() - t0, 3)
    occs: list[dict] = []
    for comp in cbom["components"]:
        props = {p["name"]: p["value"] for p in comp["properties"]}
        fixture_file = props["qmigrate:file"]
        repo_rel = "/".join(fixture_file.split("/")[2:])
        for occ in comp["evidence"]["occurrences"]:
            occs.append({
                "repo": name, "group": group, "rule_id": props["qmigrate:ruleId"],
                "algorithm": props["qmigrate:algorithm"], "file": repo_rel, "line": occ.get("line"),
                "snippet": occ.get("snippet", ""),
            })
    summary = cbom["qmigrate_summary"]
    scanned = sorted(summary["files_scanned"])
    staged_set = {f"legacy_code/{slug_name}/{rel}" for rel in files}
    scanner_skipped = sorted(staged_set - set(scanned))
    excluded = [p.split("/", 2)[2] for p in scanner_skipped]
    part = {
        "key": key, "repo": name, "group": group, "commit_sha": commit, "scanner_sha256": scanner_sha,
        "files_staged": len(files), "files_scanned": summary["files_scanned_count"],
        "test_path_excluded_files": excluded,
        "components_total": summary["components_total"], "occurrences_total": summary["occurrences_total"],
        "by_rule": {rid: v["occurrences"] for rid, v in summary.get("by_rule", {}).items()},
        "copied_bytes": staged_bytes, "copy_seconds": copy_seconds, "scan_seconds": scan_seconds,
        "occurrences": occs,
    }
    shutil.rmtree(tmp_root, ignore_errors=True)
    if profile == "full":
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps(part, ensure_ascii=False) + "\n", encoding="utf-8")
    return part


def run_scan(profile: str, files, groups, commits, repos_dir, smoke_dir, no_cache: bool) -> tuple[list[dict], list[dict]]:
    scanner_sha = hashlib.sha256((REPO_ROOT / "poc/src/scanner.py").read_bytes()).hexdigest()
    occurrences: list[dict] = []
    per_repo: list[dict] = []
    for name, repo_files in files.items():
        group = groups[name]
        locator = _locator(repos_dir, smoke_dir, name, profile)
        part = scan_repo(profile, name, group, repo_files, locator, scanner_sha, commits[name], no_cache)
        occurrences.extend(part["occurrences"])
        per_repo.append({k: v for k, v in part.items() if k not in ("occurrences", "key")})
        print(f"  {group:6} {name:40} staged={part['files_staged']:5} scanned={part['files_scanned']:5} "
              f"test-excluded={len(part['test_path_excluded_files']):3} occ={part['occurrences_total']:4} "
              f"scan={part['scan_seconds']}s{'' if not part.get('cached') else ' (cached)'}", flush=True)
    occurrences.sort(key=lambda o: (o["repo"], o["file"], o["line"] or 0, o["rule_id"]))
    return occurrences, per_repo


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

def rules_per_line(occ: list[dict]) -> dict[tuple[str, str, int | None], set[str]]:
    idx: dict[tuple[str, str, int | None], set[str]] = defaultdict(set)
    for o in occ:
        idx[(o["repo"], o["file"], o["line"])].add(o["rule_id"])
    return idx


def precision_paired(p1c: dict, occ: list[dict], excluded_pairs: set[tuple[str, str]]) -> dict:
    idx = rules_per_line(occ)
    kept_tp, kept_fp = [], []
    resolved_fp, lost_tp = [], []
    by_rule = defaultdict(lambda: {"TP_kept": 0, "FP_kept": 0, "FP_resolved": 0, "TP_lost": 0})
    for r in p1c["precision_sample"]["records"]:
        key = f"S{r['sample_no']:03d}"
        verdict, reason = p1c["precision_verdicts"][key]
        fam = RULE_FAMILY.get(r["rule_id"], set())
        hits = sorted(rid for rid in idx.get((r["repo"], r["file"], r["line"]), set()) if RULE_FAMILY.get(rid, set()) & fam)
        item = {"sample_no": key, "repo": r["repo"], "file": r["file"], "line": r["line"],
                "rule_id": r["rule_id"], "verdict_p1c": verdict, "reason_p1c": reason,
                "p1d_rules": hits, "still_fires": bool(hits),
                "fp_cause": FP_CAUSE_BY_SAMPLE.get(key) if verdict == "FP" else None}
        if verdict == "TP":
            (kept_tp if hits else lost_tp).append(item)
            by_rule[r["rule_id"]]["TP_kept" if hits else "TP_lost"] += 1
        else:
            (kept_fp if hits else resolved_fp).append(item)
            by_rule[r["rule_id"]]["FP_kept" if hits else "FP_resolved"] += 1
    n = len(kept_tp) + len(kept_fp)
    lo, hi = wilson(len(kept_tp), n)
    return {
        "population_p1c": p1c["precision_sample"]["population_size"],
        "sample_size": len(p1c["precision_sample"]["records"]),
        "TP_called_by_p1c": len(kept_tp) + len(lost_tp),
        "FP_called_by_p1c": len(kept_fp) + len(resolved_fp),
        "TP_kept": len(kept_tp), "FP_kept": len(kept_fp),
        "FP_resolved": len(resolved_fp), "TP_lost": len(lost_tp),
        "precision_paired": round(len(kept_tp) / n, 4) if n else None,
        "precision_paired_wilson95": [round(lo, 4), round(hi, 4)],
        "by_rule": {k: dict(v) for k, v in sorted(by_rule.items())},
        "tp_lost_detail": [{**x, "test_path_excluded": (x["repo"], x["file"]) in excluded_pairs} for x in lost_tp],
        "fp_kept_detail": kept_fp,
        "fp_resolved_detail": resolved_fp,
    }


def recall_paired(p1c: dict, occ: list[dict]) -> dict:
    idx = rules_per_line(occ)
    p1c_idx = rules_per_line(p1c["p1c_occurrences"])
    fam_total, fam_det, fam_p1c_det = Counter(), Counter(), Counter()
    detected = 0
    total = 0
    fixed, regressed, still_missed = [], [], []
    for r in p1c["recall_sample"]["records"]:
        key = f"R{r['sample_no']:03d}"
        for u in p1c["recall_verdicts"].get(key, []):
            total += 1
            line_key = (r["repo"], r["file"], u["line"])
            hits = sorted(rid for rid in idx.get(line_key, set()) if u["family"] in RULE_FAMILY.get(rid, set()))
            was = sorted(rid for rid in p1c_idx.get(line_key, set()) if u["family"] in RULE_FAMILY.get(rid, set()))
            det = bool(hits)
            fam_total[u["family"]] += 1
            if was:
                fam_p1c_det[u["family"]] += 1
            if det:
                detected += 1
                fam_det[u["family"]] += 1
            item = {"id": key, "repo": r["repo"], "file": r["file"], "line": u["line"], "family": u["family"],
                    "desc": u.get("desc", ""), "miss_detail_p1c": u.get("miss_detail", ""),
                    "p1d_rules": hits, "p1c_rules": was,
                    "fn_cause": None if det else classify_fn(u)}
            if det and not was:
                fixed.append(item)
            elif not det and was:
                regressed.append(item)
            elif not det:
                still_missed.append(item)
    lo, hi = wilson(detected, total)
    # P1c baseline detection recomputed from occurrences_validation2.json with the same matching
    p1c_det = 0
    for r in p1c["recall_sample"]["records"]:
        key = f"R{r['sample_no']:03d}"
        for u in p1c["recall_verdicts"].get(key, []):
            if any(u["family"] in RULE_FAMILY.get(rid, set()) for rid in p1c_idx.get((r["repo"], r["file"], u["line"]), set())):
                p1c_det += 1
    still_by_cause = Counter(m["fn_cause"] for m in still_missed)
    return {
        "usages_total": total,
        "p1c_detected_baseline": p1c_det,
        "p1d_detected": detected,
        "recall": round(detected / total, 4) if total else None,
        "recall_wilson95": [round(lo, 4), round(hi, 4)],
        "by_family": {k: {"usages": v, "p1c_detected": fam_p1c_det.get(k, 0), "p1d_detected": fam_det.get(k, 0)} for k, v in fam_total.most_common()},
        "fixed": len(fixed), "regressed": len(regressed), "still_missed": len(still_missed),
        "fixed_detail": fixed, "regressed_detail": regressed,
        "still_missed_by_cause": dict(still_by_cause),
        "still_missed_detail": still_missed,
    }


def find_diff(p1c: dict, occ: list[dict], scope: dict[str, set[str]] | None) -> dict:
    p1c_occ = p1c["p1c_occurrences"]
    if scope is not None:
        p1c_occ = [o for o in p1c_occ if o["file"] in scope.get(o["repo"], set())]
    a = rules_per_line(p1c_occ)
    b = rules_per_line(occ)
    retained = lost = new = 0
    lost_items, new_items = [], []
    for key, fams in a.items():
        fam_set = set().union(*(RULE_FAMILY.get(r, set()) for r in fams))
        hits = b.get(key, set())
        if any(RULE_FAMILY.get(r, set()) & fam_set for r in hits):
            retained += 1
        else:
            lost += 1
            lost_items.append({"repo": key[0], "file": key[1], "line": key[2], "rules": sorted(fams)})
    for key, fams in b.items():
        fam_set = set().union(*(RULE_FAMILY.get(r, set()) for r in fams))
        hits = a.get(key, set())
        if any(RULE_FAMILY.get(r, set()) & fam_set for r in hits):
            continue
        new += 1
        new_items.append({"repo": key[0], "file": key[1], "line": key[2], "rules": sorted(fams)})
    new_items.sort(key=lambda x: (x["repo"], x["file"], x["line"] or 0))
    lost_items.sort(key=lambda x: (x["repo"], x["file"], x["line"] or 0))
    return {"p1c_lines_in_scope": len(a), "p1d_lines": len(b), "retained": retained, "lost": lost, "new": new,
            "lost_items": lost_items, "new_items": new_items}


def fp_category(reason: str) -> str:
    """Same coarse FP categories as E4-P1c 06_finalize_validation2.py."""
    r = reason.lower()
    if "import" in r:
        return "import_statement"
    if "comment" in r or "javadoc" in r or "docstring" in r:
        return "comment_doc"
    if "rule_false_match" in r or "different algorithm" in r:
        return "rule_false_match"
    if "sample data" in r or "test data" in r or "test-vector" in r or "test vector" in r:
        return "sample_data"
    if "test code" in r or "test module" in r or "unit test" in r or "fuzz" in r:
        return "test_code"
    if "header" in r or "protocol" in r or "attribute name" in r or "file extension" in r or "resource key" in r or "property" in r or "option name" in r or "string constant" in r or "file name" in r:
        return "string_identifier_not_algorithm"
    return "other"


def draw_population_sample(occurrences: list[dict], occ_digest: str, locators: dict, out_dir: Path):
    """Fresh precision sample of the FULL P1d occurrence population (seed 20261231).

    Same procedure as E4-P1c 04_sample_precision_validation2.py: population order = occurrences list
    sorted by (repo, file, line, rule_id); random.Random(SEED).sample(range(n), min(100, n)); each record
    carries +-3 lines of source context.  Verdicts live in precision_verdicts_p1d_full.json.
    """
    n = len(occurrences)
    rng = random.Random(SEED)
    k = min(SAMPLE_N, n)
    idxs = rng.sample(range(n), k) if n else []
    records = []
    md = [f"# E4-P1d full-population precision review sheet (seed {SEED}) — population {n}, sample {k}", ""]
    for no, i in enumerate(idxs, start=1):
        o = occurrences[i]
        lines: list[str] = []
        try:
            lines = locators[o["repo"]](o["file"]).read_text(encoding="utf-8").splitlines()
        except Exception:  # noqa: BLE001
            pass
        ln = o["line"] or 1
        lo, hi = max(1, ln - 3), min(len(lines), ln + 3)
        ctx = [{"lineno": j, "text": lines[j - 1], "is_match": j == ln} for j in range(lo, hi + 1)]
        records.append({"sample_no": f"S{no:03d}", "population_index": i, "repo": o["repo"], "file": o["file"],
                        "line": o["line"], "rule_id": o["rule_id"], "algorithm": o["algorithm"],
                        "snippet": o.get("snippet", ""), "context": ctx, "verdict": None, "reason": None})
        md.append(f"## S{no:03d} | {o['rule_id']} {o['algorithm']} | {o['repo']} :: {o['file']}:{o['line']}")
        md.append("```")
        for c in ctx:
            md.append(f"{'>>' if c['is_match'] else '  '}{c['lineno']:>5}| {c['text'][:220]}")
        md.append("```")
    doc = {"run_tag": "p1d_full_population", "seed": SEED, "population_size": n, "sample_size": k,
           "occurrences_digest": occ_digest,
           "draw": "random.Random(seed).sample(range(population_size), sample_size); population order = occurrences.json order (repo, file, line, rule_id)",
           "records": records}
    (out_dir / "precision_sample_p1d_full.json").write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    (out_dir / "precision_review_p1d_full.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return doc


def merge_population_verdicts(sample_doc: dict, verdicts_path: Path) -> dict:
    """Merge reviewed verdicts (same rubric as E4-P1c) for the fresh full-population sample."""
    if not verdicts_path.exists():
        return {"status": "verdicts_missing", "verdicts_file": verdicts_path.name}
    ver = json.loads(verdicts_path.read_text(encoding="utf-8"))
    if ver.get("occurrences_digest") != sample_doc["occurrences_digest"]:
        return {"status": "digest_mismatch", "verdicts_file": verdicts_path.name,
                "verdicts_digest": ver.get("occurrences_digest"), "sample_digest": sample_doc["occurrences_digest"]}
    verdicts = ver["verdicts"]
    records = sample_doc["records"]
    missing = [r["sample_no"] for r in records if r["sample_no"] not in verdicts]
    if missing:
        return {"status": "incomplete", "missing": missing, "verdicts_file": verdicts_path.name}
    tp = fp = 0
    cat = Counter()
    by_rule = defaultdict(lambda: {"TP": 0, "FP": 0})
    fp_items = []
    for r in records:
        verdict, reason = verdicts[r["sample_no"]]
        r["verdict"] = verdict
        r["reason"] = reason
        r["fp_category"] = fp_category(reason) if verdict == "FP" else None
        by_rule[r["rule_id"]][verdict] += 1
        if verdict == "TP":
            tp += 1
        else:
            fp += 1
            cat[r["fp_category"]] += 1
            fp_items.append({"sample_no": r["sample_no"], "rule_id": r["rule_id"], "repo": r["repo"],
                             "file": r["file"], "line": r["line"], "reason": reason, "fp_category": r["fp_category"]})
    n = tp + fp
    lo, hi = wilson(tp, n)
    return {
        "status": "merged", "verdicts_file": verdicts_path.name, "sample_file": "precision_sample_p1d_full.json",
        "review_sheet": "precision_review_p1d_full.md",
        "seed": sample_doc["seed"], "population_size": sample_doc["population_size"], "sample_size": n,
        "occurrences_digest": sample_doc["occurrences_digest"],
        "TP": tp, "FP": fp, "precision": round(tp / n, 4) if n else None,
        "precision_wilson95": [round(lo, 4), round(hi, 4)],
        "fp_categories": dict(cat), "by_rule": {k: dict(v) for k, v in sorted(by_rule.items())},
        "fp_items": fp_items,
    }


def new_findings_sample(p1c: dict, new_items: list[dict], occ: list[dict], locator_by_repo: dict, out_json: Path, out_md: Path) -> dict:
    n = len(new_items)
    k = min(SAMPLE_N, n)
    rng = random.Random(SEED)
    idx = rng.sample(range(n), k) if n else []
    occ_by_key: dict[tuple, list[dict]] = defaultdict(list)
    for o in occ:
        occ_by_key[(o["repo"], o["file"], o["line"])].append(o)
    records = []
    md = [f"# E4-P1d new-findings precision review sample (seed {SEED}) — population {n}, sample {k}", ""]
    for no, i in enumerate(idx, start=1):
        it = new_items[i]
        o = occ_by_key[(it["repo"], it["file"], it["line"])][0]
        lines = []
        try:
            lines = locator_by_repo[it["repo"]](it["file"]).read_text(encoding="utf-8").splitlines()
        except Exception:  # noqa: BLE001
            pass
        ln = it["line"] or 1
        lo, hi = max(1, ln - 3), min(len(lines), ln + 3)
        ctx = [{"lineno": j, "text": lines[j - 1], "is_match": j == ln} for j in range(lo, hi + 1)]
        records.append({"sample_no": f"N{no:03d}", "population_index": i, "repo": it["repo"], "file": it["file"],
                        "line": it["line"], "rules": it["rules"], "snippet": o.get("snippet", ""), "context": ctx,
                        "verdict": None, "reason": None})
        md.append(f"## N{no:03d} | {','.join(it['rules'])} | {it['repo']} :: {it['file']}:{it['line']}")
        md.append("```")
        for c in ctx:
            md.append(f"{'>>' if c['is_match'] else '  '}{c['lineno']:>5}| {c['text'][:220]}")
        md.append("```")
    doc = {"run_tag": "p1d_new_findings", "seed": SEED, "population_size": n, "sample_size": k,
           "draw": "random.Random(seed).sample(range(population_size), sample_size); population order = sorted new_items",
           "records": records}
    out_json.write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    out_md.write_text("\n".join(md) + "\n", encoding="utf-8")
    return {"population": n, "sample": k, "sample_file": out_json.name, "review_sheet": out_md.name}


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    ap = argparse.ArgumentParser(description="E4-P1d evaluation on the E4-P1c validation corpus and labels")
    ap.add_argument("--profile", choices=["smoke", "full"], required=True)
    ap.add_argument("--repos-dir", type=Path, default=Path(os.environ.get("E4P1D_REPOS_DIR", REPO_ROOT / ".e4p1d_cache" / "repos")))
    ap.add_argument("--smoke-dir", type=Path, default=Path(os.environ.get("E4P1D_SMOKE_DIR", REPO_ROOT / ".e4p1d_cache" / "smoke_files")))
    ap.add_argument("--out-dir", type=Path, default=HERE)
    ap.add_argument("--no-fetch", action="store_true", help="never touch the network; fail if corpus files are missing")
    ap.add_argument("--no-cache", action="store_true", help="ignore per-repo full-scan cache")
    ap.add_argument("--no-new-sample", action="store_true", help="skip the new-findings review sheet")
    ap.add_argument("--no-population-sample", action="store_true", help="skip the fresh full-population precision sample/merge")
    args = ap.parse_args()
    profile = args.profile
    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    p1c = load_p1c()
    for _, name in repo_order(p1c):
        p1c_urls[name] = p1c["clones"][name].get("url") or f"https://github.com/{name}"
    files, groups, commits = scope_files(p1c, profile)
    scanner_sha = hashlib.sha256((REPO_ROOT / "poc/src/scanner.py").read_bytes()).hexdigest()

    print(f"E4-P1d profile={profile} scanner_sha256={scanner_sha}", flush=True)
    print(f"repos={len(files)} files_in_scope={sum(len(v) for v in files.values())}", flush=True)
    t0 = time.perf_counter()
    fetch_log = ensure_corpus(profile, files, groups, commits, args.repos_dir, args.smoke_dir, fetch=not args.no_fetch)
    occurrences, per_repo = run_scan(profile, files, groups, commits, args.repos_dir, args.smoke_dir, args.no_cache)
    total_seconds = round(time.perf_counter() - t0, 3)

    excluded_pairs = {(r["repo"], f) for r in per_repo for f in r["test_path_excluded_files"]}
    prec = precision_paired(p1c, occurrences, excluded_pairs)
    rec = recall_paired(p1c, occurrences)
    scope = {name: set(lst) for name, lst in files.items()} if profile == "smoke" else None
    diff = find_diff(p1c, occurrences, scope)

    # recall labels that the P1d new findings hit (known TP by label)
    usage_lines = set()
    for r in p1c["recall_sample"]["records"]:
        for u in p1c["recall_verdicts"].get(f"R{r['sample_no']:03d}", []):
            usage_lines.add((r["repo"], r["file"], u["line"]))
    new_on_labeled_usage = [x for x in diff["new_items"] if (x["repo"], x["file"], x["line"]) in usage_lines]

    # FP / FN classification
    kept_fp_by_cause = Counter(x["fp_cause"] for x in prec["fp_kept_detail"])
    err_cat = {
        "profile": profile,
        "p1c_fp_causes_reference": {
            "counts": dict(Counter(FP_CAUSE_BY_SAMPLE.values())),
            "meta": FP_CAUSE_META,
        },
        "p1d_fp_kept_by_cause": dict(kept_fp_by_cause),
        "p1d_fp_resolved_count": prec["FP_resolved"],
        "p1d_tp_lost_count": prec["TP_lost"],
        "p1d_tp_lost_by_cause": dict(Counter("test_path_filter" if x["test_path_excluded"] else "other" for x in prec["tp_lost_detail"])),
        "fn_causes_reference": {cid: {"description": d, "rules": r, "p1d_response": resp} for cid, d, r, resp in FN_CAUSES},
        "p1d_still_missed_by_cause": rec["still_missed_by_cause"],
        "p1d_fixed_count": rec["fixed"],
    }
    (out_dir / f"error_categories_{profile}.json").write_text(json.dumps(err_cat, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # fresh precision sample over the full P1d occurrence population (full profile only)
    locators = {name: _locator(args.repos_dir, args.smoke_dir, name, profile) for name in files}
    fresh = None
    if profile == "full" and not args.no_population_sample:
        occ_digest_tmp = sha256_json([[o["repo"], o["file"], o["line"], o["rule_id"]] for o in occurrences])
        sample_doc = draw_population_sample(occurrences, occ_digest_tmp, locators, out_dir)
        fresh = merge_population_verdicts(sample_doc, out_dir / "precision_verdicts_p1d_full.json")
        if fresh.get("status") == "merged":
            (out_dir / "precision_sample_p1d_full.json").write_text(json.dumps(sample_doc, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        print(f"fresh full-population precision sample: {fresh.get('status')}", flush=True)

    # new-findings review sample
    new_sample_meta = None
    if not args.no_new_sample:
        new_sample_meta = new_findings_sample(
            p1c, diff["new_items"], occurrences, locators,
            out_dir / f"precision_new_findings_sample_{profile}.json",
            out_dir / f"precision_new_findings_review_{profile}.md",
        )

    occ_digest = sha256_json([[o["repo"], o["file"], o["line"], o["rule_id"]] for o in occurrences])
    by_rule = Counter(o["rule_id"] for o in occurrences)
    by_rule_map = {rid: by_rule.get(rid, 0) for rid, _ in RULE_IDS}
    n_staged = sum(r["files_staged"] for r in per_repo)
    n_scanned = sum(r["files_scanned"] for r in per_repo)
    n_excluded = sum(len(r["test_path_excluded_files"]) for r in per_repo)
    bytes_staged = sum(r["copied_bytes"] for r in per_repo)
    p1c_copied_bytes = p1c["p1c_results"]["validation"]["totals"]["copied_bytes"]
    corpus_bytes_match_p1c = (bytes_staged == p1c_copied_bytes) if profile == "full" else None
    if profile == "full" and not corpus_bytes_match_p1c:
        print(f"WARNING: staged bytes {bytes_staged} != P1c copied_bytes {p1c_copied_bytes} (line endings / checkout differences?)", flush=True)
    summary = {
        "experiment": "E4-P1d",
        "profile": profile,
        "scanner_sha256": scanner_sha,
        "corpus": {
            "repos": len(per_repo),
            "files_in_scope": n_staged,
            "files_scanned": n_scanned,
            "test_path_excluded_files": n_excluded,
            "bytes_staged": bytes_staged,
            "bytes_staged_equals_p1c_copied_bytes": corpus_bytes_match_p1c,
            "p1c_occurrence_lines_in_scope": diff["p1c_lines_in_scope"],
            "p1d_occurrence_lines": diff["p1d_lines"],
            "p1d_occurrences": len(occurrences),
            "p1d_by_rule": by_rule_map,
            "p1d_occurrences_digest": occ_digest,
        },
        "precision_same_label_sample": {k: prec[k] for k in (
            "population_p1c", "sample_size", "TP_called_by_p1c", "FP_called_by_p1c", "TP_kept", "FP_kept",
            "FP_resolved", "TP_lost", "precision_paired", "precision_paired_wilson95", "by_rule")},
        "recall_same_labels": {k: rec[k] for k in (
            "usages_total", "p1c_detected_baseline", "p1d_detected", "recall", "recall_wilson95",
            "by_family", "fixed", "regressed", "still_missed", "still_missed_by_cause")},
        "findings_diff": {"p1c_lines_in_scope": diff["p1c_lines_in_scope"], "p1d_lines": diff["p1d_lines"],
                          "retained": diff["retained"], "lost": diff["lost"], "new": diff["new"],
                          "new_on_labeled_usage_lines": len(new_on_labeled_usage)},
        "precision_fresh_population_sample": (
            {k: fresh[k] for k in ("status", "population_size", "sample_size", "TP", "FP", "precision",
                                   "precision_wilson95", "fp_categories", "by_rule") if k in fresh}
            if fresh is not None else None),
    }
    summary_sha = sha256_json(summary)

    results = {
        "meta": {
            "experiment": "E4-P1d — rule/filter refinement of the extended scanner, evaluated on the SAME E4-P1c validation corpus and labels",
            "profile": profile,
            "date": "2026-12-31",
            "protocol": "documents/qmigrate_public_eval_protocol_20261231.md (E4-P1 prior); E4-P1d brief 2026-12-31",
            "scanner_source": "poc/src/scanner.py (extended rules v3, include_extended_rules=True)",
            "scanner_version": scanner.SCANNER_VERSION,
            "scanner_sha256": scanner_sha,
            "label_source": "exp/public_eval_20261231/p1c_rules/{precision,recall}_{sample,verdicts}_validation2.json (same labels as E4-P1c)",
            "p1c_scanner_sha256": p1c["p1c_results"].get("scanner_sha256"),
            "seed": SEED,
            "call": "scan_fixtures(<tmp>, application_name='e4p1d-<profile>-<owner__name>', include_extended_languages=<group=='java'>, include_extended_rules=True)",
            "fixture_layout": "<tmp>/legacy_code/<owner__name>/<repo-relative path>",
            "scope": "all 22,348 files of files_scanned_validation2.json" if profile == "full" else "the 133 files referenced by the P1c precision and recall samples (all 100 labelled findings and all 185 labelled usage sites are inside these files)",
            "in_sample_caveat": "P1d rules were designed from the E4-P1c error analysis of this same corpus and label set; all P1d figures are therefore in-sample (development) figures, not a fresh held-out validation.",
            "criteria": {"precision_min": 0.85, "recall_min": 0.70},
            "fetch": fetch_log,
            "total_seconds": total_seconds,
        },
        "precision_same_label_sample": prec,
        "recall_same_labels": rec,
        "findings_diff": {**{k: v for k, v in diff.items() if k not in ("lost_items", "new_items")},
                          "lost_items": diff["lost_items"], "new_items": diff["new_items"],
                          "new_on_labeled_usage_lines": len(new_on_labeled_usage)},
        "new_findings_review_sample": new_sample_meta,
        "precision_fresh_population_sample": fresh,
        "error_categories_file": f"error_categories_{profile}.json",
        "repos": per_repo,
        "deterministic_summary": summary,
        "deterministic_summary_sha256": summary_sha,
    }
    (out_dir / f"occurrences_{profile}.json").write_text(json.dumps(occurrences, ensure_ascii=False) + "\n", encoding="utf-8")
    (out_dir / f"files_scanned_{profile}.json").write_text(json.dumps(per_repo, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    (out_dir / f"results_{profile}.json").write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if profile == "full":
        shutil.copyfile(out_dir / f"results_{profile}.json", out_dir / "results.json")

    print("\n=== PRECISION (paired, same 100 P1c labels) ===")
    print(json.dumps(results["deterministic_summary"]["precision_same_label_sample"], ensure_ascii=False, indent=1))
    print("=== RECALL (same 185 P1c usage labels) ===")
    print(json.dumps(results["deterministic_summary"]["recall_same_labels"], ensure_ascii=False, indent=1))
    print("=== FINDINGS DIFF ===")
    print(json.dumps(results["deterministic_summary"]["findings_diff"], ensure_ascii=False, indent=1))
    if fresh is not None:
        print("=== FRESH FULL-POPULATION PRECISION SAMPLE ===")
        print(json.dumps({k: v for k, v in fresh.items() if k != "fp_items"}, ensure_ascii=False, indent=1))
    print(f"\nDETERMINISTIC_SUMMARY_SHA256 {summary_sha}")


if __name__ == "__main__":
    main()
