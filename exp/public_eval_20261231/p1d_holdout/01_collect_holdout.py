#!/usr/bin/env python3
"""E4-P1d held-out step 1 — held-out corpus candidate collection and selection.

Pre-registered selection rule: see holdout_protocol.md §2.  This script selects NEW repositories
that do not overlap (repository, owner, file) with the 60 repositories of E4-P1 / E4-P1b / E4-P1c:

  Python (8): gh search repos cryptography language:python stars:>=100 pushed:>=2025-12-31
              --sort stars --order desc --limit 100 -> filters -> top 8 by stars.
  Java   (8): 5-keyword code-search fallback (same as E4-P1c) -> repository union -> GraphQL
              metadata -> filters (stars >= 200) -> top 8 by stars.

Bias exclusions (pre-registered, keyword-matched over the description, recorded per candidate):
  crypto algorithm/library implementations, bindings, wrappers; test-vector/CTF/writeup/awesome/
  book/course/attack/brute-force collections; specifications, IaC modules, agent skills, crypto
  inventory / migration meta-tools.

Outputs: manifest.json, raw/holdout_*.json
"""
from __future__ import annotations

import json
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
RAW = HERE / "raw"
P1 = HERE.parent / "p1_code"
P1B = HERE.parent / "p1b_rules"
P1C = HERE.parent / "p1c_rules"
CUTOFF = "2025-12-31T00:00:00Z"
PER_LANGUAGE = 8
PY_MIN_STARS = 100
JAVA_MIN_STARS = 200
JSON_FIELDS = "fullName,stargazersCount,license,pushedAt,defaultBranch,isArchived,isFork,description,size,url,createdAt,updatedAt"
PY_QUERY = [
    "gh", "search", "repos", "cryptography", "language:python", f"stars:>={PY_MIN_STARS}",
    "pushed:>=2025-12-31", "--sort", "stars", "--order", "desc", "--limit", "100",
    "--json", JSON_FIELDS,
]
JAVA_CODE_QUERIES = [
    "javax.crypto",
    "javax.crypto.Cipher",
    "javax.crypto.spec",
    "javax.crypto.KeyGenerator",
    "javax.crypto.CipherInputStream",
]

BIAS_RULES: list[tuple[str, str, str]] = [
    ("crypto_library_implementation", r"\bcrypto(graphic)? library\b", "cryptographic library/implementation"),
    ("crypto_library_implementation", r"\bcryptographic library\b", "cryptographic library/implementation"),
    ("crypto_library_implementation", r"\blibrary for\b", "library implementation"),
    ("crypto_library_implementation", r"\bpython library\b", "python library implementation"),
    ("crypto_library_implementation", r"\b(implementation|implementations) of\b", "algorithm implementation"),
    ("crypto_library_implementation", r"\bpython implementation\b", "algorithm implementation"),
    ("crypto_library_implementation", r"\bpure[- ]python implementation\b", "algorithm implementation"),
    ("crypto_library_implementation", r"\breference implementation\b", "reference implementation"),
    ("crypto_library_implementation", r"\bbindings? for\b", "binding/wrapper"),
    ("crypto_library_implementation", r"\bwrapper around\b", "binding/wrapper"),
    ("crypto_library_implementation", r"\bprimitives\b", "crypto primitives library"),
    ("crypto_library_implementation", r"\bencryption library\b", "encryption library"),
    ("crypto_library_implementation", r"\belliptic curve\b", "elliptic-curve algorithm implementation"),
    ("crypto_library_implementation", r"\bhash (function|suite)\b", "hash function implementation"),
    ("crypto_library_implementation", r"\bpost-quantum cryptography for\b", "PQC library implementation"),
    ("crypto_library_implementation", r"\bframework for rapid prototyping\b", "crypto framework implementation"),
    ("crypto_library_implementation", r"\bpackage designed to expose\b", "crypto library"),
    ("crypto_library_implementation", r"\bsource code for multiple jdk\b", "standard-library source copy (JDK)"),
    ("crypto_library_implementation", r"\bandroid\.jar\b|android\.jar", "Android framework jar/source dump"),
    ("test_vector_or_collection", r"\bdata[- ]structures[- ]and[- ]algorithms\b", "algorithm exercise collection"),
    ("test_vector_or_collection", r"\bpractice\b", "practice/exercise repository"),
    ("test_vector_or_collection", r"\btutorial\b|_tutorial\b", "tutorial/course repository"),
    ("test_vector_or_collection", r"\bctf\b", "CTF collection"),
    ("test_vector_or_collection", r"\bwrite-?ups?\b", "CTF writeups"),
    ("test_vector_or_collection", r"\btest vectors?\b", "test vectors"),
    ("test_vector_or_collection", r"\bawesome\b", "awesome/curated list"),
    ("test_vector_or_collection", r"\bcurated\b", "awesome/curated list"),
    ("test_vector_or_collection", r"\bbook\b", "book"),
    ("test_vector_or_collection", r"\bcourse\b", "course material"),
    ("test_vector_or_collection", r"\bchallenge", "challenge collection"),
    ("test_vector_or_collection", r"\battack", "attack/brute-force tool"),
    ("test_vector_or_collection", r"\bbrute[- ]?force\b", "attack/brute-force tool"),
    ("test_vector_or_collection", r"\bexploit\b", "attack/brute-force tool"),
    ("test_vector_or_collection", r"\bdenial of service\b", "attack/brute-force tool"),
    ("spec_infra_or_meta_tool", r"\bspecification\b", "specification document"),
    ("spec_infra_or_meta_tool", r"\bterraform\b", "infrastructure-as-code module"),
    ("spec_infra_or_meta_tool", r"\bagent skill\b", "agent skill (meta tool)"),
    ("spec_infra_or_meta_tool", r"\binventory\b", "crypto-inventory meta tool"),
    ("spec_infra_or_meta_tool", r"\bmigration planning\b", "migration meta tool"),
]


def run_json(args: list[str], timeout: int = 180, cache: Path | None = None):
    if cache is not None and cache.exists() and cache.stat().st_size > 0:
        return json.loads(cache.read_text(encoding="utf-8"))
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {' '.join(args)}\n{p.stderr[:500]}")
    return json.loads(p.stdout)


def bias_reasons(description: str | None, full_name: str | None = None) -> list[dict]:
    desc = ((description or "") + " " + (full_name or "")).lower()
    hits = []
    for cat, rx, label in BIAS_RULES:
        if re.search(rx, desc):
            hits.append({"category": cat, "pattern": rx, "label": label})
    return hits


def evaluate_rows(rows: list[dict], used: set[str], used_owners: set[str], *, min_stars: int) -> list[dict]:
    out = []
    for rank, r in enumerate(rows, start=1):
        full = r["fullName"]
        owner = full.split("/", 1)[0]
        lic = r.get("license") or None
        reasons = []
        if lic is None or not lic.get("key"):
            lic = None
            reasons.append("no license (license field empty)")
        if (r.get("pushedAt") or "") < CUTOFF:
            reasons.append(f"pushedAt {r.get('pushedAt')} older than cutoff {CUTOFF}")
        if r.get("isArchived"):
            reasons.append("archived")
        if r.get("isFork"):
            reasons.append("fork")
        if (r.get("stargazersCount") or 0) < min_stars:
            reasons.append(f"stars {r.get('stargazersCount')} < {min_stars}")
        if full in used:
            reasons.append("repository already used in E4-P1/P1b/P1c (full_name overlap)")
        elif owner.lower() in used_owners:
            reasons.append(f"owner '{owner}' already present in E4-P1/P1b/P1c corpus (owner-level overlap exclusion)")
        bias = bias_reasons(r.get("description"), full)
        if bias:
            reasons.append("bias exclusion: " + "; ".join(sorted({b["label"] for b in bias})))
        out.append({
            "query_group": None, "search_rank": rank, "full_name": full, "url": r.get("url"),
            "owner": owner, "stars": r.get("stargazersCount"),
            "license_key": lic.get("key") if lic else None, "license_name": lic.get("name") if lic else None,
            "pushed_at": r.get("pushedAt"), "default_branch": r.get("defaultBranch"),
            "is_archived": r.get("isArchived"), "is_fork": r.get("isFork"),
            "description": r.get("description"), "bias_matches": bias,
            "decision": "accepted" if not reasons else "rejected", "rejection_reasons": reasons,
        })
    return out


def fetch_java_repo_metadata(repos: list[str]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    todo = list(repos)

    def fetch_batch(batch: list[str]) -> dict[str, dict]:
        parts = []
        for j, full in enumerate(batch):
            owner, name = full.split("/", 1)
            parts.append(
                f'r{j}: repository(owner: "{owner}", name: "{name}") {{ '
                "nameWithOwner stargazerCount pushedAt isArchived isFork url "
                "defaultBranchRef { name } licenseInfo { key name } description }"
            )
        q = "{ " + " ".join(parts) + " }"
        p = subprocess.run(["gh", "api", "graphql", "-f", f"query={q}"], capture_output=True, text=True, timeout=120)
        if p.returncode != 0:
            raise RuntimeError(f"graphql batch failed: {p.stderr[:300]}")
        data = json.loads(p.stdout)["data"]
        res = {}
        for j in range(len(batch)):
            rec = data.get(f"r{j}")
            if rec:
                rec["defaultBranch"] = (rec.get("defaultBranchRef") or {}).get("name")
                rec["fullName"] = rec["nameWithOwner"]
                res[rec["nameWithOwner"]] = rec
        return res

    batches = [todo[i:i + 20] for i in range(0, len(todo), 20)]
    print(f"java metadata: {len(todo)} repos in {len(batches)} graphql batches", flush=True)
    with ThreadPoolExecutor(max_workers=2) as ex:
        futs = [ex.submit(fetch_batch, b) for b in batches]
        for fut in as_completed(futs):
            out.update(fut.result())
    return out


def main() -> None:
    RAW.mkdir(parents=True, exist_ok=True)
    p1_manifest = json.loads((P1 / "manifest.json").read_text(encoding="utf-8"))
    p1b_manifest = json.loads((P1B / "manifest.json").read_text(encoding="utf-8"))
    p1c_manifest = json.loads((P1C / "manifest.json").read_text(encoding="utf-8"))
    used_list = sorted(set(
        p1_manifest["selected"]["python"] + p1_manifest["selected"]["java"]
        + p1b_manifest["selected"]["python"] + p1b_manifest["selected"]["java"]
        + p1c_manifest["selected"]["python"] + p1c_manifest["selected"]["java"]
    ))
    used = set(used_list)
    used_owners = {n.split("/", 1)[0].lower() for n in used_list}
    searched_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    manifest: dict = {
        "experiment": "E4-P1d held-out evaluation corpus",
        "searched_at_utc": searched_at,
        "cutoff_pushed_at": CUTOFF,
        "rule_freeze": {
            "frozen_before_collection": True,
            "branch": "exp/e4-p1d-holdout",
            "base_commit": "3f83a22bcc63ccf0c6c9c994619f2ffd21ac31da",
            "scanner_file": "poc/src/scanner.py",
            "scanner_sha256": "32bc6e9b53192a3e398e4e31024528167431f749ab6b3ee5cc25c10b397180da",
        },
        "excluded_full_names_60": used_list,
        "excluded_owners_60": sorted(used_owners),
        "queries": {}, "filters": {}, "bias_rules": [
            {"category": c, "pattern": rx, "label": lbl} for c, rx, lbl in BIAS_RULES],
        "candidates": {}, "selected": {}, "substitutions": [], "search_attempts": {},
        "size_caps": {"max_in_scope_files_per_repo": 6000, "max_in_scope_bytes_per_repo": 50 * 1024 * 1024},
    }

    # ---------------- Python ----------------
    rows = run_json(PY_QUERY, cache=RAW / "holdout_search_python_100.json")
    (RAW / "holdout_search_python_100.json").write_text(json.dumps(rows, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    pcands = evaluate_rows(rows, used, used_owners, min_stars=PY_MIN_STARS)
    for c in pcands:
        c["query_group"] = "python"
    pacc = [c for c in pcands if c["decision"] == "accepted"]
    manifest["queries"]["python_stars_ge_100"] = {
        "protocol_query": "cryptography language:python stars:>=100 pushed:>=2025-12-31 (sort:stars, license present, not archived/fork)",
        "executed_args": PY_QUERY, "raw_file": "raw/holdout_search_python_100.json", "returned_rows": len(rows),
        "change_record": "same query text as E4-P1c with star floor lowered 200 -> 100 because the >=200 pool was exhausted by E4-P1/P1b/P1c",
    }
    manifest["candidates"]["python"] = pcands
    manifest["selected"]["python"] = [c["full_name"] for c in pacc[:PER_LANGUAGE]]
    manifest["search_attempts"]["python"] = {
        "rows": len(rows), "accepted_after_filters": len(pacc),
        "bias_excluded": sum(1 for c in pcands if c["bias_matches"] and not any(
            r.startswith(("no license", "pushedAt", "archived", "fork", "stars", "repository already", "owner '")) for r in c["rejection_reasons"])),
        "selected_preview": [{"full_name": c["full_name"], "stars": c["stars"], "license": c["license_key"]} for c in pacc[:PER_LANGUAGE]],
        "next_candidate_if_substitution_needed": [c["full_name"] for c in pacc[PER_LANGUAGE:]],
    }

    # ---------------- Java: code-search fallback ----------------
    union_repos: set[str] = set()
    cs_info = {}
    for q in JAVA_CODE_QUERIES:
        args = ["gh", "search", "code", q, "--language=java", "--limit", "1000", "--json", "repository"]
        fname = "holdout_code_search_" + q.replace(".", "_") + ".json"
        rows_cs = run_json(args, timeout=180, cache=RAW / fname)
        (RAW / fname).write_text(json.dumps(rows_cs, ensure_ascii=False) + "\n", encoding="utf-8")
        repos = set()
        for x in rows_cs:
            r = x.get("repository")
            name = r.get("nameWithOwner") if isinstance(r, dict) else r
            if name:
                repos.add(name)
        union_repos |= repos
        cs_info[q] = {"args": args, "raw_file": f"raw/{fname}", "results": len(rows_cs), "distinct_repos": len(repos)}
        print(f"code search {q!r}: {len(rows_cs)} results, {len(repos)} repos", flush=True)
    manifest["queries"]["java_fallback_code_search"] = cs_info
    manifest["search_attempts"]["java_fallback_code_search"] = {"distinct_repos_union": len(union_repos)}

    meta_path = RAW / "holdout_repo_metadata_java.json"
    if meta_path.exists():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    else:
        meta = fetch_java_repo_metadata(sorted(union_repos))
        meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    # normalize GraphQL metadata to the gh-search field names used by evaluate_rows
    jrows = [{
        "fullName": meta[k]["nameWithOwner"], "url": meta[k].get("url"),
        "stargazersCount": meta[k].get("stargazerCount"),
        "license": meta[k].get("licenseInfo") or None,
        "pushedAt": meta[k].get("pushedAt"), "defaultBranch": meta[k].get("defaultBranch"),
        "isArchived": meta[k].get("isArchived"), "isFork": meta[k].get("isFork"),
        "description": meta[k].get("description"),
    } for k in sorted(meta)]
    jcands = evaluate_rows(jrows, used, used_owners, min_stars=JAVA_MIN_STARS)
    for c in jcands:
        c["query_group"] = "java"
    jcands.sort(key=lambda c: (-(c["stars"] or 0), c["full_name"]))
    for i, c in enumerate(jcands, start=1):
        c["rank_by_stars"] = i
    jacc = [c for c in jcands if c["decision"] == "accepted"]
    manifest["candidates"]["java"] = jcands
    manifest["selected"]["java"] = [c["full_name"] for c in jacc[:PER_LANGUAGE]]
    manifest["search_attempts"]["java"] = {
        "metadata_repos": len(meta), "accepted_after_filters": len(jacc),
        "selected_preview": [{"full_name": c["full_name"], "stars": c["stars"], "license": c["license_key"]} for c in jacc[:PER_LANGUAGE]],
        "next_candidate_if_substitution_needed": [c["full_name"] for c in jacc[PER_LANGUAGE:]],
    }

    (HERE / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    for g in ("python", "java"):
        print(f"[{g}] selected {len(manifest['selected'][g])}:")
        for n in manifest["selected"][g]:
            print("  ", n)


if __name__ == "__main__":
    main()
