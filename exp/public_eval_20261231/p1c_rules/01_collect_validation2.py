#!/usr/bin/env python3
"""E4-P1c step 1 — validation-corpus candidate collection (run ONLY after the P1c rules were frozen).

The E4-P1c validation corpus must be NEW: 10 Python + 10 Java repositories that overlap with
NEITHER E4-P1's 20 nor E4-P1b's 20 repositories (40 used full_names, checked by full_name and
commit SHA).

Python group
  Query B1 (same as E4-P1/P1b): gh search repos cryptography language:python "stars:>=500"
  "pushed:>=2025-12-31" --sort stars --order desc --limit 100.  After excluding the 40 used repos
  only 4 accepted candidates remain -> documented expansion: the same query with the star floor
  lowered (stars:>=200, same license/pushed/archived/fork filters, same stars-desc order).  This
  returns 46 rows, 23 accepted new; the first 10 accepted (stars desc) are selected.  (The 4
  remaining >=500 candidates are the first 4 of those 10.)

Java group
  Query B2 (same-query check): javax.crypto in:readme language:java stars:>=200 pushed:>=2025-12-31
  -> only the E4-P1 candidates (0 new), as in E4-P1b.
  Query B3 (code-search fallback, same as E4-P1b): five fixed keyword variants
  (javax.crypto, javax.crypto.Cipher, javax.crypto.spec, javax.crypto.KeyGenerator,
  javax.crypto.CipherInputStream), gh search code <q> --language=java --limit 1000 -> repository
  union -> GraphQL metadata -> same filters (license, pushed >= 2025-12-31, stars >= 200,
  not archived, not fork) + exclude all 40 used repos -> sort stars desc -> top 10 selected.

Outputs: manifest.json, raw/validation2_*.json
"""
from __future__ import annotations

import json
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
RAW = HERE / "raw"
P1 = HERE.parent / "p1_code"
P1B = HERE.parent / "p1b_rules"
CUTOFF = "2025-12-31T00:00:00Z"
PER_LANGUAGE = 10
JSON_FIELDS = "fullName,stargazersCount,license,pushedAt,defaultBranch,isArchived,isFork,description,size,url,createdAt,updatedAt"
JAVA_CODE_QUERIES = [
    "javax.crypto",
    "javax.crypto.Cipher",
    "javax.crypto.spec",
    "javax.crypto.KeyGenerator",
    "javax.crypto.CipherInputStream",
]
PY_QUERY_500 = [
    "gh", "search", "repos", "cryptography", "language:python", "stars:>=500",
    "pushed:>=2025-12-31", "--sort", "stars", "--order", "desc", "--limit", "100",
    "--json", JSON_FIELDS,
]
PY_QUERY_200 = [
    "gh", "search", "repos", "cryptography", "language:python", "stars:>=200",
    "pushed:>=2025-12-31", "--sort", "stars", "--order", "desc", "--limit", "100",
    "--json", JSON_FIELDS,
]
JAVA_REPO_QUERY = [
    "gh", "search", "repos", "javax.crypto in:readme", "language:java", "stars:>=200",
    "pushed:>=2025-12-31", "--sort", "stars", "--order", "desc", "--limit", "100",
    "--json", JSON_FIELDS,
]


def run_json(args: list[str], timeout: int = 150, cache: Path | None = None):
    if cache is not None and cache.exists() and cache.stat().st_size > 0:
        return json.loads(cache.read_text(encoding="utf-8"))
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {' '.join(args)}\n{p.stderr[:500]}")
    return json.loads(p.stdout)


def evaluate_repo_rows(rows: list[dict], group: str, used: set[str], *, min_stars: int = 0) -> list[dict]:
    out = []
    for rank, r in enumerate(rows, start=1):
        lic = r.get("license") or None
        reasons = []
        if lic is None or not lic.get("key"):
            lic = None
            reasons.append("no license (license field empty)")
        if (r.get("pushedAt") or "") < CUTOFF:
            reasons.append(f"pushedAt {r.get('pushedAt')} older than 1 year")
        if r.get("isArchived"):
            reasons.append("archived")
        if r.get("isFork"):
            reasons.append("fork")
        if (r.get("stargazersCount") or 0) < min_stars:
            reasons.append(f"stars {r.get('stargazersCount')} < {min_stars}")
        if r["fullName"] in used:
            reasons.append("already used in E4-P1/E4-P1b corpus (full_name overlap)")
        out.append({
            "query_group": group, "search_rank": rank, "full_name": r["fullName"], "url": r.get("url"),
            "stars": r.get("stargazersCount"),
            "license_key": lic.get("key") if lic else None, "license_name": lic.get("name") if lic else None,
            "pushed_at": r.get("pushedAt"), "default_branch": r.get("defaultBranch"),
            "is_archived": r.get("isArchived"), "is_fork": r.get("isFork"),
            "description": r.get("description"),
            "decision": "accepted" if not reasons else "rejected", "rejection_reasons": reasons,
        })
    return out


def fetch_java_repo_metadata(repos: list[str], cached: dict[str, dict]) -> dict[str, dict]:
    out: dict[str, dict] = {k: v for k, v in cached.items() if k in set(repos)}
    todo = [r for r in repos if r not in out]
    print(f"java metadata: {len(out)} cached, fetching {len(todo)}", flush=True)

    def fetch_batch(batch: list[str]) -> dict[str, dict]:
        parts = []
        for j, full in enumerate(batch):
            owner, name = full.split("/", 1)
            parts.append(
                f'r{j}: repository(owner: "{owner}", name: "{name}") {{ '
                "nameWithOwner stargazerCount pushedAt isArchived isFork url "
                "defaultBranchRef { name } licenseInfo { key name } }"
            )
        q = "{ " + " ".join(parts) + " }"
        p = subprocess.run(["gh", "api", "graphql", "-f", f"query={q}"], capture_output=True, text=True, timeout=90)
        if p.returncode != 0:
            raise RuntimeError(f"graphql batch failed: {p.stderr[:300]}")
        data = json.loads(p.stdout)["data"]
        res = {}
        for j in range(len(batch)):
            rec = data.get(f"r{j}")
            if rec:
                rec["defaultBranch"] = (rec.get("defaultBranchRef") or {}).get("name")
                res[rec["nameWithOwner"]] = rec
        return res

    batches = [todo[i:i + 25] for i in range(0, len(todo), 25)]
    if batches:
        with ThreadPoolExecutor(max_workers=4) as ex:
            futs = [ex.submit(fetch_batch, b) for b in batches]
            for fut in as_completed(futs):
                out.update(fut.result())
    return out


def main() -> None:
    RAW.mkdir(parents=True, exist_ok=True)
    p1_manifest = json.loads((P1 / "manifest.json").read_text(encoding="utf-8"))
    p1_clones = json.loads((P1 / "clones.json").read_text(encoding="utf-8"))
    p1b_manifest = json.loads((P1B / "manifest.json").read_text(encoding="utf-8"))
    p1b_clones = json.loads((P1B / "clones_validation.json").read_text(encoding="utf-8"))
    used = set(p1_manifest["selected"]["python"] + p1_manifest["selected"]["java"]
               + p1b_manifest["selected"]["python"] + p1b_manifest["selected"]["java"])
    used_commits = {}
    for n in sorted(used):
        if n in p1_clones:
            used_commits[n] = p1_clones[n].get("commit_sha")
        elif n in p1b_clones:
            used_commits[n] = p1b_clones[n].get("commit_sha")
    searched_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    manifest: dict = {
        "experiment": "E4-P1c validation corpus",
        "searched_at_utc": searched_at,
        "cutoff_pushed_at": CUTOFF,
        "rule_freeze": json.loads((HERE / "rule_freeze.json").read_text(encoding="utf-8")),
        "excluded_full_names_40": sorted(used),
        "excluded_commits_40": used_commits,
        "queries": {}, "filters": {}, "candidates": {}, "selected": {}, "substitutions": [], "search_attempts": {},
    }

    # ---------------- Python ----------------
    rows500 = run_json(PY_QUERY_500, cache=RAW / "validation2_search_python_500.json")
    (RAW / "validation2_search_python_500.json").write_text(json.dumps(rows500, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    cands500 = evaluate_repo_rows(rows500, "python", used)
    acc500 = [c for c in cands500 if c["decision"] == "accepted"]
    manifest["queries"]["python_same_query_500"] = {
        "protocol_query": "language:python cryptography stars:>=500 (sort:stars, license present, pushed >= 2025-12-31)",
        "executed_args": PY_QUERY_500, "raw_file": "raw/validation2_search_python_500.json",
        "returned_rows": len(rows500),
    }
    manifest["candidates"]["python_same_query_500"] = cands500
    manifest["search_attempts"]["python_same_query_500"] = {
        "rows": len(rows500), "accepted_new_after_exclusion": len(acc500),
        "note": "the >=500 pool is exhausted after E4-P1 (10) + E4-P1b (10); only 4 accepted remain -> documented expansion",
    }

    rows200 = run_json(PY_QUERY_200, cache=RAW / "validation2_search_python_200.json")
    (RAW / "validation2_search_python_200.json").write_text(json.dumps(rows200, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    cands200 = evaluate_repo_rows(rows200, "python", used, min_stars=200)
    acc200 = [c for c in cands200 if c["decision"] == "accepted"]
    manifest["queries"]["python_expanded_200"] = {
        "protocol_query": "same query with star floor lowered: language:python cryptography stars:>=200 pushed:>=2025-12-31 (sort:stars, license present, not archived/fork)",
        "executed_args": PY_QUERY_200, "raw_file": "raw/validation2_search_python_200.json",
        "returned_rows": len(rows200),
        "change_record": "stars floor 500 -> 200 (same query text, same filters, same stars-desc order) because the >=500 pool yielded only 4 accepted unused candidates (need 10)",
    }
    manifest["candidates"]["python_expanded_200"] = cands200
    manifest["selected"]["python"] = [c["full_name"] for c in acc200[:PER_LANGUAGE]]
    manifest["search_attempts"]["python_expanded_200"] = {
        "rows": len(rows200), "accepted_new_after_exclusion": len(acc200),
        "selected_preview": [{"full_name": c["full_name"], "stars": c["stars"], "license": c["license_key"]} for c in acc200[:PER_LANGUAGE]],
    }

    # ---------------- Java: same repo query ----------------
    jrows = run_json(JAVA_REPO_QUERY, cache=RAW / "validation2_search_java_repo.json")
    (RAW / "validation2_search_java_repo.json").write_text(json.dumps(jrows, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    jcands = evaluate_repo_rows(jrows, "java", used)
    manifest["queries"]["java_same_query"] = {
        "protocol_query": "javax.crypto in:readme language:java stars:>=200 pushed:>=2025-12-31 (E4-P1 executed query)",
        "executed_args": JAVA_REPO_QUERY, "raw_file": "raw/validation2_search_java_repo.json", "returned_rows": len(jrows),
    }
    manifest["candidates"]["java_same_query"] = jcands
    manifest["search_attempts"]["java_same_query"] = {
        "rows": len(jrows), "accepted_new_after_exclusion": sum(1 for c in jcands if c["decision"] == "accepted"),
        "note": "same query returns only E4-P1 candidates (0 new); code-search fallback used (same as E4-P1b)",
    }

    # ---------------- Java fallback: code search ----------------
    union_repos: set[str] = set()
    cs_info = {}
    for q in JAVA_CODE_QUERIES:
        args = ["gh", "search", "code", q, "--language=java", "--limit", "1000", "--json", "repository"]
        fname = "validation2_code_search_" + q.replace(".", "_") + ".json"
        rows = run_json(args, timeout=180, cache=RAW / fname)
        (RAW / fname).write_text(json.dumps(rows, ensure_ascii=False) + "\n", encoding="utf-8")
        repos = set()
        for x in rows:
            r = x.get("repository")
            name = r.get("nameWithOwner") if isinstance(r, dict) else r
            if name:
                repos.add(name)
        union_repos |= repos
        cs_info[q] = {"args": args, "raw_file": f"raw/{fname}", "results": len(rows), "distinct_repos": len(repos)}
        print(f"code search {q!r}: {len(rows)} results, {len(repos)} repos", flush=True)
    manifest["queries"]["java_fallback_code_search"] = cs_info
    union_sorted = sorted(union_repos)
    manifest["search_attempts"]["java_fallback_code_search"] = {"distinct_repos_union": len(union_sorted)}

    cache_meta = {}
    p1b_meta_path = P1B / "raw" / "validation_repo_metadata_java.json"
    if p1b_meta_path.exists():
        cache_meta = json.loads(p1b_meta_path.read_text(encoding="utf-8"))
    meta = fetch_java_repo_metadata(union_sorted, cache_meta)
    (RAW / "validation2_repo_metadata_java.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"metadata for {len(meta)} java repos", flush=True)

    jf_rows = []
    for full in sorted(meta):
        m = meta[full]
        lic = m.get("licenseInfo") or {}
        reasons = []
        if not lic.get("key"):
            reasons.append("no license (license field empty)")
        if (m.get("pushedAt") or "") < CUTOFF:
            reasons.append(f"pushedAt {m.get('pushedAt')} older than 1 year")
        if m.get("isArchived"):
            reasons.append("archived")
        if m.get("isFork"):
            reasons.append("fork")
        if (m.get("stargazerCount") or 0) < 200:
            reasons.append(f"stars {m.get('stargazerCount')} < 200")
        if full in used:
            reasons.append("already used in E4-P1/E4-P1b corpus (full_name overlap)")
        jf_rows.append({
            "query_group": "java", "full_name": full, "url": m.get("url"), "stars": m.get("stargazerCount"),
            "license_key": lic.get("key"), "license_name": lic.get("name"), "pushed_at": m.get("pushedAt"),
            "default_branch": m.get("defaultBranch"), "is_archived": m.get("isArchived"), "is_fork": m.get("isFork"),
            "decision": "accepted" if not reasons else "rejected", "rejection_reasons": reasons,
        })
    jf_rows.sort(key=lambda c: (-(c["stars"] or 0), c["full_name"]))
    for i, c in enumerate(jf_rows, start=1):
        c["rank_by_stars"] = i
    jf_acc = [c for c in jf_rows if c["decision"] == "accepted"]
    manifest["candidates"]["java_code_search_union"] = jf_rows
    manifest["selected"]["java"] = [c["full_name"] for c in jf_acc[:PER_LANGUAGE]]
    manifest["search_attempts"]["java_fallback_code_search"]["accepted_after_filters"] = len(jf_acc)
    manifest["search_attempts"]["java_fallback_code_search"]["selected_preview"] = [
        {"full_name": c["full_name"], "stars": c["stars"], "license": c["license_key"]} for c in jf_acc[:PER_LANGUAGE]
    ]

    (HERE / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    for g in ("python", "java"):
        print(f"[{g}] selected {len(manifest['selected'][g])}:")
        for n in manifest["selected"][g]:
            print("  ", n)


if __name__ == "__main__":
    main()
