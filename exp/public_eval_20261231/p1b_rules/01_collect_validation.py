#!/usr/bin/env python3
"""E4-P1b step 1 — validation-corpus candidate collection (run ONLY after the extended rules were frozen).

Protocol E4-P1b: "E4-P1과 같은 질의·조건으로 다음 후보 저장소 — Python 10개 · Java 10개, E4-P1 20개와
겹치지 않음(full_name·commit으로 확인). 규칙을 다 만든 뒤에만 clone·스캔한다."

Python group
  Same query as E4-P1: gh search repos cryptography language:python "stars:>=500" "pushed:>=2025-12-31"
  --sort stars --order desc --limit 100.  Filters unchanged (license present, pushed >= 2025-12-31,
  not archived, not fork).  The E4-P1 20 repositories are excluded; the next 10 accepted candidates
  are selected.

Java group
  E4-P1 executed Java as `javax.crypto in:readme language:java "stars:>=200" "pushed:>=2025-12-31"`.
  Re-running that query on 2026-12-31 returns the same 12 candidates as E4-P1 (10 selected + 2
  unlicensed), i.e. ZERO new repositories (recorded in raw/validation_search_java_repo.json).
  GitHub repository search does not index source code, so the readme-only query cannot yield
  further users of javax.crypto.
  Fallback (documented change): GitHub *code* search for Java source containing javax.crypto.
  Five fixed keyword variants (see JAVA_CODE_QUERIES), each `gh search code <q> --language=java
  --limit 1000`, give the distinct repository union; repository metadata is then fetched with the
  GraphQL API and the SAME protocol filters are applied (license present, pushed >= 2025-12-31,
  stars >= 200, not archived, not fork, not in E4-P1).  Repositories are ranked by stars desc and
  the top 10 are selected.  This restores the protocol's original intent (`language:java
  "javax.crypto" stars:>=200` over code that uses javax.crypto).

Outputs: manifest.json, raw/validation_search_*.json, raw/validation_code_search_*.json,
         raw/validation_repo_metadata_java.json
"""
from __future__ import annotations

import json
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
RAW = HERE / "raw"
P1 = HERE.parent / "p1_code"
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
PY_SEARCH_ARGS = [
    "gh", "search", "repos", "cryptography", "language:python", "stars:>=500",
    "pushed:>=2025-12-31", "--sort", "stars", "--order", "desc", "--limit", "100",
    "--json", JSON_FIELDS,
]
JAVA_REPO_SEARCH_ARGS = [
    "gh", "search", "repos", "javax.crypto in:readme", "language:java", "stars:>=200",
    "pushed:>=2025-12-31", "--sort", "stars", "--order", "desc", "--limit", "100",
    "--json", JSON_FIELDS,
]


def run_json(args: list[str], timeout: int = 120, cache: Path | None = None):
    if cache is not None and cache.exists() and cache.stat().st_size > 0:
        return json.loads(cache.read_text(encoding="utf-8"))
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {' '.join(args)}\n{p.stderr[:500]}")
    return json.loads(p.stdout)


def evaluate_rows(rows: list[dict], group: str, overlap: set[str]) -> list[dict]:
    out = []
    for rank, r in enumerate(rows, start=1):
        lic = r.get("license") or None
        reasons = []
        if lic is None or not lic.get("key"):
            lic = None
            reasons.append("no license (license field empty)")
        if r.get("pushedAt", "") < CUTOFF:
            reasons.append(f"pushedAt {r.get('pushedAt')} older than 1 year")
        if r.get("isArchived"):
            reasons.append("archived")
        if r.get("isFork"):
            reasons.append("fork")
        if r["fullName"] in overlap:
            reasons.append("already used in E4-P1 corpus (full_name overlap)")
        out.append({
            "query_group": group,
            "search_rank": rank,
            "full_name": r["fullName"],
            "url": r.get("url"),
            "stars": r.get("stargazersCount"),
            "license_key": lic.get("key") if lic else None,
            "license_name": lic.get("name") if lic else None,
            "pushed_at": r.get("pushedAt"),
            "default_branch": r.get("defaultBranch"),
            "is_archived": r.get("isArchived"),
            "is_fork": r.get("isFork"),
            "description": r.get("description"),
            "decision": "accepted" if not reasons else "rejected",
            "rejection_reasons": reasons,
        })
    return out


def fetch_java_repo_metadata(repos: list[str]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    batch_size = 25
    batches = [repos[i:i + batch_size] for i in range(0, len(repos), batch_size)]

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

    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = [ex.submit(fetch_batch, b) for b in batches]
        for fut in as_completed(futs):
            out.update(fut.result())
    return out


def main() -> None:
    RAW.mkdir(parents=True, exist_ok=True)
    p1_manifest = json.loads((P1 / "manifest.json").read_text(encoding="utf-8"))
    p1_clones = json.loads((P1 / "clones.json").read_text(encoding="utf-8"))
    overlap = set(p1_manifest["selected"]["python"] + p1_manifest["selected"]["java"])
    searched_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    manifest: dict = {
        "experiment": "E4-P1b validation corpus",
        "searched_at_utc": searched_at,
        "cutoff_pushed_at": CUTOFF,
        "e4p1_excluded_full_names": sorted(overlap),
        "e4p1_excluded_commits": {name: p1_clones.get(name, {}).get("commit_sha") for name in sorted(overlap)},
        "queries": {},
        "filters": {
            "python": "same as E4-P1: repository search query below; license present; pushedAt >= cutoff; not archived; not fork; E4-P1 full_name excluded; rank = search order (stars desc); take first 10 accepted",
            "java": "same-query repo search exhausted (0 new); documented fallback: code search for javax.crypto in Java files (5 fixed keyword variants) -> distinct repository union -> GraphQL metadata -> license present, pushedAt >= cutoff, stars >= 200, not archived, not fork, E4-P1 full_name excluded -> sort stars desc -> take top 10",
            "substitution": "if a selected repository yields zero eligible source files after the primary file-selection rule, it is recorded as rejected and the next accepted candidate is substituted (recorded in manifest.substitutions at scan time)",
        },
        "candidates": {},
        "selected": {},
        "substitutions": [],
        "search_attempts": {},
    }

    # ---------------- Python ----------------
    py_rows = run_json(PY_SEARCH_ARGS, cache=RAW / "validation_search_python.json")
    (RAW / "validation_search_python.json").write_text(json.dumps(py_rows, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    manifest["queries"]["python"] = {
        "protocol_query": "language:python cryptography stars:>=500 (sort:stars, license present, pushed within 1 year)",
        "executed_args": PY_SEARCH_ARGS,
        "raw_file": "raw/validation_search_python.json",
        "returned_rows": len(py_rows),
    }
    py_cands = evaluate_rows(py_rows, "python", overlap)
    manifest["candidates"]["python"] = py_cands
    py_accepted_new = [c for c in py_cands if c["decision"] == "accepted"]
    manifest["selected"]["python"] = [c["full_name"] for c in py_accepted_new[:PER_LANGUAGE]]
    manifest["search_attempts"]["python"] = {
        "rows": len(py_rows),
        "accepted_new_after_exclusion": len(py_accepted_new),
        "note": "E4-P1 20 repos are excluded by full_name; the next accepted candidates (ranks below) are selected.",
    }

    # ---------------- Java: same repo query ----------------
    java_rows = run_json(JAVA_REPO_SEARCH_ARGS, cache=RAW / "validation_search_java_repo.json")
    (RAW / "validation_search_java_repo.json").write_text(json.dumps(java_rows, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    manifest["queries"]["java_same_query"] = {
        "protocol_query": 'javax.crypto in:readme language:java stars:>=200 pushed:>=2025-12-31 (E4-P1 executed query)',
        "executed_args": JAVA_REPO_SEARCH_ARGS,
        "raw_file": "raw/validation_search_java_repo.json",
        "returned_rows": len(java_rows),
    }
    java_same = evaluate_rows(java_rows, "java", overlap)
    manifest["candidates"]["java_same_query"] = java_same
    new_java_from_same = [c for c in java_same if c["decision"] == "accepted"]
    manifest["search_attempts"]["java_same_query"] = {
        "rows": len(java_rows),
        "accepted_new_after_exclusion": len(new_java_from_same),
        "note": "same query as E4-P1 returns only the E4-P1 candidates (10 selected + 2 unlicensed) -> 0 new repositories; fallback code search used (documented change).",
    }

    # ---------------- Java fallback: code search ----------------
    union_repos: set[str] = set()
    code_search_files = {}
    for q in JAVA_CODE_QUERIES:
        args = ["gh", "search", "code", q, "--language=java", "--limit", "1000", "--json", "repository"]
        fname = "validation_code_search_" + q.replace(".", "_") + ".json"
        rows = run_json(args, timeout=150, cache=RAW / fname)
        (RAW / fname).write_text(json.dumps(rows, ensure_ascii=False) + "\n", encoding="utf-8")
        repos = set()
        for x in rows:
            r = x.get("repository")
            name = r.get("nameWithOwner") if isinstance(r, dict) else r
            if name:
                repos.add(name)
        union_repos |= repos
        code_search_files[q] = {"args": args, "raw_file": f"raw/{fname}", "results": len(rows), "distinct_repos": len(repos)}
        print(f"code search {q!r}: {len(rows)} results, {len(repos)} repos", flush=True)
    manifest["queries"]["java_fallback_code_search"] = code_search_files
    union_sorted = sorted(union_repos)
    manifest["search_attempts"]["java_fallback_code_search"] = {
        "distinct_repos_union": len(union_sorted),
        "note": "repository search does not index code; code search (legacy engine, best-match, capped 1000 results per keyword) returns Java files containing javax.crypto; repositories are filtered with the protocol thresholds.",
    }
    meta = fetch_java_repo_metadata(union_sorted)
    (RAW / "validation_repo_metadata_java.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"fetched metadata for {len(meta)} repos", flush=True)

    rows_for_eval = []
    for full in sorted(meta):
        m = meta[full]
        rows_for_eval.append({
            "fullName": full,
            "url": m.get("url"),
            "stargazersCount": m.get("stargazerCount"),
            "license": ({"key": m["licenseInfo"].get("key"), "name": m["licenseInfo"].get("name")} if m.get("licenseInfo") else {"key": "", "name": ""}),
            "pushedAt": m.get("pushedAt"),
            "defaultBranch": m.get("defaultBranch"),
            "isArchived": m.get("isArchived"),
            "isFork": m.get("isFork"),
            "description": None,
        })
    # evaluate: same filter set as repo search, plus stars >= 200, then stars desc
    java_fb_rows = []
    for r in rows_for_eval:
        lic = r.get("license") or {}
        reasons = []
        if not lic.get("key"):
            reasons.append("no license (license field empty)")
        if (r.get("pushedAt") or "") < CUTOFF:
            reasons.append(f"pushedAt {r.get('pushedAt')} older than 1 year")
        if r.get("isArchived"):
            reasons.append("archived")
        if r.get("isFork"):
            reasons.append("fork")
        if (r.get("stargazersCount") or 0) < 200:
            reasons.append(f"stars {r.get('stargazersCount')} < 200")
        if r["fullName"] in overlap:
            reasons.append("already used in E4-P1 corpus (full_name overlap)")
        java_fb_rows.append({
            "query_group": "java",
            "full_name": r["fullName"],
            "url": r.get("url"),
            "stars": r.get("stargazersCount"),
            "license_key": lic.get("key"),
            "license_name": lic.get("name"),
            "pushed_at": r.get("pushedAt"),
            "default_branch": r.get("defaultBranch"),
            "is_archived": r.get("isArchived"),
            "is_fork": r.get("isFork"),
            "decision": "accepted" if not reasons else "rejected",
            "rejection_reasons": reasons,
        })
    java_fb_rows.sort(key=lambda c: (-(c["stars"] or 0), c["full_name"]))
    for i, c in enumerate(java_fb_rows, start=1):
        c["rank_by_stars"] = i
    manifest["candidates"]["java_code_search_union"] = java_fb_rows
    java_fb_accepted = [c for c in java_fb_rows if c["decision"] == "accepted"]
    manifest["selected"]["java"] = [c["full_name"] for c in java_fb_accepted[:PER_LANGUAGE]]
    manifest["search_attempts"]["java_fallback_code_search"]["accepted_after_filters"] = len(java_fb_accepted)
    manifest["search_attempts"]["java_fallback_code_search"]["selected_preview"] = [
        {"full_name": c["full_name"], "stars": c["stars"], "license": c["license_key"]} for c in java_fb_accepted[:PER_LANGUAGE]
    ]

    (HERE / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    for g in ("python", "java"):
        print(f"[{g}] selected {len(manifest['selected'][g])}:")
        for n in manifest["selected"][g]:
            print("  ", n)


if __name__ == "__main__":
    main()
