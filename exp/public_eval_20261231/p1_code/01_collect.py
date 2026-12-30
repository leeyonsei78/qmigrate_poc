#!/usr/bin/env python3
"""E4-P1 step 1 — corpus candidate evaluation and selection from saved GitHub search results.

Inputs : raw/search_python.json, raw/search_java_inreadme.json (outputs of `gh search repos --json ...`)
Outputs: manifest.json (queries, filters, all candidates with accept/reject decision and reason, selected lists)

Protocol: qmigrate_public_eval_protocol_20261231.md (E4-P1).
Pre-registered query amendment (recorded in the protocol "변경 기록"):
  - GitHub *repository* search does not search code content. The literal protocol query
    `language:java "javax.crypto" stars:>=200` returns 0 repositories via the repository
    search API (raw/search_java_api_empty.txt). The Java query was therefore run as
    `javax.crypto in:readme language:java stars:>=200 pushed:>=2025-12-31` (in:readme
    restricts the keyword to README text, the only text field repository search indexes
    besides name/description/topics).
  - a fixed `pushed:>=2025-12-31` qualifier was used for "최근 1년 내 push" (today 2026-12-31).
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
RAW = HERE / "raw"
CUTOFF = "2025-12-31T00:00:00Z"
PER_LANGUAGE = 10

QUERIES = {
    "python": {
        "protocol_query": "language:python cryptography stars:>=500 (sort:stars, license present, pushed within 1 year)",
        "executed_args": [
            "gh", "search", "repos", "cryptography", "language:python", "stars:>=500",
            "pushed:>=2025-12-31", "--sort", "stars", "--order", "desc", "--limit", "100",
            "--json", "fullName,stargazersCount,license,pushedAt,defaultBranch,isArchived,isFork,description,size,url,createdAt,updatedAt",
        ],
        "raw_file": "raw/search_python.json",
        "language_suffix": ".py",
    },
    "java": {
        "protocol_query": 'language:java "javax.crypto" stars:>=200 (sort:stars, license present, pushed within 1 year)',
        "executed_args": [
            "gh", "search", "repos", "javax.crypto in:readme", "language:java", "stars:>=200",
            "pushed:>=2025-12-31", "--sort", "stars", "--order", "desc", "--limit", "100",
            "--json", "fullName,stargazersCount,license,pushedAt,defaultBranch,isArchived,isFork,description,size,url,createdAt,updatedAt",
        ],
        "raw_file": "raw/search_java_inreadme.json",
        "language_suffix": ".java",
    },
}

FILTERS = {
    "license_present": "license object is non-null (gh search repo license field: key/name). 'other' (NOASSERTION) counts as present and is recorded as-is.",
    "pushed_within_1y": f"pushedAt >= {CUTOFF} (also enforced by query qualifier pushed:>=2025-12-31)",
    "archived": "isArchived == false",
    "fork": "isFork == false",
    "sort": "stargazersCount descending (GitHub search --sort stars --order desc)",
    "take": f"first {PER_LANGUAGE} accepted candidates per language; if a selected repository yields zero eligible source files after file selection, it is recorded as rejected and the next accepted candidate is substituted (recorded in manifest.substitutions)",
}


def evaluate(group: str) -> list[dict]:
    spec = QUERIES[group]
    rows = json.loads((RAW / Path(spec["raw_file"]).name).read_text(encoding="utf-8"))
    out = []
    for rank, r in enumerate(rows, start=1):
        lic = r.get("license") or None
        reasons = []
        # gh search repos returns {'key': '', 'name': '', 'url': ''} when GitHub detects no license.
        if lic is None or not lic.get("key"):
            lic = None
            reasons.append("no license (license field empty)")
        if r.get("pushedAt", "") < CUTOFF:
            reasons.append(f"pushedAt {r.get('pushedAt')} older than 1 year")
        if r.get("isArchived"):
            reasons.append("archived")
        if r.get("isFork"):
            reasons.append("fork")
        out.append({
            "query_group": group,
            "search_rank": rank,
            "full_name": r["fullName"],
            "url": r["url"],
            "stars": r["stargazersCount"],
            "license_key": lic.get("key") if lic else None,
            "license_name": lic.get("name") if lic else None,
            "pushed_at": r["pushedAt"],
            "created_at": r.get("createdAt"),
            "default_branch": r["defaultBranch"],
            "is_archived": r["isArchived"],
            "is_fork": r["isFork"],
            "size_kb": r.get("size"),
            "description": r.get("description"),
            "decision": "accepted" if not reasons else "rejected",
            "rejection_reasons": reasons,
        })
    return out


def main() -> None:
    out = {"cutoff_pushed_at": CUTOFF, "filters": FILTERS, "queries": QUERIES, "candidates": {}, "selected": {}, "search_attempts": {}}
    for group in ("python", "java"):
        cands = evaluate(group)
        out["candidates"][group] = cands
        accepted = [c for c in cands if c["decision"] == "accepted"]
        out["selected"][group] = [c["full_name"] for c in accepted[:PER_LANGUAGE]]
    # Evidence of the literal protocol query failing for Java (repository search does not index code).
    out["search_attempts"]["java_literal_protocol_query"] = {
        "query": 'javax.crypto language:java stars:>=200 via GET /search/repositories (and pushed:>=2025-12-31 variant)',
        "total_count": 0,
        "note": "gh search repos searches name/description/topics(/README with in:readme), not source code; a source-code keyword yields 0 repositories.",
        "fallback_code_search_probe": {
            "command": "gh search code javax.crypto --language=java --limit 100",
            "result_file": "raw/search_code_java_javaxcrypto.json",
            "n_code_results": 100,
            "n_distinct_repos": 61,
            "note": "probe only — legacy code search is best-match ranked and cannot filter by stars/license, so the repository-level in:readme query was used for selection instead.",
        },
    }
    (HERE / "manifest.json").write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for group in ("python", "java"):
        print(f"[{group}] candidates={len(out['candidates'][group])} selected={len(out['selected'][group])}")
        for c in out["candidates"][group]:
            if c["decision"] == "accepted":
                print(f"  ACCEPT #{c['search_rank']:>2} {c['full_name']:<48} {c['stars']:>6} {c['license_key']}")
            elif c["search_rank"] <= 20:
                print(f"  reject #{c['search_rank']:>2} {c['full_name']:<48} {c['stars']:>6} — {'; '.join(c['rejection_reasons'])}")


if __name__ == "__main__":
    main()
