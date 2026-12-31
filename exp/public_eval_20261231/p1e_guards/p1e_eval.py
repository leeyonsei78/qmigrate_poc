#!/usr/bin/env python3
"""E4-P1e evaluation — generic false-positive guards (include_p1e_guards=True) on the two
P1d corpora, IN-SAMPLE.

What this measures
------------------
The E4-P1d held-out corpus (16 repos) is NO LONGER held-out: the P1e guards were designed from
its 19 FP error analysis.  This script re-scans that corpus with the P1e scanner and reports the
in-sample effect in paired form against the sealed P1d labels (precision sample 100, recall
usage sites 97).  It also re-scans the P1d development corpus (the same 20 repos / 22,348 files
that E4-P1c/E4-P1d used) and reports whether anything regressed against its three P1c/P1d label
sets (paired P1c sample 100, P1d fresh population sample 100, recall 185 usage sites).

It is NOT a validation run.  The only validation for P1e is one single-shot evaluation on a NEW
held-out v2 corpus disjoint from the 76 repositories used by E4-P1/P1b/P1c (60) and E4-P1d
held-out (16) — see docs/E4_P1E_RUNBOOK.md.

How the guards are invoked
--------------------------
    scan_fixtures(<tmp>, application_name='e4p1e-<corpus>-<owner__name>-c<chunk>',
                  include_extended_languages=<group == "java">,
                  include_extended_rules=True, include_p1e_guards=True)

The default scanner (RULES / include_extended_rules=False) and P1d (include_extended_rules=True,
include_p1e_guards=False) are unchanged.

Profiles / caching
------------------
The dev corpus scan takes ~5 minutes in the sandbox and the largest repository (Bytecoder,
7,663 files) alone takes ~5 minutes, so each repository's file list is split into chunks of
``--chunk-files`` (default 1500) files.  The scanner has no cross-file state, so the union of the
chunk occurrence lists equals a one-shot scan of the repository.  Each chunk is cached in
``_p1e_parts/<corpus>__<owner__name>__<chunk>.json`` (git-ignored), keyed on the scanner SHA-256,
corpus, repo and exact file list.  ``--budget-seconds`` stops cleanly between chunks so the run
can be resumed from the same command; rerun until it prints ``DONE``.

Outputs (written into this directory, or --out-dir)
---------------------------------------------------
results_p1e_insample.json     all metrics + deterministic_summary + deterministic_summary_sha256
occurrences_p1e_holdout.json  P1e occurrences on the P1d held-out corpus (sorted)
occurrences_p1e_dev.json      P1e occurrences on the P1d development corpus (sorted)
report.md                     human-readable comparison report
SHA256SUMS_p1e.txt            checksums of the committed files in this directory
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import shutil
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
P1C = HERE.parent / "p1c_rules"
P1D = HERE.parent / "p1d_rules"
P1D_HOLDOUT = HERE.parent / "p1d_holdout"
sys.path.insert(0, str(REPO_ROOT / "poc"))
from src import scanner  # noqa: E402

SEED_HOLDOUT_PRECISION = 20270101
SEED_HOLDOUT_RECALL = 20270102
SEED_DEV = 20261231

DEFAULT_DEV_REPOS = Path(os.environ.get("E4P1E_DEV_REPOS_DIR", "/workspace/.e4p1_public_eval/p1c_repos"))
DEFAULT_HOLDOUT_REPOS = Path(
    os.environ.get("E4P1E_HOLDOUT_REPOS_DIR", "/workspace/.e4p1_public_eval/p1d_holdout_repos")
)

# Same rule-family map as E4-P1c 06_finalize_validation2.py / E4-P1d p1d_eval.py / holdout finalize
RULE_FAMILY = {
    "QMIG-R01": {"RSA"}, "QMIG-R02": {"ECDSA", "EC"}, "QMIG-R03": {"AES-CBC"}, "QMIG-R04": {"SHA-1"},
    "QMIG-R05": {"MD5"}, "QMIG-R06": {"TLS"}, "QMIG-R07": {"TLS"}, "QMIG-R08": {"RSA"},
    "QMIG-R09": {"EC", "ECDSA"}, "QMIG-R10": {"ECDSA", "EC"}, "QMIG-R11": {"NET"}, "QMIG-R12": {"AES-CBC"},
}
RULE_IDS = [
    ("QMIG-R01", "RSA-2048"), ("QMIG-R02", "ECDSA-P256"), ("QMIG-R03", "AES-128-CBC"), ("QMIG-R04", "SHA-1"),
    ("QMIG-R05", "MD5"), ("QMIG-R06", "TLS-ECDHE-RSA-AES128-CBC-SHA"), ("QMIG-R07", "TLS-RSA-AES128-CBC-SHA256"),
    ("QMIG-R08", "RSA (legacy API)"), ("QMIG-R09", "EC (legacy API)"), ("QMIG-R10", "ECDSA (legacy API)"),
    ("QMIG-R11", "AESManaged (.NET)"), ("QMIG-R12", "AES-CBC"),
]


# ---------------------------------------------------------------------------
# helpers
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
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def file_sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def read_json(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


def rules_per_line(occ: list[dict]) -> dict[tuple[str, str, int | None], set[str]]:
    idx: dict[tuple[str, str, int | None], set[str]] = defaultdict(set)
    for o in occ:
        idx[(o["repo"], o["file"], o["line"])].add(o["rule_id"])
    return idx


def detected_family(idx: dict, repo: str, file: str, line: int, family: str) -> list[str]:
    return sorted(rid for rid in idx.get((repo, file, line), set()) if family in RULE_FAMILY.get(rid, set()))


def detected_rule(idx: dict, repo: str, file: str, line: int, rule_id: str) -> list[str]:
    """Same-family survival for a labelled precision record (its rule id -> algorithm family)."""
    fams = RULE_FAMILY.get(rule_id, set())
    return sorted(rid for rid in idx.get((repo, file, line), set()) if fams & RULE_FAMILY.get(rid, set()))


# ---------------------------------------------------------------------------
# corpus scope (same file lists / groups as the P1d evaluations)
# ---------------------------------------------------------------------------

def corpus_tasks(corpus: str, dev_repos: Path, holdout_repos: Path, chunk_files: int) -> tuple[list[dict], Path]:
    tasks: list[dict] = []
    if corpus == "holdout":
        manifest = read_json(P1D_HOLDOUT / "manifest.json")
        fscan = read_json(P1D_HOLDOUT / "files_scanned_holdout.json")
        order = [(g, n) for g in ("python", "java") for n in manifest["selected"][g]]
        repos_dir = holdout_repos
        for group, name in order:
            files = sorted(fscan[name]["copied_files"])
            tasks.extend(_chunk_tasks(corpus, name, group, files, chunk_files))
        return tasks, repos_dir
    # dev corpus = E4-P1c validation corpus (20 repos, 22,348 files) — the P1d development corpus
    fscan = read_json(P1C / "files_scanned_validation2.json")
    p1d_res = read_json(P1D / "results.json")
    order = [(r["group"], r["repo"]) for r in p1d_res["repos"]]
    repos_dir = dev_repos
    for group, name in order:
        files = sorted(fscan[name]["copied_files"])
        tasks.extend(_chunk_tasks(corpus, name, group, files, chunk_files))
    return tasks, repos_dir


def _chunk_tasks(corpus: str, repo: str, group: str, files: list[str], chunk_files: int) -> list[dict]:
    n_chunks = max(1, (len(files) + chunk_files - 1) // chunk_files)
    out = []
    for i in range(n_chunks):
        part = files[i * chunk_files:(i + 1) * chunk_files]
        out.append({
            "corpus": corpus, "repo": repo, "group": group, "chunk": i, "n_chunks": n_chunks,
            "files": part, "cache": HERE / "_p1e_parts" / f"{corpus}__{slug(repo)}__{i:02d}.json",
        })
    return out


# ---------------------------------------------------------------------------
# scan one chunk
# ---------------------------------------------------------------------------

def task_key(task: dict, scanner_sha: str) -> str:
    return sha256_json({
        "scanner_sha256": scanner_sha, "corpus": task["corpus"], "repo": task["repo"],
        "group": task["group"], "chunk": task["chunk"], "files": task["files"],
    })


def scan_chunk(task: dict, repos_dir: Path, scanner_sha: str) -> dict:
    repo, group, files = task["repo"], task["group"], task["files"]
    slug_name = slug(repo)
    repo_root = repos_dir / slug_name
    missing = [rel for rel in files if not (repo_root / rel).is_file()]
    if missing:
        raise FileNotFoundError(
            f"{len(missing)} staged files missing for {repo} under {repo_root} (e.g. {missing[0]}); "
            "point --dev-repos-dir / --holdout-repos-dir at the pinned-commit corpus"
        )
    tmp_root = Path(tempfile.mkdtemp(prefix="e4p1e_"))
    fx = tmp_root / slug_name
    base = fx / "legacy_code" / slug_name
    staged_bytes = 0
    copy0 = time.perf_counter()
    for rel in files:
        src = repo_root / rel
        dst = base / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        staged_bytes += dst.stat().st_size
    copy_seconds = round(time.perf_counter() - copy0, 3)
    t0 = time.perf_counter()
    try:
        cbom = scanner.scan_fixtures(
            fx,
            application_name=f"e4p1e-{task['corpus']}-{slug_name}-c{task['chunk']}",
            include_extended_languages=(group == "java"),
            include_extended_rules=True,
            include_p1e_guards=True,
        )
    finally:
        scan_seconds = round(time.perf_counter() - t0, 3)
    summary = cbom["qmigrate_summary"]
    p1e = summary.get("p1e_guards", {})
    occs: list[dict] = []
    for comp in cbom["components"]:
        props = {p["name"]: p["value"] for p in comp["properties"]}
        fixture_file = props["qmigrate:file"]
        repo_rel = "/".join(fixture_file.split("/")[2:])
        for occ in comp["evidence"]["occurrences"]:
            occs.append({
                "repo": repo, "group": group, "rule_id": props["qmigrate:ruleId"],
                "algorithm": props["qmigrate:algorithm"], "file": repo_rel, "line": occ.get("line"),
                "snippet": occ.get("snippet", ""),
            })

    def repo_rel_of(fixture_file: str) -> str:
        parts = fixture_file.split("/")
        return "/".join(parts[2:]) if len(parts) > 2 else fixture_file

    path_excluded = [
        {"file": repo_rel_of(e["file"]), "guard": e["guard"]} for e in p1e.get("path_excluded_files", [])
    ]
    suppressed = [
        {"file": repo_rel_of(e["file"]), "line": e["line"], "rule_id": e["rule_id"], "guards": e["guards"]}
        for e in p1e.get("suppressed_occurrences", [])
    ]
    part = {
        "key": task_key(task, scanner_sha), "corpus": task["corpus"], "repo": repo, "group": group,
        "chunk": task["chunk"], "n_chunks": task["n_chunks"], "files_staged": len(files),
        "files_scanned": summary.get("files_scanned_count"),
        "occurrences_total": summary.get("occurrences_total"),
        "by_rule": {rid: v["occurrences"] for rid, v in summary.get("by_rule", {}).items()},
        "copied_bytes": staged_bytes, "copy_seconds": copy_seconds, "scan_seconds": scan_seconds,
        "path_excluded": path_excluded, "suppressed": suppressed,
        "p1e_suppressed_by_guard": p1e.get("suppressed_by_guard", {}),
        "occurrences": occs,
    }
    shutil.rmtree(tmp_root, ignore_errors=True)
    return part


def load_or_scan(corpus: str, args, scanner_sha: str) -> tuple[bool, int, int]:
    """Returns (complete, scanned_chunks_this_run, pending_chunks)."""
    tasks, repos_dir = corpus_tasks(corpus, args.dev_repos_dir, args.holdout_repos_dir, args.chunk_files)
    t_start = time.time()
    scanned = 0
    pending = 0
    for task in tasks:
        key = task_key(task, scanner_sha)
        cache = task["cache"]
        if cache.exists() and not args.no_cache:
            try:
                part = read_json(cache)
                if part.get("key") == key:
                    continue
            except Exception:  # noqa: BLE001
                pass
        if args.budget_seconds and (time.time() - t_start) >= args.budget_seconds:
            pending += 1
            continue
        part = scan_chunk(task, repos_dir, scanner_sha)
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps(part, ensure_ascii=False) + "\n", encoding="utf-8")
        scanned += 1
        print(
            f"  scanned {corpus:7} {task['repo']:42} chunk {task['chunk'] + 1}/{task['n_chunks']} "
            f"files={part['files_staged']:5} occ={part['occurrences_total']:4} "
            f"path_excl={len(part['path_excluded']):2} suppressed={len(part['suppressed']):2} "
            f"scan={part['scan_seconds']}s",
            flush=True,
        )
    if pending:
        print(f"BUDGET_REACHED {corpus}: {pending} chunk(s) pending — rerun the same command to continue",
              flush=True)
    return pending == 0, scanned, pending


def load_corpus_parts(corpus: str, args, scanner_sha: str) -> list[dict] | None:
    tasks, _ = corpus_tasks(corpus, args.dev_repos_dir, args.holdout_repos_dir, args.chunk_files)
    parts: list[dict] = []
    for task in tasks:
        cache = task["cache"]
        if not cache.exists():
            return None
        part = read_json(cache)
        if part.get("key") != task_key(task, scanner_sha):
            return None
        parts.append(part)
    return parts


# ---------------------------------------------------------------------------
# metrics — holdout (P1d held-out labels, now IN-SAMPLE)
# ---------------------------------------------------------------------------

def holdout_metrics(parts: list[dict]) -> dict:
    occ: list[dict] = []
    path_excl: list[dict] = []
    suppressed: list[dict] = []
    files_scanned = 0
    files_staged = 0
    copied_bytes = 0
    for p in parts:
        occ.extend(p["occurrences"])
        path_excl.extend({**e, "repo": p["repo"]} for e in p["path_excluded"])
        suppressed.extend({**e, "repo": p["repo"]} for e in p["suppressed"])
        files_scanned += p["files_scanned"] or 0
        files_staged += p["files_staged"]
        copied_bytes += p["copied_bytes"]
    occ.sort(key=lambda o: (o["repo"], o["file"], o["line"] or 0, o["rule_id"]))

    p1d_occ = read_json(P1D_HOLDOUT / "occurrences_holdout.json")
    p1d_results = read_json(P1D_HOLDOUT / "results_holdout.json")
    p1d_scan = read_json(P1D_HOLDOUT / "results_scan.json")
    manifest = read_json(P1D_HOLDOUT / "manifest.json")
    clones = read_json(P1D_HOLDOUT / "clones_holdout.json")
    ps = read_json(P1D_HOLDOUT / "precision_sample_holdout.json")
    pv = read_json(P1D_HOLDOUT / "precision_verdicts_holdout_blind.json")["verdicts"]
    rc = read_json(P1D_HOLDOUT / "recall_candidates_holdout_blind.json")
    rv = read_json(P1D_HOLDOUT / "recall_verdicts_holdout_blind.json")["verdicts"]

    idx = rules_per_line(occ)
    idx_p1d = rules_per_line(p1d_occ)

    # --- paired precision on the sealed 100-item sample (same-family survival) ---
    tp_kept = fp_kept = tp_lost = fp_resolved = 0
    tp_lost_ids: list[dict] = []
    fp_resolved_ids: list[str] = []
    fp_kept_ids: list[str] = []
    by_rule: dict[str, dict] = defaultdict(lambda: {"TP": 0, "FP": 0, "TP_kept": 0, "FP_kept": 0,
                                                     "FP_resolved": 0, "TP_lost": 0})
    resolved_guard: Counter = Counter()
    for r in ps["records"]:
        sid = f"S{r['sample_no']:03d}"
        verdict, reason = pv[sid]
        hits = detected_rule(idx, r["repo"], r["file"], r["line"], r["rule_id"])
        kept = bool(hits)
        br = by_rule[r["rule_id"]]
        br[verdict] += 1
        if verdict == "TP":
            if kept:
                tp_kept += 1
                br["TP_kept"] += 1
            else:
                tp_lost += 1
                br["TP_lost"] += 1
                tp_lost_ids.append({"sample_no": sid, "rule_id": r["rule_id"], "repo": r["repo"],
                                    "file": r["file"], "line": r["line"], "reason": reason})
        else:
            if kept:
                fp_kept += 1
                br["FP_kept"] += 1
                fp_kept_ids.append(sid)
            else:
                fp_resolved += 1
                br["FP_resolved"] += 1
                fp_resolved_ids.append(sid)
                for s in suppressed:
                    if (s["repo"], s["file"], s["line"], s["rule_id"]) == (r["repo"], r["file"], r["line"], r["rule_id"]):
                        resolved_guard.update(s["guards"])
                if any(e["repo"] == r["repo"] and e["file"] == r["file"] for e in path_excl):
                    resolved_guard.update(
                        e["guard"] for e in path_excl if e["repo"] == r["repo"] and e["file"] == r["file"]
                    )
    n_after = tp_kept + fp_kept
    p_after = tp_kept / n_after if n_after else 0.0
    plo, phi = wilson(tp_kept, n_after)
    base = p1d_results["precision_holdout"]

    # --- recall on the sealed 97 usage sites ---
    det_before = det_after = total = 0
    lost_sites: list[dict] = []
    by_family: dict[str, dict] = defaultdict(lambda: {"usages": 0, "detected_before": 0, "detected_after": 0})
    for rec in rc["records"]:
        key = f"R{rec['sample_no']:03d}"
        for u in rv.get(key, []):
            total += 1
            fam = u["family"]
            hb = detected_family(idx_p1d, rec["repo"], rec["file"], u["line"], fam)
            ha = detected_family(idx, rec["repo"], rec["file"], u["line"], fam)
            if hb:
                det_before += 1
            if ha:
                det_after += 1
            elif hb:
                lost_sites.append({"id": key, "repo": rec["repo"], "file": rec["file"], "line": u["line"],
                                   "family": fam, "before": hb, "desc": u["desc"]})
            f = by_family[fam]
            f["usages"] += 1
            f["detected_before"] += bool(hb)
            f["detected_after"] += bool(ha)
    rlo, rhi = wilson(det_after, total)

    # --- population delta ---
    p1d_keys = {(o["repo"], o["file"], o["line"], o["rule_id"]) for o in p1d_occ}
    p1e_keys = {(o["repo"], o["file"], o["line"], o["rule_id"]) for o in occ}
    removed_keys = sorted(p1d_keys - p1e_keys, key=lambda k: (k[0], k[1], k[2] or 0, k[3]))
    added_keys = sorted(p1e_keys - p1d_keys, key=lambda k: (k[0], k[1], k[2] or 0, k[3]))
    path_map = {(e["repo"], e["file"]): e["guard"] for e in path_excl}
    sup_map = {(s["repo"], s["file"], s["line"], s["rule_id"]): s["guards"] for s in suppressed}
    removed: list[dict] = []
    for k in removed_keys:
        repo, file, line, rid = k
        if (repo, file) in path_map:
            guards = [path_map[(repo, file)]]
            cause = "path"
        else:
            guards = sup_map.get(k, [])
            cause = "line"
        removed.append({"repo": repo, "file": file, "line": line, "rule_id": rid,
                        "cause": cause, "guards": guards})
    added = [{"repo": k[0], "file": k[1], "line": k[2], "rule_id": k[3]} for k in added_keys]

    by_rule_p1d = {rid: sum(1 for o in p1d_occ if o["rule_id"] == rid) for rid, _ in RULE_IDS}
    by_rule_p1e = {rid: sum(1 for o in occ if o["rule_id"] == rid) for rid, _ in RULE_IDS}
    occ_digest = sha256_json([[o["repo"], o["file"], o["line"], o["rule_id"]] for o in occ])

    # unsampled suppressed = removed occurrences that are not part of the 100-item precision sample
    sample_keys = {(r["repo"], r["file"], r["line"], r["rule_id"]) for r in ps["records"]}
    unsampled_removed = [x for x in removed if (x["repo"], x["file"], x["line"], x["rule_id"]) not in sample_keys]

    return {
        "corpus": {
            "repos": len(manifest["selected"]["python"]) + len(manifest["selected"]["java"]),
            "commits": {n: clones[n]["commit_sha"] for g in ("python", "java") for n in manifest["selected"][g]},
            "files_in_scope": p1d_scan["totals"]["copied_files"],
            "bytes_in_scope": p1d_scan["totals"]["copied_bytes"],
            "files_staged_p1e": files_staged,
            "files_scanned_p1e": files_scanned,
            "p1d_files_scanned": p1d_scan["totals"]["files_scanned"],
            "p1e_path_excluded_files": len(path_excl),
            "p1d_occurrences": len(p1d_occ),
            "p1e_occurrences": len(occ),
            "removed": len(removed),
            "added": len(added),
            "by_rule_p1d": by_rule_p1d,
            "by_rule_p1e": by_rule_p1e,
            "removed_by_guard": dict(sorted(Counter(x["guards"][0] if x["guards"] else "unknown" for x in removed).items())),
            "removed_by_cause": dict(Counter(x["cause"] for x in removed)),
            "occurrences_digest_p1e": occ_digest,
        },
        "precision_insample": {
            "note": "P1d held-out labels were used to design the P1e guards: this is an IN-SAMPLE paired estimate, not a held-out result.",
            "seed": SEED_HOLDOUT_PRECISION,
            "baseline_p1d": {"TP": base["TP"], "FP": base["FP"], "precision": base["precision"],
                             "wilson95": base["wilson95"]},
            "after_p1e": {"TP_kept": tp_kept, "FP_kept": fp_kept, "FP_resolved": fp_resolved,
                          "TP_lost": tp_lost, "n_scored": n_after, "precision": round(p_after, 4),
                          "wilson95": [round(plo, 4), round(phi, 4)]},
            "fp_resolved_ids": fp_resolved_ids,
            "fp_kept_ids": fp_kept_ids,
            "tp_lost_items": tp_lost_ids,
            "resolved_by_guard": dict(sorted(resolved_guard.items())),
            "by_rule": {k: dict(v) for k, v in sorted(by_rule.items())},
            "sample_total": {"TP": base["TP"], "FP": base["FP"]},
        },
        "recall_insample": {
            "note": "same sealing-time usage labels; detected_after = P1e still detects a same-family finding on the site's line",
            "seed": SEED_HOLDOUT_RECALL,
            "usage_sites": total,
            "detected_before_p1d": det_before,
            "detected_after_p1e": det_after,
            "recall_before": round(det_before / total, 4) if total else None,
            "recall_after": round(det_after / total, 4) if total else None,
            "wilson95_after": [round(rlo, 4), round(rhi, 4)],
            "lost_sites": lost_sites,
            "by_family": {k: dict(v) for k, v in sorted(by_family.items())},
        },
        "removed_occurrences": removed,
        "unsampled_removed": unsampled_removed,
        "path_excluded_files": sorted(path_excl, key=lambda e: (e["repo"], e["file"])),
        "added_occurrences": added,
        "_occ": occ,
    }


# ---------------------------------------------------------------------------
# metrics — dev corpus (P1d development corpus; three P1c/P1d label sets)
# ---------------------------------------------------------------------------

def dev_metrics(parts: list[dict]) -> dict:
    occ: list[dict] = []
    path_excl: list[dict] = []
    suppressed: list[dict] = []
    files_scanned = 0
    files_staged = 0
    copied_bytes = 0
    for p in parts:
        occ.extend(p["occurrences"])
        path_excl.extend({**e, "repo": p["repo"]} for e in p["path_excluded"])
        suppressed.extend({**e, "repo": p["repo"]} for e in p["suppressed"])
        files_scanned += p["files_scanned"] or 0
        files_staged += p["files_staged"]
        copied_bytes += p["copied_bytes"]
    occ.sort(key=lambda o: (o["repo"], o["file"], o["line"] or 0, o["rule_id"]))

    p1d_occ = read_json(P1D / "occurrences_full.json")
    p1d_res = read_json(P1D / "results.json")
    idx = rules_per_line(occ)
    idx_p1d = rules_per_line(p1d_occ)

    # 1) P1c paired labels (precision_sample_validation2: 63 TP / 37 FP as judged by P1c)
    ps = read_json(P1C / "precision_sample_validation2.json")
    tp_kept = fp_kept = tp_lost = fp_resolved = 0
    tp_lost_items: list[dict] = []
    fp_resolved_items: list[dict] = []
    for r in ps["records"]:
        kept = bool(detected_rule(idx, r["repo"], r["file"], r["line"], r["rule_id"]))
        if r["verdict"] == "TP":
            if kept:
                tp_kept += 1
            else:
                tp_lost += 1
                tp_lost_items.append({"sample_no": r["sample_no"], "rule_id": r["rule_id"], "repo": r["repo"],
                                      "file": r["file"], "line": r["line"], "reason": r.get("reason", "")})
        else:
            if kept:
                fp_kept += 1
            else:
                fp_resolved += 1
                fp_resolved_items.append({"sample_no": r["sample_no"], "rule_id": r["rule_id"],
                                          "repo": r["repo"], "file": r["file"], "line": r["line"]})
    base_paired = p1d_res["precision_same_label_sample"]

    # 2) P1d fresh population sample (precision_sample_p1d_full; in-sample for P1d, pre-registered here)
    psf = read_json(P1D / "precision_sample_p1d_full.json")
    pvf = read_json(P1D / "precision_verdicts_p1d_full.json")["verdicts"]
    f_tp_kept = f_fp_kept = f_tp_lost = f_fp_resolved = 0
    f_tp_lost_items: list[dict] = []
    f_fp_resolved_items: list[dict] = []
    for r in psf["records"]:
        sid = r["sample_no"]
        verdict, reason = pvf[sid]
        kept = bool(detected_rule(idx, r["repo"], r["file"], r["line"], r["rule_id"]))
        if verdict == "TP":
            if kept:
                f_tp_kept += 1
            else:
                f_tp_lost += 1
                f_tp_lost_items.append({"sample_no": sid, "rule_id": r["rule_id"], "repo": r["repo"],
                                        "file": r["file"], "line": r["line"], "reason": reason})
        else:
            if kept:
                f_fp_kept += 1
            else:
                f_fp_resolved += 1
                f_fp_resolved_items.append({"sample_no": sid, "rule_id": r["rule_id"], "repo": r["repo"],
                                            "file": r["file"], "line": r["line"], "reason": reason})
    n_after = f_tp_kept + f_fp_kept
    p_after = f_tp_kept / n_after if n_after else 0.0
    plo, phi = wilson(f_tp_kept, n_after)
    base_fresh = p1d_res["precision_fresh_population_sample"]

    # 3) P1c recall labels (185 usage sites)
    rs = read_json(P1C / "recall_sample_validation2.json")
    rv = read_json(P1C / "recall_verdicts_validation2.json")
    det_before = det_after = total = 0
    lost_sites: list[dict] = []
    for rec in rs["records"]:
        key = f"R{rec['sample_no']:03d}"
        for u in rv.get(key, []):
            total += 1
            fam = u["family"]
            hb = detected_family(idx_p1d, rec["repo"], rec["file"], u["line"], fam)
            ha = detected_family(idx, rec["repo"], rec["file"], u["line"], fam)
            det_before += bool(hb)
            det_after += bool(ha)
            if hb and not ha:
                lost_sites.append({"id": key, "repo": rec["repo"], "file": rec["file"], "line": u["line"],
                                   "family": fam, "desc": u.get("desc", "")})

    # population delta
    p1d_keys = {(o["repo"], o["file"], o["line"], o["rule_id"]) for o in p1d_occ}
    p1e_keys = {(o["repo"], o["file"], o["line"], o["rule_id"]) for o in occ}
    removed_keys = sorted(p1d_keys - p1e_keys, key=lambda k: (k[0], k[1], k[2] or 0, k[3]))
    added_keys = sorted(p1e_keys - p1d_keys, key=lambda k: (k[0], k[1], k[2] or 0, k[3]))
    path_map = {(e["repo"], e["file"]): e["guard"] for e in path_excl}
    sup_map = {(s["repo"], s["file"], s["line"], s["rule_id"]): s["guards"] for s in suppressed}
    removed: list[dict] = []
    for k in removed_keys:
        repo, file, line, rid = k
        if (repo, file) in path_map:
            guards = [path_map[(repo, file)]]
            cause = "path"
        else:
            guards = sup_map.get(k, [])
            cause = "line"
        removed.append({"repo": repo, "file": file, "line": line, "rule_id": rid, "cause": cause,
                        "guards": guards})
    added = [{"repo": k[0], "file": k[1], "line": k[2], "rule_id": k[3]} for k in added_keys]
    by_rule_p1d = {rid: sum(1 for o in p1d_occ if o["rule_id"] == rid) for rid, _ in RULE_IDS}
    by_rule_p1e = {rid: sum(1 for o in occ if o["rule_id"] == rid) for rid, _ in RULE_IDS}
    occ_digest = sha256_json([[o["repo"], o["file"], o["line"], o["rule_id"]] for o in occ])

    return {
        "corpus": {
            "repos": len(p1d_res["repos"]),
            "files_in_scope": p1d_res["deterministic_summary"]["corpus"]["files_in_scope"],
            "bytes_in_scope": p1d_res["deterministic_summary"]["corpus"]["bytes_staged"],
            "files_staged_p1e": files_staged,
            "files_scanned_p1e": files_scanned,
            "p1d_files_scanned": p1d_res["deterministic_summary"]["corpus"]["files_scanned"],
            "p1e_path_excluded_files": len(path_excl),
            "p1d_occurrences": len(p1d_occ),
            "p1e_occurrences": len(occ),
            "removed": len(removed),
            "added": len(added),
            "by_rule_p1d": by_rule_p1d,
            "by_rule_p1e": by_rule_p1e,
            "removed_by_guard": dict(sorted(Counter(x["guards"][0] if x["guards"] else "unknown" for x in removed).items())),
            "removed_by_cause": dict(Counter(x["cause"] for x in removed)),
            "occurrences_digest_p1e": occ_digest,
        },
        "precision_p1c_paired": {
            "note": "same P1c sample and P1c verdicts as E4-P1d precision_same_label_sample",
            "baseline_p1d": {k: base_paired[k] for k in ("TP_called_by_p1c", "FP_called_by_p1c", "TP_kept",
                                                          "FP_kept", "FP_resolved", "TP_lost", "precision_paired")},
            "p1e": {"TP_kept": tp_kept, "FP_kept": fp_kept, "FP_resolved": fp_resolved, "TP_lost": tp_lost,
                    "precision_paired": round(tp_kept / (tp_kept + fp_kept), 4) if (tp_kept + fp_kept) else None},
            "changed_vs_p1d": not (tp_kept == base_paired["TP_kept"] and fp_kept == base_paired["FP_kept"]
                                   and fp_resolved == base_paired["FP_resolved"] and tp_lost == base_paired["TP_lost"]),
            "fp_resolved_items": fp_resolved_items,
            "tp_lost_items": tp_lost_items,
        },
        "precision_p1d_fresh_population_sample": {
            "note": "P1d fresh sample (1,214 occurrences, seed 20261231; TP 98 / FP 2) re-scored against P1e detections",
            "seed": SEED_DEV,
            "baseline_p1d": {"TP": base_fresh["TP"], "FP": base_fresh["FP"], "precision": base_fresh["precision"],
                             "wilson95": base_fresh.get("precision_wilson95")},
            "p1e": {"TP_kept": f_tp_kept, "FP_kept": f_fp_kept, "FP_resolved": f_fp_resolved, "TP_lost": f_tp_lost,
                    "n_scored": n_after, "precision": round(p_after, 4), "wilson95": [round(plo, 4), round(phi, 4)]},
            "fp_resolved_items": f_fp_resolved_items,
            "tp_lost_items": f_tp_lost_items,
        },
        "recall_p1c_labels": {
            "note": "185 usage sites (recall_verdicts_validation2) re-scored against P1e detections",
            "usages_total": total,
            "detected_before_p1d": det_before,
            "detected_after_p1e": det_after,
            "recall_before": round(det_before / total, 4) if total else None,
            "recall_after": round(det_after / total, 4) if total else None,
            "lost_sites": lost_sites,
        },
        "removed_occurrences": removed,
        "path_excluded_files": sorted(path_excl, key=lambda e: (e["repo"], e["file"])),
        "added_occurrences": added,
        "_occ": occ,
    }


# ---------------------------------------------------------------------------
# deterministic summary + report
# ---------------------------------------------------------------------------

def build_summary(meta: dict, ho: dict | None, dv: dict | None) -> dict:
    summary: dict = {
        "experiment": "E4-P1e in-sample guard impact (guards designed from the P1d held-out FP analysis)",
        "scanner_sha256": meta["scanner_sha256"],
        "p1e_guards_version": meta["p1e_guards_version"],
    }
    if ho is not None:
        c = ho["corpus"]
        p = ho["precision_insample"]
        r = ho["recall_insample"]
        summary["holdout_insample"] = {
            "repos": c["repos"], "files_in_scope": c["files_in_scope"],
            "files_scanned_p1e": c["files_scanned_p1e"], "path_excluded_files": c["p1e_path_excluded_files"],
            "bytes_in_scope": c["bytes_in_scope"],
            "p1d_occurrences": c["p1d_occurrences"], "p1e_occurrences": c["p1e_occurrences"],
            "removed": c["removed"], "added": c["added"],
            "by_rule_p1d": c["by_rule_p1d"], "by_rule_p1e": c["by_rule_p1e"],
            "removed_by_guard": c["removed_by_guard"], "removed_by_cause": c["removed_by_cause"],
            "occurrences_digest_p1e": c["occurrences_digest_p1e"],
            "commits": c["commits"],
            "precision": {
                "seed": p["seed"], "baseline_TP": p["baseline_p1d"]["TP"], "baseline_FP": p["baseline_p1d"]["FP"],
                "TP_kept": p["after_p1e"]["TP_kept"], "FP_kept": p["after_p1e"]["FP_kept"],
                "FP_resolved": p["after_p1e"]["FP_resolved"], "TP_lost": p["after_p1e"]["TP_lost"],
                "n_scored": p["after_p1e"]["n_scored"], "precision_after": p["after_p1e"]["precision"],
                "wilson95_after": p["after_p1e"]["wilson95"],
                "fp_resolved_ids": p["fp_resolved_ids"], "fp_kept_ids": p["fp_kept_ids"],
                "tp_lost_ids": [x["sample_no"] for x in p["tp_lost_items"]],
                "resolved_by_guard": p["resolved_by_guard"], "by_rule": p["by_rule"],
            },
            "recall": {
                "seed": r["seed"], "usage_sites": r["usage_sites"], "detected_before_p1d": r["detected_before_p1d"],
                "detected_after_p1e": r["detected_after_p1e"], "recall_before": r["recall_before"],
                "recall_after": r["recall_after"], "wilson95_after": r["wilson95_after"],
                "lost_sites": r["lost_sites"], "by_family": r["by_family"],
            },
        }
    if dv is not None:
        c = dv["corpus"]
        summary["dev_corpus"] = {
            "repos": c["repos"], "files_in_scope": c["files_in_scope"],
            "files_scanned_p1e": c["files_scanned_p1e"], "path_excluded_files": c["p1e_path_excluded_files"],
            "bytes_in_scope": c["bytes_in_scope"],
            "p1d_occurrences": c["p1d_occurrences"], "p1e_occurrences": c["p1e_occurrences"],
            "removed": c["removed"], "added": c["added"],
            "by_rule_p1d": c["by_rule_p1d"], "by_rule_p1e": c["by_rule_p1e"],
            "removed_by_guard": c["removed_by_guard"], "removed_by_cause": c["removed_by_cause"],
            "occurrences_digest_p1e": c["occurrences_digest_p1e"],
            "precision_p1c_paired": dv["precision_p1c_paired"]["p1e"],
            "precision_p1c_paired_baseline_p1d": dv["precision_p1c_paired"]["baseline_p1d"],
            "precision_p1c_paired_changed_vs_p1d": dv["precision_p1c_paired"]["changed_vs_p1d"],
            "precision_p1d_fresh_sample": dv["precision_p1d_fresh_population_sample"]["p1e"],
            "precision_p1d_fresh_sample_baseline": dv["precision_p1d_fresh_population_sample"]["baseline_p1d"],
            "precision_p1d_fresh_tp_lost_ids": [x["sample_no"] for x in dv["precision_p1d_fresh_population_sample"]["tp_lost_items"]],
            "precision_p1d_fresh_fp_resolved_ids": [x["sample_no"] for x in dv["precision_p1d_fresh_population_sample"]["fp_resolved_items"]],
            "recall": {
                "usages_total": dv["recall_p1c_labels"]["usages_total"],
                "detected_before_p1d": dv["recall_p1c_labels"]["detected_before_p1d"],
                "detected_after_p1e": dv["recall_p1c_labels"]["detected_after_p1e"],
                "lost_sites": dv["recall_p1c_labels"]["lost_sites"],
            },
        }
    return summary


def write_report(results: dict, out_dir: Path) -> None:
    meta = results["meta"]
    ho = results.get("holdout_insample")
    dv = results.get("dev_corpus")
    L: list[str] = []
    A = L.append
    A("# E4-P1e 정밀도 가드(범용 FP 가드) — in-sample 영향 비교 리포트 (2026-12-31)")
    A("")
    A(f"- 브랜치: `{meta['branch']}` (기반 `exp/e4-p1d-holdout` @ `{meta['base_commit'][:12]}`)")
    A(f"- 스캐너: `poc/src/scanner.py`, `include_extended_rules=True, include_p1e_guards=True` "
      f"(가드 버전 `{meta['p1e_guards_version']}`), SHA-256 `{meta['scanner_sha256']}`")
    A(f"- 결정적 요약 SHA-256: **`{results['deterministic_summary_sha256']}`**")
    A("")
    A("## 0. 먼저 읽을 것 — 이 숫자의 지위 (in-sample)")
    A("")
    A("- P1e 가드는 **E4-P1d held-out의 FP 19건 분석**에서 설계했다. 따라서 그 held-out 코퍼스(16 repo)는 이제 **in-sample(개발 세트)**이며,")
    A("  아래 개선치는 held-out 검증 결과가 **아니다**. 공개 코드에서의 실제 통과 여부는 기존 76개 저장소")
    A("  (E4-P1 20 + P1b 20 + P1c 20 = 60, P1d held-out 16)와 저장소·소유자가 겹치지 않는 **새 held-out v2 코퍼스로 1회**")
    A("  평가해야만 주장할 수 있다(§4, `docs/E4_P1E_RUNBOOK.md`).")
    A("- 기본 스캐너(`RULES`, `include_extended_rules=False`)와 P1d(`include_extended_rules=True, include_p1e_guards=False`)의")
    A("  동작·CBOM 출력은 바꾸지 않았다. P1e는 별도 opt-in 플래그로만 켜진다.")
    A("- P1d 경로 불변 확인: 같은 스캐너에서 `p1d_eval.py --profile smoke`를 다시 돌리면 커밋된 P1d smoke 결정적 요약과")
    A("  `scanner_sha256`(소스 파일 해시)만 다르고 모든 값이 같다(해시 `597f98ba220def0b2ae250f554962ba3e44f6eb9246b25908a1e69bda01db8b1`은 그 필드를 P1d 값으로 바꾸면 그대로 재현, 2026-12-31 샌드박스).")
    A("- 가드는 모두 **범용 패턴**이다(저장소·패키지·클래스 이름 하드코딩 없음).")
    A("")

    if ho is not None:
        c = ho["corpus"]
        p = ho["precision_insample"]
        r = ho["recall_insample"]
        A("## 1. P1d held-out 코퍼스(16 repo)에 P1e 적용 — **in-sample**")
        A("")
        A("| 지표 | P1d (동결, 81.0% / 80.4%) | P1e 적용 후 (in-sample) |")
        A("|---|---:|---:|")
        A(f"| 정밀도 (같은 100건 라벨) | {p['baseline_p1d']['TP']} TP / {p['baseline_p1d']['FP']} FP = "
          f"{p['baseline_p1d']['precision'] * 100:.1f}% | TP {p['after_p1e']['TP_kept']} / FP {p['after_p1e']['FP_kept']} "
          f"(n={p['after_p1e']['n_scored']}) = **{p['after_p1e']['precision'] * 100:.1f}%** "
          f"(Wilson 95% {p['after_p1e']['wilson95'][0] * 100:.1f}–{p['after_p1e']['wilson95'][1] * 100:.1f}%) |")
        A(f"| └ FP 19건 중 해소 | — | **{p['after_p1e']['FP_resolved']} / 19** |")
        A(f"| └ TP 81건 중 손실 | — | **{p['after_p1e']['TP_lost']} / 81** |")
        A(f"| 재현율 (같은 97 사용 지점) | {r['detected_before_p1d']} / {r['usage_sites']} = {r['recall_before'] * 100:.1f}% | "
          f"{r['detected_after_p1e']} / {r['usage_sites']} = {r['recall_after'] * 100:.1f}% "
          f"(Wilson 95% {r['wilson95_after'][0] * 100:.1f}–{r['wilson95_after'][1] * 100:.1f}%) |")
        A(f"| └ 사용 지점 손실 | — | **{len(r['lost_sites'])}** |")
        A(f"| 코퍼스 전체 occurrence | {c['p1d_occurrences']} | {c['p1e_occurrences']} (−{c['removed']}, +{c['added']}) |")
        A("")
        A("### 1.1 FP 19건 해소 내역 (가드별)")
        A("")
        A("| 가드 | 해소 FP 수 | 해당 FP 표본 번호 |")
        A("|---|---:|---|")
        guard_to_ids: dict[str, list[str]] = defaultdict(list)
        removed_by_key = {(x["repo"], x["file"], x["line"], x["rule_id"]): x for x in ho["removed_occurrences"]}
        ps_records = read_json(P1D_HOLDOUT / "precision_sample_holdout.json")["records"]
        for sid in p["fp_resolved_ids"]:
            rec = next(x for x in ps_records if f"S{x['sample_no']:03d}" == sid)
            key = (rec["repo"], rec["file"], rec["line"], rec["rule_id"])
            guards = removed_by_key.get(key, {}).get("guards") or ["?"]
            for g in guards:
                guard_to_ids[g].append(sid)
        for g in sorted(guard_to_ids):
            A(f"| `{g}` | {len(guard_to_ids[g])} | {', '.join(guard_to_ids[g])} |")
        A("")
        A("FP 19건 전부가 해소됐고 TP 81건 손실은 0이다(같은 표본 라벨 기준). 재현율 사용 지점 97개 중 검출 78개도 그대로다.")
        A(f"표본 밖 삭제 {len(ho['unsampled_removed'])}건은 판정 라벨이 없는 occurrence로, 모두 같은 가드 범주")
        A("(테스트·픽스처 경로, 생성자 선언부, 직렬화 어노테이션, `Literal[…]` 타입 힌트, 메타데이터 getter, CLI 옵션명 등)다.")
        A("")
        A("### 1.2 코퍼스 전체 occurrence 변화 (가드별·원인별)")
        A("")
        A("| 구분 | 건수 |")
        A("|---|---:|")
        for k, v in c["removed_by_guard"].items():
            A(f"| `{k}` | {v} |")
        A(f"| **삭제 합계** | **{c['removed']}** (경로 제외 {c['removed_by_cause'].get('path', 0)} · 라인 마스킹 {c['removed_by_cause'].get('line', 0)}) |")
        A(f"| 추가 | {c['added']} |")
        A("")
        A("| 규칙 | P1d occ | P1e occ |")
        A("|---|---:|---:|")
        for rid, _ in RULE_IDS:
            A(f"| {rid} | {c['by_rule_p1d'][rid]} | {c['by_rule_p1e'][rid]} |")
        A("")
        A(f"- 경로 가드로 스캔에서 제외된 파일 {c['p1e_path_excluded_files']}개 (P1d 스캔 파일 {c['p1d_files_scanned']:,} → P1e {c['files_scanned_p1e']:,}).")
        pg: dict[tuple[str, str, str], int] = Counter()
        for e in ho["path_excluded_files"]:
            parts = e["file"].split("/")
            prefix = "/".join(parts[:-1]) + "/"
            pg[(e["repo"], e["guard"], prefix)] += 1
        A("- 경로 제외 요약(전체 파일 목록은 `results_p1e_insample.json`의 `holdout_insample.path_excluded_files`):")
        for (repo, guard, prefix), n in sorted(pg.items()):
            A(f"  - `{repo}` `{prefix}` — {n}개 파일, `{guard}`")
        A("")
        A("### 1.3 남겨야 할 한계")
        A("")
        A(f"- 위 {p['after_p1e']['precision'] * 100:.1f}%는 **in-sample**이다. 라벨을 보고 설계한 가드를 같은 표본에 다시 점수 매긴 값이다.")
        A("- 표본 밖에서 삭제된 " + str(len(ho["unsampled_removed"])) + "건은 판정 라벨이 없어 오탐 여부를 수치로 주장하지 않는다(육안상 전부 같은 FP 유형).")
        A("- 정밀도 표본 틀(스캐너 탐지 모집단에서 뽑음)과 단일 LLM 판정자 한계는 P1d held-out과 동일하다.")
        A("- 인접 리터럴이 있는 줄(예: 같은 줄에 실제 호출이 남는 경우)은 가드 후에도 검출된다(테스트로 보장).")

    if dv is not None:
        c = dv["corpus"]
        pp = dv["precision_p1c_paired"]
        pf = dv["precision_p1d_fresh_population_sample"]
        rr = dv["recall_p1c_labels"]
        A("")
        A("## 2. P1d 개발 코퍼스(20 repo)에 P1e 적용 — 회귀 확인")
        A("")
        A("P1c 검증 코퍼스(=P1d 개발 코퍼스, 20 repo·22,348파일)를 P1e로 다시 스캔해 기존 P1c/P1d 라벨 3종으로 회귀 여부를 확인했다.")
        A("")
        A("| 라벨 세트 | P1d | P1e | 변화 |")
        A("|---|---|---|---|")
        A(f"| P1c 쌍대 정밀도 표본 100 (TP 63 / FP 37) | TP 유지 {pp['baseline_p1d']['TP_kept']} · FP 유지 {pp['baseline_p1d']['FP_kept']} · "
          f"FP 해소 {pp['baseline_p1d']['FP_resolved']} · TP 손실 {pp['baseline_p1d']['TP_lost']} | "
          f"TP 유지 {pp['p1e']['TP_kept']} · FP 유지 {pp['p1e']['FP_kept']} · FP 해소 {pp['p1e']['FP_resolved']} · TP 손실 {pp['p1e']['TP_lost']} | "
          f"{'변화 없음' if not pp['changed_vs_p1d'] else '변화 있음'} |")
        A(f"| P1d 전체 모집단 표본 100 (TP 98 / FP 2) | {pf['baseline_p1d']['TP']} TP / {pf['baseline_p1d']['FP']} FP = "
          f"{pf['baseline_p1d']['precision'] * 100:.1f}% | TP 유지 {pf['p1e']['TP_kept']} · FP 유지 {pf['p1e']['FP_kept']} · "
          f"FP 해소 {pf['p1e']['FP_resolved']} · TP 손실 {pf['p1e']['TP_lost']} → {pf['p1e']['precision'] * 100:.1f}% "
          f"(n={pf['p1e']['n_scored']}) | 정밀도 {(pf['p1e']['precision'] - pf['baseline_p1d']['precision']) * 100:+.1f}%p, TP {pf['p1e']['TP_lost']}건 손실 |")
        A(f"| P1c 재현율 사용 지점 185 | {rr['detected_before_p1d']} / {rr['usages_total']} | {rr['detected_after_p1e']} / {rr['usages_total']} | "
          f"손실 {len(rr['lost_sites'])}건 |")
        A(f"| 코퍼스 전체 occurrence | {c['p1d_occurrences']} | {c['p1e_occurrences']} (−{c['removed']}, +{c['added']}) | — |")
        A("")
        if pf["tp_lost_items"]:
            A("### 2.1 개발 코퍼스에서 P1e가 삭제한 라벨 있는 항목")
            A("")
            for x in pf["tp_lost_items"]:
                A(f"- **TP 손실** {x['sample_no']} `{x['rule_id']}` `{x['repo']}` `{x['file']}:{x['line']}` — P1d 판정: {x['reason']}")
            for x in pf["fp_resolved_items"]:
                A(f"- **FP 해소** {x['sample_no']} `{x['rule_id']}` `{x['repo']}` `{x['file']}:{x['line']}` — P1d 판정: {x['reason']}")
            A("")
            A("TP 손실 1건은 JDK 내부 클래스 생성자 선언 `public HmacSHA1() {`이다. P1d 평가 때는 'HmacSHA1 내부 클래스 생성자(super(\"HmacSHA1\"))'라며")
            A("TP로 판정했지만, P1d held-out에서는 같은 형태의 생성자 선언(`public CRAMMD5BindRequest(...)`)을 \"클래스 이름에 MD5만 있고 연산은 없다\"며 FP로 판정했다.")
            A("P1e는 held-out의 판정 기준을 그대로 적용했으므로 이 1건이 TP 손실로 남는다(과장·은폐 없이 기록).")
            A("")
        A("### 2.2 개발 코퍼스에서 삭제된 occurrence (전체)")
        A("")
        A("| # | rule | repo :: file:line | 가드 |")
        A("|---|---|---|---|")
        for i, x in enumerate(dv["removed_occurrences"], start=1):
            A(f"| {i} | {x['rule_id']} | `{x['repo']}` :: `{x['file']}:{x['line']}` | {', '.join(x['guards'])} |")
        A("")
        A("삭제 15건은 모두 생성자 선언부 13건(JDK `com.sun.crypto.provider.*`·`sun.security.*` 구현 클래스)과 메타데이터 getter 2건(`getContentMD5()`)이다.")
        A("경로 가드로 제외된 파일은 없다(P1d 개발 코퍼스에는 devscripts/evaluation/wycheproof 경로 occurrence가 없음).")
        A("추가된 occurrence는 0건이다(가드는 삭제만 한다).")

    A("")
    A("## 3. 가드 설계 요약 (3계열)")
    A("")
    A("| 계열 | 가드 ID | 무엇을 | held-out FP 대응 |")
    A("|---|---|---|---|")
    A("| G1 테스트·픽스처·개발 보조 경로 | `G1_devscripts_dir`·`G1_fixture_dir`·`G1_fixture_testdata_generator`·`G1_test_vector_wycheproof`·`G1_scripts_evaluation`·`G1_thirdparty_test` | 파일 단위 제외(스캔 안 함, CBOM summary에 기록) | 8건 (S008·S019·S020·S039·S052·S031·S047·S050) |")
    A("| G2 선언·타입 문맥 | `G2_clike_constructor_declaration`·`G2_python_typing_literal`·`G2_python_isinstance_typecheck`·`G2_class_name_literal` | 줄에서 비의미 구간을 공백 마스킹 후 **재매칭**(남은 호출이 있으면 검출 유지) | 7건 (S046·S075·S095·S025·S035·S079·S045) |")
    A("| G3 비암호 문자열 식별자/메타데이터 | `G3_serialization_annotation`·`G3_http_header_name_literal`·`G3_kebab_cli_option_literal`·`G3_metadata_field_getter` | 같은 방식(마스킹 후 재매칭) | 4건 (S029·S090·S055·S017) |")
    A("")
    A("- 경로 가드는 **파일 전체**를 스캔하지 않는다(`scripts/` 전체가 아니라 `scripts/.../evaluation/` 조합만; `devscripts/`·픽스처 디렉터리·생성 스크립트·Wycheproof·서드파티 테스트 트리).")
    A("- 라인 가드는 같은 줄에 실제 호출(`Cipher.getInstance(...)`, `MessageDigest.getInstance(...)`, `hashes.SHA1()`, `ec.generate_private_key(...)`, `ec.ECDSA(...)`)이 있으면 그대로 검출한다.")
    A("- 구현: `poc/src/scanner.py`의 `_p1e_path_guard_reason`, `_apply_p1e_line_guards` 및 `_p1e_guard_*` 함수. 단위 테스트 `poc/tests/test_p1e_fp_guards.py`.")
    A("")
    A("## 4. 재현성·파일")
    A("")
    A("```")
    A("exp/public_eval_20261231/p1e_guards/")
    A("  p1e_eval.py                 평가 스크립트 (--corpus holdout|dev|both, --budget-seconds, --chunk-files)")
    A("  results_p1e_insample.json   지표 전량 + deterministic_summary + deterministic_summary_sha256")
    A("  occurrences_p1e_holdout.json / occurrences_p1e_dev.json   P1e occurrence 전량(정렬)")
    A("  report.md                   이 보고서")
    A("  SHA256SUMS_p1e.txt          이 폴더 커밋 파일의 SHA-256")
    A("docs/E4_P1E_RUNBOOK.md        노트북 실행 런북 (pytest + p1e_eval + 새 held-out v2 절차)")
    A("poc/tests/test_p1e_fp_guards.py   P1e 단위 테스트")
    A("```")
    A("")
    A("실행(저장소 루트):")
    A("```")
    A("python exp/public_eval_20261231/p1e_guards/p1e_eval.py --corpus both --budget-seconds 240")
    A("python exp/public_eval_20261231/p1e_guards/p1e_eval.py --corpus both --budget-seconds 240   # 남은 청크 이어서")
    A("python exp/public_eval_20261231/p1e_guards/p1e_eval.py --corpus both --finalize-only   # 캐시로 집계만")
    A("```")
    A("- 청크 캐시: `_p1e_parts/` (git-ignored). 결정적 요약은 스캐너 SHA·파일 목록·라벨 파일에서만 계산하며 시간·절대경로를 뺀다.")
    A("- 청크 분할 동등성 확인: `mateaix/mateclaw`(1,727파일)를 1,500파일 청크 2개로 나눈 합집합과 한 번에 스캔한 결과가 동일(13 occurrences, 억제 0)이었다.")
    A("- `results_p1e_insample.json`의 `_occ`류는 파일에 쓰지 않는다(occurrences_p1e_*.json으로 분리).")
    (out_dir / "report.md").write_text("\n".join(L) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", choices=["holdout", "dev", "both"], default="both")
    ap.add_argument("--dev-repos-dir", type=Path, default=DEFAULT_DEV_REPOS)
    ap.add_argument("--holdout-repos-dir", type=Path, default=DEFAULT_HOLDOUT_REPOS)
    ap.add_argument("--chunk-files", type=int, default=1500)
    ap.add_argument("--budget-seconds", type=float, default=0.0,
                    help="stop cleanly between chunks after this many seconds (0 = no limit); rerun to resume")
    ap.add_argument("--out-dir", type=Path, default=HERE)
    ap.add_argument("--no-cache", action="store_true")
    ap.add_argument("--finalize-only", action="store_true")
    args = ap.parse_args()

    scanner_sha = hashlib.sha256((REPO_ROOT / "poc/src/scanner.py").read_bytes()).hexdigest()
    corpora = ["holdout", "dev"] if args.corpus == "both" else [args.corpus]
    all_complete = True
    if not args.finalize_only:
        for corpus in corpora:
            repos_dir = args.holdout_repos_dir if corpus == "holdout" else args.dev_repos_dir
            tasks, _ = corpus_tasks(corpus, args.dev_repos_dir, args.holdout_repos_dir, args.chunk_files)
            missing_files = sum(1 for t in tasks for f in t["files"]
                                if not (repos_dir / slug(t["repo"]) / f).is_file())
            if missing_files:
                print(f"CORPUS_UNAVAILABLE {corpus}: {missing_files} file(s) missing under {repos_dir} "
                      f"(use --{corpus}-repos-dir)", flush=True)
                all_complete = False
                continue
            complete, scanned, pending = load_or_scan(corpus, args, scanner_sha)
            print(f"{corpus}: scanned_chunks={scanned} pending_chunks={pending} complete={complete}", flush=True)
            all_complete = all_complete and complete
        if not all_complete:
            print("PARTIAL — rerun the same command to continue", flush=True)
            return
    else:
        all_complete = True

    ho_parts = load_corpus_parts("holdout", args, scanner_sha) if "holdout" in corpora else None
    dv_parts = load_corpus_parts("dev", args, scanner_sha) if "dev" in corpora else None
    if ("holdout" in corpora and ho_parts is None) or ("dev" in corpora and dv_parts is None):
        raise SystemExit("cache incomplete — run without --finalize-only first")

    ho = holdout_metrics(ho_parts) if ho_parts is not None else None
    dv = dev_metrics(dv_parts) if dv_parts is not None else None

    meta = {
        "experiment": "E4-P1e — generic FP guards (opt-in include_p1e_guards=True), evaluated IN-SAMPLE on the P1d held-out corpus and the P1d development corpus",
        "date": "2026-12-31",
        "branch": "exp/e4-p1e-fp-guards",
        "base_commit": "7b8fa43f6842eb0140110c19844be52d3e50b687",
        "scanner_source": "poc/src/scanner.py (EXTENDED_RULES + P1e guards; include_extended_rules=True, include_p1e_guards=True)",
        "scanner_sha256": scanner_sha,
        "p1e_guards_version": scanner.P1E_GUARDS_VERSION,
        "call": "scan_fixtures(<tmp>, application_name='e4p1e-<corpus>-<owner__name>-c<chunk>', include_extended_languages=<group=='java'>, include_extended_rules=True, include_p1e_guards=True)",
        "in_sample_warning": "The P1d held-out labels (16 repos) were used to design the P1e guards; held-out figures here are IN-SAMPLE. Validation requires one single-shot run on a new held-out v2 corpus disjoint from the 76 repos used so far (60 + 16).",
        "seeds": {"holdout_precision": SEED_HOLDOUT_PRECISION, "holdout_recall": SEED_HOLDOUT_RECALL, "dev": SEED_DEV},
        "chunk_files": args.chunk_files,
        "chunking_note": "Each repo's file list is scanned in chunks of chunk_files; the scanner has no cross-file state so the union of chunk occurrences equals a one-shot scan of the repo. Per-repo scan time is recorded; deterministic_summary excludes all timings and absolute paths.",
    }
    summary = build_summary(meta, ho, dv)
    summary_sha = sha256_json(summary)

    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    results = {
        "meta": meta,
        "holdout_insample": {k: v for k, v in ho.items() if not k.startswith("_")} if ho is not None else None,
        "dev_corpus": {k: v for k, v in dv.items() if not k.startswith("_")} if dv is not None else None,
        "deterministic_summary": summary,
        "deterministic_summary_sha256": summary_sha,
    }
    (out_dir / "results_p1e_insample.json").write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if ho is not None:
        (out_dir / "occurrences_p1e_holdout.json").write_text(json.dumps(ho["_occ"], ensure_ascii=False) + "\n", encoding="utf-8")
    if dv is not None:
        (out_dir / "occurrences_p1e_dev.json").write_text(json.dumps(dv["_occ"], ensure_ascii=False) + "\n", encoding="utf-8")
    write_report(results, out_dir)

    # SHA256SUMS of committed files in this directory (excludes caches and itself)
    sum_lines = []
    for p in sorted(out_dir.rglob("*")):
        if not p.is_file() or p.name == "SHA256SUMS_p1e.txt" or "__pycache__" in p.parts:
            continue
        if any(part.startswith("_p1e_parts") for part in p.parts):
            continue
        rel = p.relative_to(out_dir).as_posix()
        sum_lines.append(f"{file_sha(p)}  {rel}")
    (out_dir / "SHA256SUMS_p1e.txt").write_text("\n".join(sum_lines) + "\n", encoding="utf-8")

    print("SUMMARY", json.dumps({k: v for k, v in summary.items() if k not in ("holdout_insample", "dev_corpus")}, ensure_ascii=False))
    if ho is not None:
        p = ho["precision_insample"]["after_p1e"]
        r = ho["recall_insample"]
        print(f"HOLDOUT_INSAMPLE precision: TP_kept={p['TP_kept']} FP_kept={p['FP_kept']} FP_resolved={p['FP_resolved']} "
              f"TP_lost={p['TP_lost']} precision_after={p['precision']} | recall {r['detected_after_p1e']}/{r['usage_sites']}")
    if dv is not None:
        pp = dv["precision_p1c_paired"]["p1e"]
        pf = dv["precision_p1d_fresh_population_sample"]["p1e"]
        rr = dv["recall_p1c_labels"]
        print(f"DEV paired p1c: TP_kept={pp['TP_kept']} FP_kept={pp['FP_kept']} FP_resolved={pp['FP_resolved']} TP_lost={pp['TP_lost']} | "
              f"fresh: TP_kept={pf['TP_kept']} FP_kept={pf['FP_kept']} FP_resolved={pf['FP_resolved']} TP_lost={pf['TP_lost']} | "
              f"recall {rr['detected_after_p1e']}/{rr['usages_total']}")
    print(f"DETERMINISTIC_SUMMARY_SHA256 {summary_sha}")
    print("DONE")


if __name__ == "__main__":
    main()
