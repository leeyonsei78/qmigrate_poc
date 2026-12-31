#!/usr/bin/env python3
"""E4-P1f evaluation — opt-in P1f guards + wrapper-recall patterns, re-scored IN-SAMPLE on the
three corpora used so far (v2 held-out 16 repos, P1d held-out 16 repos, dev 20 repos).

What this measures
------------------
P1f was designed AFTER looking at the E4-P1e held-out v2 error analysis (30 FP, 20 missed
recall sites).  So every number in this folder is IN-SAMPLE (labels were used to design the
guards) and is NOT held-out evidence.  The only validation for P1f is the single-shot
evaluation on the new held-out v3 corpus (see holdout_v3_protocol.md in
exp/public_eval_20261231/p1f_holdout_v3/ — not evaluated here).

For each corpus this script re-scans with

    scan_fixtures(<tmp>, application_name='e4p1f-<corpus>-<owner__name>-c<chunk>',
                  include_extended_languages=(group == "java"), include_extended_rules=True,
                  include_p1e_guards=True, include_p1f_guards=True)

and pairs the P1f detections with the SEALED labels of the earlier rounds:

  v2   precision sample 100 (verdicts sealed, seed 20270201) + recall usage sites 53 (seed 20270202)
  p1d  precision sample 100 (verdicts sealed, seed 20270101) + recall usage sites 97 (seed 20270102)
  dev  P1c paired precision sample 100, P1d fresh precision sample 100 (seed 20261231), recall 185

Profiles / caching
------------------
Each repository's file list is split into chunks of ``--chunk-files`` (default 1500) files and
cached per chunk in ``_p1f_parts/<corpus>__<owner__name>__<chunk>.json`` (git-ignored), keyed on
scanner SHA-256, corpus, repo, group and the exact file list.  ``--budget-seconds`` stops cleanly
between chunks; rerun the same command until it prints DONE.  The scanner has no cross-file
state, so the union of chunk occurrences equals a one-shot scan of the repository.

Outputs (this directory)
------------------------
results_p1f_insample.json      metrics + deterministic_summary + deterministic_summary_sha256
occurrences_p1f_v2.json / occurrences_p1f_p1d.json / occurrences_p1f_dev.json
report.md
SHA256SUMS_p1f_guards_v2.txt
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
P1E_V2 = HERE.parent / "p1e_holdout_v2"
P1E_DIR = HERE.parent / "p1e_guards"
P1D_HOLDOUT = HERE.parent / "p1d_holdout"
P1D = HERE.parent / "p1d_rules"
P1C = HERE.parent / "p1c_rules"
sys.path.insert(0, str(REPO_ROOT / "poc"))
from src import scanner  # noqa: E402

DEFAULT_V2_REPOS = Path(os.environ.get("E4P1F_V2_REPOS_DIR", "/workspace/.e4p1_public_eval/p1e_holdout_v2_repos"))
DEFAULT_P1D_REPOS = Path(os.environ.get("E4P1F_P1D_REPOS_DIR", "/workspace/.e4p1_public_eval/p1d_holdout_repos"))
DEFAULT_DEV_REPOS = Path(os.environ.get("E4P1F_DEV_REPOS_DIR", "/workspace/.e4p1_public_eval/p1c_repos"))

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


def detected_rule(idx: dict, repo: str, file: str, line: int, rule_id: str) -> list[str]:
    """Same-family survival for a labelled precision record."""
    fams = RULE_FAMILY.get(rule_id, set())
    return sorted(rid for rid in idx.get((repo, file, line), set()) if fams & RULE_FAMILY.get(rid, set()))


def detected_family(idx: dict, repo: str, file: str, line: int, family: str) -> list[str]:
    return sorted(rid for rid in idx.get((repo, file, line), set()) if family in RULE_FAMILY.get(rid, set()))


# ---------------------------------------------------------------------------
# corpus scope (same file lists as the P1e/P1d evaluation scripts)
# ---------------------------------------------------------------------------

def corpus_order_and_files(corpus: str) -> tuple[list[tuple[str, str, list[str]]], Path]:
    out: list[tuple[str, str, list[str]]] = []
    if corpus == "v2":
        manifest = read_json(P1E_V2 / "manifest.json")
        fscan = read_json(P1E_V2 / "files_scanned_holdout_v2.json")
        for g in ("python", "java"):
            for name in manifest["selected"][g]:
                out.append((g, name, sorted(fscan[name]["copied_files"])))
        return out, DEFAULT_V2_REPOS
    if corpus == "p1d":
        manifest = read_json(P1D_HOLDOUT / "manifest.json")
        fscan = read_json(P1D_HOLDOUT / "files_scanned_holdout.json")
        for g in ("python", "java"):
            for name in manifest["selected"][g]:
                out.append((g, name, sorted(fscan[name]["copied_files"])))
        return out, DEFAULT_P1D_REPOS
    if corpus == "dev":
        fscan = read_json(P1C / "files_scanned_validation2.json")
        p1d_res = read_json(P1D / "results.json")
        for r in p1d_res["repos"]:
            name, group = r["repo"], r["group"]
            out.append((group, name, sorted(fscan[name]["copied_files"])))
        return out, DEFAULT_DEV_REPOS
    raise ValueError(corpus)


def corpus_tasks(corpus: str, chunk_files: int) -> list[dict]:
    order, repos_dir = corpus_order_and_files(corpus)
    tasks: list[dict] = []
    for group, name, files in order:
        n_chunks = max(1, (len(files) + chunk_files - 1) // chunk_files)
        for i in range(n_chunks):
            part = files[i * chunk_files:(i + 1) * chunk_files]
            tasks.append({
                "corpus": corpus, "repo": name, "group": group, "chunk": i, "n_chunks": n_chunks,
                "files": part, "repos_dir": repos_dir,
                "cache": HERE / "_p1f_parts" / f"{corpus}__{slug(name)}__{i:02d}.json",
            })
    return tasks


def repo_dirs(args) -> dict[str, Path]:
    return {"v2": args.v2_repos_dir, "p1d": args.p1d_repos_dir, "dev": args.dev_repos_dir}


def task_key(task: dict, scanner_sha: str) -> str:
    return sha256_json({
        "scanner_sha256": scanner_sha, "corpus": task["corpus"], "repo": task["repo"],
        "group": task["group"], "chunk": task["chunk"], "files": task["files"],
        "flags": {"include_extended_rules": True, "include_p1e_guards": True, "include_p1f_guards": True},
    })


def scan_chunk(task: dict, repos_dir: Path, scanner_sha: str) -> dict:
    repo, group, files = task["repo"], task["group"], task["files"]
    slug_name = slug(repo)
    repo_root = repos_dir / slug_name
    missing = [rel for rel in files if not (repo_root / rel).is_file()]
    if missing:
        raise FileNotFoundError(
            f"{len(missing)} staged files missing for {repo} under {repo_root} (e.g. {missing[0]}); "
            "point the corpus repos dir at the pinned-commit corpus"
        )
    tmp_root = Path(tempfile.mkdtemp(prefix="e4p1f_"))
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
            application_name=f"e4p1f-{task['corpus']}-{slug_name}-c{task['chunk']}",
            include_extended_languages=(group == "java"),
            include_extended_rules=True,
            include_p1e_guards=True,
            include_p1f_guards=True,
        )
    finally:
        scan_seconds = round(time.perf_counter() - t0, 3)
        shutil.rmtree(tmp_root, ignore_errors=True)
    summary = cbom["qmigrate_summary"]
    p1f = summary.get("p1f_guards", {})
    p1e = summary.get("p1e_guards", {})

    def repo_rel_of(fixture_file: str) -> str:
        parts = fixture_file.split("/")
        return "/".join(parts[2:]) if len(parts) > 2 else fixture_file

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
    part = {
        "key": task_key(task, scanner_sha), "corpus": task["corpus"], "repo": repo, "group": group,
        "chunk": task["chunk"], "n_chunks": task["n_chunks"], "files_staged": len(files),
        "files_scanned": summary.get("files_scanned_count"),
        "occurrences_total": summary.get("occurrences_total"),
        "by_rule": {rid: v["occurrences"] for rid, v in summary.get("by_rule", {}).items()},
        "copied_bytes": staged_bytes, "copy_seconds": copy_seconds, "scan_seconds": scan_seconds,
        "p1f_path_excluded": [{"file": repo_rel_of(e["file"]), "guard": e["guard"]} for e in p1f.get("path_excluded_files", [])],
        "p1f_suppressed": [
            {"file": repo_rel_of(e["file"]), "line": e.get("line"), "rule_id": e.get("rule_id"), "guards": e.get("guards", [])}
            for e in p1f.get("suppressed_occurrences", [])
        ],
        "p1f_suppressed_by_guard": p1f.get("suppressed_by_guard", {}),
        "p1e_path_excluded": [{"file": repo_rel_of(e["file"]), "guard": e["guard"]} for e in p1e.get("path_excluded_files", [])],
        "p1e_suppressed": [
            {"file": repo_rel_of(e["file"]), "line": e.get("line"), "rule_id": e.get("rule_id"), "guards": e.get("guards", [])}
            for e in p1e.get("suppressed_occurrences", [])
        ],
        "occurrences": occs,
    }
    return part


def load_or_scan(corpus: str, args, scanner_sha: str) -> tuple[bool, int, int]:
    """Returns (complete, scanned_chunks_this_run, pending_chunks)."""
    tasks = corpus_tasks(corpus, args.chunk_files)
    repos_dir = repo_dirs(args)[corpus]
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
            f"  scanned {corpus:4} {task['repo']:42} chunk {task['chunk'] + 1}/{task['n_chunks']} "
            f"files={part['files_staged']:5} scanned={part['files_scanned']:5} occ={part['occurrences_total']:4} "
            f"p1f_excl={len(part['p1f_path_excluded']):2} p1f_sup={len(part['p1f_suppressed']):3} "
            f"scan={part['scan_seconds']}s",
            flush=True,
        )
    if pending:
        print(f"BUDGET_REACHED {corpus}: {pending} chunk(s) pending — rerun the same command to continue", flush=True)
    return pending == 0, scanned, pending


def load_corpus_parts(corpus: str, args, scanner_sha: str) -> list[dict] | None:
    tasks = corpus_tasks(corpus, args.chunk_files)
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
# metrics
# ---------------------------------------------------------------------------

def collect_parts(parts: list[dict]) -> dict:
    occ: list[dict] = []
    path_excl: list[dict] = []
    suppressed: list[dict] = []
    p1e_path: list[dict] = []
    p1e_sup: list[dict] = []
    files_scanned = files_staged = copied_bytes = 0
    by_guard: Counter = Counter()
    for p in parts:
        occ.extend(p["occurrences"])
        path_excl.extend({**e, "repo": p["repo"]} for e in p["p1f_path_excluded"])
        suppressed.extend({**e, "repo": p["repo"]} for e in p["p1f_suppressed"])
        p1e_path.extend({**e, "repo": p["repo"]} for e in p["p1e_path_excluded"])
        p1e_sup.extend({**e, "repo": p["repo"]} for e in p["p1e_suppressed"])
        files_scanned += p["files_scanned"] or 0
        files_staged += p["files_staged"]
        copied_bytes += p["copied_bytes"]
        for g, v in (p.get("p1f_suppressed_by_guard") or {}).items():
            by_guard[g] += v
    occ.sort(key=lambda o: (o["repo"], o["file"], o["line"] or 0, o["rule_id"]))
    return {
        "occurrences": occ, "path_excluded": path_excl, "suppressed": suppressed,
        "p1e_path_excluded": p1e_path, "p1e_suppressed": p1e_sup,
        "files_scanned": files_scanned, "files_staged": files_staged, "copied_bytes": copied_bytes,
        "suppressed_by_guard": dict(sorted(by_guard.items())),
    }


def precision_paired(sample_records: list[dict], verdict_of, idx: dict, baseline: dict) -> dict:
    tp_kept = fp_kept = fp_resolved = tp_lost = 0
    fp_resolved_ids: list[str] = []
    fp_kept_items: list[dict] = []
    tp_lost_items: list[dict] = []
    by_rule: dict[str, dict] = defaultdict(lambda: {"TP_kept": 0, "FP_kept": 0, "FP_resolved": 0, "TP_lost": 0})
    for r in sample_records:
        sid = r["sample_no"] if isinstance(r["sample_no"], str) else f"S{r['sample_no']:03d}"
        verdict, reason = verdict_of(r)
        hits = detected_rule(idx, r["repo"], r["file"], r["line"], r["rule_id"])
        kept = bool(hits)
        br = by_rule[r["rule_id"]]
        if verdict == "TP":
            if kept:
                tp_kept += 1
                br["TP_kept"] += 1
            else:
                tp_lost += 1
                br["TP_lost"] += 1
                tp_lost_items.append({"sample_no": sid, "rule_id": r["rule_id"], "repo": r["repo"],
                                      "file": r["file"], "line": r["line"], "reason": reason})
        else:
            if kept:
                fp_kept += 1
                br["FP_kept"] += 1
                fp_kept_items.append({"sample_no": sid, "rule_id": r["rule_id"], "repo": r["repo"],
                                      "file": r["file"], "line": r["line"], "reason": reason, "kept_rules": hits})
            else:
                fp_resolved += 1
                br["FP_resolved"] += 1
                fp_resolved_ids.append(sid)
    n_after = tp_kept + fp_kept
    p_after = tp_kept / n_after if n_after else 0.0
    plo, phi = wilson(tp_kept, n_after)
    return {
        "baseline": baseline,
        "p1f": {
            "TP_kept": tp_kept, "FP_kept": fp_kept, "FP_resolved": fp_resolved, "TP_lost": tp_lost,
            "n_scored": n_after, "precision": round(p_after, 4), "wilson95": [round(plo, 4), round(phi, 4)],
        },
        "fp_resolved_ids": fp_resolved_ids,
        "fp_kept_items": fp_kept_items,
        "tp_lost_items": tp_lost_items,
        "by_rule": {k: dict(v) for k, v in sorted(by_rule.items())},
    }


def recall_sites(rc_records: list[dict], rv_verdicts: dict, idx_base: dict, idx: dict) -> dict:
    det_before = det_after = total = 0
    lost_sites: list[dict] = []
    recovered_sites: list[dict] = []
    by_family: dict[str, dict] = defaultdict(lambda: {"usages": 0, "detected_before": 0, "detected_after": 0})
    usage_records: list[dict] = []
    for rec in rc_records:
        key = f"R{rec['sample_no']:03d}"
        for u in rv_verdicts.get(key, []):
            total += 1
            fam = u["family"]
            hb = detected_family(idx_base, rec["repo"], rec["file"], u["line"], fam)
            ha = detected_family(idx, rec["repo"], rec["file"], u["line"], fam)
            det_before += bool(hb)
            det_after += bool(ha)
            if hb and not ha:
                lost_sites.append({"id": key, "repo": rec["repo"], "file": rec["file"], "line": u["line"],
                                   "family": fam, "desc": u.get("desc", ""), "before": hb})
            if ha and not hb:
                recovered_sites.append({"id": key, "repo": rec["repo"], "file": rec["file"], "line": u["line"],
                                        "family": fam, "desc": u.get("desc", ""), "after": ha})
            f = by_family[fam]
            f["usages"] += 1
            f["detected_before"] += bool(hb)
            f["detected_after"] += bool(ha)
            usage_records.append({"id": key, "repo": rec["repo"], "file": rec["file"], "line": u["line"],
                                  "family": fam, "desc": u.get("desc", ""),
                                  "detected_before": bool(hb), "detected_after": bool(ha)})
    rlo, rhi = wilson(det_after, total)
    return {
        "usage_sites": total,
        "detected_before": det_before,
        "detected_after": det_after,
        "recall_before": round(det_before / total, 4) if total else None,
        "recall_after": round(det_after / total, 4) if total else None,
        "wilson95_after": [round(rlo, 4), round(rhi, 4)],
        "lost_sites": lost_sites,
        "recovered_sites": recovered_sites,
        "by_family": {k: dict(v) for k, v in sorted(by_family.items())},
        "usage_records": usage_records,
    }


def population_delta(base_occ: list[dict], occ: list[dict], path_excl: list[dict], suppressed: list[dict]) -> dict:
    base_keys = {(o["repo"], o["file"], o["line"], o["rule_id"]) for o in base_occ}
    keys = {(o["repo"], o["file"], o["line"], o["rule_id"]) for o in occ}
    removed_keys = sorted(base_keys - keys, key=lambda k: (k[0], k[1], k[2] or 0, k[3]))
    added_keys = sorted(keys - base_keys, key=lambda k: (k[0], k[1], k[2] or 0, k[3]))
    path_map = {(e["repo"], e["file"]): e["guard"] for e in path_excl}
    sup_map = {(s["repo"], s["file"], s["line"], s["rule_id"]): s["guards"] for s in suppressed}
    removed: list[dict] = []
    for k in removed_keys:
        repo, file, line, rid = k
        if (repo, file) in path_map:
            guards, cause = [path_map[(repo, file)]], "p1f_path"
        else:
            guards = sup_map.get(k, [])
            cause = "p1f_line" if guards else "p1e_or_other"
        removed.append({"repo": repo, "file": file, "line": line, "rule_id": rid, "cause": cause, "guards": guards})
    added = [{"repo": k[0], "file": k[1], "line": k[2], "rule_id": k[3]} for k in added_keys]
    return {
        "removed": removed,
        "added": added,
        "removed_count": len(removed),
        "added_count": len(added),
        "removed_by_guard": dict(sorted(Counter(x["guards"][0] if x["guards"] else "unknown" for x in removed).items())),
        "removed_by_cause": dict(Counter(x["cause"] for x in removed)),
    }


def corpus_summary(corpus: str, parts: list[dict], base_occ: list[dict], base_meta: dict, precision_sets: dict,
                   recall: dict, base_by_rule: dict) -> dict:
    c = collect_parts(parts)
    occ = c["occurrences"]
    delta = population_delta(base_occ, occ, c["path_excluded"], c["suppressed"])
    idx = rules_per_line(occ)
    idx_base = rules_per_line(base_occ)

    prec_out = {}
    for label, (sample_records, verdict_of, baseline) in precision_sets.items():
        prec_out[label] = precision_paired(sample_records, verdict_of, idx, baseline)

    rec_out = recall_sites(**recall, idx_base=idx_base, idx=idx)

    by_rule_p1f = {rid: sum(1 for o in occ if o["rule_id"] == rid) for rid, _ in RULE_IDS}
    return {
        "occurrences": occ,
        "corpus": {
            "repos": len({o["repo"] for o in occ}) if occ else base_meta.get("repos"),
            "files_staged": c["files_staged"],
            "files_scanned_p1f": c["files_scanned"],
            "p1f_path_excluded_files": len(c["path_excluded"]),
            "p1f_path_excluded_by_guard": dict(sorted(Counter(e["guard"] for e in c["path_excluded"]).items())),
            "p1f_suppressed_occurrences": len(c["suppressed"]),
            "p1f_suppressed_by_guard": c["suppressed_by_guard"],
            "p1e_path_excluded_files_p1f": len(c["p1e_path_excluded"]),
            "p1e_suppressed_occurrences_p1f": len(c["p1e_suppressed"]),
            "baseline_occurrences": len(base_occ),
            "p1f_occurrences": len(occ),
            "removed": delta["removed_count"],
            "added": delta["added_count"],
            "removed_by_guard": delta["removed_by_guard"],
            "removed_by_cause": delta["removed_by_cause"],
            "by_rule_baseline": base_by_rule,
            "by_rule_p1f": by_rule_p1f,
            "occurrences_digest_p1f": sha256_json([[o["repo"], o["file"], o["line"], o["rule_id"]] for o in occ]),
        },
        "precision": prec_out,
        "recall": rec_out,
        "removed_occurrences": delta["removed"],
        "added_occurrences": delta["added"],
        "path_excluded_files": sorted(c["path_excluded"], key=lambda e: (e["repo"], e["file"])),
        "suppressed_occurrences": sorted(c["suppressed"], key=lambda e: (e["repo"], e["file"], e["line"] or 0, e["rule_id"])),
    }


def v2_metrics(parts: list[dict]) -> dict:
    base_occ = read_json(P1E_V2 / "occurrences_holdout_v2.json")
    base_res = read_json(P1E_V2 / "results_holdout_v2.json")
    base_sum = base_res["deterministic_summary"]
    ps = read_json(P1E_V2 / "precision_sample_holdout_v2.json")
    pv = read_json(P1E_V2 / "precision_verdicts_holdout_v2_blind.json")["verdicts"]
    rc = read_json(P1E_V2 / "recall_candidates_holdout_v2_blind.json")
    rv = read_json(P1E_V2 / "recall_verdicts_holdout_v2_blind.json")["verdicts"]
    precision_sets = {
        "heldout_v2_sealed_sample": (
            ps["records"],
            (lambda r: tuple(pv[f"S{r['sample_no']:03d}"])),
            {"label": "E4-P1e held-out v2 sealed sample (seed 20270201)", "seed": ps["seed"],
             "TP": base_sum["precision_holdout"]["TP"], "FP": base_sum["precision_holdout"]["FP"],
             "precision": base_sum["precision_holdout"]["precision"],
             "wilson95": base_sum["precision_holdout"]["wilson95"]},
        )
    }
    base_by_rule = base_sum["corpus"]["by_rule"]
    out = corpus_summary("v2", parts, base_occ,
                         {"repos": base_sum["corpus"]["repos"]}, precision_sets,
                         {"rc_records": rc["records"], "rv_verdicts": rv}, base_by_rule)
    out["recall"]["baseline"] = {"seed": base_sum["recall_holdout"]["seed"],
                                 "usage_sites": base_sum["recall_holdout"]["usage_sites"],
                                 "detected": base_sum["recall_holdout"]["detected"],
                                 "recall": base_sum["recall_holdout"]["recall"],
                                 "wilson95": base_sum["recall_holdout"]["wilson95"]}
    out["file"] = "occurrences_p1f_v2.json"
    return out


def p1d_metrics(parts: list[dict]) -> dict:
    base_occ = read_json(P1D_HOLDOUT / "occurrences_holdout.json")
    base_sum = read_json(P1D_HOLDOUT / "results_holdout.json")["deterministic_summary"]
    ps = read_json(P1D_HOLDOUT / "precision_sample_holdout.json")
    pv = read_json(P1D_HOLDOUT / "precision_verdicts_holdout_blind.json")["verdicts"]
    rc = read_json(P1D_HOLDOUT / "recall_candidates_holdout_blind.json")
    rv = read_json(P1D_HOLDOUT / "recall_verdicts_holdout_blind.json")["verdicts"]
    precision_sets = {
        "p1d_holdout_sealed_sample": (
            ps["records"],
            (lambda r: tuple(pv[f"S{r['sample_no']:03d}"])),
            {"label": "E4-P1d held-out sealed sample (seed 20270101)",
             "seed": ps["seed"], "TP": base_sum["precision_holdout"]["TP"], "FP": base_sum["precision_holdout"]["FP"],
             "precision": base_sum["precision_holdout"]["precision"], "wilson95": base_sum["precision_holdout"]["wilson95"]},
        )
    }
    base_by_rule = {}
    for rid, _ in RULE_IDS:
        base_by_rule[rid] = sum(1 for o in base_occ if o["rule_id"] == rid)
    out = corpus_summary("p1d", parts, base_occ,
                         {"repos": len({o["repo"] for o in base_occ})}, precision_sets,
                         {"rc_records": rc["records"], "rv_verdicts": rv}, base_by_rule)
    out["recall"]["baseline"] = {"seed": base_sum["recall_holdout"]["seed"],
                                 "usage_sites": base_sum["recall_holdout"]["usage_sites"],
                                 "detected": base_sum["recall_holdout"]["detected"],
                                 "recall": base_sum["recall_holdout"]["recall"],
                                 "wilson95": base_sum["recall_holdout"]["wilson95"]}
    p1e = read_json(P1E_DIR / "results_p1e_insample.json")["deterministic_summary"]["holdout_insample"]
    out["p1e_insample"] = {
        "precision": {"TP_kept": p1e["precision"]["TP_kept"], "FP_kept": p1e["precision"]["FP_kept"],
                      "FP_resolved": p1e["precision"]["FP_resolved"], "TP_lost": p1e["precision"]["TP_lost"],
                      "n_scored": p1e["precision"]["n_scored"], "precision": p1e["precision"]["precision_after"]},
        "recall": {"detected": p1e["recall"]["detected_after_p1e"], "usage_sites": p1e["recall"]["usage_sites"],
                   "recall": p1e["recall"]["recall_after"]},
    }
    out["file"] = "occurrences_p1f_p1d.json"
    return out


def dev_metrics(parts: list[dict]) -> dict:
    base_occ = read_json(P1D / "occurrences_full.json")
    base_res = read_json(P1D / "results.json")
    ps_c = read_json(P1C / "precision_sample_validation2.json")
    ps_f = read_json(P1D / "precision_sample_p1d_full.json")
    pv_f = read_json(P1D / "precision_verdicts_p1d_full.json")["verdicts"]
    rs = read_json(P1C / "recall_sample_validation2.json")
    rv_doc = read_json(P1C / "recall_verdicts_validation2.json")
    rv = rv_doc.get("verdicts", rv_doc) if isinstance(rv_doc, dict) else rv_doc
    base_paired = base_res["precision_same_label_sample"]
    base_fresh = base_res["precision_fresh_population_sample"]
    precision_sets = {
        "p1c_paired_sample": (
            ps_c["records"],
            (lambda r: (r["verdict"], r.get("reason", ""))),
            {"label": "E4-P1c paired sample 100 (P1c labels)", "seed": ps_c["seed"],
             "TP": base_paired["TP_called_by_p1c"], "FP": base_paired["FP_called_by_p1c"],
             "TP_kept_p1d": base_paired["TP_kept"], "FP_kept_p1d": base_paired["FP_kept"],
             "FP_resolved_p1d": base_paired["FP_resolved"], "TP_lost_p1d": base_paired["TP_lost"],
             "precision_paired_p1d": base_paired["precision_paired"]},
        ),
        "p1d_fresh_sample": (
            ps_f["records"],
            (lambda r: tuple(pv_f[r["sample_no"] if isinstance(r["sample_no"], str) else f"S{r['sample_no']:03d}"])),
            {"label": "E4-P1d fresh population sample 100 (seed 20261231)", "seed": base_fresh["seed"],
             "TP": base_fresh["TP"], "FP": base_fresh["FP"], "precision": base_fresh["precision"],
             "wilson95": base_fresh.get("precision_wilson95")},
        ),
    }
    base_by_rule = {rid: sum(1 for o in base_occ if o["rule_id"] == rid) for rid, _ in RULE_IDS}
    out = corpus_summary("dev", parts, base_occ, {"repos": len({o["repo"] for o in base_occ})},
                         precision_sets, {"rc_records": rs["records"], "rv_verdicts": rv}, base_by_rule)
    out["recall"]["baseline"] = {"seed": rs["seed"], "usages_total": base_res["recall_same_labels"]["usages_total"],
                                 "p1c_detected_baseline": base_res["recall_same_labels"]["p1c_detected_baseline"],
                                 "p1d_detected": base_res["recall_same_labels"]["p1d_detected"],
                                 "recall_p1d": base_res["recall_same_labels"]["recall"],
                                 "recall_wilson95_p1d": base_res["recall_same_labels"].get("recall_wilson95")}
    p1e = read_json(P1E_DIR / "results_p1e_insample.json")["deterministic_summary"]["dev_corpus"]
    out["p1e_insample"] = {
        "p1c_paired_sample": {k: p1e["precision_p1c_paired"][k] for k in ("TP_kept", "FP_kept", "FP_resolved", "TP_lost")},
        "p1d_fresh_sample": {k: p1e["precision_p1d_fresh_sample"][k] for k in ("TP_kept", "FP_kept", "FP_resolved", "TP_lost", "n_scored", "precision")},
        "recall": {"detected": p1e["recall"]["detected_after_p1e"], "usage_sites": p1e["recall"]["usages_total"]},
    }
    out["file"] = "occurrences_p1f_dev.json"
    return out


# ---------------------------------------------------------------------------
# deterministic summary
# ---------------------------------------------------------------------------

def det_corpus(c: dict) -> dict:
    out = {"corpus": c["corpus"]}
    for k, p in c["precision"].items():
        out[f"precision_{k}"] = {
            "baseline": p["baseline"],
            "p1f": p["p1f"],
            "fp_resolved_ids": p["fp_resolved_ids"],
            "tp_lost_ids": [x["sample_no"] for x in p["tp_lost_items"]],
            "by_rule": p["by_rule"],
        }
    r = c["recall"]
    out["recall"] = {k: r[k] for k in ("usage_sites", "detected_before", "detected_after", "recall_before",
                                        "recall_after", "wilson95_after", "by_family")}
    out["recall"]["lost_sites"] = [f"{x['id']}:{x['repo']}:{x['file']}:{x['line']}" for x in r["lost_sites"]]
    out["recall"]["recovered_sites"] = [f"{x['id']}:{x['repo']}:{x['file']}:{x['line']}" for x in r["recovered_sites"]]
    out["recall"]["baseline"] = r.get("baseline")
    return out


def build_summary(meta: dict, corpora: dict[str, dict]) -> dict:
    return {
        "experiment": "E4-P1f in-sample guard/recall impact (P1f designed from the E4-P1e held-out v2 error analysis)",
        "scanner_sha256": meta["scanner_sha256"],
        "p1f_guards_version": meta["p1f_guards_version"],
        "in_sample_warning": "All three corpora were used (directly or through their sealed labels) to design P1f: these numbers are IN-SAMPLE and not held-out evidence.",
        "corpora": {name: det_corpus(c) for name, c in corpora.items()},
        "corpus_deltas": {
            name: {k: c["corpus"][k] for k in ("files_staged", "files_scanned_p1f", "p1f_path_excluded_files",
                                               "p1f_path_excluded_by_guard", "p1f_suppressed_occurrences",
                                               "p1f_suppressed_by_guard", "baseline_occurrences", "p1f_occurrences",
                                               "removed", "added", "removed_by_guard", "by_rule_baseline",
                                               "by_rule_p1f", "occurrences_digest_p1f")}
            for name, c in corpora.items()
        },
    }


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------

def pct(k: int, n: int) -> str:
    return f"{k / n * 100:.1f}% ({k}/{n})" if n else "n/a"


def ci(k: int, n: int) -> str:
    a, b = wilson(k, n)
    return f"{a * 100:.1f}–{b * 100:.1f}%"


def write_report(results: dict, out_dir: Path) -> None:
    meta = results["meta"]
    v2 = results["corpora"]["v2"]
    p1d = results["corpora"]["p1d"]
    dev = results["corpora"]["dev"]
    L: list[str] = []
    A = L.append
    A("# E4-P1f in-sample 재평가 — P1f 가드·래퍼 재현율 패턴을 v2 held-out · P1d held-out · 개발 20 repo에 적용 (2026-12-31)")
    A("")
    A(f"- 브랜치: `{meta['branch']}` (기반 `exp/e4-p1e-holdout-v2` @ `{meta['base_commit'][:12]}`)")
    A(f"- 스캐너: `poc/src/scanner.py`, `include_extended_rules=True, include_p1e_guards=True, include_p1f_guards=True` "
      f"(P1f 가드 `{meta['p1f_guards_version']}`), SHA-256 `{meta['scanner_sha256']}`")
    A(f"- 결정적 요약 SHA-256: **`{results['deterministic_summary_sha256']}`**")
    A("")
    A("## 0. 먼저 읽을 것 — 이 숫자의 지위 (전부 in-sample)")
    A("")
    A("- P1f는 **E4-P1e held-out v2의 오류 분석(FP 30건, 미검출 20건)** 을 보고 설계했다. 따라서 v2 held-out 16 repo는 이제 **in-sample**이고,")
    A("  P1d held-out·개발 20 repo도 이전 라운드부터 in-sample이다. 아래 개선치는 held-out 검증 결과가 **아니다**.")
    A("- 실제 검증은 새 held-out v3 코퍼스(기존 92개 저장소와 저장소·소유자 비겹침, 16 repo)에서 **한 번만** 평가한다")
    A("  (`exp/public_eval_20261231/p1f_holdout_v3/holdout_v3_protocol.md`). 이 폴더의 v3는 아직 수집·프로토콜만 있고 스캔·채점하지 않았다.")
    A("- 기본 스캐너(`include_extended_rules=False`), P1d(`include_p1e_guards=False`), P1e(`include_p1f_guards=False`) 경로는 바꾸지 않았다.")
    A("- P1f는 모두 **범용 패턴**이다(저장소·패키지·파일·클래스 이름 하드코딩 없음). 가드는 비의미 구간을 공백 마스킹한 뒤 **재매칭**하므로")
    A("  같은 줄에 실제 호출이 남아 있으면 그대로 검출한다.")
    A("")

    A("## 1. 한 눈에 — P1e(동결) 대비 P1f in-sample 변화")
    A("")
    A("| 코퍼스 | 라벨 세트 | 이전 기준(동결 라운드) | P1f in-sample | TP 손실 | FP 해소 |")
    A("|---|---|---|---|---:|---:|")
    # v2
    p = v2["precision"]["heldout_v2_sealed_sample"]
    A(f"| v2 held-out 16 repo | 봉인 정밀도 표본 100 (seed 20270201) | {p['baseline']['TP']} TP / {p['baseline']['FP']} FP = {p['baseline']['precision'] * 100:.1f}% | "
      f"TP {p['p1f']['TP_kept']} / FP {p['p1f']['FP_kept']} (n={p['p1f']['n_scored']}) = **{p['p1f']['precision'] * 100:.1f}%** "
      f"(Wilson 95% {p['p1f']['wilson95'][0] * 100:.1f}–{p['p1f']['wilson95'][1] * 100:.1f}%) | {p['p1f']['TP_lost']} | {p['p1f']['FP_resolved']} / {p['baseline']['FP']} |")
    r = v2["recall"]
    A(f"| v2 held-out 16 repo | 봉인 사용 지점 {r['usage_sites']} (seed 20270202) | {r['baseline']['detected']} / {r['usage_sites']} = {r['baseline']['recall'] * 100:.1f}% | "
      f"{r['detected_after']} / {r['usage_sites']} = **{r['recall_after'] * 100:.1f}%** (Wilson 95% {r['wilson95_after'][0] * 100:.1f}–{r['wilson95_after'][1] * 100:.1f}%) | 손실 {len(r['lost_sites'])} | 회복 {len(r['recovered_sites'])} |")
    p = p1d["precision"]["p1d_holdout_sealed_sample"]
    A(f"| P1d held-out 16 repo | 봉인 정밀도 표본 100 (seed 20270101) | {p['baseline']['TP']} TP / {p['baseline']['FP']} FP = {p['baseline']['precision'] * 100:.1f}% | "
      f"TP {p['p1f']['TP_kept']} / FP {p['p1f']['FP_kept']} (n={p['p1f']['n_scored']}) = **{p['p1f']['precision'] * 100:.1f}%** "
      f"(Wilson 95% {p['p1f']['wilson95'][0] * 100:.1f}–{p['p1f']['wilson95'][1] * 100:.1f}%) | {p['p1f']['TP_lost']} | {p['p1f']['FP_resolved']} / {p['baseline']['FP']} |")
    r = p1d["recall"]
    A(f"| P1d held-out 16 repo | 봉인 사용 지점 {r['usage_sites']} (seed 20270102) | {r['baseline']['detected']} / {r['usage_sites']} = {r['baseline']['recall'] * 100:.1f}% | "
      f"{r['detected_after']} / {r['usage_sites']} = **{r['recall_after'] * 100:.1f}%** (Wilson 95% {r['wilson95_after'][0] * 100:.1f}–{r['wilson95_after'][1] * 100:.1f}%) | 손실 {len(r['lost_sites'])} | 회복 {len(r['recovered_sites'])} |")
    p = dev["precision"]["p1c_paired_sample"]
    A(f"| 개발 20 repo | P1c 쌍대 표본 100 | TP 유지 {p['baseline']['TP_kept_p1d']} · FP 유지 {p['baseline']['FP_kept_p1d']} · FP 해소 {p['baseline']['FP_resolved_p1d']} · TP 손실 {p['baseline']['TP_lost_p1d']} | "
      f"TP 유지 {p['p1f']['TP_kept']} · FP 유지 {p['p1f']['FP_kept']} · FP 해소 {p['p1f']['FP_resolved']} · TP 손실 {p['p1f']['TP_lost']} | {p['p1f']['TP_lost']} | {p['p1f']['FP_resolved']} |")
    p = dev["precision"]["p1d_fresh_sample"]
    A(f"| 개발 20 repo | P1d 전체 모집단 표본 100 (seed 20261231) | {p['baseline']['TP']} TP / {p['baseline']['FP']} FP = {p['baseline']['precision'] * 100:.1f}% | "
      f"TP {p['p1f']['TP_kept']} / FP {p['p1f']['FP_kept']} (n={p['p1f']['n_scored']}) = **{p['p1f']['precision'] * 100:.1f}%** | {p['p1f']['TP_lost']} | {p['p1f']['FP_resolved']} |")
    r = dev["recall"]
    A(f"| 개발 20 repo | P1c 사용 지점 {r['usage_sites']} | {r['baseline']['p1d_detected']} / {r['usage_sites']} = {r['baseline']['recall_p1d'] * 100:.1f}% | "
      f"{r['detected_after']} / {r['usage_sites']} = **{r['recall_after'] * 100:.1f}%** | 손실 {len(r['lost_sites'])} | 회복 {len(r['recovered_sites'])} |")
    A("")
    A("> 위 표의 P1f 값은 모두 **in-sample**이다. 특히 v2의 정밀도는 라벨을 본 뒤 만든 가드를 같은 표본에 다시 점수 매긴 값이라 held-out 증거가 아니다.")
    A("")
    A("### 1.1 P1e in-sample → P1f in-sample (같은 봉인 라벨, 직전 라운드와 직접 비교)")
    A("")
    A("| 코퍼스 | 라벨 | P1e in-sample | P1f in-sample | 변화 |")
    A("|---|---|---|---|---|")
    e1 = p1d["p1e_insample"]["precision"]
    n1 = p1d["precision"]["p1d_holdout_sealed_sample"]["p1f"]
    A(f"| P1d held-out 16 repo | 봉인 정밀도 표본 100 | TP {e1['TP_kept']} / FP {e1['FP_kept']} (n={e1['n_scored']}) = {e1['precision'] * 100:.1f}% | "
      f"TP {n1['TP_kept']} / FP {n1['FP_kept']} (n={n1['n_scored']}) = {n1['precision'] * 100:.1f}% | TP {n1['TP_kept'] - e1['TP_kept']:+d}, FP 해소 {n1['FP_resolved'] - e1['FP_resolved']:+d} |")
    e2 = p1d["p1e_insample"]["recall"]
    n2 = p1d["recall"]
    A(f"| P1d held-out 16 repo | 봉인 사용 지점 97 | {e2['detected']}/{e2['usage_sites']} = {e2['recall'] * 100:.1f}% | {n2['detected_after']}/{n2['usage_sites']} = {n2['recall_after'] * 100:.1f}% | "
      f"{n2['detected_after'] - e2['detected']:+d} (손실 {len(n2['lost_sites'])}) |")
    e3 = dev["p1e_insample"]["p1c_paired_sample"]
    n3 = dev["precision"]["p1c_paired_sample"]["p1f"]
    A(f"| 개발 20 repo | P1c 쌍대 표본 100 | TP 유지 {e3['TP_kept']} · FP 유지 {e3['FP_kept']} · FP 해소 {e3['FP_resolved']} · TP 손실 {e3['TP_lost']} | "
      f"TP 유지 {n3['TP_kept']} · FP 유지 {n3['FP_kept']} · FP 해소 {n3['FP_resolved']} · TP 손실 {n3['TP_lost']} | "
      f"{'변화 없음' if (e3['TP_kept'], e3['FP_kept'], e3['FP_resolved'], e3['TP_lost']) == (n3['TP_kept'], n3['FP_kept'], n3['FP_resolved'], n3['TP_lost']) else '변화 있음'} |")
    e4 = dev["p1e_insample"]["p1d_fresh_sample"]
    n4 = dev["precision"]["p1d_fresh_sample"]["p1f"]
    A(f"| 개발 20 repo | P1d 전체 모집단 표본 100 | TP {e4['TP_kept']} / FP {e4['FP_kept']} (n={e4['n_scored']}) = {e4['precision'] * 100:.2f}% | "
      f"TP {n4['TP_kept']} / FP {n4['FP_kept']} (n={n4['n_scored']}) = {n4['precision'] * 100:.2f}% | TP {n4['TP_kept'] - e4['TP_kept']:+d} |")
    e5 = dev["p1e_insample"]["recall"]
    n5 = dev["recall"]
    A(f"| 개발 20 repo | P1c 사용 지점 185 | {e5['detected']}/{e5['usage_sites']} | {n5['detected_after']}/{n5['usage_sites']} | {n5['detected_after'] - e5['detected']:+d} |")
    A("")
    A("- v2는 P1e가 held-out으로 평가된 코퍼스라 P1e in-sample 값이 없다(§2가 P1e 동결 값 70.0%/62.3%와의 비교다).")
    A("-" + " P1d held-out·개발 코퍼스의 TP 손실 1건(개발은 2건)은 대부분 F3 메서드 선언 가드가 낳은 것으로, P1d 라운드에서 TP로 라벨된 헬퍼 메서드 선언 줄이 v2 라운드의 판정 기준(메서드 선언=FP)과 충돌한 것이다.")
    A("")

    # --- v2 section ---
    A("## 2. v2 held-out 16 repo — P1f in-sample")
    A("")
    p = v2["precision"]["heldout_v2_sealed_sample"]
    A(f"- 봉인 표본 100건: P1e 70 TP / 30 FP → P1f **TP {p['p1f']['TP_kept']} / FP {p['p1f']['FP_kept']} (FP 해소 {p['p1f']['FP_resolved']}, TP 손실 {p['p1f']['TP_lost']})**.")
    A(f"- 봉인 사용 지점 {v2['recall']['usage_sites']}개: P1e {v2['recall']['baseline']['detected']} 검출 → P1f **{v2['recall']['detected_after']} 검출** "
      f"(회복 {len(v2['recall']['recovered_sites'])}, 손실 {len(v2['recall']['lost_sites'])}).")
    c = v2["corpus"]
    A(f"- 코퍼스 occurrence: P1e {c['baseline_occurrences']} → P1f {c['p1f_occurrences']} (−{c['removed']}, +{c['added']}); "
      f"파일 경로 제외 {c['p1f_path_excluded_files']}개({', '.join(f'`{k}` {v}' for k, v in c['p1f_path_excluded_by_guard'].items()) or '없음'}), "
      f"라인 가드 억제 {c['p1f_suppressed_occurrences']}건.")
    A(f"- 파일: 스테이징 {c['files_staged']:,} → 스캔 {c['files_scanned_p1f']:,} (생성 파서 파일 제외).")
    A("")
    A("### 2.1 P1f가 해소한 FP (봉인 표본 100건 중)")
    A("")
    A("| # | rule | repo :: file:line | 해소 가드 |")
    A("|---|---|---|---|")
    sup_idx = {(s["repo"], s["file"], s["line"], s["rule_id"]): s for s in v2["suppressed_occurrences"]}
    pex_idx = {(e["repo"], e["file"]): e["guard"] for e in v2["path_excluded_files"]}
    rec_by_sid = {f"S{r['sample_no']:03d}": r for r in v2.get("_prec_records", {}).get("heldout_v2_sealed_sample", [])}
    for sid in p["fp_resolved_ids"]:
        rec = rec_by_sid.get(sid)
        if rec is None:
            A(f"| {sid} | — | — | — |")
            continue
        guards = sup_idx.get((rec["repo"], rec["file"], rec["line"], rec["rule_id"]), {}).get("guards")
        if not guards and (rec["repo"], rec["file"]) in pex_idx:
            guards = [pex_idx[(rec["repo"], rec["file"])]]
        A(f"| {sid} | {rec['rule_id']} | {rec['repo']} :: `{rec['file']}:{rec['line']}` | {', '.join(guards or ['?'])} |")
    A("")
    A("### 2.2 P1f가 회복한 사용 지점 (봉인 라벨 수정 없음)")
    A("")
    for x in v2["recall"]["recovered_sites"]:
        A(f"- {x['id']} `{x['repo']}` `{x['file']}:{x['line']}` [{x['family']}] {x['desc']}")
    if v2["recall"]["lost_sites"]:
        A("")
        A("손실 사용 지점:")
        for x in v2["recall"]["lost_sites"]:
            A(f"- {x['id']} `{x['repo']}` `{x['file']}:{x['line']}` [{x['family']}] {x['desc']}")
    else:
        A("")
        A("손실 사용 지점: 0건.")
    A("")
    A("### 2.3 규칙별 occurrence 변화 (v2)")
    A("")
    A("| 규칙 | P1e | P1f |")
    A("|---|---:|---:|")
    for rid, _ in RULE_IDS:
        A(f"| {rid} | {c['by_rule_baseline'][rid]} | {c['by_rule_p1f'][rid]} |")
    A("")
    A("### 2.4 가드별 억제 (v2, 표본 밖 포함)")
    A("")
    A("| 가드 | 건수 |")
    A("|---|---:|")
    for k, v in c["p1f_suppressed_by_guard"].items():
        A(f"| `{k}` | {v} |")
    A(f"| 경로 제외 파일 (`F1_generated_parser_file`) | {c['p1f_path_excluded_files']} |")
    A("")

    # --- p1d section ---
    A("## 3. P1d held-out 16 repo — P1f in-sample (회귀 확인)")
    A("")
    p = p1d["precision"]["p1d_holdout_sealed_sample"]
    A(f"- 봉인 표본 100건: P1d 기준 {p['baseline']['TP']} TP / {p['baseline']['FP']} FP → P1f **TP {p['p1f']['TP_kept']} / FP {p['p1f']['FP_kept']} "
      f"(FP 해소 {p['p1f']['FP_resolved']}, TP 손실 {p['p1f']['TP_lost']})** → {p['p1f']['precision'] * 100:.1f}%.")
    r = p1d["recall"]
    A(f"- 봉인 사용 지점 {r['usage_sites']}개: P1d 기준 {r['detected_before']} 검출 → P1f **{r['detected_after']} 검출** (회복 {len(r['recovered_sites'])}, 손실 {len(r['lost_sites'])}).")
    c = p1d["corpus"]
    A(f"- 코퍼스 occurrence: {c['baseline_occurrences']} → {c['p1f_occurrences']} (−{c['removed']}, +{c['added']}); 파일 제외 {c['p1f_path_excluded_files']}개, 라인 억제 {c['p1f_suppressed_occurrences']}건.")
    if p["tp_lost_items"]:
        A("")
        A("TP 손실 항목:")
        for x in p["tp_lost_items"]:
            A(f"- **TP 손실** {x['sample_no']} `{x['rule_id']}` `{x['repo']}` `{x['file']}:{x['line']}` — {x['reason']}")
    if p["fp_kept_items"]:
        A("")
        A("유지된 FP 항목:")
        for x in p["fp_kept_items"]:
            A(f"- **FP 유지** {x['sample_no']} `{x['rule_id']}` `{x['repo']}` `{x['file']}:{x['line']}` — {x['reason']}")
    if r["lost_sites"]:
        A("")
        A("손실 사용 지점:")
        for x in r["lost_sites"]:
            A(f"- {x['id']} `{x['repo']}` `{x['file']}:{x['line']}` [{x['family']}] {x['desc']}")
    if r["recovered_sites"]:
        A("")
        A("회복 사용 지점:")
        for x in r["recovered_sites"]:
            A(f"- {x['id']} `{x['repo']}` `{x['file']}:{x['line']}` [{x['family']}] {x['desc']}")
    A("")
    A("### 3.1 가드별 억제 (P1d held-out)")
    A("")
    A("| 가드 | 건수 |")
    A("|---|---:|")
    for k, v in c["p1f_suppressed_by_guard"].items():
        A(f"| `{k}` | {v} |")
    A("")

    # --- dev section ---
    A("## 4. 개발 20 repo (P1c 검증 코퍼스) — P1f in-sample")
    A("")
    pp = dev["precision"]["p1c_paired_sample"]
    pf = dev["precision"]["p1d_fresh_sample"]
    rr = dev["recall"]
    A(f"- P1c 쌍대 표본 100: P1f TP 유지 {pp['p1f']['TP_kept']} · FP 유지 {pp['p1f']['FP_kept']} · FP 해소 {pp['p1f']['FP_resolved']} · TP 손실 {pp['p1f']['TP_lost']} "
      f"(P1d 기준: TP 유지 {pp['baseline']['TP_kept_p1d']} · FP 유지 {pp['baseline']['FP_kept_p1d']} · FP 해소 {pp['baseline']['FP_resolved_p1d']} · TP 손실 {pp['baseline']['TP_lost_p1d']}).")
    A(f"- P1d 전체 모집단 표본 100: {pf['baseline']['TP']} TP / {pf['baseline']['FP']} FP ({pf['baseline']['precision'] * 100:.1f}%) → "
      f"TP {pf['p1f']['TP_kept']} / FP {pf['p1f']['FP_kept']} (n={pf['p1f']['n_scored']}) = {pf['p1f']['precision'] * 100:.1f}%; TP 손실 {pf['p1f']['TP_lost']}, FP 해소 {pf['p1f']['FP_resolved']}.")
    A(f"- P1c 사용 지점 {rr['usage_sites']}: P1d {rr['baseline']['p1d_detected']} → P1f **{rr['detected_after']}** (회복 {len(rr['recovered_sites'])}, 손실 {len(rr['lost_sites'])}).")
    c = dev["corpus"]
    A(f"- 코퍼스 occurrence: {c['baseline_occurrences']} → {c['p1f_occurrences']} (−{c['removed']}, +{c['added']}); 파일 제외 {c['p1f_path_excluded_files']}개, 라인 억제 {c['p1f_suppressed_occurrences']}건.")
    losses = pp["tp_lost_items"] + pf["tp_lost_items"]
    if losses:
        A("")
        A("TP 손실 항목:")
        for x in losses:
            A(f"- **TP 손실** `{x['rule_id']}` `{x['repo']}` `{x['file']}:{x['line']}` — {x['reason']}")
    if rr["lost_sites"]:
        A("")
        A("손실 사용 지점:")
        for x in rr["lost_sites"]:
            A(f"- {x['id']} `{x['repo']}` `{x['file']}:{x['line']}` [{x['family']}] {x['desc']}")
    A("")
    A("### 4.1 가드별 억제 (개발 코퍼스)")
    A("")
    A("| 가드 | 건수 |")
    A("|---|---:|")
    for k, v in c["p1f_suppressed_by_guard"].items():
        A(f"| `{k}` | {v} |")
    A("")

    # --- design section ---
    A("## 5. P1f 설계 요약 (가드·패턴 모두 범용)")
    A("")
    A("| 종류 | ID | 무엇을 |")
    A("|---|---|---|")
    A("| F1 파일 제외 | `F1_generated_parser_file` | 파서 생성기(ANTLR·JavaCC·JFlex 등) 출력 파일(헤더 또는 생성 파서 런타임 구조) — 파일 전체 제외 |")
    A("| F2 파서 플러밍 | `F2_parser_token_id_constant` · `F2_parser_vocabulary_array` · `F2_terminalnode_accessor` · `F2_parser_token_flag_table` · `F2_parser_grammar_case_label` | 토큰 ID 숫자 상수표, literal-name 어휘 배열 줄, `TerminalNode X() { return getToken(...); }`, `Flag[TOKEN] = true;`, 문법 `case TOKEN:` |")
    A("| F3 표시 문자열·선언 | `F3_display_name_accessor_string` · `F3_method_declaration_name` | 표시 이름 접근자(`String Name() { return \"MD5\"; }`)의 맨 알고리즘 이름 문자열, Java/C# 메서드 선언부 이름에만 알고리즘 토큰이 있는 줄 |")
    A("| F4 교차 확인 | `F4_non_aes_cbc_context` | 비-AES 암호 토큰(TRIPLE_DES·DESede·Blowfish 등)과 같은 줄의 CBC 모드 enum은 AES-CBC가 아님 |")
    A("| F5 경로 리터럴 | `F5_path_argument_literal` | `resolve(\"rsa_id\")`처럼 경로·파일 API의 직접 인자로 쓰인 문자열 |")
    A("| F6 Python 내보내기 | `F6_python_all_export_string` | `__all__ = [...]` 내보내기 이름 문자열 |")
    A("| 재현율 R02 | 패턴 추가 | `secp256r1*Param*(` 커브 헬퍼 이름 |")
    A("| 재현율 R04/R05 | 패턴 추가 | `<변수명에 md5/sha1>.digest(...)` 호출 |")
    A("| 재현율 R08 | 패턴·문맥 추가 | `KeyPairGeneratorSpec`·`RSAKeyGenParameterSpec` 빌더; RSA 변환으로 만든 `Cipher` 변수의 `cipher.init(Cipher.*_MODE, ...)` 줄; 알고리즘 리터럴이 다음 줄에 있는 다중행 `getInstance(...)` 호출 줄 |")
    A("| 재현율 R10 | 패턴 추가 | 이름에 ECDSA…Key가 든 키 헬퍼 호출(`toPrivateECDSAKey(`·`genECDSAKeyPair(`), JWT `.signWith/.verifyWith(...ecdsa...)` |")
    A("")
    A("- 구현: `poc/src/scanner.py`의 `E4-P1f` 절(`_p1f_is_generated_parser_file`, `_p1f_build_file_context`, `_apply_p1f_line_guards`, `P1F_EXTRA_CODE_PATTERNS`). 단위 테스트 `poc/tests/test_p1f_guards.py`.")
    A("- v2에서 P1f가 새로 추가한 occurrence(모집단 변화 +" + str(v2['corpus']['added']) + ")는 봉인 표본 프레임(모집단 195) 밖이라 위 정밀도에 반영돼 있지 않다 — 다음 v3에서는 P1f 모집단 전체에서 새로 표본을 뽑는다.")
    A("")
    A("## 6. 정직한 한계")
    A("")
    A("- **전부 in-sample**: P1f의 가드·패턴은 v2의 FP 30건과 미검출 20건을 보고 만들었다. v2 100%는 held-out 증거가 아니다.")
    A("- **단일 LLM 판정자**: 이전 라운드의 봉인 라벨을 그대로 썼고, 판정자 1인(규칙을 아는 LLM 저자)이라는 한계도 그대로다.")
    A("- **표본 틀**: 정밀도 표본은 P1e 모집단(195건)에서 뽑은 것이라, P1f가 새로 추가한 occurrence의 정밀도는 이 표본으로 측정되지 않는다.")
    A("- **P1d/개발 코퍼스와의 라벨 규칙 차이**: P1d 개발 코퍼스에서 TP로 라벨된 `md5Hex` 헬퍼 메서드 선언 줄이 v2 기준(메서드 선언=FP)의 F3 가드로 억제되면 TP 손실로 기록된다(§4).")
    A("- **규모·대표성**: 세 코퍼스 모두 작은 비무작위 표본이다. 진짜 판정은 v3 1회 평가에서만 한다.")
    A("")
    A("## 7. 파일과 재현")
    A("")
    A("```")
    A("exp/public_eval_20261231/p1f_guards_v2/")
    A("  p1f_eval.py                     평가 스크립트 (--corpus v2|p1d|dev|all, --budget-seconds, --finalize-only)")
    A("  stratified_sampling.py          사전 등록 층화 표본 규칙(저장소별 상한 20%) — v3 프로토콜과 공유")
    A("  stratified_v2_reference.py      참고: 층화 규칙을 v2에 사후 적용(§8, 사후 분석 — 통과 수치 아님)")
    A("  stratified_v2_reference_posthoc.json  위 참고 분석 결과")
    A("  results_p1f_insample.json       지표 전량 + deterministic_summary + deterministic_summary_sha256")
    A("  occurrences_p1f_v2.json / occurrences_p1f_p1d.json / occurrences_p1f_dev.json   P1f occurrence 전량")
    A("  report.md                       이 보고서")
    A("  SHA256SUMS_p1f_guards_v2.txt    이 폴더 커밋 파일 SHA-256")
    A("```")
    A("")
    A("실행(저장소 루트):")
    A("```")
    A("python exp/public_eval_20261231/p1f_guards_v2/p1f_eval.py --corpus all --budget-seconds 240")
    A("python exp/public_eval_20261231/p1f_guards_v2/p1f_eval.py --corpus all --finalize-only   # 캐시로 집계만")
    A("```")
    A("")
    ref_path = out_dir / "stratified_v2_reference_posthoc.json"
    if ref_path.is_file():
        ref = json.loads(ref_path.read_text(encoding="utf-8"))
        pr = ref["precision_reference"]
        rr = ref["recall_reference"]
        A("## 8. 참고: 사전 등록 층화 표본 규칙을 v2에 적용해 보면 (사후 분석 — 통과 수치 아님)")
        A("")
        A("- `holdout_v3_protocol.md` §4의 **저장소별 상한 20% 층화 표본** 규칙을 v2 P1f 모집단(203건)에 "
          "사후 적용해 본 참고값이다(`stratified_v2_reference.py` → `stratified_v2_reference_posthoc.json`, 시드 20270301).")
        A("- **사후 분석이다**: 규칙은 v3용으로 사전 등록했지만 v2는 P1f를 설계한 코퍼스이고, 층화 표본 100건 중 36건만 봉인 v2 판정을 재사용했고 "
          "나머지 64건은 작성자(단일 LLM)가 스캐너 산출을 본 뒤 비블라인드로 TP로 판정했다. **통과 수치로 쓰지 않는다.**")
        A(f"- 참고 정밀도: TP {pr['TP']}/{pr['sample_size']} = {pr['precision_posthoc'] * 100:.1f}% "
          f"(Wilson 95% {pr['wilson95_posthoc'][0] * 100:.1f}–{pr['wilson95_posthoc'][1] * 100:.1f}%) — "
          f"봉인 재사용 {pr['covered_by_sealed_v2_verdicts']}건(TP {pr['covered_TP']}/FP {pr['covered_FP']}) + 사후 판정 {pr['posthoc_new_items']}건(TP {pr['posthoc_new_TP']}).")
        A("- 규칙의 효과(구성): 원래 균등 표본(seed 20270201, P1e 모집단)에서는 `toolgood/ToolGood.Algorithm`이 100건 중 45건(그리고 그 27건이 FP)을 차지했지만, "
          "상한 20이 걸리면 저장소별 최대 20건으로 잘려 " + ", ".join(f"{k.split('/')[-1]} {v}" for k, v in sorted(pr["per_repo_counts"].items(), key=lambda kv: -kv[1])) + " 구성이 된다.")
        A(f"- 재현율 쪽 층화 추출(시드 20270302, 풀 {rr['pool_files']}파일 중 {rr['sample_files']}파일, 저장소별 상한 {rr['cap_per_repo']}): "
          f"봉인 v2 표본과 겹치는 파일 {rr['files_covered_by_sealed_v2_sample']}개, 새 파일 {rr['files_not_covered']}개 — "
          "새 파일은 블라인드 사용 지점 열거를 다시 해야 해서 **재현율 참고값은 계산하지 않았다**(분포만 기록).")
        A("")
    (out_dir / "report.md").write_text("\n".join(L) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", choices=["v2", "p1d", "dev", "all"], default="all")
    ap.add_argument("--v2-repos-dir", type=Path, default=DEFAULT_V2_REPOS)
    ap.add_argument("--p1d-repos-dir", type=Path, default=DEFAULT_P1D_REPOS)
    ap.add_argument("--dev-repos-dir", type=Path, default=DEFAULT_DEV_REPOS)
    ap.add_argument("--chunk-files", type=int, default=1500)
    ap.add_argument("--budget-seconds", type=float, default=0.0)
    ap.add_argument("--out-dir", type=Path, default=HERE)
    ap.add_argument("--no-cache", action="store_true")
    ap.add_argument("--finalize-only", action="store_true")
    args = ap.parse_args()

    scanner_sha = hashlib.sha256((REPO_ROOT / "poc/src/scanner.py").read_bytes()).hexdigest()
    corpora = ["v2", "p1d", "dev"] if args.corpus == "all" else [args.corpus]
    all_complete = True
    if not args.finalize_only:
        for corpus in corpora:
            repos_dir = repo_dirs(args)[corpus]
            tasks = corpus_tasks(corpus, args.chunk_files)
            missing_files = sum(1 for t in tasks for f in t["files"] if not (repos_dir / slug(t["repo"]) / f).is_file())
            if missing_files:
                print(f"CORPUS_UNAVAILABLE {corpus}: {missing_files} file(s) missing under {repos_dir}", flush=True)
                all_complete = False
                continue
            complete, scanned, pending = load_or_scan(corpus, args, scanner_sha)
            print(f"{corpus}: scanned_chunks={scanned} pending_chunks={pending} complete={complete}", flush=True)
            all_complete = all_complete and complete
        if not all_complete:
            print("PARTIAL — rerun the same command to continue", flush=True)
            return

    parts = {}
    for corpus in corpora:
        p = load_corpus_parts(corpus, args, scanner_sha)
        if p is None:
            raise SystemExit(f"cache incomplete for {corpus} — run without --finalize-only first")
        parts[corpus] = p

    results_corpora: dict[str, dict] = {}
    if "v2" in parts:
        results_corpora["v2"] = v2_metrics(parts["v2"])
    if "p1d" in parts:
        results_corpora["p1d"] = p1d_metrics(parts["p1d"])
    if "dev" in parts:
        results_corpora["dev"] = dev_metrics(parts["dev"])

    meta = {
        "experiment": "E4-P1f — opt-in guards (F1–F6) + generic wrapper-recall patterns, evaluated IN-SAMPLE on v2 held-out, P1d held-out and dev corpora",
        "date": "2026-12-31",
        "branch": "exp/e4-p1f-fp-recall-v3",
        "base_commit": "d80df822f4669b8480c020530ea8c8a5a3417618",
        "scanner_source": "poc/src/scanner.py (EXTENDED_RULES + P1e guards + P1f guards; include_extended_rules=True, include_p1e_guards=True, include_p1f_guards=True)",
        "scanner_sha256": scanner_sha,
        "p1f_guards_version": scanner.P1F_GUARDS_VERSION,
        "call": "scan_fixtures(<tmp>, application_name='e4p1f-<corpus>-<owner__name>-c<chunk>', include_extended_languages=<group=='java'>, include_extended_rules=True, include_p1e_guards=True, include_p1f_guards=True)",
        "in_sample_warning": "P1f was designed from the E4-P1e held-out v2 error analysis; v2, P1d held-out and dev labels are all IN-SAMPLE. Validation requires one single-shot run on the new held-out v3 corpus.",
        "chunk_files": args.chunk_files,
        "chunking_note": "Each repo's file list is scanned in chunks of chunk_files; the scanner has no cross-file state so the union of chunk occurrences equals a one-shot scan of the repo.",
    }
    summary = build_summary(meta, results_corpora)
    summary_sha = sha256_json(summary)

    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    results = {
        "meta": meta,
        "corpora": {k: {kk: vv for kk, vv in v.items() if kk != "occurrences"} for k, v in results_corpora.items()},
        "deterministic_summary": summary,
        "deterministic_summary_sha256": summary_sha,
    }
    (out_dir / "results_p1f_insample.json").write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for corpus, v in results_corpora.items():
        (out_dir / v["file"]).write_text(json.dumps(v["occurrences"], ensure_ascii=False) + "\n", encoding="utf-8")
    # report needs the v2 sample records for the FP-resolved table (not written to the results JSON)
    if "v2" in results_corpora:
        ps = read_json(P1E_V2 / "precision_sample_holdout_v2.json")
        results["corpora"]["v2"]["_prec_records"] = {"heldout_v2_sealed_sample": ps["records"]}
    write_report(results, out_dir)

    sum_lines = []
    for p in sorted(out_dir.rglob("*")):
        if not p.is_file() or p.name == "SHA256SUMS_p1f_guards_v2.txt" or "__pycache__" in p.parts:
            continue
        if any(part.startswith("_p1f_parts") for part in p.parts):
            continue
        rel = p.relative_to(out_dir).as_posix()
        sum_lines.append(f"{file_sha(p)}  {rel}")
    (out_dir / "SHA256SUMS_p1f_guards_v2.txt").write_text("\n".join(sum_lines) + "\n", encoding="utf-8")

    for name, c in results_corpora.items():
        for label, p in c["precision"].items():
            print(f"{name:4} {label:32} TP_kept={p['p1f']['TP_kept']} FP_kept={p['p1f']['FP_kept']} "
                  f"FP_resolved={p['p1f']['FP_resolved']} TP_lost={p['p1f']['TP_lost']} n={p['p1f']['n_scored']} "
                  f"precision={p['p1f']['precision']}")
        r = c["recall"]
        print(f"{name:4} recall after={r['detected_after']}/{r['usage_sites']} before={r['detected_before']} "
              f"lost={len(r['lost_sites'])} recovered={len(r['recovered_sites'])} recall={r['recall_after']}")
        cc = c["corpus"]
        print(f"{name:4} occ {cc['baseline_occurrences']} -> {cc['p1f_occurrences']} removed={cc['removed']} added={cc['added']} "
              f"path_excl={cc['p1f_path_excluded_files']} suppressed={cc['p1f_suppressed_occurrences']} "
              f"by_guard={cc['p1f_suppressed_by_guard']}")
    print(f"DETERMINISTIC_SUMMARY_SHA256 {summary_sha}")
    print(f"SCANNER_SHA256 {scanner_sha}")
    print("DONE")


if __name__ == "__main__":
    main()
