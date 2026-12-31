#!/usr/bin/env python3
"""E4-P1e held-out v2 step 6 — merge the sealed blind verdicts with the frozen P1e scanner's
detections, compute precision/recall with Wilson 95% CIs, write results_holdout_v2.json,
report.md and SHA256SUMS_p1e_holdout_v2.txt.

The sealed verdict files (precision_verdicts_holdout_v2_blind.json,
recall_verdicts_holdout_v2_blind.json) were written from the review sheets only, before any
per-rule/per-repo aggregate or scanner detection on the labelled lines was consulted; their
SHA-256 hashes are recorded in sealed_blind_manifest_v2.json and re-checked here.
"""
from __future__ import annotations

import hashlib
import json
import math
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent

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
SEED_PRECISION = 20270201
SEED_RECALL = 20270202


def wilson(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def sha256_json(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()


def file_sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def fp_category(reason: str) -> str:
    r = reason.lower()
    if "test-fixture" in r or "fixture" in r or "test-data" in r or "testdata" in r or "test/evaluation" in r:
        return "test_code_or_test_data"
    if "wycheproof" in r or "test-utility" in r:
        return "test_code_or_test_data"
    if "parser" in r or "antlr" in r or "grammar" in r or "token" in r:
        return "parser_or_generated_plumbing"
    if "method declaration" in r:
        return "identifier_or_type_only"
    if "display string" in r or "error message" in r or "export list" in r or "messages" in r:
        return "name_or_message_string"
    if "file path" in r:
        return "file_name_string"
    if "wrong-algorithm" in r:
        return "wrong_algorithm"
    if "header" in r or "option name" in r or "json field" in r or "metadata" in r:
        return "string_identifier_not_algorithm"
    return "other"


def load_baselines() -> dict:
    """Prior committed evaluation results (comparison rows), read from the sibling folders."""
    out = {}
    p1c = json.loads((HERE.parent / "p1c_rules" / "results.json").read_text(encoding="utf-8"))["validation"]
    out["p1c_external"] = {
        "label": "E4-P1c 외부검증 (20 repo, 기본 확장규칙 v2)",
        "precision": (p1c["precision"]["TP"], p1c["precision"]["sample_size"]),
        "recall": (p1c["recall"]["detected"], p1c["recall"]["usages_total"]),
    }
    p1d = json.loads((HERE.parent / "p1d_holdout" / "results_holdout.json").read_text(encoding="utf-8"))["deterministic_summary"]
    out["p1d_holdout"] = {
        "label": "E4-P1d held-out (16 repo, 확장규칙 v3)",
        "precision": (p1d["precision_holdout"]["TP"], p1d["precision_holdout"]["sample_size"]),
        "recall": (p1d["recall_holdout"]["detected"], p1d["recall_holdout"]["usage_sites"]),
    }
    p1e = json.loads((HERE.parent / "p1e_guards" / "results_p1e_insample.json").read_text(encoding="utf-8"))["deterministic_summary"]["holdout_insample"]
    out["p1e_insample"] = {
        "label": "E4-P1e in-sample (같은 P1d held-out 16 repo, 확장규칙+P1e 가드 — 라벨 설계에 사용)",
        "precision": (p1e["precision"]["n_scored"], p1e["precision"]["n_scored"]),
        "recall": (p1e["recall"]["detected_after_p1e"], p1e["recall"]["usage_sites"]),
    }
    return out


def main() -> None:
    manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    clones = json.loads((HERE / "clones_holdout_v2.json").read_text(encoding="utf-8"))
    scan = json.loads((HERE / "results_scan.json").read_text(encoding="utf-8"))
    occ = json.loads((HERE / "occurrences_holdout_v2.json").read_text(encoding="utf-8"))
    sealed = json.loads((HERE / "sealed_blind_manifest_v2.json").read_text(encoding="utf-8"))
    files_doc = json.loads((HERE / "files_scanned_holdout_v2.json").read_text(encoding="utf-8"))

    # --- verify sealed files unchanged ---
    sealed_checks = {}
    for key, fname in (("precision_verdicts", "precision_verdicts_holdout_v2_blind.json"),
                       ("recall_verdicts", "recall_verdicts_holdout_v2_blind.json")):
        actual = file_sha(HERE / fname)
        sealed_checks[key] = {"file": fname, "sealed_sha256": sealed[key]["sha256"], "actual_sha256": actual,
                              "unchanged_since_seal": actual == sealed[key]["sha256"]}
        assert actual == sealed[key]["sha256"], f"{fname} changed after sealing"

    ps = json.loads((HERE / "precision_sample_holdout_v2.json").read_text(encoding="utf-8"))
    pv_doc = json.loads((HERE / "precision_verdicts_holdout_v2_blind.json").read_text(encoding="utf-8"))
    pv = pv_doc["verdicts"]
    assert ps["run_tag"] == "p1e_holdout_v2" and ps["seed"] == SEED_PRECISION and ps["population_size"] == len(occ)
    assert pv_doc["sample_sha256"] == file_sha(HERE / "precision_sample_holdout_v2.json")

    tp = fp = 0
    by_rule = defaultdict(lambda: {"TP": 0, "FP": 0})
    fp_items = []
    prec_records = []
    for r in ps["records"]:
        key = f"S{r['sample_no']:03d}"
        verdict, reason = pv[key]
        cat = fp_category(reason) if verdict == "FP" else None
        by_rule[r["rule_id"]][verdict] += 1
        if verdict == "TP":
            tp += 1
        else:
            fp += 1
            fp_items.append({"sample_no": key, "rule_id": r["rule_id"], "repo": r["repo"], "file": r["file"],
                             "line": r["line"], "reason": reason, "fp_category": cat})
        prec_records.append({"sample_no": key, "repo": r["repo"], "file": r["file"], "line": r["line"],
                             "rule_id": r["rule_id"], "verdict": verdict, "reason": reason, "fp_category": cat})
    n_prec = tp + fp
    plo, phi = wilson(tp, n_prec)

    # --- recall: sealed usage labels vs scanner detections ---
    rc = json.loads((HERE / "recall_candidates_holdout_v2_blind.json").read_text(encoding="utf-8"))
    rv = json.loads((HERE / "recall_verdicts_holdout_v2_blind.json").read_text(encoding="utf-8"))
    assert rv["sample_sha256"] == file_sha(HERE / "recall_candidates_holdout_v2_blind.json")
    idx = defaultdict(set)
    for o in occ:
        idx[(o["repo"], o["file"], o["line"])].add(o["rule_id"])
    usage_records = []
    detected = total = 0
    by_family = defaultdict(lambda: {"usages": 0, "detected": 0})
    for rec in rc["records"]:
        key = f"R{rec['sample_no']:03d}"
        for u in rv["verdicts"].get(key, []):
            total += 1
            fam = u["family"]
            hits = sorted(rid for rid in idx.get((rec["repo"], rec["file"], u["line"]), set())
                          if fam in RULE_FAMILY.get(rid, set()))
            det = bool(hits)
            if det:
                detected += 1
            by_family[fam]["usages"] += 1
            if det:
                by_family[fam]["detected"] += 1
            usage_records.append({"id": key, "repo": rec["repo"], "file": rec["file"], "line": u["line"],
                                  "family": fam, "desc": u["desc"], "scanner_rules": hits, "detected": det})
    rlo, rhi = wilson(detected, total)
    missed = [x for x in usage_records if not x["detected"]]

    # --- overlap sanity check (repository/owner must not overlap the 76 prior repos) ---
    sel = manifest["selected"]["python"] + manifest["selected"]["java"]
    used = set(manifest["excluded_full_names_76"])
    used_owners = {o.lower() for o in manifest["excluded_owners_76"]}
    overlap_check = {
        "selected_repos": len(sel),
        "excluded_prior_repos": len(used),
        "repo_overlap": sorted(set(sel) & used),
        "owner_overlap": sorted({s.split("/", 1)[0].lower() for s in sel} & used_owners),
    }
    assert not overlap_check["repo_overlap"] and not overlap_check["owner_overlap"]

    # --- deterministic summary ---
    files_digest = sha256_json({k: v["copied_files"] for k, v in files_doc.items()})
    occ_digest = sha256_json([[o["repo"], o["file"], o["line"], o["rule_id"]] for o in occ])
    corpus = {
        "repos": len(sel),
        "python_repos": manifest["selected"]["python"],
        "java_repos": manifest["selected"]["java"],
        "commits": {n: clones[n]["commit_sha"] for n in sel},
        "files_in_scope": scan["totals"]["copied_files"],
        "files_scanned": scan["totals"]["files_scanned"],
        "scanner_skipped_files": scan["totals"]["scanner_skipped_files"],
        "p1e_path_excluded_files": scan["totals"]["p1e_path_excluded_files"],
        "p1e_suppressed_occurrences": scan["totals"]["p1e_suppressed_occurrences"],
        "p1e_suppressed_by_guard": scan["p1e_guard_totals"]["suppressed_by_guard"],
        "bytes_in_scope": scan["totals"]["copied_bytes"],
        "files_list_digest": files_digest,
        "occurrences": len(occ),
        "components": scan["totals"]["components_total"],
        "by_rule": {rid: scan["by_rule"][rid]["occurrences"] for rid, _ in RULE_IDS},
        "occurrences_digest": occ_digest,
        "overlap_check": overlap_check,
    }
    summary = {
        "experiment": "E4-P1e held-out v2 (single-shot evaluation of frozen P1e scanner + generic FP guards on a new 16-repo public corpus)",
        "scanner_sha256": manifest["rule_freeze"]["scanner_sha256"],
        "scanner_call": {"include_extended_rules": True, "include_p1e_guards": True,
                         "p1e_guards_version": manifest["rule_freeze"].get("p1e_guards_version")},
        "rule_freeze_intact": manifest["rule_freeze"]["scanner_sha256"] == scan["meta"]["scanner_sha256"],
        "corpus": corpus,
        "precision_holdout": {
            "seed": SEED_PRECISION, "population": len(occ), "sample_size": n_prec,
            "TP": tp, "FP": fp, "precision": round(tp / n_prec, 4),
            "wilson95": [round(plo, 4), round(phi, 4)],
            "by_rule": {k: dict(v) for k, v in sorted(by_rule.items())},
            "fp_categories": dict(Counter(x["fp_category"] for x in fp_items)),
        },
        "recall_holdout": {
            "seed": SEED_RECALL, "pool_files": rc["pool_size"], "universe_files": rc["universe_files"],
            "sample_files": rc["sample_size"], "files_with_usages": len({x["id"] for x in usage_records}),
            "usage_sites": total, "detected": detected, "recall": round(detected / total, 4) if total else None,
            "wilson95": [round(rlo, 4), round(rhi, 4)],
            "by_family": {k: dict(v) for k, v in sorted(by_family.items())},
        },
        "sealed_verdicts": {
            "precision_sha256": sealed["precision_verdicts"]["sha256"],
            "recall_sha256": sealed["recall_verdicts"]["sha256"],
            "unchanged_since_seal": all(v["unchanged_since_seal"] for v in sealed_checks.values()),
        },
        "criteria": {"precision_min": 0.85, "recall_min": 0.70},
    }
    summary_sha = sha256_json(summary)

    results = {
        "meta": {
            "experiment": "E4-P1e held-out v2 — frozen P1e extended scanner + generic FP guards evaluated once on a new public-repository corpus",
            "date": "2026-12-31",
            "protocol": "exp/public_eval_20261231/p1e_holdout_v2/holdout_v2_protocol.md",
            "branch": "exp/e4-p1e-holdout-v2",
            "base_commit": manifest["rule_freeze"]["base_commit"],
            "base_branch": manifest["rule_freeze"].get("base_branch"),
            "scanner_source": "poc/src/scanner.py (extended rules v3 + P1e guards e4-p1e-v1, include_extended_rules=True, include_p1e_guards=True, FROZEN)",
            "scanner_sha256": scan["meta"]["scanner_sha256"],
            "seeds": {"precision": SEED_PRECISION, "recall": SEED_RECALL},
            "selection_rule": "holdout_v2_protocol.md §2 (documented in manifest.json: queries, filters, bias rules, pre-clone bias review, star-floor fallback, substitutions)",
            "substitutions": manifest["substitutions"],
            "star_floor_fallback": {
                "python_floors_tried": manifest["search_attempts"]["python"]["floors_tried"],
                "java_floors_tried": manifest["search_attempts"]["java"]["floors_tried"],
            },
            "pre_clone_bias_exclusions": len(manifest.get("pre_clone_bias_review", [])),
            "p1e_guards_totals": scan["p1e_guard_totals"],
            "sealed_checks": sealed_checks,
            "results_scan_totals": scan["totals"],
            "scan_seconds_total": scan["totals"]["scan_seconds_total"],
            "notes": "Single-shot held-out v2 evaluation; no rule, guard, filter or scanner source was modified before, during or after this run.",
        },
        "precision_holdout": {"TP": tp, "FP": fp, "precision": round(tp / n_prec, 4),
                              "wilson95": [round(plo, 4), round(phi, 4)],
                              "by_rule": {k: dict(v) for k, v in sorted(by_rule.items())},
                              "fp_items": fp_items, "records": prec_records},
        "recall_holdout": {"usage_sites": total, "detected": detected,
                           "recall": round(detected / total, 4) if total else None,
                           "wilson95": [round(rlo, 4), round(rhi, 4)],
                           "by_family": {k: dict(v) for k, v in sorted(by_family.items())},
                           "usage_records": usage_records},
        "deterministic_summary": summary,
        "deterministic_summary_sha256": summary_sha,
    }
    (HERE / "results_holdout_v2.json").write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # --- report.md ---
    base = load_baselines()
    prec_pass = tp / n_prec >= 0.85
    rec_pass = bool(total and detected / total >= 0.70)

    def pct(k, n):
        return f"{k / n * 100:.1f}% ({k}/{n})"

    def ci(k, n):
        a, b = wilson(k, n)
        return f"{a * 100:.1f}–{b * 100:.1f}%"

    rows = []
    for key in ("p1c_external", "p1d_holdout", "p1e_insample"):
        b = base[key]
        rows.append(f"| {b['label']} | {pct(*b['precision'])} · CI {ci(*b['precision'])} | {pct(*b['recall'])} · CI {ci(*b['recall'])} | — |")
    rows.append(f"| **E4-P1e held-out v2 (이번, 새 16 repo)** | **{pct(tp, n_prec)} · Wilson 95% CI {plo * 100:.1f}–{phi * 100:.1f}%** | **{pct(detected, total)} · Wilson 95% CI {rlo * 100:.1f}–{rhi * 100:.1f}%** | "
                f"정밀도 {'충족' if prec_pass else '미달'} / 재현율 {'충족' if rec_pass else '미달'} |")

    repo_rows = []
    for g in ("python", "java"):
        for name in manifest["selected"][g]:
            r = scan["repos"][name]
            cand = next(c for c in manifest["candidates"][g] if c["full_name"] == name)
            repo_rows.append((g, name, cand.get("stars"), cand.get("license_key"), clones[name]["commit_sha"][:12],
                              r.get("copied_files"), r.get("copied_bytes"), r.get("files_scanned"),
                              r.get("p1e_path_excluded_files", 0), r.get("p1e_suppressed_occurrences", 0),
                              r.get("occurrences_total")))

    rl = [
        "# E4-P1e held-out v2 평가 — 동결된 P1e 스캐너(확장 규칙 + 범용 FP 가드)의 새 공개 저장소 1회 검증 (2026-12-31)",
        "",
        "프로토콜: `holdout_v2_protocol.md` (사전 등록) · 스캐너: `poc/src/scanner.py` 확장 규칙 v3 + P1e 가드 "
        "`e4-p1e-v1`, `include_extended_rules=True, include_p1e_guards=True`, SHA-256 "
        "`e24fbbab685bcbb4ae7a22a2cc51b87c914c3ceae1a370a1e98f43573486b48f` **동결(무수정)**",
        "",
        "## 0. 결론 요약 (한 눈에)",
        "",
        "| 실험 | 정밀도 (Wilson 95% CI) | 재현율 (Wilson 95% CI) | 사전 기준 (≥85% / ≥70%) 판정 |",
        "|---|---|---|---|",
        *rows,
        "",
        f"- **이번 held-out v2 판정: 정밀도 {'기준 충족' if prec_pass else '기준 미달'} (≥85%), 재현율 {'기준 충족' if rec_pass else '기준 미달'} (≥70%)** — 사전에 정한 기준을 그대로 적용했고 결과를 보고 기준을 바꾸지 않았다.",
        "- 규칙·가드·필터·스캐너 소스는 수정하지 않았고, 판정은 스캐너 탐지 대조 전에 봉인(`precision_verdicts_holdout_v2_blind.json`, `recall_verdicts_holdout_v2_blind.json`; 봉인 해시를 `results_holdout_v2.json`에서 재검증).",
        f"- 결정적 요약 SHA-256: **`{summary_sha}`**",
        f"- 코퍼스 비겹침 확인: 선택 16개 저장소의 저장소명·소유자(org) 겹침 각각 {len(overlap_check['repo_overlap'])}건 / {len(overlap_check['owner_overlap'])}건 (기존 76개 대비).",
        "",
        "## 1. held-out v2 코퍼스 (새 저장소, 기존 76개와 저장소·소유자·파일 비겹침)",
        "",
        "선택 규칙은 `holdout_v2_protocol.md` §2에 사전 등록: Python 8 + Java 8, 소유자(org) 단위까지 이전 E4-P1/P1b/P1c/P1d held-out 76개 저장소와 비겹침, "
        "고정 커밋 SHA, 파일·바이트 상한(사전), 테스트/벡터·암호 라이브러리 구현체·메타도구 제외(사유 기록).",
        "",
        "| lang | repo | stars | license | commit | in-scope files | bytes | scanned | P1e 경로제외 | P1e 억제 | occurrences |",
        "|---|---|---:|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for g, name, stars, lic, sha, files, b, scanned, pex, psup, oc in repo_rows:
        rl.append(f"| {g} | {name} | {stars} | {lic} | `{sha}` | {files:,} | {b:,} | {scanned:,} | {pex} | {psup} | {oc} |")
    rl += [
        f"| | **합계** | | | | **{scan['totals']['copied_files']:,}** | **{scan['totals']['copied_bytes']:,}** | **{scan['totals']['files_scanned']:,}** | **{scan['totals']['p1e_path_excluded_files']}** | **{scan['totals']['p1e_suppressed_occurrences']}** | **{scan['totals']['occurrences_total']}** |",
        "",
        f"- 스캔 파일 {scan['totals']['files_scanned']:,} (스캐너 스킵 {scan['totals']['scanner_skipped_files']}, P1e 경로 가드 제외 {scan['totals']['p1e_path_excluded_files']}), UTF-8 실패 {scan['totals']['read_failures']}, 비정규 파일 {scan['totals']['non_regular_files']}, 스캔 {scan['totals']['scan_seconds_total']}s",
        f"- **P1e 가드 억제**: 경로 가드로 제외된 파일 {scan['totals']['p1e_path_excluded_files']}개, 라인 가드로 억제된 occurrence {scan['totals']['p1e_suppressed_occurrences']}건 — " + ", ".join(f"`{k}` {v}" for k, v in scan['p1e_guard_totals']['suppressed_by_guard'].items()),
        f"- 대체(substitutions, 스캔 전 기록 {len(manifest['substitutions'])}건): " + "; ".join(f"{s['dropped']}→{s['replacement']} ({s['reason']})" for s in manifest["substitutions"]),
        f"- 별 수 하한 하향(사전 규칙, 클론 전): Python `{manifest['search_attempts']['python']['floors_tried']}`(≥50부터 `--limit 300`으로 포화 창 확장), Java `{manifest['search_attempts']['java']['floors_tried']}` — 상세는 `manifest.json`의 `queries`/`search_attempts`.",
        f"- 클론 전 수동 bias 검토 제외 {len(manifest.get('pre_clone_bias_review', []))}건(자동 키워드 규칙에 안 걸린 라이브러리 구현체·공격 도구·테스트 데이터·JDK 원본·튜토리얼 등) — 근거는 `manifest.json`의 `pre_clone_bias_review`.",
        f"- 규칙별 occurrence: " + ", ".join(f"{rid} {scan['by_rule'][rid]['occurrences']}" for rid, _ in RULE_IDS),
        "",
        f"## 2. 정밀도 (held-out v2, seed {SEED_PRECISION}, 모집단 {len(occ)}건 중 {n_prec}건)",
        "",
        f"- **TP {tp} / FP {fp} → 정밀도 {tp / n_prec * 100:.1f}% (Wilson 95% CI {plo * 100:.1f}–{phi * 100:.1f}%)**",
        "- 판정 기준은 E4-P1c/P1d와 동일(TP=실제 레거시 알고리즘 사용/선택/등록/맵/구현, FP=주석·임포트·식별자/타입뿐인 줄·메시지/표시 문자열·테스트 데이터·다른 알고리즘 등). "
        "단일 판정자(규칙을 아는 LLM 저자)이며, 생성 파서 플러밍·함수 이름 표시 문자열·메서드 선언은 FP로, 실제 호출·알고리즘 상수·등록/디스패치 맵은 TP로 일관되게 판정했다(상세 사유는 `precision_verdicts_holdout_v2_blind.json`).",
        "- FP가 몰린 곳: `toolgood/ToolGood.Algorithm`(Excel 수식 엔진의 ANTLR 생성 파서 플러밍: 토큰 ID 상수, literal-name 어휘 배열, TerminalNode 접근자, IsFunctionHead/IsParameter2 플래그, `Name()` 표시 문자열, 메서드 선언)이 27건, `cryptolyzer`의 Triple-DES-CBC 1건(잘못된 알고리즘 매칭), `GravitLauncher` 파일경로 문자열 1건, `hathor-core` `__all__` 내보내기 이름 1건.",
        "",
        "| 규칙 | TP | FP |",
        "|---|---:|---:|",
    ]
    for rid, v in sorted(by_rule.items()):
        rl.append(f"| {rid} | {v['TP']} | {v['FP']} |")
    rl += ["", f"### FP {fp}건", "", "| # | rule | repo :: file:line | 사유 |", "|---|---|---|---|"]
    for x in fp_items:
        rl.append(f"| {x['sample_no']} | {x['rule_id']} | {x['repo']} :: `{x['file']}:{x['line']}` | {x['reason']} |")
    cat = Counter(x["fp_category"] for x in fp_items)
    rl += ["", "FP 범주: " + ", ".join(f"{k} {v}" for k, v in cat.most_common()), "",
           f"## 3. 재현율 (held-out v2, seed {SEED_RECALL})", "",
           f"- 후보 풀: 스캐너 산출과 무관하게 E4-P1c/P1d와 같은 광범위 키워드 정규식으로 in-scope {rc['universe_files']:,}파일 중 **{rc['pool_size']}파일**이 풀에 들어갔고, 그중 **{rc['sample_size']}파일**을 무작위 표본 추출.",
           f"- 표본 파일에서 블라인드로 열거한 사용 지점 **{total}개**(사용 지점이 있는 파일 {len({x['id'] for x in usage_records})}개), 그중 동결 스캐너 검출 **{detected}개** → **재현율 {detected / total * 100:.1f}% (Wilson 95% CI {rlo * 100:.1f}–{rhi * 100:.1f}%)**.",
           "",
           "| 가족 | 사용 지점 | 검출 |",
           "|---|---:|---:|"]
    for fam, v in sorted(by_family.items()):
        rl.append(f"| {fam} | {v['usages']} | {v['detected']} |")
    rl += ["", f"### 미검출 {len(missed)}건 (요약)", ""]
    for x in missed[:60]:
        rl.append(f"- {x['id']} `{x['repo']}` `{x['file']}:{x['line']}` [{x['family']}] {x['desc']}")
    if len(missed) > 60:
        rl.append(f"- … 외 {len(missed) - 60}건은 `results_holdout_v2.json`의 `recall_holdout.usage_records` 참조")
    rl += [
        "",
        "## 4. P1c · P1d held-out · P1e in-sample · P1e held-out v2 비교 — 무엇이 달라졌나",
        "",
        "| 실험 | 코퍼스 | 정밀도 | 재현율 | 비고 |",
        "|---|---|---|---|---|",
        f"| E4-P1c 외부검증 | 새 20 repo (22,348파일) | 63.0% (63/100) | 51.9% (96/185) | 확장 규칙 v2, 라벨 설계에 사용 → 이후 in-sample |",
        f"| E4-P1d held-out | 새 16 repo (11,151파일) | 81.0% (81/100) | 80.4% (78/97) | 확장 규칙 v3, FP 19건 → P1e 가드 설계 재료 |",
        f"| E4-P1e in-sample | P1d held-out 16 repo | 100.0% (81/81) | 80.4% (78/97) | P1d held-out 라벨로 가드를 설계한 뒤 같은 표본 재채점 — held-out 증거 아님 |",
        f"| **E4-P1e held-out v2 (이번)** | **새 16 repo ({scan['totals']['copied_files']:,}파일, {scan['totals']['copied_bytes'] / 1e6:.1f} MB)** | **{tp / n_prec * 100:.1f}% ({tp}/{n_prec})** | **{detected / total * 100:.1f}% ({detected}/{total})** | 규칙·가드 동결 후 처음 보는 새 코드 |",
        "",
        "- P1e in-sample의 100.0%는 P1d held-out FP 19건을 보고 만든 가드를 같은 표본에 다시 점수 매긴 값이다. 이번 v2는 규칙·가드를 한 글자도 고치지 않고 새 저장소에서 한 번만 측정한 값이며, 정밀도는 in-sample보다 크게 낮다.",
        "- 이번 v2 정밀도 하락의 주 원인은 새 코퍼스의 구성이다: `ToolGood.Algorithm`(Excel 수식 엔진)이 전체 occurrence 195건 중 69건을 차지하고 정밀도 표본 100건 중 45건을 차지했는데, 그중 27건이 실제 암호 호출이 아닌 생성 파서 플러밍·표시 문자열·메서드 선언이었다. `cryptolyzer`(프로토콜 분석기)도 59건 중 표본 27건이 알고리즘 enum/프로브 상수였다.",
        "- P1e 가드의 경로 가드(테스트·fixture·devscripts 경로 제외)는 이 코퍼스에서 한 번도 발동하지 않았고(경로 제외 0파일), 라인 가드 `G2_clike_constructor_declaration`만 4건(`ToolGood.Algorithm`의 `Function_MD5`/`Function_HMACMD5` 생성자 선언)을 억제했다.",
        "- 재현율은 P1d held-out과 비슷한 수준(사용 지점 대부분이 `ec.ECDSA(...)` 서명·검증 호출과 RSA/ECDSA 키·프로토콜 enum)이었다. 미검출은 ECDSA 키 헬퍼 호출(`toPrivateECDSAKey`/`toPublicECDSAKey`), `ecdsaPrivateKey` 필드 기반 JWT `signWith`/`verifyWith`, `KeyPairGeneratorSpec` 빌더, `secp256r1DomainParams()`·`KeyPairGenerator.getInstance('ECDSA', ...)` 같은 형태 등이다.",
        "",
        "## 5. 정직한 한계",
        "",
        "- **단일 LLM 판정자**: 정밀도·재현율 라벨 모두 작성자 1인(스캐너 규칙과 P1e 가드 계열을 아는 LLM)이 판정. 검수자 간 일치도 없음. 판정자 비맹(rules-aware) 편향 가능.",
        "- **판정 해석의 주관성**: 생성 파서 플러밍(토큰 ID, literal-name 배열, TerminalNode 접근자, 플래그 테이블)과 `Name()` 표시 문자열을 FP로, 디스패치 맵(`case FastToken.MD5 -> new Function_MD5`)과 키워드 맵을 TP로 판정했다. 이 경계는 `ToolGood.Algorithm` 같은 수식 엔진에서 정밀도를 크게 좌우한다(해석 규칙은 `precision_verdicts_holdout_v2_blind.json`에 기록).",
        "- **정밀도 표본의 틀**: 표본 추출틀이 스캐너가 이미 탐지한 occurrence 모집단이므로(면접 표본), 스캐너가 아예 놓친 유형의 오탐은 이 지표에 나타나지 않는다.",
        "- **재현율 후보 풀의 한계**: 키워드 정규식이 닿지 않는 형태의 사용 지점(예: `private_key.sign(prehashed_msg)`처럼 키워드가 없는 호출)은 분모에서 빠진다. 한 줄에 두 계열이 있으면 2건으로 셌다(이번 표본에는 해당 없음).",
        f"- **표본 크기**: 정밀도 n={n_prec}(±약 9%p), 재현율 사용 지점 n={total}. 가족별 소표본은 신뢰구간이 매우 넓다.",
        f"- **코퍼스 규모·대표성**: 사전 상한(레포당 6,000파일·50 MiB, pre-clone API size 300 MiB)과 bias 제외, 별 수 하한 하향(사전 규칙) 때문에 최종 코퍼스는 {scan['totals']['copied_files']:,}파일·{scan['totals']['copied_bytes'] / 1e6:.1f} MB로 P1d held-out(11,151파일·65.0 MB)보다도 작다. 16개 저장소는 비무작위 표본이며, 결과는 이 작은 코퍼스의 구성(특히 ToolGood.Algorithm의 비중)에 민감하다.",
        "- **검색 질의 시점 차이**: 같은 GitHub 검색 질의를 나중에 다시 실행하면 후보가 달라질 수 있다. 선정은 커밋 SHA로 고정했다.",
        "- **결정적 요약 해시**: 고정 커밋·고정 파일목록·고정 판정 파일에서 계산된다(시간·절대경로 제외).",
        "",
        "## 6. 다음 후보 (규칙·가드는 고치지 않고 아이디어만 — 고치면 이 v2도 in-sample이 되므로 새 held-out v3가 필요)",
        "",
        "1. 코드 생성 파서/어휘 파일(ANTLR 생성 파서·lexer의 literal-name 배열, 토큰 ID 상수, TerminalNode 접근자) 제외 또는 별도 등급: 이번 FP 30건 중 18건이 생성 파서 플러밍 유형이다.",
        "2. 함수 이름 표시 문자열(`Name() { return \"MD5\"; }`가 오류 메시지에 쓰이는 형태, FP 5건·내보내기 이름 1건)과 메서드 선언부 라인(FP 4건) 필터.",
        "3. `BlockCipherMode.CBC` 같은 모드 enum 참조가 비-AES 암호(Triple-DES 등)와 결합된 경우를 걸러내는 문맥 확인(이번 FP 1건).",
        "4. ECDSA 키 헬퍼 호출(`*ECDSAKey(...)`), JWT `signWith`/`verifyWith`의 ECDSA 키 필드, `KeyPairGenerator.getInstance(\"ECDSA\", ...)` 다중행 호출을 잡는 패턴 보강 — 새 held-out v3에서만 평가.",
        "5. Windows 노트북 재현 시 `core.autocrlf=false`로 체크아웃해 `scanner_sha256`(작업트리 bytes 해시)과 `SHA256SUMS` 검증값이 LF 기준과 같아지게 할 것.",
        "",
        "## 7. LF vs CRLF (재현성 주의)",
        "",
        "- 커밋된 산출물(JSON·마크다운·스크립트)은 Git에서 LF로 저장된다. Windows에서 `core.autocrlf=true`로 체크아웃하면 작업트리의 파일 bytes가 CRLF로 바뀌어 `sha256sum`/`SHA256SUMS_p1e_holdout_v2.txt` 검증값이 달라질 수 있다(같은 커밋의 Git blob 해시는 LF 기준으로 동일).",
        "- 클론은 `core.autocrlf=false, core.eol=lf`로 수행했으므로 스캔 대상 파일 bytes와 줄 번호는 LF 기준이다. `deterministic_summary` 해시는 파일 목록(경로)·occurrence의 (repo, file, line, rule_id)·판정 파일에서 계산되며 파일 내용 bytes 해시가 아니다. 다만 `scanner_sha256`은 `poc/src/scanner.py`의 작업트리 bytes 해시이므로 CRLF 체크아웃에서는 달라질 수 있다 — 재현 시 `core.autocrlf=false`로 체크아웃하거나 blob 기준으로 해시하길 권한다.",
        "",
        "## 8. 파일과 재현",
        "",
        "```",
        "exp/public_eval_20261231/p1e_holdout_v2/",
        "  holdout_v2_protocol.md   사전 등록 프로토콜(선택 규칙·표본·판정 기준·LF/CRLF 주의)",
        "  manifest.json            질의·필터·후보·선정·대체·bias 제외·수동 bias 검토 기록",
        "  01_collect_holdout.py   후보 수집·선정 (raw/holdout_v2_*.json)",
        "  02_clone_holdout.py     고정 커밋 shallow clone + 크기 상한(대체 기록)",
        "  03_scan_holdout.py      파일 선별·스테이징·동결 P1e 스캐너(include_p1e_guards=True) 실행 → occurrences_holdout_v2.json, files_scanned_holdout_v2.json, results_scan.json",
        "  04_sample_precision_holdout.py  정밀도 표본(seed 20270201)·검수 시트",
        "  05_sample_recall_holdout.py     독립 키워드 후보 풀(seed 20270202)·블라인드 검수 시트",
        "  precision_verdicts_holdout_v2_blind.json / recall_verdicts_holdout_v2_blind.json  봉인 판정(스캐너 대조 전)",
        "  sealed_blind_manifest_v2.json   봉인 해시",
        "  06_finalize_holdout_v2.py 결과 집계 → results_holdout_v2.json, report.md, SHA256SUMS_p1e_holdout_v2.txt",
        "```",
        "재현: `python3 01_collect_holdout.py && python3 02_clone_holdout.py && python3 03_scan_holdout.py && python3 04_sample_precision_holdout.py && python3 05_sample_recall_holdout.py`",
        "(이후 06은 봉인 판정 파일을 그대로 병합한다. 표본·판정을 새로 하려면 판정 파일을 다시 작성하고 봉인해야 한다.)",
        "",
    ]
    (HERE / "report.md").write_text("\n".join(rl) + "\n", encoding="utf-8")

    # --- SHA256SUMS (committed files only; excludes scan caches) ---
    skip_dirs = {"_scan_parts_holdout_v2", "__pycache__"}
    sum_lines = []
    for p in sorted(HERE.rglob("*")):
        if not p.is_file() or p.name == "SHA256SUMS_p1e_holdout_v2.txt":
            continue
        if any(part in skip_dirs for part in p.parts) or "__pycache__" in p.parts:
            continue
        rel = p.relative_to(HERE).as_posix()
        sum_lines.append(f"{file_sha(p)}  {rel}")
    (HERE / "SHA256SUMS_p1e_holdout_v2.txt").write_text("\n".join(sum_lines) + "\n", encoding="utf-8")

    print(f"PRECISION TP={tp} FP={fp} precision={tp / n_prec:.4f} wilson={plo:.4f}-{phi:.4f}")
    print(f"RECALL detected={detected}/{total} recall={(detected / total if total else 0):.4f} wilson={rlo:.4f}-{rhi:.4f}")
    print(f"BY_FAMILY {dict(by_family)}")
    print(f"P1E_GUARDS {json.dumps(scan['p1e_guard_totals'], ensure_ascii=False)}")
    print(f"DETERMINISTIC_SUMMARY_SHA256 {summary_sha}")


if __name__ == "__main__":
    main()
