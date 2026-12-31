#!/usr/bin/env python3
"""E4-P1d held-out step 6 — merge the sealed blind verdicts with the frozen scanner's detections,
compute precision/recall with Wilson 95% CIs, write results_holdout.json, report.md and
SHA256SUMS_p1d_holdout.txt.

The sealed verdict files (precision_verdicts_holdout_blind.json, recall_verdicts_holdout_blind.json)
were written before any per-rule/per-repo aggregate or scanner detection on the labelled lines was
consulted; their SHA-256 hashes are recorded in sealed_blind_manifest.json and re-checked here.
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
SEED_PRECISION = 20270101
SEED_RECALL = 20270102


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
    if "constructor declaration" in r or "class-name literal" in r or "type annotation" in r or "type check" in r:
        return "identifier_or_type_only"
    if "header" in r or "option name" in r or "json field" in r or "metadata" in r:
        return "string_identifier_not_algorithm"
    return "other"


def main() -> None:
    manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    clones = json.loads((HERE / "clones_holdout.json").read_text(encoding="utf-8"))
    scan = json.loads((HERE / "results_scan.json").read_text(encoding="utf-8"))
    occ = json.loads((HERE / "occurrences_holdout.json").read_text(encoding="utf-8"))
    sealed = json.loads((HERE / "sealed_blind_manifest.json").read_text(encoding="utf-8"))

    # --- verify sealed files unchanged ---
    sealed_checks = {}
    for key, fname in (("precision_verdicts", "precision_verdicts_holdout_blind.json"),
                       ("recall_verdicts", "recall_verdicts_holdout_blind.json")):
        actual = file_sha(HERE / fname)
        sealed_checks[key] = {"file": fname, "sealed_sha256": sealed[key]["sha256"], "actual_sha256": actual,
                              "unchanged_since_seal": actual == sealed[key]["sha256"]}
        assert actual == sealed[key]["sha256"], f"{fname} changed after sealing"

    ps = json.loads((HERE / "precision_sample_holdout.json").read_text(encoding="utf-8"))
    pv_doc = json.loads((HERE / "precision_verdicts_holdout_blind.json").read_text(encoding="utf-8"))
    pv = pv_doc["verdicts"]
    assert ps["run_tag"] == "p1d_holdout" and ps["seed"] == SEED_PRECISION and ps["population_size"] == len(occ)
    assert pv_doc["sample_sha256"] == file_sha(HERE / "precision_sample_holdout.json")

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
    rc = json.loads((HERE / "recall_candidates_holdout_blind.json").read_text(encoding="utf-8"))
    rv = json.loads((HERE / "recall_verdicts_holdout_blind.json").read_text(encoding="utf-8"))
    assert rv["sample_sha256"] == file_sha(HERE / "recall_candidates_holdout_blind.json")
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

    # --- deterministic summary ---
    files_digest = sha256_json({k: v["copied_files"] for k, v in json.loads((HERE / "files_scanned_holdout.json").read_text(encoding="utf-8")).items()})
    occ_digest = sha256_json([[o["repo"], o["file"], o["line"], o["rule_id"]] for o in occ])
    corpus = {
        "repos": len(manifest["selected"]["python"]) + len(manifest["selected"]["java"]),
        "python_repos": manifest["selected"]["python"],
        "java_repos": manifest["selected"]["java"],
        "commits": {n: clones[n]["commit_sha"] for g in ("python", "java") for n in manifest["selected"][g]},
        "files_in_scope": scan["totals"]["copied_files"],
        "files_scanned": scan["totals"]["files_scanned"],
        "scanner_skipped_files": scan["totals"]["scanner_skipped_files"],
        "bytes_in_scope": scan["totals"]["copied_bytes"],
        "files_list_digest": files_digest,
        "occurrences": len(occ),
        "components": scan["totals"]["components_total"],
        "by_rule": {rid: scan["by_rule"][rid]["occurrences"] for rid, _ in RULE_IDS},
        "occurrences_digest": occ_digest,
    }
    summary = {
        "experiment": "E4-P1d held-out (single-shot evaluation of frozen P1d scanner on a new 16-repo public corpus)",
        "scanner_sha256": manifest["rule_freeze"]["scanner_sha256"],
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
            "experiment": "E4-P1d held-out — frozen P1d extended scanner evaluated once on a new public-repository corpus",
            "date": "2026-12-31",
            "protocol": "exp/public_eval_20261231/p1d_holdout/holdout_protocol.md",
            "branch": "exp/e4-p1d-holdout",
            "base_commit": manifest["rule_freeze"]["base_commit"],
            "scanner_source": "poc/src/scanner.py (extended rules v3, include_extended_rules=True, FROZEN)",
            "scanner_sha256": scan["meta"]["scanner_sha256"],
            "seeds": {"precision": SEED_PRECISION, "recall": SEED_RECALL},
            "selection_rule": "holdout_protocol.md §2 (documented in manifest.json: queries, filters, bias rules, substitutions)",
            "substitutions": manifest["substitutions"],
            "sealed_checks": sealed_checks,
            "results_scan_totals": scan["totals"],
            "scan_seconds_total": scan["totals"]["scan_seconds_total"],
            "notes": "Single-shot held-out evaluation; no rule, filter or scanner source was modified before, during or after this run.",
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
    (HERE / "results_holdout.json").write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # --- report.md ---
    repo_rows = []
    for g in ("python", "java"):
        for name in manifest["selected"][g]:
            r = scan["repos"][name]
            cand = next(c for c in manifest["candidates"][g] if c["full_name"] == name)
            repo_rows.append((g, name, cand.get("stars"), cand.get("license_key"), clones[name]["commit_sha"][:12],
                              r.get("copied_files"), r.get("copied_bytes"), r.get("occurrences_total")))
    rl = ["# E4-P1d held-out 평가 — 동결된 P1d 스캐너의 새 공개 저장소 1회 검증 (2026-12-31)", "",
          "프로토콜: `holdout_protocol.md` (사전 등록) · 스캐너: `poc/src/scanner.py` 확장 규칙 v3, "
          "`include_extended_rules=True`, SHA-256 `32bc6e9b53192a3e398e4e31024528167431f749ab6b3ee5cc25c10b397180da` **동결(무수정)**", "",
          "## 0. 결론 요약 (한 눈에)", "",
          "| 지표 | E4-P1c 외부검증(20 repo) | E4-P1d in-sample(같은 20 repo) | **P1d held-out (이번, 새 16 repo)** | 사전 기준 |",
          "|---|---:|---:|---:|---:|",
          f"| 정밀도 | 63.0% (63/100) | 98.0% (98/100) | **{tp/n_prec*100:.1f}%** (TP {tp} / FP {fp}, n={n_prec}; Wilson 95% {plo*100:.1f}–{phi*100:.1f}%) | ≥85% |",
          f"| 재현율 | 51.9% (96/185) | 100% (185/185) | **{(detected/total*100 if total else 0):.1f}%** ({detected}/{total}, 표본 {rc['sample_size']}파일; Wilson 95% {rlo*100:.1f}–{rhi*100:.1f}%) | ≥70% |",
          "",
          f"- held-out 정밀도 판정: **{'기준 충족' if tp/n_prec>=0.85 else '기준 미달'}** (≥85%). held-out 재현율 판정: **{'기준 충족' if (total and detected/total>=0.70) else '기준 미달'}** (≥70%).",
          "- 규칙·필터·스캐너 소스는 수정하지 않았고, 판정은 스캐너 탐지 대조 전에 봉인(`precision_verdicts_holdout_blind.json`, `recall_verdicts_holdout_blind.json`; 봉인 해시를 `results_holdout.json`에서 재검증).",
          f"- 결정적 요약 SHA-256: **`{summary_sha}`**", "",
          "## 1. held-out 코퍼스 (새 저장소, 기존 60개와 저장소·소유자·파일 비겹침)", "",
          "선택 규칙은 `holdout_protocol.md` §2에 사전 등록: Python 8 + Java 8, 소유자(org) 단위까지 이전 E4-P1/P1b/P1c 60개 저장소와 비겹침, "
          "고정 커밋 SHA, 파일·바이트 상한(사전), 테스트/벡터·암호 라이브러리 구현체·메타도구 제외(사유 기록).", "",
          "| lang | repo | stars | license | commit | in-scope files | bytes | occurrences |",
          "|---|---|---:|---|---|---:|---:|---:|"]
    for g, name, stars, lic, sha, files, b, oc in repo_rows:
        rl.append(f"| {g} | {name} | {stars} | {lic} | `{sha}` | {files:,} | {b:,} | {oc} |")
    rl += [f"| | **합계** | | | | **{scan['totals']['copied_files']:,}** | **{scan['totals']['copied_bytes']:,}** | **{scan['totals']['occurrences_total']}** |", "",
           f"- 스캔 파일 {scan['totals']['files_scanned']:,} (스캐너 스킵 {scan['totals']['scanner_skipped_files']}, 테스트 경로 제외 등), UTF-8 실패 {scan['totals']['read_failures']}, 비정규 파일 {scan['totals']['non_regular_files']}, 스캔 {scan['totals']['scan_seconds_total']}s",
           f"- 대체(substitutions, 스캔 전 기록): " + "; ".join(f"{s['dropped']}→{s['replacement']} ({s['reason']})" for s in manifest["substitutions"]),
           f"- 규칙별 occurrence: " + ", ".join(f"{rid} {scan['by_rule'][rid]['occurrences']}" for rid, _ in RULE_IDS), "",
           "## 2. 정밀도 (held-out, seed 20270101, 모집단 %d건 중 %d건)" % (len(occ), n_prec), "",
           f"- **TP {tp} / FP {fp} → 정밀도 {tp/n_prec*100:.1f}% (Wilson 95% CI {plo*100:.1f}–{phi*100:.1f}%)**",
           "- 판정 기준은 E4-P1c와 동일(TP=실제 레거시 알고리즘 사용/선택/등록/맵, FP=주석·메시지·헤더·옵션·식별자/타입뿐·테스트/픽스처 데이터·다른 알고리즘).", "",
           "| 규칙 | TP | FP |", "|---|---:|---:|"]
    for rid, v in sorted(by_rule.items()):
        rl.append(f"| {rid} | {v['TP']} | {v['FP']} |")
    rl += ["", "### FP %d건" % fp, "", "| # | rule | repo :: file:line | 사유 |", "|---|---|---|---|"]
    for x in fp_items:
        rl.append(f"| {x['sample_no']} | {x['rule_id']} | {x['repo']} :: `{x['file']}:{x['line']}` | {x['reason']} |")
    cat = Counter(x["fp_category"] for x in fp_items)
    rl += ["", "FP 범주: " + ", ".join(f"{k} {v}" for k, v in cat.most_common()), "",
           "## 3. 재현율 (held-out, seed 20270102)", "",
           f"- 후보 풀: 스캐너 산출과 무관하게 E4-P1c와 같은 광범위 키워드 정규식으로 in-scope {rc['universe_files']:,}파일 중 **{rc['pool_size']}파일**이 풀에 들어갔고, 그중 **{rc['sample_size']}파일**을 무작위 표본 추출.",
           f"- 표본 파일에서 블라인드로 열거한 사용 지점 **{total}개**(사용 지점이 있는 파일 {len({x['id'] for x in usage_records})}개), 그중 동결 스캐너 검출 **{detected}개** → **재현율 {detected/total*100:.1f}% (Wilson 95% CI {rlo*100:.1f}–{rhi*100:.1f}%)**.", "",
           "| 가족 | 사용 지점 | 검출 |", "|---|---:|---:|"]
    for fam, v in sorted(by_family.items()):
        rl.append(f"| {fam} | {v['usages']} | {v['detected']} |")
    rl += ["", f"### 미검출 {len(missed)}건 (요약)", ""]
    for x in missed[:40]:
        rl.append(f"- {x['id']} `{x['repo']}` `{x['file']}:{x['line']}` [{x['family']}] {x['desc']}")
    if len(missed) > 40:
        rl.append(f"- … 외 {len(missed)-40}건은 `results_holdout.json`의 `recall_holdout.usage_records` 참조")
    rl += ["", "## 4. P1c·P1d와의 비교 — 무엇이 달라졌나", "",
           "- P1c(63.0%/51.9%)와 이번 held-out은 **다른 코퍼스**다. 같은 사전 기준(≥85%/≥70%)을 그대로 적용했고, 결과를 보고 기준을 바꾸지 않았다.",
           "- P1d의 98.0%/100%는 P1c 라벨을 보고 규칙을 고친 **in-sample** 값이다. 이번 held-out 값은 규칙을 본 적 없는 새 코드에서의 값이다.",
           "- held-out FP 19건의 상당수는 (a) django-ca `devscripts`의 테스트 픽스처 생성 코드(FP 5건: S008·S019·S020·S039·S052), "
           "(b) skynet_fly에 번들된 Wycheproof 테스트 유틸(EcUtil, FP 2건: S031·S047)처럼 **테스트/픽스처 지원 코드**와 "
           "(c) 메서드/생성자 선언·타입 힌트·`isinstance` 타입 검사 같은 **식별자/타입 참조**(FP 7건)에서 나왔다.",
           "- 미검출 19건의 유형: WxJava의 자체 SHA-1 헬퍼 `SHA1.gen(...)`/`SHA1.genWithAmple(...)` 호출 10건(규칙 패턴 밖), "
           "ldapsdk SASL mechanism 문자열(`mech=CRAM-MD5`·`mech=DIGEST-MD5`) 6건, `switch case RSA` 라벨 1건, "
           "다른 클래스 상수(`SUBJECT_KEY_IDENTIFIER_DIGEST_ALGORITHM`=\"SHA-1\") 전달 2건.", "",
           "## 5. 정직한 한계", "",
           "- **단일 LLM 판정자**: 정밀도·재현율 라벨 모두 작성자 1인(스캐너 규칙을 아는 LLM)이 판정. 검수자 간 일치도 없음. 판정자 비맹(rules-aware) 편향 가능.",
           "- **정밀도 표본의 틀**: 표본 추출틀이 스캐너가 이미 탐지한 occurrence 모집단이므로(면접 표본), 스캐너가 아예 놓친 유형의 오탐은 이 지표에 나타나지 않는다.",
           "- **재현율 후보 풀의 한계**: 키워드 정규식이 닿지 않는 형태의 사용 지점(예: 난독화·약어·상수 전파 너머)은 분모에서 빠진다. 또 한 줄에 두 계열이 있는 경우만 예외적으로 2건으로 셌다(1건: R089 L58).",
           "- **후보 풀 정의**: 사용 지점 라벨은 '스캐너가 잡아야 할 레거시 사용'을 P1c 정의로 열거한 것. 테스트/픽스처 지원 코드와 generic variable-driven wrapper는 제외하는 해석을 P1c와 동일하게 적용했다(그 해석 자체가 주관).",
           "- **표본 크기**: 정밀도 n=%d(±약 8%%p), 재현율 사용 지점 n=%d. 가족별(ECDSA/EC 등) 소표본은 신뢰구간이 매우 넓다." % (n_prec, total),
           "- **코퍼스 대표성/규모**: 인기(stars) 순위 선택이라 편향이 있고, 사전 상한(레포당 6,000파일·50MiB, pre-clone API size 300MiB)으로 대형 저장소를 제외해 규모가 P1c(22,348파일·207.9MB)보다 작다(%d파일·%.1fMB). 16개 저장소는 비무작위 표본." % (scan['totals']['copied_files'], scan['totals']['copied_bytes']/1e6),
           "- **경계 사례**: skynet_fly는 in-scope Java 4파일이 모두 번들된 Wycheproof 유틸이었고(저장소 수준 필터의 한계), django-ca `devscripts`의 픽스처/테스트데이터 스크립트가 표본에 들어와 FP·미검출 판정에 영향을 줬다. 규칙 동결 원칙에 따라 사후 제거하지 않았다.",
           "- **결정적 요약 해시**: 이 값은 고정 커밋·고정 파일목록·고정 판정 파일에서 계산된다(시간·절대경로 제외).", "",
           "## 6. 다음 후보 (규칙은 고치지 않고 아이디어만)", "",
           "1. 테스트·픽스처 생성 스크립트(`devscripts/…fixture`, `create-testdata`, `_tutorial`, `3rd/…wycheproof`)를 스캔 제외하거나 별도 등급으로 분리.",
           "2. 메서드/생성자 선언부, 타입 힌트(`Literal[…]`), `isinstance` 타입 검사 라인에서 인용 패턴이 걸리지 않도록 선언 문맥 가드.",
           "3. 메타데이터 필드(`imageMd5`, `contentMD5`)·HTTP 헤더(`…Sha1`)·CLI 옵션 문자열에 대한 리터럴 필터 강화.",
           "4. `devscripts` 등 개발 보조 디렉터리를 기본 스캔 범위에서 제외하는 옵션.",
           "5. ECDSA/EC·AES-CBC의 held-out 미검출 유형(상세는 `results_holdout.json`)에 대한 패턴 보강 — 단, 새 held-out 코퍼스 없이 다시 튜닝하면 in-sample이 되므로 별도 검증 코퍼스가 필요.", "",
           "## 7. 파일과 재현", "",
           """```
exp/public_eval_20261231/p1d_holdout/
  holdout_protocol.md    사전 등록 프로토콜(선택 규칙·표본·판정 기준)
  manifest.json          질의·필터·후보·선정·대체·bias 제외 기록
  01_collect_holdout.py  후보 수집·선정 (raw/holdout_*.json)
  02_clone_holdout.py    고정 커밋 shallow clone + 크기 상한(대체 기록)
  03_scan_holdout.py     파일 선별·스테이징·동결 스캐너 실행 → occurrences_holdout.json, files_scanned_holdout.json, results_scan.json
  04_sample_precision_holdout.py  정밀도 표본(seed 20270101)·검수 시트
  05_sample_recall_holdout.py     독립 키워드 후보 풀(seed 20270102)·블라인드 검수 시트
  precision_verdicts_holdout_blind.json / recall_verdicts_holdout_blind.json  봉인 판정(스캐너 대조 전)
  sealed_blind_manifest.json      봉인 해시
  06_finalize_holdout.py 결과 집계 → results_holdout.json, report.md, SHA256SUMS_p1d_holdout.txt
```""",
           "재현: `python3 01_collect_holdout.py && python3 02_clone_holdout.py && python3 03_scan_holdout.py && python3 04_sample_precision_holdout.py && python3 05_sample_recall_holdout.py`",
           "(이후 06은 봉인 판정 파일을 그대로 병합한다. 표본·판정을 새로 하려면 판정 파일을 다시 작성해야 한다.)", ""]
    (HERE / "report.md").write_text("\n".join(rl) + "\n", encoding="utf-8")

    # --- SHA256SUMS (committed files only; excludes scan caches and raw? raw is committed) ---
    skip_dirs = {"_scan_parts_holdout", "__pycache__"}
    sum_lines = []
    for p in sorted(HERE.rglob("*")):
        if not p.is_file() or p.name == "SHA256SUMS_p1d_holdout.txt":
            continue
        if any(part in skip_dirs for part in p.parts) or "__pycache__" in p.parts:
            continue
        rel = p.relative_to(HERE).as_posix()
        sum_lines.append(f"{file_sha(p)}  {rel}")
    (HERE / "SHA256SUMS_p1d_holdout.txt").write_text("\n".join(sum_lines) + "\n", encoding="utf-8")

    print(f"PRECISION TP={tp} FP={fp} precision={tp/n_prec:.4f} wilson={plo:.4f}-{phi:.4f}")
    print(f"RECALL detected={detected}/{total} recall={(detected/total if total else 0):.4f} wilson={rlo:.4f}-{rhi:.4f}")
    print(f"BY_FAMILY {dict(by_family)}")
    print(f"DETERMINISTIC_SUMMARY_SHA256 {summary_sha}")


if __name__ == "__main__":
    main()
