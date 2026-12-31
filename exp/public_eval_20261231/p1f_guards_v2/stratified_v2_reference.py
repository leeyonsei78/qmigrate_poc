#!/usr/bin/env python3
"""Post-hoc reference: what would the pre-registered repository-stratified sampling rule have
produced on the v2 held-out corpus?

THIS IS A POST-HOC ANALYSIS (사후 분석) — NOT a validation figure:
  * the stratified rule was pre-registered for the held-out v3 evaluation (holdout_v3_protocol.md §4);
    here it is applied AFTER the fact to the v2 corpus that P1f was designed from (in-sample),
  * the 64 sample items not covered by the sealed v2 verdicts were judged by the same single LLM
    author AFTER seeing the scanner output (not blind, not sealed).

It draws:
  precision: stratified_sample over occurrences_p1f_v2.json (P1f scanner, seed 20270301, n=100,
             cap 20 per repository); sealed P1e v2 verdicts are reused where the same
             (repo, file, line, rule_id) was in the sealed 100; the remaining items carry the
             post-hoc verdicts below.
  recall   : the same stratified rule applied to the v2 recall pool (seed 20270302, n=100 files,
             cap 20) — only the composition/coverage is reported; a recall value is NOT computed
             (the 42 pool files that the sealed sample did not cover would need a fresh blind
             usage-site enumeration).

Output: stratified_v2_reference_posthoc.json
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
P1E_V2 = HERE.parent / "p1e_holdout_v2"
sys.path.insert(0, str(HERE))
import stratified_sampling as ss  # noqa: E402

REPOS_DIR = Path("/workspace/.e4p1_public_eval/p1e_holdout_v2_repos")

# Post-hoc verdicts for the 64 stratified-sample items that are NOT in the sealed v2 precision
# sample (ordered as drawn; all TP under the v2 rubric).
POSTHOC_REASONS = [
    "ECDSA key decode helper toPublicECDSAKey call",
    "ECDSA key decode helper toPublicECDSAKey call",
    "ECDSA key decode helper toPublicECDSAKey call",
    "ECDSA key decode helper toPrivateECDSAKey call",
    "AES/CBC/PKCS5Padding transformation literal",
    "MD5 digest call (DigestAlgorithm.MD5)",
    "KeyFactory.getInstance(RSA_ALGO) RSA key factory call",
    "Signature.getInstance(RSA_SIGN_ALGO) RSA signature call",
    "newECDSAKeyFactory(...) ECDSA key factory call",
    "DigestAlgorithm enum constants MD5/SHA1/... registration",
    "JWT signWith(ecdsaPrivateKey)",
    "JWT verifyWith(ecdsaPublicKey)",
    "ECDSA public key decode helper call",
    "Cipher.getInstance(AES/CBC/PKCS5Padding)",
    "createSignedDataGenerator(ecdsaPrivateKey, ..., SHA256WITHECDSA) ECDSA signing",
    "genECDSAKeyPair call",
    "signAlgo = SHA256WITHRSA RSA signature algorithm config constant",
    "JWT verifyWith(ecdsaPublicKey)",
    "ec.ECDSA(hash) signing call",
    "ec.ECDSA(hash) signing list comprehension",
    "rsa.generate_private_key call",
    "ec.generate_private_key(ec.SECP256K1())",
    "ec.generate_private_key(ec.SECP256K1(), backend)",
    "ECParamWellKnown.SECP384R1 legacy curve map entry",
    "Ikev1AuthenticationMethod.ECDSA_SHA_256_P_256 probe item",
    "PRF_HMAC_SHA1: MAC.SHA1 map entry",
    "AES-128-CBC transform descriptor",
    "MAC.SHA1 integrity algorithm map entry",
    "AES-192-CBC transform descriptor",
    "AES-256-CBC transform descriptor",
    "SSH (HOST_CERTIFICATE, Authentication.RSA) probe map",
    "SSH (X509_CERTIFICATE_CHAIN, Authentication.RSA) probe map",
    "BlockCipherMode.CBC classification lambda",
    "TlsClientCertificateType.ECDSA_SIGN probe item",
    "ec.ECDSA(...) verify call",
    "DigestUtils.md5DigestAsHex call",
    "Cipher.getInstance(RSA/ECB/PKCS1Padding)",
    "cipher.init(Cipher.DECRYPT_MODE, privateKey) RSA cipher init",
    "KeyPairGeneratorSpec spec = builder.build() AndroidKeyStore RSA key spec",
    "multi-line KeyPairGenerator.getInstance(RSA, AndroidKeyStore) call line",
    "cipher.init(Cipher.ENCRYPT_MODE, publicKey) RSA cipher init",
    "secp256r1CurveParams() P-256 curve parameter use",
    "secp256r1CurveParams() P-256 curve parameter use",
    "CustomNamedCurves.getByName(secp256r1)",
    "secp256r1DomainParams() curve order in BIP32 derivation",
    "secp256r1DomainParams() arg to ECPrivateKeyParameters",
    "ECGenParameterSpec(secp256r1) curve spec",
    "secp256r1CurveParams() curve comparison",
    "secp256r1CurveParams().getCurve().decodePoint",
    "secp256r1CurveParams().getCurve()",
    "secp256r1DomainParams().getN() curve order",
    "secp256r1DomainParams().getG() base point",
    "secp256r1DomainParams().getCurve() byte length",
    "secp256r1DomainParams().getG() multiplier",
    "new ECDSASigner() instantiation",
    "secp256r1DomainParams().getCurve().decodePoint",
    "secp256r1DomainParams().getCurve().decodePoint",
    "case FastToken.HMACSHA1 dispatch map entry",
    "GetHmacMd5String(...) helper call",
    "md5.digest(buffer) digest call",
    "MessageDigest.getInstance(SHA-1)",
    "sha1.digest(buffer) digest call",
    "sha1.digest(buffer) digest call (fast variant)",
    "case mathParser.MD5 dispatch map entry",
]

RECALL_KEYWORDS = re.compile(
    r"hashlib"
    r"|\bRSA\b|\brsa\b"
    r"|\bCipher\b"
    r"|MessageDigest"
    r"|KeyPairGenerator"
    r"|\bAES\b|\bAes\b"
    r"|SHA-?1\b|\bSHA1\b|sha1\b"
    r"|\bMD5\b|\bmd5\b|\bMd5\b"
    r"|\bCBC\b|MODE_CBC"
    r"|\bECDSA\b|ecdsa"
    r"|secp256r1|SECP256R1|SECP256r1"
    r"|\bP-256\b|prime256v1"
    r"|\bECGenParameterSpec\b"
    r"|\bKeyAgreement\b"
    r"|Signature\.getInstance"
    r'|getInstance\s*\(\s*"(EC|RSA|AES|DES|DESede|3DES|RC4|Blowfish)"'
)


def main() -> None:
    occ = json.loads((HERE / "occurrences_p1f_v2.json").read_text(encoding="utf-8"))
    draw = ss.stratified_precision_sample(occ, ss.SEED_PRECISION_V3, ss.SAMPLE_N)
    records = draw["selected_records"]
    ps = json.loads((P1E_V2 / "precision_sample_holdout_v2.json").read_text(encoding="utf-8"))
    pv = json.loads((P1E_V2 / "precision_verdicts_holdout_v2_blind.json").read_text(encoding="utf-8"))["verdicts"]
    sealed = {(r["repo"], r["file"], r["line"], r["rule_id"]): pv[f"S{r['sample_no']:03d}"] for r in ps["records"]}
    new_items = [o for o in records if (o["repo"], o["file"], o["line"], o["rule_id"]) not in sealed]
    if len(new_items) != len(POSTHOC_REASONS):
        raise SystemExit(f"post-hoc reason count mismatch: {len(new_items)} items vs {len(POSTHOC_REASONS)} reasons")

    items_out = []
    covered_tp = covered_fp = new_tp = 0
    for sample_no, o in enumerate(records, start=1):
        key = (o["repo"], o["file"], o["line"], o["rule_id"])
        if key in sealed:
            verdict, reason = sealed[key]
            src = "sealed_v2_verdict"
            if verdict == "TP":
                covered_tp += 1
            else:
                covered_fp += 1
        else:
            idx = new_items.index(o)
            verdict, reason = "TP", POSTHOC_REASONS[idx]
            src = "posthoc_judgement (not blind, not sealed)"
            new_tp += 1
        items_out.append({"sample_no": f"S{sample_no:03d}", "repo": o["repo"], "file": o["file"], "line": o["line"],
                          "rule_id": o["rule_id"], "verdict": verdict, "reason": reason, "verdict_source": src})

    tp = covered_tp + new_tp
    n = len(records)
    z = 1.959963984540054
    p = tp / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / denom
    wilson = [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]

    # stratified recall draw (composition only; no recall value computed)
    fs = json.loads((P1E_V2 / "files_scanned_holdout_v2.json").read_text(encoding="utf-8"))
    pool = []
    for repo in sorted(fs):
        root = REPOS_DIR / repo.replace("/", "__")
        for rel in fs[repo]["copied_files"]:
            if RECALL_KEYWORDS.search((root / rel).read_text(encoding="utf-8")):
                pool.append((repo, rel))
    rdraw = ss.stratified_recall_sample(pool, ss.SEED_RECALL_V3, ss.SAMPLE_N)
    rc = json.loads((P1E_V2 / "recall_candidates_holdout_v2_blind.json").read_text(encoding="utf-8"))
    sealed_files = {(r["repo"], r["file"]) for r in rc["records"]}
    covered_files = sum(1 for f in rdraw["selected_files"] if f in sealed_files)

    out = {
        "status": "POST-HOC REFERENCE ONLY — not a validation figure, not in-sample-eligible as evidence",
        "note": "The repository-stratified rule was pre-registered for held-out v3 (holdout_v3_protocol.md §4). "
                "This file applies it AFTER the fact to v2 (the corpus P1f was designed from). 36 of the 100 "
                "precision items carry the sealed v2 verdicts; the other 64 were judged by the single LLM "
                "author after seeing the scanner output (not blind, not sealed).",
        "precision_reference": {
            "population": draw["population_size"], "sample_size": n, "cap_per_repo": draw["cap"],
            "capacity": draw["capacity"], "seed": draw["seed"], "per_repo_counts": draw["per_repo_counts"],
            "covered_by_sealed_v2_verdicts": covered_tp + covered_fp,
            "covered_TP": covered_tp, "covered_FP": covered_fp,
            "posthoc_new_items": len(new_items), "posthoc_new_TP": new_tp,
            "TP": tp, "FP": n - tp, "precision_posthoc": round(p, 4), "wilson95_posthoc": wilson,
            "compared_with_original_uniform_sealed_sample": {
                "note": "the sealed v2 sample was a uniform draw (seed 20270201) from the P1e population: "
                        "ToolGood/ToolGood.Algorithm contributed 45 of 100 items (27 FP) -> P1e precision 70.0%; "
                        "under the stratified cap it contributes at most 20.",
                "original_sample_per_repo": {"toolgood/ToolGood.Algorithm": 45, "c0r0n3r/cryptolyzer": 27,
                                             "HathorNetwork/hathor-core": 12, "GravitLauncher/Launcher": 11,
                                             "neow3j/neow3j": 4, "inspectIT/inspectit-ocelot": 1},
            },
        },
        "recall_reference": {
            "pool_files": len(pool), "sample_files": rdraw["sample_size"], "cap_per_repo": rdraw["cap"],
            "capacity": rdraw["capacity"], "seed": rdraw["seed"], "per_repo_counts": rdraw["per_repo_counts"],
            "files_covered_by_sealed_v2_sample": covered_files,
            "files_not_covered": rdraw["sample_size"] - covered_files,
            "recall_value": None,
            "why_no_value": "the files not covered by the sealed v2 sample would need a fresh blind usage-site "
                            "enumeration; only the composition/cap effect is reported here.",
        },
        "items": items_out,
    }
    (HERE / "stratified_v2_reference_posthoc.json").write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"POSTHOC stratified v2 reference: TP {tp}/{n} = {p * 100:.1f}% (Wilson {wilson[0] * 100:.1f}-{wilson[1] * 100:.1f}%) "
          f"| covered sealed {covered_tp + covered_fp} (TP {covered_tp}, FP {covered_fp}) | new {len(new_items)} (TP {new_tp})")
    print("per repo (precision):", draw["per_repo_counts"])
    print(f"recall stratified draw: pool {len(pool)} sample {rdraw['sample_size']} cap {rdraw['cap']} covered {covered_files} new {rdraw['sample_size'] - covered_files}")
    print("per repo (recall):", rdraw["per_repo_counts"])
    print("sha256:", hashlib.sha256((HERE / "stratified_v2_reference_posthoc.json").read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
