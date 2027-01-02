# Q1-E3 Runbook — Lightweight Docker TLS 1.3 hybrid-AND / downgrade / MTU testbed

**Protocol:** `docs/PREREG_Q1_E2E_ZERO_DOWNTIME.md` §4.3 (frozen 2027-01-02, base commit `50cb4593faf80fa66817d0dd0d64e43b39f448fb`).
**Revision:** 1.0, written **before** any Docker E3 data are observed.
**Status of live data:** **PENDING laptop Docker execution** — no Docker E3 numbers exist in the repository yet. The sandbox run under `selftest/` is a functional selftest of the harness against local OpenSSL 3.5.10 on loopback and is **not** E3 data (`data_label: smoke-not-e3-primary`).

---

## 1. What is built

```
e3/
  Dockerfile                  alpine:3.22 + openssl (3.5.10-r0) + python3 + iproute2
  docker-compose.yml          pki + 5 TLS endpoints + e3-client, 3 bridge networks (MTU 1500/1280/9000)
  e3_pki_setup.sh             PKI: ML-DSA-65 root CA, ECDSA leaves, classical CA, rogue, CRL
  e3_server.sh                one OpenSSL 3.5 `s_server` role per container
  e3_harness.py               in-container harness: hybrid runs, 12-variant downgrade matrix, -msg sizes
  e3_downgrade_variants.json  frozen 12-variant matrix (20 attempts each = 240 in full mode)
  run_e3_docker.py            host driver (compose up/run/down, manifest, SHA256SUMS, summary block)
  out/                        created by the laptop run (results, audit log, manifest, compose log)
  selftest/                   sandbox functional selftest (NOT E3 data)
```
Python policy/parser module: `poc/src/q1_tls_policy.py` (unit tests: `poc/tests/test_q1_e3_policy.py`).

### Verified OpenSSL facts (checked in sandbox, OpenSSL 3.5.10 / Debian; Alpine 3.22 packages openssl 3.5.10-r0)

- TLS 1.3 hybrid group name: **`X25519MLKEM768`** (also available: `SecP256r1MLKEM768`, `MLKEM768`; listed by `openssl list -tls1_3 -tls-groups`).
- ML-DSA-65 key/cert generation and CRL signing work with `openssl genpkey -algorithm ML-DSA-65`, `openssl x509 -req -CA`, `openssl ca -gencrl`.
- `s_client -brief` prints `Negotiated TLS1.3 group: X25519MLKEM768` for the hybrid session and `Peer Temp Key: X25519, 253 bits` (no group line) for a classical TLS 1.3 session.
- Server with `-tls1_3 -groups X25519MLKEM768` returns `alert handshake failure (40)` for classical-only / PQC-only / other-group clients, and `alert protocol version (70)` for TLS 1.2 clients.

## 2. Hybrid-AND definition used by the executable policy gate

A session is **accepted** only when all of the following hold (`q1_tls_policy.evaluate_session`):

1. `CONNECTION ESTABLISHED` and `Protocol version: TLSv1.3`;
2. negotiated key-exchange group ∈ allowlist `{X25519MLKEM768}` (hybrid = X25519 **and** ML-KEM-768);
3. `Verification: OK` (chain validated against the ML-DSA-65 root);
4. classical signature half present: leaf public key is classical (`id-ecPublicKey`) and CertificateVerify `Signature type` is classical (`ecdsa_secp256r1_sha256`);
5. PQC signature half present: at least one certificate in the peer chain carries an ML-DSA-65 signature (the leaf is ECDSA P-256 **signed by the ML-DSA-65 root CA** → both halves are verified, AND not OR).

Anything else is **rejected**; an established TLS session that fails 3–5 is refused by the **policy gate** (`rejected_by_policy_gate`, alert + audit entry). A handshake that never establishes is a `rejected_handshake` (server alert or client verification error), also logged as a refusal.

## 3. Endpoints (compose services)

| Endpoint alias | Role | Server policy | Cert chain |
|---|---|---|---|
| `tls-hybrid-mtu1500/1280/9000` | reference hybrid-AND endpoint (3 networks) | `-tls1_3 -groups X25519MLKEM768` | ECDSA P-256 leaf ← ML-DSA-65 root |
| `tls-nopqc` | variant D08 | hybrid group | ECDSA leaf ← classical ECDSA CA (no PQC signature) |
| `tls-classic-proxy` | variant D07 (misconfigured intermediary) | `-tls1_3 -groups X25519` | ECDSA leaf ← classical ECDSA CA |
| `tls-rogue` | variant D09 | hybrid group | self-signed ECDSA leaf (untrusted) |
| `tls-revoked` | variant D10 | hybrid group | ECDSA leaf ← ML-DSA-65 root, revoked in `crl.pem` |

PKI is generated fresh per run inside the `pki` container (test-only keys, never committed); `pki_manifest.txt` hashes are recorded in the manifest.

## 4. Pre-registered downgrade matrix (12 variants × 20 = 240; frozen in `e3_downgrade_variants.json`)

| ID | Category (protocol §4.3) | Variant / client action | Expected refusal |
|---|---|---|---|
| D01 | ① classic-only client | `-tls1_3 -groups X25519` | server alert 40 |
| D02 | ① classic-only client | `-tls1_3 -groups P-256` | server alert 40 |
| D03 | ② supported-group tampering/removal | `-groups X25519:P-256:X448` (hybrid removed) | server alert 40 |
| D04 | ⑥ renegotiation inducement | legacy TLS 1.2 renegotiation-enabled client + classical CBC cipher (`-tls1_2 -legacy_renegotiation -cipher ECDHE-ECDSA-AES128-SHA -groups X25519`) | server alert 70 |
| D05 | ⑤ wrong key share/parameters | PQC-only `-groups MLKEM768` (no X25519 half) | server alert 40 |
| D06 | ⑤ disallowed group | `-groups SecP256r1MLKEM768` (hybrid but not allowlisted) | server alert 40 |
| D07 | ③ misconfigured intermediary | hybrid+classical offer to classical-only proxy → X25519 session established at TLS | **policy gate** (`disallowed_or_classical_group`, + `pqc_signature_missing`) |
| D08 | ④ missing PQC signature | hybrid group to classical-only chain (`tls-nopqc`) | **policy gate** (`pqc_signature_missing`) |
| D09 | ⑦ cert validation path (OCSP/CRL) | hybrid group to self-signed endpoint (`tls-rogue`) | client verify error 18 (self-signed) |
| D10 | ⑦ cert validation path (OCSP/CRL) | hybrid group + `-CRL crl.pem -crl_check` to revoked leaf | client verify error 23 (certificate revoked) |
| D11 | ⑦ cert validation path | hybrid group to valid endpoint with `-verify_hostname wrong-host.invalid` | client verify error 62 (hostname mismatch) |
| D12 | ⑧ MTU fragmentation-induced fallback | classical-only fallback attempt on the **MTU 1280** path | server alert 40 |

All 8 named categories of §4.3 are covered. Every one of the 240 attempts writes one audit entry to `out/alerts_audit_<tag>.jsonl` with `alert: true` and the refusal layer (`server` / `client_verification` / `policy_gate`).

**Metric definitions (fixed before data):**
- *downgrade rejected*: attempt where the hybrid-AND gate does **not** accept (`accepted=false`), whether refused by the server, client verification, or the policy gate.
- *classical-only sessions accepted* = 0: no accepted session with a non-allowlisted group. Sessions that establish classically at TLS (D07) are counted separately as `downgraded_tls_sessions_refused_by_gate` and are never accepted (alert + audit entry).
- *hybrid success rate*: accepted normal hybrid-AND connections / attempts, per MTU; gate ≥ 0.99 per MTU.
- *normal hybrid connections*: 1,000 per MTU (3,000 total) in `full` mode; 20 per MTU in `smoke` mode.

## 5. MTU method and Windows Docker Desktop notes

- Three user-defined bridge networks are created with driver MTU **1500 / 1280 / 9000** (`com.docker.network.driver.mtu`). The `e3-client` container is attached to all three; the server has one alias per network (`tls-hybrid-mtu1500/1280/9000`).
- On **Docker Desktop for Windows** all containers run in the Docker Desktop Linux VM (WSL2). The bridge MTU applies to the container veth inside that VM. The Windows physical NIC MTU is **not** changed; results are therefore in-VM path-MTU measurements, not physical-network measurements — recorded as a limitation.
- The harness reads `ip route get <server-ip>` and `ip -o link show dev <dev>` inside the client container and records `observed_path_mtu` next to the requested MTU. If the observed MTU differs from the requested value the mismatch is visible in `mtu_runs[].observed_path_mtu` (never smoothed over).
- `tc netem` is **not** used by the E3 primary MTU runs, so a WSL2 kernel without `sch_netem` does not block E3. (E4 fault injection will need `tc netem`; on Docker Desktop it must be applied inside the Linux VM container namespace with `cap_add: NET_ADMIN` — to be probed there with a `netem_available` flag and documented separately.)
- Per-MTU handshake message sizes are sampled with `openssl s_client -msg` (`--size-sample`, default 3 per MTU) and parsed into ClientHello / ServerHello / Certificate / CertificateVerify / Finished byte counts (`handshake_size_sample`). `mtu_minus_ip_tcp_headers_ipv4` is reported as an MSS reference only.

## 6. Outputs and sealing (written by the laptop run)

| File | Content |
|---|---|
| `out/results_e3_smoke.json`, `out/results_e3_full.json` | full results (per-MTU runs, downgrade matrix, gates, deterministic summary hash) |
| `out/alerts_audit_smoke.jsonl`, `out/alerts_audit_full.jsonl` | one audit entry per refused attempt (240 in full) |
| `out/repro_manifest_e3_<tag>.json` | host + Docker versions, image ID, `alpine:3.22` repo digest, OpenSSL version in image, script hashes, policy hash, artifact hashes |
| `out/e3_compose_<tag>.log` | container-compose log tail |
| `SHA256SUMS_e3.txt` (e3 folder) | SHA-256 of scripts and `out/*` (paths relative to `e3/`) |

`deterministic_summary_sha256` covers counts, gates, variant definitions hash, policy module hash and OpenSSL version — not latencies/sizes/timestamps.

## 7. Running manually

```
# E2 cross-verify + pytest + smoke + full + seal (recommended one-shot)
python exp\q1_e2e_20270102\run_q1_e2_e3_laptop.py --commit-push

# E3 only
python exp\q1_e2e_20270102\e3\run_e3_docker.py --mode smoke
python exp\q1_e2e_20270102\e3\run_e3_docker.py --mode full
```

`full` takes roughly 5–10 minutes on a laptop CPU (3,000 hybrid s_client handshakes + 240 downgrade attempts + build/start overhead). No GPU, no LLM, no internet access beyond the one-time `alpine:3.22` image pull.

## 8. Known limitations / not done in this lightweight build

- Canary 1→5→25→100% ×5 repetitions (also listed in §4.3) is **not** part of this lightweight harness; it remains for the main E3 run.
- PostgreSQL 16 / Dual-Read app / SoftHSM2 / HAProxy-Nginx front are not in this E3 TLS testbed (they belong to E4–E5 / the full stack); the endpoint here is OpenSSL 3.5 `s_server` with the same TLS policy.
- OCSP/CRL is covered via CRL (`-crl_check`); OCSP stapling is not tested.
- Hybrid signature AND is implemented as a hybrid **trust path** (ECDSA P-256 leaf key + ML-DSA-65 CA signature on the certificate), verified by the policy gate's chain inspection; there is no dual-CertificateVerify TLS extension.
- The downgrade variant D07 establishes a classical TLS session at the misconfigured intermediary (the realistic failure) — it is refused by the gate, logged, and counted as `downgraded_tls_sessions_refused_by_gate`; `classical_only_sessions_accepted` remains 0.
