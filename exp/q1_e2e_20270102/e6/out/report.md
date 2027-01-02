# Q1-E6 Guide-B2 Audit Report

Generated deterministically from committed E3, E4 and E5 artefacts.

| B2 item | Status | Key observation |
|---|---|---|
| Performance | **met** | {"e3_hybrid_accepted": 3000, "e4_rto_p50_ms": 166.883, "e4_rto_p95_ms": 645.193} |
| Interoperability | **met** | {"downgrade_rejected": "240/240", "e4_tls_hybrid": {"established": true, "hybrid_group": true, "openssl_excerpt": "Connecting to 172.22.0.3\nCONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nCiphersuite: TLS_AES_256_GCM_SHA384\nPeer certificate: CN=tls-hybrid\nHash used: SHA256\nSignature type: ecdsa_secp256r1_sha256\nVerification: OK\nNegotiated TLS1.3 group: X25519MLKEM768\nDONE", "returncode": 0}} |
| Fault response | **met** | {"no_plan_refused": 10, "rollback_success": 140, "rpo0": 140, "rto_p95_ms": 645.193, "runs": 140} |
| Operational procedure | **met** | {"audit_chain": true, "soft_hsm2": "pass", "tamper_detect": "1/1"} |
| Legacy data processing | **met** | {"dts2_refuse": "1/1", "rotation_verified": "3/3", "sha256_invariant": 140} |

Guide-C coverage: 24/26 automatic (92.31%), 2 human confirmation.

Deterministic summary SHA-256: `2782e9c3b8e29ce7d09fdf1df8776fcae858fbe25da87279b12430ca74160a27`

## Limitations

- Two Guide-C items require human confirmation and remain pending.
- Performance measurements are single-host Docker measurements; no institutional data are used.
