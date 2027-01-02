# Q1-E6 Guide-B2 Audit Report

Generated deterministically from committed E3, E4 and E5 artefacts.

| B2 item | Status | Key observation |
|---|---|---|
| Performance | **met** | {"e3_hybrid_accepted": 3000, "e4_rto_p50_ms": 166.883, "e4_rto_p95_ms": 645.193} |
| Interoperability | **met** | {"downgrade_rejected": "240/240", "e4_tls_hybrid": {"established": true, "hybrid_group": true, "openssl_excerpt": "Connecting to 172.22.0.3\nCONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nCiphersuite: TLS_AES_256_GCM_SHA384\nPeer certificate: CN=tls-hybrid\nHash used: SHA256\nSignature type: ecdsa_secp256r1_sha256\nVerification: OK\nNegotiated TLS1.3 group: X25519MLKEM768\nDONE", "returncode": 0}} |
| Fault response | **met** | {"no_plan_refused": 10, "rollback_success": 140, "rpo0": 140, "rto_p95_ms": 645.193, "runs": 140} |
| Operational procedure | **met** | {"audit_chain": true, "soft_hsm2": "pass", "tamper_detect": "1/1"} |
| Legacy data processing | **met** | {"dts2_refuse": "1/1", "four_step_legacy_processing": [{"evidence": {"commit_sha": "abb24999c68b0bc56cc7160a06eccca2cf82e2f7", "raw_file_sha256": {"e4_results": "a62762b389634fad7e450e585467b3f2bdd2528f535c176403ddd32e7553d15a", "e5_key_state_machine": "bbba8cbcf94cc930954aab7ecb52faae2026682222941abad5cd5dea6a2c0add"}}, "status": "met", "step": "decrypt_read_legacy"}, {"evidence": {"commit_sha": "abb24999c68b0bc56cc7160a06eccca2cf82e2f7", "raw_file_sha256": {"e4_results": "a62762b389634fad7e450e585467b3f2bdd2528f535c176403ddd32e7553d15a", "e5_results": "3f6d9f1be31fca52c43047ff7b42a0030f7c85c5be4ece3828358d356a830cb5"}}, "status": "met", "step": "re_encrypt"}, {"evidence": {"commit_sha": "abb24999c68b0bc56cc7160a06eccca2cf82e2f7", "raw_file_sha256": {"e4_fault_matrix": "a62762b389634fad7e450e585467b3f2bdd2528f535c176403ddd32e7553d15a", "e4_results": "a62762b389634fad7e450e585467b3f2bdd2528f535c176403ddd32e7553d15a"}}, "status": "met", "step": "sha256_hash_match_verification"}, {"evidence": {"commit_sha": "abb24999c68b0bc56cc7160a06eccca2cf82e2f7", "raw_file_sha256": {"e5_key_state_machine": "bbba8cbcf94cc930954aab7ecb52faae2026682222941abad5cd5dea6a2c0add", "e5_results": "3f6d9f1be31fca52c43047ff7b42a0030f7c85c5be4ece3828358d356a830cb5"}}, "status": "met", "step": "follow_up_dts2_and_retention"}], "rotation_verified": "3/3", "sha256_invariant": 140} |

Guide-C coverage: 24/26 automatic (92.31%), 2 human confirmation.

Deterministic summary SHA-256: `907e7bdc9d58cf128996bbdef8a2140b9c26c413d3fc4ce0d048ffde032ea9ca`

## Limitations

- Two Guide-C items require human confirmation and remain pending.
- Performance measurements are single-host Docker measurements; no institutional data are used.
