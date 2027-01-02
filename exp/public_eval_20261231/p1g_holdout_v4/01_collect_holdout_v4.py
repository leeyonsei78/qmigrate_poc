#!/usr/bin/env python3
"""E4-P1g held-out v4 step 1 — held-out v4 corpus candidate collection and selection.

Pre-registered selection rule: see holdout_v4_protocol.md §2.  This script selects NEW repositories
that do not overlap (repository, owner, file) with the 108 repositories of E4-P1 / E4-P1b / E4-P1c
(60) + E4-P1d held-out (16) + E4-P1e held-out v2 (16) + E4-P1f held-out v3 (16):

  Python (10): gh search repos cryptography language:python stars:>=100 pushed:>=2025-12-31
               --sort stars --order desc --limit 100 -> filters -> top 10 by stars.
  Java   (10): 5-keyword code-search fallback (same as E4-P1c/P1f) -> repository union -> GraphQL
               metadata -> filters (stars >= 200) -> top 10 by stars.

Bias exclusions (pre-registered, keyword-matched over the description, recorded per candidate):
  crypto algorithm/library implementations, bindings, wrappers; test-vector/CTF/writeup/awesome/
  book/course/attack/brute-force collections; specifications, IaC modules, agent skills, crypto
  inventory / migration meta-tools.

Outputs: manifest.json, raw/holdout_v4_*.json
"""
from __future__ import annotations

import json
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
RAW = HERE / "raw"
P1 = HERE.parent / "p1_code"
P1B = HERE.parent / "p1b_rules"
P1C = HERE.parent / "p1c_rules"
CUTOFF = "2025-12-31T00:00:00Z"
P1D = HERE.parent / "p1d_holdout"
P1E_V2 = HERE.parent / "p1e_holdout_v2"
P1F_V3 = HERE.parent / "p1f_holdout_v3"
PER_LANGUAGE = 10
PY_MIN_STARS = 100
JAVA_MIN_STARS = 200
JSON_FIELDS = "fullName,stargazersCount,license,pushedAt,defaultBranch,isArchived,isFork,description,size,url,createdAt,updatedAt"
PY_QUERY = [
    "gh", "search", "repos", "cryptography", "language:python", f"stars:>={PY_MIN_STARS}",
    "pushed:>=2025-12-31", "--sort", "stars", "--order", "desc", "--limit", "100",
    "--json", JSON_FIELDS,
]
JAVA_CODE_QUERIES = [
    "javax.crypto",
    "javax.crypto.Cipher",
    "javax.crypto.spec",
    "javax.crypto.KeyGenerator",
    "javax.crypto.CipherInputStream",
]

BIAS_RULES: list[tuple[str, str, str]] = [
    ("crypto_library_implementation", r"\bcrypto(graphic)? library\b", "cryptographic library/implementation"),
    ("crypto_library_implementation", r"\bcryptographic library\b", "cryptographic library/implementation"),
    ("crypto_library_implementation", r"\blibrary for\b", "library implementation"),
    ("crypto_library_implementation", r"\bpython library\b", "python library implementation"),
    ("crypto_library_implementation", r"\b(implementation|implementations) of\b", "algorithm implementation"),
    ("crypto_library_implementation", r"\bpython implementation\b", "algorithm implementation"),
    ("crypto_library_implementation", r"\bpure[- ]python implementation\b", "algorithm implementation"),
    ("crypto_library_implementation", r"\breference implementation\b", "reference implementation"),
    ("crypto_library_implementation", r"\bbindings? for\b", "binding/wrapper"),
    ("crypto_library_implementation", r"\bwrapper around\b", "binding/wrapper"),
    ("crypto_library_implementation", r"\bprimitives\b", "crypto primitives library"),
    ("crypto_library_implementation", r"\bencryption library\b", "encryption library"),
    ("crypto_library_implementation", r"\belliptic curve\b", "elliptic-curve algorithm implementation"),
    ("crypto_library_implementation", r"\bhash (function|suite)\b", "hash function implementation"),
    ("crypto_library_implementation", r"\bpost-quantum cryptography for\b", "PQC library implementation"),
    ("crypto_library_implementation", r"\bframework for rapid prototyping\b", "crypto framework implementation"),
    ("crypto_library_implementation", r"\bpackage designed to expose\b", "crypto library"),
    ("crypto_library_implementation", r"\bsource code for multiple jdk\b", "standard-library source copy (JDK)"),
    ("crypto_library_implementation", r"\bandroid\.jar\b|android\.jar", "Android framework jar/source dump"),
    ("test_vector_or_collection", r"\bdata[- ]structures[- ]and[- ]algorithms\b", "algorithm exercise collection"),
    ("test_vector_or_collection", r"\bpractice\b", "practice/exercise repository"),
    ("test_vector_or_collection", r"\btutorial\b|_tutorial\b", "tutorial/course repository"),
    ("test_vector_or_collection", r"\bctf\b", "CTF collection"),
    ("test_vector_or_collection", r"\bwrite-?ups?\b", "CTF writeups"),
    ("test_vector_or_collection", r"\btest vectors?\b", "test vectors"),
    ("test_vector_or_collection", r"\bawesome\b", "awesome/curated list"),
    ("test_vector_or_collection", r"\bcurated\b", "awesome/curated list"),
    ("test_vector_or_collection", r"\bbook\b", "book"),
    ("test_vector_or_collection", r"\bcourse\b", "course material"),
    ("test_vector_or_collection", r"\bchallenge", "challenge collection"),
    ("test_vector_or_collection", r"\battack", "attack/brute-force tool"),
    ("test_vector_or_collection", r"\bbrute[- ]?force\b", "attack/brute-force tool"),
    ("test_vector_or_collection", r"\bexploit\b", "attack/brute-force tool"),
    ("test_vector_or_collection", r"\bdenial of service\b", "attack/brute-force tool"),
    ("spec_infra_or_meta_tool", r"\bspecification\b", "specification document"),
    ("spec_infra_or_meta_tool", r"\bterraform\b", "infrastructure-as-code module"),
    ("spec_infra_or_meta_tool", r"\bagent skill\b", "agent skill (meta tool)"),
    ("spec_infra_or_meta_tool", r"\binventory\b", "crypto-inventory meta tool"),
    ("spec_infra_or_meta_tool", r"\bmigration planning\b", "migration meta tool"),
]


# Pre-clone manual bias review (holdout_v3_protocol.md §2.1, same three pre-registered categories as
# the automated BIAS_RULES).  Applied BEFORE any clone or scan, to accepted candidates whose
# description/topics/README/tree clearly match the bias categories even though no keyword rule fired.
# Evidence (description, topics, README excerpt) is recorded in manifest.json["pre_clone_bias_review"].
MANUAL_BIAS_EXCLUSIONS: dict[str, dict[str, str]] = {
    "3441293738/xhs-doc-V9.57.0": {
        "category": "crypto_library_implementation",
        "label": "cryptographic algorithm implementation (reverse-engineered protocol crypto)",
        "evidence": "README: '全栈纯 Python 协议算法实现' — pure-Python reimplementation of XHS Android signing/encryption algorithms (custom white-box AES-SPN, modified MD5, RC4 keystream); topics whitebox-crypto, reverse-engineering; algorithm implementation repository, not an application calling legacy crypto APIs",
    },
    "cher-nov/cryptg": {
        "category": "crypto_library_implementation",
        "label": "bindings/wrapper library",
        "evidence": "README: 'small native extension for Python 3 ... this wrapper library' providing AES-IGE for Telegram (Rust/C backend); topics aes, aes-ige, encryption, module, package",
    },
    "mysto/python-fpe": {
        "category": "crypto_library_implementation",
        "label": "algorithm implementation",
        "evidence": "description: 'FPE - Format Preserving Encryption with FF3 in Python'; tree ff3/ff3.py; topics format-preserving-encryption, nist-specification",
    },
    "daedalus/BreakingECDSAwithLLL": {
        "category": "test_vector_or_collection",
        "label": "attack/brute-force tool",
        "evidence": "description: 'Breaking ECDSA (not so broken) with LLL'; topics lattice-reduction, cve-2024-31497; src/ecdsa_break attack code",
    },
    "IETF-Hackathon/pqc-certificates": {
        "category": "test_vector_or_collection",
        "label": "test data / certificate collection",
        "evidence": "README: 'set of data repositories for X.509 data structures that make use of post-quantum ... algorithms'; tree cmp/, providers/, docs/ — IETF hackathon test certificates, not application code (also 963 MB)",
    },
    "GoobyCorp/Xbox-360-Crypto": {
        "category": "crypto_library_implementation",
        "label": "cryptographic library implementation",
        "evidence": "README: 'XeCrypt.py A library that includes most of the Xbox 360\'s cryptographic library'; 'MemCrypto.py replicates the Xbox 360\'s hardware memory encryption algorithm'",
    },
    "fmerg/pymerkle": {
        "category": "crypto_library_implementation",
        "label": "algorithm implementation",
        "evidence": "description: 'Merkle-tree in Python'; package pymerkle/ with benchmarks/docs; topics merkle, proof, consistency, cryptography",
    },
    "jaschadub/VectorSmuggle": {
        "category": "test_vector_or_collection",
        "label": "attack / red-team research demonstration framework",
        "evidence": "description: 'Research framework that quantifies how steganographic obfuscation of embeddings defeats off-the-shelf statistical detection in RAG pipelines'; topics redteam-tools, hacking, exfiltration, demo, research — offensive demonstration, not application code",
    },
    "pointblank-club/vestigo": {
        "category": "spec_infra_or_meta_tool",
        "label": "crypto-detection research pipeline / dataset generator",
        "evidence": "description: 'end-to-end pipeline for firmware analysis and cryptographic function detection ... feature extraction to produce datasets for binary analysis' — crypto-inventory research meta-tool producing datasets (also 660 MB, > pre-clone API size screen)",
    },
    "ram0verflow/ram0verflow": {
        "category": "test_vector_or_collection",
        "label": "personal profile-README toy demonstration repository",
        "evidence": "description: 'A small Bitcoin-like chain whose canonical ledger is my README'; topics profile-readme, proof-of-work, demo; 3.7 GB (also > pre-clone API size screen)",
    },
    "Crypto-TII/CryptographicEstimators": {
        "category": "spec_infra_or_meta_tool",
        "label": "cryptographic-hardness estimation script collection (research meta tool)",
        "evidence": "description: 'gathers and standardize command line scripts to estimate the difficulty of solving hard mathematical problems related to cryptography' — research/benchmark scripts, not application code calling legacy crypto APIs",
    },
    "I-Love-PETs/i-love-pets.github.io": {
        "category": "test_vector_or_collection",
        "label": "guide/book documentation site",
        "evidence": "description: 'A practical field guide for choosing privacy-enhancing technologies ... decision matrices, worked decisions'; 137 files are docs with 11 site-check helper scripts — documentation/guide, not application code",
    },
    "trailofbits/cryptogrep": {
        "category": "spec_infra_or_meta_tool",
        "label": "crypto-inventory meta tool",
        "evidence": "description: 'Find and audit use of cryptographic APIs in your code base, without building it' — crypto-inventory/audit meta-tool (like the tool being evaluated)",
    },
    "dev-sire/AlgoPython": {
        "category": "test_vector_or_collection",
        "label": "algorithm exercise collection",
        "evidence": "description: 'comprehensive collection of Python code related to data structures, algorithms, and cryptography ... solutions to daily LeetCode problems and various cryptographic implementations' — exercise collection + algorithm implementations",
    },
    "secure-systems-lab/securesystemslib": {
        "category": "crypto_library_implementation",
        "label": "cryptographic routines library",
        "evidence": "description: 'Cryptographic and general-purpose routines for Secure Systems Lab projects at NYU'; package securesystemslib/ — crypto library",
    },
    "Tencent/TencentKona-17": {
        "category": "crypto_library_implementation",
        "label": "standard-library source copy (JDK distribution)",
        "evidence": "description: 'Tencent Kona JDK17 is a ... distribution of the Open Java Development Kit (OpenJDK)'; 1.0 GB — JDK source copy (cf. P1d JDK-source bias exclusion)",
    },
    "openjdk/zgc": {
        "category": "crypto_library_implementation",
        "label": "standard-library source copy (OpenJDK)",
        "evidence": "description: 'The Z Garbage Collector'; topics openjdk, zgc; 854 MB — OpenJDK source repository (JDK source copy)",
    },
    "aws-samples/aws-saas-factory-serverless-workshop": {
        "category": "test_vector_or_collection",
        "label": "workshop / lab tutorial material",
        "evidence": "README: 'AWS SaaS Factory Monolith to Serverless SaaS Workshop'; tree lab1/, lab2/ ... — workshop lab tutorial repository, not production application code",
    },
    # --- held-out v3 pre-clone manual bias review (holdout_v3_protocol.md §2.1, same three categories) ---
    "certbot/josepy": {
        "category": "crypto_library_implementation",
        "label": "JOSE protocol library implementation (wrapper over cryptography)",
        "evidence": "description: 'JOSE protocol implementation in Python using cryptography'; package josepy/ implements JWS/JWK/JWE on top of pyca/cryptography — library implementation/wrapper",
    },
    "drobotun/gostcrypto": {
        "category": "crypto_library_implementation",
        "label": "GOST cryptographic functions library",
        "evidence": "description: 'GOST cryptographic functions' — cryptographic algorithm library implementation",
    },
    "presidio-v/presidio-hardened-crypto-channel": {
        "category": "test_vector_or_collection",
        "label": "course/experiment demo of a crypto channel",
        "evidence": "README: 'Secure cryptographic channel demonstrating ECDH key exchange, AES-256-GCM authenticated encryption, and HMAC integrity. Used in Experiment 1 of PRES-EDU-SEC-101 — Computer Security'; topics cryptography, hardening, secure-channel — course experiment demo, not an application",
    },
    "Santandersecurityresearch/CryptoMon": {
        "category": "spec_infra_or_meta_tool",
        "label": "crypto-inventory monitoring meta-tool",
        "evidence": "README: 'CryptoMon answers one question: what cryptography is actually in use on this network, and what fraction of it would survive a quantum computer' — network cryptography inventory/monitoring tool (a crypto-inventory meta-tool like the tool being evaluated)",
    },
    "chronarchitect/Homomorphic-Image-Encryption": {
        "category": "crypto_library_implementation",
        "label": "Paillier homomorphic cryptosystem implementation",
        "evidence": "description: 'Secure outsourcing of image editing to untrusted cloud environments by implementing Paillier's Homomorphic Cryptosystem' — algorithm implementation",
    },
    "Carleslc/CryptTools": {
        "category": "test_vector_or_collection",
        "label": "encryption/decryption/cracking tool collection",
        "evidence": "description: 'Tools for encryption, decryption and cracking from several cryptographic systems' — crypto tool/attack collection",
    },
    "virgesmith/pico-crypto-key": {
        "category": "crypto_library_implementation",
        "label": "embedded cryptography device firmware (SHA256/AES256/ECDSA)",
        "evidence": "description: 'RasPi Pico Cryptography (SHA256, AES256, ECDSA) Device' — cryptographic implementation for an embedded device",
    },
    "picodotdev/blog-ejemplos": {
        "category": "test_vector_or_collection",
        "label": "blog example code collection",
        "evidence": "description: 'Ejemplos y código de las herramientas que he explicado en el blog' (examples and code of the tools explained in the blog) — example/tutorial code collection",
    },
    "hwsecurity-sdk/hwsecurity": {
        "category": "crypto_library_implementation",
        "label": "hardware-security SDK library",
        "evidence": "description: 'Hardware Security SDK - open source version (GPLv3)' — library/SDK, not application code",
    },
    "harshdhamaniya/android-security-handbook": {
        "category": "test_vector_or_collection",
        "label": "security book / lab collection",
        "evidence": "description: 'Android security and penetration testing, from first principles to senior practitioner. 81 chapters, ~327 labs' — book/lab tutorial collection",
    },
    # Pre-clone review of the substitution pool (next candidates in stars order) — same three categories.
    "kamalx06/TornadoC2": {
        "category": "test_vector_or_collection",
        "label": "C2 attack framework",
        "evidence": "description: 'Pull-based C2 framework with ten native transports ... end-to-end ECDSA-signed tasking' — command-and-control attack framework",
    },
    "LFDT-ProofOfControl/ov-poc-standard": {
        "category": "spec_infra_or_meta_tool",
        "label": "specification / requirement catalogue",
        "evidence": "description: 'The Proof-of-Control Standard (PoC) is a catalogue of verifiable requirements for AI agent systems' — specification document",
    },
    "Quantova/QCore.py": {
        "category": "crypto_library_implementation",
        "label": "client-library binding over a Rust crypto core",
        "evidence": "README: 'The Quantova post quantum client core for Python. It is the Rust core QCore.rs built as a native extension with pyo3 ... this Python binding'; topics client-library, sdk, post-quantum — binding/wrapper library",
    },
    "hadipourh/autoguess": {
        "category": "spec_infra_or_meta_tool",
        "label": "cryptanalysis research tool",
        "evidence": "description: 'An easy-to-use, general and open-source tool to solve the guess-and-determine problem' — cryptography research/analysis tool, not application code",
    },
    "idlesign/srptools": {
        "category": "crypto_library_implementation",
        "label": "SRP protocol implementation library",
        "evidence": "description: 'Tools to implement Secure Remote Password (SRP) authentication' — cryptographic protocol library",
    },
    "aws-samples/samples-for-payment-cryptography-service": {
        "category": "test_vector_or_collection",
        "label": "vendor sample code collection",
        "evidence": "full name aws-samples/samples-for-payment-cryptography-service; owner aws-samples — vendor sample/example code for a payment cryptography service (cf. v2 exclusion of aws-samples workshop)",
    },
    "sigstore/sigstore-a2a": {
        "category": "crypto_library_implementation",
        "label": "signing/verification library and CLI (prototype)",
        "evidence": "README: 'Prototype code - not for production use ... A Python library and CLI tool for signing and verifying A2A AgentCards using Sigstore keyless signing, EC key signing, or X.509 certificate signing' — crypto signing library",
    },
    "EGA-archive/crypt4gh": {
        "category": "crypto_library_implementation",
        "label": "crypt4gh cryptographic tools library",
        "evidence": "description: 'GA4GH cryptographic tools' — library implementing the crypt4gh encryption format",
    },
    "ProofFrog/ProofFrog": {
        "category": "spec_infra_or_meta_tool",
        "label": "cryptographic proof verification tool",
        "evidence": "description: 'A tool for verifying transitions in cryptographic game-hopping proofs' — cryptography research/proof meta-tool",
    },
    "FiloSottile/mldsa-py": {
        "category": "crypto_library_implementation",
        "label": "ML-DSA algorithm implementation",
        "evidence": "description: 'Pure-Python ML-DSA (FIPS 204) signature verification. Python 3.8+, zero dependencies, public domain, single file' — algorithm implementation",
    },
    # --- held-out v4 pre-clone manual bias review (holdout_v4_protocol.md §2.1, same three categories plus the pre-registered duplicate-project-mirror rule) ---
    "Crescent-Ao/FinSec": {
        "category": "spec_infra_or_meta_tool",
        "label": "LLM security training/eval code with a local cryptography code-audit agent",
        "evidence": "README: 'FinSec 面向金融知识问答、安全响应和金融软件中的密码学代码审查…仓库包含训练与评测代码、本地密码学审计组件、多角色 Agent' — LLM training/evaluation code and a crypto-audit agent (research/meta-tool), not an application codebase calling legacy crypto APIs",
    },
    "SkyShannonProver/shannon-prover": {
        "category": "spec_infra_or_meta_tool",
        "label": "EasyCrypt proof-agent research tool",
        "evidence": "README: 'Shannon Prover uses language-model agents to construct machine-checked cryptographic proofs in EasyCrypt'; topics formal-verification, provable-security — cryptographic proof/research meta-tool (cf. v3 exclusion ProofFrog)",
    },
    "x13a/py-minisign": {
        "category": "crypto_library_implementation",
        "label": "Minisign signature system implementation library",
        "evidence": "README: 'A Python implementation of the Minisign signature system' — signature-scheme implementation library",
    },
    "NiobiumInc/niobium-client": {
        "category": "crypto_library_implementation",
        "label": "FHE client and toolchain library (OpenFHE DSL)",
        "evidence": "description: 'Open-source FHE client and toolchain. Build fully homomorphic encryption applications with the nb DSL, instrumented OpenFHE' — crypto/FHE library and toolchain",
    },
    "serengil/cipherface": {
        "category": "crypto_library_implementation",
        "label": "homomorphic-encryption facial recognition framework",
        "evidence": "description: 'A Homomorphic Encryption-Driven Python Framework for Secure Cloud-Based Facial Recognition' — HE algorithm framework/research implementation",
    },
    "gcjordi/quantum_cracking_encryption": {
        "category": "test_vector_or_collection",
        "label": "educational lab on Shor's algorithm / PQC",
        "evidence": "description: 'Provider-neutral educational lab for Shor's algorithm, RSA quantum risk and post-quantum cryptography' — educational course material",
    },
    "merkle-japan/advanced-cryptography-2026": {
        "category": "test_vector_or_collection",
        "label": "cryptography course / weekly exercise repository",
        "evidence": "README: 'Advanced Cryptographyはゼロ知識証明の理論と実装の理解を促す学習プログラム…各週の教材と演習問題を管理' — 145 .py files are weekly exercise templates and per-student submissions",
    },
    "riscv/riscv-high-assurance-cryptography": {
        "category": "crypto_library_implementation",
        "label": "high-assurance cryptography specification/implementation",
        "evidence": "description: 'High Assurance Cryptography'; topics riscv — 44 in-scope Java files; cryptography specification/implementation repository, not application code",
    },
    "santhoshravindran7/portable-agent-memory": {
        "category": "spec_infra_or_meta_tool",
        "label": "agent memory protocol specification + reference SDK",
        "evidence": "README: 'Portable Agent Memory is an open protocol and reference SDK for portable, cryptographically-verified memory transfer across heterogeneous AI agents' — specification/protocol SDK",
    },
    "AdityaBhatt3010/W1seGuy-Walkthrough": {
        "category": "test_vector_or_collection",
        "label": "CTF walkthrough",
        "evidence": "description: 'Walkthrough of W1seGuy room, combining XOR cryptanalysis, CyberChef, and Python brute-forcing' — CTF walkthrough",
    },
    "SEG-UNIBE/BF-CBOM": {
        "category": "spec_infra_or_meta_tool",
        "label": "CBOM generation/comparison meta-tool",
        "evidence": "description: 'BF-CBOM: Your Best Friend for Generating, Understanding, and Comparing Cryptography Bills of Material (CBOMs)' — crypto-inventory meta-tool",
    },
    "adafruit/Adafruit_CircuitPython_ATECC": {
        "category": "crypto_library_implementation",
        "label": "driver library for ATECC crypto co-processor",
        "evidence": "description: 'Driver for Microchip ATECCx08 cryptographic co-processors with secure hardware-based key storage' — crypto hardware driver library",
    },
    "polhenarejos/pycvc": {
        "category": "crypto_library_implementation",
        "label": "Card Verifiable Certificate (CVC) tools library",
        "evidence": "description: 'Card Verifiable Certificates (CVC) tools for Python' — certificate/crypto parsing library",
    },
    "0xReLogic/Chaos": {
        "category": "test_vector_or_collection",
        "label": "quantum simulator educational project",
        "evidence": "description: 'CHAOS Quantum Simulator: ... GPU-accelerated Shor's algorithm, Grover's search' — educational quantum simulator",
    },
    "Helixar-AI/HDP": {
        "category": "spec_infra_or_meta_tool",
        "label": "agent provenance protocol specification + SDK",
        "evidence": "README: 'HDP: Human Delegation Provenance Protocol — A cryptographic chain-of-custody protocol for agentic AI systems' — protocol specification/SDK, not application code",
    },
    "Hugoved/pywv": {
        "category": "test_vector_or_collection",
        "label": "Widevine DRM device-file / key-extraction utility",
        "evidence": "description: 'pywv is a Python tool for parsing and working with Widevine (WVD) device files, PSSH data, and DRM-related cryptographic structures ... license requests, device export/import' — DRM circumvention/key-extraction utility",
    },
    "MrHacker-X/DecodeX": {
        "category": "test_vector_or_collection",
        "label": "password hash cracker (attack tool)",
        "evidence": "description: 'DecodeX: Blazing-fast Hash Cracking for Security Pros!' — attack/brute-force hash cracking tool",
    },
    "acprk/crypto-research-agents": {
        "category": "spec_infra_or_meta_tool",
        "label": "multi-agent cryptography research system",
        "evidence": "description: 'Multi-agent research system for cryptography papers: 12 agents, skills, algorithm library, benchmarking, figures' — research/agent meta-tool",
    },
    "aertsimon90/LeCatchu": {
        "category": "crypto_library_implementation",
        "label": "cryptography engine library",
        "evidence": "description: 'LeCatchu - Powerful and Light-weight Cryptography Engine' — cryptography library implementation",
    },
    "colinxu2020/slhdsa": {
        "category": "crypto_library_implementation",
        "label": "SLH-DSA algorithm implementation",
        "evidence": "description: 'The pure python implement of the slh-dsa algorithm' — post-quantum signature algorithm implementation",
    },
    "denismaggior8/enigma-python": {
        "category": "crypto_library_implementation",
        "label": "Enigma machine emulation library",
        "evidence": "description: 'A simple yet faithful library to emulate different Enigma machines models using Python' — cipher algorithm/device emulation library",
    },
    "qubitac/AC-Scanner": {
        "category": "spec_infra_or_meta_tool",
        "label": "post-quantum TLS/SSH scanner producing CBOM",
        "evidence": "description: 'Open-source TLS & SSH post-quantum cryptography scanner that generates a Cryptographic Bill of Materials (CBOM)' — crypto-inventory meta-tool",
    },
    "sokonalysis/sokonalysis": {
        "category": "test_vector_or_collection",
        "label": "cipher learning toolkit",
        "evidence": "description: 'The Cipher Toolkit Built For All Skill Levels' — educational cipher exercise toolkit",
    },
    "bitdust-io/public": {
        "category": "duplicate_project_mirror",
        "label": "duplicate mirror of bitdust-io/devel (same project, same owner)",
        "evidence": "README identical to bitdust-io/devel ('BitDust is a peer-to-peer online backup utility...'), described as 'official Public Git repository (mirror on GitHub)' vs devel's 'official Development Git repository (mirror on GitHub)'; same owner bitdust-io and default branch master — keep devel only so one codebase is not counted twice",
    },
    # --- held-out v4 Java pre-clone manual bias review ---
    "tencentyun/cos-snippets": {
        "category": "test_vector_or_collection",
        "label": "official documentation code snippets collection",
        "evidence": "README: 'COS 官方文档的代码片段' — vendor documentation code-snippet collection (cf. v3 exclusion aws-samples/samples-for-payment-cryptography-service)",
    },
    "ThalesGroup/CipherTrust_Application_Protection": {
        "category": "test_vector_or_collection",
        "label": "vendor product sample code collection",
        "evidence": "README: 'Public code samples and resources for Thales CipherTrust Application Protection products'; 'This repository will hold ...' — vendor sample/resource collection",
    },
    "openssl-projects/openssl-jostle": {
        "category": "crypto_library_implementation",
        "label": "Java bindings/interface to the OpenSSL library",
        "evidence": "description: 'OpenSSL Jostle - Java Interface to the OpenSSL Library' — native crypto library binding/wrapper",
    },
}

MAX_REPO_API_SIZE_KB = 300 * 1024  # same pre-clone size screen as 02_clone_holdout.py


def api_size_kb(full_name: str, cache: dict) -> int | None:
    if full_name in cache:
        return cache[full_name]
    p = subprocess.run(["gh", "api", f"repos/{full_name}", "--jq", ".size"], capture_output=True, text=True, timeout=60)
    try:
        v = int(p.stdout.strip())
    except Exception:  # noqa: BLE001
        v = None
    cache[full_name] = v
    return v


_DIR_EXCL = {d.lower() for d in [
    "test", "tests", "testing", "selftest", "selftests", "vendor", "third_party",
    "node_modules", "examples", "docs", "generated",
]}
_NAME_EXCL = {
    "java": [re.compile(r"^Test.*\.java$"), re.compile(r".*(Test|Tests|IT)\.java$")],
    "python": [re.compile(r"^test_.*\.py$"), re.compile(r".*_test\.py$"), re.compile(r"^conftest\.py$")],
}


def in_scope_count_from_tree(full_name: str, group: str, cache: dict) -> int | None:
    """Metadata-only estimate of the pre-registered in-scope file count (same selection rule as 03)."""
    if full_name in cache:
        return cache[full_name]
    suffix = ".java" if group == "java" else ".py"
    p = subprocess.run(
        ["gh", "api", f"repos/{full_name}/git/trees/HEAD?recursive=1", "--jq", '.tree[] | select(.type=="blob") | .path'],
        capture_output=True, text=True, timeout=180,
    )
    if p.returncode != 0:
        cache[full_name] = None
        return None
    cnt = 0
    for path in p.stdout.splitlines():
        if not path.endswith(suffix):
            continue
        parts = path.split("/")
        if any(pp.lower() in _DIR_EXCL for pp in parts[:-1]):
            continue
        if any(rx.search(parts[-1]) for rx in _NAME_EXCL[group]):
            continue
        cnt += 1
    cache[full_name] = cnt
    return cnt


def run_json(args: list[str], timeout: int = 180, cache: Path | None = None):
    if cache is not None and cache.exists() and cache.stat().st_size > 0:
        return json.loads(cache.read_text(encoding="utf-8"))
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {' '.join(args)}\n{p.stderr[:500]}")
    return json.loads(p.stdout)


def bias_reasons(description: str | None, full_name: str | None = None) -> list[dict]:
    desc = ((description or "") + " " + (full_name or "")).lower()
    hits = []
    for cat, rx, label in BIAS_RULES:
        if re.search(rx, desc):
            hits.append({"category": cat, "pattern": rx, "label": label})
    return hits


def evaluate_rows(rows: list[dict], used: set[str], used_owners: set[str], *, min_stars: int) -> list[dict]:
    out = []
    for rank, r in enumerate(rows, start=1):
        full = r["fullName"]
        owner = full.split("/", 1)[0]
        lic = r.get("license") or None
        reasons = []
        if lic is None or not lic.get("key"):
            lic = None
            reasons.append("no license (license field empty)")
        if (r.get("pushedAt") or "") < CUTOFF:
            reasons.append(f"pushedAt {r.get('pushedAt')} older than cutoff {CUTOFF}")
        if r.get("isArchived"):
            reasons.append("archived")
        if r.get("isFork"):
            reasons.append("fork")
        if (r.get("stargazersCount") or 0) < min_stars:
            reasons.append(f"stars {r.get('stargazersCount')} < {min_stars}")
        if full in used:
            reasons.append("repository already used in E4-P1/P1b/P1c/P1d-holdout (full_name overlap)")
        elif owner.lower() in used_owners:
            reasons.append(f"owner '{owner}' already present in E4-P1/P1b/P1c/P1d-holdout corpus (owner-level overlap exclusion)")
        bias = bias_reasons(r.get("description"), full)
        if bias:
            reasons.append("bias exclusion: " + "; ".join(sorted({b["label"] for b in bias})))
        out.append({
            "query_group": None, "search_rank": rank, "full_name": full, "url": r.get("url"),
            "owner": owner, "stars": r.get("stargazersCount"),
            "license_key": lic.get("key") if lic else None, "license_name": lic.get("name") if lic else None,
            "pushed_at": r.get("pushedAt"), "default_branch": r.get("defaultBranch"),
            "is_archived": r.get("isArchived"), "is_fork": r.get("isFork"),
            "description": r.get("description"), "bias_matches": bias,
            "decision": "accepted" if not reasons else "rejected", "rejection_reasons": reasons,
        })
    return out


def fetch_java_repo_metadata(repos: list[str]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    todo = list(repos)

    def fetch_batch(batch: list[str]) -> dict[str, dict]:
        parts = []
        for j, full in enumerate(batch):
            owner, name = full.split("/", 1)
            parts.append(
                f'r{j}: repository(owner: "{owner}", name: "{name}") {{ '
                "nameWithOwner stargazerCount pushedAt isArchived isFork url "
                "defaultBranchRef { name } licenseInfo { key name } description }"
            )
        q = "{ " + " ".join(parts) + " }"
        p = subprocess.run(["gh", "api", "graphql", "-f", f"query={q}"], capture_output=True, text=True, timeout=120)
        if p.returncode != 0:
            raise RuntimeError(f"graphql batch failed: {p.stderr[:300]}")
        data = json.loads(p.stdout)["data"]
        res = {}
        for j in range(len(batch)):
            rec = data.get(f"r{j}")
            if rec:
                rec["defaultBranch"] = (rec.get("defaultBranchRef") or {}).get("name")
                rec["fullName"] = rec["nameWithOwner"]
                res[rec["nameWithOwner"]] = rec
        return res

    batches = [todo[i:i + 20] for i in range(0, len(todo), 20)]
    print(f"java metadata: {len(todo)} repos in {len(batches)} graphql batches", flush=True)
    with ThreadPoolExecutor(max_workers=2) as ex:
        futs = [ex.submit(fetch_batch, b) for b in batches]
        for fut in as_completed(futs):
            out.update(fut.result())
    return out


def main() -> None:
    RAW.mkdir(parents=True, exist_ok=True)
    p1_manifest = json.loads((P1 / "manifest.json").read_text(encoding="utf-8"))
    p1b_manifest = json.loads((P1B / "manifest.json").read_text(encoding="utf-8"))
    p1c_manifest = json.loads((P1C / "manifest.json").read_text(encoding="utf-8"))
    p1d_manifest = json.loads((P1D / "manifest.json").read_text(encoding="utf-8"))
    p1e_v2_manifest = json.loads((P1E_V2 / "manifest.json").read_text(encoding="utf-8"))
    p1f_v3_manifest = json.loads((P1F_V3 / "manifest.json").read_text(encoding="utf-8"))
    used_list = sorted(set(
        p1_manifest["selected"]["python"] + p1_manifest["selected"]["java"]
        + p1b_manifest["selected"]["python"] + p1b_manifest["selected"]["java"]
        + p1c_manifest["selected"]["python"] + p1c_manifest["selected"]["java"]
        + p1d_manifest["selected"]["python"] + p1d_manifest["selected"]["java"]
        + p1e_v2_manifest["selected"]["python"] + p1e_v2_manifest["selected"]["java"]
        + p1f_v3_manifest["selected"]["python"] + p1f_v3_manifest["selected"]["java"]
    ))
    assert len(used_list) == 108, f"expected 108 previously used repos, got {len(used_list)}"
    used = set(used_list)
    used_owners = {n.split("/", 1)[0].lower() for n in used_list}
    searched_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    manifest: dict = {
        "experiment": "E4-P1g held-out v4 evaluation corpus",
        "searched_at_utc": searched_at,
        "cutoff_pushed_at": CUTOFF,
        "rule_freeze": {
            "frozen_before_collection": True,
            "branch": "exp/e4-p1g-recall-v4",
            "base_commit": "bd07d5b64860d8e80792134ed6fe53ebb041c841",
            "base_branch": "exp/e4-p1f-fp-recall-v3",
            "scanner_file": "poc/src/scanner.py",
            "scanner_sha256": "463d2bb9aef5994007a01d84da5ef3a3dde62975ff10332614b8ec80d5b2e0bd",
            "scanner_call_flags": {"include_extended_rules": True, "include_p1e_guards": True,
                                   "include_p1f_guards": True, "include_p1g_guards": True},
            "p1e_guards_version": "e4-p1e-v1",
            "p1f_guards_version": "e4-p1f-v1",
            "p1g_version": "e4-p1g-v1",
        },
        "excluded_full_names_108": used_list,
        "excluded_owners_108": sorted(used_owners),
        "excluded_by_eval": {
            "p1_code": 20, "p1b_rules": 20, "p1c_rules": 20, "p1d_holdout": 16, "p1e_holdout_v2": 16,
            "p1f_holdout_v3": 16,
        },
        "queries": {}, "filters": {}, "bias_rules": [
            {"category": c, "pattern": rx, "label": lbl} for c, rx, lbl in BIAS_RULES],
        "candidates": {}, "selected": {}, "substitutions": [], "search_attempts": {},
        "size_caps": {"max_in_scope_files_per_repo": 6000, "max_in_scope_bytes_per_repo": 50 * 1024 * 1024},
        "pre_clone_bias_review": [{"full_name": k, **v} for k, v in sorted(MANUAL_BIAS_EXCLUSIONS.items())],
    }

    # ---------------- Python ----------------
    # Metadata-only caches for the pre-clone size screen (GitHub API size + tree-based in-scope
    # file count; no repository is cloned).  The v2 files fetched earlier the same day are reused.
    size_cache_path = RAW / "holdout_v4_api_sizes.json"
    prev_size_path = P1F_V3 / "raw" / "holdout_v3_api_sizes.json"
    if not size_cache_path.exists() and prev_size_path.exists():
        size_cache_path.write_text(prev_size_path.read_text(encoding="utf-8"), encoding="utf-8")
    size_cache: dict = json.loads(size_cache_path.read_text(encoding="utf-8")) if size_cache_path.exists() else {}
    tree_cache_path = RAW / "holdout_v4_tree_in_scope_counts.json"
    prev_tree_path = P1F_V3 / "raw" / "holdout_v3_tree_in_scope_counts.json"
    if not tree_cache_path.exists() and prev_tree_path.exists():
        tree_cache_path.write_text(prev_tree_path.read_text(encoding="utf-8"), encoding="utf-8")
    tree_cache: dict = json.loads(tree_cache_path.read_text(encoding="utf-8")) if tree_cache_path.exists() else {}
    # Star-floor fallback (pre-registered in holdout_v3_protocol.md §2): start at the P1d floor
    # (>=100), lower in steps of 25 only until >= PER_LANGUAGE accepted unused candidates exist
    # that also pass the pre-clone size screen (API size <= 300 MiB, in-scope files <= 6,000).
    py_floors: list[dict] = []
    pcands_all: list[dict] = []
    seen_py: set[str] = set()
    pacc: list[dict] = []
    pacc_screened: list[dict] = []
    floor = PY_MIN_STARS
    while True:
        # When the --limit 100 window is saturated (100 rows, every row above the floor), the same
        # sorted query is requested with --limit 300 to reach the next candidates (recorded).
        q_limit = 300 if floor <= 50 else 100
        q_args = list(PY_QUERY)
        q_args[q_args.index(f"stars:>={PY_MIN_STARS}")] = f"stars:>={floor}"
        q_args[q_args.index("100")] = str(q_limit)
        fname = f"holdout_v4_search_python_{floor}.json" if q_limit == 100 else f"holdout_v4_search_python_{floor}_l{q_limit}.json"
        rows = run_json(q_args, cache=RAW / fname)
        (RAW / fname).write_text(json.dumps(rows, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        pcands = evaluate_rows(rows, used, used_owners, min_stars=floor)
        new = []
        for c in pcands:
            c["query_group"] = "python"
            c["star_floor"] = floor
            if c["full_name"] in MANUAL_BIAS_EXCLUSIONS and c["decision"] == "accepted":
                mb = MANUAL_BIAS_EXCLUSIONS[c["full_name"]]
                c["decision"] = "rejected"
                c["rejection_reasons"].append("bias exclusion (pre-clone manual review): " + mb["label"])
                c["manual_bias_review"] = mb
            if c["full_name"] not in seen_py:
                seen_py.add(c["full_name"])
                new.append(c)
        pcands_all.extend(new)
        pacc = sorted([c for c in pcands_all if c["decision"] == "accepted"],
                      key=lambda c: (-(c["stars"] or 0), c["full_name"]))
        pacc_screened = []
        for c in pacc:
            sz = api_size_kb(c["full_name"], size_cache)
            c["api_size_kb"] = sz
            c["pre_clone_size_ok"] = (sz is None or sz <= MAX_REPO_API_SIZE_KB)
            est = in_scope_count_from_tree(c["full_name"], "python", tree_cache)
            c["pre_clone_in_scope_files_est"] = est
            c["pre_clone_file_cap_ok"] = (est is not None and est <= 6000)
            if c["pre_clone_size_ok"] and c["pre_clone_file_cap_ok"]:
                pacc_screened.append(c)
        py_floors.append({
            "star_floor": floor, "limit": q_limit, "executed_args": q_args, "raw_file": f"raw/{fname}",
            "returned_rows": len(rows), "new_candidates": len(new),
            "accepted_total_after_floor": len(pacc),
            "accepted_pre_clone_size_ok": sum(1 for c in pacc if c.get("pre_clone_size_ok")),
            "accepted_api_and_file_cap_ok": len(pacc_screened),
        })
        print(f"python floor >={floor} limit={q_limit}: rows={len(rows)} new={len(new)} accepted_total={len(pacc)} screened_ok={len(pacc_screened)}", flush=True)
        if len(pacc_screened) >= PER_LANGUAGE or floor <= 0:
            break
        floor = max(0, floor - 25)
    size_cache_path.write_text(json.dumps(size_cache, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    tree_cache_path.write_text(json.dumps(tree_cache, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    pcands_all.sort(key=lambda c: (-(c["stars"] or 0), c["full_name"]))
    for i, c in enumerate(pcands_all, start=1):
        c["rank_by_stars"] = i
    manifest["queries"]["python_stars_ge"] = {
        "protocol_query": "cryptography language:python stars:>=FLOOR pushed:>=2025-12-31 --sort stars --order desc --limit 100 (license present, not archived/fork)",
        "floors": py_floors,
        "change_record": "same query text as E4-P1d held-out (star floor >=100) executed again against the 92-repo exclusion list; the pre-registered 25-step star-floor fallback lowered the floor only as far as needed to get 8 accepted unused candidates, and where the --limit 100 window was saturated the same sorted query was requested with --limit 300 (recorded before any clone)",
    }
    manifest["candidates"]["python"] = pcands_all
    manifest["selected"]["python"] = [c["full_name"] for c in pacc_screened[:PER_LANGUAGE]]
    manifest["search_attempts"]["python"] = {
        "floors_tried": [f["star_floor"] for f in py_floors],
        "rows": sum(f["returned_rows"] for f in py_floors), "accepted_after_filters": len(pacc),
        "accepted_pre_clone_size_ok": sum(1 for c in pacc if c.get("pre_clone_size_ok")),
        "accepted_api_and_file_cap_ok": len(pacc_screened),
        "bias_excluded_keyword_rules": sum(1 for c in pcands_all if c["bias_matches"] and c["decision"] == "rejected" and all(
            r.startswith("bias exclusion") for r in c["rejection_reasons"])),
        "bias_excluded_manual_review": sum(1 for c in pcands_all if "manual_bias_review" in c),
        "selected_preview": [{"full_name": c["full_name"], "stars": c["stars"], "license": c["license_key"],
                             "api_size_kb": c.get("api_size_kb"), "in_scope_files_est": c.get("pre_clone_in_scope_files_est")}
                            for c in pacc_screened[:PER_LANGUAGE]],
        "next_candidate_if_substitution_needed": [c["full_name"] for c in pacc_screened[PER_LANGUAGE:]],
    }

    # ---------------- Java: code-search fallback ----------------
    union_repos: set[str] = set()
    cs_info = {}
    for q in JAVA_CODE_QUERIES:
        args = ["gh", "search", "code", q, "--language=java", "--limit", "1000", "--json", "repository"]
        fname = "holdout_v4_code_search_" + q.replace(".", "_") + ".json"
        rows_cs = run_json(args, timeout=180, cache=RAW / fname)
        (RAW / fname).write_text(json.dumps(rows_cs, ensure_ascii=False) + "\n", encoding="utf-8")
        repos = set()
        for x in rows_cs:
            r = x.get("repository")
            name = r.get("nameWithOwner") if isinstance(r, dict) else r
            if name:
                repos.add(name)
        union_repos |= repos
        cs_info[q] = {"args": args, "raw_file": f"raw/{fname}", "results": len(rows_cs), "distinct_repos": len(repos)}
        print(f"code search {q!r}: {len(rows_cs)} results, {len(repos)} repos", flush=True)
    manifest["queries"]["java_fallback_code_search"] = cs_info
    manifest["search_attempts"]["java_fallback_code_search"] = {"distinct_repos_union": len(union_repos)}

    meta_path = RAW / "holdout_v4_repo_metadata_java.json"
    if meta_path.exists():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    else:
        # Reuse repository metadata already fetched for the v3 collection
        # (public repository metadata only); fetch only repositories not present in that cache.
        meta = {}
        v3_meta_path = P1F_V3 / "raw" / "holdout_v3_repo_metadata_java.json"
        if v3_meta_path.exists():
            v3_meta = json.loads(v3_meta_path.read_text(encoding="utf-8"))
            meta = {k: v for k, v in v3_meta.items() if k in union_repos}
        missing_meta = sorted(union_repos - set(meta))
        print(f"java metadata: cached {len(meta)}, fetching {len(missing_meta)} new", flush=True)
        if missing_meta:
            meta.update(fetch_java_repo_metadata(missing_meta))
        meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    # normalize GraphQL metadata to the gh-search field names used by evaluate_rows
    jrows = [{
        "fullName": meta[k]["nameWithOwner"], "url": meta[k].get("url"),
        "stargazersCount": meta[k].get("stargazerCount"),
        "license": meta[k].get("licenseInfo") or None,
        "pushedAt": meta[k].get("pushedAt"), "defaultBranch": meta[k].get("defaultBranch"),
        "isArchived": meta[k].get("isArchived"), "isFork": meta[k].get("isFork"),
        "description": meta[k].get("description"),
    } for k in sorted(meta)]
    # Star-floor fallback (pre-registered): Java metadata is already fetched for all code-search
    # repositories, so lowering the floor only re-applies the filter (no new API calls).  Continue
    # lowering until >= PER_LANGUAGE accepted candidates also pass the pre-clone 300 MiB API size
    # screen (metadata only; the 6,000-file / 50 MiB in-scope cap is applied after clone in 02).
    java_floors: list[dict] = []
    jcands = []
    jacc = []
    jpass = []
    jpass2 = []
    floor = JAVA_MIN_STARS
    while True:
        jcands = evaluate_rows(jrows, used, used_owners, min_stars=floor)
        for c in jcands:
            c["query_group"] = "java"
            c["star_floor"] = floor
            if c["full_name"] in MANUAL_BIAS_EXCLUSIONS and c["decision"] == "accepted":
                mb = MANUAL_BIAS_EXCLUSIONS[c["full_name"]]
                c["decision"] = "rejected"
                c["rejection_reasons"].append("bias exclusion (pre-clone manual review): " + mb["label"])
                c["manual_bias_review"] = mb
        jcands.sort(key=lambda c: (-(c["stars"] or 0), c["full_name"]))
        for i, c in enumerate(jcands, start=1):
            c["rank_by_stars"] = i
        jacc = [c for c in jcands if c["decision"] == "accepted"]
        jpass = []
        for c in jacc:
            sz = api_size_kb(c["full_name"], size_cache)
            c["api_size_kb"] = sz
            c["pre_clone_size_ok"] = (sz is None or sz <= MAX_REPO_API_SIZE_KB)
            if c["pre_clone_size_ok"]:
                jpass.append(c)
        jpass2 = []
        for c in jpass:
            est = in_scope_count_from_tree(c["full_name"], "java", tree_cache)
            c["pre_clone_in_scope_files_est"] = est
            c["pre_clone_file_cap_ok"] = (est is not None and est <= 6000)
            if c["pre_clone_file_cap_ok"]:
                jpass2.append(c)
        java_floors.append({"star_floor": floor, "accepted_total_after_floor": len(jacc),
                            "accepted_pre_clone_size_ok": len(jpass), "accepted_api_and_file_cap_ok": len(jpass2)})
        print(f"java floor >={floor}: accepted_total={len(jacc)} api_size_ok={len(jpass)} api_and_filecap_ok={len(jpass2)}", flush=True)
        if len(jpass2) >= PER_LANGUAGE or floor <= 0:
            break
        floor = max(0, floor - 25)
    size_cache_path.write_text(json.dumps(size_cache, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    tree_cache_path.write_text(json.dumps(tree_cache, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    manifest["queries"]["java_stars_floor_fallback"] = {
        "floors": java_floors,
        "change_record": "stars floor 200 (P1d) lowered in pre-registered 25-step increments only as far as needed to get 8 accepted unused candidates that also pass the pre-clone 300 MiB API size screen (recorded before any clone)",
    }
    manifest["candidates"]["java"] = jcands
    manifest["selected"]["java"] = [c["full_name"] for c in jpass2[:PER_LANGUAGE]]
    manifest["search_attempts"]["java"] = {
        "metadata_repos": len(meta), "floors_tried": [f["star_floor"] for f in java_floors],
        "accepted_after_filters": len(jacc),
        "accepted_pre_clone_size_ok": len(jpass),
        "accepted_api_and_file_cap_ok": sum(1 for c in jacc if c.get("pre_clone_file_cap_ok")),
        "bias_excluded_manual_review": sum(1 for c in jcands if "manual_bias_review" in c),
        "selected_preview": [{"full_name": c["full_name"], "stars": c["stars"], "license": c["license_key"],
                             "api_size_kb": c.get("api_size_kb"), "in_scope_files_est": c.get("pre_clone_in_scope_files_est")}
                            for c in jpass2[:PER_LANGUAGE]],
        "next_candidate_if_substitution_needed": [c["full_name"] for c in jpass2[PER_LANGUAGE:]],
    }

    # Pin the default-branch HEAD commit of every selected repository at collection time.
    # The clone script (02_clone_holdout_v3.py, run tomorrow) checks out exactly this SHA.
    # No repository is cloned or scanned by this script.
    pinned: dict[str, dict] = {}
    for g in ("python", "java"):
        for name in manifest["selected"][g]:
            c = next(x for x in manifest["candidates"][g] if x["full_name"] == name)
            br = c.get("default_branch") or "main"
            p_sha = subprocess.run(["gh", "api", f"repos/{name}/commits/{br}", "--jq", ".sha"],
                                   capture_output=True, text=True, timeout=60)
            p_date = subprocess.run(["gh", "api", f"repos/{name}/commits/{br}", "--jq", ".commit.committer.date"],
                                    capture_output=True, text=True, timeout=60)
            pinned[name] = {"default_branch": br, "commit_sha": p_sha.stdout.strip() or None,
                            "commit_date": p_date.stdout.strip() or None}
            print(f"pinned {name} {br} {pinned[name]['commit_sha']} {pinned[name]['commit_date']}", flush=True)
    manifest["pinned_commits"] = pinned
    assert all(v["commit_sha"] and len(v["commit_sha"]) == 40 for v in pinned.values()), "pinned commit SHA missing"

    (HERE / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    for g in ("python", "java"):
        print(f"[{g}] selected {len(manifest['selected'][g])}:")
        for n in manifest["selected"][g]:
            print("  ", n)


if __name__ == "__main__":
    main()
