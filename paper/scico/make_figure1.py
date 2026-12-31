#!/usr/bin/env python3
"""Figure 1 — Q-Migrate offline four-stage pipeline (architecture and artifacts).

Produces paper/scico/figures/Figure1.{png,pdf,svg}.
The diagram content mirrors Section 4 of manuscript_scico.md (stages, modules,
artifacts) and the numbers shown are the reproduction numbers of that paper.
"""
from __future__ import annotations

from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

OUT = Path(__file__).resolve().parent / "figures"
OUT.mkdir(parents=True, exist_ok=True)

C_STAGE = "#dce8f5"
C_STAGE_EDGE = "#2f5d8a"
C_ART = "#ffffff"
C_ART_EDGE = "#7b8794"
C_IN = "#eef1f4"
C_IN_EDGE = "#5a6672"
C_BAND = "#e8f3ea"
C_BAND_EDGE = "#3d7a4a"
C_URL = "#f7efe0"
C_URL_EDGE = "#a4772a"

W, H = 14.0, 7.6
fig = plt.figure(figsize=(W, H), dpi=300)
ax = fig.add_axes([0, 0, 1, 1])
ax.set_xlim(0, 100)
ax.set_ylim(0, 100)
ax.axis("off")


def box(x, y, w, h, text, fc, ec, fs=8.4, bold=False, lw=1.1, ls="-", va="center",
        rounded=1.2, color="#111111", ha="center"):
    p = FancyBboxPatch((x, y), w, h, boxstyle=f"round,pad=0,rounding_size={rounded}",
                       linewidth=lw, edgecolor=ec, facecolor=fc, linestyle=ls, zorder=2)
    ax.add_patch(p)
    ax.text(x + w / 2 if ha == "center" else x + 1.4, y + h / 2, text, ha=ha, va=va,
            fontsize=fs, fontweight="bold" if bold else "normal", color=color, zorder=3,
            linespacing=1.35)
    return p


def arrow(x1, y1, x2, y2, color="#333333", lw=1.5):
    a = FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=11,
                        linewidth=lw, color=color, zorder=4, shrinkA=0, shrinkB=0)
    ax.add_patch(a)


# ---------------------------------------------------------------- title band
ax.text(50, 96.8, "Q-Migrate: an offline four-stage pipeline for post-quantum record migration",
        ha="center", va="center", fontsize=12.5, fontweight="bold", color="#1a2733")

# ---------------------------------------------------------------- input estate
box(1.5, 80.0, 97.0, 12.6, "", C_IN, C_IN_EDGE, lw=1.0)
ax.text(3.2, 90.6, "Air-gapped enterprise estate (input, synthetic fixtures in the evaluation)",
        ha="left", va="center", fontsize=9.0, fontweight="bold", color="#1a2733")
chips = [
    ("Source code\nPython · opt-in Java/Spring · C#/.NET", 3.2, 19.5),
    ("Configuration\nYAML / JSON", 23.4, 14.0),
    ("SQL schema\n+ stored records\n(envelopes, direct fields)", 38.1, 17.0),
    ("PEM certificates\nX.509 key/sig parameters", 55.8, 19.0),
    ("Legacy cryptography\nRSA-2048-OAEP · ECDSA-P256\nAES-128-CBC · SHA-1 · MD5 · TLS", 75.5, 22.6),
]
for label, x, w in chips:
    box(x, 80.9, w, 8.4, label, "#ffffff", C_IN_EDGE, fs=7.1, rounded=0.8, lw=0.9)

# ---------------------------------------------------------------- stage boxes
stage_y, stage_h = 50.5, 20.0
stages = [
    ("Stage 1 — CBOM scanner", "src/scanner.py\n11 deterministic rules (R01–R07 default,\nR08–R11 opt-in Java/C#)", 1.5),
    ("Stage 2 — HNDL-aware\nprioritiser", "src/prioritizer.py\nrisk weight w (retention, sensitivity,\nexposure, Mosca) · WSPT score w / p", 26.0),
    ("Stage 3 — Transformation\nengine", "src/migrator.py · envelope.py · kem.py\nkey_manager.py · signing_migrator.py", 50.5),
    ("Stage 4 — Invariant checks\n& audit report", "src/verifier.py\nplaintext SHA-256 · tamper tests ·\nsize/latency · manifests", 75.0),
]
for title, body, x in stages:
    box(x, stage_y, 23.5, stage_h, "", C_STAGE, C_STAGE_EDGE, lw=1.3)
    ax.text(x + 11.75, stage_y + stage_h - 3.1, title, ha="center", va="center",
            fontsize=9.0, fontweight="bold", color="#173a5c", linespacing=1.25)
    ax.text(x + 11.75, stage_y + 6.6, body, ha="center", va="center",
            fontsize=6.9, color="#22313f", linespacing=1.4)

# arrows stage -> stage (through the artifact boxes above them)
for x in (25.0, 49.5, 74.0):
    arrow(x, stage_y + stage_h / 2, x + 1.0, stage_y + stage_h / 2)

# input estate -> stage 1
arrow(8.0, 80.0, 8.0, stage_y + stage_h)

# ---------------------------------------------------------------- artifacts
art_y, art_h = 32.2, 12.0
artifacts = [
    ("cbom.json", "CycloneDX 1.6 CBOM\n26 components · 35 occurrences\n21 quantum-vulnerable", 1.5),
    ("priority_plan.json", "9 migration units (6 A / 3 B)\nP1 4 · P2 3 · P3 2\n6 in Mosca risk zone", 26.0),
    ("migrated_records.json · keystore.json\nkeystore.audit.jsonl (hash chain)",
     "Mode A: DEK re-wrap, payload bytes identical\nMode B: direct fields re-encrypted\nML-KEM-768 / hybrid X25519+ML-KEM-768\nkey states: active → decrypt_only → retired", 50.5),
    ("audit_report.json\naudit_manifest.sha256", "15/15 SHA-256 · 12/12 tamper\n12/12 payloads identical · 9/9 re-read\nlatency · sizes · key audit chain", 75.0),
]
for name, detail, x in artifacts:
    box(x, art_y, 23.5, art_h, "", C_ART, C_ART_EDGE, lw=1.0, ls="--")
    ax.text(x + 11.75, art_y + art_h - 2.2, name, ha="center", va="center",
            fontsize=7.6, fontweight="bold", color="#1a2733", linespacing=1.2)
    ax.text(x + 11.75, art_y + 4.6, detail, ha="center", va="center",
            fontsize=6.6, color="#33414e", linespacing=1.35)
    # stage emits artifact (down arrow) and next stage consumes it (up arrow)
    arrow(x + 8.5, stage_y, x + 8.5, art_y + art_h)
    if x < 70:
        arrow(x + 15.0, art_y + art_h, x + 15.0, stage_y)

# ---------------------------------------------------------------- assurance band
box(1.5, 16.0, 97.0, 11.4, "", C_BAND, C_BAND_EDGE, lw=1.0)
ax.text(3.2, 24.8, "Offline assurance and evidence (the pipeline aborts on any outbound attempt)",
        ha="left", va="center", fontsize=9.0, fontweight="bold", color="#1f4d2b")
band_boxes = [
    ("Runtime egress guard\nsocket.connect / connect_ex / sendto /\ncreate_connection / getaddrinfo / gethostbyname\n0 attempts in every run", 3.2, 22.0),
    ("Static AST audit\n17 runtime modules × 28 forbidden\nnetwork modules/call patterns · 0 findings\nsingle allowlist: src/offline_guard.py", 26.2, 22.0),
    ("Offline wheelhouse\n9 wheels · 6,851,234 B\nlock file + install script\n(platform-specific)", 49.2, 21.0),
    ("Key custody\nscrypt-sealed master KEK (n=16384, r=8, p=1)\nPKCS#11 / SoftHSM2 sealer, reported fallback\n3 real token tests · zeroize DEKs", 71.2, 25.3),
]
for label, x, w in band_boxes:
    box(x, 16.9, w, 6.8, label, "#ffffff", C_BAND_EDGE, fs=6.5, rounded=0.8, lw=0.8)

# ---------------------------------------------------------------- reproduce row
box(1.5, 1.0, 97.0, 12.6, "", C_URL, C_URL_EDGE, lw=1.0)
ax.text(3.2, 11.6, "Reproducibility package (offline): one command per stage, sealed manifests, no network",
        ha="left", va="center", fontsize=9.0, fontweight="bold", color="#5a3d10")
url_boxes = [
    ("67-test suite\n64 pass + 3 SoftHSM2 token tests skipped\nwithout a token; 67 pass with a local token", 3.2, 22.0),
    ("Seeded 10,000-record batch (seed 20261219)\n3 repeats: 93.393 s median (IQR 0.400 s)\n10,000/10,000 SHA-256 · 0 network attempts", 26.2, 24.7),
    ("Deterministic fixtures + ground truth\ngenerate_fixtures.py · ground_truth.json", 51.9, 21.7),
    ("Sealed artifacts\nSHA-256 manifest 12/12\nrepro manifest 8/8 output hashes", 74.6, 21.9),
]
for label, x, w in url_boxes:
    box(x, 2.0, w, 7.8, label, "#ffffff", C_URL_EDGE, fs=6.6, rounded=0.8, lw=0.8)

# ---------------------------------------------------------------- caption in-figure? no; caption goes in the manuscript.
fig.savefig(OUT / "Figure1.png", dpi=300, facecolor="white")
fig.savefig(OUT / "Figure1.pdf", facecolor="white")
fig.savefig(OUT / "Figure1.svg", facecolor="white")
plt.close(fig)
print("wrote", OUT / "Figure1.png", OUT / "Figure1.pdf", OUT / "Figure1.svg")
