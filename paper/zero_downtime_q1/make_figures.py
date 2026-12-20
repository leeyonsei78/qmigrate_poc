#!/usr/bin/env python3
"""Build Fig. 1 (state machine) and Fig. 2 (per-phase p95 from the five-run summary)."""
import json
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

plt.rcParams.update({"font.family": "DejaVu Serif", "font.size": 9})


def fig1(out: Path):
    fig, ax = plt.subplots(figsize=(7.2, 2.6), dpi=300)
    ax.set_xlim(0, 10.4)
    ax.set_ylim(0, 3.2)
    ax.axis("off")
    names = [("S0", "Legacy"), ("S1", "Dual-write"), ("S2", "Backfill +\ndual-read verify"),
             ("S3", "Cutover\n(unsealed → sealed)"), ("S4", "Legacy-key\ndestruction")]
    xs = [0.9, 3.0, 5.1, 7.2, 9.4]
    w, h, y = 1.55, 1.0, 1.5
    for (sid, label), x in zip(names, xs):
        fc = "#f2f2f2" if sid != "S4" else "#d9d9d9"
        ax.add_patch(FancyBboxPatch((x - w / 2, y - h / 2), w, h, boxstyle="round,pad=0.04",
                                    fc=fc, ec="black", lw=0.9))
        ax.text(x, y + 0.2, sid, ha="center", va="center", fontweight="bold")
        ax.text(x, y - 0.18, label, ha="center", va="center", fontsize=7.5)
    for i in range(4):
        x0, x1 = xs[i] + w / 2, xs[i + 1] - w / 2
        ax.add_patch(FancyArrowPatch((x0, y + 0.22), (x1, y + 0.22), arrowstyle="-|>",
                                     mutation_scale=10, lw=1.0, color="black"))
    for i in range(3):
        x0, x1 = xs[i + 1] - w / 2, xs[i] + w / 2
        ax.add_patch(FancyArrowPatch((x0, y - 0.25), (x1, y - 0.25), arrowstyle="-|>",
                                     mutation_scale=10, lw=0.9, ls="--", color="black"))
    # seal self-loop on S3
    ax.add_patch(FancyArrowPatch((xs[3] - 0.35, y + h / 2 + 0.02), (xs[3] + 0.35, y + h / 2 + 0.02),
                                 connectionstyle="arc3,rad=-1.2", arrowstyle="-|>",
                                 mutation_scale=9, lw=0.9, color="black"))
    ax.text(xs[3], y + h / 2 + 0.62, "seal σ: commit epoch digest,\nrollback window closes",
            ha="center", va="bottom", fontsize=7.2)
    ax.text(xs[2] + 0.1, 0.35,
            "solid: forward edge (guarded)    dashed: rollback edge (guarded; S3→S2 only while unsealed)    S4: absorbing",
            ha="center", va="center", fontsize=7)
    fig.tight_layout()
    fig.savefig(out, bbox_inches="tight")
    plt.close(fig)


def fig2(summary_path: Path, out: Path):
    m = json.load(open(summary_path))["metrics"]
    keys = [("S0", "e1.s0_p95_ms"), ("S1", "e1.s1_p95_ms"), ("S2\n(backfill)", "e1.s2_p95_ms"),
            ("S3\nunsealed", "e1.s3_unsealed_p95_ms"), ("S3\nsealed", "e1.s3_sealed_p95_ms"),
            ("S4", "e1.s4_p95_ms")]
    med = [m[k]["median"] for _, k in keys]
    lo = [m[k]["median"] - m[k]["q1"] for _, k in keys]
    hi = [m[k]["q3"] - m[k]["median"] for _, k in keys]
    limit = m["e1.h1_limit_s2_p95_ms"]["median"]
    fig, ax = plt.subplots(figsize=(5.6, 2.8), dpi=300)
    xs = range(len(keys))
    ax.bar(xs, med, yerr=[lo, hi], capsize=3, color="#bfbfbf", edgecolor="black", lw=0.7)
    ax.axhline(limit, ls="--", lw=0.9, color="black")
    ax.text(len(keys) - 0.5, limit + 0.15, f"H1 limit, median ({limit} ms)", ha="right", fontsize=7.5)
    ax.set_xticks(list(xs))
    ax.set_xticklabels([k for k, _ in keys])
    ax.set_ylabel("p95 latency (ms)")
    ax.set_ylim(0, limit + 1.5)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(out, bbox_inches="tight")
    plt.close(fig)


if __name__ == "__main__":
    base = Path(sys.argv[1])
    outdir = base / "figures"
    outdir.mkdir(exist_ok=True)
    fig1(outdir / "fig1_state_machine.png")
    fig2(base / "repeats" / "pg_full_5x_summary.json", outdir / "fig2_phase_p95.png")
    print("figures written to", outdir)
