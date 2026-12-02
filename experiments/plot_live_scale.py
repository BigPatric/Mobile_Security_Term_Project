#!/usr/bin/env python3
"""
experiments/plot_live_scale.py — 圖 1 of the report, from results/l1/live_scale.json
====================================================================================
Plots the per-point medians that l1_live_scale.py recorded: the whole update path
(sync_ms), its bulk-GET part (bulk_ms), and the token cost (cold / warm).

    pip install matplotlib
    python3 experiments/plot_live_scale.py
    # -> docs/final_report/figures/live_scale.svg and live_scale.png
"""
from __future__ import annotations

import argparse
import json
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=os.path.join(ROOT, "results", "l1", "live_scale.json"))
    ap.add_argument("--out", default=os.path.join(ROOT, "docs", "final_report", "figures", "live_scale"))
    a = ap.parse_args()

    pts = sorted(json.load(open(a.data))["points"], key=lambda p: p["n"])
    n = [p["n"] for p in pts]
    med = {k: [p["median"][k] for p in pts] for k in
           ("sync_ms", "bulk_ms", "audit_ms", "token_cold_ms", "token_warm_ms")}
    audits = {p.get("audit_per_cycle") for p in pts}
    audit_txt = f"{audits.pop()} SMF audits" if len(audits) == 1 else "SMF audits"

    plt.rcParams.update({"font.family": "sans-serif", "font.size": 12})
    fig, ax = plt.subplots(figsize=(10.4, 6.07), dpi=200)
    fig.subplots_adjust(left=0.1, right=0.77, top=0.84, bottom=0.13)

    series = [
        ("sync_ms", "sync_ms (solid, ●)", f"{min(med['sync_ms']):.0f}–{max(med['sync_ms']):.0f}, flat",
         dict(ls="-", marker="o", mfc="black", lw=2.4)),
        ("bulk_ms", "bulk_ms (dash-dot, ▲)", f"{min(med['bulk_ms']):.0f}–{max(med['bulk_ms']):.0f}; rest = {audit_txt}",
         dict(ls="-.", marker="^", mfc="black", lw=1.8)),
        ("token_cold_ms", "tok_cold (dashed, ○)", f"{max(med['token_cold_ms']):.1f} max",
         dict(ls="--", marker="o", mfc="white", lw=1.8)),
        ("token_warm_ms", "tok_warm (dotted, ■)", f"≈{max(med['token_warm_ms']):.1f}",
         dict(ls=":", marker="s", mfc="black", lw=1.8)),
    ]
    for key, _, _, style in series:
        ax.plot(n, med[key], color="black", ms=8, mec="black", mew=1.6, clip_on=False, **style)

    top = max(med["sync_ms"]) * 1.25
    ax.set_ylim(0, top)
    ax.set_xlim(min(n) - (max(n) - min(n)) * 0.03, max(n) + (max(n) - min(n)) * 0.03)
    ax.set_xticks(n)
    ax.set_xlabel("registered UEs", labelpad=10)
    ax.set_ylabel("milliseconds / cycle", labelpad=10)
    ax.grid(axis="y", ls=(0, (1, 4)), color="black", lw=0.8)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.tick_params(axis="y", length=0)

    # labels at the right end, nudged apart so the two token lines do not overlap
    ys = [med[k][-1] for k, *_ in series]
    gap = top * 0.08
    for i in range(len(ys) - 2, -1, -1):
        ys[i] = max(ys[i], ys[i + 1] + gap) if ys[i] - ys[i + 1] < gap else ys[i]
    for (key, name, sub, _), y in zip(series, ys):
        ax.annotate(name, xy=(1.02, y), xycoords=("axes fraction", "data"), fontweight="bold",
                    va="center", annotation_clip=False)
        ax.annotate(sub, xy=(1.02, y - top * 0.04), xycoords=("axes fraction", "data"), fontsize=10.5,
                    va="center", annotation_clip=False)

    fig.text(0.1, 0.95, "Live update cost vs. scale — the privacy token is nearly free",
             fontsize=16, fontweight="bold")
    fig.text(0.1, 0.905, "free5GC v4.1.0 + UERANSIM; median of 10 cycles per point", fontsize=12)

    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    for ext in ("svg", "png"):
        fig.savefig(f"{a.out}.{ext}", facecolor="white")
        print(f"-> {os.path.relpath(a.out + '.' + ext, ROOT)}")


if __name__ == "__main__":
    main()
