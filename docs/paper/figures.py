"""Draws the report's figures into docs/paper/fig/ (vector PDF).

    python docs/paper/figures.py

Every number below is copied from a table or sentence of maid-paper.tex, which traces it to its
source file in Appendix A; nothing is computed here but shares of the printed counts. Needs
matplotlib, which maid itself does not.
"""

from __future__ import annotations

import os

import matplotlib

matplotlib.use("pdf")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib import font_manager  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "fig")

B4, B9 = "#257de0", "#f47230"  # 4B, 9B: a pair checked for colour-blind separation
INK, INK2, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
W = 3.35  # one column of the report, in inches

for f in font_manager.findSystemFonts():  # the report's own face, upright weights only
    if os.path.basename(f).lower() in ("lmroman10-regular.otf", "lmroman10-bold.otf", "lmroman10-italic.otf"):
        font_manager.fontManager.addfont(f)
have_lm = any(f.name == "Latin Modern Roman" for f in font_manager.fontManager.ttflist)
plt.rcParams.update({
    "font.family": "Latin Modern Roman" if have_lm else "serif", "font.size": 8, "pdf.fonttype": 3,
    "axes.edgecolor": AXIS, "axes.linewidth": 0.6, "axes.labelcolor": INK2, "text.color": INK,
    "xtick.color": INK2, "ytick.color": INK2, "xtick.labelsize": 7.5, "ytick.labelsize": 7.5,
    "axes.spines.top": False, "axes.spines.right": False, "legend.frameon": False, "legend.fontsize": 7.5,
    "hatch.linewidth": 0.5, "hatch.color": "#ffffff",
})


def save(fig, name):
    os.makedirs(OUT, exist_ok=True)
    fig.savefig(os.path.join(OUT, name + ".pdf"), bbox_inches="tight", pad_inches=0.02,
                metadata={"Author": "", "Creator": "", "Producer": "", "CreationDate": None, "ModDate": None})
    plt.close(fig)


def cited_vs_true():
    """Table 1: citation validity, raw truth, kept truth (with its interval), per model."""
    groups = ["Citations\nvalid", "True,\nall sampled", "True,\nkept by the gate"]
    v4, v9 = [98.1, 70.0, 100 * 39 / 45], [97.3, 89.0, 100 * 64 / 68]
    lab4, lab9 = ["98%", "70%", "87%"], ["97%", "89%", "94%"]
    ci4, ci9 = (75, 97), (87, 100)
    fig, ax = plt.subplots(figsize=(W, 2.25))
    bw = 0.36
    for k, (vals, labs, col, ci, name) in enumerate(((v4, lab4, B4, ci4, "4B"), (v9, lab9, B9, ci9, "9B"))):
        xs = [i + (k - 0.5) * (bw + 0.03) for i in range(3)]
        ax.bar(xs, vals, bw, color=col, label=name, zorder=2)
        ax.plot([xs[2]] * 2, ci, color=INK, lw=0.8, zorder=3)
        for x, v, s in zip(xs, vals, labs):
            top = ci[1] if x == xs[2] else v
            ax.text(x, top + 1.5, s, ha="center", va="bottom", fontsize=7.5)
    ax.set_xticks(range(3), groups)
    ax.set_ylim(0, 112)
    ax.set_yticks([0, 25, 50, 75, 100], ["0", "25", "50", "75", "100%"])
    ax.yaxis.grid(True, color=GRID, lw=0.5, zorder=0)
    ax.tick_params(length=0)
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=2, handlelength=1, columnspacing=1.2,
              borderaxespad=0.1)
    save(fig, "cited-vs-true")


def gate_split():
    """Tables 1 and 3: what the gate did with the true and the false claims of each run."""
    runs = [("combo, 4B", 39, 31, 24, 6), ("combo, 9B", 64, 25, 7, 4),
            ("held-out, 4B", 30, 15, 41, 10), ("held-out, 9B", 46, 20, 25, 18)]
    TRUE, FALSE = "#257de0", "#f47230"
    parts = [("true, kept", TRUE, None, 1.0), ("true, struck", TRUE, "////", 0.45),
             ("false, struck", FALSE, "////", 0.45), ("false, kept", FALSE, None, 1.0)]
    fig, ax = plt.subplots(figsize=(W, 1.95))
    for row, (name, *counts) in enumerate(runs):
        n, left = sum(counts), 0.0
        for c, (_, col, hatch, alpha) in zip(counts, parts):
            w = 100 * c / n
            ax.barh(row, w - 0.6, left=left + 0.3, height=0.62, color=col, alpha=alpha, hatch=hatch,
                    edgecolor="white", linewidth=0, zorder=2)
            if w >= 3.5:
                ax.text(left + w / 2, row, str(c), ha="center", va="center", fontsize=7.5,
                        color="white" if alpha == 1.0 else INK,
                        bbox=None if alpha == 1.0 else dict(boxstyle="round,pad=0.12", fc="white", ec="none", alpha=0.85))
            left += w
    ax.set_yticks(range(len(runs)), [r[0] for r in runs])
    ax.invert_yaxis()
    ax.set_xlim(0, 100)
    ax.set_xticks([0, 25, 50, 75, 100], ["0", "25", "50", "75", "100%"])
    ax.set_xlabel("share of sampled claims (counts in the bars)", fontsize=7.5)
    ax.tick_params(length=0)
    ax.spines["left"].set_visible(False)
    handles = [plt.Rectangle((0, 0), 1, 1, fc=col, alpha=a, hatch=h, ec="white", lw=0) for _, col, h, a in parts]
    ax.legend(handles, [p[0] for p in parts], loc="lower center", bbox_to_anchor=(0.42, 1.0), ncol=4,
              handlelength=1.1, columnspacing=0.9, handletextpad=0.4, borderaxespad=0.1)
    save(fig, "gate-split")


def heldout_drop():
    """Table 3: raw and kept truth on combo and on the held-out programs, with the report's intervals."""
    panels = [("True, all sampled", {"4B": (70.0, None, 100 * 45 / 96, (36, 58)), "9B": (89.0, None, 100 * 66 / 109, (50, 71))}),
              ("True, kept by the gate", {"4B": (100 * 39 / 45, (75, 97), 75.0, (60, 88)),
                                          "9B": (100 * 64 / 68, (87, 100), 100 * 46 / 64, (58, 85))})]
    fig, axes = plt.subplots(1, 2, figsize=(W, 2.2), sharey=True)
    for ax, (title, data) in zip(axes, panels):
        ys: dict[str, float] = {}
        for name, col, dx in (("4B", B4, -0.045), ("9B", B9, 0.045)):
            a, cia, b, cib = data[name]
            xs = [0 + dx, 1 + dx]
            ax.plot(xs, [a, b], color=col, lw=1.6, zorder=2)
            ax.plot(xs, [a, b], "o", color=col, ms=4.5, mec="white", mew=0.8, zorder=3)
            for x, ci in zip(xs, (cia, cib)):
                if ci:
                    ax.plot([x, x], ci, color=col, lw=0.8, alpha=0.75, zorder=1)
            ax.text(xs[0] - 0.09, a, f"{name} {a:.0f}", ha="right", va="center", fontsize=7.5)
            ys[name] = b
        # the right-hand labels are moved apart when the two values are close
        (n1, v1), (n2, v2) = sorted(ys.items(), key=lambda t: -t[1])
        y1, y2 = (v1 + 3.5, v2 - 3.5) if v1 - v2 < 7 else (v1, v2)
        for n, y, v in ((n1, y1, v1), (n2, y2, v2)):
            ax.text(1.13, y, f"{n} {v:.0f}", ha="left", va="center", fontsize=7.5)
        ax.set_title(title, fontsize=8, color=INK, pad=5)
        ax.set_xlim(-0.66, 1.66)
        ax.set_xticks([0, 1], ["combo", "held-out"])
        ax.set_ylim(30, 102)
        ax.yaxis.grid(True, color=GRID, lw=0.5, zorder=0)
        ax.tick_params(length=0)
    axes[0].set_yticks([40, 60, 80, 100], ["40", "60", "80", "100%"])
    axes[1].spines["left"].set_visible(False)
    fig.subplots_adjust(wspace=0.08)
    save(fig, "heldout-drop")


def auroc():
    """Table 2 of the first version, and the probe of section 5.8: how well each score ranks claims."""
    rows = [("Gate and shortness combined", 0.70, 0.63, 0.77, True),
            ("Gate decision (judge and critic)", 0.65, 0.60, 0.70, True),
            ("Shortness (fewer words)", 0.62, 0.53, 0.70, True),
            ("Writer's stated confidence", 0.53, 0.48, 0.58, True),
            ("Hidden-state probe*", 0.68, 0.61, 0.76, False)]
    fig, ax = plt.subplots(figsize=(W, 1.75))
    ax.axvline(0.5, color=INK2, lw=0.7, ls=(0, (3, 2)), zorder=1)
    ax.text(0.5, -0.72, "chance", ha="center", va="bottom", fontsize=7, color=INK2)
    for y, (name, v, lo, hi, same) in enumerate(rows):
        ax.plot([lo, hi], [y, y], color=B4, lw=1.6, solid_capstyle="round", zorder=2)
        ax.plot([v], [y], "o", color=B4 if same else "white", mec=B4, mew=1.2, ms=5, zorder=3)
        ax.text(0.80, y, f"{v:.2f}", ha="left", va="center", fontsize=7.5)
    ax.set_yticks(range(len(rows)), [r[0] for r in rows])
    ax.invert_yaxis()
    ax.set_ylim(len(rows) - 0.5, -0.75)
    ax.set_xlim(0.44, 0.86)
    ax.set_xticks([0.5, 0.6, 0.7, 0.8])
    ax.set_xlabel("AUROC (bar: 95% interval)", fontsize=7.5)
    ax.xaxis.grid(True, color=GRID, lw=0.5, zorder=0)
    ax.tick_params(length=0)
    ax.spines["left"].set_visible(False)
    save(fig, "auroc")


if __name__ == "__main__":
    cited_vs_true()
    gate_split()
    heldout_drop()
    auroc()
    print("wrote", ", ".join(sorted(os.listdir(OUT))))
