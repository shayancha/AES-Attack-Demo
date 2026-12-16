#!/usr/bin/env python3
"""
Publication figure for reviewer-1 concern F: AES partial-key recovery vs
trace count and vs wall-clock time, across independent keys, with 95% CIs.

Palette: validated 3-slot categorical (dataviz skill, all-pairs CVD-safe on
white): cacheblitz=blue #257de0, sweep=orange #f47230, primetime=aqua #00b894.
Renders PDF (vector, for LaTeX) + PNG (preview). Uses the py38 conda env's
matplotlib (Agg).
"""
import json, os, sys
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import ScalarFormatter

DATA = sys.argv[1] if len(sys.argv) > 1 else "sweep_data"
res  = json.load(open(os.path.join(DATA, "results.json")))
grid = res["grid"]; methods = res["methods"]; nkeys = res["n_keys"]; budget = res["budget"]
curve = res["curve"]
timing = None
tp = os.path.join(DATA, "timing.json")
if os.path.exists(tp):
    timing = json.load(open(tp))["model"]

COLOR = {"cacheblitz": "#257de0", "sweep": "#f47230", "primetime": "#00b894"}
LABEL = {"cacheblitz": "CacheBlitz", "sweep": "Sweep", "primetime": "PrimeTime (adapted)"}
MARK  = {"cacheblitz": "o", "sweep": "s", "primetime": "^"}
ORDER = ["cacheblitz", "sweep", "primetime"]
INK, INK2 = "#191919", "#666666"
GRIDC, BASE = "#e7e7e7", "#c2c2c2"

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 9,
    "axes.edgecolor": BASE, "axes.linewidth": 0.8,
    "axes.labelcolor": INK, "text.color": INK,
    "xtick.color": INK2, "ytick.color": INK2,
    "xtick.labelsize": 8, "ytick.labelsize": 8,
    "axes.grid": True, "grid.color": GRIDC, "grid.linewidth": 0.6,
    "figure.dpi": 150,
})

def series(method, key):
    xs, ys, lo, hi = [], [], [], []
    for N in grid:
        e = next((c for c in curve if c["method"] == method and c["N"] == N), None)
        if not e: continue
        xs.append(N)
        if key == "partial":
            ys.append(e["mean_nibbles"]); lo.append(e["partial_lo"]*16); hi.append(e["partial_hi"]*16)
        else:
            ys.append(e["full_frac"]*100); lo.append(e["full_lo"]*100); hi.append(e["full_hi"]*100)
    return xs, ys, lo, hi

def style_ax(ax):
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    ax.set_axisbelow(True); ax.grid(axis="x", alpha=0)

npanels = 3 if timing else 2
fig, axes = plt.subplots(1, npanels, figsize=(4.2*npanels, 3.6))

# ---- Panel A: partial-key recovery vs traces/nibble --------------------
ax = axes[0]; style_ax(ax)
for m in ORDER:
    xs, ys, lo, hi = series(m, "partial")
    ax.fill_between(xs, lo, hi, color=COLOR[m], alpha=0.15, linewidth=0)
    ax.plot(xs, ys, color=COLOR[m], lw=2, marker=MARK[m], ms=5,
            mec="white", mew=0.6, label=LABEL[m], clip_on=False)
ax.set_xscale("log")
ax.set_xlabel("Traces per nibble (log scale)")
ax.set_ylabel("Key nibbles recovered  (of 16)")
ax.set_ylim(0, 16.6); ax.set_yticks(range(0, 17, 2))
ax.xaxis.set_major_formatter(ScalarFormatter()); ax.set_xticks([50,100,300,1000,3000,8000])
ax.set_xticklabels(["50","100","300","1k","3k","8k"])
ax.axhline(16, color=BASE, lw=0.8, ls=(0,(4,3)))
ax.text(grid[-1], 16.25, "full 64-bit", ha="right", va="bottom", fontsize=7, color=INK2)
ax.set_title(f"(a) Partial-key recovery vs traces", fontsize=9.5, color=INK, loc="left")

# ---- Panel B: full-key (16/16) success fraction vs traces --------------
ax = axes[1]; style_ax(ax)
for m in ORDER:
    xs, ys, lo, hi = series(m, "full")
    ax.fill_between(xs, lo, hi, color=COLOR[m], alpha=0.15, linewidth=0)
    ax.plot(xs, ys, color=COLOR[m], lw=2, marker=MARK[m], ms=5,
            mec="white", mew=0.6, label=LABEL[m], clip_on=False)
ax.set_xscale("log")
ax.set_xlabel("Traces per nibble (log scale)")
ax.set_ylabel(f"Full-key recovery rate  (% of {nkeys} keys)")
ax.set_ylim(-3, 105)
ax.xaxis.set_major_formatter(ScalarFormatter()); ax.set_xticks([50,100,300,1000,3000,8000])
ax.set_xticklabels(["50","100","300","1k","3k","8k"])
ax.set_title("(b) Full 16/16-nibble recovery vs traces", fontsize=9.5, color=INK, loc="left")
ax.legend(frameon=False, fontsize=8, loc="lower right", handlelength=1.6)

# ---- Panel C: partial-key recovery vs wall-clock time ------------------
if timing:
    ax = axes[2]; style_ax(ax)
    for m in ORDER:
        xs, ys, lo, hi = series(m, "partial")
        tt = [timing[m]["T_fixed"] + timing[m]["c_per_N"]*N for N in xs]
        ax.fill_between(tt, lo, hi, color=COLOR[m], alpha=0.15, linewidth=0)
        ax.plot(tt, ys, color=COLOR[m], lw=2, marker=MARK[m], ms=5,
                mec="white", mew=0.6, label=LABEL[m], clip_on=False)
    ax.set_xlabel("Attack wall-clock time (s)")
    ax.set_ylabel("Key nibbles recovered  (of 16)")
    ax.set_ylim(0, 16.6); ax.set_yticks(range(0, 17, 2))
    ax.set_xlim(2.8, 9.8); ax.set_xticks([3,4,5,6,7,8,9])
    ax.set_title("(c) Partial-key recovery vs wall-clock time", fontsize=9.5, color=INK, loc="left")

fig.suptitle(
    f"AES-128 T-table Prime+Probe key recovery  ·  i7-6700, 16-way LLC  ·  "
    f"{nkeys} independent keys  ·  shaded = 95% CI",
    fontsize=9, color=INK2, y=1.02, x=0.02, ha="left")
fig.tight_layout()
for ext in ("pdf", "png"):
    fig.savefig(os.path.join(DATA, f"aes_trace_sweep.{ext}"), bbox_inches="tight")
print("wrote aes_trace_sweep.pdf / .png to", DATA)
