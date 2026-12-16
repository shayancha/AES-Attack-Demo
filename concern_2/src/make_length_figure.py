#!/usr/bin/env python3
"""Concern-2 length-vs-reliability figure. CVD-safe palette (validated in prior
concerns): cacheblitz #257de0, sweep #f47230, primetime #00b894."""
import json, os
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt

D = os.path.dirname(os.path.abspath(__file__))
dat = json.load(open(os.path.join(D, "length_curve.json")))
curve = dat["curve"]
COLOR = {"cacheblitz": "#257de0", "sweep": "#f47230", "primetime": "#00b894"}
LABEL = {"cacheblitz": "CacheBlitz", "sweep": "Sweep (naive)", "primetime": "PrimeTime"}
MARK = {"cacheblitz": "o", "sweep": "s", "primetime": "^"}
ORDER = ["cacheblitz", "sweep", "primetime"]
INK = "#2b2b2b"; GRID = "#e6e6e6"

def series(m):
    cs = sorted([c for c in curve if c["method"] == m], key=lambda c: c["prefix_len"])
    return ([c["prefix_len"] for c in cs], [c["evr"] for c in cs],
            [c["evr_lo"] for c in cs], [c["evr_hi"] for c in cs])

fig, (ax, ax2) = plt.subplots(1, 2, figsize=(12.4, 4.5), gridspec_kw={"width_ratios": [1.65, 1]})

# ---- Panel (a): EVr vs length -------------------------------------------
for s in ax.spines.values(): s.set_color(GRID)
ax.tick_params(colors=INK, labelsize=9); ax.set_axisbelow(True)
ax.yaxis.grid(True, color=GRID, lw=.8); ax.xaxis.grid(True, color=GRID, lw=.8)
for m in ORDER:
    x, y, lo, hi = series(m)
    ax.fill_between(x, lo, hi, color=COLOR[m], alpha=0.16, lw=0)
    ax.plot(x, y, marker=MARK[m], color=COLOR[m], lw=2, ms=6, label=LABEL[m], mec="white", mew=.8)
# Concern-B measured points overlaid
ax.scatter([20], [0.860], marker="*", s=240, color="#257de0", edgecolor="white", lw=1.2, zorder=6)
ax.scatter([80], [0.976], marker="*", s=240, color="#00b894", edgecolor="white", lw=1.2, zorder=6)
ax.annotate("Concern B\n(independent run)", xy=(80, 0.976), xytext=(60, 0.62),
            fontsize=8, color=INK, ha="center",
            arrowprops=dict(arrowstyle="-", color="#9aa", lw=.8))
ax.axhline(0.84, color="#b0b0b0", ls=":", lw=1)
ax.text(2, 0.855, "CacheBlitz / Sweep ceiling ≈ 0.84", fontsize=8, color="#777")
ax.set_xlabel("Attacker prime length (number of accesses)", fontsize=10, color=INK)
ax.set_ylabel("Eviction rate  EVr  (final victim reload misses)", fontsize=10, color=INK)
ax.set_title("(a) Length vs reliability — EVr of replayed sequence prefixes",
             fontsize=11, color=INK, loc="left")
ax.set_ylim(-0.03, 1.03); ax.set_xlim(0, 83)
ax.legend(frameon=False, fontsize=9.5, loc="center right")

# ---- Panel (b): length to reach EVr threshold ---------------------------
for s in ax2.spines.values(): s.set_color(GRID)
ax2.tick_params(colors=INK, labelsize=9); ax2.set_axisbelow(True)
ax2.xaxis.grid(True, color=GRID, lw=.8)
reach = dat["reach"]
thrs = [0.50, 0.80, 0.90, 0.95]
ypos = range(len(thrs)); bw = 0.26
CAP = 88  # draw "never" as a capped hatched bar past the max length
for i, m in enumerate(ORDER):
    vals = []; hatch = []
    for thr in thrs:
        L = reach[str(thr)][m]
        vals.append(L if L is not None else CAP); hatch.append(L is None)
    offs = [y + (i-1)*bw for y in ypos]
    for yo, v, h in zip(offs, vals, hatch):
        ax2.barh(yo, v, height=bw, color=COLOR[m],
                 hatch="///" if h else None, alpha=0.95 if not h else 0.5,
                 edgecolor="white", lw=.6)
        ax2.text(v+1.5, yo, ("never" if h else str(v)), va="center", fontsize=7.5,
                 color="#777" if h else INK)
ax2.set_yticks(list(ypos)); ax2.set_yticklabels([f"{int(t*100)}%" for t in thrs])
ax2.set_xlabel("Prime length needed (accesses)", fontsize=10, color=INK)
ax2.set_ylabel("EVr threshold", fontsize=10, color=INK)
ax2.set_title("(b) Accesses to reach an EVr target\n(hatched = unreachable; plateaus below)",
              fontsize=11, color=INK, loc="left")
ax2.set_xlim(0, 100); ax2.invert_yaxis()
# legend proxies
from matplotlib.patches import Patch
ax2.legend(handles=[Patch(color=COLOR[m], label=LABEL[m]) for m in ORDER],
           frameon=False, fontsize=8.5, loc="upper right")

fig.suptitle("Reviewer-2 length–reliability: EVr of fixed EVr-optimized sequences, replayed at varying prefix lengths  "
             "·  i7-6700, 16-way inclusive LLC  ·  16 eviction-set builds × 250 trials/length",
             fontsize=9.5, color="#555", y=1.0)
fig.tight_layout(rect=[0, 0, 1, 0.95])
fig.savefig(os.path.join(D, "length_reliability.png"), dpi=150, bbox_inches="tight")
fig.savefig(os.path.join(D, "length_reliability.pdf"), bbox_inches="tight")
print("wrote length_reliability.png / .pdf")
