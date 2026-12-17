#!/usr/bin/env python3
"""Multi-key distinguisher figure. CVD-safe palette: cacheblitz #257de0,
sweep #f47230, primetime #00b894."""
import json, os
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt

D = os.path.dirname(os.path.abspath(__file__))
s = json.load(open(os.path.join(D, "mk_data", "multikey_summary.json")))["summary"]
COLOR = {"cacheblitz": "#257de0", "sweep": "#f47230", "primetime": "#00b894"}
LABEL = {"cacheblitz": "CacheBlitz", "sweep": "Sweep (naive)", "primetime": "PrimeTime"}
ORDER = ["sweep", "primetime", "cacheblitz"]
INK = "#2b2b2b"; GRID = "#e6e6e6"

fig, (a1, a2, a3) = plt.subplots(1, 3, figsize=(13.2, 4.3))
def style(ax):
    for sp in ax.spines.values(): sp.set_color(GRID)
    ax.tick_params(colors=INK, labelsize=9); ax.set_axisbelow(True)
    ax.yaxis.grid(True, color=GRID, lw=.8)

x = range(len(ORDER)); cols = [COLOR[m] for m in ORDER]; labs = [LABEL[m] for m in ORDER]

# (a) overall hit rate, mean +/- std across keys
style(a1)
hr = [s[m]["overall_hr"]["mean"]*100 for m in ORDER]
hrs = [s[m]["overall_hr"]["std"]*100 for m in ORDER]
a1.bar(x, hr, color=cols, yerr=hrs, capsize=6, edgecolor="white",
       error_kw=dict(ecolor="#555", lw=1.4))
for xi, (v, e) in enumerate(zip(hr, hrs)):
    a1.text(xi, v+e+0.4, f"{v:.1f}±{e:.1f}", ha="center", fontsize=9, color=INK)
a1.set_xticks(list(x)); a1.set_xticklabels(labs, fontsize=9)
a1.set_ylabel("Overall hit rate (%)", fontsize=10, color=INK)
a1.set_title("(a) Overall hit rate\n(mean ± SD across 20 keys)", fontsize=10.5, color=INK, loc="left")
a1.set_ylim(80, 102)

# (b) nibbles recovered /16, mean +/- std
style(a2)
nb = [s[m]["nibbles"]["mean"] for m in ORDER]
nbs = [s[m]["nibbles"]["std"] for m in ORDER]
a2.bar(x, nb, color=cols, yerr=nbs, capsize=6, edgecolor="white",
       error_kw=dict(ecolor="#555", lw=1.4))
for xi, (v, e, m) in enumerate(zip(nb, nbs, ORDER)):
    lo = s[m]["nibbles"]["min"]; hi = s[m]["nibbles"]["max"]
    a2.text(xi, v+e+0.25, f"{v:.1f}±{e:.1f} [{lo:.0f}-{hi:.0f}]", ha="center", fontsize=8.0, color=INK)
a2.axhline(16, color="#b0b0b0", ls=":", lw=1); a2.text(0.02, 16.1, "16/16", fontsize=8, color="#777")
a2.set_xticks(list(x)); a2.set_xticklabels(labs, fontsize=9)
a2.set_ylabel("Key nibbles recovered (of 16)", fontsize=10, color=INK)
a2.set_title("(b) Nibble recovery\n(mean ± SD; [min-max] across keys)", fontsize=10.5, color=INK, loc="left")
a2.set_ylim(0, 20)

# (c) correct-vs-incorrect margin (discriminative power) -- bigger = better distinguisher
style(a3)
mg = [s[m]["margin_mean_pp"]["mean"] for m in ORDER]
mgs = [s[m]["margin_mean_pp"]["std"] for m in ORDER]
a3.bar(x, mg, color=cols, yerr=mgs, capsize=6, edgecolor="white",
       error_kw=dict(ecolor="#555", lw=1.4))
for xi, (v, e) in enumerate(zip(mg, mgs)):
    a3.text(xi, v+e+0.1, f"{v:.1f}±{e:.1f}", ha="center", fontsize=9, color=INK)
a3.set_xticks(list(x)); a3.set_xticklabels(labs, fontsize=9)
a3.set_ylabel("Correct − mean-incorrect hit rate (pp)", fontsize=10, color=INK)
a3.set_title("(c) Distinguishing margin\n(correct vs incorrect hypotheses)", fontsize=10.5, color=INK, loc="left")

fig.suptitle("Multi-key distinguisher evaluation · 20 independent keys × 300 traces/nibble × 16 bytes × 16 hypotheses "
             "(1,536,000 measurements/preset) · i7-6700, 16-way LLC",
             fontsize=9.3, color="#555", y=1.01)
fig.tight_layout()
fig.savefig(os.path.join(D, "multikey.png"), dpi=150, bbox_inches="tight")
fig.savefig(os.path.join(D, "multikey.pdf"), bbox_inches="tight")
print("wrote multikey.png / .pdf")
