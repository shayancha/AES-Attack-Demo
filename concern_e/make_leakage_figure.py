#!/usr/bin/env python3
"""Concern E figure (3 panels):
(a) priming vs measurement time: measured t(N) with the setup intercept marked;
(b) leakage efficiency: key bits recovered vs wall-clock time;
(c) why they're equal: per-trace marginal (us) vs prime length (accesses).
Palette consistent with concern F (sweep orange, CacheBlitz blue, PrimeTime aqua)."""
import json, os, sys
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
D = sys.argv[1] if len(sys.argv) > 1 else "."
lk  = json.load(open(os.path.join(D, "leakage.json")))
tim = json.load(open(os.path.join(D, "timing_e.json")))
mdl = tim["model"]; plen = tim["prime_len"]
COL = {"sweep":"#f47230","cacheblitz":"#257de0","primetime":"#00b894"}
LAB = {"sweep":"Sweep (naive)","cacheblitz":"CacheBlitz","primetime":"PrimeTime"}
ORD = ["cacheblitz","sweep","primetime"]
INK,INK2,GRIDC,BASE = "#191919","#666666","#e7e7e7","#c2c2c2"
plt.rcParams.update({"font.family":"DejaVu Sans","font.size":9,
    "axes.edgecolor":BASE,"axes.linewidth":0.8,"axes.labelcolor":INK,"text.color":INK,
    "xtick.color":INK2,"ytick.color":INK2,"xtick.labelsize":8,"ytick.labelsize":8,
    "axes.grid":True,"grid.color":GRIDC,"grid.linewidth":0.6,"figure.dpi":150})
def clean(ax):
    for s in ("top","right"): ax.spines[s].set_visible(False)
    ax.set_axisbelow(True)

fig,(axA,axB,axC)=plt.subplots(1,3,figsize=(13.4,4.1))

# (a) measured t(N): priming (intercept) vs measurement (slope*N)
clean(axA)
for m in ORD:
    pts=[s for s in tim["samples"][m] if s["seconds"] is not None]
    xs=[p["N"] for p in pts]; ys=[p["seconds"] for p in pts]
    axA.scatter(xs,ys,s=20,color=COL[m],zorder=3)
    xr=np.array([0,8000]); axA.plot(xr, mdl[m]["T_setup"]+mdl[m]["c_per_N"]*xr,
            color=COL[m],lw=1.8,label=LAB[m],zorder=2)
# setup band
tsu=np.mean([mdl[m]["T_setup"] for m in ORD])
axA.axhline(tsu,color=INK2,lw=1,ls=(0,(4,4)))
axA.text(200, tsu+0.12, f"priming / setup  ≈ {tsu:.1f}s\n(calibration + eviction-set builds)",
         fontsize=7.5, color=INK2)
axA.annotate("", xy=(8000, tsu), xytext=(8000, mdl["sweep"]["T_setup"]+mdl["sweep"]["c_per_N"]*8000),
             arrowprops=dict(arrowstyle="<->", color=INK2, lw=0.9))
axA.text(7400, (tsu+mdl['sweep']['T_setup']+mdl['sweep']['c_per_N']*8000)/2,
         "measurement\n(slope × traces)", fontsize=7.5, color=INK2, ha="right", va="center")
axA.set_xlabel("Traces per nibble, N"); axA.set_ylabel("Complete attack wall-clock (s)")
axA.set_xlim(0,8300); axA.set_ylim(0,6)
axA.set_title("(a) Priming vs measurement time", fontsize=9.5, loc="left", color=INK)
axA.legend(frameon=False, fontsize=8, loc="upper left")

# (b) leakage efficiency: bits vs wall-clock time
clean(axB)
for m in ORD:
    rows=lk["curves"][m]; xs=[r["seconds"] for r in rows]; ys=[r["bits"] for r in rows]
    axB.plot(xs,ys,color=COL[m],lw=2,marker="o",ms=3.5,label=LAB[m])
axB.axhline(64,color=BASE,lw=1,ls=(0,(4,4)))
axB.text(lk["curves"]["sweep"][0]["seconds"], 64.5, "64 bits (all 16 nibbles)", fontsize=7.5, color=INK2)
axB.set_xlabel("Complete attack wall-clock time (s)")
axB.set_ylabel("Key bits recovered (of 64)")
axB.set_ylim(38,67); axB.set_xlim(left=1.2, right=5.2)
axB.set_title("(b) Leakage efficiency — bits vs time", fontsize=9.5, loc="left", color=INK)
axB.legend(frameon=False, fontsize=8, loc="lower right")
axB.text(1.35, 40, f"all ≈ {lk['peak_rate']['cacheblitz']['bits_per_s']:.0f} bits/s peak",
         fontsize=7.5, color=INK2)

# (c) per-trace marginal vs prime length
clean(axC); axC.grid(axis="x", alpha=0)
xi=np.arange(len(ORD)); marg=[mdl[m]["c_per_N"]*1e6 for m in ORD]
axC.bar(xi, marg, color=[COL[m] for m in ORD], width=0.62)
for i,m in enumerate(ORD):
    axC.text(i, marg[i]+6, f"{marg[i]:.0f} µs", ha="center", fontsize=8, color=INK)
    axC.text(i, 20, f"{plen[m]}\naccesses", ha="center", fontsize=8, color="white", weight="bold")
axC.set_xticks(xi); axC.set_xticklabels([LAB[m] for m in ORD], fontsize=8)
axC.set_ylabel("Marginal time per trace (µs)"); axC.set_ylim(0, max(marg)*1.25)
axC.set_title("(c) Prime length ≠ per-trace cost", fontsize=9.5, loc="left", color=INK)

fig.suptitle("Concern E — leakage efficiency & timing: priming vs measurement separated; "
             "per-trace cost is overhead-dominated, so all presets leak at ~the same bits/s",
             fontsize=9, color=INK2, y=1.02, x=0.02, ha="left")
fig.tight_layout()
for e in ("pdf","png"): fig.savefig(os.path.join(D,f"leakage_efficiency.{e}"),bbox_inches="tight")
print("wrote leakage_efficiency.pdf/.png")
