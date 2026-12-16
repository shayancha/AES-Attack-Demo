#!/usr/bin/env python3
"""Concern E (stealth) figure: (a) CC-Hunter max autocorrelation per preset with
detection threshold; (b) Cyclone events recorded (all zero -> blind to prime+probe
eviction). Palette consistent with concern F."""
import json, sys, os
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
D = sys.argv[1] if len(sys.argv) > 1 else "."
d = json.load(open(os.path.join(D, "stealth.json")))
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
    ax.set_axisbelow(True); ax.grid(axis="x", alpha=0)

fig,(axA,axB)=plt.subplots(1,2,figsize=(10.2,4.0))
xi=np.arange(len(ORD))

# (a) CC-Hunter max autocorrelation + threshold
clean(axA)
m=[d["presets"][p]["cch_max_autocorr_mean"] for p in ORD]
lo=[m[i]-d["presets"][ORD[i]]["cch_ac_lo"] for i in range(len(ORD))]
hi=[d["presets"][ORD[i]]["cch_ac_hi"]-m[i] for i in range(len(ORD))]
axA.bar(xi, m, color=[COL[p] for p in ORD], width=0.62,
        yerr=[lo,hi], capsize=5, error_kw=dict(ecolor=INK2,lw=1.2))
axA.axhline(0.8, color="#d62728", lw=1.4, ls=(0,(5,3)))
axA.text(2.42, 0.815, "CC-Hunter\nthreshold 0.8", fontsize=7.5, color="#d62728", ha="right")
for i,p in enumerate(ORD):
    axA.text(i, m[i]+0.02, f"{m[i]:.3f}", ha="center", fontsize=8, color=INK)
    axA.text(i, 0.06, "detected\n100%", ha="center", fontsize=7.5, color="white", weight="bold")
axA.set_xticks(xi); axA.set_xticklabels([LAB[p] for p in ORD], fontsize=8)
axA.set_ylabel("CC-Hunter max autocorrelation"); axA.set_ylim(0,1.08)
axA.set_title("(a) CC-Hunter — all presets detected", fontsize=9.5, loc="left", color=INK)

# (b) Cyclone events recorded (all zero)
clean(axB)
ev=[d["presets"][p]["cyclone_counters_sum_mean"] for p in ORD]
axB.bar(xi, ev, color=[COL[p] for p in ORD], width=0.62)
axB.set_xticks(xi); axB.set_xticklabels([LAB[p] for p in ORD], fontsize=8)
axB.set_ylabel("Cyclone conflict events recorded"); axB.set_ylim(0,1.0)
axB.set_title("(b) Cyclone — blind to prime+probe eviction", fontsize=9.5, loc="left", color=INK)
axB.text(1.0, 0.5,
         "0 events for every preset.\nCyclone keys on cross-domain cache\n*hits* on a shared line; prime+probe\n"
         "eviction uses separate lines and a\nprobe *miss*, so its signal never fires\n"
         "— a property of the attack class,\nnot a CacheBlitz stealth advantage.",
         ha="center", va="center", fontsize=8, color=INK2,
         bbox=dict(boxstyle="round,pad=0.5", fc="#f7f7f7", ec=BASE))

fig.suptitle("Concern E (stealth) — detectability by the repo's CC-Hunter & Cyclone "
             "detectors (simulator-model), 30 episodes x 30 rounds",
             fontsize=9, color=INK2, y=1.02, x=0.02, ha="left")
fig.tight_layout()
for e in ("pdf","png"): fig.savefig(os.path.join(D,f"stealth.{e}"),bbox_inches="tight")
print("wrote stealth.pdf/.png")
