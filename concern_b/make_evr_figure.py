#!/usr/bin/env python3
"""Concern-B figure: matched-objective (EVr) comparison, CacheBlitz vs PrimeTime,
hardware + simulation. Palette consistent with concern F (CacheBlitz blue,
PrimeTime aqua). Renders PDF+PNG via py38 matplotlib."""
import json, os, sys, random
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt

D = sys.argv[1] if len(sys.argv) > 1 else "."
hw  = json.load(open(os.path.join(D, "evr_summary.json")))
sim = json.load(open(os.path.join(D, "sim_evr.json")))
cb = next(m for m in hw["methods"] if m["method"]=="CacheBlitz")
pt = next(m for m in hw["methods"] if m["method"]=="PrimeTime")

CB_C, PT_C = "#257de0", "#00b894"
INK, INK2, GRIDC, BASE = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
plt.rcParams.update({"font.family":"DejaVu Sans","font.size":9,
    "axes.edgecolor":BASE,"axes.linewidth":0.8,"axes.labelcolor":INK,"text.color":INK,
    "xtick.color":INK2,"ytick.color":INK2,"xtick.labelsize":8,"ytick.labelsize":8,
    "axes.grid":True,"grid.color":GRIDC,"grid.linewidth":0.6,"figure.dpi":150})
def clean(ax):
    for s in ("top","right"): ax.spines[s].set_visible(False)
    ax.set_axisbelow(True); ax.grid(axis="x", alpha=0)

fig, (axA, axB, axC) = plt.subplots(1, 3, figsize=(13.2, 3.9))

# ---- (a) hardware EVr: per-run strip + mean ± 95% CI ----
clean(axA)
rng = random.Random(0)
for x, m, c in ((0, cb, CB_C), (1, pt, PT_C)):
    pts = m["per_run_evr"]
    xs = [x + (rng.random()-0.5)*0.22 for _ in pts]
    axA.scatter(xs, pts, s=16, color=c, alpha=0.35, edgecolor="none", zorder=2)
    axA.errorbar(x, m["mean_evr"], yerr=[[m["mean_evr"]-m["evr_lo"]],[m["evr_hi"]-m["mean_evr"]]],
                 fmt="o", color=c, ms=9, mec="white", mew=1.2, capsize=5, lw=2, zorder=3)
    axA.text(x, 0.02, f"{m['length']-2} accesses\n~{m['median_cycles']:.0f} cyc",
             ha="center", va="bottom", fontsize=7.5, color=INK2)
axA.set_xticks([0,1]); axA.set_xticklabels(["CacheBlitz","PrimeTime\n(Prime+Probe)"])
axA.set_xlim(-0.5,1.5); axA.set_ylim(0.0,1.03)
axA.set_ylabel("Eviction rate  EVr"); axA.set_title("(a) Hardware EVr — i7-6700 (25 eviction sets)",
    fontsize=9.5, color=INK, loc="left")

# ---- (b) sim prefix curve (BRRIP-16way): EVr vs #accesses ----
clean(axB)
r = next(x for x in sim["results"] if x["policy"]=="BRRIP" and x["ways"]==16)
for key, c, lab, mk in (("prefix_cb",CB_C,"CacheBlitz","o"),("prefix_pt",PT_C,"PrimeTime","^")):
    ks=[e["k"] for e in r[key]]; ev=[e["evr"] for e in r[key]]
    axB.plot(ks, ev, color=c, lw=2, label=lab)
mcb, mpt = r["min_accesses_full_cb"], r["min_accesses_full_pt"]
axB.axvline(mcb, color=CB_C, ls=(0,(3,3)), lw=1); axB.axvline(mpt, color=PT_C, ls=(0,(3,3)), lw=1)
axB.annotate(f"{mcb}", (mcb,0.04), color=CB_C, fontsize=8, ha="center")
axB.annotate(f"{mpt}", (mpt,0.04), color=PT_C, fontsize=8, ha="center")
axB.set_xlabel("Attacker accesses (sequence prefix)"); axB.set_ylabel("Eviction rate  EVr")
axB.set_ylim(0,1.03); axB.set_xlim(0,82)
axB.set_title("(b) Simulation EVr vs length — BRRIP 16-way", fontsize=9.5, color=INK, loc="left")
axB.legend(frameon=False, fontsize=8, loc="lower right")

# ---- (c) sim min-accesses to full eviction, 4 configs ----
clean(axC)
cfgs=[f"{x['policy']}\n{x['ways']}-way" for x in sim["results"]]
cbv=[x["min_accesses_full_cb"] for x in sim["results"]]
ptv=[x["min_accesses_full_pt"] for x in sim["results"]]
import numpy as np
xi=np.arange(len(cfgs)); w=0.38
axC.bar(xi-w/2, cbv, w, color=CB_C, label="CacheBlitz")
axC.bar(xi+w/2, ptv, w, color=PT_C, label="PrimeTime")
for i,(a,b) in enumerate(zip(cbv,ptv)):
    axC.text(i-w/2,a+0.5,str(a),ha="center",fontsize=8,color=INK)
    axC.text(i+w/2,b+0.5,str(b),ha="center",fontsize=8,color=INK)
axC.set_xticks(xi); axC.set_xticklabels(cfgs, fontsize=7.5)
axC.set_ylabel("Accesses to reach EVr = 1.0"); axC.set_ylim(0,42)
axC.set_title("(c) Simulation — accesses to full eviction", fontsize=9.5, color=INK, loc="left")
axC.legend(frameon=False, fontsize=8, loc="upper left")

fig.suptitle("Matched-objective eviction comparison (EVr only): CacheBlitz vs Prime+Probe PrimeTime",
             fontsize=9, color=INK2, y=1.02, x=0.02, ha="left")
fig.tight_layout()
for ext in ("pdf","png"): fig.savefig(os.path.join(D,f"evr_compare.{ext}"), bbox_inches="tight")
print("wrote evr_compare.pdf/.png")
