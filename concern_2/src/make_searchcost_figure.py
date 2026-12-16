#!/usr/bin/env python3
"""Concern-2 search-cost figure: what each method spends to FIND its attack
primitive. CacheBlitz = RL training (env steps + wall-clock, from logs);
PrimeTime = Prime+Scope eviction-set construction (candidate probes + wall-clock,
measured). Log scale, because the gap is ~6 orders of magnitude."""
import csv, json, os, statistics as st
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt

D = os.path.dirname(os.path.abspath(__file__))
# PrimeTime search cost (measured)
rows = [r for r in csv.DictReader(open(os.path.join(D, "search_cost_n16.csv"))) if r["ok"] == "1"]
pt_wall = st.mean(float(r["seconds"]) for r in rows)
pt_wall_med = st.median(float(r["seconds"]) for r in rows)
pt_cand = st.mean(float(r["cand_probes"]) for r in rows)

# CacheBlitz search cost (from training logs; canonical 16-addr real-hw run)
cb_wall = 97137.0           # s (27.0 h)
cb_train_steps = 233000
cb_total_env = 573874       # training + eval env interactions

COL = {"cacheblitz": "#257de0", "primetime": "#00b894"}
INK = "#2b2b2b"; GRID = "#e6e6e6"
fig, (axw, axe) = plt.subplots(1, 2, figsize=(11, 4.3))

def style(ax):
    for s in ax.spines.values(): s.set_color(GRID)
    ax.tick_params(colors=INK, labelsize=9); ax.set_axisbelow(True)
    ax.xaxis.grid(True, color=GRID, lw=.8)

# Panel A: wall-clock (log)
style(axw)
names = ["PrimeTime\n(evset search)", "CacheBlitz\n(RL training)"]
vals = [pt_wall, cb_wall]; cols = [COL["primetime"], COL["cacheblitz"]]
bars = axw.barh(names, vals, color=cols, edgecolor="white")
axw.set_xscale("log")
axw.set_xlim(1e-3, 1e6)
lab = [f"{pt_wall*1000:.0f} ms", f"{cb_wall/3600:.1f} h"]
for b, l in zip(bars, lab):
    axw.text(b.get_width()*1.4, b.get_y()+b.get_height()/2, l, va="center", fontsize=10, color=INK)
axw.set_xlabel("Wall-clock to obtain the attack primitive (s, log scale)", fontsize=10, color=INK)
axw.set_title("(a) Search wall-clock — ~10⁶× gap", fontsize=11, color=INK, loc="left")
axw.text(0.98, 0.04, f"ratio ≈ {cb_wall/pt_wall:,.0f}×", transform=axw.transAxes,
         ha="right", fontsize=9, color="#777")

# Panel B: environment / hardware interactions (log)
style(axe)
vals2 = [pt_cand, cb_total_env]
bars2 = axe.barh(names, vals2, color=cols, edgecolor="white")
axe.set_xscale("log"); axe.set_xlim(1e3, 1e7)
lab2 = [f"{pt_cand:,.0f} probes", f"{cb_total_env:,.0f} env steps"]
for b, l in zip(bars2, lab2):
    axe.text(b.get_width()*1.4, b.get_y()+b.get_height()/2, l, va="center", fontsize=9.5, color=INK)
axe.set_xlabel("Interactions with hardware (count, log scale)", fontsize=10, color=INK)
axe.set_title("(b) Hardware/env interactions", fontsize=11, color=INK, loc="left")
axe.text(0.98, 0.04, "comparable count,\nvastly different unit cost", transform=axe.transAxes,
         ha="right", va="bottom", fontsize=8, color="#777")

fig.suptitle("Reviewer-2 search cost: finding the attack primitive  ·  CacheBlitz searches the access SEQUENCE (RL); "
             "PrimeTime searches only the eviction SET (fixed prime pattern)",
             fontsize=9.3, color="#555", y=1.01)
fig.tight_layout()
fig.savefig(os.path.join(D, "search_cost.png"), dpi=150, bbox_inches="tight")
fig.savefig(os.path.join(D, "search_cost.pdf"), bbox_inches="tight")
print("wrote search_cost.png / .pdf")

json.dump({
  "primetime_search": {"wall_s_mean": pt_wall, "wall_s_median": pt_wall_med,
                       "cand_probes_mean": pt_cand, "builds": len(rows),
                       "always_minimal_16": all(r["n_found"] == "16" for r in rows)},
  "cacheblitz_search": {"run": "2026-07-10/real_hardware_16_addrs", "wall_s": cb_wall,
                        "wall_h": cb_wall/3600, "train_env_steps": cb_train_steps,
                        "total_env_interactions": cb_total_env, "epochs": 233,
                        "final_return": 0.7553, "note": "range across real-hw runs 1.8-72.7 h, 21k-782k train steps"},
  "wallclock_ratio": cb_wall/pt_wall
}, open(os.path.join(D, "search_cost_summary.json"), "w"), indent=2)
print("wrote search_cost_summary.json")
