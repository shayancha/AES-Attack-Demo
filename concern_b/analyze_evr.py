#!/usr/bin/env python3
"""Aggregate the hardware EVr runs (concern B): per-run EVr for CacheBlitz vs
PrimeTime across independent eviction sets, with bootstrap 95% CIs, plus
cycle cost and sequence length. Pure stdlib."""
import csv, json, math, os, random, sys, statistics
D = sys.argv[1] if len(sys.argv) > 1 else "evr_data"
man = json.load(open(os.path.join(D, "manifest.json")))
METHODS = {"cb_1.txt": "CacheBlitz", "pt_1.txt": "PrimeTime"}

# collect per-run EVr and pooled per-trial cycles/evictions
per_run = {m: [] for m in METHODS}         # per-run EVr
cycles  = {m: [] for m in METHODS}         # pooled per-trial cycles
lengths = {}
pooled_ev = {m: [0,0] for m in METHODS}    # [evicted, total] pooled
for e in man["entries"]:
    if not e["ok"]: continue
    rc = {m: [0,0] for m in METHODS}
    for ln in open(e["csv"]):
        if ln.startswith("trial") or not ln.strip(): continue
        _, m, sl, ev, _, cyc = ln.strip().split(",")
        rc[m][1] += 1; rc[m][0] += int(ev)
        cycles[m].append(int(cyc)); lengths[m] = int(sl)
        pooled_ev[m][0] += int(ev); pooled_ev[m][1] += 1
    for m in METHODS:
        if rc[m][1]: per_run[m].append(rc[m][0]/rc[m][1])

def boot_ci(vals, B=10000, seed=0):
    r = random.Random(seed); n=len(vals)
    bs = sorted(sum(vals[r.randrange(n)] for _ in range(n))/n for _ in range(B))
    return sum(vals)/n, bs[int(.025*B)], bs[int(.975*B)]

summary = {"n_runs": len(per_run["cb_1.txt"]), "trials_per_run": man["trials"],
           "nlines": man["nlines"], "methods": []}
print(f"Hardware EVr — {summary['n_runs']} independent eviction sets, "
      f"{man['trials']} interleaved trials/run each\n")
print(f"{'method':<12}{'len':>5}{'mean EVr [95% CI]':>26}{'min':>7}{'max':>7}"
      f"{'med cycles':>12}")
for m in ["cb_1.txt", "pt_1.txt"]:
    mean, lo, hi = boot_ci(per_run[m])
    pooled = pooled_ev[m][0]/pooled_ev[m][1]
    medcyc = statistics.median(cycles[m])
    rec = {"method": METHODS[m], "length": lengths[m], "mean_evr": mean,
           "evr_lo": lo, "evr_hi": hi, "pooled_evr": pooled,
           "min_run_evr": min(per_run[m]), "max_run_evr": max(per_run[m]),
           "median_cycles": medcyc, "mean_cycles": statistics.mean(cycles[m]),
           "per_run_evr": per_run[m]}
    summary["methods"].append(rec)
    print(f"{METHODS[m]:<12}{lengths[m]:>5}{mean:>18.3f} [{lo:.3f},{hi:.3f}]"
          f"{min(per_run[m]):>7.3f}{max(per_run[m]):>7.3f}{medcyc:>12.0f}")

cb = summary["methods"][0]; pt = summary["methods"][1]
print(f"\nCacheBlitz is {pt['length']/cb['length']:.1f}x shorter and "
      f"{pt['median_cycles']/cb['median_cycles']:.2f}x fewer cycles; "
      f"EVr {cb['mean_evr']:.3f} vs {pt['mean_evr']:.3f}.")
json.dump(summary, open(os.path.join(D,"evr_summary.json"),"w"), indent=2)
print(f"\nwrote {D}/evr_summary.json")
