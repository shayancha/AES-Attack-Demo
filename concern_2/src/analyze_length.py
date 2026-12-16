#!/usr/bin/env python3
"""Concern-2 length-vs-reliability: pool evr_length seed CSVs into EVr-vs-prefix
curves per method, with bootstrap 95% CI over independent seeds (eviction-set
builds), plus the length each method needs to first reach EVr thresholds."""
import csv, glob, json, os, random, statistics as st
from collections import defaultdict

random.seed(0)
D = os.path.dirname(os.path.abspath(__file__))
files = sorted(glob.glob(os.path.join(D, "len_data", "seed*.csv")))
# per (method,len) -> per-seed list of EVr
per = defaultdict(lambda: defaultdict(lambda: [0, 0]))  # [ev, n] keyed by seed idx
for si, f in enumerate(files):
    for r in csv.DictReader(open(f)):
        k = (r["method"], int(r["prefix_len"]))
        per[k][si][0] += int(r["evicted"]); per[k][si][1] += 1

def boot_ci(vals, B=5000):
    n = len(vals)
    bs = sorted(sum(vals[random.randrange(n)] for _ in range(n))/n for _ in range(B))
    return st.mean(vals), bs[int(.025*B)], bs[int(.975*B)]

curve = []
for (m, L), seeds in per.items():
    seed_evr = [ev/n for ev, n in seeds.values() if n]
    mean, lo, hi = boot_ci(seed_evr)
    pooled_ev = sum(ev for ev, n in seeds.values())
    pooled_n = sum(n for ev, n in seeds.values())
    curve.append({"method": m, "prefix_len": L, "n_seeds": len(seed_evr),
                  "n_trials": pooled_n, "evr": mean, "evr_lo": lo, "evr_hi": hi,
                  "pooled_evr": pooled_ev/pooled_n})
curve.sort(key=lambda c: (c["method"], c["prefix_len"]))

def length_to_reach(m, thr):
    pts = sorted((c["prefix_len"], c["evr"]) for c in curve if c["method"] == m)
    for L, e in pts:
        if e >= thr:
            return L
    return None

methods = ["sweep", "cacheblitz", "primetime"]
print("EVr vs prefix length (mean over seeds, 95%% CI, pooled over %d seeds):" % len(files))
for m in methods:
    print(f"\n{m}:")
    for c in curve:
        if c["method"] == m:
            print(f"  L={c['prefix_len']:3d}  EVr={c['evr']:.3f} [{c['evr_lo']:.3f},{c['evr_hi']:.3f}]  (pooled {c['pooled_evr']:.3f}, n={c['n_trials']})")

print("\nLength to first reach EVr threshold:")
print(f"  {'thr':>5} " + "".join(f"{m:>13}" for m in methods))
summary_thr = {}
for thr in [0.50, 0.80, 0.90, 0.95, 0.98, 0.99]:
    row = f"  {thr:>5.2f} "
    summary_thr[thr] = {}
    for m in methods:
        L = length_to_reach(m, thr)
        summary_thr[thr][m] = L
        row += f"{(str(L) if L else 'never'):>13}"
    print(row)

# full-length ceiling per method
print("\nFull-length EVr (max prefix):")
ceil = {}
for m in methods:
    cs = [c for c in curve if c["method"] == m]
    cmax = max(cs, key=lambda c: c["prefix_len"])
    ceil[m] = {"len": cmax["prefix_len"], "evr": cmax["evr"], "lo": cmax["evr_lo"], "hi": cmax["evr_hi"]}
    print(f"  {m:11s}: L={cmax['prefix_len']:3d}  EVr={cmax['evr']:.3f} [{cmax['evr_lo']:.3f},{cmax['evr_hi']:.3f}]")

json.dump({"n_seeds": len(files), "curve": curve, "reach": summary_thr, "ceiling": ceil},
          open(os.path.join(D, "length_curve.json"), "w"), indent=2)
print(f"\nwrote {D}/length_curve.json")
