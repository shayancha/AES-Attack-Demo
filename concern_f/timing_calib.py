#!/usr/bin/env python3
"""
Per-method wall-clock timing model for the recovery-vs-time axis.

Runs each Prime preset at several trace budgets, measures total wall-clock,
and fits a linear model  t(N) = T_fixed + c * N  (N = traces/nibble), where
T_fixed is threshold calibration + 256 eviction-set builds and c is the
per-(traces/nibble) marginal (dominated by the preset's prime length:
sweep 16, cacheblitz 20, primetime 80 accesses per trace).

Run AFTER the main collection so it does not contend for the cache.
Output: <data>/timing.json
"""
import json, os, subprocess, sys, time

DATA = sys.argv[1] if len(sys.argv) > 1 else "sweep_data"
BIN  = "/AES Attack Demo/aes_attack"
KEY  = "2b7e151628aed2a6abf7158809cf4f3c"
METHODS = ["sweep", "cacheblitz", "primetime"]
NS   = [250, 1000, 4000, 8000]
REPS = 3

def run_timed(method, N, seed):
    out = os.path.join(DATA, "timing_tmp.csv")
    for _ in range(6):
        t0 = time.time()
        rc = subprocess.run([BIN, str(N), out, method, KEY, str(seed)],
                            stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL).returncode
        dt = time.time() - t0
        if rc == 0 and os.path.exists(out) and sum(1 for _ in open(out)) == 16*16*N+1:
            return dt
    return None

samples = {m: [] for m in METHODS}
for m in METHODS:
    for N in NS:
        for r in range(REPS):
            dt = run_timed(m, N, 1000 + r)
            samples[m].append({"N": N, "seconds": dt})
            print(f"{m:11s} N={N:5d} rep{r} dt={dt}", flush=True)

# least-squares fit t = a + b*N per method
def fit(pts):
    xs = [p["N"] for p in pts if p["seconds"] is not None]
    ys = [p["seconds"] for p in pts if p["seconds"] is not None]
    n = len(xs); sx = sum(xs); sy = sum(ys)
    sxx = sum(x*x for x in xs); sxy = sum(x*y for x, y in zip(xs, ys))
    b = (n*sxy - sx*sy) / (n*sxx - sx*sx)
    a = (sy - b*sx) / n
    return {"T_fixed": a, "c_per_N": b}

model = {m: fit(samples[m]) for m in METHODS}
json.dump({"methods": METHODS, "NS": NS, "reps": REPS,
           "samples": samples, "model": model},
          open(os.path.join(DATA, "timing.json"), "w"), indent=2)
if os.path.exists(os.path.join(DATA, "timing_tmp.csv")):
    os.remove(os.path.join(DATA, "timing_tmp.csv"))
print("\nFitted t(N) = T_fixed + c*N :")
for m in METHODS:
    print(f"  {m:11s}: T_fixed={model[m]['T_fixed']:.2f}s  c={model[m]['c_per_N']*1000:.3f} ms/trace-per-nibble")
print(f"Wrote {DATA}/timing.json")
