#!/usr/bin/env python3
"""Concern E — per-method wall-clock timing regression.

Measures complete attack wall-clock at several trace budgets, several reps,
with method order randomized per (N,rep) block to control temporal drift, and
fits  t(N) = T_setup + c * N  per method by least squares.
  T_setup  = one-time cost: threshold calibration + 256 eviction-set builds
             (the "priming"/setup phase; shared harness, so ~equal across methods)
  c        = marginal wall-clock per (trace/nibble), dominated by the preset's
             prime length (sweep 16, cacheblitz 20, primetime 80 accesses/trace).
Output: concern_e/timing_e.json
"""
import json, os, random, subprocess, sys, time

DATA = sys.argv[1] if len(sys.argv) > 1 else "concern_e"
BIN  = "/AES Attack Demo/aes_attack"
KEY  = "2b7e151628aed2a6abf7158809cf4f3c"
METHODS = ["sweep", "cacheblitz", "primetime"]
NS   = [100, 300, 600, 1500, 4000, 8000]
KREP = 5     # timings per (method,N); keep the MIN (least-contended best case)
rng  = random.Random(7)

def one_timed(method, N, seed):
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
for N in NS:
    reps = {m: [] for m in METHODS}
    for k in range(KREP):
        order = METHODS[:]; rng.shuffle(order)       # randomize method order each pass
        for m in order:
            dt = one_timed(m, N, 2000 + k)
            if dt is not None: reps[m].append(dt)
    for m in METHODS:
        tmin = min(reps[m]) if reps[m] else None
        samples[m].append({"N": N, "seconds": tmin, "all": reps[m]})
        print(f"N={N:5d} {m:11s} min={tmin}  all={[round(x,2) for x in reps[m]]}", flush=True)

def fit(pts):
    xs = [p["N"] for p in pts if p["seconds"] is not None]
    ys = [p["seconds"] for p in pts if p["seconds"] is not None]
    n = len(xs); sx = sum(xs); sy = sum(ys)
    sxx = sum(x*x for x in xs); sxy = sum(x*y for x, y in zip(xs, ys))
    b = (n*sxy - sx*sy) / (n*sxx - sx*sx)
    a = (sy - b*sx) / n
    # R^2
    ybar = sy/n; ss_tot = sum((y-ybar)**2 for y in ys)
    ss_res = sum((y-(a+b*x))**2 for x,y in zip(xs,ys))
    return {"T_setup": a, "c_per_N": b, "r2": (1-ss_res/ss_tot) if ss_tot else 1.0}

model = {m: fit(samples[m]) for m in METHODS}
json.dump({"methods": METHODS, "NS": NS, "krep": KREP, "stat": "min-of-k",
           "prime_len": {"sweep": 16, "cacheblitz": 20, "primetime": 80},
           "samples": samples, "model": model},
          open(os.path.join(DATA, "timing_e.json"), "w"), indent=2)
tmp = os.path.join(DATA, "timing_tmp.csv")
if os.path.exists(tmp): os.remove(tmp)
print("\nFitted t(N) = T_setup + c*N :")
for m in METHODS:
    md = model[m]
    print(f"  {m:11s}: T_setup={md['T_setup']:.2f}s  "
          f"c={md['c_per_N']*1e6:.2f} us/trace-per-nibble  R2={md['r2']:.3f}")
