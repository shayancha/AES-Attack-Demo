#!/usr/bin/env python3
"""
Concern B — matched-objective EVr comparison on real hardware (i7-6700).

Runs evr_compare over R independent eviction-set builds (each a different
seed -> different target line/cache set, freshly constructed eviction set).
Within each run, CacheBlitz (cb_1.txt, 20 accesses) and PrimeTime
(pt_1.txt, 80 accesses) are interleaved trial-by-trial in randomized order,
sharing one calibration + one eviction set (matched conditions, drift
control). Both sequences optimize EVr only.

Per-trial CSV columns: trial,method,seq_len,evicted,final_latency,total_cycles
"""
import json, os, subprocess, sys, time

OUTDIR = sys.argv[1] if len(sys.argv) > 1 else "evr_data"
RUNS   = int(sys.argv[2]) if len(sys.argv) > 2 else 25
TRIALS = int(sys.argv[3]) if len(sys.argv) > 3 else 400
NLINES = int(sys.argv[4]) if len(sys.argv) > 4 else 16   # ps_evset size (LLC_WAYS)
BASE_SEED = 30000

BIN = "/CacheControl/evr_compare"
CB  = "/CacheControl/sequences/cb_1.txt"
PT  = "/CacheControl/sequences/pt_1.txt"
os.makedirs(OUTDIR, exist_ok=True)

manifest = {"runs": RUNS, "trials": TRIALS, "nlines": NLINES, "base_seed": BASE_SEED,
            "cb": CB, "pt": PT, "entries": []}
t0 = time.time()
for i in range(RUNS):
    seed = BASE_SEED + i * 101
    csv = os.path.join(OUTDIR, f"run{i:02d}.csv")
    ok = False; attempts = 0
    while attempts < 5 and not ok:
        attempts += 1
        r = subprocess.run([BIN, CB, PT, str(NLINES), str(TRIALS), csv, str(seed)],
                           stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        ok = (r.returncode == 0 and os.path.exists(csv)
              and sum(1 for _ in open(csv)) == 2*TRIALS + 1)
    # quick per-run EVr
    evc = evp = nc = np_ = 0
    if ok:
        for ln in open(csv):
            if ln.startswith("trial") or not ln.strip(): continue
            _, m, _, ev, _, _ = ln.split(",")
            if "cb" in m: nc += 1; evc += int(ev)
            else:         np_ += 1; evp += int(ev)
    manifest["entries"].append({"run": i, "seed": seed, "csv": csv, "ok": ok,
                                "attempts": attempts,
                                "evr_cb": evc/nc if nc else None,
                                "evr_pt": evp/np_ if np_ else None})
    print(f"run {i:02d} seed {seed} ok={ok} EVr cb={evc/max(nc,1):.3f} pt={evp/max(np_,1):.3f}", flush=True)
    json.dump(manifest, open(os.path.join(OUTDIR, "manifest.json"), "w"), indent=2)

manifest["total_seconds"] = round(time.time()-t0, 1)
json.dump(manifest, open(os.path.join(OUTDIR, "manifest.json"), "w"), indent=2)
print(f"\nDONE {RUNS} runs in {manifest['total_seconds']}s -> {OUTDIR}/manifest.json")
