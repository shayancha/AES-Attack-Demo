#!/usr/bin/env python3
"""
Reviewer-1 concern F data collection: AES trace-count sweep + multiple
independent keys + randomized method order (temporal-drift control).

Design:
  * KEYS independent random AES-128 keys (reproducible: master_seed).
  * 3 Prime presets (methods): sweep, cacheblitz, primetime.
  * Per key, the order the 3 methods are run in is RANDOMIZED (and recorded),
    so any slow temporal drift in the machine's cache noise does not
    systematically favor one method (reviewer F: "interleave or randomize
    the ordering of methods to reduce confounding from temporal drift").
  * Each (key, method) run collects BUDGET traces/nibble ONCE; the analysis
    step subsamples prefixes (50..BUDGET) to draw the recovery-vs-traces
    curve for every method at an EQUAL budget per point.
  * Each run uses a unique RNG seed (independent plaintext stream) and
    rebuilds its eviction sets fresh (independent eviction-set construction).

Outputs:
  * <outdir>/k{idx:02d}_{method}.csv      -- raw traces per run
  * <outdir>/manifest.json                -- keys, method orders, seeds,
                                             wall-clock times, return codes
"""
import json, os, random, subprocess, sys, time

OUTDIR   = sys.argv[1] if len(sys.argv) > 1 else "sweep_data"
KEYS     = int(sys.argv[2]) if len(sys.argv) > 2 else 20
BUDGET   = int(sys.argv[3]) if len(sys.argv) > 3 else 8000
MASTER_SEED = int(sys.argv[4]) if len(sys.argv) > 4 else 20241216

BIN = "/AES Attack Demo/aes_attack"
METHODS = ["sweep", "cacheblitz", "primetime"]
MAX_ATTEMPTS = 6   # retries for a run that aborts (transient evset failure)

os.makedirs(OUTDIR, exist_ok=True)
rng = random.Random(MASTER_SEED)

# Reproducible independent keys.
keys = ["".join(f"{rng.randrange(256):02x}" for _ in range(16)) for _ in range(KEYS)]

manifest = {"master_seed": MASTER_SEED, "budget": BUDGET, "methods": METHODS,
            "keys": keys, "runs": []}

t_start = time.time()
for ki in range(KEYS):
    order = METHODS[:]
    rng.shuffle(order)                    # randomize method order for this key
    for mi, method in enumerate(order):
        csv_path = os.path.join(OUTDIR, f"k{ki:02d}_{method}.csv")
        log_path = os.path.join(OUTDIR, f"k{ki:02d}_{method}.log")
        # Unique, reproducible seed for the plaintext stream of this run.
        seed = MASTER_SEED + ki * 1000 + mi * 7 + METHODS.index(method)
        attempt, rc, dt = 0, None, None
        while attempt < MAX_ATTEMPTS:
            attempt += 1
            t0 = time.time()
            with open(log_path, "w") as lg:
                rc = subprocess.run(
                    [BIN, str(BUDGET), csv_path, method, keys[ki], str(seed)],
                    stderr=lg, stdout=subprocess.DEVNULL).returncode
            dt = time.time() - t0
            ok = (rc == 0 and os.path.exists(csv_path) and
                  sum(1 for _ in open(csv_path)) == 16*16*BUDGET + 1)
            if ok:
                break
        rec = {"key_idx": ki, "method": method, "run_order_pos": mi,
               "seed": seed, "attempts": attempt, "rc": rc,
               "seconds": round(dt, 2), "csv": csv_path, "ok": ok}
        manifest["runs"].append(rec)
        print(f"key {ki:02d} [{mi}] {method:11s} "
              f"rc={rc} attempts={attempt} {dt:5.1f}s ok={ok}", flush=True)
    # checkpoint manifest after each key
    with open(os.path.join(OUTDIR, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)

manifest["total_seconds"] = round(time.time() - t_start, 1)
with open(os.path.join(OUTDIR, "manifest.json"), "w") as f:
    json.dump(manifest, f, indent=2)
print(f"\nDONE. {len(manifest['runs'])} runs in {manifest['total_seconds']}s")
print(f"Manifest: {os.path.join(OUTDIR, 'manifest.json')}")
