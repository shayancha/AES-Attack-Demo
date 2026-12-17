#!/usr/bin/env python3
"""Multi-key distinguisher evaluation (reviewer: absence of variability).

For 20 independent random AES-128 keys x 3 prime presets, run the UNCHANGED
attack.c inner procedure (300 trials x 16 key bytes x 16 candidate nibble lines
= 76,800 measurements/key/preset). Each invocation is a fresh process -> fresh
victim/T-table layout, independently constructed eviction sets, and (with a
distinct per-run seed) a fresh randomized plaintext stream. Runs are retried
until the CSV is complete (eviction-set construction occasionally fails).
"""
import json, os, random, subprocess, sys, time

BIN = "/AES Attack Demo/aes_attack"
OUT = sys.argv[1] if len(sys.argv) > 1 else "mk_data"
NKEYS = int(sys.argv[2]) if len(sys.argv) > 2 else 20
TRACES = int(sys.argv[3]) if len(sys.argv) > 3 else 300
MASTER = 20241217
PRESETS = ["sweep", "primetime", "cacheblitz"]
EXPECT_ROWS = 1 + 16 * 16 * TRACES
os.makedirs(OUT, exist_ok=True)

rng = random.Random(MASTER)
keys = ["".join(f"{rng.getrandbits(8):02x}" for _ in range(16)) for _ in range(NKEYS)]

manifest = {"master_seed": MASTER, "n_keys": NKEYS, "traces_per_nibble": TRACES,
            "presets": PRESETS, "expect_rows": EXPECT_ROWS, "keys": keys, "runs": []}
t0 = time.time()
for ki, key in enumerate(keys):
    for pi, preset in enumerate(PRESETS):
        csv = os.path.join(OUT, f"k{ki:02d}_{preset}.csv")
        ok = False; attempts = 0
        while attempts < 8 and not ok:
            attempts += 1
            seed = MASTER + ki * 1009 + pi * 31 + attempts  # distinct plaintext stream
            r = subprocess.run([BIN, str(TRACES), csv, preset, str(seed), key],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            ok = (os.path.exists(csv) and sum(1 for _ in open(csv)) == EXPECT_ROWS)
        manifest["runs"].append({"key_idx": ki, "key": key, "preset": preset,
                                 "csv": csv, "ok": ok, "attempts": attempts})
        print(f"key {ki:02d} {preset:10s} ok={ok} attempts={attempts} "
              f"[{time.time()-t0:6.1f}s]", flush=True)
        json.dump(manifest, open(os.path.join(OUT, "manifest.json"), "w"), indent=2)
manifest["total_seconds"] = round(time.time() - t0, 1)
json.dump(manifest, open(os.path.join(OUT, "manifest.json"), "w"), indent=2)
print(f"\nDONE {NKEYS} keys x {len(PRESETS)} presets in {manifest['total_seconds']}s")
