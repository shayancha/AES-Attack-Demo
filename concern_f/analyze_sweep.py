#!/usr/bin/env python3
"""
Analyze the trace-count sweep (reviewer-1 concern F). Pure stdlib (no numpy).

For every run CSV (one per key x method) we subsample nested prefixes of
N traces/nibble (N in GRID) and score partial-key recovery with the same
classical known-plaintext distinguisher as analyze.py:

  byte i, line Te_{i%4}[M] accessed in round 1  <=>  top4(k_i) == top4(p_i) ^ M

so each trace (i, M, p_i, hit) is evidence for hypothesis h = top4(p_i) ^ M;
recovered top4(k_i) = argmax_h hit-rate(i, h); nibbles_recovered in 0..16.

Aggregated across the independent keys we report, per (method, N):
  * partial-key recovery rate = mean per-nibble correctness, bootstrap 95% CI
    over keys;
  * full-key (16/16) success fraction, Wilson 95% CI over keys.
"""
import csv, json, math, os, random, sys

DATA = sys.argv[1] if len(sys.argv) > 1 else "sweep_data"
GRID = [50, 100, 200, 300, 500, 750, 1000, 1500, 2000, 3000, 4000, 6000, 8000]

man = json.load(open(os.path.join(DATA, "manifest.json")))
keys, budget, methods = man["keys"], man["budget"], man["methods"]
GRID = [n for n in GRID if n <= budget]
gset = {n: idx for idx, n in enumerate(GRID)}
NG = len(GRID)

def truth_nibbles(key_hex):
    return [(b >> 4) & 0xF for b in bytes.fromhex(key_hex)]

def score_run(csv_path, truth):
    """Return correct[nidx] = list of 16 bools (per-nibble correctness) at
    each grid prefix, for one run. Single pass over the CSV."""
    # global accumulators: ghits[nidx][i][h], gtot[nidx][i][h]
    ghits = [[[0]*16 for _ in range(16)] for _ in range(NG)]
    gtot  = [[[0]*16 for _ in range(16)] for _ in range(NG)]
    with open(csv_path) as f:
        f.readline()  # header
        cur_i = cur_M = -1
        rh = [0]*16; rt = [0]*16   # running per-h hits/tot within current block
        t = 0
        def flush_block(i):
            # add running buckets into every grid snapshot >= current count.
            pass
        # We snapshot at boundaries while walking; simpler: accumulate per
        # block fully, recording cumulative at each boundary.
        # Re-implement with explicit boundary snapshots:
        block_rows = []
        for line in f:
            # columns: key_byte,table,nibble,plaintext_byte,hit
            c = line.split(",")
            i = int(c[0]); M = int(c[2]); p = int(c[3]); hit = int(c[4])
            if i != cur_i or M != cur_M:
                if cur_i >= 0:
                    _accum_block(block_rows, cur_i, ghits, gtot)
                cur_i, cur_M = i, M
                block_rows = []
            block_rows.append(((p >> 4 & 0xF) ^ M, hit))
        if cur_i >= 0:
            _accum_block(block_rows, cur_i, ghits, gtot)

    correct = []
    for nidx in range(NG):
        ok = []
        for i in range(16):
            best_h, best_rate = 0, -1.0
            for h in range(16):
                tt = gtot[nidx][i][h]
                r = (ghits[nidx][i][h] / tt) if tt else 0.0
                if r > best_rate:
                    best_rate, best_h = r, h
            ok.append(best_h == truth[i])
        correct.append(ok)
    return correct

def _accum_block(rows, i, ghits, gtot):
    """rows = list of (h,hit) in trace order for one (i,M) block. Add the
    first-N cumulative counts into each grid snapshot."""
    rh = [0]*16; rt = [0]*16
    gi = iter(GRID)
    nxt = GRID[0]; nidx = 0
    for t, (h, hit) in enumerate(rows):
        rt[h] += 1; rh[h] += hit
        if t + 1 == nxt:
            gh = ghits[nidx]; gt = gtot[nidx]
            for hh in range(16):
                gh[i][hh] += rh[hh]; gt[i][hh] += rt[hh]
            nidx += 1
            nxt = GRID[nidx] if nidx < NG else -1
    # grid points larger than block length (shouldn't happen: budget>=max N)
    while nidx < NG:
        gh = ghits[nidx]; gt = gtot[nidx]
        for hh in range(16):
            gh[i][hh] += rh[hh]; gt[i][hh] += rt[hh]
        nidx += 1

def bootstrap_mean_ci(vals, B=5000, seed=0):
    if not vals: return (float("nan"),)*3
    r = random.Random(seed); n = len(vals)
    boots = []
    for _ in range(B):
        s = sum(vals[r.randrange(n)] for _ in range(n)) / n
        boots.append(s)
    boots.sort()
    return (sum(vals)/n, boots[int(0.025*B)], boots[int(0.975*B)])

def wilson_ci(k, n, z=1.96):
    if n == 0: return (float("nan"),)*3
    p = k/n; d = 1 + z*z/n
    c = (p + z*z/(2*n))/d
    h = z*math.sqrt(p*(1-p)/n + z*z/(4*n*n))/d
    return p, max(0.0, c-h), min(1.0, c+h)

# ---- score every run ----------------------------------------------------
run_index = {(r["key_idx"], r["method"]): r for r in man["runs"]}
# results[method][nidx] = list over keys of correctness bool[16]
results = {m: [[] for _ in range(NG)] for m in methods}
per_run = []
for ki, key_hex in enumerate(keys):
    truth = truth_nibbles(key_hex)
    for mth in methods:
        rec = run_index.get((ki, mth))
        if not rec or not rec.get("ok"):
            print(f"  skip key {ki} {mth}", file=sys.stderr); continue
        correct = score_run(rec["csv"], truth)
        for nidx in range(NG):
            results[mth][nidx].append(correct[nidx])
        full = correct[gset[budget]]
        per_run.append({"key_idx": ki, "key": key_hex, "method": mth,
                        "run_order_pos": rec["run_order_pos"],
                        "budget_nibbles_recovered": sum(full),
                        "correct_byte_mask": "".join("1" if x else "0" for x in full)})
    print(f"scored key {ki:02d}", flush=True)

# ---- aggregate with CIs -------------------------------------------------
curve = []
for mth in methods:
    for nidx, N in enumerate(GRID):
        per_key = results[mth][nidx]
        if not per_key: continue
        fracs = [sum(c)/16 for c in per_key]
        pm, plo, phi = bootstrap_mean_ci(fracs)
        full_k = sum(1 for c in per_key if all(c))
        ff, flo, fhi = wilson_ci(full_k, len(per_key))
        mean_nib = sum(sum(c) for c in per_key)/len(per_key)
        curve.append({"method": mth, "N": N, "n_keys": len(per_key),
                      "partial_mean": pm, "partial_lo": plo, "partial_hi": phi,
                      "full_frac": ff, "full_lo": flo, "full_hi": fhi,
                      "full_k": full_k, "mean_nibbles": mean_nib})

with open(os.path.join(DATA, "sweep_curve.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(curve[0].keys())); w.writeheader(); w.writerows(curve)
with open(os.path.join(DATA, "per_run.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(per_run[0].keys())); w.writeheader(); w.writerows(per_run)
json.dump({"grid": GRID, "methods": methods, "n_keys": len(keys), "budget": budget,
           "curve": curve, "per_run": per_run},
          open(os.path.join(DATA, "results.json"), "w"), indent=2)

print("\n=== partial-key recovery (mean nibbles/16 [95% CI on rate]) ===")
print("     N " + "".join(f"{m:>24}" for m in methods))
for N in GRID:
    row = f"{N:6d}"
    for m in methods:
        e = next((c for c in curve if c["method"]==m and c["N"]==N), None)
        if e:
            row += f"  {e['mean_nibbles']:5.2f} [{e['partial_lo']*16:4.1f},{e['partial_hi']*16:4.1f}]"
        else:
            row += " "*24
    print(row)
print(f"\nFull-key (16/16) success fraction at N=budget:")
for m in methods:
    e = next((c for c in curve if c["method"]==m and c["N"]==budget), None)
    if e: print(f"  {m:11s}: {e['full_k']}/{e['n_keys']} keys  "
                f"[{e['full_lo']:.2f},{e['full_hi']:.2f}]")
print(f"\nWrote sweep_curve.csv, per_run.csv, results.json to {DATA}/")
