#!/usr/bin/env python3
"""Concern E — leakage efficiency: key bits recovered per second and time to
recover a specified amount of key information, per method.

Combines:
  recovery_curve.json  (concern F): mean nibbles correct vs trace budget N
  timing_e.json        (concern E): measured t(N) = T_setup + c*N per method
Recovered key information (bits) = 4 x (mean upper-nibbles correct), out of 64
bits (the T-table attack recovers the 16 upper nibbles = 64 of 128 key bits).
Stdlib only."""
import json, os, sys
D = sys.argv[1] if len(sys.argv) > 1 else "."
rec = json.load(open(os.path.join(D, "recovery_curve.json")))
tim = json.load(open(os.path.join(D, "timing_e.json")))
model = tim["model"]
# recovery[method][N] = mean_nibbles
R = {m: {} for m in rec["methods"]}
for row in rec["curve"]:
    R[row["method"]][row["N"]] = row["mean_nibbles"]
grid = sorted({row["N"] for row in rec["curve"]})

def secs(m, N): return model[m]["T_setup"] + model[m]["c_per_N"] * N
def bits(m, N): return 4.0 * R[m][N]            # out of 64

out = {"methods": rec["methods"], "grid": grid, "max_bits": 64,
       "timing_model": {m: {"T_setup": model[m]["T_setup"],
                            "c_per_N": model[m]["c_per_N"]} for m in rec["methods"]},
       "curves": {}, "peak_rate": {}, "time_to_bits": {}}

print(f"{'method':<12}{'peak bits/s':>12}{'bits@N=300':>12}{'t@300 (s)':>11}"
      f"{'rate@300':>10}")
for m in rec["methods"]:
    rows = []
    for N in grid:
        b = bits(m, N); t = secs(m, N)
        rows.append({"N": N, "bits": b, "seconds": t, "bits_per_s": b/t})
    out["curves"][m] = rows
    peak = max(rows, key=lambda r: r["bits_per_s"])
    out["peak_rate"][m] = {"bits_per_s": peak["bits_per_s"], "N": peak["N"]}
    r300 = next(r for r in rows if r["N"] == 300)
    print(f"{m:<12}{peak['bits_per_s']:>12.2f}{r300['bits']:>12.1f}"
          f"{r300['seconds']:>11.2f}{r300['bits_per_s']:>10.2f}")

# time to recover K bits (linear interp on the bits-vs-time curve)
def t_for_bits(m, K):
    rows = out["curves"][m]
    for i in range(1, len(rows)):
        b0, b1 = rows[i-1]["bits"], rows[i]["bits"]
        if b1 >= K:
            if b0 >= K:  # already at/above K at first grid point
                return rows[i-1]["seconds"], rows[i-1]["N"]
            f = (K - b0) / (b1 - b0) if b1 != b0 else 0.0
            t = rows[i-1]["seconds"] + f*(rows[i]["seconds"]-rows[i-1]["seconds"])
            N = rows[i-1]["N"] + f*(rows[i]["N"]-rows[i-1]["N"])
            return t, N
    return None, None

print("\nTime to recover K of 64 key bits (seconds / traces-per-nibble):")
print(f"{'K bits':>7}" + "".join(f"{m:>22}" for m in rec["methods"]))
for K in [32, 48, 56, 60, 62, 64]:
    out["time_to_bits"][K] = {}
    line = f"{K:>7}"
    for m in rec["methods"]:
        t, N = t_for_bits(m, K)
        out["time_to_bits"][K][m] = {"seconds": t, "N": N}
        line += (f"{t:>12.2f}s/{N:>6.0f}" if t is not None else f"{'never':>22}")
    print(line)

json.dump(out, open(os.path.join(D, "leakage.json"), "w"), indent=2)
print(f"\nwrote {D}/leakage.json")
