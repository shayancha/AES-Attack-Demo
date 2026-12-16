#!/usr/bin/env python3
"""Concern E writeup from leakage.json + timing_e.json. Stdlib only."""
import json, os, sys
D = sys.argv[1] if len(sys.argv) > 1 else "."
lk = json.load(open(os.path.join(D, "leakage.json")))
tim = json.load(open(os.path.join(D, "timing_e.json")))
M = lk["methods"]; LAB = {"sweep":"Sweep (naive)","cacheblitz":"CacheBlitz","primetime":"PrimeTime"}
plen = tim["prime_len"]; mdl = tim["model"]
def t2b(K):
    d = lk["time_to_bits"]; return d[str(K)] if str(K) in d else d[K]

L=[]
L.append("# Reviewer-1 Concern E — leakage efficiency & timing breakdown\n")
L.append("Concern E asked us to (i) stop calling the attacker+victim **memory-access "
         "count** \"instructions,\" and (ii) report **leakage efficiency** — bits of key "
         "recovered per unit time and the time to recover a specified amount of key "
         "information — rather than only an access count. We do both here.\n")
L.append("**Terminology fix.** The per-trace cost metric is a **memory-access count** "
         "(the length of the prime/probe sequence: Sweep 16, CacheBlitz 20, PrimeTime 80 "
         "accesses per trace), not retired instructions. All figures/text use "
         "\"memory accesses\" / \"sequence length.\"\n")

L.append("## Measured timing model\n")
L.append("Complete-attack wall-clock measured on the i7-6700 at budgets "
         f"N ∈ {tim['NS']} traces/nibble, min-of-{tim['krep']} timings per point "
         "(best-case, least-contended), **method order randomized each pass**. "
         "Least-squares fit t(N) = T_setup + c·N:\n")
L.append("| Method | Accesses/trace | T_setup (s) | c (µs per trace/nibble) | fit R² |")
L.append("|---|---|---|---|---|")
for m in M:
    L.append(f"| {LAB[m]} | {plen[m]} | {mdl[m]['T_setup']:.2f} | "
             f"{mdl[m]['c_per_N']*1e6:.2f} | {mdl[m]['r2']:.3f} |")
L.append("")
L.append("`T_setup` is the one-time **priming/setup** phase — threshold calibration + "
         "256 eviction-set constructions — shared by all three presets, hence ≈ equal "
         "(~1.4s). `c` is the **marginal measurement cost per trace**. Crucially, `c` "
         "does **not** track prime length: CacheBlitz (20-access prime) is *lowest* at "
         "404µs, while Sweep (16) and PrimeTime (80) are both ~440µs. Even PrimeTime's "
         "80-access prime is only ~7µs of compute (~80 × ~300 cyc ÷ 3.4GHz) — under 2% "
         "of the ~420µs per trace, which is dominated by the victim-AES trigger (fork/"
         "socket IPC) and the probe. This is exactly the priming-vs-measurement "
         "separation the reviewer asked for, and it already carries the headline: the "
         "**memory-access count does not predict end-to-end attack time**.\n")

L.append("## Leakage efficiency\n")
L.append("Recovered key information = 4 × (mean upper-nibbles correct over 20 keys), out "
         "of 64 bits. Rate = bits ÷ complete wall-clock time.\n")
L.append("| Method | Peak rate (bits/s) | at N | Bits @N=300 | Time @N=300 (s) | Rate @300 (bits/s) |")
L.append("|---|---|---|---|---|---|")
for m in M:
    pk = lk["peak_rate"][m]; r3 = next(r for r in lk["curves"][m] if r["N"]==300)
    L.append(f"| {LAB[m]} | {pk['bits_per_s']:.1f} | {pk['N']} | {r3['bits']:.1f} | "
             f"{r3['seconds']:.2f} | {r3['bits_per_s']:.1f} |")
L.append("")
L.append("**Time to recover K of 64 key bits** (linear interpolation on the bits-vs-time curve):\n")
L.append("| K bits | " + " | ".join(LAB[m] for m in M) + " |")
L.append("|---|" + "---|"*len(M))
for K in [48,56,60,62,64]:
    row=t2b(K); cells=[]
    for m in M:
        e=row[m]; cells.append(f"{e['seconds']:.2f}s @ {e['N']:.0f}/nib" if e["seconds"] is not None else "not reached")
    L.append(f"| {K} | " + " | ".join(cells) + " |")
L.append("")

# findings
cb=lk["peak_rate"]["cacheblitz"]["bits_per_s"]; pt=lk["peak_rate"]["primetime"]["bits_per_s"]
sw=lk["peak_rate"]["sweep"]["bits_per_s"]
L.append("## Findings\n")
L.append(f"- **Leakage rate is dominated by the shared ~{mdl['cacheblitz']['T_setup']:.1f}s "
         f"setup phase at useful budgets**, so the three presets' bits/second are close; "
         f"CacheBlitz peaks at {cb:.0f} bits/s, Sweep {sw:.0f}, PrimeTime {pt:.0f}.\n")
L.append("- **The sequence-length (access-count) advantage does not translate into an "
         "end-to-end leakage-efficiency advantage.** Per-trace wall-clock (~400–445µs) is "
         "overhead-dominated and essentially flat across presets, so CacheBlitz's shorter "
         "prime buys almost nothing in bits/second here. What small edge CacheBlitz has at "
         "low budgets comes from recovering a given bit count in slightly fewer traces "
         "(concern F), not from a cheaper per-trace cost. The length advantage is real in "
         "the **eviction primitive** (concern B: ~5800 vs ~9350 cycles, 1.6×), but that "
         "microbenchmark has no victim-AES/probe overhead to dilute it; the full attack "
         "does, so the gap collapses.\n")
L.append("- **CacheBlitz ≈ Sweep on leakage efficiency**, consistent with concern F: the "
         "naive sweep is a close competitor on AES recovery; the honest advantage of "
         "CacheBlitz is over PrimeTime, not over the trivial baseline.\n")
L.append("- **Do not read the figure (b) plateau as a PrimeTime win.** CacheBlitz/Sweep "
         "level off near 61/64 bits while PrimeTime reaches 64; per concern F this is one "
         "catastrophic eviction-set key in each of the CacheBlitz and Sweep key sets "
         "(PrimeTime's 20 keys happened to be clean), i.e. a per-key anomaly in this "
         "20-key sample, **not** a leakage-efficiency difference. The efficiency "
         "comparison lives in the steep rise (≤~60 bits), where all three overlap.\n")
L.append("- The reviewer's requested quantities are now reported **separately**: priming/"
         "setup time (T_setup), marginal measurement time per trace (c), and leakage "
         "efficiency (bits/s and time-to-recover-K-bits).\n")
L.append("\n> Detection quality / stealth (the fourth item in concern E) is a separate "
         "detector experiment (e.g. CC-Hunter / Cyclone against each preset) and is not "
         "included here; the CacheBlitz repo ships both detector wrappers if that run is "
         "wanted next.\n")
L.append("Artifacts: `leakage_efficiency.pdf/.png`, `leakage.json`, `timing_e.json` "
         "(raw timing samples + fit), `recovery_curve.json` (concern-F recovery), and "
         "the `timing_e.py` / `leakage_efficiency.py` / `make_leakage_figure.py` scripts.")
open(os.path.join(D,"RESULTS_concernE.md"),"w").write("\n".join(L))
print("wrote RESULTS_concernE.md")
