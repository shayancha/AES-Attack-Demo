# Reviewer-1 Concern E — leakage efficiency & timing breakdown

Concern E asked us to (i) stop calling the attacker+victim **memory-access count** "instructions," and (ii) report **leakage efficiency** — bits of key recovered per unit time and the time to recover a specified amount of key information — rather than only an access count. We do both here.

**Terminology fix.** The per-trace cost metric is a **memory-access count** (the length of the prime/probe sequence: Sweep 16, CacheBlitz 20, PrimeTime 80 accesses per trace), not retired instructions. All figures/text use "memory accesses" / "sequence length."

## Measured timing model

Complete-attack wall-clock measured on the i7-6700 at budgets N ∈ [100, 300, 600, 1500, 4000, 8000] traces/nibble, min-of-5 timings per point (best-case, least-contended), **method order randomized each pass**. Least-squares fit t(N) = T_setup + c·N:

| Method | Accesses/trace | T_setup (s) | c (µs per trace/nibble) | fit R² |
|---|---|---|---|---|
| Sweep (naive) | 16 | 1.39 | 444.68 | 0.988 |
| CacheBlitz | 20 | 1.42 | 404.22 | 0.993 |
| PrimeTime | 80 | 1.39 | 440.78 | 0.991 |

`T_setup` is the one-time **priming/setup** phase — threshold calibration + 256 eviction-set constructions — shared by all three presets, hence ≈ equal (~1.4s). `c` is the **marginal measurement cost per trace**. Crucially, `c` does **not** track prime length: CacheBlitz (20-access prime) is *lowest* at 404µs, while Sweep (16) and PrimeTime (80) are both ~440µs. Even PrimeTime's 80-access prime is only ~7µs of compute (~80 × ~300 cyc ÷ 3.4GHz) — under 2% of the ~420µs per trace, which is dominated by the victim-AES trigger (fork/socket IPC) and the probe. This is exactly the priming-vs-measurement separation the reviewer asked for, and it already carries the headline: the **memory-access count does not predict end-to-end attack time**.

## Leakage efficiency

Recovered key information = 4 × (mean upper-nibbles correct over 20 keys), out of 64 bits. Rate = bits ÷ complete wall-clock time.

| Method | Peak rate (bits/s) | at N | Bits @N=300 | Time @N=300 (s) | Rate @300 (bits/s) |
|---|---|---|---|---|---|
| Sweep (naive) | 39.7 | 100 | 58.6 | 1.52 | 38.5 |
| CacheBlitz | 38.9 | 200 | 58.8 | 1.55 | 38.0 |
| PrimeTime | 38.1 | 300 | 57.8 | 1.52 | 38.1 |

**Time to recover K of 64 key bits** (linear interpolation on the bits-vs-time curve):

| K bits | Sweep (naive) | CacheBlitz | PrimeTime |
|---|---|---|---|
| 48 | 1.42s @ 71/nib | 1.45s @ 72/nib | 1.47s @ 185/nib |
| 56 | 1.43s @ 97/nib | 1.46s @ 99/nib | 1.50s @ 270/nib |
| 60 | 1.61s @ 500/nib | 1.62s @ 471/nib | 1.75s @ 833/nib |
| 62 | not reached | not reached | 2.05s @ 1500/nib |
| 64 | not reached | not reached | 4.91s @ 8000/nib |

## Findings

- **Leakage rate is dominated by the shared ~1.4s setup phase at useful budgets**, so the three presets' bits/second are close; CacheBlitz peaks at 39 bits/s, Sweep 40, PrimeTime 38.

- **The sequence-length (access-count) advantage does not translate into an end-to-end leakage-efficiency advantage.** Per-trace wall-clock (~400–445µs) is overhead-dominated and essentially flat across presets, so CacheBlitz's shorter prime buys almost nothing in bits/second here. What small edge CacheBlitz has at low budgets comes from recovering a given bit count in slightly fewer traces (concern F), not from a cheaper per-trace cost. The length advantage is real in the **eviction primitive** (concern B: ~5800 vs ~9350 cycles, 1.6×), but that microbenchmark has no victim-AES/probe overhead to dilute it; the full attack does, so the gap collapses.

- **CacheBlitz ≈ Sweep on leakage efficiency**, consistent with concern F: the naive sweep is a close competitor on AES recovery; the honest advantage of CacheBlitz is over PrimeTime, not over the trivial baseline.

- **Do not read the figure (b) plateau as a PrimeTime win.** CacheBlitz/Sweep level off near 61/64 bits while PrimeTime reaches 64; per concern F this is one catastrophic eviction-set key in each of the CacheBlitz and Sweep key sets (PrimeTime's 20 keys happened to be clean), i.e. a per-key anomaly in this 20-key sample, **not** a leakage-efficiency difference. The efficiency comparison lives in the steep rise (≤~60 bits), where all three overlap.

- The reviewer's requested quantities are now reported **separately**: priming/setup time (T_setup), marginal measurement time per trace (c), and leakage efficiency (bits/s and time-to-recover-K-bits).


> Detection quality / stealth (the fourth item in concern E) is a separate detector experiment (e.g. CC-Hunter / Cyclone against each preset) and is not included here; the CacheBlitz repo ships both detector wrappers if that run is wanted next.

Artifacts: `leakage_efficiency.pdf/.png`, `leakage.json`, `timing_e.json` (raw timing samples + fit), `recovery_curve.json` (concern-F recovery), and the `timing_e.py` / `leakage_efficiency.py` / `make_leakage_figure.py` scripts.