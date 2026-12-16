# Concern E — leakage efficiency & timing breakdown

Response to reviewer-1 concern E: (i) stop calling the attacker+victim
**memory-access count** "instructions," and (ii) report **leakage efficiency** —
key bits recovered per second and time to recover a specified amount of key
information — with **priming time and measurement time reported separately**.

See **`RESULTS_concernE.md`** for the full writeup and tables.

## Headline

- **Priming/setup ≈ 1.4 s** (calibration + 256 eviction-set builds), shared by
  all presets. **Marginal per-trace ≈ 400–445 µs** — and it does **not** track
  prime length (CacheBlitz's 20-access prime is the *lowest* at 404 µs; Sweep's
  16 and PrimeTime's 80 are both ~440 µs). Even an 80-access prime is <2 % of
  per-trace time; the rest is victim-AES trigger + probe.
- **Leakage efficiency ≈ equal across methods: ~38–40 bits/s peak**; all recover
  ~58/64 bits in ~1.5 s. The access-count metric measures the *eviction
  primitive's* cost (concern B: 1.6× cycles) but **does not predict end-to-end
  attack time**, because the prime is not the bottleneck in the full attack.
- Timing fit is tight: **R² = 0.988–0.993**.

| Method | Accesses/trace | T_setup (s) | Marginal (µs/trace) | Peak bits/s |
|---|---|---|---|---|
| Sweep (naive) | 16 | 1.39 | 445 | 40 |
| CacheBlitz | 20 | 1.42 | 404 | 39 |
| PrimeTime | 80 | 1.39 | 441 | 38 |

## Contents

| Path | What |
|---|---|
| `RESULTS_concernE.md` | Full writeup: timing model, leakage efficiency, time-to-recover, findings |
| `leakage_efficiency.pdf` / `.png` | 3-panel figure: (a) priming vs measurement time, (b) bits vs wall-clock, (c) prime length ≠ per-trace cost |
| `timing_e.json` | Raw min-of-5 timing samples + least-squares fit per method |
| `timing_e.log` | Full timing run log (all reps per budget) |
| `leakage.json` | Derived bits/s curves, peak rate, time-to-recover-K-bits |
| `recovery_curve.json` | Recovery vs trace budget (from concern F, 20 keys) — input |
| `timing_e.py` | Timing harness: multi-budget wall-clock, randomized order, min-of-k, regression |
| `leakage_efficiency.py` | Combines recovery × timing → leakage efficiency |
| `make_leakage_figure.py` / `report_gen_e.py` | Figure / writeup generators |

## Method notes

- **Recovered key information (bits) = 4 × (mean upper-nibbles correct over 20
  keys)**, out of 64 (the T-table attack recovers the 16 upper nibbles).
- **Timing** measured on the (containerized, shared) i7-6700, budgets
  N ∈ {100, 300, 600, 1500, 4000, 8000} traces/nibble, **min-of-5** per point
  (best-case / least-contended), method order randomized each pass. Absolute
  times are machine- and load-dependent; the *relative* per-trace flatness
  across presets is the robust result.
- The figure-(b) plateau (CacheBlitz/Sweep ~61 bits, PrimeTime 64) is a per-key
  eviction anomaly in this 20-key sample (concern F), **not** an efficiency
  difference — read efficiency from the steep rise (≤~60 bits).
- **Detection quality / stealth** (concern E's 4th item) is now included — see
  `RESULTS_concernE_stealth.md` + `stealth.pdf/.png`. Summary: CC-Hunter detects
  all three presets (100%, autocorr 0.90–0.99); Cyclone fires for none (0 events
  — structurally blind to prime+probe eviction). No stealth difference between
  CacheBlitz and the baselines. Simulator/detector-model result, not real-HPC.

## Reproduce

```sh
python3 timing_e.py .                 # measure timing (needs ../aes_attack)
python3 leakage_efficiency.py .       # recovery x timing -> leakage.json
python3 report_gen_e.py .             # writeup
<py38>/python make_leakage_figure.py . # figure
```
