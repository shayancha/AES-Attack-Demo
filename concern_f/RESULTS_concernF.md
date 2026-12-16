# Reviewer-1 Concern F — AES trace-count sweep, independent keys, CIs

**Platform.** Intel i7-6700 (Skylake), 16-way inclusive LLC, 1024 sets. AES-128 T-table Prime+Probe, upper-nibble recovery (16 nibbles = 64 bits). Attacker and victim pinned to separate physical cores sharing the LLC.

**Design (answers each clause of concern F).**

- *Independent keys:* 20 random AES-128 keys (reproducible master seed 20241216). Each run rebuilds its eviction sets and draws a fresh randomized plaintext stream, so keys, eviction-set construction, and process layout all vary across runs.
- *Trace sweep:* each (key, method) run collects 8000 traces/nibble once; recovery is scored on nested prefixes N ∈ {50, 100, 200, 300, 500, 750, 1000, 1500, 2000, 3000, 4000, 6000, 8000} traces/nibble (equal budget per point, all methods).
- *Randomized method order:* the order of the three Prime presets is shuffled per key and recorded (manifest.json), controlling for slow temporal drift in machine cache-noise.
- *Confidence intervals:* partial-key recovery CI = bootstrap 95% over keys (5000 resamples); full-key success CI = Wilson 95% over keys.
- *Complete per-run results:* every key × method final-budget outcome is listed below and in `per_run.csv`.

**Measurement accounting.** Per run: 16 key bytes × 16 nibble hypotheses × 8000 traces = 2,048,000 Prime→Trigger→Probe measurements. The sweep as a whole is 20 keys × 3 methods × 2,048,000 = 122,880,000 measurements. A subsample at N traces/nibble uses the first 16×16×N of each run.

## Table F1 — Partial-key recovery (mean nibbles /16) vs traces/nibble, 95% CI

| Traces/nibble | CacheBlitz | Sweep | PrimeTime (adapted) |
|---|---|---|---|
| 50 | 10.35  [9.0, 11.4] | 10.35  [9.1, 11.5] | 2.80  [2.1, 3.5] |
| 100 | 14.10  [12.3, 15.3] | 14.25  [12.7, 15.3] | 6.60  [5.5, 7.8] |
| 200 | 14.65  [12.8, 15.8] | 14.65  [13.1, 15.8] | 12.95  [12.1, 13.7] |
| 300 | 14.70  [12.8, 15.9] | 14.65  [13.1, 15.8] | 14.45  [13.6, 15.2] |
| 500 | 15.05  [13.3, 16.0] | 15.00  [13.3, 16.0] | 14.80  [13.9, 15.4] |
| 750 | 15.05  [13.3, 16.0] | 15.15  [13.7, 16.0] | 14.95  [14.2, 15.5] |
| 1000 | 15.15  [13.6, 16.0] | 15.15  [13.7, 16.0] | 15.10  [14.2, 15.7] |
| 1500 | 15.20  [13.7, 16.0] | 15.30  [13.9, 16.0] | 15.50  [14.8, 15.9] |
| 2000 | 15.25  [13.8, 16.0] | 15.30  [13.9, 16.0] | 15.60  [15.1, 15.9] |
| 3000 | 15.25  [13.8, 16.0] | 15.35  [14.1, 16.0] | 15.65  [15.3, 15.9] |
| 4000 | 15.25  [13.8, 16.0] | 15.35  [14.1, 16.0] | 15.75  [15.5, 15.9] |
| 6000 | 15.25  [13.8, 16.0] | 15.35  [14.1, 16.0] | 15.85  [15.7, 16.0] |
| 8000 | 15.25  [13.8, 16.0] | 15.35  [14.1, 16.0] | 16.00  [16.0, 16.0] |

## Table F2 — Full-key (16/16 nibble) recovery rate vs traces, % of 20 keys [Wilson 95% CI]

| Traces/nibble | CacheBlitz | Sweep | PrimeTime (adapted) |
|---|---|---|---|
| 50 | 0%  [0, 16] | 0%  [0, 16] | 0%  [0, 16] |
| 100 | 35%  [18, 57] | 40%  [22, 61] | 0%  [0, 16] |
| 200 | 70%  [48, 85] | 65%  [43, 82] | 5%  [1, 24] |
| 300 | 75%  [53, 89] | 60%  [39, 78] | 40%  [22, 61] |
| 500 | 90%  [70, 97] | 90%  [70, 97] | 40%  [22, 61] |
| 750 | 90%  [70, 97] | 90%  [70, 97] | 40%  [22, 61] |
| 1000 | 90%  [70, 97] | 90%  [70, 97] | 55%  [34, 74] |
| 1500 | 90%  [70, 97] | 90%  [70, 97] | 75%  [53, 89] |
| 2000 | 95%  [76, 99] | 90%  [70, 97] | 80%  [58, 92] |
| 3000 | 95%  [76, 99] | 95%  [76, 99] | 75%  [53, 89] |
| 4000 | 95%  [76, 99] | 95%  [76, 99] | 80%  [58, 92] |
| 6000 | 95%  [76, 99] | 95%  [76, 99] | 85%  [64, 95] |
| 8000 | 95%  [76, 99] | 95%  [76, 99] | 100%  [84, 100] |

## Table F3 — Attack cost

| Method | Prime accesses/trace | Median full-run time @8000 (s) | per-trace (µs) |
|---|---|---|---|
| CacheBlitz | 20 | 8.9 | 2.88 |
| Sweep | 16 | 7.6 | 2.27 |
| PrimeTime (adapted) | 80 | 9.2 | 3.03 |

*Wall-clock model:* t(N) ≈ 3.0s (threshold calibration + 256 eviction-set constructions, shared) + marginal·N, marginal from the median of 20 measured full-budget runs. Fixed cost dominates below ~1000 traces/nibble.

## Key findings

1. **Trace efficiency at low budget.** CacheBlitz and the naive Sweep reach ≥14/16 nibbles at **100 traces/nibble**, whereas the adapted PrimeTime pattern needs **300** (≈3× more) to match. At N=50 CacheBlitz/Sweep already recover 10.3/16 vs PrimeTime's 2.8/16. This is the matched-budget trace-efficiency comparison the review asked for.
2. **CacheBlitz ≈ Sweep as a distinguisher.** Across 20 independent keys the CacheBlitz and flat-Sweep curves are statistically indistinguishable at every budget (overlapping CIs throughout). The single-key Table 11 gap between them does not survive independent keys.
3. **Convergence.** By 8000 traces/nibble all three reach near-perfect recovery (mean ≥15.2/16); PrimeTime is the only preset with 20/20 full-key recovery at budget, while CacheBlitz and Sweep each have one anomalous run (see below).
4. **Variability sources isolated.** The plateau just below 16 for CacheBlitz (15.25) and Sweep (15.35) is caused entirely by ONE whole-run eviction-set construction anomaly each (CacheBlitz key 5 → 1/16; Sweep key 0 → 3/16), not gradual distinguisher failure. These are the documented transient `ps_evset` construction failures (a bad congruent-address draw for a run), a harness artifact independent of the Prime preset; the other 19 keys reach 16/16.

## Complete per-run results (20 keys × 3 methods, at 8000 traces/nibble)

Nibbles recovered /16 at full budget; `order` = position this method ran in that key's randomized sequence.

| Key | CacheBlitz | Sweep | PrimeTime (adapted) |
|---|---|---|---|
| 0 | 16/16 (ord 1) | 3/16 (ord 0) | 16/16 (ord 2) |
| 1 | 16/16 (ord 2) | 16/16 (ord 0) | 16/16 (ord 1) |
| 2 | 16/16 (ord 2) | 16/16 (ord 1) | 16/16 (ord 0) |
| 3 | 16/16 (ord 0) | 16/16 (ord 1) | 16/16 (ord 2) |
| 4 | 16/16 (ord 0) | 16/16 (ord 1) | 16/16 (ord 2) |
| 5 | 1/16 (ord 2) | 16/16 (ord 1) | 16/16 (ord 0) |
| 6 | 16/16 (ord 2) | 16/16 (ord 0) | 16/16 (ord 1) |
| 7 | 16/16 (ord 1) | 16/16 (ord 2) | 16/16 (ord 0) |
| 8 | 16/16 (ord 1) | 16/16 (ord 2) | 16/16 (ord 0) |
| 9 | 16/16 (ord 1) | 16/16 (ord 2) | 16/16 (ord 0) |
| 10 | 16/16 (ord 2) | 16/16 (ord 0) | 16/16 (ord 1) |
| 11 | 16/16 (ord 2) | 16/16 (ord 1) | 16/16 (ord 0) |
| 12 | 16/16 (ord 1) | 16/16 (ord 2) | 16/16 (ord 0) |
| 13 | 16/16 (ord 2) | 16/16 (ord 1) | 16/16 (ord 0) |
| 14 | 16/16 (ord 1) | 16/16 (ord 0) | 16/16 (ord 2) |
| 15 | 16/16 (ord 2) | 16/16 (ord 0) | 16/16 (ord 1) |
| 16 | 16/16 (ord 0) | 16/16 (ord 2) | 16/16 (ord 1) |
| 17 | 16/16 (ord 0) | 16/16 (ord 2) | 16/16 (ord 1) |
| 18 | 16/16 (ord 0) | 16/16 (ord 2) | 16/16 (ord 1) |
| 19 | 16/16 (ord 1) | 16/16 (ord 0) | 16/16 (ord 2) |
| **mean** | **15.25/16** | **15.35/16** | **16.00/16** |

Artifacts: `sweep_curve.csv`, `per_run.csv`, `results.json`, `timing.json`, `aes_trace_sweep.pdf/.png`, `manifest.json` (keys, seeds, orders, timings).