# Reviewer-1 Concern B — matched-objective (EVr) comparison, CacheBlitz vs PrimeTime

Both methods optimize **eviction rate (EVr) only**. The PrimeTime baseline is the Prime+Scope authors' *Prime+Probe* PrimeTime (EVr objective, not the Prime+Scope EVCr objective). We compare the two on **eviction alone, under identical success conditions and search budget**, in simulation and on the real i7-6700. Eviction success for a trial = the victim's reload of its monitored line misses the inclusive LLC (so the attacker's prime evicted it).

## Hardware (Intel i7-6700, 16-way inclusive LLC)

25 independent eviction sets (each a different target line/cache set, freshly constructed), 400 trials per run with CacheBlitz and PrimeTime **interleaved trial-by-trial in randomized order** (shared calibration + eviction set, same timing wrapper) to control temporal drift. Attacker eviction set = `ps_evset(target)` (16 lines), the same construction the AES study uses.

| Method | Attacker accesses | Total seq len | Mean EVr [95% CI] | EVr range (min–max) | Median cycles |
|---|---|---|---|---|---|
| CacheBlitz | 20 | 22 | 0.860 [0.799, 0.908] | 0.278–0.990 | 5793 |
| PrimeTime | 80 | 82 | 0.976 [0.956, 0.989] | 0.770–1.000 | 9346 |

**Finding.** At matched conditions CacheBlitz reaches **86.0%** eviction with **20 attacker accesses** and ~5793 cycles; PrimeTime reaches **97.6%** with **80** accesses and ~9346 cycles. CacheBlitz is 4× shorter and 1.6× cheaper in cycles, at a modest eviction-reliability cost (86.0% vs 97.6%; non-overlapping 95% CIs). The shorter sequence trades a little reliability for large length/latency savings — both are measured on the identical eviction objective, so the comparison is matched (not CacheBlitz-evicts vs PrimeTime-prepares-scope).

## Simulation (CacheBlitz cache simulator)

Same two sequences replayed in the inclusive-cache simulator across the four LLC configurations of the Tables 8–9 family (LRU / BRRIP × 12-way / 16-way). LRU is deterministic; BRRIP is stochastic (bimodal insertion), so EVr there is a rate over trials.

| LLC config | CacheBlitz EVr | PrimeTime EVr | Min accesses → full eviction (CB) | (PT) |
|---|---|---|---|---|
| LRU-12way | 1.000 | 1.000 | 12 | 26 |
| LRU-16way | 1.000 | 1.000 | 18 | 36 |
| BRRIP-12way | 1.000 | 1.000 | 12 | 26 |
| BRRIP-16way | 1.000 | 1.000 | 18 | 36 |

**Finding.** In the idealized simulator **both methods reach EVr = 1.0** in every configuration — identical (perfect) eviction success — but CacheBlitz attains it with far fewer accesses (prefix sweep: min accesses to full eviction above). There is no reliability sacrifice in simulation; the entire difference is sequence length. The per-run reliability gap appears only on real hardware, where measurement noise and the real replacement policy make CacheBlitz's shorter sequence occasionally fall short (min run EVr 0.28).

## Summary

- The comparison is on a **matched objective (EVr only)** for both methods, in both environments, under the same success criterion and budget.
- **Simulation:** equal (perfect) eviction; CacheBlitz is strictly shorter.
- **Hardware:** CacheBlitz 86% vs PrimeTime 98% EVr at 20 vs 80 accesses — 4× shorter / 1.6× fewer cycles for a ~12-point reliability cost.
- This resolves the concern that the two were being compared on different objectives (eviction vs scope-line preparation): they are not.

Artifacts: `evr_compare.pdf/.png` (figure), `evr_summary.json` + `manifest.json` (hardware), `sim_evr.json` (simulation), gzipped per-run hardware CSVs (`raw_hardware/run*.csv.gz`), `evr_compare.c` (hardware harness, originates in /CacheControl), `sim_evr.py` (simulation harness, uses the /CacheBlitz simulator), and the collect/analyze/report scripts.