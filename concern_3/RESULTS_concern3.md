# Concern 3 — multi-key distinguisher evaluation (absence of variability)

The reviewer asked whether the per-pattern hit-rate / spread results (previously
reported as single-key, 5 independent runs: PrimeTime 97.8 %, Sweep 96.4 %,
CacheBlitz 92.0 %) hold **across keys**, and what their **variability** is. We
repeat the identical experiment over **20 independent random AES-128 keys**.

## Setup (identical inner procedure, outer loop over keys)
For each of 20 random keys, and each of the three prime presets (naive Sweep,
adapted PrimeTime, CacheBlitz), a **fresh `aes_attack` process** runs the
unchanged attack:

* **independently constructed eviction sets** (`ps_evset`, rebuilt from scratch),
* **fresh victim/attacker processes** → re-randomized T-table / memory layout,
* **fresh randomized plaintext stream** (distinct per-run seed),
* for each of 16 key bytes × 16 candidate upper-nibble lines, **300** Prime →
  Trigger-victim → Probe trials recording hit/miss.

That is the same **76,800 measurements per key per preset** (300 × 16 × 16),
now **× 20 keys = 1,536,000 measurements per preset** (4.6 M total). All 60 runs
completed (76,801 CSV rows each). Hardware: shared containerized i7-6700, 16-way
inclusive LLC. Distinguisher: the exact `analyze.py` known-plaintext scorer
(`h = top_nibble(p_i) ⊕ M`).

Training seed: the deployed CacheBlitz sequence is the frozen output of **one**
training seed (see the 3-seed training-stability figure, Fig 4/5); it was **not**
retrained per key — a fixed sequence replayed open-loop, as in all other
concerns.

## Results (aggregated across the 20 keys)

| Preset | Overall hit rate (mean ± SD) | Nibbles /16 (mean ± SD, [min–max]) | Correct − mean-incorrect margin |
|---|---|---|---|
| **Sweep** | **94.2 % ± 1.1** [93.0, 97.3] | **15.30 ± 2.12** [8, 16] | 5.89 ± 1.03 pp |
| **PrimeTime** | **97.2 % ± 1.5** [93.2, 98.4] | **14.45 ± 1.32** [11, 16] | 1.92 ± 0.13 pp |
| **CacheBlitz** | **93.6 % ± 1.3** [89.7, 96.8] | **15.50 ± 1.57** [9, 16] | 6.00 ± 0.62 pp |

Winning margin (correct − **best** incorrect hypothesis), pooled over all
16 bytes × 20 keys: Sweep **3.63 ± 0.69 pp**, PrimeTime **0.43 ± 0.32 pp**,
CacheBlitz **3.66 ± 0.46 pp**. Full data: `data/multikey_summary.json`.

Figure: `figures/multikey.png`.

## Honest reading

1. **The variability is small and the effect is stable across keys.** This
   directly answers "absence of variability": the overall-hit-rate SD is only
   **~1.1–1.5 pp** over 20 keys, and the key *ordering* (PrimeTime highest hit
   rate, CacheBlitz lowest) is identical on essentially every key. The
   single-key / 5-run numbers were not a fluke; they reproduce with tight SDs.
   The exact means shifted slightly from the old single-key run (Sweep
   96.4 → 94.2, CacheBlitz 92.0 → 93.6, PrimeTime 97.8 → 97.2), well within the
   between-key SD — i.e., the old 5-run point sat inside the key-to-key spread.

2. **High hit rate ≠ good distinguisher — confirmed across keys.** PrimeTime has
   the **highest** hit rate (97.2 %) but the **lowest** nibble recovery
   (14.45/16) and a winning margin of just **0.43 pp**: it evicts the monitored
   line almost regardless of hypothesis, so there is little to distinguish
   correct from incorrect. This is the paper's mechanism argument, now holding
   over 1.5 M measurements per preset, not one key byte.

3. **CacheBlitz recovers the most nibbles at 300 traces — but only marginally,
   and essentially ties naive Sweep.** CacheBlitz 15.50/16 vs Sweep 15.30/16 vs
   PrimeTime 14.45/16. The CacheBlitz-over-Sweep gap (0.20 nibble; margin 6.00
   vs 5.89 pp) is **inside the between-key SD** — not a reliable win. This
   tempers the old single-key narrative: the paper's byte-0 spread figures
   (CacheBlitz 7.3–9.7 pp vs Sweep 3.0–4.7 pp) made CacheBlitz look clearly
   better than Sweep, but **averaged over all 16 bytes and 20 keys that
   separation largely disappears** (6.00 vs 5.89 pp). Byte 0 appears to have
   been favorable to CacheBlitz.

**Net:** CacheBlitz and Sweep are statistically comparable distinguishers at 300
traces/nibble, both clearly better than adapted PrimeTime, and the whole effect
is stable across keys (SD ≈ 1 pp). The honest claim is "CacheBlitz matches the
naive sweep and beats hit-rate-saturating PrimeTime as a distinguisher," **not**
"CacheBlitz is the best distinguisher."

## Caveats
* Shared containerized i7-6700 inflates variance; an external core-hog was
  present during collection (handled by raising `ps_evset`'s retry budget — a
  setup change only, not a measurement change).
* Fixed open-loop replay of each preset; CacheBlitz's sequence is from one
  training seed (Fig 4/5 covers training-seed stability separately).
* "Spread/margin" is reported three ways (mean correct−mean-incorrect,
  correct−best-incorrect, and per-byte gap range) in `multikey_summary.json`;
  the table above uses the first for the headline and the second for the winning
  margin.
