# concern_3 — multi-key distinguisher evaluation (absence of variability)

Repeats the per-pattern hit-rate / spread experiment over **20 independent
random AES-128 keys** (was single-key, 5 runs) to report **variability** and
confirm the effect is not key-specific. Full write-up: **`RESULTS_concern3.md`**.

Per key, per preset (Sweep / PrimeTime / CacheBlitz): fresh process, fresh
eviction sets, fresh plaintext stream; 300 trials × 16 bytes × 16 nibble
hypotheses = 76,800 measurements → **1,536,000 per preset** over 20 keys. All 60
runs completed.

## Headline (mean ± SD across 20 keys)
| Preset | Overall hit rate | Nibbles /16 | Corr−mean-incorrect margin |
|---|---|---|---|
| Sweep | 94.2 % ± 1.1 | 15.30 ± 2.12 | 5.89 pp |
| PrimeTime | 97.2 % ± 1.5 | 14.45 ± 1.32 | 1.92 pp |
| CacheBlitz | 93.6 % ± 1.3 | 15.50 ± 1.57 | 6.00 pp |

- **Variability is small (~1 pp SD) and the ordering is stable across keys** — answers "absence of variability."
- **High hit rate ≠ good distinguisher**: PrimeTime highest hit rate, lowest recovery (winning margin 0.43 pp).
- **CacheBlitz ≈ Sweep**: 15.50 vs 15.30 nibbles is within the between-key SD; the old byte-0 advantage largely averages out. Both beat PrimeTime.

## Layout
```
RESULTS_concern3.md          full results + honest reading
figures/multikey.png/.pdf    3-panel: hit rate, nibble recovery, margin (mean±SD)
data/
  multikey_summary.json      aggregated per-preset stats (+ per-key breakdown)
  manifest.json              20 keys, seeds, run status
  mk_data/*.csv.gz           raw per-trial hit/miss, 60 runs (gzipped)
  collect.log
src/
  collect_multikey.py        driver: 20 keys x 3 presets, retry + completeness
  analyze_multikey.py        distinguisher + aggregation (uses analyze.py scorer)
  make_multikey_figure.py
```
Harness changes (in repo-root `attack.c`, backward compatible): optional
`argv[4]` seed and `argv[5]` hex key for the key sweep; `ps_evset` retry budget
raised 25→400 to survive external CPU contention. None alter the hit/miss
measurement.

## Reproduce
```
python3 concern_3/src/collect_multikey.py mk_data 20 300
python3 concern_3/src/analyze_multikey.py mk_data
python3 concern_3/src/make_multikey_figure.py
```
