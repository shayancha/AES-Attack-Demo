# concern_2 — Reviewer 2: search cost & length-vs-reliability

Two experiments. Full write-up and honest reading: **`RESULTS_concern2.md`**.

1. **Search cost** — compute to *find* the attack primitive. CacheBlitz RL
   training (27.0 h, ~574k env interactions, from logs) vs PrimeTime/Prime+Scope
   eviction-set construction (20 ms median, minimal 16-line set every build,
   measured). ~10⁶× wall-clock gap. The two search *different* things:
   CacheBlitz the access sequence, PrimeTime only the eviction set (fixed prime
   pattern). → `figures/search_cost.png`
2. **Length vs reliability** — Concern B's two EVr points extended to full
   curves by replaying **prefixes** of the fixed EVr-optimized sequences (no
   retraining). EVr is a coverage step function: Sweep and CacheBlitz tie at a
   ~0.84 plateau (16 vs 18 accesses); only PrimeTime (80 accesses, reinforced)
   reaches ~0.98. → `figures/length_reliability.png`

## Layout
```
RESULTS_concern2.md         full results + honest reading
figures/
  search_cost.png/.pdf      exp 1: wall-clock & env-interaction bars (log scale)
  length_reliability.png/.pdf  exp 2: EVr-vs-length curves + accesses-to-threshold
data/
  search_cost_n16.csv       exp 1: per-build PrimeTime search cost (25 builds)
  search_cost_summary.json  exp 1: aggregated, incl. CacheBlitz log-derived numbers
  length_curve.json         exp 2: EVr per (method,length) with 95% CIs + thresholds
  len_data/seed*.csv        exp 2: raw per-trial evictions, 16 seeds (4000 samples/cell)
src/
  ps_search_cost.c          exp 1 driver: runs instrumented ps_evset over N builds
  ps_evset_inc_counted.c    exp 1: ps_evset with candidate/eval counters added
  evr_length.c              exp 2 harness: one evset/seed, replays all prefixes
  cb_1.txt pt_1.txt sweep_1.txt   the fixed sequences replayed
  analyze_length.py make_length_figure.py make_searchcost_figure.py
```

## Reproduce
Exp 1 (needs `/CacheControl` sources):
```
gcc -O2 -std=gnu99 -D_GNU_SOURCE -I/CacheControl -I/CacheControl/utils \
  -I/CacheControl/evsets -I/CacheControl/evsets/list -I/CacheControl/thresholds \
  -include /CacheControl/configuration.h -o ps_search_cost \
  src/ps_search_cost.c src/ps_evset_inc_counted.c \
  /CacheControl/thresholds/thresholds.c /CacheControl/utils/*.c \
  /CacheControl/evsets/list/*.c
./ps_search_cost 16 25 data/search_cost_n16.csv 30000
```
Exp 2 (same includes, link `evr_length.c` instead), then:
`python3 src/analyze_length.py && python3 src/make_length_figure.py`

## Headline (honest)
- CacheBlitz's search costs ~10⁶× more wall-clock than PrimeTime's (27 h vs
  20 ms); the paper should state this.
- On EVr-vs-length, CacheBlitz does **not** beat naive Sweep (same ~0.84
  plateau, Sweep reaches it 2 accesses sooner). CacheBlitz sits at the
  short/less-reliable end of a real trade-off; only PrimeTime's 4× longer,
  reinforced prime breaks 0.90. Its genuine edge is elsewhere (Concern F,
  low-trace AES distinguishing).
