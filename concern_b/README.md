# Concern B — matched-objective (EVr) comparison, CacheBlitz vs PrimeTime

Response to reviewer-1 concern B. Both CacheBlitz and the baseline optimize
**eviction rate (EVr) only** — the baseline is the Prime+Scope authors'
*Prime+Probe* PrimeTime (EVr objective, not the Prime+Scope EVCr objective).
We compare them on **eviction alone**, under one success criterion (victim
reload misses the inclusive LLC), the same search/evaluation budget, and the
same timing wrapper — in **simulation and on the real i7-6700**.

See **`RESULTS_concernB.md`** for the full writeup and tables.

## Headline

| | CacheBlitz | PrimeTime (P+P) |
|---|---|---|
| Hardware EVr (25 eviction sets) | 0.86 [0.80, 0.91] | 0.98 [0.96, 0.99] |
| Attacker accesses | 20 | 80 |
| Median cycles | ~5 800 | ~9 350 |
| Simulation EVr (all 4 LLC configs) | 1.00 | 1.00 |
| Sim accesses → full eviction | 12–18 | 26–36 |

CacheBlitz reaches the same (perfect) eviction in simulation with ~½ the
accesses; on hardware it is 4× shorter / 1.6× cheaper in cycles for a modest
~12-point eviction-reliability cost. The comparison is matched (both EVr-only).

## Contents

| Path | What |
|---|---|
| `RESULTS_concernB.md` | Full writeup, hardware + simulation tables, findings |
| `evr_compare.pdf` / `.png` | 3-panel figure (hardware EVr; sim EVr-vs-length; sim accesses-to-full-eviction) |
| `evr_summary.json` | Aggregated hardware EVr + CIs + cycles |
| `manifest.json` | Hardware run manifest (per-run seeds, per-run EVr, timings) |
| `sim_evr.json` | Simulation results incl. per-config prefix curves |
| `raw_hardware/run*.csv.gz` | Raw per-trial hardware logs: `trial,method,seq_len,evicted,final_latency,total_cycles` |
| `evr_compare.c` | Hardware harness (lives in `/CacheControl`): one calibration + one eviction set, CacheBlitz/PrimeTime interleaved in randomized order; victim reads the `ps_evset` target |
| `sim_evr.py` | Simulation harness (uses the `/CacheBlitz` simulator) |
| `collect_evr.py` / `analyze_evr.py` | Hardware driver (independent eviction sets) / aggregator + CIs |
| `report_gen_evr.py` / `make_evr_figure.py` | Writeup+LaTeX / figure generators |

## Method notes

- **Eviction success** = the victim's reload of its monitored line misses the
  inclusive LLC (so the attacker's prime evicted it, hence from the victim's
  private caches too).
- **Hardware** was run on a **containerized, shared i7-6700** (no huge pages),
  which inflates variance (one run dips to EVr 0.28); a dedicated host would
  give tighter CacheBlitz numbers.
- **Simulation** replays the hardware `cb_1.txt`/`pt_1.txt` sequences across
  the Tables 8–9 LLC family (LRU/BRRIP × 12/16-way); LRU is deterministic,
  BRRIP stochastic (EVr is a rate over 2000 trials there).
- `evr_compare.c` is a new harness written for this experiment; confirm it
  matches the original measurement pipeline before using its numbers in the
  camera-ready.

## Reproduce

```sh
# hardware (from /CacheControl, build evr_compare.c into ./evr_compare)
python3 collect_evr.py evr_data 25 400      # 25 independent eviction sets
python3 analyze_evr.py evr_data             # EVr + bootstrap CIs + cycles
# simulation
/root/miniconda3/envs/py38/bin/python sim_evr.py sim_evr.json
# writeup + figure
python3 report_gen_evr.py .
<py38>/python make_evr_figure.py .
```
