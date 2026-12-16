# Concern F — AES trace-count sweep, independent keys, confidence intervals

Response to reviewer-1 concern F. AES-128 T-table Prime+Probe partial-key
recovery (upper nibble of each of the 16 key bytes = 64 bits), swept over
50..8000 traces/nibble for three Prime presets (`sweep`, `cacheblitz`,
`primetime`) across 20 independent random keys, on the paper's i7-6700
(16-way inclusive LLC). Method order randomized per key (temporal-drift
control); 95% CIs over keys (bootstrap for partial recovery, Wilson for
full-key).

See **`RESULTS_concernF.md`** for the full writeup, tables, findings, and
complete per-run results.

## Contents

| Path | What |
|---|---|
| `RESULTS_concernF.md` | Full writeup: methodology, Tables F1–F3, key findings, per-run results |
| `concernF.tex` | Drop-in LaTeX figure + table for the Springer manuscript |
| `aes_trace_sweep.pdf` / `.png` | 3-panel figure (recovery vs traces, full-key rate vs traces, recovery vs wall-clock) |
| `sweep_curve.csv` | Aggregated curve: per (method, N) partial/full recovery + 95% CIs |
| `per_run.csv` | Per (key, method) final-budget nibbles recovered + per-byte correctness mask |
| `results.json` | Everything machine-readable (grid, curve, per-run) |
| `timing.json` | Wall-clock model (shared fixed cost + per-method marginal) |
| `manifest.json` | Run manifest: the 20 keys, per-run seeds, randomized method orders, timings, return codes |
| `raw_traces/*.csv.gz` | Raw per-trace logs, one per (key, method): `key_byte,table,nibble,plaintext_byte,hit`. Gzipped (~3.4 MB each; 25 MB uncompressed) |
| `collect.py` | Data-collection driver (independent keys, randomized order, 8000 traces/nibble) |
| `analyze_sweep.py` | Prefix-subsample analyzer → recovery curve + CIs (pure stdlib) |
| `timing_calib.py` | Per-method wall-clock calibration |
| `make_figure.py` | Figure renderer (matplotlib) |
| `report_gen.py` | Emits `RESULTS_concernF.md` + `concernF.tex` from the data |

## Reproduce

```sh
# from the repo root; builds the key/seed-enabled attacker
make
python3 concern_f/collect.py concern_f/sweep_data 20 8000   # ~10 min, 60 runs
python3 concern_f/analyze_sweep.py concern_f/sweep_data     # recovery + CIs
python3 concern_f/timing_calib.py concern_f/sweep_data      # wall-clock model
python3 concern_f/make_figure.py concern_f/sweep_data       # figure (needs matplotlib)
python3 concern_f/report_gen.py concern_f/sweep_data        # writeup + LaTeX
```

To re-score the shipped raw traces instead of recollecting:

```sh
cd concern_f && mkdir -p sweep_data && cp manifest.json sweep_data/
for f in raw_traces/*.csv.gz; do gunzip -c "$f" > "sweep_data/$(basename "${f%.gz}")"; done
python3 analyze_sweep.py sweep_data
```

The collection depends on the `key` (argv[4]) and RNG-`seed` (argv[5])
arguments added to `attack.c`, and on the eviction-set retry cap raised
25 → 2000 there (both in the same commit as this directory).
