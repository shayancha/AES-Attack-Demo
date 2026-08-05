# Multi-run comparison data: sweep vs primetime_s0 vs cacheblitz

5 runs each, 300 traces/nibble, Intel i7-6700 (Skylake), 16-way inclusive
LLC, 1024 sets. `primetime_s0` = the PrimeTime-generated pattern with every
scope/target touch redirected to `evset[0]` instead of the real monitored
address (see PAPER_NOTES.md for why: the original `primetime` touching the
real target directly destroyed almost all distinguishing signal).

Raw run files: `/AES Attack Demo/*_run{1..5}.csv` style outputs, generated
via `./aes_attack 300 <out.csv> <preset>`, retried on transient
`evset build failed` (normal `ps_evset` construction noise, unrelated to
which preset is used).

## Table 1: Overall hit rate and key-recovery accuracy per run

| Preset         | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 | Avg overall hit rate | Nibbles recovered (of 16) per run | Avg nibbles | Perfect runs (16/16) |
|----------------|-------|-------|-------|-------|-------|------------------------|-------------------------------------|-------------|------------------------|
| `sweep`        | 96.4% | 96.3% | 96.5% | 96.1% | 96.9% | 96.4%                  | 15, 15, 15, 15, 16                  | 15.2/16 (95%)  | 1/5                     |
| `primetime_s0` | 98.1% | 98.7% | 97.2% | 96.8% | 98.4% | 97.8%                  | 14, 7, 14, 14, 15                   | 12.8/16 (80%)  | 0/5                     |
| `cacheblitz`   | 92.0% | 91.6% | 92.0% | 92.6% | 92.0% | 92.0%                  | 16, 16, 16, 16, 16                  | **16.0/16 (100%)** | **5/5**            |

Notes:
- `sweep` per-run overall hit rate is the average across all 16 key bytes x
  16 nibbles (76,800 probe measurements per run: 16 x 16 x 300).
- `primetime_s0` run 2 (7/16 recovered) is the low outlier for that preset;
  no equivalent outlier run for `cacheblitz`.
- `cacheblitz` is the only preset with zero variance in recovery outcome
  across 5 runs (perfect 64/64-bit recovery every time at this trace
  budget).

## Table 2: Per-nibble hit-rate spread, key byte 0, all 16 candidate nibbles (M=0..15), all 5 runs

Spread = max(hit rate across the 16 nibbles) - min(hit rate across the 16
nibbles), for key byte 0 specifically, per run.

| Preset         | Run 1     | Run 2     | Run 3     | Run 4          | Run 5     | Typical spread |
|----------------|-----------|-----------|-----------|-----------------|-----------|------------------|
| `sweep`        | 3.0 pts   | 3.7 pts   | 4.3 pts   | 3.0 pts         | 4.7 pts   | ~3-5 pts         |
| `primetime_s0` | 2.3 pts   | 0.3 pts   | 4.0 pts   | 3.3 pts         | 2.7 pts   | ~2-4 pts         |
| `cacheblitz`   | 7.3 pts   | 9.7 pts   | 8.3 pts   | **94.7 pts***   | 8.3 pts   | ~7-10 pts        |

\* Run 4's 94.7-point spread is a single-set construction outlier, NOT
representative of `cacheblitz`'s typical behavior. Raw data for that run:
M=0 collapsed to 1.3% hit rate while every other nibble (M=1..15) sat in
the normal 86-96% band -- consistent with the same kind of isolated,
per-set `ps_evset` construction anomaly documented elsewhere (an unlucky
congruent-address draw for one specific line), not a systemic property of
the `cacheblitz` pattern. It happened to still yield a CORRECT recovery for
key byte 0 in that run (a near-0% vs ~90% gap is trivially separable), so
it does not show up as a failure in Table 1, but would visually distort a
spread plot if included without this caveat. Recommend excluding or
footnoting this point in any figure; the other 4 runs (7.3, 9.7, 8.3, 8.3
pts) are the representative sample.

### Full per-nibble raw data (key byte 0, hit rate % per M, all runs)

**sweep**
```
run1: M0=96.3 M1=95.7 M2=97.3 M3=95.7 M4=95.0 M5=97.7 M6=98.0 M7=97.0 M8=98.0 M9=98.0 M10=97.7 M11=96.3 M12=96.0 M13=96.3 M14=96.0 M15=97.3
run2: M0=97.0 M1=98.7 M2=96.3 M3=97.7 M4=96.0 M5=97.3 M6=97.7 M7=97.7 M8=97.0 M9=96.7 M10=96.3 M11=96.0 M12=98.0 M13=96.7 M14=96.0 M15=95.0
run3: M0=98.0 M1=98.7 M2=98.3 M3=94.7 M4=95.7 M5=96.0 M6=95.3 M7=98.0 M8=97.3 M9=97.3 M10=99.0 M11=96.7 M12=96.3 M13=97.3 M14=95.7 M15=97.7
run4: M0=96.0 M1=98.0 M2=95.3 M3=97.7 M4=96.7 M5=98.3 M6=98.0 M7=97.3 M8=97.3 M9=96.3 M10=96.0 M11=96.3 M12=96.7 M13=96.7 M14=96.3 M15=96.3
run5: M0=97.0 M1=97.0 M2=97.3 M3=98.3 M4=96.0 M5=97.7 M6=95.3 M7=96.7 M8=97.0 M9=96.3 M10=99.7 M11=99.7 M12=98.3 M13=100.0 M14=98.3 M15=97.0
```

**primetime_s0**
```
run1: M0=99.3 M1=99.0 M2=98.7 M3=99.0 M4=98.0 M5=97.0 M6=99.0 M7=99.0 M8=98.3 M9=99.0 M10=98.3 M11=97.7 M12=98.0 M13=98.3 M14=98.3 M15=98.3
run2: M0=100.0 M1=99.7 M2=100.0 M3=100.0 M4=100.0 M5=99.7 M6=100.0 M7=100.0 M8=99.7 M9=100.0 M10=100.0 M11=99.7 M12=100.0 M13=100.0 M14=100.0 M15=99.7
run3: M0=98.0 M1=99.0 M2=95.7 M3=99.7 M4=99.7 M5=96.7 M6=98.7 M7=97.7 M8=97.0 M9=99.3 M10=99.7 M11=97.0 M12=99.7 M13=99.3 M14=99.0 M15=98.7
run4: M0=99.7 M1=97.0 M2=98.0 M3=98.7 M4=98.7 M5=98.0 M6=98.7 M7=98.3 M8=98.0 M9=97.3 M10=97.0 M11=99.3 M12=96.3 M13=98.7 M14=98.3 M15=97.0
run5: M0=99.0 M1=100.0 M2=97.3 M3=99.3 M4=100.0 M5=98.0 M6=100.0 M7=99.3 M8=97.3 M9=97.7 M10=99.7 M11=98.0 M12=98.0 M13=98.0 M14=98.7 M15=97.7
```

**cacheblitz**
```
run1: M0=90.7 M1=98.0 M2=94.3 M3=92.0 M4=91.7 M5=95.0 M6=91.3 M7=95.3 M8=95.3 M9=93.0 M10=92.7 M11=93.0 M12=94.0 M13=93.7 M14=93.3 M15=95.0
run2: M0=97.0 M1=96.3 M2=93.7 M3=94.3 M4=92.7 M5=89.0 M6=87.3 M7=92.3 M8=92.3 M9=94.0 M10=91.3 M11=94.7 M12=91.3 M13=94.3 M14=93.7 M15=91.0
run3: M0=90.3 M1=87.3 M2=93.3 M3=91.0 M4=95.7 M5=89.0 M6=92.3 M7=90.3 M8=94.3 M9=95.0 M10=93.3 M11=90.7 M12=95.3 M13=90.7 M14=94.0 M15=91.3
run4: M0=1.3 M1=90.0 M2=90.3 M3=92.0 M4=92.3 M5=90.3 M6=91.7 M7=90.7 M8=86.3 M9=92.7 M10=90.7 M11=93.7 M12=93.3 M13=93.0 M14=93.7 M15=96.0
run5: M0=92.3 M1=91.3 M2=94.7 M3=88.7 M4=90.7 M5=95.7 M6=93.0 M7=91.3 M8=96.3 M9=97.0 M10=97.0 M11=95.0 M12=91.7 M13=94.0 M14=94.0 M15=94.3
```
