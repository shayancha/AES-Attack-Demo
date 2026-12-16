# Concern 2 (Reviewer 2) — search cost & length-vs-reliability

Two experiments answering Reviewer 2:

1. **Search cost** — how much compute does each method spend to *find* its
   attack primitive? CacheBlitz (RL training) vs PrimeTime (Prime+Scope
   eviction-set construction). No RL on the PrimeTime side.
2. **Length vs reliability** — extend Concern B's two-point EVr comparison
   (CacheBlitz 20 accesses ≈ 86 %, PrimeTime 80 accesses ≈ 98 %) into full
   EVr-vs-length curves by **replaying prefixes** of the fixed, EVr-optimized
   sequences. Pure replay, no retraining.

Hardware: shared containerized Intel i7-6700 (Skylake), 16-way inclusive LLC,
`HUGE_PAGES_AVAILABLE=0`. Both methods optimize **EVr only** (not EVCr); the
PrimeTime side is the Prime+Probe/CacheControl pipeline, as in Concerns B/E/F.

---

## Experiment 1 — search cost

**What each method actually searches is different, and that is the finding.**

* **CacheBlitz** searches the attacker **access sequence** (ordering + length)
  with PPO over the real-hardware environment. Cost is read directly from the
  training logs (`CacheBlitz/src/rlmeta_n/outputs/...`).
* **PrimeTime / Prime+Scope** does **not** search a sequence. Its prime pattern
  is a fixed template; the only search it performs is **eviction-set
  construction** — `ps_evset()` probes a pool of candidate congruent lines,
  timing the victim after each, then extend/reduce to a minimal set. We
  instrumented `ps_evset` (`src/ps_evset_inc_counted.c`, counters added) and
  ran it over 25 independent builds (`src/ps_search_cost.c`).

Note that eviction-set construction is a cost **both** methods pay at deploy
time (CacheBlitz's own harness calls `ps_evset` too). So the honest accounting
is: *common* cost = one `ps_evset` build; CacheBlitz-*only* extra = RL training;
PrimeTime-*only* extra ≈ 0 (fixed pattern).

### Results

| | CacheBlitz (RL training) | PrimeTime (evset search) |
|---|---|---|
| Wall-clock to obtain primitive | **27.0 h** (97,137 s) | **20 ms median** (80 ms mean, ≤ 1 s) |
| Hardware/env interactions | **573,874** env steps (233k train + 341k eval) | **~425k** candidate probe-reads/build |
| What is searched | access **sequence** (ordering, length) | eviction-**set** membership only |
| Outcome | return 0.755 at epoch 233 (still improving) | minimal 16-line set, **100 % of 25 builds** |

* Canonical CacheBlitz run: `2026-07-10/real_hardware_16_addrs` (16-addr,
  16-way — matches Concern B geometry). **Across all 22 real-hardware training
  runs the range is 1.8–72.7 h and ~21k–782k training env steps**; none is
  cheap.
* PrimeTime search wall-clock: median 19.9 ms, mean 79.9 ms, max 988 ms over 25
  builds; every build returned a minimal 16-line eviction set. Candidate-probe
  counts vary widely (26k–4.8M) because of pool wrap-around retries under cache
  noise, but each probe is a single timed read, so wall-clock stays sub-second.

**Wall-clock ratio ≈ 1.2 × 10⁶×** (27 h vs 20 ms). The env-interaction *counts*
are within ~1.4× of each other, but the per-interaction cost is not comparable:
a CacheBlitz env step is a full timed episode interaction through IPC + model
inference (~11 steps/s), whereas a `ps_evset` probe is one `time_mread`.

Figure: `figures/search_cost.png`.

### Honest reading
CacheBlitz's search is **~6 orders of magnitude more expensive** in wall-clock
than PrimeTime's, because it searches a far larger space (access orderings) with
model-based RL, on real hardware, rather than using a fixed prime template plus
cheap eviction-set construction. The paper should state this cost plainly. What
the extra search buys is examined next (and in Concerns B/F): **shorter
sequences at comparable EVr**, not better AES trace-efficiency or lower
end-to-end attack time.

---

## Experiment 2 — length vs reliability

We extracted the attacker prime accesses (R1) from each fixed sequence and
replayed **prefixes** of length `L`, bracketed by a victim load and reload:
`[victim load] → first L primes → [victim reload]`, EVr = fraction of trials
whose reload **misses** the LLC. One eviction set is built per seed and shared
by every (method, length) cell, visited in randomized order each trial (drift
control). **16 independent eviction-set builds × 250 trials per length = 4,000
samples/cell.** Code: `src/evr_length.c`, `src/analyze_length.py`.

### Results (EVr, mean over seeds, 95 % CI)

| Method | plateau EVr | length at plateau | length to 50 % | to 80 % | to 90 % | to 95 % |
|---|---|---|---|---|---|---|
| **Sweep** (naive) | 0.845 [0.815, 0.874] | 16 | 16 | 16 | never | never |
| **CacheBlitz** | 0.836 [0.810, 0.863] | 20 (jumps at 18) | 18 | 18 | never | never |
| **PrimeTime** | 0.977 [0.971, 0.983] | 80 | 40 | 64 | 64 | 80 |

Full curve in `data/length_curve.json`; figure `figures/length_reliability.png`.

Key shape: **EVr is a coverage step function.** All three methods sit at ~1 %
EVr until the prefix has accessed enough *distinct* congruent lines to fill the
16-way set, then jump:

* **Sweep** jumps at L=16 (its 0..15 are exactly 16 distinct lines).
* **CacheBlitz** jumps at L=18 — its ordering repeats line 2 three times, so it
  needs 2 extra accesses to cover 16 distinct lines.
* **PrimeTime** climbs gradually (0.63 at 40 → 0.80 at 56 → 0.91 at 64 → 0.98 at
  80): its pattern spends accesses on reinforcement/scope rather than fresh
  coverage, and the second pass (L>40) is what reinforces the eviction above the
  minimal-set ceiling.

These curves reproduce Concern B's two points (CacheBlitz@20 = 0.836 here vs
0.860 there; PrimeTime@80 = 0.977 vs 0.976 — consistent within the shared-host
noise).

### Honest reading
1. **On EVr-vs-length alone, CacheBlitz does not beat naive Sweep.** Both
   plateau at the *same* reliability (~0.84), and Sweep actually reaches it 2
   accesses sooner (16 vs 18). CacheBlitz's reported edge over Sweep is **not**
   visible in eviction reliability; it comes from the AES distinguishing-spread
   at low trace budgets (Concern F), a different axis.
2. **There is a real length–reliability trade-off, and CacheBlitz sits at the
   short/less-reliable end.** A minimal-length prime (CacheBlitz/Sweep, ~16–20
   accesses) evicts ~84 % of the time on this noisy shared host; only
   PrimeTime's 4× longer, reinforced prime (80 accesses) breaks 0.90 and reaches
   ~0.98. CacheBlitz buys **4× shorter** at a **~14-point EVr cost** (0.84 vs
   0.98, non-overlapping CIs) — the same trade-off Concern B reported, now shown
   as a full curve.
3. CacheBlitz cannot reach PrimeTime's reliability by being run longer: its
   fixed 20-access sequence plateaus. Reaching ≥90 % EVr on this host requires a
   reinforced pattern like PrimeTime's; that is a length cost, not something the
   RL sequence provides.

### Caveats
* Shared containerized i7-6700 inflates variance; the ~0.84 minimal-set ceiling
  is host/noise-dependent (a quiet machine would push it higher).
* This replays the *fixed* published sequences at truncated lengths; it does not
  re-run the RL fuzzer or PrimeTime's search at each length (that is Experiment
  1's concern, and retraining per length was out of scope).
* PrimeTime's scope sentinel line ("20") is mapped onto attacker line 0, exactly
  as in the Concern B/F harness.
