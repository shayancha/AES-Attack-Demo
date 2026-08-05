# AES T-table Prime+Probe Key-Recovery Demo

A working Prime+Probe key-recovery attack against a real AES-128 T-table
encryption oracle, built on the same LLC eviction-set construction
(`ps_evset`, from `/CacheControl/evsets`) that CacheBlitz uses to produce
sequences like `/CacheControl/sequences/cb_1.txt`. Recovers the top nibble
of all 16 AES-128 key bytes (64 of 128 key bits), mirroring the scope of
the "Traditional Attack" baseline benchmarked in PrimeScope Sec. 6.4
(Purnal, Turan, Verbauwhede 2021).

## Relationship to `cb_1.txt` and PrimeScope

`cb_1.txt` demonstrates a single Prime step: R1 sweeps a congruent address
pool once, which evicts a victim address (R2, index 0) from cache. That is
the eviction *primitive* this attack is built on, generalized in two ways:

1. **Real victim, real target lines.** `cb_1.txt`'s R1/R2 are both slices
   of one eviction set for one synthetic target (`shared_mem[0]`) inside a
   single process -- there's no real second process or real secret data.
   This demo forks an actual victim process running AES-128 T-table
   encryption, and builds eviction sets against the *actual* addresses of
   `Te0..Te3` table lines the victim dereferences (see "Shared table
   memory" below).
2. **Many sets, not one.** `cb_1.txt` evicts one address. This attack
   builds one eviction set per candidate table line -- 16 lines x 4 tables
   = up to 64 sets, though each key byte only needs the 16 lines of its
   own `Te_{i mod 4}`.
3. **Selectable Prime pattern, not a fixed flat sweep.** The Prime step
   supports three interchangeable presets (`sweep` / `cacheblitz` /
   `primetime`, selected via `argv[3]`) -- see "Prime-pattern presets"
   below. The choice of pattern measurably changes the attack's signal
   quality, sometimes for the worse: see "Expected signal size" below.

This is **Prime+Probe, not Prime+Scope**: each trace does one Prime sweep,
one victim trigger, and one Probe scan yielding a binary hit/miss --
matching `cb_1.txt`'s structure (single prime sweep, no fixed L1 scope
line repeatedly re-probed for cycle-level eviction timing). Prime+Scope's
differential-timing technique is what let the PrimeScope paper cut trace
counts 5-25x; without it, this demo needs the larger trace counts typical
of classical Prime+Probe (see "Expected signal size" below).

## Files

- `aes_tables.{c,h}` -- standalone AES-128 T-table implementation. Tables
  are generated at runtime from the S-box definition (not pasted as
  literals) to rule out transcription errors. Functions take explicit
  `Sbox`/`Te0..Te3` pointers rather than using file-scope globals, so the
  caller can place the one and only copy of the tables in shared memory.
- `victim.{c,h}` -- the victim process (R2): waits for a plaintext in a
  shared control block, encrypts it with a round key that is expanded
  fresh in the child after `fork()` and never written to shared memory,
  signals completion.
- `attack.c` -- the attacker process (R1) and driver: forks the victim,
  calibrates cache timing thresholds, builds one LLC eviction set per
  monitored table line via `ps_evset` (same routine CacheBlitz/
  CacheControl use), runs the Prime+Probe trace loop, writes a CSV trace
  log.
- `analyze.py` -- offline distinguisher: scores the 16 nibble hypotheses
  per key byte from the trace log and reports the recovered top nibble of
  each byte plus (optionally) accuracy against a known ground-truth key.
- `attack_config.h` -- includes `/CacheControl/configuration.h` directly
  (does not duplicate its constants) so eviction-set geometry can never
  silently drift from what `evsets/evset_construct.c` itself was compiled
  against.

## Shared table memory (why the eviction sets are real)

`Sbox`, `Te0`, `Te1`, `Te2`, `Te3` are each `mmap(MAP_SHARED)` in the
attacker process *before* `fork()`. The victim (forked child) uses
pointers into that exact mapping -- not a private copy -- so an eviction
set the attacker builds against `&Te0[16*M]` is provably an eviction set
against an address the victim's `AES_encrypt` actually dereferences. The
round key is the only thing that stays private: it is expanded inside the
child after `fork()`, never touches the shared mapping, and the parent's
copy of the plaintext key material is only used for printing ground truth
for grading at the end of a run.

## Attack loop

For each key byte `i` (0..15), table `j = i mod 4`:

1. Build 16 eviction sets, one per candidate nibble `M`, each targeting
   `&Te_j[16*M]` (the 64B line covering table entries `Te_j[16*M .. 16*M+15]`).
2. For each `M`, run `traces_per_key_byte` independent rounds:
   - **Prime**: replay the selected preset pattern (see below) over the
     `M`-th eviction set.
   - **Trigger**: signal the victim to encrypt one plaintext block where
     byte `i` is fixed to a known value `p_i` and the other 15 bytes are
     randomized (known-plaintext model).
   - **Probe**: scan the same eviction set; log a hit if any address in it
     is slow (evicted).
3. Write `key_byte,table,nibble,plaintext_byte,hit` rows to `traces.csv`.

`analyze.py` then scores, for each key byte, all 16 hypotheses for
`top_nibble(k_i)` by hit rate across traces where that hypothesis predicts
a round-1 access, and picks the argmax.

## Prime-pattern presets

Select with a third CLI argument: `./aes_attack <traces> <out.csv> <preset>`,
default `cacheblitz`.

- **`sweep`** -- a flat, single pass over the `M`-th eviction set:
  `evset[0], evset[1], ..., evset[LLC_WAYS-1]`.
- **`cacheblitz`** (default) -- `CACHEBLITZ_SEQ` in `attack.c`: a
  CacheBlitz-discovered, non-monotonic index sequence over the same
  16-address set (indices revisited up to 3x, in an RL-learned order
  rather than 0..15), generalizing the single-set pattern demonstrated in
  `cb_1.txt`.
- **`primetime`** -- `PRIMETIME_SEQ` in `attack.c`: a PrimeTime-generated
  pattern that interleaves groups of 4 congruent addresses with repeated
  accesses to the scope/target line itself (the actual monitored address,
  `&Te_j[16*M]` -- not a member of `evset[]`), the whole 80-access block
  built from two repetitions of a 40-access unit. This preset is the only
  one that ever touches the target address directly during Prime.

**These are not interchangeable in outcome** -- see "Expected signal
size" for a measured comparison; `primetime` in particular performs
markedly worse for this attack despite having the highest raw hit rate.

## A load-bearing implementation detail: eviction-set size must equal `LLC_WAYS`

Eviction sets here are built with `ps_evset(..., n=LLC_WAYS, ...)`, **not**
some larger "for robustness" pool size. This matters more than it looks:
priming a set of `N` mutually-congruent addresses can only keep
`min(N, LLC_WAYS)` of them cache-resident afterward, since they all map to
the same LLC set. If `N > LLC_WAYS` (e.g. the 24-address pools used
elsewhere in CacheControl for extra construction robustness), the Prime
loop's own later accesses evict its own earlier accesses -- so a Probe
that flags "hit" whenever *any* set member is slow will report a hit on
essentially every trial, independent of victim behavior. This was caught
empirically during development: a 24-address/16-way configuration gave a
100%-hit-rate floor even when the victim process was forked but made to do
*nothing at all* (no AES call, just flipping a synchronization flag).
Rebuilding sets at exactly `LLC_WAYS` brought the no-victim-activity false
positive rate down to ~2-3%, in line with expectations.

## Expected signal size and trace counts

Because the Probe happens after the *entire* 10-round AES call (this is
plain Prime+Probe, not round-synchronized), later rounds' table accesses
contaminate the measurement: a monitored line can be evicted by rounds
2-10 even when round 1 never touched it. PrimeScope's own numbers for the
classical attack reflect this -- the "wrong nibble" baseline hit rate is
92.5%, not near 0%, against a 100% hit rate for the correct nibble (Sec.
6.4).

All three presets were measured on this codebase (i7-6700, 16-way
inclusive LLC), 300 traces/nibble unless noted:

| Preset       | Overall hit rate | Per-nibble spread (key byte 0) | 16/16-nibble recovery |
|--------------|-------------------|--------------------------------|------------------------|
| `sweep`      | ~96.2%            | 95.3-100% (4.7 pts)             | 14/16 @ 300; full recovery needed ~8000/nibble in an earlier run |
| `cacheblitz` | ~92.0-92.3%       | 91.0-97.3% (6.3 pts)            | **16/16 @ 200-300**, reproduced across repeated runs |
| `primetime`  | ~99.0%            | 99.0-100% (1.0 pt)              | **3/16 @ 300** -- close to chance (1/16 expected by pure guessing) |

The pattern is legible once you look at the spread rather than the
absolute hit rate: `analyze.py`'s distinguisher needs *separation between
nibble hypotheses*, not a low hit rate per se. `primetime`'s repeated
direct touches of the scope/target address (interleaved with the
congruent-address accesses) push every nibble's hit rate up near 100%
almost uniformly, which is a highly effective *eviction* pattern but a
poor *distinguishing* one -- it destroys almost all of the differential
signal Prime+Probe depends on. `cacheblitz`'s non-monotonic, repeat-visit
pattern over evset members only (no direct target touches) gives the
widest spread and matches PrimeScope's own reported ~92.5% classical
baseline most closely; it is the default preset for this reason.

Practical implications:
- Not every plausible-looking CacheBlitz/PrimeScope-style sequence
  transfers to a better Prime+Probe distinguisher -- `primetime`'s result
  is a genuine negative finding, not a bug in the harness (verified: its
  per-nibble hit rates are correctly ordered but nearly indistinguishable,
  which is exactly the failure mode you'd expect from signal being
  swamped by prime-induced noise rather than from a broken measurement).
- If you swap in a different CacheBlitz- or PrimeTime-generated sequence,
  measure its per-nibble spread (not just its overall hit rate) before
  trusting it to converge.
- Very small `traces_per_key_byte` values will not reliably converge
  regardless of preset; if `analyze.py` reports near-uniform confidence
  across hypotheses, increase the trace count (or, per the table above,
  reconsider the preset).

## Usage

```
make
./aes_attack <traces_per_key_byte> <output_csv> [sweep|cacheblitz|primetime]
python3 analyze.py <output_csv> --key 2b7e151628aed2a6abf7158809cf4f3c
```

Defaults: `traces_per_key_byte=2000`, `output_csv=traces.csv`,
preset=`cacheblitz`.

The ground-truth key is fixed in `attack.c` (`secret_key`) purely so the
demo is self-gradable; `analyze.py --key` is optional and only used for
grading, not by the attack itself. Runtime scales as
`16 key bytes x 16 nibbles x traces_per_key_byte` AES encryptions, each
preceded/followed by one Prime (preset-dependent length) and an
`LLC_WAYS`-sized Probe. With the default `cacheblitz` preset,
`traces_per_key_byte=200-500` reliably recovers all 64 bits (see "Expected
signal size" above); the default of 2000 leaves comfortable margin. Do
not expect `primetime` to converge regardless of trace count -- see the
comparison above.

`ps_evset` construction can occasionally fail transiently (observed
during development, unrelated to the Prime preset); `attack.c` retries
internally up to 25 times per set and exits with `evset build failed`
only if all retries are exhausted -- simply rerun in that case.

## Known limitations

- This is whole-encryption Prime+Probe, not the round-synchronized or
  timing-based variants that give better trace efficiency (Prime+Scope,
  or a differential-time Prime+Probe). Extending to either is future work
  and would let the demo recover keys with far fewer traces, matching
  PrimeScope's reported 5-25x (Prime+Scope) or partial (differential-time
  Prime+Probe) improvements.
- Only the top nibble of each key byte is recovered (64/128 bits), which
  is the documented ceiling for a first-round T-table access-pattern
  attack; full-key recovery needs the analogous last-round attack or
  brute-forcing the residual nibble space, as in the original work this
  reproduces.
