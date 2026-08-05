# Notes for AES Prime+Probe paper section (context dump)

This file summarizes a working implementation and its empirical results, for
writing a paper section similar to PrimeScope (Purnal, Turan, Verbauwhede
2021) Section 6.4 "Side-Channel Attack on AES". Code lives at
`/AES Attack Demo` (attack.c, victim.c, aes_tables.c, analyze.py). Everything
below is grounded in code that was actually built and run, not aspirational.

## Background / starting point

The project (`CacheBlitz`) trains an RL agent to discover cache-eviction
access sequences against a real-hardware harness (`CacheControl`, a
Prime+Scope-derived eviction-set framework: congruent-address construction
via `ps_evset`, timing via `rdtscp`, cache geometry from `cache_info.h`).
A sample discovered sequence, `/CacheControl/sequences/cb_1.txt`, encodes a
single Prime step: agent R1 sweeps ~20 addresses in its congruent pool once,
which evicts a synthetic victim address (R2, index 0) from cache. This is a
demonstration of the eviction *primitive* only -- in `cb_1.txt`'s own
harness, "R1" and "R2" are both slices of ONE eviction set for ONE synthetic
target (`shared_mem[0]`) inside a SINGLE process. There is no real second
process and no real secret data in that demo.

The task: turn this eviction primitive into an actual AES-128 key-recovery
attack, modeled on PrimeScope Sec 6.4, and evaluate whether CacheBlitz- and
PrimeTime-style discovered access patterns help or hurt as the attack's
Prime step.

## What was actually built

A real two-process Prime+Probe attack:
- **Victim process** (forked child, pinned to a separate physical core):
  runs a standard AES-128 T-table encryption (`aes128_encrypt_traced` in
  `aes_tables.c`, tables generated at runtime from the S-box definition, not
  pasted as literals). Holds a secret round key, expanded fresh in the child
  after `fork()`, never written to shared memory.
  A `PR_SET_PDEATHSIG(SIGKILL)` is set in the child so it cannot outlive an
  abnormally-terminated attacker (this was a real bug found and fixed during
  development -- see Gotchas).
- **Attacker process** (parent, pinned to a separate physical core): forks
  the victim, calibrates cache-timing thresholds, builds LLC eviction sets
  via `ps_evset` (the SAME construction routine used to produce
  `cb_1.txt`), runs the Prime+Probe trace loop, writes a CSV log.
- **Shared table memory**: `Sbox`/`Te0..Te3` are `mmap(MAP_SHARED)` in the
  attacker BEFORE `fork()`; the victim uses pointers into that exact
  mapping (not a private copy). This is what makes the eviction sets
  provably real: an eviction set the attacker builds against
  `&Te_j[16*M]` is guaranteed to be an address the victim's AES_encrypt
  actually dereferences, not a synthetic stand-in.
- **Distinguisher** (`analyze.py`, offline): classical known-plaintext
  nibble-hypothesis scoring (Osvik-Shamir-Tromer / Bernstein-style, the
  same logic PrimeScope calls the "Traditional Attack" baseline it
  benchmarks Prime+Scope against).

### AES T-table structure being exploited

OpenSSL-style T-table AES-128 has four precomputed tables `Te0..Te3`, each
1KB = 16 cache lines (64B/line, 4 table entries per line since each entry
is a 4-byte word -> 16 entries per line). Round 1 computes:

    t0 = Te0[s0>>24] ^ Te1[(s1>>16)&0xff] ^ Te2[(s2>>8)&0xff] ^ Te3[s3&0xff] ^ rk[4]

where `s_i = p_i ^ k_i`. The table LINE touched by byte i in round 1 depends
only on the top 4 bits (nibble) of `s_i` (16 entries/line -> indexed by
nibble). This is why only the top nibble of each key byte is recoverable
from round-1 line-granularity access patterns: 64 of 128 AES-128 key bits.
Full-key recovery needs the analogous last-round attack or brute-forcing the
residual nibble space (standard, documented limitation of this attack
class, not specific to this implementation).

## Attack loop (as implemented)

For each key byte `i` (0..15), table `j = i mod 4`:

1. Build 16 eviction sets, one per candidate nibble `M` (0..15), each
   targeting `&Te_j[16*M]` (the line covering table entries
   `Te_j[16*M .. 16*M+15]`).
2. For each `M`, run `traces_per_key_byte` independent rounds:
   - **Prime**: apply the selected Prime pattern (see presets below) to
     the `M`-th eviction set.
   - **Trigger**: signal the victim to encrypt one plaintext block where
     byte `i` is fixed to a known value `p_i`, other 15 bytes randomized
     per trace (known-plaintext model, not chosen-plaintext-block).
   - **Probe**: scan the whole eviction set, timed; log a hit if ANY
     address is slow (evicted).
3. Log `key_byte,table,nibble,plaintext_byte,hit` rows to CSV.

### Distinguisher logic (`analyze.py`)

For each key byte `i`, each trace `(p_i, M, hit)` is evidence for hypothesis
`h = top_nibble(p_i) XOR M` (the hypothesis under which `Te_{i mod 4}[M]` is
guaranteed touched in round 1). Score each of the 16 hypotheses by hit rate
among its supporting traces; the correct hypothesis converges toward a
distinctly higher hit rate than wrong ones. Pick argmax per key byte.

## CRITICAL structural finding: one prime/probe round per set, not shared

Initial (buggy) design: prime all 16 candidate sets for a key byte, THEN
trigger the victim once, THEN probe all 16 sets. This is broken: priming 16
sets back-to-back means ~16*setsize accesses (plus a full AES call)
separate any given set's Prime from its own Probe -- more than enough
unrelated LLC traffic to self-evict that set regardless of victim behavior.
Measured: false-positive rate (probe reports "evicted" with NO victim
activity at all) went from ~1% for one isolated set to 100% once 16 sets
were interleaved in one shared prime/probe window.

**Fix**: run one full Prime -> Trigger -> Probe round per set, not shared
across all 16 candidates. Costs 16x more victim encryptions overall but
keeps each measurement clean. This is the current, correct implementation.

## CRITICAL sizing finding: eviction-set size must equal LLC_WAYS exactly

Eviction sets must be built with `n = LLC_WAYS` (16 on the test hardware),
NOT some larger "for robustness" pool size (e.g. 20 or 24, which CacheControl
uses elsewhere for extra construction robustness). Reason: priming N
mutually-congruent addresses can only keep `min(N, LLC_WAYS)` of them
cache-resident afterward, since they all map to the same associative set.
If N > LLC_WAYS, the Prime loop's own later accesses evict its own earlier
accesses, so a Probe that flags "hit" whenever ANY set member is slow
reports a hit on essentially every trial, independent of victim behavior.

Measured empirically: N=24 on a 16-way LLC gave a 100%-hit floor even when
the victim process was forked but made to do NOTHING (no AES call, just
flipping a synchronization flag, no memory touches at all). Rebuilding sets
at exactly N=LLC_WAYS=16 brought the no-victim-activity false-positive rate
down to ~2-3%, matching expectations for a well-constructed eviction set.

## Whole-encryption Prime+Probe: expected/achieved signal size

Because the Probe happens after the ENTIRE 10-round AES call completes
(this is plain Prime+Probe, not round-synchronized / not Prime+Scope),
later rounds' table accesses contaminate the measurement: a monitored line
can be evicted by rounds 2-10 even when round 1 never touched it. This
matches the literature: the classical attack's "wrong nibble" baseline hit
rate is NOT near 0%, it's close to 100% too, just slightly lower than the
correct nibble's rate -- the whole game is resolving a small percentage-point
gap, which is why classical Prime+Probe needs far more traces than
Prime+Scope's differential-timing variant (which resolves timing within a
single encryption, not just whole-encryption hit/miss).

Rough theoretical sanity check that was used to explain the observed
saturation: rounds 2-10 alone perform ~36 additional effectively-random
`Te0` accesses per encryption (4 lookups/round x 9 rounds, one table).
Probability NONE of 36 uniform-random draws over 16 lines hits a specific
line: `(15/16)^36 ~= 9.5%`, i.e. ~90.5% baseline hit rate from later rounds
ALONE, independent of round-1 behavior. Measured baselines (below) are in
this ballpark.

## Prime-pattern presets: three were implemented and empirically compared

Selectable via 3rd CLI arg to `./aes_attack <traces> <out.csv> <preset>`,
default `cacheblitz`. All operate on the same LLC_WAYS=16-address eviction
set per monitored line.

1. **`sweep`** -- flat single pass: `evset[0], evset[1], ..., evset[15]`.

2. **`cacheblitz`** (default) -- a CacheBlitz RL-discovered index sequence,
   generalizing `cb_1.txt`'s pattern to all 16 monitored sets:
   ```
   3, 13, 14, 9, 5, 6, 8, 2, 0, 15, 4, 1, 2, 11, 6, 7, 10, 12, 2, 14
   ```
   Non-monotonic, revisits some indices (2 three times; 6 and 14 twice),
   20 accesses total over 16 distinct addresses.

3. **`primetime`** -- a PrimeTime-generated pattern, transcribed from a
   user-provided 82-line sequence file (format: `<idx> R1`/`R2` per line,
   bracketed by `0 R2` at start/end as CacheBlitz-format boundary markers).
   The raw sequence referenced index "20" sixteen times -- clarified by the
   user as a placeholder for the SCOPE/TARGET line itself (i.e., re-touch
   the actual monitored address `&Te_j[16*M]` directly, not a member of the
   16-address `evset[]` array). Implemented as:
   ```
   0, TARGET, 1, TARGET, 2, 3, 0, 1, 2, 3,
   4, TARGET, 5, TARGET, 6, 7, 4, 5, 6, 7,
   8, TARGET, 9, TARGET, 10, 11, 8, 9, 10, 11,
   12, TARGET, 13, TARGET, 14, 15, 12, 13, 14, 15,
   [... repeated once more, 80 accesses total across 2 repetitions of a 40-access unit]
   ```
   TARGET = direct `maccess()` of `&Te_j[16*M]`, the real target address,
   NOT an eviction-set member. This is the only preset that ever touches
   the actual monitored address during Prime.

### Empirical comparison (i7-6700, Skylake, 16-way inclusive LLC, 1024 sets; 300 traces/nibble, 16 key bytes x 16 nibbles = 76,800 total probe measurements per preset run)

| Preset       | Overall hit rate | Per-nibble spread (key byte 0, min-max across the 16 hypotheses) | 16/16-nibble (64-bit) recovery |
|--------------|-------------------|--------------------------------------------------------------------|----------------------------------|
| `sweep`      | ~96.2%            | 95.3% - 100% (4.7 pts)                                              | 14/16 @ 300 traces; full recovery needed ~8000 traces/nibble in an earlier, separate run (2.05M total prime/trigger/probe rounds) |
| `cacheblitz` | ~92.0-92.3%       | 91.0% - 97.3% (6.3 pts)                                             | **16/16 @ 200-300 traces**, reproduced across repeated runs |
| `primetime`  | ~99.0%            | 99.0% - 100% (1.0 pt)                                               | **3/16 @ 300 traces** -- close to chance (1/16 expected by pure guessing = 6.25%) |

**Key interpretation**: a HIGH overall hit rate is not itself good --
`analyze.py`'s distinguisher needs SEPARATION between the 16 nibble
hypotheses' hit rates, not a low hit rate per se. `primetime`'s repeated
DIRECT touches of the target/scope address (interleaved with congruent-
address accesses) push every nibble's hit rate up near 100% almost
uniformly -- a highly effective eviction pattern, but a poor distinguishing
one, because it destroys almost all of the differential signal Prime+Probe
depends on. `cacheblitz`'s pattern (which only touches evset MEMBERS, never
the real target directly) gives the widest spread and is closest to
PrimeScope's own reported ~92.5% classical-attack baseline hit rate for
wrong nibbles (their Sec 6.4 reports 100% vs 92.5% for right vs wrong
nibble hypotheses under the traditional/Prime+Probe attack). This is why
`cacheblitz` is the default preset. `primetime`'s failure was verified to
be a genuine negative result (its per-nibble hit rates are correctly
ordered but nearly indistinguishable), not a harness bug -- process
lifecycle, eviction-set correctness, and the distinguisher itself were all
independently verified working via the other two presets and via targeted
isolation tests (see Gotchas).

### Reproducibility note

`ps_evset` construction can fail transiently (observed multiple times
during development, unrelated to which Prime preset is used) -- `attack.c`
retries internally up to 25 times per set and hard-exits with
"evset build failed" only if all retries are exhausted. This happened
occasionally in testing and a simple rerun always succeeded; it reflects
normal timing-based congruence-testing noise, not a design flaw.

## Threat model (draft, self-contained version -- not leaning heavily on citing PrimeScope's specific numbers)

> **Threat model.** We consider a co-tenant, cross-core cache contention
> attack in the classical Prime+Probe setting. The attacker and victim are
> separate, unprivileged OS processes running concurrently on the same
> physical machine, pinned to distinct physical cores (core 3 and core 1 in
> our setup) that share an inclusive last-level cache. The attacker has no
> special privileges and no access to the victim's address space or key
> material -- it observes only cache-contention side effects through timed
> accesses of its own memory. This is the standard prerequisite for LLC
> contention attacks: co-residency and a shared cache level, nothing more.
>
> **Victim.** The victim repeatedly executes AES-128 encryption using the
> classical T-table implementation (four 1KB tables `Te0..Te3`, 16 cache
> lines each at 64B/line). It holds a fixed, secret 128-bit round key,
> expanded once inside its own process and never written to memory shared
> with the attacker. The victim operates as a known-plaintext oracle: each
> invocation encrypts an attacker-chosen plaintext block.
>
> **Shared state and attacker capability.** The attacker knows the
> plaintext for each encryption but not any secret material; per trace, one
> target plaintext byte is fixed to a chosen value while the remaining 15
> bytes are randomized. The attacker also knows the virtual addresses of
> the victim's `Te0..Te3` tables -- standard for T-table attacks, since the
> tables are shared, read-only, and non-secret (only the round key is
> secret). This is realized concretely by mapping the tables `MAP_SHARED`
> between the two processes before `fork()`, so eviction sets the attacker
> constructs are provably congruent to addresses the victim actually
> dereferences.
>
> **Attack primitive.** The attacker constructs one LLC eviction set per
> monitored table line, using the same congruence-testing routine used
> elsewhere in this work to construct eviction sequences (e.g. `cb_1.txt`)
> -- the construction is a general-purpose primitive, not attack-specific
> tooling. Each set is sized to exactly the cache's associativity;
> oversized sets self-evict during priming, an important practical
> constraint discussed later. The attacker mounts Prime+Probe: one Prime
> sweep, one victim trigger, one Probe scan yielding a binary hit/miss per
> trace -- no fixed scope line re-probed for cycle-level timing. We evaluate
> several Prime access patterns as interchangeable presets, holding the
> Probe and distinguisher fixed, to isolate the effect of the Prime pattern
> on attack efficiency.
>
> **Hardware.** Measurements were taken on an Intel Core i7-6700 (Skylake),
> 16-way associative inclusive LLC, 1024 sets.

(User indicated preference for self-contained framing over heavy PrimeScope
citation -- adjust citation density to taste. PrimeScope Sec 6.4 is still
the natural related-work anchor: same attack class, same T-table target,
same Prime+Probe-vs-something-better structure, different "something
better" axis -- we vary the Prime PATTERN as the independent variable
rather than introducing Prime+Scope's differential timing.)

## Gotchas / debugging history worth knowing (mostly not paper content, but explains why certain design choices are load-bearing)

1. **Naive whole-batch prime/probe across 16 sets is broken** (see above,
   "one prime/probe round per set" finding) -- caught via an isolated
   diagnostic harness that primed a target set with NO victim access at
   all and measured false-positive rate.
2. **Eviction-set oversizing is broken** (see above, "LLC_WAYS exactly"
   finding) -- also caught via isolated no-victim-activity diagnostics.
3. **Victim process lifecycle bug**: originally no safeguard against the
   attacker dying abnormally (crash / kill / timeout / an internal
   "evset build failed" early-return) while the victim was still running.
   Found via `ps` showing TWO orphaned victim processes, one over a day
   old, silently pinned to a core. Fixed with `PR_SET_PDEATHSIG(SIGKILL)`
   in both forked children (victim + the short-lived threshold-calibration
   helper), with the standard fork/prctl race guard (compare `getppid()`
   against the pre-fork parent PID). Verified fixed via both an artificial
   kill test and naturally-occurring `evset build failed` exits.
4. **Table-sharing correctness**: an early draft rebuilt AES tables
   separately in the parent and "pointed" file-scope globals at shared
   memory after the fact, which does not work in C (arrays are not
   pointers) and produced garbage pointers in the victim (confirmed via
   `gdb`, argument registers showed `Te0=0x0` and other garbage). Fixed by
   changing `aes128_build_tables`/`aes128_encrypt_traced` to take EXPLICIT
   `Sbox`/`Te0..Te3` pointer parameters instead of using file-scope
   globals, so the caller controls exactly which memory (shared, in this
   case) the tables live in.
5. Two OS-level facts worth citing if the paper wants to assert "these are
   really separate processes, not threads": verified via `ps -o
   pid,ppid,psr,comm` at runtime showing the attacker and victim as
   distinct PIDs with a genuine parent-child relationship, each pinned to
   its OWN physical core (PSR column matches `ATTACKER_CORE`=3 /
   `VICTIM_CORE`=1 exactly), and via reading `attack.c` source directly
   (`fork()` at the relevant call site, child branch never returns to
   parent's code path, calls `_exit()`).

## Open items / things NOT yet done (avoid implying otherwise in the paper)

- No round-synchronized or differential-timing Probe (i.e. no Prime+Scope
  variant implemented) -- this is plain whole-encryption Prime+Probe
  throughout. Explicitly flagged as a "known limitation" / future-work
  item in the code's own README.
- Only top nibble of each key byte recovered (64/128 bits) -- documented,
  expected ceiling for this attack class at round-1 line granularity, not
  a shortfall of the implementation.
- Additional CacheBlitz- or PrimeTime-generated sequences have not been
  swept systematically; only one example of each was tested. The
  methodology (measure per-nibble spread, not just overall hit rate) is
  established and repeatable for future sequences.
