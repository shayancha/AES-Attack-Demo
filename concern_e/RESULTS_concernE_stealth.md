# Concern E (part 2) — detection quality / stealth

The 4th item of concern E: report **detection quality**. We evaluate how
detectable each prime preset (Sweep 16, CacheBlitz 20, PrimeTime 80 accesses)
is, using the **two cache-attack detectors already in the CacheBlitz repo** —
**CC-Hunter** and **Cyclone** — rather than an invented detector.

## Method

Each preset's exact prime pattern is replayed as attacker accesses to the 16
congruent lines of LLC set 0 (line L → attacker action 4·L), on the **real
set-associative env** (`sim_env_config`: L1 8-way, LLC 16-way/4-set BRRIP,
victim addr 0) — the same geometry as concern B. Each round is
**prime → victim trigger → probe** (uniform 16-line probe, identical for all
presets, so only the prime differs), repeated 30 rounds × 30 episodes. The
attacker/victim conflict stream is scored with the detectors' **own** methods:

- **CC-Hunter**: autocorrelation of the 0/1 conflict stream; `max_autocorr` and
  detection when it exceeds the 0.8 threshold.
- **Cyclone**: bucketed cyclic-interference counters → the repo's **trained SVM**
  verdict (`rlmeta_n/svm.txt`).

## Results (30 episodes × 30 rounds)

| Preset | Accesses | CC-Hunter max autocorr [95% CI] | Detected @0.8 | Cyclone verdict | Cyclone events |
|---|---|---|---|---|---|
| Sweep (naive) | 16 | 0.992 [0.99, 0.99] | **100%** | not detected | **0** |
| CacheBlitz | 20 | 0.970 [0.97, 0.97] | **100%** | not detected | **0** |
| PrimeTime | 80 | 0.897 [0.90, 0.90] | **100%** | not detected | **0** |

## Findings

- **CC-Hunter detects all three presets, every episode (100%).** Any repeated
  prime+probe attack that evicts the victim each round produces a strongly
  periodic conflict stream; the preset only changes the period and the exact
  autocorrelation value. PrimeTime's longer, more varied 80-access pattern is
  the *least* autocorrelated (0.897) and Sweep the most (0.992), with CacheBlitz
  between (0.970) — but **all sit well above the 0.8 threshold**. CacheBlitz's
  shorter sequence does **not** make it stealthier against periodicity-based
  detection.
- **Cyclone fires for none of them, and records zero events.** We traced the
  cause: Cyclone's `cyclic_set_index` signal only triggers on a **cross-domain
  cache *hit* on a shared line** (the attacker hits a line the victim just
  touched). Prime+probe *eviction* attacks never do this — attacker and victim
  occupy **different** lines of the shared set, and the probe is a **miss**. So
  Cyclone is structurally blind to this entire attack class in this simulator;
  the uniform 0 is a property of the attack type, **not** a CacheBlitz stealth
  advantage. (The empty counters are reported as evidence, not inferred.)
- **Net: no meaningful stealth difference between CacheBlitz and the baselines.**
  CC-Hunter catches all three; Cyclone catches none. This is consistent with
  concerns F, B and the leakage-efficiency result: CacheBlitz's genuine edge is
  **sequence length / eviction cost on its own objective**, not dominance on
  stealth, trace-efficiency, or raw eviction reliability.

## Caveats

- This is the **simulator / detector-model** result — the standard way this
  literature (AutoCAT / CC-Hunter / Cyclone) reports stealth — **not** a real
  hardware-performance-counter detector on the live AES attack.
- The Cyclone SVM pickle was trained under sklearn 1.1.1 and loaded under 1.2.2
  (a version-mismatch warning); since it records zero events here, the verdict
  does not hinge on the SVM.
- The probe is held identical across presets to isolate the prime's
  contribution; a preset-specific probe could shift the exact autocorrelation
  but not the all-detected conclusion.

Artifacts: `stealth.pdf/.png`, `stealth.json` (per-episode raw scores), and
`stealth.py` / `make_stealth_figure.py`.
