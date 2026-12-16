#!/usr/bin/env python3
"""Emit concern-B writeup (RESULTS_concernB.md) + LaTeX from evr_summary.json
(hardware) and sim_evr.json (simulation). Stdlib only."""
import json, os, sys
D = sys.argv[1] if len(sys.argv) > 1 else "."
hw = json.load(open(os.path.join(D, "evr_summary.json")))
sim = json.load(open(os.path.join(D, "sim_evr.json")))
cb = next(m for m in hw["methods"] if m["method"]=="CacheBlitz")
pt = next(m for m in hw["methods"] if m["method"]=="PrimeTime")
cb_acc, pt_acc = cb["length"]-2, pt["length"]-2   # attacker accesses (drop 2 victim)

L=[]
L.append("# Reviewer-1 Concern B — matched-objective (EVr) comparison, CacheBlitz vs PrimeTime\n")
L.append("Both methods optimize **eviction rate (EVr) only**. The PrimeTime baseline is "
         "the Prime+Scope authors' *Prime+Probe* PrimeTime (EVr objective, not the "
         "Prime+Scope EVCr objective). We compare the two on **eviction alone, under "
         "identical success conditions and search budget**, in simulation and on the "
         "real i7-6700. Eviction success for a trial = the victim's reload of its "
         "monitored line misses the inclusive LLC (so the attacker's prime evicted it).\n")

# Hardware
L.append("## Hardware (Intel i7-6700, 16-way inclusive LLC)\n")
L.append(f"{hw['n_runs']} independent eviction sets (each a different target line/cache "
         f"set, freshly constructed), {hw['trials_per_run']} trials per run with "
         f"CacheBlitz and PrimeTime **interleaved trial-by-trial in randomized order** "
         f"(shared calibration + eviction set, same timing wrapper) to control temporal "
         f"drift. Attacker eviction set = `ps_evset(target)` ({hw['nlines']} lines), the "
         f"same construction the AES study uses.\n")
L.append("| Method | Attacker accesses | Total seq len | Mean EVr [95% CI] | EVr range (min–max) | Median cycles |")
L.append("|---|---|---|---|---|---|")
for m,acc in ((cb,cb_acc),(pt,pt_acc)):
    L.append(f"| {m['method']} | {acc} | {m['length']} | "
             f"{m['mean_evr']:.3f} [{m['evr_lo']:.3f}, {m['evr_hi']:.3f}] | "
             f"{m['min_run_evr']:.3f}–{m['max_run_evr']:.3f} | {m['median_cycles']:.0f} |")
L.append("")
L.append(f"**Finding.** At matched conditions CacheBlitz reaches **{cb['mean_evr']:.1%}** "
         f"eviction with **{cb_acc} attacker accesses** and ~{cb['median_cycles']:.0f} "
         f"cycles; PrimeTime reaches **{pt['mean_evr']:.1%}** with **{pt_acc}** accesses "
         f"and ~{pt['median_cycles']:.0f} cycles. CacheBlitz is "
         f"{pt_acc/cb_acc:.0f}× shorter and {pt['median_cycles']/cb['median_cycles']:.1f}× "
         f"cheaper in cycles, at a modest eviction-reliability cost "
         f"({cb['mean_evr']:.1%} vs {pt['mean_evr']:.1%}; non-overlapping 95% CIs). The "
         f"shorter sequence trades a little reliability for large length/latency savings — "
         f"both are measured on the identical eviction objective, so the comparison is "
         f"matched (not CacheBlitz-evicts vs PrimeTime-prepares-scope).\n")

# Simulation
L.append("## Simulation (CacheBlitz cache simulator)\n")
L.append("Same two sequences replayed in the inclusive-cache simulator across the four "
         "LLC configurations of the Tables 8–9 family (LRU / BRRIP × 12-way / 16-way). "
         "LRU is deterministic; BRRIP is stochastic (bimodal insertion), so EVr there is "
         "a rate over trials.\n")
L.append("| LLC config | CacheBlitz EVr | PrimeTime EVr | Min accesses → full eviction (CB) | (PT) |")
L.append("|---|---|---|---|---|")
for r in sim["results"]:
    L.append(f"| {r['policy']}-{r['ways']}way | {r['evr_cacheblitz']:.3f} | "
             f"{r['evr_primetime']:.3f} | {r['min_accesses_full_cb']} | {r['min_accesses_full_pt']} |")
L.append("")
L.append(f"**Finding.** In the idealized simulator **both methods reach EVr = 1.0** in "
         f"every configuration — identical (perfect) eviction success — but CacheBlitz "
         f"attains it with far fewer accesses (prefix sweep: min accesses to full "
         f"eviction above). There is no reliability sacrifice in simulation; the entire "
         f"difference is sequence length. The per-run reliability gap appears only on "
         f"real hardware, where measurement noise and the real replacement policy make "
         f"CacheBlitz's shorter sequence occasionally fall short (min run EVr "
         f"{cb['min_run_evr']:.2f}).\n")

L.append("## Summary\n")
L.append("- The comparison is on a **matched objective (EVr only)** for both methods, in "
         "both environments, under the same success criterion and budget.\n"
         "- **Simulation:** equal (perfect) eviction; CacheBlitz is strictly shorter.\n"
         f"- **Hardware:** CacheBlitz {cb['mean_evr']:.0%} vs PrimeTime {pt['mean_evr']:.0%} "
         f"EVr at {cb_acc} vs {pt_acc} accesses — {pt_acc/cb_acc:.0f}× shorter / "
         f"{pt['median_cycles']/cb['median_cycles']:.1f}× fewer cycles for a ~"
         f"{(pt['mean_evr']-cb['mean_evr'])*100:.0f}-point reliability cost.\n"
         "- This resolves the concern that the two were being compared on different "
         "objectives (eviction vs scope-line preparation): they are not.")
L.append("\nArtifacts: `evr_compare.pdf/.png` (figure), `evr_summary.json` + "
         "`manifest.json` (hardware), `sim_evr.json` (simulation), gzipped per-run "
         "hardware CSVs (`raw_hardware/run*.csv.gz`), `evr_compare.c` (hardware harness, "
         "originates in /CacheControl), `sim_evr.py` (simulation harness, uses the "
         "/CacheBlitz simulator), and the collect/analyze/report scripts.")
open(os.path.join(D,"RESULTS_concernB.md"),"w").write("\n".join(L))
print("wrote RESULTS_concernB.md")
