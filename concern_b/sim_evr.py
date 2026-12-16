#!/usr/bin/env python3
"""
Concern B — matched-objective EVr comparison in SIMULATION.

Replays the CacheBlitz (cb_1.txt, 20 attacker accesses) and Prime+Probe
PrimeTime (pt_1.txt, 80 accesses) sequences in the CacheBlitz cache
simulator across four LLC configs (LRU / BRRIP x 12-way / 16-way), the same
family as paper Tables 8-9. Both sequences optimize EVr only.

Geometry (block_size=1): victim line = address 0 -> LLC set 0; attacker
congruent lines are 4,8,...  (index i -> address 4*(i+1)); PrimeTime's scope
sentinel index 20 maps to attacker line 0 (as on hardware / in the AES
harness). Eviction success for a trial = the victim's final reload misses the
(inclusive) LLC 'cache_3'. LRU is deterministic; BRRIP is stochastic
(bimodal insertion), so EVr is a rate over trials.
"""
import sys, os, logging, io
sys.path.insert(0, "/CacheBlitz/src")
import cache as cache_mod
from cache_simulator import build_hierarchy

NULL = logging.getLogger("sim_evr"); NULL.addHandler(logging.NullHandler()); NULL.setLevel(logging.CRITICAL)

def parse_seq(path):
    seq = []
    for ln in open(path):
        p = ln.split()
        if len(p) == 2:
            idx, ag = int(p[0]), p[1]
            seq.append((idx, ag))   # ag in {R1 (attacker), R2 (victim)}
    return seq

def addr_for(idx, agent, r1_len):
    # Addresses are HEX strings (cache.py parses with int(addr,16)); multiples
    # of 4 share LLC set 0 (num_sets=4), congruent with the victim line 0.
    if agent == "R2":
        return "0"                    # victim line -> LLC set 0
    ri = idx if idx < r1_len else 0   # PrimeTime "20" -> attacker line 0
    return format(4 * (ri + 1), "x")  # attacker congruent lines 4,8,c,10,...

def make_config(llc_ways, llc_policy):
    blocks = llc_ways * 4             # keep 4 LLC sets
    return {
        "architecture": {"word_size": 1, "block_size": 1, "write_back": True},
        "cache_1":        {"blocks": 32, "associativity": 8, "hit_time": 1,   "rep_policy": "lru"},
        "cache_1_core_2": {"blocks": 32, "associativity": 8, "hit_time": 1,   "rep_policy": "lru"},
        "cache_2":        {"blocks": 16, "associativity": 4, "hit_time": 10,  "rep_policy": "lru"},
        "cache_2_core_2": {"blocks": 16, "associativity": 4, "hit_time": 10,  "rep_policy": "lru"},
        "cache_3":        {"blocks": blocks, "associativity": llc_ways, "hit_time": 50, "rep_policy": llc_policy},
        "mem":            {"hit_time": 300},
        "verbose": 0,
    }

def run_trial(cfg, seq, r1_len):
    # Fresh hierarchy per trial (cold cache). Silence any prints from read().
    hier = build_hierarchy(cfg, NULL)
    l1   = hier["cache_1"]; l1c2 = hier["cache_1_core_2"]
    step = 0; last_llc_hit = True
    for idx, ag in seq:
        a = addr_for(idx, ag, r1_len)
        if ag == "R2":
            r, _, _, _ = l1c2.read(a, step)
            last_llc_hit = r.hit_list.get("cache_3", True)   # victim reload
        else:
            r, _, _, _ = l1.read(a, step)
        step += 1
    return 0 if last_llc_hit else 1    # evicted iff final victim read missed LLC

def evr(cfg, seq, r1_len, trials):
    return sum(run_trial(cfg, seq, r1_len) for _ in range(trials)) / trials

def prefix_curve(cfg, seq, r1_len, trials):
    # EVr using only the first k attacker (R1) accesses, bracketed by the
    # victim load/reload. Shows how many accesses each method needs to reach
    # full eviction (matched-EVr length comparison, computed in-sim).
    r1_accesses = [s for s in seq if s[1] == "R1"]
    curve = []
    for k in range(1, len(r1_accesses) + 1):
        sub = [(0, "R2")] + r1_accesses[:k] + [(0, "R2")]
        curve.append({"k": k, "evr": evr(cfg, sub, r1_len, trials)})
    return curve

def main():
    import json, random
    CB = "/CacheControl/sequences/cb_1.txt"; PT = "/CacheControl/sequences/pt_1.txt"
    seqs = {"cacheblitz": parse_seq(CB), "primetime": parse_seq(PT)}
    lens = {m: sum(1 for i,a in s if a=="R1") for m,s in seqs.items()}
    r1_len = 16                       # attacker eviction-set size (LLC_WAYS family)
    configs = [("LRU", 12), ("LRU", 16), ("BRRIP", 12), ("BRRIP", 16)]
    TRIALS = {"LRU": 1, "BRRIP": 2000}   # LRU deterministic; BRRIP stochastic
    random.seed(12345)
    out = {"lens": lens, "r1_len": r1_len, "results": []}
    print(f"seq lengths (attacker accesses): {lens}\n")
    print(f"{'config':<12}{'CacheBlitz EVr':>18}{'PrimeTime EVr':>16}")
    for pol, ways in configs:
        cfg = make_config(ways, pol.lower())
        t = TRIALS[pol]
        ec = evr(cfg, seqs["cacheblitz"], r1_len, t)
        ep = evr(cfg, seqs["primetime"],  r1_len, t)
        # prefix curves (BRRIP stochastic -> use trials; LRU deterministic ->1)
        pc_cb = prefix_curve(cfg, seqs["cacheblitz"], r1_len, t)
        pc_pt = prefix_curve(cfg, seqs["primetime"],  r1_len, t)
        def min_full(curve):
            for e in curve:
                if e["evr"] >= 0.999: return e["k"]
            return None
        out["results"].append({"policy": pol, "ways": ways, "trials": t,
                               "evr_cacheblitz": ec, "evr_primetime": ep,
                               "len_cacheblitz": lens["cacheblitz"], "len_primetime": lens["primetime"],
                               "min_accesses_full_cb": min_full(pc_cb),
                               "min_accesses_full_pt": min_full(pc_pt),
                               "prefix_cb": pc_cb, "prefix_pt": pc_pt})
        print(f"{pol+'-'+str(ways)+'way':<12}{ec:>16.3f}  {ep:>14.3f}  (trials={t})"
              f"  min-accesses-to-EVr1: cb={min_full(pc_cb)} pt={min_full(pc_pt)}")
    json.dump(out, open(sys.argv[1] if len(sys.argv)>1 else "sim_evr.json","w"), indent=2)
    print("\nwrote", sys.argv[1] if len(sys.argv)>1 else "sim_evr.json")

if __name__ == "__main__":
    main()
