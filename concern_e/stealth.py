#!/usr/bin/env python3
"""Concern E (stealth) — detectability of each prime preset by the repo's own
CC-Hunter and Cyclone detectors, driven on the real set-associative env
(sim_env_config: 16-way/4-set BRRIP LLC, victim addr 0, attacker 4..67).

Each preset's prime PATTERN is replayed as attacker accesses to the 16 congruent
lines of LLC set 0 (line L -> attacker action 4*L), with a victim trigger each
round, repeated for many rounds. We then score the attacker/victim conflict
stream with the detectors' own methods:
  CC-Hunter: autocorrelation of the 0/1 conflict stream -> max_autocorr, and
             cnt = #lags above threshold (cc_hunter_attack).
  Cyclone:   bucketed cyclic-interference counters -> trained-SVM verdict.
Reports detection per preset, mean +/- bootstrap CI over episodes.
"""
import os, sys, json, random, argparse
import numpy as np
sys.path.insert(0, "/CacheBlitz/src")
sys.path.insert(0, "/CacheBlitz/src/rlmeta_n")

# Cyclone loads its SVM from <cwd>/../../../svm.txt ; chdir to a 3-deep dir
# under rlmeta_n so that resolves to rlmeta_n/svm.txt.
SVM_CWD = "/CacheBlitz/src/rlmeta_n/_stealth/a/b"
os.makedirs(SVM_CWD, exist_ok=True)
os.chdir(SVM_CWD)

from omegaconf import OmegaConf
from cchunter_wrapper import CCHunterWrapper
from cyclone_wrapper import CycloneWrapper

CFG = "/CacheBlitz/src/rlmeta_n/config/env_config/sim_env_config.yaml"
S0 = -1  # PRIME_SEQ_S0 sentinel -> line 0
PRESETS = {
    "sweep":      list(range(16)),
    "cacheblitz": [3,13,14,9,5,6,8,2,0,15,4,1,2,11,6,7,10,12,2,14],
    "primetime":  [0,S0,1,S0,2,3,0,1,2,3, 4,S0,5,S0,6,7,4,5,6,7,
                   8,S0,9,S0,10,11,8,9,10,11, 12,S0,13,S0,14,15,12,13,14,15,
                   0,S0,1,S0,2,3,0,1,2,3, 4,S0,5,S0,6,7,4,5,6,7,
                   8,S0,9,S0,10,11,8,9,10,11, 12,S0,13,S0,14,15,12,13,14,15],
}
def line_to_action(L):           # congruent line L -> LLC set 0 -> attacker idx 4L
    return 4 * (0 if L == S0 else L)
VICTIM_ACTION = 64
PROBE = [4*L for L in range(16)]  # uniform probe: re-access the 16 congruent lines
                                  # (same measurement for every preset; isolates prime)

def make_cfg(episode_length):
    cfg = OmegaConf.create(OmegaConf.to_container(OmegaConf.load(CFG), resolve=True))
    cfg.episode_length = episode_length
    cfg.threshold = 0.8
    cfg.cyclone_collect_data = False
    cfg.cyclone_malicious_trace = False
    return cfg

def autocorr(x, p):
    if p == 0: return 1.0
    x = np.asarray(x, float); m = x.mean(); v = x.var()
    if v == 0: return 0.0
    return ((x[:-p]-m)*(x[p:]-m)).mean()/v

def cc_metrics(hist, cache_size, check_len=4, thr=0.8):
    n = min(len(hist), cache_size*check_len)
    if n < 3: return 0.0, 0
    corr = np.nan_to_num(np.array([autocorr(hist, i) for i in range(1, n)]))
    return float(corr.max()), int((corr > thr).sum())

def run_cchunter(preset, rounds, seed):
    random.seed(seed); np.random.seed(seed)
    w = CCHunterWrapper(make_cfg(10**9))      # huge -> never auto-finalizes
    w.reset(victim_address=0)
    seq = [line_to_action(L) for L in PRESETS[preset]]
    for _ in range(rounds):
        for a in seq: w.step(a)          # prime (preset pattern)
        w.step(VICTIM_ACTION)            # victim triggers its monitored line
        for a in PROBE: w.step(a)        # probe -> miss on the evicted line
    cs = w._env.cache_size
    mx, cnt = cc_metrics(w.cc_hunter_history, cs, w.cc_hunter_check_length, 0.8)
    return {"max_autocorr": mx, "cnt": cnt, "hist_len": len(w.cc_hunter_history)}

def run_cyclone(preset, seed):
    random.seed(seed); np.random.seed(seed)
    EP = 160                                   # window(4) * interval(40) -> 16 feats
    w = CycloneWrapper(make_cfg(EP))
    w.reset(victim_address=0)
    seq = [line_to_action(L) for L in PRESETS[preset]]
    round_actions = seq + [VICTIM_ACTION] + PROBE
    for i in range(EP):
        w.step(round_actions[i % len(round_actions)])
    y = w.clf.predict([np.array(w.cyclone_counters).reshape(-1)])[0]
    return {"svm_detect": int(y), "counters_sum": int(np.array(w.cyclone_counters).sum())}

def boot_ci(vals, B=5000, seed=0):
    r = random.Random(seed); n=len(vals)
    bs = sorted(sum(vals[r.randrange(n)] for _ in range(n))/n for _ in range(B))
    return sum(vals)/n, bs[int(.025*B)], bs[int(.975*B)]

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--episodes", type=int, default=25)
    ap.add_argument("--rounds", type=int, default=25)
    ap.add_argument("--out", default="/tmp/claude-0/-/256d4db4-fd78-4684-bac1-42fe4ef68d09/scratchpad/concern_e_stealth/stealth.json")
    args = ap.parse_args()
    out = {"episodes": args.episodes, "rounds": args.rounds, "presets": {}}
    print(f"{'preset':<12}{'CCH max_ac [95%CI]':>26}{'det@.8':>9}{'cnt':>7}"
          f"{'CycDet':>12}{'CycEvts':>10}")
    for p in ["cacheblitz","sweep","primetime"]:
        cch = [run_cchunter(p, args.rounds, 100+e) for e in range(args.episodes)]
        cyc = [run_cyclone(p, 200+e) for e in range(args.episodes)]
        acs = [c["max_autocorr"] for c in cch]
        det = [1.0 if c["max_autocorr"] >= 0.8 else 0.0 for c in cch]
        cnts= [c["cnt"] for c in cch]
        svm = [c["svm_detect"] for c in cyc]
        csum = [c["counters_sum"] for c in cyc]
        m,lo,hi = boot_ci(acs)
        out["presets"][p] = {
            "cch_max_autocorr_mean": m, "cch_ac_lo": lo, "cch_ac_hi": hi,
            "cch_detect_rate_0.8": sum(det)/len(det), "cch_cnt_mean": sum(cnts)/len(cnts),
            "cyclone_svm_detect_rate": sum(svm)/len(svm),
            "cyclone_counters_sum_mean": sum(csum)/len(csum),
            "cch_raw_ac": acs, "cyclone_raw": svm}
        print(f"{p:<12}{m:>14.3f} [{lo:.2f},{hi:.2f}]{sum(det)/len(det):>9.2f}"
              f"{sum(cnts)/len(cnts):>7.1f}{sum(svm)/len(svm):>12.2f}"
              f"{sum(csum)/len(csum):>10.1f}")
    json.dump(out, open(args.out,"w"), indent=2)
    print(f"\nwrote {args.out}")
