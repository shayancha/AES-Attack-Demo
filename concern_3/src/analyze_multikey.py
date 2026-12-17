#!/usr/bin/env python3
"""Aggregate the multi-key distinguisher runs. Per (key,preset) compute, using
the exact analyze.py distinguisher (h = top_nibble(p_i) ^ M):
  * overall hit rate   = mean hit over all 76,800 rows
  * per-byte hit rates per hypothesis -> correct vs incorrect
  * per-byte spread    = correct_hr - incorrect_hr (margin + per-byte range)
  * nibbles recovered  = #bytes where argmax_h hitrate == top_nibble(key[i])
Then aggregate across the 20 keys per preset: mean, std, range.
"""
import csv, json, os, statistics as st, sys
from collections import defaultdict

D = sys.argv[1] if len(sys.argv) > 1 else "mk_data"
man = json.load(open(os.path.join(D, "manifest.json")))
PRESETS = man["presets"]
def topn(b): return (b >> 4) & 0xF

def score_csv(path, key_hex):
    truth = [topn(b) for b in bytes.fromhex(key_hex)]
    counts = defaultdict(lambda: defaultdict(lambda: [0, 0]))  # [i][h]=[hit,tot]
    n_rows = 0; n_hit = 0
    with open(path) as f:
        f.readline()
        for line in f:
            i, j, M, p, hit = line.split(",")
            i = int(i); M = int(M); p = int(p); hit = int(hit)
            n_rows += 1; n_hit += hit
            h = topn(p) ^ M
            b = counts[i][h]; b[1] += 1; b[0] += hit
    overall_hr = n_hit / n_rows
    per_byte = []
    nib_ok = 0
    for i in range(16):
        hr = {h: (counts[i][h][0]/counts[i][h][1] if counts[i][h][1] else 0.0) for h in range(16)}
        best = max(hr, key=hr.get)
        ok = (best == truth[i]); nib_ok += ok
        c = hr[truth[i]]
        inc = [hr[h] for h in range(16) if h != truth[i]]
        per_byte.append({"byte": i, "correct_hr": c, "mean_inc_hr": st.mean(inc),
                         "max_inc_hr": max(inc), "margin_mean": c - st.mean(inc),
                         "margin_min": c - max(inc),  # winning margin (vs best wrong)
                         "gap_lo": c - max(inc), "gap_hi": c - min(inc),
                         "recovered": best, "truth": truth[i], "ok": ok})
    return {"overall_hr": overall_hr, "nibbles": nib_ok, "per_byte": per_byte}

# collect per preset
agg = {p: {"overall_hr": [], "nibbles": [], "margin_mean": [], "winning_margin": [],
           "all_gaps": [], "per_key": []} for p in PRESETS}
for run in man["runs"]:
    if not run["ok"]:
        print("MISSING:", run["csv"]); continue
    s = score_csv(run["csv"], run["key"])
    p = run["preset"]
    agg[p]["overall_hr"].append(s["overall_hr"])
    agg[p]["nibbles"].append(s["nibbles"])
    mm = st.mean(b["margin_mean"] for b in s["per_byte"])
    wm = st.mean(b["margin_min"] for b in s["per_byte"])
    agg[p]["margin_mean"].append(mm)
    agg[p]["winning_margin"].append(wm)
    for b in s["per_byte"]:
        agg[p]["all_gaps"].extend([b["gap_lo"], b["gap_hi"]])
    agg[p]["per_key"].append({"key_idx": run["key_idx"], "overall_hr": s["overall_hr"],
                              "nibbles": s["nibbles"], "margin_mean": mm})

def ms(v): return (st.mean(v), st.pstdev(v) if len(v) > 1 else 0.0, min(v), max(v))

summary = {}
print(f"Multi-key distinguisher: {man['n_keys']} keys x {man['traces_per_nibble']} "
      f"traces/nibble = {16*16*man['traces_per_nibble']:,} measurements/key/preset\n")
hdr = f"{'preset':<11}{'overall hit rate':>26}{'nibbles/16':>20}{'corr-incorrect margin (pp)':>30}"
print(hdr)
for p in PRESETS:
    hr_m, hr_s, hr_lo, hr_hi = ms(agg[p]["overall_hr"])
    nb_m, nb_s, nb_lo, nb_hi = ms(agg[p]["nibbles"])
    mg_m, mg_s, mg_lo, mg_hi = ms(agg[p]["margin_mean"])      # mean(correct-mean_incorrect)
    wm_m, wm_s, _, _ = ms(agg[p]["winning_margin"])           # mean(correct-best_incorrect)
    gaps = agg[p]["all_gaps"]
    summary[p] = {
      "overall_hr": {"mean": hr_m, "std": hr_s, "min": hr_lo, "max": hr_hi},
      "nibbles": {"mean": nb_m, "std": nb_s, "min": nb_lo, "max": nb_hi},
      "margin_mean_pp": {"mean": mg_m*100, "std": mg_s*100, "min": mg_lo*100, "max": mg_hi*100},
      "winning_margin_pp": {"mean": wm_m*100, "std": wm_s*100},
      "per_byte_gap_pp": {"min": min(gaps)*100, "max": max(gaps)*100},
      "per_key": agg[p]["per_key"], "n_keys": len(agg[p]["overall_hr"]),
    }
    print(f"{p:<11}"
          f"{hr_m*100:8.2f}% +/- {hr_s*100:4.2f}  [{hr_lo*100:.1f},{hr_hi*100:.1f}]"
          f"{nb_m:8.2f} +/- {nb_s:4.2f} [{nb_lo:.0f},{nb_hi:.0f}]  "
          f"   {mg_m*100:6.2f} +/- {mg_s*100:4.2f} pp")

print("\nPer-byte correct-vs-incorrect gap, pooled over all 16 bytes x 20 keys (pp):")
for p in PRESETS:
    g = summary[p]["per_byte_gap_pp"]; w = summary[p]["winning_margin_pp"]
    print(f"  {p:<11} gap range [{g['min']:.2f}, {g['max']:.2f}] pp; "
          f"winning margin (vs best wrong) {w['mean']:.2f} +/- {w['std']:.2f} pp")

json.dump({"meta": {k: man[k] for k in ("master_seed","n_keys","traces_per_nibble")},
           "summary": summary}, open(os.path.join(D, "multikey_summary.json"), "w"), indent=2)
print(f"\nwrote {D}/multikey_summary.json")
