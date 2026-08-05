#!/usr/bin/env python3
"""
Key-nibble distinguisher for the Prime+Probe AES T-table attack.

Implements the classical known-plaintext distinguisher (Osvik-Shamir-Tromer /
Bernstein-style; benchmarked as the "Traditional Attack" / Prime+Probe
baseline in PrimeScope Sec. 6.4): for round-1 T-table access,

    t0 = Te0[s0>>24] ^ Te1[(s1>>16)&0xff] ^ Te2[(s2>>8)&0xff] ^ Te3[s3&0xff] ^ rk[4]

so table line Te_{i mod 4}[M] is guaranteed to be accessed in round 1 iff the
top nibble of s_i = p_i ^ k_i equals M, i.e. iff

    top_nibble(p_i) ^ top_nibble(k_i) == M   <=>   top_nibble(k_i) == top_nibble(p_i) ^ M

For each observed (p_i, M, hit) trace, every hypothesis h for top_nibble(k_i)
is scored: hits where h == top_nibble(p_i) ^ M support h; the correct
hypothesis should be hit in ~100% of traces where that (p_i, M) combination
occurs, while wrong hypotheses only align by chance. We just accumulate hit
rate per hypothesis and pick the argmax -- no cycle-timing information is
used, consistent with Prime+Probe's binary hit/miss channel.

Usage: python3 analyze.py traces.csv [--key 2b7e151628aed2a6abf71588 09cf4f3c]
"""
import argparse
import csv
import sys
from collections import defaultdict


def top_nibble(byte_val: int) -> int:
    return (byte_val >> 4) & 0xF


def analyze(path):
    # counts[key_byte][hypothesis] = [hit_supporting, total_supporting]
    counts = defaultdict(lambda: defaultdict(lambda: [0, 0]))

    with open(path, newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            i = int(row["key_byte"])
            M = int(row["nibble"])
            p_i = int(row["plaintext_byte"])
            hit = int(row["hit"])

            h = top_nibble(p_i) ^ M  # hypothesis this trace is evidence for
            bucket = counts[i][h]
            bucket[1] += 1
            if hit:
                bucket[0] += 1

    recovered = {}
    for i in sorted(counts.keys()):
        scores = {}
        for h in range(16):
            hits, total = counts[i][h]
            scores[h] = (hits / total) if total else 0.0
        best = max(scores, key=scores.get)
        recovered[i] = (best, scores)
    return recovered


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("traces_csv")
    ap.add_argument("--key", help="hex ground-truth key to grade against (32 hex chars)")
    args = ap.parse_args()

    recovered = analyze(args.traces_csv)

    ground_truth = None
    if args.key:
        key_bytes = bytes.fromhex(args.key.replace(" ", ""))
        if len(key_bytes) != 16:
            print("error: --key must be 16 bytes (32 hex chars)", file=sys.stderr)
            sys.exit(1)
        ground_truth = [top_nibble(b) for b in key_bytes]

    correct = 0
    print(f"{'byte':>4}  {'recovered_nibble':>17}  {'confidence':>10}  {'truth':>5}  {'match':>5}")
    for i in range(16):
        if i not in recovered:
            print(f"{i:>4}  {'--':>17}  {'--':>10}")
            continue
        best, scores = recovered[i]
        conf = scores[best]
        truth_str = "--"
        match_str = ""
        if ground_truth is not None:
            truth = ground_truth[i]
            truth_str = f"{truth:x}"
            ok = (best == truth)
            correct += int(ok)
            match_str = "OK" if ok else "X"
        print(f"{i:>4}  {best:>16x}   {conf:>9.1%}  {truth_str:>5}  {match_str:>5}")

    if ground_truth is not None:
        print(f"\nRecovered {correct}/16 top nibbles correctly "
              f"({correct*4}/64 key bits).")
    else:
        print("\nRecovered top nibble of all 16 key bytes (64/128 key bits). "
              "Pass --key <hex> to grade against ground truth.")


if __name__ == "__main__":
    main()
