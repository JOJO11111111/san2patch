#!/usr/bin/env python3
"""Measure how often use-after-free runs select a free site AND a use site together.

San2Patch's own prompt says, for CWE-416:

    "one entry in memory_free_stack_trace and one entry in crash_stack_trace
     must be selected at the same time"

That instruction never executed in the published code: the template compared
the model's answer ("CWE-416: Use After Free") against the bare string
"CWE-416", which can never match. This script measures whether the rule is
being followed, independently of whether the final patch passes -- so it shows
the mechanism changed even when the outcome does not.

Usage: python scripts/uaf_pairing.py <experiment> [<experiment> ...]
"""

import glob
import json
import os
import sys

BASE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "benchmarks", "final", "final-test"
)


def analyse(exp: str) -> None:
    pattern = os.path.join(BASE, f"gen_diff_{exp}", "*", "stage_*", "*_graph_output.json")
    files = sorted(glob.glob(pattern))
    if not files:
        print(f"\n=== {exp}: no runs found ===")
        return

    totals = {}
    for path in files:
        data = json.load(open(path))
        free = {f"{l['file_name']}:{l['fix_line']}" for l in data["memory_free_stack_trace"]}
        use = {f"{l['file_name']}:{l['fix_line']}" for l in data["crash_stack_trace"]}
        if not free:
            continue  # not a lifetime bug
        vuln_id = data.get("vuln_id") or "?"
        paired, total = totals.get(vuln_id, (0, 0))
        for cand in data.get("fix_location_final", []):
            locs = {f"{l['file_name']}:{l['fix_line']}" for l in cand["locations"]}
            total += 1
            if locs & free and locs & use:
                paired += 1
        totals[vuln_id] = (paired, total)

    if not totals:
        print(f"\n=== {exp}: no use-after-free bugs in this experiment ===")
        return

    print(f"\n=== {exp}: free+use pairing rate ===")
    gp = gt = 0
    for vuln_id, (paired, total) in sorted(totals.items()):
        pct = 100.0 * paired / total if total else 0.0
        print(f"  {vuln_id:18s} {paired:3d}/{total:<3d} selected location-sets paired  ({pct:5.1f}%)")
        gp, gt = gp + paired, gt + total
    print(f"  {'TOTAL':18s} {gp:3d}/{gt:<3d}                              ({100.0*gp/gt:5.1f}%)")


if __name__ == "__main__":
    for e in sys.argv[1:] or ["armA_tier1"]:
        analyse(e)
