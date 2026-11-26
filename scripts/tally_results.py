#!/usr/bin/env python3
"""Tally patch outcomes for one or more experiments.

Usage:  python scripts/tally_results.py <experiment_name> [<experiment_name> ...]

Reads benchmarks/final/final-test/gen_diff_<name>/*/stage_*/*_graph_output.json

Verdict: a run counts as FIXED when 'success' appears in `patch_success`, the
per-candidate outcome list. Note `ret_code` is a leftover from the last
candidate's test and is NOT the experiment verdict -- do not use it.

Caveat carried over from docs/reproduction-walkthrough.md: an automated
"success" is not proof. A patch that disables the crashing feature, or an
exploit replay that froze instead of crashing, both land here as success.
Always read the winning diff.
"""

import glob
import json
import os
import sys
from collections import Counter

BASE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "benchmarks", "final", "final-test"
)


def tally(name: str) -> None:
    root = os.path.join(BASE, f"gen_diff_{name}")
    files = sorted(glob.glob(os.path.join(root, "*", "stage_*", "*_graph_output.json")))
    if not files:
        print(f"\n=== {name}: no runs found under gen_diff_{name} ===")
        return

    rows, fixed, modes = [], 0, Counter()
    per_bug = {}
    for path in files:
        try:
            data = json.load(open(path))
        except Exception as exc:
            rows.append(("?", "UNREADABLE", str(exc)[:50], ""))
            continue

        vuln_id = data.get("vuln_id") or os.path.basename(path).split("_graph")[0]
        outcomes = [o for o in (data.get("patch_success") or []) if o]
        is_fixed = "success" in outcomes
        fixed += is_fixed
        modes.update(o for o in outcomes if o != "success")

        if is_fixed:
            status = f"FIXED (candidate {outcomes.index('success') + 1}/{len(outcomes)})"
        elif outcomes:
            status = f"not fixed ({len(outcomes)} tried)"
        else:
            status = "no candidates"

        locs = "; ".join(
            ",".join(f"{l['file_name']}:{l['fix_line']}" for l in c["locations"])
            for c in data.get("fix_location_final", [])
        )
        rows.append((vuln_id, status, locs, data.get("select_method", "?")))
        # A bug counts as fixed if ANY of its retry attempts succeeded.
        prev = per_bug.get(vuln_id, (False, 0))
        per_bug[vuln_id] = (prev[0] or is_fixed, prev[1] + 1)

    bugs_fixed = sum(1 for ok, _ in per_bug.values() if ok)
    print(f"\n=== {name}: {bugs_fixed}/{len(per_bug)} BUGS fixed "
          f"({fixed}/{len(files)} individual attempts succeeded) ===")
    for vuln_id, (ok, n) in sorted(per_bug.items()):
        print(f"  {'FIXED    ' if ok else 'not fixed'}  {vuln_id:18s} ({n} attempt{'s' if n != 1 else ''})")
    print("  --- per attempt ---")
    for vuln_id, status, locs, method in rows:
        print(f"  {vuln_id:18s} {status:28s} [{method}] {locs}")
    if modes:
        print("  failure modes: " + ", ".join(f"{k}={v}" for k, v in modes.most_common()))


if __name__ == "__main__":
    names = sys.argv[1:]
    if not names:
        names = sorted(
            os.path.basename(p)[len("gen_diff_"):]
            for p in glob.glob(os.path.join(BASE, "gen_diff_*"))
        )
        print("No experiment given; showing all:", ", ".join(names))
    for n in names:
        tally(n)
