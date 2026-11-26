#!/usr/bin/env bash
# Print the baseline-vs-ours comparison for CVE-2016-1839 in a screenshot-friendly form.
# Usage: scripts/show_evidence.sh [baseline_exp] [ours_exp]
set -uo pipefail
A="${1:-armA_baseline_greedy}"
B="${2:-quick_test}"
R="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/benchmarks/final/final-test"
V=CVE-2016-1839
bar(){ printf '%.0s─' $(seq 1 78); echo; }

bar; echo "  EVIDENCE 1 — FINAL VERDICT  (res.txt)"; bar
printf "  BASELINE : %s\n" "$(grep -o 'code: [a-z_]*' "$R/gen_diff_$A/$V/res.txt")"
printf "  OURS     : %s\n" "$(grep -o 'code: [a-z_]*' "$R/gen_diff_$B/$V/res.txt")"

echo; bar; echo "  EVIDENCE 2 — WHICH FILE EACH PATCH ATTEMPT TOUCHED"; bar
for E in "$A" "$B"; do
  [ "$E" = "$A" ] && echo "  BASELINE:" || echo "  OURS:"
  for f in "$R/gen_diff_$E/$V/stage_0_0/${V}_"[0-9].diff; do
    printf "    %-22s -> %s\n" "$(basename "$f")" "$(grep -m1 '^+++' "$f" | sed 's|+++ b/||')"
  done
done
echo "    (dict.c = innocent helper;  HTMLparser.c = where the bug actually is)"

echo; bar; echo "  EVIDENCE 3 — JUDGE SCORE FOR THE CORRECT LOCATION (HTMLparser.c:2517)"; bar
for E in "$A" "$B"; do
  [ "$E" = "$A" ] && L=BASELINE || L=OURS
  python3 - "$R/gen_diff_$E/$V/stage_0_0/${V}_graph_output.json" "$L" <<'PY'
import json,sys
j=json.load(open(sys.argv[1])); lab=sys.argv[2]
for c in j['fix_location_candidates']:
    if any(l['file_name'].endswith('HTMLparser.c') and l['fix_line']==2517 for l in c['locations']):
        print(f"  {lab:9s}: score={c['score']}/10  confidence={c['confidence']}/10")
        print(f"             \"{c['eval_rationale'][:240]}...\"")
PY
done

echo; bar; echo "  EVIDENCE 4 — EXPLOIT REPLAY OUTPUT"; bar
for E in "$A" "$B"; do
  [ "$E" = "$A" ] && L=BASELINE || L=OURS
  f="$R/gen_diff_$E/$V/stage_0_0/$V.vuln.out"
  printf "  %-9s: %7s bytes, %s sanitizer crash report(s)\n" \
    "$L" "$(stat -c%s "$f")" "$(grep -cE 'ERROR: .+Sanitizer' "$f")"
done
bar
