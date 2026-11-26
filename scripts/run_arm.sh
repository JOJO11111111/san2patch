#!/usr/bin/env bash
# Run one experiment arm against the san2patch container.
#
# The container has NO bind mounts, so the code must be pushed in with
# `docker cp` every time you switch arms. Forgetting that silently runs the
# wrong code, so this script always re-syncs and always prints which arm is
# actually live before spending any money.
#
# Usage:
#   scripts/run_arm.sh <git-ref> <experiment-name> <vuln-ids> [select-method] [workers] [retry-cnt]
#
# Examples:
#   scripts/run_arm.sh main          armA_baseline_s1 CVE-2016-1839 greedy 1 1
#   scripts/run_arm.sh facts-and-cwe armB_facts_s1    vulnloc       greedy 4 5

set -euo pipefail

GIT_REF="${1:?git ref (e.g. main or facts-and-cwe)}"
EXP_NAME="${2:?experiment name}"
VULN_IDS="${3:?vuln ids, or a group: vulnloc / san2vuln}"
SELECT_METHOD="${4:-greedy}"
WORKERS="${5:-4}"
RETRY_CNT="${6:-5}"

HOST_REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONTAINER="san2patch"

echo "=== 1. checking out ${GIT_REF} on the host ==="
cd "$HOST_REPO"
if ! git diff --quiet || ! git diff --cached --quiet; then
  echo "ERROR: uncommitted changes. Commit or stash before switching arms." >&2
  exit 1
fi
git checkout "$GIT_REF"

echo "=== 2. container up? ==="
docker start "$CONTAINER" >/dev/null 2>&1 || true
sleep 3
docker exec "$CONTAINER" docker start san2patch-benchmark >/dev/null 2>&1 || true
docker exec "$CONTAINER" docker ps --format '    inner: {{.Names}} {{.Status}}'

echo "=== 3. pushing code into the container ==="
docker cp "$HOST_REPO/san2patch" "$CONTAINER:/app/"
docker exec "$CONTAINER" bash -c \
  'find /app/san2patch -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null; true'

echo "=== 4. WHICH ARM IS LIVE ==="
docker exec "$CONTAINER" bash -c '
cd /app
HAS_NODE=$(python -c "
from san2patch.patching.graph.comprehend_graph import generate_comprehend_graph
print(\"yes\" if \"comprehend_facts\" in list(generate_comprehend_graph().get_graph().nodes) else \"no\")" 2>/dev/null || echo no)
HAS_TMPL=$(grep -c san_facts_block /app/san2patch/patching/prompt/templates/wheretofix/eval.jinja2 2>/dev/null || echo 0)
echo "    sanitizer-facts node : $HAS_NODE"
echo "    facts in judge prompt: $HAS_TMPL"
if [ "$HAS_NODE" = "yes" ] && [ "$HAS_TMPL" != "0" ]; then
  echo "    => ARM: facts + CWE changes ACTIVE"
else
  echo "    => ARM: published BASELINE"
fi'

echo "=== 5. running: ${EXP_NAME} (${VULN_IDS}, ${SELECT_METHOD}, retry=${RETRY_CNT}) ==="
docker exec -it "$CONTAINER" python run.py Final run-patch "$WORKERS" \
  --vuln-ids "$VULN_IDS" \
  --model gpt-4o --version tot \
  --select-method "$SELECT_METHOD" \
  --retry-cnt "$RETRY_CNT" \
  --experiment-name "$EXP_NAME"

echo "=== 6. copying results back to the host ==="
mkdir -p "$HOST_REPO/benchmarks/final/final-test"
docker cp "$CONTAINER:/app/benchmarks/final/final-test/gen_diff_${EXP_NAME}" \
  "$HOST_REPO/benchmarks/final/final-test/" 2>/dev/null \
  || echo "    (no results dir -- the run may have failed)"

echo "=== 7. tally ==="
"$HOST_REPO/.venv/bin/python" "$HOST_REPO/scripts/tally_results.py" "$EXP_NAME" || true
