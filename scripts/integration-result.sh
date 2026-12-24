#!/usr/bin/env bash
# The one result of the integration tests of a CI run, whose parts ran in
# jobs of their own (.github/workflows/ci.yml, job integrated): succeeds
# where every case ran in exactly one part and passed, or where all parts
# were left out because a run before tested the same files.
#   PLAN     the result of the job plan
#   TESTED   the run it found that tested the same files, or empty
#   RESULT   the result of the parts together
#   RAN      their outputs as JSON: {"ran-1": "<.run/ran of part 1>", ...}
set -euo pipefail
cd "$(dirname "$0")/.."
summary="${GITHUB_STEP_SUMMARY:-/dev/null}"
no() { echo "${GITHUB_ACTIONS:+::error title=Integration tests::}$*"; exit 1; }

echo "plan: $PLAN, the parts: $RESULT, the same files tested by run: ${TESTED:-none}"
[ "$PLAN" = success ] || no "the plan of the integration tests did not end green: $PLAN"
if [ "$RESULT" = skipped ]; then
  [[ "$TESTED" =~ ^[0-9]+$ ]] || no "the integration tests did not run, and no other run tested the same files"
  echo "### The integration tests were left out: run $TESTED tested the same files" >>"$summary"
  exit 0
fi
lines=$(jq -r 'to_entries[] | (.key | ltrimstr("ran-")) as $part
  | (.value // "") | split("\n")[] | select(. != "") | "\($part) \(.)"' <<<"$RAN") || no "what the parts ran is not understood"
status=0
table=$(tests/integration/parts.sh verify <<<"$lines") || status=1
printf '%s\n' "$table"
printf '```\n%s\n```\n' "$table" >>"$summary"
[ "$RESULT" = success ] || no "a part of the integration tests did not end green: $RESULT"
exit "$status"
