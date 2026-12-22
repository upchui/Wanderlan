#!/usr/bin/env bash
# Runs the integration tests against the testnode image.
#   TESTNODE_IMAGE  image to use (default wanderlan-testnode)
#   KEEP=1          keep the containers running afterwards
#   CASES="10 20"   run only the cases with these number prefixes
set -uo pipefail
IT_DIR="$(cd "$(dirname "$0")" && pwd)"
export IT_DIR
# shellcheck source=lib.sh
source "$IT_DIR/lib.sh" || exit 1

rm -rf "$RUN_DIR"
mkdir -p "$RUN_DIR"

# The cases to run. Of one with a syntax error bash would run what is before
# the error, and then go on with the next one.
cases=()
broken=
for file in "$IT_DIR"/cases/*.sh; do
  num=$(basename "$file" | cut -d- -f1)
  if [ -n "${CASES:-}" ] && ! grep -qw "$num" <<<"$CASES"; then
    continue
  fi
  bash -n "$file" || broken=1
  cases+=("$file")
done
if [ -n "$broken" ]; then
  echo "a case has a syntax error: nothing was run" >&2
  exit 1
fi
# One that is not there would check nothing, and the run would pass.
for num in ${CASES:-}; do
  compgen -G "$IT_DIR/cases/$num-*.sh" >/dev/null || {
    echo "there is no case $num: nothing was run" >&2
    exit 1
  }
done
if [ "${#cases[@]}" = 0 ]; then
  echo "no case to run" >&2
  exit 1
fi

# The daemons are stopped before their containers go: a kernel may keep the
# network namespace of a container that is gone, with the BPF programs on its
# interfaces, and the check for what is left (case 99) of another run on the
# machine would find them.
take_down() {
  local svc pids=()
  for svc in $("${COMPOSE[@]}" ps --services 2>/dev/null); do
    timeout 15 "${COMPOSE[@]}" exec -T "$svc" wl-daemon stop </dev/null >/dev/null 2>&1 &
    pids+=($!)
  done
  # (Only these: a case may have left something that runs on.)
  [ "${#pids[@]}" = 0 ] || wait "${pids[@]}"
  "${COMPOSE[@]}" down -v --remove-orphans -t 2 >/dev/null 2>&1
}
cleanup() {
  [ "${KEEP:-0}" = 1 ] || take_down
}
trap cleanup EXIT

log "Starting the test topology"
take_down
# What others left in the kernel (case 99 looks for what this run leaves).
: >"$RUN_DIR/bpf-before"
bpf_before=$(bpf_left | grep -E '^(prog|map) ')
echo "$bpf_before" >"$RUN_DIR/bpf-before"
if ! "${COMPOSE[@]}" up -d --quiet-pull; then
  echo "cannot start the test topology" >&2
  exit 1
fi
SERVICES=$("${COMPOSE[@]}" config --services)
for svc in $SERVICES; do
  wait_for 30 "$svc ready" x "$svc" "test -f /run/node-ready" || {
    "${COMPOSE[@]}" logs "$svc"
    exit 1
  }
done

for file in "${cases[@]}"; do
  # shellcheck source=/dev/null
  source "$file"
done

begin "The commands given to the containers are there"

for svc in $SERVICES; do
  missing=$(not_found "$svc")
  [ -z "$missing" ] || fail "$svc: ${missing//$'\n'/, }"
done

echo
# (The file has those of a pipe or a subshell too, FAILURES does not.)
if ((FAILURES > 0)) || [ -s "$RUN_DIR/failures" ]; then
  printf '\033[31m%d check(s) failed:\033[0m\n' "$(wc -l <"$RUN_DIR/failures")"
  cat "$RUN_DIR/failures"
  dump_logs site1 site2 site3 site4 site5 natc1 natc2 v6s1 v6s2 v6c
  exit 1
fi
printf '\033[32mAll integration tests passed.\033[0m\n'
