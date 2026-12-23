#!/usr/bin/env bash
# Runs the integration tests against the testnode image.
#   TESTNODE_IMAGE  image to use (default wanderlan-testnode)
#   PART=1/3        run only the cases of this part of three (parts.sh)
#   CASES="10 20"   run only the cases with these number prefixes
#   KEEP=1          keep the containers running afterwards (those of the
#                   last chain)
# Cases that build on each other are a chain (parts.sh). Every chain runs in
# fresh containers and in a shell of its own: with nothing of the one before
# it, as on another machine. In .run/ran is what ran, a line per case:
#   <chain> <case> <passed> <failed> <seconds>
set -uo pipefail
IT_DIR="$(cd "$(dirname "$0")" && pwd)"
export IT_DIR
# shellcheck source=lib.sh
source "$IT_DIR/lib.sh" || exit 1
# shellcheck source=parts.sh
source "$IT_DIR/parts.sh" || exit 1

RUNS="$RUN_DIR"
rm -rf "$RUNS"
mkdir -p "$RUNS"

# The chains to run, and the cases of each. Of a case with a syntax error
# bash would run what is before the error, and then go on with the next one.
read_cases || exit 1
if [ -n "${PART:-}" ]; then
  if [ -n "${CASES:-}" ]; then
    echo "PART and CASES both choose the cases: name one of them" >&2
    exit 1
  fi
  if ! [[ "$PART" =~ ^([1-9][0-9]?)/([1-9][0-9]?)$ ]] || ((BASH_REMATCH[1] > BASH_REMATCH[2])); then
    echo "PART is <part>/<parts>, like 1/3, not $PART" >&2
    exit 1
  fi
  part="${BASH_REMATCH[1]}"
  share_out "${BASH_REMATCH[2]}"
fi
# asked <case>: CASES names it, or names none and it needs no asking.
asked() {
  if [ -n "${CASES:-}" ]; then
    grep -qw "${1%%-*}" <<<"$CASES"
  else
    [ -z "${ON_REQUEST[$1]:-}" ]
  fi
}
chains=()
broken=
declare -A chain_cases=()
for chain in "${CHAINS[@]}"; do
  [ -z "${PART:-}" ] || [ "${PART_OF[$chain]:-}" = "$part" ] || continue
  list=()
  for name in $(cases_of "$chain"); do
    asked "$name" || continue
    bash -n "$CASES_DIR/$name.sh" || broken=1
    list+=("$name")
  done
  [ "${#list[@]}" != 0 ] || continue
  if [ -n "$CLOSING" ] && asked "$CLOSING"; then
    bash -n "$CASES_DIR/$CLOSING.sh" || broken=1
    list+=("$CLOSING")
  fi
  chains+=("$chain")
  chain_cases[$chain]="${list[*]}"
done
if [ -n "$broken" ]; then
  echo "a case has a syntax error: nothing was run" >&2
  exit 1
fi
# One that is not there would check nothing, and the run would pass.
for num in ${CASES:-}; do
  compgen -G "$CASES_DIR/$num-*.sh" >/dev/null || {
    echo "there is no case $num: nothing was run" >&2
    exit 1
  }
done
if [ "${#chains[@]}" = 0 ]; then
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

lines_of() { if [ -e "$1" ]; then wc -l <"$1"; else echo 0; fi; }

# case_starts, case_ends <case>: around each case, for .run/ran.
case_starts() {
  CASE_PASSED=$(lines_of "$RUN_DIR/passed")
  CASE_FAILED=$(lines_of "$RUN_DIR/failures")
  CASE_STARTED=$EPOCHSECONDS
}
case_ends() {
  local passed failed
  passed=$(($(lines_of "$RUN_DIR/passed") - CASE_PASSED))
  failed=$(($(lines_of "$RUN_DIR/failures") - CASE_FAILED))
  if [ "$passed$failed" = 00 ]; then
    CASE="$1"
    fail "it checked nothing"
    failed=1
  fi
  echo "$RUN_CHAIN $1 $passed $failed $((EPOCHSECONDS - CASE_STARTED))" >>"$RUNS/ran"
}

for chain in "${chains[@]}"; do
  RUN_CHAIN="$chain"
  RUN_DIR="$RUNS/$chain"
  mkdir -p "$RUN_DIR"
  # (The shell of the chain: what the cases define ends with it.)
  (
    log "Starting the test topology for ${chain_cases[$RUN_CHAIN]}"
    case_starts
    take_down
    # What others left in the kernel (case 99 looks for what this chain leaves).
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
    [ "${START_OF[$RUN_CHAIN]}" != "five sites" ] || five_sites
    case_ends "(start)"

    for RUN_CASE in ${chain_cases[$RUN_CHAIN]}; do
      case_starts
      # shellcheck source=/dev/null
      source "$CASES_DIR/$RUN_CASE.sh"
      case_ends "$RUN_CASE"
    done

    begin "The commands given to the containers are there"
    for svc in $SERVICES; do
      missing=$(not_found "$svc")
      [ -z "$missing" ] || fail "$svc: ${missing//$'\n'/, }"
    done
    : >"$RUN_DIR/to-the-end"
  )
  status=$?
  # (An unset variable or an exit in a case ends the shell of the chain.)
  if [ ! -e "$RUN_DIR/to-the-end" ]; then
    CASE="The chain of $chain"
    fail "it ended early (status $status), after: $(tail -n 1 "$RUNS/ran" 2>/dev/null)"
  fi
  if [ -s "$RUN_DIR/failures" ]; then
    dump_logs site1 site2 site3 site4 site5 natc1 natc2 v6s1 v6s2 v6c
    cat "$RUN_DIR/failures" >>"$RUNS/failures"
  fi
  [ "$chain" = "${chains[-1]}" ] || take_down
done

echo
log "What ran: chain, case, passed, failed, seconds"
column -t "$RUNS/ran" 2>/dev/null || cat "$RUNS/ran"
echo
if [ -s "$RUNS/failures" ]; then
  printf '\033[31m%d check(s) failed:\033[0m\n' "$(wc -l <"$RUNS/failures")"
  cat "$RUNS/failures"
  exit 1
fi
printf '\033[32mAll integration tests passed.\033[0m\n'
