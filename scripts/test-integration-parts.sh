#!/usr/bin/env bash
# Checks how the cases of the integration tests are shared out over the parts
# of CI (tests/integration/parts.sh): every case is in exactly one part; a
# new case lands in one by itself; what the parts say they ran is compared
# with the case files; run.sh runs the chains of its part, each on its own.
# And that ci.yml and publish.yml use it so.
# Usage: scripts/test-integration-parts.sh
set -euo pipefail
cd "$(dirname "$0")/.."
fail() { echo "FAIL: $*" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
script=$PWD/tests/integration/parts.sh
ci=.github/workflows/ci.yml publish=.github/workflows/publish.yml

# The workflow: as many parts as the job has, each with its output, and one
# job after them that looks at all of it.
list=$(sed -nE 's/^ +part: \[([0-9, ]+)\]$/\1/p' "$ci" | tr -d ' ' | tr ',' '\n')
parts=$(wc -l <<<"$list")
[ "$list" = "$(seq "$parts")" ] || fail "$ci: the parts are not 1, 2, ...: $list"
outputs=$(sed -nE 's/^ +ran-([0-9]+): \$\{\{ steps\.run\.outputs\.ran-([0-9]+) \}\}$/\1 \2/p' "$ci")
[ "$outputs" = "$(seq "$parts" | sed 's/.*/& &/')" ] || fail "$ci: not one output ran-<part> for each of the $parts parts: $outputs"
for line in '    name: integration tests, part ${{ matrix.part }} of ${{ strategy.job-total }}' \
  '          PART: ${{ matrix.part }}/${{ strategy.job-total }}' '    name: integration tests'; do
  [ "$(grep -cxF -- "$line" "$ci")" = 1 ] || fail "$ci does not have exactly one line: $line"
done
# publish.yml waits for the second look at what was tested.
grep -qxF '    needs: tested' "$publish" || fail "$publish: the job publish does not wait for the job tested"
grep -qF 'run: scripts/tree-tested.sh check "$RUN_ID"' "$publish" || fail "$publish: the job tested does not check"

echo "The $parts parts of $ci:"
"$script" show "$parts" || fail "the cases are not shared out"
# In no part is only what is meant to be: another case that says so has to be
# named here too.
on_request=$(cd tests/integration/cases && grep -l '^# Runs only: ' -- *.sh || true)
[ "$on_request" = 91-lane-numbers.sh ] || fail "in no part, but not known here: $on_request"

# ---- with cases of its own -------------------------------------------------

export CASES_DIR="$work/cases" CASE_SECONDS="$work/seconds"
unset GITHUB_ACTIONS
mkdir "$CASES_DIR"
# new <case> <line>...
new() { printf '%s\n' "# shellcheck shell=bash" "# What it checks." "${@:2}" >"$CASES_DIR/$1.sh"; }
new 10-one
new 20-two
new 30-three "# Starts from: five sites"
new 40-four "# Starts from: nothing"
new 50-five "# Goes on after: 30-three"
new 60-asked "# Runs only: when CASES names it"
new 99-end "# Runs at the end of: every chain"
printf '%s\n' "# a comment" "10-one 400" "20-two 100" "30-three 300" "40-four 200" "50-five 100" "99-end 10" "70-gone 5" >"$CASE_SECONDS"
show() { "$script" show "${1:-2}" 2>&1; }
out=$(show) || fail "show: $out"
for line in "  from nothing: 10-one 20-two [99-end]" "  from five sites: 30-three 50-five [99-end]" \
  "  from nothing: 40-four [99-end]" "in no part, only when CASES names it: 60-asked"; do
  sed 's/ ([0-9]* min)//' <<<"$out" | grep -xF -- "$line" >/dev/null || fail "show has no line '$line': $out"
done
[ "$(show)" = "$(LC_ALL=C.UTF-8 show)" ] || fail "another order in another locale"

# A new case is in the chain of the one before it, with nothing said.
new 25-new
out=$(show) || fail "a new case: $out"
grep -qF "10-one 20-two 25-new [99-end]" <<<"$out" || fail "a new case after 20 is not in its chain: $out"
grep -q "no time for 25-new" <<<"$out" || fail "a case without a time is not named: $out"
new 70-last
out=$(show) || fail "a new last case: $out"
grep -qF "30-three 50-five 70-last [99-end]" <<<"$out" || fail "a new last case is not in a chain: $out"
rm "$CASES_DIR/25-new.sh" "$CASES_DIR/70-last.sh"

# What it does not take.
refused() { # refused <what> <text>
  local out
  if out=$(show); then fail "$1: taken: $out"; fi
  grep -qF -- "$2" <<<"$out" || fail "$1: another reason: $out"
}
new 45-x "# Goes on after: 50-five"
refused "after a later case" "there is no such case before it"
new 45-x "# Goes on after: 31-none"
refused "after no case" "there is no such case before it"
new 45-x "# Starts from: two sites"
refused "an unknown start" "not understood"
new 45-x "# Start from: nothing"
refused "a mistyped line" "not understood"
new 45-x "# Starts from: nothing" "# Goes on after: 40-four"
refused "both" "only one of them"
new 45-x "# Runs at the end of: every chain"
refused "two closing cases" "both end every chain"
rm "$CASES_DIR/45-x.sh"
cp "$CASES_DIR/10-one.sh" "$CASES_DIR/seven.sh"
refused "a file without a number" "a case is a file"
rm "$CASES_DIR/seven.sh"
cp "$CASES_DIR/10-one.sh" "$CASES_DIR/70-seven"
refused "a file that is no .sh" "a case is a file"
rm "$CASES_DIR/70-seven"
out=$(show 4 || true)
grep -qF "part 4 of 4 has nothing to do" <<<"$out" || fail "a part with nothing to do: $out"

# What ran, against the case files.
ran() { printf '%s\n' "$@" | "$script" verify 2>&1; }
all=("1 10-one (start) 20 0 7" "1 10-one 10-one 5 0 30" "1 10-one 20-two 6 0 40" "1 10-one 99-end 12 0 5"
  "2 30-three (start) 29 0 40" "2 30-three 30-three 7 0 50" "2 30-three 50-five 8 0 60" "2 30-three 99-end 12 0 5"
  "2 40-four (start) 20 0 7" "2 40-four 40-four 9 0 70" "2 40-four 99-end 12 0 5")
out=$(ran "${all[@]}") || fail "verify: $out"
grep -qE '^all +140 +0$' <<<"$out" || fail "verify: another sum: $out"
wrong() { # wrong <what> <text> <line>...
  local what="$1" text="$2" out
  shift 2
  if out=$(ran "$@"); then fail "verify: $what passes: $out"; fi
  grep -qF -- "$text" <<<"$out" || fail "verify: $what: another reason: $out"
}
wrong "a case in no part" "20-two ran in no part" "${all[@]:0:2}" "${all[@]:3}"
wrong "a case in two parts" "40-four ran 2 times" "${all[@]}" "1 40-four 40-four 9 0 70"
wrong "a chain in two parts" "the chain of 40-four started 2 times" "${all[@]}" "1 40-four (start) 20 0 7"
wrong "a part missing" "40-four ran in no part" "${all[@]:0:4}"
wrong "no closing case" "99-end ran 0 times" "${all[@]:0:10}"
wrong "a case that is not there" "there is no such case" "${all[@]}" "2 40-four 41-x 9 0 70"
wrong "a case that checked nothing" "checked nothing" "${all[@]:0:9}" "2 40-four 40-four 0 0 70" "${all[10]}"
wrong "a failed check" "1 check(s) failed" "${all[@]:0:9}" "2 40-four 40-four 9 1 70" "${all[10]}"
wrong "another line" "not understood" "${all[@]}" "hello"
wrong "nothing" "no case ran" ""

# The one result for all parts.
result() { # result <plan> <tested> <result> <line>...
  local plan="$1" tested="$2" result="$3" json
  shift 3
  json=$(for part in 1 2 3; do
    printf '%s\n' "$@" | sed -n "s/^$part //p" | jq -Rs --arg part "ran-$part" 'if . == "" then {} else {($part): .} end'
  done | jq -s add)
  PLAN="$plan" TESTED="$tested" RESULT="$result" RAN="$json" GITHUB_STEP_SUMMARY="$work/summary" \
    scripts/integration-result.sh >"$work/out" 2>&1
}
result success "" success "${all[@]}" || fail "result: all green: $(cat "$work/out")"
grep -qE '^all +140 +0$' "$work/summary" || fail "result: no table in the summary"
result success 77 skipped || fail "result: left out, tested by run 77: $(cat "$work/out")"
! result success "" skipped || fail "result: green, but the parts did not run"
! result success "yes" skipped || fail "result: green for something that is no run"
! result failure 77 skipped || fail "result: green without a plan"
! result skipped "" skipped || fail "result: green without a plan and parts"
! result success "" failure "${all[@]}" || fail "result: green, but a part is red"
! result success "" cancelled "${all[@]}" || fail "result: green, but a part was cancelled"
! result success 77 failure "${all[@]}" || fail "result: green, but a part is red (tested by run 77)"
! result success "" success "${all[@]:0:4}" || fail "result: green, but part 2 says nothing"
! result success "" success || fail "result: green, but no part says anything"

# A new file that nobody ran: named, whatever parts.sh thinks of it.
new 45-new
wrong "a case nobody ran" "45-new ran in no part" "${all[@]}"
rm "$CASES_DIR/45-new.sh"

# ---- run.sh, with a docker that says yes to everything ---------------------

mkdir "$work/bin" "$work/it"
cp tests/integration/{run,lib,parts}.sh "$work/it/"
cat >"$work/bin/docker" <<'FAKE'
#!/usr/bin/env bash
case "$*" in *"config --services") printf 'one\ntwo\n' ;; esac
FAKE
chmod +x "$work/bin/docker"
rm "$CASES_DIR"/*.sh
new 10-one 'begin one' 'mine=1' 'own() { :; }' 'check "own is there" own' 'pass more'
new 20-two 'begin two' 'check "what 10 left is there" test "$mine" = 1' 'check "own too" own' 'pass more | cat'
new 40-four "# Starts from: nothing" 'begin four' 'check "nothing of 10 is there" test "${mine:-0}" = 0' \
  'check "no function either" eval "! declare -F own"'
new 60-asked "# Runs only: when CASES names it" 'begin asked' 'pass asked'
new 99-end "# Runs at the end of: every chain" 'begin end' 'pass end'
printf '%s\n' "10-one 400" "40-four 200" >"$CASE_SECONDS"
run() { # run [<variable>=<value>...]: .run/ran without the seconds in $got
  local status=0
  env PATH="$work/bin:$PATH" "$@" "$work/it/run.sh" >"$work/out" 2>&1 || status=$?
  got=$(sed 's/ [0-9]*$//' "$work/it/.run/ran" 2>/dev/null) || got=
  return "$status"
}
one="10-one (start) 2 0
10-one 10-one 2 0
10-one 20-two 3 0
10-one 99-end 1 0"
four="40-four (start) 2 0
40-four 40-four 2 0
40-four 99-end 1 0"
expect_ran() { [ "$got" = "$2" ] || fail "run.sh, $1: ran: $got; $(cat "$work/out")"; }
run || fail "run.sh: $(cat "$work/out")"
expect_ran "all" "$one
$four"
run PART=1/2 || fail "run.sh, part 1: $(cat "$work/out")"
expect_ran "part 1" "$one"
run PART=2/2 || fail "run.sh, part 2: $(cat "$work/out")"
expect_ran "part 2" "$four"
run CASES="10 60" || fail "run.sh, CASES: $(cat "$work/out")"
expect_ran "CASES" "10-one (start) 2 0
10-one 10-one 2 0
40-four (start) 2 0
40-four 60-asked 1 0"
for wrong in PART=3/2 PART=0/2 PART=1 PART=x/2 "PART=1/2 CASES=10" CASES=11 CASES=99; do
  # shellcheck disable=SC2086
  ! run $wrong || fail "run.sh takes $wrong"
done
# A case that ends the shell: the run is red, the next chain runs.
new 20-two 'begin two' 'pass first' 'echo "$nothing_like_this"' 'pass never'
! run || fail "run.sh: a case ended early, and the run is green"
grep -q "it ended early" "$work/it/.run/failures" || fail "run.sh does not say that a chain ended early: $(cat "$work/out")"
expect_ran "a case that ends early" "10-one (start) 2 0
10-one 10-one 2 0
$four"
new 20-two 'begin two' 'true'
! run || fail "run.sh: a case checked nothing, and the run is green"
grep -q "20-two: it checked nothing" "$work/it/.run/failures" || fail "run.sh does not say that a case checked nothing: $(cat "$work/out")"
new 20-two 'begin two' 'pass first' 'fail second'
! run || fail "run.sh: a check failed, and the run is green"
grep -qx "two: second" "$work/it/.run/failures" || fail "run.sh does not name the failed check: $(cat "$work/out")"
grep -qx "10-one 20-two 1 1" <<<"$got" || fail "run.sh does not count the failed check: $got"
new 20-two 'begin two' 'pass first' 'if'
! run || fail "run.sh: a case has a syntax error, and the run is green"
[ -z "$got" ] || fail "run.sh: a case has a syntax error, and something ran: $got"
echo "OK: every case runs in exactly one part"
