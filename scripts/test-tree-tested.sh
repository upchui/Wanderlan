#!/usr/bin/env bash
# Tests scripts/tree-tested.sh (whether CI may leave out the integration
# tests on main, and whether publish.yml may publish then) in a throwaway
# repository, with a curl that answers from files instead of the API.
# Usage: scripts/test-tree-tested.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
fail() { echo "FAIL: $*" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/repo" "$work/bin" "$work/api"
cd "$work/repo"
git init -q -b main
git config user.name test
git config user.email test@example.invalid
mkdir scripts
cp "$here/tree-tested.sh" scripts/
git add -A
git commit -qm "main"
echo change >file
git add -A
git commit -qm "the pull request, merged"
head=$(git rev-parse HEAD) tree=$(git rev-parse 'HEAD^{tree}') other=$(git rev-parse 'HEAD~1^{tree}')
pr=1111111111111111111111111111111111111111
merge=2222222222222222222222222222222222222222

# The API: the answer to .../repos/me/it/<path> is the file named like the
# path with every other character than letters and digits as _. "refused"
# in $work/token refuses every request with a token.
cat >"$work/bin/curl" <<'FAKE'
#!/usr/bin/env bash
url="${*: -1}"
case "$*" in
  *"-H @-"*)
    [ "$(cat)" = "Authorization: Bearer secret" ] || exit 22
    [ ! -e "$FAKE_API/../token" ] || exit 22
    ;;
esac
path="${url#https://api.example.invalid/repos/me/it/}"
cat "$FAKE_API/${path//[^A-Za-z0-9]/_}" 2>/dev/null || exit 22
FAKE
chmod +x "$work/bin/curl"
export PATH="$work/bin:$PATH" FAKE_API="$work/api" GH_TOKEN=secret
export GITHUB_REPOSITORY=me/it GITHUB_API_URL=https://api.example.invalid

jobs_file() { echo "$work/api/actions_runs_$1_jobs_filter_latest_per_page_100"; }
# jobs <run> <conclusion of the parts> [<name>=<conclusion>...]: its jobs.
jobs() {
  local run="$1" parts="$2" list
  shift 2
  list=("version=success" "fmt, clippy, tests=success" "build 1.2.3 (abc) / package (amd64)=success"
    "systemd 1.2.3 (abc)=success" "integration tests=success" "$@")
  if [ "$parts" = skipped ]; then
    # (GitHub does not fill in the name of a job it skips.)
    list+=("integration tests, part \${{ matrix.part }} of \${{ strategy.job-total }}=skipped")
  else
    list+=("integration tests, part 1 of 3=success" "integration tests, part 2 of 3=$parts" "integration tests, part 3 of 3=success")
  fi
  printf '%s\n' "${list[@]}" | jq -R 'capture("^(?<name>.*)=(?<conclusion>[a-z_]*)$") | .status = "completed"' |
    jq -s '{total_count: length, jobs: .}' >"$(jobs_file "$run")"
}
# this <created>: run 9, the push to main that asks.
this() { jq -n --arg head "$head" --arg at "$1" '{id: 9, head_sha: $head, created_at: $at}' >"$work/api/actions_runs_9"; }
# evidence [<jq program over run 5>]: the list of runs with run 5, a pull
# request that tested the same tree two hours before (and run 9 itself).
evidence() {
  jq -n --arg pr "$pr" --arg merge "$merge" --arg head "$head" '
    def workflow(sha): [{path: "me/it/.github/workflows/build.yml@\(sha)", sha: sha, ref: "x"}];
    def run: {status: "completed", conclusion: "success", path: ".github/workflows/ci.yml",
              repository: {full_name: "me/it"}, head_repository: {full_name: "me/it"}};
    {workflow_runs: [
      (run + {id: 9, event: "push", head_sha: $head, created_at: "2026-01-10T12:00:00Z", referenced_workflows: workflow($head)}),
      (run + {id: 5, event: "pull_request", head_sha: $pr, created_at: "2026-01-10T10:00:00Z", referenced_workflows: workflow($merge)}
        | '"${1:-.}"')]}' >"$work/api/actions_workflows_ci_yml_runs_status_success_per_page_100"
}
# commit <sha> <tree> <parent>...
commit() {
  local sha="$1" t="$2"
  shift 2
  jq -n --arg sha "$sha" --arg tree "$t" '{sha: $sha, tree: {sha: $tree}, parents: [$ARGS.positional[] | {sha: .}]}' --args "$@" >"$work/api/git_commits_$sha"
}
reset() {
  rm -f "$work"/api/* "$work/token"
  this 2026-01-10T12:00:00Z
  evidence
  commit "$merge" "$tree" 3333333333333333333333333333333333333333 "$pr"
  commit "$head" "$tree" 3333333333333333333333333333333333333333 "$pr"
  jobs 5 success
  jobs 9 skipped
}
find_it() { scripts/tree-tested.sh find 9 2>"$work/err"; }
found() { [ "$(find_it)" = 5 ] || fail "$1: run 5 not found: $(cat "$work/err")"; }
none() {
  local out
  if out=$(find_it); then fail "$1: found run $out"; fi
  [ -z "$out" ] || fail "$1: status 1, but it printed $out"
  grep -q "not known as tested" "$work/err" || fail "$1: no reason: $(cat "$work/err")"
  # What was left out was tested nowhere: no publication either.
  ! scripts/tree-tested.sh check 9 >/dev/null 2>&1 || fail "$1: check passes"
}

reset
found "a green pull request with the same tree"
scripts/tree-tested.sh check 9 >/dev/null || fail "check: the parts left out, tested by run 5"
: >"$work/token"
found "a token that may not read the runs: without it"
GH_TOKEN="" found "no token"
reset

evidence '.head_repository.full_name = "someone/it"'
none "a pull request of a fork"
evidence '.head_repository = null'
none "a pull request of a fork that is gone"
evidence '.event = "schedule"'
none "another event"
evidence '.conclusion = "failure"'
none "a red run"
evidence '.status = "in_progress"'
none "a run that is not through"
evidence '.path = ".github/workflows/other.yml"'
none "another workflow"
evidence '.referenced_workflows = []'
none "a run that does not say what it tested"
evidence '.referenced_workflows += [{path: "me/it/.github/workflows/x.yml@y", sha: "4444444444444444444444444444444444444444"}]'
none "a run that names two commits"
evidence '.referenced_workflows[0].path = "someone/it/.github/workflows/build.yml@x"'
none "the workflow of another repository"
evidence '.created_at = "2026-01-02T12:00:00Z"'
none "a run of more than a week before"
evidence '.created_at = "2026-01-04T12:00:00Z"'
found "a run of six days before"
evidence '.created_at = "2026-01-10T12:30:00Z"'
none "a run started after this one"
evidence '.id = 9'
none "the run itself"
reset

commit "$merge" "$other" 3333333333333333333333333333333333333333 "$pr"
none "another tree"
commit "$merge" "$tree" 3333333333333333333333333333333333333333 5555555555555555555555555555555555555555
none "a commit that is no merge of the head of the run"
commit "$merge" "$tree" "$pr"
none "a commit with one parent as a merge"
rm "$work/api/git_commits_$merge"
none "no answer about the commit"
reset

evidence '.event = "workflow_dispatch" | .head_sha = "'"$merge"'"'
found "a run by hand"
evidence '.event = "workflow_dispatch"'
none "a run by hand that tested another commit than its head"
reset

jobs 5 skipped
none "a run that left out the integration tests itself"
jobs 5 failure
none "a part is red"
jobs 5 cancelled
none "a part was cancelled"
jobs 5 success "one more=skipped"
none "another job was skipped"
jobs 5 success "one more=failure"
none "another job is red"
jobs 5 success
jq 'del(.jobs[] | select(.name == "integration tests, part 2 of 3")) | .total_count -= 1' "$(jobs_file 5)" >"$work/x"
cp "$work/x" "$(jobs_file 5)"
none "a part is missing"
jobs 5 success
jq '.total_count += 1' "$(jobs_file 5)" >"$work/x"
cp "$work/x" "$(jobs_file 5)"
none "not all jobs are listed"
jobs 5 success
jq 'del(.jobs[] | select(.name | startswith("integration tests, part"))) | .total_count = (.jobs | length)' "$(jobs_file 5)" >"$work/x"
cp "$work/x" "$(jobs_file 5)"
none "a run from before there were parts"
jq 'del(.jobs[] | select(.name == "integration tests")) | .total_count -= 1' "$(jobs_file 5)" >"$work/x"
cp "$work/x" "$(jobs_file 5)"
none "no job that looks at all parts"
rm "$(jobs_file 5)"
none "no answer about the jobs"
echo "<html>" >"$(jobs_file 5)"
none "an answer that is no JSON"
reset
rm "$work/api/actions_workflows_ci_yml_runs_status_success_per_page_100"
none "no answer about the runs"
echo '{"message": "?"}' >"$work/api/actions_workflows_ci_yml_runs_status_success_per_page_100"
none "an answer without runs"
reset
rm "$work/api/actions_runs_9"
none "no answer about this run"
reset
jq '.head_sha = "'"$pr"'"' "$work/api/actions_runs_9" >"$work/x"
cp "$work/x" "$work/api/actions_runs_9"
none "this run is of another commit than the one checked out"
reset

# check, for the publication: what CI ran is green, all of it.
checks() { scripts/tree-tested.sh check 9 >/dev/null 2>&1; }
jobs 9 success
rm "$work/api/actions_workflows_ci_yml_runs_status_success_per_page_100"
checks || fail "check: a full green run needs no other one"
jobs 9 failure
! checks || fail "check: a part is red"
reset
jobs 9 skipped
sed -i 's/"integration tests, part [^"]*"/"integration"/' "$(jobs_file 9)"
checks || fail "check: a skipped job listed by its key"
jobs 9 skipped "integration tests, part 2 of 3=skipped"
! checks || fail "check: two parts skipped in a run that has parts"
jobs 9 skipped "systemd=skipped"
! checks || fail "check: more than the parts were left out"
jobs 9 skipped "systemd=failure"
! checks || fail "check: another job is red"
rm "$(jobs_file 9)"
! checks || fail "check: no answer about the jobs"
reset
! scripts/tree-tested.sh find "9; true" >/dev/null 2>&1 || fail "a run that is no number"
! scripts/tree-tested.sh find >/dev/null 2>&1 || fail "no run"
! scripts/tree-tested.sh other 9 >/dev/null 2>&1 || fail "no such command"
echo "OK: only a full green run of this repository on the same tree counts"
