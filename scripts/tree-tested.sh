#!/usr/bin/env bash
# Was the content of this commit tested in full already? CI tests a pull
# request on its merge with main; merged, main has the same files, and the
# integration tests would run on them a second time (docs/releases.md).
#
#   scripts/tree-tested.sh find <run>    prints the id of a CI run that tested
#                                        exactly the files of the checked-out
#                                        commit, which <run> is a CI run of
#   scripts/tree-tested.sh check <run>   succeeds where every job of <run> was
#                                        green, or only the parts of the
#                                        integration tests were left out and
#                                        `find` finds such a run
#
# Such a run is one of this repository (none of a fork, whoever approved
# it), green, of the week before <run>, on a commit with the same git tree:
# the same sources, tests and workflows, to the last byte. Every one of its
# jobs was green: one that left something out itself does not count.
# Whatever is not certain (no answer, something missing or unexpected) is a
# no, with the reason on stderr and status 1.
#
# Reads the API of GitHub with GH_TOKEN, and without it where that is
# refused: a public repository shows its runs to everybody.
set -euo pipefail
cd "$(dirname "$0")/.."
WORKFLOW=.github/workflows/ci.yml
MAX_AGE="7 days"

no() { echo "not known as tested: $*" >&2; exit 1; }

# api <path>: what the API says about the repository there.
api() {
  local url="${GITHUB_API_URL:-https://api.github.com}/repos/$REPO/$1" out
  local get=(curl --silent --show-error --fail --max-time 30 --retry 3
    -H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2022-11-28")
  if [ -n "${GH_TOKEN:-}" ] &&
    out=$(printf 'Authorization: Bearer %s' "$GH_TOKEN" | "${get[@]}" -H @- "$url"); then
    printf '%s\n' "$out"
    return 0
  fi
  out=$("${get[@]}" "$url") || return 1
  printf '%s\n' "$out"
}

# jobs_of <run>: "full" where every job of the run's latest attempt was
# green, "without the parts" where only the parts of the integration tests
# were skipped, else what is wrong.
jobs_of() {
  api "actions/runs/$1/jobs?filter=latest&per_page=100" | jq -r '
    .jobs as $jobs
    # (A job that is skipped is listed once, its name not filled in.)
    | [$jobs[] | select(.name | startswith("integration") and . != "integration tests")] as $parts
    | ($parts | length) as $n
    | ($jobs - $parts) as $rest
    | [$rest[] | select(.status != "completed" or .conclusion != "success") | .name] as $red
    | if .total_count != ($jobs | length) then "only \($jobs | length) of its \(.total_count) jobs are listed"
      elif $red != [] then "not green: \($red | join(", "))"
      elif [$rest[] | select(.name == "integration tests")] | length != 1 then "it has no job \"integration tests\""
      elif $n == 0 then "it has no parts of the integration tests"
      elif $n == 1 and $parts[0].conclusion == "skipped" then "without the parts"
      elif any($parts[]; .status != "completed" or .conclusion != "success") then "not every part of the integration tests is green"
      elif ([$parts[].name] | sort) != ([range(1; $n + 1) | "integration tests, part \(.) of \($n)"] | sort) then "a part of the integration tests is missing"
      else "full" end'
}

# find_run <run>: see `find` above.
find_run() {
  local this created oldest tree runs candidates id event head tested commit jobs
  tree=$(git rev-parse --verify 'HEAD^{tree}')
  this=$(api "actions/runs/$1") || no "no answer about run $1"
  [ "$(jq -r .head_sha <<<"$this")" = "$(git rev-parse HEAD)" ] || no "run $1 is not of the commit checked out here"
  created=$(jq -r .created_at <<<"$this")
  oldest=$(date -u -d "$created - $MAX_AGE" +%Y-%m-%dT%H:%M:%SZ) || no "run $1 has no time"
  runs=$(api "actions/workflows/${WORKFLOW##*/}/runs?status=success&per_page=100") || no "no answer about the runs of CI"
  # GitHub names the commit a run tested with the workflow of this
  # repository it calls (build.yml): on a pull request the merge with the
  # base, which head_sha is not.
  candidates=$(jq -r --arg repo "$REPO" --arg this "$1" --arg workflow "$WORKFLOW" --arg from "$oldest" --arg to "$created" '
    .workflow_runs[]
    | select((.id | tostring) != $this and .status == "completed" and .conclusion == "success" and .path == $workflow)
    | select(.repository.full_name == $repo and .head_repository.full_name == $repo)
    | select(.event == "pull_request" or .event == "push" or .event == "workflow_dispatch")
    | select(.created_at >= $from and .created_at <= $to)
    | select((.referenced_workflows // []) != [] and all(.referenced_workflows[]; .path | startswith($repo + "/.github/workflows/")))
    | ([.referenced_workflows[].sha] | unique) as $tested
    | select(($tested | length) == 1)
    | "\(.id) \(.event) \(.head_sha) \($tested[0])"' <<<"$runs") || no "the list of runs is not understood"
  while read -r id event head tested; do
    [[ "$id" =~ ^[0-9]+$ && "$tested" =~ ^[0-9a-f]{40}$ ]] || continue
    commit=$(api "git/commits/$tested") || continue
    [ "$(jq -r .tree.sha <<<"$commit")" = "$tree" ] || continue
    # (That it is the commit of this run: its head, or the merge of it.)
    if [ "$event" = pull_request ]; then
      jq -e --arg head "$head" '(.parents | length) == 2 and .parents[1].sha == $head' <<<"$commit" >/dev/null || continue
    else
      [ "$tested" = "$head" ] || continue
    fi
    jobs=$(jobs_of "$id") || continue
    if [ "$jobs" = full ]; then
      echo "the files of $(git rev-parse --short=7 HEAD) (tree $tree) were tested by run $id ($event, commit $tested)" >&2
      echo "$id"
      return 0
    fi
    echo "run $id tested the same files, but: $jobs" >&2
  done <<<"$candidates"
  no "no full green run of the last $MAX_AGE on tree $tree"
}

check_run() {
  local jobs
  jobs=$(jobs_of "$1") || no "no answer about the jobs of run $1"
  case "$jobs" in
    full) echo "every job of run $1 was green" ;;
    "without the parts")
      find_run "$1" >/dev/null
      echo "run $1 left out the integration tests, and all else in it was green"
      ;;
    *) no "run $1: $jobs" ;;
  esac
}

if [ $# != 2 ] || ! [[ "$2" =~ ^[0-9]+$ ]]; then
  echo "usage: scripts/tree-tested.sh find|check <id of a CI run>" >&2
  exit 2
fi
REPO="${GITHUB_REPOSITORY:?the repository, <owner>/<name>}"
case "$1" in
  find) find_run "$2" ;;
  check) check_run "$2" ;;
  *)
    echo "usage: scripts/tree-tested.sh find|check <id of a CI run>" >&2
    exit 2
    ;;
esac
