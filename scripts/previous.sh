#!/usr/bin/env bash
# Prints the commit of the previous version, the one the systemd test
# updates from and downgrades back to: the first candidate whose version
# (scripts/version.sh --ref) is lower than <version>, the version under
# test. A candidate is a commit; "published": the published commits
# among the ancestors of HEAD (tagged apt/<version> by publish.yml), the
# highest version first; or "line-before": the commit before the one that
# set the major.minor of HEAD's Cargo.toml, the last of the line before,
# which needs no tag (the first pushes of a new line, before one of them
# is published). Empty, all-zero and unknown commits are skipped.
# Fails with a message where no candidate has a lower version.
# Usage: scripts/previous.sh <version> <candidate>...
# CI: scripts/previous.sh 1.3.5 <main before the push> published HEAD~1 origin/main line-before
set -euo pipefail
cd "$(dirname "$0")/.."
if [ $# -lt 2 ]; then
  echo "usage: scripts/previous.sh <version> <candidate>..." >&2
  exit 2
fi
version=$1
shift
# lower <a> <b>: version a is lower than version b.
lower() { [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)" = "$1" ]; }
# The published commits before HEAD, the highest version first.
published() {
  git for-each-ref --merged HEAD \
    --format='%(refname:lstrip=2) %(objectname) %(*objectname)' refs/tags/apt/ \
    | while read -r name object tagged; do
        if [[ $name =~ ^apt/[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
          echo "${name#apt/} ${tagged:-$object}"
        fi
      done | sort -V -r -k 1,1 | cut -d ' ' -f 2
}
# The major.minor in [workspace.package] of the Cargo.toml of commit $1.
line() {
  git show "$1:Cargo.toml" 2>/dev/null \
    | sed -n '/^\[workspace\.package\]/,/^\[/{s/^version = "\([0-9]*\.[0-9]*\)\..*"/\1/p}' | head -n 1
}
# The commit before the one that set HEAD's major.minor in Cargo.toml.
line_before() {
  local want since="" c
  want=$(line HEAD)
  [ -n "$want" ] || return 0
  while read -r c; do
    [ "$(line "$c")" = "$want" ] || break
    since=$c
  done < <(git log --format=%H HEAD -- Cargo.toml)
  [ -n "$since" ] && git rev-parse --verify --quiet "$since^" || true
}
tried=()
for candidate in "$@"; do
  case $candidate in
    published) mapfile -t commits < <(published) ;;
    line-before) mapfile -t commits < <(line_before) ;;
    *) commits=("$candidate") ;;
  esac
  for c in "${commits[@]}"; do
    if [ -z "${c//0/}" ]; then
      continue
    fi
    if ! commit=$(git rev-parse --verify --quiet "$c^{commit}"); then
      echo "previous: no commit $c here; skipped" >&2
      continue
    fi
    v=$(scripts/version.sh --ref "$commit")
    if lower "$v" "$version"; then
      echo "$commit"
      exit 0
    fi
    tried+=("$c ($v)")
    echo "previous: $c is $v, not lower than $version; skipped" >&2
  done
done
echo "error: no previous version lower than $version among: ${tried[*]:-no commit}" >&2
exit 1
