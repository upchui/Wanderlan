#!/usr/bin/env bash
# The tag apt/<version> of a push to main (publish.yml sets it before it
# publishes): its head commit is the version the APT repository gets under
# that number, and scripts/version.sh counts on from it.
#   check <version> <commit>  fails where origin has apt/<version> on
#       another commit: two pushes close together whose CI runs counted the
#       same number (the later one started while the earlier one was being
#       published). The later one is not published; the next push to main
#       gets the next number. The same commit (a publication run again)
#       passes.
#   push <version> <commit>   sets apt/<version> on <commit> at origin
#       (a lightweight tag; nothing to do where it is there already).
# Usage: scripts/apt-tag.sh check|push <version> <commit>
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/origin.sh
. scripts/origin.sh
if [ $# -ne 3 ] || { [ "$1" != check ] && [ "$1" != push ]; }; then
  echo "usage: scripts/apt-tag.sh check|push <version> <commit>" >&2
  exit 2
fi
action=$1
version=$2
if ! [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "::error::$version is no version <major>.<minor>.<patch>; no tag apt/ for it" >&2
  exit 1
fi
if ! commit=$(git rev-parse --verify --quiet "$3^{commit}"); then
  echo "::error::no commit $3" >&2
  exit 1
fi
tag="refs/tags/apt/$version"
# The commit origin's tag apt/<version> is on, or nothing (an annotated
# tag by the commit it tags, the line ^{}).
at_origin() {
  local out rc=0
  out=$(origin_git ls-remote --exit-code origin "$tag" "$tag^{}") || rc=$?
  case $rc in
    0) awk -v t="$tag" '$2 == t {d = $1} $2 == t "^{}" {p = $1} END {print (p != "" ? p : d)}' <<<"$out" ;;
    2) ;;
    *) echo "::error::cannot list the tags of origin" >&2; return 1 ;;
  esac
}
taken() {
  echo "::error::apt/$version is the published version of ${1:0:7} already, not of ${commit:0:7}: CI counted the same number for both (this push came while the one before was being published). Nothing was published; the next push to main gets the next number." >&2
  exit 1
}
there=$(at_origin)
if [ "$action" = check ]; then
  if [ -z "$there" ]; then
    echo "apt/$version is free"
  elif [ "$there" = "$commit" ]; then
    echo "apt/$version is on ${commit:0:7} already (published before; a run again)"
  else
    taken "$there"
  fi
  exit 0
fi
for attempt in 1 2 3; do
  if [ "$there" = "$commit" ]; then
    echo "apt/$version is on ${commit:0:7}"
    exit 0
  fi
  [ -z "$there" ] || taken "$there"
  if origin_git push --quiet origin "$commit:$tag"; then
    echo "tagged ${commit:0:7} apt/$version"
    exit 0
  fi
  sleep $((attempt * 5))
  there=$(at_origin)
done
echo "::error::could not push the tag apt/$version; nothing was published. Run the publication again (it needs contents: write and no rule that protects the tags apt/*)" >&2
exit 1
