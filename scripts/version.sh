#!/usr/bin/env bash
# Prints the version of the checked-out commit. A push to main that CI
# publishes is one version, however many commits it brings: publish.yml
# tags its head commit apt/<version> (scripts/apt-tag.sh), and the commits
# after it share the next number until a push of them is published.
# Major and minor are those of the version in Cargo.toml (in
# [workspace.package]); its last number is where the line starts,
# normally 0:
# - a commit tagged apt/<major>.<minor>.<p> is that version;
# - else, where commits before it are tagged apt/<major>.<minor>.<p>, it is
#   <major>.<minor>.<p + 1> of the highest p (never below Cargo.toml's);
# - else it is the version of Cargo.toml itself: after setting "1.3.0"
#   there, the next push is 1.3.0, the one after it 1.3.1.
# Tags of another major.minor, and tags with anything but a number after
# apt/<major>.<minor>., do not count. The tags must be in the checkout (a
# clone fetches them, as does actions/checkout with fetch-depth: 0).
# Without git, or in a shallow clone, it prints the version of Cargo.toml
# as it is (with a warning).
# With --commit it prints the short commit instead (7 characters, with
# "-modified" if tracked files have changes), or nothing without git.
# With --ref the version (or commit) of another commit, from git alone: the
# working tree is neither read nor changed.
# Usage: scripts/version.sh [--ref <commit>] [--commit]
set -euo pipefail
cd "$(dirname "$0")/.."
ref=""
want_commit=false
while [ $# -gt 0 ]; do
  case "$1" in
    --ref) ref="${2:?--ref needs a commit}"; shift 2 ;;
    --commit) want_commit=true; shift ;;
    *) echo "usage: scripts/version.sh [--ref <commit>] [--commit]" >&2; exit 2 ;;
  esac
done
if [ -n "$ref" ]; then
  if ! git rev-parse --git-dir >/dev/null 2>&1; then
    echo "error: --ref needs a git checkout" >&2
    exit 1
  fi
  if ! hash=$(git rev-parse --verify --quiet "$ref^{commit}"); then
    echo "error: no commit $ref" >&2
    exit 1
  fi
  ref=$hash
fi
if [ "$want_commit" = true ]; then
  git rev-parse --git-dir >/dev/null 2>&1 || exit 0
  if [ -n "$ref" ]; then
    git rev-parse --short=7 "$ref"
    exit 0
  fi
  commit=$(git rev-parse --short=7 HEAD)
  git diff --quiet HEAD -- 2>/dev/null || commit="$commit-modified"
  echo "$commit"
  exit 0
fi
# The version in [workspace.package] of the Cargo.toml on stdin.
wsver() { sed -n '/^\[workspace\.package\]/,/^\[/{s/^version = "\(.*\)"/\1/p}' | head -n 1; }
if [ -n "$ref" ]; then
  base=$(git show "$ref:Cargo.toml" | wsver)
else
  base=$(wsver < Cargo.toml)
fi
if [ -z "$base" ]; then
  echo "error: Cargo.toml has no version in [workspace.package]" >&2
  exit 1
fi
if ! git rev-parse --git-dir >/dev/null 2>&1; then
  echo "warning: not a git checkout; the version is that of Cargo.toml" >&2
  echo "$base"
  exit 0
fi
if [ "$(git rev-parse --is-shallow-repository)" = true ]; then
  echo "warning: shallow clone; the version is that of Cargo.toml (fetch-depth: 0 needed)" >&2
  echo "$base"
  exit 0
fi
if ! [[ $base =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
  echo "error: the version in Cargo.toml, $base, is not <major>.<minor>.<patch>" >&2
  exit 1
fi
line="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}"
start=$((10#${BASH_REMATCH[3]}))
ref=$(git rev-parse --verify "${ref:-HEAD}^{commit}")
# The tags apt/<line>.<p> on the commit and on the commits before it (an
# annotated tag by the commit it tags).
own=-1
highest=-1
while read -r name object tagged; do
  p=${name#"apt/$line."}
  # Only a plain number: no other line (apt/1.30.4 is not apt/1.3.*), no
  # leading zero, no suffix, nothing an arithmetic expansion would run.
  [ "$p" != "$name" ] && [[ $p =~ ^(0|[1-9][0-9]{0,8})$ ]] || continue
  if [ "${tagged:-$object}" = "$ref" ]; then
    [ "$p" -le "$own" ] || own=$p
  else
    [ "$p" -le "$highest" ] || highest=$p
  fi
done < <(git for-each-ref --merged "$ref" \
  --format='%(refname:lstrip=2) %(objectname) %(*objectname)' refs/tags/apt/)
if [ "$own" -ge 0 ]; then
  echo "$line.$own"
elif [ "$highest" -ge "$start" ]; then
  echo "$line.$((highest + 1))"
else
  echo "$line.$start"
fi
