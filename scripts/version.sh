#!/usr/bin/env bash
# Prints the version of the checked-out commit: the version in Cargo.toml
# (in [workspace.package]) with its last number raised by the commits since
# the commit that set it. The commit that sets "1.0.0" is 1.0.0, the next
# commit 1.0.1, and so on; setting "1.1.0" starts over at 1.1.0. Other
# changes to Cargo.toml, other lines `version = …` too (a table
# [workspace.dependencies.x]), count like any commit: the version never
# goes back. Without git, or in a shallow clone, it prints the version of
# Cargo.toml as it is (with a warning).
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
ref="${ref:-HEAD}"
# The commit that set the version: from the newest commit to Cargo.toml
# back, the last one that still has it.
since=""
while read -r c; do
  [ "$(git show "$c:Cargo.toml" 2>/dev/null | wsver)" = "$base" ] || break
  since=$c
done < <(git log --format=%H "$ref" -- Cargo.toml)
if [ -z "$since" ]; then
  echo "$base"
  exit 0
fi
count=$(git rev-list --count "$since..$ref")
IFS=. read -r major minor patch <<<"$base"
echo "$major.$minor.$((patch + count))"
