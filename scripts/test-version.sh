#!/usr/bin/env bash
# Tests the version numbering in throwaway git repositories:
# scripts/version.sh (a push that is published is one version, tagged
# apt/<version>; the commits after it share the next number; a new
# major.minor in Cargo.toml starts at its own patch; other tags do not
# count), scripts/previous.sh (the previous version for the systemd test)
# and scripts/apt-tag.sh (the tag of a publication, against a bare origin).
# Usage: scripts/test-version.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
fail() { echo "FAIL: $*" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/repo"
cd "$work/repo"
git init -q -b main
git config user.name test
git config user.email test@example.invalid
git config advice.detachedHead false
mkdir scripts
cp "$here/version.sh" "$here/previous.sh" "$here/apt-tag.sh" "$here/origin.sh" scripts/
version() { scripts/version.sh "$@" 2>/dev/null; }
expect() { [ "$(version)" = "$1" ] || fail "${2:-HEAD}: expected $1, got $(scripts/version.sh 2>&1)"; }
expect_ref() { [ "$(version --ref "$1")" = "$2" ] || fail "--ref $1: expected $2, got $(scripts/version.sh --ref "$1" 2>&1)"; }
commit() { echo "$1" >> notes; git add -A; git commit -qm "$1"; }
# publish: what publish.yml does after a green push, the tag of its head.
publish() { git tag "apt/$1"; }
# Sets the version of the workspace (the first line `version = `).
set_version() { sed -i "0,/^version = .*/s//version = \"$1\"/" Cargo.toml; }

# Before the first publication of a line: the version of Cargo.toml, for
# every commit.
printf '[workspace.package]\nversion = "0.2.0"\n' > Cargo.toml
commit "0.2.0"
first=$(git rev-parse HEAD)
expect 0.2.0
commit "work"
expect 0.2.0 "a commit before the first publication"
publish 0.2.0
expect 0.2.0 "the published commit"
# The commits after a publication share the next number, however many.
commit "feature"
expect 0.2.1
commit "fix"
commit "another fix"
expect 0.2.1 "three commits after the publication"
publish 0.2.1
between=$(git rev-parse HEAD~1)
expect_ref "$between" 0.2.1
expect 0.2.1
commit "next"
expect 0.2.2
# A line `version = ` of a dependency table is not the version.
printf '\n[workspace.dependencies.x]\nversion = "7.7.7"\n' >> Cargo.toml
commit "dependency table"
expect 0.2.2 "a dependency table with a version"
publish 0.2.2

# A new major.minor starts at the patch Cargo.toml names; the tags of
# 0.2 do not count for it.
set_version 1.0.0
commit "1.0.0"
expect 1.0.0 "the commit that sets 1.0.0"
commit "work on 1.0"
expect 1.0.0 "1.0 before its first publication"
publish 1.0.0
commit "after 1.0.0"
expect 1.0.1
# Tags of another line, and tags that are no plain number after
# apt/1.0., do not count; nor does a tag on no ancestor. ($(false) is a
# tag name, not run.)
# shellcheck disable=SC2016
junk=(apt/0.2.40 apt/1.1.7 apt/2.0.3 apt/1.00.5 apt/1.0.5-rc1 apt/1.0.07 'apt/1.0.$(false)'
  apt/1.0.9/x apt/1.0.x apt-1.0.8 v1.0.6 apt/1.0.99999999999)
for tag in "${junk[@]}"; do
  git tag "$tag" HEAD~1
done
expect 1.0.1 "junk tags"
git tag -d "${junk[@]}" >/dev/null
git checkout -q -b side
commit "side"
publish 1.0.30
git checkout -q main
expect 1.0.1 "a tag on another branch"
git branch -q -D side
git tag -d apt/1.0.30 >/dev/null
# The highest number counts, by number: 10 above 9.
publish 1.0.9
commit "after 9"
expect 1.0.10
publish 1.0.10
commit "after 10"
expect 1.0.11
# An annotated tag counts as a lightweight one.
git tag -a -m "1.0.11" apt/1.0.11
expect 1.0.11 "an annotated tag"
commit "after the annotated tag"
expect 1.0.12
publish 1.0.12
set_version 1.1.0
commit "1.1.0"
expect 1.1.0
publish 1.1.0
commit "after 1.1.0"
expect 1.1.1
publish 1.1.1
# A start above the published numbers: never below Cargo.toml's.
set_version 1.1.5
commit "1.1.5"
expect 1.1.5 "a start above the published numbers"
publish 1.1.5
commit "after 1.1.5"
expect 1.1.6

# --ref: the version of another commit, from git alone.
expect_ref "$first" 0.2.0
expect_ref "$between" 0.2.1
expect_ref apt/1.0.10 1.0.10
expect_ref apt/1.0.11 1.0.11
expect_ref HEAD~1 1.1.5
set_version 9.0.0
[ "$(version --ref HEAD)" = 1.1.6 ] || fail "--ref reads the working tree"
expect 9.0.0 "the working tree's Cargo.toml"
git checkout -q -- Cargo.toml
# --commit: the short hash, "-modified" with changes to tracked files.
[ "$(scripts/version.sh --commit)" = "$(git rev-parse --short=7 HEAD)" ] || fail "--commit"
echo change >> notes
[ "$(scripts/version.sh --commit)" = "$(git rev-parse --short=7 HEAD)-modified" ] || fail "--commit with changes"
[ "$(scripts/version.sh --ref HEAD~1 --commit)" = "$(git rev-parse --short=7 HEAD~1)" ] || fail "--ref --commit"
[ "$(scripts/version.sh --commit --ref HEAD)" = "$(git rev-parse --short=7 HEAD)" ] || fail "--ref --commit with changes"
git checkout -q -- notes
! scripts/version.sh --ref no-such-commit >/dev/null 2>&1 || fail "--ref of no commit"
# A shallow clone, and no git: the version of Cargo.toml.
git clone -q --depth 1 "file://$work/repo" "$work/shallow"
[ "$("$work/shallow/scripts/version.sh" 2>/dev/null)" = 1.1.5 ] || fail "shallow clone"
mkdir "$work/plain"
cp -R scripts Cargo.toml "$work/plain/"
[ "$("$work/plain/scripts/version.sh" 2>/dev/null)" = 1.1.5 ] || fail "no git"

# previous.sh: the first candidate with a lower version.
previous() { scripts/previous.sh "$@" 2>/dev/null; }
[ "$(previous 1.1.6 HEAD~1 published)" = "$(git rev-parse HEAD~1)" ] || fail "previous: the commit before"
[ "$(previous 1.1.6 HEAD published)" = "$(git rev-parse apt/1.1.5)" ] \
  || fail "previous: HEAD is not lower, the newest published commit is"
[ "$(previous 1.1.5 0000000000000000000000000000000000000000 '' published)" = "$(git rev-parse apt/1.1.1)" ] \
  || fail "previous: no commit before (a new branch), the newest lower published commit"
[ "$(previous 1.1.6 no-such-commit HEAD~1)" = "$(git rev-parse HEAD~1)" ] || fail "previous: an unknown commit is skipped"
[ "$(previous 1.0.11 published)" = "$(git rev-parse apt/1.0.10)" ] || fail "previous: published, by number"
! previous 0.2.0 published "$first" >/dev/null || fail "previous: nothing lower"
# line-before: the last commit of the line before, with no tag needed (the
# first pushes of 1.1 before one of them is published).
[ "$(previous 1.1.6 line-before)" = "$(git rev-parse apt/1.0.12)" ] || fail "previous: line-before"
[ "$(previous 1.1.0 HEAD HEAD~1 line-before)" = "$(git rev-parse apt/1.0.12)" ] \
  || fail "previous: line-before where no candidate before it is lower"


# apt-tag.sh against a bare origin: a number is published once.
git init -q --bare "$work/origin.git"
git remote add origin "$work/origin.git"
git push -q origin main
tagcmd() { scripts/apt-tag.sh "$@" >/dev/null 2>&1; }
tagcmd check 1.1.6 HEAD || fail "apt-tag: check of a free number"
tagcmd push 1.1.6 HEAD || fail "apt-tag: push"
[ "$(git ls-remote origin refs/tags/apt/1.1.6 | cut -f 1)" = "$(git rev-parse HEAD)" ] || fail "apt-tag: the tag at origin"
tagcmd check 1.1.6 HEAD || fail "apt-tag: check of the same commit (a run again)"
tagcmd push 1.1.6 HEAD || fail "apt-tag: push of the same commit (a run again)"
! tagcmd check 1.1.6 HEAD~1 || fail "apt-tag: check of another commit with a taken number"
! tagcmd push 1.1.6 HEAD~1 || fail "apt-tag: push of another commit with a taken number"
[ "$(git ls-remote origin refs/tags/apt/1.1.6 | cut -f 1)" = "$(git rev-parse HEAD)" ] || fail "apt-tag: the tag moved"
git tag -a -m 1.1.7 apt/1.1.7 HEAD~1
git push -q origin apt/1.1.7
tagcmd check 1.1.7 HEAD~1 || fail "apt-tag: an annotated tag on the same commit"
! tagcmd check 1.1.7 HEAD || fail "apt-tag: an annotated tag on another commit"
! tagcmd check 1.1.6+modified HEAD || fail "apt-tag: no version"
! tagcmd push 1.1.8 no-such-commit || fail "apt-tag: no commit"
echo "version test passed"
