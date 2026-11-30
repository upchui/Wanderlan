#!/usr/bin/env bash
# Tests scripts/version.sh in a throwaway git repository: the commit that
# sets a version has it, every further commit raises the last number, and a
# new version in Cargo.toml starts over.
# Usage: scripts/test-version.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
fail() { echo "FAIL: $*" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
git init -q
git config user.name test
git config user.email test@example.invalid
mkdir scripts
cp "$here/version.sh" scripts/
expect() { [ "$(scripts/version.sh 2>/dev/null)" = "$1" ] || fail "expected $1, got $(scripts/version.sh 2>&1)"; }
commit() { echo "$1" >> notes; git add -A; git commit -qm "$1"; }

printf '[workspace.package]\nversion = "0.2.0"\n' > Cargo.toml
commit "0.2.0"
commit "work"
expect 0.2.1
sed -i 's/^version = .*/version = "1.0.0"/' Cargo.toml
commit "1.0.0"
expect 1.0.0
commit "feature"
commit "fix"
expect 1.0.2
# Dependency lines with a version do not count as a version change.
printf 'serde = { version = "1" }\n' >> Cargo.toml
commit "dependency"
expect 1.0.3
sed -i 's/^version = .*/version = "1.1.0"/' Cargo.toml
commit "1.1.0"
expect 1.1.0
commit "next"
expect 1.1.1
# --commit: the short hash, "-modified" with changes to tracked files.
[ "$(scripts/version.sh --commit)" = "$(git rev-parse --short=7 HEAD)" ] || fail "--commit"
echo change >> notes
[ "$(scripts/version.sh --commit)" = "$(git rev-parse --short=7 HEAD)-modified" ] || fail "--commit with changes"
# --ref: the version and commit of another commit, from git alone.
[ "$(scripts/version.sh --ref HEAD~1)" = 1.1.0 ] || fail "--ref HEAD~1"
[ "$(scripts/version.sh --ref HEAD~2)" = 1.0.3 ] || fail "--ref HEAD~2"
[ "$(scripts/version.sh --ref "$(git rev-list --max-parents=0 HEAD)")" = 0.2.0 ] || fail "--ref of the first commit"
sed -i 's/^version = .*/version = "9.0.0"/' Cargo.toml
[ "$(scripts/version.sh --ref HEAD)" = 1.1.1 ] || fail "--ref reads the working tree"
[ "$(scripts/version.sh --ref HEAD~1 --commit)" = "$(git rev-parse --short=7 HEAD~1)" ] || fail "--ref --commit"
[ "$(scripts/version.sh --commit --ref HEAD)" = "$(git rev-parse --short=7 HEAD)" ] || fail "--ref --commit with changes"
! scripts/version.sh --ref no-such-commit >/dev/null 2>&1 || fail "--ref of no commit"
echo "version test passed"
