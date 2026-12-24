#!/usr/bin/env bash
# Checks that every job which gets the signing key of the APT repository
# names the GitHub environment apt: its rules can ask for an approval before
# a publication and keep the key away until then (docs/releases.md). A job
# without it would sign with no approval, or find no key once the secret is
# only in the environment.
# Usage: scripts/test-workflows.sh
set -euo pipefail
cd "$(dirname "$0")/.."
fail() { echo "FAIL: $*" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# signing_jobs <file>...: "<file> <job> <environment or ->" for every job
# with a secret of the signing key.
signing_jobs() {
  awk '
    function done() { if (key) print file, job, (env == "" ? "-" : env); key = 0; env = ""; job = "-" }
    FNR == 1 { done(); jobs = 0; file = FILENAME; sub(/.*\//, "", file) }
    /^[^ #]/ { done(); jobs = /^jobs:/ }
    jobs && /^  [A-Za-z0-9_-]+: *(#.*)?$/ { done(); job = $1; sub(/:$/, "", job) }
    /^    environment: / { env = $2 }
    /^[^#]*secrets\.APT_GPG_/ { key = 1 }
    END { done() }
  ' "$@"
}

found=$(signing_jobs .github/workflows/*.yml)
[ "$found" = "publish.yml publish apt
release.yml apt apt" ] || fail "jobs with the signing key and their environment:
$found"
# (The check itself sees a job without it, and a key outside a job.)
for f in publish release; do
  sed '/^    environment: apt/d' ".github/workflows/$f.yml" > "$work/$f.yml"
done
[ "$(signing_jobs "$work"/*.yml)" = "publish.yml publish -
release.yml apt -" ] || fail "a job without the environment is not seen"
printf 'env:\n  KEY: ${{ secrets.APT_GPG_PRIVATE_KEY }}\njobs:\n  one:\n    environment: apt\n' > "$work/env.yml"
[ "$(signing_jobs "$work/env.yml")" = "env.yml - -" ] || fail "a key for all jobs is not seen"

# The environment, the secrets and the two refs of the documentation.
for word in "environment \`apt\`" '`APT_GPG_PRIVATE_KEY`' '`APT_GPG_PASSPHRASE`' \
  "branch \`main\` (\`publish.yml\`)" "tag \`v\*\` (\`release.yml\`)"; do
  grep -q "$word" docs/releases.md || fail "docs/releases.md does not name $word"
done
echo "OK: every job that signs waits for the environment apt"
