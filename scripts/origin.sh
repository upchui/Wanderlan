# shellcheck shell=bash
# Sourced by the steps that reach origin (scripts/apt-tag.sh, the
# apt-publish action, the CI fetch of the commit before a push).
# `origin_git <args>` runs git with the token in ORIGIN_TOKEN for that
# command only. The checkouts keep no credentials (persist-credentials:
# false), so the builds and the signing container cannot read a token.
# Without ORIGIN_TOKEN it is plain git (local runs and tests).
origin_auth=""
if [ -n "${ORIGIN_TOKEN:-}" ]; then
  origin_auth=$(printf 'x-access-token:%s' "$ORIGIN_TOKEN" | base64 | tr -d '\n')
  echo "::add-mask::$origin_auth"
fi
unset ORIGIN_TOKEN

origin_git() {
  if [ -z "$origin_auth" ]; then
    git "$@"
    return
  fi
  GIT_CONFIG_COUNT=1 \
    GIT_CONFIG_KEY_0=http.https://github.com/.extraheader \
    GIT_CONFIG_VALUE_0="AUTHORIZATION: basic $origin_auth" \
    git "$@"
}
