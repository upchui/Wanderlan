#!/usr/bin/env bash
# Runs cargo inside the wanderlan base image with the repository mounted.
# Usage: scripts/cargo.sh <cargo arguments...>
# Example: scripts/cargo.sh test -p wanderlan-core
set -euo pipefail
cd "$(dirname "$0")/.."
docker build -q -f docker/Dockerfile --target base -t wanderlan-base . >/dev/null
docker volume create wanderlan-cargo-registry >/dev/null
# A new volume belongs to root; cargo runs as the caller and must write there.
docker run --rm -v wanderlan-cargo-registry:/cargo wanderlan-base \
  sh -c '[ "$(stat -c %u:%g /cargo)" = "$1" ] || chown "$1" /cargo' sh "$(id -u):$(id -g)"
docker run --rm -t \
  --user "$(id -u):$(id -g)" \
  -e CARGO_HOME=/cargo -e CARGO_TERM_COLOR=always \
  -e INSTA_UPDATE -e INSTA_FORCE_PASS -e WANDERLAN_REGENERATE \
  -v wanderlan-cargo-registry:/cargo \
  -v "$PWD":/src -w /src \
  wanderlan-base cargo "$@"
