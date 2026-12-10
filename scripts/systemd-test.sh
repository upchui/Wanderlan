#!/usr/bin/env bash
# Builds the systemdnode image (systemd as PID 1, the .deb installed) and
# the .deb of the previous version, and runs wanderland under its hardened
# systemd unit through the steps users take (tests/systemd/run.sh), an
# update from the previous version and a downgrade back included.
# Arguments are passed to docker build.
#   PREV_REF  the commit of the previous version; built from `git archive`,
#             the working tree stays as it is. Default: the newest published
#             commit before this one with a lower version (tag apt/*, see
#             scripts/version.sh), else origin/main, else the last commit
#             of the major.minor before, else 358b5a2 (scripts/previous.sh)
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(scripts/version.sh)
commit=$(scripts/version.sh --commit)
if [ -z "${PREV_REF:-}" ]; then
  PREV_REF=$(scripts/previous.sh "$version" published origin/main line-before 358b5a2)
fi
prev_version=$(scripts/version.sh --ref "$PREV_REF")
prev_commit=$(scripts/version.sh --ref "$PREV_REF" --commit)
if [ "$version" = "$prev_version" ]; then
  # Changes not committed yet on top of PREV_REF: the update needs a newer
  # version than that of PREV_REF.
  if [ "$commit" = "$prev_commit" ]; then
    echo "PREV_REF ($PREV_REF) is the checked-out commit: nothing to update from" >&2
    exit 2
  fi
  version="$version+modified"
fi
scripts/load-modules.sh
docker build -f docker/Dockerfile --target systemdnode -t "${SYSTEMDNODE_IMAGE:-wanderlan-systemdnode}" \
  --build-arg WANDERLAN_VERSION="$version" \
  --build-arg WANDERLAN_COMMIT="$commit" "$@" .
prev_dir="target/systemd-test/$prev_commit"
rm -rf "$prev_dir"
mkdir -p "$prev_dir"
git archive "$PREV_REF" | docker build -f docker/Dockerfile --target artifacts \
  --build-arg WANDERLAN_VERSION="$prev_version" \
  --build-arg WANDERLAN_COMMIT="$prev_commit" \
  --output "type=local,dest=$prev_dir" -
PREV_DEB="$(ls "$prev_dir"/wanderlan_*.deb)"
export PREV_DEB
echo "update from $prev_version ($prev_commit, $PREV_DEB) to $version ($commit)"
tests/systemd/run.sh
