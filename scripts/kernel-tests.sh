#!/usr/bin/env bash
# Runs the kernel tests of wanderlan-core (every test below a module
# `in_kernel`: the BPF programs through the verifier and JIT of the running
# kernel, frames through veth pairs) on the host kernel, in the base image as
# root with CAP_NET_ADMIN and CAP_BPF (loading BPF fails without them) and
# CAP_PERFMON (the tests load the programs with and without it) and
# CAP_SYS_ADMIN (the lane relay's namespace, as the daemon makes it at its
# start; every other test drops to the service's capabilities), with a
# BPF file system of its own at /sys/fs/bpf (a Docker volume of type bpf:
# a fresh instance per run, for the pins of the TCX links), without an
# AppArmor profile (Docker's default one denies directories in the BPF file
# system on hosts that enforce it, such as Ubuntu). Builds
# into the Docker volume wanderlan-kernel-target, so that no files of root
# land in the repository (one volume per checkout: cargo goes by the times
# of the files, and a worktree's newer outputs would pass for this one's).
# Other kernels: scripts/pi-kernels.sh.
# Usage: scripts/kernel-tests.sh [<test filters or other arguments for the test binary>...]
#   default: ::in_kernel:: (all of them)
set -euo pipefail
cd "$(dirname "$0")/.."
# The test binary runs a test that matches any of its filters, so
# ::in_kernel:: next to the caller's filters would run all of them again.
# It is not needed then: --ignored runs only the ignored tests, and those
# are all below a module `in_kernel`.
filters=("$@")
[ $# -gt 0 ] || filters=(::in_kernel::)
docker build -q -f docker/Dockerfile --target base -t wanderlan-base . >/dev/null
docker volume create wanderlan-cargo-registry >/dev/null
volume="wanderlan-kernel-target-$(pwd | sha256sum | cut -c1-8)"
docker volume create "$volume" >/dev/null
bpffs="wanderlan-bpffs-$(pwd | sha256sum | cut -c1-8)"
docker volume create --driver local --opt type=bpf --opt device=bpf "$bpffs" >/dev/null
# What cargo adds to the registry as root goes back to the caller.
docker run --rm -t --cap-add NET_ADMIN --cap-add BPF --cap-add PERFMON --cap-add SYS_ADMIN \
  --security-opt apparmor=unconfined \
  -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/target -e CARGO_TERM_COLOR=always \
  -e OWNER="$(id -u):$(id -g)" \
  -v wanderlan-cargo-registry:/cargo -v "$volume":/target -v "$bpffs":/sys/fs/bpf \
  -v "$PWD":/src -w /src \
  wanderlan-base sh -c 'status=0
    cargo test -p wanderlan-core --lib --locked -- --ignored --test-threads=1 "$@" || status=$?
    find /cargo -user 0 -exec chown "$OWNER" {} +
    exit $status' sh "${filters[@]}"
