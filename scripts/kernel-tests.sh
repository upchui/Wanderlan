#!/usr/bin/env bash
# Runs the kernel tests of wanderlan-core (every test below a module
# `in_kernel`: the BPF programs through the verifier and JIT of the running
# kernel, frames through veth pairs) on the host kernel, in the base image as
# root with CAP_NET_ADMIN and CAP_BPF (loading BPF fails without them) and
# CAP_PERFMON (the tests load the programs with and without it), with a
# BPF file system of its own at /sys/fs/bpf (a Docker volume of type bpf:
# a fresh instance per run, for the pins of the TCX links). Builds
# into the Docker volume wanderlan-kernel-target, so that no files of root
# land in the repository (one volume per checkout: cargo goes by the times
# of the files, and a worktree's newer outputs would pass for this one's).
# Other kernels: scripts/pi-kernels.sh.
# Usage: scripts/kernel-tests.sh [<more arguments for the test binary>...]
set -euo pipefail
cd "$(dirname "$0")/.."
docker build -q -f docker/Dockerfile --target base -t wanderlan-base . >/dev/null
docker volume create wanderlan-cargo-registry >/dev/null
volume="wanderlan-kernel-target-$(pwd | sha256sum | cut -c1-8)"
docker volume create "$volume" >/dev/null
bpffs="wanderlan-bpffs-$(pwd | sha256sum | cut -c1-8)"
docker volume create --driver local --opt type=bpf --opt device=bpf "$bpffs" >/dev/null
# What cargo adds to the registry as root goes back to the caller.
docker run --rm -t --cap-add NET_ADMIN --cap-add BPF --cap-add PERFMON \
  -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/target -e CARGO_TERM_COLOR=always \
  -e OWNER="$(id -u):$(id -g)" \
  -v wanderlan-cargo-registry:/cargo -v "$volume":/target -v "$bpffs":/sys/fs/bpf \
  -v "$PWD":/src -w /src \
  wanderlan-base sh -c 'status=0
    cargo test -p wanderlan-core --lib --locked -- --ignored --test-threads=1 ::in_kernel:: "$@" || status=$?
    find /cargo -user 0 -exec chown "$OWNER" {} +
    exit $status' sh "$@"
