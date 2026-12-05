#!/usr/bin/env bash
# Runs the kernel tests of wanderlan-core (every test below a module
# `in_kernel`: the BPF programs of the interfaces,
# crates/wanderlan-core/src/sys/hookgen.rs with their blocks that split
# packets and map VLANs, frag.rs and vlan.rs) on arm64 kernels, each
# booted in QEMU: Raspberry Pi OS, Debian and Ubuntu. Their verifier, their
# JIT, real frames; both variants of the programs (through helpers and
# directly), without and with CAP_PERFMON, and a line per kernel which way
# the daemon takes there (`BPF access on <release>: …`). Downloads the
# kernel packages once (Docker volume wanderlan-pi-kernels);
# tests/pi/boot-kernels says which kernels there are.
# The running kernel: scripts/kernel-tests.sh.
# Usage: scripts/pi-kernels.sh [<series>:<variant>...]
#   default: 6.18:v8 6.18:2712 6.12:v8 6.6:v8 bullseye:20230405
#            bullseye:20221104 debian:12 debian:13 ubuntu:24.04
# PI_KERNEL_CMDLINE adds to the kernel command line, PI_KERNEL_FILTER runs
# other tests than ::in_kernel:: (see tests/pi/boot-kernels), e.g.
#   PI_KERNEL_CMDLINE=ipv6.disable=1 PI_KERNEL_FILTER=netlink_wg::tests::in_kernel:: \
#     scripts/pi-kernels.sh 6.18:v8
set -euo pipefail
cd "$(dirname "$0")/.."
target=aarch64-unknown-linux-musl
# The output of the build first: in a pipe, a failed build would end the
# script without a word (set -e, pipefail).
if ! out=$(scripts/cargo.sh test -p wanderlan-core --lib --locked --target "$target" --no-run 2>&1); then
  printf '%s\n' "$out" | tail -n 40 >&2
  echo "building the test binary failed" >&2
  exit 1
fi
bin=$(printf '%s\n' "$out" | tr -d '\r' |
  sed -n "s|.*Executable.*(\(target/$target/[^)]*\)).*|\1|p" | head -n 1)
[ -n "$bin" ] && [ -f "$bin" ] || { echo "the test binary for $target was not built" >&2; exit 1; }
docker build -q -f docker/Dockerfile --target pikernel -t wanderlan-pikernel . >/dev/null
docker volume create wanderlan-pi-kernels >/dev/null
docker run --rm -v wanderlan-pi-kernels:/cache -v "$PWD/$bin":/kernel-tests:ro \
  -e PI_KERNEL_TIMEOUT -e PI_KERNEL_CMDLINE -e PI_KERNEL_FILTER wanderlan-pikernel "$@"
