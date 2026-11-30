#!/usr/bin/env bash
# Runs the kernel tests of the BPF programs of wanderlan (splitting packets,
# crates/wanderlan-core/src/sys/frag.rs; the VLAN mappings, vlan.rs) on the
# kernels of Raspberry Pi OS, each booted in QEMU (arm64): their
# verifier, their JIT, real frames. Downloads the kernel packages once
# (Docker volume wanderlan-pi-kernels).
# Usage: scripts/pi-kernels.sh [<series>:<variant>...]
#   default: 6.18:v8 6.18:2712 6.12:v8 6.6:v8 bullseye:20230405 bullseye:20221104
set -euo pipefail
cd "$(dirname "$0")/.."
target=aarch64-unknown-linux-musl
bin=$(scripts/cargo.sh test -p wanderlan-core --lib --locked --target "$target" --no-run 2>&1 |
  tr -d '\r' | sed -n "s|.*Executable.*(\(target/$target/[^)]*\)).*|\1|p" | head -n 1)
[ -n "$bin" ] && [ -f "$bin" ] || { echo "the test binary for $target was not built" >&2; exit 1; }
docker build -q -f docker/Dockerfile --target pikernel -t wanderlan-pikernel . >/dev/null
docker volume create wanderlan-pi-kernels >/dev/null
docker run --rm -v wanderlan-pi-kernels:/cache -v "$PWD/$bin":/frag-tests:ro \
  -e PI_KERNEL_TIMEOUT wanderlan-pikernel "$@"
