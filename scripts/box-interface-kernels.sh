#!/usr/bin/env bash
# Checks what the box interfaces take for granted of the kernel
# (tests/boxif/kernel-check) on arm64 kernels, each booted in QEMU like
# those of scripts/pi-kernels.sh, with ip, nft, wg and python3 of Debian 13
# for arm64 in the initramfs (unpacked, never run on this computer).
# With `host`: on the running kernel, in a container.
# Usage: scripts/box-interface-kernels.sh [host|<series>:<variant>...]
#   default: 6.6:v8 6.12:v8 6.18:v8
set -euo pipefail
cd "$(dirname "$0")/.."
kernels=("$@")
[ $# -gt 0 ] || kernels=(6.6:v8 6.12:v8 6.18:v8)
if [ "${kernels[0]}" = host ]; then
  docker build -q -f docker/Dockerfile --target boxifcheck -t wanderlan-boxifcheck . >/dev/null
  # (A network namespace of its own: nothing touches the host's.)
  exec docker run --rm --privileged --network none \
    -v "$PWD/tests/boxif/kernel-check":/kernel-check:ro wanderlan-boxifcheck /kernel-check
fi
docker build -q -f docker/Dockerfile --target boxifkernel -t wanderlan-boxifkernel . >/dev/null
docker volume create wanderlan-pi-kernels >/dev/null
docker run --rm -v wanderlan-pi-kernels:/cache \
  -v "$PWD/tests/boxif/kernel-check":/kernel-script:ro \
  -e PI_KERNEL_TIMEOUT -e PI_KERNEL_CMDLINE wanderlan-boxifkernel "${kernels[@]}"
