#!/usr/bin/env bash
# PROTOTYPE, lab: hdr.o, xfer, rt (static; rt-arm64 for the kernels of scripts/pi-kernels.sh)
cd "$(dirname "$0")" && docker run --rm -u "$(id -u):$(id -g)" -v "$PWD":/w -w /w hdr-clang2 sh -ec '
  B="clang -O2 -g -target bpf -mcpu=v3 -I/usr/include/x86_64-linux-gnu -Wall -c hdr.bpf.c"
  $B -o hdr.o; $B -DOFF=14 -o hdr14.o
  gcc -O2 -Wall -static -o xfer xfer.c
  gcc -O2 -Wall -static -o rt rt.c -lbpf -lelf -lz -lzstd
  mkdir -p /tmp/b; cp hdr.o rt.c /tmp/b; $B -DOFF=14 -DBREAK -o /tmp/b/hdr14.o
  (cd /tmp/b; gcc -O2 -Wall -static -o /w/rt-broken rt.c -lbpf -lelf -lz -lzstd)
  $B -DOFF=14 -DBREAK2 -o /tmp/b/hdr14.o
  (cd /tmp/b; gcc -O2 -Wall -static -o /w/rt-broken2 rt.c -lbpf -lelf -lz -lzstd)
  aarch64-linux-gnu-gcc -O2 -Wall -static -o rt-arm64 rt.c -lbpf -lelf -lz -lzstd'
