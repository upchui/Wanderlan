#!/usr/bin/env bash
# What each block of the BPF programs costs on the kernel of this machine:
# programs with more and more blocks (none; the MSS clamp; splitting
# packets; the source port through NAT; the split horizon, DHCP and the
# breakout of a tunnel; learning on an uplink; the VLAN rules and the
# breakouts of a trunk port), loaded with only the capabilities of the
# service and run on typical frames with BPF_PROG_TEST_RUN (the test
# `cost::per_block` in crates/wanderlan-core/src/sys/hookgen.rs): ns per
# run, the mean of 10^6 runs on one frame, and the first run on a fresh
# frame; each in both variants, through helpers and directly. Then the
# program of a trunk port with a breakout in both variants on a veth pair,
# frames sent through it without and with a tap (cloned frames), as a
# filter of cls_bpf and through a TCX link (where the kernel has TCX),
# the ways right after each other round by round, with the empty program
# also through no program at all. The programs come from the working tree.
#
# Like scripts/kernel-tests.sh: in the base image as root with CAP_NET_ADMIN,
# CAP_BPF and CAP_PERFMON, built into the same Docker volume (on every
# core), then run pinned to one core. Nothing else should run on the box
# meanwhile.
#
# Usage: scripts/bpf-cost.sh [--core N] [--name NAME] [--veth]
#   --core N     the core to run on (default: the fastest a container may
#                use, by its highest frequency)
#   --name NAME  the report: target/bench/NAME.md (default bpf-cost)
#   --veth       only the frames through the veth pair (to repeat them)
set -euo pipefail
cd "$(dirname "$0")/.."
core=""
name=bpf-cost
test=per_block
while [ $# -gt 0 ]; do
  case "$1" in
    --core) core=${2:?--core needs a core}; shift 2 ;;
    --name) name=${2:?--name needs a name}; shift 2 ;;
    --veth) test=veth_only; shift ;;
    -h | --help) sed -n '2,/^set /{/^#/s/^# \{0,1\}//p}' "$0"; exit 0 ;;
    *) echo "unknown argument: $1 (see --help)" >&2; exit 2 ;;
  esac
done
[ -z "$core" ] || [[ $core =~ ^[0-9]+$ ]] || { echo "not a core: $core" >&2; exit 2; }

docker build -q -f docker/Dockerfile --target base -t wanderlan-base . >/dev/null
if [ -z "$core" ]; then
  # The fastest of the cores a container may use (a cpuset of Docker or
  # systemd may leave some out).
  allowed=$(docker run --rm --network none wanderlan-base taskset -pc 1 | sed 's/.*: *//')
  core=$(IFS=,; for part in $allowed; do
    seq "${part%-*}" "${part#*-}"
  done | while read -r c; do
    echo "$(cat "/sys/devices/system/cpu/cpu$c/cpufreq/cpuinfo_max_freq" 2>/dev/null || echo 0) $c"
  done | sort -k1,1nr -k2,2n | awk 'NR == 1 { print $2 }')
fi
docker volume create wanderlan-cargo-registry >/dev/null
volume="wanderlan-kernel-target-$(pwd | sha256sum | cut -c1-8)"
docker volume create "$volume" >/dev/null
# in_base <docker run arguments...> -- <cargo test arguments...>: cargo test
# of wanderlan-core in the base image; what cargo adds to the registry as
# root goes back to the caller.
in_base() {
  local args=()
  while [ "$1" != -- ]; do args+=("$1"); shift; done
  shift
  docker run --rm --cap-add NET_ADMIN --cap-add BPF --cap-add PERFMON "${args[@]}" \
    -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/target -e OWNER="$(id -u):$(id -g)" \
    -v wanderlan-cargo-registry:/cargo -v "$volume":/target \
    -v "$PWD":/src -w /src \
    wanderlan-base sh -c 'status=0
      cargo test -p wanderlan-core --lib --locked "$@" || status=$?
      find /cargo -user 0 -exec chown "$OWNER" {} +
      exit $status' sh "$@"
}
in_base -- --no-run >&2
out=$(in_base --cpuset-cpus "$core" -- -- --ignored --exact "sys::hookgen::tests::cost::$test" \
  --nocapture --test-threads=1)
# (The test's output starts on the line of its name.)
table=$(sed -n '/--- bpf-cost begin ---$/,/^--- bpf-cost end ---$/p' <<<"$out" | sed '1d;$d')
[ -n "$table" ] || { echo "$out" >&2; echo "no table in the output" >&2; exit 1; }

cpu=$(LC_ALL=C lscpu 2>/dev/null | sed -n 's/^Model name: *//p' | head -n 1 || true)
[ -n "$cpu" ] || cpu=$(sed -n 's/^model name\s*: //p' /proc/cpuinfo | head -n 1)
board=$(sed -n 's/^Model\s*: //p' /proc/cpuinfo | head -n 1)
[ -z "$board" ] || cpu="$cpu ($board)"
read_or() { cat "$1" 2>/dev/null || echo "$2"; }
cpufreq=/sys/devices/system/cpu/cpu$core/cpufreq
if [ -r /sys/devices/system/cpu/intel_pstate/no_turbo ]; then
  turbo=$([ "$(cat /sys/devices/system/cpu/intel_pstate/no_turbo)" = 0 ] && echo on || echo off)
elif [ -r /sys/devices/system/cpu/cpufreq/boost ]; then
  turbo=$([ "$(cat /sys/devices/system/cpu/cpufreq/boost)" = 1 ] && echo on || echo off)
else
  turbo=unknown
fi
mhz=$(awk '{ printf "%d", $1 / 1000 }' "$cpufreq/cpuinfo_max_freq" 2>/dev/null || echo "?")
OUT=target/bench/$name.md
mkdir -p target/bench
{
  echo "# Cost of the BPF blocks ($(scripts/version.sh --commit), wanderlan $(scripts/version.sh))"
  echo
  echo "- Date: $(date -u '+%Y-%m-%d %H:%M UTC')"
  echo "- Host: kernel $(uname -r) ($(uname -m)); CPU $cpu; Docker $(docker version --format '{{.Server.Version}}' 2>/dev/null)"
  echo "- Pinned to core $core ($mhz MHz at most): governor $(read_or "$cpufreq/scaling_governor" unknown), energy preference $(read_or "$cpufreq/energy_performance_preference" none), turbo $turbo, platform profile $(read_or /sys/firmware/acpi/platform_profile unknown); kernel.bpf_stats_enabled $(read_or /proc/sys/kernel/bpf_stats_enabled "?"), net.core.bpf_jit_enable $(read_or /proc/sys/net/core/bpf_jit_enable "?")"
  echo
  echo "$table"
  echo
  echo "- \`*\`: the first run changed the frame or did not let it pass on (the MSS clamped, the packet split, a frame for no router dropped); the repeated runs see the frame as the first left it (an MSS at the limit, the first part of the packet)."
  echo "- The repeated runs also find what the first one left in the skb: the hash of the flow that NAT reads (\`bpf_get_hash_recalc\`) is computed once (the flow dissector, on a frame that has none: about 60 ns in the first run), then read. On the way out the VXLAN interface would compute it anyway for its source port; a frame from a card with a hash of its own (RSS) has one."
  echo "- The empty program is the floor: calling a program, and the loop of the kernel around the runs. A block costs the difference."
  echo "- Outgoing programs see the frames as forwarded from a trunk port (\`ingress_ifindex\` 7), incoming ones as from no interface."
  echo "- A test run has no VLAN tag in the metadata of the frame: the VLAN rules see untagged frames (they go on after two instructions), the breakouts of the trunk see them in its untagged VLAN."
  echo "- The parts of a packet split go to the loopback interface in a test run; its receive path runs in the softirq the run raised, inside the time of the first run."
  echo "- \`, direct\`: the variant that reads (and in the breakout of a trunk writes) the frame directly, loaded as the daemon loads it here (with CAP_PERFMON only where the kernel takes it only so; left out where not even then). A test run's frame is linear and never a clone: no direct access falls back to a helper, and the prologue that copies a cloned frame for a program that writes directly costs its check only. The veth pair shows the clones."
} >"$OUT"
cat "$OUT"
echo "Report: $OUT" >&2
