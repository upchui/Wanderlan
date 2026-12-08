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
# also through no program at all. Then the blocks of the pacer of the
# tunnels on the frames of a connection (the test `cost::per_frame` in
# crates/wanderlan-core/src/sys/pace.rs), also with CAP_PERFMON (without
# it the verifier hardens the programs against Spectre). The programs come
# from the working tree.
#
# Like scripts/kernel-tests.sh: in the base image as root with CAP_NET_ADMIN,
# CAP_BPF and CAP_PERFMON, built into the same Docker volume (on every
# core), then run pinned to one core. Nothing else should run on the box
# meanwhile.
#
# With --threads, the same blocks from 1, 2, 4, 8 and 16 threads at once,
# each pinned to a core of its own (the test `cost::contention`): what the
# values every CPU writes cost when many CPUs write them (unpinned run, on
# the cores a container may use).
#
# Usage: scripts/bpf-cost.sh [--core N] [--name NAME] [--veth | --pacer | --threads]
#   --core N     the core to run on (default: the fastest a container may
#                use, by its highest frequency)
#   --name NAME  the report: target/bench/NAME.md (default bpf-cost, with
#                --veth bpf-cost-veth, with --pacer bpf-cost-pacer); the
#                whole output of the tests in target/bench/NAME.log
#   --veth       only the frames through the veth pair (to repeat them)
#   --pacer      only the blocks of the pacer
#   --threads    only the blocks of the pacer from several cores at once
set -euo pipefail
cd "$(dirname "$0")/.."
core=""
name=""
test=per_block
while [ $# -gt 0 ]; do
  case "$1" in
    --core) core=${2:?--core needs a core}; shift 2 ;;
    --name) name=${2:?--name needs a name}; shift 2 ;;
    --veth) test=veth_only; shift ;;
    --pacer) test=pacer; shift ;;
    --threads) test=threads; shift ;;
    -h | --help) sed -n '2,/^set /{/^#/s/^# \{0,1\}//p}' "$0"; exit 0 ;;
    *) echo "unknown argument: $1 (see --help)" >&2; exit 2 ;;
  esac
done
[ -z "$core" ] || [[ $core =~ ^[0-9]+$ ]] || { echo "not a core: $core" >&2; exit 2; }
if [ -z "$name" ]; then
  case "$test" in
    veth_only) name=bpf-cost-veth ;;
    pacer) name=bpf-cost-pacer ;;
    threads) name=bpf-cost-threads ;;
    *) name=bpf-cost ;;
  esac
fi
# The tests (each prints its tables between the lines --- bpf-cost begin
# --- and --- bpf-cost end ---).
case "$test" in
  per_block) tests=(sys::hookgen::tests::cost::per_block sys::pace::tests::cost::per_frame) ;;
  pacer) tests=(sys::pace::tests::cost::per_frame) ;;
  threads) tests=(sys::pace::tests::cost::contention) ;;
  *) tests=("sys::hookgen::tests::cost::$test") ;;
esac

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
OUT=target/bench/$name.md
LOG=target/bench/$name.log
mkdir -p target/bench
# A test that fails still leaves its output (and what it measured before).
rc=0
# (With --threads on every core a container may use: the test pins its
# threads itself.)
cpuset=(--cpuset-cpus "$core")
[ "$test" != threads ] || cpuset=()
out=$(in_base "${cpuset[@]}" -- -- --ignored --exact "${tests[@]}" \
  --nocapture --test-threads=1) || rc=$?
printf '%s\n' "$out" >"$LOG"
if [ "$rc" != 0 ]; then
  echo "$out" >&2
  echo "the test failed (exit code $rc); its output: $LOG" >&2
fi
# (The test's output starts on the line of its name.)
table=$(sed -n '/--- bpf-cost begin ---$/,/^--- bpf-cost end ---$/p' <<<"$out" |
  sed -e '/--- bpf-cost begin ---$/d' -e 's/^--- bpf-cost end ---$//')
if [ -z "$table" ]; then
  [ "$rc" != 0 ] || echo "$out" >&2
  echo "no table in the output" >&2
  exit $((rc == 0 ? 1 : rc))
fi

cpu=$(LC_ALL=C lscpu 2>/dev/null | sed -n 's/^Model name: *//p' | head -n 1 || true)
[ -n "$cpu" ] || cpu=$(sed -n '/^model name\s*: /{s///p;q}' /proc/cpuinfo)
board=$(sed -n '/^Model\s*: /{s///p;q}' /proc/cpuinfo)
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
{
  if [ "$test" = veth_only ]; then
    echo "# Cost of the BPF programs on a veth pair ($(scripts/version.sh --commit), wanderlan $(scripts/version.sh))"
  elif [ "$test" = pacer ] || [ "$test" = threads ]; then
    echo "# Cost of the BPF blocks of the pacer ($(scripts/version.sh --commit), wanderlan $(scripts/version.sh))"
  else
    echo "# Cost of the BPF blocks ($(scripts/version.sh --commit), wanderlan $(scripts/version.sh))"
  fi
  echo
  [ "$rc" = 0 ] || { echo "**The test failed (exit code $rc): what follows may be incomplete; its output in $LOG.**"; echo; }
  echo "- Date: $(date -u '+%Y-%m-%d %H:%M UTC')"
  echo "- Host: kernel $(uname -r) ($(uname -m)); CPU $cpu; Docker $(docker version --format '{{.Server.Version}}' 2>/dev/null)"
  echo "- Pinned to core $core ($mhz MHz at most): governor $(read_or "$cpufreq/scaling_governor" unknown), energy preference $(read_or "$cpufreq/energy_performance_preference" none), turbo $turbo, platform profile $(read_or /sys/firmware/acpi/platform_profile unknown); kernel.bpf_stats_enabled $(read_or /proc/sys/kernel/bpf_stats_enabled "?"), net.core.bpf_jit_enable $(read_or /proc/sys/net/core/bpf_jit_enable "?")"
  echo
  echo "$table"
  if [ "$test" = per_block ]; then
    echo
    echo "- \`*\`: the first run changed the frame or did not let it pass on (the MSS clamped, the packet split, a frame for no router dropped); the repeated runs see the frame as the first left it (an MSS at the limit, the first part of the packet)."
    echo "- The repeated runs also find what the first one left in the skb: the hash of the flow that NAT reads (\`bpf_get_hash_recalc\`) is computed once (the flow dissector, on a frame that has none: about 60 ns in the first run), then read. On the way out the VXLAN interface would compute it anyway for its source port; a frame from a card with a hash of its own (RSS) has one."
    echo "- The empty program is the floor: calling a program, and the loop of the kernel around the runs. A block costs the difference."
    echo "- Outgoing programs see the frames as forwarded from a trunk port (\`ingress_ifindex\` 7), incoming ones as from no interface."
    echo "- A test run has no VLAN tag in the metadata of the frame: the VLAN rules see untagged frames (they go on after two instructions), the breakouts of the trunk see them in its untagged VLAN."
    echo "- The parts of a packet split go to the loopback interface in a test run; its receive path runs in the softirq the run raised, inside the time of the first run."
    echo "- \`, direct\`: the variant that reads the frame directly (both write it through helpers), loaded with CAP_PERFMON where the kernel takes it only so (the daemon takes the helpers there; left out where not even then). A test run's frame is linear and never a clone: no direct access falls back to a helper. The veth pair shows the clones."
  elif [ "$test" = veth_only ]; then
    echo
    echo "- \`, direct\`: the variant that reads the frame directly (both write it through helpers), loaded with CAP_PERFMON where the kernel takes it only so (the daemon takes the helpers there; left out where not even then). The programs of each block alone: scripts/bpf-cost.sh without --veth."
  fi
  if [ "$test" != veth_only ]; then
    [ "$test" = per_block ] || echo
    echo "- The pacer: its blocks of both directions, each alone in its program, with maps of their own, on the frames of one connection of IPv4 through the tunnel (the loopback interface of the test run); a block costs the difference to the empty program in the last row. \`refused\`: the kernel takes the variant only with CAP_PERFMON (the daemon takes the helpers there). With CAP_PERFMON the verifier does not harden the programs against Spectre (the daemon has it not)."
  fi
} >"$OUT"
cat "$OUT"
echo "Report: $OUT" >&2
exit "$rc"
