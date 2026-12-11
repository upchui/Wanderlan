#!/usr/bin/env bash
# Measures the datapath, to judge a change: two sites in Docker
# (tests/bench/compose.yml) joined into one network, a client with VLAN 20 on
# each trunk, traffic between the clients through trunk → bridge → VXLAN →
# bridge → trunk. The sites have a BPF file system of their own, as the
# service has (and CAP_PERFMON, which the daemon drops, for older commits):
# their BPF programs take the way the daemon decides there (on TCX links
# from Linux 6.6 on); the report says which (bpf_access and bpf_attach of
# `wanderlan status --json`).
#
# Usage: scripts/bench.sh [options] [-- <docker build arguments>]
#   (no --ref)            the working tree alone
#   --ref <git-ref>       a commit, built from `git archive` (no checkout);
#                         `.` is the working tree
#   --ref A --ref B       A/B (also --a A --b B): both images built first,
#                         both topologies up side by side; every measurement
#                         runs on A and on B right after each other, in the
#                         order ABBA over the rounds (A first in odd rounds)
#   --ref A --ref A       A/A: the same twice, for the noise floor
#   --access-a WAY        how the BPF programs of side A get at the frames:
#   --access-b WAY        `helper` (WANDERLAN_BPF_ACCESS=helper for its
#                         daemons) or `auto` (default: what the daemon
#                         decides, direct where the kernel takes it). The
#                         same ref with another way on each side is an A/B:
#                           scripts/bench.sh --ref . --ref . --access-a helper
#   --encrypt-a           the tunnel of side A (B) encrypted (WireGuard,
#   --encrypt-b           `wanderlan encrypt site1 site2 on`) on one lane
#                         (see below); default in the clear. The same ref
#                         with it on one side is an A/B:
#                           scripts/bench.sh --ref . --ref . --encrypt-b
#   --budget-a B          the loss budget of the tunnel on side A (B), set at
#   --budget-b B          both sites (`wanderlan settings loss-budget`): off
#                         turns the pacer off; default the sites' own. The
#                         pacer off against on:
#                           scripts/bench.sh --ref . --ref . --budget-a off
#   --rounds N            rounds (default 7)
#   --duration S          seconds per iperf3 run (default 6; TCP 1 s more,
#                         omitted)
#   --flows N             flows of the runs with several (default 4)
#   --cores LIST          cores of the iperf3 clients on c-site1, flow k on
#                         the k-th (e.g. 0-3,8; default: the fastest cores,
#                         by their highest frequency)
#   --server-cores LIST   cores of the servers on c-site2 (default: the next
#                         fastest after those of the clients)
#   --split-cores LIST    cores of RPS of the interfaces the underlay packets
#                         come in by (see below), in the order: the router
#                         from site1, site2, the router from site2, site1;
#                         one each, a shorter list goes round again
#                         (default: the fastest cores after those of
#                         iperf3, those with iperf3 on an SMT sibling last)
#   --no-split            no RPS there: the core that sends a packet into
#                         the underlay carries it up to the receiving site
#                         (RPS only while the TX workers are found, below)
#   --bpf-stats           one more round per side with BPF statistics (see
#                         below; a setting of the whole host, so not by
#                         default)
#   --name NAME           of the report (default: the ref or `worktree`;
#                         A/B <A>-vs-<B>; A/A <A>-aa)
#
# Measured between the clients, every flow an iperf3 process of its own,
# pinned with -A to its client and server core: TCP over IPv4 with 1 and N
# flows, the other way (-R) and over IPv6 with 1; packets per second: UDP
# with 64 and 256 byte datagrams at full rate in N flows, with GSO, TSO and
# GRO off on every interface of the clients, the sites and the router (one
# skb is one packet; the host's ends of the veth pairs keep theirs); 1000
# short TCP connections over IPv4 and IPv6 (tests/bench/conn.pl, pinned with
# taskset). On the sites: `wanderlan speedtest site2` on site1.
#
# The underlay is split as the NIC of a real box would end it. A veth hands
# a packet to the backlog of the core that sends it, so without RPS that
# core (for an encrypted tunnel the TX worker of WireGuard) also carries it
# through the host bridge, the router (conntrack, forwarding), the other
# host bridge and the receiving site up to its socket. RPS of the receiving
# end of each veth of the underlay ends the chain at every hop: one core
# each, none of iperf3 (with two the core of a single flow follows its
# hash, and its results fall into two groups); in both topologies alike,
# from before the first measurement to the end. The tools containers write
# rps_cpus to a sysfs of their own namespace (per interface; nothing of the
# host changes). Such a core carries every flow of the tunnel at its hop
# (an encrypted tunnel is one flow in the underlay: RSS of a NIC would not
# spread it either). Where one of the router is at least 90 % busy in a
# measurement, the report says so: the router belongs to no site, so there
# it may be the limit, not the sites.
#
# An encrypted tunnel runs on one lane here (`wanderlan settings lanes
# site2 1`; four where nothing is set, each a WireGuard device and a peer of
# its own): one WireGuard peer per site, as in a version before the lanes.
#
# Encrypted tunnels: each WireGuard peer sends from one TX worker, on the
# core the kernel picks by the number of the peer (a counter of the host,
# one more per peer made anywhere), and the class of that core changes a
# result by up to a quarter. Before the measurements (and the split) a UDP
# flow of 1 Gbit/s each way finds the cores of the TX workers. Both ways
# load the same cores: the sender on one and the receiver on another either
# way, RPS of both interfaces of the router on a third, of both sites on a
# fourth (the first two cores of the split). Only the TX workers differ:
# one way only site1's sends, the other way only site2's. So per core the
# time of the host's kworkers one way less the other (over 3 s,
# /proc/<pid>/stat, read only) shows site1's TX worker as the most and
# site2's as the least, where one stands out. Meanwhile the NAPI of the
# WireGuard devices runs in threads of its own (set back afterwards): in
# softirq, on a kernel without IRQ time accounting (Raspberry Pi OS, Debian
# 13 on arm64), the receive path behind the decryption would count as time
# of a kworker. A/B with both sides encrypted: where B's TX worker of a
# site is on a core of another class than A's (another highest frequency,
# or other iperf3 flows or RPS on it or on its SMT sibling), B's peer of
# that site is made anew in place (`wg showconf`, the peer removed, `wg
# addconf`; its daemon frozen meanwhile) until they match, at most 8 times
# per site. Peers made on a WireGuard device of a container of its own
# first move the counter on, so the new peer lands on A's core. The
# daemons never restart: that would make the peers anew.
#
# Around each measurement, as deltas: the counters of every namespace
# (router, sites, clients): drops and errors of the links (`ip -s -s -j
# link`) and qdiscs (`tc -s -j qdisc`), and of `nstat` TCP retransmits,
# backlog and receive queue drops, SACK reordering, DSACK undos, lost
# retransmits, UDP buffer errors and failed reassemblies; per CPU dropped
# and time squeeze of /proc/net/softnet_stat (the same in every namespace).
# TCP also as loss events (seconds of a flow with retransmits in the iperf3
# JSON) and retransmits per 1000 segments sent. Inside each iperf3 run, over
# a window from 1.5 s to 0.5 s before its end: the time of every core
# (/proc/stat: user, sys, irq, softirq, steal, idle), NET_RX and NET_TX of
# /proc/softirqs and the packets processed (softnet_stat). Containers see
# the host's /proc/stat: it is the host's view, so the box should be idle,
# and the pinning keeps the flows on known cores.
#
# With --bpf-stats, one more round per side with kernel.bpf_stats_enabled=1
# (host-wide; the previous value is restored) for the run time of the wl_
# BPF programs attached in the sites; it does not count for the other
# numbers (the statistics cost time per run). The cost of each block of the
# programs alone: scripts/bpf-cost.sh.
#
# Output: target/bench/<name>.md (also printed), with the host kernel, CPU,
# governor and turbo, the split and the cores of the TX workers; the raw
# results in target/bench/<name>/ (data.tsv: side, round, measurement,
# unit, value; counters.tsv; cpu.tsv; split.tsv: rps_cpus as read back;
# tx.tsv and <side>/tx/: the TX workers and how they were found; the JSON
# of every run). A/B: per measurement the medians over the rounds and the
# median of the paired differences B − A (the two runs of a round) with a
# bootstrap 95 % confidence interval, "not significant" where it contains
# 0. One ref: each run, the median and the spread. Then the cores of RPS of
# the router at least 90 % busy, the CPU per core, the counters that were
# not zero, and the runs.
#
# Needs only Docker, bash, git and awk on amd64 or arm64 (e.g. a Raspberry
# Pi 5/CM5): every image builds for the platform of the host. Loads the
# kernel modules like the integration tests (scripts/load-modules.sh).
# Nothing else should run on the box meanwhile; compare A/B, not two
# reports made at different times:
#   scripts/bench.sh --ref 358b5a2 --ref .
#
#   CONNS=1000    connections per short-connection run
#   SPEEDTEST=0   no `wanderlan speedtest`
#   BOOTSTRAP     resamples for the confidence intervals (default 10000)
#   KEEP=1        keep the containers afterwards
#   PROJECT       compose project (default wanderlan-bench; A/B: -a, -b)
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
BENCH_DIR=$ROOT/tests/bench
ROUNDS=${ROUNDS:-7}
DURATION=${DURATION:-6}
FLOWS=${FLOWS:-4}
CORES=${CORES:-}
SERVER_CORES=${SERVER_CORES:-}
CONNS=${CONNS:-1000}
BPF_STATS=0
SPLIT=1
SPLIT_CORES=""
SPEEDTEST=${SPEEDTEST:-1}
BOOTSTRAP=${BOOTSTRAP:-10000}
PROJECT=${PROJECT:-wanderlan-bench}
PAUSE=1

die() { echo "$*" >&2; exit 2; }
log() { printf '\033[1;34m==>\033[0m %s\n' "$*" >&2; }

refs=("" "")
ACCESS=(auto auto)
ENCRYPT=(0 0)
BUDGET=("" "")
name=""
build_args=()
set_ref() { # set_ref <slot|next> <ref>
  local slot=$1
  [ -n "$2" ] || die "an empty ref"
  if [ "$slot" = next ]; then
    if [ -z "${refs[0]}" ]; then slot=0; elif [ -z "${refs[1]}" ]; then slot=1; else die "at most two refs"; fi
  fi
  refs[slot]=$2
}
while [ $# -gt 0 ]; do
  case "$1" in
    --ref | --a | --b)
      [ $# -ge 2 ] || die "$1 needs a git ref"
      case "$1" in --a) set_ref 0 "$2" ;; --b) set_ref 1 "$2" ;; *) set_ref next "$2" ;; esac
      shift 2 ;;
    --ref=*) set_ref next "${1#--ref=}"; shift ;;
    --access-a | --access-b)
      [[ ${2:-} =~ ^(helper|auto)$ ]] || die "$1: helper or auto"
      if [ "$1" = --access-a ]; then ACCESS[0]=$2; else ACCESS[1]=$2; fi
      shift 2 ;;
    --budget-a) BUDGET[0]=${2:?}; shift 2 ;;
    --budget-b) BUDGET[1]=${2:?}; shift 2 ;;
    --encrypt-a) ENCRYPT[0]=1; shift ;;
    --encrypt-b) ENCRYPT[1]=1; shift ;;
    --rounds) ROUNDS=${2:?}; shift 2 ;;
    --duration) DURATION=${2:?}; shift 2 ;;
    --flows) FLOWS=${2:?}; shift 2 ;;
    --cores) CORES=${2:?}; shift 2 ;;
    --server-cores) SERVER_CORES=${2:?}; shift 2 ;;
    --split-cores) SPLIT_CORES=${2:?}; shift 2 ;;
    --no-split) SPLIT=0; shift ;;
    --bpf-stats) BPF_STATS=1; shift ;;
    --name) name=${2:?}; shift 2 ;;
    --) shift; build_args=("$@"); break ;;
    -h | --help) sed -n '2,/^set /{/^#/s/^# \{0,1\}//p}' "$0"; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done
[ -n "${refs[0]}" ] || [ -z "${refs[1]}" ] || die "--b without --a"
[ -n "${refs[0]}" ] || refs[0]=.
for n in "$ROUNDS" "$DURATION" "$FLOWS" "$BOOTSTRAP"; do
  [[ $n =~ ^[1-9][0-9]*$ ]] || die "not a positive number: $n"
done
((DURATION >= 3)) || die "--duration: at least 3 s"
WINDOW=$((DURATION - 2)) # the CPU window: from 1.5 s to 0.5 s before the end
[ "$SPLIT" = 1 ] || [ -z "$SPLIT_CORES" ] || die "--split-cores with --no-split"

# ---- the sides -------------------------------------------------------------

SIDES=(0)
[ -z "${refs[1]}" ] || SIDES=(0 1)
SID=(A B)
COMMIT=() NAME=() VERSION=() LABEL=() IMAGE=() PROJ=() UL=(10.152 10.153) TR=(10.252 10.253)
for i in "${SIDES[@]}"; do
  if [ "${refs[i]}" = . ]; then
    COMMIT[i]=. NAME[i]=worktree
    VERSION[i]=$(scripts/version.sh)
    LABEL[i]=$(scripts/version.sh --commit)
  else
    COMMIT[i]=$(git rev-parse --verify --quiet "${refs[i]}^{commit}") || die "unknown ref: ${refs[i]}"
    NAME[i]=${refs[i]//[^A-Za-z0-9_.-]/-}
    VERSION[i]=$(scripts/version.sh --ref "${COMMIT[i]}")
    LABEL[i]=$(scripts/version.sh --ref "${COMMIT[i]}" --commit)
  fi
  IMAGE[i]="wanderlan-bench:${NAME[i]}"
  PROJ[i]=$PROJECT
done
MODE=single
if [ ${#SIDES[@]} = 2 ]; then
  PROJ=("$PROJECT-a" "$PROJECT-b")
  if [ "${COMMIT[0]}" = "${COMMIT[1]}" ]; then
    MODE=aa
    IMAGE[1]=${IMAGE[0]}
    # (The same build with the BPF programs another way on each side.)
    [ "${ACCESS[0]}" = "${ACCESS[1]}" ] || MODE=ab
    # (Or with the tunnel encrypted on one side only.)
    [ "${ENCRYPT[0]}" = "${ENCRYPT[1]}" ] || MODE=ab
    [ "${BUDGET[0]}" = "${BUDGET[1]}" ] || MODE=ab
  else
    MODE=ab
    [ "${NAME[0]}" != "${NAME[1]}" ] || NAME[1]="${NAME[1]}-b"
    IMAGE[1]="wanderlan-bench:${NAME[1]}"
  fi
fi
if [ -z "$name" ]; then
  case $MODE in
    single) name=${NAME[0]} ;;
    aa) name="${NAME[0]}-aa" ;;
    ab) name="${NAME[0]}-vs-${NAME[1]}" ;;
  esac
  for i in "${SIDES[@]}"; do
    [ "${ACCESS[i]}" = auto ] || name="$name-${SID[i],,}-${ACCESS[i]}"
    [ "${ENCRYPT[i]}" = 0 ] || name="$name-${SID[i],,}-encrypted"
    [ -z "${BUDGET[i]}" ] || name="$name-${SID[i],,}-budget-${BUDGET[i]}"
  done
fi
export BENCH_TOOLS_IMAGE=wanderlan-bench-tools

# ---- the cores -------------------------------------------------------------

log "Building $BENCH_TOOLS_IMAGE"
docker build -q -t "$BENCH_TOOLS_IMAGE" "$BENCH_DIR" >/dev/null
# The cores a container may use (a cpuset of Docker or systemd, e.g.
# AllowedCPUs of system.slice, may leave some out; iperf3 -A to another one
# fails).
ALLOWED=$(docker run --rm --network none "$BENCH_TOOLS_IMAGE" taskset -pc 1 | sed 's/.*: *//')

# The cores containers may use, fastest first (by their highest frequency;
# ties by number).
cores_by_speed() {
  local c f
  for c in $(expand_cores "$ALLOWED"); do
    f=$(cat "/sys/devices/system/cpu/cpu$c/cpufreq/cpuinfo_max_freq" 2>/dev/null || echo 0)
    echo "$f $c"
  done | sort -k1,1nr -k2,2n | awk '{ print $2 }'
}

# "0-3,8" → "0 1 2 3 8". Dies inside $(…) only in the subshell: callers
# check (list=$(expand_cores …) || exit 2).
expand_cores() {
  local part out=() parts
  IFS=, read -ra parts <<<"$1"
  for part in "${parts[@]}"; do
    if [[ $part =~ ^([0-9]+)-([0-9]+)$ ]]; then
      mapfile -t -O "${#out[@]}" out < <(seq "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}")
    elif [[ $part =~ ^[0-9]+$ ]]; then
      out+=("$part")
    else
      die "not a list of cores: $1"
    fi
  done
  ((${#out[@]} > 0)) || die "no cores in: $1"
  echo "${out[*]}"
}

# check_cores <list>: dies unless containers may use every core of it.
check_cores() {
  local c list
  list=$(expand_cores "$1") || exit 2
  for c in $list; do
    [[ " ${BY_SPEED[*]} " == *" $c "* ]] || die "core $c is not one containers may use here ($ALLOWED)"
  done
}

mapfile -t BY_SPEED < <(cores_by_speed)
NCPU=${#BY_SPEED[@]}
((NCPU > 0)) || die "no cores for the containers? ($ALLOWED)"
if [ -n "$CORES" ]; then
  check_cores "$CORES"
  list=$(expand_cores "$CORES") || exit 2
  read -ra CL <<<"$list"
else
  CL=()
  for ((k = 0; k < FLOWS; k++)); do CL+=("${BY_SPEED[k % NCPU]}"); done
fi
if [ -n "$SERVER_CORES" ]; then
  check_cores "$SERVER_CORES"
  list=$(expand_cores "$SERVER_CORES") || exit 2
  read -ra SV <<<"$list"
else
  SV=()
  for ((k = 0; k < FLOWS; k++)); do SV+=("${BY_SPEED[(FLOWS + k) % NCPU]}"); done
fi
client_core() { echo "${CL[$1 % ${#CL[@]}]}"; }
server_core() { echo "${SV[$1 % ${#SV[@]}]}"; }

# siblings <core>: the other threads of its physical core (SMT), in one line;
# nothing without.
siblings() {
  local c out=() list
  list=$(expand_cores "$(cat "/sys/devices/system/cpu/cpu$1/topology/thread_siblings_list" 2>/dev/null)" 2>/dev/null) ||
    return 0
  for c in $list; do [ "$c" = "$1" ] || out+=("$c"); done
  echo "${out[*]}"
}
# among "<cores>" <core...>: one of the cores is in the list.
among() {
  local c list=" $1 "
  shift
  for c in "$@"; do [[ $list != *" $c "* ]] || return 0; done
  return 1
}

# The cores of RPS of the underlay, one per interface the packets come in by
# (SPLIT_NAME): none of iperf3, fastest first; those whose SMT sibling runs
# iperf3 after the others, of flow 1 (also of the runs with one flow) last.
# A shorter list goes round again (in this order the packets of either way
# cross two of them where there are two). While the TX workers are found
# (PROBE_CORE, also with --no-split): both interfaces of the router on the
# first, both sites on the second, so that either way loads the same cores.
SPLIT_NAME=("the router from site1" "site2" "the router from site2" "site1")
SPLIT_CORE=() PROBE_CORE=()
SPLIT_WHY="--no-split" # why the underlay is not split
if [ -n "$SPLIT_CORES" ]; then
  check_cores "$SPLIT_CORES"
  list=$(expand_cores "$SPLIT_CORES") || exit 2
  read -ra free <<<"$list"
else
  free=() sib_iperf3=() sib_flow1=()
  for c in "${BY_SPEED[@]}"; do
    among "${CL[*]} ${SV[*]}" "$c" && continue
    read -ra sib <<<"$(siblings "$c")"
    if among "$(client_core 0) $(server_core 0)" "${sib[@]}"; then
      sib_flow1+=("$c")
    elif among "${CL[*]} ${SV[*]}" "${sib[@]}"; then
      sib_iperf3+=("$c")
    else
      free+=("$c")
    fi
  done
  free+=("${sib_iperf3[@]}" "${sib_flow1[@]}")
fi
if [ ${#free[@]} -gt 0 ]; then
  PROBE_CORE=("${free[0]}" "${free[1 % ${#free[@]}]}" "${free[0]}" "${free[1 % ${#free[@]}]}")
fi
if [ "$SPLIT" = 1 ]; then
  for ((k = 0; k < 4 && ${#free[@]} > 0; k++)); do SPLIT_CORE+=("${free[k % ${#free[@]}]}"); done
  if [ ${#SPLIT_CORE[@]} = 0 ]; then
    SPLIT=0 SPLIT_WHY="no core is left beside those of iperf3; --split-cores names some"
  fi
fi

max_mhz() { awk '{ printf "%d", $1 / 1000 }' "/sys/devices/system/cpu/cpu$1/cpufreq/cpuinfo_max_freq" 2>/dev/null || echo "?"; }

# use_of <core>: what the bench puts on the core ("iperf3 client of flow 1,
# RPS of site2"; nothing for none).
use_of() {
  local k out=()
  for ((k = 0; k < FLOWS; k++)); do
    [ "$(client_core "$k")" != "$1" ] || out+=("iperf3 client of flow $((k + 1))")
    [ "$(server_core "$k")" != "$1" ] || out+=("iperf3 server of flow $((k + 1))")
  done
  for k in "${!SPLIT_CORE[@]}"; do
    [ "${SPLIT_CORE[k]}" != "$1" ] || out+=("RPS of ${SPLIT_NAME[k]}")
  done
  local IFS=, list
  list="${out[*]}"
  echo "${list//,/, }"
}

# class_of <core>: the class of a core for the TX workers of WireGuard: its
# highest frequency and what the bench puts on it and on its SMT siblings.
class_of() {
  local use s out
  use=$(use_of "$1")
  out="$(max_mhz "$1") MHz${use:+; $use}"
  for s in $(siblings "$1"); do
    use=$(use_of "$s")
    [ -z "$use" ] || out+="; its SMT sibling: $use"
  done
  echo "$out"
}

# ---- output ----------------------------------------------------------------

OUT=$ROOT/target/bench/$name.md
RAW=$ROOT/target/bench/$name
rm -rf "$RAW"
mkdir -p "$RAW"
DATA=$RAW/data.tsv         # side, round, measurement, unit, value
COUNTERS=$RAW/counters.tsv # side, round, step, namespace, counter, delta
CPUDATA=$RAW/cpu.tsv       # side, round, step, cpu, busy, user, sys, irq, softirq, steal (%), NET_RX/s, NET_TX/s, processed/s
STEP_TITLES=$RAW/steps.tsv # step, title
: >"$DATA"
: >"$COUNTERS"
: >"$CPUDATA"

# ---- images ----------------------------------------------------------------

scripts/load-modules.sh >&2 || log "Could not load the kernel modules; going on with those loaded"
for i in "${SIDES[@]}"; do
  if [ "$i" = 1 ] && [ "${IMAGE[1]}" = "${IMAGE[0]}" ]; then
    continue
  fi
  log "Building ${IMAGE[i]} (wanderlan ${VERSION[i]}, ${LABEL[i]})"
  build=(docker build -f docker/Dockerfile --target testnode -t "${IMAGE[i]}"
    --build-arg WANDERLAN_VERSION="${VERSION[i]}" --build-arg WANDERLAN_COMMIT="${LABEL[i]}" "${build_args[@]}")
  if [ "${COMMIT[i]}" = . ]; then
    "${build[@]}" .
  else
    git archive --format=tar "${COMMIT[i]}" | "${build[@]}" -
  fi
done
# ---- topologies ------------------------------------------------------------

S=0 # the side the functions below act on

# dc <compose arguments...>: docker compose for the topology of side S.
dc() {
  BENCH_IMAGE=${IMAGE[S]} BENCH_UL=${UL[S]} BENCH_TR=${TR[S]} \
    docker compose -p "${PROJ[S]}" -f "$BENCH_DIR/compose.yml" "$@"
}

# x <service> <command>: runs a shell command in a container (never reads
# the stdin of the script).
x() {
  local svc=$1
  shift
  dc exec -T "$svc" bash -c "$*" </dev/null
}

# put <service> <path>: writes stdin to a file in a container.
put() { dc exec -T "$1" sh -c "mkdir -p \"\$(dirname '$2')\" && cat > '$2'"; }

STATS_OLD=""
cleanup() {
  if [ -n "$STATS_OLD" ]; then
    docker run --rm --privileged --network none "$BENCH_TOOLS_IMAGE" \
      sh -c "echo $STATS_OLD > /proc/sys/kernel/bpf_stats_enabled" || true
  fi
  if [ "${KEEP:-0}" != 1 ]; then
    for S in "${SIDES[@]}"; do
      dc down -v --remove-orphans -t 2 >/dev/null 2>&1 || true
    done
  fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# wait_until <seconds> <what> <command...>: retries until it succeeds.
wait_until() {
  local timeout=$1 what=$2 start=$SECONDS
  shift 2
  until "$@" >/dev/null 2>&1; do
    if ((SECONDS - start >= timeout)); then
      echo "timed out after ${timeout} s waiting for: $what" >&2
      return 1
    fi
    sleep 1
  done
  log "$what ($((SECONDS - start)) s)"
}

# Prints what the sites say and stops.
give_up() {
  local s
  for s in site1 site2; do
    echo "----- ${SID[S]} $s: wanderland.log -----" >&2
    x "$s" "tail -n 60 /var/log/wanderland.log; wanderlan status 2>&1 | head -n 40" >&2 || true
  done
  exit 1
}

# ready <site>: every peer confirmed, its tunnel up and the MSS clamped
# (after the first path MTU measurement).
ready() {
  local st
  st=$(x "$1" "wanderlan status --json") || return 1
  [ "$(jq -r '[.peers[] | .identity_state == "confirmed" and .port_state == "up" and .mss != null]
    | length > 0 and all' <<<"$st")" = true ]
}

# one_lane <site>: its tunnel runs on one lane, so on the only WireGuard
# device of the site.
one_lane() {
  local st
  st=$(x "$1" "wanderlan status --json") || return 1
  [ "$(jq -r '.peers[0].wireguard.lanes as $l
    | ($l.agreed // 1) == 1 and ($l.lanes // [] | length) == 0' <<<"$st")" = true ] &&
    [ "$(x "t-$1" "wg show interfaces" | wc -w)" = 1 ]
}

# encrypted <site>: its tunnel runs inside WireGuard, with a handshake, and
# is up (as `ready`).
encrypted() {
  local st
  st=$(x "$1" "wanderlan status --json") || return 1
  [ "$(jq -r '[.peers[] | .encrypted == true and .wireguard.handshake_secs != null
    and .identity_state == "confirmed" and .port_state == "up" and .mss != null]
    | length > 0 and all' <<<"$st")" = true ]
}

# How many lines of the daemon log say that it changed something of its box:
# it marks them itself (`changes_since` in tests/integration/lib.sh). One
# from before that has no such line, not even for its bridge: then the lines
# that look like a change (also the peers of WireGuard: a peer made anew
# moves its TX worker).
CHANGE_RE='Creating|Adding VLANs|Removing VLANs|Deleting|Attaching|Bringing|Isolating|Removing isolation|Setting|clsact|On [^ ]+( \(TCX\))?: |Shaping |Removing the shaper|WireGuard device [^ ]+: '
changes() {
  local s c n=0
  for s in site1 site2; do
    c=$(x "$s" "sed 's/\x1b\[[0-9;]*m//g' /var/log/wanderland.log | grep -c ' change=true\$'" || true)
    [ "${c:-0}" != 0 ] || c=$(x "$s" "grep -cE '$CHANGE_RE' /var/log/wanderland.log" || true)
    n=$((n + ${c:-0}))
  done
  echo "$n"
}
# Waits until the daemons have changed nothing for 15 s (the sync of the
# identities rewrites the configuration once after the start).
settle() {
  local start=$SECONDS before after
  before=$(changes)
  while true; do
    sleep 15
    after=$(changes)
    [ "$after" = "$before" ] && return 0
    ((SECONDS - start < 180)) || return 1
    before=$after
  done
}

for S in "${SIDES[@]}"; do
  log "Starting the topology ${PROJ[S]} (${SID[S]}: ${IMAGE[S]})"
  dc down -v --remove-orphans -t 2 >/dev/null 2>&1 || true
  dc up -d --pull never >&2
done
for S in "${SIDES[@]}"; do
  for svc in router site1 c-site1 site2 c-site2; do
    wait_until 30 "${SID[S]}: $svc ready" x "$svc" "test -f /run/node-ready" || give_up
  done
  # The sites as in tests/integration (lib.sh: network_toml, configure).
  network="[network]
revision = 1
vlans = \"20\"

[[site]]
name = \"site1\"
address = \"${UL[S]}.1.10\"

[[site]]
name = \"site2\"
address = \"${UL[S]}.2.10\"
"
  for s in site1 site2; do
    printf '%s' "$network" | put "$s" /etc/wanderlan/network.toml
    printf 'self = "%s"\ntrunk = "trunk0"\n' "$s" | put "$s" /etc/wanderlan/local.toml
    if [ "${ACCESS[S]}" = helper ]; then
      x "$s" "WANDERLAN_BPF_ACCESS=helper wl-daemon start"
    else
      x "$s" "wl-daemon start"
    fi
  done
done
TUNNEL=() CHANGES_BEFORE=() ATTACHED=() BPF_IDS=()
for S in "${SIDES[@]}"; do
  for s in site1 site2; do
    wait_until 180 "${SID[S]}: $s: peer confirmed, tunnel up, MSS clamped" ready "$s" || give_up
  done
  if [ "${ENCRYPT[S]}" = 1 ]; then
    x site1 "wanderlan encrypt site1 site2 on --confirm" >&2 || give_up
    for s in site1 site2; do
      wait_until 120 "${SID[S]}: $s: tunnel encrypted, WireGuard handshake, up" encrypted "$s" || give_up
    done
    # (A version before the lanes does not know the setting, and has one.)
    if x site1 "wanderlan settings --help | grep -w lanes" >/dev/null; then
      x site1 "wanderlan settings lanes site2 1 --confirm" >/dev/null || give_up
    fi
    for s in site1 site2; do
      wait_until 120 "${SID[S]}: $s: the tunnel on one lane" one_lane "$s" || give_up
    done
  fi
  if [ -n "${BUDGET[S]}" ]; then
    x site1 "wanderlan settings loss-budget site2 ${BUDGET[S]} --confirm" >/dev/null || give_up
    x site2 "wanderlan settings loss-budget site1 ${BUDGET[S]} --confirm" >/dev/null || give_up
  fi
  for c in 1 2; do
    x "c-site$c" "ip link add link trunk0 name trunk0.20 type vlan id 20 &&
      ip addr add 10.20.0.$c/24 dev trunk0.20 && ip -6 addr add fd20::$c/64 dev trunk0.20 nodad &&
      ip link set trunk0.20 up"
  done
  wait_until 30 "${SID[S]}: c-site1 reaches c-site2 in VLAN 20 (IPv4)" x c-site1 "ping -c 2 -i 0.2 -W 1 10.20.0.2" || give_up
  wait_until 30 "${SID[S]}: c-site1 reaches c-site2 in VLAN 20 (IPv6)" x c-site1 "ping -6 -c 2 -i 0.2 -W 1 fd20::2" || give_up
done
for S in "${SIDES[@]}"; do
  log "${SID[S]}: waiting until the daemons change nothing any more"
  settle || { echo "the daemons keep changing the system" >&2; give_up; }
  TUNNEL[S]=$(x site1 "tun site2")
  CHANGES_BEFORE[S]=$(changes)
done
log "Settled"

# The datapath as measured: BPF programs on the interfaces, nftables tables.
bpf_attached() { # JSON: [{id, at: "<site> <dev> <direction>", filter}]
  local s
  for s in site1 site2; do
    x "t-$s" "bpftool -j net show" |
      jq -c --arg s "$s" '[.[].tc[]? | {id: (.id // .prog_id), at: "\($s) \(.devname) \(.kind | sub("^clsact/"; ""))", filter: (.name // "")}]'
  done | jq -cs 'add // []'
}
bpf_progs() { # JSON: [{id, name, runs, ns}] of every wl_ program on the host
  x t-site1 "bpftool -j prog show" |
    jq -c '[.[] | select((.name // "") | startswith("wl_")) | {id, name, runs: (.run_cnt // 0), ns: (.run_time_ns // 0)}]'
}
# bpf_way < <status JSON>: how the programs get at the frames and where they
# hang (bpf_access, bpf_attach), in one line.
bpf_way() {
  jq -r '.bpf_access as $a | .bpf_attach as $t
    | if $a == null and $t == null then "no BPF programs"
      else "access \($a.way // "?") (\($a.why // "?")\(if ($a.fallbacks // []) | length > 0
          then "; \($a.fallbacks | length) programs fell back to helpers" else "" end)), attach \(
          if $t == null then "?" elif $t.tcx then "tcx" else "cls_bpf" end) (\($t.why // "?"))" end'
}
BPF_WAY=()
for S in "${SIDES[@]}"; do
  mkdir -p "$RAW/${SID[S]}"
  ATTACHED[S]=$(bpf_attached)
  BPF_IDS[S]=$(jq -c 'map(.id)' <<<"${ATTACHED[S]}")
  progs=$(bpf_progs)
  jq -r --argjson p "$progs" '.[] | .id as $i | "\(.at): \(.filter) (\([$p[] | select(.id == $i) | .name][0] // "?"))"' \
    <<<"${ATTACHED[S]}" >"$RAW/${SID[S]}/datapath.txt"
  ways=()
  for s in site1 site2; do
    st="$RAW/${SID[S]}/status-$s.json"
    x "$s" "wanderlan status --json" >"$st" 2>/dev/null || true
    way=$(bpf_way <"$st" 2>/dev/null) || true
    ways+=("${way:-unknown (no status)}")
    # What each program does (on TCX bpftool names only the program).
    jq -r --arg s "$s" '.bpf_programs[]? | "\($s) \(.interface) \(.direction) (\(.attach)): \(.name)"' \
      "$st" >>"$RAW/${SID[S]}/datapath.txt" 2>/dev/null || true
    echo "$s nftables: $(x "$s" "nft list tables 2>/dev/null | sed 's/^table //' | paste -sd, -")" >>"$RAW/${SID[S]}/datapath.txt"
  done
  if [ "${ways[0]}" = "${ways[1]}" ]; then
    BPF_WAY[S]="both sites: ${ways[0]}"
  else
    BPF_WAY[S]="site1: ${ways[0]}; site2: ${ways[1]}"
  fi
done

# ---- the underlay split ------------------------------------------------------

# Set after the TX workers are found (below), which takes RPS of its own.
# The interfaces of SPLIT_NAME: the tools container of their namespace and
# their address (after the prefix of the underlay).
SPLIT_SVC=(t-router t-site2 t-router t-site1)
SPLIT_ADDR=(1.254 2.10 2.254 1.10)

# mask <core>: the CPU mask of sysfs with that core alone (hex, in groups of
# 32 bits).
mask() {
  local out w
  out=$(printf '%x' $((1 << ($1 % 32))))
  for ((w = $1 / 32; w > 0; w--)); do out+=",00000000"; done
  echo "$out"
}
# same_mask <a> <b>: the two masks have the same cores.
same_mask() { [ "$(sed 's/,//g; s/^0*//' <<<"$1")" = "$(sed 's/,//g; s/^0*//' <<<"$2")" ]; }

# A sysfs of the namespace of a tools container at /run/sys, writable
# (Docker mounts /sys read-only where the namespace is shared): settings of
# its interfaces, nothing of the host.
SYSFS='mkdir -p /run/sys && { mountpoint -q /run/sys || mount -t sysfs sysfs /run/sys; } && mount -o remount,rw /run/sys'

# rps_set <k> [core]: RPS of the k-th interface of side S to that core alone
# (none: off); prints the interface and the rps_cpus of its receive queues
# as read back. Through $SYSFS; only these interfaces change.
rps_set() {
  local m=0
  [ -z "${2:-}" ] || m=$(mask "$2")
  x "${SPLIT_SVC[$1]}" "set -e
    dev=\$(ip -j -4 addr show | jq -r --arg a ${UL[S]}.${SPLIT_ADDR[$1]} '.[] | select(any(.addr_info[]?; .local == \$a)) | .ifname')
    [ -n \"\$dev\" ] || { echo 'no interface has ${UL[S]}.${SPLIT_ADDR[$1]}' >&2; exit 1; }
    $SYSFS
    for q in /run/sys/class/net/\$dev/queues/rx-*; do echo $m >\"\$q/rps_cpus\"; done
    echo \"\$dev\" \$(cat /run/sys/class/net/\$dev/queues/rx-*/rps_cpus)"
}

# rps_one <k> [core]: rps_set, checked as read back; prints the interface as
# a line of split.tsv. Fails with the reason on stderr. RPS_ON: the core
# each interface was set to (S * 4 + k; empty: off or never set).
RPS_ON=()
rps_one() {
  local k=$1 core=${2:-} want=0 out dev values v
  [ -z "$core" ] || want=$(mask "$core")
  out=$(rps_set "$k" "$core") || { echo "RPS of ${SPLIT_NAME[k]} cannot be set" >&2; return 1; }
  RPS_ON[S*4+k]=$core
  read -r dev values <<<"$out"
  for v in $values; do
    same_mask "$v" "$want" || { echo "rps_cpus of $dev (${SPLIT_NAME[k]}) is $v, not $want" >&2; return 1; }
  done
  printf '%s\t%s\t%s\t%s\t%s\n' "${SID[S]}" "${SPLIT_NAME[k]}" "$dev" "${core:--}" "$values"
}

# rps <core> <core> <core> <core>: rps_one for the interfaces of side S in
# the order of SPLIT_NAME (an empty core: off).
rps() {
  local cores=("$@") k
  for k in 0 1 2 3; do
    rps_one "$k" "${cores[k]}" || return 1
  done
}

# ---- the TX workers of WireGuard ---------------------------------------------

# kworkers: "<pid> <core> <ticks>" of the kworkers of the host bound to a
# core (kworker/<core>:<n>): utime + stime of /proc/<pid>/stat.
kworkers() {
  { cat /proc/[0-9]*/stat 2>/dev/null || true; } | awk '
    index($0, "(kworker/") {
      l = index($0, "("); r = 0
      for (k = length($0); k > l; k--) if (substr($0, k, 1) == ")") { r = k; break }
      comm = substr($0, l + 1, r - l - 1)
      if (!r || comm !~ /^kworker\/[0-9]+:/) next
      split(substr($0, r + 2), f, " ")
      sub(/^kworker\//, "", comm); sub(/:.*/, "", comm)
      print substr($0, 1, l - 2), comm, f[12] + f[13] }'
}

# tx_probe <dir> [-R]: a UDP flow of 1 Gbit/s c-site1 → c-site2 (-R: back;
# datagrams of 1200 bytes, not split outside) on side S, its sender on the
# client core of flow 1 and its receiver on the server core either way. In
# <dir>, over 3 s of it, hottest first: the kworkers of the host ("<ticks>
# <core> <pid>"), their sum per core ("<ticks> <core>") and the busy time of
# each core (/proc/stat, "<core> <busy %>"), to check by.
tx_probe() {
  local dir=$1 rev=${2:-} cores pid
  mkdir -p "$dir"
  cores=$(client_core 0),$(server_core 0)
  [ -z "$rev" ] || cores=$(server_core 0),$(client_core 0)
  x t-c2 "pkill -x iperf3; iperf3 -s -1 -D -p 5201" >/dev/null 2>&1 || true
  sleep 0.5
  x t-c1 "iperf3 -c 10.20.0.2 -p 5201 -u -l 1200 -b 1G -t 5 $rev -A $cores" >"$dir/iperf3.txt" 2>&1 &
  pid=$!
  sleep 1.5
  kworkers >"$dir/kworkers-0"
  cat /proc/stat >"$dir/stat-0"
  sleep 3
  kworkers >"$dir/kworkers-1"
  cat /proc/stat >"$dir/stat-1"
  wait "$pid" || true
  awk 'FNR == NR { t[$1] = $3; c[$1] = $2; next }
    { d = $3 - (($1 in t) && c[$1] == $2 ? t[$1] : 0); if (d > 0) print d, $2, $1 }' \
    "$dir/kworkers-0" "$dir/kworkers-1" | sort -k1,1nr >"$dir/kworkers"
  awk '{ s[$2] += $1 } END { for (c in s) print s[c], c }' "$dir/kworkers" | sort -k1,1nr >"$dir/cores"
  awk '$1 ~ /^cpu[0-9]+$/ { b = $2 + $3 + $4 + $7 + $8 + $9; a = b + $5 + $6 }
    FNR == NR && $1 ~ /^cpu[0-9]+$/ { b0[$1] = b; a0[$1] = a; next }
    $1 ~ /^cpu[0-9]+$/ && a > a0[$1] { printf "%d %.0f\n", substr($1, 4), (b - b0[$1]) * 100 / (a - a0[$1]) }' \
    "$dir/stat-0" "$dir/stat-1" | sort -k2,2nr >"$dir/cpu"
}

# tx_cores <dir>: the cores of the TX workers of side S, "<site1's>
# <site2's>" ("-" where none stands out). A probe each way (tx_probe, in
# <dir>/fwd and <dir>/rev) loads the same cores, but for the TX workers:
# one way only site1's sends, the other way only site2's (UDP: the ACKs of
# TCP cost a TX worker about as much as the data where it hands that to
# the router on its own core). Those that encrypt and decrypt take turns
# over all cores, the TX worker moves between the kworkers of its core: so
# per core the time of its kworkers one way less the other, less the
# median of that over the cores (in <dir>/diff, "<ticks> <core>", most
# first). Site1's is on the core with the most, site2's on that with the
# least, if it stands out: at least 15 ticks, and twice the next.
tx_cores() {
  local dir=$1
  tx_probe "$dir/fwd"
  tx_probe "$dir/rev" -R
  if ! grep -q receiver "$dir/fwd/iperf3.txt" || ! grep -q receiver "$dir/rev/iperf3.txt"; then
    echo "- -"
    return
  fi
  awk -v online="${ONLINE[*]}" 'FNR == NR { f[$2] = $1; next } { r[$2] = $1 }
    END { n = split(online, c, " "); for (i = 1; i <= n; i++) print f[c[i]] - r[c[i]], c[i] }' \
    "$dir/fwd/cores" "$dir/rev/cores" | sort -k1,1nr >"$dir/diff"
  awk '{ v[NR] = $1; c[NR] = $2 }
    END {
      m = NR % 2 ? v[(NR + 1) / 2] : (v[NR / 2] + v[NR / 2 + 1]) / 2
      up = v[1] - m; up2 = v[2] - m; dn = m - v[NR]; dn2 = m - v[NR - 1]
      print (NR >= 4 && up >= 15 && up >= 2 * (up2 > 0 ? up2 : 0)) ? c[1] : "-",
        (NR >= 4 && dn >= 15 && dn >= 2 * (dn2 > 0 ? dn2 : 0)) ? c[NR] : "-"
    }' "$dir/diff"
}

# burn <n>: the counter of WireGuard peers of the host n further: n peers
# made on a WireGuard device in a container of its own, gone with it.
burn() {
  (($1 > 0)) || return 0
  docker run --rm --cap-add NET_ADMIN --network none "$BENCH_TOOLS_IMAGE" bash -c \
    "ip link add wgb type wireguard && args=() && for _ in \$(seq $1); do args+=(peer \"\$(wg genkey | wg pubkey)\"); done && wg set wgb \"\${args[@]}\""
}

# recreate <site>: the WireGuard peer of the site of side S made anew in
# place with the same configuration, its daemon frozen meanwhile (so that it
# does not make the peer itself; it finds it as it wants it). The new peer
# takes the next number of the host's counter of peers.
# shellcheck disable=SC2016 # (in the containers)
FREEZE='p=$(cat /run/wanderland.pid) && kill -STOP "$p" &&
  for _ in $(seq 50); do grep -q "^State:[[:space:]]*T" "/proc/$p/status" && exit 0; sleep 0.1; done; exit 1'
THAW="kill -CONT \"\$(cat /run/wanderland.pid)\""
# shellcheck disable=SC2016 # (in the containers)
REPEER='dev=$(wg show interfaces) && peer=$(wg show "$dev" peers) &&
  [ "$(echo $dev | wc -w)" = 1 ] && [ "$(echo $peer | wc -w)" = 1 ] &&
  conf=$(wg showconf "$dev") && wg set "$dev" peer "$peer" remove &&
  wg addconf "$dev" /dev/stdin <<<"$conf" && [ "$(wg show "$dev" peers)" = "$peer" ]'
recreate() {
  local rc=0
  if x "$1" "$FREEZE"; then x "t-$1" "$REPEER" || rc=1; else rc=1; fi
  x "$1" "$THAW" || rc=1
  return "$rc"
}

# napi <site> [value]: prints whether the NAPI of the WireGuard device of
# the site of side S is threaded (its `threaded` in sysfs), then sets that
# to the value, if one is given. Through $SYSFS.
napi() {
  x "t-$1" "set -e
    dev=\$(wg show interfaces)
    [ \"\$(echo \$dev | wc -w)\" = 1 ] || { echo \"WireGuard devices: \${dev:-none}\" >&2; exit 1; }
    $SYSFS
    cat /run/sys/class/net/\$dev/threaded
    [ -z '${2:-}' ] || echo '${2:-}' >/run/sys/class/net/\$dev/threaded"
}

# The cores of the TX workers, per side and site (S * 2 + site - 1): of
# site1 for c-site1 → c-site2, of site2 for back; empty where unknown or in
# the clear. B, both sides encrypted: how often the peer of each site was
# made anew.
TX=() TX_MADE=(0 0)
# The online cores: the n-th takes the TX workers of the peers numbered n
# modulo their count.
read -ra ONLINE <<<"$(expand_cores "$(cat /sys/devices/system/cpu/online)")"
place() { local i; for i in "${!ONLINE[@]}"; do [ "${ONLINE[i]}" != "$1" ] || echo "$i"; done; }
ANY_ENCRYPTED=0
for S in "${SIDES[@]}"; do [ "${ENCRYPT[S]}" = 0 ] || ANY_ENCRYPTED=1; done
# RPS while they are found: PROBE_CORE, in every topology.
if [ "$ANY_ENCRYPTED" = 1 ] && [ ${#PROBE_CORE[@]} = 4 ]; then
  log "RPS while the TX workers are found: the router on core ${PROBE_CORE[0]}, the sites on ${PROBE_CORE[1]}"
  for S in "${SIDES[@]}"; do
    rps "${PROBE_CORE[@]}" >/dev/null 2>"$RAW/rps.err" ||
      log "WARNING: ${SID[S]}: $(paste -sd' ' - <"$RAW/rps.err"); the TX workers are found without"
  done
fi
# The NAPI of the WireGuard devices threaded while they are found, set back
# afterwards (NAPI_WAS, per side and site; empty: not changed). Where it
# runs in softirq and the kernel has no IRQ time accounting (Raspberry Pi
# OS, Debian 13 on arm64), the receive path behind the decryption counts as
# time of the kworker that decrypted (it runs in its softirq): another core
# each way. In a thread of its own (napi/…) kworkers leaves it out.
NAPI_WAS=()
for S in "${SIDES[@]}"; do
  [ "${ENCRYPT[S]}" = 1 ] || continue
  for j in 0 1; do
    if was=$(napi "site$((j + 1))" 1 2>"$RAW/napi.err"); then
      NAPI_WAS[S*2+j]=$was
      [ "$was" = 1 ] || log "${SID[S]}: site$((j + 1)): the NAPI of WireGuard in a thread while the TX workers are found (threaded was $was)"
    else
      log "WARNING: ${SID[S]}: site$((j + 1)): the NAPI of WireGuard cannot be threaded ($(paste -sd' ' - <"$RAW/napi.err")); the TX workers are found without"
    fi
  done
done
for S in "${SIDES[@]}"; do
  [ "${ENCRYPT[S]}" = 1 ] || continue
  log "${SID[S]}: finding the cores of the TX workers of WireGuard"
  read -r t1 t2 <<<"$(tx_cores "$RAW/${SID[S]}/tx/first")"
  TX[S*2]=${t1#-} TX[S*2+1]=${t2#-}
done
if [ ${#SIDES[@]} = 2 ] && [ "${ENCRYPT[0]}" = 1 ] && [ "${ENCRYPT[1]}" = 1 ]; then
  S=1
  last="" # the core of the TX worker of the peer made last on the host
  for j in 0 1; do
    s=site$((j + 1))
    a=${TX[j]} b=${TX[2 + j]}
    [ -n "$a" ] && [ -n "$b" ] || continue
    while [ "$(class_of "$b")" != "$(class_of "$a")" ] && ((TX_MADE[j] < 8)); do
      # Aimed at A's core once the number of the last peer is known.
      if [ -n "$last" ]; then
        burn $(((${#ONLINE[@]} + $(place "$a") - $(place "$last") - 1) % ${#ONLINE[@]})) ||
          log "WARNING: the counter of WireGuard peers could not be moved on"
      fi
      TX_MADE[j]=$((TX_MADE[j] + 1))
      log "B: the TX worker of $s is on core $b ($(class_of "$b")), A's on $a ($(class_of "$a")): its peer anew (${TX_MADE[j]})"
      recreate "$s" || log "WARNING: B: the peer of $s could not be made anew"
      for t in site1 site2; do
        wait_until 60 "B: $t: WireGuard handshake again" encrypted "$t" || give_up
      done
      read -r t1 t2 <<<"$(tx_cores "$RAW/B/tx/$s-${TX_MADE[j]}")"
      if [ "$j" = 0 ]; then b=${t1#-}; else b=${t2#-}; fi
      last=$b
      [ -n "$b" ] || break
    done
    TX[2+j]=$b
  done
fi
for S in "${SIDES[@]}"; do
  [ "${ENCRYPT[S]}" = 1 ] || continue
  for j in 0 1; do
    c=${TX[S * 2 + j]}
    printf '%s\tsite%s\t%s\t%s\t%s\n' "${SID[S]}" $((j + 1)) "${c:-?}" "$([ -z "$c" ] || class_of "$c")" \
      "$([ "$S" = 0 ] || echo "${TX_MADE[j]}")"
  done
done >"$RAW/tx.tsv" # side, site, core, class, made anew
for S in "${SIDES[@]}"; do
  for j in 0 1; do
    was=${NAPI_WAS[S * 2 + j]:-}
    [ -n "$was" ] && [ "$was" != 1 ] || continue
    napi "site$((j + 1))" "$was" >/dev/null 2>"$RAW/napi.err" ||
      die "${SID[S]}: site$((j + 1)): the NAPI of WireGuard cannot be set back to threaded $was: $(paste -sd' ' - <"$RAW/napi.err")"
  done
done
rm -f "$RAW/napi.err"

# The split for the measurements, in every topology (off with --no-split:
# then RPS goes off again where it was set while the TX workers were found,
# RPS_ON; where that failed there is nothing to undo).
if [ "$SPLIT" = 1 ]; then
  for S in "${SIDES[@]}"; do
    rps "${SPLIT_CORE[@]}" >>"$RAW/split.tsv" 2>"$RAW/rps.err" ||
      die "${SID[S]}: $(paste -sd' ' - <"$RAW/rps.err") (--no-split runs without)"
  done
  log "The underlay split: RPS of the router from site1, site2, the router from site2 and site1 on cores ${SPLIT_CORE[*]}"
else
  for S in "${SIDES[@]}"; do
    for k in 0 1 2 3; do
      [ -z "${RPS_ON[S * 4 + k]:-}" ] || rps_one "$k" >/dev/null 2>"$RAW/rps.err" ||
        die "${SID[S]}: $(paste -sd' ' - <"$RAW/rps.err") (it was set while the TX workers were found)"
    done
  done
fi
rm -f "$RAW/rps.err"

# ---- counters and CPU --------------------------------------------------------

# The tools containers of the namespaces, and the names of these.
NS_SVCS=(t-router t-site1 t-site2 t-c1 t-c2)
NS_NAMES=(router site1 site2 c-site1 c-site2)

# snap <dir> <before|after>: the counters of every namespace of side S.
snap() {
  local k pids=()
  for k in "${!NS_SVCS[@]}"; do
    x "${NS_SVCS[k]}" "bench-tool snap" >"$1/$2-${NS_NAMES[k]}.json" 2>/dev/null &
    pids+=($!)
  done
  cat /proc/net/softnet_stat >"$1/$2-softnet"
  wait "${pids[@]}" || true
}

# The counters of nstat that are looked at (TcpOutSegs only for the
# retransmits per segment, UdpInDatagrams for the packets that arrived).
NSTAT_KEYS='["TcpOutSegs","TcpRetransSegs","UdpInDatagrams","TcpExtTCPBacklogDrop","TcpExtTCPRcvQDrop",
  "TcpExtTCPSACKReorder","TcpExtTCPDSACKUndo","TcpExtTCPLostRetransmit","UdpRcvbufErrors",
  "UdpSndbufErrors","UdpInErrors","Udp6RcvbufErrors","Udp6SndbufErrors","Udp6InErrors",
  "IpReasmFails","Ip6ReasmFails","IpInDiscards","IpOutDiscards","Ip6InDiscards","Ip6OutDiscards"]'
# The deltas of one namespace: "<counter>\t<delta>", those not zero (and
# the two TCP counters always). The tunnel is "vx*" (its name differs per
# topology).
# shellcheck disable=SC2016 # (jq, not the shell)
COUNTER_JQ='
  def dev: sub("^vx[a-z0-9]+$"; "vx*");
  $a[0] as $a | $b[0] as $b
  | ([$b.link[]? | . as $l | ($a.link[]? | select(.ifname == $l.ifname)) as $o
      | ("rx", "tx") as $d | ($l.stats64[$d] // {}) | to_entries[]
      | select(.key | IN("bytes", "packets", "multicast") | not)
      | ["link \($l.ifname | dev) \($d)_\(.key)", (.value - ($o.stats64[$d][.key] // 0))]]
    + [$b.qdisc[]? | . as $q
      | ($a.qdisc[]? | select(.dev == $q.dev and .handle == $q.handle and .kind == $q.kind)) as $o
      | ("drops", "overlimits", "requeues", "ecn_mark", "drop_overlimit") as $f
      | select($q[$f] != null)
      | ["qdisc \($q.dev | dev) \($q.kind) \($f)", ($q[$f] - ($o[$f] // 0))]]
    + [($b.nstat.kernel // {}) | to_entries[] | select(.key | IN($keys[]))
      | [.key, (.value - ($a.nstat.kernel[.key] // 0))]])
  | .[] | select(.[1] != 0 or (.[0] | IN("TcpOutSegs", "TcpRetransSegs"))) | @tsv'

# counters <dir> <step>: the deltas of the step into <dir>/counters.tsv
# ("<namespace>\t<counter>\t<delta>") and $COUNTERS.
counters() {
  local dir=$1 step=$2 ns
  : >"$dir/counters.tsv"
  for ns in "${NS_NAMES[@]}"; do
    jq -rn --slurpfile a "$dir/before-$ns.json" --slurpfile b "$dir/after-$ns.json" \
      --argjson keys "$NSTAT_KEYS" "$COUNTER_JQ" 2>/dev/null | sed "s/^/$ns\t/" >>"$dir/counters.tsv" || true
  done
  # softnet_stat per CPU (hex; the CPU in column 13 where there is one).
  awk '
    function hex(s, i, v) { v = 0; s = tolower(s); for (i = 1; i <= length(s); i++) v = v * 16 + index("0123456789abcdef", substr(s, i, 1)) - 1; return v }
    { c = NF >= 13 ? hex($13) : FNR - 1 }
    FNR == NR { d0[c] = hex($2); s0[c] = hex($3); next }
    { d = hex($2) - d0[c]; s = hex($3) - s0[c]
      if (d) printf "host\tsoftnet cpu%d dropped\t%d\n", c, d
      if (s) printf "host\tsoftnet cpu%d time_squeeze\t%d\n", c, s }' \
    "$dir/before-softnet" "$dir/after-softnet" >>"$dir/counters.tsv"
  sed "s/^/${SID[S]}\t$ROUND\t$step\t/" "$dir/counters.tsv" >>"$COUNTERS"
}

# counter <dir> <namespace> <counter>: its delta in the step (0 if none).
counter() {
  awk -F'\t' -v ns="$2" -v c="$3" '$1 == ns && $2 == c { v = $3 } END { print v + 0 }' "$1/counters.tsv"
}

# cpu <dir> <step>: the time of each core over the window of the run, from
# the snapshots of `bench-tool run`, into $CPUDATA; prints "<busy> <softirq>
# <busiest softirq>" summed over the cores (% of one core).
cpu() {
  local dir=$1 step=$2
  awk '
    function hex(s, i, v) { v = 0; s = tolower(s); for (i = 1; i <= length(s); i++) v = v * 16 + index("0123456789abcdef", substr(s, i, 1)) - 1; return v }
    FNR == 1 { k = FILENAME ~ /cpu-0\./ ? 0 : 1; kind = FILENAME; sub(/.*\./, "", kind); row = 0 }
    kind == "time" { t[k] = $1 }
    kind == "stat" && $1 ~ /^cpu[0-9]+$/ {
      c = substr($1, 4) + 0; cpus[c] = 1
      u[k, c] = $2 + $3; sy[k, c] = $4; id[k, c] = $5 + $6; ir[k, c] = $7; si[k, c] = $8; st[k, c] = $9 }
    kind == "softirqs" && $1 ~ /^CPU/ { for (i = 1; i <= NF; i++) col[i] = substr($i, 4) + 0 }
    kind == "softirqs" && ($1 == "NET_RX:" || $1 == "NET_TX:") { for (i = 2; i <= NF; i++) n[k, $1, col[i - 1]] = $i }
    kind == "softnet" { c = NF >= 13 ? hex($13) : row; row++; p[k, c] = hex($1) }
    END {
      dt = t[1] - t[0]
      if (dt <= 0) exit 1
      for (c in cpus) {
        du = u[1, c] - u[0, c]; ds = sy[1, c] - sy[0, c]; di = id[1, c] - id[0, c]
        dr = ir[1, c] - ir[0, c]; dsi = si[1, c] - si[0, c]; dst = st[1, c] - st[0, c]
        all = du + ds + di + dr + dsi + dst
        if (all <= 0) continue
        printf "%d\t%.1f\t%.1f\t%.1f\t%.1f\t%.1f\t%.1f\t%.0f\t%.0f\t%.0f\n", c,
          (all - di) * 100 / all, du * 100 / all, ds * 100 / all, dr * 100 / all, dsi * 100 / all, dst * 100 / all,
          (n[1, "NET_RX:", c] - n[0, "NET_RX:", c]) / dt, (n[1, "NET_TX:", c] - n[0, "NET_TX:", c]) / dt,
          (p[1, c] - p[0, c]) / dt
      }
    }' "$dir"/cpu-0.time "$dir"/cpu-1.time "$dir"/cpu-0.stat "$dir"/cpu-1.stat \
    "$dir"/cpu-0.softirqs "$dir"/cpu-1.softirqs "$dir"/cpu-0.softnet "$dir"/cpu-1.softnet |
    sort -n >"$dir/cpu.tsv" || return 1
  sed "s/^/${SID[S]}\t$ROUND\t$step\t/" "$dir/cpu.tsv" >>"$CPUDATA"
  awk -F'\t' '{ b += $2; s += $6; if ($6 > m) m = $6 } END { printf "%.1f %.1f %.1f\n", b, s, m }' "$dir/cpu.tsv"
}

# ---- measurements ------------------------------------------------------------

ROUND=0
STATS_ROUND=0
FAILED=()

# record <measurement> <unit> <value>: one value of this side and round.
record() { printf '%s\t%s\t%s\t%s\t%s\n' "${SID[S]}" "$ROUND" "$1" "$2" "$3" >>"$DATA"; }
fail() { FAILED+=("round $ROUND, ${SID[S]}: $*"); }

# offload <off|restore>: GSO, TSO and GRO of every namespace of side S. A
# namespace where they are not off (or not back) afterwards goes to the
# failures, and the report says so at the UDP runs (OFFLOAD_FAILED).
OFFLOAD_FAILED=0
offload() {
  local k pids=() err
  for k in "${!NS_SVCS[@]}"; do
    x "${NS_SVCS[k]}" "bench-tool offload $1" >"$RAW/offload-${NS_NAMES[k]}.err" 2>&1 &
    pids+=($!)
  done
  for k in "${!pids[@]}"; do
    wait "${pids[k]}" && continue
    err=$(paste -sd' ' - <"$RAW/offload-${NS_NAMES[k]}.err")
    log "WARNING: ${SID[S]}: offload $1 in ${NS_NAMES[k]} failed: ${err:-no output}"
    fail "offload $1 in ${NS_NAMES[k]} failed: ${err:-no output}"
    OFFLOAD_FAILED=1
  done
  rm -f "$RAW"/offload-*.err
}

# flows <dir> <n> <iperf3 client arguments...>: n iperf3 clients at once on
# c-site1 against n fresh servers on c-site2, flow k on port 5201+k, pinned
# to its client and server core; the JSON of each in <dir>/flow-<k>.out, the
# CPU snapshots of the window beside it.
flows() {
  local dir=$1 n=$2 k cmds ports
  shift 2
  ports=$(seq -s ' ' 5201 $((5200 + n)))
  for _ in 1 2 3; do
    x t-c2 "pkill -x iperf3; for p in $ports; do iperf3 -s -1 -D -J -p \$p; done" >/dev/null 2>&1 || true
    sleep 0.5
    cmds=""
    for ((k = 0; k < n; k++)); do
      cmds+="iperf3 $* -p $((5201 + k)) -A $(client_core "$k"),$(server_core "$k") -J --get-server-output"$'\n'
    done
    rm -f "$dir"/flow-* "$dir"/cpu-*
    if dc exec -T t-c1 bench-tool run 1.5 "$WINDOW" <<<"$cmds" | tar -xf - -C "$dir"; then
      for ((k = 0; k < n; k++)); do
        jq -e .end.sum_received "$dir/flow-$k.out" >/dev/null 2>&1 || break
      done
      ((k < n)) || return 0
    fi
    sleep 2
  done
  fail "iperf3 $*: $(jq -r '.error // empty' "$dir"/flow-*.out 2>/dev/null | sort -u | paste -sd';' - || true)"
  return 1
}

# The CPU of a run: busy and softirq over all cores, the busiest core's
# softirq and how far it spreads (all ÷ busiest); the busy cores also in
# CPU_BUSY (empty without a window).
CPU_BUSY=""
cpu_metrics() { # cpu_metrics <dir> <step> <measurement>
  local busy si top
  CPU_BUSY=""
  if ! read -r busy si top < <(cpu "$1" "$2"); then
    fail "$3: no CPU window"
    return 0
  fi
  record "$3: CPU busy, all cores" core-% "$busy"
  record "$3: softirq, all cores" core-% "$si"
  record "$3: softirq, busiest core" % "$top"
  record "$3: softirq spread (all ÷ busiest)" cores "$(awk -v s="$si" -v m="$top" 'BEGIN { print (m > 0 ? s / m : 0) }')"
  CPU_BUSY=$busy
}

tcp() { # tcp <dir> <step> <measurement> <flows> <sender namespace> <iperf3 arguments...>
  local dir=$1 step=$2 metric=$3 n=$4 sender=$5
  shift 5
  if ! flows "$dir" "$n" "$@" -t "$DURATION" -O 1; then
    record "$metric" Gbit/s fail
    return 1
  fi
  record "$metric" Gbit/s "$(jq -s 'map(.end.sum_received.bits_per_second) | add / 1e9' "$dir"/flow-*.out)"
  # The sender's intervals (that of the server with -R).
  record "$metric: loss events" flow-s "$(jq -s '[.[]
    | (if .start.test_start.reverse == 1 then .server_output_json.intervals else .intervals end) // []
    | .[].sum | select((.omitted | not) and (.retransmits // 0) > 0)] | length' "$dir"/flow-*.out)"
  cpu_metrics "$dir" "$step" "$metric"
  echo "$sender" >"$dir/sender"
}

# After the counters: the retransmits per 1000 segments the sender sent.
tcp_retransmits() { # tcp_retransmits <dir> <measurement>
  local sender out retrans
  [ -f "$1/sender" ] || return 0
  sender=$(cat "$1/sender")
  out=$(counter "$1" "$sender" TcpOutSegs)
  retrans=$(counter "$1" "$sender" TcpRetransSegs)
  if [ "$out" != 0 ]; then
    record "$2: retransmits" "per 1000 segments" "$(awk -v r="$retrans" -v o="$out" 'BEGIN { print r * 1000 / o }')"
  fi
}

udp() { # udp <dir> <step> <measurement> <datagram size>
  local dir=$1 step=$2 metric=$3 size=$4 ok=1 kpps
  offload off
  flows "$dir" "$FLOWS" -c 10.20.0.2 -u -b 0 -l "$size" -t "$DURATION" || ok=0
  offload restore
  if [ "$ok" = 0 ]; then
    record "$metric: received" kpps fail
    return 1
  fi
  kpps=$(jq -s 'map(.end.sum_received | (.packets - .lost_packets) / .seconds) | add / 1000' "$dir"/flow-*.out)
  record "$metric: received" kpps "$kpps"
  record "$metric: lost" % \
    "$(jq -s 'map(.end.sum_received) | (map(.lost_packets) | add) * 100 / ((map(.packets) | add) // 1)' "$dir"/flow-*.out)"
  cpu_metrics "$dir" "$step" "$metric"
  echo "$CPU_BUSY" >"$dir/udp"
}

# After the counters: the datagrams that arrived at UDP in c-site2 (also
# those its sockets had no room for) per second of the run, the datapath
# without the receiving iperf3; the CPU of all cores per such packet.
udp_arrived() { # udp_arrived <dir> <measurement>
  local busy kpps
  [ -f "$1/udp" ] || return 0
  busy=$(cat "$1/udp")
  kpps=$(awk -v i="$(counter "$1" c-site2 UdpInDatagrams)" -v e="$(counter "$1" c-site2 UdpInErrors)" \
    -v d="$DURATION" 'BEGIN { print (i + e) / d / 1000 }')
  record "$2: arrived" kpps "$kpps"
  if [ -n "$busy" ]; then
    record "$2: CPU per packet arrived" ns \
      "$(awk -v b="$busy" -v k="$kpps" 'BEGIN { print (k > 0 ? b / 100 * 1e9 / (k * 1000) : 0) }')"
  fi
}

conns() { # conns <dir> <measurement> <address>
  local out us failed
  for _ in 1 2 3; do
    if out=$(x t-c1 "taskset -c $(client_core 0) conn.pl connect $3 5300 $CONNS" 2>&1) && read -r us failed <<<"$out"; then
      record "$2" µs/conn "$us"
      [ "$failed" = 0 ] || fail "$2: $failed of $CONNS connections failed"
      return 0
    fi
    sleep 2
  done
  record "$2" µs/conn fail
  fail "$2: $out"
}

speedtest() { # speedtest <dir>
  local file="$1/speedtest.json" what dir bps sent arrived error
  if ! x site1 "wanderlan speedtest site2 --json" >"$file" 2>&1 || ! jq -e .runs "$file" >/dev/null 2>&1; then
    record "speedtest" Mbit/s fail
    fail "speedtest: $(head -c 300 "$file")"
    return
  fi
  # "-": none (an empty field would vanish between the tabs).
  while IFS=$'\t' read -r what dir bps sent arrived error; do
    if [ "$error" != - ]; then
      record "speedtest $what $dir" Mbit/s fail
      fail "speedtest $what $dir: $error"
      continue
    fi
    record "speedtest $what $dir" Mbit/s "$(awk -v b="$bps" 'BEGIN { print b / 1e6 }')"
    if [ "$sent" != - ] && [ "$sent" != 0 ]; then
      record "speedtest $what $dir: lost" % "$(awk -v s="$sent" -v a="$arrived" 'BEGIN { print (s - a) * 100 / s }')"
    fi
  done < <(jq -r '.runs[] | [(if .frame == null then "TCP (transport)" else "tunnel, \(.frame) B frames" end),
    (if .up then "site1→site2" else "site2→site1" end), .bits_per_second, (.sent // "-"), (.arrived // "-"),
    (.error // "-")] | @tsv' "$file")
}

STEPS=(tcp1 tcpn tcpr tcp6 udp64 udp256 conn4 conn6)
[ "$SPEEDTEST" = 0 ] || STEPS+=(speedtest)
title() {
  case $1 in
    tcp1) echo "TCP IPv4, 1 flow" ;;
    tcpn) echo "TCP IPv4, $FLOWS flows" ;;
    tcpr) echo "TCP IPv4 reverse (-R), 1 flow" ;;
    tcp6) echo "TCP IPv6, 1 flow" ;;
    udp64) echo "UDP 64 B, $FLOWS flows" ;;
    udp256) echo "UDP 256 B, $FLOWS flows" ;;
    conn4) echo "$CONNS TCP connections IPv4" ;;
    conn6) echo "$CONNS TCP connections IPv6" ;;
    speedtest) echo "speedtest site1 → site2" ;;
  esac
}
for step in "${STEPS[@]}"; do printf '%s\t%s\n' "$step" "$(title "$step")"; done >"$STEP_TITLES"

# step <step>: one measurement on side S, with the counters around it; in
# the statistics round also the run time of the attached wl_ programs.
step() {
  local key=$1 t dir before after
  t=$(title "$key")
  dir="$RAW/${SID[S]}/$ROUND/$key"
  mkdir -p "$dir"
  log "round $ROUND, ${SID[S]}: $t"
  [ "$STATS_ROUND" = 0 ] || before=$(bpf_progs)
  snap "$dir" before
  case $key in
    tcp1) tcp "$dir" "$key" "$t" 1 c-site1 -c 10.20.0.2 ;;
    tcpn) tcp "$dir" "$key" "$t" "$FLOWS" c-site1 -c 10.20.0.2 ;;
    tcpr) tcp "$dir" "$key" "$t" 1 c-site2 -c 10.20.0.2 -R ;;
    tcp6) tcp "$dir" "$key" "$t" 1 c-site1 -c fd20::2 ;;
    udp64) udp "$dir" "$key" "$t" 64 ;;
    udp256) udp "$dir" "$key" "$t" 256 ;;
    conn4) conns "$dir" "$t" 10.20.0.2 ;;
    conn6) conns "$dir" "$t" fd20::2 ;;
    speedtest) speedtest "$dir" ;;
  esac || fail "$t failed"
  snap "$dir" after
  counters "$dir" "$key"
  tcp_retransmits "$dir" "$t"
  udp_arrived "$dir" "$t"
  if [ "$STATS_ROUND" = 1 ]; then
    after=$(bpf_progs)
    jq -rn --argjson a "$before" --argjson b "$after" --argjson ids "${BPF_IDS[S]}" --arg name "$t" '
      [$b[] | . as $p | select(any($ids[]; . == $p.id))
        | ([$a[] | select(.id == $p.id)][0] // {runs: 0, ns: 0}) as $o
        | {runs: ($p.runs - $o.runs), ns: ($p.ns - $o.ns)}]
      | [$name, (map(.runs) | add // 0), (map(.ns) | add // 0)] | @tsv' >>"$RAW/${SID[S]}/bpf-tests.tsv"
  fi
  sleep "$PAUSE"
}

for S in "${SIDES[@]}"; do
  dc exec -d -T t-c2 taskset -c "$(server_core 0)" conn.pl serve 5300
  log "${SID[S]}: warming up (not counted)"
  mkdir -p "$RAW/${SID[S]}/warmup"
  flows "$RAW/${SID[S]}/warmup" 1 -c 10.20.0.2 -t 3 || true
  x t-c1 "conn.pl connect 10.20.0.2 5300 100" >/dev/null || true
done
FAILED=()
load_before=$(cut -d' ' -f1-3 /proc/loadavg)
started=$SECONDS
for ((ROUND = 1; ROUND <= ROUNDS; ROUND++)); do
  order=("${SIDES[@]}")
  if [ ${#SIDES[@]} = 2 ] && ((ROUND % 2 == 0)); then order=(1 0); fi
  for key in "${STEPS[@]}"; do
    for S in "${order[@]}"; do
      step "$key"
    done
  done
done
measured=$((SECONDS - started))

# `wanderlan perf` on site2 during TCP, 1 flow, for its hints (not counted).
for S in "${SIDES[@]}"; do
  dir="$RAW/${SID[S]}/perf"
  mkdir -p "$dir"
  log "${SID[S]}: wanderlan perf during TCP, 1 flow (not counted)"
  (sleep 2 && x site2 "wanderlan perf --seconds $((DURATION / 2)) --json" >"$dir/perf.json" 2>&1) &
  pid=$!
  ROUND=perf flows "$dir" 1 -c 10.20.0.2 -t "$DURATION" -O 1 || true
  wait "$pid" || true
done

# With --bpf-stats, one more round per side with BPF statistics, if there
# is something to measure and the sysctl can be set.
STATS_NOTE=""
if [ "$BPF_STATS" != 1 ]; then
  STATS_NOTE="Not measured: only with --bpf-stats, which sets kernel.bpf_stats_enabled for the whole host."
elif ! STATS_OLD=$(docker run --rm --privileged --network none "$BENCH_TOOLS_IMAGE" \
  sh -c 'cat /proc/sys/kernel/bpf_stats_enabled && echo 1 > /proc/sys/kernel/bpf_stats_enabled'); then
  STATS_OLD=""
  STATS_NOTE="Not measured: kernel.bpf_stats_enabled cannot be set here."
else
  log "One more round per side with kernel.bpf_stats_enabled=1 (it was $STATS_OLD)"
  DATA_COUNTED=$DATA COUNTERS_COUNTED=$COUNTERS CPUDATA_COUNTED=$CPUDATA
  DATA=$RAW/data-stats-round.tsv COUNTERS=$RAW/counters-stats-round.tsv CPUDATA=$RAW/cpu-stats-round.tsv
  STATS_ROUND=1
  ROUND=stats
  for S in "${SIDES[@]}"; do
    [ "${BPF_IDS[S]}" != "[]" ] || continue
    progs_before=$(bpf_progs)
    for key in "${STEPS[@]}"; do
      step "$key"
    done
    progs_after=$(bpf_progs)
    jq -rn --argjson a "$progs_before" --argjson b "$progs_after" --argjson at "${ATTACHED[S]}" '
      $at[] | . as $t | ([$b[] | select(.id == $t.id)][0]) as $p | select($p != null)
      | ([$a[] | select(.id == $t.id)][0] // {runs: 0, ns: 0}) as $o
      | [$t.at, $t.filter, $p.name, ($p.runs - $o.runs), ($p.ns - $o.ns)] | @tsv' >"$RAW/${SID[S]}/bpf-programs.tsv"
  done
  docker run --rm --privileged --network none "$BENCH_TOOLS_IMAGE" \
    sh -c "echo $STATS_OLD > /proc/sys/kernel/bpf_stats_enabled"
  STATS_OLD=""
  DATA=$DATA_COUNTED COUNTERS=$COUNTERS_COUNTED CPUDATA=$CPUDATA_COUNTED
fi

load_after=$(cut -d' ' -f1-3 /proc/loadavg)
CHANGES_DURING=() TUNNEL_AFTER=() WL_VERSION=()
for S in "${SIDES[@]}"; do
  CHANGES_DURING[S]=$(($(changes) - CHANGES_BEFORE[S]))
  TUNNEL_AFTER[S]=$(x site1 "tun site2")
  WL_VERSION[S]=$(x site1 "wanderland --version" | head -n 1)
done
S=0
iperf_version=$(x t-c1 "iperf3 --version" | head -n 1 | cut -d' ' -f1-2)

# ---- report ----------------------------------------------------------------

cpu=$(LC_ALL=C lscpu 2>/dev/null | sed -n 's/^Model name: *//p' | head -n 1 || true)
[ -n "$cpu" ] || cpu=$(sed -n '/^model name\s*: /{s///p;q}' /proc/cpuinfo)
board=$(sed -n '/^Model\s*: /{s///p;q}' /proc/cpuinfo)
[ -z "$board" ] || cpu="$cpu ($board)"
# The settings of the cores that change the numbers: governor, energy
# preference, turbo, the platform profile.
# uniq_of <file...>: the values of the files and how often each; nothing
# where there is none (a glob that matches nothing: no cpufreq, or a driver
# without energy preference, e.g. a Raspberry Pi, acpi-cpufreq, a VM).
uniq_of() {
  local f
  for f in "$@"; do cat "$f" 2>/dev/null || true; done |
    sort | uniq -c | awk '{ printf "%s%s (%d)", (NR > 1 ? ", " : ""), $2, $1 }'
}
governor=$(uniq_of /sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_governor)
governor=${governor:-unknown}
epp=$(uniq_of /sys/devices/system/cpu/cpu[0-9]*/cpufreq/energy_performance_preference)
if [ -r /sys/devices/system/cpu/intel_pstate/no_turbo ]; then
  turbo=$([ "$(cat /sys/devices/system/cpu/intel_pstate/no_turbo)" = 0 ] && echo on || echo off)
elif [ -r /sys/devices/system/cpu/cpufreq/boost ]; then
  turbo=$([ "$(cat /sys/devices/system/cpu/cpufreq/boost)" = 1 ] && echo on || echo off)
else
  turbo=unknown
fi
profile=$(cat /sys/firmware/acpi/platform_profile 2>/dev/null || echo unknown)
pinned() {
  local c out=()
  for c in "$@"; do out+=("$c ($(max_mhz "$c") MHz)"); done
  local IFS=, list
  list="${out[*]}"
  echo "${list//,/, }"
}

# fmt: how the numbers of a unit are written (awk).
AWK_FMT='
  function fmt(v, u) {
    if (u == "Gbit/s" || u == "cores" || u == "per 1000 segments") return sprintf("%.2f", v)
    if (u == "Mbit/s") return sprintf((v < 100 && v > -100) ? "%.1f" : "%.0f", v)
    if (u == "flow-s" && v == int(v)) return sprintf("%d", v)
    if (u == "kpps" || u == "µs/conn" || u == "flow-s" || u == "%" && (v >= 10 || v <= -10)) return sprintf("%.1f", v)
    if (u == "%") return sprintf("%.2f", v)
    return sprintf("%.0f", v)
  }
  function sfmt(v, u) { return (v > 0 ? "+" : "") fmt(v, u) }
  function isnum(v) { return v ~ /^-?[0-9.]+([eE][-+]?[0-9]+)?$/ }
  function sort(a, n, i, j, x) { for (i = 2; i <= n; i++) { x = a[i]; for (j = i - 1; j > 0 && a[j] > x; j--) a[j + 1] = a[j]; a[j + 1] = x } }
  function median(a, n) { sort(a, n); return n % 2 ? a[(n + 1) / 2] : (a[n / 2] + a[n / 2 + 1]) / 2 }'

# One ref: one row per measurement (in the order measured), its runs, the
# median and the spread.
table_single() {
  LC_ALL=C awk -F'\t' -v rounds="$ROUNDS" "$AWK_FMT"'
    { if (!($3 in unit)) { order[++n] = $3; unit[$3] = $4 } val[$3, $2] = $5 }
    END {
      head = "| Measurement | Unit"; line = "|---|---"
      for (r = 1; r <= rounds; r++) { head = head " | Run " r; line = line "|---:" }
      print head " | Median | Spread |"; print line "|---:|---:|"
      for (i = 1; i <= n; i++) {
        m = order[i]; u = unit[m]; k = 0; row = "| " m " | " u
        for (r = 1; r <= rounds; r++) {
          v = ((m, r) in val) ? val[m, r] : ""
          if (isnum(v)) { a[++k] = v + 0; row = row " | " fmt(v + 0, u) }
          else row = row " | " (v == "" ? "–" : v)
        }
        med = k ? median(a, k) : 0
        spread = (k > 1 && med != 0) ? sprintf("%.1f %%", (a[k] - a[1]) / (med < 0 ? -med : med) * 100) : "–"
        print row " | " (k ? "**" fmt(med, u) "**" : "–") " | " spread " |"
      }
    }' "$DATA"
}

# A/B: per measurement the medians of A and B, the median of the paired
# differences B − A with a bootstrap 95 % confidence interval (percentiles
# of the medians of BOOTSTRAP resamples of the differences; seed fixed).
table_ab() {
  LC_ALL=C awk -F'\t' -v rounds="$ROUNDS" -v boot="$BOOTSTRAP" "$AWK_FMT"'
    BEGIN { srand(1); CONVFMT = "%.12g" }
    { if (!($3 in unit)) { order[++n] = $3; unit[$3] = $4 }
      if (isnum($5)) { val[$1, $3, $2] = $5 + 0; has[$1, $3, $2] = 1 } }
    END {
      print "| Measurement | Unit | A | B | B − A | 95 % CI | B − A in % (CI) | |"
      print "|---|---|---:|---:|---:|---:|---:|---|"
      for (i = 1; i <= n; i++) {
        m = order[i]; u = unit[m]; na = nb = nd = 0
        for (r = 1; r <= rounds; r++) {
          if (has["A", m, r]) a[++na] = val["A", m, r]
          if (has["B", m, r]) b[++nb] = val["B", m, r]
          if (has["A", m, r] && has["B", m, r]) d[++nd] = val["B", m, r] - val["A", m, r]
        }
        ma = na ? median(a, na) : 0; mb = nb ? median(b, nb) : 0
        row = "| " m " | " u " | " (na ? fmt(ma, u) : "–") " | " (nb ? fmt(mb, u) : "–")
        if (nd < 3) { print row " | – | – | – | too few pairs |"; continue }
        for (j = 1; j <= nd; j++) dd[j] = d[j]
        md = median(dd, nd)
        delete cnt; nk = 0
        for (s = 1; s <= boot; s++) {
          for (j = 1; j <= nd; j++) x[j] = d[int(rand() * nd) + 1]
          v = median(x, nd)
          if (!(v in cnt)) key[++nk] = v + 0
          cnt[v]++
        }
        sort(key, nk)
        lo = hi = ""; c = 0
        for (j = 1; j <= nk; j++) {
          c += cnt[key[j]]
          if (lo == "" && c >= 0.025 * boot) lo = key[j]
          if (hi == "" && c >= 0.975 * boot) hi = key[j]
        }
        delete key
        rel = ma != 0 ? sprintf("%+.1f %% (%+.1f … %+.1f)", md * 100 / ma, lo * 100 / ma, hi * 100 / ma) : "–"
        verdict = (lo <= 0 && hi >= 0) ? "not significant" : ""
        print row " | " sfmt(md, u) " | " sfmt(lo, u) " … " sfmt(hi, u) " | " rel " | " verdict " |"
      }
    }' "$DATA"
}

# A/B: the runs of each side, in the order of the rounds.
table_runs() {
  LC_ALL=C awk -F'\t' -v rounds="$ROUNDS" "$AWK_FMT"'
    { if (!($3 in unit)) { order[++n] = $3; unit[$3] = $4 } val[$1, $3, $2] = $5 }
    END {
      print "| Measurement | Unit | A, rounds 1–" rounds " | B, rounds 1–" rounds " |"
      print "|---|---|---|---|"
      for (i = 1; i <= n; i++) {
        m = order[i]; row = "| " m " | " unit[m]
        for (s = 0; s < 2; s++) {
          side = s ? "B" : "A"; cell = ""
          for (r = 1; r <= rounds; r++) {
            v = ((side, m, r) in val) ? val[side, m, r] : "–"
            cell = cell (r > 1 ? " " : "") (isnum(v) ? fmt(v + 0, unit[m]) : v)
          }
          row = row " | " cell
        }
        print row " |"
      }
    }' "$DATA"
}

# The CPU per core, per measurement with iperf3: the medians over the
# rounds of each core the flows are pinned to, of RPS of the underlay, of a
# TX worker of WireGuard or that was at least 10 % busy on a side, the rest
# and all together.
table_cpu() {
  LC_ALL=C awk -F'\t' -v sides="${#SIDES[@]}" -v pinned="${CL[*]} ${SV[*]} ${SPLIT_CORE[*]} ${TX[*]}" "$AWK_FMT"'
    BEGIN { np = split(pinned, pin, " ") }
    FNR == NR { title[$1] = $2; steps[++ns] = $1; next }
    { k = $1 SUBSEP $3 SUBSEP $4
      nb[k]++; busy[k, nb[k]] = $5; si[k, nb[k]] = $9; rx[k, nb[k]] = $11
      cpus[$4] = 1; seen[$3] = 1 }
    END {
      for (c in cpus) cl[++ncl] = c + 0
      sort(cl, ncl)
      for (i = 1; i <= ns; i++) {
        st = steps[i]
        if (!(st in seen)) continue
        delete show
        for (j = 1; j <= np; j++) show[pin[j] + 0] = 1
        for (s = 0; s < sides; s++) {
          side = s ? "B" : "A"
          for (j = 1; j <= ncl; j++) {
            k = side SUBSEP st SUBSEP cl[j]; n = nb[k]
            for (r = 1; r <= n; r++) { a[r] = busy[k, r]; b[r] = si[k, r]; e[r] = rx[k, r] }
            mb[side, cl[j]] = n ? median(a, n) : 0; ms[side, cl[j]] = n ? median(b, n) : 0
            mr[side, cl[j]] = n ? median(e, n) : 0
            if (mb[side, cl[j]] >= 10) show[cl[j]] = 1
          }
        }
        print ""; print "#### " title[st]; print ""
        head = "| | "; line = "|---|"
        for (j = 1; j <= ncl; j++) if (cl[j] in show) { head = head "core " cl[j] " | "; line = line "---:|" }
        print head "other cores | all |"; print line "---:|---:|"
        for (s = 0; s < sides; s++) {
          side = s ? "B" : "A"; pre = sides > 1 ? side " " : ""
          for (f = 1; f <= 3; f++) {
            row = "| " pre (f == 1 ? "busy %" : f == 2 ? "softirq %" : "NET_RX k/s") " | "
            rest = all = 0
            for (j = 1; j <= ncl; j++) {
              v = f == 1 ? mb[side, cl[j]] : f == 2 ? ms[side, cl[j]] : mr[side, cl[j]] / 1000
              all += v
              if (cl[j] in show) row = row sprintf(f == 3 ? "%.1f" : "%.0f", v) " | "
              else rest += v
            }
            print row sprintf(f == 3 ? "%.1f" : "%.0f", rest) " | " sprintf(f == 3 ? "%.1f" : "%.0f", all) " |"
          }
        }
      }
    }' "$STEP_TITLES" "$CPUDATA"
}

# busy_router: the cores of RPS of the router at least 90 % busy on a side
# in a measurement (median over the rounds), a line each: "<title> <core>
# <A's %> <B's %>", tab-separated ("-": no window on that side). (Those of
# the sites take what a site receives, as its NIC would.)
busy_router() {
  [ "$SPLIT" = 1 ] || return 0
  LC_ALL=C awk -F'\t' -v cores="${SPLIT_CORE[0]} ${SPLIT_CORE[2]}" "$AWK_FMT"'
    BEGIN { n = split(cores, c, " "); for (i = 1; i <= n; i++) if (!(c[i] in rps)) { rps[c[i]] = 1; rc[++nr] = c[i] + 0 } }
    FNR == NR { title[$1] = $2; steps[++ns] = $1; next }
    ($4 in rps) { k = $1 SUBSEP $3 SUBSEP $4; busy[k, ++nb[k]] = $5 }
    END {
      sort(rc, nr)
      for (i = 1; i <= ns; i++)
        for (j = 1; j <= nr; j++) {
          row = title[steps[i]] "\t" rc[j]; hot = 0
          for (s = 0; s < 2; s++) {
            k = (s ? "B" : "A") SUBSEP steps[i] SUBSEP rc[j]; m = "-"
            if (nb[k]) {
              for (r = 1; r <= nb[k]; r++) a[r] = busy[k, r]
              m = median(a, nb[k])
              if (m >= 90) hot = 1
              m = sprintf("%.0f", m)
            }
            row = row "\t" m
          }
          if (hot) print row
        }
    }' "$STEP_TITLES" "$CPUDATA"
}

# tx_on <core>: the TX workers of WireGuard on the core, for the report
# ("; TX worker site1 → site2 of A and B"; nothing for none).
tx_on() {
  local S j on
  for j in 0 1; do
    on=()
    for S in "${SIDES[@]}"; do
      [ "${TX[S * 2 + j]:-}" != "$1" ] || on+=("${SID[S]}")
    done
    [ ${#on[@]} -gt 0 ] || continue
    if [ "$j" = 0 ]; then printf '; TX worker site1 → site2'; else printf '; TX worker site2 → site1'; fi
    [ ${#SIDES[@]} = 1 ] || printf ' of %s' "${on[0]}${on[1]:+ and ${on[1]}}"
  done
}

# The counters that were not zero: per measurement, namespace and counter
# the sum over the rounds and in how many rounds.
table_counters() {
  LC_ALL=C awk -F'\t' -v sides="${#SIDES[@]}" -v rounds="$ROUNDS" '
    FNR == NR { title[$1] = $2; rank[$1] = FNR; next }
    $5 == "TcpOutSegs" || $5 == "UdpInDatagrams" { next }
    { k = $3 SUBSEP $4 SUBSEP $5
      if (!(k in seen)) { seen[k] = 1; keys[++n] = k }
      sum[$1, k] += $6; if ($6 != 0) { rd[$1, k]++; nz[k] = 1 } }
    END {
      # In the order of the measurements, then namespace and counter.
      for (i = 2; i <= n; i++) {
        x = keys[i]
        for (j = i - 1; j > 0 && before(x, keys[j]); j--) keys[j + 1] = keys[j]
        keys[j + 1] = x
      }
      head = sides > 1 ? "| Measurement | Where | Counter | A | B |" : "| Measurement | Where | Counter | Sum |"
      line = sides > 1 ? "|---|---|---|---:|---:|" : "|---|---|---|---:|"
      shown = 0
      for (i = 1; i <= n; i++) {
        k = keys[i]
        if (!(k in nz)) continue
        if (!shown++) { print head; print line }
        split(k, p, SUBSEP)
        row = "| " title[p[1]] " | " p[2] " | " p[3]
        for (s = 0; s < sides; s++) {
          side = s ? "B" : "A"
          row = row " | " (sum[side, k] + 0) (rd[side, k] ? " (" rd[side, k] " of " rounds ")" : "")
        }
        print row " |"
      }
      if (!shown) print "None: no drops, errors, retransmits or buffer errors anywhere."
    }
    function before(x, y, px, py) {
      split(x, px, SUBSEP); split(y, py, SUBSEP)
      if (rank[px[1]] != rank[py[1]]) return rank[px[1]] < rank[py[1]]
      if (px[2] != py[2]) return px[2] < py[2]
      return px[3] < py[3]
    }' "$STEP_TITLES" "$COUNTERS"
}

bpf_tables() { # for side S
  local tests="$RAW/${SID[S]}/bpf-tests.tsv" progs="$RAW/${SID[S]}/bpf-programs.tsv"
  if [ "${BPF_IDS[S]}" = "[]" ]; then
    echo "No BPF program is attached in the sites: nothing to measure."
    return
  fi
  echo "All wl_ programs attached in the sites together, per measurement:"
  echo
  echo "| Measurement | Program runs | Time in BPF | ns per run |"
  echo "|---|---:|---:|---:|"
  LC_ALL=C awk -F'\t' '{ printf "| %s | %d | %.1f ms | %s |\n", $1, $2, $3 / 1e6, $2 ? sprintf("%.1f", $3 / $2) : "–" }' "$tests"
  echo
  echo "Per program over the whole round:"
  echo
  echo "| Attached at | Filter | Program | Runs | ns per run |"
  echo "|---|---|---|---:|---:|"
  LC_ALL=C awk -F'\t' '{ printf "| %s | %s | %s | %d | %s |\n", $1, $2, $3, $4, $4 ? sprintf("%.1f", $5 / $4) : "–" }' "$progs"
}

side_label() { # for side S
  local way=""
  [ "${ACCESS[S]}" = auto ] || way=", BPF programs with ${ACCESS[S]}s"
  if [ "${COMMIT[S]}" = . ]; then echo "the working tree (${LABEL[S]}, wanderlan ${VERSION[S]}$way)"; else echo "${refs[S]} (${LABEL[S]}, wanderlan ${VERSION[S]}$way)"; fi
}

# (Not `times`: a special builtin, which bash in POSIX mode does not let a
# function replace.)
how_often() { case $1 in 0) echo never ;; 1) echo once ;; *) echo "$1 times" ;; esac; }

# The paragraph of the header: how the underlay is split, where the TX
# workers ran, and what the numbers in the clear are not.
setup_paragraph() {
  local k masks=() line plain=0 encrypted=0 j c
  if [ "$SPLIT" = 1 ]; then
    for k in 0 1 2 3; do masks+=("$(mask "${SPLIT_CORE[k]}")"); done
    line="The underlay is split as the NIC of a real box would end it: RPS hands what comes in at the router from site1, at site2, at the router from site2 and at site1 to cores ${SPLIT_CORE[0]}, ${SPLIT_CORE[1]}, ${SPLIT_CORE[2]} and ${SPLIT_CORE[3]} (rps_cpus ${masks[0]}, ${masks[1]}, ${masks[2]}, ${masks[3]}; in every topology), so the core that sends a packet into the underlay no longer carries it through both host bridges, the router and the receiving site (--no-split: it does)."
  else
    line="The underlay is not split ($SPLIT_WHY): the core that sends a packet into the underlay also carries it through both host bridges, the router and the receiving site up to its socket, which no NIC does."
  fi
  for S in "${SIDES[@]}"; do
    if [ "${ENCRYPT[S]}" = 1 ]; then encrypted=1; else plain=1; fi
  done
  if [ "$encrypted" = 1 ]; then
    line+=" The encrypted tunnel runs on one lane (four where nothing is set), so one WireGuard peer per site, which sends from one TX worker, on a core the kernel picks by the number of the peer:"
    for S in "${SIDES[@]}"; do
      [ "${ENCRYPT[S]}" = 1 ] || continue
      [ ${#SIDES[@]} = 1 ] || line+=" ${SID[S]}"
      for j in 0 1; do
        c=${TX[S * 2 + j]}
        if [ "$j" = 0 ]; then line+=" site1 → site2"; else line+=", site2 → site1"; fi
        if [ -n "$c" ]; then line+=" core $c ($(class_of "$c"))"; else line+=" core unknown (none stood out)"; fi
      done
      if [ "$S" = 1 ] && [ "${ENCRYPT[0]}" = 1 ]; then
        line+=" (its peers made anew in place to match A's class: site1 $(how_often "${TX_MADE[0]}"), site2 $(how_often "${TX_MADE[1]}")"
        for j in 0 1; do
          if [ -z "${TX[j]}" ] || [ -z "${TX[2 + j]}" ]; then
            line+="; **site$((j + 1)) not matched: a core unknown**"
          elif [ "$(class_of "${TX[2 + j]}")" != "$(class_of "${TX[j]}")" ]; then
            line+="; **site$((j + 1)) not of A's class after $(how_often "${TX_MADE[j]}")**"
          fi
        done
        line+=")"
      fi
      line+=";"
    done
    line="${line%;}."
  fi
  [ "$plain" = 0 ] || line+=" In the clear the veths pass TCP on in GSO packets of up to 64 KB, unsegmented (there is no NIC to cut them into frames): those numbers are no yardstick for a physical link."
  echo "$line"
}

{
  case $MODE in
    single) S=0; echo "# Benchmark of $(side_label)" ;;
    aa) S=0; echo "# Benchmark A/A of $(side_label): the noise floor" ;;
    ab) echo "# Benchmark A/B: A $(S=0; side_label), B $(S=1; side_label)" ;;
  esac
  echo
  echo "- Date: $(date -u '+%Y-%m-%d %H:%M UTC'); $(for S in "${SIDES[@]}"; do
    printf '%s%s' "$([ ${#SIDES[@]} = 1 ] || echo "${SID[S]}: ")" "\`${WL_VERSION[S]}\`"
    [ "$S" = "${SIDES[-1]}" ] || printf ', '
  done)"
  echo "- Host: kernel $(uname -r) ($(uname -m)); CPU $cpu, $(nproc --all) cores; Docker $(docker version --format '{{.Server.Version}}' 2>/dev/null)"
  echo "- Cores: governor $governor; energy preference ${epp:-none}; turbo $turbo; platform profile $profile"
  [ "$NCPU" = "$(nproc --all)" ] || echo "- Containers may use only cores $ALLOWED (a cpuset of Docker or systemd)"
  echo "- Pinned: iperf3 clients (c-site1) on core $(pinned "${CL[@]}"), servers (c-site2) on $(pinned "${SV[@]}"); flow k on the k-th of each; conn.pl on $(client_core 0) and $(server_core 0)"
  echo "- Load average (1, 5, 15 min) before $load_before, after $load_after"
  if [ "$MODE" = single ]; then
    echo "- $ROUNDS rounds in ${measured} s"
  else
    echo "- $ROUNDS rounds in ${measured} s, each measurement on A and B right after each other: A first in odd rounds, B first in even ones (ABBA); two topologies side by side, the one not measured idle"
  fi
  if [ "$OFFLOAD_FAILED" = 0 ]; then
    udp_offload="UDP with GSO, TSO and GRO off in every namespace"
  else
    udp_offload="**UDP: GSO, TSO and GRO could not be turned off (or back on) in every namespace (see Failures)**"
  fi
  echo "- iperf3 ($iperf_version): ${DURATION} s per run (TCP: 1 s more, omitted), each flow a process of its own; $udp_offload; $CONNS connections per run (tests/bench/conn.pl); between the clients in VLAN 20 (trunk → bridge → VXLAN → bridge → trunk)"
  for S in "${SIDES[@]}"; do
    p=$([ ${#SIDES[@]} = 1 ] || echo "${SID[S]}: ")
    echo "- ${p}BPF programs (bpf_access and bpf_attach of \`wanderlan status --json\`): ${BPF_WAY[S]}"
  done
  for S in "${SIDES[@]}"; do
    p=$([ ${#SIDES[@]} = 1 ] || echo "${SID[S]}: ")
    if [ "${CHANGES_DURING[S]}" = 0 ] && [ "${TUNNEL[S]}" = "${TUNNEL_AFTER[S]}" ]; then
      echo "- ${p}The daemons changed nothing while measuring (tunnel ${TUNNEL[S]})."
    else
      echo "- ${p}**The daemons changed the system ${CHANGES_DURING[S]} times while measuring** (tunnel ${TUNNEL[S]}, after ${TUNNEL_AFTER[S]})."
    fi
  done
  echo
  setup_paragraph
  echo
  if [ "$MODE" = single ]; then
    table_single
    echo
    echo "Spread: (max − min) / median over the runs."
  else
    table_ab
    echo
    echo "A, B: the medians over the rounds. B − A: the median of the differences of the rounds (A and B of a round right after each other), with a bootstrap 95 % confidence interval ($BOOTSTRAP resamples); \"not significant\" where it contains 0. In % of the median of A. With few rounds the interval is narrower than its name: with 7 it runs from the second smallest to the second largest difference and holds the true median in about 88 % of cases, so about one measurement in eight comes out \"significant\" in an A/A run; a change smaller than the interval of an A/A run is not one (more rounds: --rounds)."
  fi
  hot=$(busy_router)
  if [ -n "$hot" ]; then
    echo
    echo "**Cores of RPS of the router at least 90 % busy** (median over the rounds): the router of the bench belongs to no site, so there it may be the limit, not the sites (an encrypted tunnel is one flow in the underlay, on one core per hop); where a TX worker of WireGuard shares the core, either may be."
    echo
    while IFS=$'\t' read -r t c a b; do
      [ "$a" = - ] || a="$a %"
      [ "$b" = - ] || b="$b %"
      if [ "$MODE" = single ]; then v=$a; else v="A $a, B $b"; fi
      echo "- $t: core $c ($(use_of "$c")$(tx_on "$c")): $v"
    done <<<"$hot"
  fi
  echo
  echo "Loss events: seconds of a flow with retransmits (the 1-s intervals of iperf3). Retransmits: per 1000 segments the sender sent (nstat). CPU: over a window of $WINDOW s inside the run (from 1.5 s), summed over all cores (100 = one core); spread: how many cores the softirq work is spread over (all ÷ the busiest). UDP: received is what iperf3 read; arrived the datagrams that reached UDP in c-site2 (nstat InDatagrams and InErrors, per second of the run), the datapath without the drops of the receiving sockets (UdpRcvbufErrors in the counters); CPU per packet: busy time of all cores per packet arrived."
  if [ ${#FAILED[@]} -gt 0 ]; then
    echo
    echo "### Failures"
    echo
    printf -- '- %s\n' "${FAILED[@]}"
  fi
  echo
  echo "### CPU per core"
  echo
  if [ "$SPLIT" = 1 ]; then
    where="behind each hop of the underlay the core of its RPS (above)"
  else
    where="through the whole underlay (not split)"
  fi
  echo "The host's view: containers share /proc/stat, so this is every core of the box, also what else runs on it; the iperf3 flows are pinned (above). The softirq work of a frame runs on the core that hands it to a veth (veth hands it on in the same softirq): the core of the sender (in an encrypted tunnel from WireGuard on the core of its TX worker), $where. Medians over the rounds, over the window inside each run; the cores pinned, of RPS and of the TX workers, and those at least 10 % busy on a side, the others together."
  table_cpu
  echo
  echo "### Counters"
  echo
  echo "Deltas over each measurement in every namespace (links, qdiscs, nstat) and per CPU of /proc/net/softnet_stat (host), summed over the rounds (in how many rounds not zero); only those that were not zero. TcpOutSegs and UdpInDatagrams are left out."
  echo
  table_counters
  if [ "$MODE" != single ]; then
    echo
    echo "### Runs"
    echo
    table_runs
  fi
  echo
  echo "### BPF programs (one more round with kernel.bpf_stats_enabled=1)"
  if [ -n "$STATS_NOTE" ]; then
    echo
    echo "$STATS_NOTE"
  else
    for S in "${SIDES[@]}"; do
      echo
      [ ${#SIDES[@]} = 1 ] || { echo "#### ${SID[S]}"; echo; }
      bpf_tables
    done
  fi
  echo
  echo "### wanderlan perf on site2 (during TCP, 1 flow; not counted)"
  for S in "${SIDES[@]}"; do
    echo
    [ ${#SIDES[@]} = 1 ] || { echo "#### ${SID[S]}"; echo; }
    jq -r '.findings[] | "- \(.level): \(.text)"' "$RAW/${SID[S]}/perf/perf.json" 2>/dev/null || echo "- (no result)"
  done
  echo
  echo "### Datapath as measured"
  for S in "${SIDES[@]}"; do
    echo
    [ ${#SIDES[@]} = 1 ] || { echo "#### ${SID[S]}"; echo; }
    echo '```'
    [ "${BPF_IDS[S]}" != "[]" ] || echo "no BPF programs on the interfaces of the sites"
    cat "$RAW/${SID[S]}/datapath.txt"
    echo '```'
  done
} >"$OUT"

echo
cat "$OUT"
log "Report: $OUT"
