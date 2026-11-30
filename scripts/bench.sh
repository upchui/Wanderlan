#!/usr/bin/env bash
# Measures the datapath, to compare commits: two sites in Docker
# (tests/bench/compose.yml) joined into one network, a client with VLAN 20 on
# each trunk, traffic between the clients through trunk → bridge → VXLAN →
# bridge → trunk. Every measurement runs once per round (the rounds
# interleave, so a drift of the box spreads over all of them); the report
# has each run, the median and the spread ((max − min) / median).
#
# Usage: scripts/bench.sh [--ref <git-ref>] [-- <docker build arguments>]
#   without --ref   the working tree
#   --ref 358b5a2   a commit, built from `git archive` (no checkout)
#
# Measured, between the clients: iperf3 TCP over IPv4 (-P 1, -P 4, -R) and
# IPv6, UDP with 1400 and 64 byte datagrams at full rate (-b 0); 1000 short
# TCP connections over IPv4 and IPv6 (tests/bench/conn.pl). On the sites:
# `wanderlan speedtest site2` on site1, `wanderlan perf` on site2 during TCP
# -P 1. Then one more round with kernel.bpf_stats_enabled=1 (host-wide; the
# previous value is restored) for the run time of the wl_ BPF programs
# attached in the sites; it does not count for the other numbers (the
# statistics cost time per run).
#
# Output: target/bench/<ref|worktree>.md (also printed), with the host
# kernel and CPU; the raw results in target/bench/<ref|worktree>/.
#
# Needs only Docker, bash and git on amd64 or arm64 (e.g. a Raspberry Pi
# 5/CM5): every image builds for the platform of the host. Loads the kernel
# modules like the integration tests (scripts/load-modules.sh). Numbers are
# comparable only between runs on the same otherwise idle box: compare two
# refs right after each other, e.g.
#   scripts/bench.sh --ref 358b5a2 && scripts/bench.sh
#
#   ROUNDS=3      rounds (the median of these)
#   DURATION=10   seconds per iperf3 run (plus 1 s omitted for TCP)
#   CONNS=1000    connections per short-connection run
#   BPF_STATS=0   no round with BPF statistics
#   KEEP=1        keep the containers afterwards
#   PROJECT       compose project (default wanderlan-bench)
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
BENCH_DIR=$ROOT/tests/bench
ROUNDS=${ROUNDS:-3}
DURATION=${DURATION:-10}
CONNS=${CONNS:-1000}
BPF_STATS=${BPF_STATS:-1}
PROJECT=${PROJECT:-wanderlan-bench}
PAUSE=2

ref=""
build_args=()
while [ $# -gt 0 ]; do
  case "$1" in
    --ref) ref=${2:?--ref needs a git ref}; shift 2 ;;
    --ref=*) ref=${1#--ref=}; shift ;;
    --) shift; build_args=("$@"); break ;;
    -h | --help) sed -n '2,/^set /{/^#/s/^# \{0,1\}//p}' "$0"; exit 0 ;;
    *) echo "unknown argument: $1 (see --help)" >&2; exit 2 ;;
  esac
done

log() { printf '\033[1;34m==>\033[0m %s\n' "$*" >&2; }

# The version of a commit, like scripts/version.sh for HEAD.
ref_version() {
  local commit=$1 base since count major minor patch
  base=$(git show "$commit:Cargo.toml" | sed -n 's/^version = "\(.*\)"/\1/p' | head -n 1)
  since=$(git log -1 --format=%H -G '^version = ' "$commit" -- Cargo.toml)
  if [ -z "$since" ]; then
    echo "$base"
    return
  fi
  count=$(git rev-list --count "$since..$commit")
  IFS=. read -r major minor patch <<<"$base"
  echo "$major.$minor.$((patch + count))"
}

if [ -n "$ref" ]; then
  commit=$(git rev-parse --verify --quiet "$ref^{commit}") || { echo "unknown ref: $ref" >&2; exit 2; }
  name=${ref//[^A-Za-z0-9_.-]/-}
  version=$(ref_version "$commit")
  label=$(git rev-parse --short=7 "$commit")
else
  name=worktree
  version=$(scripts/version.sh)
  label=$(scripts/version.sh --commit)
fi
export BENCH_IMAGE="wanderlan-bench:$name" BENCH_TOOLS_IMAGE=wanderlan-bench-tools
OUT=$ROOT/target/bench/$name.md
RAW=$ROOT/target/bench/$name
rm -rf "$RAW"
mkdir -p "$RAW"
DATA=$RAW/data.tsv       # round, metric, unit, value
BPF_TESTS=$RAW/bpf-tests.tsv
BPF_PROGS=$RAW/bpf-programs.tsv
: >"$DATA"

# ---- images --------------------------------------------------------------

scripts/load-modules.sh >&2 || log "Could not load the kernel modules; going on with those loaded"
log "Building $BENCH_IMAGE (wanderlan $version, $label)"
build=(docker build -f docker/Dockerfile --target testnode -t "$BENCH_IMAGE"
  --build-arg WANDERLAN_VERSION="$version" --build-arg WANDERLAN_COMMIT="$label" "${build_args[@]}")
if [ -n "$ref" ]; then
  git archive --format=tar "$commit" | "${build[@]}" -
else
  "${build[@]}" .
fi
log "Building $BENCH_TOOLS_IMAGE"
docker build -q -t "$BENCH_TOOLS_IMAGE" "$BENCH_DIR" >/dev/null

# ---- topology ------------------------------------------------------------

COMPOSE=(docker compose -p "$PROJECT" -f "$BENCH_DIR/compose.yml")

# x <service> <command>: runs a shell command in a container (never reads
# the stdin of the script).
x() {
  local svc=$1
  shift
  "${COMPOSE[@]}" exec -T "$svc" bash -c "$*" </dev/null
}

# put <service> <path>: writes stdin to a file in a container.
put() { "${COMPOSE[@]}" exec -T "$1" sh -c "mkdir -p \"\$(dirname '$2')\" && cat > '$2'"; }

# jq from the tools image where the host has none.
command -v jq >/dev/null || jq() { docker exec -i "$JQ_CONTAINER" jq "$@"; }

STATS_OLD=""
cleanup() {
  if [ -n "$STATS_OLD" ]; then
    docker run --rm --privileged --network none "$BENCH_TOOLS_IMAGE" \
      sh -c "echo $STATS_OLD > /proc/sys/kernel/bpf_stats_enabled" || true
  fi
  if [ "${KEEP:-0}" != 1 ]; then
    "${COMPOSE[@]}" down -v --remove-orphans -t 2 >/dev/null 2>&1 || true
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
    echo "----- $s: wanderland.log -----" >&2
    x "$s" "tail -n 60 /var/log/wanderland.log; wanderlan status 2>&1 | head -n 40" >&2 || true
  done
  exit 1
}

log "Starting the topology ($PROJECT)"
"${COMPOSE[@]}" down -v --remove-orphans -t 2 >/dev/null 2>&1 || true
"${COMPOSE[@]}" up -d --pull never >&2
JQ_CONTAINER=$("${COMPOSE[@]}" ps -q t-site1)
for svc in router site1 c-site1 site2 c-site2; do
  wait_until 30 "$svc ready" x "$svc" "test -f /run/node-ready" || give_up
done

# The sites as in tests/integration (lib.sh: network_toml, configure).
network='[network]
revision = 1
vlans = "20"

[[site]]
name = "site1"
address = "10.152.1.10"

[[site]]
name = "site2"
address = "10.152.2.10"
'
for s in site1 site2; do
  printf '%s' "$network" | put "$s" /etc/wanderlan/network.toml
  printf 'self = "%s"\ntrunk = "trunk0"\n' "$s" | put "$s" /etc/wanderlan/local.toml
  x "$s" "wl-daemon start"
done

# ready <site>: every peer confirmed, its tunnel up and the MSS clamped
# (after the first path MTU measurement).
ready() {
  local st
  st=$(x "$1" "wanderlan status --json") || return 1
  [ "$(jq -r '[.peers[] | .identity_state == "confirmed" and .port_state == "up" and .mss != null]
    | length > 0 and all' <<<"$st")" = true ]
}
for s in site1 site2; do
  wait_until 180 "$s: peer confirmed, tunnel up, MSS clamped" ready "$s" || give_up
done

for c in 1 2; do
  x "c-site$c" "ip link add link trunk0 name trunk0.20 type vlan id 20 &&
    ip addr add 10.20.0.$c/24 dev trunk0.20 && ip -6 addr add fd20::$c/64 dev trunk0.20 nodad &&
    ip link set trunk0.20 up"
done
wait_until 30 "c-site1 reaches c-site2 in VLAN 20 (IPv4)" x c-site1 "ping -c 2 -i 0.2 -W 1 10.20.0.2" || give_up
wait_until 30 "c-site1 reaches c-site2 in VLAN 20 (IPv6)" x c-site1 "ping -6 -c 2 -i 0.2 -W 1 fd20::2" || give_up

# Lines of the daemon log that describe system changes (as
# tests/integration/lib.sh).
CHANGE_RE='Creating|Adding VLANs|Removing VLANs|Deleting|Attaching|Bringing|Isolating|Removing isolation|Setting|clsact|On [a-z0-9.]+: '
changes() {
  local s c n=0
  for s in site1 site2; do
    c=$(x "$s" "grep -cE '$CHANGE_RE' /var/log/wanderland.log" || true)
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
log "Waiting until the daemons change nothing any more"
settle || { echo "the daemons keep changing the system" >&2; give_up; }
log "Settled"
tunnel=$(x site1 "tun site2")
changes_before=$(changes)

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
ATTACHED=$(bpf_attached)
BPF_IDS=$(jq -c 'map(.id)' <<<"$ATTACHED")
progs=$(bpf_progs)
jq -r --argjson p "$progs" '.[] | .id as $i | "\(.at): \(.filter) (\([$p[] | select(.id == $i) | .name][0] // "?"))"' \
  <<<"$ATTACHED" >"$RAW/datapath.txt"
for s in site1 site2; do
  echo "$s nftables: $(x "$s" "nft list tables 2>/dev/null | sed 's/^table //' | paste -sd, -")" >>"$RAW/datapath.txt"
done

# ---- measurements ----------------------------------------------------------

ROUND=0
STATS_ROUND=0
FAILED=()

# record <metric> <unit> <value>: one value of this round.
record() { printf '%s\t%s\t%s\t%s\n' "$ROUND" "$1" "$2" "$3" >>"$DATA"; }

# iperf <file> <iperf3 client arguments...>: one run against a fresh server
# on c-site2, the JSON in <file>.
iperf() {
  local file=$1 _
  shift
  for _ in 1 2 3; do
    x t-c2 "pkill -x iperf3; iperf3 -s -1 -D" >/dev/null 2>&1 || true
    sleep 0.5
    if x t-c1 "iperf3 $* -J" >"$file" 2>"$file.err" && jq -e .end.sum_received "$file" >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  FAILED+=("round $ROUND: iperf3 $*: $(jq -r '.error // empty' "$file" 2>/dev/null || head -c 200 "$file.err")")
  return 1
}

tcp() { # tcp <metric> <iperf3 arguments...>
  local metric=$1 file="$RAW/tcp-$ROUND-$((++RUN)).json"
  shift
  if iperf "$file" "$@" -t "$DURATION" -O 1; then
    record "$metric" Gbit/s "$(jq '.end.sum_received.bits_per_second / 1e9' "$file")"
    record "$metric: retransmits" segments "$(jq '.end.sum_sent.retransmits // 0' "$file")"
  else
    record "$metric" Gbit/s fail
  fi
}

udp() { # udp <metric> <datagram size> <unit: Mbit/s|kpps>
  local metric=$1 size=$2 unit=$3 file="$RAW/udp-$ROUND-$((++RUN)).json"
  if iperf "$file" -c 10.20.0.2 -u -b 0 -l "$size" -t "$DURATION"; then
    if [ "$unit" = kpps ]; then
      record "$metric: received" kpps \
        "$(jq '.end.sum_received | (.packets - .lost_packets) / .seconds / 1000' "$file")"
    else
      record "$metric: received" Mbit/s "$(jq '.end.sum_received.bits_per_second / 1e6' "$file")"
    fi
    record "$metric: lost" % "$(jq '.end.sum_received.lost_percent' "$file")"
  else
    record "$metric: received" "$unit" fail
  fi
}

conns() { # conns <metric> <address>
  local out us failed
  if out=$(x t-c1 "conn.pl connect $2 5202 $CONNS") && read -r us failed <<<"$out"; then
    record "$1" µs/conn "$us"
    [ "$failed" = 0 ] || FAILED+=("round $ROUND: $1: $failed of $CONNS connections failed")
  else
    record "$1" µs/conn fail
    FAILED+=("round $ROUND: $1: $out")
  fi
}

speedtest() {
  local file="$RAW/speedtest-$ROUND.json" what dir bps sent arrived error
  if ! x site1 "wanderlan speedtest site2 --json" >"$file" 2>&1 || ! jq -e .runs "$file" >/dev/null 2>&1; then
    record "speedtest" Mbit/s fail
    FAILED+=("round $ROUND: speedtest: $(head -c 300 "$file")")
    return
  fi
  # "-": none (an empty field would vanish between the tabs).
  while IFS=$'\t' read -r what dir bps sent arrived error; do
    if [ "$error" != - ]; then
      record "speedtest $what $dir" Mbit/s fail
      FAILED+=("round $ROUND: speedtest $what $dir: $error")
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

# TCP -P 1 with `wanderlan perf` on site2 in the middle of it.
tcp_perf() {
  local file="$RAW/perf-$ROUND.json" seconds=$((DURATION / 2)) pid busy all
  ((seconds > 0)) || seconds=1
  (sleep 2 && x site2 "wanderlan perf --seconds $seconds --json" >"$file" 2>&1) &
  pid=$!
  tcp "TCP IPv4 -P 1" -c 10.20.0.2
  wait "$pid" || true
  read -r busy all < <(jq -r '[.findings[].text
    | capture("(busiest core [0-9]+ at |Core [0-9]+ spends )(?<busy>[0-9]+) %.*?(?<all>[0-9]+) %")][0]
    | "\(.busy // "fail") \(.all // "fail")"' "$file" 2>/dev/null || echo "fail fail")
  record "perf on site2 during TCP -P 1: busiest core" "% net" "${busy:-fail}"
  record "perf on site2 during TCP -P 1: all cores" "% net" "${all:-fail}"
}

# step <name> <command...>: one measurement; in the statistics round also
# the run time of the attached wl_ programs meanwhile.
step() {
  local name=$1 before after
  shift
  log "round $ROUND: $name"
  if [ "$STATS_ROUND" = 1 ]; then
    before=$(bpf_progs)
    "$@" || FAILED+=("round $ROUND: $name failed")
    after=$(bpf_progs)
    jq -rn --argjson a "$before" --argjson b "$after" --argjson ids "$BPF_IDS" --arg name "$name" '
      [$b[] | . as $p | select(any($ids[]; . == $p.id))
        | ([$a[] | select(.id == $p.id)][0] // {runs: 0, ns: 0}) as $o
        | {runs: ($p.runs - $o.runs), ns: ($p.ns - $o.ns)}]
      | [$name, (map(.runs) | add // 0), (map(.ns) | add // 0)] | @tsv' >>"$BPF_TESTS"
  else
    "$@" || FAILED+=("round $ROUND: $name failed")
  fi
  sleep "$PAUSE"
}

round() {
  RUN=0
  step "TCP IPv4 -P 1 (and perf)" tcp_perf
  step "TCP IPv4 -P 4" tcp "TCP IPv4 -P 4" -c 10.20.0.2 -P 4
  step "TCP IPv4 -R" tcp "TCP IPv4 -R" -c 10.20.0.2 -R
  step "TCP IPv6 -P 1" tcp "TCP IPv6 -P 1" -c fd20::2
  step "UDP 1400 B -b 0" udp "UDP 1400 B -b 0" 1400 Mbit/s
  step "UDP 64 B -b 0" udp "UDP 64 B -b 0" 64 kpps
  step "$CONNS TCP connections IPv4" conns "$CONNS TCP connections IPv4" 10.20.0.2
  step "$CONNS TCP connections IPv6" conns "$CONNS TCP connections IPv6" fd20::2
  step "speedtest site1 → site2" speedtest
}

"${COMPOSE[@]}" exec -d -T t-c2 conn.pl serve 5202
log "Warming up (not counted)"
iperf "$RAW/warmup.json" -c 10.20.0.2 -t 3 || true
x t-c1 "conn.pl connect 10.20.0.2 5202 100" >/dev/null || true
load_before=$(cut -d' ' -f1-3 /proc/loadavg)
started=$SECONDS
for ((ROUND = 1; ROUND <= ROUNDS; ROUND++)); do
  round
done
measured=$((SECONDS - started))

# One more round with BPF statistics, if there is something to measure and
# the sysctl can be set.
STATS_NOTE=""
if [ "$BPF_STATS" != 1 ]; then
  STATS_NOTE="Not measured (BPF_STATS=0)."
elif [ "$BPF_IDS" = "[]" ]; then
  STATS_NOTE="No BPF program is attached in the sites: nothing to measure."
elif ! STATS_OLD=$(docker run --rm --privileged --network none "$BENCH_TOOLS_IMAGE" \
  sh -c 'cat /proc/sys/kernel/bpf_stats_enabled && echo 1 > /proc/sys/kernel/bpf_stats_enabled'); then
  STATS_OLD=""
  STATS_NOTE="Not measured: kernel.bpf_stats_enabled cannot be set here."
else
  log "One more round with kernel.bpf_stats_enabled=1 (it was $STATS_OLD)"
  DATA=$RAW/data-stats-round.tsv
  STATS_ROUND=1
  ROUND=stats
  progs_before=$(bpf_progs)
  round
  progs_after=$(bpf_progs)
  jq -rn --argjson a "$progs_before" --argjson b "$progs_after" --argjson at "$ATTACHED" '
    $at[] | . as $t | ([$b[] | select(.id == $t.id)][0]) as $p | select($p != null)
    | ([$a[] | select(.id == $t.id)][0] // {runs: 0, ns: 0}) as $o
    | [$t.at, $t.filter, $p.name, ($p.runs - $o.runs), ($p.ns - $o.ns)] | @tsv' >"$BPF_PROGS"
  docker run --rm --privileged --network none "$BENCH_TOOLS_IMAGE" \
    sh -c "echo $STATS_OLD > /proc/sys/kernel/bpf_stats_enabled"
  STATS_OLD=""
  DATA=$RAW/data.tsv
fi

load_after=$(cut -d' ' -f1-3 /proc/loadavg)
changes_during=$(($(changes) - changes_before))
tunnel_after=$(x site1 "tun site2")
perf_text=$(jq -r '.findings[] | "- \(.level): \(.text)"' "$RAW/perf-$ROUNDS.json" 2>/dev/null || echo "- (no result)")
wl_version=$(x site1 "wanderland --version" | head -n 1)
iperf_version=$(x t-c1 "iperf3 --version" | head -n 1 | cut -d' ' -f1-2)

# ---- report ----------------------------------------------------------------

cpu=$(LC_ALL=C lscpu 2>/dev/null | sed -n 's/^Model name: *//p' | head -n 1 || true)
[ -n "$cpu" ] || cpu=$(sed -n 's/^model name\s*: //p' /proc/cpuinfo | head -n 1)
board=$(sed -n 's/^Model\s*: //p' /proc/cpuinfo | head -n 1)
[ -z "$board" ] || cpu="$cpu ($board)"
governor=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo unknown)

# The table: one row per metric (in the order measured), its runs, the
# median and the spread.
table() {
  LC_ALL=C awk -F'\t' -v rounds="$ROUNDS" '
    function fmt(v, u) {
      if (u == "Gbit/s") return sprintf("%.2f", v)
      if (u == "Mbit/s") return sprintf(v < 100 ? "%.1f" : "%.0f", v)
      if (u == "µs/conn") return sprintf("%.1f", v)
      if (u == "%") return sprintf("%.2f", v)
      return sprintf("%.0f", v)
    }
    { if (!($2 in unit)) { order[++n] = $2; unit[$2] = $3 } val[$2, $1] = $4 }
    END {
      head = "| Measurement | Unit"; line = "|---|---"
      for (r = 1; r <= rounds; r++) { head = head " | Run " r; line = line "|---:" }
      print head " | Median | Spread |"; print line "|---:|---:|"
      for (i = 1; i <= n; i++) {
        m = order[i]; u = unit[m]; k = 0; row = "| " m " | " u
        for (r = 1; r <= rounds; r++) {
          v = ((m, r) in val) ? val[m, r] : ""
          if (v ~ /^-?[0-9.]+([eE][-+]?[0-9]+)?$/) {
            x = v + 0; row = row " | " fmt(x, u)
            for (j = k; j > 0 && a[j] > x; j--) a[j + 1] = a[j]
            a[j + 1] = x; k++
          } else row = row " | " (v == "" ? "–" : v)
        }
        med = k == 0 ? "" : (k % 2 ? a[(k + 1) / 2] : (a[k / 2] + a[k / 2 + 1]) / 2)
        spread = (k > 1 && med != 0) ? sprintf("%.1f %%", (a[k] - a[1]) / med * 100) : "–"
        print row " | " (k ? "**" fmt(med, u) "**" : "–") " | " spread " |"
      }
    }' "$DATA"
}

{
  if [ -n "$ref" ]; then
    echo "# Benchmark of $ref ($label, wanderlan $version)"
  else
    echo "# Benchmark of the working tree ($label, wanderlan $version)"
  fi
  echo
  echo "- Date: $(date -u '+%Y-%m-%d %H:%M UTC'); \`$wl_version\`"
  echo "- Host: kernel $(uname -r) ($(uname -m)); CPU $cpu, $(nproc --all) cores; governor $governor; Docker $(docker version --format '{{.Server.Version}}' 2>/dev/null)"
  echo "- Load average (1, 5, 15 min) before $load_before, after $load_after"
  echo "- $ROUNDS rounds in ${measured} s; iperf3 ($iperf_version) ${DURATION} s per run (TCP: 1 s more, omitted), between the clients in VLAN 20 (trunk → bridge → VXLAN → bridge → trunk); $CONNS connections per run (tests/bench/conn.pl)"
  if [ "$changes_during" = 0 ] && [ "$tunnel" = "$tunnel_after" ]; then
    echo "- The daemons changed nothing while measuring (tunnel $tunnel)."
  else
    echo "- **The daemons changed the system $changes_during times while measuring** (tunnel $tunnel, after $tunnel_after)."
  fi
  echo
  table
  echo
  echo "Spread: (max − min) / median over the runs."
  if [ ${#FAILED[@]} -gt 0 ]; then
    echo
    echo "### Failures"
    echo
    printf -- '- %s\n' "${FAILED[@]}"
  fi
  echo
  echo "### BPF programs (one more round with kernel.bpf_stats_enabled=1)"
  echo
  if [ -n "$STATS_NOTE" ]; then
    echo "$STATS_NOTE"
  else
    echo "All wl_ programs attached in the sites together, per measurement:"
    echo
    echo "| Measurement | Program runs | Time in BPF | ns per run |"
    echo "|---|---:|---:|---:|"
    LC_ALL=C awk -F'\t' '{ printf "| %s | %d | %.1f ms | %s |\n", $1, $2, $3 / 1e6, $2 ? sprintf("%.1f", $3 / $2) : "–" }' "$BPF_TESTS"
    echo
    echo "Per program over the whole round:"
    echo
    echo "| Attached at | Filter | Program | Runs | ns per run |"
    echo "|---|---|---|---:|---:|"
    LC_ALL=C awk -F'\t' '{ printf "| %s | %s | %s | %d | %s |\n", $1, $2, $3, $4, $4 ? sprintf("%.1f", $5 / $4) : "–" }' "$BPF_PROGS"
  fi
  echo
  echo "### wanderlan perf on site2 (round $ROUNDS, during TCP IPv4 -P 1)"
  echo
  echo "$perf_text"
  echo
  echo "### Datapath as measured"
  echo
  echo '```'
  if [ "$BPF_IDS" = "[]" ]; then
    echo "no BPF programs on the interfaces of the sites"
  fi
  cat "$RAW/datapath.txt"
  echo '```'
} >"$OUT"

echo
cat "$OUT"
log "Report: $OUT"
