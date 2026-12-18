#!/usr/bin/env bash
# Measures what the bundling between the WireGuard devices
# (docs/how-it-works.md, "The rest in the next packet") brings, in the
# topology of scripts/bench.sh (tests/bench/compose.yml, a project of its
# own): site1 and site2, an encrypted tunnel with its lanes, a device behind
# each in VLAN 20, tunnel packets split between the boxes (fragments of
# WireGuard's packets are dropped in the router, as on lines that lose
# them).
#
# Per setting (`on`: as the boxes start; `nohold`: WANDERLAN_BUNDLE_HOLD=0 at
# both, no rest waits; `off`: WANDERLAN_BUNDLE=0 at both, today's split):
#   - the bytes and packets site1 sends on its uplink per datagram, and the
#     run time of the BPF programs per datagram (kernel.bpf_stats_enabled,
#     set back afterwards) with the CPU of the box (/proc/stat);
#   - the goodput at a line of --rate Mbit/s (tbf in the router), over it;
#   - with loss and reordering (netem in the router): the datagrams lost;
#   - both directions at once;
#   - full frames offered from below the line's rate to far above it, the
#     line with a queue counted in bytes and one counted in packets (only
#     with --parts sweep);
#   - the round trips of small packets beside such a stream, and of full
#     frames one at a time (no stream).
#
# Usage: scripts/bundle-lab.sh [--rate R] [--mbit M] [--secs S]
#          [--sizes "S ..."] [--modes "on off"] [--parts "P ..."] [--name N]
#   --rate R    Mbit/s of the line from site1 to site2 (default 100)
#   --mbit M    Mbit/s offered for the bytes per datagram (default 80)
#   --secs S    seconds per run (default 5)
#   --sizes S   UDP payloads in bytes (default "1472 1400 1300")
#   --modes M   the settings (default "on off")
#   --parts P   of "cost line loss both ping" (the default) and "sweep"
#   --offers O  percent of the line offered in the sweep (default "80 85 90
#               95 100 110 130 150")
#   --shape R   a shaper on the tunnels of both boxes (`shape`, e.g. 95mbit)
#   --name N    the report: target/bench/N.md (default bundle-lab)
#
#   KEEP=1        keep the containers afterwards
#   IMAGE=...     a testnode image to measure instead of the working tree
#   PROJECT, UL, TR  another project and other subnets (10.161 and 10.241)
#   DAEMON_ENV=...   more environment for both daemons
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C

RATE=100 MBIT=80 SECS=5 SIZES="1472 1400 1300" MODES="on off" PARTS="cost line loss both ping"
OFFERS="80 85 90 95 100 110 130 150" SHAPE=""
name=bundle-lab
while [ $# -gt 0 ]; do
  case "$1" in
    --rate) RATE=${2:?}; shift 2 ;;
    --mbit) MBIT=${2:?}; shift 2 ;;
    --secs) SECS=${2:?}; shift 2 ;;
    --sizes) SIZES=${2:?}; shift 2 ;;
    --modes) MODES=${2:?}; shift 2 ;;
    --parts) PARTS=${2:?}; shift 2 ;;
    --offers) OFFERS=${2:?}; shift 2 ;;
    --shape) SHAPE=${2:?}; shift 2 ;;
    --name) name=${2:?}; shift 2 ;;
    -h | --help) sed -n '2,/^set /{/^#/s/^# \{0,1\}//p}' "$0"; exit 0 ;;
    *) echo "unknown argument: $1 (see --help)" >&2; exit 2 ;;
  esac
done
part() { [[ " $PARTS " == *" $1 "* ]]; }

BENCH_DIR=tests/bench
PROJECT=${PROJECT:-wanderlan-bundle-lab}
UL=${UL:-10.161} TR=${TR:-10.241}
export BENCH_TOOLS_IMAGE=wanderlan-bench-tools
RAW=target/bench/$name
OUT=target/bench/$name.md
rm -rf "$RAW"
mkdir -p "$RAW"
log() { printf '\033[1;34m==>\033[0m %s\n' "$*" | tee -a "$RAW/log.txt" >&2; }

scripts/load-modules.sh >&2 || log "Could not load the kernel modules; going on with those loaded"
if [ -z "${IMAGE:-}" ]; then
  IMAGE=wanderlan-bench:bundle-lab
  log "Building $IMAGE (the working tree)"
  docker build -q -f docker/Dockerfile --target testnode -t "$IMAGE" \
    --build-arg WANDERLAN_VERSION="$(scripts/version.sh)" \
    --build-arg WANDERLAN_COMMIT="$(scripts/version.sh --commit)" . >/dev/null
fi
docker build -q -t "$BENCH_TOOLS_IMAGE" "$BENCH_DIR" >/dev/null

# (/proc/sys writable, as for the service: the split between the boxes needs
# the limits of the reassembly.)
cat >"$RAW/override.yml" <<'EOF'
services:
  site1: { security_opt: [seccomp=unconfined, apparmor=unconfined, systempaths=unconfined] }
  site2: { security_opt: [seccomp=unconfined, apparmor=unconfined, systempaths=unconfined] }
EOF
dc() {
  BENCH_IMAGE=$IMAGE BENCH_UL=$UL BENCH_TR=$TR \
    docker compose -p "$PROJECT" -f "$BENCH_DIR/compose.yml" -f "$RAW/override.yml" "$@"
}
x() { local svc=$1; shift; dc exec -T "$svc" bash -c "$*" </dev/null; }
xp() { local svc=$1; shift; dc exec --privileged -T "$svc" bash -c "$*" </dev/null; }
put() { dc exec -T "$1" sh -c "mkdir -p \"\$(dirname '$2')\" && cat > '$2'"; }
stats_before=""
cleanup() {
  local s
  [ -z "$stats_before" ] || xp t-site1 "sysctl -qw kernel.bpf_stats_enabled=$stats_before" || true
  for s in site1 site2; do
    x "$s" "cat /var/log/wanderland.log" >"$RAW/$s.log" 2>/dev/null || true
  done
  [ "${KEEP:-0}" = 1 ] || dc down -v --remove-orphans -t 2 >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM
wait_until() {
  local timeout=$1 what=$2 start=$SECONDS
  shift 2
  until "$@" >/dev/null 2>&1; do
    if ((SECONDS - start >= timeout)); then
      echo "timed out after ${timeout} s waiting for: $what" >&2
      for s in site1 site2; do
        echo "----- $s -----" >&2
        x "$s" "tail -n 40 /var/log/wanderland.log; wanderlan status 2>&1 | head -n 40" >&2 || true
      done
      exit 1
    fi
    sleep 0.5
  done
  log "$what ($((SECONDS - start)) s)"
}
status() { x "$1" "wanderlan status --json"; }
ready() {
  [ "$(status "$1" | jq -r '[.peers[] | .identity_state == "confirmed" and .port_state == "up"
    and .mss != null and (if $e == 1 then .encrypted == true and .wireguard.handshake_secs != null
    else true end)] | length > 0 and all' --argjson e "${2:-0}")" = true ]
}
# splits <site> <bundled>: its tunnel splits between the boxes, bundled or
# not, and the table of the compression has entries to give
splits() {
  [ "$(status "$1" | jq -r '.peers[0] | "\(.split_between) \(.bundled) \(.wireguard.compress.sends)"')" = "true $2 true" ]
}

log "Starting the topology $PROJECT ($IMAGE)"
dc down -v --remove-orphans -t 2 >/dev/null 2>&1 || true
dc up -d --pull never >&2
for svc in router site1 c-site1 site2 c-site2; do
  wait_until 30 "$svc ready" x "$svc" "test -f /run/node-ready"
done
network="[network]
revision = 1
vlans = \"20\"

[[site]]
name = \"site1\"
address = \"$UL.1.10\"

[[site]]
name = \"site2\"
address = \"$UL.2.10\"
"
for s in site1 site2; do
  printf '%s' "$network" | put "$s" /etc/wanderlan/network.toml
  printf 'self = "%s"\ntrunk = "trunk0"\nfragments = "inside"\n%s' "$s" "${SHAPE:+shape = \"$SHAPE\"
}" | put "$s" /etc/wanderlan/local.toml
done
for s in site1 site2; do xp "$s" "${DAEMON_ENV:-} wl-daemon start"; done
for s in site1 site2; do
  wait_until 180 "$s: peer confirmed, tunnel up" ready "$s"
done
x site1 "wanderlan encrypt site1 site2 on --confirm" >&2
for s in site1 site2; do
  wait_until 120 "$s: tunnel encrypted, WireGuard handshake" ready "$s" 1
done
for c in 1 2; do
  x "c-site$c" "ip link add link trunk0 name trunk0.20 type vlan id 20 &&
    ip addr add 10.20.0.$c/24 dev trunk0.20 && ip link set trunk0.20 up"
done
wait_until 30 "c-site1 reaches c-site2 in VLAN 20" x c-site1 "ping -c 2 -i 0.2 -W 1 10.20.0.2"
UPLINK=$(x site1 "ip -o -4 addr show | awk '\$4 ~ /^$UL\\.1\\.10\\// { print \$2; exit }'")
TO2=$(x router "ip -o -4 addr show | awk '\$4 ~ /^$UL\\.2\\./ { print \$2; exit }'")
TO1=$(x router "ip -o -4 addr show | awk '\$4 ~ /^$UL\\.1\\./ { print \$2; exit }'")
[ -n "$UPLINK" ] && [ -n "$TO2" ] && [ -n "$TO1" ] || { echo "no uplink of site1 or interface of the router found" >&2; exit 1; }
stats_before=$(x t-site1 "cat /proc/sys/kernel/bpf_stats_enabled")
xp t-site1 "sysctl -qw kernel.bpf_stats_enabled=1"

# bpf_ns <tool container> <egress|ingress>: the ns the programs on the
# box's WireGuard devices ran in that direction so far, summed
bpf_ns() {
  local ids
  ids=$(x "$1" "bpftool net show -j" | jq -c --arg dir "$2" '[.[].tc[]?
    | select((.devname | startswith("wlg")) and (.kind | endswith($dir))) | .prog_id // .id] | unique')
  x "$1" "bpftool prog show -j" | jq -r --argjson ids "$ids" '[.[] | select(.id as $i | $ids | index($i))
    | .run_time_ns // 0] | add // 0'
}
uplink() { x site1 "cat /sys/class/net/$UPLINK/statistics/tx_bytes /sys/class/net/$UPLINK/statistics/tx_packets | tr '\n' ' '"; }
# The CPU time of the computer outside idle and iowait (ticks of 10 ms)
busy() { awk '/^cpu / { print $2 + $3 + $4 + $7 + $8; exit }' /proc/stat; }
# line <tc arguments>: what the router does towards site2 (none: nothing)
line() {
  x t-router "tc qdisc del dev $TO2 root 2>/dev/null || true"
  [ $# -eq 0 ] || x t-router "tc qdisc add dev $TO2 $*"
}
# iperf <payload> <bit/s> <seconds>: "<sent> <arrived>", what arrived
# counted by site2's device (a few of iperf3's control connection too)
iperf() {
  local before after sent
  x t-c2 "(timeout 60 iperf3 -s -1 -p 5301 >/dev/null 2>&1 &)
    for i in \$(seq 50); do ss -Hltn 'sport = :5301' | grep -q . && break; sleep 0.1; done"
  before=$(x c-site2 "cat /sys/class/net/trunk0.20/statistics/rx_packets")
  sent=$(x t-c1 "timeout 60 iperf3 -u -c 10.20.0.2 -p 5301 -l $1 -b $2 -t $3 -J 2>/dev/null" |
    jq -r '.end.sum.packets // .end.sum_sent.packets // "?"')
  sleep 0.5
  after=$(x c-site2 "cat /sys/class/net/trunk0.20/statistics/rx_packets")
  echo "$sent $((after - before))"
}
bundling() { status "$1" | jq -c '.peers[0].wireguard.bundle'; }
{
  echo "# The bundling between the WireGuard devices"
  echo
  echo "Image: $IMAGE; kernel $(uname -r)${DAEMON_ENV:+; $DAEMON_ENV}; $SECS s per run."
  echo
} >"$OUT"
for mode in $MODES; do
  case "$mode" in
    on) env="" want=true ;;
    nohold) env="WANDERLAN_BUNDLE_HOLD=0" want=true ;;
    off) env="WANDERLAN_BUNDLE=0" want=false ;;
    *) echo "unknown setting: $mode" >&2; exit 2 ;;
  esac
  line
  # (A start after the first since the boot gives the table's indexes
  # after 2 s here, not 150.)
  for s in site1 site2; do
    xp "$s" "$env WANDERLAN_COMPRESS_TABLE_HOLD=2 ${DAEMON_ENV:-} wl-daemon restart"
  done
  for s in site1 site2; do
    wait_until 120 "$mode: $s: tunnel up, encrypted" ready "$s" 1
    wait_until 60 "$mode: $s: split between the boxes, bundled: $want" splits "$s" "$want"
  done
  wait_until 30 "$mode: c-site1 reaches c-site2" x c-site1 "ping -c 2 -i 0.2 -W 1 10.20.0.2"
  echo "## $mode" >>"$OUT"
  if part cost; then
    printf '\n| Payload | Sent | Arrived | Packets per datagram | Bytes on the path (IP) per datagram | Data share | BPF out ns | BPF in ns | CPU µs of the computer |\n|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n' >>"$OUT"
    for size in $SIZES; do
      read -r b0 p0 <<<"$(uplink)"
      o0=$(bpf_ns t-site1 egress) i0=$(bpf_ns t-site2 ingress) c0=$(busy)
      read -r sent got <<<"$(iperf "$size" "${MBIT}M" "$SECS")"
      c1=$(busy) o1=$(bpf_ns t-site1 egress) i1=$(bpf_ns t-site2 ingress)
      read -r b1 p1 <<<"$(uplink)"
      awk -v size="$size" -v b=$((b1 - b0)) -v p=$((p1 - p0)) -v sent="$sent" -v got="$got" \
        -v ot=$((o1 - o0)) -v it=$((i1 - i0)) -v c=$((c1 - c0)) 'BEGIN {
          ip = (b - 14 * p) / sent
          printf "| %d | %d | %d | %.3f | %.1f | %.1f %% | %.0f | %.0f | %.1f |\n", size, sent, got,
            p / sent, ip, 100 * size / ip, ot / sent, it / sent, c * 10000 / sent }' >>"$OUT"
      log "$mode, $size bytes: $(tail -n 1 "$OUT")"
    done
  fi
  if part line; then
    printf '\n| Payload | Offered | At %s Mbit/s: datagrams/s | Goodput Mbit/s |\n|---:|---:|---:|---:|\n' "$RATE" >>"$OUT"
    line root tbf rate "${RATE}mbit" burst 64kb latency 30ms
    for size in $SIZES; do
      read -r sent got <<<"$(iperf "$size" "$((RATE * 13 / 10))M" "$SECS")"
      awk -v size="$size" -v got="$got" -v sent="$sent" -v s="$SECS" \
        'BEGIN { printf "| %d | %d | %.0f | %.2f |\n", size, sent, got / s, got / s * size * 8 / 1e6 }' >>"$OUT"
      log "$mode, at the line, $size bytes: $(tail -n 1 "$OUT")"
    done
    line
  fi
  if part sweep; then
    for queue in bytes packets; do
      printf '\n| Offered (%% of %s Mbit/s, data), queue in %s | Sent | Arrived | Lost | Goodput Mbit/s |\n|---:|---:|---:|---:|---:|\n' "$RATE" "$queue" >>"$OUT"
      if [ "$queue" = bytes ]; then
        line root tbf rate "${RATE}mbit" burst 64kb latency 30ms
      else
        line root handle 1: tbf rate "${RATE}mbit" burst 64kb limit 100mb
        x t-router "tc qdisc add dev $TO2 parent 1:1 handle 10: pfifo limit 250"
      fi
      for offer in $OFFERS; do
        read -r sent got <<<"$(iperf 1472 "$((RATE * offer * 10))K" "$SECS")"
        awk -v offer="$offer" -v got="$got" -v sent="$sent" -v s="$SECS" 'BEGIN {
          printf "| %d | %d | %d | %.1f %% | %.2f |\n", offer, sent, got, 100 * (sent - got) / sent,
            got / s * 1472 * 8 / 1e6 }' >>"$OUT"
        log "$mode, queue in $queue: $(tail -n 1 "$OUT")"
      done
      line
    done
  fi
  if part loss; then
    printf '\n| The router | Sent | Arrived | Lost |\n|---|---:|---:|---:|\n' >>"$OUT"
    while read -r what; do
      line root netem limit 20000 "$what"
      read -r sent got <<<"$(iperf 1472 "${MBIT}M" "$SECS")"
      awk -v what="$what" -v got="$got" -v sent="$sent" \
        'BEGIN { printf "| %s | %d | %d | %.2f %% |\n", what, sent, got, 100 * (sent - got) / sent }' >>"$OUT"
      log "$mode: $(tail -n 1 "$OUT")"
    done <<'EOF'
loss 1%
loss 5%
delay 2ms reorder 5% 25%
EOF
    line
  fi
  if part both; then
    x t-c1 "(timeout 60 iperf3 -s -1 -p 5302 >/tmp/back.json 2>/dev/null -J &)
      for i in \$(seq 50); do ss -Hltn 'sport = :5302' | grep -q . && break; sleep 0.1; done"
    x t-c2 "timeout 60 iperf3 -u -c 10.20.0.1 -p 5302 -l 1472 -b ${MBIT}M -t $SECS -J 2>/dev/null" >"$RAW/$mode-back.json" &
    back=$!
    read -r sent got <<<"$(iperf 1472 "${MBIT}M" "$SECS")"
    wait "$back" || true
    printf '\nBoth directions at once, %s Mbit/s each: %s sent, %s arrived at site2; back: %s.\n' "$MBIT" "$sent" "$got" \
      "$(jq -r '.end.sum | "\(.packets) sent, \(.lost_packets) lost"' "$RAW/$mode-back.json" 2>/dev/null || echo "?")" >>"$OUT"
    log "$mode: $(tail -n 1 "$OUT")"
  fi
  if part ping; then
    rtt() { grep -o '= .*' <<<"$1" | tail -n 1; }
    alone=$(x c-site1 "ping -q -c 200 -i 0.01 -s 1472 -M do 10.20.0.2" || true)
    small=$(x c-site1 "ping -q -c 200 -i 0.01 -s 160 10.20.0.2" || true)
    iperf 1472 "${MBIT}M" 4 >/dev/null &
    load=$!
    sleep 1
    beside=$(x c-site1 "ping -q -c 200 -i 0.01 -s 160 10.20.0.2" || true)
    wait "$load" || true
    printf '\nRound trips (min/avg/max/mdev): full frames alone %s; 160 bytes alone %s; 160 bytes beside %s Mbit/s of full frames %s.\n' \
      "$(rtt "$alone")" "$(rtt "$small")" "$MBIT" "$(rtt "$beside")" >>"$OUT"
    log "$mode: $(tail -n 1 "$OUT")"
  fi
  for s in site1 site2; do
    printf '\n%s: `%s`\n' "$s" "$(bundling "$s")" >>"$OUT"
    log "$mode: $s: $(x "$s" "wanderlan status | grep 'bundling:' || echo 'bundling: (not shown)'")"
  done
  echo >>"$OUT"
done
cat "$OUT"
