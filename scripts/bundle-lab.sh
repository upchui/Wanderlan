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
#   - with loss and reordering (netem in the router; the last: one packet in
#     ten 4 to 12 ms late): the datagrams lost;
#   - both directions at once;
#   - full frames offered from below the line's rate to far above it, the
#     line with a queue counted in bytes and one counted in packets (only
#     with --parts sweep);
#   - the round trips of small packets beside such a stream, and of full
#     frames one at a time (no stream);
#   - datagrams of mixed sizes in two VLANs, over IPv4 and IPv6, both ways
#     at once, each with its content, order and sender checked (udp-check of
#     tests/integration/node): as it is, with loss and reordering, and while
#     either box restarts (only with --parts check).
#
# Usage: scripts/bundle-lab.sh [--rate R] [--mbit M] [--secs S]
#          [--sizes "S ..."] [--modes "on off"] [--parts "P ..."] [--name N]
#   --rate R    Mbit/s of the line from site1 to site2 (default 100)
#   --mbit M    Mbit/s offered for the bytes per datagram (default 80)
#   --secs S    seconds per run (default 5)
#   --sizes S   UDP payloads in bytes (default "1472 1400 1300")
#   --modes M   the settings (default "on off")
#   --parts P   of "cost line loss both ping" (the default), "sweep" and
#               "check"
#   --offers O  percent of the line offered in the sweep (default "80 85 90
#               95 100 110 130 150")
#   --shape R   a shaper on the tunnels of both boxes (`shape`, e.g. 95mbit)
#   --path N    the MTU of the path at site2 (e.g. 1492; default 1500)
#   --v6        the underlay over IPv6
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
OFFERS="80 85 90 95 100 110 130 150" SHAPE="" PMTU=1500 V6=""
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
    --path) PMTU=${2:?}; shift 2 ;;
    --v6) V6=1; shift ;;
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
sysctls="" router=""
if [ -n "$V6" ]; then
  sysctls='net.ipv6.conf.all.disable_ipv6: "0", net.ipv6.conf.default.disable_ipv6: "0"'
  router="  router: { security_opt: [systempaths=unconfined], sysctls: { $sysctls, net.ipv6.conf.all.forwarding: \"1\" } }"
  sysctls=", sysctls: { $sysctls }"
fi
tool="volumes: [\"$PWD/tests/integration/node/udp-check:/usr/local/bin/udp-check:ro\"]"
cat >"$RAW/override.yml" <<EOF
services:
$router
  site1: { security_opt: [seccomp=unconfined, apparmor=unconfined, systempaths=unconfined]$sysctls }
  site2: { security_opt: [seccomp=unconfined, apparmor=unconfined, systempaths=unconfined]$sysctls }
  c-site1: { $tool }
  c-site2: { $tool }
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
  [ "$(status "$1" | jq -r '.peers[0] | "\(.split_between) \(.bundled // false) \(.wireguard.compress.sends)"')" = "true $2 true" ]
}

log "Starting the topology $PROJECT ($IMAGE)"
dc down -v --remove-orphans -t 2 >/dev/null 2>&1 || true
dc up -d --pull never >&2
for svc in router site1 c-site1 site2 c-site2; do
  wait_until 30 "$svc ready" x "$svc" "test -f /run/node-ready"
done
UPLINK=$(x site1 "ip -o -4 addr show | awk '\$4 ~ /^$UL\\.1\\.10\\// { print \$2; exit }'")
UPLINK2=$(x site2 "ip -o -4 addr show | awk '\$4 ~ /^$UL\\.2\\.10\\// { print \$2; exit }'")
TO2=$(x router "ip -o -4 addr show | awk '\$4 ~ /^$UL\\.2\\./ { print \$2; exit }'")
TO1=$(x router "ip -o -4 addr show | awk '\$4 ~ /^$UL\\.1\\./ { print \$2; exit }'")
[ -n "$UPLINK" ] && [ -n "$UPLINK2" ] && [ -n "$TO2" ] && [ -n "$TO1" ] ||
  { echo "no uplink of a site or interface of the router found" >&2; exit 1; }
A1=$UL.1.10 A2=$UL.2.10
if [ -n "$V6" ]; then
  A1=2001:db8:b1::10 A2=2001:db8:b2::10
  # (Docker turns IPv6 off on every interface of a network without it.)
  for at in "router $TO1" "router $TO2" "site1 $UPLINK" "site2 $UPLINK2"; do
    xp "${at% *}" "echo 0 > /proc/sys/net/ipv6/conf/${at#* }/disable_ipv6"
  done
  x router "ip addr add 2001:db8:b1::fe/64 dev $TO1 nodad && ip addr add 2001:db8:b2::fe/64 dev $TO2 nodad"
  x site1 "ip addr add $A1/64 dev $UPLINK nodad && ip -6 route replace default via 2001:db8:b1::fe"
  x site2 "ip addr add $A2/64 dev $UPLINK2 nodad && ip -6 route replace default via 2001:db8:b2::fe"
fi
if [ "$PMTU" != 1500 ]; then
  x router "ip link set dev $TO2 mtu $PMTU"
  x site2 "ip link set dev $UPLINK2 mtu $PMTU"
fi
# (A line that loses every fragment of WireGuard's packets.)
x router "nft add table inet lose && nft 'add chain inet lose f { type filter hook forward priority 0; }' &&
  nft 'add rule inet lose f ip frag-off & 0x3fff != 0 counter drop' && nft add rule inet lose f exthdr frag exists counter drop"
fragments_lost() { x router "nft list table inet lose | grep -o 'packets [0-9]*'" | awk '{ n += $2 } END { print n + 0 }'; }
network="[network]
revision = 1
vlans = \"20,30\"

[[site]]
name = \"site1\"
address = \"$A1\"

[[site]]
name = \"site2\"
address = \"$A2\"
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
    ip addr add 10.20.0.$c/24 dev trunk0.20 && ip addr add fd20::$c/64 dev trunk0.20 nodad &&
    ip link set trunk0.20 up &&
    ip link add link trunk0 name trunk0.30 type vlan id 30 &&
    ip addr add 10.30.0.$c/24 dev trunk0.30 && ip link set trunk0.30 up"
done
wait_until 30 "c-site1 reaches c-site2 in VLAN 20" x c-site1 "ping -c 2 -i 0.2 -W 1 10.20.0.2"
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
# check_flows <what> [<command>]: for 6 s the devices send each other
# datagrams of mixed sizes, some 30 Mbit/s a flow: in VLAN 20 over IPv4 and
# IPv6 and in VLAN 30, both ways at once; after 2 s the command runs. A row
# per flow.
check_flows() {
  # (Over a restart long enough that it goes on again before the end.)
  local c o dst port who pids=() run secs=6
  [ $# -eq 1 ] || secs=14
  for c in 1 2; do
    x "c-site$c" "rm -f /tmp/check.*; for p in 5311 5312 5313; do
      (UDP_CHECK_LOG=/tmp/late.\$p timeout 120 udp-check recv \$p $((secs + 2)) >/tmp/check.\$p 2>&1 &); done; sleep 0.3"
  done
  for c in 1 2; do
    o=$((3 - c))
    for run in "10.20.0.$o 5311" "fd20::$o 5312" "10.30.0.$o 5313"; do
      read -r dst port <<<"$run"
      x "c-site$c" "udp-check send $dst $port $secs 2 500 1472 60 1452 1400 700 1472 1300 200 | sed 's/^/$c $port /'" \
        >"$RAW/sent.$c.$port" &
      pids+=($!)
    done
  done
  if [ $# -gt 1 ]; then
    sleep 2
    eval "$2"
  fi
  wait "${pids[@]}"
  for c in 1 2; do
    x "c-site$c" "for p in 5311 5312 5313; do for i in \$(seq 200); do [ -s /tmp/check.\$p ] && break; sleep 0.1; done; done"
  done
  for c in 1 2; do
    o=$((3 - c))
    for run in "5311 VLAN 20, IPv4" "5312 VLAN 20, IPv6" "5313 VLAN 30, IPv4"; do
      port=${run%% *}
      who="site$c's to site$o's, ${run#* }"
      echo "$who|$1|$(cut -d' ' -f3 <"$RAW/sent.$c.$port")|$(x "c-site$o" "cat /tmp/check.$port" | tr ' ' '|')" |
        awk -F'|' '{ printf "| %s | %s | %d | %d | %.2f %% | %d | %d | %d | %d | %s |\n", $2, $1, $3, $4,
          $3 ? 100 * ($3 - $4) / $3 : 0, $5, $6, $7, $8, $9 }' >>"$OUT"
      log "$mode: $(tail -n 1 "$OUT")"
      # (When those behind a later one came, and what they were.)
      x "c-site$o" "cat /tmp/late.$port" >"$RAW/late.$mode.${1// /-}.$c.$port"
    done
  done
}
bundling() { status "$1" | jq -c '.peers[0].wireguard.bundle'; }
{
  echo "# The bundling between the WireGuard devices"
  echo
  echo "Image: $IMAGE; kernel $(uname -r)${DAEMON_ENV:+; $DAEMON_ENV}; $SECS s per run; the path $PMTU${V6:+, IPv6}."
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
  fragments=$(fragments_lost)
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
delay 8ms 4ms reorder 90%
EOF
    line
  fi
  if part check; then
    printf '\n| The path | Flow | Sent | Arrived | Lost | Wrong | Behind a later one | Twice | Longest without (ms) | From |\n|---|---|---:|---:|---:|---:|---:|---:|---:|---|\n' >>"$OUT"
    check_flows "as it is"
    line root netem limit 20000 loss 1% delay 2ms reorder 5% 25%
    check_flows "1 % lost, 5 % early"
    line
    for s in site1 site2; do
      check_flows "restart of $s" "xp $s '$env WANDERLAN_COMPRESS_TABLE_HOLD=2 ${DAEMON_ENV:-} wl-daemon restart'"
      wait_until 60 "$mode: $s: split between the boxes, bundled: $want" splits "$s" "$want"
    done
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
  printf '\nFragments of WireGuard packets lost in the router: %s.\n' "$(($(fragments_lost) - fragments))" >>"$OUT"
  log "$mode: $(tail -n 1 "$OUT")"
  for s in site1 site2; do
    printf '\n%s: `%s`\n' "$s" "$(bundling "$s")" >>"$OUT"
    log "$mode: $s: $(x "$s" "wanderlan status | grep 'bundling:' || echo 'bundling: (not shown)'")"
  done
  echo >>"$OUT"
done
cat "$OUT"
