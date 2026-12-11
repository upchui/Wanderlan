#!/usr/bin/env bash
# Measures what a tunnel adds to the round trip under load: two sites in
# Docker (the topology of scripts/bench.sh, tests/bench/compose.yml, a
# project of its own), joined into one network, a client with VLAN 20 on
# each trunk, and between the sites a line with a deep FIFO in the
# router's namespace: towards site2 `netem delay` then `tbf` (the rate, a
# burst, the FIFO as its limit), back towards site1 the same delay. Then,
# from c-site1 to c-site2 through the tunnel, a ping every 50 ms idle and
# beside 1 and 4 bulk TCP flows (iperf3, CUBIC, c-site1 sends), with the
# pacer off (`loss-budget off`) and on (the default budget), and with one
# lane and with two (encrypted tunnels only; each count is set, also one:
# a tunnel where nothing is set has four). The ping counts from 10 s
# into each run (the pacer's law starts with the first connection and
# finds its knee in the first seconds) to 1 s before its end; the rate is
# what the flows delivered over the same window.
#
# Usage: scripts/latency.sh [--rate R] [--delay D] [--fifo F] [--duration S]
#                          [--plain] [--lanes "1 2"] [--flows "1 4"] [--name N]
#   --rate R      the line's rate (tbf, default 100mbit)
#   --delay D     netem delay each way (default 9ms: 18 ms round trip)
#   --fifo F      the FIFO in front of the line (tbf limit, default 500kb)
#   --duration S  seconds per loaded run (default 30)
#   --plain       the tunnel in the clear (default encrypted, WireGuard);
#                 lanes need WireGuard, so only one lane then
#   --lanes L     the lane counts to measure (default "1 2")
#   --flows F     the counts of bulk flows (default "1 4")
#   --name N      the report: target/bench/N.md (default latency)
#
# Output: target/bench/<name>.md (also printed): per lanes, pacer and flows
# the idle round trip (median), the loaded one (median, p95), what the load
# added (median − idle median), the rate (Mbit/s) and its share of the
# same run with the pacer off, the retransmissions; the raw ping and iperf3
# output in target/bench/<name>/. Sysctls and qdiscs only inside the
# containers' namespaces; nothing of the host changes.
#
#   KEEP=1        keep the containers afterwards
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C

RATE=100mbit DELAY=9ms FIFO=500kb DURATION=30 ENCRYPT=1 LANES="1 2" FLOWS="1 4" name=latency
while [ $# -gt 0 ]; do
  case "$1" in
    --rate) RATE=${2:?}; shift 2 ;;
    --delay) DELAY=${2:?}; shift 2 ;;
    --fifo) FIFO=${2:?}; shift 2 ;;
    --duration) DURATION=${2:?}; shift 2 ;;
    --plain) ENCRYPT=0; shift ;;
    --lanes) LANES=${2:?}; shift 2 ;;
    --flows) FLOWS=${2:?}; shift 2 ;;
    --name) name=${2:?}; shift 2 ;;
    -h | --help) sed -n '2,/^set /{/^#/s/^# \{0,1\}//p}' "$0"; exit 0 ;;
    *) echo "unknown argument: $1 (see --help)" >&2; exit 2 ;;
  esac
done
[ "$ENCRYPT" = 1 ] || LANES=1
((DURATION >= 15)) || { echo "--duration: at least 15 s" >&2; exit 2; }

log() { printf '\033[1;34m==>\033[0m %s\n' "$*" >&2; }
BENCH_DIR=tests/bench
PROJECT=${PROJECT:-wanderlan-latency}
IMAGE=wanderlan-bench:latency
export BENCH_TOOLS_IMAGE=wanderlan-bench-tools
UL=10.154 TR=10.254
RAW=target/bench/$name
OUT=target/bench/$name.md
rm -rf "$RAW"
mkdir -p "$RAW"

scripts/load-modules.sh >&2 || log "Could not load the kernel modules; going on with those loaded"
log "Building $IMAGE (the working tree)"
docker build -q -f docker/Dockerfile --target testnode -t "$IMAGE" \
  --build-arg WANDERLAN_VERSION="$(scripts/version.sh)" \
  --build-arg WANDERLAN_COMMIT="$(scripts/version.sh --commit)" . >/dev/null
log "Building $BENCH_TOOLS_IMAGE"
docker build -q -t "$BENCH_TOOLS_IMAGE" "$BENCH_DIR" >/dev/null

dc() {
  BENCH_IMAGE=$IMAGE BENCH_UL=$UL BENCH_TR=$TR \
    docker compose -p "$PROJECT" -f "$BENCH_DIR/compose.yml" "$@"
}
# x <service> <command>: a shell command in a container (never reads the
# stdin of the script).
x() {
  local svc=$1
  shift
  dc exec -T "$svc" bash -c "$*" </dev/null
}
put() { dc exec -T "$1" sh -c "mkdir -p \"\$(dirname '$2')\" && cat > '$2'"; }
cleanup() {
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
        x "$s" "tail -n 40 /var/log/wanderland.log; wanderlan status 2>&1 | head -n 30" >&2 || true
      done
      exit 1
    fi
    sleep 1
  done
  log "$what ($((SECONDS - start)) s)"
}
status() { x "$1" "wanderlan status --json"; }
ready() {
  [ "$(status "$1" | jq -r '[.peers[] | .identity_state == "confirmed" and .port_state == "up"
    and .mss != null and (if $e == 1 then .encrypted == true and .wireguard.handshake_secs != null
    else true end)] | length > 0 and all' --argjson e "${2:-0}")" = true ]
}
lanes_up() { # lanes_up <n>: n lanes between the sites agreed and up, no others, at both ends
  local s
  for s in site1 site2; do
    [ "$(status "$s" | jq -r --argjson n "$1" '.peers[0].wireguard.lanes as $l
      | ($l.agreed // 1) == $n and ([$l.lanes[]?.state] | length == $n - 1 and all(. == "up"))')" = true ] ||
      return 1
  done
}

log "Starting the topology $PROJECT"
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
  printf 'self = "%s"\ntrunk = "trunk0"\n' "$s" | put "$s" /etc/wanderlan/local.toml
  x "$s" "wl-daemon start"
done
for s in site1 site2; do
  wait_until 180 "$s: peer confirmed, tunnel up" ready "$s"
done
if [ "$ENCRYPT" = 1 ]; then
  x site1 "wanderlan encrypt site1 site2 on --confirm" >&2
  for s in site1 site2; do
    wait_until 120 "$s: tunnel encrypted, WireGuard handshake" ready "$s" 1
  done
fi
for c in 1 2; do
  x "c-site$c" "ip link add link trunk0 name trunk0.20 type vlan id 20 &&
    ip addr add 10.20.0.$c/24 dev trunk0.20 && ip link set trunk0.20 up"
done
wait_until 30 "c-site1 reaches c-site2 in VLAN 20" x c-site1 "ping -c 2 -i 0.2 -W 1 10.20.0.2"

# The line, in the router's namespace: its interfaces by their addresses.
dev_of() { x router "ip -o -4 addr show | awk '\$4 ~ /^$1\\./ { print \$2; exit }'"; }
TO2=$(dev_of "$UL.2") TO1=$(dev_of "$UL.1")
[ -n "$TO2" ] && [ -n "$TO1" ] || { echo "no interfaces of the router found" >&2; exit 1; }
x t-router "tc qdisc replace dev $TO2 root handle 1: netem delay $DELAY limit 100000 &&
  tc qdisc add dev $TO2 parent 1: handle 2: tbf rate $RATE burst 32kb limit $FIFO &&
  tc qdisc replace dev $TO1 root netem delay $DELAY limit 100000"
log "The line: towards site2 netem $DELAY, tbf $RATE, FIFO $FIFO; back netem $DELAY"
x t-router "tc qdisc show dev $TO2; tc qdisc show dev $TO1" >"$RAW/line.txt"

# ping_stats < <ping output>: "<median> <p95> <count>" of the replies (ms).
ping_stats() {
  sed -n 's/.* time=\([0-9.]*\) ms.*/\1/p' | sort -n |
    awk '{ v[NR] = $1 } END { if (NR == 0) { print "- - 0"; exit }
      m = v[int((NR + 1) / 2)]; p = v[int(NR * 0.95 + 0.999)]; if (p == "") p = v[NR]
      printf "%.1f %.1f %d\n", m, p, NR }'
}
idle_ping() { # idle_ping <file>
  x c-site1 "ping -n -i 0.05 -c 200 -W 1 10.20.0.2" >"$1" 2>&1 || true
  ping_stats <"$1"
}
# loaded <flows> <prefix>: the flows for DURATION s and the ping beside
# them from 10 s on; "<median> <p95> <count> <Mbit/s> <retransmits>".
loaded() {
  local n=$1 p=$2 count=$(((DURATION - 11) * 20))
  x t-c2 "pkill -x iperf3; iperf3 -s -1 -D -J" >/dev/null 2>&1 || true
  sleep 0.5
  x t-c1 "iperf3 -c 10.20.0.2 -P $n -t $DURATION -J -C cubic" >"$p.iperf.json" 2>&1 &
  local job=$!
  sleep 10
  x c-site1 "ping -n -i 0.05 -c $count -W 1 10.20.0.2" >"$p.ping" 2>&1 || true
  wait "$job" || true
  local rate retrans
  rate=$(jq '[.intervals[] | select(.sum.start >= 10 and .sum.end <= '"$((DURATION - 1))"')
    | .sum.bits_per_second] | if length == 0 then 0 else add / length / 1e6 end' "$p.iperf.json" 2>/dev/null || echo 0)
  retrans=$(jq '.end.sum_sent.retransmits // 0' "$p.iperf.json" 2>/dev/null || echo "?")
  echo "$(ping_stats <"$p.ping") $rate $retrans"
}
budget() { # budget <off|default>
  x site1 "wanderlan settings loss-budget site2 $1 --confirm" >/dev/null
  sleep 3
}

ROWS=()
declare -A OFF_RATE
for lanes in $LANES; do
  # (Also one: where nothing is set the tunnel has four. Only one in the
  # clear, where there is nothing to set.)
  if [ "$ENCRYPT" = 1 ]; then
    x site1 "wanderlan settings lanes site2 $lanes --confirm" >/dev/null
    wait_until 180 "lanes: $lanes agreed and up" lanes_up "$lanes"
  fi
  for pacer in off on; do
    if [ "$pacer" = off ]; then budget off; else budget default; fi
    read -r im ip _ < <(idle_ping "$RAW/l$lanes-$pacer-idle.ping")
    log "lanes $lanes, pacer $pacer: idle ${im} ms (p95 $ip)"
    for n in $FLOWS; do
      read -r lm lp lc rate retrans < <(loaded "$n" "$RAW/l$lanes-$pacer-f$n")
      [ "$pacer" = on ] || OFF_RATE[$lanes/$n]=$rate
      share=$(awk -v r="$rate" -v o="${OFF_RATE[$lanes/$n]:-0}" 'BEGIN { if (o > 0) printf "%.0f %%", 100 * r / o; else print "-" }')
      added=$(awk -v l="$lm" -v i="$im" 'BEGIN { if (l == "-" || i == "-") print "-"; else printf "%+.1f", l - i }')
      rate=$(printf '%.1f' "$rate")
      log "lanes $lanes, pacer $pacer, $n flows: ${lm} ms (p95 $lp, $lc replies), $added ms, $rate Mbit/s ($share), $retrans retransmits"
      ROWS+=("| $lanes | $pacer | $n | $im | $lm | $lp | $added | $rate | $share | $retrans |")
    done
  done
done

{
  echo "# Round trip under load through a tunnel ($(scripts/version.sh --commit), wanderlan $(scripts/version.sh))"
  echo
  echo "- Date: $(date -u '+%Y-%m-%d %H:%M UTC'); host kernel $(uname -r) ($(uname -m))"
  echo "- Line (router namespace): towards site2 netem delay $DELAY, tbf rate $RATE burst 32kb limit $FIFO; back netem delay $DELAY"
  echo "- Tunnel: $([ "$ENCRYPT" = 1 ] && echo "encrypted (WireGuard)" || echo plain); flows: iperf3 CUBIC c-site1 → c-site2, $DURATION s; ping every 50 ms c-site1 → c-site2 from 10 s to 1 s before the end; idle: 200 pings"
  echo
  echo "| Lanes | Pacer | Flows | Idle RTT median (ms) | Loaded median | Loaded p95 | Added (ms) | Rate (Mbit/s) | Of pacer off | Retransmits |"
  echo "|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|"
  printf '%s\n' "${ROWS[@]}"
} >"$OUT"
cat "$OUT"
echo "Report: $OUT" >&2
