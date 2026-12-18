#!/usr/bin/env bash
# Measures what the compression of the VXLAN packets between the WireGuard
# devices (docs/how-it-works.md, "Compression between the WireGuard
# devices") saves, in the topology of scripts/bench.sh
# (tests/bench/compose.yml, a project of its own): site1 and site2, an
# encrypted tunnel with its lanes, a device behind each in VLAN 20.
#
# Per setting (`on`: as the boxes start, with the table of the compression;
# `stateless`: WANDERLAN_COMPRESS_TABLE=0 at both, the compression without
# the table, as 1.3.28; `off`: WANDERLAN_COMPRESS=0 at both) and size of UDP
# payload: iperf3 -u from site1's device to site2's
# at a rate of datagrams the line carries, and the bytes and packets site1
# sent on its uplink per datagram (IP and Ethernet; WireGuard, its padding
# and the split included); then the same at a line of --rate Mbit/s (tbf in
# the router), over it: the datagrams that arrive per second. Also pings of
# 56 bytes; and the run time of the BPF programs on the WireGuard devices
# per packet (kernel.bpf_stats_enabled, set back afterwards): site1's way
# out (the encoder), site2's way in (the decoder).
#
# Usage: scripts/compress-lab.sh [--rate R] [--pps N] [--sizes "S ..."]
#          [--modes "on stateless off"] [--name N]
#   --rate R    Mbit/s of the line from site1 to site2 (default 20)
#   --pps N     datagrams per second for the bytes per datagram (default 4000)
#   --sizes S   UDP payloads in bytes (default "64 200 512 1200 1380")
#   --modes M   the settings (default "on stateless off")
#   --name N    the report: target/bench/N.md (default compress-lab)
#
#   KEEP=1        keep the containers afterwards
#   IMAGE=...     a testnode image to measure instead of the working tree
#   IMAGE2=...    another one for site2 (an older version: two together)
#   PROJECT, UL, TR  another project and other subnets (10.159 and 10.249)
#   DAEMON_ENV=...   more environment for both daemons (e.g.
#                 WANDERLAN_BPF_ATTACH=cls_bpf: the programs on filters of
#                 cls_bpf, as on kernels without TCX)
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C

RATE=20 PPS=4000 SIZES="64 200 512 1200 1380" MODES="on stateless off"
name=compress-lab
while [ $# -gt 0 ]; do
  case "$1" in
    --rate) RATE=${2:?}; shift 2 ;;
    --pps) PPS=${2:?}; shift 2 ;;
    --sizes) SIZES=${2:?}; shift 2 ;;
    --modes) MODES=${2:?}; shift 2 ;;
    --name) name=${2:?}; shift 2 ;;
    -h | --help) sed -n '2,/^set /{/^#/s/^# \{0,1\}//p}' "$0"; exit 0 ;;
    *) echo "unknown argument: $1 (see --help)" >&2; exit 2 ;;
  esac
done

BENCH_DIR=tests/bench
PROJECT=${PROJECT:-wanderlan-compress-lab}
UL=${UL:-10.159} TR=${TR:-10.249}
export BENCH_TOOLS_IMAGE=wanderlan-bench-tools
RAW=target/bench/$name
OUT=target/bench/$name.md
rm -rf "$RAW"
mkdir -p "$RAW"
log() { printf '\033[1;34m==>\033[0m %s\n' "$*" | tee -a "$RAW/log.txt" >&2; }

scripts/load-modules.sh >&2 || log "Could not load the kernel modules; going on with those loaded"
if [ -z "${IMAGE:-}" ]; then
  IMAGE=wanderlan-bench:compress-lab
  log "Building $IMAGE (the working tree)"
  docker build -q -f docker/Dockerfile --target testnode -t "$IMAGE" \
    --build-arg WANDERLAN_VERSION="$(scripts/version.sh)" \
    --build-arg WANDERLAN_COMMIT="$(scripts/version.sh --commit)" . >/dev/null
fi
docker build -q -t "$BENCH_TOOLS_IMAGE" "$BENCH_DIR" >/dev/null

cat >"$RAW/override.yml" <<'EOF'
services:
  site1: { security_opt: [seccomp=unconfined, apparmor=unconfined] }
  site2: { security_opt: [seccomp=unconfined, apparmor=unconfined] }
EOF
if [ -n "${IMAGE2:-}" ]; then sed -i "s#site2: { #&image: \"$IMAGE2\", #" "$RAW/override.yml"; fi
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
# compress <site>: "<sends> <peer decodes> <decodes>" of its tunnel ("null"
# from a version without the compression)
compress() {
  status "$1" | jq -r '.peers[0].wireguard.compress | if . == null then "null" else "\(.sends) \(.peer_decodes) \(.decodes)" end'
}
# table <site>: "<defines entries> <the peer decodes the table>" of its
# tunnel ("null" without the table)
table() {
  status "$1" | jq -r '.peers[0].wireguard.compress.table | if . == null then "null" else "\(.sends) \(.peer_decodes)" end'
}
start_daemons() { # start_daemons <env of both>
  local s
  # (A start after the first since the boot gives the table's indexes
  # after 2 s here, not 150.)
  for s in site1 site2; do
    xp "$s" "$1 WANDERLAN_COMPRESS_TABLE_HOLD=2 ${DAEMON_ENV:-} wl-daemon restart"
  done
  for s in site1 site2; do
    wait_until 120 "$s: tunnel up, encrypted" ready "$s" 1
  done
}

log "Starting the topology $PROJECT ($IMAGE${IMAGE2:+, site2 $IMAGE2})"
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
[ -n "$UPLINK" ] && [ -n "$TO2" ] || { echo "no uplink of site1 or interface of the router found" >&2; exit 1; }
stats_before=$(x t-site1 "cat /proc/sys/kernel/bpf_stats_enabled")
xp t-site1 "sysctl -qw kernel.bpf_stats_enabled=1"

# bpf_ns <tool container> <egress|ingress>: the ns the programs on the
# box's WireGuard devices ran in that direction so far, summed (each once:
# the lane devices share one)
bpf_ns() {
  local ids
  ids=$(x "$1" "bpftool net show -j" | jq -c --arg dir "$2" '[.[].tc[]?
    | select((.devname | startswith("wlg")) and (.kind | endswith($dir))) | .prog_id // .id] | unique')
  x "$1" "bpftool prog show -j" | jq -r --argjson ids "$ids" '[.[] | select(.id as $i | $ids | index($i))
    | .run_time_ns // 0] | add // 0'
}
uplink() { x site1 "cat /sys/class/net/$UPLINK/statistics/tx_bytes /sys/class/net/$UPLINK/statistics/tx_packets | tr '\n' ' '"; }
# iperf <payload> <bit/s> <seconds>: "<sent> <arrived>" of iperf3 -u (what
# arrived counted by site2's device: iperf3's own count goes missing where
# the line drops the end of its control connection)
iperf() {
  local before after sent
  x t-c2 "(timeout 30 iperf3 -s -1 -p 5301 >/dev/null 2>&1 &); sleep 0.5"
  before=$(x c-site2 "cat /sys/class/net/trunk0.20/statistics/rx_packets")
  sent=$(x t-c1 "timeout 30 iperf3 -u -c 10.20.0.2 -p 5301 -l $1 -b $2 -t $3 -J 2>/dev/null" |
    jq -r '.end.sum.packets // .end.sum_sent.packets // "?"')
  sleep 1
  after=$(x c-site2 "cat /sys/class/net/trunk0.20/statistics/rx_packets")
  echo "$sent $((after - before))"
}

{
  echo "# The compression of the VXLAN packets between the WireGuard devices"
  echo
  echo "Image: $IMAGE${IMAGE2:+ (site2: $IMAGE2)}; kernel $(uname -r)${DAEMON_ENV:+; $DAEMON_ENV}. On the path:"
  echo "what site1 sent on its uplink per datagram, IP and Ethernet (14 per"
  echo "packet), WireGuard, its padding and a split frame's second packet"
  echo "included; at the line: $RATE Mbit/s from site1 to site2 (tbf), iperf3 -u"
  echo "at twice that, the datagrams that arrived per second (counted by site2's"
  echo "device: a few packets of iperf3's control connection among them). BPF: ns per"
  echo "datagram of all the programs on the WireGuard devices (site1 out: the"
  echo "steering to a lane and the encoder; site2 in: the lane's and the decoder),"
  echo "with kernel.bpf_stats_enabled (which adds its own clock reads per run)."
  echo
  echo "| Setting | Payload | Packets per datagram | Bytes on the path per datagram | Arrived (unlimited) | At the line: datagrams/s | Goodput Mbit/s | BPF out ns | BPF in ns |"
  echo "|---|---:|---:|---:|---:|---:|---:|---:|---:|"
} >"$OUT"
pings=""
for mode in $MODES; do
  case "$mode" in
    on) env="" ;;
    stateless) env="WANDERLAN_COMPRESS_TABLE=0" ;;
    off) env="WANDERLAN_COMPRESS=0" ;;
    *) echo "unknown setting: $mode" >&2; exit 2 ;;
  esac
  start_daemons "$env"
  if [ "$mode" = on ] && [ -z "${IMAGE2:-}" ]; then
    wait_until 60 "on: both compress" eval '[ "$(compress site1) $(compress site2)" = "true true true true true true" ]'
    wait_until 60 "on: both define entries of the table" eval '[ "$(table site1) $(table site2)" = "true true true true" ]'
  elif [ "$mode" = stateless ]; then
    wait_until 60 "stateless: both compress" eval '[ "$(compress site1) $(compress site2)" = "true true true true true true" ]'
  elif [ "$mode" = on ]; then
    wait_until 60 "on, site2 older: site1 compresses nothing, decodes" eval '[ "$(compress site1)" = "false false true" ]'
  else
    wait_until 60 "off: neither compresses" eval '[ "$(compress site1 | cut -d" " -f1)" = false ]'
  fi
  log "$mode: site1: $(x site1 "wanderlan status | grep 'compression:' || echo 'compression: (not shown)'")"
  log "$mode: site2: $(x site2 "wanderlan status | grep 'compression:' || echo 'compression: (not shown)'")"
  wait_until 30 "$mode: c-site1 reaches c-site2" x c-site1 "ping -c 2 -i 0.2 -W 1 10.20.0.2"
  # (The conversation of the two devices gets its entries of the table.)
  x c-site1 "ping -q -c 20 -i 0.05 10.20.0.2" >/dev/null || true
  for size in $SIZES; do
    x t-router "tc qdisc del dev $TO2 root 2>/dev/null || true"
    read -r b0 p0 <<<"$(uplink)"
    o0=$(bpf_ns t-site1 egress) i0=$(bpf_ns t-site2 ingress)
    read -r sent got <<<"$(iperf "$size" $((PPS * size * 8)) 5)"
    o1=$(bpf_ns t-site1 egress) i1=$(bpf_ns t-site2 ingress)
    read -r b1 p1 <<<"$(uplink)"
    x t-router "tc qdisc replace dev $TO2 root tbf rate ${RATE}mbit burst 32kb latency 50ms"
    read -r _ lgot <<<"$(iperf "$size" $((RATE * 2))M 5)"
    x t-router "tc qdisc del dev $TO2 root 2>/dev/null || true"
    awk -v mode="$mode" -v size="$size" -v b=$((b1 - b0)) -v p=$((p1 - p0)) -v sent="$sent" -v got="$got" \
      -v lgot="$lgot" -v ot=$((o1 - o0)) -v it=$((i1 - i0)) '
      BEGIN {
        rate = lgot / 5
        printf "| %s | %d | %.2f | %.1f | %d of %s | %.0f | %.2f | %s | %s |\n", mode, size,
          sent ? p / sent : 0, sent ? b / sent : 0, got, sent, rate, rate * size * 8 / 1e6,
          sent ? sprintf("%.0f", ot / sent) : "-", got ? sprintf("%.0f", it / got) : "-"
      }' >>"$OUT"
    log "$mode, $size bytes: $(tail -n 1 "$OUT")"
  done
  # Pings of 56 bytes: the bytes on the path per request.
  read -r b0 p0 <<<"$(uplink)"
  ping_out=$(x c-site1 "ping -q -c 200 -i 0.005 -s 56 10.20.0.2" || true)
  read -r b1 p1 <<<"$(uplink)"
  for s in site1 site2; do
    log "$mode: $s: $(x "$s" "wanderlan status | grep 'table:' || echo 'table: (not shown)'")"
  done
  pings+="| $mode | $(awk -v b=$((b1 - b0)) -v p=$((p1 - p0)) 'BEGIN { printf "%.1f | %.2f", b / 200, p / 200 }') | $(grep -o '[0-9]*% packet loss' <<<"$ping_out") |"$'\n'
done
{
  echo
  echo "Pings of 56 bytes (200, every 5 ms): bytes and packets on site1's uplink per request."
  echo
  echo "| Setting | Bytes per request | Packets | Loss |"
  echo "|---|---:|---:|---|"
  printf '%s' "$pings"
} >>"$OUT"
cat "$OUT"
