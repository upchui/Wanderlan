#!/usr/bin/env bash
# Measures what the cap of the lane relay's legs (relay_queue,
# docs/how-it-works.md "The legs' cap") costs and gives on an emulated line
# between two sites in Docker (the topology of scripts/bench.sh,
# tests/bench/compose.yml, a project of its own): site1 the client on a
# line of its own, site2 the server, an encrypted tunnel with four lanes
# and the lane relay between them, a device behind each. In the router's
# namespace each way has its delay, a wait that varies, then its rate with
# one deep FIFO for all lanes (tbf). The wait is of one of two kinds
# (--vary-kind), both in order: `bunch` (netem slots: the packets leave in
# bunches, each 0 to --vary ms after the one before, as a cable line's
# grants) or `drift` (the wait of every packet is the same for a while, then
# another from 0 to --vary ms, every --vary-every ms on average, as a mobile
# line's). Where --lane-rates is set, each lane meets a limit of its own
# before (an ifb, HTB), in the direction measured. --loaded makes a way
# take longer while it carries more than 6 Mbit/s (a busy mobile cell: its
# grants, others' traffic; the probes took 45 ms more beside any transfer
# than without one), --spike makes some of the waits of the drift 150 to
# 500 ms long (that cell's ping: 829 ms at most, 77 in the median).
#
# Per queue allowance (0: no cap), direction and count of connections:
# iperf3 (CUBIC) through the relay, what the receiver got per second, and a
# ping every 50 ms beside it. The daemons start anew per queue allowance;
# its runs follow each other, so the later ones start with the rate that
# the ones before found, as on a box.
#
# Usage: scripts/relay-cap.sh [--up R] [--down R] [--delay D] [--vary MS]
#          [--vary-kind bunch|drift] [--vary-every MS]
#          [--vary-on up|down|both] [--fifo MS] [--lane-rates "R R R R"]
#          [--lane-delays "D D D D"] [--duration S] [--queues "0 10"]
#          [--dirs "up down"] [--flows "1 4"] [--dead N] [--beside R]
#          [--loaded MS] [--spike P] [--reps N] [--family 4|6] [--name N]
#   --up R           Mbit/s from site1 to site2 (default 52)
#   --down R         Mbit/s from site2 to site1 (default 111)
#   --delay D        ms each way (default 18: a round trip of 36 ms)
#   --vary MS        the wait varies from 0 to this (default 40; 0: none)
#   --vary-kind K    bunch or drift (default)
#   --vary-every MS  how long a wait of the drift holds on average (default
#                    200: from 50 to 350)
#   --vary-on W      the way it waits on: up (default, from the client, as
#                    a mobile line's grants), down, both
#   --fifo MS        the FIFO in front of each rate, in ms of it (default 200)
#   --loaded MS      each way takes this much longer while it carries more
#                    than 6 Mbit/s (measured every 20 ms; default 0)
#   --spike P        the part of the drift's waits that are 150 to 500 ms
#                    (default 0)
#   --lane-rates L   Mbit/s of each lane alone (default none)
#   --lane-delays L  ms more of each lane (default "0 3 1 5" with rates)
#   --duration S     seconds per run (default 45)
#   --queues Q       the queue allowances in ms (default "0 10")
#   --dead N         N more connections beside the measured ones, in the same
#                    direction, whose device takes nothing (default 0): they
#                    send until every buffer is full, then the runs begin
#   --beside R       a stream of R Mbit/s from site2's device to site1's
#                    beside everything, also while the line is idle, in a
#                    burst every 2 s (as a video's); default none
#   --family F       the devices' connections and pings over IPv4 (default)
#                    or IPv6 (unique local addresses fd00:20::1 and ::2;
#                    DAEMON_ENV=WANDERLAN_LANE_RELAY_IPV6=0 sends them
#                    through VXLAN instead of the relay); --dead stays IPv4
#   --name N         the report: target/bench/N.md (default relay-cap)
#
# Output: target/bench/<name>.md (also printed): per run the rate of the
# whole run, of its first 5 s, per 5 s, the worst 5 s after those, the
# ping's median idle and loaded; the raw files, the cap per second and the
# logs of the daemons in target/bench/<name>/.
#
#   KEEP=1        keep the containers afterwards
#   IMAGE=...     a testnode image to measure instead of the working tree
#   IMAGE2=...    another one for site2: two versions together
#   PROJECT, UL, TR  another project and other subnets (10.158 and 10.248),
#                 to run several at once
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C

UP=52 DOWN=111 DELAY=18 VARY=40 VARY_ON=up KIND=drift EVERY=200 FIFO=200 DURATION=45
LANE_RATES="" LANE_DELAYS="0 3 1 5" QUEUES="0 10" DIRS="up down" FLOWS="1 4" DEAD=0 BESIDE="" REPS=1
FAMILY=4
LOADED=0 SPIKE=0
name=relay-cap
while [ $# -gt 0 ]; do
  case "$1" in
    --up) UP=${2:?}; shift 2 ;;
    --down) DOWN=${2:?}; shift 2 ;;
    --delay) DELAY=${2:?}; shift 2 ;;
    --vary) VARY=${2:?}; shift 2 ;;
    --vary-kind) KIND=${2:?}; shift 2 ;;
    --vary-every) EVERY=${2:?}; shift 2 ;;
    --vary-on) VARY_ON=${2:?}; shift 2 ;;
    --fifo) FIFO=${2:?}; shift 2 ;;
    --lane-rates) LANE_RATES=${2:?}; shift 2 ;;
    --lane-delays) LANE_DELAYS=${2:?}; shift 2 ;;
    --duration) DURATION=${2:?}; shift 2 ;;
    --queues) QUEUES=${2:?}; shift 2 ;;
    --dirs) DIRS=${2:?}; shift 2 ;;
    --flows) FLOWS=${2:?}; shift 2 ;;
    --dead) DEAD=${2:?}; shift 2 ;;
    --beside) BESIDE=${2:?}; shift 2 ;;
    --loaded) LOADED=${2:?}; shift 2 ;;
    --spike) SPIKE=${2:?}; shift 2 ;;
    --reps) REPS=${2:?}; shift 2 ;;
    --family) FAMILY=${2:?}; shift 2 ;;
    --name) name=${2:?}; shift 2 ;;
    -h | --help) sed -n '2,/^set /{/^#/s/^# \{0,1\}//p}' "$0"; exit 0 ;;
    *) echo "unknown argument: $1 (see --help)" >&2; exit 2 ;;
  esac
done
((DURATION >= 15)) || { echo "--duration: at least 15 s" >&2; exit 2; }
case "$FAMILY" in 4) DST=10.20.0.2 ;; 6) DST=fd00:20::2 ;; *) echo "--family: 4 or 6" >&2; exit 2 ;; esac

BENCH_DIR=tests/bench
PROJECT=${PROJECT:-wanderlan-relay-cap}
UL=${UL:-10.158} TR=${TR:-10.248}
export BENCH_TOOLS_IMAGE=wanderlan-bench-tools
RAW=target/bench/$name
OUT=target/bench/$name.md
rm -rf "$RAW"
mkdir -p "$RAW"
log() { printf '\033[1;34m==>\033[0m %s\n' "$*" | tee -a "$RAW/log.txt" >&2; }

scripts/load-modules.sh >&2 || log "Could not load the kernel modules; going on with those loaded"
if [ -z "${IMAGE:-}" ]; then
  IMAGE=wanderlan-bench:relay-cap
  log "Building $IMAGE (the working tree)"
  docker build -q -f docker/Dockerfile --target testnode -t "$IMAGE" \
    --build-arg WANDERLAN_VERSION="$(scripts/version.sh)" \
    --build-arg WANDERLAN_COMMIT="$(scripts/version.sh --commit)" . >/dev/null
fi
docker build -q -t "$BENCH_TOOLS_IMAGE" "$BENCH_DIR" >/dev/null

# The relay makes a network namespace at the daemon's start (as in case 96
# of the integration tests).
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
# x <service> <command>: a shell command in a container (never reads the
# stdin of the script); xp: with every capability.
x() { local svc=$1; shift; dc exec -T "$svc" bash -c "$*" </dev/null; }
xp() { local svc=$1; shift; dc exec --privileged -T "$svc" bash -c "$*" </dev/null; }
put() { dc exec -T "$1" sh -c "mkdir -p \"\$(dirname '$2')\" && cat > '$2'"; }
logs() {
  local s
  for s in site1 site2; do
    x "$s" "cat /var/log/wanderland.log" >"$RAW/$s.log" 2>/dev/null || true
  done
}
cleanup() {
  logs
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
lanes_up() {
  [ "$(status site1 | jq -r --argjson n "$1" '.peers[0].wireguard.lanes as $l
    | ($l.agreed // 1) == $n and ([$l.lanes[]? | select(.state == "up")] | length) == $n - 1')" = true ]
}
relay_ready() { [ "$(status "$1" | jq -r '.peers[0].relay.ready')" = true ]; }
start_daemons() { # start_daemons <queue ms>
  local s
  for s in site1 site2; do
    xp "$s" "WANDERLAN_LANE_RELAY_QUEUE_MS=$1 RUST_LOG=info,wanderland::relay=${RELAY_LOG:-debug} ${DAEMON_ENV:-} wl-daemon restart"
  done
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
  printf 'self = "%s"\ntrunk = "trunk0"\n' "$s" | put "$s" /etc/wanderlan/local.toml
done
start_daemons "${QUEUES%% *}"
for s in site1 site2; do
  wait_until 180 "$s: peer confirmed, tunnel up" ready "$s"
done
x site1 "wanderlan encrypt site1 site2 on --confirm" >&2
for s in site1 site2; do
  wait_until 120 "$s: tunnel encrypted, WireGuard handshake" ready "$s" 1
done
wait_until 180 "four lanes agreed and up" lanes_up 4
for c in 1 2; do
  x "c-site$c" "ip link add link trunk0 name trunk0.20 type vlan id 20 &&
    ip addr add 10.20.0.$c/24 dev trunk0.20 && ip link set trunk0.20 up"
done
wait_until 30 "c-site1 reaches c-site2 in VLAN 20" x c-site1 "ping -c 2 -i 0.2 -W 1 10.20.0.2"
if [ "$FAMILY" = 6 ]; then
  for c in 1 2; do x "c-site$c" "ip -6 addr add fd00:20::$c/64 dev trunk0.20 nodad"; done
  wait_until 30 "c-site1 reaches c-site2 in VLAN 20 over IPv6" x c-site1 "ping -c 2 -i 0.2 -W 1 $DST"
fi

# The line, in the router's namespace: its interfaces by their addresses.
dev_of() { x router "ip -o -4 addr show | awk '\$4 ~ /^$1\\./ { print \$2; exit }'"; }
TO2=$(dev_of "$UL.2") TO1=$(dev_of "$UL.1")
[ -n "$TO2" ] && [ -n "$TO1" ] || { echo "no interfaces of the router found" >&2; exit 1; }
way() { # way <device> <Mbit/s> <0|1: it varies>: its qdiscs
  local slot="" fifo=$(($2 * 125 * FIFO))
  if [ "$3" = 1 ] && [ "$VARY" != 0 ]; then
    # (With a rate netem keeps the order where the delay falls.)
    if [ "$KIND" = bunch ]; then slot="slot 0ms ${VARY}ms"; else slot="rate 10gbit"; fi
  elif [ "$LOADED" != 0 ]; then
    slot="rate 10gbit"
  fi
  echo "tc qdisc replace dev $1 root handle 1: netem delay ${DELAY}ms $slot limit 100000 &&
    tc qdisc add dev $1 parent 1: handle 2: tbf rate ${2}mbit burst 32kb limit $fifo"
}
vu=0 vd=0
case "$VARY_ON" in up) vu=1 ;; down) vd=1 ;; both) vu=1 vd=1 ;; *) echo "--vary-on: up, down or both" >&2; exit 2 ;; esac
line="$(way "$TO2" "$UP" $vu) && $(way "$TO1" "$DOWN" $vd)"
x t-router "$line"
drift() { # drift <device> <seed> <vary>: a wait of 0 to <vary> ms more, another
  # every EVERY ms (SPIKE of them 150 to 500 ms), LOADED more while the way
  # carries more than 6 Mbit/s
  put t-router /tmp/drift.pl <<'EOF'
use Time::HiRes qw(sleep time);
my ($dev, $delay, $vary, $every, $seed, $loaded, $spike) = @ARGV;
srand($seed);
$| = 1;
my ($wait, $next, $until, $last, $set) = (0, 0, 0, -1, -1);
my $bytes = "/sys/class/net/$dev/statistics/tx_bytes";
while (1) {
  my $now = time;
  if ($vary > 0 && $now >= $next) {
    $wait = $spike > 0 && rand() < $spike ? 150 + rand(350) : rand($vary);
    $next = $now + $every * (0.25 + rand(1.5)) / 1000;
  }
  if ($loaded > 0 && open(my $f, "<", $bytes)) {
    my $b = <$f>;
    close $f;
    # (6 Mbit/s: more than the acknowledgements of a transfer the other way.)
    $until = $now + 0.1 if $last >= 0 && $b - $last > 15000;
    $last = $b;
  }
  my $d = $delay + $wait + ($now < $until ? $loaded : 0);
  if (abs($d - $set) >= 0.1) {
    printf "qdisc change dev %s root handle 1: netem delay %.1fms rate 10gbit limit 100000\n", $dev, $d;
    $set = $d;
  }
  sleep(0.02);
}
EOF
  dc exec -d t-router sh -c "perl /tmp/drift.pl $1 $DELAY $3 $EVERY $2 $LOADED $SPIKE | tc -force -batch -"
}
# (Each way that varies or takes longer under load has one.)
for w in "$TO2 1 $vu" "$TO1 2 $vd"; do
  read -r dev seed varies <<<"$w"
  if [ "$KIND" = drift ] && [ "$VARY" != 0 ] && [ "$varies" = 1 ]; then
    drift "$dev" "$seed" "$VARY"
  elif [ "$LOADED" != 0 ]; then
    drift "$dev" "$seed" 0
  fi
done
said="up $UP, down $DOWN Mbit/s, $DELAY ms each way, a wait of 0 to $VARY ms ($KIND, $VARY_ON), FIFOs of $FIFO ms"
if [ "$SPIKE" != 0 ]; then said="$said, $SPIKE of the waits 150 to 500 ms"; fi
if [ "$LOADED" != 0 ]; then said="$said, $LOADED ms more on a way that carries more than 6 Mbit/s"; fi
log "The line: $said"
{ echo "$line"; x t-router "tc qdisc show dev $TO2; tc qdisc show dev $TO1"; } >"$RAW/line.txt"

# lane_limits <dir>: the lanes' own limits before the line (--lane-rates),
# by the ports of their WireGuard packets on the wire.
lane_limits() {
  local in=$TO1 side=sport ports lanes l cmd
  [ -n "$LANE_RATES" ] || return 0
  lanes=$(status site1 | jq -c '.peers[0].wireguard.lanes')
  if [ "$(jq -r .role <<<"$lanes")" = client ]; then
    ports=$(jq -r '[.lanes[] | .wire_port // .port] | map(tostring) | join(" ")' <<<"$lanes")
  else
    ports=$(jq -r '[.lanes[] | .endpoint | split(":")[1]] | join(" ")' <<<"$lanes")
    side=dport
  fi
  if [ "$1" = down ]; then
    in=$TO2
    if [ "$side" = sport ]; then side=dport; else side=sport; fi
  fi
  local -a rates delays lp
  read -r -a rates <<<"$LANE_RATES"
  read -r -a delays <<<"$LANE_DELAYS"
  read -r -a lp <<<"0 $ports"
  cmd="tc qdisc del dev $TO1 ingress 2>/dev/null; tc qdisc del dev $TO2 ingress 2>/dev/null
    ip link add ifb0 type ifb 2>/dev/null; ip link set ifb0 up || exit 1
    tc qdisc replace dev $in handle ffff: ingress &&
    tc filter replace dev $in parent ffff: protocol ip prio 1 matchall action mirred egress redirect dev ifb0 &&
    { tc qdisc del dev ifb0 root 2>/dev/null; tc qdisc add dev ifb0 root handle 1: htb default 10; }"
  for l in 0 1 2 3; do
    cmd="$cmd &&
    tc class add dev ifb0 parent 1: classid 1:1$l htb rate ${rates[l]}mbit burst 64k cburst 64k &&
    tc qdisc add dev ifb0 parent 1:1$l handle 1$l: netem delay ${delays[l]}ms limit 400"
    [ "$l" = 0 ] || cmd="$cmd &&
    tc filter add dev ifb0 parent 1: protocol ip prio 1 u32 match ip protocol 17 0xff match ip $side ${lp[l]} 0xffff flowid 1:1$l"
  done
  x t-router "$cmd"
  log "The lanes' own limits ($1): $LANE_RATES Mbit/s, + $LANE_DELAYS ms"
}

# ping_stats [first seq]: "<median> <p90> <count>" of the replies (ms).
ping_stats() {
  sed -n 's/.*icmp_seq=\([0-9]*\) .* time=\([0-9.]*\) ms.*/\1 \2/p' |
    awk -v f="${1:-0}" '$1 >= f { print $2 }' | sort -n |
    awk '{ v[NR] = $1 } END { if (NR == 0) { print "- - 0"; exit }
      printf "%.0f %.0f %d\n", v[int((NR + 1) / 2)], v[int(NR * 0.9 + 0.999)], NR }'
}
# caps <site> <file>: the cap, rate, floor and aim of the legs once a second,
# until killed.
caps() {
  while sleep 1; do
    status "$1" | jq -c '.peers[0].relay | {t: now, active, cap_bytes, rate_bps, rtt_floor_us, rtt_aim_us}' >>"$2" 2>/dev/null || true
  done
}
# The connections whose device takes nothing (--dead): dead.pl listen|connect
# give|take <count>. The end that gives writes until nothing more goes for
# 5 s and says so; the other never reads.
dead_pl() {
  cat <<'PERL'
use strict; use Socket; use IO::Handle; use Fcntl;
my ($side, $act, $count) = @ARGV; my (@all, $l); $| = 1;
if ($side eq "listen") {
  socket($l, PF_INET, SOCK_STREAM, 0) or die $!;
  setsockopt($l, SOL_SOCKET, SO_REUSEADDR, 1); setsockopt($l, SOL_SOCKET, SO_RCVBUF, 65536);
  bind($l, sockaddr_in(5299, INADDR_ANY)) or die $!; listen($l, 64) or die $!;
}
for (1 .. $count) {
  my $s;
  if ($l) { accept($s, $l) or die $!; }
  else {
    socket($s, PF_INET, SOCK_STREAM, 0) or die $!; setsockopt($s, SOL_SOCKET, SO_RCVBUF, 65536);
    connect($s, sockaddr_in(5299, inet_aton("10.20.0.2"))) or die $!;
  }
  fcntl($s, F_SETFL, O_NONBLOCK); push @all, $s;
}
if ($act eq "give") {
  my ($bytes, $last, $block) = (0, time, "x" x 65536);
  while (time - $last < 5) {
    my $w = ""; vec($w, fileno($_), 1) = 1 for @all;
    select(undef, $w, undef, 1) or next;
    for (@all) { my $n = vec($w, fileno($_), 1) ? syswrite($_, $block) : 0; if ($n) { $bytes += $n; $last = time } }
  }
  print "full $bytes\n";
}
sleep;
PERL
}
dead_stop() { for s in t-c1 t-c2; do x "$s" "pkill -x perl" >/dev/null 2>&1 || true; done; }
dead_full() { x "$1" "grep -q full /tmp/dead.log"; }
# dead_start <dir>: up the client's device gives, down the server's.
dead_start() {
  local there=take here=give from=t-c1 s
  if [ "$1" = down ]; then there=give here=take from=t-c2; fi
  dead_stop
  for s in t-c1 t-c2; do dead_pl | put "$s" /tmp/dead.pl; done
  x t-c2 "perl /tmp/dead.pl listen $there $DEAD >/tmp/dead.log 2>&1 &"
  sleep 1
  x t-c1 "perl /tmp/dead.pl connect $here $DEAD >/tmp/dead.log 2>&1 &"
  wait_until 300 "$DEAD connections whose device takes nothing are full" dead_full "$from"
  log "dead, $1: $(x "$from" "cat /tmp/dead.log") bytes"
}
# run <dir> <flows> <prefix>: "<Mbit/s of the run> <first 5 s> <worst 5 s
# after> <per 5 s> <ping median> <p90>".
run() {
  local n=$2 p=$3 rev="" from=site1 job pj cj q
  if [ "$1" = down ]; then rev=-R from=site2; fi
  x t-c2 "pkill -f '^iperf3 -s -1'; sleep 0.2; iperf3 -s -1 -D -J" >/dev/null 2>&1 || true
  sleep 0.5
  caps "$from" "$p.caps" &
  cj=$!
  x t-c1 "iperf3 -c $DST -P $n -t $DURATION -J -C cubic --get-server-output $rev" >"$p.iperf.json" 2>&1 &
  job=$!
  x c-site1 "ping -n -i 0.05 -c $(((DURATION - 1) * 20)) -W 1 $DST" >"$p.ping" 2>&1 &
  pj=$!
  wait "$pj" || true
  wait "$job" || true
  kill "$cj" 2>/dev/null || true
  wait "$cj" 2>/dev/null || true
  # (What the receiver got: up the server's intervals, down the client's.)
  if [ "$1" = down ]; then q=.intervals; else q=.server_output_json.intervals; fi
  jq -r "[${q}[] | .sum | select(.seconds > 0.5) | .bits_per_second / 1e6] as \$r
    | [range(0; (\$r | length) - 4; 5)] | map(\$r[.:(. + 5)] | add / 5) as \$f
    | (\$r[:$DURATION] | add / length | . * 10 | round / 10 | tostring) + \" \"
      + (\$f[0] | round | tostring) + \" \" + (\$f[1:] | min | round | tostring) + \" \"
      + (\$f | map(round | tostring) | join(\",\"))" "$p.iperf.json" 2>/dev/null |
    tr -d "\n" | grep . | tr "\n" " " || printf "0 0 0 failed "
  ping_stats 100 <"$p.ping"
}

# The stream beside (--beside): its own iperf3 on port 5210, down, for a
# day or until the daemons restart.
beside_stop() { for s in t-c1 t-c2; do x "$s" "pkill -f 'iperf3 .*-p 5210'" >/dev/null 2>&1 || true; done; }
beside_start() {
  beside_stop
  x t-c2 "iperf3 -s -D -p 5210" >/dev/null 2>&1
  sleep 0.5
  x t-c1 "iperf3 -c $DST -p 5210 -R -b ${BESIDE}M --pacing-timer 2000000 -t 86400 >/dev/null 2>&1 &"
  log "a stream of $BESIDE Mbit/s beside, down"
}

ROWS=()
for q in $QUEUES; do
  start_daemons "$q"
  for s in site1 site2; do
    wait_until 60 "$s: the daemon runs (queue $q)" x "$s" "wanderlan status --json"
  done
  wait_until 180 "four lanes up" lanes_up 4
  for s in site1 site2; do
    wait_until 120 "$s: the relay is ready" relay_ready "$s"
  done
  if [ -n "$BESIDE" ]; then beside_start; fi
  for dir in $DIRS; do
    lane_limits "$dir"
    sleep 3
    x c-site1 "ping -n -i 0.05 -c 200 -W 1 $DST" >"$RAW/q$q-$dir-idle.ping" 2>&1 || true
    read -r im _ _ < <(ping_stats <"$RAW/q$q-$dir-idle.ping")
    if ((DEAD > 0)); then dead_start "$dir"; fi
    for rep in $(seq 1 "$REPS"); do
      for n in $FLOWS; do
        read -r rate first worst fives lm lp _ < <(run "$dir" "$n" "$RAW/q$q-$dir-P$n-r$rep")
        log "queue $q, $dir, -P $n (run $rep): $rate Mbit/s ($fives), ping $im idle, $lm median, $lp p90"
        ROWS+=("| $dir | $n | $q | $rep | $rate | $first | $worst | $fives | $im | $lm | $lp |")
        sleep 2
      done
    done
    if ((DEAD > 0)); then dead_stop; fi
  done
  if [ -n "$BESIDE" ]; then beside_stop; fi
  logs
  for s in site1 site2; do cp "$RAW/$s.log" "$RAW/q$q-$s.log"; done
done

{
  echo "# The legs' cap on an emulated line ($(scripts/version.sh --commit), $IMAGE${IMAGE2:+, site2 $IMAGE2})"
  echo
  echo "- Date: $(date -u '+%Y-%m-%d %H:%M UTC'); host kernel $(uname -r) ($(uname -m))"
  echo "- Line: $said${LANE_RATES:+; each lane $LANE_RATES Mbit/s, + $LANE_DELAYS ms}"
  echo "- The devices' connections and pings over IPv$FAMILY (to $DST)${DAEMON_ENV:+; the daemons with $DAEMON_ENV}; connections of IPv6 site1 split per queue: $(for f in "$RAW"/q*-site1.log; do grep -o 'interception .*' "$f" | tail -n 1 | grep -o 'split-v6 [0-9]*' | grep -o '[0-9]*$' || echo 0; done 2>/dev/null | paste -sd ' ')"
  if ((DEAD > 0)); then echo "- Beside them $DEAD connections whose device takes nothing"; fi
  if [ -n "$BESIDE" ]; then echo "- Beside everything a stream of $BESIDE Mbit/s down, a burst every 2 s"; fi
  echo "- iperf3 CUBIC, $DURATION s, what the receiver got; ping every 50 ms, from 5 s on"
  echo
  echo "| Way | -P | Queue (ms; 0: no cap) | Run | Mbit/s | First 5 s | Worst 5 s after | Per 5 s | Ping idle (ms) | Median | p90 |"
  echo "|---|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|"
  printf '%s\n' "${ROWS[@]}"
} >"$OUT"
cat "$OUT"
echo "Report: $OUT" >&2
