#!/usr/bin/env bash
# PROTOTYPE, lab: two sites in Docker (tests/bench/compose.yml) with the lane
# relay, the same daemon with and without the packets of hdr.bpf.c.
#   lab.sh up                    the topology, four lanes, a device per site
#   lab.sh mode base|hdr         the daemons anew, without or with the BPF
#   lab.sh line <mbit|-> <ms each way> <loss %> ["ms ms ms ms" more per lane]
#   lab.sh down | x <service> <command> | stats | caps
# PROJECT, UL, TR, IMAGE, IMAGE2 as in scripts/relay-cap.sh.
set -euo pipefail
cd "$(dirname "$0")/../.."
HERE=prototypes/relay-headers
PROJECT=${PROJECT:-wanderlan-hdr} UL=${UL:-10.168} TR=${TR:-10.238}
IMAGE=${IMAGE:-wanderlan-bench:hdr}
export BENCH_TOOLS_IMAGE=wanderlan-bench-tools
RAW=target/hdr/$PROJECT
mkdir -p "$RAW"
log() { printf '== %s\n' "$*" >&2; }
[ -f "$RAW/override.yml" ] || cat >"$RAW/override.yml" <<YML
services:
  site1: { security_opt: [seccomp=unconfined, apparmor=unconfined] }
  site2: { ${IMAGE2:+image: "$IMAGE2", }security_opt: [seccomp=unconfined, apparmor=unconfined] }
  t-site1: { volumes: ["$PWD/$HERE:/hdr:ro"] }
  t-site2: { volumes: ["$PWD/$HERE:/hdr:ro"] }
  t-c1: { volumes: ["$PWD/$HERE:/hdr:ro"] }
  t-c2: { volumes: ["$PWD/$HERE:/hdr:ro"] }
YML
dc() { BENCH_IMAGE=$IMAGE BENCH_UL=$UL BENCH_TR=$TR docker compose -p "$PROJECT" -f tests/bench/compose.yml -f "$RAW/override.yml" "$@"; }
x() { local s=$1; shift; dc exec -T "$s" bash -c "$*" </dev/null; }
xp() { local s=$1; shift; dc exec --privileged -T "$s" bash -c "$*" </dev/null; }
put() { dc exec -T "$1" sh -c "mkdir -p \"\$(dirname '$2')\" && cat > '$2'"; }
until_ok() { # until_ok <seconds> <what> <command...>
  local t=$1 what=$2 s=$SECONDS; shift 2
  until "$@" >/dev/null 2>&1; do
    ((SECONDS - s < t)) || { log "timed out: $what"; x site1 "tail -n 30 /var/log/wanderland.log; wanderlan status" >&2 || true; return 1; }
    sleep 0.5
  done
  log "$what ($((SECONDS - s)) s)"
}
st() { x "$1" "wanderlan status --json"; }
confirmed() { [ "$(st "$1" | jq -r '[.peers[] | .identity_state == "confirmed" and .port_state == "up" and .mss != null] | length > 0 and all')" = true ]; }
encrypted() { [ "$(st "$1" | jq -r '[.peers[] | .encrypted == true and .wireguard.handshake_secs != null] | all')" = true ]; }
lanes4() { [ "$(st site1 | jq -r '.peers[0].wireguard.lanes as $l | ($l.agreed // 1) == 4 and ([$l.lanes[]? | select(.state == "up")] | length) == 3')" = true ]; }
ready() { [ "$(st "$1" | jq -r '.peers[0].relay.ready')" = true ]; }
legs4() { # a warm pool whose legs have a subflow on every lane
  [ "$(x "$1" "ss -tnH state established '( sport >= 51824 and sport <= 51827 ) or ( dport >= 51824 and dport <= 51827 )' | wc -l")" -ge 16 ]; }
dev_of() { x router "ip -o -4 addr show | awk '\$4 ~ /^$1\\./ { print \$2; exit }'"; }

attach() { # attach <site>: hdr.o on every WireGuard device of the box
  x "t-$1" 'mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
    P=/sys/fs/bpf/hdr; if [ ! -d $P ]; then mkdir $P && bpftool prog loadall /hdr/hdr.o $P/p pinmaps $P/m; fi
    bpftool map update pinned $P/m/hdr_conf key 0 0 0 0 value '"${CONF:-0}"' 0 0 0
    own=$(ip -4 -o addr show | grep -oE "240\\.[0-9.]+|24[1-7]\\.[0-9.]+" | head -1)
    hex() { printf "%02x %02x %02x %02x" $(echo $1 | tr . " "); }
    for d in $(ls /sys/class/net | grep "^wlg"); do
      # The two addresses of the tunnel, and the range its one peer may use.
      peer=$(wg show $d allowed-ips | grep -oE "24[0-7]\\.[0-9.]+/32" | head -1); peer=${peer%/32}
      [ -n "$own" ] && [ -n "$peer" ] || exit 1
      i=$(cat /sys/class/net/$d/ifindex)
      bpftool map update pinned $P/m/hdr_devs key hex $(printf "%02x %02x 00 00" $((i & 255)) $((i >> 8))) value hex $(hex $own) $(hex $peer) || exit 1
            tc qdisc add dev $d clsact 2>/dev/null
      tc filter replace dev $d egress prio 60000 handle 1 bpf da object-pinned $P/p/hdr_egress &&
      tc filter replace dev $d ingress prio 60000 handle 1 bpf da object-pinned $P/p/hdr_ingress || exit 1
    done'
}
detach() {
  x "t-$1" 'for d in $(ls /sys/class/net | grep "^wlg"); do for w in egress ingress; do
      tc filter del dev $d $w prio 60000 2>/dev/null; done; done; rm -rf /sys/fs/bpf/hdr; true'
}
cmd=${1:?}; shift
case "$cmd" in
  up)
    dc down -v --remove-orphans -t 2 >/dev/null 2>&1 || true
    dc up -d --pull never >&2
    for s in router site1 c-site1 site2 c-site2; do until_ok 60 "$s there" x $s "test -f /run/node-ready"; done
    net=$(printf '[network]\nrevision = 1\nvlans = "20"\n\n[[site]]\nname = "site1"\naddress = "%s.1.10"\n\n[[site]]\nname = "site2"\naddress = "%s.2.10"\n' "$UL" "$UL")
    for s in site1 site2; do
      echo "$net" | put $s /etc/wanderlan/network.toml
      printf 'self = "%s"\ntrunk = "trunk0"\n' $s | put $s /etc/wanderlan/local.toml
      xp $s "RUST_LOG=info,wanderland::relay=debug wl-daemon restart"
    done
    for s in site1 site2; do until_ok 180 "$s: peer confirmed" confirmed $s; done
    x site1 "wanderlan encrypt site1 site2 on --confirm" >&2
    for s in site1 site2; do until_ok 120 "$s: encrypted" encrypted $s; done
    until_ok 240 "four lanes" lanes4
    for c in 1 2; do
      x c-site$c "ip link add link trunk0 name trunk0.20 type vlan id 20 && ip addr add 10.20.0.$c/24 dev trunk0.20 && ip link set trunk0.20 up"
    done
    until_ok 60 "the devices reach each other" x c-site1 "ping -c 1 -W 1 10.20.0.2"
    ;;
  mode)
    m=$1 env="" q=${QUEUE:-10}
    # (HDR_ENV=" ": the program alone, as towards a peer that does not know it.)
    [ "$m" = hdr ] && env=${HDR_ENV:-WANDERLAN_LANE_RELAY_HEADERS=1}
    for s in site1 site2; do
      detach $s
      # Under strict reverse path filtering wanderlan's program on a lane
      # sends all but the relay's TCP on to the network's device, before the
      # programs here see it (built in, writing back comes before that).
      xp $s "mount -o remount,rw /proc/sys && for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 2 > \$f; done"
      e=$env; [[ " ${SITES:-site1 site2} " == *" $s "* ]] || e=""
      xp $s "WANDERLAN_LANE_RELAY_QUEUE_MS=$q $e ${DAEMON_ENV:-} RUST_LOG=info,wanderland::relay=${RELAY_LOG:-info} wl-daemon restart"
    done
    for s in site1 site2; do until_ok 60 "$s: the daemon runs" st $s; done
    until_ok 180 "four lanes" lanes4
    for s in site1 site2; do until_ok 180 "$s: the relay is ready" ready $s; until_ok 120 "$s: warm legs on four lanes" legs4 $s; done
    if [ "$m" = hdr ]; then
      # (The daemon takes a clsact qdisc it does not need off its devices at
      # its start; the legs opened before the programs were there go.)
      for s in ${SITES:-site1 site2}; do attach $s; done
      for s in site1 site2; do
        x t-$s "ss -KtnH '( sport >= 51824 and sport <= 51827 ) or ( dport >= 51824 and dport <= 51827 )' >/dev/null 2>&1; true"
      done
      sleep 1
      for s in site1 site2; do until_ok 180 "$s: the relay is ready again" ready $s; until_ok 120 "$s: new warm legs on four lanes" legs4 $s; done
      for s in ${SITES:-site1 site2}; do
        n=$(x t-$s 'for d in $(ls /sys/class/net | grep "^wlg"); do for w in ingress egress; do tc filter show dev $d $w; done; done | grep -c "hdr_"')
        [ "$n" = 8 ] || { log "$s: $n of 8 filters there"; exit 1; }
      done
    fi
    ;;
  line)
    rate=$1 delay=$2 loss=$3 lanes=${4:-}
    t2=$(dev_of "$UL.2") t1=$(dev_of "$UL.1")
    declare -a ports=()
    if [ -n "$lanes" ]; then
      l=$(st site1 | jq -c '.peers[0].wireguard.lanes')
      if [ "$(jq -r .role <<<"$l")" = client ]; then p=$(jq -r '[.lanes[] | .wire_port // .port] | map(tostring) | join(" ")' <<<"$l") up=sport
      else p=$(jq -r '[.lanes[] | .endpoint | split(":")[1]] | join(" ")' <<<"$l") up=dport; fi
      read -ra ports <<<"0 $p"
    fi
    for w in "$t2 up" "$t1 down"; do
      read -r d way <<<"$w"
      c="tc qdisc del dev $d root 2>/dev/null; true"
      lo=""; [ "$loss" = 0 ] || lo="loss $loss%"
      if [ -n "$lanes" ]; then
        read -ra more <<<"$lanes"
        side=$up; if [ $way = down ]; then [ $up = sport ] && side=dport || side=sport; fi
        # The common rate first (tbf), then a delay per lane.
        c="$c; tc qdisc add dev $d root handle 1: htb default 10 && tc class add dev $d parent 1: classid 1:1 htb rate ${rate}mbit burst 64k cburst 64k"
        for i in 0 1 2 3; do
          c="$c && tc class add dev $d parent 1:1 classid 1:1$i htb rate $((rate / 10))mbit ceil ${rate}mbit burst 64k cburst 64k && tc qdisc add dev $d parent 1:1$i handle 1$i: netem delay $((delay + more[i]))ms $lo limit 20000"
          [ $i = 0 ] || c="$c && tc filter add dev $d parent 1: protocol ip prio 1 u32 match ip protocol 17 0xff match ip $side ${ports[i]} 0xffff flowid 1:1$i"
        done
      elif [ "$rate" = - ]; then
        [ "$delay$loss" = 00 ] || c="$c; tc qdisc add dev $d root netem delay ${delay}ms $lo limit 100000"
      else
        c="$c; tc qdisc add dev $d root handle 1: netem delay ${delay}ms $lo limit 100000 && tc qdisc add dev $d parent 1: handle 2: tbf rate ${rate}mbit burst 64kb limit $((rate * 125 * 200))"
      fi
      x t-router "$c"
    done
    ;;
  stats)
    for s in ${1:-site1 site2}; do
      echo -n "$s: "
      x t-$s "test -d /sys/fs/bpf/hdr && bpftool -j map dump pinned /sys/fs/bpf/hdr/m/hdr_stats" 2>/dev/null | python3 -c '
import json, sys
n = "out_gso out_single out_segs out_full out_big out_ack out_ack_full out_fail in_comp in_merged in_ack in_full in_dsn32 in_noentry in_fail in_datafin out_datafin in_stale in_spoof".split()
t = sys.stdin.read()
if not t: print("no program"); sys.exit()
r = []
for e in json.loads(t):
    k = int(e["key"][0], 16)
    v = sum(int.from_bytes(bytes(int(b, 16) for b in c["value"]), "little") for c in e["values"])
    if v and k < len(n): r.append(f"{n[k]}={v}")
print(" ".join(r))'
    done
    ;;
  x) x "$@" ;;
  xp) xp "$@" ;;
  caps) for s in site1 site2; do st $s | jq -c '.peers[0].relay'; done ;;
  dev) dev_of "$UL.$1" ;;
  down) dc down -v --remove-orphans -t 2; rm -f "$RAW/override.yml" ;;
esac
