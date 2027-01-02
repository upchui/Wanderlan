# shellcheck shell=bash
# The number of lanes changes while the traffic runs. natc1 (behind the NAT,
# the lane client) joins site2 (the lane server), encrypted; the path between
# them has 200 Mbit/s and 10 ms each way. Checked transfers (wl-xfer: every
# byte known from its place, both ways at once; udp-check: content, order,
# twice) run while the number goes up and down between 2 and 16:
# - the lanes both boxes send on (as `lanes = auto` changes them; here a file
#   forces them, WANDERLAN_LANES_FORCE), with the lane relay: the subflows of
#   a running connection follow, new flows take only the lanes sent on, a UDP
#   flow stays where it is;
# - the lanes that are there (`wanderlan settings lanes`), with the relay and
#   without it: devices come and go, no connection ends, nothing is wrong;
# - `lanes = auto`: it compares two numbers under a transfer, one box at a
#   time, and steps aside where a number is set at either end (whether it
#   finds the right one is a question of speed, not of this case);
# - a restart of either box in the middle: without the relay the connections
#   go on; with it those of the relay are cut, as at every restart, and what
#   came until then is right;
# - an older version at either end (where the image has one in /opt/old):
#   never more than its four lanes, all right;
# - idle (only where PARTS91 names it: five minutes of waiting): the relay's
#   idle connections ask the peer once in two minutes, and all the same a
#   peer that is gone or started anew is noticed within a minute.
# After each part no device, peer, route, rule or endpoint of a lane that is
# gone is left. (After 10; natc1 leaves site2 again at the end. It takes some
# 28 minutes. Select explicitly in the isolated lab after case 10.
# PARTS91 names the parts to run: sent there auto restart without old.)
# Runs only: when CASES names it
grep -qw 91 <<<"${CASES:-}" || return 0

part91() { [[ " ${PARTS91:-sent there auto restart without old} " == *" $1 "* ]]; }

peer91() { # peer91 <site> <peer> <jq expression on the peer>
  jqs "$1" ".peers[] | select(.name == \"$2\") | $3"
}
state91() {
  peer91 "$1" "$2" '"\(.identity_state) \(if .encrypted then "wg" else .tunnel end) \(.port_state)"'
}
agreed91() { peer91 "$1" "$2" '.wireguard.lanes.agreed // 1'; }
# up91 <box> <peer>: "<lanes agreed> <those beyond the first that are up>"
up91() { peer91 "$1" "$2" '"\(.wireguard.lanes.agreed // 1) \([.wireguard.lanes.lanes[]? | select(.state == "up")] | length)"'; }
lanes_up91() { # lanes_up91 <number> <what>: both boxes have so many, all up
  wait_eq 60 "$2: natc1: $1 lanes, all up" "$1 $(($1 - 1))" up91 natc1 site2
  wait_eq 30 "$2: site2: the same" "$1 $(($1 - 1))" up91 site2 natc1
}
# devs91 <box>: its lane devices ("1 2 3")
devs91() { x "$1" "ip -o link show | grep -oE 'wlgx[0-9]+' | sort -u | tr -d 'a-z' | sort -n | tr '\n' ' ' | sed 's/ \$//'"; }
seq91() { seq 1 $(($1 - 1)) | tr '\n' ' ' | sed 's/ $//'; }
# force91 <number> [<number at site2>]: both boxes send on so many lanes
force91() {
  x natc1 "echo '* $1' > /run/lanes91.new && mv /run/lanes91.new /run/lanes91"
  x site2 "echo '* ${2:-$1}' > /run/lanes91.new && mv /run/lanes91.new /run/lanes91"
}
# count91 <box> <counter of nstat>...: their sum since the start
count91() {
  local box=$1
  shift
  x "$box" "nstat -asz $* 2>/dev/null | awk '\$1 !~ /^#/ { s += \$2 } END { printf \"%d\", s }'"
}
# tx91 <box>: what each lane's device sent ("<lane> <packets> <bytes>")
tx91() { x "$1" "for d in /sys/class/net/wlgx*; do n=\${d##*wlgx}; echo \"\${n:-0} \$(cat \$d/statistics/tx_packets) \$(cat \$d/statistics/tx_bytes)\"; done | sort -n"; }
# on91 <box> <packets>: the lanes that sent so many or more in the last 2 s
on91() {
  local a
  a=$(tx91 "$1")
  sleep 2
  awk -v n="$2" 'NR == FNR { was[$1] = $2; next } ($1 in was) && $2 - was[$1] >= n { print $1 }' \
    <(echo "$a") <(tx91 "$1") | tr '\n' ' ' | sed 's/ $//'
}
# sysctl91 <box> <path below net> <value>: prints what it was
sysctl91() {
  xp "$1" "d=\$(mktemp -d) && mount -t proc proc \$d && cat \$d/sys/net/$2 && echo $3 > \$d/sys/net/$2; umount \$d; rmdir \$d" | tr -d '\r'
}
# ping91 <seconds>: what 20 pings a second see meanwhile: "<lost> <median ms> <most ms>"
ping91() {
  x c-natc1 "ping -i 0.05 -w $1 -W 2 10.20.0.2" | tr -d '\r' | awk -F'time=' '
    /time=/ { split($2, t, " "); v[++n] = t[1] + 0 }
    /packets transmitted/ { split($0, p, " "); sent = p[1]; got = p[4] }
    END { for (i = 2; i <= n; i++) { k = v[i]; for (j = i - 1; j > 0 && v[j] > k; j--) v[j + 1] = v[j]; v[j + 1] = k }
      printf "%d %.0f %.0f\n", sent - got, v[int((n + 1) / 2)], v[n] }'
}
# step91 <what> <seconds>: a line of what the two boxes saw in that time
# (no check: for whoever reads the log)
step91() {
  local r0 m0 s0 r1 m1 s1 p b0 b1
  r0=$(($(count91 natc1 TcpRetransSegs) + $(count91 site2 TcpRetransSegs)))
  m0=$(($(count91 natc1 MPTcpExtMPTCPRetrans) + $(count91 site2 MPTcpExtMPTCPRetrans)))
  s0=$(($(count91 natc1 MPTcpExtMPRstTx MPTcpExtMPRstRx) + $(count91 site2 MPTcpExtMPRstTx MPTcpExtMPRstRx)))
  b0=$(tx91 natc1 | awk '{ s += $3 } END { printf "%d", s }')
  p=$(ping91 "$2")
  b1=$(tx91 natc1 | awk '{ s += $3 } END { printf "%d", s }')
  r1=$(($(count91 natc1 TcpRetransSegs) + $(count91 site2 TcpRetransSegs)))
  m1=$(($(count91 natc1 MPTcpExtMPTCPRetrans) + $(count91 site2 MPTcpExtMPTCPRetrans)))
  s1=$(($(count91 natc1 MPTcpExtMPRstTx MPTcpExtMPRstRx) + $(count91 site2 MPTcpExtMPRstTx MPTcpExtMPRstRx)))
  info "$1: in $2 s natc1 sent $(((b1 - b0) >> 20)) MiB; segments sent again $((r1 - r0)), by MPTCP $((m1 - m0)), subflows reset $((s1 - s0)); pings: lost, median and most ms: $p"
  printf '%s %s %s %s %s\n' "$1" $((r1 - r0)) $((m1 - m0)) $((s1 - s0)) "$p" >>"$RUN_DIR/steps91"
}
# server91: site2's client answers wl-xfer (started once; it takes connections
# until the end)
server91() {
  x c-site2 "ss -Htln | grep -q ':5291 ' || (wl-xfer -s 5291 >/tmp/xfer91-server.txt 2>&1 &); for i in \$(seq 50); do ss -Htln | grep -q ':5291 ' && break; sleep 0.1; done"
}
splits91() { peer91 natc1 site2 '.relay.splits // 0'; }
# takes91: the relay of natc1 takes a connection of its client
takes91() {
  local was
  was=$(splits91)
  x c-natc1 "timeout 20 wl-xfer 10.20.0.2 5291 65536 1"
  [ "$(splits91)" -gt "$was" ]
}
# relayed91 <what>: the relay is ready and takes connections (the first one
# after a start passes as it is where the relay does not know yet that its
# destination is behind the tunnel, and stays on its lane then: case 96)
relayed91() {
  [ "$relays" = yes ] || return 0
  wait_eq 90 "$1: natc1: the relay is ready" true peer91 natc1 site2 '.relay.ready'
  server91
  wait_for 30 "$1: natc1: the relay takes connections" takes91
}
# whole91 <what> <box> <peer> <number>: within seconds every idle leg of the
# box has a subflow on each of so many lanes and none on another (also where
# the box announces more ports than that: those the peer has no use for do
# not hold up the others). The legs of before are closed first.
whole91() {
  wait_eq 12 "$1: $2: the idle legs have a subflow on each of $4 lanes" true peer91 "$2" "$3" \
    ".relay | [.lanes[] | .subflows] as \$n | .ready and .why == null and (\$n[:$4] | min) >= 2 and (\$n[:$4] | min == max) and ((\$n[$4:] | add) // 0) == 0"
}
# xfer91 <tag> <MiB each way> <connections> <command>: checked TCP between the
# clients while the command runs; it has to outlast the command. The result
# in $XFER91 (the exit status of wl-xfer: 0 all right, 3 cut, 2 wrong), how
# many connections the relay took meanwhile in $RELAYED91.
xfer91() {
  local tag=$1 mib=$2 conns=$3 out=$RUN_DIR/xfer91 was
  shift 3
  server91
  was=$(splits91)
  rm -f "$out"
  { x c-natc1 "timeout 500 wl-xfer 10.20.0.2 5291 $((mib << 20)) $conns"; echo "exit $?"; } >"$out" 2>&1 &
  local pid=$!
  sleep 3
  "$@"
  if grep -q '^exit' "$out"; then
    LASTED91=no
  else
    LASTED91=yes
  fi
  wait "$pid"
  XFER91=$(sed -n 's/^exit //p' "$out")
  RELAYED91=$(($(splits91) - was))
  info "$tag: $conns connection(s) ($RELAYED91 relayed), $mib MiB each way: $(grep -v '^exit' "$out" | tail -n 3 | tr '\n' ' ')"
}
# right91 <tag> [<connections>]: the last transfer lasted, and every byte was
# right; the relay took so many connections
right91() {
  check "$1: the transfer ran until the last change" test "$LASTED91" = yes
  check "$1: every byte right both ways, no connection lost" test "$XFER91" = 0
  [ -z "${2:-}" ] || check "$1: the relay took $2 connection(s) ($RELAYED91)" test "$RELAYED91" = "$2"
}
# udp91 <tag> <seconds> <percent lost at most> <command>: a flow of datagrams
# each way (about 16 Mbit/s of mixed sizes) while the command runs
udp91() {
  local tag=$1 secs=$2 most=$3 c to sent got wrong behind twice gap
  shift 3
  for c in c-natc1 c-site2; do
    x "$c" "(timeout $((secs + 70)) udp-check recv 5292 3 >/tmp/udp91.txt 2>&1 &); sleep 0.3"
  done
  x c-natc1 "udp-check send 10.20.0.2 5292 $secs 2 1000 1472 60 1200 700" >"$RUN_DIR/udp91-c-site2" &
  local a=$!
  x c-site2 "udp-check send 10.20.0.31 5292 $secs 2 1000 1472 60 1200 700" >"$RUN_DIR/udp91-c-natc1" &
  local b=$!
  sleep 1
  "$@"
  wait "$a" "$b"
  for to in c-site2 c-natc1; do
    x "$to" "for i in \$(seq 200); do [ -s /tmp/udp91.txt ] && break; sleep 0.1; done"
    sent=$(cat "$RUN_DIR/udp91-$to")
    read -r got wrong behind twice gap _ <<<"$(x "$to" "cat /tmp/udp91.txt")"
    info "$tag: UDP to $to: $sent sent, $got arrived, $wrong wrong, $behind behind a later one, $twice twice, at most $gap ms without one"
    check "$tag: UDP to $to: at most $most % lost" \
      test "${sent:-0}" -ge 1000 -a $((${got:-0} * 100)) -ge $((${sent:-0} * (100 - most)))
    check "$tag: UDP to $to: each with its content, once" test "${wrong:-x} ${twice:-x}" = "0 0"
    UDP_BEHIND91=$((${UDP_BEHIND91:-0} + ${behind:-0}))
    UDP_SENT91=$((${UDP_SENT91:-0} + ${sent:-0}))
  done
}
# nothing_left91 <tag> <lanes>: the devices, peers, sockets, routes of both
# boxes are those of so many lanes
nothing_left91() {
  local s want
  want=$(seq91 "$2")
  for s in natc1 site2; do
    wait_eq 40 "$1: $s: the lane devices are: ${want:-none}" "$want" devs91 "$s"
    wait_for 20 "$1: $s: no route leads to a lane that is gone" \
      x "$s" "! ip route show table all | grep -oE 'dev wlgx[0-9]+' | tr -d 'a-z ' | awk '\$1 > $(($2 - 1)) { f = 1 } END { exit !f }'"
    wait_eq 20 "$1: $s: no other lane device, each once" "$2" \
      x "$s" "ls -d /sys/class/net/wlgx* | wc -l"
  done
}

begin "The number of lanes changes: natc1 joins site2"

env91="WANDERLAN_LANE_RELAY_POOL=2 WANDERLAN_LANES_FORCE=/run/lanes91 ${ENV91:-} RUST_LOG=info,wanderland::relay=debug,wanderland::daemon=debug"
declare -A filter91
for s in natc1 site2; do
  x "$s" "rm -f /run/lanes91"
  sysctl91 "$s" mptcp/blackhole_timeout 0 >/dev/null
  # As the daemon sets it where /proc/sys can be written: an announcement the
  # other kernel dropped comes again after 1 s. With the 120 s of Linux 6.12
  # a leg rides without one of its lanes for as long.
  sysctl91 "$s" mptcp/add_addr_timeout 1 >/dev/null
  # (Loose, as most distributions have it; a container takes the value of
  # the computer it runs on. Where a box filters strictly, the subflows of
  # the relay stay on all lanes: below.)
  filter91[$s]=$(sysctl91 "$s" ipv4/conf/all/rp_filter 2)
  xp "$s" "$env91 wl-daemon restart"
  wait_for 30 "$s: the daemon runs" x "$s" "wanderlan status --json"
done
relays=$(x site2 "grep -q 'Lane relay: on: ' /var/log/wanderland.log && echo yes || echo no")
xq natc1 "wanderlan reset --yes"
known=$(jqs site2 '[.sites[] | select(.name == "natc1")] | length')
if [ "$known" != 0 ]; then
  check "site2 removes natc1" x site2 "wanderlan site remove natc1 --confirm"
fi
code=$(x site2 "wanderlan invite --name natc1" | awk '$1 == "wanderlan" && $2 == "join" {print $4; exit}')
out=$(x natc1 "wanderlan join 10.100.2.10 $code" 2>&1)
if grep -q 'Done: "natc1" is part of the network' <<<"$out"; then
  pass "natc1 joined site2 through the NAT"
else
  fail "unexpected join output of natc1: $out"
fi
check "site2 takes natc1 online" x site2 "wanderlan online natc1 --confirm"
wait_eq 90 "site2: the tunnel to natc1 runs through WireGuard" "confirmed wg up" state91 site2 natc1
wait_eq 30 "natc1: its tunnel to site2 too" "confirmed wg up" state91 natc1 site2
client_vlan c-natc1 20 10.20.0.31/24
client_vlan c-site2 20 10.20.0.2/24
# The path: 200 Mbit/s and 10 ms each way, a queue of 30 ms.
path91() {
  local net dev
  for net in 10.100.2.0/24 10.100.20.0/24; do
    dev=$(x router "ip -4 -o route show $net | grep -o 'dev [^ ]*' | cut -d' ' -f2")
    if [ "$1" = on ]; then
      x router "tc qdisc replace dev $dev root netem delay 10ms rate 200mbit limit 900"
    else
      x router "tc qdisc del dev $dev root"
    fi
  done
}
check "the path gets 200 Mbit/s and 10 ms" path91 on
expect_ping c-natc1 10.20.0.2 "VLAN 20: natc1 reaches site2's client through the tunnel"
: >"$RUN_DIR/steps91"

if [ "$relays" = yes ] && part91 sent; then
  # (Set, so that it is the same on every computer: `auto` starts with as
  # many as there are cores.)
  check "natc1 sets 16 lanes" x natc1 "wanderlan settings lanes site2 16 --confirm"
  lanes_up91 16 "set at natc1"
  wait_eq 60 "site2: the relay is ready" true peer91 site2 natc1 '.relay.ready'
  relayed91 "lanes sent on"
  # A fixed count can exceed the kernel limit on subflows per connection.
  spread91=$(peer91 natc1 site2 '.relay.lanes | length')
  check "the relay reports its usable lanes" test "$spread91" -ge 4
  whole91 "lanes sent on" natc1 site2 "$spread91"

  begin "The number of lanes changes: the lanes sent on, under relayed TCP"

  # (Every 4 s: the boxes read the number every second. The steps that keep
  # the number say what the line does by itself: its queue is short, and the
  # legs fill it.)
  forced91() {
    local n last=""
    for n in "$@"; do
      # shellcheck disable=SC2086
      force91 $n
      [ "$n" = "$last" ] && last="$n, no change" || last="$n"
      step91 "sent on ${last/ / and }" 4
      SENT91+="${n% *}=$(on91 natc1 20 | tr ' ' ',') "
      last=$n
    done
  }
  # sent91 <all, active or some>: natc1 sent on the lanes asked for each
  # time, all of them and no other (all: on the first four whatever was asked
  # for: more subflows a connection does not have with strict filtering).
  # Some: on no other, and after a larger number on the first lane that came
  # back. (The kernel fills the subflows in their order: where the first ones
  # have room for everything, the others carry nothing. So with several
  # connections on a line that is not overfull.)
  sent91() {
    local step want on was=1
    for step in $SENT91; do
      [ "$1" = all ] && want=4 || want=${step%%=*}
      [ "$want" -le "$spread91" ] || want=$spread91
      on=${step#*=}
      if [ "$1" != some ]; then
        [ "$on" = "$(seq -s, 0 $((want - 1)))" ] || return 1
        continue
      fi
      [ "${on%%,*}" = 0 ] && [ "${on##*,}" -lt "$want" ] || return 1
      [ "$want" -le "$was" ] || [[ ",$on," == *",$was,"* ]] || return 1
      was=$want
    done
    [ -n "$SENT91" ]
  }
  for conns in 1 4; do
    SENT91=""
    steps=(16 2 16 3 "2 16" 1 16) mib=2000
    [ "$conns" = 1 ] || steps=(16 16 16 2 16 1 8 3 "16 2" "2 16" 4 16 16 16) mib=3600
    xfer91 "lanes sent on, $conns connection(s)" $((mib / conns)) "$conns" forced91 "${steps[@]}"
    right91 "lanes sent on, $conns connection(s)" "$conns"
    info "lanes sent on, $conns connection(s): asked for and those natc1 sent on: $SENT91"
    if [ "$conns" = 1 ]; then
      check "lanes sent on, 1 connection(s): the subflows took the lanes asked for each time, and no other" sent91 active
    else
      check "lanes sent on, $conns connection(s): the subflows took no lane that was not asked for, and those that came back" sent91 some
    fi
  done

  begin "The number of lanes changes: the lanes sent on, UDP flows stay"

  # (Nothing else runs: the lane with many packets is the flow's. Its order
  # says less: a veth swaps two packets now and then where the sender
  # changes its core, next to none on Linux 7.3 and one of 400 on 6.12, and
  # from minute to minute that changes by half. So three times in turns as
  # long without a change and with.)
  force_all91() {
    local n
    for n in "$@"; do
      force91 "$n"
      sleep 2
      FLOW91+="$(on91 natc1 1500)/$(on91 site2 1500) "
    done
  }
  # turn91 <tag> <number> <number>: 20 s of it, from 4 lanes on
  turn91() {
    force91 4
    sleep 3
    UDP_BEHIND91=0 UDP_SENT91=0 FLOW91=""
    udp91 "$1" 20 0 force_all91 "$2" "$3"
  }
  still=0 sent=0 moved=0 flows="" stays=yes
  for pair in "2 4" "1 3" "3 1"; do
    turn91 "lanes sent on, no change" 4 4
    still=$((still + UDP_BEHIND91)) sent=$((sent + UDP_SENT91))
    turn91 "lanes sent on, 4 then ${pair/ / then }" "${pair% *}" "${pair#* }"
    moved=$((moved + UDP_BEHIND91)) flows+="$FLOW91"
    # (The same lane at both numbers, one of each box.)
    [[ "$FLOW91" =~ ^([0-9]+/[0-9]+)\ ([0-9]+/[0-9]+)\ $ && ${BASH_REMATCH[1]} = "${BASH_REMATCH[2]}" ]] || stays=no
  done
  # What two such halves differ by without a fault: in twelve pairs on 6.12,
  # of 1.5.4 and 1.5.5, 1.8 times the root of their number. Four times that.
  most=$(awk -v n="$still" 'BEGIN { print int(n + 5 + 7 * sqrt(n)) }')
  info "lanes sent on: UDP: the lanes of the flows of natc1/site2 at each number: $flows; behind a later one: $moved, without a change $still of $sent: at most $most"
  check "lanes sent on: UDP: a running flow stays on its lane" test "$stays" = yes
  check "lanes sent on: UDP: without a change less than one of 100 comes behind a later one" \
    test "$sent" -gt 0 -a $((still * 100)) -lt "$sent"
  check "lanes sent on: UDP: a change brings no more of them" test "$moved" -le "$most"
  force91 4
  sleep 3
  # Those may both be on the first lane, which is always sent on: 40 flows on
  # all four lanes stay there too once only one is sent on.
  x c-site2 "(timeout 40 iperf3 -s -1 -p 5293 >/dev/null 2>&1 &); sleep 1"
  x c-natc1 "timeout 35 iperf3 -u -c 10.20.0.2 -p 5293 -t 14 -b 500K -l 1000 -P 40 >/dev/null 2>&1" &
  sleep 3
  on=$(on91 natc1 100)
  force91 1
  sleep 3
  still=$(on91 natc1 100)
  wait $!
  check "40 running UDP flows stay on their lanes with one lane sent on ($on, then $still)" \
    test "$on/$still" = "0 1 2 3/0 1 2 3"
  force91 2
  sleep 3
  x c-site2 "(timeout 30 iperf3 -s -1 -p 5293 >/dev/null 2>&1 &); sleep 1"
  x c-natc1 "timeout 25 iperf3 -u -c 10.20.0.2 -p 5293 -t 5 -b 500K -l 1000 -P 60 >/dev/null 2>&1" &
  sleep 2
  on=$(on91 natc1 200)
  wait $!
  check "60 new UDP flows take the two lanes sent on (they went on: $on)" test "$on" = "0 1"
  force91 16

  # A box whose reverse path filtering is strict drops what does not come by
  # the lane its own route says: both send on all of them then, the strict
  # one too, as what comes in goes by its routes.
  begin "The number of lanes changes: the lanes sent on, with strict reverse path filtering at one end"

  for s in site2 natc1; do
    sysctl91 "$s" ipv4/conf/all/rp_filter 1 >/dev/null
    whole91 "$s is strict" natc1 site2 4
    whole91 "$s is strict" site2 natc1 4
    SENT91=""
    xfer91 "$s is strict" 700 2 forced91 4 2 1
    right91 "$s is strict" 2
    info "$s is strict: asked for and those natc1 sent on: $SENT91"
    check "$s is strict: the subflows stay on all lanes" sent91 all
    sysctl91 "$s" ipv4/conf/all/rp_filter 2 >/dev/null
    sleep 5
  done
fi

set91() { x natc1 "wanderlan settings lanes site2 $1 --confirm"; }
# nft_read91: both boxes can list their table of nftables (where nft cannot
# read it back, every change of the configuration fails after it)
nft_read91() {
  x natc1 "nft list table ip wanderlan >/dev/null" && x site2 "nft list table ip wanderlan >/dev/null"
}
# there91 <number>...: natc1 sets them one after the other, each once all
# lanes of the one before are up
there91() {
  local n
  for n in "$@"; do
    check "natc1 sets $n lanes" set91 "$n"
    lanes_up91 "$n" "lanes there"
    check "with $n lanes there: both boxes read their table of nftables" nft_read91
    step91 "there $n" 4
  done
}
if part91 there; then
  begin "The number of lanes changes: lanes come and go under TCP and UDP (the relay: $relays)"

  relayed91 "lanes there"
  for conns in 1 4; do
    steps=(2 16 2) mib=1300
    [ "$conns" = 1 ] || steps=(2 8 16 3 16 2) mib=2200
    xfer91 "lanes there, $conns connection(s)" $((mib / conns)) "$conns" there91 "${steps[@]}"
    right91 "lanes there, $conns connection(s)" "$([ "$relays" = yes ] && echo "$conns")"
  done
  UDP_BEHIND91=0
  udp91 "lanes there" 70 1 there91 16 2 8 2
  info "lanes there: UDP: $UDP_BEHIND91 datagrams came behind a later one (a flow whose lane goes moves once)"
  nothing_left91 "back at 2 lanes" 2
  check "natc1 sets 16 lanes" set91 16
  lanes_up91 16 "for the UDP ports"
  check "natc1: lanes 5 to 16 take UDP 61004 to 61015" \
    test "$(x natc1 "ss -Hlun | grep -oE ':610(0[4-9]|1[0-5]) ' | sort -u | wc -l")" = 12
fi

auto91() { peer91 "$1" "$2" ".wireguard.lanes.auto.$3"; }
decides91() { peer91 "$1" "$2" '.wireguard.lanes.decides'; }
# watch91 <seconds>: how often each box compared, and both at once
watch91() {
  local end=$((SECONDS + $1)) a b
  SAW91="" BOTH91=0
  while [ "$SECONDS" -lt "$end" ]; do
    a=$(auto91 natc1 site2 test)
    b=$(auto91 site2 natc1 test)
    [ "$a" = running ] && SAW91+="n"
    [ "$b" = running ] && SAW91+="s"
    [ "$a$b" = runningrunning ] && BOTH91=$((BOTH91 + 1))
    sleep 1
  done
}
if [ "$relays" = yes ] && part91 auto; then
  begin "The number of lanes changes: lanes = auto"

  # (Nothing is forced, nothing is set.)
  for s in natc1 site2; do x "$s" "rm -f /run/lanes91"; done
  check "natc1 takes its number back" set91 default
  wait_eq 30 "natc1: auto finds the number" "auto true" eval "echo \"\$(decides91 natc1 site2) \$(auto91 natc1 site2 on)\""
  wait_eq 30 "site2: the same" "auto true" eval "echo \"\$(decides91 site2 natc1) \$(auto91 site2 natc1 on)\""
  relayed91 "lanes = auto"
  xfer91 "lanes = auto" 2600 2 watch91 100
  right91 "lanes = auto" 2
  info "lanes = auto: natc1: $(auto91 natc1 site2 why_text), test $(auto91 natc1 site2 test); site2: $(auto91 site2 natc1 why_text), test $(auto91 site2 natc1 test); compared: n natc1, s site2: $SAW91"
  check "lanes = auto: it compared two numbers under the transfer" test -n "$SAW91"
  # (Both may begin in the same second; the one with the larger identity
  # stops once it heard it.)
  check "lanes = auto: the boxes took turns (both at once in $BOTH91 looks)" test "$BOTH91" -le 4

  check "site2 sets 4 lanes" x site2 "wanderlan settings lanes natc1 4 --confirm"
  wait_eq 30 "natc1: the number set at site2 holds" "peer false" eval "echo \"\$(decides91 natc1 site2) \$(auto91 natc1 site2 on)\""
  wait_eq 30 "site2: its own number holds" "here false" eval "echo \"\$(decides91 site2 natc1) \$(auto91 site2 natc1 on)\""
  lanes_up91 4 "set at site2"
  check "natc1 says why it finds none" test "$(auto91 natc1 site2 why_not)" = "4 is set at the other end"
  check "natc1 sets 3 lanes" set91 3
  wait_eq 30 "both set one" both decides91 natc1 site2
  lanes_up91 3 "the smaller of both"
  check "site2 takes its number back" x site2 "wanderlan settings lanes natc1 default --confirm"
  check "natc1 takes its number back too" set91 default
  wait_eq 30 "natc1: auto finds the number again" auto decides91 natc1 site2
fi

restart91() { # restart91 <box>
  check "natc1 sets 8 lanes" set91 8
  sleep 1
  xp "$1" "$env91 ${2:-} wl-daemon restart"
  wait_for 30 "$1: the daemon runs again" x "$1" "wanderlan status --json"
  lanes_up91 8 "after a restart of $1"
  check "natc1 sets 4 lanes" set91 4
  lanes_up91 4 "after a restart of $1"
}
if part91 restart; then
  begin "The number of lanes changes: a restart of either box in the middle"

  for s in natc1 site2; do
    relayed91 "a restart of $s"
    xfer91 "a restart of $s" 400 4 restart91 "$s"
    if [ "$relays" = yes ]; then
      check "a restart of $s: no wrong byte, no end without an error (relayed connections are cut)" \
        test "$XFER91" = 0 -o "$XFER91" = 3
      relayed91 "after the restart of $s"
      xfer91 "after the restart of $s" 60 2 true
      check "after the restart of $s: every byte right" test "$XFER91" = 0
    else
      right91 "a restart of $s"
    fi
  done
  nothing_left91 "after the restarts" 4
fi

if part91 without; then
  begin "The number of lanes changes: without the relay"

  check "natc1 sets 4 lanes" set91 4
  for s in natc1 site2; do
    xp "$s" "WANDERLAN_LANE_RELAY=0 $env91 wl-daemon restart"
    wait_for 30 "$s: the daemon runs, the relay off" x "$s" "wanderlan status --json"
  done
  lanes_up91 4 "without the relay"
  xfer91 "without the relay, 8 connections" 225 8 there91 2 16 2 8 4
  right91 "without the relay, 8 connections"
  for s in natc1 site2; do
    xfer91 "without the relay, a restart of $s" 250 4 restart91 "$s" WANDERLAN_LANE_RELAY=0
    right91 "without the relay, a restart of $s"
  done
  nothing_left91 "without the relay" 4
fi

# subflows91 <box>: the established connections on the relay's ports there
subflows91() {
  x "$1" "ss -Htn state established | awk '\$3 \" \" \$4 ~ /:518(2[4-7]|0[4-9]|1[0-5])( |\$)/ { print \$3, \$4 }' | sort"
}
# rest91 <box>: "yes" once its idle connections rest: the kernel's timer of
# two thirds is beyond the 30 s of a connection that does not (of those that
# do, each one is below for a quarter of the time). Half of them is what the
# connections make that this box dialed, without those it accepted.
rest91() {
  x "$1" "ss -Htno state established | awk '\$3 \" \" \$4 ~ /:518(2[4-7]|0[4-9]|1[0-5])( |\$)/ { n++; if (/keepalive,([0-9]+min|(3[1-9]|[45][0-9])sec)/) m++ } END { print (n >= 8 && m * 3 >= n * 2) ? \"yes\" : \"no\" }'"
}
# left91 <box>: how many of those it had ($RUN_DIR/had91-<box>) it still has
left91() { comm -12 "$RUN_DIR/had91-$1" <(subflows91 "$1") | grep -c .; }
# cut91 on|off: nothing passes between the two boxes
cut91() {
  local net dev
  path91 on
  [ "$1" = on ] || return 0
  for net in 10.100.2.0/24 10.100.20.0/24; do
    dev=$(x router "ip -4 -o route show $net | grep -o 'dev [^ ]*' | cut -d' ' -f2")
    x router "tc qdisc replace dev $dev root netem loss 100%"
  done
}
# gone91 <seconds>: how long until neither box has one of its connections of
# before ("no" after the seconds)
gone91() {
  local start=$SECONDS
  while [ $((SECONDS - start)) -le "$1" ]; do
    if [ "$(left91 natc1)$(left91 site2)" = 00 ]; then
      echo $((SECONDS - start))
      return
    fi
    sleep 1
  done
  echo no
}
if [ "$relays" = yes ] && [[ " ${PARTS91:-} " == *" idle "* ]]; then
  begin "The relay's idle connections ask rarely, and a peer that is gone is noticed"

  for s in natc1 site2; do x "$s" "rm -f /run/lanes91"; done
  check "natc1 sets 4 lanes" set91 4
  lanes_up91 4 "for the idle connections"
  for s in natc1 site2; do
    xp "$s" "$env91 wl-daemon restart"
    wait_for 30 "$s: the daemon runs" x "$s" "wanderlan status --json"
  done
  lanes_up91 4 "after the restart"
  for s in "natc1 site2" "site2 natc1"; do
    # shellcheck disable=SC2086
    wait_eq 90 "${s% *}: the relay is ready" true peer91 $s '.relay.ready'
  done
  # (They are awake for a minute after the last hello.)
  for s in natc1 site2; do wait_eq 150 "$s: its idle connections rest" yes rest91 "$s"; done
  had=0
  for s in natc1 site2; do
    subflows91 "$s" >"$RUN_DIR/had91-$s"
    n=$(grep -c . "$RUN_DIR/had91-$s")
    had=$((had + n))
    check "$s: it has idle connections ($n subflows)" test "$n" -ge 8
  done
  asked=$(($(count91 natc1 TcpExtTCPKeepAlive) + $(count91 site2 TcpExtTCPKeepAlive)))
  # (Two minutes after their last packet, and what the kernel's timers are
  # late: each connection falls due once. Its request counts for the other
  # end too, which then does not ask; at the same moment both do. With an end
  # that asks every 30 s there are five rounds.)
  sleep 150
  asked=$(($(count91 natc1 TcpExtTCPKeepAlive) + $(count91 site2 TcpExtTCPKeepAlive) - asked))
  check "each connection asked once in two and a half minutes, not five times ($asked packets, $((had / 2)) connections)" \
    test "$asked" -ge $((had / 2)) -a "$asked" -le $((had * 3 / 2))
  check "the same connections are still there" \
    test "$(left91 natc1) $(left91 site2)" = "$(grep -c . "$RUN_DIR/had91-natc1") $(grep -c . "$RUN_DIR/had91-site2")"

  cut91 on
  gone=$(gone91 75)
  # (The minute of before, and the looks.)
  check "a peer that is gone: no connection to it is left after a minute ($gone s)" \
    test "$gone" != no -a "${gone/no/99}" -le 63
  cut91 off
  wait_eq 90 "natc1: the relay is ready again" true peer91 natc1 site2 '.relay.ready'

  # site2 starts anew, and no packet says so: the connections natc1 has are
  # unknown there.
  wait_eq 150 "natc1: its idle connections rest again" yes rest91 natc1
  subflows91 natc1 >"$RUN_DIR/had91-natc1"
  : >"$RUN_DIR/had91-site2"
  check "natc1: it has idle connections again" test "$(left91 natc1)" -ge 8
  cut91 on
  xp site2 "$env91 wl-daemon restart"
  cut91 off
  gone=$(gone91 75)
  # (Mostly about 20 s: each asks 30 s after its last packet, and is told that
  # nobody knows it. A question from before the two boxes spoke again is lost;
  # the next comes 10 s later. Never longer than where the peer is gone.)
  check "a peer that started anew: none of the connections of before is left ($gone s)" \
    test "$gone" != no -a "${gone/no/99}" -le 63
  wait_for 30 "site2: the daemon runs" x site2 "wanderlan status --json"
  wait_eq 90 "natc1: the relay is ready after it" true peer91 natc1 site2 '.relay.ready'
fi

if part91 old && x site2 "ls /opt/old/wanderland*"; then
  # old91: the numbers asked for at natc1, and what becomes of them with a
  # peer that has four lanes at most
  old91() {
    local n
    for n in 2 16 3 16; do
      check "natc1 sets $n lanes" set91 "$n"
      lanes_up91 $((n > 4 ? 4 : n)) "with $version at $s"
      step91 "with $version at $s, $n set" 3
    done
    force91 2
    sleep 3
    force91 16
  }
  # (An older version at natc1 takes four at most: only what site2 sends on
  # changes, and it does not, as natc1 does not say that it may.)
  old_client91() {
    local n
    for n in 2 16; do
      force91 "$n"
      step91 "with $version at $s, $n forced" 4
    done
  }
  for old in $(x site2 "ls /opt/old | grep -o 'wanderland.*'"); do
    version=$(x site2 "/opt/old/$old --version | awk '{ print \$2 }'")
    for s in site2 natc1; do
      begin "The number of lanes changes: an older version at $s ($version)"

      x natc1 "rm -f /run/lanes91"
      x site2 "rm -f /run/lanes91"
      check "natc1 sets 4 lanes" set91 4
      x "$s" "wl-daemon stop; cp /usr/bin/wanderland /opt/wanderland.new; cp /opt/old/$old /usr/bin/wanderland"
      xp "$s" "$env91 wl-daemon start"
      other=$([ "$s" = site2 ] && echo natc1 || echo site2)
      xp "$other" "$env91 wl-daemon restart"
      for box in natc1 site2; do
        wait_for 30 "$box: the daemon runs" x "$box" "wanderlan status --json"
      done
      lanes_up91 4 "with $version at $s"
      relayed91 "with $version at $s"
      [ "$relays" = yes ] && whole91 "with $version at $s" "$other" "$s" 4
      if [ "$s" = site2 ]; then
        xfer91 "with $version at $s" 900 2 old91
      else
        xfer91 "with $version at $s" 400 2 old_client91
      fi
      right91 "with $version at $s" "$([ "$relays" = yes ] && echo 2)"
      nothing_left91 "with $version at $s" 4
      x "$s" "wl-daemon stop; cp /opt/wanderland.new /usr/bin/wanderland"
      xp "$s" "$env91 wl-daemon start"
      wait_for 30 "$s: the daemon of this version runs again" x "$s" "wanderlan status --json"
    done
  done
fi

begin "The number of lanes changes: nothing is left"

for s in natc1 site2; do
  sysctl91 "$s" ipv4/conf/all/rp_filter "${filter91[$s]:-0}" >/dev/null
  x "$s" "rm -f /run/lanes91; wl-daemon restart"
done
for s in natc1 site2; do wait_for 30 "$s: the daemon runs" x "$s" "wanderlan status --json"; done
path91 off
check "site2's client saw nothing wrong in any of them either" \
  x c-site2 "pkill -x wl-xfer; ! grep -E 'CORRUPT|SHORT' /tmp/xfer91-server.txt"
check "natc1 takes its number back" set91 default
xq natc1 "wanderlan reset --yes"
check "site2 removes natc1" x site2 "wanderlan site remove natc1 --confirm"
wait_eq 60 "site2 has no tunnel to natc1 any more" "" eval "x site2 'tun natc1'"
for s in natc1 site2; do
  wait_eq 40 "$s: no lane device is left" "" devs91 "$s"
  check "$s: no rule and no endpoint of the relay is left" \
    x "$s" "! ip rule show | grep -q 'ipproto tcp .*lookup 14642708' && ! ip mptcp endpoint show | grep -q . && ! ip route show table all proto 88 | grep -q ."
  check "$s: no panic in the log" x "$s" "! grep -q panicked /var/log/wanderland.log"
done
client_vlan_del c-natc1 20
