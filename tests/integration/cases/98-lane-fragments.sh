# shellcheck shell=bash
# Full frames on every lane, whatever the path does with IP fragments. natc1
# (behind the NAT, the lane client) joins site2 (the lane server), encrypted
# with four lanes, the lane relay off. Full UDP datagrams (1472 bytes, the
# frame does not fit the path through WireGuard) of 120 flows, each from a
# port of its own, so that every lane gets some, go both ways and arrive:
# where the path carries fragments, where it loses them, and while it changes
# from one to the other and back under the traffic. The boxes split such
# frames between them all the time; with `fragments = "outside"` too. With
# the split between the boxes off at site2 (as a box of 1.3.28 or older)
# both split the frames' packets themselves. A path that gets smaller than
# the boxes measured it makes fragments of the WireGuard packets of every
# lane: site2 takes them too. Both boxes bundle (docs/how-it-works.md): their
# programs cut the frames, and their kernels have nothing to put together;
# with the bundling off at site2, as towards a box of 1.3.31, the kernels do
# it, on every lane too. With one lane the boxes cut where they bundle, and
# else only where fragments are lost. (1.3.0 to 1.3.30: where the path carried
# fragments, the full frames of natc1 on lanes 1 to 3 never arrived: site2
# cannot tell the lane of a packet its kernel put together.) (At the end
# natc1 leaves site2 again at the end.)
# Starts from: five sites

peer98() { # peer98 <site> <peer> <jq expression on the peer>
  jqs "$1" ".peers[] | select(.name == \"$2\") | $3"
}
state98() {
  peer98 "$1" "$2" '"\(.identity_state) \(if .encrypted then "wg" else .tunnel end) \(.port_state)"'
}
lanes98() { peer98 "$1" "$2" '[.wireguard.lanes.lanes[]?.state] | join(" ")'; }
# How a box sends full frames to its peer: "<split above> <between the boxes>"
split98() { peer98 "$1" "$2" '"\(.split_above) \(.split_between)"'; }
# The same, and whether it bundles them.
how98() { peer98 "$1" "$2" '"\(.split_above) \(.split_between) \(.bundled // false)"'; }
# up98 <how natc1 and site2 send them>: after a restart both send full
# frames so, and the lanes are up
up98() {
  wait_eq 90 "natc1 sends full frames to site2 so: $1 (limit, between the boxes, bundled)" "$1" how98 natc1 site2
  wait_eq 60 "site2 to natc1 too" "$1" how98 site2 natc1
  wait_eq 120 "natc1: its lanes are up" "up up up" lanes98 natc1 site2
  wait_eq 60 "site2: the same" "up up up" lanes98 site2 natc1
}
# drop98 <box> add|delete: the path to the box loses every IPv4 fragment
# (not those that come out of WireGuard)
drop98() {
  if [ "$2" = add ]; then
    x "$1" "nft add table ip frag98 && nft add chain ip frag98 pre '{ type filter hook prerouting priority -500; }' && nft add rule ip frag98 pre 'iifname != \"wlg*\" ip frag-off & 0x3fff != 0' counter drop"
  else
    x "$1" "nft delete table ip frag98"
  fi
}
# devs98 <box> <tx_bytes|rx_packets|...>: that of wlgx, wlgx1, wlgx2, wlgx3
devs98() {
  x "$1" "for d in wlgx wlgx1 wlgx2 wlgx3; do cat /sys/class/net/\$d/statistics/$2; done | tr '\n' ' '"
}
# warm98: 3 s of TCP of 64 connections both ways, so that both boxes know
# the round trip of every lane: they give a lane they do not know as near
# only a few new flows.
warm98() {
  x c-site2 "(timeout 30 iperf3 -s -1 -p 5299 >/dev/null 2>&1 &); sleep 1"
  xq c-natc1 "timeout 25 iperf3 -c 10.20.0.2 -p 5299 -t 3 -b 100K -P 64 --bidir"
}
# put98 <box>: the IPv4 packets its kernel put together
put98() { x "$1" "nstat -az IpReasmOKs | awk '/IpReasmOKs/ { print \$2 }'"; }
# lost98 <box>: how often it gave up on one of which it had a part
lost98() { x "$1" "nstat -az IpReasmFails | awk '/IpReasmFails/ { print \$2 }'"; }
# cut98 <box>: the fragments it made
cut98() { x "$1" "nstat -az IpFragCreates | awk '/IpFragCreates/ { print \$2 }'"; }
# udp98 <seconds> <-R or nothing> [<port>]: full datagrams of 120 flows from
# natc1's client to site2's (-R: back), as iperf3 says it (JSON)
udp98() {
  local port=${3:-5298}
  x c-site2 "(timeout $(($1 + 25)) iperf3 -s -1 -p $port >/dev/null 2>&1 &); sleep 1"
  x c-natc1 "timeout $(($1 + 20)) iperf3 -u -c 10.20.0.2 -p $port -t $1 -b 50K -l 1472 -P 120 $2 -J"
}
# share98 <iperf3's JSON>: "<sent> <arrived> <flows of which 1 % or more is missing>"
# (Its "packets" of the receiver count the gaps in a flow too.)
share98() {
  jq -r '(.end.sum_sent.packets // 0) as $s
    | ((.end.sum_received.packets // 0) - (.end.sum_received.lost_packets // 0)) as $r
    | ([.end.streams[]?.udp | select(.lost_packets * 100 > .packets)] | length) as $bad
    | "\($s) \($r) \($bad)"' <<<"$1" 2>/dev/null || echo "0 0 x"
}
# full98 <tag> [clients]: full datagrams both ways; at least 99 % arrive, and every
# lane carried some (15000 bytes are ten of them, the least a flow sends;
# the small packets that open the flows make a few thousand on a lane):
# what the devices of the box that sends took, those of the other gave. And
# the kernel of the box that gets them puts (nearly) all together: the lanes
# run side by side, and with the kernel's own net.ipv4.ipfrag_max_dist (64)
# it gives up on 5 to 16 of 2000. (Those the boxes bundle it never sees.)
# With "clients" the clients get the packets in fragments, and their own
# kernels, with those 64, give up on some: they count as arrived, as far as
# the client counted them (at least 90 % must arrive all the same).
full98() {
  local tag=$1 by=${2:-boxes} dir from to out sent got bad a b c d e f i tx rx kib put lost own
  warm98
  for dir in "" -R; do
    from=natc1 to=site2
    [ -n "$dir" ] && from=site2 to=natc1
    read -r -a a <<<"$(devs98 $from tx_packets)"
    read -r -a b <<<"$(devs98 $to rx_packets)"
    read -r -a e <<<"$(devs98 $from tx_bytes)"
    put=$(put98 $to) lost=$(lost98 $to) own=$(lost98 c-$to)
    out=$(udp98 3 "$dir")
    put=$(($(put98 $to) - put)) lost=$(($(lost98 $to) - lost)) own=$(($(lost98 c-$to) - own))
    read -r -a c <<<"$(devs98 $from tx_packets)"
    read -r -a d <<<"$(devs98 $to rx_packets)"
    read -r -a f <<<"$(devs98 $from tx_bytes)"
    read -r sent got bad <<<"$(share98 "$out")"
    tx="" rx="" kib=""
    for i in 0 1 2 3; do
      tx+="$((c[i] - a[i])) " rx+="$((d[i] - b[i])) " kib+="$(((f[i] - e[i]) / 1024)) "
    done
    info "$tag: from $from to $to: $got of $sent full datagrams arrived; by lane: $from sent ${tx}packets (${kib% } KiB), $to got ${rx% }; $to's kernel put $put together and gave up on $lost"
    if [ "$by" = clients ]; then
      info "$tag: $to's client gave up on $own itself"
      check "$tag: at least 90 % of the full datagrams of 120 flows from $from's client to $to's arrive" \
        test "${sent:-0}" -gt 1000 -a $((${got:-0} * 100)) -ge $((${sent:-0} * 90))
      got=$((${got:-0} + own))
    fi
    check "$tag: full datagrams of 120 flows from $from's client to $to's arrive" \
      test "${sent:-0}" -gt 1000 -a $((${got:-0} * 100)) -ge $((${sent:-0} * 99))
    check "$tag: $to's kernel gives up on at most one of 1000" \
      test $((lost * 1000)) -le "${sent:-0}"
    for i in 1 2 3; do
      check "$tag: $from sent some on lane $i, and $to got them" \
        test $((f[i] - e[i])) -ge 15000 -a $((d[i] - b[i])) -ge $(((c[i] - a[i]) * 95 / 100))
    done
  done
}

begin "Full frames on every lane: natc1 joins site2, four lanes"

for s in natc1 site2; do
  x "$s" "wl-daemon restart"
  wait_for 30 "$s: the daemon runs" x "$s" "wanderlan status --json"
done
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
wait_eq 90 "site2: the tunnel to natc1 runs through WireGuard" "confirmed wg up" state98 site2 natc1
wait_eq 30 "natc1: its tunnel to site2 too" "confirmed wg up" state98 natc1 site2
check "natc1 sets four lanes for its tunnel to site2" x natc1 "wanderlan settings lanes site2 4 --confirm"
wait_eq 120 "natc1: its lanes 1 to 3 shook hands" "up up up" lanes98 natc1 site2
wait_eq 60 "site2: the same" "up up up" lanes98 site2 natc1
client_vlan c-natc1 20 10.20.0.31/24
client_vlan c-site2 20 10.20.0.2/24
expect_ping c-natc1 10.20.0.2 "VLAN 20: natc1 reaches site2's client through the tunnel"

begin "Full frames on every lane: a path that carries fragments, and one that loses them"

up98 "1386 true true"
for s in natc1 site2; do xq "$s" "wanderlan probe"; done
wait_eq 60 "natc1: the path to site2 is 1500 bytes and carries fragments" "1500 false" \
  peer98 natc1 site2 '"\(.pmtu) \(.fragments_lost)"'
wait_eq 60 "site2: the path to natc1 too" "1500 false" \
  peer98 site2 natc1 '"\(.pmtu) \(.fragments_lost)"'
full98 "fragments arrive"
check "natc1 splits full frames to site2 between the boxes, though fragments arrive" \
  test "$(split98 natc1 site2)" = "1386 true"
check "site2 to natc1 too" test "$(split98 site2 natc1)" = "1386 true"
check "wanderlan status says why" \
  x natc1 "wanderlan status | grep 'split between the boxes' | grep -q 'the tunnel has lanes'"
for s in natc1 site2; do drop98 "$s" add; xq "$s" "wanderlan probe"; done
wait_eq 60 "natc1: fragments to site2 are lost" true peer98 natc1 site2 '.fragments_lost'
wait_eq 60 "site2: fragments to natc1 too" true peer98 site2 natc1 '.fragments_lost'
full98 "fragments are lost"
for s in natc1 site2; do drop98 "$s" delete; xq "$s" "wanderlan probe"; done
wait_eq 60 "natc1: fragments to site2 arrive again" false peer98 natc1 site2 '.fragments_lost'
wait_eq 60 "site2: fragments to natc1 too" false peer98 site2 natc1 '.fragments_lost'

begin "Full frames on every lane: the path changes under the traffic"

# 60 s of full datagrams both ways at once, while the path loses fragments,
# carries them again, and once more.
for dir in up down; do
  (udp98 60 "$([ "$dir" = down ] && echo -R)" "$([ "$dir" = up ] && echo 5297 || echo 5296)" >"$RUN_DIR/change98-$dir.json") &
done
sleep 5
for round in 1 2; do
  for s in natc1 site2; do drop98 "$s" add; xq "$s" "wanderlan probe"; done
  wait_eq 20 "round $round: natc1: fragments to site2 are lost" true peer98 natc1 site2 '.fragments_lost'
  wait_eq 20 "round $round: site2: to natc1 too" true peer98 site2 natc1 '.fragments_lost'
  for s in natc1 site2; do drop98 "$s" delete; xq "$s" "wanderlan probe"; done
  wait_eq 20 "round $round: natc1: fragments to site2 arrive again" false peer98 natc1 site2 '.fragments_lost'
  wait_eq 20 "round $round: site2: to natc1 too" false peer98 site2 natc1 '.fragments_lost'
done
for dir in up down; do
  check "the path changed while the datagrams still went ($dir)" test ! -s "$RUN_DIR/change98-$dir.json"
done
wait
for dir in up down; do
  from="natc1's client to site2's"
  [ "$dir" = down ] && from="site2's client to natc1's"
  read -r sent got bad <<<"$(share98 "$(cat "$RUN_DIR/change98-$dir.json")")"
  info "the path changed four times: from $from: $got of $sent full datagrams arrived, $bad flows lost 1 % or more"
  check "the path changed four times: the full datagrams from $from arrive" \
    test "${sent:-0}" -gt 20000 -a $((${got:-0} * 100)) -ge $((${sent:-0} * 99))
done

begin "Full frames on every lane: fragments = \"outside\" and a peer that puts nothing together"

out=$(x natc1 "wanderlan settings fragments outside --confirm" 2>&1)
check "natc1 takes fragments outside, and says what it does with lanes: $(tail -n 2 <<<"$out" | tr '\n' ' ')" \
  grep -q 'lanes' <<<"$out"
wait_eq 30 "natc1 still splits full frames to site2 between the boxes" "1386 true" split98 natc1 site2
full98 "fragments outside at natc1"
check "natc1: back to auto" x natc1 "wanderlan settings fragments default --confirm"
x site2 "WANDERLAN_TUNNEL_SPLIT=0 wl-daemon restart"
wait_for 30 "site2: the daemon runs again, without the split between the boxes" x site2 "wanderlan status --json"
wait_eq 90 "natc1 splits the frames' packets to site2 itself" "1386 false" split98 natc1 site2
wait_eq 60 "site2 to natc1 too" "1386 false" split98 site2 natc1
wait_eq 120 "natc1: its lanes are up" "up up up" lanes98 natc1 site2
wait_eq 60 "site2: the same" "up up up" lanes98 site2 natc1
# (The clients put the packets together themselves, with the 64 of their own
# kernels: they give up on 7 to 50 of 1560.)
full98 "site2 puts nothing together" clients

begin "Full frames on every lane: the bundling off at site2, as towards a box of 1.3.31"

x site2 "WANDERLAN_BUNDLE=0 wl-daemon restart"
wait_for 30 "site2: the daemon runs again, without the bundling" x site2 "wanderlan status --json"
up98 "1386 true false"
full98 "no bundling, fragments arrive"
for s in natc1 site2; do drop98 "$s" add; xq "$s" "wanderlan probe"; done
wait_eq 60 "natc1: fragments to site2 are lost" true peer98 natc1 site2 '.fragments_lost'
wait_eq 60 "site2: fragments to natc1 too" true peer98 site2 natc1 '.fragments_lost'
full98 "no bundling, fragments are lost"
for s in natc1 site2; do drop98 "$s" delete; xq "$s" "wanderlan probe"; done
wait_eq 60 "natc1: fragments to site2 arrive again" false peer98 natc1 site2 '.fragments_lost'
wait_eq 60 "site2: fragments to natc1 too" false peer98 site2 natc1 '.fragments_lost'
x site2 "wl-daemon restart"
wait_for 30 "site2: the daemon runs again" x site2 "wanderlan status --json"
up98 "1386 true true"

begin "Full frames on every lane: a path smaller than the boxes measured it"

# Neither box measures again for a while (an hour), and the router sends
# 1492 bytes towards both from now on: it makes fragments of every full
# WireGuard packet. (By the MTU of its routes. With that of its interfaces
# their veth would drop what comes in larger: no path that fragments.)
for s in natc1 site2; do
  check "$s measures the path every hour" x "$s" "wanderlan settings mtu-check 1h --confirm"
done
# (That and "probe" have them measure once more, within seconds. The test of
# the fragments is the last of it: nothing else makes fragments now, and
# site2 is natc1's only peer.)
cut=$(cut98 natc1) put=$(put98 natc1)
for s in natc1 site2; do xq "$s" "wanderlan probe"; done
wait_for 40 "natc1 measured the path to site2" eval '[ "$(cut98 natc1)" -gt "$cut" ]'
wait_for 40 "site2 measured that to natc1" eval '[ "$(put98 natc1)" -gt "$put" ]'
sleep 2
check "they found 1500 bytes" \
  test "$(peer98 natc1 site2 .pmtu) $(peer98 site2 natc1 .pmtu)" = "1500 1500"
# path98 <mtu>: that of the router's routes to site2 and to the NAT (0: the interface's)
path98() {
  local net r
  for net in 10.100.2.0/24 10.100.20.0/24; do
    r=$(x router "ip -4 route show $net | sed 's/ mtu [0-9]*//'")
    x router "ip route change $r$([ "$1" = 0 ] || echo " mtu $1")"
  done
}
cuts=$(cut98 router)
path98 1492
full98 "a path of 1492 that the boxes take for 1500"
info "the router made $(($(cut98 router) - cuts)) fragments"
check "the router made fragments of the full WireGuard packets" \
  test $(($(cut98 router) - cuts)) -ge 3000
check "they still take it for 1500" \
  test "$(peer98 natc1 site2 .pmtu) $(peer98 site2 natc1 .pmtu)" = "1500 1500"
path98 0
for s in natc1 site2; do
  check "$s measures the path as before" x "$s" "wanderlan settings mtu-check default --confirm"
done

begin "Full frames on one lane: cut where the boxes bundle, else only where fragments are lost"

check "natc1 sets one lane for its tunnel to site2" x natc1 "wanderlan settings lanes site2 1 --confirm"
wait_eq 60 "natc1 and site2 agree on one lane" 1 peer98 natc1 site2 '.wireguard.lanes.agreed // 1'
wait_eq 60 "natc1 bundles to site2 on one lane too" "1386 true true" how98 natc1 site2
wait_eq 60 "site2 to natc1 too" "1386 true true" how98 site2 natc1
# (For two or three seconds after a change to fewer lanes site2 still sends
# on those that are gone, with or without the bundling; iperf3 waits for
# good where the first packet of one of its flows is lost.)
sleep 6
out=$(udp98 3 "" 5294)
read -r sent got bad <<<"$(share98 "$out")"
check "one lane: the full datagrams arrive bundled ($got of $sent)" \
  test "${sent:-0}" -gt 1000 -a $((${got:-0} * 100)) -ge $((${sent:-0} * 99))
x site2 "WANDERLAN_BUNDLE=0 wl-daemon restart"
wait_for 30 "site2: the daemon runs again, without the bundling" x site2 "wanderlan status --json"
wait_eq 90 "natc1 no longer bundles to site2" false peer98 natc1 site2 '.bundled // false'
for s in natc1 site2; do xq "$s" "wanderlan probe"; done
wait_eq 60 "natc1: fragments arrive: it splits nothing, the tunnel packets go in fragments" \
  "null false" split98 natc1 site2
wait_eq 60 "site2 to natc1 too" "null false" split98 site2 natc1
# (A port of its own: where the datagrams before did not arrive, the server of
# iperf3 still waits for them on the other.)
out=$(udp98 3 "" 5295)
read -r sent got bad <<<"$(share98 "$out")"
check "one lane: the full datagrams arrive in fragments ($got of $sent)" \
  test "${sent:-0}" -gt 1000 -a $((${got:-0} * 100)) -ge $((${sent:-0} * 99))
for s in natc1 site2; do drop98 "$s" add; xq "$s" "wanderlan probe"; done
wait_eq 60 "natc1: fragments are lost: it splits between the boxes" "1386 true" split98 natc1 site2
wait_eq 60 "site2 to natc1 too" "1386 true" split98 site2 natc1
for s in natc1 site2; do drop98 "$s" delete; done

x site2 "wl-daemon restart"
wait_for 30 "site2: the daemon runs again" x site2 "wanderlan status --json"
xq natc1 "wanderlan reset --yes"
check "site2 removes natc1" x site2 "wanderlan site remove natc1 --confirm"
wait_eq 60 "site2 has no tunnel to natc1 any more" "" eval "x site2 'tun natc1'"
client_vlan_del c-natc1 20
