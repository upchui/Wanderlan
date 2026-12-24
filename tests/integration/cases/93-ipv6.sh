# shellcheck shell=bash
# IPv6 as transport: v6s1 and v6s2 are servers at IPv6 addresses, v6c a
# client behind fw6, a stateful firewall of IPv6 (no NAT: only the answers
# to its own flows come in). The tunnels run over IPv6; v6s1 reaches v6c
# like a client behind NAT until the firewall lets the tunnel port in.
# Encrypted over IPv6, the tunnel compresses its VXLAN packets between the
# WireGuard devices (all but TCP), with the table: pings, small and full, pass compressed
# both ways.
# Starts from: nothing

v6_peer() { # v6_peer <site> <peer> <jq expression on the peer>
  jqs "$1" ".peers[] | select(.name == \"$2\") | $3"
}
v6_code() { awk '$1 == "wanderlan" && $2 == "join" {print $4; exit}'; }

begin "IPv6: two servers at IPv6 addresses build their tunnel over IPv6"

# v6s2 written in another form of its address: the daemons write the
# canonical one (RFC 5952).
# (With the identities of their boxes.)
identities v6s1 v6s2
printf '[network]\nrevision = 1\nvlans = "20"\nmtu_probe_interval = "15s"\ncommit_timeout = "60s"\n\n[[site]]\nname = "v6s1"\naddress = "2001:db8:60::10"\nid = "%s"\n\n[[site]]\nname = "v6s2"\naddress = "2001:DB8:60:0:0::20"\nid = "%s"\n' \
  "${IDS[v6s1]}" "${IDS[v6s2]}" >"$RUN_DIR/network-v6.toml"
for s in v6s1 v6s2; do
  configure "$s" "$RUN_DIR/network-v6.toml"
  x "$s" "wl-daemon start"
done
keyed v6s1 v6s2
check "v6s1 writes the address of v6s2 in its canonical form" \
  eval "entry_of v6s1 v6s2 | grep -q '^address = \"2001:db8:60::20\"'"
check "the tunnel is VXLAN over IPv6 from the site's address" \
  x v6s1 "ip -d link show \$(tun v6s2) | grep -q 'vxlan id [0-9]* .*local 2001:db8:60::10 .*dstport 51822'"
check "it sends to v6s2 (its default FDB entry)" \
  x v6s1 "bridge fdb show dev \$(tun v6s2) | grep -q '^00:00:00:00:00:00 dst 2001:db8:60::20 '"
check "the control probes listen on the site's address" \
  x v6s1 "ss -Hlun | grep -q '\\[2001:db8:60::10\\]:51821'"
# A path of 1500 bytes over IPv6: 20 bytes less for the frames than over
# IPv4 (MSS 1500 - 114).
wait_eq 60 "v6s1 measured the path MTU to v6s2 (1500) and clamps to MSS 1386" "1500 1386" \
  v6_peer v6s1 v6s2 '"\(.pmtu) \(.mss)"'
check "the tunnel to v6s2 splits larger IPv4 packets itself (fragments auto over IPv6: frag=1426)" \
  x v6s1 "wl-hooks \$(tun v6s2) egress | grep -qE '^wl e[0-9a-f]{8} .*frag=1426'"
x v6s1 "ip link add link trunk0p name trunk0p.20 type vlan id 20 && ip addr add 10.20.6.1/24 dev trunk0p.20 && ip link set trunk0p.20 up"
x v6s2 "ip link add link trunk0p name trunk0p.20 type vlan id 20 && ip addr add 10.20.6.2/24 dev trunk0p.20 && ip link set trunk0p.20 up"
wait_for 30 "VLAN 20: v6s1 reaches v6s2 through the tunnel over IPv6" \
  x v6s1 "ping -c 2 -i 0.2 -W 1 -I trunk0p.20 10.20.6.2"
check "VLAN 20: a full frame (1500 bytes) gets through too, split by v6s1" \
  x v6s1 "ping -c 2 -i 0.2 -W 1 -s 1472 -M dont -I trunk0p.20 10.20.6.2"

begin "IPv6: a client behind a stateful firewall joins and is reached like one behind NAT"

x v6c "wl-daemon start"
wait_for 30 "v6c: the daemon runs (unconfigured)" \
  x v6c "wanderlan status --json | jq -e '.state == \"unconfigured\"'"
check "v6c cannot be reached from outside (fw6)" x v6s1 "! ping -c 1 -W 1 2001:db8:66::11 >/dev/null"
invite=$(x v6s1 "wanderlan invite --plain")
check "the invitation names the address of IPv6 (without a port: no brackets)" \
  grep -q 'wanderlan join 2001:db8:60::10 ' <<<"$invite"
code=$(v6_code <<<"$invite")
out=$(x v6c "wanderlan join [2001:db8:60::10]:51821 $code --trunk trunk0" 2>&1)
if grep -q 'Done: "v6c" is part of the network' <<<"$out"; then
  pass "v6c joined over IPv6 (a target with brackets and a port)"
else
  fail "unexpected join output of v6c: $out"
fi
check "v6s1 has v6c at its address of IPv6" \
  test "$(jqs v6s1 '.sites[] | select(.name == "v6c") | .address')" = "2001:db8:66::11"
check "v6s1 takes v6c online" x v6s1 "wanderlan online v6c --confirm"
wait_eq 60 "v6s1: the tunnel to v6c runs through \"NAT\", v6c proved its identity" "confirmed nat up" \
  v6_peer v6s1 v6c '"\(.identity_state) \(.tunnel) \(.port_state)"'
wait_eq 30 "v6c: its tunnel to v6s1 is up" "confirmed nat up" \
  v6_peer v6c v6s1 '"\(.identity_state) \(.tunnel) \(.port_state)"'
wait_eq 30 "v6s1 learned where the tunnel packets of v6c come from (no NAT: its address and tunnel port)" \
  "[2001:db8:66::11]:51822" v6_peer v6s1 v6c .endpoint
wait_eq 30 "v6s1 sent v6c a test frame, the firewall did not let it in: nat" "nat: not reachable" \
  eval "v6_peer v6s1 v6c .tunnel_reason | cut -d' ' -f1-3"
uplink=$(x v6s1 "ip -o -6 addr show | awk '/ 2001:db8:60::10\\// {print \$2; exit}'")
check "v6s1 learns them on the way in of its uplink $uplink, with the code of IPv6 (learn=51822, v6)" \
  x v6s1 "wl-hooks $uplink ingress | grep -E '^wl i[0-9a-f]{8} learn=51822( |$)' | grep -qE ' v6( |$)'"
if x v6s1 "test -e /proc/sys/net/netfilter/nf_conntrack_max"; then
  # (The firewall of fw6 tracks its connections: loaded here.)
  wait_for 20 "v6s1 lets the client tunnels skip connection tracking in the table ip6 wanderlan" \
    x v6s1 "nft list chain ip6 wanderlan pre | grep -q 'udp dport 51822 fib daddr type local notrack'"
else
  info "connection tracking not loaded here: no notrack rules expected"
fi
check "v6s1 has no table ip wanderlan (no network over IPv4)" \
  x v6s1 "! nft list table ip wanderlan 2>/dev/null"
x v6c "ip link add link trunk0p name trunk0p.20 type vlan id 20 && ip addr add 10.20.6.3/24 dev trunk0p.20 && ip link set trunk0p.20 up"
wait_for 30 "VLAN 20: v6c reaches v6s1" x v6c "ping -c 2 -i 0.2 -W 1 -I trunk0p.20 10.20.6.1"
wait_for 30 "VLAN 20: v6c reaches v6s2 through v6s1" x v6c "ping -c 2 -i 0.2 -W 1 -I trunk0p.20 10.20.6.2"

begin "IPv6: the firewall lets the tunnel port in, the test finds it, the tunnel runs direct"

x fw6 "nft add element ip6 fw open '{ 51822 }'"
# A restarted client is tested at once.
x v6c "wl-daemon restart"
wait_eq 90 "v6s1: the tunnel to v6c runs direct now" "confirmed direct up" \
  v6_peer v6s1 v6c '"\(.identity_state) \(.tunnel) \(.port_state)"'
wait_eq 30 "v6c: its tunnel to v6s1 too" "direct" v6_peer v6c v6s1 .tunnel
check "v6s1 sends to the address of v6c" \
  x v6s1 "bridge fdb show dev \$(tun v6c) | grep -q '^00:00:00:00:00:00 dst 2001:db8:66::11 '"
wait_for 30 "VLAN 20: v6c reaches v6s2 through v6s1 (direct)" \
  x v6c "ping -c 2 -i 0.2 -W 1 -I trunk0p.20 10.20.6.2"
x fw6 "nft flush set ip6 fw open"

begin "IPv6: an encrypted tunnel over IPv6 compresses its VXLAN packets"

out=$(x v6s1 "wanderlan encrypt v6c on --confirm" 2>&1)
if grep -q 'is encrypted' <<<"$out"; then
  pass "v6s1 encrypts its tunnel to v6c"
else
  fail "unexpected output of wanderlan encrypt v6c on: $out"
fi
wait_eq 90 "v6s1: the tunnel to v6c runs through WireGuard over IPv6" "confirmed true up" \
  v6_peer v6s1 v6c '"\(.identity_state) \(.encrypted // false) \(.port_state)"'
v6_comp() { # v6_comp <site> <peer>: "<sends> <peer decodes> <decodes> <undecodable> <failed>"
  v6_peer "$1" "$2" '.wireguard.compress | "\(.sends) \(.peer_decodes) \(.decodes) \(.undecodable) \(.failed)"'
}
wait_eq 60 "v6s1: it compresses both ways with v6c" "true true true 0 0" v6_comp v6s1 v6c
wait_eq 60 "v6c: with v6s1 too" "true true true 0 0" v6_comp v6c v6s1
wait_for 30 "VLAN 20: v6c reaches v6s1 through WireGuard" \
  x v6c "ping -c 2 -i 0.2 -W 1 -I trunk0p.20 10.20.6.1"
v6_tab() { # v6_tab <site> <peer>: "<defines entries to it> <it decodes the table>"
  v6_peer "$1" "$2" '.wireguard.compress.table | "\(.sends) \(.peer_decodes)"'
}
wait_eq 60 "v6s1: the table of the compression runs both ways with v6c" "true true" v6_tab v6s1 v6c
wait_eq 60 "v6c: with v6s1 too" "true true" v6_tab v6c v6s1
# (Compressed: protocol 253, or 254 of the table; short: 254 without the
# bit of a definition. The 1472 bytes go after the 56, whose conversation
# has its entries by then.)
for size in 56 1472; do
  x v6c "rm -f /tmp/comp93.pcap; (timeout 60 tcpdump -nUi any -w /tmp/comp93.pcap 'ip proto 253 or ip proto 254' >/dev/null 2>&1 &); sleep 1"
  ping_out=$(x v6c "ping -c 30 -i 0.05 -W 2 -s $size -M dont -I trunk0p.20 10.20.6.1 2>&1" || true)
  sleep 1
  xq v6c "pkill -x tcpdump; sleep 0.5"
  seen=$(x v6c "tcpdump -nr /tmp/comp93.pcap 2>/dev/null | grep -c . || true")
  short=$(x v6c "tcpdump -nr /tmp/comp93.pcap 'ip proto 254 and ip[20] & 0x10 == 0' 2>/dev/null | grep -c . || true")
  info "v6c: 30 pings of $size bytes: $(grep -o '[0-9]* received' <<<"$ping_out"); compressed: $seen packets, short: $short"
  check "VLAN 20: 30 pings of $size bytes from v6c to v6s1 and back, none lost" \
    grep -q '30 packets transmitted, 30 received' <<<"$ping_out"
  check "v6c: they went compressed both ways (protocol 253 or 254)" test "${seen:-0}" -ge 60
  if [ "$size" = 1472 ]; then
    check "v6c: short both ways (the table)" test "${short:-0}" -ge 50
  fi
done
check "v6s1 and v6c: no short packet dropped" \
  test "$(v6_peer v6s1 v6c .wireguard.compress.table.dropped) $(v6_peer v6c v6s1 .wireguard.compress.table.dropped)" = "0 0"
check "v6s1 and v6c: no packet failed to decode or compress" \
  test "$(v6_comp v6s1 v6c | cut -d' ' -f4-) $(v6_comp v6c v6s1 | cut -d' ' -f4-)" = "0 0 0 0"

begin "IPv6: a forged \"packet too big\" lowers no path MTU, at whichever address of the box"

# v6s2 (on the same link) quotes a packet of v6s1's WireGuard port to an
# address nobody has, a new one each time: no tunnel feels the counter-check.
dev93=$(x v6s2 "ip -o -6 addr show | awk '/ 2001:db8:60::20\\// {print \$2; exit}'")
from93=$(x v6s2 "cat /sys/class/net/$dev93/address")
to93=$(x v6s1 "cat /sys/class/net/$uplink/address")
n93=0
too_big93() { # too_big93 <address of v6s1> [<key>=<value> of wl-frame]: "lowered" or "as before"
  local far
  n93=$((n93 + 1))
  far="2001:db8:60::99:$n93"
  x v6s2 "wl-frame $dev93 from=$from93 to=$to93 src=2001:db8:60::20 dst=$1 proto=toobig mtu=1280 \
    qproto=udp qsrc=2001:db8:60::10 qdst=$far sport=51823 dport=51823 ${2-}" || return 1
  sleep 0.2
  if x v6s1 "ip -6 route get $far" | grep -q ' mtu 1280'; then echo lowered; else echo "as before"; fi
}
check "v6s1 has the anycast address of its prefix" \
  x v6s1 "grep -q ' 20010db8006000000000000000000000 ' /proc/net/anycast6"
for guard in default off; do
  check "v6s1: pmtu_guard $guard" x v6s1 "wanderlan settings pmtu-guard $guard --confirm"
  if [ "$guard" = off ]; then
    wait_for 20 "v6s1 has no rules for it" x v6s1 "! nft list table ip6 wanderlan 2>/dev/null | grep -q 'wl pmtu'"
    want="lowered" why="(so the test shows something)"
  else
    wait_for 20 "v6s1 has the rules for it" x v6s1 "nft list table ip6 wanderlan | grep -q 'wl pmtu'"
    want="as before" why=
  fi
  for to in "its address:2001:db8:60::10" "the anycast address:2001:db8:60::" "all nodes:ff02::1"; do
    for how in "whole:" "in fragments:frag=16"; do
      check "pmtu_guard $guard: \"packet too big\" to ${to%%:*}, ${how%%:*}: the path MTU is $want $why" \
        test "$(too_big93 "${to#*:}" "${how#*:}")" = "$want"
    done
  done
done
check "v6s1: pmtu_guard as before" x v6s1 "wanderlan settings pmtu-guard default --confirm"
