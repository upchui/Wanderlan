# shellcheck shell=bash
# Box interfaces, what goes wrong around them: the default route of site2
# leads into a VLAN and the tunnels with that VLAN are cut; a breakout and a
# box interface of site3 in one VLAN; IPv6 from a router behind the tunnel
# (SLAAC). After case 20.

# box_of <site> <vid> <filter>: of its interface in that VLAN, as the
# status says.
box_of() { jqs "$1" ".box_interfaces[] | select(.vid == $2) | $3"; }
# takes_boxes <site>: its daemon writes /proc/sys, as on a box (read-only
# in the containers), and has a machine id of its own (one image and one
# host for all sites).
takes_boxes() {
  xp "$1" "mount -o remount,rw /proc/sys"
  x "$1" "tr -d - </proc/sys/kernel/random/uuid >/etc/machine-id; wl-daemon restart"
  wait_for 60 "$1 runs with a machine id of its own" \
    x "$1" "wanderlan status --json | jq -e '.state == \"running\"'"
  keyed "$1"
}

# One address "in the internet", 203.0.113.1, at two places: the router has
# it (the way of the uplinks), and a device behind the gateway of a VLAN.
# Each says who it is to whoever connects.
says_who() { # says_who <box> <word>
  x "$1" "ip addr show dev lo to 203.0.113.1 | grep -q . || ip -4 addr show to 203.0.113.1 | grep -q . || ip addr add 203.0.113.1/32 dev lo
    setsid bash -c 'while :; do echo $2 | nc -N -l 203.0.113.1 5044; done' >/dev/null 2>&1 </dev/null &
    echo \$! >/run/says-who.pid"
}
says_no_more() {
  x "$1" "kill -- -\$(cat /run/says-who.pid); ip addr del 203.0.113.1/32 dev lo 2>/dev/null; true"
}
# who <box>: whom a new connection of the box to 203.0.113.1 reaches.
who() {
  x "$1" 'for i in 1 2 3; do
      w=$(nc -w 2 203.0.113.1 5044 </dev/null 2>/dev/null) && [ -n "$w" ] && break
      sleep 0.3
    done; echo "${w:-nobody}"'
}

begin "Box interfaces: the default route leads into a VLAN and its tunnels are cut"

takes_boxes site2
says_who router uplink
client_vlan c-site1 38 10.38.0.1/24
says_who c-site1 vlan
x c-site1 "rm -f /tmp/box38.leases
  dnsmasq --conf-file=/dev/null --port=0 --user=root --bind-interfaces --pid-file=/run/box38.pid \
    --interface=trunk0.38 --except-interface=lo --dhcp-range=10.38.0.50,10.38.0.99,2m \
    --dhcp-authoritative --dhcp-leasefile=/tmp/box38.leases"
wait_eq 10 "without box interfaces site2 goes out by its uplink" uplink who site2
check "site2 gets an address in VLAN 38, the default route there" \
  x site2 "wanderlan interface add 38 --default-route on --confirm"
wait_eq 30 "site2 has its address" "ok true" box_of site2 38 '"\(.state) \(.default_route_active)"'
address=$(box_of site2 38 '.addresses[0].address')
wait_eq 10 "its new connections leave through the VLAN" vlan who site2

# (Only what it sends by UDP: the uplink itself works.)
cut_off site2 udp
wait_eq 60 "the tunnels cut: the status says that the default route is not in use" false \
  box_of site2 38 .default_route_active
wait_eq 5 "its new connections leave by the uplink again" uplink who site2
check "the status names the reason" \
  grep -q 'no tunnel with this VLAN is up: new connections of the box leave by the uplink' \
  <<<"$(box_of site2 38 '.notes | join("; ")')"
check "it keeps its address" test "$(box_of site2 38 '.addresses[0].address')" = "$address"

# As after a power failure: the box starts without a tunnel.
x site2 "wl-daemon restart"
wait_eq 30 "started without a tunnel it waits for the DHCP server" waiting box_of site2 38 .state
check "and says why" grep -qE 'no answer of a DHCP server .*no tunnel with this VLAN is up' \
  <<<"$(box_of site2 38 .reason)"
check "it goes out by its uplink" test "$(who site2)" = uplink

cut_off site2 none
keyed site2
wait_eq 15 "the tunnels are back: the same address as before" "ok $address" \
  box_of site2 38 '"\(.state) \(.addresses[0].address)"'
wait_eq 15 "and its new connections leave through the VLAN" vlan who site2
expect_ping c-site2 10.20.0.1 "VLAN 20: site2's client reaches site1's"
check "the interface is removed" x site2 "wanderlan interface remove 38 --confirm"
wait_eq 10 "site2 goes out by its uplink as before" uplink who site2
xp site2 "mount -o remount,ro /proc/sys"
says_no_more c-site1
x c-site1 "kill \$(cat /run/box38.pid)"
client_vlan_del c-site1 38

begin "Box interfaces: IPv6 from a router behind the tunnel (SLAAC)"

takes_boxes site3
# advertises <prefix>: c-site1 is the router of VLAN 39 with that /64.
# (The VLAN anew: to flush its addresses takes the link-local one too, and a
# router advertises itself with that.)
advertises() {
  x c-site1 "[ ! -f /run/box39.pid ] || kill \$(cat /run/box39.pid)"
  client_vlan_del c-site1 39
  client_vlan c-site1 39 10.39.0.1/24
  x c-site1 "ip -6 addr add $1::1/64 dev trunk0.39 nodad
    dnsmasq --conf-file=/dev/null --port=0 --user=root --bind-interfaces --pid-file=/run/box39.pid \
      --interface=trunk0.39 --except-interface=lo --enable-ra --ra-param=trunk0.39,10 \
      --dhcp-range=$1::,ra-only,64,10m"
}
# by_mac <prefix> <mac>: the address a device with that MAC makes there.
by_mac() {
  local a b c d e f
  IFS=: read -r a b c d e f <<<"$2"
  printf '%s:0:%x:%x:%x:%x/64' "$1" $((0x$a$b ^ 0x0200)) $((0x${c}ff)) $((0xfe$d)) $((0x$e$f))
}
# has6 <address>: wlh39 has it, usable (the kernel asks first whether it is
# free, which takes a second).
has6() { x site3 "ip -6 addr show dev wlh39 -tentative to ${1%/*} | grep -q 'inet6 '"; }
# own6: the routing of site3 without wanderlan, and its resolver (not the
# link-local network, which the kernel gives every interface).
own6() { x site3 "ip -6 route show table main | grep -v '^fe80::/64 '; ip -6 rule show | grep -v 'proto 89'; cat /etc/resolv.conf"; }
own6_before=$(own6)
advertises 2001:db8:39
check "site3 gets an IPv6 address in VLAN 39 only" \
  x site3 "wanderlan interface add 39 --ipv4 off --ipv6 slaac --confirm"
wait_eq 30 "it has one from the router" "ok slaac" \
  box_of site3 39 '"\(.state) \(.addresses[0].from)"'
mac=$(box_of site3 39 .mac)
address=$(by_mac 2001:db8:39 "$mac")
info "$mac $(box_of site3 39 '.addresses[0].address')"
wait_for 5 "made from its MAC address" has6 "$address"
check "and no other but its link-local one" \
  test "$(x site3 "ip -6 -o addr show dev wlh39 | grep -vc ' fe80:'")" = 1
expect_ping c-site1 "${address%/*}" "site1's client reaches site3 itself over IPv6"
check "the main table, the other rules and the resolver of site3 are as before" \
  test "$(own6)" = "$own6_before"
check "the kernel takes no route from the router there" \
  x site3 "! ip -6 route show table all dev wlh39 | grep -q 'proto ra'"
x site3 "wl-daemon restart"
wait_eq 60 "after a restart it is there again" ok box_of site3 39 .state
wait_for 5 "with the same address" has6 "$address"

x c-site1 "ip -6 addr add 2001:db8:ffff::99/128 dev lo"
check "2001:db8:ffff::99 is not reached by the uplink" \
  x site3 "! ping -c 2 -i 0.2 -W 1 2001:db8:ffff::99"
check "the default route of IPv6 through VLAN 39" \
  x site3 "wanderlan interface set 39 --default-route on --confirm"
wait_for 20 "what site3 opens to elsewhere goes to the router of the VLAN" \
  ping_once site3 2001:db8:ffff::99
check "over IPv4 site3 goes out by its uplink" test "$(who site3)" = uplink
check "the main table is still as it was" test "$(own6)" = "$own6_before"
check "and off again" x site3 "wanderlan interface set 39 --default-route off --confirm"
x c-site1 "ip -6 addr del 2001:db8:ffff::99/128 dev lo"

advertises 2001:db8:3939
address=$(by_mac 2001:db8:3939 "$mac")
wait_for 40 "the router has another prefix: the address follows" has6 "$address"
expect_ping c-site1 "${address%/*}" "site1's client reaches site3 there"
check "the interface is removed" x site3 "wanderlan interface remove 39 --confirm"
x c-site1 "kill \$(cat /run/box39.pid); rm -f /run/box39.pid"
client_vlan_del c-site1 39

begin "Box interfaces: one VLAN with a breakout and an address of the box"

# Only a client breaks out (as in case 95): site3 is one until the end of
# the case. The gateway of VLAN 44 is at site2; it has 203.0.113.1 too.
check "site3 becomes a client of site2" x site2 "wanderlan role site3 client site2 --confirm"
wait_eq 60 "site3 knows only its server site2" site2 jqs site3 '[.peers[].name] | join(" ")'
keyed site3
client_vlan c-site2 44 10.44.0.1/24
client_vlan c-site3 44 10.44.0.3/24
x c-site3 "ip route replace default via 10.44.0.1 dev trunk0.44"
says_who c-site2 vlan
wait_eq 20 "without a breakout site3's client goes to the gateway of the VLAN" vlan who c-site3
check "VLAN 44 breaks out at site3" x site3 "wanderlan breakout site3 44 on --confirm"
wait_eq 30 "the breakout is in place" true jqs site3 '.breakout[0].ready'
wait_eq 20 "site3's client goes out by the uplink of site3" uplink who c-site3
check "site3 gets an address in the same VLAN" \
  x site3 "wanderlan interface add 44 --ipv4 10.44.0.30/24 --gateway 10.44.0.1 --confirm"
wait_eq 30 "it has it" "ok 10.44.0.30/24" box_of site3 44 '"\(.state) \(.addresses[0].address)"'
expect_ping c-site3 10.44.0.30 "its own client reaches site3 there"
expect_ping c-site2 10.44.0.30 "site2's client reaches it through the tunnel"
expect_ping site3 10.44.0.1 "site3 reaches the gateway through the tunnel"
check "the breakout goes on: site3's client by the uplink" test "$(who c-site3)" = uplink
check "site3 itself too" test "$(who site3)" = uplink
out_dev=$(jqs site3 '.breakout[0].ipv4.dev')
check "the default route of site3 through the VLAN" \
  x site3 "wanderlan interface set 44 --default-route on --confirm"
wait_eq 20 "site3 itself goes to the gateway of the VLAN" vlan who site3
check "its client still by the uplink" test "$(who c-site3)" = uplink
check "the breakout kept its uplink ($out_dev)" test "$(jqs site3 '.breakout[0].ipv4.dev')" = "$out_dev"
x site3 "wl-daemon restart"
wait_eq 60 "after a restart site3 itself goes to the gateway of the VLAN" vlan who site3
wait_eq 30 "and its client by the uplink" uplink who c-site3

# What goes to a public address breaks out, but not what goes to the box.
check "site3 gets a public address in the VLAN" \
  x site3 "wanderlan interface set 44 --default-route off --gateway auto --ipv4 198.51.100.30/24 --confirm"
wait_eq 30 "it has it" "ok 198.51.100.30/24" box_of site3 44 '"\(.state) \(.addresses[0].address)"'
x c-site3 "ip addr add 198.51.100.3/24 dev trunk0.44"
x c-site2 "ip addr add 198.51.100.2/24 dev trunk0.44"
expect_ping c-site3 198.51.100.30 "its own client reaches site3 at its public address"
expect_ping c-site2 198.51.100.30 "site2's client reaches it through the tunnel"
check "the rest still breaks out" test "$(who c-site3)" = uplink

check "the interface is removed" x site3 "wanderlan interface remove 44 --confirm"
wait_for 10 "nothing of it is left, the breakout is" \
  x site3 "! ip link show wlh44 2>/dev/null && ! nft list tables | grep -q wanderlan-box && ip link show wlbo44"
check "the breakout goes on" test "$(who c-site3)" = uplink
check "VLAN 44 breaks out no more" x site3 "wanderlan breakout site3 44 off --confirm"
says_no_more c-site2
says_no_more router
for c in c-site2 c-site3; do client_vlan_del "$c" 44; done
check "site3 is a server again" x site2 "wanderlan role site3 server --confirm"
xp site3 "mount -o remount,ro /proc/sys"
keyed site1 site2 site3 site4 site5
expect_ping c-site3 10.20.0.1 "VLAN 20: site3's client reaches site1's"
