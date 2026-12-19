# shellcheck shell=bash
# Box interfaces where something is there twice: the subnet of a VLAN is
# that of the uplink, or has the address of a peer; two boxes with one MAC
# address; a DHCP server that refuses the address it gave. The tunnels stay
# up through all of it. site2 is the box, after case 20.

box() { jqs site2 ".box_interfaces[] | select(.vid == $1) | $2"; }
has() { wait_eq "${3:-30}" "site2 has $2 in VLAN $1" "ok $2" box "$1" '"\(.state) \(.addresses[0].address)"'; }
# peers_stay <seconds>: the peers of site2 that were not reachable at some
# time of it.
peers_stay() {
  x site2 "for i in \$(seq $1); do wanderlan status --json | jq -r '.peers[] | select(.reachable | not) | .name'; sleep 1; done | sort -u"
}
all_stay() { # all_stay <seconds>
  local lost
  lost=$(peers_stay "$1")
  check "every peer stays reachable for $1 s${lost:+ (not: ${lost//$'\n'/, })}" test -z "$lost"
}
wait_for 60 "site2 runs" x site2 "wanderlan status --json | jq -e '.state == \"running\"'"
xp site2 "mount -o remount,rw /proc/sys"
keyed site2
uplink=$(x site2 "ip -4 route show default table main | awk '{print \$5; exit}'")

begin "Box interfaces: the subnet of the uplink is in a VLAN too"

# (Two networks that use the same addresses: a device 10.100.2.200 is
# behind the tunnel only.)
client_vlan c-site1 45 10.100.2.200/24
check "site2 gets 10.100.2.77 in VLAN 45" \
  x site2 "wanderlan interface add 45 --ipv4 10.100.2.77/24 --confirm"
has 45 10.100.2.77/24
expect_ping c-site1 10.100.2.77 "the device in the VLAN reaches it"
check "the router of the uplink is reached by the uplink ($uplink)" \
  x site2 "ip route get 10.100.2.254 | grep -q ' dev $uplink ' && ping -c 2 -i 0.2 -W 1 10.100.2.254"
check "the status says that the box has another way to the subnet" \
  grep -q 'the box has another way to 10.100.2.0/24' <<<"$(box 45 '.notes | join("; ")')"
# Only the uplink answers for the address of the uplink, and it for none of
# the VLAN: what the router asks for 10.100.2.77 nobody answers there.
x router "ip neigh flush to 10.100.2.77 2>/dev/null; ping -c 2 -i 0.2 -W 1 10.100.2.77 >/dev/null 2>&1; true"
check "the uplink answers no ARP request for the address of the VLAN" \
  x router "! ip neigh show 10.100.2.77 | grep -q lladdr"
all_stay 10
check "the interface is removed" x site2 "wanderlan interface remove 45 --confirm"
client_vlan_del c-site1 45

begin "Box interfaces: the address of a peer is in the subnet of the VLAN"

# site1 is 10.100.1.10 at its uplink.
client_vlan c-site1 46 10.100.1.200/24
check "site2 gets 10.100.1.77 in VLAN 46" \
  x site2 "wanderlan interface add 46 --ipv4 10.100.1.77/24 --confirm"
has 46 10.100.1.77/24
expect_ping site2 10.100.1.200 "site2 reaches the device in the VLAN"
check "the way to site1 stays the uplink" \
  x site2 "ip route get 10.100.1.10 | grep -q ' dev $uplink ' && ip route get 10.100.1.200 | grep -q ' dev wlh46 '"
all_stay 10
x site2 "wl-daemon restart"
has 46 10.100.1.77/24 60
keyed site2
expect_ping c-site2 10.20.0.1 "VLAN 20: site2's client reaches site1's after a restart"
check "the interface is removed" x site2 "wanderlan interface remove 46 --confirm"
client_vlan_del c-site1 46

begin "Box interfaces: two boxes with one MAC address"

xp site3 "mount -o remount,rw /proc/sys"
mac=02:00:5e:00:53:47
for s in site2 site3; do
  check "$s gets an address in VLAN 47 with the MAC $mac" \
    x "$s" "wanderlan interface add 47 --mac $mac --ipv4 10.47.0.${HOSTNUM[$s]}/24 --confirm"
done
# It is seen with the first frame of the other.
double() {
  x site2 "ping -c 1 -W 1 10.47.0.${HOSTNUM[site3]}" >/dev/null 2>&1
  x site3 "ping -c 1 -W 1 10.47.0.${HOSTNUM[site2]}" >/dev/null 2>&1
  for s in site2 site3; do
    jqs "$s" '.box_interfaces[] | select(.vid == 47) | "\(.state) \(.reason)"' |
      grep -q "^error another device has its MAC address $mac too" || return 1
  done
}
wait_for 20 "both are an error and name it" double
for s in site2 site3; do
  check "$s takes the derived one" x "$s" "wanderlan interface set 47 --mac derived --confirm"
done
expect_ping site2 "10.47.0.${HOSTNUM[site3]}" "now site2 reaches site3 in the VLAN"
for s in site2 site3; do
  wait_eq 20 "$s is well" ok jqs "$s" '.box_interfaces[] | select(.vid == 47) | .state'
  check "its interface is removed" x "$s" "wanderlan interface remove 47 --confirm"
done
xp site3 "mount -o remount,ro /proc/sys"

begin "Box interfaces: the DHCP server refuses the address it gave"

client_vlan c-site1 48 10.48.0.1/24
gives() { # gives <first> <last>: the DHCP server of VLAN 48, without memory
  x c-site1 "[ ! -f /run/box48.pid ] || kill \$(cat /run/box48.pid); rm -f /tmp/box48.leases
    for i in \$(seq 50); do pgrep -f pid-file=/run/box48.pid >/dev/null || break; sleep 0.1; done
    dnsmasq --conf-file=/dev/null --port=0 --user=root --bind-interfaces --pid-file=/run/box48.pid \
      --interface=trunk0.48 --except-interface=lo --dhcp-range=$1,$2,2m --dhcp-authoritative \
      --dhcp-leasefile=/tmp/box48.leases --log-dhcp --log-facility=/tmp/box48.log"
}
x c-site1 "rm -f /tmp/box48.log"
gives 10.48.0.50 10.48.0.50
check "site2 gets an address in VLAN 48, and a static one in VLAN 49" \
  x site2 "wanderlan interface add 48 --confirm && wanderlan interface add 49 --ipv4 10.49.0.2/24 --confirm"
has 48 10.48.0.50/24
has 49 10.49.0.2/24
index=$(x site2 "cat /sys/class/net/wlh48/ifindex /sys/class/net/wlh49/ifindex" | tr '\n' ' ')
gives 10.48.0.60 10.48.0.60
check "site2 asks to keep it" x site2 "wanderlan interface renew 48"
has 48 10.48.0.60/24
check "the server refused the old one" x c-site1 "grep -q 'DHCPNAK(trunk0.48) 10.48.0.50' /tmp/box48.log"
check "the old address is gone" x site2 "! ip -4 addr show dev wlh48 | grep -q 10.48.0.50"
check "both interfaces are the ones they were" \
  test "$(x site2 "cat /sys/class/net/wlh48/ifindex /sys/class/net/wlh49/ifindex" | tr '\n' ' ')" = "$index"
expect_ping c-site1 10.48.0.60 "site2 is reached at the new one"
for vid in 48 49; do
  check "the interface in VLAN $vid is removed" x site2 "wanderlan interface remove $vid --confirm"
done
x c-site1 "kill \$(cat /run/box48.pid); rm -f /run/box48.pid"
client_vlan_del c-site1 48
xp site2 "mount -o remount,ro /proc/sys"
check "site2 has no address in a VLAN any more" x site2 "! ip -o link show | grep -qE ' wlhp?[0-9]'"
expect_ping c-site2 10.20.0.1 "VLAN 20: site2's client reaches site1's"
