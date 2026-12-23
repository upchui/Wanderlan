# shellcheck shell=bash
# The box interfaces: site2 itself gets addresses in VLANs of the network,
# from a DHCP server at site1 (c-site1) through the tunnel and static ones.
# It is reached there by SSH through the tunnel, only for the services and
# from the senders it is to be, its main routing table stays as it is, and
# nothing is left behind after a crash, a stop and a cleanup. After case 20.

begin "Box interfaces: site2 gets addresses in VLANs from a DHCP server at site1"

takes_boxes site2
main_before=$(x site2 "ip route show table main; ip rule show | grep -v 'proto 89'")
rp_before=$(x site2 "cat /proc/sys/net/ipv4/conf/all/rp_filter")

for vid in 35 36 37; do
  client_vlan c-site1 "$vid" "10.$vid.0.1/24"
done
x c-site1 "rm -f /tmp/box.leases /tmp/box-dhcp.log
  dnsmasq --conf-file=/dev/null --port=0 --user=root --bind-interfaces --pid-file=/run/box-dhcp.pid \
    --interface=trunk0.35 --interface=trunk0.36 --interface=trunk0.37 --except-interface=lo \
    --dhcp-range=10.35.0.50,10.35.0.99,2m --dhcp-range=10.36.0.50,10.36.0.99,2m \
    --dhcp-range=10.37.0.50,10.37.0.99,2m --dhcp-authoritative \
    --dhcp-leasefile=/tmp/box.leases --log-dhcp --log-facility=/tmp/box-dhcp.log"

# box <vid> <filter>: of the interface in that VLAN, as the status says.
box() { jqs site2 ".box_interfaces[] | select(.vid == $1) | $2"; }
box_ok() { wait_eq "${3:-30}" "$2" ok box "$1" .state; }
# addresses: MAC and address of each, one per line.
addresses() { jqs site2 '.box_interfaces[] | "\(.vid) \(.mac) \(.addresses[0].address)"'; }

check "VLAN 35 with the derived MAC" x site2 "wanderlan interface add 35 --confirm"
check "VLAN 36 with a random one" x site2 "wanderlan interface add 36 --mac random --confirm"
check "VLAN 37 with one of its own" \
  x site2 "wanderlan interface add 37 --mac 02:00:5e:00:53:37 --confirm"
for vid in 35 36 37; do
  box_ok "$vid" "VLAN $vid: site2 has an address from the DHCP server behind the tunnel"
done
first=$(addresses)
info "${first//$'\n'/, }"
check "the DHCP server saw each with its MAC" \
  x c-site1 "while read -r vid mac _; do grep -q \"DHCPACK(trunk0.\$vid) .* \$mac\" /tmp/box-dhcp.log || exit 1; done <<<'$first'"
check "all three are locally administered unicast addresses" \
  eval "! awk '{print \$2}' <<<'$first' | grep -vE '^.[26ae]:'"
check "the random one is kept in local.toml" \
  x site2 "grep -q '^mac = \"random:' /etc/wanderlan/local.toml"
expect_ping c-site1 "$(box 35 '.addresses[0].address' | cut -d/ -f1)" "VLAN 35: site1's client reaches site2 itself"

x site2 "wl-daemon restart"
for vid in 35 36 37; do box_ok "$vid" "VLAN $vid: there again after a restart"; done
check "each has the MAC and the address it had" test "$(addresses)" = "$first"
# Without what the daemon remembers of the leases: the MAC alone does it.
x site2 "wl-daemon stop; rm -f /var/lib/wanderlan/box-interfaces.json; wl-daemon start"
for vid in 35 36 37; do box_ok "$vid" "VLAN $vid: there again without its memory of the leases"; done
check "each still has them" test "$(addresses)" = "$first"

begin "Box interfaces: a static address, SSH through the tunnel"

x site2 "mkdir -p /run/sshd /root/.ssh && ssh-keygen -A >/dev/null && chmod 700 /root/.ssh"
x c-site1 "rm -f /root/.ssh/id_ed25519*; mkdir -p -m 700 /root/.ssh; ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519"
x c-site3 "rm -f /tmp/box-key{,.pub}; ssh-keygen -q -t ed25519 -N '' -f /tmp/box-key"
{ x c-site1 "cat /root/.ssh/id_ed25519.pub"; x c-site3 "cat /tmp/box-key.pub"; } | put site2 /root/.ssh/authorized_keys
x site2 "chmod 600 /root/.ssh/authorized_keys; /usr/sbin/sshd -o PidFile=/run/box-sshd.pid"
# box_ssh <options and address>: a shell command on site2 from c-site1.
ssh_options="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=4"
box_ssh() { x c-site1 "ssh $ssh_options $*"; }

check "VLAN 36 gets a static address" \
  x site2 "wanderlan interface set 36 --ipv4 10.36.0.157/24 --confirm"
wait_eq 30 "site2 has it" "ok 10.36.0.157/24" box 36 '"\(.state) \(.addresses[0].address)"'
wait_eq 10 "a command runs on site2 over SSH through the tunnel" site2 \
  box_ssh 10.36.0.157 hostname
for way in "to:head -c 30000000 /dev/urandom >/tmp/f; sha256sum </tmp/f; ssh $ssh_options 10.36.0.157 sha256sum </tmp/f" \
  "from:ssh $ssh_options 10.36.0.157 'head -c 30000000 /dev/urandom >/tmp/f; sha256sum </tmp/f'; ssh $ssh_options 10.36.0.157 cat /tmp/f | sha256sum"; do
  check "30 MB ${way%%:*} site2 over SSH arrive as they were" \
    test "$(x c-site1 "${way#*:}" | sort -u | grep -c .)" = 1
done

# A restart (an update) takes the address away for some seconds: the same one
# comes back, so an open session goes on.
x c-site1 "rm -f /tmp/session; (ssh $ssh_options 10.36.0.157 'for i in \$(seq 25); do echo \$i; sleep 1; done; echo done' >/tmp/session 2>&1 </dev/null) >/dev/null 2>&1 &"
wait_for 10 "an SSH session to site2 is open" x c-site1 "grep -qx 2 /tmp/session"
x site2 "wl-daemon restart"
check "it was still running after it" x c-site1 "! grep -qx done /tmp/session"
wait_for 60 "the session went on after the restart, to its end" x c-site1 "tail -n 1 /tmp/session | grep -qx done"
check "nothing of it is missing" test "$(x c-site1 "grep -c . /tmp/session")" = 26
for vid in 35 36 37; do box_ok "$vid" "VLAN $vid: there again"; done

begin "Box interfaces: a client in VLAN 11 through a router in VLAN 36, without NAT"

check "the main table and the other rules are as before" \
  test "$(x site2 "ip route show table main; ip rule show | grep -v 'proto 89'")" = "$main_before"
check "the status distinguishes DHCP with a gateway and static without one" \
  x site2 "wanderlan interface | grep -q 'wlh35: ssh, ping reachable from any network routed to the VLAN' &&
    wanderlan interface | grep -q 'wlh36: ssh, ping reachable from its own subnet only'"
# c-site2 already forwards. Only the router has both VLANs.
client_vlan c-site2 11 198.51.100.1/24
client_vlan c-site2 36 10.36.0.254/24
client_vlan c-site3 11 198.51.100.7/24
check "the client routes VLAN 36 through c-site2" \
  x c-site3 "ip route add 10.36.0.0/24 via 198.51.100.1"
expect_ping c-site3 10.36.0.254 "the client reaches the VLAN gateway"
x router "nft -f - <<'NFT'
table inet boxif {
  chain in {
    type filter hook prerouting priority -300; policy accept;
    ip saddr { 10.35.0.0/24, 10.36.0.0/24, 10.37.0.0/24 } counter comment \"vlan\"
    ip daddr 198.51.100.7 counter comment \"other\"
  }
}
NFT"
by_uplink() { # packets of site2 by its uplink that belong to the VLANs
  x router "nft -j list chain inet boxif in" |
    jq '[.nftables[].rule? | .expr[]? | .counter? | select(.) | .packets] | add // 0'
}
expect_no_ping c-site3 10.36.0.157 "without a gateway site2 only answers its subnet"
check "and none left by the uplink" test "$(by_uplink)" = 0
check "enter only the gateway" \
  x site2 "wanderlan interface set 36 --gateway 10.36.0.254 --confirm"
expect_ping c-site3 10.36.0.157 "site2 now answers through the gateway"
check "SSH sees the original client address and the VLAN address" \
  x c-site3 "ssh $ssh_options -i /tmp/box-key 10.36.0.157 'printenv SSH_CONNECTION' | grep -E '^198\.51\.100\.7 [0-9]+ 10\.36\.0\.157 22$'"
dhcp_ip=$(box 35 '.addresses[0].address' | cut -d/ -f1)
check "replies use each VLAN gateway, new connections still use the uplink" \
  x site2 "ip route get 198.51.100.7 from 10.36.0.157 | grep -q 'via 10.36.0.254 dev wlh36 ' &&
    ip route get 198.51.100.7 from $dhcp_ip | grep -q 'via 10.35.0.1 dev wlh35 ' &&
    ip route get 198.51.100.7 | grep -q 'via 10.100.2.254 '"
check "loose reverse path filtering on the interface, global setting unchanged" \
  x site2 "test \$(cat /proc/sys/net/ipv4/conf/wlh36/rp_filter) = 2 && test \$(cat /proc/sys/net/ipv4/conf/all/rp_filter) = $rp_before"
check "still nothing by the uplink" test "$(by_uplink)" = 0
check "routes also sends new connections through the gateway" \
  x site2 "wanderlan interface set 36 --routes 198.51.100.0/24 --confirm"
wait_for 15 "site2 reaches the client itself" ping_once site2 198.51.100.7
check "remove both the network and gateway" \
  x site2 "wanderlan interface set 36 --routes none --gateway auto --confirm"
wait_for 15 "the VLAN address has no fallback to the uplink" \
  x site2 "! ip route get 198.51.100.7 from 10.36.0.157"
expect_no_ping c-site3 10.36.0.157 "access stops when the gateway goes away"
check "restore the gateway alone" \
  x site2 "wanderlan interface set 36 --gateway 10.36.0.254 --confirm"
expect_ping c-site3 10.36.0.157 "access returns with the gateway"
x router "ip route add 10.36.0.0/24 via 10.100.2.10"
expect_no_ping router 10.36.0.157 "from its uplink site2 does not answer with the address of the VLAN"
x router "ip route del 10.36.0.0/24 via 10.100.2.10"

begin "Box interfaces: the default route only when chosen, the tunnels stay on the uplink"

x c-site1 "ip addr add 203.0.113.99/32 dev lo 2>/dev/null || true"
check "site2 does not open connections to elsewhere through the VLAN" \
  x site2 "! ping -c 2 -i 0.2 -W 1 203.0.113.99"
check "the default route through VLAN 35" \
  x site2 "wanderlan interface set 35 --default-route on --confirm"
wait_for 20 "what site2 opens to elsewhere goes through the VLAN now" \
  ping_once site2 203.0.113.99
uplink_dev=$(x site2 "ip -4 route show default table main | awk '{print \$5; exit}'")
check "the way to its peers is the uplink ($uplink_dev)" \
  x site2 "for peer in 10.100.1.10 10.100.11.10; do ip route get \$peer | grep -q ' dev $uplink_dev ' || exit 1; done"
lost=$(x site2 "for i in \$(seq 15); do wanderlan status --json | jq -r '.peers[] | select(.reachable | not) | .name'; sleep 1; done")
check "every peer stays reachable for 15 s${lost:+ (not: ${lost//$'\n'/, })}" test -z "$lost"
expect_ping c-site2 10.20.0.1 "VLAN 20: site2's client still reaches site1's"
check "and off again" x site2 "wanderlan interface set 35 --default-route off --confirm"
wait_for 15 "site2 no longer opens connections to elsewhere there" \
  x site2 "! ping -c 1 -W 1 203.0.113.99"

begin "Box interfaces: only the chosen services, nothing is forwarded"

# open <address> <port>: c-site1 gets a TCP connection there.
open() { x c-site1 "nc -z -w 2 $1 $2"; }
x site2 "(setsid nc -lk 8088 >/dev/null 2>&1 </dev/null &)"
wait_for 10 "a service listens at port 8088 of site2" x site2 "nc -z -w 1 127.0.0.1 8088"
control=$(x site2 "ss -Hltn | awk '{print \$4}' | sed 's/.*://' | grep -x 51821 | sort -u")
check "the control port of site2 listens" test "$control" = 51821
check "SSH is open" open 10.36.0.157 22
check "SSH is open from VLAN 11" x c-site3 "nc -z -w 2 10.36.0.157 22"
for port in 8088 51821; do
  check "port $port is closed" eval "! open 10.36.0.157 $port"
  check "port $port is closed from VLAN 11 too" x c-site3 "! nc -z -w 2 10.36.0.157 $port"
done
# The tunnel between site1 and site2 is a plain one (case 94: encrypted).
check "port 7071 opened" \
  x site2 "wanderlan interface set 36 --allow ssh,ping,tcp/7071 --confirm"
wait_for 10 "site2 reaches site1's client from its VLAN address" x site2 "ping -c 1 -W 1 -I 10.36.0.157 10.36.0.1"
box_users site2 10.36.0.157 c-site1 10.36.0.1
check "close all services" x site2 "wanderlan interface set 36 --allow none --confirm"
wait_for 10 "VLAN 11 can no longer reach SSH" x c-site3 "! nc -z -w 2 10.36.0.157 22"
check "port 8088 opened for one sender only" \
  x site2 "wanderlan interface set 36 --allow ssh,ping,tcp/8088 --allow-from 10.36.0.1/32 --confirm"
wait_for 10 "it is open for it" open 10.36.0.157 8088
check "allow_from keeps VLAN 11 out" x c-site3 "! nc -z -w 2 10.36.0.157 8088"
client_vlan_del c-site3 11
client_vlan_del c-site2 11
client_vlan_del c-site2 36
x c-site3 "rm -f /tmp/box-key{,.pub}"
check "the control port stays closed" eval "! open 10.36.0.157 51821"
x c-site1 "ip addr add 10.36.0.2/24 dev trunk0.36"
check "another sender of the VLAN is not let in" \
  x c-site1 "! nc -z -w 2 -s 10.36.0.2 10.36.0.157 8088 && ! ping -c 2 -i 0.2 -W 1 -I 10.36.0.2 10.36.0.157"
x c-site1 "ip addr del 10.36.0.2/24 dev trunk0.36"
# The answers to what the box asks come in, also without a service of its
# own: site2 asks an iperf3 server for UDP.
x c-site1 "iperf3 -s -1 -D -p 7007"
udp=$(x site2 "iperf3 -c 10.36.0.1 -p 7007 -u -R -b 2M -t 2 -J")
check "UDP that site2 asked for comes in" jq -e "$UDP_ARRIVED" <<<"$udp"
# The address of the uplink, and what is behind it, from the VLAN.
x site2 "echo 1 >/proc/sys/net/ipv4/ip_forward"
x c-site1 "ip route add 10.100.2.10/32 via 10.36.0.157; ip route add 10.100.2.254/32 via 10.36.0.157"
expect_no_ping c-site1 10.100.2.10 "the uplink's address of site2 is not reached from the VLAN"
expect_no_ping c-site1 10.100.2.254 "nor what is behind the uplink, also with ip_forward on"
x c-site1 "ip route del 10.100.2.10/32 via 10.36.0.157; ip route del 10.100.2.254/32 via 10.36.0.157"
x site2 "echo 0 >/proc/sys/net/ipv4/ip_forward"
check "no rule of it uses connection tracking" \
  x site2 "for f in netdev inet; do nft list table \$f wanderlan-box; done >/tmp/box.nft && grep -q tcp /tmp/box.nft && ! grep -qw ct /tmp/box.nft"
# Another program empties the whole ruleset: back at once, not with the next
# look, and so is every other table of wanderlan (the guard of the inner
# ports in `ip wanderlan` among them).
own_tables() { x site2 "nft list tables | grep wanderlan | sort"; }
tables=$(own_tables)
x site2 "nft flush ruleset"
wait_for 3 "the filter is back after somebody flushed the ruleset" \
  x site2 "nft list table netdev wanderlan-box | grep -q 'policy drop'"
wait_eq 3 "all its tables are" "$tables" own_tables
check "the log says who changed the firewall" \
  bash -c 'grep -q "Another program changed the firewall (nft)"' <<<"$(daemon_log_plain site2 1)"
# So many changes at once that the kernel drops the news of them (the daemon
# stands still meanwhile, so that it surely does): the filter is written
# again, but nobody is said to have changed it.
mark=$(daemon_log_lines site2)
x site2 "pkill -STOP -x wanderland
  { echo 'table inet many { set a { type ipv4_addr; }; }'
    seq 0 39999 | awk '{ printf \"add element inet many a { 10.99.%d.%d }\\n\", int(\$1 / 256), \$1 % 256 }'
  } >/tmp/many.nft; nft -f /tmp/many.nft; echo \$? >/tmp/many.rc
  pkill -CONT -x wanderland"
check "another program loads 40,000 addresses" x site2 "grep -qx 0 /tmp/many.rc"
# (Protocol 12 is netfilter, 40 its group of the changes; column 9 the drops.)
lost_news() { x site2 "awk '\$2 == 12 && \$4 == \"00000040\" && \$9 > 0 { n++ } END { exit !n }' /proc/net/netlink"; }
check "the kernel dropped news of it" lost_news
written_again() { changes_since site2 "$mark" | grep 'put the filter in place' >/dev/null; }
wait_for 10 "the filter is written again" written_again
check "it does not say that another program changed the filter" \
  bash -c '! grep "Another program changed the firewall"' <<<"$(daemon_log_plain site2 "$mark")"
check "the filter is there" x site2 "nft list table netdev wanderlan-box | grep -q 'policy drop'"
x site2 "nft delete table inet many; rm -f /tmp/many.nft /tmp/many.rc"

begin "Box interfaces: what others do to them, an address two devices have"

x site2 "ip addr add 10.36.0.99/24 dev wlh36; ip route add default dev wlh36 metric 5 2>/dev/null || true"
wait_for 10 "an address and a default route of another program are taken off again" \
  x site2 "! ip addr show dev wlh36 | grep -q 10.36.0.99 && ! ip route show default | grep -q wlh36"
check "once is a note, the interface works" grep -q '^ok .*another program configured it' \
  <<<"$(box 36 '"\(.state) \(.notes | join("; "))"')"
check "and is reached" ping_once c-site1 10.36.0.157
# A program that does not give up.
insists() {
  x site2 "ip addr add 10.36.0.99/24 dev wlh36 2>/dev/null"
  [ "$(box 36 .state)" = error ]
}
wait_for 20 "one that goes on is an error" insists
check "which names what it did" grep -q 'again and again (the address 10.36.0.99/24)' <<<"$(box 36 .reason)"
wait_for 10 "nothing of it stays" x site2 "! ip addr show dev wlh36 | grep -q 10.36.0.99"
x c-site1 "ip addr add 10.36.0.158/24 dev trunk0.36"
check "VLAN 36 gets an address that another device has" \
  x site2 "wanderlan interface set 36 --ipv4 10.36.0.158/24 --confirm"
wait_eq 20 "the status is an error" error box 36 .state
taken=$(x c-site1 "cat /sys/class/net/trunk0.36/address")
check "it names the device that has it" grep -qi "$taken" <<<"$(box 36 .reason)"
x c-site1 "ip addr del 10.36.0.158/24 dev trunk0.36"
wait_eq 90 "once it is free site2 takes it" 10.36.0.158/24 box 36 '.addresses[0].address'

begin "Box interfaces: nothing is left after a crash, a stop and a cleanup"

# box_left: what of the box interfaces is on site2 (a device of someone
# else with such a name is not wanderlan's). Rules of one priority are for
# different networks, so their order says nothing.
box_left() {
  x site2 "ip -o link show | grep -oE ' wlhp?[0-9]+(-[a-z0-9]+)?' | grep -v ' wlh77' | sort
    for f in -4 -6; do { ip \$f rule show | grep 'proto 89'; ip \$f route show table all proto 89; } | sort; done 2>/dev/null
    nft list tables | grep wanderlan-box; true"
}
x site2 "ip link add wlh77 type dummy"
# (What the other program did stays in the status for ten minutes, not over a
# restart.)
x site2 "wl-daemon restart"
for vid in 35 36 37; do box_ok "$vid" "VLAN $vid is well"; done
whole=$(box_left)
check "the interfaces, rules, routes and tables are there" \
  eval '[ "$(grep -c . <<<"$whole")" -gt 10 ]'
x site2 'p=$(cat /run/wanderland.pid); kill -9 "$p"; while kill -0 "$p" 2>/dev/null; do sleep 0.1; done; rm -f /run/wanderland.pid; wl-daemon start'
for vid in 35 36 37; do box_ok "$vid" "VLAN $vid is well after kill -9 and a start"; done
after=$(box_left)
check "everything is as before, nothing twice" test "$after" = "$whole"
[ "$after" = "$whole" ] || diff <(echo "$whole") <(echo "$after")
check "VLAN 37 is removed while the daemon runs" \
  x site2 "wanderlan interface remove 37 --confirm"
wait_for 10 "its interface is gone, the others stay" \
  eval '[ "$(x site2 "ip -o link show | grep -oE \" wlh[0-9]+\" | sort | tr -d \"\n\"")" = " wlh35 wlh36 wlh77" ]'
x site2 "wl-daemon stop"
check "after a stop nothing is left" test -z "$(box_left)"
x site2 "wl-daemon start"
for vid in 35 36; do box_ok "$vid" "VLAN $vid is there again"; done
x site2 'p=$(cat /run/wanderland.pid); kill -9 "$p"; while kill -0 "$p" 2>/dev/null; do sleep 0.1; done; rm -f /run/wanderland.pid; wanderland --cleanup'
check "wanderland --cleanup removes what a killed daemon left" test -z "$(box_left)"
check "a device of someone else with such a name survived all of it" \
  x site2 "ip link show wlh77"

# As before this case.
x site2 "ip link del wlh77; wl-daemon start"
wait_for 60 "site2 runs again" \
  x site2 "wanderlan status --json | jq -e '.state == \"running\"'"
for vid in 35 36; do
  check "VLAN $vid: the interface of site2 is removed" \
    x site2 "wanderlan interface remove $vid --confirm"
done
check "site2 has no address in a VLAN any more" test -z "$(box_left)"
x site2 "kill \$(cat /run/box-sshd.pid); pkill -x nc; true"
xp site2 "mount -o remount,ro /proc/sys"
x router "nft delete table inet boxif"
x c-site1 "kill \$(cat /run/box-dhcp.pid); ip addr del 203.0.113.99/32 dev lo; true"
for vid in 35 36 37; do client_vlan_del c-site1 "$vid"; done
keyed site2
expect_ping c-site2 10.20.0.1 "VLAN 20: site2's client reaches site1's"
