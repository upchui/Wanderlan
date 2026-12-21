# shellcheck shell=bash
# Two sites: one VXLAN tunnel, bridge with VLAN filtering, ping in VLAN 20.

begin "Two sites: tunnel, VLAN filtering and ping in VLAN 20"

# The network names each site with the identity of its box.
identities site1 site2
network_toml "10-50" site1 site2 >"$RUN_DIR/network-2.toml"
check "the network names site2 with the identity of its box" \
  grep -q "^id = \"${IDS[site2]}\"" "$RUN_DIR/network-2.toml"
for s in site1 site2; do
  configure "$s" "$RUN_DIR/network-2.toml"
  x "$s" "wl-daemon start"
done

# The tunnels are named by the identity of the peer (vx and 13 characters
# of it); their alias "wanderlan <site>" tells the site (`tun`).
# (`dev ""` is an error: without it, ip lists every interface where there
# is no tunnel yet. A site takes the claims of the others when it asks for
# their network, every 10 s, or 30 s after that failed.)
wait_for 60 "the tunnel to site2 is up on site1" x site1 "ip -d link show dev \"\$(tun site2)\" | grep -q 'state UNKNOWN\|state UP'"
wait_for 60 "the tunnel to site1 is up on site2" x site2 "ip -d link show dev \"\$(tun site1)\" | grep -q 'state UNKNOWN\|state UP'"
# Named by the identity of site2.
wait_for 60 "its name comes from the identity of site2" \
  x site1 "tun site2 | grep -Eq '^vx[a-z2-7]{13}\$'"

check "it is a VXLAN tunnel on UDP 51822, without learning" \
  x site1 "ip -d link show \$(tun site2) | grep -q 'vxlan id [0-9]* .*dstport 51822 .*nolearning'"
check "it sends to site2 (its default FDB entry)" \
  x site1 "bridge fdb show dev \$(tun site2) | grep -q '^00:00:00:00:00:00 dst 10.100.2.10 '"
check "it has MTU 1500" x site1 "ip link show \$(tun site2) | grep -q 'mtu 1500'"
check "br0 has VLAN filtering on and STP off" \
  x site1 "ip -d link show br0 | grep -q 'stp_state 0 .*vlan_filtering 1'"
# Right after the start the tunnel may be built anew once (its VNI from the
# identities instead of the names): waited for.
wait_for 30 "trunk0 and the tunnel to site2 are ports of br0" \
  x site1 "[ \"\$(br-ports br0)\" = 'site2 trunk0' ]"
wait_for 30 "the tunnel is isolated (split horizon)" \
  x site1 "bridge -d link show dev \$(tun site2) | grep -q 'isolated on'"
expect_vlans site1 trunk0 "10-50"
expect_vlans site1 to:site2 "10-50"
check "br0 itself has no VLANs" \
  x site1 "[ \"\$(bridge -j vlan show dev br0 | jq '[.[]?.vlans[]?] | length')\" = 0 ]"

client_vlan c-site1 20 10.20.0.1/24
client_vlan c-site2 20 10.20.0.2/24
expect_ping c-site1 10.20.0.2 "ping in VLAN 20 from site1's client to site2's client"
# The rates per VLAN from the command line (measured on request).
x c-site1 "ping -c 40 -i 0.2 10.20.0.2" >/dev/null 2>&1 &
pinging=$!
check "wanderlan vlan 20 shows the traffic of the ping" \
  x site1 "wanderlan vlan 20 --json | jq -e '[.ports[].rx_bps] | add > 0'"
wait "$pinging" || true
# The MAC table names the devices: the IP address of their ARP, the name of
# their DHCP request (busybox udhcpc as the device; no server answers).
x c-site1 "ip neigh flush dev trunk0.20; ping -c 1 -W 1 10.20.0.2" >/dev/null 2>&1 || true
x c-site1 "busybox udhcpc -i trunk0.20 -x hostname:printer-3 -n -q -t 2 -T 1 -s /bin/true" \
  >/dev/null 2>&1 || true
mac1=$(x c-site1 "cat /sys/class/net/trunk0.20/address")
wait_for 20 "site2 shows the IP address and DHCP name of site1's client ($mac1)" \
  x site2 "wanderlan macs --json $mac1 | jq -e '.[] | select(.vlan == 20 and .name == \"printer-3\" and (.ips | index(\"10.20.0.1\")))' >/dev/null"
check "wanderlan macs groups it under VLAN 20" \
  x site2 "wanderlan macs printer-3 | grep -A1 '^VLAN 20 · 1 device' | grep -q '10.20.0.1 .*printer-3'"

# Identities: every site claimed one at its first start; the tunnel has the
# VNI of the two and came up once each side answered with its key.
for pair in "site1 site2" "site2 site1"; do
  set -- $pair
  wait_eq 30 "$1 confirmed the identity of $2 (direct between servers)" "confirmed direct" \
    jqs "$1" ".peers[] | select(.name == \"$2\") | \"\\(.identity_state) \\(.tunnel)\""
done
# The probes say the version of their sender: the status shows it per peer.
v2=$(jqs site2 .version)
wait_eq 30 "site1 shows the version site2 runs ($v2)" "$v2" \
  jqs site1 '.peers[] | select(.name == "site2") | .version'
check "wanderlan status says it in the lines of the tunnel, without a warning" \
  x site1 "wanderlan status | grep -qxF '  runs wanderlan $v2' && ! wanderlan status | grep -q 'this site runs'"
check "the lists print JSON: log (an event per line), settings, networks" \
  x site1 "wanderlan log --json | tail -1 | jq -e .message >/dev/null \
    && wanderlan settings --json | jq -e 'any(.setting == \"commit-timeout\")' >/dev/null \
    && wanderlan networks list --json | jq -e '.[0].name == \"default\"' >/dev/null"
k1=$(x site1 "ip -d link show \$(tun site2) | grep -o 'vxlan id [0-9]*'")
k2=$(x site2 "ip -d link show \$(tun site1) | grep -o 'vxlan id [0-9]*'")
check "the tunnel has the VNI of the two identities, the same at both ends ($k1)" test -n "$k1" -a "$k1" = "$k2"
# (iproute2 6.15 prints the flag as text only with `-d -d`.)
check "it sends a UDP checksum (it leaves by Ethernet, not by WireGuard)" \
  x site1 "ip -j -d link show dev \$(tun site2) | jq -e '.[0].linkinfo.info_data.udp_csum' >/dev/null"
# Other users of the box do not get to the tunnels: not to site2's tunnel
# port (the guard), and nothing the box sends to itself reaches its own
# (nftables, root's packets too). Another port is open to all.
nobody10() { x site1 "setpriv --reuid 65534 --regid 65534 --clear-groups bash -c 'echo x > /dev/udp/$1'"; }
check "site1 keeps other users from the tunnels (no problem with the guard)" \
  x site1 "wanderlan status --json | jq -e '.guard_problem == null'"
check "another user of site1 does not send to site2's tunnel port" eval '! nobody10 10.100.2.10/51822'
check "nor to site1's own (wl plain 51822)" eval '! nobody10 127.0.0.1/51822'
check "nor does root" x site1 "! bash -c 'echo x > /dev/udp/127.0.0.1/51822'"
check "another user of site1 sends to another port of site2" nobody10 10.100.2.10/51899
# ICMP that would lower the path MTU of its ports below the floor is
# dropped (the floor follows the measured paths).
check "site1 guards the path MTU of its ports (wl pmtu)" \
  x site1 "nft list chain ip wanderlan wl-input | grep -q 'comment \"wl pmtu [0-9]* ports\"'"
# Written once the synced change is confirmed (a moment after it applies):
# with every site identified, by their identities (format 3).
wait_for 30 "site1's network.toml names both sites by their identities" \
  eval '[ "$(x site1 "grep -c \"^\\[site\\.\\\"\" /etc/wanderlan/network.toml")" = 2 ]'
check "and local.toml this site" x site1 "grep -q '^self = \".*\"  # site1\$' /etc/wanderlan/local.toml"
check "the probes are encrypted (version 4)" \
  x site1 "timeout 8 tcpdump -c 1 -nli any -A 'udp port 51821' 2>/dev/null | grep -q WLP4"
check "a request in the clear (an older version) is told that site2 talks only encrypted" \
  x site1 "printf 'SYNC a b\n' | timeout 5 nc -q 3 10.100.2.10 51821 | grep -q 'talks to other sites only encrypted: update wanderlan on this site'"

client_vlan c-site1 60 10.60.0.1/24
client_vlan c-site2 60 10.60.0.2/24
expect_no_ping c-site1 10.60.0.2 "VLAN 60 (outside 10-50) is not bridged"
client_vlan_del c-site1 60
client_vlan_del c-site2 60

client_native c-site1 10.99.0.1/24
client_native c-site2 10.99.0.2/24
expect_no_ping c-site1 10.99.0.2 "untagged traffic is not bridged"
client_native_del c-site1
client_native_del c-site2

# Idempotence: reloading the same configuration changes nothing. Wait for
# the first path MTU measurement first, it puts the MSS clamping in place.
wait_for 60 "site1 clamps the MSS on the tunnel to site2 after measuring the path MTU" \
  x site1 "wl-hooks \$(tun site2) egress | grep -q 'mss=1406/1386'"
# (And that the log has the mark by which the changes are counted.)
check "the log marks what the daemon changed at its start" \
  eval 'changes_since site1 0 | grep " Creating bridge br0 " >/dev/null && changes_since site1 0 | grep " Creating VXLAN tunnel " >/dev/null'
reload_changes_nothing site1 "reloading the same configuration changes nothing"

begin "All VLANs and untagged: like a trunk between two switches"

network_toml "" site1 site2 >"$RUN_DIR/network-2-all.toml"
for s in site1 site2; do
  configure "$s" "$RUN_DIR/network-2-all.toml"
  x "$s" "wl-daemon reload"
done
wait_eq 20 "site1: trunk0 carries every VLAN, untagged as native VLAN" "1:pu,2-4094" \
  vlan_summary site1 trunk0
expect_vlans site1 to:site2 "1-4094"
check "status shows all VLANs" test "$(jqs site1 .vlans)" = all
for vid in 60 4000; do
  client_vlan c-site1 "$vid" "10.61.$((vid % 250)).1/24"
  client_vlan c-site2 "$vid" "10.61.$((vid % 250)).2/24"
  expect_ping c-site1 "10.61.$((vid % 250)).2" "VLAN $vid is bridged"
  client_vlan_del c-site1 "$vid"
  client_vlan_del c-site2 "$vid"
done
client_native c-site1 10.99.0.1/24
client_native c-site2 10.99.0.2/24
expect_ping c-site1 10.99.0.2 "untagged traffic is bridged (native)"
client_native_del c-site1
client_native_del c-site2

# Back to VLANs 10-50 for the following cases.
reconfigure "$RUN_DIR/network-2.toml" site1 site2
wait_eq 20 "site1: trunk0 carries VLANs 10-50 again" "10-50" vlan_summary site1 trunk0
