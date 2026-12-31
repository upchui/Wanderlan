# shellcheck shell=bash
# VLAN mappings at site5: untagged -> shared 20, local 130 -> shared 30.

begin "VLAN mappings: native VLAN and VLAN translation"

NETWORK_EXTRA='[[map]]
site = "site5"
local = "native"
shared = 20

[[map]]
site = "site5"
local = 130
shared = 30' network_toml "10-50" site1 site2 site3 site4 site5 \
  >"$RUN_DIR/network-map.toml"
for s in site1 site2 site3 site4 site5; do
  configure "$s" "$RUN_DIR/network-map.toml"
  x "$s" "wl-daemon reload"
done

wait_eq 20 "site5: trunk0 has VLAN 20 as untagged PVID" "10-19,20:pu,21-50" \
  vlan_summary site5 trunk0
# The rules are part of the BPF program of the trunk port per direction
# (the names of their filters say them), as the status of the daemon shows
# them: on a busy machine a moment later.
wait_for 20 "site5: incoming VLAN 130 is translated to 30, tagged 20 and 30 are dropped (BPF)" \
  x site5 "wl-hooks trunk0 ingress | grep -qE '^wl i[0-9a-f]{8} vlan=20x,30x,130>30( |$)'"
wait_for 20 "site5: outgoing VLAN 30 is translated back to 130 (BPF)" \
  x site5 "wl-hooks trunk0 egress | grep -qE '^wl e[0-9a-f]{8} vlan=30>130( |$)'"
check "site5: one program per direction, nothing else in tc" \
  x site5 "[ \"\$(wl-hooks trunk0 ingress | grep -c '^wl i')\" = 1 ] && ! tc filter show dev trunk0 ingress | grep -q 'flower\|wl-vlan'"
check "site2 (no mappings) has no VLAN rules, only the program that learns the devices and compares the spanning trees" \
  x site2 "wl-hooks trunk0 ingress | grep -qE '^wl i[0-9a-f]{8} neigh stp\$' && [ \"\$(wl-hooks trunk0 ingress | grep -c '^wl i')\" = 1 ] && ! tc filter show dev trunk0 ingress | grep -q 'flower\|wl-vlan'"

# Native mapping: an untagged client at site5 is in VLAN 20 everywhere.
client_vlan_del c-site5 20
client_native c-site5 10.20.0.13/24
expect_ping c-site5 10.20.0.1 "untagged client at site5 reaches VLAN 20 at site1"
expect_ping c-site3 10.20.0.13 "VLAN 20 at site3 reaches the untagged client at site5"

# As with Docker on the box: br_netfilter hands the untagged frames of the
# trunk to netfilter, and a rule there tracks connections, so the kernel puts
# fragments together on the bridge. They get their tag before (1.5.4: every
# large packet was lost). Whole packets still meet the rules of the box. (A
# container has the switch on by itself where the host has the module.)
if [ "$(x site5 "cat /proc/sys/net/bridge/bridge-nf-call-iptables 2>/dev/null")" = 1 ]; then
  x site5 "nft -f - <<'NFT'
table ip docker40 {
  chain prerouting {
    type filter hook prerouting priority 0
    ct state new counter
    ip saddr 10.20.0.13 udp dport 5140 counter drop
  }
}
NFT"
  wait_for 40 "site5: untagged fragments get the tag of VLAN 20 (br_netfilter)" \
    x site5 "wl-hooks trunk0 ingress | grep -qE '^wl i.* fragtag=20( |\$)'"
  check "large packets of the untagged client all arrive, and the answers" \
    x c-site5 "ping -c 50 -i 0.02 -W 2 -s 3000 -M dont 10.20.0.1 | grep -q ' 50 received'"
  x c-site1 "(timeout 20 iperf3 -s -1 -p 5240 >/dev/null 2>&1 &); sleep 1"
  check "large UDP datagrams of it too" \
    x c-site5 "timeout 15 iperf3 -c 10.20.0.1 -p 5240 -u -l 4000 -b 20M -t 2 -J | jq -e '$UDP_ARRIVED' >/dev/null"
  xq c-site5 "echo x | nc -u -w 1 10.20.0.1 5140"
  check "a rule of the box still drops what it is to drop" \
    x site5 "nft list table ip docker40 | grep -qE 'dport 5140 counter packets [1-9]'"
  x site5 "nft delete table ip docker40"
else
  info "no br_netfilter on this host: large untagged packets not checked with it"
fi

# Mapping: source VLAN 30 is mapped VLAN 130 at site5.
client_vlan c-site5 130 10.30.0.13/24
client_vlan c-site1 30 10.30.0.1/24
client_vlan c-site4 30 10.30.0.12/24
expect_ping c-site5 10.30.0.1 "mapped VLAN 130 at site5 reaches VLAN 30 at site1"
expect_ping c-site4 10.30.0.13 "VLAN 30 at site4 reaches mapped VLAN 130 at site5"
check "site5's client sees VLAN 130 tagged frames back (translated on egress)" \
  x c-site5 "ip neigh show dev trunk0.130 | grep -q '10.30.0.1 .*lladdr'"

# Tagged VLAN 30 at site5 must not leak into source VLAN 30.
client_vlan c-site5 30 10.30.0.113/24
x c-site5 "ip route del 10.30.0.0/24 dev trunk0.130 2>/dev/null; true"
expect_no_ping c-site5 10.30.0.1 "tagged VLAN 30 at site5 is dropped (it would merge with VLAN 130)"
drops=$(jqs site5 '.trunks[] | select(.name == "trunk0") | .mapped_drops // 0')
check "site5's status counts the frames its trunk dropped ($drops)" test "${drops:-0}" -gt 0
check "wanderlan status says so" \
  x site5 "wanderlan status | grep -q '^Trunk trunk0: [1-9][0-9]* frames\? tagged with a mapped source VLAN dropped'"
client_vlan_del c-site5 30
client_vlan c-site5 130 10.30.0.13/24

# Conflicting mappings are rejected.
NETWORK_EXTRA='[[map]]
site = "site5"
local = "native"
shared = 20

[[map]]
site = "site5"
local = "native"
shared = 21' network_toml "10-50" site1 site2 site5 >"$RUN_DIR/network-conflict.toml"
put site1 /tmp/network-conflict.toml <"$RUN_DIR/network-conflict.toml"
check "wanderlan validate rejects two native mappings at one site" \
  x site1 "wanderlan validate /tmp/network-conflict.toml 2>&1 | grep -q 'more than one native mapping'"

# Idempotence with translation rules.
reload_changes_nothing site5 "site5: reloading the configuration with mappings changes nothing"

# What an older version left where it was killed and its cleanup did not
# run: its flower rule in tc (at an earlier priority than the BPF filter,
# so it gets the frames first) and its VLAN interface of a mapping (8021q,
# `wlm…`). The cleanup before every start (`wanderland --cleanup`, which the
# unit runs first) removes everything labelled `wanderlan`, whatever its
# name, and the rules of older versions in tc; the daemon then builds
# everything anew.
x site5 'kill -KILL "$(cat /run/wanderland.pid)"; rm -f /run/wanderland.pid'
x site5 "tc filter add dev trunk0 ingress prio 49152 protocol 802.1Q handle 130 flower vlan_id 130 action vlan modify id 30 cookie \$(printf 'wl:i130>30' | od -An -tx1 | tr -d ' \\n')"
x site5 "ip link add link trunk0 name wlm1a2b3c.130 type vlan id 130 && ip link set wlm1a2b3c.130 alias wanderlan"
check "site5 carries the leftovers of an older version" \
  x site5 "tc filter show dev trunk0 ingress | grep -q flower && ip link show wlm1a2b3c.130 >/dev/null"
x site5 "wanderland --cleanup >/dev/null 2>&1"
check "site5: the cleanup before the start removed the flower rule and the VLAN interface of an older version" \
  x site5 "! tc filter show dev trunk0 ingress | grep -q flower && ! ip link show wlm1a2b3c.130 >/dev/null 2>&1"
x site5 "wl-daemon start"
wait_for 30 "site5: the BPF filters are in place again" \
  x site5 "wl-hooks trunk0 ingress | grep -q '^wl i[0-9a-f]* vlan=' && wl-hooks trunk0 egress | grep -q '^wl e[0-9a-f]* vlan='"
expect_ping c-site5 10.30.0.1 "mapped VLAN 130 at site5 reaches VLAN 30 at site1 again"
