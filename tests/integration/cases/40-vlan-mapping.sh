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
check "site5: ingress rule translates VLAN 130 to 30" \
  x site5 "tc filter show dev trunk0 ingress | grep -A8 'vlan_id 130' | grep -q 'modify id 30'"
check "site5: egress rule translates VLAN 30 back to 130" \
  x site5 "tc filter show dev trunk0 egress | grep -A8 'vlan_id 30' | grep -q 'modify id 130'"
check "site5: incoming frames tagged with VLAN 30 are dropped" \
  x site5 "tc filter show dev trunk0 ingress | grep -A8 'vlan_id 30' | grep -q 'gact action drop'"
check "site5: all rules of a direction share one priority (0xc000), the VLAN is the handle" \
  x site5 "[ \"\$(tc filter show dev trunk0 ingress | grep -o 'pref [0-9]*' | sort -u)\" = 'pref 49152' ] && tc filter show dev trunk0 ingress | grep -q 'handle 0x82 '"
check "site2 (no mappings) has no tc rules" x site2 "[ -z \"\$(tc filter show dev trunk0 ingress 2>/dev/null)\" ]"

# Native mapping: an untagged client at site5 is in VLAN 20 everywhere.
client_vlan_del c-site5 20
client_native c-site5 10.20.0.13/24
expect_ping c-site5 10.20.0.1 "untagged client at site5 reaches VLAN 20 at site1"
expect_ping c-site3 10.20.0.13 "VLAN 20 at site3 reaches the untagged client at site5"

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
client_vlan_del c-site5 30
client_vlan c-site5 130 10.30.0.13/24

# A kernel without the tc action vlan (a Raspberry Pi): the same rules in
# nftables. The test kernel has the action; the daemon is told to act as
# if it had not.
mark=$(daemon_log_lines site5)
x site5 "WANDERLAND_NO_TC_VLAN=1 wl-daemon restart"
in_nft() { x site5 "nft list chain bridge wanderlan $1 | grep '$2' | grep -q '$3'"; }
wait_for 30 "site5 without the tc action vlan: the translation is in nftables" \
  eval "in_nft pre 'wl vlan trunk0 i130>30' 'vlan id set 30' && in_nft post 'wl vlan trunk0 e30>130' 'vlan id set 130'"
check "site5: incoming frames tagged with VLAN 30 are dropped in nftables" \
  in_nft pre 'wl vlan trunk0 i30x' 'drop'
check "site5: no tc rules on trunk0" \
  x site5 "[ -z \"\$(tc filter show dev trunk0 ingress 2>/dev/null)\" ] && [ -z \"\$(tc filter show dev trunk0 egress 2>/dev/null)\" ]"
said=$(daemon_log_since site5 "$mark" | grep -c 'VLAN mappings are translated in nftables' || true)
check "site5 says so once ($said)" test "$said" = 1
expect_ping c-site5 10.30.0.1 "nftables: mapped VLAN 130 at site5 reaches VLAN 30 at site1"
expect_ping c-site4 10.30.0.13 "nftables: VLAN 30 at site4 reaches mapped VLAN 130 at site5"

# A kernel that translates VLANs neither in tc nor in nftables (older than
# 6.1.93): VLAN 130 of the trunk gets a VLAN interface, a port of the bridge
# with VLAN 30 untagged.
mark=$(daemon_log_lines site5)
x site5 "WANDERLAND_NO_TC_VLAN=1 WANDERLAND_NO_NFT_VLAN=1 wl-daemon restart"
subif_of() { x site5 "ip -o link show type vlan | grep -oE 'wlm[0-9a-f]{6}\.130' | head -n 1"; }
wait_for 30 "site5 without any translation: VLAN 130 of trunk0 has a VLAN interface" \
  x site5 "ip -o -d link show type vlan | grep -E 'wlm[0-9a-f]{6}\.130@trunk0' | grep -q 'id 130'"
sub=$(subif_of)
check "site5: $sub is a port of br0 with VLAN 30 untagged" \
  x site5 "[ \"\$(ip -o link show $sub | grep -o 'master [^ ]*')\" = 'master br0' ] && bridge vlan show dev $sub | grep -q '30 PVID Egress Untagged'"
wait_eq 30 "site5: trunk0 carries neither VLAN 30 nor 130" "10-19,20:pu,21-29,31-50" \
  vlan_summary site5 trunk0
check "site5: no tc rules; in nftables only the drop of a tagged 20 (the native mapping)" \
  x site5 "[ -z \"\$(tc filter show dev trunk0 ingress 2>/dev/null)\" ] && [ \"\$(nft list table bridge wanderlan | grep -o 'wl vlan [^\\\"]*' | sort -u)\" = 'wl vlan trunk0 i20x' ]"
said=$(daemon_log_since site5 "$mark" | grep -c 'VLAN interfaces of the trunk instead' || true)
check "site5 says so once ($said)" test "$said" = 1
expect_ping c-site5 10.30.0.1 "8021q: mapped VLAN 130 at site5 reaches VLAN 30 at site1"
expect_ping c-site4 10.30.0.13 "8021q: VLAN 30 at site4 reaches mapped VLAN 130 at site5"
x site5 "wl-daemon restart"
check "site5 with the tc action: no VLAN interface of a mapping is left" \
  x site5 "! ip -o link show type vlan | grep -q 'wlm'"
wait_for 30 "site5 with the tc action: the translation is in tc again" \
  x site5 "tc filter show dev trunk0 ingress | grep -A8 'vlan_id 130' | grep -q 'modify id 30'"
expect_ping c-site5 10.30.0.1 "tc again: mapped VLAN 130 at site5 reaches VLAN 30 at site1"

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
mark=$(daemon_log_lines site5)
x site5 "wl-daemon reload"
sleep 7
changes=$(daemon_log_since site5 "$mark" | grep -cE "$CHANGE_RE" || true)
if [ "$changes" = 0 ]; then
  pass "site5: reloading the configuration with mappings changes nothing"
else
  fail "site5: reloading the configuration made $changes changes"
  daemon_log_since site5 "$mark"
fi
