# shellcheck shell=bash
# Split horizon in the BPF programs of the tunnels: VLAN 40 only on the
# tunnels of site2 (a star around it), so site2 passes VLAN 40 on between
# its server tunnels. It drops `isolated` and keeps the split horizon of the
# other VLANs in the outgoing programs of its tunnels (`split=` in their
# names); no table bridge wanderlan. After case 20 (five servers).

begin "Split horizon in BPF: site2 passes VLAN 40 on between servers"

# Every tunnel without site2 carries all VLANs but 40.
NETWORK_EXTRA=$(for pair in "site1 site3" "site1 site4" "site1 site5" "site3 site4" "site3 site5" "site4 site5"; do
  set -- $pair
  printf '[[tunnel]]\nbetween = ["%s", "%s"]\nvlans = "10-39,41-50"\n\n' "$1" "$2"
done) network_toml "10-50" site1 site2 site3 site4 site5 >"$RUN_DIR/network-split.toml"
for s in site1 site2 site3 site4 site5; do
  configure "$s" "$RUN_DIR/network-split.toml"
  x "$s" "wl-daemon reload"
done

tunnels_isolated() { # tunnels_isolated <site> <on|off>: all its tunnels
  x "$1" "for p in \$(br-ports br0 tunnels); do bridge -d link show dev \$(tun \$p) | grep -q 'isolated $2' || exit 1; done"
}
tunnels_split() { # tunnels_split <site> <on|off>: the outgoing program of each of its tunnels keeps the split horizon (split=), or none does
  local not=""
  [ "$2" = on ] || not="! "
  x "$1" "for p in \$(br-ports br0 tunnels); do ${not}wl-hooks \$(tun \$p) egress | grep -q ' split=' || exit 1; done"
}
wait_for 30 "site3's tunnel to site4 carries all VLANs but 40" \
  eval '[ "$(vlan_summary site3 "$(tunnel_of site3 site4)")" = "10-39,41-50" ]'
wait_for 30 "site2 passes VLAN 40 on: none of its tunnels is isolated" tunnels_isolated site2 off
check "site2 keeps the split horizon of the other VLANs in the programs of its tunnels (split=), no table bridge wanderlan" \
  eval 'tunnels_split site2 on && x site2 "! nft list table bridge wanderlan 2>/dev/null"'
check "site3 passes nothing on: its tunnels stay isolated, no split= in their programs" \
  eval 'tunnels_isolated site3 on && tunnels_split site3 off'

client_vlan c-site3 40 10.40.0.11/24
client_vlan c-site4 40 10.40.0.12/24
expect_ping c-site3 10.40.0.12 "VLAN 40: site3 reaches site4 through site2"

# One broadcast in VLAN 20 (split group) arrives once at every other site:
# site2 does not pass it on between its tunnels.
mac3=$(x c-site3 "cat /sys/class/net/trunk0/address")
for c in c-site1 c-site4; do
  x "$c" "rm -f /tmp/bcast.txt; (timeout 6 tcpdump -Q in -nli trunk0.20 'ether src $mac3 and icmp' > /tmp/bcast.txt 2>/dev/null) & sleep 1"
done
x c-site3 "ping -b -c 1 -W 1 10.20.0.255" >/dev/null 2>&1 || true
sleep 6
for c in c-site1 c-site4; do
  copies=$(x "$c" "grep -c . /tmp/bcast.txt")
  check "VLAN 20: a broadcast of site3's client arrives once at $c (got ${copies:-?})" test "$copies" = 1
done

# Back to all VLANs on every tunnel for the following cases.
client_vlan_del c-site3 40
client_vlan_del c-site4 40
reconfigure "$RUN_DIR/network-5.toml" site1 site2 site3 site4 site5
wait_for 30 "site2 isolates its tunnels again, without split= in their programs" \
  eval 'tunnels_isolated site2 on && tunnels_split site2 off'
wait_for 30 "site3's tunnel to site4 carries VLANs 10-50 again" \
  eval '[ "$(vlan_summary site3 "$(tunnel_of site3 site4)")" = "10-50" ]'
# At every site: a daemon still taking it back when the next case kills it
# leaves that to the one started after it.
for s in site1 site2 site3 site4 site5; do
  wait_for 30 "$s: every tunnel carries VLANs 10-50 again" tunnels_carry "$s" 10-50
done
