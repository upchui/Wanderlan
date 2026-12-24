# shellcheck shell=bash
# Clients behind NAT: natc1 and natc2 sit behind one NAT (masquerading with
# random ports) and share its address. They open every flow; site1 answers
# where their packets come from.
# Starts from: five sites

nat_code() { awk '$1 == "wanderlan" && $2 == "join" {print $4; exit}'; }
peer_of() { # peer_of <site> <peer> <jq expression on the peer>
  jqs "$1" ".peers[] | select(.name == \"$2\") | $3"
}

begin "NAT: two boxes behind one NAT join and get their tunnels"

check "site1 cannot reach the boxes behind the NAT" x site1 "! ping -c 1 -W 1 192.168.77.11 >/dev/null"
for c in natc1 natc2; do
  x "$c" "wl-daemon start"
  wait_for 30 "$c: the daemon runs (unconfigured)" \
    x "$c" "wanderlan status --json | jq -e '.state == \"unconfigured\"'"
done
for c in natc1 natc2; do
  code=$(x site1 "wanderlan invite --plain" | nat_code)
  out=$(x "$c" "wanderlan join 10.100.1.10 $code" 2>&1)
  if grep -q "Done: \"$c\" is part of the network" <<<"$out"; then
    pass "$c joined through the NAT"
  else
    fail "unexpected join output of $c: $out"
  fi
done
check "both have the address of the NAT at site1" \
  test "$(jqs site1 '[.sites[] | select(.name == "natc1" or .name == "natc2") | .address] | join(" ")')" = "10.100.20.10 10.100.20.10"
for c in natc1 natc2; do
  check "site1 takes $c online" x site1 "wanderlan online $c --confirm"
done
for c in natc1 natc2; do
  wait_eq 60 "site1: the tunnel to $c runs through NAT, $c proved its identity" "confirmed nat up" \
    peer_of site1 "$c" '"\(.identity_state) \(.tunnel) \(.port_state)"'
  wait_eq 30 "$c: its tunnel to site1 is up" "confirmed nat up" \
    peer_of "$c" site1 '"\(.identity_state) \(.tunnel) \(.port_state)"'
  check "site1 knows where the tunnel packets of $c come from (the NAT)" \
    grep -q '^10\.100\.20\.10:[0-9]*$' <<<"$(peer_of site1 "$c" .endpoint)"
done
for c in natc1 natc2; do
  wait_eq 30 "site1 sent $c a test frame, it did not come through the NAT: nat" "nat: not reachable" \
    eval "peer_of site1 $c .tunnel_reason | cut -d' ' -f1-3"
done
check "the NAT gave the two boxes different ports" \
  test "$(peer_of site1 natc1 .endpoint)" != "$(peer_of site1 natc2 .endpoint)"
uplink=$(x site1 "ip -o -4 addr show | awk '/ 10\\.100\\.1\\.10\\// {print \$2; exit}'")
check "site1 learns them from the keepalives on the way in of its uplink $uplink (BPF, learn=51822)" \
  x site1 "wl-hooks $uplink ingress | grep -qE '^wl i[0-9a-f]{8} learn=51822( |$)'"
for s in site1 natc1; do
  check "$s: nothing of that in nftables (no sets ep-…, no rules wl learn or wl fixed)" \
    x "$s" "! nft list table ip wanderlan 2>/dev/null | grep -qE 'set ep-|wl learn|wl fixed'"
done
check "a client tunnel is VXLAN from and to port 51822" \
  x natc1 "ip -d link show \$(tun site1) | grep -q 'vxlan id [0-9]* .*srcport 51822 51823 dstport 51822'"
check "natc1: its tunnel to site1 sends from 51822 by its program (nat=51822)" \
  x natc1 "wl-hooks \$(tun site1) egress | grep -qE '^wl e[0-9a-f]{8} .*nat=51822'"
check "site1: its tunnel to natc1 too" \
  x site1 "wl-hooks \$(tun natc1) egress | grep -qE '^wl e[0-9a-f]{8} .*nat=51822'"
check "site1 sends to the NAT, where natc1's packets come from" \
  x site1 "bridge fdb show dev \$(tun natc1) | grep -q '^00:00:00:00:00:00 dst 10.100.20.10 '"

client_vlan c-site1 20 10.20.0.1/24
client_vlan c-natc1 20 10.20.0.31/24
client_vlan c-natc2 20 10.20.0.32/24
expect_ping c-natc1 10.20.0.1 "VLAN 20: the first box behind the NAT reaches site1's client"
expect_ping c-natc2 10.20.0.1 "VLAN 20: the second one too"
expect_ping c-natc1 10.20.0.32 "VLAN 20: the two reach each other through site1"
check "site1 never opened a flow towards the boxes behind the NAT" \
  x nat "nft list chain ip watch pre | grep -q 'counter packets 0 bytes 0'"

# The frames of the speed test go through the tunnel in 64 flows: the
# VXLAN interface sends them from 51822 or 51823, by the flow hash its
# program gives every packet always from 51822 (one mapping at the NAT).
lan=$(x nat "ip -o -4 addr show | awk '/ 192\\.168\\.77\\./ {print \$2; exit}'")
x nat "rm -f /tmp/sport.txt; (timeout 60 tcpdump -nqli $lan -s 64 'src host 192.168.77.11 and udp dst port 51822' > /tmp/sport.txt 2>/dev/null) & sleep 1"
speed=$(x natc1 "wanderlan speedtest site1 --seconds 1 --json" 2>&1)
x nat "pkill -INT -x tcpdump; sleep 1"
read -r all fixed <<<"$(x nat "echo \$(grep -c . /tmp/sport.txt) \$(grep -c ' 192.168.77.11.51822 > ' /tmp/sport.txt)")"
if [ "${all:-0}" -gt 100 ] && [ "$fixed" = "$all" ]; then
  pass "every tunnel packet of natc1 leaves from port 51822 (speed test, 64 flows: $all packets)"
else
  fail "tunnel packets of natc1 from port 51822: ${fixed:-?} of ${all:-?} (speed test: $speed)"
fi

begin "NAT: a new mapping (the NAT forgot the flows) is followed"

before=$(peer_of site1 natc1 .endpoint)
index=$(x site1 "cat /sys/class/net/\$(tun natc1)/ifindex")
x nat "conntrack -F >/dev/null 2>&1"
wait_for 60 "site1 follows the new port of natc1 (was $before)" \
  eval "[ \"\$(peer_of site1 natc1 .endpoint)\" != '$before' ]"
wait_for 60 "VLAN 20: natc1 reaches site1's client again" ping_once c-natc1 10.20.0.1
check "the tunnel was changed in place (same interface)" \
  test "$(x site1 "cat /sys/class/net/\$(tun natc1)/ifindex")" = "$index"
wait_for 60 "VLAN 20: natc2 reaches site1's client again" ping_once c-natc2 10.20.0.1

begin "NAT: a restart of the server is followed"

x site1 "wl-daemon stop; wl-daemon start"
for c in natc1 natc2; do
  wait_eq 90 "site1: the tunnel to $c is up again" "confirmed nat up" \
    peer_of site1 "$c" '"\(.identity_state) \(.tunnel) \(.port_state)"'
done
wait_for 60 "VLAN 20: natc1 reaches site1's client" ping_once c-natc1 10.20.0.1
wait_for 60 "VLAN 20: natc2 reaches natc1 through site1" ping_once c-natc2 10.20.0.31

begin "NAT: the server moves its ports, its clients behind the NAT follow at once"

# They never get contacted first: they learn the new ports at the old one.
check "site1 moves its control port (the tunnel port follows: 52902)" \
  x site1 "wanderlan settings control-port 52901 --confirm"
for c in natc1 natc2; do
  wait_for 20 "$c sends its tunnel packets to the new tunnel port of site1" \
    x "$c" "bridge fdb show dev \$(tun site1) | grep -q 'dst 10.100.1.10 port 52902'"
  wait_for 30 "$c has the new ports of site1 in its network" \
    eval "entry_of $c site1 | grep -q '^control_port = 52901'"
done
wait_for 30 "VLAN 20: natc1 reaches site1's client at the new ports" ping_once c-natc1 10.20.0.1
wait_for 30 "VLAN 20: natc2 reaches natc1 through site1" ping_once c-natc2 10.20.0.31
wait_for 30 "site1 closed the old control port once every peer probes the new one" \
  x site1 "! ss -Hlun | grep -q ':51821 '"
check "site1 takes the default ports again" x site1 "wanderlan settings control-port default --confirm"
for c in natc1 natc2; do
  wait_for 20 "$c follows back to the default tunnel port" \
    x "$c" "! bridge fdb show dev \$(tun site1) | grep -q 'port 52902'"
done
wait_for 30 "VLAN 20: natc1 reaches site1's client at the default ports" ping_once c-natc1 10.20.0.1

begin "Names: two clients with the same name, told apart by their identities"

fp2=$(jqs natc2 .site_id | cut -c1-8)
tunnel2=$(tunnel_of site1 natc2)
check "site1 calls natc2 natc1 too (it manages both)" x site1 "wanderlan rename natc2 natc1 --confirm"
wait_eq 60 "site1 has two sites called natc1" 2 \
  jqs site1 '[.sites[] | select(.name | startswith("natc1#"))] | length'
check "the tunnel to the renamed one stays, named by its identity" \
  test "$(x site1 "ip -j link show $tunnel2 | jq -r '.[0].ifalias'")" = "wanderlan natc1#$fp2"
for c in natc1 natc2; do
  wait_eq 60 "$c: its tunnel to site1 is still up" "up" peer_of "$c" site1 .port_state
done
wait_for 60 "VLAN 20: natc2 (now also natc1) reaches natc1 through site1" ping_once c-natc2 10.20.0.31
check "a name two sites have is refused, with both" \
  x site1 "! wanderlan online natc1 2>/tmp/ambiguous.err && grep -q 'names 2 sites' /tmp/ambiguous.err"
check "the name with the start of its identity names one" \
  x site1 "wanderlan online natc1#$fp2 | grep -q 'already online'"
check "site1 calls it natc2 again" x site1 "wanderlan rename natc1#$fp2 natc2 --confirm"
wait_eq 60 "site1 has natc1 and natc2 again" "natc1 natc2" \
  jqs site1 '[.sites[] | select(.name | startswith("natc")) | .name] | sort | join(" ")'
# The next change is made elsewhere: it must build on this one (two changes
# with the same revision at two servers keep only one of them).
want=$(jqs site1 .revision)
for s in site2 site3 site4; do
  wait_eq 60 "$s has network revision $want" "$want" jqs "$s" .revision
done
client_vlan_del c-natc1 20
client_vlan_del c-natc2 20
