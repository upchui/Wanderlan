# shellcheck shell=bash
# Local breakout: VLAN 44 of site3 reaches "the internet" (203.0.113.1 and
# 2001:db8:ffff::1 on the router) through site3's own uplink, masqueraded;
# its gateway (c-site2, at site2) does not route at all. Only a client
# breaks out: site3 becomes a client of site2 first (and stays one). Exceptions
# go through the tunnel, a second uplink is used when chosen, and nothing is
# left once the breakout is off.

begin "Local breakout: VLAN 44 of site3 leaves through site3's uplink"

check "a server does not break out" \
  x site3 "! out=\$(wanderlan breakout site3 44 on --confirm 2>&1) && grep -q 'site3 is a server' <<<\"\$out\""
check "site3 becomes a client of site2" x site2 "wanderlan role site3 client site2 --confirm"
wait_eq 60 "site3 knows only its server site2" "site2" jqs site3 '[.peers[].name] | join(" ")'
keyed site3

# The gateway of VLAN 44 is at site2 and routes nowhere.
client_vlan c-site2 44 10.44.0.1/24
x c-site2 "ip -6 addr add 2001:db8:44::1/64 dev trunk0.44 nodad 2>/dev/null || true"
client_vlan c-site3 44 10.44.0.3/24
x c-site3 "ip -6 addr add 2001:db8:44::3/64 dev trunk0.44 nodad 2>/dev/null || true
           ip route replace default via 10.44.0.1 dev trunk0.44
           ip -6 route replace default via 2001:db8:44::1 dev trunk0.44"
expect_ping c-site3 10.44.0.1 "VLAN 44: site3's client reaches its gateway at site2"
expect_no_ping c-site3 203.0.113.1 "without a breakout the internet is not reached (the gateway does not route)"

# What the internet sees: a counter per source address.
x router "nft -f - <<'NFT'
table inet bo {
  chain in {
    type filter hook input priority 0; policy accept;
    ip daddr 203.0.113.1 ip saddr 10.100.11.10 counter comment \"uplink\"
    ip daddr 203.0.113.1 ip saddr 10.100.111.10 counter comment \"second\"
    ip daddr 203.0.113.1 ip saddr 10.44.0.0/24 counter comment \"unmasked\"
  }
}
NFT"
seen() { # seen <comment>: packets the router counted for it
  x router "nft -j list chain inet bo in" |
    jq "[.nftables[].rule? | select(.comment == \"$1\") | .expr[] | .counter? | select(.) | .packets] | add // 0"
}

# Docker on site3 (iptables on nftables): its chain FORWARD drops what it
# does not accept and goes to DOCKER-USER first, until the end of the case.
for t in iptables ip6tables; do
  x site3 "$t -N DOCKER-USER && $t -I FORWARD -j DOCKER-USER && $t -P FORWARD DROP"
done
# Set at the server, as from its terminal UI: the client takes it with its
# view (the changes below are made at site3 and go the other way).
check "site2: wanderlan breakout site3 44 on" x site2 "wanderlan breakout site3 44 on --confirm"
wait_for 30 "site3 took its breakout over from site2 by sync" \
  x site3 "grep -q '^breakout = { 44 = {} }' /etc/wanderlan/network.toml"
wait_eq 30 "site3: the breakout of VLAN 44 is in place" "true wlbo44" \
  jqs site3 '.breakout[0] | "\(.ready) \(.router)"'
check "site3 accepts the packets of the breakout in Docker's DOCKER-USER, no warning" \
  x site3 "iptables -S DOCKER-USER | grep -q -- '-i wlbo+' && ip6tables -S DOCKER-USER | grep -q -- '-o wlbo+' && wanderlan status --json | jq -e '.breakout[0].blocked == null'"
# Only site3 knows what its breakout does: it reports it to its server.
# (Read before: `jqs` in a pipe would eat the lines of the next command.)
dev3=$(jqs site3 '.breakout[0].ipv4.dev')
wait_eq 40 "site2 shows the breakout of its client site3 as site3 reports it" "true $dev3" \
  jqs site2 '.client_breakouts[] | select(.site == "site3") | .breakouts[] | select(.vid == 44) | "\(.ready) \(.ipv4.dev)"'
expect_ping c-site3 203.0.113.1 "VLAN 44: IPv4 to the internet through site3's uplink"
# An admin's rule inserted later, as Docker's documentation shows, comes
# before those of wanderlan (and drops the answers from the uplink): they
# go back on top, the admin's stays. (dev3: the uplink, read above.)
x site3 "iptables -I DOCKER-USER -i $dev3 -j DROP"
wait_for 30 "site3 puts its rules in DOCKER-USER back on top, before the admin's DROP from $dev3" \
  x site3 "rules=\$(iptables -S DOCKER-USER) && [ \"\$(sed -n 2,3p <<<\"\$rules\" | grep -c 'wanderlan breakout')\" = 2 ] && [ \"\$(grep -c wanderlan <<<\"\$rules\")\" = 2 ] && grep -q -- '-i $dev3 -j DROP' <<<\"\$rules\""
expect_ping c-site3 203.0.113.1 "with the admin's rule in DOCKER-USER: IPv4 to the internet still"
x site3 "iptables -D DOCKER-USER -i $dev3 -j DROP"
check "the program of trunk0 sends VLAN 44 to its router, no table of the bridge does" \
  x site3 "wl-hooks trunk0 ingress | grep -q ' bo=44' && ! nft list table bridge wanderlan-breakout 2>/dev/null"
check "the internet sees site3's uplink address, nothing unmasked" \
  eval '[ "$(seen uplink)" -gt 0 ] && [ "$(seen unmasked)" = 0 ]'
# Packets that belong to no connection (a reset and an answer to nothing,
# flags no TCP sends) have no address translation: they do not leave. A
# ping goes between them, so the counter saw what came.
wan=$(x c-site2 "cat /sys/class/net/trunk0.44/address")
dev=$(x c-site3 "cat /sys/class/net/trunk0.44/address")
for flags in R SF SA; do
  x c-site3 "wl-frame trunk0.44 from=$dev to=$wan src=10.44.0.3 dst=203.0.113.1 dport=80 flags=$flags count=5"
done
expect_ping c-site3 203.0.113.1 "VLAN 44: IPv4 to the internet after packets without a connection"
check "packets without a connection do not leave (unmasked: $(seen unmasked))" \
  eval '[ "$(seen unmasked)" = 0 ]'
# IPv6 breaks out by the router of the VLAN, learned from its neighbour
# advertisement (asked for anew here).
x c-site3 "ip -6 neigh flush dev trunk0.44" >/dev/null 2>&1 || true
expect_ping c-site3 2001:db8:ffff::1 "VLAN 44: IPv6 to the internet through site3's uplink too"
wait_eq 10 "site3 learned the router of VLAN 44" "true" \
  jqs site3 '.breakout[0].routers6 | length > 0'
# The fast path: the established connections of the devices go through the
# flowtable of the breakout, both ways (IPv6 back to the router by its
# routing rule by the interface out). updev: the uplink of site3.
updev=$(x site3 "ip -4 route show default | awk '{print \$5; exit}'")
fastpath=$(jqs site3 '.breakout[0].fastpath')
if [[ $fastpath == "off: this kernel"* ]]; then
  info "no fast path expected: $fastpath"
else
  check "site3: the flowtable of the breakout holds wlbo44 and $updev" \
    x site3 "devs=\$(nft list flowtable inet wanderlan-breakout ft | grep devices) && grep -qw wlbo44 <<<\"\$devs\" && grep -qw $updev <<<\"\$devs\""
  # A byte a second: a new table (a next hop learned meanwhile, say) empties
  # the flowtable, and only the next packet of a connection puts it back.
  x router "(timeout 30 nc -l 5003 >/dev/null) >/dev/null 2>&1 & sleep 1"
  x c-site3 "(for i in \$(seq 20); do echo; sleep 1; done | timeout 30 nc 203.0.113.1 5003 >/dev/null) >/dev/null 2>&1 &"
  wait_for 10 "a quiet TCP connection of c-site3 takes the fast path" \
    x site3 "conntrack -L -p tcp --dport 5003 2>/dev/null | grep -q OFFLOAD"
  # 4 MB with a pause in the middle: it is in the flowtable meanwhile, and
  # the rest comes through it.
  x router "(sh -c 'head -c 2000000 /dev/zero; sleep 4; head -c 2000000 /dev/zero' | timeout 40 nc -6 -N -l 5004) >/dev/null 2>&1 & sleep 1"
  x c-site3 "rm -f /tmp/dl.txt; (timeout 30 nc -6 -d 2001:db8:ffff::1 5004 | wc -c > /tmp/dl.txt) >/dev/null 2>&1 &"
  wait_for 10 "an IPv6 download to c-site3 takes the fast path" \
    x site3 "conntrack -L -f ipv6 -p tcp --dport 5004 2>/dev/null | grep -q OFFLOAD"
  wait_for 30 "the download arrives whole through it (the way back to the router)" \
    x c-site3 "[ \"\$(cat /tmp/dl.txt 2>/dev/null)\" = 4000000 ]"
fi
client_vlan c-site1 44 10.44.0.11/24
x c-site1 "ip -6 addr add 2001:db8:44::11/64 dev trunk0.44 nodad 2>/dev/null || true"
expect_ping c-site3 2001:db8:44::11 "VLAN 44: IPv6 to another device of the VLAN stays in the tunnel"
check "a frame for a router goes to its port only (never into a tunnel)" \
  x site3 "wl-hooks \$(tun site2) egress | grep -q ' bodrop'"
# Nothing the router of VLAN 44 (02:77:6c:00:00:2c) sends enters a tunnel:
# its ARP request (a broadcast) and its answers reach the device at site3,
# no device of VLAN 44 at another site.
for c in c-site1 c-site2 c-site3; do
  x "$c" "rm -f /tmp/bo.txt; (timeout 8 tcpdump -nli trunk0.44 'ether src 02:77:6c:00:00:2c' > /tmp/bo.txt 2>/dev/null) & sleep 1"
done
x site3 "ip neigh flush dev wlbo44"
x c-site3 "ping -c 3 -i 0.3 -W 1 203.0.113.1" >/dev/null 2>&1 || true
sleep 6
check "the router's ARP request and answers reach the device at site3" \
  x c-site3 "grep -q 'who-has 10.44.0.3 tell 192.0.0.8' /tmp/bo.txt && grep -q 'ICMP echo reply' /tmp/bo.txt"
for c in c-site1 c-site2; do
  n=$(x "$c" "grep -c . /tmp/bo.txt")
  check "no frame of the router reaches $c (another site; got ${n:-?})" test "$n" = 0
done
# Only what goes through a tunnel gets a smaller MSS: the breakout keeps the
# one of the devices (1460 behind a trunk of 1500).
x router "rm -f /tmp/syn44.txt; (timeout 60 nc -l 5002 >/dev/null) >/dev/null 2>&1 &
          (timeout 30 tcpdump -nli any -c 1 'tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0 and dst port 5002' > /tmp/syn44.txt 2>/dev/null) &
          sleep 1"
x c-site3 "echo hi | timeout 10 nc -N 203.0.113.1 5002" >/dev/null 2>&1 || true
sleep 1
check "a SYN through the breakout keeps its MSS (1460, not the tunnel's)" \
  x router "grep -q 'mss 1460' /tmp/syn44.txt"
expect_ping c-site3 10.44.0.1 "private destinations still go through the tunnel"

# nftables without bridge meta (a Raspberry Pi) gets the same path: what
# made 1.1.x name the trunk ports instead is ignored. A restarted daemon
# puts the programs that learn the IPv6 routers (or send IPv6 to them) in
# place anew, with its own map.
rebound() { # rebound <mark>: site3 put both programs that learn in place since
  [ "$(daemon_log_since site3 "$1" | grep -c 'the IPv6 routers of VLAN 44 are learned')" -ge 2 ]
}
mark=$(daemon_log_lines site3)
x site3 "WANDERLAND_NO_BRIDGE_META=1 wl-daemon restart"
wait_eq 60 "site3 without bridge meta: the breakout of VLAN 44 is in place" "true wlbo44" \
  jqs site3 '.breakout[0] | "\(.ready) \(.router)"'
wait_for 60 "site3 put its programs that learn the routers in place anew" rebound "$mark"
wait_for 30 "no table of the bridge, the program of trunk0 sends VLAN 44 to its router" \
  x site3 "! nft list table bridge wanderlan-breakout 2>/dev/null && wl-hooks trunk0 ingress | grep -q ' bo=44'"
expect_ping c-site3 203.0.113.1 "without bridge meta: IPv4 to the internet through site3's uplink"
x c-site3 "ip -6 neigh flush dev trunk0.44" >/dev/null 2>&1 || true
expect_ping c-site3 2001:db8:ffff::1 "without bridge meta: IPv6 to the internet through site3's uplink"
expect_ping c-site3 10.44.0.1 "without bridge meta: private destinations still go through the tunnel"
mark=$(daemon_log_lines site3)
x site3 "wl-daemon restart"
wait_for 60 "site3 is back, its programs that learn the routers in place anew" rebound "$mark"

begin "Local breakout: UPnP and NAT-PMP of its own"

# The devices of VLAN 44 open ports of site3's uplink; "the internet"
# (203.0.113.1 at the router) connects there. The UPnP and NAT-PMP clients
# take only a public address outside: the uplink gets one (outside every
# reserved range, routed only between the test containers). (updev: the
# uplink of site3, above.)
x site3 "ip addr add 5.11.0.10/32 dev $updev"
x router "ip route replace 5.11.0.10/32 via 10.100.11.10"
# UPnP comes on without NAT-PMP.
check "UPnP on for VLAN 44 of site3, which says that NAT-PMP is not" \
  x site3 "out=\$(wanderlan breakout site3 44 on --upnp on --confirm) && grep -q 'runs without NAT-PMP' <<<\"\$out\""
wait_for 30 "site3 is the gateway of VLAN 44" \
  x site3 "nft list chain inet wanderlan-breakout input | grep -q 'tcp dport 2869 accept'"
wait_for 10 "and answers no NAT-PMP" \
  x site3 "! nft list table inet wanderlan-breakout | grep -q 5351 && wanderlan breakout | grep -q 'UPnP (NAT-PMP off)'"
wait_for 30 "c-site3 finds the UPnP gateway of site3 (192.0.0.8)" \
  x c-site3 "upnpc -m trunk0.44 -l 2>&1 | grep -q 'http://192.0.0.8:2869/rootDesc.xml'"
# The router of VLAN 44 (asked for anew: the restart above emptied the map).
x c-site3 "ip -6 neigh flush dev trunk0.44" >/dev/null 2>&1 || true
expect_ping c-site3 2001:db8:ffff::1 "with UPnP: IPv6 to the internet through site3's uplink"
wait_eq 10 "site3 knows the router of VLAN 44" "true" \
  jqs site3 '.breakout[0].routers6 | length > 0'
check "c-site3 opens TCP 18080 to its port 8080" \
  x c-site3 "upnpc -m trunk0.44 -e test -a 10.44.0.3 8080 18080 TCP 2>&1 | grep -qi 'is redirected'"
wait_for 30 "site3 forwards 18080 of its uplink (to itself only) to c-site3" \
  x site3 "nft list chain inet wanderlan-upnp mapped_nat | grep -q 'fib daddr type local tcp dport 18080 dnat ip to 10.44.0.3:8080'"
check "a mapping leaves the breakout alone (the router of VLAN 44 is still known)" \
  eval '[ "$(jqs site3 ".breakout[0].routers6 | length > 0")" = true ]'
x c-site3 "rm -f /tmp/upnp.txt; (timeout 20 nc -l 8080 > /tmp/upnp.txt) >/dev/null 2>&1 &"
sleep 1
x router "echo through | timeout 5 nc -N -s 203.0.113.1 5.11.0.10 18080" >/dev/null 2>&1 || true
sleep 1
check "a connection from the internet to site3:18080 reaches c-site3" \
  x c-site3 "grep -q through /tmp/upnp.txt"
check "a port for another device is refused" \
  x c-site3 "! upnpc -m trunk0.44 -a 10.44.0.99 8080 18081 TCP 2>&1 | grep -qi 'is redirected'"
x site3 "(timeout 30 nc -l 2222 >/dev/null 2>&1 &)"
sleep 1
check "a port the box listens on is refused" \
  x c-site3 "! upnpc -m trunk0.44 -a 10.44.0.3 2222 2222 TCP 2>&1 | grep -qi 'is redirected'"
check "wanderlan breakout lists the port, open to the internet" \
  x site3 "wanderlan breakout | grep -q 'TCP 18080 → 10.44.0.3:8080' && wanderlan breakout | grep -q '5.11.0.10 of $updev is public'"
check "c-site3 closes it again" x c-site3 "upnpc -m trunk0.44 -d 18080 TCP >/dev/null 2>&1"
wait_for 30 "the forwarding of 18080 is gone" \
  x site3 "! nft list table inet wanderlan-upnp 2>/dev/null | grep -q 'dport 18080'"
# NAT-PMP goes to the gateway address of the device. UPnP is on already,
# said once more: it changes nothing of NAT-PMP.
check "NAT-PMP on for VLAN 44 of site3" x site3 "wanderlan breakout site3 44 on --natpmp on --confirm"
check "UPnP on once more: nothing to change" \
  x site3 "wanderlan breakout site3 44 on --upnp on --confirm | grep -q 'Nothing to change for site3'"
wait_for 30 "site3 answers NAT-PMP" x site3 "nft list chain inet wanderlan-breakout input | grep -q 5351"
check "NAT-PMP: c-site3 opens UDP 8081" \
  x c-site3 "natpmpc -g 10.44.0.1 -a 8081 8081 udp 3600 2>&1 | grep -qi 'Mapped public port 8081'"
wait_for 30 "site3 forwards UDP 8081 to c-site3" \
  x site3 "nft list chain inet wanderlan-upnp mapped_nat | grep -q 'udp dport 8081 dnat ip to 10.44.0.3:8081'"
# A restart of the daemon (also every update) takes the ports up again
# (upnp.json). From now on a device is gone after 20 s instead of 10 min,
# and the gateway writes its debug log.
mark=$(daemon_log_lines site3)
x site3 "RUST_LOG=info,wanderland::upnp=debug WANDERLAND_UPNP_GONE_SECS=20 wl-daemon restart"
wait_for 60 "after a restart site3 forwards UDP 8081 to c-site3 again" \
  x site3 "nft list chain inet wanderlan-upnp mapped_nat | grep -q 'udp dport 8081 dnat ip to 10.44.0.3:8081'"
wait_for 30 "c-site3 answers ARP: wanderlan upnp names its MAC address" \
  x site3 "wanderlan upnp | grep -Eq 'device 10.44.0.3 \([0-9a-f:]{17}\): there'"
# NAT-PMP is UDP: the sender address of a request is only a claim. One that
# maps or deletes counts only from the MAC address the box knows for that
# address (of a device with ports, which the device check keeps, else its
# ARP entry at the router end). Requests made by hand (wl-natpmp: a frame
# of its own out of trunk0.44 of c-site3) map from the MAC address of
# c-site3; those from another one (a device of their own) with an address
# of c-site3 change nothing. Those go first: once the box took the true one
# after them, it went through them.
gwmac=$(x c-site2 "cat /sys/class/net/trunk0.44/address")
mymac=$(x c-site3 "cat /sys/class/net/trunk0.44/address")
other=02:00:00:00:44:66
natpmp_by() { # natpmp_by <MAC> <address> <internal> <external> <lifetime>: UDP, by hand
  x c-site3 "wl-natpmp trunk0.44 $1 $gwmac $2 10.44.0.1 $3 $4 $5"
}
forwards() { # forwards <port> <address>: site3 forwards UDP <port> of its uplink there
  x site3 "nft list chain inet wanderlan-upnp mapped_nat | grep -q 'udp dport $1 dnat ip to $2:$1'"
}
no_port() { # no_port <port>: neither a rule nor the gateway has it
  x site3 "! nft list table inet wanderlan-upnp | grep -Eq 'dport $1([^0-9]|\$)' && ! wanderlan upnp | grep -q 'UDP $1 '"
}
nmark=$(daemon_log_lines site3)
# 10.44.0.3 has UDP 8081, the box knows its MAC address (the device check).
natpmp_by "$other" 10.44.0.3 0 0 0
natpmp_by "$other" 10.44.0.3 8084 8084 3600
natpmp_by "$mymac" 10.44.0.3 8083 8083 3600
wait_for 30 "a request by hand from the MAC address of c-site3 maps UDP 8083 to it" \
  forwards 8083 10.44.0.3
check "those of another device with its address before deleted nothing and mapped nothing (UDP 8081 stays, no 8084)" \
  eval 'forwards 8081 10.44.0.3 && no_port 8084'
said=$(daemon_log_plain site3 "$nmark" | grep -c "came from $other" || true)
check "site3 says so in its debug log, once a minute: one line (${said:-?})" test "$said" = 1
# 10.44.0.36 of c-site3 has no port: its ARP entry at the router end (made
# by its traffic) tells.
x c-site3 "ip addr add 10.44.0.36/24 dev trunk0.44"
x c-site3 "ping -c 1 -W 2 -I 10.44.0.36 203.0.113.1" >/dev/null 2>&1 || true
wait_for 10 "site3 has the MAC address of c-site3 for 10.44.0.36 at the router end" \
  x site3 "ip neigh show 10.44.0.36 dev wlbo44 | grep -q $mymac"
natpmp_by "$other" 10.44.0.36 8085 8085 3600
natpmp_by "$mymac" 10.44.0.36 8086 8086 3600
wait_for 30 "a request by hand from the MAC address of c-site3 maps UDP 8086 to 10.44.0.36" \
  forwards 8086 10.44.0.36
check "one of another device with that address before got nothing (UDP 8085)" no_port 8085
# 10.44.0.37 is new to the box: a request makes it ask by ARP, and the next
# (a client asks again after 250 ms) maps.
x c-site3 "ip addr add 10.44.0.37/24 dev trunk0.44"
natpmp_by "$mymac" 10.44.0.37 8087 8087 3600
wait_for 10 "site3 asked 10.44.0.37 by ARP, c-site3 answered" \
  x site3 "ip neigh show 10.44.0.37 dev wlbo44 | grep -q $mymac"
natpmp_by "$mymac" 10.44.0.37 8087 8087 3600
wait_for 30 "the same request again maps UDP 8087 to 10.44.0.37" forwards 8087 10.44.0.37
# natpmpc from an address the box has not seen yet (10.44.0.38): it asks
# for the address outside first, as many clients do.
x c-site3 "ip addr add 10.44.0.38/24 dev trunk0.44 && ip route add 10.44.0.1/32 dev trunk0.44 src 10.44.0.38"
check "NAT-PMP: natpmpc from 10.44.0.38, new to site3, opens UDP 8088 at its first run" \
  x c-site3 "natpmpc -g 10.44.0.1 -a 8088 8088 udp 3600 2>&1 | grep -qi 'Mapped public port 8088'"
wait_for 30 "site3 forwards UDP 8088 to 10.44.0.38" forwards 8088 10.44.0.38
# They go again (from the MAC address of c-site3: deleting counts too).
natpmp_by "$mymac" 10.44.0.3 8083 0 0
for a in 36 37 38; do natpmp_by "$mymac" "10.44.0.$a" 0 0 0; done
wait_for 30 "the ports opened by hand are closed again, UDP 8081 stays" \
  eval 'forwards 8081 10.44.0.3 && no_port 8083 && no_port 8086 && no_port 8087 && no_port 8088'
x c-site3 "ip route del 10.44.0.1/32 dev trunk0.44 src 10.44.0.38
           for a in 36 37 38; do ip addr del 10.44.0.\$a/24 dev trunk0.44; done"
check "wanderlan upnp close 44 udp 8081" \
  x site3 "wanderlan upnp close 44 udp 8081 | grep -q 'Closed UDP 8081'"
wait_for 30 "closed by hand: the forwarding of UDP 8081 is gone" \
  x site3 "! nft list table inet wanderlan-upnp 2>/dev/null | grep -q 'dport 8081'"
# A device that is gone loses its ports: a second address of c-site3 asks
# for TCP 18090 without end (7 days), then goes.
x c-site3 "ip addr add 10.44.0.33/24 dev trunk0.44"
body='<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:AddPortMapping xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewRemoteHost></NewRemoteHost><NewExternalPort>18090</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>8090</NewInternalPort><NewInternalClient>10.44.0.33</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>gone</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration></u:AddPortMapping></s:Body></s:Envelope>'
control() { # control <header lines> <body>: a control request
  printf 'POST /ctl/IPConn HTTP/1.1\r\n%bCONTENT-TYPE: text/xml; charset="utf-8"\r\nCONTENT-LENGTH: %d\r\nCONNECTION: close\r\n\r\n%s' \
    "$1" "${#2}" "$2"
}
host='HOST: 192.0.0.8:2869\r\n'
action='SOAPACTION: "urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping"\r\n'
# A web page in the browser of a device opens no port (TCP 18091).
refused() { # refused <what> <header lines>
  control "$2" "${body/18090/18091}" | put c-site3 /tmp/page.http
  check "a port is refused to a request $1" \
    x c-site3 "timeout 10 nc -N -s 10.44.0.33 192.0.0.8 2869 < /tmp/page.http | head -n 1 | grep -Eq 'HTTP/1.1 (403|500) '"
}
refused "without SOAPAction" "$host"
refused "with an Origin" "$host${action}ORIGIN: http://page.example\r\n"
refused "to another Host" "HOST: page.example:2869\r\n$action"
control "$host$action" "$body" | put c-site3 /tmp/add.http
check "10.44.0.33 opens TCP 18090 without end" \
  x c-site3 "timeout 10 nc -N -s 10.44.0.33 192.0.0.8 2869 < /tmp/add.http | grep -q '200 OK'"
wait_for 30 "site3 forwards 18090 to 10.44.0.33, for 7 days at most" \
  x site3 "nft list chain inet wanderlan-upnp mapped_nat | grep -q 'tcp dport 18090 dnat ip to 10.44.0.33:8090' && wanderlan upnp | grep 'TCP 18090' | grep -q 'days'"
check "and no 18091" \
  x site3 "! wanderlan upnp | grep -q 18091 && ! nft list table inet wanderlan-upnp | grep -q 18091"
# Every device sees its own ports only: 10.44.0.3 has none yet, finds
# 18090 taken (718) and takes another one. (The list ends with 713: any
# other error is one that upnpc tells.)
check "upnpc on 10.44.0.3 lists no port of 10.44.0.33, to the end of the list" \
  x c-site3 "out=\$(upnpc -m trunk0.44 -l 2>&1); grep -q 'exPort->inAddr' <<<\"\$out\" && ! grep -Eq '18090|returned [0-9]' <<<\"\$out\""
check "18090 is taken for 10.44.0.3" \
  x c-site3 "upnpc -m trunk0.44 -a 10.44.0.3 8092 18090 TCP 2>&1 | grep -q 'failed with code 718'"
check "10.44.0.3 takes 18092 instead, and upnpc lists that" \
  x c-site3 "upnpc -m trunk0.44 -a 10.44.0.3 8092 18092 TCP 2>&1 | grep -qi 'is redirected' && upnpc -m trunk0.44 -l 2>&1 | grep -q '18092->10.44.0.3:8092'"
check "c-site3 closes it again" x c-site3 "upnpc -m trunk0.44 -d 18092 TCP >/dev/null 2>&1"
x c-site3 "ip addr del 10.44.0.33/24 dev trunk0.44"
wait_for 90 "10.44.0.33 no longer answers: its port goes" \
  x site3 "! nft list table inet wanderlan-upnp 2>/dev/null | grep -q 'dport 18090'"
said=$(daemon_log_since site3 "$mark" | grep -c '10.44.0.33 not seen for' || true)
check "site3 says so ($said)" test "$said" = 1
# NAT-PMP again for the switch below.
check "NAT-PMP: c-site3 opens UDP 8081 again" \
  x c-site3 "natpmpc -g 10.44.0.1 -a 8081 8081 udp 3600 2>&1 | grep -qi 'Mapped public port 8081'"
wait_for 30 "site3 forwards UDP 8081 to c-site3" \
  x site3 "nft list chain inet wanderlan-upnp mapped_nat | grep -q 'udp dport 8081 dnat ip to 10.44.0.3:8081'"
# NAT-PMP off (UPnP stays): its rules and its ports go.
check "NAT-PMP off for VLAN 44 of site3" x site3 "wanderlan breakout site3 44 on --natpmp off --confirm"
wait_for 30 "site3 answers no NAT-PMP, and its UDP 8081 is closed" \
  x site3 "! nft list table inet wanderlan-breakout | grep -q 5351 && ! nft list table inet wanderlan-upnp 2>/dev/null | grep -q 'dport 8081'"
check "UPnP still answers, and the status says NAT-PMP is off" \
  x site3 "nft list chain inet wanderlan-breakout input | grep -q 'tcp dport 2869 accept' && wanderlan breakout | grep -q 'UPnP (NAT-PMP off)'"
check "UPnP off again" x site3 "wanderlan breakout site3 44 on --upnp off --natpmp on --confirm"
wait_for 30 "site3 is no gateway of VLAN 44 any more" \
  x site3 "! nft list table inet wanderlan-breakout | grep -Eq '2869|5351' && ! nft list table inet wanderlan-upnp 2>/dev/null"
check "nothing of it is kept for the next start" \
  x site3 "! grep -qs wlbo44 /var/lib/wanderlan/upnp.json"
x site3 "ip addr del 5.11.0.10/32 dev $updev" || true
check "Docker's DOCKER-USER still has the two rules of wanderlan, once each" \
  x site3 "[ \"\$(iptables -S DOCKER-USER | grep -c wanderlan)\" = 2 ]"
x router "ip route del 5.11.0.10/32" || true

begin "Local breakout: UPnP behind a router of its own"

# The uplink has its private address only: the box asks the router in front
# for the ports, the gateway of the uplink (10.100.11.254). Another host in
# that network (10.100.11.66, at the same container) answers the search too,
# and first: it is not asked for anything.
lan=$(x router "ip -o -4 addr show | awk '/ 10\\.100\\.11\\./ {print \$2; exit}'")
x router "ip addr add 10.100.11.66/24 dev $lan
          (timeout 300 wl-igd 5.11.0.11 /tmp/igd.txt 10.100.11.66 10.100.11.254) >/tmp/igd.err 2>&1 &
          sleep 1"
check "UPnP on again" x site3 "wanderlan breakout site3 44 on --upnp on --confirm"
wait_for 30 "site3 finds the router in front of it, which forwards the ports" \
  x site3 "wanderlan upnp | grep -q 'behind the router in front (10.100.11.10 of $updev): it forwards the ports from 5.11.0.11'"
check "c-site3 opens TCP 18092" \
  x c-site3 "upnpc -m trunk0.44 -e test -a 10.44.0.3 8080 18092 TCP 2>&1 | grep -qi 'is redirected'"
wait_for 30 "site3 asks the router in front for it" \
  x router "grep -q '^10.100.11.254 AddPortMapping TCP 18092 10.100.11.10' /tmp/igd.txt"
check "UPnP off" x site3 "wanderlan breakout site3 44 on --upnp off --confirm"
wait_for 30 "the router in front closes TCP 18092" \
  x router "grep -q '^10.100.11.254 DeletePortMapping TCP 18092' /tmp/igd.txt"
said=$(x router "grep -vc '^10.100.11.254 ' /tmp/igd.txt")
check "the other host that answered the search got no connection (${said:-?})" test "$said" = 0
x router "pkill -x wl-igd; ip addr del 10.100.11.66/24 dev $lan" || true

begin "Local breakout: the firewall of the server site decides for it too"

# The gateway of VLAN 44 (c-site2) stands in for a pfSense: its rules come
# before the TTL (prerouting), and a test of TTL 1 they pass ends there
# (time exceeded); it forwards nothing still. TCP 8081 is rejected, 8082
# dropped without a word.
x c-site2 "ip route replace 203.0.113.0/24 via 10.44.0.254 dev trunk0.44
           nft -f - <<'NFT'
table ip pf {
  chain pre {
    type filter hook prerouting priority 0; policy accept;
    tcp dport 8081 reject with tcp reset
    tcp dport 8082 drop
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
  }
}
NFT"
# The internet takes TCP 8080 to 8082 and UDP 8084 and notes what comes
# (UDP at 203.0.113.1: nc answers from the address it is bound to).
# talk <port> <seconds>: c-site3 sends a line, another after <seconds>.
x router "for p in 8080 8081 8082; do (timeout 120 nc -lk \$p >/tmp/got\$p.txt) >/dev/null 2>&1 & done
          (timeout 120 nc -lu 203.0.113.1 8084 >/tmp/got8084.txt) >/dev/null 2>&1 & sleep 1"
talk() { x c-site3 "{ echo one; sleep $2; echo two; } | timeout $(($2 + 4)) nc -N 203.0.113.1 $1" >/dev/null 2>&1 || true; }
got() { x router "grep -q $2 /tmp/got$1.txt"; }
check "the breakout check for VLAN 44 of site3" \
  x site3 "wanderlan breakout site3 44 on --check firewall --confirm"
wait_eq 30 "site3 checks the new connections of VLAN 44" "firewall" \
  jqs site3 '.breakout[0].check.mode'
check "site3 reports them to itself from wlbo44 only" \
  x site3 "nft list table inet wanderlan-fwcheck | grep -q wlbo44"
expect_ping c-site3 203.0.113.1 "a ping the firewall passes still goes out"
talk 8080 1
check "TCP 8080 passes the firewall: the connection stays" got 8080 two
talk 8081 1
check "TCP 8081 is rejected by the firewall: the connection is cut within 1 s" eval '! got 8081 two'
check "a second connection to TCP 8081 is refused at once" \
  x c-site3 "out=\$(timeout 3 nc -zv -w 2 203.0.113.1 8081 2>&1); grep -qi refused <<<\"\$out\""
talk 8082 3
check "TCP 8082 is dropped by the firewall: it runs until the wait is over, then is cut" \
  eval 'got 8082 one && ! got 8082 two'
before=$(jqs site3 '.breakout[0].check.checked')
x c-site3 "for i in 1 2 3 4 5 6 7 8 9 10; do echo u\$i; sleep 0.2; done | timeout 5 nc -u -w 1 203.0.113.1 8084" >/dev/null 2>&1 || true
after=$(jqs site3 '.breakout[0].check | "\(.checked) \(.cut)"')
check "a UDP stream is checked once and passes (checked $before, then $after)" \
  eval 'got 8084 u10 && [ "${after% *}" = $((before + 1)) ] && [ "${after#* }" -ge 2 ]'
# A time exceeded that comes for a test but quotes another sequence number
# is no answer to it: the test waits on, and gets none.
x c-site2 "nft add rule ip pf pre tcp dport 8087 drop"
x router "(timeout 60 nc -lk 8087 >/tmp/got8087.txt) >/dev/null 2>&1 & sleep 1"
mac1=$(x c-site1 "cat /sys/class/net/trunk0.44/address")
x c-site1 "(wl-frame trunk0.44 from=$mac1 to=$dev proto=exceeded src=10.44.0.1 dst=10.44.0.3 qsrc=10.44.0.3 qdst=203.0.113.1 sport=45555 dport=8087 seq=1 count=1500 every=0.003) >/dev/null 2>&1 &"
x c-site3 "{ echo one; sleep 4; echo two; } | timeout 8 nc -N -p 45555 203.0.113.1 8087" >/dev/null 2>&1 || true
check "a time exceeded about another segment is no answer to a test" \
  eval 'got 8087 one && ! got 8087 two'
# IPv6 with an extension header in front of UDP opens no connection (the
# same without one does).
x router "nft 'add rule inet bo in udp dport 8086 counter comment \"headers\"'"
# (The router of the VLAN learned anew: it went with its time.)
x c-site3 "ip -6 neigh flush dev trunk0.44" >/dev/null 2>&1 || true
expect_ping c-site3 2001:db8:ffff::1 "VLAN 44: IPv6 to the internet with the check"
for ext in 1 0; do
  x c-site3 "wl-frame trunk0.44 from=$dev to=$wan src=2001:db8:44::3 dst=2001:db8:ffff::1 proto=udp sport=4008$ext dport=8086 ext=$ext count=3"
  sleep 1
  [ "$ext" = 1 ] && before=$(seen headers)
done
after=$(seen headers)
check "IPv6 with extension headers opens no connection ($before, without them $after)" \
  eval '[ "$before" = 0 ] && [ "$after" -gt 0 ]'
# No answer to a test means nothing while the server is gone (here: nothing
# of it arrives for a while).
check "a verdict holds for 3 s only" x site3 "wanderlan breakout site3 44 on --check-remember 3 --confirm"
wait_eq 30 "site3 keeps verdicts for 3 s" "3" jqs site3 '.breakout[0].check.remember_secs'
twos() { x router "grep -ac two /tmp/got8080.txt"; }
before=$(twos)
x site3 "nft 'table inet outage { chain in { type filter hook input priority -300; ip saddr ${ADDR[site2]} drop; }; }'"
talk 8080 4
x site3 "nft delete table inet outage"
after=$(twos)
check "the tunnel to the server gone for a moment cuts no connection ($before, then $after)" \
  test "$after" = $((before + 1))
# What keeps sending to a blocked destination renews the block with every
# packet: it is tested again meanwhile, and the block goes once the firewall
# lets it out.
x router "nft 'add rule inet bo in udp dport 8085 counter comment \"late\"'"
x c-site2 "nft add rule ip pf pre udp dport 8085 drop"
x c-site3 "(for i in \$(seq 150); do echo late >/dev/udp/203.0.113.1/8085; sleep 0.3; done) >/dev/null 2>&1 &"
# (No answer counts 10 s after the server is back, where no test passes.)
wait_eq 25 "UDP 8085 is dropped by the firewall: it is blocked" "203.0.113.1:8085" \
  jqs site3 '.breakout[0].check.recent[0].destination'
sleep 1
before=$(seen late)
sleep 8
after=$(seen late)
check "it stays blocked while it keeps sending ($before, then $after)" test "$after" = "$before"
x c-site2 "nft flush chain ip pf pre"
later() { [ "$(seen late)" -gt "$after" ]; }
wait_for 10 "the firewall lets it out now: the block goes though it keeps sending" later
# With check_gateway the tests go to the gateway set, also for a device that
# has another one for a destination (c-site1), and that one's answer counts.
x c-site2 "nft add rule ip pf pre tcp dport 8089 reject with tcp reset"
x router "(timeout 60 nc -lk 8089 >/tmp/got8089.txt) >/dev/null 2>&1 & sleep 1"
check "the gateway of the check: 10.44.0.1" \
  x site3 "wanderlan breakout site3 44 on --check-gateway 10.44.0.1 --confirm"
wait_eq 30 "site3 asked for its MAC address through the tunnel" "10.44.0.1 $wan" \
  jqs site3 '.breakout[0].check.gateways[0] | "\(.gateway) \(.mac)"'
x c-site3 "ip route replace 203.0.113.1/32 via 10.44.0.11 dev trunk0.44"
talk 8089 1
check "the gateway set refuses TCP 8089: the connection is cut" eval '! got 8089 two'
wait_eq 10 "by its answer" "203.0.113.1:8089 tcp reset" \
  jqs site3 '.breakout[0].check.recent[0] | "\(.destination) \(.answer)"'
x c-site3 "ip route del 203.0.113.1/32"
check "a gateway nobody has" \
  x site3 "wanderlan breakout site3 44 on --check-gateway 10.44.0.77 --confirm"
wait_for 30 "site3 says that it does not answer" \
  x site3 "wanderlan breakout --json | jq -e '.breakout[0].check | .gateways[0].mac == null and (.paused | contains(\"10.44.0.77 does not answer\"))'"
check "the gateway each device uses again" \
  x site3 "wanderlan breakout site3 44 on --check-gateway none --confirm"
# The rules of someone else written anew take the table away.
x site3 "nft delete table inet wanderlan-fwcheck"
wait_for 45 "the table of the check comes back" x site3 "nft list table inet wanderlan-fwcheck"
check "the breakout check off" x site3 "wanderlan breakout site3 44 on --check off --confirm"
wait_for 30 "site3 checks nothing any more" x site3 "! nft list table inet wanderlan-fwcheck 2>/dev/null"
# (The listener of 8081 still waits for the end of the connection cut.)
x router "pkill -x nc; (timeout 60 nc -lk 8081 >/tmp/got8081.txt) >/dev/null 2>&1 & sleep 1"
talk 8081 1
check "without the check TCP 8081 is not cut" got 8081 two
x router "pkill -x nc" || true
x c-site2 "nft delete table ip pf; ip route del 203.0.113.0/24" || true

begin "Local breakout: exceptions and a second uplink"

check "an exception goes through the tunnel" \
  x site3 "wanderlan breakout site3 44 on --except 203.0.113.0/24 --confirm"
sleep 2
expect_no_ping c-site3 203.0.113.1 "203.0.113.1 goes to the gateway again (which does not route)"
wan2=$(x site3 "ip -o -4 addr show | awk '/ 10\\.100\\.111\\./ {print \$2}'")
check "VLAN 44 leaves through the second uplink $wan2" \
  x site3 "wanderlan breakout site3 44 on --except none --uplink $wan2 --confirm"
wait_eq 30 "site3: IPv4 of VLAN 44 leaves out of $wan2" "$wan2" jqs site3 '.breakout[0].ipv4.dev'
expect_ping c-site3 203.0.113.1 "VLAN 44: IPv4 to the internet through the second uplink"
check "the internet sees the address of the second uplink" eval '[ "$(seen second)" -gt 0 ]'

begin "Port forwards of site3, with and without a breakout"

# TCP 18443 of site3's uplink leads to c-site3 port 8080. With the breakout
# (out of the second uplink $wan2, 10.100.111.10) c-site3 sees the real
# sender; without one the box (192.0.0.8). listen: c-site3 takes one
# connection and notes what came and from where.
listen() {
  x c-site3 "rm -f /tmp/fwd.txt /tmp/who.txt; (timeout 20 nc -lvn 8080 >/tmp/fwd.txt 2>/tmp/who.txt) >/dev/null 2>&1 &"
  sleep 1
}
check "wanderlan forward add site3 44 tcp 18443 10.44.0.3:8080" \
  x site3 "wanderlan forward add site3 44 tcp 18443 10.44.0.3:8080 --name web --confirm"
wait_for 30 "site3 forwards 18443 of $wan2 to c-site3" \
  x site3 "nft list chain inet wanderlan-breakout forward_nat | grep -q 'iifname \"$wan2\" .*tcp dport 18443 .* dnat ip to 10.44.0.3:8080'"
wait_for 30 "site2 took the forward of site3 over by sync" \
  x site2 "grep -q 'name = \"web\", vlan = 44' /etc/wanderlan/network.toml"
listen
x router "echo outside | timeout 5 nc -N -s 203.0.113.1 10.100.111.10 18443" >/dev/null 2>&1 || true
check "with the breakout c-site3 sees the real sender" \
  x c-site3 "grep -q outside /tmp/fwd.txt && grep -q 203.0.113.1 /tmp/who.txt"
reload_changes_nothing site3 "site3: reloading the configuration with a breakout and a port forward changes nothing"
# NAT reflection: c-site3 reaches it by a public address of site3.
x site3 "ip addr add 5.11.0.10/32 dev $updev"
listen
x c-site3 "echo reflected | timeout 5 nc -N 5.11.0.10 18443" >/dev/null 2>&1 || true
check "NAT reflection: by the public address of site3 too (from the box)" \
  x c-site3 "grep -q reflected /tmp/fwd.txt && grep -q 192.0.0.8 /tmp/who.txt"
x site3 "ip addr del 5.11.0.10/32 dev $updev" || true
# Without the breakout: the router of VLAN 44 stays for the forward, which
# comes in at the default route now.
check "the breakout goes, the forward stays" x site3 "wanderlan breakout site3 44 off --confirm"
wait_for 30 "site3 forwards 18443 of $updev, and sends VLAN 44 nothing else" \
  x site3 "nft list chain inet wanderlan-breakout forward_nat | grep -q 'iifname \"$updev\" .*tcp dport 18443' && nft list chain inet wanderlan-breakout forward | grep -q 'iifname \"wlbo44\" drop'"
expect_no_ping c-site3 203.0.113.1 "without the breakout the internet is not reached by VLAN 44"
listen
x router "echo inside | timeout 5 nc -N -s 203.0.113.1 10.100.11.10 18443" >/dev/null 2>&1 || true
check "without a breakout the forward works, c-site3 sees the box" \
  x c-site3 "grep -q inside /tmp/fwd.txt && grep -q 192.0.0.8 /tmp/who.txt"
check "wanderlan forward remove site3 web" x site3 "wanderlan forward remove site3 web --confirm"
wait_for 30 "site3: the router of VLAN 44 is gone with it" \
  x site3 "[ -z \"\$(ip -o link show | grep -E ' wlb[op]44')\" ]"

begin "Local breakout: off again, nothing left"

check "wanderlan breakout site3 44 off" x site3 "wanderlan breakout site3 44 off --confirm"
wait_for 30 "site3: no breakout interfaces" \
  x site3 "[ -z \"\$(ip -o link show | grep -E ' wlb[op][0-9]')\" ]"
check "site3: no breakout tables, rules or routes" \
  x site3 "! nft list table inet wanderlan-breakout 2>/dev/null && ! nft list table bridge wanderlan-breakout 2>/dev/null && ! ip rule show | grep -q 'proto 87' && ! ip -6 rule show | grep -q 'proto 87'"
check "site3: no program does anything of a breakout any more" \
  x site3 "! for d in trunk0 \$(tun site2); do wl-hooks \$d ingress; wl-hooks \$d egress; done 2>/dev/null | grep -Eq ' (bo=|gw6=|bodrop)'"
expect_no_ping c-site3 203.0.113.1 "VLAN 44 goes through the tunnel again"
check "site3: nothing of wanderlan left in Docker's DOCKER-USER" \
  x site3 "! iptables -S DOCKER-USER | grep -q wanderlan && ! ip6tables -S DOCKER-USER | grep -q wanderlan"
x site3 "nft delete table ip filter; nft delete table ip6 filter" || true
x router "nft delete table inet bo" || true
client_vlan_del c-site2 44
client_vlan_del c-site3 44
client_vlan_del c-site1 44
