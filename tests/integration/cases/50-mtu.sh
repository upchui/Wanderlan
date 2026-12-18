# shellcheck shell=bash
# Path MTU measurement, MSS clamping and fragmentation of the tunnel packets.
# The underlay of site5 has MTU 1400 (see compose.yml).

begin "MTU: measured path MTU, MSS clamping and a large TCP transfer"

wait_for 90 "site5 measured a path MTU of 1400 to site2" \
  x site5 "grep -q 'Path MTU to \"site2\" is 1400 bytes (TCP MSS 1306)' /var/log/wanderland.log"
wait_for 90 "site2 measured a path MTU of 1400 to site5" \
  x site2 "grep -q 'Path MTU to \"site5\" is 1400 bytes' /var/log/wanderland.log"
wait_for 90 "site1 measured a path MTU of 1400 to site5 (direct tunnel)" \
  x site1 "grep -q 'Path MTU to \"site5\" is 1400 bytes' /var/log/wanderland.log"
wait_for 90 "site1 measured the full 1500-byte underlay MTU to site2" \
  x site1 "grep -q 'Path MTU to \"site2\" is 1500 bytes (TCP MSS 1406)' /var/log/wanderland.log"
wait_for 30 "site5 clamps the MSS to 1306 (IPv6: 1286) on the tunnel to site2" \
  x site5 "wl-hooks \$(tun site2) egress | grep -q '^wl e[0-9a-f]* mss=1306/1286'"
check "site2 clamps SYNs from site5 to 1306 (IPv6: 1286) as well" \
  x site2 "wl-hooks \$(tun site5) ingress | grep -q '^wl i[0-9a-f]* mss=1306/1286'"
check "no MSS rule in nftables" \
  x site5 "! nft list ruleset | grep -q maxseg"

# Large TCP transfer between the untagged client at site5 (VLAN 20) and site1's client.
x c-site5 "head -c 100M /dev/urandom > /tmp/data && sha256sum < /tmp/data | cut -d' ' -f1 > /tmp/data.sha"
x c-site1 "rm -f /tmp/recv; (timeout 120 nc -l 5001 > /tmp/recv) >/dev/null 2>&1 &
          (timeout 60 tcpdump -nli trunk0.20 -c 1 'tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0 and port 5001' > /tmp/syn.txt 2>/dev/null) &
          sleep 1"
if x c-site5 "timeout 120 nc -N 10.20.0.1 5001 < /tmp/data"; then
  pass "100 MB TCP transfer from site5 to site1 completed"
else
  fail "100 MB TCP transfer from site5 to site1 failed"
fi
sleep 1
sent=$(x c-site5 "cat /tmp/data.sha")
got=$(x c-site1 "sha256sum < /tmp/recv | cut -d' ' -f1")
if [ -n "$sent" ] && [ "$sent" = "$got" ]; then
  pass "the transferred data is intact (sha256 $got)"
else
  fail "the transferred data differs (sent $sent, received $got)"
fi
check "the SYN arrives at site1 with MSS 1306" x c-site1 "grep -q 'mss 1306' /tmp/syn.txt"

# IPv6 is clamped 20 bytes lower (its header is 20 bytes longer): between
# site1 and site2 (path MTU 1500) to 1386, the SYN and its SYN-ACK.
x c-site1 "ip -6 addr add fd20::1/64 dev trunk0.20 nodad 2>/dev/null || true"
x c-site2 "ip -6 addr add fd20::2/64 dev trunk0.20 nodad 2>/dev/null || true"
x c-site2 "(timeout 20 nc -6 -l 5003 >/dev/null) >/dev/null 2>&1 &
          (timeout 20 tcpdump -nli trunk0.20 'ip6 and tcp port 5003' > /tmp/syn6.txt 2>/dev/null) &
          sleep 1"
x c-site1 "(timeout 20 tcpdump -nli trunk0.20 'ip6 and tcp port 5003' > /tmp/syn6.txt 2>/dev/null) & sleep 1"
x c-site1 "echo hi | timeout 10 nc -6 -N fd20::2 5003" >/dev/null 2>&1 || true
sleep 1
check "an IPv6 SYN arrives at site2 with MSS 1386" \
  x c-site2 "grep 'Flags \[S\],' /tmp/syn6.txt | grep -q 'mss 1386'"
check "its SYN-ACK arrives at site1 with MSS 1386" \
  x c-site1 "grep 'Flags \[S\.\],' /tmp/syn6.txt | grep -q 'mss 1386'"
x c-site1 "ip -6 addr del fd20::1/64 dev trunk0.20 2>/dev/null || true"
x c-site2 "ip -6 addr del fd20::2/64 dev trunk0.20 2>/dev/null || true"

begin "Fragmentation: inner packets larger than the path still arrive"

expect_ping c-site1 "-M do -s 1472 10.20.0.2" "1500-byte packet with DF set crosses the tunnel"
frag_before=$(x site1 "nstat -az IpFragCreates | awk '/IpFragCreates/ {print \$2}'")
reasm_before=$(x site2 "nstat -az IpReasmOKs | awk '/IpReasmOKs/ {print \$2}'")
x c-site2 "rm -f /tmp/udp; (timeout 10 nc -u -l 5002 > /tmp/udp) >/dev/null 2>&1 & sleep 1"
x c-site1 "head -c 4000 /dev/zero | tr '\\0' 'x' | timeout 3 nc -u -w 1 10.20.0.2 5002" || true
sleep 1
size=$(x c-site2 "wc -c < /tmp/udp")
if [ "$size" = 4000 ]; then
  pass "a 4000-byte UDP datagram arrives complete"
else
  fail "the 4000-byte UDP datagram arrived with $size bytes"
fi
frag_after=$(x site1 "nstat -az IpFragCreates | awk '/IpFragCreates/ {print \$2}'")
reasm_after=$(x site2 "nstat -az IpReasmOKs | awk '/IpReasmOKs/ {print \$2}'")
if [ "${frag_after:-0}" -gt "${frag_before:-0}" ] && [ "${reasm_after:-0}" -gt "${reasm_before:-0}" ]; then
  pass "the tunnel packets were fragmented by site1 and reassembled by site2 ($((frag_after - frag_before)) fragments)"
else
  fail "no fragmentation of the tunnel packets seen (FragCreates $frag_before -> $frag_after, ReasmOKs $reasm_before -> $reasm_after)"
fi

begin "Splitting: where fragments are lost, the box splits the IPv4 packets itself"

# The router drops every fragment but the first of what site1 sends to
# site2, as some NATs, firewalls and providers do (before its own
# reassembly, priority -400).
x router "nft add table ip wlfrag && nft add chain ip wlfrag pre '{ type filter hook prerouting priority -450; }' && nft add rule ip wlfrag pre ip saddr ${ADDR[site1]} ip daddr ${ADDR[site2]} ip frag-off and 0x1fff != 0 drop"
wait_for 60 "site1 finds the fragments to site2 lost (a full frame without DF)" \
  x site1 "grep -q 'Fragmented packets to \"site2\" are lost on the way' /var/log/wanderland.log"
wait_for 30 "site1 splits IPv4 packets larger than 1446 bytes on its tunnel to site2 (BPF, the program that clamps the MSS)" \
  x site1 "wl-hooks \$(tun site2) egress | grep -qE '^wl e[0-9a-f]{8} mss=1406/1386 (pace )?(hash )?frag=1446( |$)'"
check "site1 says so in its status" \
  x site1 "wanderlan status | grep -q 'IPv4 packets larger than 1446 bytes are split by this box'"
reasm_host=$(x c-site2 "nstat -az IpReasmOKs | awk '/IpReasmOKs/ {print \$2}'")
expect_ping c-site1 "-M do -s 1472 10.20.0.2" "a 1500-byte packet with DF set arrives, split by site1"
x c-site2 "rm -f /tmp/udp; (timeout 10 nc -u -l 5002 > /tmp/udp) >/dev/null 2>&1 & sleep 1"
x c-site1 "head -c 4000 /dev/zero | tr '\\0' 'y' | timeout 3 nc -u -w 1 10.20.0.2 5002" || true
sleep 1
size=$(x c-site2 "wc -c < /tmp/udp")
check "a 4000-byte UDP datagram arrives complete ($size bytes)" test "$size" = 4000
reasm_host_after=$(x c-site2 "nstat -az IpReasmOKs | awk '/IpReasmOKs/ {print \$2}'")
check "the destination put the parts together ($reasm_host -> $reasm_host_after)" \
  test "${reasm_host_after:-0}" -gt "${reasm_host:-0}"

# IPv6 may only be split by its sender: site1 tells it the size (ICMPv6
# Packet Too Big), the sender sends smaller.
x c-site1 "ip -6 addr add fd20::1/64 dev trunk0.20 nodad 2>/dev/null || true"
x c-site2 "ip -6 addr add fd20::2/64 dev trunk0.20 nodad 2>/dev/null || true"
expect_ping c-site1 "-6 -s 1452 fd20::2" "a 1500-byte IPv6 packet arrives after a Packet Too Big"
check "c-site1 learned the size from site1 (path MTU 1446 to fd20::2)" \
  x c-site1 "ip -6 route get fd20::2 | grep -q 'mtu 1446'"

# UDP from a socket of a device (a container here, as a VM or container on
# the box itself): its kernel leaves the checksum to its veth, so the frame
# comes to the tunnel with it still to be computed (CHECKSUM_PARTIAL). Such
# a frame goes through the detour of the daemon first (wlsum, wlsumb) and
# is split as it comes back. Fragments lost both ways now.
x router "nft add rule ip wlfrag pre ip saddr ${ADDR[site2]} ip daddr ${ADDR[site1]} ip frag-off and 0x1fff != 0 drop"
xq site2 "wanderlan probe"
wait_for 90 "site2 finds the fragments to site1 lost too" \
  x site2 "grep -q 'Fragmented packets to \"site1\" are lost on the way' /var/log/wanderland.log"
for s in site1 site2; do
  check "$s: the veth pair of the detour is there" \
    x "$s" "ip -o link show wlsum | grep -q 'wlsum@wlsumb' && ip -o link show wlsumb | grep -q 'wlsumb@wlsum'"
  check "$s: wlsum computes the checksums itself (tx-checksumming off), wlsumb does no GRO" \
    x "$s" "ethtool -k wlsum | grep -q '^tx-checksumming: off' && ethtool -k wlsumb | grep -q '^generic-receive-offload: off'"
done
wait_for 30 "site1 sends the frames it cannot split as they are through the detour" \
  x site1 "wl-hooks \$(tun site2) egress | grep -qE ' frag=1446 detour( |$)'"
wait_for 30 "site2 too, to site1" \
  x site2 "wl-hooks \$(tun site1) egress | grep -qE ' frag=1446 detour( |$)'"
# udp50 <client> <server address> <bytes> [-R]: 2 s of iperf3 -u at 2
# Mbit/s in datagrams of <bytes> from c-<client>'s socket (-R: to it):
# true where less than 1 % is lost.
udp50() {
  local server=c-site2
  [ "$1" = site2 ] && server=c-site1
  x "$server" "(timeout 30 iperf3 -s -1 -p 5250 >/dev/null 2>&1 &); sleep 1"
  x "c-$1" "timeout 30 iperf3 -u -c $2 -p 5250 -t 2 -b 2M -l $3 ${4:-} -J" |
    jq '(.end.sum.lost_percent // 100) < 1'
}
# (1418 bytes of UDP make a packet of 1446, the limit; 1472 a full frame;
# 4000 bytes leave the sender in fragments, whose checksum it computed.)
for size in 1300 1380 1400 1418 1419 1472 4000; do
  check "UDP in datagrams of $size bytes from c-site1's socket to c-site2, less than 1 % lost" \
    test "$(udp50 site1 10.20.0.2 "$size")" = true
  check "UDP in datagrams of $size bytes from c-site2's socket to c-site1, less than 1 % lost" \
    test "$(udp50 site1 10.20.0.2 "$size" -R)" = true
done
for s in site1 site2; do
  n=$(jqs "$s" ".peers[] | select(.name == \"$([ "$s" = site1 ] && echo site2 || echo site1)\") | .detoured // 0")
  check "$s counts the frames it sent through the detour ($n)" test "${n:-0}" -gt 0
done
check "site1: wanderlan status says so at the tunnel" \
  x site1 "wanderlan status | grep -qE '  frames split [1-9][0-9]*, Packet Too Big sent [0-9]+, through the detour [1-9]'"
# IPv6: a UDP datagram of a socket too large for the path gets its Packet
# Too Big (to an address whose path MTU c-site1 has not learned yet).
x c-site2 "ip -6 addr add fd20::3/64 dev trunk0.20 nodad 2>/dev/null || true"
wait_for 20 "c-site1 reaches fd20::3" x c-site1 "ping -6 -c 1 -W 1 fd20::3"
check "c-site1 knows no path MTU to fd20::3 yet" \
  x c-site1 "! ip -6 route get fd20::3 | grep -q ' mtu '"
x c-site1 "head -c 1452 /dev/zero | timeout 3 nc -6 -u -w 1 fd20::3 5004" || true
wait_for 10 "c-site1 learned the size from site1 after a UDP datagram of 1500 bytes from its socket (path MTU 1446 to fd20::3)" \
  x c-site1 "ip -6 route get fd20::3 | grep -q 'mtu 1446'"
x c-site1 "ip -6 addr del fd20::1/64 dev trunk0.20 2>/dev/null || true"
x c-site2 "ip -6 addr del fd20::2/64 dev trunk0.20 2>/dev/null || true"
x c-site2 "ip -6 addr del fd20::3/64 dev trunk0.20 2>/dev/null || true"
# Its program counted both (the status, read first: see lib.sh).
split=$(jqs site1 '.peers[] | select(.name == "site2") | .split_frames // 0')
ptb=$(jqs site1 '.peers[] | select(.name == "site2") | .ptb_sent // 0')
check "site1's status counts the frames it split ($split) and the Packet Too Big it sent ($ptb)" \
  test "${split:-0}" -gt 0 -a "${ptb:-0}" -gt 0
check "wanderlan status says so at the tunnel" \
  x site1 "wanderlan status | grep -q '  frames split [1-9][0-9]*, Packet Too Big sent [1-9]'"

# The path heals: the probes find it, the tunnel packets are fragmented
# outside again.
x router "nft delete table ip wlfrag"
wait_for 60 "site1 finds the fragments to site2 arriving again" \
  x site1 "grep -q 'Fragmented packets to \"site2\" arrive again' /var/log/wanderland.log"
wait_for 30 "site1 no longer splits them (its program only clamps the MSS)" \
  x site1 "! wl-hooks \$(tun site2) egress | grep -q 'frag=' && ! tc filter show dev \$(tun site2) egress | grep -q 'wl-frag' && wl-hooks \$(tun site2) egress | grep -q ' mss=1406/1386'"
xq site2 "wanderlan probe"
wait_for 90 "site2 finds the fragments to site1 arriving again" \
  x site2 "grep -q 'Fragmented packets to \"site1\" arrive again' /var/log/wanderland.log"
wait_for 30 "site2 no longer splits them" \
  x site2 "! wl-hooks \$(tun site1) egress | grep -q 'frag='"
