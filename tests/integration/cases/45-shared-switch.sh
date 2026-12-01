# shellcheck shell=bash
# The switch check, after case 40 (site5 maps local 130 to VLAN 30 and
# untagged to VLAN 20). A "switch" joins VLAN 30 of the trunk networks of
# site2 and site5, like one switch network both trunks hang in: site5 notes
# it (no warning: harmless as such). DHCP requests from VLAN 130 that go
# unanswered (VLAN 30 has no DHCP server here) make them ask for broadcast
# replies; if those stay unanswered too, site5 warns. Without the switch
# all of it goes again.

begin "Switch check: both sites in one switch network"

PROJECT_NAME="${PROJECT:-wanderlan-it}"
SWITCH="$PROJECT_NAME-switch"
# Labelled as part of the project: `compose down --remove-orphans` removes
# it should this case not get to the end.
docker rm -f "$SWITCH" >/dev/null 2>&1
docker run -d --rm --name "$SWITCH" --cap-add NET_ADMIN \
  --label "com.docker.compose.project=$PROJECT_NAME" \
  --label com.docker.compose.service=switch --label com.docker.compose.oneoff=False \
  --sysctl net.ipv6.conf.all.disable_ipv6=1 --network "${PROJECT_NAME}_tr-site2" \
  --entrypoint sleep "${TESTNODE_IMAGE:-wanderlan-testnode}" infinity >/dev/null
docker network connect "${PROJECT_NAME}_tr-site5" "$SWITCH"
# Only VLAN 30 passes, tagged (no loop: site5 drops VLAN 30 as it is).
docker exec "$SWITCH" bash -c '
  set -e
  port() { ip -o -4 addr show | awk -v p="$1" "index(\$4, p) == 1 { print \$2; exit }"; }
  a=$(port 10.200.2.); b=$(port 10.200.13.)
  ip addr flush dev "$a"; ip addr flush dev "$b"
  ip link add sw0 type bridge vlan_filtering 1 vlan_default_pvid 0
  for p in "$a" "$b"; do ip link set "$p" master sw0; bridge vlan add dev "$p" vid 30; done
  ip link set sw0 up'

# "<trunk> <vid> <local> <broadcast> <lost>" of every trunk site5 finds shared.
shared_switch_is() {
  [ "$(jqs site5 '[.shared_switch[] | "\(.trunk) \(.vid) \(.local) \(.broadcast) \(.lost | join(","))"] | join(";")')" = "$1" ]
}
no_warning() { ! x site5 "wanderlan status | grep -q WARNING"; }
# The requests from trunk0 in VLAN 30 ask for broadcast replies as they
# leave through the tunnel to site2 (its BPF program).
dhcp_rule() { x site5 "tc filter show dev \$(tun site2) egress | grep -q ' dhcp=trunk0.30'"; }
# On site5 no program asks for broadcast replies, nor a rule in nftables.
NO_DHCP_RULE="! for d in \$(ls /sys/class/net); do tc filter show dev \$d ingress; tc filter show dev \$d egress; done 2>/dev/null | grep -q ' dhcp=' &&
  ! nft list chain bridge wanderlan forward 2>/dev/null | grep -q 'udp dport 67'"
# bootp_request <xid byte>: a DHCP request of client 02:00:00:00:13:30 from
# VLAN 130 at site5, to the broadcast address as a client without an
# address sends it (from an address of its own: the switch learns no
# address of c-site5 in two places). From a file: nc sends what it reads at
# once as one packet.
bootp_request() {
  x c-site5 "{ printf '\x01\x01\x06\x00\x12\x34\x56\x$1'; head -c 20 /dev/zero; printf '\x02\x00\x00\x00\x13\x30';
              head -c 202 /dev/zero; printf '\x63\x82\x53\x63\xff'; head -c 59 /dev/zero; } > /tmp/bootp
             nc -u -b -w1 -p 68 -s 10.99.0.2 255.255.255.255 67 < /tmp/bootp" >/dev/null 2>&1
}

wait_for 60 "site5 finds trunk0 in one switch network with a peer for VLAN 30 (130 there), not for 20" \
  shared_switch_is "trunk0 30 130 false "
check "site5 notes it in its status, no warning" \
  x site5 "wanderlan status | grep -q 'Note: Trunk trunk0 is in one switch network with a peer: VLAN 30 (130 here) also arrives unmapped' && ! wanderlan status | grep -q WARNING"
check "site5 leaves DHCP alone" x site5 "$NO_DHCP_RULE"

x c-site5 "ip link add link trunk0.130 name dh0 type macvlan mode bridge; ip addr add 10.99.0.2/24 dev dh0; ip link set dh0 up"
for xid in 01 02 03; do bootp_request "$xid"; done
wait_for 30 "three unanswered DHCP requests from VLAN 130: they ask for broadcast replies" dhcp_rule
check "still no warning (the broadcast replies may arrive)" no_warning
check "the status says so" shared_switch_is "trunk0 30 130 true "

# The watch learns after the reconcile that they ask for broadcast
# replies: then three more.
sleep 6
x site2 "rm -f /tmp/dhcp.txt; (timeout 30 tcpdump -nvvli trunk0 -c 1 'vlan 30 and udp dst port 67' > /tmp/dhcp.txt 2>/dev/null) & sleep 1"
for xid in 04 05 06; do bootp_request "$xid"; done
wait_for 30 "unanswered as broadcasts too: site5 warns" \
  x site5 "wanderlan status | grep -q 'WARNING: DHCP replies for VLAN 130 (VLAN 30 of the network) at trunk trunk0 get lost, also as broadcasts (requests of 02:00:00:00:13:30 unanswered)'"
check "the status names the client" shared_switch_is "trunk0 30 130 true 02:00:00:00:13:30"
check "site2 got the requests with the broadcast flag (and without a UDP checksum)" \
  x site2 "grep -q 'Flags \[Broadcast\]' /tmp/dhcp.txt && grep -q 'no cksum' /tmp/dhcp.txt"
x c-site5 "ip link del dh0 2>/dev/null; rm -f /tmp/bootp"

docker rm -f "$SWITCH" >/dev/null 2>&1
wait_for 150 "without the switch, site5 is alone again (three checks without the marker)" \
  shared_switch_is ""
check "no warning, and DHCP goes as it is" \
  x site5 "! wanderlan status | grep -q WARNING && $NO_DHCP_RULE"
