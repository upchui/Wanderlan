# shellcheck shell=bash
# An address of the box itself in a VLAN with a strict breakout check: site3
# breaks out VLAN 44 with check_mode strict and has 10.44.0.30 there. The
# check is about the devices behind the box: they are held, let out and
# refused as without the address, and reach the box in the VLAN also while
# the breakout is closed. What the box opens itself is never held or
# tested: it leaves by the uplink, and with default_route it goes through
# the tunnel to the gateway of the VLAN, whose firewall sees the packets
# themselves; while no tunnel is up it leaves by the uplink again. (After
# 95-breakout.sh, with the same number: site3 is a client of site2 since.)

begin "Strict breakout check and an address of the box: without the address"

takes_boxes site3
client_vlan c-site2 44 10.44.0.1/24
client_vlan c-site3 44 10.44.0.3/24
x c-site3 "ip route replace default via 10.44.0.1 dev trunk0.44"
# The gateway of VLAN 44 as in 95-strict.sh: its rules come before the TTL,
# and it forwards nothing. 203.0.113.9 is there twice, for what the box
# opens itself: at c-site2 (behind the gateway) and at the router (the way
# of the uplink); each says who it is.
x c-site2 "ip route replace 203.0.113.0/24 via 10.44.0.254 dev trunk0.44
           nft -f - <<'NFT'
table ip pf {
  chain pre {
    type filter hook prerouting priority 0; policy accept;
    tcp dport { 8081, 8181, 8281, 8381, 8481 } reject with tcp reset
    udp dport { 8083, 8183, 8283, 8383 } reject with icmp type admin-prohibited
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
  }
}
NFT"
x router "nft -f - <<'NFT'
table inet sb {
  chain in {
    type filter hook input priority 0; policy accept;
    ip daddr 203.0.113.1 tcp dport { 8081, 8181, 8281, 8381, 8481 } counter comment \"forbidden\"
    ip daddr 203.0.113.1 udp dport { 8083, 8183, 8283, 8383 } counter comment \"forbidden\"
    ip daddr 203.0.113.1 ip saddr 10.44.0.0/24 counter comment \"unmasked\"
  }
}
NFT
for p in 8080 8081 8180 8181 8280 8281 8380 8381 8480 8481 8580; do (timeout 900 nc -lk \$p >/dev/null) >/dev/null 2>&1 & done"
for side in "router uplink" "c-site2 vlan"; do
  x "${side% *}" "ip addr replace 203.0.113.9/32 dev lo
    setsid bash -c 'while :; do echo ${side#* } | nc -nvN -l 203.0.113.9 5049 2>>/tmp/sb-who.txt; done' >/dev/null 2>&1 </dev/null &
    echo \$! >/run/sb-who.pid"
done
sleep 1
sb_seen() { # sb_seen <comment>: packets the internet got of it
  x router "nft -j list chain inet sb in" |
    jq "[.nftables[].rule? | select(.comment == \"$1\") | .expr[] | .counter? | select(.) | .packets] | add // 0"
}
sb_no_leak() { # sb_no_leak <when>
  local n
  n="$(sb_seen forbidden) $(sb_seen unmasked)"
  check "nothing forbidden and nothing unmasked reached the internet $1 (${n:-?})" test "$n" = "0 0"
}
# sb_tcp <box> <address> <port>: 0 open, 1 refused, 124 no answer; and ms.
sb_tcp() {
  x "$1" "s=\$(date +%s%N); timeout 5 bash -c 'exec 3<>/dev/tcp/$2/$3' 2>/dev/null; r=\$?
          echo \"\$r \$(((\$(date +%s%N) - s) / 1000000))\""
}
sb_opens() { local r; r=$(sb_tcp c-site3 203.0.113.1 "$1"); [ "${r% *}" = 0 ]; }
sb_refused() { local r; r=$(sb_tcp c-site3 203.0.113.1 "$1"); [ "${r% *}" = 1 ] && [ "${r#* }" -lt 900 ]; }
# sb_udp <port>: what a datagram of c-site3 to it brings back: the error its
# socket has a second later (113: the ICMP message "prohibited" came), or 0.
sb_udp() {
  x c-site3 "perl -MIO::Socket::INET -e '\$s = IO::Socket::INET->new(Proto => \"udp\", PeerAddr => \"203.0.113.1\", PeerPort => $1); \$s->send(\"x\"); select undef, undef, undef, 1; print unpack(\"i\", getsockopt(\$s, SOL_SOCKET, SO_ERROR))'"
}
# sb_who: whom a new connection of site3 itself to 203.0.113.9 reaches.
sb_who() {
  x site3 'for i in 1 2 3; do
      w=$(nc -w 2 203.0.113.9 5049 </dev/null 2>/dev/null) && [ -n "$w" ] && break
      sleep 0.3
    done; echo "${w:-nobody}"'
}
sb_ck() { jqs site3 ".breakout[0].check | $1"; }
sb_is() { [ "$(sb_ck 'if .closed then "closed" else "open" end')" = "$1" ]; }
sb_box() { jqs site3 ".box_interfaces[] | select(.vid == 44) | $1"; }
sb_said() { x site3 "grep -c 'Another program changed the firewall' /var/log/wanderland.log || true"; }
# devices <when> <port that passes> <TCP refused> <UDP refused>: the devices
# meet the check as always; each port is new, so each waits for its verdict.
sb_devices() {
  local r
  wait_for 15 "$1: TCP $2 passes the firewall, the connection of the device opens" sb_opens "$2"
  check "$1: TCP $3 is refused at once by a reset" sb_refused "$3"
  r=$(sb_udp "$4")
  check "$1: so is UDP $4, by an ICMP message (113: $r)" test "$r" = 113
  sb_no_leak "($1)"
}

check "VLAN 44 breaks out at site3 with the strict check" \
  x site3 "wanderlan breakout site3 44 on --check firewall --check-mode strict --check-gateway 10.44.0.1 --confirm"
wait_eq 30 "site3 runs it strict, and it is open" "strict open" \
  jqs site3 '.breakout[0].check | "\(.check_mode) \(if .closed then "closed" else "open" end)"'
sb_devices "without the address" 8080 8081 8083

begin "Strict breakout check and an address of the box: the box is a device of its own"

said=$(sb_said)
check "site3 gets an address in VLAN 44" \
  x site3 "wanderlan interface add 44 --ipv4 10.44.0.30/24 --gateway 10.44.0.1 --confirm"
wait_eq 30 "it has it" "ok 10.44.0.30/24" sb_box '"\(.state) \(.addresses[0].address)"'
expect_ping c-site3 10.44.0.30 "a device behind site3 reaches it there"
expect_ping c-site2 10.44.0.30 "one at site2 reaches it through the tunnel"
sb_devices "with the address" 8180 8181 8183
tested=$(sb_ck '"\(.checked) \(.held.total)"')
check "site3 itself goes out by its uplink" test "$(sb_who)" = uplink
r=$(sb_tcp site3 203.0.113.9 8081)
check "also to TCP 8081, which the firewall forbids the devices: the check is not about the box ($r)" \
  test "${r% *}" = 0
check "for neither anything was tested or held ($tested)" \
  test "$(sb_ck '"\(.checked) \(.held.total)"')" = "$tested"

begin "Strict breakout check and an address of the box: its default route in the VLAN"

check "the default route of site3 through the VLAN" \
  x site3 "wanderlan interface set 44 --default-route on --confirm"
wait_eq 20 "site3 itself goes to the gateway of the VLAN" vlan sb_who
check "with its address there" \
  x c-site2 "grep 'received on' /tmp/sb-who.txt | tail -n 1 | grep -qF ' 10.44.0.30 '"
tested=$(sb_ck '"\(.checked) \(.held.total)"')
check "and the firewall refuses it TCP 8081 itself" \
  eval 'r=$(sb_tcp site3 203.0.113.9 8081); [ "${r% *}" = 1 ]'
check "with no test for it ($tested)" test "$(sb_ck '"\(.checked) \(.held.total)"')" = "$tested"
sb_devices "with the default route" 8280 8281 8283

begin "Strict breakout check and an address of the box: the server away"

x site3 "nft 'table inet outage { chain in { type filter hook input priority -300; ip saddr ${ADDR[site2]} drop; }; }'"
wait_for 45 "the server away: the breakout is closed" sb_is closed
check "a device opens nothing new" sb_refused 8380
r=$(sb_tcp c-site3 203.0.113.1 8381)
check "and is told so at once ($r)" eval '[ "${r% *}" = 1 ] && [ "${r#* }" -lt 500 ]'
check "UDP too" test "$(sb_udp 8383)" = 113
expect_ping c-site3 10.44.0.30 "it still reaches site3 at its address in the VLAN"
wait_eq 60 "no tunnel is up: the status says that the default route is not in use" false \
  sb_box .default_route_active
wait_eq 10 "what site3 itself opens leaves by its uplink meanwhile, as it did before" uplink sb_who
sb_no_leak "while the server was away"
x site3 "nft delete table inet outage"
wait_for 20 "the server is back: open again" sb_is open
wait_eq 60 "and site3 itself goes to the gateway of the VLAN again" vlan sb_who
wait_for 15 "a device opens new targets" sb_opens 8480

begin "Strict breakout check and an address of the box: the rules gone, a restart"

check "wanderlan forgets the verdicts of VLAN 44" x site3 "wanderlan breakout --forget 44"
check "none of the changes of the strict table was taken for another program" \
  test "$(sb_said)" = "$said"
x site3 "nft flush ruleset"
wait_for 45 "nft flush ruleset: the tables of both come back, TCP 8480 passes" \
  eval 'x site3 "nft list table inet wanderlan-strict && nft list table inet wanderlan-breakout && nft list table netdev wanderlan-box" && sb_opens 8480'
sb_no_leak "after nft flush ruleset"
x site3 "wl-daemon restart"
wait_eq 60 "after a restart site3 has its address" ok sb_box .state
wait_for 30 "and the breakout is strict and open" \
  eval '[ "$(sb_ck .check_mode)" = strict ] && sb_is open'
wait_eq 60 "site3 itself goes to the gateway of the VLAN" vlan sb_who
wait_for 15 "TCP 8580 passes the firewall" sb_opens 8580
check "TCP 8481 is refused" sb_refused 8481

# What goes to a public address breaks out, but not what goes to the box.
check "site3 gets a public address in the VLAN" \
  x site3 "wanderlan interface set 44 --default-route off --gateway auto --ipv4 198.51.100.30/24 --confirm"
wait_eq 30 "it has it" "ok 198.51.100.30/24" sb_box '"\(.state) \(.addresses[0].address)"'
x c-site3 "ip addr add 198.51.100.3/24 dev trunk0.44"
tested=$(sb_ck .checked)
expect_ping c-site3 198.51.100.30 "a device reaches site3 at its public address"
check "without a test: it does not leave ($tested)" test "$(sb_ck .checked)" = "$tested"
x c-site3 "ip addr del 198.51.100.3/24 dev trunk0.44"

check "the address goes" x site3 "wanderlan interface remove 44 --confirm"
wait_for 10 "nothing of it is left, the breakout is" \
  x site3 "! ip link show wlh44 2>/dev/null && ! nft list tables | grep -q wanderlan-box && nft list table inet wanderlan-strict >/dev/null"
check "the breakout goes on" sb_opens 8080
sb_no_leak "in the whole case"
check "VLAN 44 breaks out no more" x site3 "wanderlan breakout site3 44 off --confirm"
wait_for 30 "nothing of strict mode is left" \
  x site3 "! nft list table inet wanderlan-strict 2>/dev/null && ! nft list table inet wanderlan-breakout 2>/dev/null && ! ip rule show | grep -qE 'proto (87|89)'"
for s in router c-site2; do
  x "$s" "kill -- -\$(cat /run/sb-who.pid); ip addr del 203.0.113.9/32 dev lo; rm -f /run/sb-who.pid /tmp/sb-who.txt" || true
done
x router "nft delete table inet sb; pkill -x nc" || true
x c-site2 "nft delete table ip pf; ip route del 203.0.113.0/24" || true
for c in c-site2 c-site3; do client_vlan_del "$c" 44; done
xp site3 "mount -o remount,ro /proc/sys"
