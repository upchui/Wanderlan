# shellcheck shell=bash
# Encrypted tunnels: natc1 and natc2, behind one NAT, join site3 with the
# default invitation. Their tunnels go through WireGuard (UDP 51823); site3
# has no address for them and answers where their packets come from. The
# NAT sees no VXLAN of theirs and the control port no plaintext; the plain
# tunnel site3 – site1 runs beside them; switched off, a tunnel runs plain
# through NAT again. Plain VXLAN from outside to the inner port (51824)
# does not get in. natc1 joins as from the internet: at 198.51.100.3, whose
# ports TCP 51821 and UDP 51821 to 51823 (no more) the router forwards to
# site3 (a port forward in front of a server), while the NAT drops (and
# counts) what natc1 sends to site3's own address; it keeps that address
# and reaches site3 only there. (After 20; 92 leaves natc1 and natc2 at
# site1. At the end they leave site3 again: 95 makes site3 a client.)
# Goes on after: 92-nat

enc_code() { awk '$1 == "wanderlan" && $2 == "join" {print $4; exit}'; }
enc_peer() { # enc_peer <site> <peer> <jq expression on the peer>
  jqs "$1" ".peers[] | select(.name == \"$2\") | $3"
}
# enc_state <site> <peer>: "<identity> <mode> <port> <encrypted>"; the mode
# as the status shows it (wg inside WireGuard, else nat or direct).
enc_state() {
  enc_peer "$1" "$2" '"\(.identity_state) \(if .encrypted then "wg" else .tunnel end) \(.port_state) \(.encrypted // false)"'
}
# Seconds since the last WireGuard handshake with a peer (999: none).
enc_handshake() { enc_peer "$1" "$2" '.wireguard.handshake_secs // 999'; }
fresh_handshakes() { # fresh_handshakes <client>: both ends within 3 minutes
  local a b
  a=$(enc_handshake site3 "$1")
  b=$(enc_handshake "$1" site3)
  [ "${a:-999}" -lt 180 ] && [ "${b:-999}" -lt 180 ]
}
# The flows from outside the NAT opened towards it (the servers open none).
nat_opened() {
  x nat "nft -j list chain ip watch pre" |
    jq '[.nftables[].rule? | select(.comment == "new from wan") | .expr[] | .counter? | select(.) | .packets] | add // 0'
}
lan=$(x nat "ip -o -4 addr show | awk '/ 192\\.168\\.77\\./ {print \$2; exit}'")
# What the NAT dropped of natc1 towards site3's own address.
blocked94() {
  x nat "nft -j list chain ip block94 fw94" |
    jq '[.nftables[].rule? | select(.) | .expr[] | .counter? | select(.) | .packets] | add // 0'
}
# A network that does not reach a site in time (rare, in CI): the logs of
# its daemon and of the one it comes from tell why, from mark94 on.
declare -A marks94
mark94() { # mark94: where the logs of the daemons are now
  local s
  for s in site1 site2 site3 natc1 natc2; do marks94[$s]=$(daemon_log_lines "$s"); done
}
arrived94() { # arrived94 <site> <from> <wait_for|wait_eq ...>: the wait, failed with the logs
  local s
  "${@:3}" && return 0
  for s in "$1" "$2"; do
    echo "----- $s: wanderland.log from line $((${marks94[$s]:-0} + 1)) -----"
    daemon_log_plain "$s" "${marks94[$s]:-0}"
  done
  return 1
}

begin "Encryption: two boxes behind one NAT join site3, encrypted by default"

# natc1 and natc2 leave site1 (case 92) and come back as new boxes.
mark94
for c in natc1 natc2; do
  x "$c" "wl-daemon start"
  wait_for 30 "$c: the daemon runs" x "$c" "wanderlan status --json"
  xq "$c" "wanderlan reset --yes"
  known=$(jqs site1 "[.sites[] | select(.name == \"$c\")] | length")
  if [ "$known" != 0 ]; then
    check "site1 removes $c" x site1 "wanderlan site remove $c --confirm"
  fi
done
arrived94 site3 site1 wait_eq 60 "site3 knows no natc1 or natc2 any more" 0 \
  jqs site3 '[.sites[] | select(.name == "natc1" or .name == "natc2")] | length'
opened=$(nat_opened)

# The router forwards the ports the docs name at 198.51.100.3 to site3
# (TCP 51821, UDP 51821 to 51823), as a router in front of a server
# forwards its ports: anything else sent there goes nowhere. The NAT drops
# what natc1 sends to site3's own address, which a box elsewhere cannot
# reach. (A chain called fwd is a syntax error: nft reads a keyword.)
check "the router forwards TCP 51821 and UDP 51821 to 51823 at 198.51.100.3 to site3" \
  x router "nft delete table ip fwd94 2>/dev/null; nft add table ip fwd94 &&
            nft add chain ip fwd94 pre '{ type nat hook prerouting priority dstnat; }' &&
            nft add rule ip fwd94 pre ip daddr 198.51.100.3 tcp dport 51821 dnat to 10.100.11.10 &&
            nft add rule ip fwd94 pre ip daddr 198.51.100.3 udp dport 51821-51823 dnat to 10.100.11.10"
check "the NAT drops what natc1 sends to site3's own address" \
  x nat "nft delete table ip block94 2>/dev/null; nft add table ip block94 &&
         nft add chain ip block94 fw94 '{ type filter hook forward priority 0; }' &&
         nft add rule ip block94 fw94 ip saddr 192.168.77.11 ip daddr 10.100.11.10 counter drop"

x nat "rm -f /tmp/join.txt; (timeout 60 tcpdump -nli $lan -A -s 0 'tcp port 51821' > /tmp/join.txt 2>/dev/null) & sleep 1"
codes=""
for c in natc1 natc2; do
  code=$(x site3 "wanderlan invite --name $c" | enc_code)
  codes+="$code "
  target=10.100.11.10
  [ "$c" = natc1 ] && target=198.51.100.3
  out=$(x "$c" "wanderlan join $target $code" 2>&1)
  if grep -q "Done: \"$c\" is part of the network" <<<"$out"; then
    pass "$c joined site3 through the NAT (at $target)"
  else
    fail "unexpected join output of $c: $out"
  fi
  [ "$c" = natc1 ] && joined1=$out
done
x nat "pkill -INT -x tcpdump; sleep 1"
check "natc1 was told that it reaches site3 where it joined" \
  grep -qF 'This box reaches "site3" at 198.51.100.3, where it joined' <<<"$joined1"
check "natc1 keeps that address in local.toml" \
  x natc1 "grep -qx 'address = \"198.51.100.3\"' /etc/wanderlan/local.toml"
check "natc2, which joined at site3's address in the network, keeps none" \
  x natc2 "! grep -q '^address' /etc/wanderlan/local.toml"
read -r packets <<<"$(x nat "grep -c ' > ' /tmp/join.txt")"
clear=""
for word in $codes JOIN '[site.' 'address =' natc1 natc2 site3; do
  if x nat "grep -qF -- '$word' /tmp/join.txt"; then clear+="$word "; fi
done
if [ "${packets:-0}" -gt 5 ] && [ -z "$clear" ]; then
  pass "the joins crossed the NAT encrypted: no code, request or network in the clear ($packets packets)"
else
  fail "the joins in the clear at the NAT: ${clear:-nothing} (${packets:-0} packets)"
fi

for c in natc1 natc2; do
  check "site3 takes $c online" x site3 "wanderlan online $c --confirm"
done
for c in natc1 natc2; do
  wait_eq 90 "site3: the tunnel to $c runs through WireGuard, $c proved its identity" \
    "confirmed wg up true" enc_state site3 "$c"
  wait_eq 30 "$c: its tunnel to site3 too" "confirmed wg up true" enc_state "$c" site3
  wait_for 30 "site3 and $c had a WireGuard handshake in the last 3 minutes" fresh_handshakes "$c"
  check "site3 answers $c where its packets come from (the NAT)" \
    grep -q '^10\.100\.20\.10:[0-9]*$' <<<"$(enc_peer site3 "$c" .wireguard.endpoint)"
done
check "the NAT gave the two boxes different ports" \
  test "$(enc_peer site3 natc1 .wireguard.endpoint)" != "$(enc_peer site3 natc2 .wireguard.endpoint)"
check "natc1 reaches site3 at 198.51.100.3, set there (site3 is at 10.100.11.10 in the network)" \
  test "$(enc_peer natc1 site3 '"\(.address) \(.network_address)"')" = "198.51.100.3 10.100.11.10"
check "natc1's WireGuard endpoint of site3 is the forward, on site3's own port" \
  test "$(enc_peer natc1 site3 .wireguard.endpoint)" = "198.51.100.3:51823"
check "site3 has the WireGuard device of its network (wlgx)" \
  x site3 "ip -d link show wlgx | grep -q wireguard"
check "natc1: its tunnel to site3 is VXLAN between the inner addresses (240.0.0.0/5), on port 51824" \
  x natc1 "ip -d link show \$(tun site3) | grep -qE 'vxlan id [0-9]+ .*local 24[0-7]\.[0-9.]+ .*dstport 51824'"
check "natc1 has IPv6 off, its WireGuard device too (/proc/sys is read-only): nothing inside needs it" \
  x natc1 "[ \$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6) = 1 ] && [ \$(cat /proc/sys/net/ipv6/conf/wlgx/disable_ipv6) = 1 ]"
check "natc1 sends it from no fixed port (no nat= in the program of its tunnel)" \
  x natc1 "! wl-hooks \$(tun site3) egress | grep -q 'nat='"
check "site3 neither (WireGuard answers where the packets come from)" \
  x site3 "! wl-hooks \$(tun natc1) egress | grep -q 'nat='"

begin "Encryption: traffic through both tunnels, only WireGuard at the NAT"

client_vlan c-site1 20 10.20.0.1/24
client_vlan c-site3 20 10.20.0.11/24
client_vlan c-natc1 20 10.20.0.31/24
client_vlan c-natc2 20 10.20.0.32/24
expect_ping c-natc1 10.20.0.11 "VLAN 20: natc1 reaches site3's client through WireGuard"
expect_ping c-natc2 10.20.0.11 "VLAN 20: natc2 too"
expect_ping c-natc1 10.20.0.32 "VLAN 20: the two reach each other through site3"
check "site3: its tunnel to site1 is plain" test "$(enc_peer site3 site1 '.encrypted // false')" = false

# At the NAT (its LAN): what the boxes send. At site3: its plain tunnel to site1.
x nat "rm -f /tmp/enc.txt; (timeout 60 tcpdump -nqli $lan 'udp and (port 51822 or port 51823)' > /tmp/enc.txt 2>/dev/null) & sleep 1"
x site3 "rm -f /tmp/plain.txt; (timeout 60 tcpdump -nqli any 'udp port 51822 and host 10.100.1.10' > /tmp/plain.txt 2>/dev/null) & sleep 1"
x c-natc1 "ping -c 20 -i 0.05 -W 1 10.20.0.11 >/dev/null"
x c-natc2 "ping -c 20 -i 0.05 -W 1 10.20.0.11 >/dev/null"
expect_ping c-natc1 10.20.0.1 "VLAN 20: natc1 reaches site1's client: encrypted to site3, plain on to site1"
x nat "pkill -INT -x tcpdump; sleep 1"
x site3 "pkill -INT -x tcpdump; sleep 1"
read -r wg vxlan <<<"$(x nat "echo \$(grep -c '\\.51823[ :]' /tmp/enc.txt) \$(grep -c '\\.51822[ :]' /tmp/enc.txt)")"
if [ "${wg:-0}" -gt 40 ] && [ "$vxlan" = 0 ]; then
  pass "the NAT sees WireGuard (UDP 51823: $wg packets) and no VXLAN (51822) of the boxes"
else
  fail "at the NAT: ${wg:-?} packets on 51823, ${vxlan:-?} on 51822 (expected many and none)"
fi
check "site3 and site1 exchange plain VXLAN on 51822 meanwhile" \
  x site3 "[ \$(grep -c . /tmp/plain.txt) -gt 2 ]"
now=$(nat_opened)
check "site3 never opened a flow towards the boxes behind the NAT ($opened before, $now now)" \
  test "$now" = "$opened"

# The WireGuard devices, their peers, addresses and routes, the guards of
# the inner ports: site3 for two clients, natc1 for its own tunnel.
for s in site3 natc1; do
  reload_changes_nothing "$s" "$s: reloading the configuration with encrypted tunnels changes nothing"
done

begin "Encryption: the control traffic carries nothing in the clear"

# A rename reaches every server and natc2 (its own entry): the sync of
# site3 with all of them, captured on its control port.
x site3 "rm -f /tmp/ctl.txt; (timeout 120 tcpdump -nli any -A -s 0 'port 51821' > /tmp/ctl.txt 2>/dev/null) & sleep 1"
mark94
check "site3 renames natc2 to natcz" x site3 "wanderlan rename natc2 natcz --confirm"
arrived94 natc2 site3 wait_eq 60 "natc2 got its new name (the sync ran)" natcz jqs natc2 .site
check "site3 renames it back" x site3 "wanderlan rename natcz natc2 --confirm"
arrived94 natc2 site3 wait_eq 60 "natc2 is natc2 again" natc2 jqs natc2 .site
for s in site1 site2; do
  arrived94 "$s" site3 wait_eq 60 "$s has the network of site3" "$(jqs site3 .fingerprint)" jqs "$s" .fingerprint
done
x site3 "pkill -INT -x tcpdump; sleep 1"
read -r packets probes <<<"$(x site3 "echo \$(grep -c ' > ' /tmp/ctl.txt) \$(grep -c WLP4 /tmp/ctl.txt)")"
clear=""
for word in '[site.' 'address =' 'revision =' natcz natc1 site1 site3 WLP3; do
  if x site3 "grep -qF -- '$word' /tmp/ctl.txt"; then clear+="$word "; fi
done
if [ "${probes:-0}" -gt 0 ] && [ -z "$clear" ]; then
  pass "on 51821 only encrypted probes (WLP4: $probes) and channels ($packets packets): no network, no name"
else
  fail "on 51821 in the clear: ${clear:-nothing} (${packets:-0} packets, ${probes:-0} WLP4)"
fi

begin "Encryption: a tunnel switched to plain runs through NAT, and back"

out=$(x site3 "wanderlan encrypt natc1 off --confirm" 2>&1)
if grep -q '^The tunnel between natc1 and site3 runs in the clear' <<<"$out"; then
  pass "site3 makes the tunnel to natc1 plain"
else
  fail "unexpected output of wanderlan encrypt natc1 off: $out"
fi
wait_eq 90 "site3: the tunnel to natc1 runs plain through NAT" "confirmed nat up false" enc_state site3 natc1
wait_eq 30 "natc1: its tunnel to site3 too" "confirmed nat up false" enc_state natc1 site3
wait_for 30 "site3 learned where the plain tunnel packets of natc1 come from (the NAT)" \
  eval "enc_peer site3 natc1 .endpoint | grep -q '^10\\.100\\.20\\.10:[0-9]*\$'"
check "natc1 sends its tunnel packets from 51822 (nat=51822)" \
  x natc1 "wl-hooks \$(tun site3) egress | grep -qE '^wl e[0-9a-f]{8} .*nat=51822'"
check "natc1 sends them to the forward (198.51.100.3)" \
  x natc1 "bridge fdb show dev \$(tun site3) | grep -q '^00:00:00:00:00:00 dst 198.51.100.3 '"
wait_for 30 "VLAN 20: natc1 reaches site3's client through the plain tunnel" ping_once c-natc1 10.20.0.11
check "natc2 stays encrypted" test "$(enc_peer site3 natc2 '.encrypted // false')" = true
out=$(x site3 "wanderlan encrypt natc1 on --confirm" 2>&1)
if grep -q '^The tunnel between natc1 and site3 is encrypted' <<<"$out" &&
  grep -qF 'WireGuard needs UDP open at site3 (port 51823).' <<<"$out"; then
  pass "site3 encrypts it again (and names the port to open)"
else
  fail "unexpected output of wanderlan encrypt natc1 on: $out"
fi
wait_eq 90 "site3: the tunnel to natc1 runs through WireGuard again" "confirmed wg up true" enc_state site3 natc1
wait_eq 30 "natc1 too" "confirmed wg up true" enc_state natc1 site3
wait_for 30 "VLAN 20: natc1 reaches site3's client again" ping_once c-natc1 10.20.0.11

begin "Encryption: WireGuard lanes reach site3 through its one forwarded port"

# natc1 asks for three lanes, site3 follows. natc1 is the lane client: its
# lanes leave from ports of their own on the wire, marked, to site3's
# WireGuard port, the only one the router forwards (its lane ports 51825
# and 51826 are not); site3 hands each to its lane's device.
lanes94() { # lanes94 <site> <peer>: the states of the lanes 1 on
  enc_peer "$1" "$2" '[.wireguard.lanes.lanes[]?.state] | join(" ")'
}
lane_rx94() { # lane_rx94: what site3's lanes from natc1 received, bytes
  enc_peer site3 natc1 '[.wireguard.lanes.lanes[]?.rx_bytes] | add // 0'
}
check "natc1 sets three lanes for its tunnel to site3" x natc1 "wanderlan settings lanes site3 3 --confirm"
wait_eq 60 "natc1 and site3 agree on three lanes" 3 enc_peer natc1 site3 '.wireguard.lanes.agreed // 1'
wait_eq 120 "natc1: its lanes 1 and 2 shook hands through the one port" "up up" lanes94 natc1 site3
wait_eq 60 "site3: the same" "up up" lanes94 site3 natc1
before=$(lane_rx94)
# New flows spread over the lanes: 40 UDP flows, each from a port of its
# own (pings between two hosts are one flow: VXLAN takes the source port
# of its packets from the inner flow).
xq c-natc1 "for p in \$(seq 40001 40040); do head -c 1200 /dev/zero | nc -u -w 1 -p \$p 10.20.0.11 9; done" || true
check "VLAN 20: natc1 still reaches site3's client" ping_once c-natc1 10.20.0.11
after=$(lane_rx94)
check "site3's lanes carried flows of natc1 (${before:-?} → ${after:-?} bytes)" \
  test "$(( ${after:-0} - ${before:-0} ))" -gt 10000
# What a lane decrypts is taken where it comes in (the source check of the
# containers is loose, as on most hosts): the guard of the inner port
# names the lane devices, they carry the inner address of wlgx (loose
# reverse path filtering drops what comes in at a device without one), and
# no lane program sends it on to wlgx. Each TCP connection below is a flow
# of its own both ways (a port of its own), so they spread over the lanes
# at both ends; one a lane dropped would time out instead of being
# refused.
check "site3: the guard of the inner port lets in wlgx and its lanes, each by its name" \
  x site3 "nft -a list chain ip wanderlan pre | grep 'udp dport 51824' | grep -q 'wl guard 51824 wlgx,wlgx1,wlgx2'"
check "site3: nothing is forwarded into a WireGuard device (wl forward)" \
  x site3 "nft list chain ip wanderlan wl-forward | grep -q 'oifname \"wlg\\*\" drop'"
check "site3: nothing goes to the inner addresses with IP options (wl options), no rule asks for a user" \
  x site3 "nft list chain ip wanderlan wl-local | grep 'wl options' | grep -q 'ip hdrlength != 5 drop' && ! nft list table ip wanderlan | grep -q skuid"
check "site3: no base chain of its table at input and one at output, whatever its rules" \
  x site3 "nft list table ip wanderlan | grep -oE 'hook (input|output) ' | sort | tr -d '\n' | grep -qx 'hook output '"
check "site3: at the inner port only each peer's own tunnel comes in (wl senders 51824)" \
  x site3 "nft list chain ip wanderlan wl-input | grep 'wl senders 51824' | grep -q 'iifname . ip daddr . ip saddr . @th,96,32 {.*\"wlgx2\" . .* notrack accept' && nft list chain ip wanderlan wl-input | grep 'wl others' | grep -q drop"
# What only this rule is for: natc1, a member of the network, sends site3
# packets for the tunnel to natc2, in fragments too. The rules see each
# fragment before the kernel puts them together, and it cuts one that is not
# the last to a multiple of 8 bytes first: of a first fragment of 15 bytes,
# which ends right after the VNI, 8 stay, and the VNI comes with the second.
# (Only without connection tracking, which puts them together before any
# rule. Docker's rules for its DNS server bring it: site3 asks for no name.)
x site3 "nft list tables | awk '\$3 == \"nat\" {print \$2}' | while read -r family; do nft delete table \$family nat; done"
vni94() { x site3 "ip -d -j link show \$(tun $1) | jq -r '.[0].linkinfo.info_data.id'"; }
inner94() { x "$1" "ip -4 -br a show dev wlgx | awk '{print \$3}'" | cut -d/ -f1; }
x site3 "for p in natc1 natc2; do (setsid wl-fragments hear 8 \$(tun \$p) >/tmp/fragments94.\$p 2>&1 </dev/null &); done; sleep 1"
sent=$(x natc1 "wl-fragments send $(inner94 natc1) $(inner94 site3) 51824 $(vni94 natc1) $(vni94 natc2)")
sleep 8
own=$(x site3 "cat /tmp/fragments94.natc1") others=$(x site3 "cat /tmp/fragments94.natc2")
check "site3 takes natc1's packets, whole and in fragments, for its tunnel to natc1" \
  eval 'grep -qx 1 <<<"$own" && grep -qx 3 <<<"$own"'
if grep -qx 4 <<<"$own"; then
  info "connection tracking is on in site3 all the same: fragments show nothing here"
else
  pass "site3's rules see the fragments before the kernel puts them together"
fi
check "none of the $(wc -l <<<"$sent") packets of natc1 comes in as one of natc2, however it is cut" \
  eval '[ -z "$others" ] || { for n in $others; do grep "^$n " <<<"$sent"; done; false; }'
peer3=$(x natc1 "ip -4 -o addr show dev wlgx | awk '{print \$4; exit}'")
check "another user of site3 does not send to natc1's inner address (${peer3%/*})" \
  x site3 "! setpriv --reuid 65534 --regid 65534 --clear-groups bash -c 'echo x > /dev/udp/${peer3%/*}/51824'"
# A box interface over the encrypted tunnel, for every user of the box.
takes_boxes site3
wait_for 90 "VLAN 20: natc1 reaches site3's client after its restart" ping_once c-natc1 10.20.0.11
check "site3 gets an address in VLAN 20" \
  x site3 "wanderlan interface add 20 --ipv4 10.20.0.91/24 --allow ping,tcp/7071 --confirm"
wait_for 30 "site3 reaches natc1's client from it" x site3 "ping -c 1 -W 1 -I 10.20.0.91 10.20.0.31"
box_users site3 10.20.0.91 c-natc1 10.20.0.31
check "and gives it back" x site3 "wanderlan interface remove 20 --confirm"
xp site3 "mount -o remount,ro /proc/sys"
wait_eq 120 "natc1: its lanes 1 and 2 are up" "up up" lanes94 natc1 site3
check "site3: its lane devices carry the inner address of wlgx" \
  x site3 "a=\$(ip -4 -br a show dev wlgx | awk '{print \$3}'); [ -n \"\$a\" ] && ip -4 -br a show dev wlgx1 | grep -qF \"\$a\" && ip -4 -br a show dev wlgx2 | grep -qF \"\$a\""
check "site3: no lane hands on to wlgx (no redirect)" \
  x site3 "wl-hooks wlgx1 ingress >/dev/null && ! wl-hooks wlgx1 ingress | grep -q base= && ! wl-hooks wlgx2 ingress | grep -q base="
check "VLAN 20: 30 TCP connections of their own (new flows, spread over the lanes) all answered" \
  x c-natc1 "for i in \$(seq 30); do timeout 3 bash -c 'exec 3<>/dev/tcp/10.20.0.11/9' 2>/dev/null; [ \$? -ne 124 ] || exit 1; done"

begin "Encryption: site3 moves its control port, its tunnels need the old one"

# A site's ports go up from its control port: its tunnel port, WireGuard,
# the VXLAN inside it, the lanes. Moved down by three, the old control
# port is the one of that VXLAN, by four that of a lane: the daemon closes
# it at once. (It kept it until every peer had moved: the kernel had no
# place for the tunnel, and the change was rolled back.) natc1 and natc2,
# never contacted first, hear the new ports from the old one before.
check "the router forwards the ports site3 moves to as well" \
  x router "nft add rule ip fwd94 pre ip daddr 198.51.100.3 tcp dport 51817-51820 dnat to 10.100.11.10 &&
            nft add rule ip fwd94 pre ip daddr 198.51.100.3 udp dport 51817-51820 dnat to 10.100.11.10"
moved94() { # moved94 <control port>: both boxes reach site3 at the ports that go with it
  local c want
  for c in natc1 natc2; do
    want=10.100.11.10
    [ "$c" = natc1 ] && want=198.51.100.3
    wait_eq 30 "$c sends to site3's WireGuard port at $(($1 + 2))" "$want:$(($1 + 2))" \
      enc_peer "$c" site3 .wireguard.endpoint
    wait_eq 60 "$c: its tunnel to site3 runs through WireGuard there" "confirmed wg up true" enc_state "$c" site3
    wait_eq 60 "site3: its tunnel to $c too" "confirmed wg up true" enc_state site3 "$c"
    wait_for 30 "VLAN 20: $c reaches site3's client" ping_once "c-$c" 10.20.0.11
  done
}
control94() { # control94 <control port>: site3 moves there, and both boxes follow
  check "site3 moves its control port to $1" \
    x site3 "wanderlan settings control-port $1 --confirm"
  check "site3's daemon listens there, and no more at 51821" \
    x site3 "ss -Hlun | grep -q '10\.100\.11\.10:$1 ' && ! ss -Hlun | grep -q '10\.100\.11\.10:51821 '"
  moved94 "$1"
}
default94() { # default94: and back
  check "site3 takes the default ports again" \
    x site3 "wanderlan settings control-port default --confirm"
  moved94 51821
}
control94 51817
wait_eq 120 "natc1's lanes shook hands again" "up up" lanes94 natc1 site3
check "site3 has the old control port for a lane" \
  test "$(enc_peer site3 natc1 '[.wireguard.lanes.lanes[]?.port] | join(" ")')" = "51821 51822"
# Up again by three: WireGuard takes the port of the second lane, which has
# it until then. (Asked for it first, the kernel refused it, and the change
# was rolled back.)
control94 51820
wait_eq 120 "natc1's lanes shook hands again, three ports up" "up up" lanes94 natc1 site3
check "site3's lanes have the ports that go with it" \
  test "$(enc_peer site3 natc1 '[.wireguard.lanes.lanes[]?.port] | join(" ")')" = "51824 51825"
# Two more, all within a minute or so: each time the NAT sends natc1's lane
# 1 from another port. (Three such changes within a minute are the sign of a
# path that changes the packets: site3 took these for that, and switched the
# lanes off for half an hour.)
control94 51819
control94 51820
sleep 3
wait_eq 120 "natc1's lanes shook hands again, after four moves" "up up" lanes94 natc1 site3
if out=$(x natc1 "wanderlan settings lanes site3 default --confirm" 2>&1); then
  pass "natc1 goes back to one lane"
else
  fail "natc1 goes back to one lane: $out"
fi
wait_eq 60 "natc1 and site3 are back on one lane" 1 enc_peer natc1 site3 '.wireguard.lanes.agreed // 1'
wait_for 30 "VLAN 20: natc1 reaches site3's client on one lane" ping_once c-natc1 10.20.0.11
# (Up by one: each device takes the port of the next, the lanes too, which
# stay a while.)
default94
mark94
control94 51818
check "site3 has the old control port for the VXLAN inside WireGuard" \
  x site3 "ip -d link show \$(tun natc1) | grep -q 'dstport 51821 '"
# From here on natc2 fetches no network, as one whose fetch met a move: it
# hears of the moves all the same. Its own network keeps this one, so it
# knows site3's next port, the default, from site3 alone.
arrived94 natc2 site3 wait_for 60 "natc2 has the network with this move" \
  eval '[ "$(jqs natc2 .revision)" = "$(jqs site3 .revision)" ]'
check "natc2 fetches no network from here on" \
  x natc2 "nft 'add table inet nosync94; add chain inet nosync94 out { type filter hook output priority 0; }; add rule inet nosync94 out tcp dport 51817-51821 reject'"
default94

begin "Encryption: the boxes behind the NAT find site3 again after a move they did not hear of"

# site3's daemon dies before the change of its control port is confirmed:
# it starts again with the old one, and nothing at the new one, which the
# boxes were told, could tell them. Frames go to them all the while: they
# hear of the new ports a moment before site3's WireGuard takes its own, and
# what it still sends from the old one draws theirs back there.
x c-site3 "(timeout 90 ping -i 0.02 10.20.0.31 >/dev/null 2>&1) & (timeout 90 ping -i 0.02 10.20.0.32 >/dev/null 2>&1) & sleep 2"
check "site3 moves its control port to 51818, not confirmed yet" \
  x site3 "wanderlan settings control-port 51818"
for c in natc1 natc2; do
  wait_for 30 "$c: site3 is at control port 51818 now" \
    eval "enc_peer $c site3 .wireguard.endpoint | grep -q ':51820\$'"
done
x site3 'kill -9 "$(cat /run/wanderland.pid)"; rm -f /run/wanderland.pid'
check "site3's daemon starts again" x site3 "wl-daemon start"
wait_for 30 "site3's daemon is back at 51821" \
  x site3 "ss -Hlun | grep -q '10\.100\.11\.10:51821 '"
moved94 51821
check "natc2 fetches the network again" x natc2 "nft delete table inet nosync94"

# natc1 is off while site3 moves: to where its tunnels need the old control
# port, so nothing answers there any more.
check "natc1's daemon stops" x natc1 "wl-daemon stop"
check "site3 moves its control port to 51818" x site3 "wanderlan settings control-port 51818 --confirm"
check "natc1's daemon starts again" x natc1 "wl-daemon start"
moved94 51818

# And back, to where the old one is free: site3 answers there as long as
# natc1 is off, over a start of its own daemon too.
check "natc1's daemon stops" x natc1 "wl-daemon stop"
check "site3 takes the default ports again" x site3 "wanderlan settings control-port default --confirm"
wait_eq 30 "natc2 sends to site3's WireGuard port at 51823" "10.100.11.10:51823" \
  enc_peer natc2 site3 .wireguard.endpoint
check "site3's daemon starts anew" x site3 "wl-daemon restart"
wait_for 30 "site3's daemon answers at both ports" \
  x site3 "ss -Hlun | grep -q '10\.100\.11\.10:51821 ' && ss -Hlun | grep -q '10\.100\.11\.10:51818 '"
check "natc1's daemon starts again" x natc1 "wl-daemon start"
moved94 51821
wait_for 60 "site3's daemon closes the old port once every box has followed" \
  x site3 "! ss -Hlun | grep -q '10\.100\.11\.10:51818 '"

begin "Encryption: plain VXLAN from outside does not get to the inner port"

# The router sends VXLAN to site3 as natc1 would inside WireGuard, but in
# the clear: from natc1's inner address to site3's at the inner port, with
# the VNI of site3's tunnel to natc1 and a source MAC of its own. A VXLAN
# socket tells its tunnels apart by the VNI alone (site3's source check is
# loose, and natc1's inner address is routed there); the nftables guard of
# site3 takes only what came out of WireGuard.
vni=$(x site3 "ip -d -j link show \$(tun natc1) | jq -r '.[0].linkinfo.info_data.id'")
peer_inner=$(x natc1 "ip -4 -o addr show dev wlgx | awk '{print \$4; exit}'")
peer_inner=${peer_inner%/*}
own_inner=$(x site3 "ip -4 -o addr show dev wlgx | awk '{print \$4; exit}'")
own_inner=${own_inner%/*}
x router "ip link del fake94 2>/dev/null; ip addr add $peer_inner/32 dev lo &&
          ip route replace $own_inner/32 via 10.100.11.10 &&
          ip link add fake94 address 02:00:00:00:94:01 type vxlan id $vni \
            local $peer_inner remote $own_inner dstport 51824 nolearning &&
          ip link add link fake94 name fake94.20 type vlan id 20 && ip link set fake94 up && ip link set fake94.20 up &&
          ip addr add 10.20.0.94/24 dev fake94.20"
# Captured on site3's uplink: what came out of wlgx has the same addresses.
ul3=$(x site3 "ip -o -4 addr show | awk '/ 10\\.100\\.11\\.10\\// {print \$2; exit}'")
x site3 "rm -f /tmp/forged.txt; (timeout 30 tcpdump -nqli $ul3 'udp port 51824 and src host $peer_inner' > /tmp/forged.txt 2>/dev/null) & sleep 1"
xq router "ping -c 5 -i 0.2 -W 1 10.20.0.11"
x site3 "pkill -INT -x tcpdump; sleep 1"
check "the forged frames reached site3 (UDP from natc1's inner address $peer_inner to $own_inner:51824, from the router)" \
  x site3 "[ \$(grep -c . /tmp/forged.txt) -gt 0 ]"
check "they did not get in (site3 never learned their MAC)" \
  x site3 "! bridge fdb show | grep -qi '02:00:00:00:94:01'"
check "c-site3 heard nothing of them" \
  x c-site3 "! ip neigh show | grep -qi '02:00:00:00:94:01'"
x router "ip link del fake94; ip route del $own_inner/32; ip addr del $peer_inner/32 dev lo"

dropped=$(blocked94)
check "natc1 never sent anything to site3's address in the network (the NAT dropped ${dropped:-?} packets of it)" \
  test "${dropped:-x}" = 0
x router "nft delete table ip fwd94"
x nat "nft delete table ip block94"

# They leave site3 again: 95 makes site3 a client of site2.
for c in natc1 natc2; do
  xq "$c" "wanderlan reset --yes"
  check "site3 removes $c" x site3 "wanderlan site remove $c --confirm"
done
wait_eq 60 "site3 has no tunnel to the boxes behind the NAT any more" "" \
  eval "x site3 'tun natc1; tun natc2'"
client_vlan_del c-natc1 20
client_vlan_del c-natc2 20
