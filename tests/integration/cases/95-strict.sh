# shellcheck shell=bash
# The breakout check in strict mode: a new connection of VLAN 44 of site3
# waits at the box until the firewall at site2 has let it through; without a
# verdict nothing leaves. (After 95-breakout.sh, with the same number: site3
# is a client of site2 since then.)
#
# One counter runs through the whole case: what reached "the internet" at a
# port the firewall forbids. Whatever happens to the daemon, its tables and
# the server, it stays 0.

begin "Strict breakout check: a new connection waits for the verdict"

client_vlan c-site2 44 10.44.0.1/24
client_vlan c-site3 44 10.44.0.3/24
x c-site3 "ip route replace default via 10.44.0.1 dev trunk0.44"
# The gateway of VLAN 44 (c-site2) stands in for a pfSense, as in
# 95-breakout.sh: its rules come before the TTL, and it forwards nothing.
# 8081 is rejected, 8082 dropped without a word, UDP 8083 rejected.
x c-site2 "ip route replace 203.0.113.0/24 via 10.44.0.254 dev trunk0.44
           nft -f - <<'NFT'
table ip pf {
  chain pre {
    type filter hook prerouting priority 0; policy accept;
    tcp dport 8081 reject with tcp reset
    tcp dport 8082 drop
    udp dport 8083 reject with icmp type admin-prohibited
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
  }
}
NFT"
# count_anew: the counters at the internet, from 0.
count_anew() {
  x router "nft -f - <<'NFT'
table inet st
delete table inet st
table inet st {
  chain in {
    type filter hook input priority 0; policy accept;
    ip daddr 203.0.113.1 tcp dport { 8081, 8082 } counter comment \"forbidden\"
    ip daddr 203.0.113.1 udp dport 8083 counter comment \"forbidden\"
    ip daddr 203.0.113.1 ip saddr 10.44.0.0/24 counter comment \"unmasked\"
    ip daddr 203.0.113.1 meta l4proto gre counter comment \"gre\"
  }
}
NFT"
}
count_anew
x router "for p in 8080 8081 8082 8090 8091 8092 8093 8095; do (timeout 1500 nc -lk \$p >/tmp/st\$p.txt) >/dev/null 2>&1 & done
sleep 1"
strict_seen() { # strict_seen <comment>: packets the internet got of it
  x router "nft -j list chain inet st in" |
    jq "[.nftables[].rule? | select(.comment == \"$1\") | .expr[] | .counter? | select(.) | .packets] | add // 0"
}
no_leak() { # no_leak <when>
  local n
  n=$(strict_seen forbidden)
  check "nothing forbidden reached the internet $1 (${n:-?})" test "$n" = 0
}
# tcp <port> [<seconds>]: a connection of c-site3; prints its result (0
# open, 1 refused, 124 no answer in time) and how long it took (ms).
tcp() {
  x c-site3 "s=\$(date +%s%N); timeout ${2:-5} bash -c 'exec 3<>/dev/tcp/203.0.113.1/$1' 2>/dev/null; r=\$?
             echo \"\$r \$(((\$(date +%s%N) - s) / 1000000))\""
}
opens() { local r; r=$(tcp "$@"); [ "${r% *}" = 0 ]; }
refused_at() { local r; r=$(tcp "$@"); [ "${r% *}" = 1 ]; }
# ck <jq filter on the check of the breakout of site3>
ck() { jqs site3 ".breakout[0].check | $1"; }
strict_is() { # strict_is <open|closed>
  [ "$(ck 'if .closed then "closed" else "open" end')" = "$1" ]
}
change() { x site3 "wanderlan breakout site3 44 on $* --confirm"; }
# Nothing of the tunnel from site2 arrives at site3, or it does again.
outage() {
  if [ "$1" = on ]; then
    x site3 "nft 'table inet outage { chain in { type filter hook input priority -300; ip saddr ${ADDR[site2]} drop; }; }'"
  else
    x site3 "nft delete table inet outage"
  fi
}

check "strict without the gateway that decides is refused" \
  x site3 "! out=\$(wanderlan breakout site3 44 on --check firewall --check-mode strict --confirm 2>&1) && grep -q check_gateway <<<\"\$out\""
check "strict with UPnP is refused" \
  x site3 "! out=\$(wanderlan breakout site3 44 on --check firewall --check-mode strict --check-gateway 10.44.0.1 --upnp on --confirm 2>&1) && grep -q upnp <<<\"\$out\""
check "strict with --check-silent allow is refused" \
  x site3 "! out=\$(wanderlan breakout site3 44 on --check firewall --check-mode strict --check-gateway 10.44.0.1 --check-silent allow --confirm 2>&1) && grep -q check_silent <<<\"\$out\""
check "the breakout of VLAN 44 with the strict check" \
  change --check firewall --check-mode strict --check-gateway 10.44.0.1
wait_eq 30 "site3 runs it strict, and it is open" "strict open" \
  jqs site3 '.breakout[0].check | "\(.check_mode) \(if .closed then "closed" else "open" end)"'
wait_eq 40 "site2 shows that its client runs it strict" "strict" \
  jqs site2 '.client_breakouts[] | select(.site == "site3") | .breakouts[] | select(.vid == 44) | .check.check_mode'
updev=$(x site3 "ip -4 route show default | awk '{print \$5; exit}'")
check "its table holds wlbo44" x site3 "nft list table inet wanderlan-strict | grep -q wlbo44"
wait_for 20 "TCP 8080 passes the firewall: the connection opens" opens 8080
expect_ping c-site3 203.0.113.1 "so does a ping"
r=$(tcp 8081)
check "TCP 8081, rejected by the firewall, is refused at once (result, ms: $r)" \
  eval '[ "${r% *}" = 1 ] && [ "${r#* }" -lt 900 ]'
r=$(tcp 8082)
check "TCP 8082, dropped without a word, is refused after the wait of 1000 ms (result, ms: $r)" \
  eval '[ "${r% *}" = 1 ] && [ "${r#* }" -ge 900 ] && [ "${r#* }" -lt 2500 ]'
x c-site3 "for i in 1 2 3; do echo no >/dev/udp/203.0.113.1/8083; sleep 0.3; done" >/dev/null 2>&1 || true
sleep 1
no_leak "so far"
check "a second connection to TCP 8081 is refused by the remembered verdict" \
  eval 'r=$(tcp 8081); [ "${r% *}" = 1 ] && [ "${r#* }" -lt 300 ]'
check "wanderlan breakout says strict, what waited and how long" \
  x site3 "out=\$(wanderlan breakout) && grep -q 'breakout check strict, firewall: no answer in 1000 ms is refused' <<<\"\$out\" && grep -Eq 'held: [0-9]+ now, [1-9][0-9]* in total; wait [0-9]+ ms on average' <<<\"\$out\""
# (Three tests without an answer, of a firewall whose server is there.)
for p in 8182 8282 8382; do
  x c-site2 "nft add rule ip pf pre tcp dport $p drop"
  tcp $p 3 >/dev/null
done
wait_eq 10 "site3 says that the firewall drops in silence" "true" ck .silent_firewall
check "and what to do" x site3 "wanderlan breakout | grep -q 'Switch them to Reject'"

# The answer of the firewall takes 400 ms: the first packet waits for it.
check "400 ms of delay in front of the firewall (netem)" \
  x c-site2 "tc qdisc replace dev trunk0.44 root netem delay 400ms"
r=$(tcp 8090)
check "a connection to a new target waits for the answer (result, ms: $r)" \
  eval '[ "${r% *}" = 0 ] && [ "${r#* }" -ge 400 ]'
r=$(tcp 8090)
check "the next one does not (result, ms: $r)" eval '[ "${r% *}" = 0 ] && [ "${r#* }" -lt 300 ]'
check "the longest wait is in the status ($(ck .held.wait_max_ms) ms)" \
  eval '[ "$(ck .held.wait_max_ms)" -ge 400 ]'
# Several datagrams of one connection at once, as QUIC sends them: all wait,
# and leave in their order from one port.
x router "(timeout 8 tcpdump -nli any 'udp dst port 8094 and dst host 203.0.113.1' >/tmp/quic.txt) >/dev/null 2>&1 & sleep 1"
x c-site3 "perl -MIO::Socket::INET -e '\$s = IO::Socket::INET->new(Proto => \"udp\", PeerAddr => \"203.0.113.1\", PeerPort => 8094); \$s->send(\"x\" x (100 + \$_)) for 1 .. 4; sleep 2'"
sleep 8
got=$(x router "sed -En 's/.* length ([0-9]+)\$/\1/p' /tmp/quic.txt | tr '\n' ' '")
ports=$(x router "sed -En 's/.* IP [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\.([0-9]+) > .*/\1/p' /tmp/quic.txt | sort -u | wc -l")
check "four datagrams at once to a new target arrive whole and in order (lengths $got)" \
  test "${got% }" = "101 102 103 104"
check "all from one port ($ports)" test "$ports" = 1
x c-site2 "tc qdisc del dev trunk0.44 root"
# What no test can be made of is refused.
gw=$(x c-site2 "cat /sys/class/net/trunk0.44/address")
dev=$(x c-site3 "cat /sys/class/net/trunk0.44/address")
x c-site3 "wl-frame trunk0.44 from=$dev to=$gw src=10.44.0.3 dst=203.0.113.1 proto=gre count=3"
sleep 1
check "GRE, which no test stands for, does not leave" eval '[ "$(strict_seen gre)" = 0 ]'
wait_eq 40 "and is counted" "true" ck '.refused_closed.protocol > 0'

begin "Strict breakout check: --forget"

x c-site2 "nft add rule ip pf pre tcp dport 8093 reject with tcp reset"
check "TCP 8093 is refused" refused_at 8093
x c-site2 "nft flush chain ip pf pre"
check "the firewall lets TCP 8093 out now: the remembered verdict still refuses it" refused_at 8093
no_leak "up to here"
x router "nft delete table inet st"
check "wanderlan breakout --forget 44" \
  x site3 "wanderlan breakout --forget 44 | grep -q 'VLANs 44 forgot its verdicts'"
check "the next connection passes" opens 8093
check "--forget of a VLAN without a check is refused" x site3 "! wanderlan breakout --forget 45"
x c-site2 "nft 'add rule ip pf pre tcp dport 8081 reject with tcp reset'
           nft 'add rule ip pf pre tcp dport 8082 drop'"
x c-site3 "(for i in \$(seq 100); do echo a-\$i; sleep 0.2; done | timeout 40 nc -N 203.0.113.1 8091) >/dev/null 2>&1 &"
sleep 2
check "wanderlan breakout --forget all --cut ends the running connections" \
  x site3 "wanderlan breakout --forget all --cut | grep -Eq '[1-9][0-9]* running connections? ended'"
sleep 2
before=$(x router "grep -c a- /tmp/st8091.txt")
sleep 2
after=$(x router "grep -c a- /tmp/st8091.txt")
check "nothing of the one to TCP 8091 arrives any more ($before, then $after)" test "$before" = "$after"
count_anew

begin "Strict breakout check: answers that are not those of the gateway"

# The firewall drops all of these without a word. Only a "time exceeded" from
# the MAC address of the gateway, through the tunnel of the server and about
# the very test, is an answer; any other leaves the test waiting.
client_vlan c-site1 44 10.44.0.11/24
mac1=$(x c-site1 "cat /sys/class/net/trunk0.44/address")
x c-site2 "nft 'add rule ip pf pre udp dport 8201-8203 drop'
           nft 'add rule ip pf pre tcp dport 8204 drop'"
for p in 8201 8202 8203; do
  x router "nft 'add rule inet st in ip daddr 203.0.113.1 udp dport $p counter comment \"answer$p\"'"
done
x router "nft 'add rule inet st in ip daddr 203.0.113.1 tcp dport 8204 counter comment \"answer8204\"'"
# answers <client> <its MAC address in them> <proto> <port>
answers() {
  x "$1" "(wl-frame trunk0.44 from=$2 to=$dev proto=exceeded src=10.44.0.1 dst=10.44.0.3 qsrc=10.44.0.3 qdst=203.0.113.1 qproto=$3 sport=4$4 dport=$4 seq=1 count=900 every=0.003) >/dev/null 2>&1 &"
  sleep 0.3
}
datagrams() { # datagrams <port>: three of c-site3, half a second apart
  x c-site3 "perl -MIO::Socket::INET -e '\$s = IO::Socket::INET->new(Proto => \"udp\", LocalPort => 4$1, PeerAddr => \"203.0.113.1\", PeerPort => $1); for (1 .. 3) { \$s->send(\"x\"); select undef, undef, undef, 0.5 }'"
}
answers c-site1 "$mac1" udp 8201
datagrams 8201
check "those of a device at another site let nothing out" eval '[ "$(strict_seen answer8201)" = 0 ]'
answers c-site3 "$gw" udp 8202
datagrams 8202
check "those of a device at site3 with the MAC address of the gateway neither" \
  eval '[ "$(strict_seen answer8202)" = 0 ]'
# (The bridges have the gateway at its place again.)
expect_ping c-site2 10.44.0.3 "the gateway reaches c-site3"
answers c-site2 "$gw" udp 8203
datagrams 8203
check "the same one from the gateway itself is an answer" eval '[ "$(strict_seen answer8203)" -gt 0 ]'
# About another TCP segment than the test.
answers c-site2 "$gw" tcp 8204
x c-site3 "timeout 4 nc -z -w 3 -p 48204 203.0.113.1 8204" >/dev/null 2>&1 || true
check "one about another segment than the test is none" eval '[ "$(strict_seen answer8204)" = 0 ]'
client_vlan_del c-site1 44

begin "Strict breakout check: many connections of one device beside a second one"

# 10.44.0.4 is a second device behind site3: what c-site3 sends from it has
# a MAC address of its own. The internet takes TCP 20000 to 39999.
x c-site3 "ip addr add 10.44.0.4/24 dev trunk0.44
           nft -f - <<'NFT'
table netdev second {
  chain out {
    type filter hook egress device \"trunk0.44\" priority 0; policy accept;
    ip saddr 10.44.0.4 ether saddr set 02:00:00:00:44:04
  }
}
NFT"
x router "nft 'table ip ports { chain pre { type nat hook prerouting priority -100; ip daddr 203.0.113.1 tcp dport 20000-39999 redirect to :8111; }; }'
          (timeout 120 perl -MIO::Socket::INET -e '\$l = IO::Socket::INET->new(LocalPort => 8111, Listen => 1024, ReuseAddr => 1); while (\$c = \$l->accept) { close \$c }') >/dev/null 2>&1 &
          sleep 1"
alone=$(x c-site3 "wl-connect 203.0.113.1 20000 100 20 from=10.44.0.4")
check "100 connections of it to new targets, 20 a second, open (opened, mean and longest wait in ms: $alone)" \
  test "${alone%% *}" = 100
x c-site3 "(wl-connect 203.0.113.1 30000 9000 1000 scan=1) >/dev/null 2>&1 &"
sleep 1
beside=$(x c-site3 "wl-connect 203.0.113.1 21000 100 20 from=10.44.0.4")
check "so do 100 while c-site3 tries 1000 ports a second ($beside)" test "${beside%% *}" = 100
wait_eq 40 "what is beyond the limit of c-site3 is counted" "true" ck '.refused_closed.too_many > 0'
wait_for 15 "c-site3 itself opens new targets again" opens 22000
x c-site3 "nft delete table netdev second; ip addr del 10.44.0.4/24 dev trunk0.44"
x router "nft delete table ip ports; pkill -f 'LocalPort => 8111'" || true
no_leak "so far"

begin "Strict breakout check: a port forward of the VLAN"

# What comes in by a port forward is let in by that, not by the firewall,
# and so are its answers: from outside, and from a device of the VLAN by a
# public address of the box.
listen() {
  x c-site3 "rm -f /tmp/fwd.txt /tmp/who.txt; (timeout 20 nc -lvn 8080 >/tmp/fwd.txt 2>/tmp/who.txt) >/dev/null 2>&1 &"
  sleep 1
}
check "wanderlan forward add site3 44 tcp 18443 10.44.0.3:8080" \
  x site3 "wanderlan forward add site3 44 tcp 18443 10.44.0.3:8080 --name web --confirm"
wait_for 30 "site3 forwards 18443 of $updev to c-site3" \
  x site3 "nft list chain inet wanderlan-breakout forward_nat | grep -q 'iifname \"$updev\" .*tcp dport 18443 .* dnat ip to 10.44.0.3:8080'"
listen
x router "echo outside | timeout 5 nc -N -s 203.0.113.1 10.100.11.10 18443" >/dev/null 2>&1 || true
check "c-site3 gets what comes from outside, and sees the real sender" \
  x c-site3 "grep -q outside /tmp/fwd.txt && grep -q 203.0.113.1 /tmp/who.txt"
x site3 "ip addr add 5.11.0.10/32 dev $updev"
listen
x c-site3 "echo reflected | timeout 5 nc -N 5.11.0.10 18443" >/dev/null 2>&1 || true
check "and what it sends to a public address of site3 (from the box)" \
  x c-site3 "grep -q reflected /tmp/fwd.txt && grep -q 192.0.0.8 /tmp/who.txt"
x site3 "ip addr del 5.11.0.10/32 dev $updev" || true
check "wanderlan forward remove site3 web" x site3 "wanderlan forward remove site3 web --confirm"
wait_for 30 "site3 runs the breakout strict without it" \
  x site3 "! nft list table inet wanderlan-breakout | grep -q 18443 && nft list table inet wanderlan-strict >/dev/null"

begin "Strict breakout check: the server away"

# streams <ports>: a line every 0.2 s from c-site3 to each port, 150 of them;
# streamed <ports>: all of them arrived.
streams() {
  local p
  for p in "$@"; do
    x router "rm -f /tmp/run$p.txt; (timeout 90 nc -l $p >/tmp/run$p.txt) >/dev/null 2>&1 &"
  done
  sleep 1
  for p in "$@"; do
    x c-site3 "(for i in \$(seq 150); do echo line; sleep 0.2; done | timeout 80 nc -N 203.0.113.1 $p) >/dev/null 2>&1 &"
  done
}
streamed() {
  local p
  for p in "$@"; do
    [ "$(x router "grep -c line /tmp/run$p.txt")" = 150 ] || return 1
  done
}
# away <check_remember> <check_outage> [idle]: TCP 8080 let through, then
# the server away; returns once site3 says so. A connection to a new target
# finds that out at once; without one (idle) the probes of the control
# connection do, after a while. (Not before site2 has the change: cut off
# without it, it would come back with the network it has, and site3 would
# take that one.)
away() {
  check "check_remember $1, check_outage $2" change --check-remember "$1" --check-outage "$2"
  wait_eq 30 "site3 runs with them" "$1 ${2/default/$1} open" \
    ck '"\(.remember_secs) \(.outage_secs) \(if .closed then "closed" else "open" end)"'
  wait_for 30 "site2 has the change" in_sync site3 site2
  wait_for 10 "TCP 8080 is let through" opens 8080
  outage on
  AWAY=$SECONDS
  if [ "${3:-}" = idle ]; then
    wait_for 45 "the server away: closed without a new connection too" strict_is closed
  else
    check "the server away: a new target is refused" refused_at 8092
    wait_for 5 "and closed for new connections" strict_is closed
  fi
}
back() {
  outage off
  wait_for 10 "the server is back: open again" strict_is open
}
streams 8101 8102
away 60 0 idle
check "the status says why" eval '[ "$(ck .closed.reason)" = server_away ] && [ "$(ck .closed.remembered)" = 0 ]'
check "wanderlan breakout says CLOSED" \
  x site3 "wanderlan breakout | grep -q 'CLOSED for new connections for .*Running connections go on; no remembered target works any more'"
check "a new target is refused at once" eval 'r=$(tcp 8092); [ "${r% *}" = 1 ] && [ "${r#* }" -lt 500 ]'
check "with check_outage 0 a remembered one too" refused_at 8080
wait_eq 40 "both are counted" "true" ck '.refused_closed.server_away > 1'
back
wait_for 5 "TCP 8080 passes again" opens 8080
wait_for 60 "the two connections that ran before lost nothing" streamed 8101 8102

# By default as long as a verdict holds.
away 20 default
check "by default a remembered target still works" opens 8080
check "a new one does not" refused_at 8092
check "the status says how long (up to $(ck .closed.remembered_secs) s)" \
  eval '[ "$(ck .closed.remembered)" -ge 1 ] && [ "$(ck .closed.remembered_secs)" -le 20 ]'
while ((SECONDS - AWAY < 24)); do sleep 1; done
check "after check_remember it is refused" refused_at 8080
back

# Longer than a verdict holds: it outlives check_remember while the server
# is away, and counts no longer once it is back.
away 5 120
# (Nobody answers the ARP of c-site3 for its gateway now, the box neither:
# with a fixed entry c-site3 goes on asking the box, which decides.)
x c-site3 "ip neigh replace 10.44.0.1 lladdr $gw dev trunk0.44 nud permanent"
while ((SECONDS - AWAY < 15)); do sleep 1; done
r=$(x c-site3 "timeout 5 bash -c 'exec 3<>/dev/tcp/203.0.113.1/8080' 2>&1 && echo open" | tail -n 1)
check "with check_outage 120 TCP 8080 works 15 s later, past its check_remember of 5 s (${r##*: }; $(ck '"\(.closed.reason // "open"), \(.closed.remembered // 0) remembered"'); the gateway at c-site3: $(x c-site3 "ip -4 neigh show 10.44.0.1"))" \
  test "$r" = open
check "a new target does not" refused_at 8092
x c-site2 "nft 'insert rule ip pf pre tcp dport 8080 reject with tcp reset'"
x router "nft 'add rule inet st in ip daddr 203.0.113.1 tcp dport 8080 counter comment \"late8080\"'"
back
check "the server is back and forbids TCP 8080 now: it is refused" refused_at 8080
check "not one packet of that got out" eval '[ "$(strict_seen late8080)" = 0 ]'
x c-site2 "nft delete rule ip pf pre handle \$(nft -a list chain ip pf pre | awk '/dport 8080 /{print \$NF}')"
# (Its refusal is remembered for 5 s.)
wait_for 15 "let out again, it passes" opens 8080
x c-site3 "ip neigh del 10.44.0.1 dev trunk0.44" || true
expect_ping c-site3 10.44.0.1 "c-site3 finds its gateway by ARP again"
no_leak "while the server was away"
# An outage shorter than the wait: what began meanwhile gets through.
check "check_wait 5000" change --check-wait 5000
wait_eq 30 "site3 waits that long" 5000 ck .wait_ms
wait_for 30 "site2 has the change" in_sync site3 site2
outage on
x c-site3 "rm -f /tmp/late.txt; (timeout 12 bash -c 'exec 3<>/dev/tcp/203.0.113.1/8095' && echo open >/tmp/late.txt) >/dev/null 2>&1 &"
sleep 2
outage off
wait_for 12 "a connection begun during an outage of 2 s opens after it" \
  x c-site3 "grep -q open /tmp/late.txt"
check "check_wait 1000, check_remember 60 again" \
  change --check-wait 1000 --check-remember 60 --check-outage default
# The gateway goes and starts again: like any device it checks whether its
# address is free then, so no question of the box for it may say that the box
# takes it (an ARP probe does, from 0.0.0.0: up to 1.5.4 a gateway could give
# its address up). By IPv6 the kernel of c-site2 checks that itself. Then the
# gateway answers only the devices of its subnet (as with rp_filter = 1): it
# is asked in the name of c-site3, and only then. Nobody may learn anything
# wrong of c-site3 from that: not the gateway, not another device (c-site1), and
# not site2, whose MAC table and lane relay know the devices by their frames
# (this one comes from the box, but says so).
asked44() { x c-site2 "nft -j list table inet asked44; nft -j list table arp asked44" | jq -s "[.[].nftables[].rule? | select(.comment == \"$1\") | .expr[] | .counter? | select(.) | .packets] | add // 0"; }
at_site2() { x site2 "wanderlan macs --json" | jq -r '[.[] | select(.vlan == 44 and (.ips // [] | index("10.44.0.3"))) | .mac] | join(" ")'; }
client_vlan c-site1 44 10.44.0.11/24
expect_ping c-site1 10.44.0.3 "c-site1 knows c-site3"
x c-site2 "nft -f - <<'NFT'
table arp asked44 {
  chain in {
    type filter hook input priority 0
    arp operation request arp saddr ip 0.0.0.0 arp daddr ip 10.44.0.1 counter comment \"probe\"
    arp operation request arp saddr ip 192.0.0.170 arp daddr ip 10.44.0.1 counter comment \"nobody\"
    ether saddr != $dev arp operation request arp saddr ip 10.44.0.3 arp daddr ip 10.44.0.1 counter comment \"named\"
  }
}
table inet asked44 {
  chain in {
    type filter hook input priority 0
    iifname \"trunk0.44\" icmpv6 type nd-neighbor-solicit counter comment \"six\"
  }
  chain out {
    type filter hook output priority 0
    oifname \"trunk0.44\" icmpv6 type nd-neighbor-advert drop
  }
}
NFT"
# When each question for the IPv4 address left the box, and when its answer
# came. (Where none came for 200 ms the box asks again, and in the name of
# c-site3 too: so late it may be on a busy computer.)
x site3 "rm -f /tmp/asked44.*; (timeout 120 tcpdump -tt -e -l -nni \$(tun site2) 'arp or (vlan 44 and arp)' >/tmp/asked44.txt 2>/tmp/asked44.err &)
  for i in \$(seq 50); do grep -q 'listening on' /tmp/asked44.err && break; sleep 0.1; done"
# repeated44: each time the box did not leave it at one question, a line
# "<why>,<ms until the answer>,<ms until the one in the name of a device>":
# late (an answer to each, the first after 200 ms), lost (one without an
# answer), overlooked (answered in time), at-once (a device was named though
# the box had not waited).
repeated44() {
  x site3 "cat /tmp/asked44.txt" | awk '
    function ms(t) { return t == "" ? "-" : int((t - first) * 1000) }
    function ended(why) {
      if (named != "" && named - first < 0.19) why = "at-once"
      else if (answers < asked) why = "lost"
      else if (answer - first < 0.19) why = "overlooked"
      else why = "late"
      if (asked > 1 || named != "") print why "," ms(answer) "," ms(named)
      asked = answers = 0
      answer = named = ""
    }
    / who-has 10\.44\.0\.1 tell 192\.0\.0\.170/ {
      if (asked && $1 - first > 0.6) ended()
      if (!asked++) { first = $1; box = $2 }
    }
    / who-has 10\.44\.0\.1 .*tell 10\.44\.0\.3,/ && $2 == box && named == "" { named = $1 }
    / Reply 10\.44\.0\.1 is-at / && $4 == box "," && !answers++ { answer = $1 }
    END { if (asked) ended() }'
}
# (A changed setting asks for it at once.)
alone44=0
for i in {1..9}; do
  list=10.44.0.1
  ((i % 2 == 0)) || list+=,2001:db8:44::1
  n=$(asked44 nobody) named=$(asked44 named)
  check "the gateway $list" change --check-gateway $list
  wait_for 10 "it is asked for anew" eval '[ "$(asked44 nobody)" -gt '"$n"' ]'
  wait_for 10 "and known" eval 'ck ".gateways[0].mac" | grep -q :'
  check "site2 has the address of c-site3 at its own MAC address" test "$(at_site2)" = "$dev"
  [ "$(asked44 named)" != "$named" ] || alone44=$((alone44 + 1))
  sleep 1 # (the box asks for 600 ms at most: two rounds stay apart)
done
named=$(asked44 named)
check "it answers the box and is not asked in the name of a device ($alone44 of 9 times)" test "$alone44" -ge 5
seen=$(x site3 "grep -c 'tell 192\.0\.0\.170' /tmp/asked44.txt")
repeated=$(repeated44 | tr '\n' ' ')
check "the box asked again only where the answer took more than 200 ms ($seen questions seen; repeated: ${repeated:-none})" \
  eval '[ "$seen" -ge 9 ] && ! tr " " "\n" <<<"$repeated" | grep -v "^late," | grep -q .'
[ -z "$repeated" ] || x site3 "grep -F 10.44.0.1 /tmp/asked44.txt | tail -n 60" | cut -c1-200 | sed 's/^/      /'
x site3 "pkill -x tcpdump" || true
x c-site2 "ip addr del 10.44.0.1/24 dev trunk0.44"
tcp 8097 3 >/dev/null
wait_eq 60 "the gateway goes: closed" "no_gateway" ck '.closed.reason // "open"'
x site2 "rm -f /tmp/who44; (for i in {1..30}; do wanderlan macs --json; sleep 0.5; done >/tmp/who44) >/dev/null 2>&1 &"
# (It answers nobody meanwhile, so that site3 goes on asking.)
six=$(asked44 six)
check "its IPv6 address is there again each of 8 times, though site3 asks for it" \
  x c-site2 "for i in {1..8}; do
      ip -6 addr add 2001:db8:44::1/64 dev trunk0.44; sleep 2.3
      ip -6 addr show dev trunk0.44 | grep 2001:db8:44::1 | grep -vE 'tentative|dadfailed' || { ip -6 addr show dev trunk0.44; exit 1; }
      ip -6 addr del 2001:db8:44::1/64 dev trunk0.44
    done"
check "it did ask meanwhile ($(($(asked44 six) - six)) times)" test "$(asked44 six)" -gt $((six + 8))
check "closed all the time" test "$(ck '.closed.reason // "open"')" = no_gateway
named=$(($(asked44 named) - named))
check "it asked in the name of c-site3 too ($named times)" test "$named" -gt 5
who44=$(x site2 "cat /tmp/who44" | jq -r '[.[] | select(.vlan == 44 and (.ips // [] | index("10.44.0.3"))) | .mac] | join(" ")' 2>/dev/null | sort | uniq -c | xargs) || true
check "site2 had its address at its own MAC address all the time ($who44)" \
  eval '[[ "$who44" =~ ^[0-9]+\ '"$dev"'$ ]] && [ "${who44%% *}" -ge 15 ]'
known44() { x "$1" "ip -4 neigh show 10.44.0.3 dev trunk0.44"; }
check "c-site1 knows that by its own MAC address ($(known44 c-site1))" eval 'known44 c-site1 | grep -q "lladdr $dev "'
check "it asks for the IPv4 address all the time ($(asked44 nobody) times), and never as one that takes it" \
  eval '[ "$(asked44 nobody)" -gt 5 ] && [ "$(asked44 probe)" = 0 ]'
x c-site2 "nft add rule arp asked44 in arp saddr ip 192.0.0.170 counter drop
  ip addr add 10.44.0.1/24 dev trunk0.44; ip route replace 203.0.113.0/24 via 10.44.0.254 dev trunk0.44"
wait_for 30 "it is back and answers only the devices of its subnet: open again" strict_is open
wait_for 10 "TCP 8080 passes" opens 8080
check "it still was never asked as by one that takes its address" test "$(asked44 probe)" = 0
check "it knows c-site3 by its own MAC address ($(known44 c-site2))" eval 'known44 c-site2 | grep -q "lladdr $dev "'
client_vlan_del c-site1 44
# The gateway set answers no more, the server does.
check "a gateway nobody has" change --check-gateway 10.44.0.77
wait_eq 30 "closed, as none of them answers" "no_gateway" ck '.closed.reason // "open"'
check "nothing new leaves" refused_at 8080
check "the gateway again" change --check-gateway 10.44.0.1
wait_for 30 "open again" strict_is open
x c-site2 "nft delete table arp asked44; nft delete table inet asked44"
echo "    site3 closed and opened:"
x site3 "grep -E '(closed|open) for new connections' /var/log/wanderland.log | tail -n 20" | sed 's/^/      /' || true

begin "Strict breakout check: the daemon gone, its tables gone, fast and strict"

# load <seconds>: c-site3 opens connections all the time, to the forbidden
# ports, to one that passes, and to ports never asked for before.
load() {
  x c-site3 "(end=\$((SECONDS + $1)); n=20000
              while [ \$SECONDS -lt \$end ]; do
                for p in 8081 8082 8080 \$((n++)); do
                  (timeout 2 bash -c \"exec 3<>/dev/tcp/203.0.113.1/\$p\") >/dev/null 2>&1 &
                done
                sleep 0.05
              done) >/dev/null 2>&1 &"
}
streams 8103 8104
load 14
sleep 1
x site3 "kill -9 \$(cat /run/wanderland.pid); rm -f /run/wanderland.pid"
sleep 3
check "without the daemon a new target does not open" eval '! opens 8092 3'
x site3 "wl-daemon start"
wait_for 20 "its successor opens the breakout again" opens 8092
no_leak "while the daemon was killed"
x site3 "kill -STOP \$(cat /run/wanderland.pid)"
sleep 4
check "with the daemon halted a new target does not open" eval '! opens 8090 3'
sleep 4
x site3 "kill -CONT \$(cat /run/wanderland.pid)"
wait_for 20 "it goes on: the breakout is open" opens 8090
no_leak "while the daemon was halted"
wait_for 60 "the two connections that ran before lost nothing" streamed 8103 8104
load 40
for what in "delete table inet wanderlan-strict" "delete table inet wanderlan-breakout" "flush ruleset"; do
  x site3 "nft $what"
  wait_for 10 "nft $what: the tables come back at once" \
    x site3 "nft list table inet wanderlan-strict && nft list table inet wanderlan-breakout"
  wait_for 45 "TCP 8080 passes" opens 8080 3
  no_leak "after nft $what"
done
check "nothing left unmasked either" eval '[ "$(strict_seen unmasked)" = 0 ]'

# Between the two modes under load: in strict nothing forbidden leaves, and
# no running connection ends. (In fast mode the first packets do leave: the
# counter starts anew with each switch to strict.)
streams 8105 8106
for i in 1 2; do
  check "switch $i to fast" change --check-mode fast
  wait_eq 30 "site3 runs fast" "fast" ck .check_mode
  check "TCP 8080 passes" opens 8080
  check "switch $i to strict" change --check-mode strict
  wait_eq 30 "site3 runs strict" "strict" ck .check_mode
  wait_for 10 "open" strict_is open
  # (What fast mode let start is tested there and cut.)
  sleep 2
  before=$(strict_seen forbidden)
  load 4
  sleep 5
  after=$(strict_seen forbidden)
  check "nothing forbidden leaves in strict mode ($before, then $after)" test "$before" = "$after"
done
wait_for 60 "the connections that ran through the switches lost nothing" streamed 8105 8106

begin "Strict breakout check: a line that changes the order of the packets"

# One packet in fifty overtakes the 500 before it, both ways (12 ms at 500
# Mbit/s): running connections go through, with one transfer and with eight,
# on the fast path and off it, in strict mode as in fast mode. wl-xfer checks
# every byte and says so when a connection is reset.
hop=$(x router "ip -o -4 addr show | awk '/ 10\\.100\\.11\\./ {print \$2; exit}'")
order="netem delay 12ms reorder 2% rate 500mbit limit 20000"
x router "(timeout 600 wl-xfer -s 8110) >/dev/null 2>&1 & tc qdisc replace dev $hop root $order"
x site3 "tc qdisc replace dev $updev root $order"
transfer() { # transfer <connections>: 40 MB each way in all
  x c-site3 "timeout 110 wl-xfer 203.0.113.1 8110 $((40000000 / $1)) $1 1"
}
paths="on off"
if [[ $(jqs site3 '.breakout[0].fastpath') == "off: this kernel"* ]]; then
  info "this kernel has no fast path"
  paths="off"
fi
for mode in strict fast; do
  check "check_mode $mode" change --check-mode $mode
  wait_eq 30 "site3 runs $mode" "$mode" ck .check_mode
  for path in $paths; do
    check "the fast path $path" x site3 "wanderlan settings breakout-fastpath $path --confirm"
    wait_for 30 "site3 has it $path" x site3 "wanderlan breakout | grep -Eq 'fast path: $path'"
    wait_for 20 "TCP 8080 passes" opens 8080
    for n in 1 8; do
      from=$(date +%s%N)
      check "$mode, fast path $path: $n transfer(s) arrive whole, none is reset" transfer $n
      info "$mode, fast path $path, $n transfer(s): $((($(date +%s%N) - from) / 1000000)) ms"
    done
  done
done
x router "tc qdisc del dev $hop root; pkill -f 'wl-xfer -s'" || true
x site3 "tc qdisc del dev $updev root; wanderlan settings breakout-fastpath default --confirm" || true

begin "Strict breakout check: set by the box itself, and off again"

check "the network says fast, the box strict" \
  x site3 "wanderlan settings breakout-check-mode strict --confirm"
wait_eq 30 "site3 runs strict" "strict" ck .check_mode
check "the network still says fast" \
  x site3 "! site-entry site3 | grep -q 'check_mode = \"strict\"'"
before=$(strict_seen forbidden)
check "TCP 8081 is refused" refused_at 8081
after=$(strict_seen forbidden)
check "nothing of it left ($before, then $after)" test "$before" = "$after"
check "as the network says again" x site3 "wanderlan settings breakout-check-mode default --confirm"
wait_eq 30 "site3 runs fast" "fast" ck .check_mode
check "wanderlan breakout site3 44 off" x site3 "wanderlan breakout site3 44 off --confirm"
wait_for 30 "nothing of strict mode is left" \
  x site3 "! nft list table inet wanderlan-strict 2>/dev/null && ! nft list table inet wanderlan-breakout 2>/dev/null && ! ip rule show | grep -q 'proto 87'"
x router "nft delete table inet st; pkill -x nc" || true
x c-site2 "nft delete table ip pf; ip route del 203.0.113.0/24" || true
client_vlan_del c-site2 44
client_vlan_del c-site3 44
