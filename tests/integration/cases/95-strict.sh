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
x router "for p in 8080 8081 8082 8090 8091 8092; do (timeout 1500 nc -lk \$p >/tmp/st\$p.txt) >/dev/null 2>&1 & done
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

x c-site2 "nft flush chain ip pf pre"
check "the firewall lets TCP 8082 out now: the remembered verdict still refuses it" refused_at 8082
no_leak "up to here"
x router "nft delete table inet st"
check "wanderlan breakout --forget 44" \
  x site3 "wanderlan breakout --forget 44 | grep -q 'VLANs 44 forgot its verdicts'"
check "the next connection passes" opens 8082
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
# away <check_remember> <check_outage>: TCP 8080 let through, then the
# server away; returns once site3 says so.
away() {
  check "check_remember $1, check_outage $2" change --check-remember "$1" --check-outage "$2"
  wait_eq 30 "site3 runs with them" "$1 ${2/default/$1} open" \
    ck '"\(.remember_secs) \(.outage_secs) \(if .closed then "closed" else "open" end)"'
  wait_for 10 "TCP 8080 is let through" opens 8080
  outage on
  AWAY=$SECONDS
  wait_for 20 "the server away: closed for new connections" strict_is closed
}
back() {
  outage off
  wait_for 10 "the server is back: open again" strict_is open
}
streams 8101 8102
away 60 0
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
while ((SECONDS - AWAY < 15)); do sleep 1; done
check "with check_outage 120 TCP 8080 works 15 s later, past its check_remember of 5 s" opens 8080
check "a new target does not" refused_at 8092
x c-site2 "nft 'insert rule ip pf pre tcp dport 8080 reject with tcp reset'"
x router "nft 'add rule inet st in ip daddr 203.0.113.1 tcp dport 8080 counter comment \"late8080\"'"
back
check "the server is back and forbids TCP 8080 now: it is refused" refused_at 8080
check "not one packet of that got out" eval '[ "$(strict_seen late8080)" = 0 ]'
x c-site2 "nft delete rule ip pf pre handle \$(nft -a list chain ip pf pre | awk '/dport 8080 /{print \$NF}')"
# (Its refusal is remembered for 5 s.)
wait_for 15 "let out again, it passes" opens 8080
no_leak "while the server was away"
# An outage shorter than the wait: what began meanwhile gets through.
check "check_wait 5000" change --check-wait 5000
wait_eq 30 "site3 waits that long" 5000 ck .wait_ms
outage on
x c-site3 "rm -f /tmp/late.txt; (timeout 12 bash -c 'exec 3<>/dev/tcp/203.0.113.1/8092' && echo open >/tmp/late.txt) >/dev/null 2>&1 &"
sleep 2
outage off
wait_for 12 "a connection begun during an outage of 2 s opens after it" \
  x c-site3 "grep -q open /tmp/late.txt"
check "check_wait 1000, check_remember 60 again" \
  change --check-wait 1000 --check-remember 60 --check-outage default
# The gateway set answers no more, the server does.
check "a gateway nobody has" change --check-gateway 10.44.0.77
wait_eq 30 "closed, as none of them answers" "no_gateway" ck '.closed.reason // "open"'
check "nothing new leaves" refused_at 8080
check "the gateway again" change --check-gateway 10.44.0.1
wait_for 30 "open again" strict_is open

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
  sleep 1
  wait_for 45 "nft $what: the tables come back, TCP 8080 passes" \
    eval 'x site3 "nft list table inet wanderlan-strict && nft list table inet wanderlan-breakout" && opens 8080 3'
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
