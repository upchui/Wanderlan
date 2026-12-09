# shellcheck shell=bash
# The lane relay (an experiment, WANDERLAN_LANE_RELAY=1 on both boxes), its
# first stage: the legs. natc1 joins site2 (encrypted) and asks for three
# lanes; both run the relay with one warm leg each way. Each leg is one
# MPTCP connection with exactly one subflow per lane: the first to port
# 51824 over wlgx, the joins of the lane client (natc1) to 51825 over wlgx1
# and 51826 over wlgx2; site2's joins are refused at natc1. Its second
# stage, the interception: both boxes have the relay's namespace (the
# daemons start with every capability, as the drop-in grants
# CAP_SYS_ADMIN), a veth per VLAN of the tunnel, and the programs of the
# tunnel between them split into it (B1 out, B2 in), not those of site2's
# tunnel to site1. Its third stage, the splits: a connection of natc1's
# client to site2's ends at natc1, rides one leg to site2, which connects
# on as the client; 64 MiB each way arrive byte-exact, a half close
# passes, a server that speaks first is heard, a closed port resets the
# client's connection (which natc1 had taken), and the daemons (strace)
# touch the spliced sockets with nothing but the header and its reply.
# Without the variable nothing of it is there, and the box with it does
# not relay to one without. (After 10; natc1 leaves site2 again at the
# end. Skipped on a kernel without MPTCP.)

relay_peer96() { # relay_peer96 <site> <peer> <jq expression on the peer>
  jqs "$1" ".peers[] | select(.name == \"$2\") | $3"
}
relay_state96() {
  relay_peer96 "$1" "$2" '"\(.identity_state) \(if .encrypted then "wg" else .tunnel end) \(.port_state)"'
}
relay_inner96() { # relay_inner96 <box>: its inner address (wlgx)
  local a
  a=$(x "$1" "ip -4 -o addr show dev wlgx | awk '{print \$4; exit}'")
  echo "${a%/*}"
}
# relay_legs96 <box>: its legs, one line each (sorted): the relay port of
# each subflow (the port of the box that listens), then who opened the leg
# (out: this box, in: the other). Subflows are grouped by their MPTCP
# connection (the local token ss shows).
relay_legs96() {
  local out
  out=$(x "$1" "ss -tniH state established '( sport >= :51824 and sport <= :51827 ) or ( dport >= :51824 and dport <= :51827 )'")
  awk '
    /^[^ \t]/ { l = $(NF - 1); p = $NF; next }
    match($0, /token:[0-9a-f]+\(id:[0-9]+\)\/[0-9a-f]+/) {
      t = substr($0, RSTART, RLENGTH); sub(/.*\//, "", t)
      n = split(l, la, ":"); lp = la[n]
      n = split(p, pa, ":"); pp = pa[n]
      port = (lp >= 51824 && lp <= 51827) ? lp : pp
      print t, port
      if (pp == 51824) print t, "out"
      if (lp == 51824) print t, "in"
    }' <<<"$out" | sort -k1,1 -k2,2 |
    awk '$1 != cur { if (cur != "") print line; cur = $1; line = $2; next } { line = line " " $2 }
         END { if (cur != "") print line }' | sort
}
# relay_dev96 <box> <from> <to> <sport> <dport>: the device TCP between
# them leaves by
relay_dev96() {
  x "$1" "ip -o route get $3 from $2 ipproto tcp sport $4 dport $5" | grep -o 'dev [^ ]*' | cut -d' ' -f2
}
relay_rules96() { x "$1" "ip rule show | grep -c '^109[0-7]:.*ipproto tcp' || true"; }
relay_log96() { # relay_log96 <box> <text>: lines of the log with it
  x "$1" "grep -cF -- '$2' /var/log/wanderland.log || true"
}

begin "Lane relay: one MPTCP connection per leg, one subflow per lane"

if ! x site2 "[ \"\$(cat /proc/sys/net/mptcp/enabled 2>/dev/null)\" = 1 ]"; then
  info "this kernel has no MPTCP (net.mptcp.enabled): the lane relay is not checked"
  return 0
fi
limits_natc1=$(x natc1 "ip mptcp limits show")
limits_site2=$(x site2 "ip mptcp limits show")
relay_env="WANDERLAN_LANE_RELAY=1 WANDERLAN_LANE_RELAY_POOL=1"
xp natc1 "$relay_env wl-daemon restart"
xp site2 "$relay_env wl-daemon restart"
wait_for 30 "natc1: the daemon runs" x natc1 "wanderlan status --json"
wait_for 30 "site2: the daemon runs" x site2 "wanderlan status --json"
for s in natc1 site2; do
  check "$s: the relay passed its checks (MPTCP, the path manager)" \
    x "$s" "grep -q 'WANDERLAN_LANE_RELAY: an experiment' /var/log/wanderland.log"
done
xq natc1 "wanderlan reset --yes"
known=$(jqs site2 '[.sites[] | select(.name == "natc1")] | length')
if [ "$known" != 0 ]; then
  check "site2 removes natc1" x site2 "wanderlan site remove natc1 --confirm"
fi
code=$(x site2 "wanderlan invite --name natc1" | awk '$1 == "wanderlan" && $2 == "join" {print $4; exit}')
out=$(x natc1 "wanderlan join 10.100.2.10 $code" 2>&1)
if grep -q 'Done: "natc1" is part of the network' <<<"$out"; then
  pass "natc1 joined site2 through the NAT"
else
  fail "unexpected join output of natc1: $out"
fi
check "site2 takes natc1 online" x site2 "wanderlan online natc1 --confirm"
wait_eq 90 "site2: the tunnel to natc1 runs through WireGuard" "confirmed wg up" relay_state96 site2 natc1
wait_eq 30 "natc1: its tunnel to site2 too" "confirmed wg up" relay_state96 natc1 site2
check "natc1 sets three lanes for its tunnel to site2" x natc1 "wanderlan settings lanes site2 3 --confirm"
wait_eq 60 "natc1 and site2 agree on three lanes" 3 relay_peer96 natc1 site2 '.wireguard.lanes.agreed // 1'
wait_eq 120 "natc1: its lanes 1 and 2 shook hands" "up up" \
  relay_peer96 natc1 site2 '[.wireguard.lanes.lanes[]?.state] | join(" ")'
n1=$(relay_inner96 natc1)
s2=$(relay_inner96 site2)
info "inner addresses: natc1 $n1, site2 $s2"

for s in natc1 site2; do
  own=$n1
  [ "$s" = site2 ] && own=$s2
  wait_eq 30 "$s: the path manager's signal endpoints at $own, ports 51825 to 51827" 3 \
    eval "x $s \"ip mptcp endpoint show | grep -c '^$own port 5182[567] .*signal'\""
  check "$s: its limits are 6 subflows, 3 announcements taken" \
    x "$s" "ip mptcp limits show | grep -q 'add_addr_accepted 3 subflows 6'"
  check "$s: 8 rules by TCP port (prefs 1090 to 1097)" test "$(relay_rules96 "$s")" = 8
  check "$s: every lane table is unreachable but for the relay's peers" \
    x "$s" "for t in 1464270848 1464270849 1464270850 1464270851; do ip route show table \$t | grep -q '^unreachable 240.0.0.0/5' || exit 1; done"
done
# (The relay's tick after the lanes take flows routes them: within a second.)
wait_for 30 "natc1: lane 1's table leads to site2 over wlgx1, from its inner address, MTU 1420" \
  x natc1 "ip route show table 1464270849 | grep -q '^$s2 dev wlgx1 .*src $n1 .*mtu 1420'"
check "natc1: the join guard refuses site2's joins (natc1 is the lane client)" \
  x natc1 "nft list chain ip wanderlan relay-in | grep -q 'ip saddr $s2 tcp dport 51825-51827'"
check "site2: no join guard (it is no lane client)" \
  x site2 "! nft list chain ip wanderlan relay-in"

want=$'51824 51825 51826 in\n51824 51825 51826 out'
wait_eq 90 "natc1: one leg each way, each one MPTCP connection with a subflow to 51824, 51825 and 51826" \
  "$want" relay_legs96 natc1
wait_eq 30 "site2: the same legs" "$want" relay_legs96 site2
# relay_devs96 <box> <own> <peer>: the devices the subflows of lanes 1 and
# 2 leave by, then those of the first ones (out and in). The lane client's
# joins go to the server's ports, the server answers from them.
relay_devs96() {
  local box=$1 own=$2 peer=$3 dir got="" port
  if [ "$box" = natc1 ]; then dir=dport; else dir=sport; fi
  for port in 51825 51826; do
    if [ "$dir" = dport ]; then
      got+="$(relay_dev96 "$box" "$own" "$peer" 40000 "$port") "
    else
      got+="$(relay_dev96 "$box" "$own" "$peer" "$port" 40000) "
    fi
  done
  echo "$got$(relay_dev96 "$box" "$own" "$peer" 40000 51824) $(relay_dev96 "$box" "$own" "$peer" 51824 40000)"
}
for box in natc1 site2; do
  own=$n1 peer=$s2
  [ "$box" = site2 ] && own=$s2 peer=$n1
  wait_eq 30 "$box: the subflows of lanes 1 and 2 leave by wlgx1 and wlgx2, the first ones by wlgx" \
    "wlgx1 wlgx2 wlgx wlgx" relay_devs96 "$box" "$own" "$peer"
done
wait_for 30 "natc1: site2 is ready for the relay" \
  x natc1 "grep -q 'Lane relay: $s2 is ready' /var/log/wanderland.log"
client_vlan c-natc1 20 10.20.0.31/24
client_vlan c-site2 20 10.20.0.2/24
expect_ping c-natc1 10.20.0.2 "VLAN 20: natc1 reaches site2's client through the tunnel"
client_vlan c-site1 20 10.20.0.1/24
expect_ping c-site2 10.20.0.1 "VLAN 20: site2's other tunnel (to site1) carries on"
check "site2 opened no leg to site1 (no lanes there)" \
  test "$(relay_legs96 site2 | grep -c .)" = 2

begin "Lane relay: the interception (its namespace, veths and programs)"

for s in natc1 site2; do
  check "$s: the relay intercepts (its namespace, maps and programs are there)" \
    x "$s" "grep -q 'Lane relay: intercepts the new TCP connections' /var/log/wanderland.log"
  wait_for 30 "$s: a veth of the relay for VLAN 20" \
    x "$s" "grep -q 'for VLAN 20 of bridge' /var/log/wanderland.log"
  check "$s: the relay's veths (wlr*) are here, their far ends (rv*) are not" \
    x "$s" "ip -o link show | grep -q ' wlr[0-9]*@' && ! ip -o link show | grep -q ' rv[0-9]*@'"
done
relay_hooked96() { # relay_hooked96 <box> <peer site> <peer's inner address>
  x "$1" "t=\$(tun $2); wl-hooks \$t egress | grep -q ' relay=$3' && wl-hooks \$t ingress | grep -qE ' relay( |\$)'"
}
wait_for 30 "natc1: the programs of its tunnel to site2 split into the relay (out) and let its replies pass (in)" \
  relay_hooked96 natc1 site2 "$s2"
wait_for 30 "site2: those of its tunnel to natc1 too" relay_hooked96 site2 natc1 "$n1"
check "site2: those of its tunnel to site1 (no relay there) have none of it" \
  x site2 "t=\$(tun site1); ! wl-hooks \$t egress | grep -q relay && ! wl-hooks \$t ingress | grep -q relay"
x c-site2 "rm -f /tmp/relay96.txt; (timeout 30 nc -l 5096 > /tmp/relay96.txt) >/dev/null 2>&1 & sleep 1"
check "VLAN 20: a TCP connection of natc1's client to site2's goes through" \
  x c-natc1 "echo relay96 | timeout 10 nc -N 10.20.0.2 5096"
wait_for 10 "VLAN 20: site2's client got its data" x c-site2 "grep -q relay96 /tmp/relay96.txt"

begin "Lane relay: a device's connection rides one leg, its payload spliced in the kernel"

relay_count96() { # relay_count96 <box> <regex>: lines of the log that match
  x "$1" "grep -cE -- '$2' /var/log/wanderland.log || true"
}
# relay_once96: a connection of natc1's client to site2's that natc1 splits
# (its log has one more split that ended).
relay_once96() {
  local before
  before=$(relay_count96 natc1 "Lane relay: split .* over $s2 ended")
  x c-site2 "(timeout 10 nc -l 5195 >/dev/null) >/dev/null 2>&1 & sleep 0.5"
  x c-natc1 "echo once | timeout 5 nc -N 10.20.0.2 5195" || return 1
  sleep 1
  [ "$(relay_count96 natc1 "Lane relay: split .* over $s2 ended")" -gt "$before" ]
}
for s in natc1 site2; do
  check "$s: it splits (its splice workers run)" \
    x "$s" "grep -q 'Lane relay: splits a device' /var/log/wanderland.log"
done
wait_for 60 "natc1 splits a connection of its client to site2's (ready, B1 there)" relay_once96
check "site2 connected it on for natc1" \
  test "$(relay_count96 site2 "Lane relay: split .*:5195 \\(VLAN 20\\) for $n1 ended")" -gt 0

x c-natc1 "head -c 64M /dev/urandom > /tmp/up96.bin; head -c 4M /tmp/up96.bin > /tmp/hc96.bin"
x c-site2 "head -c 64M /dev/urandom > /tmp/down96.bin"
up_sum=$(x c-natc1 "sha256sum < /tmp/up96.bin | cut -c1-64")
hc_sum=$(x c-natc1 "sha256sum < /tmp/hc96.bin | cut -c1-64")
down_sum=$(x c-site2 "sha256sum < /tmp/down96.bin | cut -c1-64")
# The daemons under strace (all threads) while the bytes go: what they read
# and write, and what they splice.
for s in natc1 site2; do
  xp "$s" "rm -f /tmp/strace96.txt; (strace -f -qq -y -s 0 -o /tmp/strace96.txt \
    -e trace=read,write,readv,writev,pread64,pwrite64,recvfrom,sendto,recvmsg,sendmsg,recvmmsg,sendmmsg,splice \
    -p \$(cat /run/wanderland.pid) >/dev/null 2>&1 &); sleep 2"
done
lanes96() { # lanes96 <box>: the bytes sent by wlgx, wlgx1, wlgx2
  x "$1" "for d in wlgx wlgx1 wlgx2; do cat /sys/class/net/\$d/statistics/tx_bytes; done | tr '\n' ' '"
}
read -r -a lanes_before <<<"$(lanes96 natc1)"
x c-site2 "rm -f /tmp/up96.out; (timeout 300 nc -l 5196 > /tmp/up96.out) >/dev/null 2>&1 & sleep 1"
check "VLAN 20: 64 MiB from natc1's client to site2's" \
  x c-natc1 "timeout 300 nc -N 10.20.0.2 5196 < /tmp/up96.bin"
wait_eq 30 "VLAN 20: they arrived byte-exact (sha256)" "$up_sum" \
  x c-site2 "sha256sum < /tmp/up96.out | cut -c1-64"
read -r -a lanes_after <<<"$(lanes96 natc1)"
info "natc1 sent by wlgx, wlgx1, wlgx2 meanwhile (MiB): $(for i in 0 1 2; do
  printf '%s ' $(((lanes_after[i] - lanes_before[i]) >> 20)); done)"
x c-site2 "(timeout 300 nc -l -N 5197 < /tmp/down96.bin) >/dev/null 2>&1 & sleep 1"
check "VLAN 20: 64 MiB from site2's client back to natc1's" \
  x c-natc1 "rm -f /tmp/down96.out; timeout 300 nc 10.20.0.2 5197 < /dev/null > /tmp/down96.out"
check "VLAN 20: they arrived byte-exact (sha256)" \
  test "$(x c-natc1 "sha256sum < /tmp/down96.out | cut -c1-64")" = "$down_sum"
# A half close: the server answers (the sum of what it got) after the
# client's end of sending.
x c-site2 "(timeout 120 busybox nc -l -p 5198 -e sha256sum) >/dev/null 2>&1 & sleep 1"
check "VLAN 20: after its half close the client still gets the server's answer" \
  x c-natc1 "rm -f /tmp/hc96.out; timeout 120 nc -N 10.20.0.2 5198 < /tmp/hc96.bin > /tmp/hc96.out"
check "VLAN 20: the answer is the sum of its 4 MiB" \
  test "$(x c-natc1 "cut -c1-64 /tmp/hc96.out")" = "$hc_sum"
x c-site2 "(timeout 30 busybox nc -l -p 5194 -e echo relay96-banner) >/dev/null 2>&1 & sleep 1"
check "VLAN 20: a server that speaks first is heard" \
  eval "x c-natc1 'timeout 15 nc 10.20.0.2 5194 < /dev/null' | grep -q relay96-banner"
out=$(x c-natc1 "timeout 15 bash -c 'exec 3<>/dev/tcp/10.20.0.2/5199 || exit 3; cat <&3'" 2>&1)
if grep -q "reset by peer" <<<"$out"; then
  pass "VLAN 20: a closed port: the client's connection (natc1 took it) is reset"
else
  fail "VLAN 20: a closed port: expected a reset of the client's connection, got: $out"
fi
for port in 5196 5197 5198 5194; do
  wait_for 15 "natc1: the split to port $port ended in order" \
    eval "[ \"\$(relay_count96 natc1 'Lane relay: split .*:$port \\(VLAN 20\\) over $s2 ended:')\" -gt 0 ]"
done
check "natc1: the 64 MiB to the server went through the split" \
  test "$(relay_count96 natc1 ":5196 \\(VLAN 20\\) over $s2 ended: 64.0 MiB to the server")" -gt 0
check "site2: and the 64 MiB to the device" \
  test "$(relay_count96 site2 ":5197 \\(VLAN 20\\) for $n1 ended: 0 bytes to the server, 64.0 MiB to the device")" -gt 0
wait_for 15 "natc1: the split to the closed port was refused by site2" \
  eval "[ \"\$(relay_count96 natc1 ':5199 \\(VLAN 20\\) over $s2 refused by $s2 \\(refused\\)')\" -gt 0 ]"
check "site2: its connect to the closed port was refused" \
  test "$(relay_count96 site2 ":5199 \\(VLAN 20\\) for $n1: refused")" -gt 0
# relay_strace96 <box>: of the sockets its daemon spliced, how many, how
# many of them it read or wrote more than a header and its reply on (96 and
# 8 bytes, a hello and a split each at most) or more than 96 bytes at once,
# and the MiB it spliced.
relay_strace96() {
  xp "$1" "pkill -INT -x strace; sleep 2; awk '
    function ret(s) { return match(s, /\\) += [0-9]+\$/) ? substr(s, RSTART + index(substr(s, RSTART), \"=\") + 1) + 0 : 0 }
    /splice\\(|splice resumed/ {
      s = \$0
      while (match(s, /socket:\\[[0-9]+\\]/)) { spliced[substr(s, RSTART + 8, RLENGTH - 9)] = 1; s = substr(s, RSTART + RLENGTH) }
      moved += ret(\$0)
      next
    }
    match(\$0, /(read|write|readv|writev|pread64|pwrite64|recvfrom|sendto|recvmsg|sendmsg|recvmmsg|sendmmsg)\\([0-9]+<socket:\\[[0-9]+\\]>/) {
      t = substr(\$0, RSTART, RLENGTH); sub(/.*socket:\\[/, \"\", t); sub(/\\]>/, \"\", t)
      n = ret(\$0); bytes[t] += n; if (n > most[t]) most[t] = n
    }
    END {
      for (t in spliced) { k++; if (bytes[t] > 208 || most[t] > 96) bad++ }
      printf \"%d %d %d\\n\", k, bad, moved / 1048576
    }' /tmp/strace96.txt"
}
for s in natc1 site2; do
  read -r socks bad mib <<<"$(relay_strace96 "$s")"
  info "$s: spliced $mib MiB on $socks sockets; more than header and reply on $bad"
  check "$s: its daemon spliced the bytes (at least 128 MiB, both ways)" test "${mib:-0}" -ge 128
  check "$s: it read and wrote no payload on the spliced sockets (only header and reply)" \
    test "${socks:-0}" -ge 8 -a "${bad:-1}" = 0
done

begin "Lane relay: off without the variable, nothing relayed to a box without it"

fails=$(relay_log96 site2 "Lane relay: no leg to $n1")
x natc1 "wl-daemon restart"
wait_for 30 "natc1: the daemon runs again" x natc1 "wanderlan status --json"
wait_eq 60 "natc1: no MPTCP endpoints" 0 eval "x natc1 'ip mptcp endpoint show | grep -c . || true'"
check "natc1: the limits are back ($limits_natc1)" test "$(x natc1 'ip mptcp limits show')" = "$limits_natc1"
check "natc1: no rules by TCP port" test "$(relay_rules96 natc1)" = 0
check "natc1: no routes in the lane tables" \
  x natc1 "! ip route show table 1464270849 | grep -q ."
check "natc1: no chains of the relay" x natc1 "! nft list ruleset | grep -q 'relay-'"
check "natc1: no record of the relay" x natc1 "! test -e /var/lib/wanderlan/relay.json"
check "natc1: the relay did not start" \
  test "$(relay_log96 natc1 'WANDERLAN_LANE_RELAY: an experiment')" = 1
check "natc1: no veths of the relay" x natc1 "! ip -o link show | grep -q ' wlr[0-9]*@'"
check "natc1: no pins of the relay's maps" x natc1 "! test -e /sys/fs/bpf/wanderlan/relay"
check "natc1: the programs of its tunnel to site2 split nothing" \
  x natc1 "t=\$(tun site2); ! wl-hooks \$t egress | grep -q relay && ! wl-hooks \$t ingress | grep -q relay"
wait_eq 90 "site2: no legs to natc1 any more" "" relay_legs96 site2
wait_for 90 "site2: natc1 does not answer its legs, nothing is relayed to it" \
  eval "[ \"\$(relay_log96 site2 'Lane relay: no leg to $n1')\" -gt \"${fails:-0}\" ]"
x site2 "wl-daemon restart"
wait_for 30 "site2: the daemon runs again" x site2 "wanderlan status --json"
wait_eq 60 "site2: no MPTCP endpoints" 0 eval "x site2 'ip mptcp endpoint show | grep -c . || true'"
check "site2: the limits are back ($limits_site2)" test "$(x site2 'ip mptcp limits show')" = "$limits_site2"
check "site2: no rules by TCP port" test "$(relay_rules96 site2)" = 0
check "site2: no chains of the relay" x site2 "! nft list ruleset | grep -q 'relay-'"
check "site2: no veths of the relay" x site2 "! ip -o link show | grep -q ' wlr[0-9]*@'"

xq natc1 "wanderlan reset --yes"
check "site2 removes natc1" x site2 "wanderlan site remove natc1 --confirm"
wait_eq 60 "site2 has no tunnel to natc1 any more" "" eval "x site2 'tun natc1'"
client_vlan_del c-natc1 20
