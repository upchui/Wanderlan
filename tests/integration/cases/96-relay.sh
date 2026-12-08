# shellcheck shell=bash
# The lane relay (an experiment, WANDERLAN_LANE_RELAY=1 on both boxes), its
# first stage: the legs. natc1 joins site2 (encrypted) and asks for three
# lanes; both run the relay with one warm leg each way. Each leg is one
# MPTCP connection with exactly one subflow per lane: the first to port
# 51824 over wlgx, the joins of the lane client (natc1) to 51825 over wlgx1
# and 51826 over wlgx2; site2's joins are refused at natc1. Without the
# variable nothing of it is there, and the box with it does not relay to
# one without. (After 10; natc1 leaves site2 again at the end. Skipped on
# a kernel without MPTCP.)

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
x natc1 "$relay_env wl-daemon restart"
x site2 "$relay_env wl-daemon restart"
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
check "natc1: lane 1's table leads to site2 over wlgx1, from its inner address, MTU 1420" \
  x natc1 "ip route show table 1464270849 | grep -q '^$s2 dev wlgx1 .*src $n1 .*mtu 1420'"
check "natc1: the join guard refuses site2's joins (natc1 is the lane client)" \
  x natc1 "nft list chain ip wanderlan relay-in | grep -q 'ip saddr $s2 tcp dport 51825-51827'"
check "site2: no join guard (it is no lane client)" \
  x site2 "! nft list chain ip wanderlan relay-in"

want=$'51824 51825 51826 in\n51824 51825 51826 out'
wait_eq 90 "natc1: one leg each way, each one MPTCP connection with a subflow to 51824, 51825 and 51826" \
  "$want" relay_legs96 natc1
wait_eq 30 "site2: the same legs" "$want" relay_legs96 site2
for box in natc1 site2; do
  own=$n1 peer=$s2
  [ "$box" = site2 ] && own=$s2 peer=$n1
  # The lane client's joins go to the server's ports, the server answers
  # from them.
  if [ "$box" = natc1 ]; then dir=dport; else dir=sport; fi
  got=""
  for port in 51825 51826; do
    if [ "$dir" = dport ]; then
      got+="$(relay_dev96 "$box" "$own" "$peer" 40000 "$port") "
    else
      got+="$(relay_dev96 "$box" "$own" "$peer" "$port" 40000) "
    fi
  done
  got+="$(relay_dev96 "$box" "$own" "$peer" 40000 51824) $(relay_dev96 "$box" "$own" "$peer" 51824 40000)"
  check "$box: the subflows of lanes 1 and 2 leave by wlgx1 and wlgx2, the first ones by wlgx ($got)" \
    test "$got" = "wlgx1 wlgx2 wlgx wlgx"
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
wait_eq 90 "site2: no legs to natc1 any more" "" relay_legs96 site2
wait_for 90 "site2: natc1 does not answer its legs, nothing is relayed to it" \
  eval "[ \"\$(relay_log96 site2 'Lane relay: no leg to $n1')\" -gt \"${fails:-0}\" ]"
x site2 "wl-daemon restart"
wait_for 30 "site2: the daemon runs again" x site2 "wanderlan status --json"
wait_eq 60 "site2: no MPTCP endpoints" 0 eval "x site2 'ip mptcp endpoint show | grep -c . || true'"
check "site2: the limits are back ($limits_site2)" test "$(x site2 'ip mptcp limits show')" = "$limits_site2"
check "site2: no rules by TCP port" test "$(relay_rules96 site2)" = 0
check "site2: no chains of the relay" x site2 "! nft list ruleset | grep -q 'relay-'"

xq natc1 "wanderlan reset --yes"
check "site2 removes natc1" x site2 "wanderlan site remove natc1 --confirm"
wait_eq 60 "site2 has no tunnel to natc1 any more" "" eval "x site2 'tun natc1'"
client_vlan_del c-natc1 20
