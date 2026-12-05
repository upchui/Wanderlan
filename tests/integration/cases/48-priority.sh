# shellcheck shell=bash
# VLAN priority in the shaper, after case 20 (five sites, clients in VLAN
# 20): site3 shapes its tunnels and makes VLAN 20 voice. Its cake gets four
# tins (diffserv4), the program of the tunnel to site4 gives the frames of
# VLAN 20 the priority of the Voice tin, and pings from c-site3 to c-site4
# land there. Without the class, one tin again.

begin "VLAN priority: the classes of the VLANs in the shaper"

TUN4=$(tunnel_of site3 site4)
# tin_packets <column>: the packets of a tin of the cake on the tunnel to
# site4 (tc lists Bulk, Best Effort, Video, Voice: columns 2 to 5).
tin_packets() {
  local n
  n=$(x site3 "tc -s qdisc show dev $TUN4 root | awk '\$1 == \"pkts\" { print \$$1 }'")
  echo "${n:-0}"
}

if x site3 "tc qdisc add dev lo root handle 99: cake && tc qdisc del dev lo root"; then
  said=$(x site3 "wanderlan settings priority 20 voice --confirm" 2>&1)
  check "site3: priority 20 voice, without a shaper: no effect, and it says so" \
    grep -q "VLAN 20 is voice in the shaper (no effect while shape is off)" <<<"$said"
  check "the setting is in local.toml" \
    x site3 "grep -A1 -x '\[priority\]' /etc/wanderlan/local.toml | grep -qx '20 = \"voice\"'"
  check "no class in the program without a shaper" x site3 "! wl-hooks $TUN4 egress | grep -q prio="
  check "site3: shape 100mbit" x site3 "wanderlan settings shape 100mbit --confirm"
  wait_for 20 "cake on $TUN4 with four tins (diffserv4)" \
    x site3 "tc qdisc show dev $TUN4 root | grep -q 'cake 574c: root .*bandwidth 100Mbit diffserv4 '"
  wait_for 20 "the program of the tunnel to site4 gives VLAN 20 its class (prio=20:voice)" \
    x site3 "wl-hooks $TUN4 egress | grep -qE ' prio=20:voice( |$)'"
  before=$(tin_packets 5)
  x c-site3 "ping -q -c 50 -i 0.02 -W 1 10.20.0.12" >/dev/null 2>&1 || true
  voice=$(tin_packets 5)
  check "the pings of VLAN 20 went through the Voice tin ($before, then $voice packets)" \
    eval '[ "$((voice - before))" -ge 50 ]'
  check "and not through Best Effort" eval '[ "$(tin_packets 3)" -lt 50 ]'

  check "site3: priority 20 default" x site3 "wanderlan settings priority 20 default --confirm"
  wait_for 20 "one tin again (besteffort), changed in place" \
    x site3 "tc qdisc show dev $TUN4 root | grep -q 'cake 574c: root .*bandwidth 100Mbit besteffort '"
  check "no class in the program any more" x site3 "! wl-hooks $TUN4 egress | grep -q prio="
  x site3 "wanderlan settings shape default --confirm" >/dev/null
  wait_for 20 "the shaper is gone again" x site3 "! tc qdisc show | grep -q 'cake 574c:'"
else
  info "this kernel has no cake (sch_cake): no classes expected"
fi
