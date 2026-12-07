# shellcheck shell=bash
# The pacer of a tunnel: a TCP transfer of 20 s from the client of site1 to
# that of site2 (VLAN 20) through their tunnel, with 2 % loss and 20 ms of
# delay on the hop between them (netem on the router, toward site2). site1
# measures it: no note, the segments it counts as sent again are those the
# sender sent again (TcpRetransSegs), its round trip is that of a ping
# through the tunnel. Its law acts (its phase leaves measure) and, after
# the losses over the budget (auto, 1 %), asks for wanderlan's fq, which then
# paces the tunnel. With the budget off the law stops, and fq drains and
# goes; auto again, a new law waits for the next connection. (After 10:
# site1 and site2 have a tunnel that carries VLAN 20.)

begin "The pacer measures and steers a TCP transfer through a tunnel with loss"

# pacer_of <site> <peer>: the pacer of the tunnel of <site> to <peer> (JSON).
pacer_of() { jqs "$1" ".peers[] | select(.name == \"$2\") | .pacer"; }
# pacer_is <site> <peer> <jq expression>: true for that pacer (the status
# read first, then checked).
pacer_is() {
  local p
  p=$(pacer_of "$1" "$2")
  jq -e "$3" <<<"$p" >/dev/null
}
# retrans_segs <svc>: the segments the TCP of <svc> sent again so far.
retrans_segs() { x "$1" "nstat -az TcpRetransSegs | awk '/TcpRetransSegs/ {print \$2}'"; }

vx=$(tunnel_of site1 site2)
hop=$(x router "ip -o -4 addr show to 10.100.2.254 | awk '{print \$2}'")
client_vlan c-site1 20 10.20.0.1/24
client_vlan c-site2 20 10.20.0.2/24
expect_ping c-site1 10.20.0.2 "VLAN 20: site1's client reaches site2's client"
wait_for 20 "site1 measures its tunnel to site2 ($vx): its pacer has no note" \
  pacer_is site1 site2 '.note == null and .budget_percent == 1'

check "netem on the hop toward site2 ($hop): 20 ms, 2 % loss" \
  x router "tc qdisc replace dev $hop root netem delay 20ms loss 2% limit 100000"
ping_ms=$(x c-site1 "ping -c 20 -i 0.2 -q 10.20.0.2 | awk -F/ '/^rtt/ {print \$5}'")
info "ping through the tunnel: ${ping_ms:-none} ms"

before=$(retrans_segs c-site1)
x c-site2 "iperf3 -s -D -1"
sleep 1
x c-site1 "iperf3 -c 10.20.0.2 -t 20" </dev/null >"$RUN_DIR/56-iperf.txt" 2>&1 &
transfer=$!
wait_for 15 "site1's law steers the transfer (its phase left measure)" \
  pacer_is site1 site2 '.steering == true and .phase != null and .phase != "measure"'
wait_for 20 "after losses over the budget fq paces the tunnel" \
  pacer_is site1 site2 '.paced == true and .retrans_segs_60s > 0'
qdisc=$(x site1 "tc qdisc show dev $vx root")
check "wanderlan's fq is the root qdisc of $vx" grep -q '^qdisc fq 5746: root' <<<"$qdisc"
sleep 5
during=$(pacer_of site1 site2)
wait "$transfer" || true
after=$(retrans_segs c-site1)
# (The ticks of an idle tunnel come once a second.)
sleep 2
final=$(pacer_of site1 site2)
info "iperf3: $(grep -E 'sender$' "$RUN_DIR/56-iperf.txt" | tail -n 1)"
info "pacer during the transfer: $(jq -c '{phase, window_bytes, edge_bytes, paced, rtt_ms, rtt_min_ms, in_flight_bytes}' <<<"$during")"
info "pacer after it: $(jq -c '{retrans_segs_60s, late_segs_60s, dsack_segs_60s, sent_segs_60s, retrans_percent_60s}' <<<"$final")"
check "the pacer still has no note" jq -e '.note == null' <<<"$final"

sender=$((${after:-0} - ${before:-0}))
counted=$(jq -r '.retrans_segs_60s // -1' <<<"$final")
off=$((counted > sender ? counted - sender : sender - counted))
allowed=$((sender / 10 > 5 ? sender / 10 : 5))
if [ "$sender" -gt 0 ] && [ "$counted" -ge 0 ] && [ "$off" -le "$allowed" ]; then
  pass "site1 counted $counted segments sent again, the sender $sender"
else
  fail "site1 counted $counted segments sent again, the sender $sender (allowed: $allowed apart)"
fi

rtt=$(jq -r '.rtt_ms // 0' <<<"$during")
if awk -v r="$rtt" -v p="${ping_ms:-0}" 'BEGIN {
  d = r - p; if (d < 0) d = -d; m = p / 4; if (m < 5) m = 5
  exit !(r > 0 && p > 0 && d <= m) }'; then
  pass "its smoothed round trip ($rtt ms) is that of the ping ($ping_ms ms)"
else
  fail "its smoothed round trip ($rtt ms) is not that of the ping (${ping_ms:-none} ms)"
fi

# Off: the law stops, what waits in fq drains, fq goes; auto again.
check "site1: the loss budget of its tunnel to site2 off" \
  x site1 "wanderlan settings loss-budget site2 off --confirm"
wait_for 20 "the law stops steering, and the status says why" \
  pacer_is site1 site2 '.steering == false and .why_not == "the loss budget is off"'
wait_for 20 "fq drains and goes from $vx" x site1 "! tc qdisc show dev $vx root | grep -q 'fq 5746:'"
check "site1: the loss budget auto again" \
  x site1 "wanderlan settings loss-budget site2 auto --confirm"
wait_for 20 "its law waits for the next connection, and the status says so" \
  pacer_is site1 site2 '.steering == false and .why_not == "no TCP through it since the loss budget is on again"'
x router "tc qdisc del dev $hop root" >/dev/null 2>&1 || true
