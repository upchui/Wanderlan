# shellcheck shell=bash
# Broadcast storm control, after case 20 (five sites, clients in VLAN 20):
# site3 lets at most 50 broadcast and multicast frames per second of a VLAN
# into each tunnel. A flood of broadcasts from its client fills the drop
# counter of VLAN 20 toward site4, the log warns and `wanderlan check`
# too; ARP still works. VLAN 20 without a limit of its own lets it pass.

begin "Broadcast storm control: a limit per VLAN and tunnel"

TUN4=$(tunnel_of site3 site4)
storm_token() { x site3 "wl-hooks $TUN4 egress | grep -qE ' $1( |$)'"; }
# drops <site> <peer> <vlan>: what the status says was dropped (0: none).
drops() {
  local n
  n=$(jqs "$1" "[.peers[] | select(.name == \"$2\") | .storm_drops[]? | select(.vlan == $3) | .dropped] | add // 0")
  echo "${n:-0}"
}
# 500 broadcasts in 0.8 s: without the preload (-l), ping waits for the
# replies nobody sends to broadcasts and sends 100 a second.
flood() { x c-site3 "ping -b -q -l 100 -i 0.002 -c 500 -W 1 10.20.0.255" >/dev/null 2>&1 || true; }

lines=$(daemon_log_lines site3)
check "site3: storm 50" x site3 "wanderlan settings storm 50 --confirm"
check "the setting is in local.toml" x site3 "grep -qx 'storm = 50' /etc/wanderlan/local.toml"
wait_for 20 "the program of the tunnel to site4 limits broadcasts (storm=50)" storm_token "storm=50"
check "nothing dropped yet" eval '[ "$(drops site3 site4 20)" = 0 ]'

flood
wait_for 10 "a flood from c-site3 (500 broadcasts in a second): drops in VLAN 20 toward site4" \
  eval '[ "$(drops site3 site4 20)" -gt 100 ]'
n=$(drops site3 site4 20)
check "most of the flood is dropped, the limit passes ($n of 500 dropped)" eval '[ "$n" -ge 300 ] && [ "$n" -le 480 ]'
check "toward site5 too (a count per tunnel)" eval '[ "$(drops site3 site5 20)" -ge 300 ]'
check "wanderlan status names the drops" \
  x site3 "wanderlan status | grep -q 'broadcasts dropped (storm): VLAN 20: [0-9]* (now)'"
check "wanderlan check warns" x site3 "wanderlan check | grep -q 'broadcast storm'"
wait_for 20 "the log warns of the storm toward site4" \
  eval 'daemon_log_since site3 "$lines" | grep -q "VLAN 20: broadcast storm toward site4, [0-9]* frames dropped (limit 50 frames/s)"'

x c-site3 "ip neigh flush dev trunk0.20"
expect_ping c-site3 10.20.0.12 "ARP and pings in VLAN 20 still work"

check "site3: storm-vlan 20 off" x site3 "wanderlan settings storm-vlan 20 off --confirm"
check "it is in local.toml" x site3 "grep -A1 -x '\[storm_vlans\]' /etc/wanderlan/local.toml | grep -qx '20 = \"off\"'"
wait_for 20 "the program says VLAN 20 has no limit (storm=50,20:off)" storm_token "storm=50,20:off"
before=$(drops site3 site4 20)
flood
sleep 2
check "a flood in VLAN 20 passes now (still $before dropped)" eval '[ "$(drops site3 site4 20)" = "$before" ]'

check "site3: storm default" x site3 "wanderlan settings storm default --confirm"
check "site3: storm-vlan 20 default" x site3 "wanderlan settings storm-vlan 20 default --confirm"
wait_for 20 "no limit and no setting any more" \
  eval '! x site3 "wl-hooks $TUN4 egress | grep -q storm=" && ! x site3 "grep -q storm /etc/wanderlan/local.toml"'
