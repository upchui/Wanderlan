# shellcheck shell=bash
# One server with an IPv4 and an IPv6 address: v6s1 starts a network at its
# IPv4 address, v6c joins over IPv4 (behind a NAT here: fw6 masquerades it),
# v6s2 over IPv6. Each tunnel runs over the family its box joined over and
# stays there: through restarts, a backup, a change of the first address, and
# where that family is cut off. Then a client that is a server itself has a
# client of the other family, a client moves to another server, and one moves
# to the other family (reset, and an invitation with its name).
# Starts from: nothing

two_peer() { # two_peer <site> <peer> <jq expression on the peer>
  jqs "$1" ".peers[] | select(.name == \"$2\") | $3"
}
two_code() { awk '$1 == "wanderlan" && $2 == "join" {print $4; exit}'; }
two_site() { # two_site <site> <name>: "<address> <second address or ->" of site <name> as <site> has it
  jqs "$1" ".sites[] | select(.name == \"$2\") | \"\\(.address) \\(.second_address // \"-\")\""
}
# two_served <site>: where it takes joins and the sync (TCP 51821), sorted.
two_served() { x "$1" "ss -Hltn 'sport = :51821' | awk '{print \$4}' | sort | xargs"; }
two_up() { # two_up <site> <peer>: "<identity> <port> <where its packets come from or go to>"
  two_peer "$1" "$2" '"\(.identity_state) \(.port_state) \(.wireguard.endpoint)"'
}
# two_join <site> <address> <code>: joins, and says so.
two_join() {
  local out
  out=$(x "$1" "wanderlan join $2 $3 --trunk trunk0" 2>&1)
  if grep -q "Done: \"$1\" is part of the network" <<<"$out"; then
    pass "$1 joined at $2"
  else
    fail "unexpected join output of $1 at $2: $out"
  fi
}
two_ping() { x "$1" "ping -c 2 -i 0.2 -W 1 -I trunk0p.20 $2"; }
# two_carried <client> <address in VLAN 20>: "<over IPv4> <over IPv6>",
# whether its tunnel packets (it has one tunnel) went there while it pinged.
two_carried() {
  x "$1" "rm -f /tmp/two.pcap; timeout 60 tcpdump -nUi any -w /tmp/two.pcap 'udp port 51823' >/dev/null 2>&1 & sleep 1
    ping -c 10 -i 0.1 -W 1 -I trunk0p.20 $2 >/dev/null; sleep 0.5; pkill -x tcpdump; sleep 0.5
    for f in ip ip6; do
      if [ \$(tcpdump -nr /tmp/two.pcap \$f 2>/dev/null | wc -l) -ge 20 ]; then echo yes; elif [ -z \"\$(tcpdump -nr /tmp/two.pcap \$f 2>/dev/null)\" ]; then echo no; else echo some; fi
    done | xargs"
}

begin "Both families: a server at its IPv4 address serves nothing over IPv6"

wan=$(x fw6 "ip -o -4 addr show | awk '/ 10\\.106\\.0\\.254\\// {print \$2; exit}'")
x fw6 "nft -f - <<NFT
table ip nat {
  chain post { type nat hook postrouting priority srcnat; oifname \"$wan\" masquerade random; }
}
NFT"
x v6c "ip route replace default via 10.166.0.254"
for s in v6s1 v6s2 v6c; do
  x "$s" "wl-daemon start"
  wait_for 30 "$s: the daemon runs (unconfigured)" \
    x "$s" "wanderlan status --json | jq -e '.state == \"unconfigured\"'"
done
check "v6s1 starts a network at its IPv4 address" \
  x v6s1 "wanderlan new --address 10.106.0.10 --trunk trunk0 --vlans 20 --confirm"
wait_eq 15 "v6s1 takes joins at this address alone" "10.106.0.10:51821" two_served v6s1

begin "Both families: an invitation opens the way in over IPv6, as long as it is open"

invite=$(x v6s1 "wanderlan invite")
code=$(two_code <<<"$invite")
check "v6s1 also listens at its IPv6 addresses before the user reads the invitation" \
  test "$(two_served v6s1)" = "10.106.0.10:51821 [::]:51821"
check "the invitation names both addresses, IPv4 first" \
  test "$(awk '$1 == "wanderlan" && $2 == "join" {print $3}' <<<"$invite" | xargs)" = "10.106.0.10 2001:db8:60::10"
check "the invitation is deleted" x v6s1 "wanderlan invite delete $code"
wait_eq 15 "v6s1 listens at its IPv4 address alone again" "10.106.0.10:51821" two_served v6s1

begin "Both families: one box joins over IPv4 behind a NAT, one over IPv6"

two_join v6c 10.106.0.10 "$(x v6s1 "wanderlan invite" | two_code)"
check "v6c is at the address of the NAT, v6s1 has one address as before" \
  test "$(two_site v6s1 v6c) / $(two_site v6s1 v6s1)" = "10.106.0.254 - / 10.106.0.10 -"
# An address that is about to go (as a temporary one of the privacy
# extensions) would leave its tunnel without an end.
dev=$(x v6s1 "ip -o -6 addr show | awk '/ 2001:db8:60::10\\// {print \$2; exit}'")
x v6s1 "ip -6 addr add 2001:db8:60::77/64 dev $dev nodad preferred_lft 0"
invite=$(x v6s1 "wanderlan invite")
code=$(two_code <<<"$invite")
check "the invitation does not name an address that does not stay" \
  eval '! grep -q "2001:db8:60::77" <<<"$invite"'
out=$(x v6s2 "wanderlan join 2001:db8:60::77 $code --trunk trunk0" 2>&1)
check "a join there is refused and says why" \
  grep -q '2001:db8:60::77 is a temporary address of this site, it changes: join at its stable IPv6 address' <<<"$out"
check "nothing changed: v6s1 has one address, v6s2 is in no network" \
  test "$(two_site v6s1 v6s1) $(jqs v6s2 .state)" = "10.106.0.10 - unconfigured"
x v6s1 "ip -6 addr del 2001:db8:60::77/64 dev $dev"
two_join v6s2 2001:db8:60::10 "$code"
check "v6s1 has a second address now, where v6s2 joined; v6s2 is at its IPv6 address" \
  test "$(two_site v6s1 v6s1) / $(two_site v6s1 v6s2)" = "10.106.0.10 2001:db8:60::10 / 2001:db8:60::20 -"
check "network.toml has it" \
  eval "entry_of v6s1 v6s1 | grep -qx 'second_address = \"2001:db8:60::10\"'"
check "the status shows both" \
  x v6s1 "wanderlan status | grep -q 'address 10.106.0.10 and 2001:db8:60::10'"
wait_eq 15 "v6s1 listens at its two addresses" "10.106.0.10:51821 [2001:db8:60::10]:51821" two_served v6s1
check "v6c and v6s2 each know v6s1 at the one address of their family" \
  test "$(two_site v6c v6s1) / $(two_site v6s2 v6s1)" = "10.106.0.10 - / 2001:db8:60::10 -"

two_tunnels() { # two_tunnels <when>: both tunnels are up, each over its family
  wait_for 90 "v6s1: the tunnel to v6c runs over IPv4, to where the NAT sends from $1" \
    eval "two_up v6s1 v6c | grep -qE '^confirmed up 10\\.106\\.0\\.254:[0-9]+\$'"
  wait_for 90 "v6s1: the tunnel to v6s2 runs over IPv6 $1" \
    eval "two_up v6s1 v6s2 | grep -qE '^confirmed up \\[2001:db8:60::20\\]:[0-9]+\$'"
  wait_eq 60 "v6c: its tunnel leads to the IPv4 address $1" "confirmed up 10.106.0.10:51823" two_up v6c v6s1
  wait_eq 60 "v6s2: its tunnel leads to the IPv6 address $1" "confirmed up [2001:db8:60::10]:51823" two_up v6s2 v6s1
  wait_for 30 "VLAN 20: v6c reaches v6s2 through v6s1 $1" two_ping v6c 10.20.6.2
}
for s in v6c v6s2; do check "v6s1 takes $s online" x v6s1 "wanderlan online $s --confirm"; done
n=0
for s in v6s1 v6s2 v6c; do
  n=$((n + 1))
  x "$s" "ip link add link trunk0p name trunk0p.20 type vlan id 20 && ip addr add 10.20.6.$n/24 dev trunk0p.20 && ip link set trunk0p.20 up"
done
two_tunnels "after the joins"
check "v6c: every tunnel packet goes over IPv4" test "$(two_carried v6c 10.20.6.1)" = "yes no"
check "v6s2: every tunnel packet goes over IPv6" test "$(two_carried v6s2 10.20.6.1)" = "no yes"

begin "Both families: a tunnel does not change its family where that one is cut off"

# (v6c could reach v6s1 over IPv6 all the time.)
check "v6c reaches the IPv6 address of v6s1" x v6c "ping -c 2 -i 0.2 -W 1 2001:db8:60::10"
cut_off v6c 10.106.0.10
wait_for 60 "v6c: v6s1 does not answer any more" eval "[ \"\$(two_peer v6c v6s1 .reachable)\" = false ]"
x v6c "rm -f /tmp/cut.pcap; timeout 25 tcpdump -nUi any -w /tmp/cut.pcap 'ip6 and (udp or tcp) and portrange 51821-51823' >/dev/null 2>&1; true"
check "v6c sends nothing to v6s1 over IPv6 meanwhile (25 s)" \
  x v6c "[ -z \"\$(tcpdump -nr /tmp/cut.pcap 2>/dev/null)\" ]"
check "its tunnel still leads to the IPv4 address" \
  test "$(two_peer v6c v6s1 .wireguard.endpoint) $(two_site v6s1 v6c)" = "10.106.0.10:51823 10.106.0.254 -"
check "v6s2 is not touched by it" two_ping v6s2 10.20.6.1
cut_off v6c none
two_tunnels "once IPv4 is back"

begin "Both families: restarts, and a backup of the server"

for s in v6s1 v6c v6s2; do x "$s" "wl-daemon restart"; done
two_tunnels "after a restart of all three"
printf 'a long passphrase\n' | put v6s1 /root/pass
check "v6s1 is backed up" x v6s1 "wanderlan backup -o /root/two.backup --passphrase-file /root/pass"
check "v6s1 is reset" x v6s1 "wanderlan reset --yes"
check "v6s1 is restored" x v6s1 "wanderlan restore /root/two.backup --passphrase-file /root/pass"
wait_eq 30 "it has both addresses again" "10.106.0.10 2001:db8:60::10" two_site v6s1 v6s1
two_tunnels "after the restore"

begin "Both families: which address is the first one is nothing the clients see"

check "v6s1 moves to its IPv6 address" x v6s1 "wanderlan site address v6s1 2001:db8:60::10 --confirm"
check "it keeps the IPv4 one, v6c needs it" test "$(two_site v6s1 v6s1)" = "2001:db8:60::10 10.106.0.10"
two_tunnels "after the move"
check "v6c and v6s2 have the same addresses of it as before" \
  test "$(two_site v6c v6s1) / $(two_site v6s2 v6s1)" = "10.106.0.10 - / 2001:db8:60::10 -"
out=$(x v6s1 "wanderlan site second-address v6s1 none --confirm" 2>&1)
check "the address v6c needs cannot go" \
  grep -q 'site "v6c" has an IPv4 address (10.106.0.254) and its server "v6s1" none (2001:db8:60::10)' <<<"$out"
check "v6s1 moves back" x v6s1 "wanderlan site address v6s1 10.106.0.10 --confirm"
check "it keeps the IPv6 one, v6s2 needs it" test "$(two_site v6s1 v6s1)" = "10.106.0.10 2001:db8:60::10"
two_tunnels "after the move back"

begin "Both families: a client that is a server has a client of the other family"

check "v6s1 removes v6c" x v6s1 "wanderlan site remove v6c --confirm"
check "v6c is reset" x v6c "wanderlan reset --yes"
invite=$(x v6s2 "wanderlan invite")
check "the invitation of v6s2 names its two addresses" \
  test "$(awk '$1 == "wanderlan" && $2 == "join" {print $3}' <<<"$invite" | xargs)" = "10.106.0.20 2001:db8:60::20"
two_join v6c 10.106.0.20 "$(two_code <<<"$invite")"
check "v6s2 has a second address now" test "$(two_site v6s2 v6s2)" = "2001:db8:60::20 10.106.0.20"
wait_eq 60 "v6s1 has it too, and v6c below v6s2" "2001:db8:60::20 10.106.0.20 / 10.106.0.254 - v6s2" \
  eval "echo \"\$(two_site v6s1 v6s2) / \$(two_site v6s1 v6c) \$(jqs v6s1 '.sites[] | select(.name == \"v6c\") | .uplink')\""
check "v6s2 takes v6c online" x v6s2 "wanderlan online v6c --confirm"
wait_eq 90 "v6c: its tunnel leads to the IPv4 address of v6s2" "confirmed up 10.106.0.20:51823" two_up v6c v6s2
wait_eq 30 "v6s2: its tunnel to v6s1 runs over IPv6 as before" "confirmed up [2001:db8:60::10]:51823" two_up v6s2 v6s1
wait_for 30 "VLAN 20: v6c reaches v6s1 through v6s2" two_ping v6c 10.20.6.1

begin "Both families: a client moves to another server"

two_uplink() { jqs "$1" ".sites[] | select(.name == \"$2\") | .uplink"; }
# v6s2 is a client too: no server beside v6s1 as long as it is at its IPv6
# address (servers reach each other at their first ones).
out=$(x v6s1 "wanderlan role v6s2 server --confirm" 2>&1)
check "at its IPv6 address v6s2 becomes no server beside v6s1" \
  grep -q 'the servers of a network reach each other over one' <<<"$out"
check "v6s1 moves v6s2 to its IPv4 address" x v6s1 "wanderlan site address v6s2 10.106.0.20 --confirm"
wait_eq 60 "v6s2 has that, and one address: nobody needs the other one" "10.106.0.20 -" two_site v6s2 v6s2
wait_eq 90 "v6s2: its tunnel leads to the IPv4 address of v6s1 now" "confirmed up 10.106.0.10:51823" two_up v6s2 v6s1
check "v6s2 becomes a server" x v6s1 "wanderlan role v6s2 server --confirm"
wait_eq 60 "v6s2 knows that" null two_uplink v6s2 v6s2
wait_eq 90 "v6s2: its tunnel to v6s1 is up again" "confirmed up 10.106.0.10:51823" two_up v6s2 v6s1
check "v6s1 has its IPv6 address still" test "$(two_site v6s1 v6s1)" = "10.106.0.10 2001:db8:60::10"
wait_eq 90 "v6c: its tunnel leads to v6s2 as before" "confirmed up 10.106.0.20:51823" two_up v6c v6s2
check "v6s2 makes v6c a client of v6s1" x v6s2 "wanderlan role v6c client v6s1 --confirm"
wait_eq 90 "v6c: its tunnel leads to the IPv4 address of v6s1" "confirmed up 10.106.0.10:51823" two_up v6c v6s1
wait_eq 60 "both servers know that" "v6s1 v6s1" eval 'echo "$(two_uplink v6s1 v6c) $(two_uplink v6s2 v6c)"'
wait_for 30 "VLAN 20: v6c reaches v6s2 through v6s1" two_ping v6c 10.20.6.2
check "v6s2 becomes a client of v6s1 again" x v6s1 "wanderlan role v6s2 client v6s1 --confirm"
wait_eq 60 "v6s2 knows that too" v6s1 two_uplink v6s2 v6s2
check "v6s1 moves v6s2 back to its IPv6 address" \
  x v6s1 "wanderlan site address v6s2 2001:db8:60::20 --confirm"
wait_eq 90 "v6s2: its tunnel leads to the IPv6 address of v6s1 again" "confirmed up [2001:db8:60::10]:51823" two_up v6s2 v6s1
out=$(x v6s1 "wanderlan role v6c client v6s2 --confirm" 2>&1)
check "to a server without an address of its family a client cannot move" \
  grep -q 'site "v6c" has an IPv4 address (10.106.0.254) and its server "v6s2" none (2001:db8:60::20)' <<<"$out"

begin "Both families: a client moves to the other family by a new join"

check "v6s1 maps a VLAN of v6s2, so there is something to keep" \
  x v6s1 "wanderlan map add v6s2 20 120 --confirm"
check "v6s2 is reset" x v6s2 "wanderlan reset --yes"
wait_for 60 "v6s1: v6s2 does not answer any more" eval "[ \"\$(two_peer v6s1 v6s2 .reachable)\" = false ]"
two_join v6s2 10.106.0.10 "$(x v6s1 "wanderlan invite --name v6s2" | two_code)"
check "it is the same site, at its IPv4 address" \
  test "$(two_site v6s1 v6s2) $(jqs v6s1 '[.sites[] | select(.name == "v6s2")] | length')" = "10.106.0.20 - 1"
check "it kept its mapping" eval 'entry_of v6s1 v6s2 | grep -q "^map = { 20 = 120 }"'
wait_eq 90 "v6s2: its tunnel leads to the IPv4 address of v6s1" "confirmed up 10.106.0.10:51823" two_up v6s2 v6s1
check "the mapping goes" x v6s1 "wanderlan map del v6s2 20 --confirm"
wait_for 30 "VLAN 20: v6s2 reaches v6c through v6s1" two_ping v6s2 10.20.6.3
check "v6s1 gives up its IPv6 address, nobody needs it" \
  x v6s1 "wanderlan site second-address v6s1 none --confirm"
wait_eq 15 "v6s1 listens at its IPv4 address alone" "10.106.0.10:51821" two_served v6s1

begin "Both families: an address set on a client is one of its tunnel's family"

out=$(x v6c "wanderlan settings tunnel-address v6s1 2001:db8:60::10 --confirm" 2>&1)
check "one of the other family is refused, with the reason" \
  grep -q 'would reach "v6s1" over IPv6, but the tunnel runs over IPv4' <<<"$out"
check "nothing is set" x v6c "! grep -q 2001:db8:60::10 /etc/wanderlan/local.toml"
check "one of its own family is taken" x v6c "wanderlan settings tunnel-address v6s1 10.106.0.10 --confirm"
sleep 10
check "the tunnel of v6c stays as it is" test "$(two_up v6c v6s1)" = "confirmed up 10.106.0.10:51823"
check "the address goes" x v6c "wanderlan settings tunnel-address v6s1 default --confirm"
