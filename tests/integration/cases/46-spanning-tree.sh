# shellcheck shell=bash
# The spanning tree messages of the switches, after case 20 (five sites,
# clients in VLAN 20): the clients stand in for the switches (wl-bpdu). The
# switch at site1 names the root, the one at site3 missed that for a while,
# as after a restart of a box, and takes itself for the root. site1, whose
# switch would shut its port at that, keeps it back until site3's heard the
# better one: also right after a start of its daemon, and whatever the box at
# site3 does. After 10 s it passes, at once where a second site names the
# same root (the two have a way of their own), and with the setting off.

begin "Spanning tree: a switch that missed the root waits until it heard it"

ROOT_1=1000.0200005e0a01 ROOT_3=8000.0200005e0b03 ROOT_2ND=8000.0200005e0c01
# says <client> <key>=<value>...: its switch sends (a claim, without a role).
says() { x "$1" "wl-bpdu send trunk0.20 ${*:2}"; }
# keeps_saying <client> <key>=<value>...: in the background, until `silent`.
keeps_saying() { x "$1" "(exec wl-bpdu send trunk0.20 ${*:2}) >/dev/null 2>&1 & echo \$! >>/run/wl-says"; }
silent() { x "$1" 'kill $(cat /run/wl-says) 2>/dev/null; rm -f /run/wl-says'; }
# listens <client>: what comes in there from now on goes to /tmp/bpdu.txt.
listens() {
  x "$1" 'kill $(cat /run/wl-listens 2>/dev/null) 2>/dev/null
    (exec wl-bpdu listen trunk0.20 180) >/tmp/bpdu.txt 2>&1 & echo $! >/run/wl-listens
    sleep 0.5; kill -0 $(cat /run/wl-listens)' || fail "$1 does not listen"
}
# heard <client> <role> <root>: how often that came in (nothing if it does
# not listen: neither of the two then).
heard() { x "$1" "kill -0 \$(cat /run/wl-listens) && { grep -c ' $2 $3\$' /tmp/bpdu.txt || true; }"; }
heard_none() { [ "$(heard "$@")" = 0 ]; }
heard_some() { [[ "$(heard "$@")" == [1-9]* ]]; }

listens c-site1
listens c-site3
keeps_saying c-site1 root=$ROOT_1 count=1000 every=1
wait_for 10 "the switch at site3 hears the root of the one at site1" heard_some c-site3 designated $ROOT_1
says c-site3 root=$ROOT_3 count=3 every=1
check "the one at site1 does not hear that site3's takes itself for the root" \
  heard_none c-site1 designated $ROOT_3
says c-site3 root=$ROOT_1 role=root
wait_for 5 "it hears the answer once site3's agrees" heard_some c-site1 root $ROOT_1

# At most 10 s. (Three hellos later: what waits now waits anew.)
sleep 6.5
start=$(x c-site3 "cut -d' ' -f1 /proc/uptime")
says c-site3 root=$ROOT_3 count=14 every=1
first=$(x c-site1 "awk '\$2 == \"designated\" && \$3 == \"$ROOT_3\" { print \$1; exit }' /tmp/bpdu.txt")
waited=$(awk -v a="$start" -v b="${first:-0}" 'BEGIN { printf "%.1f", b - a }')
check "a switch that goes on with it passes after 10 s ($waited s)" \
  awk -v s="$waited" 'BEGIN { exit !(s > 8 && s < 12.5) }'

begin "Spanning tree: a start of the daemon, with the setting off at the other site"

check "site3 passes every message (as an older version does)" \
  x site3 "wanderlan settings spanning-tree pass --confirm && grep -qx 'spanning_tree = \"pass\"' /etc/wanderlan/local.toml"
wait_for 20 "its programs compare nothing" x site3 "! wanderlan status --json | jq -r '.bpf_programs[].name' | grep -q ' stp'"
wait_for 20 "site1 kept the root for its next start" \
  x site1 "jq -e '.[] | select(.vlan == 20 and .root == \"$ROOT_1\")' /var/lib/wanderlan/spanning-tree.json"
# A hello every 2 s, as switches do; site3's says its own much more often,
# so that it is there first once the tunnel is back.
# (Before that site3's was silent for three hellos, or its 10 s are over.)
sleep 6.5
silent c-site1
listens c-site1
keeps_saying c-site1 root=$ROOT_1 count=1000 every=2
keeps_saying c-site3 root=$ROOT_3 count=2000 every=0.05
x site1 "wl-daemon restart"
wait_for 30 "site1 has its tunnels again" x site1 "[ \"\$(br-ports br0)\" = 'site2 site3 site4 site5 trunk0' ]"
listens c-site3
wait_for 20 "the switch at site3 hears the root again" heard_some c-site3 designated $ROOT_1
silent c-site3
check "the one at site1 heard nothing of site3's claim" heard_none c-site1 designated $ROOT_3
wait_for 30 "the log of site1 says that a claim waited" \
  x site1 "grep -q 'Spanning tree: a switch behind .* took itself for the root of VLAN 20 ($ROOT_3)' /var/log/wanderland.log"

begin "Spanning tree: a second way between two sites, and the setting"

# The root is silent; the switches of site3 and site4 agreed on another one
# over a way of their own. The second port that names it passes at once, so
# one of the two blocks its port.
silent c-site1
listens c-site1
says c-site1 root=$ROOT_1
says c-site3 root=$ROOT_2ND
sleep 0.5
check "the first of them waits" heard_none c-site1 designated $ROOT_2ND
says c-site4 root=$ROOT_2ND
wait_for 3 "the second one passes at once" heard_some c-site1 designated $ROOT_2ND

check "site1 passes every message too" x site1 "wanderlan settings spanning-tree pass --confirm"
wait_for 20 "its programs compare nothing" x site1 "! wanderlan status --json | jq -r '.bpf_programs[].name' | grep -q ' stp'"
listens c-site1
says c-site1 root=$ROOT_1
says c-site3 root=$ROOT_3
wait_for 3 "a worse claim passes at once" heard_some c-site1 designated $ROOT_3
for s in site1 site3; do
  check "$s: the default again" x "$s" "wanderlan settings spanning-tree default --confirm && ! grep -q spanning_tree /etc/wanderlan/local.toml"
done
for c in c-site1 c-site3; do
  x "$c" 'kill $(cat /run/wl-listens); rm -f /run/wl-listens /tmp/bpdu.txt'
done
