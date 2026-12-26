# shellcheck shell=bash
# The addresses an invitation names: v6c invites from behind fw6, its router,
# where the two services that tell a box its public address are stood in for
# by wl-stun (no test asks the real ones, see compose.yml). The internal
# addresses stand there at once; a public one of the router comes when both
# services say the same within two seconds, and whatever else they do is as
# if there were none. A box joins with the public command it prints.
# Starts from: nothing

# inv_says <one> <other> [<4|6>]: what the services answer (modes of wl-stun).
inv_says() {
  x fw6 "echo '$1' > /tmp/one${3:-4}; echo '$2' > /tmp/other${3:-4}"
}
# inv_run <why>: OUT is what `wanderlan invite` prints at v6c, each line after
# the milliseconds since the start, then "<ms> status <n>". Its daemon was
# started anew: it has asked nobody yet. (inv_again: without that.) The
# invitation goes again.
inv_restart() {
  x fw6 "for f in one4 other4 one6 other6; do : > /tmp/\$f.log; done"
  x v6c "wl-daemon restart"
  wait_for 30 "v6c runs${1:+ ($1)}" x v6c "wanderlan status --json | jq -e '.state == \"running\"'"
}
inv_again() {
  OUT=$(x v6c "s=\${EPOCHREALTIME/./}
    ms() { echo \$(((\${EPOCHREALTIME/./} - s) / 1000)); }
    wanderlan invite 2>&1 | while IFS= read -r line; do echo \"\$(ms) \$line\"; done
    status=\${PIPESTATUS[0]}
    echo \"\$(ms) status \$status\"
    for code in \$(wanderlan invite list --json | jq -r '.[].code'); do wanderlan invite delete \$code >/dev/null; done")
}
inv_run() {
  inv_restart "$1"
  inv_again
}
# The addresses it names, in their order; when one came, when all was said.
inv_named() { awk '$2 == "wanderlan" && $3 == "join" {print $4}' <<<"$OUT" | xargs; }
inv_ms() { awk -v at="$1" '$2 == "wanderlan" && $4 == at {print $1; exit}' <<<"$OUT"; }
inv_end() { awk '$2 == "status" {print $1}' <<<"$OUT"; }
# inv_asked <4|6>: how often the services were asked over that family.
inv_asked() { x fw6 "cat /tmp/one$1.log /tmp/other$1.log | wc -l"; }

# inv_check <what> <addresses> <ms>: it named just these and was done after
# at most so long, without a word of anything that went wrong.
inv_check() {
  local named end
  named=$(inv_named)
  end=$(inv_end)
  if [ "$named" = "$2" ] && [ "${end:-99999}" -le "$3" ] && grep -q ' status 0$' <<<"$OUT" &&
    ! grep -qiE 'stun|error|cannot|timed|no public' <<<"$OUT"; then
    pass "$1: it names $named (done after $end ms)"
  else
    fail "$1: it names '$named', expected '$2', within $3 ms: $OUT"
  fi
}
# inv_case <what> <one> <other> <addresses> <ms>
inv_case() {
  inv_says "$2" "$3"
  inv_run "$1"
  inv_check "$1" "$4" "$5"
}
# At once: well before the two seconds are over. All the time there is: they
# are, and then some for a busy machine.
AT_ONCE=1500
ALL_TIME=3500

begin "Invitation: v6c behind a router, with addresses of both families"

fw_dev=$(x fw6 "ip -o -4 addr show | awk '/ 10\\.166\\.0\\.254\\// {print \$2; exit}'")
dev=$(x v6c "ip -o -4 addr show | awk '/ 10\\.166\\.0\\.11\\// {print \$2; exit}'")
# The internet: the services, and the address of the router, which forwards
# the ports of wanderlan to v6c.
x fw6 "ip link add inet0 type dummy && ip link set inet0 up
  for a in 203.0.113.53 203.0.113.54 203.0.113.20; do ip addr add \$a/32 dev inet0; done
  for a in 2001:db8:53::53 2001:db8:53::54; do ip -6 addr add \$a/128 dev inet0 nodad; done
  ip -6 addr add fd00:66::fe/64 dev $fw_dev nodad
  nft -f - <<NFT
table ip nat {
  chain pre {
    type nat hook prerouting priority dstnat;
    ip daddr 203.0.113.20 tcp dport 51821 dnat to 10.166.0.11
    ip daddr 203.0.113.20 udp dport 51821-51823 dnat to 10.166.0.11
  }
}
table ip quiet {
  chain in { type filter hook input priority 0; udp dport 53 drop; }
}
NFT"
inv_says silent silent 4
inv_says silent silent 6
for service in "203.0.113.53 3478 /tmp/one4" "203.0.113.54 19302 /tmp/other4" \
  "2001:db8:53::53 3478 /tmp/one6" "2001:db8:53::54 19302 /tmp/other6"; do
  x fw6 "setsid wl-stun $service ${service##* }.log </dev/null >>/tmp/wl-stun.err 2>&1 &"
done
wait_eq 10 "the four stand-ins for the services listen" 4 \
  x fw6 "ss -Hlun | grep -cE '(203\\.0\\.113\\.5[34]|2001:db8:53::5[34]\\]?):(3478|19302) '"
# inv_hosts <line>...: the names of the services at v6c, and what is not in
# there is asked for at the router, which never answers.
inv_hosts() {
  local line
  {
    x v6c "grep -v 'stun\\.' /etc/hosts"
    for line in "$@"; do echo "$line"; done
  } | "${COMPOSE[@]}" exec -T v6c sh -c 'cat >/tmp/hosts && cat /tmp/hosts >/etc/hosts && echo "nameserver 10.166.0.254" >/etc/resolv.conf'
}
SERVICES93=("203.0.113.53 stun.cloudflare.com" "203.0.113.54 stun.l.google.com"
  "2001:db8:53::53 stun.cloudflare.com" "2001:db8:53::54 stun.l.google.com")
inv_hosts "${SERVICES93[@]}"
x v6c "ip route replace default via 10.166.0.254; ip -6 addr add fd00:66::11/64 dev $dev nodad; wl-daemon start"
wait_for 30 "v6c: the daemon runs (unconfigured)" \
  x v6c "wanderlan status --json | jq -e '.state == \"unconfigured\"'"
check "v6c starts a network" \
  x v6c "wanderlan new --address 10.166.0.11 --trunk trunk0 --vlans 20 --confirm"

inv_case "all four addresses" "says 203.0.113.20" "says 203.0.113.20" \
  "10.166.0.11 fd00:66::11 203.0.113.20 2001:db8:66::11" $AT_ONCE
check "nobody was asked over IPv6: v6c has its public IPv6 address itself" test "$(inv_asked 6)" = 0
check "each service was asked over IPv4, by v6c, with 20 bytes" \
  x fw6 "sort -u /tmp/one4.log /tmp/other4.log | grep -qx '10.166.0.11 20' && [ -s /tmp/one4.log ] && [ -s /tmp/other4.log ] && [ \$(sort -u /tmp/one4.log /tmp/other4.log | wc -l) = 1 ]"
check "beside the public ones it says what the router has to do" \
  grep -q 'From the internet (a router in front must forward TCP 51821 and UDP 51821 to 51823 to this site):' <<<"$OUT"
inv_case "all four, the services take a second" "after 1 203.0.113.20" "after 1 203.0.113.20" \
  "10.166.0.11 fd00:66::11 203.0.113.20 2001:db8:66::11" $ALL_TIME
check "the internal ones do not wait for them ($(inv_ms 10.166.0.11), $(inv_ms fd00:66::11) and $(inv_ms 203.0.113.20) ms)" \
  test $(($(inv_ms fd00:66::11) + 500)) -lt "$(inv_ms 203.0.113.20)"
inv_says "says 203.0.113.20" silent
inv_run "one is silent"
inv_check "without an IPv4 address of the router the others stay" \
  "10.166.0.11 fd00:66::11 2001:db8:66::11" $ALL_TIME

begin "Invitation: over IPv4 alone, whatever the services do"

x v6c "ip -6 addr flush dev $dev scope global"
inside=10.166.0.11
inv_case "both say the same" "says 203.0.113.20" "says 203.0.113.20" "$inside 203.0.113.20" $AT_ONCE
inv_case "both are silent" silent silent $inside $ALL_TIME
inv_case "both answer after 5 s" "after 5 203.0.113.20" "after 5 203.0.113.20" $inside $ALL_TIME
inv_case "they do not say the same" "says 203.0.113.20" "says 203.0.113.21" $inside $AT_ONCE
inv_case "both say a private address" "says 192.168.1.1" "says 192.168.1.1" $inside $AT_ONCE
inv_case "both say one of IPv6" "says 2001:db8::1" "says 2001:db8::1" $inside $AT_ONCE
inv_case "both answer another question" "other 203.0.113.20" "other 203.0.113.20" $inside $ALL_TIME
inv_case "an answer comes from another port" "says 203.0.113.20" "elsewhere 203.0.113.20" $inside $ALL_TIME
inv_case "an answer is cut off" "says 203.0.113.20" "cut 203.0.113.20" $inside $ALL_TIME
inv_case "an answer is far too long" "says 203.0.113.20" "long 203.0.113.20" $inside $ALL_TIME
inv_case "an answer is an error" "says 203.0.113.20" error $inside $ALL_TIME
inv_case "both send text with control sequences" junk junk $inside $ALL_TIME
check "nothing of the text is shown, nor in the log" \
  eval '! grep -q "pwned\|198\.51\.100\.66" <<<"$OUT" && x v6c "! grep -q pwned /var/log/wanderland.log"'
inv_says "says 203.0.113.20" "says 203.0.113.20"
inv_hosts "203.0.113.55 stun.cloudflare.com" "203.0.113.54 stun.l.google.com"
inv_run "a service is not reachable"
inv_check "a service is not reachable" $inside $ALL_TIME
inv_hosts
inv_run "no name is answered"
inv_check "the names cannot be looked up" $inside $ALL_TIME
check "v6c still answers at once after that" x v6c "timeout 1 wanderlan status >/dev/null"
inv_hosts "127.0.0.1 stun.cloudflare.com" "0.0.0.0 stun.l.google.com"
inv_run "a filter in the LAN has the names"
inv_check "a filter in the LAN has the names" $inside $AT_ONCE
inv_hosts "${SERVICES93[@]}"
x v6c "ip route del default"
inv_run "no internet"
inv_check "no way to the internet" $inside $AT_ONCE
check "nobody was asked" test "$(inv_asked 4)" = 0
x v6c "ip route replace default via 10.166.0.254"

begin "Invitation: the services are asked only while one is shown, and not again and again"

inv_run "to ask once"
check "the first invitation asked" test "$(inv_asked 4)" -ge 2
x fw6 ": > /tmp/one4.log; : > /tmp/other4.log"
inv_again
inv_check "the next one within a minute knows the address" "$inside 203.0.113.20" $AT_ONCE
check "nobody was asked again" test "$(inv_asked 4)" = 0
inv_restart "to ask nobody"
x v6c "wanderlan invite list >/dev/null; wanderlan status --json >/dev/null; wanderlan check >/dev/null"
check "without an open invitation nobody is asked" test "$(inv_asked 4)" = 0
code=$(x v6c "set -o pipefail; wanderlan invite --name lab | awk '\$1 == \"wanderlan\" && \$2 == \"join\" {print \$4; exit}' && echo done" | xargs)
check "a script that stops reading at the command gets it, and no failure" \
  grep -qE '^[0-9A-Z]{5}-[0-9A-Z]{5} done$' <<<"$code"
inv_restart "with an open invitation"
list=$(x v6c "wanderlan invite list --json")
check "the list for scripts asks nobody" test "$(inv_asked 4)" = 0
check "and has the command as before, with the address of the network" \
  test "$(jq -r '.[0].command' <<<"$list")" = "wanderlan join 10.166.0.11 ${code% done}"
check "its new part has the address known without a question" \
  test "$(jq -c '[.[0].ways[] | [.address, .public]]' <<<"$list")" = '[["10.166.0.11",false]]'
list=$(x v6c "wanderlan invite list")
check "the list for people has the public command too" \
  grep -q "^    wanderlan join 203.0.113.20 ${code% done}\$" <<<"$list"
x v6c "wanderlan invite delete ${code% done}" >/dev/null
x v6c "wl-daemon stop; sed -i '1i ask_public_address = \"off\"' /etc/wanderlan/local.toml"
inv_run "switched off"
inv_check "ask_public_address = \"off\"" $inside $AT_ONCE
check "nobody was asked" test "$(inv_asked 4)" = 0
check "it says how a box on the internet joins, as before" \
  grep -q '10.166.0.11 is a private address: a new site outside the LAN or VPN of this site joins at the public address' <<<"$OUT"
x v6c "wl-daemon stop; sed -i '/^ask_public_address/d' /etc/wanderlan/local.toml"

begin "Invitation: a box on the internet joins with the public command"

inv_restart "asking again"
x v6s2 "ip route replace 203.0.113.20 via 10.106.0.254; wl-daemon start"
wait_for 30 "v6s2: the daemon runs (unconfigured)" \
  x v6s2 "wanderlan status --json | jq -e '.state == \"unconfigured\"'"
join=$(x v6c "wanderlan invite" | grep -o 'wanderlan join 203\.0\.113\.20 .*')
out=$(x v6s2 "$join --trunk trunk0" 2>&1)
check "v6s2 joins with: ${join% *} <code>" grep -q 'Done: "v6s2" is part of the network' <<<"$out"
check "v6c takes it online" x v6c "wanderlan online v6s2 --confirm"
wait_eq 90 "v6s2: its tunnel leads to the router" "confirmed up 203.0.113.20:51823" \
  jqs v6s2 '.peers[] | select(.name == "v6c") | "\(.identity_state) \(.port_state) \(.wireguard.endpoint)"'
check "v6c has the one address it had" \
  test "$(jqs v6c '"\(.address) \(.second_address // "-")"')" = "10.166.0.11 -"

begin "Invitation: over IPv6 alone"

for s in v6s2 v6c; do check "$s is reset" x "$s" "wanderlan reset --yes"; done
x v6c "ip addr flush dev $dev scope global; ip -6 addr add fd00:66::11/64 dev $dev nodad; ip -6 route replace default via fd00:66::fe"
check "v6c starts a network at a private IPv6 address" \
  x v6c "wanderlan new --address fd00:66::11 --trunk trunk0 --vlans 20 --confirm"
inv_says "says 2001:db8:66::99" "says 2001:db8:66::99" 6
inv_run "over IPv6"
inv_check "the services say an address of a translating router" "fd00:66::11 2001:db8:66::99" $AT_ONCE
check "they were asked over IPv6 alone" \
  test "$(inv_asked 6)" -ge 2 -a "$(inv_asked 4)" = 0
inv_says "says 2001:db8:66::99" silent 6
inv_run "one is silent over IPv6"
inv_check "one of them is silent" fd00:66::11 $ALL_TIME
inv_says "says fd00:66::99" "says fd00:66::99" 6
inv_run "a private address over IPv6"
inv_check "both say a private address" fd00:66::11 $AT_ONCE
inv_says "says 2001:db8:66::99" "says 2001:db8:66::99" 6
check "another control port" x v6c "wanderlan settings control-port 41821 --confirm"
inv_run "with another control port"
inv_check "with a port the addresses stand in brackets" "[fd00:66::11]:41821 [2001:db8:66::99]:41821" $AT_ONCE
check "and the router has to forward the ports from that one on" \
  grep -q 'must forward TCP 41821 and UDP 41821 to 41823 to this site' <<<"$OUT"
# A site has one address of each family, and takes joins at this one alone.
x v6c "ip -6 addr add 2001:db8:66::11/64 dev $dev nodad"
inv_run "with a public address beside its own"
inv_check "the box has a public address, but serves no join there" "[fd00:66::11]:41821" $AT_ONCE
check "nobody was asked" test "$(inv_asked 6)" = 0
check "v6c moves its site to that one" x v6c "wanderlan site address v6c 2001:db8:66::11 --confirm"
inv_run "at its public address"
inv_check "the public address of the site is the only one" "[2001:db8:66::11]:41821" $AT_ONCE
check "nobody was asked then either" test "$(inv_asked 6)" = 0
check "the stand-ins for the services had nothing to complain about" \
  x fw6 "! [ -s /tmp/wl-stun.err ]"
