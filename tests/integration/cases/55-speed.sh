# shellcheck shell=bash
# Throughput: the speed test between two sites, the diagnosis, and the
# tunnel packets of a server outside connection tracking. After case 50:
# the underlay of site5 has MTU 1400 (full frames are split there).

begin "Throughput: speed test, diagnosis, no connection tracking of tunnel packets"

# run_of <json> <frame|null> <up>: "<bit/s> <arrived> <error>" of one run.
run_of() {
  jq -r --argjson f "$2" --argjson up "$3" \
    '.runs[] | select(.frame == $f and .up == $up) | "\(.bits_per_second) \(.arrived) \(.error)"' <<<"$1"
}
# The values are read first, then checked (no `x` inside a pipe).
speed=$(x site1 "wanderlan speedtest site5 --seconds 2 --json" 2>&1)
for case in "null true TCP to site5" "null false TCP from site5" \
  "1514 true full frames to site5" "1514 false full frames from site5" \
  "1364 true frames that fit the path to site5" "1364 false frames that fit the path from site5"; do
  read -r frame up what <<<"$case"
  read -r bps arrived error <<<"$(run_of "$speed" "$frame" "$up")"
  if [ "${error:-x}" = null ] && [ "${bps:-0}" -gt 0 ] && [ "$arrived" != 0 ]; then
    pass "speedtest: $what ($((bps / 1000000)) Mbit/s)"
  else
    fail "speedtest: $what: '$bps $arrived $error' in $speed"
  fi
done
# Both ends run this version: each TCP run names the congestion control
# its sender sent with (site1 reads its own socket, site5 tells its own).
check "speedtest: both TCP runs name the sender's congestion control" \
  jq -e '[.runs[] | select(.frame == null) | .congestion // "" | test("^[a-z0-9_]+$")] | length == 2 and all' <<<"$speed"
text=$(x site1 "wanderlan speedtest site5 --seconds 1" 2>&1)
check "the text names the split frames" grep -q "Path MTU 1400: full frames are split in two outside" <<<"$text"
check "the TCP row names it" grep -q '^  TCP (transport) .* with [a-z0-9_]' <<<"$text"

# No calibration on tunnel-up, including on sites whose /sys is read-only.
for s in site1 site5; do
  check "$s: RPS defaults to passive auto on all paths" x "$s" \
    "wanderlan settings --json | jq -e '[.[] | select(.setting | startswith(\"rps-\")) | .value] | length == 3 and all(startswith(\"auto\"))'"
  check "$s: no unsolicited RPS calibration" x "$s" \
    "wanderlan status --json | jq -e 'all(.peers[]; .tuning == null)'"
  for path in transport tunnel; do
    check "$s: fix RPS of $path off" x "$s" "wanderlan settings rps-$path off --confirm"
  done
done
check "site1: fixed off is explicit in local.toml" x site1 "grep -qx 'rps_transport = \"off\"' /etc/wanderlan/local.toml"
tune=$(x site1 "wanderlan tune site5" 2>&1)
check "tune: RPS is fixed by the settings at both ends (explicit off)" \
  grep -q 'RPS is fixed by the settings here and at "site5"' <<<"$tune"
# auto only on site5: site1 asks all the same (site5's side may be
# measured). /sys is read-only in these containers, so it says why and
# changes nothing (the systemd test calibrates for real).
check "site5: rps-transport auto (a setting of this site)" x site5 "wanderlan settings rps-transport auto --confirm"
tune=$(x site1 "wanderlan tune site5" 2>&1)
check "tune from a site that is off: site5 is asked, and says why not" \
  grep -q 'nor at "site5" (/sys cannot be written here' <<<"$tune"
check "site1: rps-transport auto" x site1 "wanderlan settings rps-transport auto --confirm"
check "auto is omitted from local.toml" x site1 "! grep -q '^rps_transport =' /etc/wanderlan/local.toml"
tune=$(x site1 "wanderlan tune site5" 2>&1)
check "tune: RPS cannot be changed here, and says why" grep -q 'RPS cannot be changed here (/sys cannot be written here' <<<"$tune"
check "the status keeps it for the peer (shown in the terminal UI)" \
  x site1 "wanderlan status --json | jq -e '.peers[] | select(.name == \"site5\") | .tuning.state == \"unchangeable\"'"
for s in site1 site5; do
  x "$s" "wanderlan settings rps-tunnel default --confirm" >/dev/null
done

perf=$(x site5 "wanderlan perf --seconds 1" 2>&1)
check "perf names the path MTU of site5" grep -q 'Path MTU to "site[0-9]" is 1400: packets over 1346 bytes are split in two outside' <<<"$perf"
check "perf looks at the receive queues of the trunk" grep -q 'trunk0: ' <<<"$perf"

# Connection tracking is loaded in the test kernel (the NAT box uses it):
# which tunnel packets skip it is a setting. site1 is a server without
# clients: by default (clients) it tracks them, with all it skips them both
# ways, with off again not.
if x site1 "test -e /proc/sys/net/netfilter/nf_conntrack_max"; then
  notrack() { x site1 "nft list table ip wanderlan 2>/dev/null | grep -c notrack"; }
  check "site1 (a server without clients) tracks its tunnel packets by default" eval '[ "$(notrack)" = 0 ]'
  check "skip-conntrack all" x site1 "wanderlan settings skip-conntrack all --confirm"
  wait_for 20 "site1 skips connection tracking for its tunnel packets, also those to other servers" \
    x site1 "nft list chain ip wanderlan out | grep -q 'udp dport 51822 notrack' && nft list chain ip wanderlan pre | grep -q 'udp dport 51822 fib daddr type local notrack'"
  check "skip-conntrack off" x site1 "wanderlan settings skip-conntrack off --confirm"
  wait_for 20 "site1 tracks them all again" eval '[ "$(notrack)" = 0 ]'
  x site1 "wanderlan settings skip-conntrack default --confirm" >/dev/null
else
  info "connection tracking not loaded here: no notrack rules expected"
fi

# The shaper (shape): cake on every tunnel of site1 at the rate set, its rate
# changed in place, gone with off; a root qdisc of someone else stays. auto:
# 90 % of what the speed test above measured (site5 too: site1 told it).
# The frames stay below half of TCP's rate here (TCP has its offloads), but
# every one arrives: nothing collapsed, the rate counts.
peer_json() { # peer_json <site> <peer> <jq filter>: true if it holds
  x "$1" "wanderlan status --json | jq -e '.peers[] | select(.name == \"$2\") | $3'"
}
vx=$(x site1 "wanderlan status --json | jq -r '.peers[] | select(.name == \"site5\") | .port'")
if x site1 "tc qdisc add dev lo root handle 99: cake && tc qdisc del dev lo root"; then
  check "site1: shape 100mbit" x site1 "wanderlan settings shape 100mbit --confirm"
  check "the setting is in local.toml" x site1 "grep -qx 'shape = \"100mbit\"' /etc/wanderlan/local.toml"
  wait_for 20 "cake 574c: on $vx at 100Mbit, besteffort, nonat" \
    x site1 "tc qdisc show dev $vx root | grep -q 'cake 574c: root .*bandwidth 100Mbit besteffort .*nonat'"
  check "the status shows the shaper" peer_json site1 site5 '.shaper.rate_bps == 100000000'
  check "the clsact qdisc of the programs is there too" x site1 "tc qdisc show dev $vx | grep -q clsact"
  check "site1: shape 200mbit" x site1 "wanderlan settings shape 200mbit --confirm"
  wait_for 20 "its rate changes in place" \
    x site1 "tc qdisc show dev $vx root | grep -q 'cake 574c: root .*bandwidth 200Mbit'"
  check "the clsact qdisc stays" x site1 "tc qdisc show dev $vx | grep -q clsact"
  perf=$(x site1 "wanderlan perf --seconds 1" 2>&1)
  check "perf names the shaper" grep -q "(${vx}): shaped to 200mbit (cake, shape = 200mbit)" <<<"$perf"
  check "site1: shape off" x site1 "wanderlan settings shape off --confirm"
  wait_for 20 "the shaper is gone, the clsact qdisc stays" \
    x site1 "! tc qdisc show dev $vx | grep -q cake && tc qdisc show dev $vx | grep -q clsact"

  x site1 "tc qdisc replace dev $vx root handle 1: pfifo"
  check "site1: shape 100mbit, with a root qdisc of someone else on $vx" \
    x site1 "wanderlan settings shape 100mbit --confirm"
  wait_for 20 "the status says it is left alone" \
    peer_json site1 site5 '.shaper.note | test("someone else")'
  check "the root qdisc of someone else stays" x site1 "tc qdisc show dev $vx root | grep -q 'pfifo 1: root'"
  x site1 "tc qdisc del dev $vx root"
  wait_for 20 "without it, the shaper comes" \
    x site1 "tc qdisc show dev $vx root | grep -q 'cake 574c: root'"
  reload_changes_nothing site1 "site1: reloading the configuration with shapers changes nothing"

  check "site1: shape auto" x site1 "wanderlan settings shape auto --confirm"
  wait_for 20 "auto: 90 % of what the speed test to site5 measured" \
    peer_json site1 site5 '(.shaper.note | test("^90 % of")) and .shaper.rate_bps > 0'
  check "a tunnel not measured yet has none, and the status says how to measure it" \
    x site1 "wanderlan status --json | jq -e '[.peers[].shaper.note // \"\" | test(\"not measured yet\")] | any'"
  check "site5: shape auto" x site5 "wanderlan settings shape auto --confirm"
  wait_for 20 "site5 shapes its tunnel to site1 by what site1 measured and told it" \
    peer_json site5 site1 '.shaper.rate_bps > 0'
  for s in site1 site5; do
    x "$s" "wanderlan settings shape default --confirm" >/dev/null
  done
  wait_for 20 "the shapers are gone again" \
    eval '! x site1 "tc qdisc show | grep -q \"cake 574c:\"" && ! x site5 "tc qdisc show | grep -q \"cake 574c:\""'
else
  info "this kernel has no cake (sch_cake): no shaper expected"
fi
