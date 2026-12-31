# shellcheck shell=bash
# The lane relay as it ships: on without a variable where the box can (the
# daemons start with every capability, as the unit grants CAP_SYS_ADMIN for
# its namespace), its first stage: the legs. natc1 joins site2 (encrypted),
# sets nothing and gets four lanes (both run the relay); one warm leg each
# way. Each leg is one MPTCP connection with exactly one subflow per lane:
# the first to port 51824 over wlgx, the joins of the lane client (natc1)
# to 51825 over wlgx1, 51826 over wlgx2 and 51827 over wlgx3; site2's joins
# are refused at natc1. Its second stage, the interception: both boxes have
# the relay's namespace, a veth per VLAN of the tunnel, and the programs of the
# tunnel between them split into it (B1 out, B2 in), not those of site2's
# tunnel to site1. Its third stage, the splits: a connection of natc1's
# client to site2's ends at natc1, rides one leg to site2, which connects
# on as the client; 64 MiB each way arrive byte-exact, a half close
# passes, a server that speaks first is heard, a closed port resets the
# client's connection (which natc1 had taken), and the daemons (strace)
# touch the spliced sockets with nothing but the header and its reply. The
# status of both boxes shows the relay on and ready, the splits and their
# bytes, and subflows on every lane that carried bytes. The other way
# (site2's client to natc1's, site2 splits) the same, also with iperf3. A
# send limit (shape) of 20 Mbit/s for the tunnel holds the relay's TCP
# without a drop, the relay and the lanes stay, and it goes again.
# The devices' IPv6 (unique local addresses on VLAN 20, both boxes take
# it): their connections are split as those of IPv4, both ways, 16 MiB
# each way byte-exact; between link-local addresses they are not; with
# the relay's IPv6 off at site2 (WANDERLAN_LANE_RELAY_IPV6=0, as a box of
# 1.3.28 there) natc1 says so and IPv6 passes unsplit both ways, IPv4 is
# still split; a restart of either box while a transfer of IPv6 runs
# resets it, and the next one is split again. At a path of 1492 and
# where the relay is off, IPv6 passes too. The legs' packets leave their
# MPTCP option at home: 28 bytes more of MTU, byte-exact with losses, with
# the programs of one box taken away while a transfer runs (whole packets
# of today's size at once), and with it off at one box. A
# lane that goes down at natc1: its table leads over another lane at once,
# a transfer passes, and back once it is up. The path is gone for 4 s while
# a transfer runs: natc1 makes the waiting subflows go on at once as site2
# answers again, its log and its status say so; where a firewall of natc1
# drops the ICMP it sends itself for that, the transfer goes on by the
# kernel's timers, and the log says why, once. Both boxes restarted
# together, with the pools as they are by default, are ready again within
# seconds of the later one's listener. At a path of 1492, full
# frames pass whole, their tunnel packets split between the boxes, and so
# does UDP of the devices' sockets (their checksum still to be computed, as
# from a VM) of 1300 to 1472 and 4000 bytes both ways; with the
# compression and the split between the boxes off at site2 and fragments
# lost the same, through the detour of the box. There both boxes bundle
# the rests of those tunnel packets: datagrams of mixed sizes both ways at
# once arrive with their content, in order and once (udp-check; where the
# kernel of the box that receives changes the order behind WireGuard, before
# Linux 6.16, the bundles in order and at most 2 % late), also
# while either box restarts; with it off at site2 (WANDERLAN_BUNDLE=0)
# both boxes' kernels fragment as before. A restart leaves nothing
# twice, and the compression runs both ways again. The compression of the
# VXLAN packets between the WireGuard devices (all but TCP): both boxes
# say it runs both ways; pings (the ARP of a flushed neighbour first)
# and UDP of small and large datagrams pass
# compressed (protocol 253 between the inner addresses), none lost; off
# at site2 (WANDERLAN_COMPRESS=0, as with an older version there) nothing
# is compressed either way and all passes, and after site2's next restart
# both ways again. The table of the compression (protocol 254): both boxes
# define entries towards each other, pings and UDP go short both ways and
# no short packet is dropped; with the confirmations lost (the NAT drops
# the messages of the table) a new conversation goes as definitions,
# nothing short, none lost; with the definitions lost (a filter at site2)
# nothing short goes and site2 drops no short packet; once they pass, it
# goes short. A restart of site2 loses at most 1 s of pings more than
# without the table at natc1 (WANDERLAN_COMPRESS_TABLE=0, as a peer of
# 1.3.28 would). Started without CAP_SYS_ADMIN (no namespace), the relay is off and
# says why, nothing of it is there, the tunnel has one lane, the box with
# the relay does not relay to it, and TCP passes both ways unsplit, in
# VXLAN, not compressed; no packet failed to decode. (natc1
# leaves site2 again at the end. Skipped below the relay's gates: x86_64 or
# aarch64, MPTCP on.)
# Starts from: five sites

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
# relay_whole96 <box>: whether it has two legs at least, and each a subflow
# on every lane.
relay_whole96() {
  relay_legs96 "$1" | awk '!/^51824 51825 51826 51827 / { part = 1 } END { exit !(NR >= 2 && !part) }'
}
# relay_sent96 <box>: of the legs it dialed the one that sent the most by
# now: per subflow "<lane>:<bytes sent>", sorted by lane.
relay_sent96() {
  local out
  out=$(x "$1" "ss -tniH state established '( dport >= :51824 and dport <= :51827 ) or ( sport >= :51825 and sport <= :51827 )'")
  awk '
    /^[^ \t]/ { l = $(NF - 1); p = $NF; next }
    match($0, /token:[0-9a-f]+\(id:[0-9]+\)\/[0-9a-f]+/) {
      t = substr($0, RSTART, RLENGTH); sub(/.*\//, "", t)
      n = split(l, la, ":"); lp = la[n]
      n = split(p, pa, ":"); pp = pa[n]
      port = (lp >= 51824 && lp <= 51827) ? lp : pp
      sent = match($0, /bytes_sent:[0-9]+/) ? substr($0, RSTART + 11, RLENGTH - 11) : 0
      if (pp == 51824) dialed[t] = 1
      sum[t] += sent; line[t] = line[t] port - 51824 ":" sent "\n"
    }
    END { for (t in dialed) if (best == "" || sum[t] > sum[best]) best = t; if (best != "") printf "%s", line[best] }' <<<"$out" | sort
}
# relay_dev96 <box> <from> <to> <sport> <dport>: the device TCP between
# them leaves by
relay_dev96() {
  x "$1" "ip -o route get $3 from $2 ipproto tcp sport $4 dport $5" | grep -o 'dev [^ ]*' | cut -d' ' -f2
}
relay_rules96() { x "$1" "ip rule show | grep -cE '^10(6[0-3]|7[6-9]):.*ipproto tcp' || true"; }
relay_rules_lo96() { x "$1" "ip rule show | grep -cE '^10(6[0-3]|7[6-9]):.*iif lo .*ipproto tcp' || true"; }
# Whether reverse path filtering is strict for a lane device of $1, as the
# daemon reads it (the larger of all and default or the device is 1): then
# the relay's rules take every interface, else only what the box sends.
rp_strict96() {
  x "$1" 'c=/proc/sys/net/ipv4/conf; a=$(cat $c/all/rp_filter)
    for d in $c/default $c/wlg?[1-9]; do
      [ -e "$d/rp_filter" ] || continue
      v=$(cat "$d/rp_filter"); [ "$a" -gt "$v" ] && v=$a
      [ "$v" = 1 ] && { echo strict; exit 0; }
    done
    echo loose'
}
relay_log96() { # relay_log96 <box> <text>: lines of the log with it
  x "$1" "grep -cF -- '$2' /var/log/wanderland.log || true"
}
relay_st96() { # relay_st96 <box> <peer site> <jq expression on its relay status>
  jqs "$1" ".peers[] | select(.name == \"$2\") | .relay | $3"
}
# comp96 <box> <peer>: what its status says of the compression of its
# tunnel to the peer: "<sends compressed> <the peer decodes> <it decodes>
# <undecodable> <failed>"
comp96() {
  relay_peer96 "$1" "$2" '.wireguard.compress | "\(.sends) \(.peer_decodes) \(.decodes) \(.undecodable) \(.failed)"'
}
# natc1 captures the compressed packets on all its devices: protocol 253
# (without the table) and 254 (the table's: short packets and definitions)
comp_capture96() {
  x natc1 "rm -f /tmp/comp96.pcap; (timeout 120 tcpdump -nUi any -w /tmp/comp96.pcap 'ip proto 253 or ip proto 254' >/dev/null 2>&1 &); sleep 1"
}
# comp_seen96: stops the capture: "<compressed to site2> <from site2>
# <short ones to site2> <from site2>" (short: protocol 254 without the bit
# of a definition; one that comes in on a lane that hands it on to wlgx is
# seen twice).
comp_seen96() {
  sleep 1
  xq natc1 "pkill -x tcpdump; sleep 0.5"
  x natc1 "r() { tcpdump -nr /tmp/comp96.pcap \"\$1\" 2>/dev/null | grep -c \"IP \$2 > \$3:\"; }
    s='ip proto 254 and ip[20] & 0x10 == 0'
    echo \$(r ip $n1 $s2) \$(r ip $s2 $n1) \$(r \"\$s\" $n1 $s2) \$(r \"\$s\" $s2 $n1)"
}
# comp_ping96 <count> <size> [<-M do|dont>]: natc1's client pings site2's
# (ping checks the data that comes back) while natc1 captures: "<lost>
# <wrong data> <compressed to site2> <from site2> <short to site2> <from
# site2>".
comp_ping96() {
  local out
  comp_capture96
  out=$(x c-natc1 "ping -c $1 -i 0.02 -W 2 -s $2 -M ${3:-do} 10.20.0.2 2>&1" || true)
  echo "$(awk '/packets transmitted/ { print $1 - $4; f = 1 } END { if (!f) print "x" }' <<<"$out") $(grep -c 'wrong data' <<<"$out") $(comp_seen96)"
}
# asked96 <box> <its address>: how many of the short packets from it in the
# last capture are questions of the box itself: after a flush of its bridges
# it asks each device it knew behind the tunnel for its address, from the
# tunnel's MAC address, by ARP from 192.0.0.170 or by a neighbour
# solicitation from the link-local address of that MAC address. (Byte by byte
# behind the IPv4 header, the kind and the index; only a checksum and the
# address asked for are left open.)
asked96() {
  local mac from
  mac=$(x "$1" "cat /sys/class/net/\$(tun $([ "$1" = natc1 ] && echo site2 || echo natc1))/address" | tr -d ':\r\n')
  from=$(printf 'fe80000000000000%02x%sfffe%s' $((0x${mac:0:2} ^ 2)) "${mac:2:4}" "${mac:6:6}")
  x natc1 "tcpdump -nxr /tmp/comp96.pcap 'ip proto 254 and ip[20] & 0x10 == 0 and src host $2' 2>/dev/null" |
    awk '/^[0-9]/ { if (p != "") print p; p = ""; next } { for (i = 2; i <= NF; i++) p = p $i } END { if (p != "") print p }' |
    grep -cE "^.{40}(0[3b]..0001080006040001${mac}c00000aa0{12}.{8}0{36}|0[2a]..6000000000203aff$from.{32}8700.{4}0{8}.{32}0101$mac)\$" || true
}
# comp_udp96 <bytes>: 3 s of iperf3 -u at 5 Mbit/s in datagrams of <bytes>
# from natc1's client to site2's while natc1 captures: "<less than 1 % lost>
# <compressed to site2> <from site2> <short to site2> <from site2>"
comp_udp96() {
  local ok
  comp_capture96
  x c-site2 "(timeout 30 iperf3 -s -1 -p 5286 >/dev/null 2>&1 &); sleep 1"
  ok=$(x c-natc1 "timeout 30 iperf3 -u -c 10.20.0.2 -p 5286 -t 3 -b 5M -l $1 -J" |
    jq "$UDP_ARRIVED")
  echo "$ok $(comp_seen96)"
}
# After a restart of one of the two boxes each compresses nothing to the other
# for a moment (10 to 100 ms): the one that stayed up when the first request
# of the new run counts, the new run itself when the first request of the
# other does, 2 to 10 s after its start, until the next answer says again
# that the peer decodes. The status before that says "true" already, so a
# count of compressed packets waits for it in the logs.
# log_lines96 <box>: the lines of its daemon's log (before the restart)
log_lines96() { x "$1" "wc -l < /var/log/wanderland.log"; }
# told96 <box> <peer> <lines>: after these lines of its log the box saw the
# new run (by an answer: "started again", nothing goes uncompressed then;
# or by a request: "no longer decodes") and knows that the peer decodes
told96() {
  x "$1" "tail -n +$(($3 + 1)) /var/log/wanderland.log | sed 's/\x1b\[[0-9;]*m//g' | awk -v p='\"$2\"' '
    index(\$0, p \" no longer decodes compressed packets\") { seen = 1; gone = 1 }
    index(\$0, p \" decodes compressed packets\") { gone = 0 }
    index(\$0, p \" started again: \") { seen = 1 }
    END { exit !(seen && !gone) }'"
}
# decodes96 <tag> <lines of natc1's log> <lines of site2's>: waits for that at
# both. (A peer whose request came before its first answer was never said to
# decode before: nothing to see in the log, and nothing to come once two
# rounds of the probes, 5 s each, are over.)
decodes96() {
  local b peer n start
  for b in "natc1 site2 $2" "site2 natc1 $3"; do
    read -r b peer n <<<"$b"
    start=$SECONDS
    until told96 "$b" "$peer" "$n"; do
      if [ $((SECONDS - start)) -ge 15 ]; then
        info "$1: the log of $b says nothing of a new run of $peer"
        continue 2
      fi
      sleep 1
    done
    info "$1: $b saw the new run, $peer says it decodes ($((SECONDS - start)) s)"
  done
}
# reasm96 <box>: the IPv4 packets its kernel put together (ReasmOKs)
reasm96() {
  x "$1" "nstat -az IpReasmOKs | awk '/IpReasmOKs/ { print \$2 }'"
}
# udp_sizes96 <tag> [whole|bundled]: UDP of a socket of the devices (their veth
# leaves the checksum to be computed, as a VM's virtio port does) in
# datagrams of 1300 to 1472 bytes and of 4000 (fragmented by the sender),
# both ways, 2 s at 2 Mbit/s each: less than 1 % lost. Where fragments are
# lost, the frames go through the detour of the box first and are split as
# they come back; the boxes count them. With whole: split between the
# boxes, the frames go whole (no detour), the kernels of the boxes put
# their tunnel packets together, the devices nothing of those up to 1472
# bytes; with bundled: the programs of the boxes do, their kernels nothing
# either.
udp_sizes96() {
  local size dir ok from dev0 box0 dev1 box1
  dev0=$(($(reasm96 c-natc1) + $(reasm96 c-site2)))
  box0=$(($(reasm96 natc1) + $(reasm96 site2)))
  for size in 1300 1380 1400 1472 4000; do
    if [ "$size" = 4000 ] && [ -n "${2:-}" ]; then
      dev1=$(($(reasm96 c-natc1) + $(reasm96 c-site2)))
      box1=$(($(reasm96 natc1) + $(reasm96 site2)))
      info "$1: 1300 to 1472 bytes: the boxes put $((box1 - box0)) packets together, the devices $((dev1 - dev0))"
      if [ "$2" = whole ]; then
        check "$1: the kernels of the boxes put the tunnel packets together" test $((box1 - box0)) -gt 0
      else
        check "$1: the kernels of the boxes put nothing together (the tunnel packets came bundled)" test $((box1 - box0)) -eq 0
      fi
      check "$1: the devices put nothing together (the frames came whole)" test $((dev1 - dev0)) -eq 0
    fi
    for dir in "" -R; do
      from="natc1's client to site2's"
      [ -n "$dir" ] && from="site2's client to natc1's"
      x c-site2 "(timeout 30 iperf3 -s -1 -p 5287 >/dev/null 2>&1 &); sleep 1"
      ok=$(x c-natc1 "timeout 30 iperf3 -u -c 10.20.0.2 -p 5287 -t 2 -b 2M -l $size $dir -J" |
        jq "$UDP_ARRIVED")
      check "$1: VLAN 20: UDP in datagrams of $size bytes from $from, less than 1 % lost" test "$ok" = true
    done
  done
  if [ -n "${2:-}" ]; then
    return
  fi
  check "$1: natc1 sent frames through the detour" \
    test "$(relay_peer96 natc1 site2 '.detoured // 0')" -gt 0
  check "$1: site2 too" test "$(relay_peer96 site2 natc1 '.detoured // 0')" -gt 0
}
# comp_pass96 <tag> <how>: pings and UDP of 64 and 1350 bytes pass, none
# lost; <how> 253: compressed both ways (protocol 253 or 254), else none.
# (Larger datagrams than 1358 bytes are split between the boxes, whose
# parts are not compressed: at the path of 1492 above, and case 98.)
comp_pass96() {
  local tag=$1 how=$2 lost wrong out in ok size
  wait_for 60 "$tag: VLAN 20: pings pass" x c-natc1 "ping -c 3 -i 0.2 -W 1 10.20.0.2"
  # (The neighbour flushed: its ARP request, a broadcast, goes first.)
  x c-natc1 "ip neigh flush all"
  read -r lost wrong out in sout sin <<<"$(comp_ping96 50 56)"
  info "$tag: 50 pings: $lost lost, $wrong with wrong data; compressed at natc1: $out to site2, $in from it (short: $sout, $sin)"
  check "$tag: VLAN 20: 50 pings from natc1's client to site2's and back, none lost, no wrong data" \
    test "${lost:-x} ${wrong:-x}" = "0 0"
  if [ "$how" = 253 ]; then
    check "$tag: they went compressed, both ways" test "${out:-0}" -ge 50 -a "${in:-0}" -ge 50
  else
    check "$tag: they went uncompressed, both ways" test "${out:-1}" = 0 -a "${in:-1}" = 0
  fi
  for size in 64 1350; do
    read -r ok out in sout sin <<<"$(comp_udp96 $size)"
    info "$tag: UDP in datagrams of $size bytes: less than 1 % lost: $ok; compressed at natc1: $out to site2, $in from it (short: $sout, $sin)"
    check "$tag: VLAN 20: 3 s of UDP in datagrams of $size bytes, less than 1 % lost" test "$ok" = true
    if [ "$how" = 253 ]; then
      check "$tag: they went compressed" test "${out:-0}" -ge 1000
    else
      check "$tag: they went uncompressed" test "${out:-1}" = 0
    fi
  done
}

begin "Lane relay: one MPTCP connection per leg, one subflow per lane"

# (The containers share the host's kernel.)
if ! x site2 'case "$(uname -m)" in x86_64 | aarch64) ;; *) false ;; esac &&
  [ "$(cat /proc/sys/net/mptcp/enabled 2>/dev/null)" = 1 ]'; then
  info "this kernel ($(x site2 'uname -rm')) is below the lane relay's gates (x86_64 or aarch64, MPTCP on): it is not checked"
  return 0
fi
limits_natc1=$(x natc1 "ip mptcp limits show")
limits_site2=$(x site2 "ip mptcp limits show")
# The two MPTCP settings of the relay on both boxes, as it makes them where
# the unit runs it (tests/systemd checks that): here /proc/sys is read-only
# for the daemon, so the test writes them through a proc of its own.
# - The kernel's detection of MPTCP blackholes off: else the leg SYNs that a
#   restart of the peer leaves unanswered turn MPTCP off for an hour, and the
#   legs ride one lane.
# - An announcement the other kernel dropped again after 1 s: else Linux 6.12
#   takes the 120 s of its default, and the leg lacks that lane so long
#   (6.18 takes about 1 s by itself).
# mptcp96 <box> <setting> <seconds>
mptcp96() {
  xp "$1" "d=\$(mktemp -d) && mount -t proc proc \$d && echo $3 > \$d/sys/net/mptcp/$2; s=\$?; umount \$d; rmdir \$d; exit \$s"
}
declare -A mptcp_before96
for s in natc1 site2; do
  for v in blackhole_timeout add_addr_timeout; do
    mptcp_before96[$s:$v]=$(x "$s" "cat /proc/sys/net/mptcp/$v")
  done
  check "$s: the kernel's detection of MPTCP blackholes is off" mptcp96 "$s" blackhole_timeout 0
  check "$s: its kernel repeats an unanswered announcement of a lane after 1 s" mptcp96 "$s" add_addr_timeout 1
done
# (Each split goes to the log at debug.)
# (The table of the compression waits 5 s after a start, not 150.)
relay_env="WANDERLAN_LANE_RELAY_POOL=1 WANDERLAN_LANE_RELAY_SUBFLOWS=4 WANDERLAN_COMPRESS_TABLE_HOLD=5 RUST_LOG=info,wanderland::relay=debug,wanderland::daemon=debug"
xp natc1 "$relay_env wl-daemon restart"
xp site2 "$relay_env wl-daemon restart"
wait_for 30 "natc1: the daemon runs" x natc1 "wanderlan status --json"
wait_for 30 "site2: the daemon runs" x site2 "wanderlan status --json"
for s in natc1 site2; do
  if x "$s" "grep -q 'Lane relay: on: ' /var/log/wanderland.log"; then
    pass "$s: the relay is on without a variable (it passed its checks)"
  else
    # (The last start's reason: the log keeps those of the starts before.)
    fail "$s: the relay is on without a variable (it passed its checks): $(x "$s" "grep -o 'Lane relay: off.*' /var/log/wanderland.log | tail -n 1 | grep . || echo 'the log says neither on nor off'")"
  fi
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
wait_eq 60 "natc1 and site2 agree on four lanes, set at neither end (both run the relay)" 4 \
  relay_peer96 natc1 site2 '.wireguard.lanes.agreed // 1'
wait_eq 120 "natc1: its lanes 1 to 3 shook hands" "up up up" \
  relay_peer96 natc1 site2 '[.wireguard.lanes.lanes[]?.state] | join(" ")'
# This case checks all four paths throughout the transfers. The automatic
# choice under load has a separate case, including on guests with two CPUs.
check "natc1 keeps all four lanes active" x natc1 "wanderlan settings lanes site2 4 --confirm"
n1=$(relay_inner96 natc1)
s2=$(relay_inner96 site2)
info "inner addresses: natc1 $n1, site2 $s2"

# endpoints96 <box>: how many ports of lanes its kernel announces on the legs
endpoints96() { x "$1" "ip mptcp endpoint show | grep -c '^24[0-7][.][.0-9]* port 5182[567] .*signal' || true"; }
wait_eq 30 "site2: the path manager's signal endpoints at $s2, ports 51825 to 51827 (it is natc1's lane server)" 3 \
  eval "x site2 \"ip mptcp endpoint show | grep -c '^$s2 port 5182[567] .*signal'\""
for s in natc1 site2; do
  check "$s: its limits are 6 subflows, 3 announcements taken" \
    x "$s" "ip mptcp limits show | grep -q 'add_addr_accepted 3 subflows 6'"
  check "$s: 8 rules by TCP port (prefs 1060 to 1063 and 1076 to 1079)" test "$(relay_rules96 "$s")" = 8
  iif=8
  [ "$(rp_strict96 "$s")" = strict ] && iif=0
  check "$s: $iif of them take only what the box sends (iif lo; none where rp_filter is strict)" \
    test "$(relay_rules_lo96 "$s")" = "$iif"
  check "$s: every lane table is unreachable but for the relay's peers" \
    x "$s" "for t in 1464270848 1464270849 1464270850 1464270851; do ip route show table \$t | grep -q '^unreachable 240.0.0.0/5' || exit 1; done"
done
# (The relay's tick after the lanes take flows routes them: within a second.)
# (MTU 1440: the room of the path of 1500 through WireGuard, once measured;
# 1420 before that. 28 bytes more once every subflow leaves its MPTCP option
# at home: the warm legs from before that are dialed anew within seconds.)
wait_for 90 "natc1: lane 1's table leads to site2 over wlgx1, from its inner address, MTU 1468" \
  x natc1 "ip route show table 1464270849 | grep -q '^$s2 dev wlgx1 .*src $n1 .*mtu lock 1468 advmss 1514'"
check "natc1: the join guard refuses site2's joins (natc1 is the lane client)" \
  x natc1 "nft list chain ip wanderlan wl-relay-pre | grep 'wl relay join' | grep -qE 'ip saddr $s2 tcp dport .*51825-51827'"
check "site2: no join guard (it is no lane client)" \
  x site2 "! nft list chain ip wanderlan wl-relay-pre | grep -q 'wl relay join'"
check "natc1: it announces no ports (it is the lane client of its only peer)" \
  test "$(x natc1 'ip mptcp endpoint show | grep -c . || true')" = 0

want=$'51824 51825 51826 51827 in\n51824 51825 51826 51827 out'
wait_eq 90 "natc1: one leg each way, each one MPTCP connection with a subflow to 51824 to 51827" \
  "$want" relay_legs96 natc1
wait_eq 30 "site2: the same legs" "$want" relay_legs96 site2
# relay_devs96 <box> <own> <peer>: the devices the subflows of lanes 1 to 3
# leave by, then those of the first ones (out and in). The lane client's
# joins go to the server's ports, the server answers from them.
relay_devs96() {
  local box=$1 own=$2 peer=$3 dir got="" port
  if [ "$box" = natc1 ]; then dir=dport; else dir=sport; fi
  for port in 51825 51826 51827; do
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
  wait_eq 30 "$box: the subflows of lanes 1 to 3 leave by wlgx1 to wlgx3, the first ones by wlgx" \
    "wlgx1 wlgx2 wlgx3 wlgx wlgx" relay_devs96 "$box" "$own" "$peer"
done
wait_for 30 "natc1: site2 is ready for the relay" \
  x natc1 "grep -q 'Lane relay: $s2 is ready' /var/log/wanderland.log"
client_vlan c-natc1 20 10.20.0.31/24
client_vlan c-site2 20 10.20.0.2/24
# What site2's client is asked by ARP without an address of who asks, until
# the end of this case: see there.
x c-site2 "rm -f /tmp/asked96.txt; (timeout 7200 tcpdump -Q in -nli trunk0.20 'arp and (arp[14:4] = 0 or arp[14:4] = 0xc00000aa)' > /tmp/asked96.txt 2>/dev/null &); sleep 1"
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
# settled96: from here on every connection between the two clients is split.
# A box makes its bridges forget what they learned at a change of the
# topology (a start of its daemon too), and again 10 and 30 s later. It asks
# for the devices behind its tunnels right after that; the first connection
# to one it did not know, or that does not answer in time, passes unsplit to
# its end (docs/how-it-works.md, "The copy never has a MAC the bridge has
# forgotten"). And while a transfer is split no frame of the far client
# crosses the tunnel. So the last flush is waited for (flushed96), then a
# ping tells both bridges where the other client is.
flushed96() {
  local s
  for s in natc1 site2; do
    wait_for 45 "$s: it flushes its bridges no more (32 s since the last change of the topology)" x "$s" \
      "at=\$(sed 's/\x1b\[[0-9;]*m//g' /var/log/wanderland.log |
          grep 'Flushing learned MAC addresses of .* because the topology changed' | tail -n 1 | cut -d' ' -f1)
        [ -z \"\$at\" ] || [ \$((\$(date +%s) - \$(date -d \"\$at\" +%s))) -ge 32 ]"
  done
}
settled96() {
  flushed96
  wait_for 10 "VLAN 20: the clients reach each other (each bridge knows the other's)" \
    x c-natc1 "ping -c 3 -i 0.2 -W 1 10.20.0.2"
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
# Known by the split above, and since the last flush by its own answer only.
# (It answers a request from 192.0.0.170 only where it has a way back there, as
# a device with a default route in its VLAN has: this one has no default route,
# and where rp_filter is 2, as on Ubuntu, or 1, its kernel says nothing then.)
x c-site2 "ip route replace 192.0.0.170/32 dev trunk0.20"
flushed96
check "natc1 splits the first connection after its last flush too (it asked for the device)" relay_once96
settled96
# The daemons under strace (all threads) while the bytes go: what they read
# and write, and what they splice.
for s in natc1 site2; do
  xp "$s" "rm -f /tmp/strace96.txt; (strace -f -qq -y -s 0 -o /tmp/strace96.txt \
    -e trace=read,write,readv,writev,pread64,pwrite64,recvfrom,sendto,recvmsg,sendmsg,recvmmsg,sendmmsg,splice \
    -p \$(cat /run/wanderland.pid) >/dev/null 2>&1 &); sleep 2"
done
lanes96() { # lanes96 <box>: the bytes sent by wlgx, wlgx1, wlgx2, wlgx3
  x "$1" "for d in wlgx wlgx1 wlgx2 wlgx3; do cat /sys/class/net/\$d/statistics/tx_bytes; done | tr '\n' ' '"
}
read -r -a lanes_before <<<"$(lanes96 natc1)"
x c-site2 "rm -f /tmp/up96.out; (timeout 300 nc -l 5196 > /tmp/up96.out) >/dev/null 2>&1 & sleep 1"
check "VLAN 20: 64 MiB from natc1's client to site2's" \
  x c-natc1 "timeout 300 nc -N 10.20.0.2 5196 < /tmp/up96.bin"
wait_eq 30 "VLAN 20: they arrived byte-exact (sha256)" "$up_sum" \
  x c-site2 "sha256sum < /tmp/up96.out | cut -c1-64"
read -r -a lanes_after <<<"$(lanes96 natc1)"
info "natc1 sent by wlgx to wlgx3 meanwhile (MiB): $(for i in 0 1 2 3; do
  printf '%s ' $(((lanes_after[i] - lanes_before[i]) >> 20)); done)"
check "natc1: every lane carried at least 4 MiB of it" \
  test $(((lanes_after[0] - lanes_before[0]) >> 22)) -ge 1 -a $(((lanes_after[1] - lanes_before[1]) >> 22)) -ge 1 -a \
  $(((lanes_after[2] - lanes_before[2]) >> 22)) -ge 1 -a $(((lanes_after[3] - lanes_before[3]) >> 22)) -ge 1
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
  x c-natc1 "timeout 15 nc 10.20.0.2 5194 < /dev/null | grep -q relay96-banner"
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

begin "Lane relay: the status shows the splits, their bytes and the subflows per lane"

mib64=$((64 << 20))
check "natc1: the relay of its tunnel to site2 is on and ready" \
  test "$(relay_st96 natc1 site2 '"\(.on) \(.ready)"')" = "true true"
# (A split's end and its bytes reach the status of each box a moment after
# the transfer that ended it: waited for. Six splits at least, from 5195 on:
# the first connection, to 5096, may pass unsplit, its SYN a flood to B1
# where it comes before the mirror of the FDB has site2's client.)
wait_for 10 "natc1: at least 6 splits since the start, none running, one failed at least (the closed port)" \
  eval "test \"\$(relay_st96 natc1 site2 '\"\\(.splits >= 6) \\(.active) \\(.failed >= 1)\"')\" = 'true 0 true'"
check "natc1: 68 MiB to site2 and 64 MiB from it through the splits" \
  test "$(relay_st96 natc1 site2 "\"\(.tx_bytes >= $mib64 + 4194304) \(.rx_bytes >= $mib64)\"")" = "true true"
wait_for 10 "site2: the same splits for natc1, the bytes the other way round" \
  eval "test \"\$(relay_st96 site2 natc1 '\"\\(.splits >= 6) \\(.tx_bytes >= $mib64) \\(.rx_bytes >= $mib64 + 4194304)\"')\" = 'true true true'"
for s in natc1 site2; do
  peer=site2
  [ "$s" = site2 ] && peer=natc1
  check "$s: every lane has subflows of the warm legs (one per leg)" \
    test "$(relay_st96 "$s" "$peer" '[.lanes[] | select(.subflows >= 1)] | length')" = 4
done
# (The grep runs in the box: on this side, with pipefail, a grep -q that
# stops at its match would fail the check where docker compose exec still
# writes the rest of the status and dies of the closed pipe.)
check "wanderlan status says it in the lines of the tunnel" \
  x natc1 "wanderlan status | grep -q 'lane relay: on, ready; 0 splits now'"
check "site2: the tunnel to site1 (plain VXLAN) shows no relay" \
  test "$(relay_st96 site2 site1 '.')" = null

begin "Lane relay: the other way, site2's client to natc1's (site2 splits)"

# relay_back96: a connection of site2's client to natc1's that site2 splits.
# (Its first may pass unsplit, a flood to B1, where site2's mirror of the
# FDB does not have natc1's client behind the tunnel yet: natc1's own
# splits carried all of its client's TCP so far.)
relay_back96() {
  local before
  before=$(relay_count96 site2 "Lane relay: split .* over $n1 ended")
  x c-natc1 "(timeout 10 nc -l 5295 >/dev/null) >/dev/null 2>&1 & sleep 0.5"
  x c-site2 "echo back | timeout 5 nc -N 10.20.0.31 5295" || return 1
  sleep 1
  [ "$(relay_count96 site2 "Lane relay: split .* over $n1 ended")" -gt "$before" ]
}
wait_for 60 "site2 splits a connection of its client to natc1's" relay_back96
x c-site2 "head -c 16M /dev/urandom > /tmp/rup96.bin"
x c-natc1 "head -c 16M /dev/urandom > /tmp/rdown96.bin"
rup_sum=$(x c-site2 "sha256sum < /tmp/rup96.bin | cut -c1-64")
rdown_sum=$(x c-natc1 "sha256sum < /tmp/rdown96.bin | cut -c1-64")
before_a=$(relay_st96 site2 natc1 '.splits')
before_b=$(relay_st96 natc1 site2 '.splits')
x c-natc1 "rm -f /tmp/rup96.out; (timeout 120 nc -l 5296 > /tmp/rup96.out) >/dev/null 2>&1 & sleep 1"
check "VLAN 20: 16 MiB from site2's client to natc1's" \
  x c-site2 "timeout 120 nc -N 10.20.0.31 5296 < /tmp/rup96.bin"
wait_eq 30 "VLAN 20: they arrived byte-exact (sha256)" "$rup_sum" \
  x c-natc1 "sha256sum < /tmp/rup96.out | cut -c1-64"
x c-natc1 "(timeout 120 nc -l -N 5297 < /tmp/rdown96.bin) >/dev/null 2>&1 & sleep 1"
check "VLAN 20: 16 MiB from natc1's client back to site2's" \
  x c-site2 "rm -f /tmp/rdown96.out; timeout 120 nc 10.20.0.31 5297 < /dev/null > /tmp/rdown96.out"
check "VLAN 20: they arrived byte-exact (sha256)" \
  test "$(x c-site2 "sha256sum < /tmp/rdown96.out | cut -c1-64")" = "$rdown_sum"
relay_iperf96() { # relay_iperf96 <port> [-R]: Mbit/s of 3 s of one connection, site2's client to natc1's
  x c-natc1 "(timeout 30 iperf3 -s -1 -p $1 >/dev/null 2>&1 &); sleep 1"
  x c-site2 "timeout 30 iperf3 -c 10.20.0.31 -p $1 -t 3 $2 -J" |
    jq '.end.sum_received.bits_per_second / 1e6 | floor'
}
up=$(relay_iperf96 5298 "")
down=$(relay_iperf96 5299 -R)
info "iperf3, one connection through the splits: $up Mbit/s from site2's client, $down Mbit/s to it"
check "VLAN 20: iperf3 both ways carried data" test "${up:-0}" -gt 0 -a "${down:-0}" -gt 0
# While a split runs, the status shows it and its subflows on every lane.
# (A subflow and what it sent leave the status with the split: the checks
# look at one status, taken while iperf3 runs, which it does until it is
# stopped below. On a slow machine seconds pass between two looks.)
# relay_running96: takes that status of site2; its splits run and its
# lanes' subflows sent 128 MiB in all, whichever lanes it went by.
relay_running96() {
  running=$(relay_st96 site2 natc1 '.')
  jq -e '.active >= 1 and ([.lanes[].tx_bytes] | add) >= 134217728' <<<"$running"
}
# A leg site2 dials can lack a lane in two ways. natc1's kernel dropped the
# announcement: it comes again after 1 s, and the check waits for it. Or it
# answered the announcement before natc1's daemon had accepted the leg, and
# refused the join: that one never comes again, and only that is allowed.
# refused96: the joins natc1's kernel refused so since it started.
refused96() { x natc1 "nstat -asz MPTcpExtMPJoinSynTxCreatSkErr | awk '/CreatSkErr/ {print \$2}'"; }
# relay_lanes96: no leg natc1 dialed lacks a lane, and every lane that one of
# site2's lacks is one of those refused since refused_before (one for each
# leg closed since closed_before for want of a lane is off: that leg is not
# in the list any more). Sets legs, missing, refused, closed. (What allows a
# lane is read before the legs, what forbids one after them: a change in
# between only makes it look again.)
relay_lanes96() {
  refused=$(refused96)
  legs=$(relay_legs96 site2)
  closed=$(relay_st96 site2 natc1 '.replaced')
  refused=$((refused - refused_before)) closed=$((closed - closed_before))
  missing=$(awk '{ for (p = 51824; p <= 51827; p++) if (!index($0, p)) n[$NF]++; legs[$NF]++ }
    END { print n["in"] ? "one of natc1\047s" : legs["out"] ? n["out"] + 0 : "no leg" }' <<<"$legs")
  [ "$missing" -le $((refused - closed)) ]
}
# relay_all96: and each lane of the leg that carries it sent 1 MiB or more
# of it, by ss and by the status. Sets sent, running.
relay_all96() {
  relay_lanes96 || return 1
  sent=$(relay_sent96 site2)
  running=$(relay_st96 site2 natc1 '.')
  [ -n "$sent" ] && ! awk -F: '$2 < 1048576 { bad = 1 } END { exit !bad }' <<<"$sent" &&
    jq -e --argjson on "[$(cut -d: -f1 <<<"$sent" | paste -sd ,)]" \
      '[.lanes[] | select(.lane as $l | $on | index($l)) | .subflows >= 2 and .tx_bytes >= 1048576] | length == ($on | length) and all' <<<"$running"
}
wait_eq 60 "site2: one leg of its own waits, with every lane" "51824 51825 51826 51827 out" \
  eval "relay_legs96 site2 | grep ' out\$'"
refused_before=$(refused96)
closed_before=$(relay_st96 site2 natc1 '.replaced')
x c-natc1 "(timeout 120 iperf3 -s -1 -p 5290 >/dev/null 2>&1 &); sleep 1"
x c-site2 "(timeout 120 iperf3 -c 10.20.0.31 -p 5290 -t 90 >/dev/null 2>&1 &)"
wait_for 30 "site2: splits run now, 128 MiB of them sent" relay_running96
info "site2: by lane while iperf3 runs (subflows, MiB out, MiB in): $(jq -r '[.lanes[] | "\(.lane): \(.subflows) \(.tx_bytes / 1048576 | floor) \(.rx_bytes / 1048576 | floor)"] | join(", ")' <<<"$running")"
# (iperf3's control connection takes site2's one warm leg; its data
# connection waits for the pool's refill, which site2 dials at once and
# fills at once.)
wait_for 30 "site2: its legs have every lane but those natc1's kernel refused" relay_lanes96
info "site2: its legs while iperf3 runs (ports of the subflows, who opened it): $(paste -sd ';' <<<"$legs"); lanes missing: $missing; joins natc1's kernel refused meanwhile: $refused, legs closed for want of a lane: $closed"
wait_for 30 "site2: every lane of the leg that carries it sent at least 1 MiB of it" relay_all96
info "site2: that leg, bytes sent by lane: $(paste -sd ' ' <<<"$sent")"
xq c-site2 "pkill -x iperf3"
wait_for 15 "site2: it split them (2 transfers, 3 iperf3 runs of 2 connections each), none runs any more" \
  eval "[ \"\$(relay_st96 site2 natc1 '.active == 0 and .splits >= $((before_a + 8))')\" = true ]"
check "natc1: it connected them on for site2" \
  test "$(relay_st96 natc1 site2 '.splits')" -ge $((before_b + 8))
check "site2: the 16 MiB went to natc1 through its splits" \
  test "$(relay_count96 site2 ":5296 \\(VLAN 20\\) over $n1 ended: 16.0 MiB to the server")" -gt 0
check "natc1: and the 16 MiB back to the device" \
  test "$(relay_count96 natc1 ":5297 \\(VLAN 20\\) for $s2 ended: 0 bytes to the server, 16.0 MiB to the device")" -gt 0

begin "Lane relay: a send limit for the tunnel (shape), beside the relay"

# limit96 <jq expression>: on what site2's status says of its limit to natc1
limit96() { relay_peer96 site2 natc1 ".shaper | $1"; }
check "site2: no limit set, no code of one on its WireGuard device" \
  x site2 "! wl-hooks wlgx egress | grep -q limit="
check "site2: shape natc1 20mbit" x site2 "wanderlan settings shape natc1 20mbit --confirm"
wait_eq 30 "site2: its status shows the send limit of 20 Mbit/s" "true 20000000" \
  limit96 '"\(.limit) \(.rate_bps)"'
check "site2: only in the tunnel to natc1" \
  test "$(relay_peer96 site2 site1 '.shaper')" = null
check "site2: the relay to natc1 stays ready, with four lanes" \
  test "$(relay_st96 site2 natc1 .ready) $(relay_peer96 site2 natc1 '.wireguard.lanes.agreed')" = "true 4"
check "site2: every lane's device has it" \
  x site2 "for d in wlgx wlgx1 wlgx2 wlgx3; do wl-hooks \$d egress | grep -q limit= || exit 1; done"
before_a=$(relay_st96 site2 natc1 '.splits')
up=$(relay_iperf96 5310 "")
info "iperf3 through the relay at a limit of 20 Mbit/s: ${up:-?} Mbit/s; site2: $(limit96 '"\(.drops) dropped, the relay waited \(.wait_relay_us) µs at most"')"
# (18 over a longer time; the first seconds carry less.)
check "VLAN 20: TCP through the relay keeps to it (5 to 20 Mbit/s of data)" \
  test "${up:-0}" -ge 5 -a "${up:-0}" -le 20
check "site2: the relay split it" test "$(relay_st96 site2 natc1 '.splits')" -gt "$before_a"
check "site2: nothing of it was dropped" test "$(limit96 '.drops // 0')" = 0
check "site2: shape natc1 default" x site2 "wanderlan settings shape natc1 default --confirm"
wait_eq 30 "site2: no limit any more" null limit96 .
check "site2: and no code of it" x site2 "! wl-hooks wlgx egress | grep -q limit="
up=$(relay_iperf96 5311 "")
check "VLAN 20: TCP goes as fast as before (${up:-?} Mbit/s)" test "${up:-0}" -gt 25

begin "Lane relay: the devices' IPv6, split as IPv4"

# Unique local addresses of the clients on VLAN 20, and a link-local one
# each (a flush of the device by an earlier case took its own).
d6n=fd00:20::31
d6s=fd00:20::2
for c in c-natc1:$d6n:31 c-site2:$d6s:2; do
  a=${c#*:}
  x "${c%%:*}" "ip -6 addr add ${a%:*}/64 dev trunk0.20 nodad 2>/dev/null || ip -6 addr show dev trunk0.20 | grep -q '${a%:*}/64'
    ip -6 -o addr show dev trunk0.20 scope link | grep -q . || ip -6 addr add fe80::20:${a##*:}/64 dev trunk0.20 nodad"
done
for s in natc1 site2; do
  check "$s: its relay takes TCP of IPv4 and IPv6 (its log)" \
    x "$s" "grep 'Lane relay: on: ' /var/log/wanderland.log | tail -n 1 | grep -q 'TCP of IPv4 and IPv6 '"
done
wait_eq 30 "natc1: site2 takes the splits of IPv6 (its status)" true relay_st96 natc1 site2 '.ipv6'
wait_eq 30 "site2: natc1 too" true relay_st96 site2 natc1 '.ipv6'
check "wanderlan status says it in the lines of the tunnel" \
  x natc1 "wanderlan status | grep 'lane relay: on' | grep -q '; IPv4 and IPv6'"
expect_ping c-natc1 $d6s "VLAN 20: IPv6: natc1's client reaches site2's through the tunnel"
# relay_v6once96 <from client> <to address> <listening client> <port> <box>
# <peer's inner address>: a connection of IPv6 that <box> splits (its log
# has one more split of the port that ended).
relay_v6once96() {
  local before
  before=$(relay_count96 "$5" "\\]:$4 \\(VLAN 20\\) over $6 ended")
  x "$3" "(timeout 10 nc -6 -l $4 >/dev/null) >/dev/null 2>&1 & sleep 0.5"
  x "$1" "echo once6 | timeout 5 nc -N $2 $4" || return 1
  sleep 1
  [ "$(relay_count96 "$5" "\\]:$4 \\(VLAN 20\\) over $6 ended")" -gt "$before" ]
}
wait_for 60 "natc1 splits a connection of IPv6 of its client to site2's" \
  relay_v6once96 c-natc1 $d6s c-site2 5390 natc1 "$s2"
# relay_v6pass96 <tag> <port>: 16 MiB of IPv6 from natc1's client to
# site2's and 16 MiB back (ports <port> and the next), byte-exact, both
# split by natc1 and connected on by site2.
relay_v6pass96() {
  local tag=$1 port=$2 up down
  settled96
  x c-natc1 "head -c 16M /dev/urandom > /tmp/v6up96.bin"
  x c-site2 "head -c 16M /dev/urandom > /tmp/v6down96.bin"
  up=$(x c-natc1 "sha256sum < /tmp/v6up96.bin | cut -c1-64")
  down=$(x c-site2 "sha256sum < /tmp/v6down96.bin | cut -c1-64")
  x c-site2 "rm -f /tmp/v6up96.out; (timeout 120 nc -6 -l $port > /tmp/v6up96.out) >/dev/null 2>&1 & sleep 1"
  check "$tag: VLAN 20: 16 MiB of IPv6 from natc1's client to site2's" \
    x c-natc1 "timeout 120 nc -N $d6s $port < /tmp/v6up96.bin"
  wait_eq 30 "$tag: they arrived byte-exact (sha256)" "$up" \
    x c-site2 "sha256sum < /tmp/v6up96.out | cut -c1-64"
  x c-site2 "(timeout 120 nc -6 -l -N $((port + 1)) < /tmp/v6down96.bin) >/dev/null 2>&1 & sleep 1"
  check "$tag: VLAN 20: 16 MiB of IPv6 back from site2's client" \
    x c-natc1 "rm -f /tmp/v6down96.out; timeout 120 nc $d6s $((port + 1)) < /dev/null > /tmp/v6down96.out"
  check "$tag: they arrived byte-exact (sha256)" \
    test "$(x c-natc1 "sha256sum < /tmp/v6down96.out | cut -c1-64")" = "$down"
  wait_for 15 "$tag: natc1 split both (16 MiB to the server, then to the device)" \
    eval "[ \"\$(relay_count96 natc1 '\\]:$port \\(VLAN 20\\) over $s2 ended: 16.0 MiB to the server')\" -gt 0 ] &&
      [ \"\$(relay_count96 natc1 '\\]:$((port + 1)) \\(VLAN 20\\) over $s2 ended: 0 bytes to the server, 16.0 MiB to the device')\" -gt 0 ]"
  check "$tag: site2 connected them on for natc1" \
    test "$(relay_count96 site2 "\\]:$port \\(VLAN 20\\) for $n1 ended: 16.0 MiB to the server")" -gt 0
}
relay_v6pass96 "IPv6" 5391
info "natc1: a split of IPv6 in its log: $(x natc1 "grep -F ']:5391 (VLAN 20)' /var/log/wanderland.log | grep ' ended' | tail -n 1 | sed 's/.*Lane relay: //'")"
# The other way: site2's client to natc1's, site2 splits.
wait_for 60 "site2 splits a connection of IPv6 of its client to natc1's" \
  relay_v6once96 c-site2 $d6n c-natc1 5393 site2 "$n1"
x c-site2 "head -c 16M /dev/urandom > /tmp/v6rup96.bin"
v6rup_sum=$(x c-site2 "sha256sum < /tmp/v6rup96.bin | cut -c1-64")
x c-natc1 "rm -f /tmp/v6rup96.out; (timeout 120 nc -6 -l 5394 > /tmp/v6rup96.out) >/dev/null 2>&1 & sleep 1"
check "VLAN 20: 16 MiB of IPv6 from site2's client to natc1's" \
  x c-site2 "timeout 120 nc -N $d6n 5394 < /tmp/v6rup96.bin"
wait_eq 30 "VLAN 20: they arrived byte-exact (sha256)" "$v6rup_sum" \
  x c-natc1 "sha256sum < /tmp/v6rup96.out | cut -c1-64"
wait_for 15 "site2: it split them" \
  eval "[ \"\$(relay_count96 site2 '\\]:5394 \\(VLAN 20\\) over $n1 ended: 16.0 MiB to the server')\" -gt 0 ]"
check "natc1: 5 splits of IPv6 at least, as either side (its status)" \
  test "$(relay_st96 natc1 site2 '.ipv6_splits >= 5')" = true
check "wanderlan status counts them" \
  x natc1 "wanderlan status | grep 'lane relay: on' | grep -q ' of IPv6)'"
check "VLAN 20: IPv4 is still split" relay_once96
# Not split: between link-local addresses (and through VXLAN as before).
ll_site2=$(x c-site2 "ip -6 -o addr show dev trunk0.20 scope link | awk '{print \$4; exit}'")
ll_site2=${ll_site2%/*}
x c-natc1 "ping -6 -c 2 -i 0.2 -W 1 $ll_site2%trunk0.20 >/dev/null 2>&1 || true"
x c-site2 "rm -f /tmp/ll96.txt; (timeout 15 nc -6 -l 5395 > /tmp/ll96.txt) >/dev/null 2>&1 & sleep 1"
check "VLAN 20: TCP between link-local addresses ($ll_site2) passes" \
  eval "x c-natc1 'echo ll96 | timeout 10 nc -N $ll_site2%trunk0.20 5395' && sleep 1 && x c-site2 'grep -q ll96 /tmp/ll96.txt'"
check "natc1: it split none of it" \
  test "$(relay_count96 natc1 'Lane relay: .*:5395 \(VLAN 20\)')" = 0

begin "Lane relay: IPv6 where the peer takes none (off at site2, as 1.3.28)"

xp site2 "WANDERLAN_LANE_RELAY_IPV6=0 $relay_env wl-daemon restart"
wait_for 30 "site2: the daemon runs again" x site2 "wanderlan status --json"
check "site2: its log says the relay takes IPv4 only, and why" \
  x site2 "grep 'Lane relay: on: ' /var/log/wanderland.log | tail -n 1 | grep -q 'TCP of IPv4 (WANDERLAN_LANE_RELAY_IPV6=0 here)'"
wait_eq 90 "natc1: site2 is ready for the relay again" true relay_st96 natc1 site2 '.ready'
wait_eq 30 "natc1: site2 takes no splits of IPv6 (its status)" \
  "false true" relay_st96 natc1 site2 '"\(.ipv6) \(.ipv6_why | contains("peer does not take"))"'
check "natc1: its log says it" \
  x natc1 "grep -q 'Lane relay: $s2 does not take the splits of IPv6' /var/log/wanderland.log"
check "wanderlan status says it" \
  x natc1 "wanderlan status | grep 'lane relay: on' | grep -q '; IPv4 only (the peer does not take IPv6'"
# relay_v6plain96 <from client> <to address> <listening client> <port>:
# 4 MiB of IPv6 arrive byte-exact.
relay_v6plain96() {
  local sum
  x "$1" "head -c 4M /dev/urandom > /tmp/v6plain96.bin"
  sum=$(x "$1" "sha256sum < /tmp/v6plain96.bin | cut -c1-64")
  x "$3" "rm -f /tmp/v6plain96.out; (timeout 60 nc -6 -l $4 > /tmp/v6plain96.out) >/dev/null 2>&1 & sleep 1"
  x "$1" "timeout 60 nc -N $2 $4 < /tmp/v6plain96.bin" || return 1
  sleep 1
  [ "$(x "$3" "sha256sum < /tmp/v6plain96.out | cut -c1-64")" = "$sum" ]
}
wait_for 30 "VLAN 20: 4 MiB of IPv6 from natc1's client to site2's arrive byte-exact" \
  relay_v6plain96 c-natc1 $d6s c-site2 5380
wait_for 30 "VLAN 20: and from site2's client to natc1's" \
  relay_v6plain96 c-site2 $d6n c-natc1 5381
check "natc1 and site2 split neither (through VXLAN)" \
  test "$(relay_count96 natc1 'Lane relay: .*:538[01] \(VLAN 20\)') $(relay_count96 site2 'Lane relay: .*:538[01] \(VLAN 20\)')" = "0 0"
wait_for 60 "VLAN 20: IPv4 is still split by natc1" relay_once96
xp site2 "$relay_env wl-daemon restart"
wait_for 30 "site2: the daemon runs again" x site2 "wanderlan status --json"
# (Ready too: it says that it takes them up to 2 s before it has a leg for
# them, and a connection that begins in between is not split.)
wait_eq 90 "natc1: site2 takes the splits of IPv6 again, and is ready" true \
  relay_st96 natc1 site2 '.ready and .ipv6'

begin "Lane relay: a restart of either box while a transfer of IPv6 runs"

# relay_v6restart96 <box>: iperf3 of IPv6 from natc1's client to site2's
# runs through a split; <box> restarts: the transfer ends (reset, as every
# split at a restart) within 30 s, and the next connection is split again.
relay_v6restart96() {
  local box=$1 t
  x c-site2 "(timeout 90 iperf3 -s -1 -p 5382 >/dev/null 2>&1 &); sleep 1"
  x c-natc1 "rm -f /tmp/v6ip96.json; (timeout 90 iperf3 -c $d6s -p 5382 -t 60 -J > /tmp/v6ip96.json 2>&1 &); sleep 3"
  check "$box: before its restart the transfer of IPv6 runs through a split" \
    test "$(relay_st96 natc1 site2 '.active >= 1')" = true
  xp "$box" "$relay_env wl-daemon restart"
  t=0
  while [ $t -lt 30 ] && x c-natc1 "pgrep -x iperf3 >/dev/null"; do sleep 1; t=$((t + 1)); done
  info "$box restarted: the transfer of IPv6 ended after $t s: $(x c-natc1 "jq -r '.error // \"no error\"' /tmp/v6ip96.json 2>/dev/null || true")"
  check "$box restarted: the transfer of IPv6 ended within 30 s (reset)" test $t -lt 30
  xq c-natc1 "pkill -x iperf3 || true"
  xq c-site2 "pkill -x iperf3 || true"
  wait_for 30 "$box: the daemon runs again" x "$box" "wanderlan status --json"
  wait_eq 90 "after $box's restart: natc1 takes site2 for IPv6 again, and is ready" true \
    relay_st96 natc1 site2 '.ready and .ipv6'
  wait_for 60 "after $box's restart: natc1 splits a connection of IPv6 again" \
    relay_v6once96 c-natc1 $d6s c-site2 5383 natc1 "$s2"
}
relay_v6restart96 site2
relay_v6restart96 natc1
relay_v6pass96 "after the restarts" 5384
# (The legs as before the restarts, for what follows.)
# relay_legdiag96: what the boxes say of their legs (where they are not
# as wanted).
relay_legdiag96() {
  local s
  for s in natc1 site2; do
    info "$s: legs: $(relay_legs96 $s | paste -sd ';'); endpoints: $(x $s 'ip mptcp endpoint show' | paste -sd ';'); limits: $(x $s 'ip mptcp limits show')"
    info "$s: $(x $s "nstat -az | awk '/MPJoin|AddAddr|EchoAdd|Blackhole|MPCapable.*(Fallback|Disabled)/ && \$2 > 0 {printf \"%s %s, \", \$1, \$2}'")"
    info "$s: relay: $(jqs $s '.peers[] | select(.relay != null and .relay.on) | .relay | {ready, why, warm, replaced, lanes: [.lanes[] | .subflows]}' | jq -c .)"
    info "$s: log: $(x $s "grep -E 'Lane relay: (a warm leg|the pool|.* lacks|.*degraded|.* is closed)' /var/log/wanderland.log | tail -n 6 | sed 's/^.*Lane relay: //'" | paste -sd '|')"
  done
}
wait_eq 90 "natc1: one leg each way again" "$want" relay_legs96 natc1 || relay_legdiag96
wait_eq 30 "site2: the same legs" "$want" relay_legs96 site2 || relay_legdiag96

begin "Lane relay: the legs' packets leave their MPTCP option at home"

check "natc1: the programs of every WireGuard device take them, both ways" \
  x natc1 "for d in wlgx wlgx1 wlgx2 wlgx3; do for w in ingress egress; do wl-hooks \$d \$w | grep -q ' hdr=1' || exit 1; done; done"
check "wanderlan status says it in the lines of the tunnel" \
  x natc1 "wanderlan status | grep 'lane relay: on' | grep -q '; packets without the MPTCP option'"
xq c-site2 "(wl-xfer -s 5400 > /tmp/xs96.log 2>&1 &); for i in \$(seq 50); do ss -tlnH | grep -q ':5400 ' && break; sleep 0.1; done"
# xfer96 <tag> <MB> <n> [rounds]: n connections at once of as many MB each
# way at once, again as many times: every byte is right, none ends early or
# with a reset (wl-xfer).
xfer96() {
  local tag=$1 mb=$2 n=$3 rounds=${4:-1} out rc=0
  out=$(x c-natc1 "timeout 300 wl-xfer 10.20.0.2 5400 $((mb * 1000000)) $n $rounds") || rc=$?
  check "$tag: VLAN 20: $n connections at once, $mb MB each way$([ "$rounds" = 1 ] || echo ", $rounds times"): all bytes right" \
    test "$rc" = 0
  [ "$rc" = 0 ] || info "$(tail -5 <<<"$out")"
}
# What passes natc1's WireGuard devices meanwhile: the packets of the legs
# without the option (248.0.0.0/5), and those with data that have it.
x natc1 "rm -f /tmp/short96.*; for d in wlgx wlgx1 wlgx2 wlgx3; do
  (timeout 120 tcpdump -nli \$d 'src net 248.0.0.0/5' > /tmp/short96.s.\$d 2>/dev/null &)
  (timeout 120 tcpdump -nli \$d 'src net 240.0.0.0/5 and tcp and portrange 51824-51827 and greater 500' > /tmp/short96.w.\$d 2>/dev/null &); done; sleep 1"
xfer96 "no losses" 16 2
read -r short whole <<<"$(x natc1 "pkill -x tcpdump; sleep 0.5; echo \$(cat /tmp/short96.s.* | grep -c .) \$(cat /tmp/short96.w.* | grep -c .)")"
info "natc1's WireGuard devices meanwhile: $short packets without the option, $whole with data and the option"
check "they went without it (the large packets with it: 1 % at most)" \
  test "${short:-0}" -ge 500 -a "$((${whole:-9999} * 100))" -le "${short:-0}"
# A device that takes the port of the relay's own listeners as its source
# port (until 1.3.31 the other box reset its connection).
settled96
splits96=$(relay_st96 site2 natc1 '.splits') failed96=$(relay_st96 site2 natc1 '.failed')
rc=0
out=$(x c-natc1 "timeout 60 wl-xfer 10.20.0.2 5400 1000000 1 1 51830") || rc=$?
check "VLAN 20: a connection from source port 51830, the port of the relay's listeners: all bytes right" test "$rc" = 0
[ "$rc" = 0 ] || info "$out"
wait_for 10 "site2: it went through the relay, and none failed" \
  eval "test \"\$(relay_st96 site2 natc1 '\"\\(.splits > $splits96) \\(.failed == $failed96)\"')\" = 'true true'"
# Losses both ways at the router, whatever the devices' TCP does.
loss96() { # loss96 <netem arguments> | off
  local d
  for d in $(x router "ip -o addr show | awk '/10[.]100[.](2|20)[.]254/ {print \$2}'"); do
    x router "tc qdisc del dev $d root 2>/dev/null; [ '$1' = off ] || tc qdisc add dev $d root netem $1"
  done
}
# mptcp_bad96 <node>: how often its kernel found a packet whose mapping is
# not the one it has, which resets the subflow. mptcp_plain96 <node>: how
# often it took a connection for plain TCP (a leg that became one is not
# used).
mptcp_bad96() {
  x "$1" "nstat -asz" | awk '/^MPTcpExt(DSSNotMatching|DssReset|DSSCorruption.*|DssFallback|FallbackFailed|InfiniteMap.*) / { s += $2 } END { print s + 0 }'
}
mptcp_plain96() {
  x "$1" "nstat -asz" | awk '/^MPTcpExtMPCapable.*Fallback.* / { s += $2 } END { print s + 0 }'
}
bad_n=$(mptcp_bad96 natc1) bad_s=$(mptcp_bad96 site2)
plain_n=$(mptcp_plain96 natc1) plain_s=$(mptcp_plain96 site2)
# (The last ones: more connections at once than there are warm legs, the
# splits dial their own, on lossy lines and where packets overtake each
# other too.)
loss96 "loss 1%"
xfer96 "1 % lost each way" 4 4
loss96 "loss 5%"
xfer96 "5 % lost each way" 4 4
xfer96 "5 % lost each way, more than there are warm legs" 1 12 5
loss96 "delay 10ms 3ms loss 1%"
xfer96 "out of order, 1 % lost each way, more than there are warm legs" 1 12 5
loss96 off
# (The larger MTU may go for half a minute where a subflow got no answer for
# a second.)
wait_eq 60 "losses: natc1's packets still go without it" true relay_st96 natc1 site2 '.short'
info "became plain TCP: $(($(mptcp_plain96 natc1) - plain_n)) at natc1, $(($(mptcp_plain96 site2) - plain_s)) at site2"
for s in natc1:$bad_n site2:$bad_s; do
  check "losses: ${s%%:*}'s kernel found no mapping that does not match" \
    test "$(mptcp_bad96 "${s%%:*}")" = "${s#*:}"
done
for s in natc1:site2 site2:natc1; do
  check "${s%%:*}: the programs dropped no packet that did not fit" \
    test "$(relay_st96 "${s%%:*}" "${s#*:}" '.short_drops // 0')" -le 50
done

# The programs of site2's WireGuard devices taken away (and again whenever
# the daemon puts them back) while a transfer runs: it goes on with whole
# packets, natc1's larger MTU goes, and both come back.
loss96 "delay 2ms rate 100mbit"
x c-natc1 "rm -f /tmp/gone96.rc; (timeout 180 wl-xfer 10.20.0.2 5400 60000000 2 > /tmp/gone96.out 2>&1; echo \$? > /tmp/gone96.rc) >/dev/null 2>&1 & sleep 2"
x site2 "touch /tmp/gone96.hold; (while [ -e /tmp/gone96.hold ]; do for d in wlgx wlgx1 wlgx2 wlgx3; do
    tc filter del dev \$d ingress 2>/dev/null; tc filter del dev \$d egress 2>/dev/null; done; sleep 0.05; done) >/dev/null 2>&1 &"
wait_for 15 "programs gone at site2: natc1's lane tables have MTU 1440 again" \
  x natc1 "ip route show table 1464270849 | grep -q '^$s2 dev wlgx1 .*mtu lock 1440 '"
wait_eq 60 "programs gone at site2: the transfers end in order, all bytes right" 0 \
  x c-natc1 "cat /tmp/gone96.rc"
info "$(x c-natc1 "tail -3 /tmp/gone96.out")"
x site2 "rm -f /tmp/gone96.hold"
loss96 off
wait_for 90 "the programs are back at site2: MTU 1468 again" \
  eval "x natc1 \"ip route show table 1464270849 | grep -q '^$s2 dev wlgx1 .*mtu lock 1468 '\" && x site2 \"ip route show table 1464270849 | grep -q '^$n1 dev wlgx1 .*mtu lock 1468 '\""
xfer96 "the programs back" 8 2

# Off at site2 (as 1.3.31 and older there): both boxes send whole packets
# of today's size, nothing of it is left at natc1, all passes also with
# losses (a larger MTU would stall there).
xp site2 "WANDERLAN_LANE_RELAY_HEADERS=0 $relay_env wl-daemon restart"
wait_for 30 "site2: the daemon runs again, the option stays" x site2 "wanderlan status --json"
check "site2: its log says it" \
  x site2 "grep -q 'keep their MPTCP option, both ways (WANDERLAN_LANE_RELAY_HEADERS=0)' /var/log/wanderland.log"
wait_eq 90 "natc1: site2 is ready for the relay again" true relay_st96 natc1 site2 '.ready'
wait_eq 30 "natc1: site2 does not take them (its status)" "false true" \
  relay_st96 natc1 site2 '"\(.short) \(.short_why | contains("the peer does not take them"))"'
wait_for 30 "natc1: MTU 1440, nothing of it left in the programs" \
  x natc1 "ip route show table 1464270849 | grep -q '^$s2 dev wlgx1 .*mtu lock 1440 ' &&
    for d in wlgx wlgx1 wlgx2 wlgx3; do for w in ingress egress; do ! wl-hooks \$d \$w | grep -q ' hdr=' || exit 1; done; done"
loss96 "loss 5%"
xfer96 "off at site2, 5 % lost each way" 4 2
loss96 off
xp site2 "$relay_env wl-daemon restart"
wait_for 30 "site2: the daemon runs again" x site2 "wanderlan status --json"
wait_eq 120 "natc1: the packets go without the option again" true relay_st96 natc1 site2 '.short'
wait_eq 60 "site2: too" true relay_st96 site2 natc1 '.short'
xfer96 "on again" 8 2
check "site2's client saw nothing wrong in any of them either" \
  x c-site2 "pkill -x wl-xfer; ! grep -E 'CORRUPT|SHORT' /tmp/xs96.log"

begin "Lane relay: the legs fill the measured path, without TCP timestamps"

# relay_subflows96 <box>: of the subflows of its legs, how many, how many
# carry no TCP timestamps (their MSS is the path MTU less 40, the IPv4 and
# TCP headers), how many carry them (less 52), and their path MTUs (each
# once). (ss of newer iproute2 prints no "ts" for a connection that has
# them: the MSS tells.)
relay_subflows96() {
  x "$1" "ss -tinH state established '( sport >= :51824 and sport <= :51827 ) or ( dport >= :51824 and dport <= :51827 )'" |
    awk '/^[^ \t]/ { next }
      { n++; mss = 0; pmtu = 0
        for (i = 1; i <= NF; i++) {
          if ($i ~ /^mss:/) mss = substr($i, 5) + 0
          if ($i ~ /^pmtu:/) pmtu = substr($i, 6) + 0
        }
        if (mss + 40 == pmtu) none++
        if (mss + 52 == pmtu) ts++
        m[pmtu] = 1 }
      END { s = ""; for (v in m) s = s (s == "" ? "" : ",") v; printf "%d %d %d %s\n", n, none, ts, s }'
}
frags96() { # frags96 <box>: the IPv4 fragments its kernel made (FragCreates)
  x "$1" "awk '/^Ip:/ { if (!c) { for (i = 1; i <= NF; i++) if (\$i == \"FragCreates\") c = i } else print \$c }' /proc/net/snmp"
}
dev96() { # dev96 <box> <address>: the interface it reaches the address by
  x "$1" "ip -o route get $2" | grep -o 'dev [^ ]*' | cut -d' ' -f2
}
# relay_fit96 <path MTU> <leg MTU> <tag> [return leg MTU]: both boxes' legs carry no
# timestamps; 16 MiB each way through the splits arrive byte-exact; on the
# path the largest packet of the legs each way is the leg MTU (what is left
# of a packet without its MPTCP option) and the headers of WireGuard and
# UDP/IPv4 (60), most are that large, and no box on the way made a fragment
# (the path loses them where <tag> says so).
# (The subflows' own path MTU, as ss shows it, changes only when they next
# send: their packets on the path tell it.)
relay_fit96() {
  local pmtu=$1 mtu=$2 tag=$3 back=${4:-$2} s n none ts mtus late whole before after dev sizes up down me
  for s in natc1:site2 site2:natc1; do
    wait_eq 60 "path $pmtu: ${s%%:*}: the legs' packets go without the MPTCP option" true \
      relay_st96 "${s%%:*}" "${s#*:}" '.short'
  done
  for s in natc1 site2; do
    # (A leg may be younger than a second here: the one that filled the pool
    # again. Where its kernel dropped the announcement of an address, that
    # lane joins a second late. A lane that does not come: the box soon opens
    # one more leg, without it too, so the number of subflows tells nothing.)
    late=$((SECONDS + 5)) whole=false
    until relay_whole96 "$s" && whole=true || [ "$SECONDS" -ge "$late" ]; do sleep 0.25; done
    check "path $pmtu: $s: each of its legs has a subflow on every lane" test "$whole" = true
    read -r n none ts mtus <<<"$(relay_subflows96 "$s")"
    info "path $pmtu: $s: its legs' subflows: $n, $none without timestamps (MSS = path MTU - 40), $ts with them (- 52), path MTU $mtus"
    check "path $pmtu: $s: its legs' $n subflows run without TCP timestamps" \
      test "${n:-0}" -ge 8 -a "${none:-0}" = "${n:-0}" -a "${ts:-1}" = 0
  done
  settled96
  x c-natc1 "head -c 16M /dev/urandom > /tmp/fit96.bin"
  x c-site2 "head -c 16M /dev/urandom > /tmp/fitb96.bin"
  up=$(x c-natc1 "sha256sum < /tmp/fit96.bin | cut -c1-64")
  down=$(x c-site2 "sha256sum < /tmp/fitb96.bin | cut -c1-64")
  before=$(for b in natc1 site2 router nat; do frags96 "$b"; done | tr '\n' ' ')
  dev=$(dev96 natc1 10.100.2.10)
  me=$(x natc1 "ip -o -4 addr show dev $dev | awk '{print \$4; exit}'")
  me=${me%/*}
  x natc1 "rm -f /tmp/fit96.txt; (timeout 300 tcpdump -nli $dev 'udp and host 10.100.2.10 and not port 51821 and ip[2:2] > 1000' > /tmp/fit96.txt 2>/dev/null &); sleep 1"
  x c-site2 "rm -f /tmp/fit96.out; (timeout 120 nc -l 5186 > /tmp/fit96.out) >/dev/null 2>&1 & sleep 1"
  check "path $pmtu ($tag): VLAN 20: 16 MiB from natc1's client to site2's" \
    x c-natc1 "timeout 120 nc -N 10.20.0.2 5186 < /tmp/fit96.bin"
  wait_eq 30 "path $pmtu ($tag): VLAN 20: they arrived byte-exact (sha256)" "$up" \
    x c-site2 "sha256sum < /tmp/fit96.out | cut -c1-64"
  x c-site2 "(timeout 120 nc -l -N 5187 < /tmp/fitb96.bin) >/dev/null 2>&1 & sleep 1"
  check "path $pmtu ($tag): VLAN 20: 16 MiB back from site2's client" \
    x c-natc1 "rm -f /tmp/fitb96.out; timeout 120 nc 10.20.0.2 5187 < /dev/null > /tmp/fitb96.out"
  check "path $pmtu ($tag): VLAN 20: they arrived byte-exact (sha256)" \
    test "$(x c-natc1 "sha256sum < /tmp/fitb96.out | cut -c1-64")" = "$down"
  check "path $pmtu ($tag): natc1's client's connections went through the relay" \
    test "$(relay_count96 natc1 ":518[67] \\(VLAN 20\\) over $s2 ended: ")" -ge 2
  after=$(for b in natc1 site2 router nat; do frags96 "$b"; done | tr '\n' ' ')
  xq natc1 "pkill -x tcpdump; sleep 0.5"
  read -r -a b4 <<<"$before"
  read -r -a af <<<"$after"
  made=$((af[0] - b4[0] + af[1] - b4[1] + af[2] - b4[2] + af[3] - b4[3]))
  info "path $pmtu: fragments made on the way meanwhile: $made (natc1 $((af[0] - b4[0])), site2 $((af[1] - b4[1])), the router $((af[2] - b4[2])), the NAT $((af[3] - b4[3])))"
  # (A probe of a full frame without DF after a measurement makes two, and
  # the boxes measure their other peers too: site2 measures one whose path
  # is below what it sends every 15 s, more such probes the longer the
  # transfer takes on a busy host. A leg's packet too large for the path
  # would make thousands here.)
  check "path $pmtu ($tag): natc1, site2, the router and the NAT fragmented none of the legs' packets" \
    test "$made" -le 100
  # Each way: the UDP payload most of the large packets had (the legs'
  # full segments), how many, and how many were larger: none. The capture
  # leaves out the control port (51821): the boxes measure the path with
  # packets larger than it takes, whenever a measurement is due. One that
  # finds the path as it was sends five that count here (1464 and 1465 with
  # DF, three of 1586 without: 1464 is a packet of 1492, larger than the
  # legs' 1456 since these go without the MPTCP option), a search from the
  # start sixteen. Up to four larger ones were allowed for them before, and
  # the check failed when a measurement fell into the transfer.
  sizes=$(x natc1 "awk -v me=$me -v top=$((mtu + 32)) -v back=$((back + 32)) '{ l = 0; for (i = 1; i < NF; i++) if (\$i == \"length\") l = \$(i + 1) + 0
      w = index(\$3, me \".\") == 1 ? \"out\" : \"in\"
      c[w \" \" l]++; if (l > (w == \"out\" ? top : back)) big[w]++ }
    END { for (k in c) { split(k, a, \" \"); if (c[k] > n[a[1]]) { n[a[1]] = c[k]; m[a[1]] = a[2] } }
      print m[\"out\"] + 0, n[\"out\"] + 0, big[\"out\"] + 0, m[\"in\"] + 0, n[\"in\"] + 0, big[\"in\"] + 0 }' /tmp/fit96.txt")
  info "path $pmtu: the legs' packets on natc1's way out: UDP payload of most, how many, how many larger; on its way in: $sizes"
  read -r -a sizes <<<"$sizes"
  check "path $pmtu ($tag): natc1's legs send packets of $((mtu + 60)) bytes on the path (UDP payload $((mtu + 32))), none larger" \
    test "${sizes[0]:-0}" = $((mtu + 32)) -a "${sizes[1]:-0}" -ge 1000 -a "${sizes[2]:-9}" = 0
  check "path $pmtu ($tag): site2 sends packets of $((back + 60)) bytes, none larger" \
    test "${sizes[3]:-0}" = $((back + 32)) -a "${sizes[4]:-0}" -ge 1000 -a "${sizes[5]:-9}" = 0
}
relay_fit96 1500 1440 "fragments pass"

# A path of 1492 (PPPoE) between site2 and the router, which loses every
# fragment: the legs of both ends follow the measurement to 1432, and 1424
# without the MPTCP option (WireGuard pads to a multiple of 16: 1484 on the
# path; the routes say 1452, the option included), the warm legs too (a leg's SYN announced 1514,
# not its route's MTU less 40), and nothing is fragmented on the way.
r2=$(x router "ip -o addr show | awk '/10[.]100[.]2[.]254/ {print \$2; exit}'")
s2ul=$(dev96 site2 10.100.2.254)
frag_drop96() { # frag_drop96 <box> add|delete: it drops every IPv4 fragment that comes in from the path (not out of WireGuard)
  if [ "$2" = add ]; then
    x "$1" "nft add table ip frag96 && nft add chain ip frag96 pre '{ type filter hook prerouting priority -500; }' && nft add rule ip frag96 pre 'iifname != \"wlg*\" ip frag-off & 0x3fff != 0' counter drop"
  else
    x "$1" "nft delete table ip frag96"
  fi
}
x router "ip link set dev $r2 mtu 1492"
x site2 "ip link set dev $s2ul mtu 1492"
for s in natc1 site2; do frag_drop96 "$s" add; done
xq natc1 "wanderlan probe"
xq site2 "wanderlan probe"
wait_for 90 "path 1492: natc1's lane tables lead to site2 with MTU 1452" \
  x natc1 "ip route show table 1464270849 | grep -q '^$s2 dev wlgx1 .*mtu lock 1452 '"
wait_for 90 "path 1492: site2's to natc1 too" \
  x site2 "ip route show table 1464270849 | grep -q '^$n1 dev wlgx1 .*mtu lock 1452 '"
relay_fit96 1492 1424 "fragments lost"
relay_v6pass96 "path 1492 (fragments lost)" 5386
# (Once the probes found that fragments are lost, both boxes split the
# frames that do not fit between them: whole into the tunnel, their tunnel
# packets fragmented inside WireGuard, put together by the other box.)
wait_eq 90 "path 1492 (fragments lost): natc1 splits to site2 between the boxes" true \
  relay_peer96 natc1 site2 '.split_between'
wait_eq 90 "path 1492 (fragments lost): site2 to natc1 too" true \
  relay_peer96 site2 natc1 '.split_between'
check "natc1: fragments to its address in WireGuard only out of WireGuard" \
  x natc1 "nft list chain ip wanderlan wl-fragments | grep -q 'ip daddr $n1 .*iifname != .*wlgx.* drop'"
wait_for 90 "path 1492 (fragments lost): VLAN 20: a full frame passes, whole" \
  x c-natc1 "ping -c 1 -W 2 -s 1472 -M dont 10.20.0.2"
read -r lost wrong out in sout sin <<<"$(comp_ping96 20 1472 dont)"
info "path 1492: 20 full frames whole, their tunnel packets split between the boxes: $lost lost; compressed at natc1: $out to site2, $in from it (short: $sout, $sin)"
check "path 1492 (fragments lost): VLAN 20: 20 pings of full frames, their tunnel packets split between the boxes, pass both ways" \
  test "${lost:-x} ${wrong:-x}" = "0 0"

# The rest of a split tunnel packet travels in the packet of the next one
# (docs/how-it-works.md): both boxes cut and bundle, datagrams of mixed
# sizes pass both ways at once, each with its content, length and order
# checked by the device that gets it.
bund96() { # bund96 <box> <peer>: "<bundled> <sends> <takes> <the peer takes>"
  relay_peer96 "$1" "$2" '"\(.bundled // false) \(.wireguard.bundle // {} | "\(.sends) \(.takes) \(.peer_takes)")"'
}
bundn96() { relay_peer96 "$1" "$2" ".wireguard.bundle.$3 // 0"; }
# bundle_udp96 <seconds> <idle> [<shell command while they run>]: natc1's
# client and site2's send each other datagrams of 1472, 60, 1472, 1400,
# 700 and 1472 bytes at about 50 Mbit/s: per direction (to site2's client,
# then to natc1's) a line "<sent> <arrived> <wrong> <behind> <twice>
# <longest time without one, ms> <from>".
# (Each sender stays on one CPU. Where a busy computer moves it to another
# one, a few datagrams pass each other: in the lab that was so in 14 of 44
# directions under load, with 1.5.4 as with 1.5.5, and in none of 44 with the
# senders held.)
bundle_udp96() {
  local c
  for c in c-natc1 c-site2; do
    x "$c" "(timeout 120 udp-check recv 5296 $2 > /tmp/bundle96.txt 2>&1 &); sleep 0.5"
  done
  x c-natc1 "taskset -c 1 udp-check send 10.20.0.2 5296 $1 4 500 1472 60 1472 1400 700 1472" >"$RUN_DIR/bundle96-out" &
  local out=$!
  x c-site2 "taskset -c 1 udp-check send 10.20.0.31 5296 $1 4 500 1472 60 1472 1400 700 1472" >"$RUN_DIR/bundle96-back" &
  local back=$!
  if [ -n "${3:-}" ]; then
    sleep 2
    eval "$3"
  fi
  wait "$out" "$back"
  for c in c-natc1 c-site2; do
    x "$c" "for i in \$(seq 300); do [ -s /tmp/bundle96.txt ] && break; sleep 0.1; done"
  done
  echo "$(cat "$RUN_DIR/bundle96-out") $(x c-site2 "cat /tmp/bundle96.txt")"
  echo "$(cat "$RUN_DIR/bundle96-back") $(x c-natc1 "cat /tmp/bundle96.txt")"
}
# napi96 <box>: how WireGuard hands on there what it decrypted: "1" in a
# kernel thread per peer (threaded NAPI, the default from Linux 6.16 on),
# "0" in softirq; anything else is what came instead of an answer.
napi96() {
  x "$1" "cat /sys/class/net/wlgx*/threaded 2>&1 | sort -u | paste -sd ' '"
}
# order96 <what> <box that received> <its napi96> <arrived> <behind a later
# one> <its count of late bundles before> <after>: the order of the
# datagrams. In softirq WireGuard's delivery moves between the CPUs, and the
# queues behind it are one per CPU: two CPUs empty theirs each in its own
# time, bundled or not (docs/how-it-works.md). In the lab that put up to
# 0.5 % of a round behind a later one; a flow spread over two CPUs had 8 %
# and more. So there the box's own count has to stay (the bundles are still
# in order where it counts them), and at most 2 % may come late.
order96() {
  local got=${4:-0}
  local behind=${5:-$got}
  case $3 in
    1) check "$1: in order" test "$got" -gt 0 -a "$behind" = 0 ;;
    0)
      check "$1: at most 2 % behind a later one ($2's WireGuard receives in softirq)" \
        test "$got" -gt 0 -a $((behind * 100)) -le $((got * 2))
      check "$1: no bundle came to $2 behind a later one (its count: ${6:-none} before, ${7:-none} after)" \
        test "${7:-none}" -eq "${6:-none}"
      ;;
    *) fail "$1: in order: cannot tell how $2's WireGuard receives (/sys/class/net/wlgx*/threaded there: '$3', not 0 or 1)" ;;
  esac
}
# bundle_check96 <tag> <seconds> <idle> <percent lost at most> [<command>]
# (BEHIND=1: the order is not checked, only told.)
bundle_check96() {
  local to sent got wrong behind twice gap from want b line
  local -a lines
  local -A napi late0 late1
  for b in site2:natc1 natc1:site2; do
    napi[${b%:*}]=$(napi96 "${b%:*}")
    late0[${b%:*}]=$(relay_peer96 "${b%:*}" "${b#*:}" '.wireguard.bundle.behind')
  done
  mapfile -t lines < <(bundle_udp96 "$2" "$3" "${5:-}" | sed -e '1s/^/c-site2 10.20.0.31 /' -e '2s/^/c-natc1 10.20.0.2 /')
  for b in site2:natc1 natc1:site2; do
    late1[${b%:*}]=$(relay_peer96 "${b%:*}" "${b#*:}" '.wireguard.bundle.behind')
  done
  for line in "${lines[@]}"; do
    read -r to want sent got wrong behind twice gap from <<<"$line"
    b=${to#c-}
    info "$1: to $to: $sent sent, $got arrived, $wrong wrong, $behind behind a later one, $twice twice, at most ${gap} ms without one; $b: threaded NAPI ${napi[$b]}, late bundles ${late0[$b]} before, ${late1[$b]} after"
    check "$1: to $to: at most $4 % of the datagrams of mixed sizes lost" \
      test "${sent:-0}" -ge 1000 -a $((${got:-0} * 100)) -ge $((${sent:-0} * (100 - $4)))
    check "$1: to $to: each with its content, once, from its sender${BEHIND:+ (the order unchecked)}" \
      test "${wrong:-x} ${twice:-x} ${from:-x}" = "0 0 ::ffff:$want"
    [ -n "${BEHIND:-}" ] ||
      order96 "$1: to $to" "$b" "${napi[$b]}" "$got" "$behind" "${late0[$b]}" "${late1[$b]}"
  done
}
for b in natc1:site2 site2:natc1; do
  wait_eq 60 "path 1492 (fragments lost): ${b%%:*} bundles the rests to ${b#*:}" "true true true true" \
    bund96 "${b%%:*}" "${b#*:}"
  check "${b%%:*}: the route to ${b#*:}'s address in WireGuard has no MTU any more (its program cuts)" \
    x "${b%%:*}" "! ip route show $([ "$b" = natc1:site2 ] && echo "$s2" || echo "$n1") | grep -q ' mtu '"
  # (The legs' segments, too large as the path got smaller under them, go
  # without DF: with it the kernel would have told itself by ICMP and kept
  # that MTU for this route too, for ten minutes, and fragmented the frames
  # before they are cut.)
  check "${b%%:*}: its kernel remembers no smaller MTU for that address either" \
    x "${b%%:*}" "! ip route get $([ "$b" = natc1:site2 ] && echo "$s2" || echo "$n1") | grep -q ' mtu '"
done
check "natc1: the devices of the timer of a waiting rest" \
  x natc1 "ip -o link show wlrest | grep -q 'wlrest@wlrestb'"
check "natc1: wanderlan status says it in the lines of the tunnel" \
  x natc1 "wanderlan status | grep -q 'bundling: both ways'"
udp_sizes96 "path 1492 (fragments lost), compressed" bundled
j0=$(($(bundn96 natc1 site2 joined) + $(bundn96 site2 natc1 joined)))
frag0=$(x natc1 "nstat -az IpReasmReqds | awk '/IpReasmReqds/ { print \$2 }'")
bundle_check96 "bundled" 4 2 1
j1=$(($(bundn96 natc1 site2 joined) + $(bundn96 site2 natc1 joined)))
info "bundled: the rests of $((j1 - j0)) packets went in the packet of the next one; natc1: $(relay_peer96 natc1 site2 '.wireguard.bundle | tostring')"
check "bundled: rests went in the packets of the next ones" test $((j1 - j0)) -gt 500
check "bundled: no fragment came to natc1 out of WireGuard" \
  test "$(x natc1 "nstat -az IpReasmReqds | awk '/IpReasmReqds/ { print \$2 }'")" = "$frag0"
check "natc1 and site2: no packet failed to be cut" \
  test "$(bundn96 natc1 site2 failed) $(bundn96 site2 natc1 failed)" = "0 0"
# A restart of either box while they send: what is lost is lost, nothing
# comes wrong, twice or to the wrong device, and it goes on. (The order is
# only told: what WireGuard kept for a lane until its handshake arrives
# after what went by another lane meanwhile, seconds later, bundled or not.)
for s in natc1 site2; do
  BEHIND=1 bundle_check96 "a restart of $s meanwhile" 16 12 60 "xp $s '$relay_env wl-daemon restart'"
  for b in natc1:site2 site2:natc1; do
    wait_eq 90 "after it ${b%%:*} bundles to ${b#*:} again" "true true true true" bund96 "${b%%:*}" "${b#*:}"
  done
done
# Off at site2, as an older version there: both boxes' kernels fragment.
xp site2 "WANDERLAN_BUNDLE=0 $relay_env wl-daemon restart"
wait_for 30 "site2: the daemon runs again, bundling off" x site2 "wanderlan status --json"
wait_eq 90 "bundling off at site2: natc1 does not bundle to it" "false false true false" bund96 natc1 site2
wait_eq 90 "site2 not to natc1, and it says so" "false false false" \
  eval "bund96 site2 natc1 | cut -d' ' -f1-3"
wait_eq 90 "natc1 splits between the boxes all the same" true relay_peer96 natc1 site2 '.split_between'
wait_for 30 "natc1: the route to site2's address in WireGuard has its MTU again" \
  x natc1 "ip route show $s2 | grep -q ' mtu 1432'"
# (All of that is there within two seconds, the tunnel passes after up to six:
# WireGuard's handshake. The receivers wait for two.)
for c in "c-natc1 10.20.0.2" "c-site2 10.20.0.31"; do
  wait_for 60 "bundling off at site2: pings pass from ${c% *}" x "${c% *}" "ping -c 3 -i 0.2 -W 1 ${c#* }"
done
bundle_check96 "bundling off at site2" 4 2 1
udp_sizes96 "bundling off at site2, compressed" whole
xp site2 "$relay_env wl-daemon restart"
wait_for 30 "site2: the daemon runs again" x site2 "wanderlan status --json"
wait_eq 90 "natc1 bundles to site2 again" "true true true true" bund96 natc1 site2
wait_eq 90 "site2: natc1 is ready for the relay again" true relay_st96 site2 natc1 '.ready'
# (natc1 says ready until it sees that its legs are gone with site2's daemon.)
wait_for 90 "natc1 splits a connection of its client to site2's again" relay_once96

begin "Lane relay: the path recovers before the local route does"

# Keep dropping fragments. The DF probes ignore the cached exception on
# natc1, whereas every lane's WireGuard packet is subject to it.
lane_mtus96() { # <box> <inner peer address> <short route MTU>
  x "$1" "for table in 1464270848 1464270849 1464270850 1464270851; do
    ip route show table \$table | grep -q '^$2 dev wlgx[0-3]* .*mtu lock $3 ' || exit 1
  done"
}
outer_mtu96() {
  local route
  route=$(x natc1 "ip -o route get 10.100.2.10 ipproto udp sport 51823 dport 51823") || return 1
  awk '/ dev / { for (i=1; i<NF; i++) if ($i=="mtu") { print $(i+1); exit }
                 print "link" }' <<<"$route"
}
outer_restored96() { case "$(outer_mtu96)" in link|1500) return 0;; *) return 1;; esac; }
wait_eq 60 "natc1 sees the smaller path before recovery" 1492 relay_peer96 natc1 site2 .pmtu
x router "ip link set dev $r2 mtu 1500"
x site2 "ip link set dev $s2ul mtu 1500"
xq natc1 "wanderlan probe"
xq site2 "wanderlan probe"
wait_eq 90 "the DF probes from natc1 find 1500 again" 1500 relay_peer96 natc1 site2 .pmtu
wait_for 90 "site2 can use 1500 on the way back" lane_mtus96 site2 "$n1" 1468
info "natc1 after the DF search: $(x natc1 'ip -o route get 10.100.2.10')"
if [ "$(outer_mtu96)" = 1492 ]; then
  wait_eq 30 "the split and MSS still fit 1492" "1370 1330" \
    relay_peer96 natc1 site2 '"\(.split_above) \(.mss)"'
  check "all four tables at natc1 still fit 1492" lane_mtus96 natc1 "$s2" 1452
  # Include the first fragments that tc hands to ports 51825 to 51827.
  # Exclude deliberate control-probe fragments and the inner VXLAN.
  x site2 "nft insert rule ip frag96 pre 'iifname != \"wlg*\" udp dport 51823-51827 ip frag-off & 0x2000 != 0' counter"
  relay_fit96 1500 1424 "natc1 still caches 1492, fragments lost" 1440
  read -r ok _ <<<"$(comp_udp96 1472)"
  check "full UDP datagrams pass while natc1 still caches 1492" test "$ok" = true
  check "the exception was present throughout both transfers" test "$(outer_mtu96)" = 1492
  # The same daemons must recover without a restart, a cache reset or a
  # manual probe. The timeout covers the usual 600 s ICMP exception.
  wait_for 660 "natc1's route no longer limits the path" outer_restored96
  wait_for 90 "all four tables grow again" lane_mtus96 natc1 "$s2" 1468
  wait_eq 90 "the split and MSS grow again" "1386 1346" \
    relay_peer96 natc1 site2 '"\(.split_above) \(.mss)"'
  relay_fit96 1500 1440 "cache expired, fragments still lost"
  read -r ok _ <<<"$(comp_udp96 1472)"
  check "full UDP datagrams pass after recovery" test "$ok" = true
  check "site2 received no fragmented WireGuard packets" \
    x site2 "nft list chain ip frag96 pre | grep 'dport 51823' | grep -q 'counter packets 0 '"
else
  fail "missing regression precondition: no 1492 exception on natc1 after the DF search"
fi

begin "MTU: a restart begins with the size the path takes then"

# Fragments are still dropped. The log tells every size a tunnel had.
# path96 <mtu>: the path between site2 and the router
path96() {
  x router "ip link set dev $r2 mtu $1"
  x site2 "ip link set dev $s2ul mtu $1"
}
# sizes96 <box> <peer> <lines>: the sizes of its tunnel to the peer that it
# told after these lines of its log, a repeated one once
sizes96() {
  x "$1" "tail -n +$(($3 + 1)) /var/log/wanderland.log | sed 's/\x1b\[[0-9;]*m//g' |
    sed -n 's/.*Usable outer MTU to \"$2\" is \([0-9]*\) bytes.*/\1/p' | uniq | paste -sd' '"
}
marks96() { mark_natc1=$(log_lines96 natc1) mark_site2=$(log_lines96 site2); }
# told96 <box> <peer> <lines>: the last size it told in these first lines
told96() {
  x "$1" "head -n $3 /var/log/wanderland.log | sed 's/\x1b\[[0-9;]*m//g' |
    sed -n 's/.*Usable outer MTU to \"$2\" is \([0-9]*\) bytes.*/\1/p' | tail -n 1"
}
# early96: the MSS of the first connection between the clients (it keeps
# it, whatever the tunnel finds later). Its SYN may be lost while the relay
# is not up yet: it has some seconds for the next.
early96() {
  x c-natc1 "for i in \$(seq 150); do
      timeout 1 nc -z -w 1 10.20.0.2 5199 2>/dev/null && break; sleep 0.1
    done; sleep 0.2
    timeout 12 nc -d 10.20.0.2 5199 >/dev/null 2>&1 &
    for i in \$(seq 100); do
      mss=\$(ss -tinH state established 'dport = :5199' | grep -o ' mss:[0-9]*' | head -n 1 | cut -d: -f2)
      [ -n \"\$mss\" ] && break; sleep 0.1
    done; echo \"\$mss\""
}
# restart96 <tag> <size> <least MSS> <box>...: these boxes restart at
# once. From marks96 until 20 s after both are ready again no tunnel has
# another size (a wrong one lasted for 14 to 20 s after the start), and
# those that restarted say theirs. (Without a box: one was started before.)
# grown96: what the size of a box that ran on may grow to meanwhile. (It
# tells a size when it changes: one it told before the mark is not said
# again, and the one it grew to is all it says then.)
restart96() {
  local tag=$1 want=$2 least=$3 s peer mark sizes told mss jobs=()
  shift 3
  for s in "$@"; do
    xp "$s" "$relay_env wl-daemon restart" &
    jobs+=($!)
  done
  for s in "${jobs[@]}"; do wait "$s"; done
  mss=$(early96)
  check "$tag: the first connection between the clients has an MSS of ${mss:-none}, at least $least" \
    test "${mss:-0}" -ge "$least"
  wait_eq 90 "$tag: natc1: site2 is ready for the relay" true relay_st96 natc1 site2 '.ready'
  wait_eq 90 "$tag: site2: natc1 is ready for the relay" true relay_st96 site2 natc1 '.ready'
  sleep 20
  for s in natc1:site2 site2:natc1; do
    peer=${s#*:} s=${s%%:*}
    mark=mark_$s
    sizes=$(sizes96 "$s" "$peer" "${!mark}")
    case " $* " in
      *" $s "*) check "$tag: $s began and stayed with $want (said ${sizes:-nothing})" test "$sizes" = "$want" ;;
      *)
        told=$(told96 "$s" "$peer" "${!mark}")
        [ -n "${grown96:-}" ] && [ "$sizes" = "$grown96" ] && [ "$told" = "$want" ] && sizes="$told $sizes"
        check "$tag: $s had no size but $want${grown96:+, then $grown96} (said ${sizes:-nothing}; before: ${told:-nothing})" \
          test "${sizes:-$want}" = "$want" -o "$sizes" = "$want ${grown96:-$want}"
        ;;
    esac
  done
}
x c-site2 "touch /tmp/early96; (while [ -e /tmp/early96 ]; do timeout 20 nc -l 5199; done) >/dev/null 2>&1 &"
marks96
restart96 "path 1500, both restarted" 1500 1334 natc1 site2
marks96
restart96 "path 1500, natc1 restarted" 1500 1334 natc1
marks96
restart96 "path 1500, site2 restarted" 1500 1334 site2
relay_fit96 1500 1440 "after restarts, fragments lost"

# The path is smaller when natc1 comes back after a stop.
x natc1 "wl-daemon stop"
marks96
path96 1492
restart96 "path 1492 since natc1's stop" 1492 1318 natc1
marks96
restart96 "path 1492, both restarted" 1492 1318 natc1 site2
relay_fit96 1492 1424 "after restarts, fragments lost"

# And larger again, while natc1's kernel keeps 1492 for its WireGuard: the
# tunnel has that size until the kernel forgets it. (After up to 600 s, as
# above. Here its route is set anew, and what it kept goes with the old one.)
x natc1 "wl-daemon stop"
path96 1500
xq site2 "wanderlan probe"
check "natc1's kernel keeps 1492 while its daemon is stopped" test "$(outer_mtu96)" = 1492
marks96
grown96=1500 restart96 "path 1500 since natc1's stop, its kernel keeps 1492" 1492 1318 natc1
relay_fit96 1500 1424 "natc1 keeps 1492 after its start, fragments lost" 1440
x natc1 'via=$(ip -4 route show default | head -n 1); ip -4 route del $via && ip -4 route add $via'
check "natc1's kernel has forgotten 1492" outer_restored96
wait_for 90 "path 1500 since natc1's stop: its tables grow" lane_mtus96 natc1 "$s2" 1468
wait_for 90 "path 1500 since natc1's stop: site2's too" lane_mtus96 site2 "$n1" 1468

# A crash leaves the tunnel there with the size of before. It keeps that on
# the same path, and on one that is smaller now it goes down with the first
# answer.
# kill96 <box>: its daemon is killed (its stop does not run, as in a crash).
# The cleanup and a new daemon are refused while the lock of the daemon is
# held: until the killed process is through its exit. (systemd starts the
# next one after that only. Here a daemon that was started at once found
# the lock held and ended, as it should: nothing ran at natc1 then.)
kill96() {
  x "$1" 'kill -KILL "$(cat /run/wanderland.pid)"; rm -f /run/wanderland.pid
    for i in $(seq 100); do flock -n /run/wanderlan/wanderland.lock true && break; sleep 0.1; done'
}
kill96 natc1
marks96
xp natc1 "$relay_env wl-daemon start"
restart96 "path 1500, natc1 crashed" 1500 1334
kill96 natc1
marks96
path96 1492
restart96 "path 1492 since natc1's crash" 1492 1318 natc1
relay_fit96 1492 1424 "after a crash, fragments lost"
path96 1500
x natc1 'via=$(ip -4 route show default | head -n 1); ip -4 route del $via && ip -4 route add $via'
xq natc1 "wanderlan probe"
xq site2 "wanderlan probe"
wait_for 90 "path 1500 after the crash: natc1's tables grow" lane_mtus96 natc1 "$s2" 1468
wait_for 90 "path 1500 after the crash: site2's too" lane_mtus96 site2 "$n1" 1468
relay_fit96 1500 1440 "after all restarts, fragments lost"
read -r ok _ <<<"$(comp_udp96 1472)"
check "full UDP datagrams pass after all restarts" test "$ok" = true
check "site2 received no fragmented WireGuard packets in all this" \
  x site2 "nft list chain ip frag96 pre | grep 'dport 51823' | grep -q 'counter packets 0 '"
x c-site2 "rm -f /tmp/early96; pkill -f 'nc -l 5199'" || true
for s in natc1 site2; do
  info "$s: fragments that came in and were dropped: $(x "$s" "nft list chain ip frag96 pre | grep -o 'packets [0-9]*'")"
  frag_drop96 "$s" delete
done

begin "Lane relay: a lane that goes down, its subflows ride another"

x c-natc1 "head -c 16M /dev/urandom > /tmp/ld96.bin"
ld_sum=$(x c-natc1 "sha256sum < /tmp/ld96.bin | cut -c1-64")
settled96
# (The reconcile brings a device that went down up again within a second;
# the loop holds it down until the transfer is through.)
x natc1 "touch /tmp/ld96.hold; (while [ -e /tmp/ld96.hold ]; do ip link set wlgx2 down; sleep 0.05; done) >/dev/null 2>&1 &"
wait_for 60 "natc1: lane 2 held down: its table leads to site2 over the next live lane, wlgx3" \
  x natc1 "ip route show table 1464270850 | grep -q '^$s2 dev wlgx3 '"
x c-site2 "rm -f /tmp/ld96.out; (timeout 120 nc -l 5191 > /tmp/ld96.out) >/dev/null 2>&1 & sleep 1"
check "VLAN 20: 16 MiB from natc1's client while its lane 2 is down" \
  x c-natc1 "timeout 120 nc -N 10.20.0.2 5191 < /tmp/ld96.bin"
wait_eq 30 "VLAN 20: they arrived byte-exact (sha256)" "$ld_sum" \
  x c-site2 "sha256sum < /tmp/ld96.out | cut -c1-64"
check "natc1: the split went through the relay" \
  test "$(relay_count96 natc1 ":5191 \\(VLAN 20\\) over $s2 ended: 16.0 MiB to the server")" -gt 0
x natc1 "rm -f /tmp/ld96.hold; sleep 0.3; ip link set wlgx2 up"
wait_for 120 "natc1: lane 2 is back, its table leads over wlgx2 again" \
  x natc1 "ip route show table 1464270850 | grep -q '^$s2 dev wlgx2 '"

begin "Lane relay: an outage of the path, its subflows go on at once"

# outage96: a transfer of 14 s from natc1's client to site2's, and after
# 3 s nothing passes the NAT for 4 s, either way: whether the transfer
# ended well.
outage96() {
  local client
  x c-site2 "(timeout 60 iperf3 -s -1 -p 5181 >/dev/null 2>&1 &); sleep 1"
  x c-natc1 "timeout 60 iperf3 -c 10.20.0.2 -p 5181 -t 14 -b 50M >/dev/null 2>&1" &
  client=$!
  sleep 3
  x nat "nft add table ip away96 && nft add chain ip away96 f96 '{ type filter hook forward priority -10; }' &&
    nft add rule ip away96 f96 counter drop; sleep 4; nft delete table ip away96"
  wait "$client"
}
settled96
before=$(relay_st96 natc1 site2 '.outages // 0')
check "VLAN 20: a transfer from natc1's client survives 4 s without the path" outage96
wait_for 5 "natc1: its log says that the waiting subflows went on at once" \
  x natc1 "grep -qE 'Lane relay: the path to $s2 is back after [3-6][.][0-9] s: [0-9]+ waiting subflows? went on at once' /var/log/wanderland.log"
outages=$(relay_st96 natc1 site2 '.outages // 0')
info "natc1: $(relay_st96 natc1 site2 '"outages \(.outages // 0), the last \(.outage_ms // 0) ms"')"
check "natc1: its status counts it" test "${outages:-0}" -gt "${before:-0}"
check "natc1: wanderlan status says it in the line of the relay" \
  x natc1 "wanderlan status | grep -q 'lane relay: .*; went on at once after [0-9]* outages* of the path (the last'"
check "natc1: its log does not say that a firewall drops them" \
  test "$(relay_count96 natc1 'this box drops the ICMP messages')" = 0
x natc1 "nft add table ip deaf96 && nft add chain ip deaf96 i96 '{ type filter hook input priority -10; }' &&
  nft add rule ip deaf96 i96 iifname lo ip protocol icmp counter drop"
check "VLAN 20: so it does where natc1's firewall drops the ICMP it sends itself" outage96
info "natc1: its firewall dropped $(x natc1 "nft list chain ip deaf96 i96 | grep -o 'packets [0-9]*'")"
x natc1 "nft delete table ip deaf96"
check "natc1: its log says that its firewall drops them, once" \
  test "$(relay_count96 natc1 'this box drops the ICMP messages')" = 1
check "natc1: its status does not count that outage" \
  test "$(relay_st96 natc1 site2 '.outages // 0')" = "$outages"

begin "Lane relay: both boxes restarted together are ready again soon"

# The pools as they are by default, four legs: the box that listens first
# dials all it lacks while the other takes none yet. (Each of the four
# failures doubled the wait once: the next try came 40 s later, and until
# then it answered the other's hellos with busy.)
# since96 <box> <text>: when its log last said so (ms since the epoch)
since96() {
  local t
  t=$(x "$1" "grep -a '$2' /var/log/wanderland.log | tail -n 1 | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z' | head -n 1")
  date -d "${t:-1970-01-01T00:00:00Z}" +%s%3N
}
pools96=${relay_env/WANDERLAN_LANE_RELAY_POOL=1 /}
restarted=$(x natc1 "date +%s%3N")
xp natc1 "$pools96 wl-daemon restart" &
other=$!
xp site2 "$pools96 wl-daemon restart"
wait "$other"
for s in natc1 site2; do
  wait_for 30 "$s: the daemon runs again" x "$s" "wanderlan status --json"
done
wait_eq 90 "natc1: site2 is ready for the relay again" true relay_st96 natc1 site2 '.ready'
wait_eq 90 "site2: natc1 is ready for the relay again" true relay_st96 site2 natc1 '.ready'
listens=0 ready=0
for s in natc1 site2; do
  t=$(since96 "$s" 'Lane relay: legs are taken at')
  [ "$t" -gt "$listens" ] && listens=$t
  t=$(since96 "$s" 'Lane relay: .* is ready (')
  [ "$t" -gt "$ready" ] && ready=$t
done
info "legs taken on both $((listens - restarted)) ms after the restart, both ready $((ready - listens)) ms after that"
check "both were ready within 25 s once both took legs" \
  test "$listens" -gt "$restarted" -a "$ready" -gt "$listens" -a $((ready - listens)) -le 25000
# (Their pools of one leg again, for what follows; natc1's with the next
# restart.)
xp site2 "$relay_env wl-daemon restart"
wait_for 30 "site2: the daemon runs again" x site2 "wanderlan status --json"
wait_eq 90 "site2: natc1 is ready for the relay again" true relay_st96 site2 natc1 '.ready'
wait_eq 90 "natc1: site2 is ready for the relay again" true relay_st96 natc1 site2 '.ready'

begin "Lane relay: a restart leaves nothing twice"

relay_veths96() { x "$1" "ip -o link show | grep -c ' wlr[0-9]*@' || true"; }
veths=$(relay_veths96 natc1)
limits_on=$(x natc1 "ip mptcp limits show")
log_natc1=$(log_lines96 natc1)
log_site2=$(log_lines96 site2)
xp natc1 "$relay_env wl-daemon restart"
wait_for 30 "natc1: the daemon runs again" x natc1 "wanderlan status --json"
wait_eq 90 "natc1: site2 is ready for the relay again" true relay_st96 natc1 site2 '.ready'
wait_eq 90 "natc1: one leg each way again" "$want" relay_legs96 natc1
check "natc1: no MPTCP endpoints, 3 at site2" test "$(endpoints96 natc1) $(endpoints96 site2)" = "0 3"
check "natc1: the limits as before ($limits_on)" test "$(x natc1 'ip mptcp limits show')" = "$limits_on"
check "natc1: 8 rules by TCP port" test "$(relay_rules96 natc1)" = 8
check "natc1: as many veths of the relay as before ($veths)" test "$(relay_veths96 natc1)" = "$veths"
if x natc1 "test \"\$(stat -f -c %T /sys/fs/bpf 2>/dev/null)\" = bpf_fs"; then
  check "natc1: the pins of the 9 maps" test "$(x natc1 'ls /sys/fs/bpf/wanderlan/relay | wc -l')" = 9
else
  info "natc1: no bpffs in the container, the pins of the relay's maps go unchecked"
fi
check "natc1: one relay block in the program of its tunnel to site2" \
  test "$(x natc1 "wl-hooks \$(tun site2) egress | grep -o ' relay=' | wc -l")" = 1
check "natc1: the relay's chains once each" \
  test "$(x natc1 "nft list table ip wanderlan | grep -c 'chain wl-relay-'")" = 2
wait_for 60 "natc1 splits a connection of its client to site2's again" relay_once96
wait_eq 60 "after natc1's restart: site2 compresses both ways again" "true true true 0 0" comp96 site2 natc1
wait_eq 90 "site2: natc1 is ready for the relay again" true relay_st96 site2 natc1 '.ready'

begin "Compression: the VXLAN packets between the WireGuard devices, all but TCP"

decodes96 "after natc1's restart" "$log_natc1" "$log_site2"
wait_eq 60 "natc1: its tunnel to site2 compresses both ways, none undecodable" "true true true 0 0" comp96 natc1 site2
wait_eq 60 "site2: its tunnel to natc1 too" "true true true 0 0" comp96 site2 natc1
check "wanderlan status says it in the lines of the tunnel" \
  x natc1 "wanderlan status | grep -q 'compression: both ways (all but TCP)'"
check "natc1: the program of wlgx decodes on the way in and compresses on the way out" \
  x natc1 "wl-hooks wlgx ingress | grep -q ' decomp' && wl-hooks wlgx egress | grep -q ' comp=1'"
check "natc1: so do its lanes' on the way out" \
  x natc1 "for d in wlgx1 wlgx2 wlgx3; do wl-hooks \$d egress | grep -q ' comp=1' || exit 1; done"
comp_pass96 "compressed" 253
# Off at site2 (as an older version there, which does not say it
# decodes): it compresses nothing, natc1 sends its packets as they are.
# (The split between the boxes off there too, as with an older version:
# where fragments are lost below, both boxes split the frames' packets.)
xp site2 "WANDERLAN_COMPRESS=0 WANDERLAN_TUNNEL_SPLIT=0 $relay_env wl-daemon restart"
wait_for 30 "site2: the daemon runs again, compression off" x site2 "wanderlan status --json"
check "site2: its log says it is off" \
  x site2 "grep -q 'WANDERLAN_COMPRESS=0' /var/log/wanderland.log"
wait_eq 60 "site2: its status says it is off, nothing compressed to natc1" "false true false 0 0" comp96 site2 natc1
wait_eq 60 "natc1: site2 does not decode, nothing compressed to it" "false false true 0 0" comp96 natc1 site2
check "natc1: wanderlan status says the peer does not decode" \
  x natc1 "wanderlan status | grep -q 'compression: from the peer only (it does not decode'"
wait_eq 60 "natc1: site2 does not decode the table, nothing defined to it" "false false" \
  relay_peer96 natc1 site2 '.wireguard.compress.table | "\(.sends) \(.peer_decodes)"'
check "natc1: its program of wlgx compresses nothing (it decodes still)" \
  x natc1 "wl-hooks wlgx ingress | grep -q ' decomp' && ! wl-hooks wlgx egress | grep -q ' comp='"
comp_pass96 "off at site2" none
# Fragments lost on the path of 1500 with the compression off: both boxes
# split, UDP of the devices' sockets passes both ways.
for s in natc1 site2; do frag_drop96 "$s" add; done
xq natc1 "wanderlan probe"
xq site2 "wanderlan probe"
wait_eq 90 "fragments lost, compression off: natc1 splits to site2" "true true" \
  relay_peer96 natc1 site2 '"\(.fragments_lost) \(.split_above != null)"'
wait_eq 90 "fragments lost, compression off: site2 splits to natc1" "true true" \
  relay_peer96 site2 natc1 '"\(.fragments_lost) \(.split_above != null)"'
check "fragments lost, split between the boxes off at site2: natc1 splits the frames' packets" \
  test "$(relay_peer96 natc1 site2 '.split_between')" = false
check "site2 too" test "$(relay_peer96 site2 natc1 '.split_between')" = false
udp_sizes96 "fragments lost, compression off"
for s in natc1 site2; do frag_drop96 "$s" delete; done
xq natc1 "wanderlan probe"
xq site2 "wanderlan probe"
# (A tunnel with lanes splits where fragments pass too: case 98.)
wait_eq 90 "fragments pass again: natc1 splits to site2 all the same" "false true" \
  relay_peer96 natc1 site2 '"\(.fragments_lost) \(.split_above != null)"'
wait_eq 90 "fragments pass again: site2 to natc1 too" "false true" \
  relay_peer96 site2 natc1 '"\(.fragments_lost) \(.split_above != null)"'
log_natc1=$(log_lines96 natc1)
log_site2=$(log_lines96 site2)
xp site2 "$relay_env wl-daemon restart"
wait_for 30 "site2: the daemon runs again" x site2 "wanderlan status --json"
decodes96 "after site2's restart" "$log_natc1" "$log_site2"
wait_eq 60 "after site2's restart: natc1 compresses both ways again" "true true true 0 0" comp96 natc1 site2
wait_eq 60 "site2 too" "true true true 0 0" comp96 site2 natc1
wait_for 60 "after site2's restart: VLAN 20: pings pass again" x c-natc1 "ping -c 3 -i 0.2 -W 1 10.20.0.2"
read -r lost wrong out in sout sin <<<"$(comp_ping96 50 56)"
info "after site2's restart: 50 pings: $lost lost, $wrong with wrong data; compressed at natc1: $out to site2, $in from it (short: $sout, $sin)"
check "after site2's restart: 50 pings pass compressed both ways, none lost" \
  test "${lost:-x} ${wrong:-x}" = "0 0" -a "${out:-0}" -ge 50 -a "${in:-0}" -ge 50

begin "Compression: the table (VNI, MACs and VLAN tag by a short index)"

# tab96 <box> <peer>: "<it defines entries towards the peer> <the peer
# decodes the table>"; tabn96 <box> <peer> <field>: a field of the table's
# status (entries, defining, received, sent_short, received_short,
# dropped, ...).
tab96() { relay_peer96 "$1" "$2" '.wireguard.compress.table | "\(.sends) \(.peer_decodes)"'; }
tabn96() { relay_peer96 "$1" "$2" ".wireguard.compress.table.$3"; }
wait_eq 60 "natc1: it defines entries towards site2, which decodes the table" "true true" tab96 natc1 site2
wait_eq 60 "site2: towards natc1 too" "true true" tab96 site2 natc1
check "natc1: the programs of wlgx carry the table both ways" \
  x natc1 "wl-hooks wlgx egress | grep -q ' tab=' && wl-hooks wlgx ingress | grep -q ' tab='"
check "natc1: so do its lanes' on the way out" \
  x natc1 "for d in wlgx1 wlgx2 wlgx3; do wl-hooks \$d egress | grep -q ' tab=' || exit 1; done"
# (The conversation of the two clients has its entries from the pings
# before: they go short at once.)
wait_for 30 "VLAN 20: pings pass" x c-natc1 "ping -c 3 -i 0.2 -W 1 10.20.0.2"
read -r lost wrong out in sout sin <<<"$(comp_ping96 100 56)"
info "table: 100 pings: $lost lost, $wrong with wrong data; compressed at natc1: $out to site2, $in from it, short: $sout to site2, $sin from it"
check "table: VLAN 20: 100 pings, none lost, no wrong data" test "${lost:-x} ${wrong:-x}" = "0 0"
check "table: they went short both ways (protocol 254, no definition)" \
  test "${sout:-0}" -ge 95 -a "${sin:-0}" -ge 95
for size in 64 1350; do
  read -r ok out in sout sin <<<"$(comp_udp96 $size)"
  info "table: UDP in datagrams of $size bytes: less than 1 % lost: $ok; compressed at natc1: $out to site2, short: $sout"
  check "table: VLAN 20: 3 s of UDP in datagrams of $size bytes, less than 1 % lost, short" \
    test "$ok" = true -a "${sout:-0}" -ge 1000
done
for b in natc1:site2 site2:natc1; do
  info "${b%%:*}: the table with ${b#*:}: $(relay_peer96 "${b%%:*}" "${b#*:}" '.wireguard.compress.table | tostring')"
done
check "natc1: entries to site2 in use, site2's kept" \
  test "$(tabn96 natc1 site2 entries)" -ge 1 -a "$(tabn96 natc1 site2 received)" -ge 1
check "site2: it decoded short packets of natc1, dropped none" \
  test "$(tabn96 site2 natc1 received_short)" -gt 0 -a "$(tabn96 site2 natc1 dropped)" = 0
check "natc1: dropped none of site2's" test "$(tabn96 natc1 site2 dropped)" = 0
check "wanderlan status says it in the lines of the tunnel" \
  x natc1 "wanderlan status | grep -q 'table: [0-9]* entries to the peer'"

# The confirmations lost (the NAT drops every message of the table, both
# ways): a new conversation (natc1's client with another MAC address)
# goes as definitions, which decode by themselves; nothing short, nothing
# lost. Once they pass again, it goes short. (site2 started again less than
# a minute ago and still asks for the client at the MAC address it had: that
# conversation has its entry from before, so these questions may go short.)
mac96=$(x c-natc1 "cat /sys/class/net/trunk0.20/address")
newmac96() { # newmac96 <mac>: natc1's client on VLAN 20 with it, ARP anew
  x c-natc1 "ip link set dev trunk0.20 address $1 && ip neigh flush all"
  x c-site2 "ip neigh flush all"
}
x nat "nft add table ip tab96 && nft add chain ip tab96 f96 '{ type filter hook forward priority -10; }' &&
  nft add rule ip tab96 f96 udp sport 51821 @th,96,8 5 counter drop &&
  nft add rule ip tab96 f96 udp dport 51821 @th,96,8 5 counter drop"
newmac96 02:96:00:00:00:01
wait_for 30 "confirmations lost: VLAN 20: pings pass" x c-natc1 "ping -c 3 -i 0.2 -W 1 10.20.0.2"
read -r lost wrong out in sout sin <<<"$(comp_ping96 50 56)"
dropped=$(x nat "nft list table ip tab96 | grep -o 'packets [0-9]*' | awk '{ n += \$2 } END { print n + 0 }'")
asked_out=$(asked96 natc1 "$n1") asked_in=$(asked96 site2 "$s2")
info "confirmations lost: 50 pings: $lost lost, $wrong with wrong data; compressed: $out to site2, $in from it, short: $sout, $sin (questions of the boxes: $asked_out, $asked_in); messages of the table dropped at the NAT: $dropped"
check "confirmations lost: 50 pings pass, none lost, no wrong data, none short but the boxes' own questions" \
  test "${lost:-x} ${wrong:-x} ${sout:-x} ${sin:-x}" = "0 0 ${asked_out:-y} ${asked_in:-y}"
check "confirmations lost: the NAT dropped messages of the table" test "${dropped:-0}" -gt 0
wait_for 5 "confirmations lost: natc1 defines an entry towards site2" \
  eval '[ "$(tabn96 natc1 site2 defining)" -ge 1 ]'
x nat "nft delete table ip tab96"
read -r lost wrong out in sout sin <<<"$(comp_ping96 50 56)"
info "confirmations pass again: 50 pings: $lost lost, short: $sout to site2, $sin from it"
check "confirmations pass again: 50 pings, none lost, short both ways" \
  test "${lost:-x} ${wrong:-x}" = "0 0" -a "${sout:-0}" -ge 40 -a "${sin:-0}" -ge 40

# The definitions of natc1 lost at site2 (a filter before the programs of
# its WireGuard devices drops them), another new conversation: its first
# packets pass without an entry, then its definitions are lost (and its
# pings with them); natc1 sends nothing short without a confirmation, so
# site2 drops no short packet. Once they pass, it goes short.
tabdrop96() { # tabdrop96 add|del
  local d
  for d in wlgx wlgx1 wlgx2 wlgx3; do
    if [ "$1" = add ]; then
      x site2 "tc qdisc add dev $d clsact 2>/dev/null; tc filter add dev $d ingress prio 1 protocol ip u32 match ip protocol 254 0xff match u8 0x10 0x10 at 20 action drop"
    else
      x site2 "tc filter del dev $d ingress prio 1"
    fi
  done
}
before=$(tabn96 site2 natc1 dropped)
tabdrop96 add
newmac96 02:96:00:00:00:02
read -r lost wrong out in sout sin <<<"$(comp_ping96 50 56)"
info "definitions lost: 50 pings: $lost lost, $wrong with wrong data; short: $sout to site2, $sin from it"
check "definitions lost: no wrong data, nothing short to site2" test "${wrong:-x} ${sout:-x}" = "0 0"
check "definitions lost: site2 dropped no short packet of natc1 meanwhile" \
  test "$(tabn96 site2 natc1 dropped)" = "$before"
tabdrop96 del
wait_for 30 "definitions pass again: VLAN 20: pings pass" x c-natc1 "ping -c 3 -i 0.2 -W 1 10.20.0.2"
read -r lost wrong out in sout sin <<<"$(comp_ping96 50 56)"
info "definitions pass again: 50 pings: $lost lost, short: $sout to site2, $sin from it"
check "definitions pass again: 50 pings, none lost, short both ways" \
  test "${lost:-x} ${wrong:-x}" = "0 0" -a "${sout:-0}" -ge 40 -a "${sin:-0}" -ge 40

# short96: 20 pings pass, at least 15 short each way
short96() {
  local lost wrong out in sout sin
  read -r lost wrong out in sout sin <<<"$(comp_ping96 20 56)"
  [ "${lost:-x} ${wrong:-x}" = "0 0" ] && [ "${sout:-0}" -ge 15 ] && [ "${sin:-0}" -ge 15 ]
}
# A restart of the receiver: how long pings (20 ms apart) find no way
# while site2's daemon starts again, with the table (natc1's short packets
# would meet empty maps at site2 until natc1 sees the new run) and without
# it at natc1 (as a peer of 1.3.28: the compression without the table);
# the daemon alone and as the unit does it (the cleanup between stop and
# start). How long in all depends on when natc1's next probe reaches the
# new run; from then on (natc1 sets its WireGuard peer anew, its entries
# define again) the pings pass again within a second or two.
# restart_loss96 <tag> alone|unit: sets out96 (the longest time without a
# reply, in ms), back96 (from natc1 seeing the new run to the reply that
# ended it, in ms), lost96 (pings lost of 1500) and dropped96 (short
# packets site2 dropped after its start)
restart_loss96() {
  local n0 end seen
  n0=$(x natc1 "grep -ac 'WireGuard peer \"site2\" is set anew' /var/log/wanderland.log")
  x c-natc1 "rm -f /tmp/rs96.txt; (ping -D -c 1500 -i 0.02 -W 1 10.20.0.2 > /tmp/rs96.txt 2>&1 &); sleep 3"
  if [ "$2" = unit ]; then
    xp site2 "wl-daemon stop && wanderland --cleanup >/dev/null 2>&1; $relay_env wl-daemon start"
  else
    xp site2 "$relay_env wl-daemon restart"
  fi
  wait_for 60 "$1: site2: the daemon runs again" x site2 "wanderlan status --json"
  wait_for 90 "$1: the pings are through" x c-natc1 "grep -q 'packets transmitted' /tmp/rs96.txt"
  lost96=$(x c-natc1 "awk '/packets transmitted/ { print \$1 - \$4 }' /tmp/rs96.txt")
  read -r out96 end <<<"$(x c-natc1 "awk -F'icmp_seq=' 'NF > 1 { t = substr(\$1, 2, 17) + 0; if (lt && t - lt > m) { m = t - lt; e = t }; lt = t } END { printf \"%d %.6f\", m * 1000, e }' /tmp/rs96.txt")"
  seen=$(x natc1 "sed 's/\x1b\[[0-9;]*m//g' /var/log/wanderland.log | grep -a 'WireGuard peer \"site2\" is set anew' | sed -n '$((${n0:-0} + 1))p' | cut -d' ' -f1")
  back96=$(x natc1 "date -d '${seen:-none}' +%s.%N" 2>/dev/null | awk -v e="${end:-0}" '{ printf "%d", (e - $1) * 1000 }')
  dropped96=$(tabn96 site2 natc1 dropped)
  info "$1: ${out96:-?} ms without a reply, ${back96:-?} ms of them after natc1 saw the new run (${seen:-never}), ${lost96:-?} of 1500 pings lost, ${dropped96:-?} short packets dropped at site2 after its start"
}
wait_for 60 "with the table: pings go short both ways" short96
restart_loss96 "a restart of site2 with the table, the daemon alone" alone
out_tab_alone=$out96
check "a restart of site2 with the table, the daemon alone: site2 dropped no short packet" test "${dropped96:-x}" = 0
check "a restart of site2 with the table, the daemon alone: replies again within 3 s after natc1 saw the new run (${back96:-?} ms)" \
  test "${back96:-99999}" -ge 0 -a "${back96:-99999}" -le 3000
wait_for 90 "after it: pings go short both ways again" short96
restart_loss96 "a restart of site2 with the table, as the unit" unit
out_tab_unit=$out96
check "a restart of site2 with the table, as the unit: site2 dropped no short packet" test "${dropped96:-x}" = 0
check "a restart of site2 with the table, as the unit: replies again within 3 s after natc1 saw the new run (${back96:-?} ms)" \
  test "${back96:-99999}" -ge 0 -a "${back96:-99999}" -le 3000
wait_for 120 "after it: pings go short both ways again" short96
log_natc1=$(log_lines96 natc1)
log_site2=$(log_lines96 site2)
xp natc1 "WANDERLAN_COMPRESS_TABLE=0 $relay_env wl-daemon restart"
wait_for 30 "natc1: the daemon runs again, the table off" x natc1 "wanderlan status --json"
decodes96 "table off at natc1" "$log_natc1" "$log_site2"
check "natc1: its log says the table is off" \
  x natc1 "grep -q 'WANDERLAN_COMPRESS_TABLE=0' /var/log/wanderland.log"
wait_eq 60 "natc1: its status says the table is off" true tabn96 natc1 site2 off
wait_eq 60 "site2: natc1 does not decode the table, nothing defined to it" "false false" tab96 site2 natc1
# (5 s after its start natc1 takes site2 for one that started again, and
# compresses nothing to it until its next answer, some 70 ms: before its lanes
# come up.)
wait_eq 60 "natc1: its lanes to site2 are up again" "up up up" \
  relay_peer96 natc1 site2 '[.wireguard.lanes.lanes[]?.state] | join(" ")'
wait_eq 60 "natc1 and site2 compress both ways still" "true true true 0 0 true true true 0 0" \
  eval 'echo $(comp96 natc1 site2) $(comp96 site2 natc1)'
wait_for 60 "table off at natc1: VLAN 20: pings pass" x c-natc1 "ping -c 3 -i 0.2 -W 1 10.20.0.2"
read -r lost wrong out in sout sin <<<"$(comp_ping96 50 56)"
info "table off at natc1: 50 pings: $lost lost; compressed: $out to site2, $in from it, short: $sout, $sin"
check "table off at natc1: 50 pings pass compressed both ways, none short, none lost" \
  test "${lost:-x} ${wrong:-x} ${sout:-x} ${sin:-x}" = "0 0 0 0" -a "${out:-0}" -ge 50 -a "${in:-0}" -ge 50
restart_loss96 "a restart of site2 without the table at natc1, the daemon alone" alone
out_base_alone=$out96
wait_for 120 "after it: pings pass" x c-natc1 "ping -c 3 -i 0.2 -W 1 10.20.0.2"
restart_loss96 "a restart of site2 without the table at natc1, as the unit" unit
out_base_unit=$out96
info "a restart of site2 (the receiver), ms without a reply: the daemon alone $out_tab_alone with the table, $out_base_alone without; as the unit $out_tab_unit with the table, $out_base_unit without"
wait_for 120 "after it: pings pass" x c-natc1 "ping -c 3 -i 0.2 -W 1 10.20.0.2"
xp natc1 "$relay_env wl-daemon restart"
wait_for 30 "natc1: the daemon runs again, the table on" x natc1 "wanderlan status --json"
wait_eq 60 "natc1 and site2 define entries towards each other again" "true true true true" \
  eval 'echo $(tab96 natc1 site2) $(tab96 site2 natc1)'
newmac96 "$mac96"
wait_for 90 "the table on again: pings go short both ways" short96
check "natc1 and site2: no packet failed to decode or compress" \
  test "$(comp96 natc1 site2 | cut -d' ' -f4-) $(comp96 site2 natc1 | cut -d' ' -f4-)" = "0 0 0 0"

begin "Lane relay: off where its namespace cannot be made, nothing relayed to a box without it"

# site2 first: the lane server, whose kernel announces the ports of its lanes.
kill96 site2
check "site2: killed, the ports it announced are left" test "$(endpoints96 site2)" = 3
x site2 "wanderland --cleanup" >/dev/null 2>&1 || true
check "site2: the cleanup removed them" test "$(x site2 'ip mptcp endpoint show | grep -c . || true')" = 0
xp site2 "$relay_env wl-daemon start"
wait_for 30 "site2: the daemon runs again" x site2 "wanderlan status --json"
wait_eq 90 "site2: natc1 is ready for the relay again" true relay_st96 site2 natc1 '.ready'
# (What the kernel keeps of the killed daemon's sockets would hold their
# ports for up to a minute, "Address in use": the daemon clears it. One whose
# last data is not confirmed yet goes a little later, tried every second.)
wait_eq 10 "site2: it announces them again" 3 endpoints96 site2
# natc1's daemon is killed, the cleanup the unit runs before every start
# removes what the relay left, and the daemon starts without CAP_SYS_ADMIN
# (no namespace for the relay). (site2's stop below is the other way out.)
started=$(relay_log96 natc1 'Lane relay: on: ')
kill96 natc1
check "natc1: killed, its relay's rules are left" test "$(relay_rules96 natc1)" = 8
cleanup_out=$(x natc1 "wanderland --cleanup 2>&1; echo \"exit \$?\"")
info "natc1: wanderland --cleanup: $(printf '%s' "$cleanup_out" | grep -E 'relay|ERROR|exit' | tr '\n' ' ')"
check "natc1: the cleanup went through" test "${cleanup_out##*$'\n'}" = "exit 0"
check "natc1: no MPTCP endpoints" \
  test "$(x natc1 'ip mptcp endpoint show | grep -c . || true')" = 0
check "natc1: the limits are back ($limits_natc1)" test "$(x natc1 'ip mptcp limits show')" = "$limits_natc1"
check "natc1: no rules by TCP port" test "$(relay_rules96 natc1)" = 0
check "natc1: no routes in the lane tables" \
  x natc1 "! ip route show table 1464270849 | grep -q . && ! ip route show table 1464270850 | grep -q ."
check "natc1: no chains of the relay" x natc1 "! nft list ruleset | grep -q 'relay-'"
check "natc1: no record of the relay" x natc1 "! test -e /var/lib/wanderlan/relay.json"
check "natc1: no veths of the relay" x natc1 "! ip -o link show | grep -q ' wlr[0-9]*@'"
check "natc1: no pins of the relay's maps" x natc1 "! test -e /sys/fs/bpf/wanderlan/relay"
x natc1 "wl-daemon start"
wait_for 30 "natc1: the daemon runs again" x natc1 "wanderlan status --json"
wait_for 60 "natc1: its tunnel to site2 is up again" x natc1 "test -n \"\$(tun site2)\""
check "natc1: the relay did not start" \
  test "$(relay_log96 natc1 'Lane relay: on: ')" = "$started"
check "natc1: its log says why (no namespace)" \
  x natc1 "grep 'Lane relay: o[nf]' /var/log/wanderland.log | tail -n 1 | grep -q \"Lane relay: off on this box: the relay's network namespace cannot be made\""
check "natc1: its status says it, with why, in the tunnel to site2" \
  test "$(relay_st96 natc1 site2 '"\(.on) \(.why | contains("namespace"))"')" = "false true"
# The four lanes set at natc1 at the start of the case hold without the
# relay too, and a connection stays on one of them, so its data comes in
# order. (Whichever lane: the others carry what else there is.)
wait_eq 60 "natc1 and site2 keep the four lanes set at natc1 (natc1 runs no relay)" 4 \
  relay_peer96 natc1 site2 '.wireguard.lanes.agreed // 1'
wait_eq 60 "natc1: its lanes 1 to 3 are up" "up up up" \
  relay_peer96 natc1 site2 '[.wireguard.lanes.lanes[]?.state] | join(" ")'
wait_eq 60 "site2: the relay of its tunnel to natc1 is not ready with four lanes either" false \
  relay_st96 site2 natc1 '.ready'
x c-natc1 "head -c 32M /dev/urandom > /tmp/nl96.bin"
nl_sum=$(x c-natc1 "sha256sum < /tmp/nl96.bin | cut -c1-64")
x c-site2 "rm -f /tmp/nl96.out; (timeout 60 nc -l 5287 > /tmp/nl96.out) >/dev/null 2>&1 & sleep 1"
read -r -a lanes_before <<<"$(lanes96 natc1)"
check "VLAN 20: 32 MiB from natc1's client to site2's over four lanes without natc1's relay" \
  x c-natc1 "timeout 60 nc -N 10.20.0.2 5287 < /tmp/nl96.bin"
wait_eq 30 "VLAN 20: they arrived byte-exact (sha256)" "$nl_sum" \
  x c-site2 "sha256sum < /tmp/nl96.out | cut -c1-64"
read -r -a lanes_after <<<"$(lanes96 natc1)"
nl_mib=$(for i in 0 1 2 3; do echo $(((lanes_after[i] - lanes_before[i]) >> 20)); done | sort -n | paste -sd' ')
info "natc1 sent by its four lanes meanwhile (MiB, sorted): $nl_mib"
check "natc1: one lane carried the connection, the others none of it" \
  awk -v n="$nl_mib" 'BEGIN { split(n, a, " "); exit !(a[4] >= 32 && a[1] + a[2] + a[3] <= 2) }'
# With nothing set at either end it is one lane without the relay.
check "natc1: the number of lanes to site2 is not set any more" \
  x natc1 "wanderlan settings lanes site2 default --confirm"
wait_eq 60 "natc1 and site2 agree on one lane (natc1 runs no relay)" 1 \
  relay_peer96 natc1 site2 '.wireguard.lanes.agreed // 1'
check "natc1: still no MPTCP endpoints" \
  test "$(x natc1 'ip mptcp endpoint show | grep -c . || true')" = 0
check "natc1: still no rules by TCP port" test "$(relay_rules96 natc1)" = 0
check "natc1: still no veths of the relay" x natc1 "! ip -o link show | grep -q ' wlr[0-9]*@'"
check "natc1: the programs of its tunnel to site2 split nothing" \
  x natc1 "t=\$(tun site2); ! wl-hooks \$t egress | grep -q relay && ! wl-hooks \$t ingress | grep -q relay"
wait_eq 90 "site2: no legs to natc1 any more" "" relay_legs96 site2
relay_noleg96() { # site2's relay status toward natc1: one lane, or no leg
  local why
  why=$(relay_st96 site2 natc1 '.why')
  case "$why" in *"one lane"* | *"no leg"*) return 0 ;; esac
  return 1
}
wait_for 90 "site2: the tunnel to natc1 has one lane, nothing is relayed to it" relay_noleg96
wait_eq 30 "site2: the relay of its tunnel to natc1 is not ready" false relay_st96 site2 natc1 '.ready'
relay_plain96() { # relay_plain96 <from client> <to address> <listening client> <port>
  x "$3" "rm -f /tmp/plain96.txt; (timeout 15 nc -l $4 > /tmp/plain96.txt) >/dev/null 2>&1 & sleep 1"
  x "$1" "echo plain96 | timeout 10 nc -N $2 $4" && sleep 1 && x "$3" "grep -q plain96 /tmp/plain96.txt"
}
wait_for 60 "VLAN 20: TCP from site2's client to natc1's passes (the relay on at site2 only)" \
  relay_plain96 c-site2 10.20.0.31 c-natc1 5292
wait_for 30 "VLAN 20: and from natc1's client to site2's" relay_plain96 c-natc1 10.20.0.2 c-site2 5293
wait_for 30 "VLAN 20: IPv6 from site2's client to natc1's passes (4 MiB byte-exact)" \
  relay_v6plain96 c-site2 $d6n c-natc1 5288
wait_for 30 "VLAN 20: and from natc1's client to site2's" relay_v6plain96 c-natc1 $d6s c-site2 5289
# TCP in VXLAN is not compressed: 4 MiB unsplit while natc1 captures.
x c-natc1 "head -c 4M /dev/urandom > /tmp/tcp96.bin"
x natc1 "rm -f /tmp/vx96.txt; (timeout 120 tcpdump -nli any 'ip and udp dst port 51824' > /tmp/vx96.txt 2>/dev/null &); sleep 1"
comp_capture96
x c-site2 "(timeout 60 nc -l 5294 > /dev/null) >/dev/null 2>&1 & sleep 1"
check "VLAN 20: 4 MiB of TCP from natc1's client to site2's, unsplit" \
  x c-natc1 "timeout 60 nc -N 10.20.0.2 5294 < /tmp/tcp96.bin"
read -r out in _ _ <<<"$(comp_seen96)"
vx=$(x natc1 "pkill -x tcpdump; sleep 0.5; grep -c . /tmp/vx96.txt || true")
info "natc1 while 4 MiB of TCP passed: $vx VXLAN packets; compressed: $out to site2, $in from it"
check "natc1: they went in VXLAN, not compressed (protocol 253 or 254: a few, other frames)" \
  test "${vx:-0}" -ge 2000 -a "${out:-999}" -lt 100 -a "${in:-999}" -lt 100
check "natc1 and site2: no packet failed to decode or compress" \
  test "$(comp96 natc1 site2 | cut -d' ' -f4-) $(comp96 site2 natc1 | cut -d' ' -f4-)" = "0 0 0 0"
# (By its log, which names every split at debug: its status of the tunnel
# reads "one lane" with no counts once its lanes to natc1 are gone, which
# may be only now.)
check "site2: it split none of them" \
  test "$(relay_count96 site2 'Lane relay: .*:(529[23]|528[89]) \(VLAN 20\)')" = 0
x site2 "wl-daemon restart"
wait_for 30 "site2: the daemon runs again" x site2 "wanderlan status --json"
wait_eq 60 "site2: no MPTCP endpoints" 0 eval "x site2 'ip mptcp endpoint show | grep -c . || true'"
check "site2: the limits are back ($limits_site2)" test "$(x site2 'ip mptcp limits show')" = "$limits_site2"
check "site2: no rules by TCP port" test "$(relay_rules96 site2)" = 0
# (The chains stay with the rest of the table, empty, while a tunnel is encrypted.)
check "site2: no rules in the chains of the relay" x site2 "! nft list ruleset | grep -q 'wl relay'"
check "site2: no veths of the relay" x site2 "! ip -o link show | grep -q ' wlr[0-9]*@'"

# natc1 asked for site2's client each time its bridges forgot the devices, from
# 192.0.0.170. Never with an ARP probe (from 0.0.0.0): that says that natc1 takes
# the address itself, and a device that just checks whether its own is free, as
# a box with an address by DHCP does after a start, gives it up.
asked=$(x c-site2 "pkill -x tcpdump; sleep 0.5; cat /tmp/asked96.txt; rm -f /tmp/asked96.txt")
info "site2's client was asked $(grep -c 'tell 192\.0\.0\.170' <<<"$asked") times from 192.0.0.170"
check "natc1 asked for site2's client after its bridges forgot it" grep -q 'tell 192\.0\.0\.170' <<<"$asked"
check "never with an ARP probe" eval "! grep -v 'tell 192\.0\.0\.170' <<<\"\$asked\" | grep -q ."
xq natc1 "wanderlan reset --yes"
check "site2 removes natc1" x site2 "wanderlan site remove natc1 --confirm"
wait_eq 60 "site2 has no tunnel to natc1 any more" "" eval "x site2 'tun natc1'"
client_vlan_del c-natc1 20
for s in natc1 site2; do
  mptcp96 "$s" blackhole_timeout "${mptcp_before96[$s:blackhole_timeout]:-3600}" || true
  mptcp96 "$s" add_addr_timeout "${mptcp_before96[$s:add_addr_timeout]:-120}" || true
done
