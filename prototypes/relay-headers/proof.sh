#!/usr/bin/env bash
# PROTOTYPE, lab: checked transfers where it is hard: losses, lanes of other
# round trips, packets out of order and twice, a program or its state gone in
# the middle, a restart of one box, more than 4 GB on a subflow, IPv6.
# proof.sh [case...]     (the lab up and in `mode hdr`)
cd "$(dirname "$0")"
L=./lab.sh fails=0
srv() { $L x t-c2 "pkill xfer; (/hdr/xfer -s 5300 >/tmp/xfer.log 2>&1 &); sleep 0.3"; }
go() { $L x t-c1 "timeout ${T:-240} /hdr/xfer -c ${A:-10.20.0.2} 5300 $*"; }
# res <case> <may be cut: 0|1> <exit> <output>
res() {
  local bad=0 s; s=$($L x t-c2 "grep -cE 'CORRUPT|SHORT' /tmp/xfer.log")
  case $3 in 0) ;; 3) [ "$2" = 1 ] || bad=1 ;; *) bad=1 ;; esac
  [ "${s:-0}" = 0 ] || bad=1
  [ $bad = 0 ] || fails=$((fails + 1))
  [ $bad = 0 ] || { echo "   exit $3; client:"; echo "$o" | tail -6; echo "   server:"; $L x t-c2 "tail -6 /tmp/xfer.log"; }
  echo "$([ $bad = 0 ] && echo ok || echo FAIL) | $1 | $4 | wrong at the server: ${s:-?}"
  srv
}
t() { local n=$1 cut=$2 o r; shift 2; o=$(go "$*" 2>&1); r=$?; res "$n" "$cut" $r "$(tail -1 <<<"$o")"; }
during() { # during <case> <seconds> <command>: the command in the middle of a transfer
  local n=$1 s=$2 c=$3 o r; (sleep "$s"; echo "   in the middle, $(date +%T): $(eval "$c" 2>&1 | tail -2 | tr '\n' ' ')") &
  o=$(go "${W:-150000000 150000000 4 1}" 2>&1); r=$?; echo "   the transfer ended $(date +%T)"; wait; res "$n" 1 $r "$(tail -1 <<<"$o")"; }
raw() { # raw <netem...>: this on both ways of the router
  for s in 1 2; do d=$($L dev $s); $L x t-router "tc qdisc del dev $d root 2>/dev/null; tc qdisc add dev $d root netem $*"; done; }
say() { echo "   $($L stats | tr '\n' ' ' | grep -oE '(site.:|out_full=[0-9]+|out_big=[0-9]+|in_noentry=[0-9]+|in_fail=[0-9]+|in_stale=[0-9]+|in_spoof=[0-9]+|out_segs=[0-9]+)' | tr '\n' ' ')"; }
srv
for c in ${*:-loss rtt order small state restart big v6}; do
  case $c in
    loss) for p in 1 5; do $L line 300 10 $p; t "300 Mbit/s, 20 ms, $p % loss, 4 connections both ways" 0 "100000000 100000000 4 1"; done ;;
    heavy) $L line 300 10 ${P:-10}; t "300 Mbit/s, 20 ms, ${P:-10} % loss, 4 connections both ways" 0 "30000000 30000000 4 1" ;;
    rtt) $L line 300 5 0 "0 10 25 50"; t "lanes of 10, 30, 60, 110 ms" 0 "100000000 100000000 4 1"
      $L line 300 5 1 "0 10 25 50"; t "the same with 1 % loss" 0 "60000000 60000000 4 1" ;;
    order) raw "delay 10ms 3ms reorder 20% 50% duplicate 2% loss 1% limit 100000"; t "out of order, twice, lost" 0 "50000000 50000000 4 1" ;;
    small) $L line 300 10 1; t "1000 short connections, 1 % loss" 0 "3000 60000 20 50"; t "1 byte each way, 1 % loss" 0 "1 1 20 20" ;;
    state) $L line 300 10 0
      during "one box's state gone in the middle" 2 "$L x t-site2 '/hdr/gone.sh state'"
      say
      during "the programs of one box gone in the middle" 2 "$L x t-site2 '/hdr/gone.sh programs'"
      say; $L mode hdr 2>&1 | tail -1 ;;
    restart) $L line 300 10 0; during "one box's daemon restarts in the middle" 2 "$L xp site2 'WANDERLAN_LANE_RELAY_HEADERS=1 WANDERLAN_LANE_RELAY_QUEUE_MS=10 RUST_LOG=info wl-daemon restart'"
      $L mode hdr 2>&1 | tail -1; $L line 300 10 0; t "and after it" 0 "50000000 50000000 4 1" ;;
    big) $L line - 0 0; T=600 t "25 GB on one connection (over 4 GB a subflow)" 0 "25000000000 0 1 1" ;;
    v6) $L line 300 10 1
      for n in 1 2; do $L x c-site$n "sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv6.conf.trunk0/20.disable_ipv6=0; ip -6 addr replace fd20::$n/64 dev trunk0.20 nodad"; done
      A=fd20::2 t "IPv6 devices, 1 % loss" 0 "50000000 50000000 4 1" ;;
  esac
  say
done
$L line - 0 0
echo "PROOF: $fails failed"
