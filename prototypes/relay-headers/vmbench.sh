#!/usr/bin/env bash
# PROTOTYPE, lab: today's daemon and the prototype in turn on four VMs (two
# sites, two devices). Every test moves a fixed amount of data; rate, and over
# the whole test the instructions both site VMs ran (counted by the host, in
# guest mode: neighbours on the computer hardly change them), their CPU time,
# and the bytes and packets on the wire.
# vmbench.sh <container> <rounds> <out.tsv> "<line>..." "<conns>..." ["<dir>..."] ["<mode>..."]
#   modes: base hdr (the prototype), off on (the daemon's own, by its switch)
#   line: <mbit>:<ms each way>:<loss %>[:<more ms per lane, a,b,c,d>], 0 mbit =
#   as fast as it goes; lines joined by / share a session of the daemons
# Every test waits until others take less than GATE % of a CPU (at most 3
# min), and is done again where they took more than OTHERS % meanwhile (up to
# 3 times). Needs the container hd-perf (privileged, the host's PIDs, perf).
set -uo pipefail
# TEST=feel: rates by time, the first second of a new connection, pings while
# four connections run; rows "round mode line test conns dir value" in <out>
# (vmfeel.py). QUEUE=default leaves the cap as the product has it.
C=$1 R=$2 OUT=$3 LINES=$4 CONNS=$5 DIRS=${6:-up down} MODES=${7:-base hdr} Q=${QUEUE:-10}
g() { docker exec "$C" qga "/run/vm/$1.qga" exec -t "$2" "$3" </dev/null; }
both() { g site-a "$@" & g site-b "$@" & wait; }
mode() { # (the two boxes at once; every wait ends with what it waits for)
  local w='for i in $(seq 1200); do [ "$(/root/guest-hdr.sh ready 2>/dev/null)" = true ] && [ $(/root/guest-hdr.sh legs) -ge 8 ] && break; sleep 0.1; done; /root/guest-hdr.sh ready'
  local k=$1; [ "$k" = hdr1 ] && k=hdr
  both 60 "/root/guest-hdr.sh $k $Q" >/dev/null; both 130 "$w" >/dev/null
  if [ "$k" = on ] || [ "$k" = off ]; then # the daemon's own programs: as its status says on both boxes
    local want=true; [ "$k" = on ] || want=false
    [ "$(both 130 "for i in \$(seq 1200); do [ \"\$(/root/guest-hdr.sh short)\" = $want ] && break; sleep 0.1; done; /root/guest-hdr.sh short" | grep -cx "$want")" = 2 ] || { echo "$k: not so on both boxes" >&2; exit 1; }
  fi
  # (hdr1: every segment alone through the programs, as headers below 40
  # bytes would need it: no GSO on the way out, no GRO on the way in)
  [ "$1" != hdr1 ] || both 20 'for d in $(ls /sys/class/net | grep "^wlg"); do ip link set $d gso_max_segs 1; ethtool -K $d gro off; done' >/dev/null
  if [ "$k" = hdr ]; then
    [ "$(both 30 '/root/guest-hdr.sh attach' | grep -c 'attached 8')" = 2 ] || { echo "attach failed" >&2; exit 1; }
    both 20 "/root/guest-hdr.sh kill"; both 130 "sleep 1; $w" >/dev/null
  fi
}
line() {
  IFS=: read -r mbit ms loss _ <<<"$1"
  for d in tA0 tB0; do
    docker exec "$C" sh -c "tc qdisc del dev $d root 2>/dev/null; true"
    [ "$mbit$ms$loss" = 000 ] && continue
    docker exec "$C" tc qdisc add dev $d root netem delay "${ms}ms" $([ "$loss" = 0 ] || echo loss "$loss%") $([ "$mbit" = 0 ] || echo rate "${mbit}mbit") limit "$([ "$mbit" = 0 ] && echo 100000 || echo $((mbit * 20)))"
  done
}
lanes() { # the same line with more delay on some lanes (by their UDP ports)
  IFS=: read -r mbit ms loss more <<<"$1"; [ -n "${more:-}" ] || return 0
  local ports side i d; IFS=, read -ra more <<<"$more"
  ports=$(g site-a 20 "wanderlan status --json" | jq -r '.peers[0].wireguard.lanes | if .role == "client" then "sport" else "dport" end, (.lanes[] | if .wire_port then .wire_port else (.port // (.endpoint | split(":")[1])) end)' | tr '\n' ' ')
  read -ra ports <<<"$ports"; [ ${#ports[@]} = 4 ] || { echo "ports: ${ports[*]}" >&2; exit 1; }
  for d in tA0 tB0; do # (tB0: what site-a sent; tA0: what site-b sent)
    side=${ports[0]}; [ $d = tA0 ] && { [ $side = sport ] && side=dport || side=sport; }
    docker exec "$C" sh -c "tc qdisc del dev $d root; tc qdisc add dev $d root handle 1: htb default 10 && tc class add dev $d parent 1: classid 1:1 htb rate ${mbit}mbit burst 32k cburst 32k" || exit 1
    for i in 0 1 2 3; do
      docker exec "$C" sh -c "tc class add dev $d parent 1:1 classid 1:1$i htb rate $((mbit / 10))mbit ceil ${mbit}mbit burst 32k cburst 32k quantum 3000 && tc qdisc add dev $d parent 1:1$i handle 1$i: netem delay $((ms + more[i]))ms $([ "$loss" = 0 ] || echo loss "$loss%") limit 20000" || exit 1
      [ $i = 0 ] || docker exec "$C" tc filter add dev $d parent 1: protocol ip prio 1 u32 match ip protocol 17 0xff match ip $side "${ports[i]}" 0xffff flowid 1:1$i || exit 1
    done
  done
}
CG=/sys/fs/cgroup$(cut -d: -f3 "/proc/$(docker inspect -f '{{.State.Pid}}' "$C")/cgroup")
host() { awk '/^cpu / { print $2 + $3 + $4 + $7 + $8 }' /proc/stat; awk '/usage_usec/ { print int($2 / 10000) }' "$CG/cpu.stat"; }
gate() { # until the others leave the CPUs alone for two seconds (at most GATES times 2 s)
  local a b i; for i in $(seq ${GATES:-90}); do a=($(host)); sleep 2; b=($(host)); [ $((b[0] - a[0] - b[1] + a[1])) -le $((2 * ${GATE:-600})) ] && return; done; }
# (The old server has to be gone before the new one can have its port.)
g dev-b 30 "pkill iperf3; while pgrep iperf3 >/dev/null; do sleep 0.1; done; iperf3 -s -D; for i in \$(seq 50); do ss -tlnH | grep -q :5201 && exit 0; sleep 0.1; done; exit 1" ||
  { echo "no iperf3 server on dev-b" >&2; exit 1; }
[ "${TEST:-}" != feel ] || [ -f "$OUT" ] || printf 'round\tmode\tline\ttest\tconns\tdir\tvalue\n' >"$OUT"
[ -f "$OUT" ] || printf 'round\tmode\tline\tconns\tdir\tMbit\tretrans\tbytes\tinsA\tinsB\tcpuA\tcpuB\twireA_tx\twireA_rx\tpktsA_tx\tpktsA_rx\tothers\n' >"$OUT"
id=$(docker inspect -f '{{.Id}}' "$C")
pid() { for p in $(pgrep -f "qemu-system-x86_64 -name $1,"); do grep -q "$id" /proc/$p/cgroup && echo $p; done; }
PA=$(pid site-a) PB=$(pid site-b)
QUIET='for i in $(seq 80); do a=$(/root/guest-hdr.sh cpu | cut -d" " -f1); sleep 1; b=$(/root/guest-hdr.sh cpu | cut -d" " -f1); [ $((b - a)) -le 4 ] && break; done; echo $i'
SNAP='/root/guest-hdr.sh cpu; /root/guest-hdr.sh wire'
P() { docker exec hd-perf "$@"; }
one() { # one <round> <mode> <line> <conns> <dir>
  local try T H h t0 others n=3G; [ "${3%%:*}" = 0 ] || n=$((${3%%:*} * 625000))
  for try in 1 2 3; do
    gate
    T=$(mktemp -d); P rm -f /tmp/stop
    g site-a 20 "$SNAP" >"$T/a0" & g site-b 20 "$SNAP" >"$T/b0" & wait
    for v in A B; do
      [ $v = A ] && p=$PA || p=$PB
      P perf stat -x, -e instructions:G -p "$p" -- sh -c 'while [ ! -e /tmp/stop ]; do sleep 0.02; done' 2>"$T/i$v" &
    done
    H=($(host)); t0=$(date +%s%N)
    g dev-a 120 "iperf3 -c 10.20.0.2 -P $4 -n $n -J $([ "$5" = down ] && echo -R)" >"$T/j"
    h=($(host)); others=$(((h[0] - H[0] - h[1] + H[1]) * 1000000 / (($(date +%s%N) - t0) / 1000)))
    P touch /tmp/stop; wait
    g site-a 20 "$SNAP" >"$T/a1" & g site-b 20 "$SNAP" >"$T/b1" & wait
    [ "$others" -le "${OTHERS:-400}" ] && break
    [ $try = 3 ] || { echo "again: others took $others % of a CPU" >&2; rm -rf "$T"; }
  done
  python3 - "$T" "$others" "$@" >>"$OUT" <<'PY'
import json, sys
t, others, *what = sys.argv[1:]
rd = lambda x: list(map(int, open(f"{t}/{x}").read().split()))
A, B = ([y - x for x, y in zip(rd(v + "0"), rd(v + "1"))] for v in "ab")
ins = lambda v: sum(int(l.split(",")[0]) for l in open(f"{t}/i{v}") if "instructions" in l and l[0].isdigit())
e = json.load(open(f"{t}/j"))["end"]
print(*what, f"{e['sum_received']['bits_per_second'] / 1e6:.1f}", e["sum_sent"].get("retransmits", 0), e["sum_received"]["bytes"],
      ins("A"), ins("B"), A[0], B[0], A[2], A[4], A[3], A[5], others, sep="\t")
PY
  rm -rf "$T"
}
J() { g dev-a 60 "iperf3 -c 10.20.0.2 -J $*"; }
row() { printf '%s\t' "$@" | sed 's/\t$/\n/' >>"$OUT"; }
need() { [[ $1 =~ ^[0-9.e+-]+$ ]] || { echo "no value (\"$1\"): stopped" >&2; exit 1; }; }
feel() { # feel <round> <mode> <line>
  local c d i v
  for c in $CONNS; do for d in $DIRS; do
    gate
    v=$(J -P "$c" -t "${SECS:-10}" -O 2 "$([ "$d" = down ] && echo -R)" | jq -r '.end.sum_received.bits_per_second / 1e6')
    need "$v"; row "$@" rate "$c" "$d" "$v"
  done; done
  [ "${RATES_ONLY:-0}" != 1 ] || return 0
  for i in 1 2 3 4; do # (what came in the first ten tenths of a download)
    v=$(J -R -t 3 -i 0.1 | jq -r '[.intervals[].sum | select(.end <= 1.05) | .bytes] | add / 1e6')
    need "$v"; row "$@" first 1 down "$v"
  done
  for d in $DIRS idle; do
    [ "$d" = idle ] || J -P 4 -t 12 "$([ "$d" = down ] && echo -R)" >/dev/null &
    v=$(g dev-a 30 "sleep 3; ping -i 0.05 -c 160 10.20.0.2 | sed -n 's/.*time=\([0-9.]*\).*/\1/p'" |
      sort -n | awk '{ a[NR] = $1 } END { print a[int(NR * .5) + 1], a[int(NR * .95)] }')
    wait
    need "${v% *}"; row "$@" ping50 4 "$d" "${v% *}"; row "$@" ping95 4 "$d" "${v#* }"
  done
}
for r in $(seq "$R"); do
  # (the other one first in every second round)
  m="$MODES"; [ $((r % 2)) = 1 ] || m=$(tac -s' ' <<<"$MODES " | tr -s ' \n' ' ')
  for group in $LINES; do for mo in $m; do
    # A session: the daemons anew on that line, quiet (under 4 % of a CPU for
    # a second), then a transfer each way that is not counted, for what they
    # learn of the line.
    ls=(${group//\// }); line "${ls[0]}"; mode "$mo"; both 90 "$QUIET" >/dev/null
    for d in "" -R; do g dev-a 25 "iperf3 -c 10.20.0.2 -P 2 -t ${WARM:-8} $d" >/dev/null; done
    for l in "${ls[@]}"; do
      [ "$l" = "${ls[0]}" ] || { line "$l"; lanes "$l"; g dev-a 25 "iperf3 -c 10.20.0.2 -P 2 -t 3; iperf3 -c 10.20.0.2 -P 2 -t 3 -R" >/dev/null; }
      [ "${TEST:-}" != feel ] || { feel "$r" "$mo" "$l"; continue; }
      for c in $CONNS; do for d in $DIRS; do one "$r" "$mo" "$l" "$c" "$d"; done; done
    done
  done; done
done
