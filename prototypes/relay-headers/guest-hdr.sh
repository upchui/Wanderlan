#!/bin/bash
# PROTOTYPE, lab: in a VM with wanderland.service. guest-hdr.sh base|hdr <queue ms>
# | off|on <queue ms> | attach | legs | cpu | stats
# (off, on: the daemon's own programs since they are built in, by its switch)
M=/sys/fs/bpf/hdr
hexip() { printf '%02x %02x %02x %02x' $(echo "$1" | tr . ' '); }
case $1 in
  base | hdr)
    mkdir -p /etc/systemd/system/wanderland.service.d
    { echo '[Service]'; [ "$2" = default ] || echo "Environment=WANDERLAN_LANE_RELAY_QUEUE_MS=$2"; [ "$1" = hdr ] && echo 'Environment=WANDERLAN_LANE_RELAY_HEADERS=1'; } >/etc/systemd/system/wanderland.service.d/hdr.conf
    for d in $(ls /sys/class/net | grep '^wlg'); do for w in egress ingress; do tc filter del dev $d $w prio 60000 2>/dev/null; done; done
    rm -rf $M; systemctl daemon-reload; systemctl restart wanderland ;;
  off | on)
    mkdir -p /etc/systemd/system/wanderland.service.d
    { echo '[Service]'; [ "$2" = default ] || echo "Environment=WANDERLAN_LANE_RELAY_QUEUE_MS=$2"; [ "$1" = on ] || echo 'Environment=WANDERLAN_LANE_RELAY_HEADERS=0'; } >/etc/systemd/system/wanderland.service.d/hdr.conf
    systemctl daemon-reload; systemctl restart wanderland ;;
  short) wanderlan status --json | jq -r '.peers[0].relay.short' ;;
  attach)
    mkdir -p $M; bpftool prog loadall /root/hdr.o $M/p pinmaps $M/m || exit 1
    own=$(ip -4 -o addr show dev wlgx | awk '{ split($4, a, "/"); print a[1] }')
    for d in $(ls /sys/class/net | grep '^wlg'); do
      peer=$(ip route show table all | awk '/dev wlgx/ && $1 ~ /^24[0-7]\./ { print $1; exit }')
      i=$(cat /sys/class/net/$d/ifindex)
      bpftool map update pinned $M/m/hdr_devs key hex $(printf '%02x %02x 00 00' $((i & 255)) $((i >> 8))) value hex $(hexip $own) $(hexip $peer) || exit 1
      tc qdisc add dev $d clsact 2>/dev/null
      tc filter replace dev $d egress prio 60000 handle 1 bpf da object-pinned $M/p/hdr_egress || exit 1
      tc filter replace dev $d ingress prio 60000 handle 1 bpf da object-pinned $M/p/hdr_ingress || exit 1
    done
    echo "attached $(for d in $(ls /sys/class/net | grep '^wlg'); do for w in ingress egress; do tc filter show dev $d $w; done; done | grep -c hdr_)" ;;
  kill) ss -KtnH '( sport >= 51824 and sport <= 51827 ) or ( dport >= 51824 and dport <= 51827 )' >/dev/null 2>&1; true ;;
  legs) ss -tnH state established '( sport >= 51824 and sport <= 51827 ) or ( dport >= 51824 and dport <= 51827 )' | wc -l ;;
  ready) wanderlan status --json | jq -r '.peers[0].relay.ready' ;;
  cpu) awk '/^cpu / { print $2 + $3 + $4 + $7 + $8 + $9, $9 }' /proc/stat ;; # busy with irq, softirq; steal
  wire) cat /sys/class/net/eth0/statistics/{tx_bytes,tx_packets,rx_bytes,rx_packets} | tr '\n' ' ' ;;
  stats) bpftool -j map dump pinned $M/m/hdr_stats | jq -r '[.[] | (.formatted.values | map(.value) | add)] | @text' ;;
esac
