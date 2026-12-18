#!/bin/bash
# PROTOTYPE, lab: takes the state or the programs of a box away (proof.sh).
M=/sys/fs/bpf/hdr/m/hdr_subflows
keys() { bpftool -j map dump pinned $M | grep -oE '"key":\["0x[^]]*\]' | sed 's/"key":\[//; s/[]",]/ /g; s/0x//g'; }
n() { keys | wc -l; }
f() { for d in $(ls /sys/class/net | grep ^wlg); do for w in egress ingress; do tc filter show dev $d $w; done; done | grep -c 'hdr_'; }
case $1 in
  state)
    was=$(n)
    keys | while read -r k; do bpftool map delete pinned $M key hex $k; done
    echo "subflows known: $was, then $(n)" ;;
  programs)
    was=$(f)
    for d in $(ls /sys/class/net | grep ^wlg); do for w in egress ingress; do tc filter del dev $d $w prio 60000; done; done
    echo "programs attached: $was, then $(f)" ;;
esac
