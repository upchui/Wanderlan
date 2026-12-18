#!/usr/bin/env bash
# PROTOTYPE, lab: one functional pass of a mode: checked transfers both ways
# and what the router saw of sizes. func.sh base|hdr
cd "$(dirname "$0")"
m=$1
set -o pipefail
./lab.sh mode "$m" 2>&1 | tail -3 || { echo "mode $m failed"; exit 1; }
./lab.sh x t-c2 "pkill xfer; (/hdr/xfer -s 5300 >/tmp/xfer.log 2>&1 &) ; sleep 0.3"
d=$(./lab.sh dev 2)
./lab.sh x router "rm -f /tmp/cap.pcap; (timeout 100 tcpdump -Z root -ni $d -s 60 -w /tmp/cap.pcap -c 200000 udp >/dev/null 2>&1 &) ; sleep 0.5"
for a in "100000000 0 1 1" "0 100000000 1 1" "40000000 40000000 4 2" "1 1 8 5" "3000 200000 8 5"; do
  ./lab.sh x t-c1 "timeout 120 /hdr/xfer -c 10.20.0.2 5300 $a"
done
./lab.sh x t-c2 "cat /tmp/xfer.log"
./lab.sh x router "pkill tcpdump; sleep 0.5; tcpdump -nr /tmp/cap.pcap 2>/dev/null | awk '{ n[\$NF]++ } END { for (l in n) print n[l], \"UDP payload\", l, \"= IP\", l + 28 }' | sort -rn | head -8"
./lab.sh stats
./lab.sh caps | jq -c '{ready, splits_total, splits_failed, to_peer_bytes, from_peer_bytes, active}' 
