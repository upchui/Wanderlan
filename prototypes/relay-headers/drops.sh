#!/usr/bin/env bash
# PROTOTYPE, lab: why the kernel dropped IPv4 packets in the last <secs> (the whole host).
docker run --rm --privileged --pid=host -v /sys/kernel/tracing:/sys/kernel/tracing wanderlan-bench-tools sh -c 'cd /sys/kernel/tracing; mkdir -p instances/hdr; cd instances/hdr; echo "protocol==2048" > events/skb/kfree_skb/filter; echo 1 > events/skb/kfree_skb/enable; sleep '"${1:-1}"'; echo 0 > events/skb/kfree_skb/enable; grep -oE "location=[^ ]+ reason: [A-Z_0-9]+" trace | sort | uniq -c | sort -rn | head; cd ..; rmdir hdr'
