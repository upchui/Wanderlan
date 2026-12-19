#!/usr/bin/env bash
# PROTOTYPE, lab: does a mode reset connections after its start? Each cycle
# the daemons anew as in vmbench.sh, then short transfers; what failed, with
# the daemons' log of that moment. resets.sh <container> <cycles>
# [<line>...] [T=<transfers on each line>]; the line changes under the legs, as
# in vmbench.sh
C=$1 N=$2; shift 2; L=("${@:-100:10:0}")
eval "$(sed -n '/^g() /p; /^both() /p; /^mode() {/,/^}/p; /^line() {/,/^}/p; /^QUIET=/p' vmbench.sh)"
Q=default
g dev-b 30 "pkill iperf3; while pgrep iperf3 >/dev/null; do sleep 0.1; done; iperf3 -s -D; for i in \$(seq 50); do ss -tlnH | grep -q :5201 && exit 0; sleep 0.1; done; exit 1" || exit 1
for c in $(seq "$N"); do for m in base hdr; do
  line "${L[0]}"; mode $m; both 90 "$QUIET" >/dev/null
  for l in "${L[@]}"; do line "$l"; bad=0
  for i in $(seq "${T:-8}"); do
    o=$(g dev-a 25 "iperf3 -c 10.20.0.2 -P 2 -t 1 $([ $((i % 2)) = 0 ] && echo -R) 2>&1") && continue
    bad=$((bad + 1)); echo "  cycle $c $m $l transfer $i: $(grep -i error <<<"$o" | head -1 | cut -c1-120)"
    for v in site-a site-b; do g $v 20 "wanderlan status | grep -oE '[0-9]+ splits now.*failed\)?|[0-9]+ warm legs[^;]*' | head -2 | tr '\n' ' '; echo; journalctl -u wanderland --since '-12 s' --no-pager -o cat | grep -iE 'relay|split|leg' | tail -4 | cut -c1-200" | sed "s/^/    $v: /"; done
  done
  echo "cycle $c $m $l: $bad of ${T:-8} failed"; done
done; done
