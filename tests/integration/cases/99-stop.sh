# shellcheck shell=bash
# Stopping the daemon removes everything it created.
# Runs at the end of: every chain

begin "Stopping the daemon removes all interfaces it created"

for s in site1 site2 site3 site4 site5 natc1 natc2 v6s1 v6s2 v6c; do
  x "$s" "wl-daemon status" >/dev/null 2>&1 || continue
  x "$s" "wl-daemon stop"
  check "$s: no br0, no tunnels and no WireGuard device left" \
    x "$s" "! ip link show br0 2>/dev/null && [ -z \"\$(ip -o link show | grep -E ' (vx|wlg)')\" ]"
  check "$s: trunk0 still exists and is detached" \
    x "$s" "ip -j link show trunk0 | jq -e '.[0].master == null'"
  check "$s: no nftables table bridge wanderlan" \
    x "$s" "! nft list table bridge wanderlan 2>/dev/null"
  check "$s: no nftables table ip wanderlan" \
    x "$s" "! nft list table ip wanderlan 2>/dev/null"
  check "$s: no nftables table ip6 wanderlan" \
    x "$s" "! nft list table ip6 wanderlan 2>/dev/null"
  check "$s: no veth pair of the detour of the split" \
    x "$s" "! ip link show wlsum 2>/dev/null && ! ip link show wlsumb 2>/dev/null"
  check "$s: no veth pair of the timer of the bundling" \
    x "$s" "! ip link show wlrest 2>/dev/null && ! ip link show wlrestb 2>/dev/null"
  check "$s: no breakout interfaces, tables or routing rules" \
    x "$s" "[ -z \"\$(ip -o link show | grep -E ' wlb[op][0-9]')\" ] && ! nft list table inet wanderlan-breakout 2>/dev/null && ! ip rule show | grep -q 'proto 87'"
  check "$s: no box interfaces, their filter or routing rules" \
    x "$s" "[ -z \"\$(ip -o link show | grep -E ' wlhp?[0-9]')\" ] && ! nft list tables 2>/dev/null | grep -q wanderlan-box && ! ip rule show | grep -q 'proto 89'"
  check "$s: no tc filters on trunk0" \
    x "$s" "[ -z \"\$(tc filter show dev trunk0 ingress 2>/dev/null)\" ] && [ -z \"\$(tc filter show dev trunk0 egress 2>/dev/null)\" ]"
  check "$s: no filter of wanderlan on any interface (the uplinks too)" \
    x "$s" "! for d in \$(ls /sys/class/net); do tc filter show dev \$d ingress; tc filter show dev \$d egress; done 2>/dev/null | grep -qE ' wl[ -]'"
  # (No check of the pins of TCX links: without a BPF file system the sites
  # take cls_bpf. tests/systemd checks them.)
done

# (Where other runs on the machine start and remove their containers, a try
# takes seconds and sees what they load and what the kernel is still
# releasing of theirs. What is really left stays.)
wait_for 60 "no BPF program or map of this run is left in the kernel (no wl_learn)" \
  eval '[ -z "$(bpf_left)" ]' || bpf_left | sed 's/^/      left: /'
