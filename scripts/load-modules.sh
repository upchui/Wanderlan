#!/usr/bin/env bash
# Loads the kernel modules the integration tests need into the host kernel.
# On GitHub runners this uses sudo; elsewhere a privileged helper container
# with the host's module tree mounted, so nothing has to be installed locally.
set -euo pipefail
cd "$(dirname "$0")/.."
MODULES=(bridge 8021q vxlan sch_ingress cls_bpf nf_tables veth wireguard)
# For the NAT router and the local breakout of the integration tests (and
# nft_meta_bridge for that of 1.1.x, which the systemd test updates from);
# built in on some kernels.
NAT_MODULES=(nf_conntrack nf_nat nft_masq nft_chain_nat nft_nat nft_ct nft_meta_bridge)
# For the shaper of the tunnels (setting shape); the case skips it without.
NAT_MODULES+=(sch_cake)
# For the fast path of the local breakout (a flowtable), and `conntrack -L`
# that shows its connections; the case skips its checks without.
NAT_MODULES+=(nf_flow_table nf_flow_table_inet nft_flow_offload nf_conntrack_netlink)
# For the lane relay (case 96): the join guard's TCP reset
# (it drops without), and ss's view of the MPTCP connections and their
# subflows.
NAT_MODULES+=(nft_reject nft_reject_ipv4 inet_diag tcp_diag udp_diag mptcp_diag)
# For the breakout check (case 95): its table reports new connections by
# NFLOG and cuts refused ones with a reset (inet), the gateway rejects
# as a firewall (ipv4).
NAT_MODULES+=(nft_log nfnetlink_log nft_reject_inet nf_reject_ipv6)
# For its strict mode: the queue in which new connections wait, and the
# limits per device.
NAT_MODULES+=(nft_queue nfnetlink_queue nft_limit)

modprobe_host() { # modprobe_host <modprobe arguments...>
  if [ "${GITHUB_ACTIONS:-}" = true ]; then
    sudo modprobe "$@"
    return
  fi
  local modules_dir
  modules_dir=$(readlink -f /lib/modules)
  docker build -q -f docker/Dockerfile --target modloader -t wanderlan-modloader . >/dev/null
  docker run --rm --privileged -v "$modules_dir:/lib/modules:ro" \
    --entrypoint modprobe wanderlan-modloader "$@"
}

# What is loaded already (or built in) needs no modprobe: after an update
# of the kernel package without a reboot, the module tree of the running
# kernel is gone and modprobe fails even for a loaded module.
missing() { # missing <module...>: those not in /sys/module
  local m
  for m in "$@"; do
    [ -d "/sys/module/$m" ] || echo "$m"
  done
}
mapfile -t needed < <(missing "${MODULES[@]}")
if [ "${#needed[@]}" -gt 0 ]; then
  modprobe_host -a "${needed[@]}"
fi
echo "loaded: ${MODULES[*]}"
for module in $(missing "${NAT_MODULES[@]}"); do
  modprobe_host "$module" 2>/dev/null || true
done
