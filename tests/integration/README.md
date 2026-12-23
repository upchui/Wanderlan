# Integration tests

`scripts/integration.sh` builds the `testnode` image (the .deb installed with
`apt install ./wanderlan_*.deb`), loads the required kernel modules into the
host kernel and runs `run.sh`, which starts the topology from `compose.yml`
and executes the cases in `cases/` in order.

Topology:

| Container | Underlay (transport)    | Trunk network                 |
|-----------|-------------------------|-------------------------------|
| router    | .254 in every underlay  | –                             |
| site1     | 10.100.1.10             | 10.200.1.0/24                 |
| site2     | 10.100.2.10             | 10.200.2.0/24                 |
| site3     | 10.100.11.10            | 10.200.11.0/24                |
| site4     | 10.100.12.10            | 10.200.12.0/24                |
| site5     | 10.100.13.10 (MTU 1400) | 10.200.13.0/24                |
| nat       | 10.100.20.10 (its LAN: 192.168.77.254) | – (a NAT router: masquerade with random ports) |
| natc1     | 192.168.77.11, behind nat | 10.200.31.0/24              |
| natc2     | 192.168.77.12, behind nat | 10.200.32.0/24              |
| v6s1      | 2001:db8:60::10         | veth pair trunk0/trunk0p      |
| v6s2      | 2001:db8:60::20         | veth pair trunk0/trunk0p      |
| fw6       | 2001:db8:60::fe (its LAN: 2001:db8:66::fe) | – (a stateful firewall of IPv6, no NAT) |
| v6c       | 2001:db8:66::11, behind fw6 | veth pair trunk0/trunk0p  |
| c-<site>  | –                       | client on the trunk of <site> |

The underlay networks stand in for the transport network (the internet, a
VPN or a LAN); the router connects them. On every site the
trunk interface is renamed to `trunk0`. Clients add VLAN subinterfaces
(`trunk0.<vid>`) with addresses `10.<vid>.0.<n>`.

natc1 and natc2 reach the others through the NAT, nobody reaches them; they
join site1 in case 92 (clients behind NAT, plain VXLAN in `nat` mode) and
site3 in case 94 (encrypted tunnels: WireGuard through the NAT; the case
watches the NAT and the control port with tcpdump). natc1 joins site2 in
case 98 (full frames on each of four WireGuard lanes, on paths that carry
fragments, lose them and change under the traffic) and in case 91 (the
number of lanes goes up and down between 2 and 16 under checked transfers;
`PARTS91="sent there"` runs some of its parts, and its part `old` needs
binaries of older versions in `/opt/old` of the image).

The sites of the networks over IPv4 but site3 (IPv6 for its breakout)
have IPv6 off (Docker's default, `net.ipv6.conf.{all,default}.disable_ipv6
= 1`) and cannot write `/proc/sys`, as many boxes: the VXLAN tunnels
inside WireGuard run over IPv4 and need neither (case 94 checks it at
natc1). Invitations make encrypted tunnels; the cases that check the
mechanics of plain tunnels (92, 93, the tunnel modes of 85) invite with
`--plain`.

In case 57 (addresses of the box itself in VLANs) site2 is the box and
c-site1 the DHCP server and local SSH client. A second SSH client on
c-site3 in VLAN 11 reaches the box through c-site2, which routes between
VLANs 11 and 36 without NAT. Box interfaces need sysctls of their own.
The case makes `/proc/sys` of site2
writable and read-only again at its end. Case 58 goes on with what can go
wrong around them, at site2 (the default route leads into a VLAN and all
tunnels are cut; a start without a tunnel) and at site3 (an IPv6 address
from c-site1 as the router of a VLAN; VLAN 44 with a breakout and an address
of the box, for which site3 is a client of site2 meanwhile). Two containers
have 203.0.113.1 there, one by the uplink and one behind the gateway of the
VLAN, and each says who it is to whoever connects. In case 59 something is
there twice: the subnet of the uplink or the address of a peer in a VLAN,
one MAC address at two boxes; and a DHCP server refuses the address it gave.

v6s1, v6s2 and v6c form a network of their own over IPv6 (case 93): the
tunnels run over IPv6; v6c sits behind fw6, which lets in only the answers
to its flows (and what goes to the ports of its set `open`), so v6s1 reaches
it like a client behind NAT until the firewall opens the tunnel port. Their
trunks are veth pairs: the other end, `trunk0p`, stands in for the devices.

Options: `KEEP=1` keeps the containers running, `CASES="10 20"` runs only
some cases. Case 91 is opt-in. It needs case 10 first and a separate
isolated lab slot. It can take about half an hour.
Case 95 is three files, and the first is needed by the others
(site3 becomes a client there): the breakout, its check in strict mode
(`95-strict.sh`), and that check beside an address of the box in the VLAN
(`95-strict-box.sh`).

The containers have no BPF file system, so the daemons hang their BPF
programs on filters of cls_bpf, not on TCX links (the systemd test and the
kernel tests run TCX). The checks read the programs with `wl-hooks
<interface> <ingress|egress>` (in the image): their names as `wanderlan
status --json` lists them, however they hang.

## The BPF programs on other kernels

The kernel tests of the BPF programs (modules `in_kernel` in
`crates/wanderlan-core/src/sys/`: real frames through veth pairs, bridges and
tunnels) run in two ways:

* `scripts/kernel-tests.sh`: on the kernel of this machine, as root in a
  container (NET_ADMIN, BPF).
* `scripts/pi-kernels.sh`: on the kernels of Raspberry Pi OS (6.6, 6.12 and
  6.18, Pi 3/4 and Pi 5), Debian 13 and Ubuntu 24.04 (arm64). Each package
  is fetched once (Docker volume `wanderlan-pi-kernels`) and booted in QEMU
  with the test binary in an initramfs (`tests/pi/boot-kernels`), so every
  program meets the verifier and JIT of that kernel. Arguments pick kernels,
  e.g. `scripts/pi-kernels.sh 6.18:2712 6.6.47:v8 debian:13`.
