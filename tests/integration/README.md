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
| v6s1      | 2001:db8:60::10, 10.106.0.10 | veth pair trunk0/trunk0p |
| v6s2      | 2001:db8:60::20, 10.106.0.20 | veth pair trunk0/trunk0p |
| fw6       | 2001:db8:60::fe, 10.106.0.254 (its LAN: 2001:db8:66::fe, 10.166.0.254) | – (a stateful firewall of IPv6, no NAT; a router of IPv4) |
| v6c       | 2001:db8:66::11, 10.166.0.11, behind fw6 | veth pair trunk0/trunk0p |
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
mechanics of plain tunnels (92, 93-ipv6, the tunnel modes of 85) invite with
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

v6s1, v6s2 and v6c form a network of their own over IPv6 (93-ipv6): the
tunnels run over IPv6; v6c sits behind fw6, which lets in only the answers
to its flows (and what goes to the ports of its set `open`), so v6s1 reaches
it like a client behind NAT until the firewall opens the tunnel port. Their
trunks are veth pairs: the other end, `trunk0p`, stands in for the devices.
In `93-two-families` they are one network over both families: v6s1 has an
IPv4 and an IPv6 address, v6c joins it over IPv4 (fw6 masquerades it there)
and v6s2 over IPv6. In `93-invitation` v6c invites from behind fw6, which is
the internet as well.

No test asks a service on the internet. The names of the two that tell a box
its public address lead to the container itself in every container
(`extra_hosts` in `compose.yml`), where nobody answers. In `93-invitation`
they lead to `wl-stun` on fw6, which answers right, late, wrong or not at
all, as the case tells it.

Options: `KEEP=1` keeps the containers running (those of the last chain),
`CASES="10 20"` runs only some cases, `PART=1/3` only those of one part of
three. Case 91 is opt-in. It needs case 10 first and a separate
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

## Chains and parts

Cases that build on each other are a chain: they run one after the other in
the same containers. Every chain starts in fresh containers and in a shell
of its own, so it runs alone as well as after the others, and CI shares the
chains out over three machines. `parts.sh show` prints the chains and the
parts, `parts.sh show 4` what four parts would do.

A case belongs to the chain of the case before it (by the number), without
a word about it. Another place is a line of its own in the comment at the
top of the case:

| Line                              | Meaning                                    |
|-----------------------------------|--------------------------------------------|
| `# Starts from: nothing`          | a new chain, in fresh containers           |
| `# Starts from: five sites`       | a new chain; before it `run.sh` sets up site1 to site5 with their tunnels and a client in VLAN 20 each (`five_sites` in `lib.sh`) |
| `# Goes on after: 92-nat`         | in the chain of that case, which must come before it |
| `# Runs at the end of: every chain` | case 99: what is left after the daemons stop |
| `# Runs only: when CASES names it` | case 91, in no part (`scripts/test-integration-parts.sh` names it too) |

A case that needs something of an earlier one must be in its chain. A case
that needs only the five sites starts a chain, and then runs in any part:
the more chains, the more even the parts.

`parts.sh` puts the longest chain first, each into the part with the least
to do, by the times in `seconds` (a case without a line counts as two
minutes; the job `integration tests` of a CI run prints what it measured).
The longest chain sets the time of all: now case 96, about half an hour. It
is one story (its lanes, splits, restarts and counters build on each other),
so it stays in one piece; the place to cut it would be before "MTU: a restart
begins with the size", with a start of its own.

In CI the job `plan` checks that every case is in exactly one part
(`scripts/test-integration-parts.sh`), and the job `integration tests` compares
what the parts really ran (`.run/ran`) with the files in `cases/`: a case that
ran in no part or in two, or checked nothing, makes the run red.

## The BPF programs on other kernels

The kernel tests of the BPF programs (modules `in_kernel` in
`crates/wanderlan-core/src/sys/`: real frames through veth pairs, bridges and
tunnels) run in two ways:

* `scripts/kernel-tests.sh`: on the kernel of this machine, as root in a
  container (NET_ADMIN, BPF).
* `scripts/pi-kernels.sh`: on the kernels of Raspberry Pi OS (6.12 and 6.18,
  Pi 3/4 and Pi 5), Debian 13 and Ubuntu 24.04 (its newer kernel,
  `linux-generic-hwe-24.04`; arm64). Each package is fetched once (Docker
  volume `wanderlan-pi-kernels`) and booted in QEMU with the test binary in
  an initramfs (`tests/pi/boot-kernels`), so every program meets the
  verifier and JIT of that kernel. Arguments pick kernels, e.g.
  `scripts/pi-kernels.sh 6.18:2712 6.12.47:v8 debian:13`.
