[← README](../README.md) · [Documentation](README.md)

# Installation

What every site needs (the system, a trunk, the transport network and
its ports) is listed under [Requirements](../README.md#requirements) in
the README, and the commands that add the APT repository and install the
package under [Installation](../README.md#installation). This page has the
details.

## Kernel modules and BPF

The kernel modules `bridge`, `vxlan`, `veth`, `sch_ingress`, `cls_bpf` and
`nf_tables`, and BPF (standard kernels, Raspberry Pi and vendor kernels
have them; the service loads them when it starts); for a local breakout
also the NAT modules of nftables, and for the setting `shape` the module
`sch_cake`, which the kernel loads by itself. The
MSS clamping, the VLAN mappings, the split horizon of a site that passes
VLANs on between servers, the broadcast DHCP replies, the splitting of
packets where fragments are lost, the clients behind NAT and which frames
go to the router of a local breakout are small BPF programs (see [MTU and
MSS](how-it-works.md#mtu-and-mss), [VLAN mappings](concepts.md#vlan-mappings), [Loops](how-it-works.md#loops),
[Clients behind NAT](concepts.md#clients-behind-nat) and [Local
breakout](local-breakout.md)): without BPF no MSS clamping, no mappings, no
passing VLANs on between servers, no clients behind NAT, no local
breakout, and packets are fragmented outside only. Where the kernel has
TCX (6.6 and later) and a BPF file system is mounted at `/sys/fs/bpf`
(systemd mounts one), the programs hang on TCX links, else on filters of
`cls_bpf` on a `clsact` qdisc (`sch_ingress`). nftables serves
skipping connection tracking and the local breakout (its marks and NAT; a
network of servers runs without it); nftables for bridges is not needed
(Raspberry Pi kernels, which lack parts of it, get the same breakout as
all others). `wanderlan kernel` checks a box (also before it is set up,
e.g. a small board with the kernel of its vendor) and says what it lacks.

**Raspberry Pi OS 11** (bullseye) is not supported: its kernels (5.15,
6.1) are built without the VLAN filtering of the bridge
(`CONFIG_BRIDGE_VLAN_FILTERING`), which wanderlan needs. `wanderlan
kernel` says so where it can read the kernel configuration
(`/boot/config-<release>` or `/proc/config.gz`): it lists "Bridge and
tunnels" as `MISSING` and ends with "wanderlan cannot run on this
kernel". Raspberry Pi OS 12 (bookworm) and later work; the programs are
checked on the kernels 6.6, 6.12 and 6.18 of their archive ([MTU and
MSS](how-it-works.md#mtu-and-mss)). Those checks keep the
kernels of Pi OS 11 (`scripts/pi-kernels.sh`), because other boards run
such kernels.

![Output of wanderlan kernel: each kernel module and which function of wanderlan works on this kernel](screenshots/cli-kernel.svg)

*`wanderlan kernel`: what this kernel has for wanderlan, and what it lacks.*

## Versions and updates

Every commit on `main` that passes all tests is published with a version of
its own: 1.1.0, 1.1.1, 1.1.2 and so on; the package is named exactly like
the version, and `wanderlan --version` also names the commit
(`wanderlan 1.1.2 (c463aa1)`), so
`sudo apt upgrade` always brings the newest one. The last 20 versions and
every tagged release stay in the repository: `apt-cache madison wanderlan`
lists them, `sudo apt install wanderlan=<version>` goes back. Update all
sites to the same version. Older builds kept the shared configuration under another file
name; the first start of a new build moves it to `network.toml`.

## What the package installs

The package installs the daemon `wanderland` (systemd service, enabled and
started), the terminal UI and command line `wanderlan`, the directory
`/etc/wanderlan/` (the daemon writes empty configuration files there at its
first start), examples in `/usr/share/doc/wanderlan/examples/`, the
manual (`man wanderlan`: every command and option, every key of the
configuration files, the daemon and its files in one page; `man wanderland`
shows the same), the completions of the commands for bash, zsh and fish,
two drop-ins that keep the network managers off wanderlan's interfaces
(`/usr/lib/NetworkManager/conf.d/90-wanderlan.conf`,
`/usr/lib/systemd/network/10-wanderlan.network`, see
[NetworkManager, systemd-networkd and dhcpcd](#networkmanager-systemd-networkd-and-dhcpcd))
and the group `wanderlan`. Its members can use `wanderlan` without root:

```
sudo usermod -aG wanderlan $USER    # then log in again
```

The group reads the directories the daemon makes, but does not write them
(0750, also those an older version made with the write permission of the
group), nor the files of its state in `/var/lib/wanderlan` (0640), and the
daemon follows no symbolic link when it reads its files: a member of the
group does not get it to copy a file of root's. A symbolic link where a
directory of a network belongs leaves that network out; `wanderlan status`
names it.

## Stopping, updating and removing

The system stays clean: when the service stops, for whatever reason (a
stop, an update, a crash), everything wanderlan set up is removed, and a
start builds it anew; an update restarts the service. An update or a
downgrade also removes what a daemon that no longer runs left behind (with
the version installed so far, which knows all of it: a version before
1.1.31 does not know the TCX links). `sudo apt remove
wanderlan` removes everything as well and keeps the configuration for a
later installation; `sudo apt purge wanderlan` removes that too.

## NetworkManager, systemd-networkd and dhcpcd

NetworkManager and systemd-networkd leave the interfaces wanderlan makes
alone: the drop-ins mark the bridges of further trunks (`wl-*`), the
tunnels and both ends of the breakouts (`wlbo*`, `wlbp*`) unmanaged, from
the next start of the manager on (no reload at installation).
NetworkManager's patterns cannot tell the tunnels named after identities
from other names of 15 characters, so its drop-in names only `vx-*` of
them; it leaves the others alone anyway, as ports of a bridge it did not
make. Neither drop-in names `br0`: an own `br0` of the admin, made by
NetworkManager or networkd, keeps its configuration (and the box its
management access); both leave a `br0` that wanderlan made alone anyway.
A file of the same name in `/etc/NetworkManager/conf.d` or
`/etc/systemd/network` replaces a drop-in.
dhcpcd (Raspberry Pi OS 11) has no such directory, and the package does not
edit `/etc/dhcpcd.conf`: where dhcpcd runs for all interfaces, `wanderlan
kernel`, the log and the status name the `denyinterfaces` line to add there
(without `br0`, where the box's own address may be).
