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
and the group `wanderlan`. Its members can use `wanderlan` without root
(except `wanderlan backup` and `restore`, which hand out and take the
private key of the box):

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

## Backup and moving a box

`wanderlan backup` writes one file with what makes this box a site, for
every network it is part of: its identity (the private key), the
confirmed configuration (`network.toml`, `local.toml`), the signatures,
the open invitations and what was measured towards the peers. The file is
encrypted with a passphrase (Argon2id and XChaCha20-Poly1305; asked twice,
or the first line of `--passphrase-file`) and readable by its owner only;
keep the passphrase apart from it. Backup and restore run as root: the
daemon hands the files out over its socket in clear, the private key
included, which on disk only root reads; it refuses a member of the group
`wanderlan` who is not root. Only the command line knows the passphrase.

```
sudo wanderlan backup                 # writes wanderlan-<site>-<date>.backup here
sudo wanderlan restore wanderlan-office-2026-12-05.backup
```

`wanderlan restore` takes a backup only where its networks are not
configured: on a new box, or on this one after `wanderlan reset` (a
network the box does not have is added). Nothing of them may clash with
another network of the box: a port of the site (its peers know it, so
the restore does not change it), a trunk port, the breakout; the restore
names the conflict and the other network, and writes nothing. They come
back as after a
restart, with the same identity and configuration, and the tunnels come
up again; the output says how old the backup is. What changed in the
network after the backup comes back from the other sites: a client gets
the current network from its server, a server from the other servers.

**Moving a box** to other hardware:

1. Install the package on the new box; run `sudo wanderlan backup` on the old
   one and copy the file over.
2. Stop the old box for good (`sudo systemctl disable --now wanderland`,
   or switch it off): the two would be one site with one identity.
3. `sudo wanderlan restore <file>` on the new box. With `--trunk <interface>`
   it takes that interface as its trunk where the new box names it
   otherwise (a backup of several networks: `--trunk <network>=<interface>`
   for each that takes another one); the trunks of single tunnels with
   ports the new box does not have are dropped (those tunnels use the
   default trunk). Without it, the output names the trunk ports the box
   lacks.
4. Has the new box another address in the transport network:
   `wanderlan site address <site> <address>` on its server (for a server:
   on another server, or on the box itself).

**Total loss of the server.** Has the network another server, a backup of
the lost one restored on a new box takes the current network from it.
Was it the only server, the backup counts: its clients have newer
revisions, the restored server counts its revision on past theirs, and
they take over the state of the backup. What was changed after the backup
is lost and has to be made again. Without a backup the clients join a new
network: `wanderlan new` on the new box, then `wanderlan reset` and
`wanderlan join` with an invitation of it on every client.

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
