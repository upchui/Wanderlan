[← README](../README.md) · [Documentation](README.md)

# Installation

What every site needs (the system and its kernel, a trunk, the transport
network and its ports) is listed under [Requirements](../README.md#requirements) in
the README, and the commands that add the APT repository and install the
package under [Installation](../README.md#installation). This page has the
details.

The repository is signed with the key
`F6C4 00CF 318B FD47 E3A6  B8A7 7BC2 D7AE 6699 82D4`; the commands of the
README install it only after checking that fingerprint. A box set up with
the commands of an earlier README (`gpg --dearmor` without a check) is fine
where `gpg --show-keys /usr/share/keyrings/wanderlan.gpg` shows exactly
that key; otherwise run the first command of the README again.

## Older kernels

wanderlan needs **Linux 6.12 or later**; what counts is the kernel that runs
(`uname -r`), not the distribution. Supported are Debian 13, Proxmox VE 9,
Raspberry Pi OS with its kernels 6.12 and 6.18, and Ubuntu 24.04 with its
newer kernel (`linux-generic-hwe-24.04`). Another system with such a kernel
is not refused (Debian 12 with a kernel of its backports or Proxmox VE 8
with `proxmox-kernel-6.14`, say), but it is neither supported nor tested.

**The last versions for older kernels** stay in the APT repository for good,
but get no changes any more:

| Kernel that runs | Last version | Where it is found |
|---|---|---|
| 6.6 to 6.11 | 1.5.3 | Ubuntu 24.04 and Proxmox VE 8 with their own 6.8, Raspberry Pi OS with 6.6 |
| before 6.6 | 1.3.31 | Debian 12 with its own 6.1, Raspberry Pi OS with 6.1 or 5.15 |

**An update on such a box is refused before anything is stopped.** `sudo apt
upgrade` (and unattended upgrades) ends with an error of wanderlan, the
version there stays, and its daemon and its tunnels go on without a break:

```
wanderlan 1.5.4 needs Linux 6.12 or later, and this box runs 6.8.0-163-generic.
It was not updated: wanderlan 1.5.3 stays, its daemon and its tunnels go on.

  First finish what else this update brought, if anything (a new kernel, say):
    sudo apt --fix-broken install

  For new versions: install a newer kernel, reboot the box and run
  `sudo apt upgrade` again.

  To stay on this kernel: wanderlan 1.5.3 is the last version for it.
    sudo apt-mark hold wanderlan       (updates leave it alone from then on)
```

APT stops after an error: other packages of the same run are unpacked then,
but not set up, and a new kernel among them has no initramfs yet. `sudo apt
--fix-broken install` sets them up and leaves wanderlan as it is; do that
before a reboot. (`unattended-upgrades` installs the packages one by one, so
there nothing is left half done.)

Then choose one of the two:

* **A newer kernel.** Install it as below, reboot, then run `sudo apt
  upgrade` again. Where a newer kernel is installed already and only the
  reboot is missing, the message says so and names it.

  | System | Newer kernel |
  |---|---|
  | Ubuntu 24.04 | `sudo apt install linux-generic-hwe-24.04`, for amd64 and arm64. On a Raspberry Pi Ubuntu 24.04 has only its 6.8 (`linux-raspi`): there an upgrade to Ubuntu 26.04, or stay on 1.5.3. |
  | Raspberry Pi OS 12 | `sudo apt full-upgrade` |
  | Debian 12 | the package `linux-image-amd64` (or `-arm64`) of `bookworm-backports`, or an upgrade to Debian 13 |
  | Proxmox VE 8 | `sudo apt install proxmox-kernel-6.14`, or an upgrade to Proxmox VE 9 |

* **Stay on the last version for this kernel**, the one the message names.

  ```sh
  sudo apt install wanderlan=1.5.3      # with an older version on the box; before Linux 6.6: 1.3.31
  sudo apt-mark hold wanderlan          # updates leave it alone from then on
  ```

  Without the hold every `apt upgrade` tries the new version again and ends
  with that error, before the other packages are set up. `sudo apt-mark
  unhold wanderlan` lets updates in again.

A box that updated and then boots an old kernel (a fallback entry of the
boot loader, a downgraded kernel) runs no tunnels: the daemon does not start
there, `systemctl status wanderland`, `wanderlan status` and `wanderlan
kernel` say why and what to do. The next start on a newer kernel is as
before; nothing of the configuration changes.

In a chroot or a container without an init, where images of boxes are
built, the package installs on any kernel: the one that runs there is that
of the machine that builds.

## Kernel modules and BPF

The kernel modules `bridge`, `vxlan`, `veth`, `sch_ingress`, `cls_bpf` and
`nf_tables`, and BPF (standard kernels, Raspberry Pi and vendor kernels
have them; the service loads them when it starts); for encrypted tunnels
`wireguard` (part of the kernel since 5.6); for a local breakout
also the NAT modules of nftables (for its check in [strict
mode](local-breakout.md#strict-mode) `nft_queue` and `nfnetlink_queue`), for
the setting `shape` the module
`sch_cake`, and for the TCP of the box itself `tcp_bbr` (setting
`tcp_congestion`; without it the box keeps its own), which the kernel loads
by itself. The service also loads `sch_fq`, for the pacing of the tunnels
(without it the pacer of a tunnel sets its windows only). The [lane
relay](how-it-works.md#the-lane-relay), which carries one TCP connection
of a device over all WireGuard lanes of an encrypted tunnel, runs on
x86_64 and aarch64 (a Raspberry Pi with the 64-bit Raspberry Pi OS, too)
with MPTCP on (`net.mptcp.enabled = 1`, the kernel's path manager); the service loads `nft_reject_ipv4`,
`inet_diag`, `tcp_diag` and `mptcp_diag` for it (it runs without them,
with less in the status; without `inet_diag` and `tcp_diag`, or without
`CONFIG_INET_DIAG_DESTROY`, which the kernels of Raspberry Pi OS do not
set, a lane takes up to a minute for its subflows after a restart of the
daemon). Elsewhere (a vendor kernel without MPTCP, say) the box runs everything else as before, its TCP through
the tunnels unsplit, and says why at every encrypted tunnel. The
MSS clamping, the VLAN mappings, the split horizon of a site that passes
VLANs on between servers, the broadcast DHCP replies, the splitting of
packets where fragments are lost, the clients behind NAT and which frames
go to the router of a local breakout are small BPF programs (see [MTU and
MSS](how-it-works.md#mtu-and-mss), [VLAN mappings](concepts.md#vlan-mappings), [Loops](how-it-works.md#loops),
[Clients behind NAT](concepts.md#clients-behind-nat) and [Local
breakout](local-breakout.md)): without BPF no MSS clamping, no mappings, no
passing VLANs on between servers, no clients behind NAT, no local
breakout, and packets are fragmented outside only. Where a BPF file system
is mounted at `/sys/fs/bpf` (systemd mounts one), the programs hang on TCX
links, else on filters of `cls_bpf` on a `clsact` qdisc (`sch_ingress`). nftables serves
skipping connection tracking and the local breakout (its marks and NAT; a
network of servers runs without it); nftables for bridges is not needed
(Raspberry Pi kernels, which lack parts of it, get the same breakout as
all others). `wanderlan kernel` checks a box (also before it is set up,
e.g. a small board with the kernel of its vendor) and says what it lacks.

**No IPv6 needed for encrypted tunnels.** The VXLAN tunnels inside
WireGuard run over IPv4 between inner addresses (240.0.0.0/5), also in a
network over IPv6: a box with IPv6 off (`ipv6.disable=1` on the kernel
command line, or `net.ipv6.conf.all.disable_ipv6 = 1` with a read-only
/proc/sys in a container) runs them as any other, and the daemon writes
no sysctl for them.

![Output of wanderlan kernel: each kernel module and which function of wanderlan works on this kernel](screenshots/cli-kernel.svg)

*`wanderlan kernel`: what this kernel has for wanderlan, and what it lacks.*

## Firewall and port forwarding

Every site uses its control port, its tunnel port (the control port + 1
unless it has one of its own) and the two ports after the tunnel port
(the defaults below, see [Encryption](concepts.md#encryption)):

| Port | Protocol | For | Open where |
|------|----------|-----|------------|
| 51821 (control port) | UDP and TCP | probes, sync, joining; always encrypted | at every server, and at the inviting site of a join |
| 51822 (tunnel port) | UDP | plain tunnels (VXLAN) | at every server with plain tunnels |
| 51823 (tunnel port + 1) | UDP | encrypted tunnels (WireGuard) | at every server with encrypted tunnels (between servers at both) |
| 51824 (tunnel port + 2) | UDP | the VXLAN tunnels inside WireGuard | nowhere: it never crosses the network, and nftables drops what comes to it from outside WireGuard |
| 51825 to 51827 (tunnel port + 3 to + 5) and 61004 to 61015 | UDP | the [WireGuard lanes](how-it-works.md#wireguard-lanes) on the box | nowhere: at the server every lane arrives at the port of the encrypted tunnels, and at the client only answers come in |
| 51824 to 51827 and 51804 to 51815 (fixed) | TCP | the [lane relay](how-it-works.md#the-lane-relay)'s connections between the inner addresses, inside WireGuard | nowhere: they never cross the network, and nftables drops what comes to them from outside WireGuard |

* **A server** must be reached by its clients and the other servers: let
  these ports in (from anywhere for clients behind NAT with changing
  addresses). Behind a router, forward them to the box: TCP 51821 and UDP
  51821 to 51823, **with the same port numbers** (51821 outside to 51821
  on the box, and so on): the sites reach a server on its own ports, so
  another port outside does not work. Two servers behind one router get
  ports of their own (`wanderlan settings control-port 51831` on the
  second one: it uses 51831 to 51833, forwarded so as well). The server's
  address in the network stays its LAN address; boxes elsewhere join at
  the router's public address and keep it for that server (see [A server
  behind a router](concepts.md#a-server-behind-a-router)).
* **A client** only sends: its NAT or firewall lets the answers in by
  itself. A client of a site that sits behind a firewall of its own needs
  the ports open there.
* **A firewall on the box** (nftables, iptables, ufw) must also accept what
  comes out of the WireGuard devices (`wlg*`): the VXLAN packets to the
  tunnel port + 2 come in there, as the decrypted packets of WireGuard,
  IPv4 (from the inner address of the peer), without connection tracking
  (where it is loaded, unless `skip_conntrack` is `"off"`), so a rule for
  established or new connections does not let them in. A firewall of IPv4 alone that drops by default in
  INPUT drops them too: the handshakes work, but the tunnel carries
  nothing. For example `iifname "wlg*" accept` in nftables, `iptables -A
  INPUT -i wlg+ -j ACCEPT`, `ufw allow in on wlg+`: by the prefix, as a
  tunnel with lanes takes in on its lane devices too (`wlgx1` to
  `wlgx15`). The [lane relay](how-it-works.md#the-lane-relay)'s
  connections come in there too, TCP from the peer's inner address to
  this box's at 51824 to 51827 and, with more than four lanes, 51804 to
  51815; a
  firewall that lets in only the VXLAN port inside must let these in as
  well. **On an update from a version before the relay**: an encrypted
  tunnel set at neither end has several lanes now where both boxes run the
  relay, so a firewall that lets in `wlgx` by its name must let in `wlg*`.
  What it drops is lost without a sign (the lanes count as up by their
  WireGuard handshakes): a connection on a lane that is dropped hangs.
  A strict reverse path check of the firewall (nftables `fib
  saddr . iif oif missing drop`, iptables `-m rpfilter`, NixOS
  `checkReversePath = true`) must let in `wlg*` too, or be loose: what a
  lane decrypts comes from the peer's inner address, which is routed
  through `wlgx`. The tunnels themselves (`vx*`) are ports of the bridge
  and see no input chain.
* No WireGuard handshake with a peer that answers the probes:
  `wanderlan status` and the log name the port after 30 s (`no WireGuard
  handshake with "hq" 30 s after it was set, though its control port
  answers: is UDP 51823 forwarded to it at the router in front of it, and
  open?`), see [Troubleshooting](troubleshooting.md#no-handshake).

## Versions and updates

Every push to `main` that passes all tests is published with a version of
its own: 1.3.0, 1.3.1, 1.3.2 and so on (one version per push, however many
commits it brings); the package is named exactly like the version, and
`wanderlan --version` also names the commit (`wanderlan 1.3.2 (c463aa1)`),
so `sudo apt upgrade` always brings the newest one (on a kernel before 6.12
none after the last version for it, see [Older kernels](#older-kernels)).
The last 20 versions, every tagged release and the last versions for older
kernels stay in the repository: `apt-cache madison wanderlan`
lists them, `sudo apt install wanderlan=<version>` goes back. Update all
sites to the same version. An update restarts the daemon, which resets
every TCP connection the [lane relay](how-it-works.md#the-lane-relay)
split (an SSH session through a tunnel, a download), on this box and on
the other end of each; with unattended upgrades that happens whenever a
new version comes. Older builds kept the shared configuration under another file
name; the first start of a new build moves it to `network.toml`.

**From 1.1 to 1.2, update every site of a network together.** 1.2
encrypts all traffic between the sites and talks to older versions no
more: until a site runs 1.2 too, its sync and its tunnels with the sites
already updated stand still (`wanderlan status` names its version), and
they come back once it is updated. Update a server and its clients in one
go, the clients first where the server is the way to them. The tunnels of
the network stay plain after the update; `wanderlan encrypt --all on
--confirm` on a server encrypts them (those of a client as its option
"Changes" says, see [Encryption](concepts.md#encryption)).
**Back to 1.1** only once every tunnel is plain again: `wanderlan encrypt
--all off --confirm` first (1.1 does not read a network with encrypted
tunnels), then downgrade every site together.

**Before upgrading to 1.5.1**, check existing [box interfaces](box-interfaces.md#who-reaches-the-box).
With a VLAN gateway, all routed networks can now reach allowed services
(SSH and ping by default), even with no `routes` and `default_route = false`.
To keep access local, set `allow_from` to the VLAN subnet before updating.
Include any additional sources you want to keep, for both address families.
Existing `allow` and `allow_from` restrictions still apply.

**Before upgrading to 1.5.2**, note the sites added by hand whose key nobody
confirmed: they get no tunnel until you run `wanderlan online <site>
--identity <key>` once (`wanderlan status` names them and shows the key).
Update the servers first. Monitoring that probes the inner addresses has to
run as root from then on.

**Before upgrading to 1.5.3**, take the zero out of a network that begins
with one, such as `010.1.0.0/16`, where you wrote it into a file by hand (the
`except` list of a breakout, the sources of a port forward, the address,
`routes` and `allow_from` of a box interface): the daemon does not take a
configuration with it any more. Put nftables rules of your own into a table of
your own: in those of wanderlan they are removed.

**Before upgrading to 1.5.4**, look at the kernel that runs (`uname -r`): it has
to be Linux 6.12 or later, on an older one the update is refused (see [Older
kernels](#older-kernels)). Update the servers first, then their clients. A
network keeps its addresses and tunnels. Set a [second
address](concepts.md#ipv4-or-ipv6) only once every server runs 1.5.4, and every
client that has clients of its own below it with one. While an invitation is
shown, the box asks two services on the internet for its public address;
`ask_public_address = "off"` in `local.toml` [prevents
that](configuration.md#the-public-address).

**Back to 1.5.4 or older**. Before downgrading, reset `relay_fresh_start` and
`spanning_tree` on each box that has them: `wanderlan settings
relay-fresh-start default --confirm` and `wanderlan settings spanning-tree
default --confirm`. Older versions reject these keys.

**Back to 1.5.3 or older**. Before downgrading, take the second addresses away:
move the clients that use one to the other family first (`wanderlan site
address <client> <address> --confirm`), then `wanderlan site second-address
<site> none --confirm` for each site that has one. Take `ask_public_address`
out of `/etc/wanderlan/local.toml` on each box that has it (then `sudo
wanderlan apply --confirm`), and reset `fast_stop` where it is set: `wanderlan
settings fast-stop default --confirm`. Older versions reject these keys. A
backup with one of them restores only on 1.5.4 or later. After a crash or a
kill, start the service once and stop it normally before you downgrade (`sudo
systemctl start wanderland`, then `sudo systemctl stop wanderland`): a stop
takes everything of this version with it.

**Back to 1.5.2 or older**. Before downgrading, reset `breakout_keep` on each
box that has it: `wanderlan settings breakout-keep default --confirm`, and
`split_size` for each tunnel that has one: `wanderlan settings split-size <site>
auto --confirm`. Older versions reject the new keys. The downgrade ends
connections of the local breakouts, as every update did before 1.5.3.

**Back to 1.5.1 or older**. Before downgrading, reset the settings of the
guards on each box that has them: `wanderlan settings loop-guard default
--confirm`, and the same for `loop-guard-return`, `user-guard`, `pmtu-guard`,
`relay-share` and `relay-mac-check`. Older versions reject the new keys. A
daemon that stops cleanly takes its new nftables chains with it; after a crash
or a kill, run `wanderland --cleanup` before the older version starts.

**Back to 1.5.0 or older**. Before downgrading, remove the box-wide
`lanes` entry with `wanderlan settings lanes default --confirm`. For each
tunnel with explicit `"auto"` or more than four lanes, use
`wanderlan settings lanes <site> default --confirm`. Reset the six
`lanes-min`, `lanes-max`, `lanes-start`, `lanes-cpu`, `lanes-retest` and
`lanes-gain` settings on each box and tunnel with `default`. Reset the
start first or remove all the new entries together in the saved local
configuration and validate it. Older versions reject the new keys and
require a number for an explicit tunnel lane count.

**Back to 1.4.0 or older**, take the settings back that those versions do not
read, while every site still runs the newer version:

| Where | Setting | How to take it back |
|-------|---------|---------------------|
| the network, per breakout of a client | `check_mode`, `check_gateway`, `check_outage` of its [breakout check](local-breakout.md#breakout-check) | on its server: `wanderlan breakout <site> <vlans> on --check-mode fast --check-gateway none --check-outage default --confirm` (`wanderlan breakout` shows which have them) |
| each box | `breakout_check_mode`, `breakout_check_outage` | `wanderlan settings breakout-check-mode default --confirm`, `wanderlan settings breakout-check-outage default --confirm` |
| each box | its [box interfaces](box-interfaces.md) (`[interfaces.<VLAN>]`, also those of a tunnel with a trunk of its own) | `wanderlan interface remove <vlan> --confirm` for each (`wanderlan interface` lists them; with several networks `--net <name>`, for a trunk of its own `--tunnel <site>`) |

Then, once `wanderlan status` shows every site in sync, downgrade. The
breakout check then runs fast, as the older version knows it, and asks the
gateway each device uses. The box has no address in the VLANs any more: do
the last step by its uplink, not by SSH to a box interface.

A box that goes back with one of these settings has no configuration it can
read: it carries no tunnel, breaks out nothing and has no box interface, and
its journal names the setting. The files stay as they are, and it works again
as before once it is updated.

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
group does not get it to copy a file of root's. What the daemon recorded
about the box (sysctls, RPS, the TCP congestion control, qdiscs) is put back
only where the record holds values of the kind wanderlan sets. Other users
of the box, in the group or not, do not reach the tunnels: only root sends
to their inner addresses and binds the ports of wanderlan (a monitoring
agent that probes the inner addresses runs as root). A symbolic link where a
directory of a network belongs leaves that network out; `wanderlan status`
names it.

## Backup and moving a box

`wanderlan backup` writes one file with what makes this box a site, for
every network it is part of: its identity (the private key), the
confirmed configuration (`network.toml`, `local.toml`), the signatures and
the names of the network they are made with, the open invitations and what
was measured towards the peers. The file is encrypted with a passphrase
(Argon2id and XChaCha20-Poly1305; asked twice, or the first line of
`--passphrase-file`) and readable by its owner only; keep the passphrase
apart from it. Backup and restore run as root: the daemon hands the files
out over its socket in clear, the private key included, which on disk only
root reads; it refuses a member of the group `wanderlan` who is not root.
Only the command line knows the passphrase.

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
Was it the only server, the backup counts, and its clients take over its
state by themselves. A client whose own entry was changed after the backup
sends that change again; the server takes it where the client is at most 64
revisions ahead, else it refuses it (the log of both says so) and the client
goes back to the state of the backup too. Everything else that was changed
after the backup is lost and has to be made again. Without a backup the clients join a new
network: `wanderlan new` on the new box, then `wanderlan reset` and
`wanderlan join` with an invitation of it on every client.

## Stopping, updating and removing

The system stays clean: when the service stops, for whatever reason (a
stop, an update, a crash), everything wanderlan set up is removed, and a
start builds it anew; an update restarts the service. That includes
what the [lane relay](how-it-works.md#the-lane-relay) changed on the box
(the MPTCP endpoints, limits and resend time, its rules, routes and
veths); the connections it split are reset. An update or a
downgrade also removes what a daemon that no longer runs left behind (with
the version installed so far, which knows all of it: a version before
1.1.31 does not know the TCX links). `sudo apt remove
wanderlan` removes everything as well and keeps the configuration for a
later installation; `sudo apt purge wanderlan` removes that too.

## NetworkManager, systemd-networkd and dhcpcd

NetworkManager and systemd-networkd leave the interfaces wanderlan makes
alone: the drop-ins mark the bridges of further trunks (`wl-*`), the
tunnels, the WireGuard devices (`wlg*`), both ends of the breakouts
(`wlbo*`, `wlbp*`) and of the [box interfaces](box-interfaces.md) (`wlh*`),
and the lane relay's veths (`wlr*`) unmanaged, from the next start of the
manager on (no reload at installation). The addresses of the box interfaces
are wanderlan's: what another program puts on one is taken away.
NetworkManager's patterns cannot tell the tunnels named after identities
from other names of 15 characters, so its drop-in names only `vx-*` of
them; it leaves the others alone anyway, as ports of a bridge it did not
make. Neither drop-in names `br0`: an own `br0` of the admin, made by
NetworkManager or networkd, keeps its configuration (and the box its
management access); both leave a `br0` that wanderlan made alone anyway.
A file of the same name in `/etc/NetworkManager/conf.d` or
`/etc/systemd/network` replaces a drop-in.
dhcpcd (where the box uses it) has no such directory, and the package does not
edit `/etc/dhcpcd.conf`: where dhcpcd runs for all interfaces, `wanderlan
kernel`, the log and the status name the `denyinterfaces` line to add there
(without `br0`, where the box's own address may be).
