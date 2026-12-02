# Wanderlan

**Your network at another site, as if you had pulled a long network cable
there, only over the internet.**

Say the main office (`hq`), or your home, has a firewall at 10.0.0.1 with
the network 10.0.0.0/24, its DHCP server, the NAS and the printers. Now a
second office, a second apartment or a holiday house (`office`) should simply be
part of that network, without building a network of its own there. With
wanderlan, a small Linux box at each site does that: the devices plugged
into the switch at `office` get their address from the DHCP server at `hq`,
use 10.0.0.1 as their gateway and find the NAS and the printers as if they
stood next to them.

```
 hq (main office)                                          office (second site)

 firewall 10.0.0.1                                         laptop  10.0.0.57
 DHCP, NAS 10.0.0.20                                       printer 10.0.0.58
     │                                                       │
   switch ─ ens19 [box] ══ internet / VPN ══ [box] ens19 ─ switch
     │                                                       │
     └────────────── one network: 10.0.0.0/24 ───────────────┘
```

## What it is for

Typical uses:

* **A second office in the network of the main office.** The same
  addresses, the same file server and printers, behind the same firewall.
* **A second apartment or house in your home network.** You have set up the
  network at home just right: VLANs for the family, guests and the smart
  home devices, a DNS filter, the NAS, the firewall rules. In a second
  apartment, a holiday home or at your parents' place you want exactly that
  network, not a second one to set up and keep in step: put the box there,
  and every device on the switch or the Wi-Fi access point behind it is in
  your home network, with the same VLANs (the access point's SSIDs on them),
  DNS and smart home.

What that means:

* **One network, not two.** The second site is not a routed network of its
  own but the same one: broadcasts and discovery (DHCP, mDNS, printers,
  NetBIOS) work like on one switch.
* **Nothing to build at the second site.** No second address range, no
  routes, no NAT, no DHCP server of its own: plug in the box, done.
* **Like a cable to the first site.** The devices at the second site go to
  the internet through the firewall of the first site, and its rules apply
  to them too. Or, VLAN by VLAN, through the second site's own internet
  (local breakout), without them noticing.
* **VLANs come along.** If the network has VLANs (staff, guests, phones), all
  of them reach the other site, or only the ones you choose per site; a VLAN
  can also arrive untagged or with another ID there.
* **More sites.** A third and fourth site join the same way.

**What you need:**

* At each site a small Linux host (Debian 13 or 12, Ubuntu 24.04): a mini PC
  with two network ports, a Raspberry Pi with a USB network adapter, or a VM
  on Proxmox with two network interfaces. One interface reaches the other
  site; the other one (the **trunk**) goes to the local switch.
* A connection between the sites. wanderlan does **not** build a VPN: the
  boxes must already reach each other, usually through a VPN such as
  WireGuard, Tailscale or the site-to-site VPN of the firewall. The VPN also
  encrypts the traffic; wanderlan's tunnels (VXLAN) are not encrypted. UDP
  and TCP port 51821 and UDP port 51822 must pass through it.

Under the hood each site runs a small daemon (`wanderland`) with a
VLAN-aware Linux bridge and VXLAN tunnels to the other sites, and a terminal
UI (`wanderlan`) to set it up and watch it; see [Concepts](#concepts) and
[How it works](#how-it-works).

## Contents

- [What it is for](#what-it-is-for)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start: a second site in your network](#quick-start-a-second-site-in-your-network)
- [Concepts](#concepts)
- [Everyday tasks](#everyday-tasks)
- [Configuration](#configuration)
- [How it works](#how-it-works)
- [Terminal UI](#terminal-ui)
- [Command line](#command-line)
- [Troubleshooting](#troubleshooting)
- [Project decisions](#project-decisions)
- [Development](#development)
- [Maintainers: releases and the APT repository](#maintainers-releases-and-the-apt-repository)

## Requirements

* **Debian 13 (trixie)**; Debian 12, Ubuntu 24.04 and Proxmox VE 8/9 work as
  well. The binaries are static (musl) for amd64 and arm64.
* Per site a VM or small host with a **trunk**: an interface that carries the
  VLANs tagged (and the untagged network) to the switch or hypervisor. It
  must not be part of another bridge or bond.
* An **existing transport network** in which every site has an IPv4 address.
  * **Servers** must reach each other and be reachable by their clients:
    UDP and TCP on the control port (default 51821: probes, configuration
    sync, joining) and UDP on the tunnel port (default 51822: the tunnels,
    VXLAN).
  * **Clients** only need to reach their server, outgoing: TCP and UDP to
    its control port, UDP to its tunnel port. A client may sit behind NAT,
    several behind the same one (see [Clients behind NAT](#clients-behind-nat)).
* The kernel modules `bridge`, `vxlan`, `veth`, `sch_ingress`, `cls_bpf` and
  `nf_tables`, and BPF (standard kernels, Raspberry Pi and vendor kernels
  have them; the service loads them when it starts); for a local breakout
  also the NAT modules of nftables, and for the setting `shape` the module
  `sch_cake`, which the kernel loads by itself. The
  MSS clamping, the VLAN mappings, the split horizon of a site that passes
  VLANs on between servers, the broadcast DHCP replies, the splitting of
  packets where fragments are lost, the clients behind NAT and which frames
  go to the router of a local breakout are small BPF programs (see [MTU and
  MSS](#mtu-and-mss), [VLAN mappings](#vlan-mappings), [Loops](#loops),
  [Clients behind NAT](#clients-behind-nat) and [Local
  breakout](#local-breakout)): without BPF no MSS clamping, no mappings, no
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

## Installation

```
curl -fsSL https://upchui.github.io/Wanderlan/key.gpg | sudo gpg --dearmor -o /usr/share/keyrings/wanderlan.gpg
echo "deb [signed-by=/usr/share/keyrings/wanderlan.gpg] https://upchui.github.io/Wanderlan/apt stable main" | sudo tee /etc/apt/sources.list.d/wanderlan.list
sudo apt update && sudo apt install wanderlan
```

(On minimal installations first `sudo apt install curl gpg`.)

Every commit on `main` that passes all tests is published with a version of
its own: 1.1.0, 1.1.1, 1.1.2 and so on; the package is named exactly like
the version, and `wanderlan --version` also names the commit
(`wanderlan 1.1.2 (c463aa1)`), so
`sudo apt upgrade` always brings the newest one. The last 20 versions and
every tagged release stay in the repository: `apt-cache madison wanderlan`
lists them, `sudo apt install wanderlan=<version>` goes back. Update all
sites to the same version. Older builds kept the shared configuration under another file
name; the first start of a new build moves it to `network.toml`.

The package installs the daemon `wanderland` (systemd service, enabled and
started), the terminal UI and command line `wanderlan`, the directory
`/etc/wanderlan/` (the daemon writes empty configuration files there at its
first start), examples in `/usr/share/doc/wanderlan/examples/`, two
drop-ins that keep the network managers off wanderlan's interfaces
(`/usr/lib/NetworkManager/conf.d/90-wanderlan.conf`,
`/usr/lib/systemd/network/10-wanderlan.network`, see below)
and the group `wanderlan`. Its members can use `wanderlan` without root:

```
sudo usermod -aG wanderlan $USER    # then log in again
```

The system stays clean: when the service stops, for whatever reason (a
stop, an update, a crash), everything wanderlan set up is removed, and a
start builds it anew; an update restarts the service. `sudo apt remove
wanderlan` removes everything as well and keeps the configuration for a
later installation; `sudo apt purge wanderlan` removes that too.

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

## Quick start: a second site in your network

The example from the top: `hq` (main office, firewall 10.0.0.1, network
10.0.0.0/24) and `office` (the second site). Each has a box with `ens18`
towards the VPN (VPN addresses `10.8.0.1` at `hq` and `10.8.0.2` at
`office`) and `ens19` to the local switch.

1. [Install](#installation) wanderlan on both boxes.
2. On **`hq`** run `sudo wanderlan`. The setup wizard opens; choose **Start a
   new network**:
   * name `hq` (suggested from the host name),
   * trunk `ens19`: the port into 10.0.0.0/24 (an untagged switch port, or a
     trunk port if the network has VLANs),
   * address `10.8.0.1`, its address in the VPN,
   * VLANs empty: everything, the untagged 10.0.0.0/24 included.

   `Enter` shows the change, `Enter` (or `y`) applies it, `c` confirms it.
   Without the TUI:
   `sudo wanderlan new --name hq --address 10.8.0.1 --trunk ens19 --confirm`
   (without `--address` it takes the address of a VPN interface; it warns
   about a public address or one of the default route).
3. The invitation for the next site opens: name `office`, `Enter`. It shows
   the command for the new site, e.g. `wanderlan join 10.8.0.1 K7F3Q-9QX2M`
   (later: Sites, `i`).
4. On **`office`** run it:

   ```
   sudo wanderlan join 10.8.0.1 K7F3Q-9QX2M
   ```

   The box takes its name from the host name (`--name` to choose one) and
   its trunk itself (`--trunk ens19` if there are several candidates), gets
   its part of the configuration and reports when both sides agree. In the
   TUI the wizard offers the same under **Join an existing network**.
5. Back on **`hq`**, the overview shows `office` reachable, with round trip
   and path MTU. A new site starts offline; take it online:

   ```
   sudo wanderlan online office --confirm
   ```

   (or in the TUI: Sites `2`, select it, `o`, `a`, `Enter`, `c`).
6. Plug a laptop into the switch at `office`: it gets a 10.0.0.x address
   from the firewall at `hq`, and `ping 10.0.0.1` answers. In the TUI,
   `Enter` on `office` in the overview shows the tunnel, its traffic and the
   traffic of every VLAN.

### Good to know

* The boxes need no address in 10.0.0.0/24; their own addresses stay in the
  VPN (and their own LAN, if any).
* Only part of the network at a site: give the invitation its VLANs
  (`wanderlan invite --name office --vlans 10,20`), put the untagged traffic
  of the site into a VLAN (`--native 30`) or map VLAN IDs (`--map 30:130`:
  source VLAN 30 is VLAN 130 there); see [Everyday tasks](#everyday-tasks).
* No DHCP server of its own on the switch at the second site, otherwise the
  one network has two.
* Do not connect the two networks a second way as well (another VPN bridge,
  a cable): that is a loop. The loop guard then shuts the tunnel down until
  it is fixed.
* Speed and latency are those of the connection between the sites. Path MTU
  and TCP MSS are measured and set automatically.

## Concepts

For two sites the example above is all there is. With more sites, wanderlan
works like plugging switches together: one site is the **server**, every
further site is a **client** plugged into it with an invitation code, and for
every site you decide which VLANs it gets, which VLAN its untagged traffic
belongs to and which VLAN IDs are translated.

```
                  hq   (server, VLANs: all)
                 /    \
  office (client of hq)   lab (client of hq)
  VLANs 10, 20            untagged traffic = VLAN 30
```

`office` and `lab` each have one tunnel, to `hq`. They have no tunnel to
each other and do not even know about each other; whether traffic flows
between two sites is decided by the VLANs alone. Gateways and DHCP servers
of the network stay where they are; wanderlan does not route or hand out
addresses (only a [local breakout](#local-breakout) routes, and only the
public destinations of its VLANs).

### Servers and clients

The first site of a network is a **server**. A site that joins with an
invitation becomes a **client** of the site that invited it, like a cable
plugged into a switch: its only tunnel leads to that site (its *server*), so
a client only has to reach its server in the transport network. Servers are
connected with each other (every server with every other server), so servers
must reach each other.

A client can invite sites too; they become its own clients. It is then
**client + server**: a client in its tunnel to its server, the server in the
tunnels to its clients. For them it works like any server: it invites them,
takes over their changes and passes them on, and their clients can have
clients again. A site can be made a server or the client of another site
later. Every view shows the role (`server`, `client of hq`, `client of hq +
server`).

A site below a client + server stays below it: only its server tells a site
where it went, and moved elsewhere that client would no longer know it (a
server knows the whole network, so moving sites away from a server is fine).
To move one out, make the client + server a server first, or let the site
join again through its new server (`wanderlan reset` there, then `wanderlan
join`).

### Clients behind NAT

A client opens every connection to its server itself, and its server never
opens one towards it: the server only answers, and sends to where the
client's packets come from. So a client works behind NAT, at home behind a
router or on a mobile connection with a changing public address; several
clients behind the same NAT share its address and are told apart by their
identity.

Every tunnel is **VXLAN** on the tunnel port (UDP 51822), one interface per
neighbour. The tunnel between a client and its server runs in one of two
modes; there is nothing to set, the two daemons find out which one fits:

* **`nat`** (where every client tunnel starts): the client may sit behind
  NAT. It sends from the tunnel port, and every 15 s a small keepalive frame
  through its tunnel; that keeps the NAT's mapping open and shows the server
  which address and port the NAT uses for the client (a BPF program on the
  way in of each uplink of the server notes it in the kernel, the daemon
  reads it there; `wanderlan status` and the peer details show it, with how
  long ago the last keepalive came). An uplink is every interface that is
  up, has an IPv4 address, is no port of a bridge, bond, team or Open
  vSwitch (a port of a VRF is one) and is not wanderlan's own. Where a
  classic `ingress` qdisc or a filter of other software is in the place of
  the program, nothing is learned on that interface; the log says so once.
  When the NAT changes the port (it forgot the mapping, the router
  restarted), the server follows with the next keepalive, in place.
* **`direct`**: the server reaches the client at its address (the same LAN,
  a public address, a VPN). It sends there directly, both ends from a source
  port per connection, which spreads the load over the receive queues and
  cores of the network cards; no keepalives, nothing to learn.

**How it finds out:** now and then (at the start, then every 5 minutes, every
minute while it runs `direct`) the client asks its server for a test in one
of its authenticated probes and listens at its tunnel interface for two
seconds. The server sends a small test frame to the client's address at the
tunnel port, from another port than the tunnel port: a packet that no NAT
mapping and no firewall connection lets in unless the client is reachable
from outside. It carries a tag of the tunnel's keys over the request, so
nobody else can send it. If it arrives, both ends switch the tunnel to
`direct`; after two failed tests in a row they go back to `nat`, and the
pause before the next test doubles (up to a day), so a NAT that only stays
open while the client sends from the tunnel port cannot make it flap. Behind
NAT the test frame simply ends at the NAT. An older server or client never
tests: its tunnels stay `nat`. The mode and why show in `wanderlan status`
(`Tunnel to … : VXLAN direct: reached at …`), in the peer details of the
terminal UI and in the log.

Between servers the tunnels always run `direct`. Where connection tracking
is loaded (a firewall), a server with clients exempts the tunnel packets
from it (`notrack`, table `ip wanderlan`): tracking them would cost every
packet. A stateful firewall on such a server must therefore accept UDP to
the tunnel port by its port, not only as an established connection. The
setting `skip_conntrack` changes it per site: `all` exempts on a server
every tunnel packet, both ways (also to other servers), `off` none.

A site with clients of its own must be reachable for them, so it cannot sit
behind NAT itself. A carrier-grade NAT that gives the control traffic and the
tunnel packets of one box different public addresses is not supported (the
status says so). **Without a VPN the traffic crosses the internet
unencrypted:** the keys of the tunnels authenticate, they do not encrypt.

### VLANs like a switch trunk

Every site takes part in a set of VLANs, like the allowed VLANs of a switch
port. Without a list it takes part in **all** VLANs and in the untagged
traffic, like a plain trunk between two switches. `native` in a list stands
for the untagged traffic, e.g. `native,10-50`; between the sites it travels as
VLAN 1, the default native VLAN of most switches.

A tunnel carries the VLANs that **both** of its ends take part in. So two
clients exchange traffic only in a VLAN that they and their server all have;
a VLAN the server does not take part in does not pass it.

A single tunnel can be limited further (`tunnel_vlans`): e.g. `dc – hq` carries
only 10-20 and `dc – lab` only 30-40, although all three take part in more.
Together with a trunk of its own for a tunnel, the same VLAN IDs on another
interface of a site are a network of their own and still reach another site.

A server passes a VLAN on between two other servers when it is the only way
between them for that VLAN: if VLAN 30 is only on `hq – dc` and `dc – lab`,
`hq` and `lab` meet through `dc`. Where every pair has its own tunnel with
the VLAN, it goes directly (split horizon). If the tunnels with a VLAN form a
ring without every direct tunnel (`a – b – c – d – a`), nobody passes it on
inside the ring, so `a` and `c` do not meet in it; `wanderlan validate` and
the TUI warn about that. Both rules together keep the network free of loops.

Besides the VLANs its server gives it, a site can have **own VLANs**: they
are on its trunk and go to its own clients, but never up to its server. So a
client can build its own VLANs below it without touching what its server
decided.

### VLAN mappings

A mapping gives a VLAN of the network, the **source VLAN**, another name on
the trunk of a client, the **mapped VLAN**. It belongs to the tunnel of the
client (`hq → lab`): a server has the VLANs of the network. A new or changed
mapping on a server is refused; one there already (of an earlier version, or
of a client made a server) still works, but warns until it is removed
(`wanderlan map del <server> <source>`).

* `source VLAN 30 = untagged at lab`: what arrives untagged at lab's trunk is
  VLAN 30 everywhere else, and VLAN 30 leaves lab's trunk untagged;
* `source VLAN 30 = VLAN 130 at lab`: VLAN 130 at lab is VLAN 30 everywhere
  else.

The VLAN mapping view (`3`) groups the mappings by tunnel (`hq → lab`), each
by source VLAN; `/` searches (tunnel, sites, VLANs, meaning), `f` shows one
tunnel after the other. A new mapping (`n`) chooses among the tunnels of the
clients. In `network.toml` the mappings are in the table of their site,
source first: `map = { 30 = "native", 40 = 140 }`. On the command line
`wanderlan map add <site> <source> <mapped>` and an invitation's
`--map SOURCE:MAPPED` (e.g. `30:130`: source VLAN 30 is VLAN 130 on the new
site's trunk) name the source VLAN first too.

The translation is one way on every kernel: part of the BPF program of the
trunk port in each direction (see [How it works](#how-it-works); `wanderlan
status` lists it at the trunk, ingress `wl i… vlan=20x,30x,130>30`: tagged 20
and 30 dropped, incoming 130 becomes 30; egress `wl e… vlan=30>130`). It looks
the VLAN ID up in a decision tree (a few comparisons also for many
mappings), rewrites it with its priority bits kept, or drops the frame; a
trunk without mappings gets none. It runs on standard, Raspberry Pi
(checked on Pi OS 5.15 to 6.18, `scripts/pi-kernels.sh`) and vendor
kernels alike. Without BPF there are no mappings (the status and
`wanderlan kernel` say why). Earlier versions translated in tc (flower and
the actions `vlan` and `gact`), in nftables, with VLAN interfaces of the
trunk (8021q, `wlm…`) or in a BPF filter of their own (`wl-vlan …`); what
they left is removed with the next reconcile.

The program counts the frames it drops so: `wanderlan status` says `Trunk
ens19: 12 frames tagged with a mapped source VLAN dropped` where there were
any (the overview of the terminal UI too; `--json`: `mapped_drops` of the
trunk, `null` where not known, as after a restart of the daemon until the
program changes; see [MTU and MSS](#mtu-and-mss)).

A site with mappings checks every 30 s whether its trunk and the trunk of a
peer are in one switch network: a marker frame in the source VLAN through
its tunnels that comes back at its trunk. A small BPF program on the
ingress of the trunk looks for it there, only while the check waits for it
(2 s at most, right before the program of wanderlan: on a TCX link
`wl_marker`, on cls_bpf `tc filter show dev <trunk> ingress` shows `wl
marker <VLAN>`); without BPF a packet
socket does. There the switch sees every device of the mapped VLAN twice
(in the mapped VLAN at its own port, in the source VLAN at the port of the
peer's trunk). That is harmless, and the status only notes it; see
Troubleshooting, "DHCP replies get lost".

### Local breakout

Normally the devices of a site reach the internet like everything else:
through the tunnel and the gateway (and firewall) of the network. A **local
breakout** lets one VLAN of a client use that client's own internet instead
of the tunnel to its server, completely transparently: its devices keep their gateway, DHCP and DNS, but
every frame they send to a **public IPv4 or IPv6 address** leaves through
the uplink of the box at their site, masqueraded to its address, and the
answers come back to them. Everything else keeps going through the tunnel:

* private destinations (10/8, 172.16/12, 192.168/16, 100.64/10, link-local,
  ULA `fc00::/7`, multicast, the NAT64 prefixes), so the NAS, the printers
  and the other VLANs are reached as before;
* the **exceptions** of the VLAN, e.g. a service that only lets in the
  public address of the central site (`except = ["203.0.113.0/24"]`).

IPv6 breaks out only what goes **to a router of the VLAN**: the box learns
its MAC address from its router advertisements and its neighbour
advertisements (router flag), for 2 hours from the first one (then anew
from the next), and `wanderlan status` lists those it knows per VLAN. So
devices of the VLAN with global addresses still reach each other directly,
and until a router was seen IPv6 stays in the tunnel (also for a while
after the service restarted: it learns them anew). The router's own public
address breaks out too; add it to the exceptions if it must be reached
through the tunnel.

Which frames go to the router is decided by the BPF program of the trunk
port as they come in, the routers of IPv6 are learned by the programs of
the trunk ports and tunnels, and the programs of the tunnels, trunk ports
and breakout ports keep the frames of the routers where they belong (see
[How it works](#on-each-site)): the same on every kernel, Raspberry Pi
kernels too.

The **uplink** is the interface of the box's default route, or one chosen
per VLAN (`uplink = "ens20"`, e.g. a second line; it needs a default route
of its own, with any metric, or a point-to-point link such as WireGuard).
Only frames from the trunk of the site break out, never what comes from a
tunnel, and nothing of a breakout ever reaches a tunnel: the central site
does not see it at all. If a family cannot break out (no IPv6 uplink, no
default route on the chosen interface, forwarding cannot be switched on), it
goes through the tunnel as before, and the status says why.

The connections of the devices take a **fast path**: once one is
established (TCP, UDP after the first answer) and the forward chains of the
box let it through (its own firewall, Docker, ufw, firewalld), a flowtable
of nftables forwards its packets from the uplink straight to the router and
back, past connection tracking, routing and filtering, which published
numbers put at about 2.8 times the forwarding per core. It runs in
software (with a veth pair in the way there is no offload to hardware);
the BPF programs still see every packet, and the ports opened by UPnP or
NAT-PMP never take it. The trade-off: such a connection passes the other
firewall rules of the box no more until it ends or has been idle for 30 s,
so a rule added meanwhile reaches it only then. A change of the breakout (an
exception, the uplink or its gateway, UPnP) or of the setting takes every
connection back to the full way at once. It needs `nf_flow_table_inet` and
`nft_flow_offload` (`wanderlan kernel`); `wanderlan breakout` says whether
it is on, and why not. `breakout_fastpath = "off"` in `local.toml`
(`wanderlan settings breakout-fastpath off`, or Settings `8`) turns it off.

**Only clients break out.** A server is where the gateways and firewalls of
its VLANs are: its devices reach them locally, a breakout would only bypass
them. So the Breakout view and `wanderlan breakout` offer only clients; a
site that becomes a server loses its breakouts in the same change, and one
from an earlier version is ignored with a warning (`wanderlan breakout <site>
<vlan> off` removes it). A client + server breaks out only towards its own
server: in a segment with just tunnels to its own clients it is their
server.

#### UPnP and NAT-PMP of a breakout

Without a breakout, UPnP is up to the gateway of the network: the devices
find it through the tunnel (SSDP), it opens the ports on its WAN, and what
comes in there reaches them through the tunnel, as their answers go back.
With a breakout their answers to the internet leave locally, so ports
opened at the gateway of the network do not work for them.

`upnp = true` on a breakout (Breakout `7`, field "UPnP", or
`wanderlan breakout <site> <vlan> on --upnp on`; off by default) makes the
box the gateway of that VLAN for it:

* it answers UPnP (Internet Gateway Device 1, at 192.0.0.8:2869) and
  NAT-PMP (to the gateway address of the device; PCP falls back to it), and
  hides the UPnP of the gateway of the network from the VLAN;
* a port a device opens is forwarded from the uplink of the breakout to it;
  only to the device that asks, ports from 1024 on and none the box uses
  (those of its networks, and what listens on it), at most 16 per device
  and 64 per breakout; leases as asked, UPnP at most 7 days (one asked for
  without end too, as UPnP IGD 2 says), NAT-PMP at most a day;
* behind a router of its own (a private address on the uplink) it asks that
  router for the same ports by UPnP; where it offers none, the ports are
  open only up to it, and the status says so.

NAT-PMP takes the sender address of a request on trust (UDP, as RFC 6886
and every NAT-PMP gateway do): a device of the VLAN can open a port to
another one by giving its address. UPnP needs a TCP connection, which a
forged address cannot make. Where the devices of the VLAN do not trust each
other, switch NAT-PMP off and keep UPnP: `natpmp = false` (field "NAT-PMP",
or `wanderlan breakout <site> <vlan> on --natpmp off`); on by default. Older
sites do not read a network with `natpmp = false`: update all sites first.

Only IPv4 (IGD 1 and NAT-PMP have no IPv6 port mappings). Breakout (`7`)
shows the number of open ports (`UPNP`); `p` opens the ports of the
selected VLAN: each port, its device (address, MAC, whether it is there),
how long it has left, and how the ports reach the internet. There `d`
closes a port, `D` every port of a device, `e` the UPnP and NAT-PMP
switches. On the command line: `wanderlan upnp` lists them,
`wanderlan upnp close 44 tcp 18080` closes one,
`wanderlan upnp close 44 10.44.0.23` every one of a device. A device that
still wants a port asks for it again; for good, switch UPnP off.

Nothing stays open that no device wants any more:

* every few minutes the box asks the devices with ports by ARP whether
  they are there: the kernel asks, in the neighbour table of its router end
  (as it finds them for their traffic: one it knows at its MAC address,
  any other by broadcast), and the entries say two seconds later who
  answered; one that does not answer for 10 minutes, or whose address
  another device has now (another MAC address), loses all its ports;
* every lease ends (see above), unless the device renews it;
* UPnP off, NAT-PMP off (its ports), the breakout removed, or the tunnel to
  the server gone (the site no longer a client): its ports go at once,
  also at the router in front;
* when the daemon stops (also for an update) it closes the ports at the
  router in front; it keeps them in `upnp.json` (in the state directory)
  and takes them up again at the next start, where the devices are asked
  at once. A reset deletes that file.

A tunnel that is only down (the server offline) changes nothing: the
breakout and its ports do not need it.

A breakout bypasses the firewall of the network, so it is part of the
client's tunnel: **who changes the tunnel decides** ("Changes", see below;
Breakout (`7`), or `wanderlan breakout`).


### Who knows what

Servers know the whole network. A client knows only itself, its server and
the sites below it (its clients, their clients, ...): it never learns about
the clients of other sites, neither in the terminal UI nor in its
configuration files. Changes made on a client (to itself and to the sites
below it) reach the network through its server; a client + server passes the
changes of its clients on the same way, so they travel up through every site
on the way, and each checks them.

### Who may change what

The tunnel between a client and its server belongs to the two of them. The
option **Changes** of the client says who changes it: **only the server**
(the default of an invitation), **only the client**, or **both**. It covers
what goes through that tunnel, and the option itself:

| Change | Who |
|--------|-----|
| VLANs, mappings, the VLANs of its tunnel, local breakout and online state of a client; its option "Changes" | as its option says: its server, the client itself, or both |
| Address of a client, its server (moving it, making it a server), removing it | its server |
| The same for a server, the tunnels between servers | every server |
| The VLANs of the network | every site that is not *restricted* |
| Timeouts, MTU check, MSS, ports, invitations | every site, each for itself |
| The name of a site | the site itself, always; its server too |

"Its server" is always the other end of that tunnel: a client + server is
the server of its own clients, the sites above it have no say there, and a
client changes nothing above it. With "only the client", its server has no
say about the tunnel until the client gives it back. A client with "only the
server" is **restricted**: it does not change the VLANs of the network
either. Its own VLANs (see above) are always its own business too. The
daemons enforce these rules among themselves (someone with root on a site
could bypass them); which box is behind a site, however, is protected by its
key (see [Identities and keys](#identities-and-keys)).

**Renaming a site.** Sites (`2`), `N` (only the new name), or `wanderlan
rename <site> <new-name>`. A site may always rename itself, also a
restricted one; its server may rename it too; a client never renames its
server. Its identity stays, so every site
recognises the renamed one: everything refers to it by its identity, so
only its name changes; its tunnels stay up (they are named by the
identity too). Older sites do not understand a rename made by their
client; update them first.

**Two sites with the same name.** Names are labels: two sites may have the
same one (a server with two clients called `c1`, say), once both have an
identity of their own (a box of this version joined as each). They are
told apart by their identities: where a name is not unique, the terminal
UI and the status show it with the start of its identity (`c1#Ab3dK9xQ`),
and the command line takes that form (or the identity, or a name only one
site has); for a name two sites have it lists them. A site added by hand
(no box joined as it yet) has a placeholder that follows its name, so it
needs a name of its own until a box joins as it.

### Identities and keys

Every box has an **identity**: a key pair it creates the first time it is
configured or joins (`/var/lib/wanderlan/identity`, readable by root only).
The public half names the site in `network.toml` (`[site."<identity>"]`),
like a WireGuard public key; `wanderlan status` shows it, the terminal UI its first
characters. The two sites of a tunnel derive the keys of that tunnel from
their identities; no key travels over the network or is written to a file:

* the **VNI** of the tunnel (24 bits): the kernel drops tunnel packets
  with another one, so a second box at the same address (behind the same
  NAT) or a cloned machine does not get into the network;
* the **probe key**: every control probe carries a tag, and a tunnel comes
  up only once the other site has answered with its key ("identity
  confirmed"). A box at its address that answers with another key keeps the
  tunnel down ("wrong key");
* the **sync key**: a site takes a network only from the neighbour that
  holds the key, and gives its own only to it.

Joins tell boxes apart the same way. The same box joins again (also from a
new address). A box that was reset (`wanderlan reset` deletes the identity:
it is a new box afterwards) takes over its old entry, with all its rules,
only if the old box does not answer any more; a second box at the address
of a site that is still running is refused. A box with the identity of a
site that runs elsewhere (a cloned machine) is refused too: run `wanderlan
reset` on it first. Identities are never edited by hand: a site written
by hand with its name keeps the identity it has.

The keys **authenticate, they do not encrypt**: the traffic between the
sites is only as private as the transport network (the VPN). The VNI is
visible in every packet; it tells boxes apart but does not stop someone who
can see the traffic.

Until a site knows the identity of a neighbour (right after an update, for
a moment), their tunnel takes a VNI from the two names and comes up without
proof of identity; probes and sync are not authenticated then. Sites of
older versions run GRE and get no tunnel until they are updated (update all
sites).

### Online, offline and confirmed changes

A site that joins starts **offline**: its tunnel exists but stays down, while
the control channel already shows whether it is reachable, its round trip and
path MTU. Once everything is right, its server takes it online (or the client
itself, as its option "Changes" says); online stays
online, also across restarts, until someone takes it offline.

Every change is applied immediately and must be **confirmed** within the
commit timeout (60 s by default); otherwise the previous state comes back.
So a change that cuts you off undoes itself.

### Several networks on one box

One box can take part in several independent networks, all run by the one
daemon. The network in `/etc/wanderlan` is the **default network**; every
further one has a name and its files in `/etc/wanderlan/networks/<name>` and
`/var/lib/wanderlan/networks/<name>`: its own sites, its own identity of this
box (so its own keys and VNIs), its own invitations and its own ports.

```sh
wanderlan networks add lab                 # unconfigured: then
wanderlan --net lab                        # the setup wizard starts it, or
wanderlan --net lab join 10.0.0.1:51831 ABCDE-FGHIJ --trunk eth1
wanderlan --net lab status                 # every command takes --net (or WANDERLAN_NET)
wanderlan networks                         # the networks of this box
wanderlan networks remove lab              # reset there and gone
```

A further network gets a trunk of its own (another interface: its VLANs may
be the same as those of the default network), or it shares a trunk with
another network, then with VLANs of its own: a shared trunk port puts both
segments into one bridge, and what the earlier network uses there stays its
own. A change that would take a VLAN, a port or the breakout of another
network of the box is refused; what a change from elsewhere (the sync) would
take is left out, and the status says so (`LEFT OUT`). The ports are chosen
when a network is set up or joined: if another network of the box has the
control or tunnel port, the next free one in steps of 10 (51831, 51841, ...).
A trunk port with VLAN mappings is not shared, and only one network of a box
breaks out locally.

The tunnels of a further network carry its tag in their names (`v` and one
character instead of `vx`) and its name in their alias (`wanderlan
lab/hq`). The site names of the networks are their own: a box may be `hq`
in one network and `lab` in another.

## Everyday tasks

Keys refer to the terminal UI (`wanderlan`); every change ends with `a`
(review: the difference), `Enter` or `y` (apply) and `c` (confirm).

**Invite a site.** Sites, `i`: name, VLANs, untagged VLAN, translations and
"Changes" (who changes its tunnel later: only this site, only the new site,
or both). CLI:
`wanderlan invite --name lab --native 30 --map 40:140`. A code works once and
is valid for a day (`--valid 2h`, `--valid 7d` or `--valid never`); expired
codes are removed. Open codes with the time they are still valid: Sites, `I`
(`d` deletes), or `wanderlan invite list` / `wanderlan invite delete <code>`.
The logs name only the start of a code. Codes can be created on any site; the
new site becomes a client of that site.

**Take a site online or offline.** `o` on the site in Sites or in the
list of sites of the Overview (the Overview goes straight to the review);
or `wanderlan online <site> --confirm` / `wanderlan offline <site> --confirm`.
A site that joined with an invitation starts offline; the Overview names
the sites that are offline.

**Add or remove a site by hand.** Sites, `n` (a client of this site unless
"Server" says otherwise) or `d` (not while it has clients). CLI:
`wanderlan site add lab 10.8.0.5 --server hq --vlans 10,20`,
`wanderlan site remove lab`.

**Choose the VLANs of a site.** Sites, `e` on the site, field "VLANs"
(empty: the VLANs of the network). The VLANs of the network: VLANs (`3`),
`v`, or Sites (`2`), `m`. CLI: `wanderlan site vlans lab 10,20` (`default`:
those of the network), `wanderlan vlans native,10-50` (`all`: every VLAN).

**Give a site VLANs of its own.** VLANs (`3`), `o`: VLANs on this site's
trunk and towards its own clients, never to its server; possible even when
only its server changes its tunnel. CLI: `wanderlan own-vlans <site> 50,60`
(`none` removes them).

**Put untagged traffic into a VLAN, translate a VLAN.** VLANs (`3`), `n`:
site, source VLAN (e.g. `30`), mapped VLAN `native` (or the VLAN ID on that
site's trunk, e.g. `130`). CLI: `wanderlan map add lab 30 native`,
`wanderlan map add lab 40 140`, `wanderlan map del lab 30`.

**Let a VLAN of a client use the internet of its own site.** Breakout (`7`),
`n`: client,
VLAN, uplink (empty: the default route; `Enter` on it lists the interfaces of
this box to choose from, with their addresses and default routes) and
exceptions; `Enter` changes one, `d` removes it. The view
shows for this site where IPv4 and IPv6 leave now and the traffic. CLI:
`wanderlan breakout office 10,20 on`, `wanderlan breakout office 20 on
--uplink ens20 --except 203.0.113.0/24`, `wanderlan breakout office 20 off`;
`wanderlan breakout` shows the breakouts of this site.

**Let a client change its own tunnel, move it.** Sites, `e` on the site:
"Changes" (only the server, only the client, or both) and "Server" (none: a
server; or the site it is a client of). A site added by hand is a client of
this site, changed by it. CLI: `wanderlan manage <site> server|client|both`,
`wanderlan role <site> client <server>`, `wanderlan role <site> server`.

**Limit what one tunnel carries.** VLANs (`3`), `t` lists every tunnel with
what it carries; `Enter` limits it (e.g. `30-40`, or `none`), `d` lifts the
limit. CLI: `wanderlan tunnel-vlans dc lab 30-40` (`all` lifts it). The
tunnel of a client is limited as its option "Changes" says, one between
servers by every server.

**Use several trunk ports.** The trunk can be several local interfaces;
they are bridged like the ports of a switch and all carry the same VLANs and
mappings (the first is the main port). Settings (`8`), "Trunk", lists the
interfaces of the host: `Space` chooses one or more, `m` makes one the main
port, a name that is not there yet goes in the last row; interfaces that
cannot be a trunk port are grey with the reason (in a bridge of someone
else). A port of another segment moves here when chosen: that segment keeps
the rest, a tunnel left without ports uses the default trunk, and the window
says what changes before it is saved (the same in `wanderlan trunk`). An interface the tunnels run over is marked yellow with
their peers: as the kernel routes the tunnel packets, so a VPN with its own
routing rules (Tailscale, WireGuard) counts. It can be chosen, but bridged
it no longer carries this host's own traffic: if the tunnels drop, do not
confirm and the change is rolled back by itself (`--confirm` of the CLI
waits in that case too). Or `wanderlan trunk <this site> ens19,ens20`. A missing
further port (e.g. an unplugged adapter) is shown and left out; a loop
between two ports shuts down the further one, never the main port.

**Give a tunnel its own trunk.** Normally all tunnels share the trunk. A
tunnel can be bridged with other local interfaces instead, as a segment of
its own at this site (bridge `wl-<first interface>`, same VLANs and
mappings): only the network on those interfaces reaches the other site
through this one. So a server says for each site exactly which ports carry
it, and a client which ports are its trunk. Settings (`8`), "Trunk per
tunnel" (the same list of interfaces; nothing chosen is the default trunk),
or `wanderlan trunk <site> ens20` / `ens20,ens21` (`default` to undo).

```
hq
  ens19 ─┐
  ens22 ─┴ br0 ───────┬── tunnel ══ office
                      └── tunnel ══ lab
  ens20 ── wl-ens20 ───── tunnel ══ dc
```

**Traffic graphs.** The daemon records the traffic of its tunnels and trunk
ports (every 2 s) and every round trip of the last hour, so the graphs are
full as soon as `wanderlan` starts. What came in is drawn above the line
(green), what went out below it (magenta), each with a round scale of its
own; the title shows now, the mean and the peak. `z` switches between the
last 2 minutes, 10 minutes and the hour. The Overview shows all tunnels
together (on a tall enough terminal) and a LOAD column per neighbour on one
scale; the details of a neighbour its traffic and, below it, its round trips
with the lost probes in red.

**Watch the traffic of one VLAN.** Overview (`1`), `Enter` on a neighbour:
beside its traffic graph the VLANs of the tunnel with what comes in and goes
out now, those that carried traffic first. `Up`/`Down` chooses one, `Enter` opens it: every
port of this site with the VLAN (tunnels and trunk ports), in and out now,
bytes and packets, the MAC addresses behind each port, a graph, where the
VLAN is on the trunk (mapped or not), which tunnels carry it and where this
site passes it on. `m` shows its MAC table. CLI: `wanderlan vlan 20`.

**Start over on a site.** Setup (`6`), `R`, or `sudo wanderlan reset`: the
bridges, tunnels, all rules, the configuration and the invitations are
removed and the site is unconfigured again, like after the installation.
Join again with a new
invitation; a client that joins through another site becomes that site's
client. If the site leaves for good, delete it on its server (Sites, `d`).

**Edit the files by hand.** Edit `/etc/wanderlan/network.toml` or `local.toml`,
check with `wanderlan validate /etc/wanderlan/network.toml --local
/etc/wanderlan/local.toml`, then `sudo wanderlan apply` and
`sudo wanderlan confirm`. Edits that are not confirmed are restored and kept
as `*.rejected`; edits not applied yet when another change is confirmed (one
from another site, or one made with `wanderlan`) are kept as `*.edited`.

## Configuration

Two files in `/etc/wanderlan/`, both maintained by the daemon:

* `network.toml`: the network. A server holds the whole network; a client only
  its part of it (itself, its server, the sites below it). The daemons keep the
  files in sync.
* `local.toml`: this host only, never synchronised.

Every reference to a site is its **identity** (the public key of its box,
see [Identities and keys](#identities-and-keys)): the name of a site is
only what it is called, it may change, and two sites may have the same one.
The daemon writes the names as comments next to the identities.

`local.toml`:

```toml
self = "Ab3dK9xQ…="  # hq: which site of network.toml this host is
trunk = "ens19"     # the interface carrying the VLANs (several: ["ens19", "ens22"])

# Optional: the tunnel to dc uses a trunk of its own (a segment of its own).
[tunnels."Hq7pR2mT…="]  # dc
trunk = "ens20"
```

`network.toml` on `hq` (a server). Every site is a table
`[site."<identity>"]` with everything about it: its name, its server, its
VLANs, its mappings and the limits of its tunnels.

```toml
[network]
# vlans = "all"               # VLANs of every site without its own list
# The defaults of the sites without their own (`wanderlan settings`):
commit_timeout = "60s"        # changes are rolled back unless confirmed in time
# mtu_probe_interval = "5m"   # how often the path MTU to each peer is measured
# mss = 1300                  # fixed TCP MSS instead of measuring
# control_port = 51821        # UDP/TCP port for probes, sync and joining
revision = 12                 # maintained by wanderlan

[site."Ab3dK9xQ…="]
name = "hq"
address = "10.8.0.1"          # address in the transport network

[site."Hq7pR2mT…="]           # a second server (no `server`)
name = "dc"
address = "10.8.0.2"

[site."Zp7mW2rT…="]
name = "office"
address = "10.8.0.11"
server = "Ab3dK9xQ…="  # hq     a client of hq
changes = "server"            # only hq changes its tunnel ("client", "both")
vlans = "10,20"               # office only takes part in VLANs 10 and 20
map = { 20 = 120 }            # source VLAN 20 = VLAN 120 at office

[site."Lx4nB8qS…="]
name = "lab"
address = "10.8.0.12"
server = "Ab3dK9xQ…="  # hq
changes = "both"              # hq and lab change its tunnel
online = false                # joined, not taken online yet
map = { 30 = "native" }       # source VLAN 30 = untagged at lab
tunnel_vlans = { "Ab3dK9xQ…=" = "30-40" }  # hq: that tunnel carries at most 30-40
# VLAN 30 reaches the internet through lab's own uplink, except 203.0.113.0/24
breakout = { 30 = { except = ["203.0.113.0/24"] } }
```

(The identities are 44 characters each; shortened here.) `map` reads like
the VLAN mapping view: `source VLAN = VLAN on the trunk of this site` (or
`"native"` for the untagged traffic). The `network.toml` of `lab` contains
only `hq` (as its server) and `lab`.

Names are for people. The daemon writes, sends and compares only this form;
a site without a box yet (added by hand) has a placeholder instead of an
identity (marked with a comment) until a box joins as it. Edited by hand,
a file may name sites by their names: `server = "hq"` (a name only one site
has), `self = "hq"`, or a new site as `[site.hq]` with its address. The
daemon replaces them with the identities when it applies or loads the file
(also after `systemctl reload wanderland`) and writes it back in this form.
The forms of older versions are read the same way: `[site.<name>]` tables
(1.0.21 and later) and `[[site]]` with `name`, `[[map]]`, `[[tunnel]]`
(1.0.20 and older); the file as it was is kept as `network.toml.v1` or
`.v2`. Versions before this one read only those forms: update all sites,
until then the older ones get no changes.

### Settings

Every site sets its own settings, each on itself (`wanderlan settings`, or
Settings `8` in the terminal UI): the commit timeout, the path MTU check
and a fixed MSS in its `local.toml`, its ports in its own entry of the
network (the other sites connect there; only the site itself may change
them). The values of `[network]` are only the defaults of the sites
without their own; they cannot be changed any more (they would change the
other sites).

A setting takes effect when it is applied (in the TUI when it is saved;
`c` or `--confirm` keeps it, otherwise it is rolled back after the commit
timeout). New ports reach the other sites at once: every probe carries the
control and tunnel port of its site, so they follow right away (and back
after a rollback) and get the network with them later. The old control
port keeps answering until every peer probes the new one, also for a
client behind NAT that only learns the new port there; a peer that is
off meanwhile still finds it when it comes back, as long as the daemon
was not restarted in between.

| Key | Default | Meaning |
|-----|---------|---------|
| `network.vlans` | all | VLANs of every site without its own list. Missing, empty or `"all"`: every VLAN and the untagged traffic. Otherwise e.g. `"native,10-50"`, `"10,20,30-40"` or `[10, "20-30"]`. |
| `network.commit_timeout` | `60s` | Default time to confirm a change (10 s to 1 h). |
| `network.mtu_probe_interval` | `5m` | Default interval of the path MTU measurement (at least 10 s). |
| `network.mss` | unset | Default fixed TCP MSS (536 to 1460) instead of the measured value. |
| `network.control_port` | `51821` | Default UDP and TCP port of the daemons. |
| `network.tunnel_port` | control port + 1 (`51822`) | Default UDP port of the tunnels (VXLAN). |
| `network.revision` | `0` | Revision counter of the sync; raised by the daemon. |
| `[site."<identity>"]` | | One table per site, by the identity of its box. |
| `site.<id>.name` | | What it is called: `a-z`, `0-9` and `-`, at most 12 characters. Two sites with identities may have the same one. |
| `site.<id>.address` | | Unique IPv4 address of the site in the transport network (clients behind one NAT share it). |
| `site.<id>.server` | none | The site this one is a client of (its identity); none: a server. |
| `site.<id>.changes` | `both` | Of a client: who changes its tunnel to its server (its VLANs, mappings, the VLANs of that tunnel, breakouts, online state): `"server"`, `"client"` or `"both"`. Invitations write `"server"` unless chosen otherwise. A server has none (every server). |
| `site.<id>.online` | `true` | `false`: the tunnels of the site stay down. Sites that join start with `false`. |
| `site.<id>.vlans` | `network.vlans` | VLANs this site takes part in. |
| `site.<id>.own_vlans` | none | The site's own VLANs: on its trunk and towards its own clients, never towards its server. The site itself may always change them. |
| `site.<id>.map` | none | VLAN mappings of a client: `{ <source VLAN> = <mapped VLAN> }`. The source VLAN is the VLAN in the network (one of the VLANs of the site, not 1), the mapped VLAN its ID on the site's trunk or `"native"` (untagged), e.g. `{ 30 = "native", 40 = 140 }`. At a server: a warning (new ones are refused). |
| `site.<id>.tunnel_vlans` | none | The most the tunnel to another site (its identity) carries (on top of the VLANs of both sites), e.g. `{ "Hq7pR2mT…=" = "30-40" }`; `"none"`: no VLAN at all. At one of the two sites. |
| `site.<id>.control_port` | `network.control_port` | UDP and TCP port of this site's daemon. Only the site itself changes it (`wanderlan settings control-port`). |
| `site.<id>.tunnel_port` | its own control port + 1; without one, `network.tunnel_port` | UDP port of this site's tunnels; a tunnel through NAT also sends from the one above. Only the site itself changes it. |
| `site.<id>.breakout` | none | [Local breakout](#local-breakout) per VLAN of a client (not of a server; its ID in the network; untagged: 1): `{ <VLAN> = { uplink = "<interface>", except = [<networks>], upnp = true } }`, all optional, e.g. `{ 10 = {}, 20 = { uplink = "ens20", except = ["203.0.113.0/24"], upnp = true } }`; `upnp`, `natpmp` (default `true`): see [UPnP](#upnp-and-nat-pmp-of-a-breakout). Older sites do not read a network with it: update all sites first. |
| `self` (local) | | Which site of `network.toml` this host is (its identity). |
| `trunk` (local) | | The interface carrying the VLANs, or several (`["ens19", "ens22"]`, bridged like switch ports, the first is the main port). |
| `tunnels."<identity>".trunk` (local) | `trunk` | A trunk of its own for the tunnel to that site: one interface or several. A port belongs to one segment. |
| `commit_timeout` (local) | `network.commit_timeout` | Time to confirm a change on this site (10 s to 1 h). |
| `mtu_probe_interval` (local) | `network.mtu_probe_interval` | How often this site measures the path MTU (at least 10 s). |
| `mss` (local) | `network.mss` | Fixed TCP MSS (536 to 1460) on this site's tunnels instead of the measured value. |
| `rps_transport` (local) | `"off"` | Spread the receive work of the interfaces the tunnel packets come in by over the cores (RPS): `"off"`, `"on"`, `"auto"` (measured with the peers, see [Performance](#performance)). |
| `rps_trunk` (local) | `"off"` | The same for the trunk ports: `"off"` or `"on"`. |
| `rps_tunnel` (local) | `"off"` | The same for the tunnel interfaces, after the packets are unpacked (spreads the flows inside a tunnel through NAT): `"off"`, `"on"`, `"auto"`. |
| `skip_conntrack` (local) | `"clients"` | Which tunnel packets skip connection tracking where it is loaded: `"clients"` (on a site with clients those that come in at its tunnel port, from clients and servers alike), `"all"` (on a server every tunnel packet, both ways), `"off"`. |
| `fragments` (local) | `"auto"` | Where IPv4 packets too large for the path are split: `"auto"` (by this box towards the peers whose path loses fragments, else the tunnel packets outside), `"inside"` (by this box towards every peer whose path is smaller than a full frame), `"outside"`. See [MTU and MSS](#mtu-and-mss). |
| `shape` (local) | `"off"` | A shaper (`cake`) on every tunnel of this site: `"off"`, `"auto"` (90 % of what was measured through each tunnel towards its peer) or a rate such as `"500mbit"`, `"1.5gbit"`. See [Performance](#performance). |
| `breakout_fastpath` (local) | `"on"` | The fast path of the [local breakouts](#local-breakout) of this box: their established connections skip connection tracking, routing and the firewall rules of the box until they end or have been idle for 30 s. `"on"` (where the kernel has flowtables), `"off"`. |

Every file is checked when it is loaded or applied; problems are reported
with file and line:

```
network.toml:24: error: site "office": vlans: VLAN ID 5000 is outside 1-4094
network.toml:26: error: map #2: source VLAN 60 is not one of the VLANs of site "office" (10,20)
```

Identities and addresses are unique (names too for sites without a box
yet), servers are existing sites and never form
a circle, mappings use VLANs of their site (at most one native mapping
per site, no mapped VLAN used twice, no source VLAN mapped twice per site),
`self` exists, and unknown keys are errors (typos). Older files load
too: `role` and `hub` (wanderlan 0.1) are ignored with a warning, and in the
old form (`[[site]]`) a site with `managed_by` but without `uplink` is a
client of its manager. `managed_by` and `self_managed` (before `changes`)
become `changes`: a manager alone `server`, with `self_managed` `both`, the
site itself `client`, none `both`.

## How it works

### On each site

The daemon creates, and removes again whenever the service ends (a stop,
an update, a crash or a kill: systemd then runs `wanderland --cleanup`, and
once more before every start in case that could not run):

* `br0`: a bridge with VLAN filtering, STP off, no default VLAN and no
  netfilter calls of its own (if `br_netfilter` is loaded, e.g. by Docker,
  with `net.bridge.bridge-nf-call-iptables = 1`, untagged frames still pass
  iptables; the daemon warns about it), counting the traffic per VLAN and port
  (`vlan_stats_per_port`), with the trunk as a port. The kernel takes the
  counters only from a new bridge, so a bridge of an older version is built
  anew once (a short interruption); on a kernel without them the bridge
  stays as it is and the traffic per VLAN is not shown;
* `wl-<interface>`: the same for every further trunk ("trunk per tunnel");
* `vx<identity>`: a VXLAN tunnel, named by the start of the identity of
  the peer (13 characters of base32, `vxk3fa…`; `ip link` shows its
  alias `wanderlan <peer>`; a peer of an older version without an identity:
  `vx-<peer>`), so a rename keeps it and two peers with the same name have
  their own (UDP 51822, the VNI of the two identities,
  no learning, no DF outside, a UDP checksum only over Ethernet, MTU 1500) to its server,
  to each of its clients and, on a server, to every other server. It sends
  from any address of the box; where to is its default FDB entry
  (`bridge fdb show dev <tunnel>`: `00:00:00:00:00:00 dst …`), for a client
  behind NAT the address and port its packets come from. In `nat` mode
  both ends send from the tunnel port, otherwise from a port per
  connection. The ports between servers are `isolated` (split horizon: a
  frame from one server is never forwarded to another server); the ports of
  clients and uplinks are ordinary ports, a tree that is loop-free by itself;
* the VLANs of the site on the trunk (VLAN 1 untagged as the native VLAN) and
  on every tunnel the VLANs both ends take part in;
* on the trunk ports, the tunnels and the uplinks, at most one BPF program
  per interface and direction,
  on a TCX link (kernel 6.6 and later: called straight from the hook of
  the interface, after the TCX programs of other software there, before
  every filter of tc; the link and its program pinned in
  `/sys/fs/bpf/wanderlan` as `<ifindex>-<i|e>` and `<ifindex>-<i|e>-prog`)
  or else on its `clsact` qdisc (tc priority `0xc200`, handle 1, direct
  action), that does everything wanderlan does there: the VLAN mappings of a trunk
  port; on a tunnel, clamping the MSS of TCP SYNs (both ways) and splitting
  the packets; on the way out of a tunnel through NAT, its source port
  (`nat=51822`: the VXLAN interface sends from the tunnel port or the port
  above, as Linux includes the upper end of a port range since March 2026;
  the program gives every packet a flow hash from which the kernel picks
  the tunnel port); on the way in of every uplink (an interface that is up,
  with an IPv4 address, not the loopback, not of wanderlan and no port of a
  bridge, bond, team or Open vSwitch, but maybe of a VRF: the bridge or bond
  itself; not where a classic `ingress` qdisc or a filter of other software
  is in its place, which the log says once), the keepalives of the clients (`learn=51822`, `l3`
  on one without an Ethernet header such as WireGuard or PPP; a frame longer
  than a keepalive can be, 150 bytes, costs it a comparison): their source
  address and port go into a map of the daemon (`wl_learn`, by tunnel port
  and VNI, with the time of the last one); there too, with `rps_tunnel`,
  the flow hash of the tunnel packets is cleared (`rehash=51822`, see
  [Performance](#performance)), and on every box with tunnels the ECN of
  a tunnel packet reaches the tagged frame inside (`ecn`: the kernel
  combines the ECN of the outer and the inner header as RFC 6040 says only
  for untagged frames, and every frame through a tunnel has a tag; so a CE
  that a queue on the way set outside goes into the IPv4 or IPv6 header
  behind the tag, an outer ECT(1) makes an inner ECT(0) ECT(1), an inner
  Not-ECT packet under CE is dropped, and the outer ECN bits are cleared;
  a frame without ECN bits outside costs it reading two bytes; on the way
  into the tunnel the kernel takes the inner ECN outside already); on the
  way out of a tunnel of a site that passes VLANs on between servers, its split horizon
  (`split=2`: frames of the VLANs of its groups that came in through
  another tunnel of the group, here from two, go no further, see
  [Loops](#loops)); on the way out of
  the other ports of the bridge of a trunk in one switch network with a
  peer, the broadcast flag in its DHCP requests (`dhcp=ens19.30`, see
  Troubleshooting, "DHCP replies get lost"). What it does is constants in
  its code, so a frame it has nothing to do with leaves after a comparison
  or two, and goes on to the programs and filters after it (of other
  software); a change loads a new program that replaces the old one in
  place (`BPF_LINK_UPDATE` of its TCX link, with the program in place as
  the old one; on cls_bpf a replace of its filter). `wanderlan status`
  (`BPF programs:`, per interface and direction, `tcx` or `cls_bpf`) shows
  it with what it does, `wl i… vlan=20x,30x,130>30` (the direction, the
  hash of what it does, then each part: here the VLAN rules) or `wl e…
  mss=1406/1386 frag=1446`; on cls_bpf `tc filter show dev <interface>
  ingress|egress` shows that name too, on TCX `bpftool net show` lists the
  link; `bpftool prog show` names the programs `wl_i_…` and `wl_e_…`
  (the hash: the daemon keeps what they do in
  `/run/wanderlan/tcx-names`, for one that starts while they are there).
  A TCX link goes with its last reference, hence the pins: the programs
  stay while the daemon restarts, as filters do; a daemon that starts uses
  a pin only where its link is a TCX link of that interface and direction
  that the kernel lists there (the pin of an interface that is gone, or of
  an index another one has now, goes). Frames split,
  Packet Too Big sent and frames the VLAN rules drop are counted per
  interface into a map of the daemon (`wl_count`, one value per CPU; the
  status shows them). On cls_bpf a filter of other
  software in that place, or a classic `ingress` qdisc instead of
  `clsact`, is left alone (the mappings of that port, or the split horizon
  of that tunnel, then stop with an error that says so); a TCX link takes
  no such place. The qdisc goes
  with the last program where nothing else is on it, on an uplink too:
  an empty `clsact` qdisc other software added there goes with it (an empty
  one does nothing, and wanderlan leaves nothing behind). The
  filters of older versions (flower rules recognised by their action cookie
  `wl:…`, `wl-vlan …`, `wl-frag-…`) are removed or replaced with the next
  reconcile, after the program is in place (flower rules that would run
  after it before; those that translate VLANs before a TCX program, after
  which they would run). A program found the other way (TCX or cls_bpf) by
  a daemon that decided otherwise moves: at once where not both translate
  VLANs (the new one first; every other part does the same to a frame
  twice), else the old one first (a gap of a millisecond or so; translated
  twice, a frame could land in another VLAN). Right before it a small
  program of wanderlan may be there for a while, which looks and lets
  every frame pass: the counter of a speed test on a tunnel (`wl speed
  …`), the marker of the switch check on a trunk (`wl marker …`, at most
  2 s every 30 s) and its DHCP watch on a trunk and its tunnels (`wl watch
  …`, while the trunk is in one switch network with a peer). On TCX each
  is a link of the daemon right before the program of wanderlan (first
  where there is none), not pinned: it goes with the daemon. On cls_bpf
  it is a filter at `0xc1ff` (handles 1, 2, 3); one a stopped daemon left
  goes with the next reconcile;
* no nftables table `bridge wanderlan` any more. What 1.1.x had there (the
  split horizon `wl split`, the MSS clamping in chain `wl-mss`, the
  broadcast flag of DHCP requests `wl dhcp-bcast`, on some kernels the VLAN
  translation) goes with the next reconcile: after the programs that do it
  now are in place, the VLAN translation before the programs that
  translate;
* with a [local breakout](#local-breakout), per VLAN and segment a veth
  pair: `wlbp<vid>` is a port of the bridge (only in that VLAN, untagged,
  with a static forwarding entry), `wlbo<vid>` its other end in the IP stack
  of the box (MAC `02:77:6c:…`, address `192.0.0.8/32`, the IPv4 dummy
  address of RFC 7600, as the sender of its ARP requests, so no real
  address gets into the caches of the devices). The BPF program of the
  trunk port rewrites the destination MAC of the frames that come in with a
  public destination to that of `wlbo<vid>` (`bo=44`: the VLANs; IPv6 only
  to a router of the VLAN, which it and the programs of the tunnels learn,
  `gw6=44`, into a map of the daemon, `wl_rtr6`), so the bridge delivers
  them there instead of to the tunnel; only once everything else of the
  breakout is in place, and it stops before that goes. The programs of the
  tunnels and trunk ports on the way out (`bodrop`) keep everything of the
  breakout away from the tunnels (a frame for a router, even while its port
  is gone, or one from its port), let only its answers, ARP and neighbour
  discovery (and SSDP of its own UPnP) reach the trunk ports, and hide the
  SSDP of the gateway of the network from a VLAN with UPnP of its own; that
  of `wlbp<vid>` lets only the frames from a trunk port to its router
  through. The table `inet wanderlan-breakout` marks their connections,
  clamps the MSS and masquerades them; the table `bridge
  wanderlan-breakout` of 1.1.x goes with the next reconcile, once the
  programs are in place. The answers find
  `wlbo<vid>` by their mark (routing rules and tables of protocol 87, so the
  box never needs to know the addresses of the VLAN; a chosen uplink gets a
  table with its default route). Forwarding is switched on where it is
  needed (IPv4 on `wlbo*` and the uplinks, IPv6 for the whole box: the
  kernel has no switch per interface; `accept_ra = 2` on the uplinks, so
  they keep their router advertisements); what was changed is written down
  first (`/var/lib/wanderlan/breakout-sysctl`) and put back when the
  breakout ends or the service stops. The unit may write
  `/proc/sys/net/ipv{4,6}/conf` for that, the rest of `/proc/sys` stays
  read-only. All of it runs in the kernel; only the breakout traffic is
  connection-tracked;
* where connection tracking is loaded and tunnel packets skip it
  (`skip_conntrack`): the nftables table `ip wanderlan`, only its `notrack`
  rules. What 1.1.x had there besides (the rules `wl learn` with their sets
  `ep-<tunnel>` and gates, `wl fixed` for the source port) goes with the
  next reconcile, after the programs that do it now are in place;
* with `shape` (see [Performance](#performance)): a `cake` root qdisc on
  each tunnel interface, handle `574c:` (`tc qdisc show dev <tunnel>`:
  `qdisc cake 574c: root … bandwidth … besteffort … nonat`). It goes with
  the tunnel, and with `shape = "off"`; a root qdisc with another handle
  is someone else's and is never replaced or removed.

Everything it creates carries the interface alias `wanderlan` (a tunnel
`wanderlan <peer>`); foreign interfaces are never touched (a foreign `br0`
or `vx*` stops the
configuration with an error). After a restart it adopts what is there
without changes, but the programs that use a map of the daemon that loaded
them (those that learn where the clients are, those that learn the IPv6
routers of a breakout or send IPv6 to them; the maps are not pinned, only
the TCX links): a new daemon puts its own in their place, all that share a
map. After a topology
change it flushes the learned MAC addresses, again after 10 s and 30 s
while the other sites follow.

### Synchronisation

The daemons talk to their tunnel neighbours over UDP on the control port
every 5 s: reachability, round trip, path MTU and the revision and
fingerprint of their configuration. Every probe carries a tag of the probe
key and every answer one over the nonce of its request, so an answer proves
that the neighbour holds its key now; between sites that know each other's
identity the configuration is fetched with an authenticated exchange
(`SYNC`), otherwise (a site of an older version, or one that does not know
the other's identity yet) as before. Each neighbour is told the version it
should have: servers and the uplink the whole configuration of this site, a
client only its own part. A site that sees a newer version fetches it over
TCP and applies it; a server that sees changes of one of its clients fetches
the client's part and takes over what the client is responsible for (itself,
the sites below it, the network settings), checked against the rights of the
client and of the sites below it (their changes come through it). Changes
received this way are confirmed automatically as soon as a neighbour answers
with them in effect. A newer revision with the same content (a change
elsewhere in the network that does not concern this site) is taken over
without applying anything.

If a server cannot take over a change of its client (e.g. a new client with a
name that is already used in the network), it marks the client as `refused`
and tells it why. After 15 s the client takes the server's configuration
back and shows the reason in its overview and in `wanderlan status`. A
refused configuration is not fetched again for 10 minutes.

A change that is based on an outdated revision is refused ("wait for the
sync, reload and try again"). Changes made at two servers at the same time
(neither knew the other's yet) are put together: every network carries the
fingerprints it was made from, so a server that gets a newer network lacking
its own change merges both, setting by setting and site by site; where both
changed the same, the newer one's is kept, and the log names it. If where
both started is not known any more (e.g. after a restart), the newer network
applies and the change made here is kept in `network.toml.lost-<revision>`
with a warning. A client sends its change to its server before it fetches a
newer network, and a change made on an older view is put onto the current
one.

`systemctl reload wanderland` (SIGHUP) takes the files as confirmed, without
a countdown and rollback. A file edited by hand with the revision it had gets
the next one, so that it reaches the other sites; a file with a lower
revision (an old copy put back) takes the network of the peers instead.
Invalid files change nothing; the log and the journal say why. While a change
waits for confirmation a reload waits too: once the change is confirmed, the
edit is put onto it (if both changed the same, the edit is kept as
`*.edited` instead), or after a rollback the files are read as they are.

### MTU and MSS

The daemon measures the path MTU to every neighbour by binary search with UDP
probes that have the DF bit set: at start, every `mtu_probe_interval` and
when a neighbour becomes reachable again. TCP SYNs (and SYN-ACKs) entering
or leaving a tunnel port are clamped to

`MSS = path MTU − 20 (outer IP) − 8 (UDP) − 8 (VXLAN) − 18 (Ethernet + VLAN tag) − 40 (inner IP + TCP)`

(IPv6: 20 bytes less; ports without a measurement use the smallest measured
path). The BPF program of the tunnel does it, both ways (`wanderlan
status` shows `mss=1406/1386` at the tunnel, IPv4/IPv6). SYNs that
arrive through a tunnel for the box itself and the packets the box routes
into the bridge are clamped too (harmless: the value fits the tunnel); the
SYNs the box sends itself are not. A kernel without BPF (`wanderlan
kernel`) clamps nothing. Larger packets still arrive, also with DF set: the
tunnel packets are fragmented on the way (no DF outside) and put together
at the other end.

MSS clamping only reaches TCP that the box sees in the clear. UDP (a VPN of
the devices such as IPsec/ESP or WireGuard, QUIC, video calls) and ping have
no MSS, and TCP inside a VPN is encrypted: their packets depend on the
fragments. Some paths lose them (a NAT, a firewall, a provider), and then
every packet whose tunnel packet is larger than the path is lost, without
a word to the sender. The box finds such a path: after each measurement of a
path smaller than a full frame it sends one more probe of a full frame
without DF. If it gets no answer, it logs `Fragmented packets to "<peer>"
are lost on the way` and from then on splits the IPv4 packets towards that
peer itself: a packet larger than the path MTU − 54 (1446 bytes on a path
of 1500) leaves as two IPv4 fragments (DF cleared, as VPN gateways do), each
of which fits the tunnel; the destination puts them together. The fragments
keep the hash of their flow, so the tunnel sends them from the source port of
the flow's other packets (the same receive queue at the peer, no
reordering). This runs in
the kernel, in the BPF program on the tunnel interface (`wanderlan status`
shows `wl e… frag=1446` at the tunnel, egress); a packet that fits costs one
comparison. The status says it at the tunnel (`wanderlan status`, the peer
details of the terminal UI), and the log when the path heals. The setting
`fragments` decides it per box (`wanderlan settings fragments …`, Settings
`8`): `auto` (the default) as described, `inside` towards every peer whose
path is smaller than a full frame, `outside` never.

IPv6 may only be split by its sender. Towards such a peer the box answers an
IPv6 packet too large as an IPv6 router does: it does not send it on, its
sender gets an ICMPv6 Packet Too Big with the size (as if from the
destination) and sends smaller (UDP and ping fragmented by the sender, TCP
with a smaller MSS). TCP needs none of it: its MSS is clamped, every segment
fits. Not split, fragmented outside as before: IPv4 with options, and UDP
or TCP of a VM or container on the same host as the box whose checksum its
network card still computes. A kernel without BPF (`wanderlan kernel`)
fragments outside only; the status says so.

The program counts what it does there, per tunnel: `wanderlan status` shows
`frames split 12, Packet Too Big sent 3` below the note at the tunnel (the
peer details of the terminal UI: `Counted`; `--json`: `split_frames`,
`ptb_sent`), each frame once however many parts it became. The counters run
from when the daemon put the program in place and go with it. After a
restart of the daemon they are not known (`-`, `null`) until the program
changes: the program in place still counts into the map of the daemon
before, and is not replaced only for that. A frame that fits passes as
before; a count costs a lookup and an update of a BPF map.

The programs are checked on the kernels of Raspberry Pi OS (Pi 3/4/400/Zero
2/CM4 and Pi 5; 5.15, 6.1, 6.6, 6.12, 6.18), Debian 12 and 13 and Ubuntu
24.04 (arm64), each booted in QEMU with its own verifier and JIT, loaded
with only the capabilities of the service, in both variants (through
helpers and directly; the direct one without and with `CAP_PERFMON`):
`scripts/pi-kernels.sh` says per kernel which way the daemon takes there.
`wanderlan kernel` says it for the kernel of the box (run as root), and
`wanderlan status` and Settings (`8`) of the terminal UI the way the
daemon took, why, and the programs that fell back to helpers. (The
kernels of Raspberry Pi OS 11, 5.15 and 6.1, are built without the VLAN
filtering of the bridge, which wanderlan needs; there only the programs are
checked.)

### Performance

What limits the throughput is mostly the box, not the tunnel. Four
settings of each site (`wanderlan settings`, Settings `8`) tune it; all of
them only change the box itself:

* **`rps_transport`** (`off`, `on`, `auto`; default `off`): a network card
  with one receive queue (a Proxmox VM without "Multiqueue", many small
  boxes) does all the work of what it receives on one core: unpacking the
  tunnel packets, the bridge, filters. RPS spreads that over the cores. On
  real hardware it can double the throughput; in a VM every hand-off
  between cores is an expensive interrupt, and with two vCPUs it cost a
  third (measured: 450-520 instead of 750 Mbit/s, many retransmits; that
  was before the calibration used frames that fit the path, with frames
  split outside, and is to be measured again). `on` spreads it on the
  interfaces the tunnel packets come in by. `auto` measures it: whenever a
  tunnel comes up (the client towards its uplink, between servers the one
  with the smaller identity starts; each tunnel at most every 10 minutes by
  itself), both boxes measure their receive rate through it with RPS off
  and on, three times each (about 30 s of full load on the transport),
  with frames that fit the path (where full ones would be split outside,
  their parts would all land on one core: RPS spreads IP fragments by
  their addresses only). A card carries the tunnels to several peers and
  RPS is one setting of the card: each tunnel's measurement is kept, and the card
  keeps RPS on only if it brings at least 10 % more over all its tunnels
  and no tunnel loses more than 10 %; a tunnel that is down does not count
  meanwhile, one that is removed drops out. Each box decides for itself
  from what it received; a box not on `auto` is not switched by the
  measurement of a peer, but it still starts it where it is the side that
  starts (`auto` on one end is enough; on neither, nothing is measured).
  One calibration at a time per box. `wanderlan tune <site>` (or `t` on the
  peer in the terminal UI) measures again; the status and the terminal UI
  show while it runs and what it kept.
* **`rps_trunk`** (`off`, `on`; default `off`): the same for the trunk
  ports. A measurement between the boxes does not show their part, so
  there is no `auto`: compare with `wanderlan speedtest`.
* **`rps_tunnel`** (`off`, `on`, `auto`; default `off`): RPS on the tunnel
  interfaces (`vx…`, each with one receive queue), for the work after a
  packet is unpacked (the bridge, the trunk, tc), spread by the flows
  inside. It is for a tunnel through NAT: all its packets have one outer
  source port, so the receiving box takes them on one receive queue and
  one core, which neither more queues nor `rps_transport` change. A direct
  tunnel has a source port per flow and is spread by the transport
  already. For it, the BPF program on every uplink clears the flow hash of
  the tunnel packets as they come in (`wanderlan status` shows
  `rehash=<port>` in the program of the uplink, ingress; RPS of the
  transport picked its core before, so that stays): the kernel keeps a
  hash of layer 4 when it unpacks a packet, and every frame of the tunnel
  would keep that of its one outer flow. The
  unpacking itself stays on the core the packet came in on. `on` sets RPS
  on every tunnel interface; `auto` measures it with the peers as
  `rps_transport` does, in a second round right after that of the
  transport and on top of what it kept (about 30 s more; while the
  transport is measured, RPS of the tunnel interfaces is off), and keeps
  it per tunnel only where it brings at least 10 % more. Not every
  combination of both is measured: that would take twice as long again.
  An older peer does not know this measurement: its tunnel interface is
  left as it is.
* **`skip_conntrack`** (`clients`, `all`, `off`; default `clients`): see
  "Clients behind NAT".
* **`shape`** (`off`, `auto` or a rate like `500mbit`, `1.5gbit`; default
  `off`): a shaper on every tunnel of this site, slightly below what the
  tunnel carries. Where a buffer on the way is the bottleneck (the tap
  device of a busy VM host towards the receiving VM, a slow uplink), TCP
  with CUBIC fills it until it overflows, and the losses come in bursts:
  retransmit storms that more cores or queues do not cure. With a shaper
  the queue is in this box instead: a `cake` qdisc on the tunnel interface
  (`bandwidth <rate> besteffort nonat`) queues per flow and, with COBALT
  (CoDel's way), drops early and few; where both endpoints of a connection
  negotiated ECN it marks the packets instead of dropping them (wanderlan
  cannot switch ECN on: that is up to the end devices). It costs a little
  of the peak throughput (the rate is below the capacity, and each packet
  goes through the qdisc). `auto` shapes each tunnel to 90 % of what was
  measured through it towards its peer: by `wanderlan speedtest <site>`
  started on either box, and by the calibration where `rps_transport` or
  `rps_tunnel` is `auto` (also `wanderlan tune <site>`; with RPS fixed at
  both ends, the defaults, it measures nothing) (the box that measures
  tells the peer what it received; an older peer does not take that); the
  latest measurement counts, kept for the next start of the daemon
  (`measured.json` in the state directory). A tunnel not measured yet has
  no shaper (the status says `not measured yet`); towards a client, start
  the test on the client. While a test sends through a tunnel, from either
  side, its shaper is lifted (else the test would measure the shaper),
  and it comes back 10 s after the last test. Where it cannot be lifted
  (or not within 5 s), what the test measured is not taken (the log says
  so), and a peer that cannot lift its own refuses to send for the test. A
  fixed rate shapes every tunnel alike.
  The rate counts the frames in the tunnel as they leave the interface
  (Ethernet frames without the VLAN tag the tunnel adds, as the speed test
  counts them), with no overhead for the outer headers (no `overhead`
  keyword; with full frames the tunnel packets are about 3 % larger: IP,
  UDP and VXLAN around each frame).
  The BPF programs of the tunnel run before the qdisc; both stay as they
  are when the other changes. Where the kernel has no cake (module
  `sch_cake`; `wanderlan kernel`), the setting has no effect, and the log
  and the status say so; a root qdisc of someone else on a tunnel is left
  alone (the log and the status say that too). `wanderlan status` shows
  each tunnel's shaper with what it dropped and marked, `wanderlan perf`
  what it dropped and marked while watching.

RPS only touches cards with one receive queue, on a box with more than one
core, where nobody set it before; the old value comes back when the
setting goes back to `off` and when wanderlan stops or resets (after a
crash or a kill: by the cleanup, from `/var/lib/wanderlan/rps-before`).
A transport that is a VLAN interface or a bond takes no RPS itself (the
kernel hands their frames on from the card they came in on, after its RPS):
`rps_transport` sets the cards below it, and `wanderlan perf` reports their
queues.
More queues
are better than RPS: in a Proxmox VM "Multiqueue" = number of vCPUs on the
network devices.

Packets are also split outside: a full Ethernet frame needs a path MTU of
1554 bytes (1500 + 18 Ethernet and VLAN + 8 VXLAN + 8 UDP + 20 IP); on a
smaller path every such frame becomes two packets. TCP is clamped below
that, UDP (streaming, games) is not. Where the transport can take it (a
LAN: jumbo frames on the switch, the Proxmox bridge and the VM network
device), an MTU of at least 1554 avoids it.

`wanderlan perf` watches the box for a few seconds (best during a transfer)
and names what limits it, with what helps: the network work, hard
interrupts and steal time of each core, every drop it can see (the backlogs
of the cores, the transport, trunk and tunnel interfaces, fragments that
were never put together), lost TCP segments of the box, the receive queues,
a tunnel through NAT that carries most of the traffic (its packets all go
to one queue and one core of the receiver; `rps_tunnel` spreads what comes
after the unpacking), an endpoint on the box itself
and the CPU type of a VM. `wanderlan speedtest <site>`
measures the throughput to a peer both ways: TCP between the boxes over
the transport network, and frames through the tunnel (full ones and,
where they are split, ones that fit), with the busiest core of the
receiver. The frames are untagged IPv4/UDP in 64 flows, like real traffic:
the bridge of the peer drops them at the tunnel port, they never reach a
LAN. The receiver counts them before, in a small BPF program on the
ingress of its tunnel interface that is there only while the test runs
(right before the program of wanderlan: a TCX link `wl_speed`, on
cls_bpf `tc filter show dev <tunnel> ingress`: `wl speed …`), so counting
costs it next to nothing; without BPF a
packet socket counts them. Towards a client, start it on the client (also
`wanderlan tune`).

A change to the datapath is measured with `scripts/bench.sh --ref <before>
--ref <after>` (two sites in Docker, see Development): TCP with one and
several flows, packets per second with small UDP datagrams in several flows
(offloads off, so that every packet costs what it costs), the CPU of every
core, and every drop on the way; per measurement it says whether the
difference stands out of the noise. `scripts/bpf-cost.sh` gives what each
block of the BPF programs costs per packet on the kernel of the box, in
both variants (through helpers and directly), and what the program of a
trunk port costs per frame on a veth pair without and with a tap (cloned
frames, which a program that writes directly copies first), as a filter of
cls_bpf and through a TCX link, round by round right after each other
(`--veth`: only that, to repeat it).
`scripts/bench.sh --ref . --ref . --access-a helper` compares the variants
on one build: A with `WANDERLAN_BPF_ACCESS=helper`, B as the daemon
decides.

`scripts/vm-bench.sh` measures in VMs on KVM like a Proxmox setup (QEMU in
a container, virtio-net with vhost; one queue, receive rings of 256 and the
CPU model `qemu64` unless `--queues`, `--vcpus`, `--rx-ring 1024` or `--cpu
host` say otherwise; with `--endpoint-on-box` the receiver is the box
itself) and shows where packets are dropped: in the backlog of a guest, at
its interfaces, or at the tap of the host when a guest does not keep up.

#### Measuring and setting up a VM

Measure between devices behind the trunks, not on the boxes: an iperf3 on a
box itself costs it every segment twice (as router and as endpoint), and
the box shares its cores with it. During such a transfer `wanderlan perf`
on both boxes names what limits them; `wanderlan speedtest <site>`
measures the tunnel between the boxes alone; `wanderlan tune <site>`
measures RPS off and on again.

In a Proxmox VM most of the limits are the VM's:

* **Multiqueue** = number of vCPUs on each network device (Hardware →
  Network Device → Advanced): with one queue, one vCPU takes every packet.
* **CPU type `host`** (Hardware → Processors → Type; at least
  `x86-64-v2-AES` where the VM moves between different hosts): the generic
  types (`kvm64`, `qemu64`, "QEMU Virtual CPU") lack AES-NI, AVX and PCID;
  without PCID every system call and interrupt flushes the TLB under PTI.
* **A receive ring of 1024**: Proxmox gives the virtio devices one from
  machine version 7.1 on; `qm showcmd <vmid> --pretty | grep queue_size`
  shows it. With an older machine type: a newer one, or `qm set <vmid>
  -args '-global virtio-net-pci.rx_queue_size=1024'`. The transmit ring
  stays at 256 with the tap backend (QEMU takes no more there).
* **The tap device on the host**: `ip -s link show tap<vmid>i<n>` (`net0`
  is `i0`). TX drops there are packets the guest did not take in time; the
  VM does not see them, only the retransmits they cause.
* **vhost** on (the default for virtio): the host's kernel moves the
  packets, not QEMU.
* **BBR at the endpoints**: on the devices that send (not the boxes),
  `net.core.default_qdisc=fq` and `net.ipv4.tcp_congestion_control=bbr`.
  CUBIC slows down hard at every single drop, BBR does not.

#### Hardware acceleration

What a network card takes over of the tunnel packets depends on the
interface they leave by and on the card below it. wanderlan sets nothing
for it; `wanderlan perf` shows what applies (see below).

* **A VPN as the transport** (WireGuard, a tun or tap device, PPP): no
  offload of a network card applies to the tunnel packets inside it.
  WireGuard segments and checksums them in software and spreads its crypto
  over the cores; a VPN in user space does all of it there.
* **Small boards** (Raspberry Pi 4 and 5: `bcmgenet`, `macb`; RK3328 like
  the NanoPi R2S: `stmmac`; USB adapters with `r8152`) have no tunnel
  offloads: the CPU segments and checksums every tunnel packet.
* **Server cards on a plain transport** (ice, i40e, mlx5, some ixgbe):
  every VXLAN socket announces its port to the cards that keep a table of
  UDP tunnel ports, so 51822 gets there by itself while the table has room
  (`ethtool --show-tunnels <card>`). Such a card segments the tunnel
  packets (tunnel TSO), checks their inner checksums and spreads them over
  its receive queues by their inner flows (inner RSS), which also spreads
  a tunnel through NAT (one outer source port) on the receiving box.
  Behind a VLAN interface, bond or bridge the cards below it count.
* **A VM with virtio**: a guest hands unsegmented tunnel packets to its
  host from Linux 6.17 on, where the host offers it (`host_tunnel`, QEMU
  10.2). A guest kernel 6.18.y or 7.1+ is needed (6.17 and 7.0 lack the
  fix 86c51f0f2313 for the checksums of tunnel packets that are not
  segmented); Debian 13's 6.12 has none of it. Proxmox VE turns
  `host_tunnel` off from machine type 11.0+pve1 on and offers it per
  network device: `host-tunnel=1`, with a QEMU machine type of 10.2 or
  newer.
* **The outer UDP checksum**: a tunnel whose packets leave by an Ethernet
  interface carries one (the card computes it); the receiving kernel takes
  the sum over the whole packet from the card's check of it, so the inner
  TCP checksum costs no pass over the data of its own. Through WireGuard,
  PPP or tun the tunnels are made without one: WireGuard would compute it
  in software and gain nothing. So they are where the cards segment tunnel
  packets only without one (`tx-udp_tnl-segmentation` on,
  `tx-udp_tnl-csum-segmentation` off): with it the CPU would segment them.
* **The fast path of a [local breakout](#local-breakout)** (an nftables
  flowtable) forwards established connections past connection tracking,
  routing and filtering, in software: a veth pair is on the way, and no
  card offloads a flowtable through one.

wanderlan uses no tc flower, switchdev or XDP:

* **tc flower and switchdev** (unpacking VXLAN and forwarding in the
  card's eSwitch) need cards with an eSwitch and take the frames past the
  bridge and the BPF programs of wanderlan: MSS clamping, the VLAN
  mappings, the learning of clients and the breakout would be gone for
  every offloaded flow.
* **XDP** has no bridge, no unpacking of VXLAN with GRO and no IP stack for
  the breakout; all of that would have to be built again in BPF, and of
  the small boards only `stmmac` has native XDP (`bcmgenet`, `macb` and
  `r8152` do not).

`wanderlan perf` names, per interface the tunnel packets leave by (with
the peers whose tunnels do, where there are several), whether it is a VPN,
a virtual interface without a card of this box (a container), or which
cards are below it with their driver; whether they segment tunnel packets
(also with an outer UDP checksum) and whether the tunnel port is in their
port table. Advice comes only where it helps: a port table without the
tunnel port (it may be full), tunnel offloads offered but switched off
(`ethtool -K`), a virtio device whose host does not segment for it.
`wanderlan perf --json` has the same in `offloads` (`interface`, `peers`,
`driver`, `l3`, `tunnel_tso`, `tunnel_csum_tso`, `port_known`,
`rx_queues`).

### Loops

The network itself is loop-free: split horizon between the servers, a tree
below them. With limits per tunnel the rule is the same per VLAN: the
tunnels that carry it fall into blocks (parts in which every two tunnels
lie on a common cycle); a site passes a VLAN on only between tunnels of
different blocks, so a frame crosses each block in one hop and never comes
back. Usually the kernel's `isolated` port flag does this; a site that
passes VLANs on between servers drops those frames in the BPF programs of
its tunnels instead, on their way out (`wanderlan status` at the tunnel,
egress: `wl e… split=2`, from two other tunnels; checked on every
reconcile), and only then drops `isolated`. The programs know a tunnel by
its interface index, so while a tunnel of such a site is new (or built
anew), the other tunnels of its groups get their VLANs only once the
programs know it, one round of the reconcile later.
The LANs of two sites may still be connected by another path.
The loop guard watches the forwarding database of every bridge: if a MAC
address keeps moving between the trunk and a tunnel, between two tunnels or
between two trunk ports (5 times within 10 s), it shuts a port down: the
tunnel; between trunk ports only the further one, never the main trunk
port. It logs it with the command that takes the port up again and shows it
in the TUI until `wanderlan unblock <site|port>` (`u` on the peer in the TUI;
a blocked trunk port: `U`) or a confirmed change.

### Operation

`wanderland` runs as the systemd service `wanderland`, as root with
`CAP_NET_ADMIN`, `CAP_NET_RAW` (for the keepalive frames of the client
tunnels), `CAP_BPF` (for the BPF programs on the interfaces: MSS
clamping, VLAN mappings, split horizon, splitting packets, broadcast DHCP
replies, clients behind NAT) and `CAP_PERFMON` (in effect in a thread of
the daemon only while it loads a program that reads the frames directly,
on a kernel that needs it; there the processes the daemon starts, such as
`nft`, have it too; elsewhere it is dropped for good, nobody has it; see
Project decisions; `wanderlan status` says which way the programs took)
as its only capabilities and a hardened unit. A program is released as soon as no
interface uses it, the map of the clients with the daemon. The TCX links
and their programs are pinned in `/sys/fs/bpf/wanderlan`, which the unit
makes before the start and lets the daemon write (besides `/sys/devices`
nothing else of `/sys`); a stop removes them and the cleanup the
directory, so a stop leaves nothing behind. systemd restarts
it after a crash: the cleanup removes what the crashed daemon left, the new
one builds the network again within seconds. An update restarts it the
same way. Only one daemon
runs at a time: `wanderland` started from a shell only explains that it is
the daemon. Logs go to the journal (`journalctl -u wanderland`) and to the
event log (`wanderlan log`: the last 1000 events of a network, `--net` for
another one, kept while the daemon runs); both name only the start of an
invitation code.

## Terminal UI

`wanderlan` without arguments starts the TUI: keyboard first, works over SSH
and needs at least 80×24 (larger terminals show more). `?` shows all keys,
starting at the section of the current view; the bar at the bottom shows the
most important ones of each view. Columns are as wide as their content; a
text cut short ends with `…` and the line below the list shows the selected
row in full. Every list
scrolls with Up/Down, PgUp/PgDn, Home and End and shows a scrollbar when it
holds more than fits; `/` searches in Sites, VLANs, MACs and Log. `--mouse`
enables the mouse: a click selects a row (a second click opens it), the
wheel scrolls the list under the pointer, the keys in the bottom bar can be
clicked.

| Key | View |
|-----|------|
| `1` | Overview: this site with its role, the tunnel neighbours live (reply, round trip, path MTU, MSS, port state, MAC addresses, throughput, config in sync or `refused`), traffic of the tunnels and of every trunk, a graph of all tunnels and the LOAD of each over time (`z`: 2 min, 10 min, 1 h), and all known sites with role and link (`via hq` for sites without a tunnel from here), each server with its clients indented below. One cursor runs through the neighbours and the sites. `Enter` on a neighbour: traffic graph, the VLANs of the tunnel with their live traffic (Up/Down, `Enter` opens one: every port, MACs, graph; `m` its MAC table, PgUp/PgDn scroll its ports), round-trip graph with the lost probes, min/avg/max round trip, jitter, probe loss, counters, where it is probed (its address and ports) and, without answers, what to check (Left/Right: the next neighbour); on a site: its details. `o` on a site takes it online or offline (to the review), `u` / `U` unblock the port of a neighbour / a trunk port, `p` measures the path MTU, `S` runs a speed test to the selected neighbour and `P` shows what limits the throughput of this box (the results of `wanderlan speedtest` and `wanderlan perf`, in a window), `t` optimizes the tunnel to the selected neighbour again (with `rps_transport` or `rps_tunnel` = `"auto"` here or there; also in its details). While a tunnel is optimized (about 30 s), a line above the neighbours, `tuning…` in its row and the status line of every view show it; its details show what was measured and kept, or the setting. |
| `2` | Sites: name, address, VLANs, role, who changes it ("Changes"), tunnel; clients indented below their server. `Enter`: details (role, address and ports, VLANs, every tunnel with what it carries, mappings, who may change it; Up/Down: the next site). Invite (`i`), open invitations (`I`), online/offline (`o`), new (`n`), edit (`e`: name, address, VLANs, "Server", "Changes"), rename (`N`), delete (`d`), the VLANs of the network (`m`), trunk ports of this host (`l`), unblock the tunnel port to the site (`u`). |
| `3` | VLANs: the VLANs of the network (`v`), the own VLANs of this site (`o`) and the mappings (`n`, `Enter`, `d`), grouped by tunnel (server → client), with search (`/`) and one tunnel after the other (`f`); conflicts are marked right away. `t` switches to the tunnels: what each carries, its limit (`Enter`, `d`). |
| `4` | MAC addresses: filter (`/`; `vlan:20` for one VLAN), sort (`s`, `o`). |
| `5` | Log: live events in local time (`t`: UTC), filter by level (`l`), site (`p`) and text (`/`). |
| `6` | Setup: new network or join; on a configured site invite (`i`), open invitations (`I`) and reset (`R`). |
| `7` | Breakout: the [local breakouts](#local-breakout) of all sites, grouped by tunnel (server → client), per VLAN, with uplink and exceptions; for this site where IPv4 and IPv6 leave now (or why they go through the tunnel) and the traffic, above it the uplinks of this box. New (`n`), edit (`Enter`; `Enter` on the uplink lists the interfaces of this box to choose from), remove (`d`), search (`/`), one tunnel after the other (`f`). With UPnP on, the column `UPNP` and the detail lines show the ports its devices opened. |
| `8` | Settings of this host only (this site, trunk, commit timeout, path MTU check, MSS, its ports, RPS transport, RPS trunk, skip conntrack, fragments, shape, and what the kernel lacks and which way wanderlan takes instead), each with an explanation, the trunk of every tunnel, and the role and rights of this site. `Enter` on a trunk lists the interfaces of the host to choose from (`Space`, `m`: main port). Saved, a setting (also a trunk) is applied at once, not kept in the draft; `c` keeps it. |

Changes of the network are collected in a draft (the settings of this host
and its trunk ports are applied when saved); the status line says how many it holds,
and new or changed rows are marked `+` or `*`. `a` shows the difference to
the running configuration and applies it; a banner counts down until it is
confirmed (`c`) or rolled back (`r`, asks first), also while a window is
open. `x` discards the draft, `q` quits; where a wrong "yes" would lose
something (reset, discard, roll back, quitting with a draft, closing a form
with input) Enter means no and only `y` is yes. `B` lists the networks of
the box and switches to another (`wanderlan --net <name>` starts there); the
top line names the network when the box has several. Messages that do not fit get
a second line, `M` shows the last ones, and the status line of every view
names problems of this site (an error, blocked ports, refused changes,
tunnels that are down). When the daemon is not reachable (`no daemon` in the
status line), the TUI shows the state of the service and its last log lines
and keeps trying.

## Command line

| Command | Purpose |
|---------|---------|
| `wanderlan status [--json]` | This site, all known sites with role and link, the tunnel neighbours, what the BPF programs counted (frames split, Packet Too Big sent, frames dropped for the mappings), how they get at the frames (directly or through helpers, why, and those that fell back; `--json`: `bpf_access`), where they hang (TCX links or filters of cls_bpf, and why; `bpf_attach`) and each program per interface and direction with what it does (`bpf_programs`) |
| `wanderlan log [-f]` | Event log |
| `wanderlan vlan <vid> [--json]` | Traffic of one VLAN on every port of this site now, its counters and MAC addresses |
| `wanderlan invite [--name N] [--vlans V] [--native VID] [--map SOURCE:MAPPED]... [--changes server\|client\|both] [--valid DURATION\|never]` | Create an invitation with rules (valid for a day by default); prints `wanderlan join <address> <code>` |
| `wanderlan invite list` / `wanderlan invite delete <code>` | Open invitations of this site |
| `wanderlan new [--name N] [--address IP] [--trunk IF] [--vlans V] [--confirm]` | Start a new network with this site (on an unconfigured site), like the setup wizard |
| `wanderlan join <address>[:port] <code> [--name N] [--trunk IF]` | Join a network (on an unconfigured site) |
| `wanderlan online <site>` / `wanderlan offline <site>` | Take a site online or offline |
| `wanderlan manage <site> [server\|client\|both]` | Who changes the tunnel of a client to its server (without a value: who does now) |
| `wanderlan rename <site> <new-name>` | Rename a site: this site always, a client of this site too |
| `wanderlan role <site> server\|client <server>` | Make a site a server or a client |
| `wanderlan site add <name> <address> [--server S\|none] [--vlans V]` | Add a site by hand (default: a client of this site, changed by it) |
| `wanderlan site address <name> <address>` | The address a site is reached at in the transport network (its server decides) |
| `wanderlan site remove <name>` | Remove a site with its mappings (not while it has clients) |
| `wanderlan site vlans <name> <vlans\|default>` | The VLANs of a site |
| `wanderlan vlans <vlans\|all>` | The VLANs of the network |
| `wanderlan map add <client> <source> <mapped\|native>` / `wanderlan map del <site> <source>` | VLAN mappings: source VLAN = mapped VLAN on the trunk of a client |
| `wanderlan settings [<setting> <value\|default>]` | The settings of this site (`commit-timeout`, `mtu-check`, `mss`, `control-port`, `tunnel-port`, `rps-transport`, `rps-trunk`, `rps-tunnel`, `skip-conntrack`, `fragments`, `shape`): shown, or one changed. Only this site's: every site sets its own |
| `wanderlan trunk <site> <interfaces\|default>` | Trunk ports of the tunnel to a site, or (this site's name) of the default trunk; several separated by commas |
| `wanderlan own-vlans <site> <vlans\|none>` | Own VLANs of a site (trunk and its own clients only) |
| `wanderlan tunnel-vlans <site> <site> <vlans\|all\|none>` | The most the tunnel between two sites carries |
| `wanderlan breakout [<site> <vlans> on\|off [--uplink IF\|auto] [--except NETS\|none] [--upnp on\|off]]` | Local breakout of VLANs of a site; without arguments the breakouts of this site, the ports its devices opened (UPnP) and its uplinks |
| `wanderlan apply [--network F] [--local F] [--timeout 60s]` | Apply files (default: those in `/etc/wanderlan`) |
| `wanderlan confirm` / `wanderlan rollback` | Confirm or revert the pending change |
| `wanderlan validate <network.toml> [--local <local.toml>]` | Check files without applying them |
| `wanderlan kernel [--json]` | What this kernel has for wanderlan: each module (loaded, built in, loadable, missing) and which function works here, and what it lacks where it does not; without the daemon, also before setting up; as root also whether the BPF programs can read the frames directly (without `CAP_PERFMON`, only with it, or not), whether they can hang on TCX links (and why not), and the programs of wanderlan on the interfaces now (TCX or cls_bpf). Exit code 1 if wanderlan cannot run on it |
| `wanderlan init [--dir D]` / `wanderlan export` | Print or write the example configuration / print the running `network.toml` |
| `wanderlan perf [--seconds N] [--json]` | What limits the throughput of this box: the load of the cores, receive queues and the RPS settings, split packets, connection tracking, with what helps |
| `wanderlan speedtest <site> [--seconds N] [--json]` | Throughput to a peer both ways: TCP over the transport network and frames through the tunnel |
| `wanderlan tune <site> [--json]` | With `rps_transport = "auto"` (or `rps_tunnel`) here or there: measure with a peer whether RPS helps, both cards keep what all their tunnels speak for (about 30 s; the tunnel interfaces 30 s more) |
| `wanderlan probe` / `wanderlan unblock <site\|port>` | Measure the path MTU now / re-enable a port the loop guard shut down (the tunnel to a site, or a trunk port) |
| `wanderlan reset [--yes]` | Remove everything wanderlan set up on this site |
| `wanderlan networks [list\|add <name>\|remove <name> [--yes]]` | The [networks of this box](#several-networks-on-one-box) |

Commands that change the configuration (`new`, `online`, `offline`,
`manage`, `role`, `rename`, `site`, `vlans`, `map`, `trunk`, `own-vlans`,
`tunnel-vlans`, `breakout`, `settings`) take `--confirm` to confirm right away; without it, run
`wanderlan confirm` within the commit timeout. They wait for a change that is
still being synchronised. The daemon's socket can be chosen with `--socket`
or `WANDERLAN_SOCKET`, the network of the box with `--net` or
`WANDERLAN_NET` (without it: the default network).

## Troubleshooting

* **The TUI says the daemon is not reachable**: it shows the state of the
  service and its last log lines; more with `systemctl status wanderland` and
  `journalctl -u wanderland -e`.
* **Typed `wanderland` instead of `wanderlan`**: harmless; the daemon only
  explains what it is and never runs twice.
* **Permission denied on the socket**: join the group `wanderlan` and log in
  again, or use `sudo`.
* **"Operation not supported" or "No such file or directory" when creating
  interfaces or tables**: the kernel lacks a module (vendor kernels of small
  boards often do). `wanderlan kernel` names what is missing and what it
  takes with it.
* **"the split horizon needs BPF programs"** / **"the split horizon on vx…
  needs the BPF program of wanderlan"**: this site passes VLANs on between
  servers (see [Loops](#loops)), and its tunnels need their BPF programs
  for it: the kernel runs none (`wanderlan kernel` says what is missing), or
  a filter of other software sits in their place (remove it).
* **"trunk interface … is already attached to vmbr0"**: the trunk must not be
  part of another bridge or bond (on Proxmox: a dedicated NIC for the VM).
* **"interface br0 already exists and was not created by wanderlan"**: remove
  or rename it; wanderlan does not touch foreign interfaces.
* **A new site gets no traffic**: it starts offline; take it online on its
  server (Sites, `o`).
* **"SYNC FAILED from …" / "Sync" in the peer details / changes refused
  with "which cannot be applied here"**: the configuration of that peer came
  but cannot be applied on this box (the reason follows, e.g. a kernel
  module). Changes here wait for it, so nothing is lost on either side; it
  is tried again by itself, less and less often (at most every 10 minutes,
  at once when the peer has another revision).
* **Tunnel up but no traffic in a VLAN**: the VLAN must be one of the VLANs of
  both ends (`status` shows the VLANs per tunnel; for two clients also their
  server's), and the switch port or VM must carry it tagged. UDP to the
  tunnel port (51822) must pass between the site addresses:
  `tcpdump -ni any udp port 51822`.
* **Untagged clients get nothing (e.g. no DHCP)**: the site must take part in
  `native` (the default "all" does), or put its untagged traffic into a VLAN
  with a mapping. On Proxmox, switch off the firewall (or its MAC filter) on
  the trunk NIC of the wanderlan VM: it drops frames with foreign source MAC
  addresses, which is all bridged traffic.
* **`wanderlan join` fails**: the code is used up, expired (after a day
  unless created with `--valid`) or wrong, or TCP on the control port of the
  inviting site is not reachable. A site that does not come up within the
  commit timeout is removed again; its code works again.
* **A neighbour "does not answer control probes"**: allow UDP and TCP on the
  control port between the site addresses.
* **"waiting for client … to connect"** on a server: no keepalive of the
  client arrived yet; UDP to the tunnel port (51822) must pass from the
  client to the server (a firewall in front of the server?). The client
  sends one every 15 s once its own tunnel is up. A server whose kernel runs
  no BPF programs (`wanderlan status` says so under "Kernel") never sees
  one.
* **"identity not confirmed yet"**: the tunnel waits for an answer to the
  control probes with the neighbour's key; the probes do not get through
  (see above), or the neighbour runs an older version (update it).
* **"answers with another key"** / **"wrong key"**: another box answers at
  the neighbour's address, e.g. one that was reset or a second box behind
  the same NAT. A reset box joins again with an invitation; every box needs
  its own address in the transport network.
* **"another box joined as …"** on a site: its entry now belongs to another
  box (a reset copy, a cloned machine). Reset this box and join again, or
  remove the other one.
* **A breakout VLAN does not reach the internet**: `wanderlan breakout` says
  where IPv4 and IPv6 leave, or why they go through the tunnel, and which
  IPv6 routers of the VLAN the box learned (none yet: IPv6 goes through the
  tunnel until it sees one). `wanderlan status` shows `bo=<VLANs>` at the
  trunk, ingress, where the frames go to a router. A firewall
  on the box that drops forwarded traffic (ufw's default, Docker's `FORWARD`
  policy) must let the traffic from `wlbo*` out to the uplink; the status
  and the Breakout view (`7`) name such a chain. Where
  `/proc/sys` is read-only (a container), forwarding must be on already and
  the source checks loose (`net.ipv4.conf.all.rp_filter = 2`). A VLAN with
  public addresses of its own (a DMZ) needs its network as an exception.
  Two segments of one box with a breakout must not use the same addresses.
* **Large transfers stall**: compare the path MTU in `wanderlan status` with
  the MTU of the VPN; set `mss` if probes are filtered.
* **Slower than expected**: `wanderlan speedtest <site>` compares the
  transport with the tunnel; `wanderlan perf` during a transfer names what
  limits the box (see "Performance"). In a VM, RPS (`rps_transport`,
  `rps_trunk`) often costs more than it gives: Multiqueue is better.
* **DHCP replies get lost** (`WARNING: DHCP replies for VLAN 114 … get
  lost`): the trunk of this site and that of a peer hang in one switch
  network (the status notes that much: `Note: Trunk ens19 is in one switch
  network with a peer`, harmless as such). The switch sees every device of
  the mapped VLAN twice: in the mapped VLAN at its own port, in the source
  VLAN at the port of the peer's trunk. A switch that binds a device to one
  port (DHCP snooping, UniFi "Rogue DHCP Server Detection", DHCP guarding,
  port security) may send its DHCP replies to the wrong port; devices lose
  their address one by one. While a trunk is shared, wanderlan watches the
  DHCP of the mapped VLAN (small BPF programs on the ingress of the trunk
  and of its tunnels count the requests and replies per device, `wl watch
  …`, read every second; without BPF packet sockets take them): once a
  device's requests go unanswered 3 times in a row, the requests from
  there ask for broadcast replies (the BPF programs of the other ports of
  its bridge set the flag as they leave: `wanderlan status` shows
  `dhcp=<trunk>.<source VLAN>` at the tunnel, egress; until the trunk is alone
  again); only if they stay unanswered all the same, it warns. Turn those
  features off for these VLANs, or keep the trunks in separate networks.
  A DHCP server on this site's own LAN that answers by unicast is
  invisible to wanderlan: there, requests may count as unanswered although
  they are not (no harm beyond the broadcast replies and the warning).
* **A port is BLOCKED**: the loop guard found a loop through another layer-2
  path between sites; remove it, then `wanderlan unblock <site>` (or the
  port; `u` on the peer in the terminal UI, `U` for a trunk port).
* **A file `network.toml.lost-<revision>`** next to `network.toml`: this
  site and another server changed the network at the same time, and the two
  could not be put together (where both started was not known any more, e.g.
  after a restart, or together they were not valid); the log says why. The
  file is the network as it was here: make the change again if it is still
  needed, then delete the file.
* **A change was rolled back**: confirm within the commit timeout (`c`,
  `wanderlan confirm`).
* **A change did not arrive at a site**: `wanderlan log` there and on its
  server shows why (e.g. not allowed for that site, or invalid there).
* **"Your change was not taken over by …"** on a client, or `refused` in
  the CONFIG column of its server: the server could not take over the
  client's change; the reason follows (e.g. the name of a new client is
  already used in the network, where the client cannot see it). The client
  runs with the server's configuration again; correct the change and apply
  it once more. The message goes away with the next change confirmed on the
  client.

## Project decisions

* **Several networks in one daemon.** One process owns the kernel state of
  the box: every network derives what it wants, and one reconcile applies
  all of it together, so two networks never undo each other's bridges and
  rules. The earlier network wins a conflict (the default network first).
* **No VPN inside wanderlan.** Transport and encryption belong to the existing
  VPN; wanderlan only does layer 2 and VLANs, and VXLAN runs unencrypted on
  top of that trusted network.
* **VXLAN for every tunnel.** L2 over UDP that every kernel segments and
  aggregates (GSO/GRO) and many network cards offload, through NAT as well.
  GRE inside UDP (FOU) was the first try: on kernels before October 2026
  (Debian 13 among them) GRO loses the UDP tunnel type of aggregated GRE
  packets and the kernel drops them, which cut a 10 Gbit/s LAN down to
  13 Mbit/s.
* **The client opens every flow (`nat`).** A server never contacts a client
  in `nat` mode first, so clients work behind NAT; the server learns the
  NAT's port from the client's keepalives in the kernel (the BPF programs of
  its uplinks), so nothing per packet runs in user space. A client that its server reaches
  directly runs `direct`, like the servers among each other; the daemons
  find that out by themselves with a test frame (no setting).
* **A site is a box with a key, not an address.** Every box has an X25519
  identity; the keys of a tunnel are derived from the two identities
  (Diffie-Hellman, HKDF-SHA256), so they never travel and no third site knows
  them. They authenticate the probes, the sync and (as VNI) the tunnel
  packets; they cost nothing per packet.
* **Servers and clients, like plugging switches together.** Roles are not
  configured up front: a site that joins is a client of the site that invited
  it and only has to reach it; servers are all connected with each other,
  with split horizon. There are no tunnels between clients; the VLANs decide
  who meets whom.
* **Clients only know their part.** A client's configuration contains its
  server and the sites below it only; servers merge the changes of their
  clients, a client + server passes those of its clients on.
* **Who changes a client's tunnel**: one option per client, "Changes":
  only its server, only the client, or both. Its address, its server and
  removing it stay with its server; servers are changed by every server.
  The daemons enforce this among themselves; someone with root on a site
  could bypass it.
* **New sites start offline**, so a site is checked before its traffic flows.
* **Native = VLAN 1 between the sites**, like the default native VLAN of
  switches; an empty VLAN list means all VLANs plus native.
* **Joining with invitation codes**: the inviting site adds the new site with
  the address the request came from, so no address has to be typed. Codes
  work once and are valid for a day unless the invitation says otherwise
  (`--valid`); they travel in clear text through the trusted transport
  network.
* **Changes must be confirmed**, so nobody locks themselves out through the
  tunnel they are changing.
* **UDP probes instead of ICMP** for reachability and path MTU (DF set via
  `IP_PMTUDISC_PROBE`): no raw sockets for them, and the same probes carry
  the sync announcements (`CAP_NET_RAW` is only for the keepalive frames of
  the client tunnels).
* **MSS clamping on entering and leaving SYNs** per tunnel port, so both
  directions get the smaller value. Only what goes through a tunnel is
  clamped: the local breakout keeps the MSS of the devices and lowers it only
  where its uplink itself is smaller (to the MTU of the route, e.g. PPPoE);
  no interface MTU is changed.
* **The datapath in BPF programs of our own.** What wanderlan does to the
  frames in the bridge (VLAN mappings, the split horizon, MSS clamping,
  broadcast DHCP replies, splitting packets, the fixed source port through
  NAT, learning where the clients are, the ECN of the tunnel packets for
  the tagged frames inside, the bridge part of a local breakout)
  runs in one tc program per interface and direction, assembled by
  wanderlan itself (no compiler, no BTF), its settings as constants: a
  frame nothing concerns costs a few instructions, and it works the same on
  every kernel from 5.15 on, without kernel modules of nftables for bridges
  and without vendor options. The programs hang on TCX links where the
  kernel has them, else on `clsact` with `cls_bpf` (see below): they stay
  in place while the daemon is restarted or killed (a filter by itself, a
  TCX link by its pin), and a daemon that starts again finds them by the
  hash in their name (on TCX: of the program). No map is pinned.
* **TCX where it is measurably faster, cls_bpf otherwise.** A TCX link
  (6.6 and later) has the kernel call the program straight from the hook
  of the interface, without the classifier layer of tc. Measured on x86
  (kernel 7.3, `scripts/bpf-cost.sh --veth`, five runs, frames through a
  veth pair, both ways right after each other round by round): the hook
  with an empty program costs 45–59 ns per frame on cls_bpf and 12–40 on
  TCX, 11–51 ns less (median 31; beyond the noise in every run); the
  program of a trunk port with a breakout 15 ns less on average (−10 to
  +35 per run, beyond the noise in the quieter runs); with a tap (cloned
  frames) no difference shows. A frame passes two hooks per box (in at
  one interface, out at another). The price: links in the BPF file
  system, so a path the daemon writes (`/sys/fs/bpf/wanderlan`, made by
  the unit; besides `/sys/devices` the only part of `/sys` it may write),
  and a probe at the start. So TCX is the default where the kernel has it, a
  BPF file system is mounted at `/sys/fs/bpf` (systemd mounts one) and the
  probe passes; cls_bpf on 5.15 and 6.1, without a BPF file system (most
  containers), or once a link fails. `WANDERLAN_BPF_ATTACH=cls_bpf` in
  the environment of the service (`systemctl edit wanderland`) keeps
  cls_bpf. Each link is pinned with its program (the program tells the
  hash of what it does, which a link does not, and is the old one for
  `BPF_LINK_UPDATE`); the small programs that are there for a while (a
  speed test, the switch check) go on TCX before it, not pinned. A
  program that moves from one way to the other moves at once, but where
  both translate VLANs (twice, a frame could land in another VLAN): then
  the old one goes first, a gap of about a millisecond (it happens only
  when a daemon finds the programs of one before it the other way; under
  systemd every stop removes everything).
* **The programs read and write the frames directly, `CAP_PERFMON` only
  while loading.** Every program comes in two variants that give the same
  verdict and frame: one reads the headers in the frame itself (`data`,
  `data_end`, a bounds check, the helper where the frame is not linear that
  far) and writes the MAC a breakout rewrites, the other reads and writes
  through helpers (`bpf_skb_load_bytes`, `bpf_skb_store_bytes`). The
  service has `CAP_BPF` and `CAP_PERFMON`, but `CAP_PERFMON` never stays
  in the effective set of a thread of the daemon: it lowers it first
  thing, before any other thread, and checks with a small program whether
  the kernel takes direct access without it (6.1.53 on, 6.6 and later:
  then it drops it for good, nobody has it), only with it (5.15 and early
  6.1, the kernels of Raspberry Pi OS 11: it raises it into the effective
  set of the thread that loads a program, around the call that loads it,
  and lowers it right after; it stays permitted, so the processes the
  daemon starts, such as `nft`, as root have it in their effective set) or
  not at all (the helper variant: dropped for good). A program the kernel
  refuses in its direct variant gets the helper one, with the reason in the
  log and the status. The price on 5.15 and early 6.1: what the verifier
  loads with `CAP_PERFMON` it leaves without its hardening against Spectre
  (variants 1 and 4: no masking of pointer arithmetic, no barrier after
  stores to the stack); the programs come from wanderlan itself, loaded
  by a daemon that can change the network anyway.
  `WANDERLAN_BPF_ACCESS=helper` in the environment of the service
  (`systemctl edit wanderland`:
  `Environment=WANDERLAN_BPF_ACCESS=helper`) keeps every program on the
  helpers and drops `CAP_PERFMON` at once. On x86 the direct variant
  takes 4–12 ns less per frame and program (`scripts/bpf-cost.sh`: the
  program of a tunnel with every block 8–9 ns instead of 20–21). A program
  that writes the frame directly gets a prologue from the verifier that
  copies every cloned frame (a flood of the bridge, a tap such as
  tcpdump) before it runs, about 95 ns per such frame; only the breakout
  of a trunk port writes directly (docs/OPEN-QUESTIONS.md). Both variants
  are checked on every kernel of `scripts/pi-kernels.sh`, with and without
  `CAP_PERFMON`.
* **What needs connection tracking stays in nftables**: the IP part of a
  local breakout (marks for the way back, masquerade, the MSS towards its
  uplink, the filters of its router) and UPnP/NAT-PMP (port forwardings).
  The connection tracking and NAT of the kernel do that, with fragments,
  ICMP errors and other firewalls; a NAT of our own in BPF would need BTF
  and newer kernels, and still the NAT hooks of netfilter.
* **Skipping connection tracking stays in nftables.** Everything else
  wanderlan does to packets runs in its BPF programs, but no program of tc
  can untrack a packet: connection tracking runs after tc in the hooks of
  netfilter and keeps its entries by itself, and only a `notrack` rule
  before it (raw priority) exempts a packet. So the table `ip wanderlan`
  holds only those rules, where connection tracking is loaded.
* **netlink everywhere except nftables**: links, bridges, VLANs, VXLAN with its FDB entry and tc
  use rtnetlink; nftables is driven through its JSON interface (the
  `nftables` crate, hence the dependency on the `nftables` package).
* **The history for the graphs lives in the daemon**: an hour of samples
  per tunnel and trunk port in memory (a few tens of KB each), fetched by
  the terminal UI once and then only what is new (`history` request).
* **Fixed interface names** `br0`, `wl-<interface>`, `vx<identity>` and
  `wlbo<vid>`/`wlbp<vid>`. A tunnel is named by the identity of its peer,
  not by its name: names may repeat and change, the tunnel stays; its
  alias tells the site. Site names keep at most 12 characters (older
  sites check that).
* **Identities in the files, names for people.** Every reference to a
  site is its identity, in the files and in what the sites exchange; the
  name is a label for people (shown everywhere, accepted by the commands
  and in files written by hand, then replaced by the identity).
* **Local breakout by destination, not by gateway.** The devices keep their
  gateway; the box takes the frames to public destinations out of the
  bridge before they reach the tunnel, and masquerades them (IPv6 too, so
  dual-stack devices do not keep using the tunnel). The answers return by a
  connection mark, so the box needs no address in the VLAN; a family that
  cannot break out stays on the tunnel. Only a client breaks out (towards
  its server); a server has the gateways itself. The manager of a site
  decides about it, like about its VLANs.

Open questions are collected in [docs/OPEN-QUESTIONS.md](docs/OPEN-QUESTIONS.md).

## Development

Everything builds and runs in Docker; nothing else is needed on the
development machine.

```sh
scripts/check.sh              # cargo fmt --check, clippy -D warnings, unit and snapshot tests
scripts/cargo.sh test         # any cargo command in the build container
scripts/build.sh amd64        # static binaries and .deb into dist/ (also arm64)
scripts/integration.sh        # the .deb in Debian 13 containers: five sites, a router, clients
scripts/systemd-test.sh       # the daemon under systemd with the hardened unit
scripts/kernel-tests.sh       # the BPF programs with real frames on this machine's kernel (TCX links too)
scripts/pi-kernels.sh         # the same on Raspberry Pi OS, Debian and Ubuntu kernels (QEMU, arm64)
scripts/bench.sh              # throughput, packets per second, CPU and drops of two sites; A/B: --ref A --ref B
scripts/vm-bench.sh           # the same in VMs on KVM, like Proxmox: where packets are dropped
scripts/bpf-cost.sh           # ns per packet of each block of the BPF programs on this machine's kernel
```

`scripts/bench.sh --ref <before> --ref <after>` builds both, runs both
topologies side by side and every measurement on each right after the
other (in the order ABBA over 7 rounds), with the iperf3 flows pinned to
fixed cores (`--cores`, `--server-cores`, `--flows`). The report gives per
measurement the median of the paired differences with a bootstrap 95 %
confidence interval and says where it is not significant; the same ref
twice shows the noise of the box. Besides throughput it reports the CPU of
every core (softirq, NET_RX) and every drop, error and retransmit in the
namespaces of the sites, clients and router. Its sites have `CAP_PERFMON`
and a BPF file system of their own, as the service has, so the programs
take the way the daemon decides there (TCX from 6.6 on); the report says
which (`bpf_access`, `bpf_attach`).

`scripts/integration.sh` loads the needed kernel modules into the host kernel
through a privileged helper container and runs the scenarios in
`tests/integration/cases` (see `tests/integration/README.md`).
`scripts/systemd-test.sh` boots two Debian 13 containers with systemd as
PID 1 and goes through what users do: a new network, an invitation, a join, a
mistyped `wanderland`, a deleted socket, a reset, a new network while the old
one still lists the site, a crash, restart and stop, an update from the
previous version (`PREV_REF`, built from its commit) and a downgrade back,
and `apt remove`; after every end it checks that nothing of wanderlan is
left (links, tc filters, TCX links and their pins, nftables tables, BPF
programs and maps); its hosts have a BPF file system of their own, so the
daemon takes TCX there. The integration tests have none: they run on
cls_bpf (`wl-hooks` in the test images lists the programs either way).

The workspace has three crates: `wanderlan-core` (configuration, topology,
views, rights, desired state, reconciliation, system access behind traits
with a netlink and an in-memory implementation), `wanderland` (the daemon)
and `wanderlan` (TUI and CLI).

## Maintainers: releases and the APT repository

Publishing is automatic: every push to `main` whose CI run is green (fmt,
clippy, tests, packages for amd64 and arm64 with a smoke test, integration
tests, systemd test) is published by `publish.yml`:

* as the version of the commit (`scripts/version.sh`): the version in
  `Cargo.toml` with its last number raised by the commits since that line
  last changed, so the commit that sets 1.1.0 is 1.1.0 and the next one
  1.1.1; the package version is the same, `--version`, the job names, the
  summaries and the release title add the commit;
* into the signed repository on the branch `gh-pages` (one commit without
  history), suite `stable`; the newest 20 versions per architecture stay,
  tagged releases forever;
* `verify-apt.yml` then installs it from GitHub Pages with the commands above
  on Debian 13, Debian 12 and Ubuntu 24.04, also exactly this version and a
  downgrade, and runs two hosts with an invitation.

A tag `v<version>` on a commit, with that commit's version (e.g. `v1.0.7`),
additionally makes `release.yml` create a GitHub release with binaries,
packages and `SHA256SUMS` and keeps the package `<version>` in the
repository forever. To start a new version line, set e.g. `1.1.0` in
`Cargo.toml`: that commit is 1.1.0, the next 1.1.1.

One-time setup (done for this repository):

1. Create the signing key (RSA 4096) outside the repository with
   `scripts/gen-apt-key.sh ~/wanderlan-apt-key` and commit its public part
   as `key.gpg`. Current fingerprint:
   `F6C4 00CF 318B FD47 E3A6  B8A7 7BC2 D7AE 6699 82D4`.
2. Store `private.asc` as the repository secret `APT_GPG_PRIVATE_KEY` and
   keep a backup offline; without it a publication stops and changes nothing.
3. GitHub Pages: "Deploy from a branch", branch `gh-pages`, folder `/`.

Locally: `scripts/build.sh` (with `WANDERLAN_VERSION=…` for a specific
version), `scripts/smoke-test.sh dist <package version>`,
`scripts/test-apt-repo.sh` (the repository script with a throwaway key).

## License

wanderlan is licensed under the [PolyForm Noncommercial License
1.0.0](LICENSE.md): free for any noncommercial purpose (personal use, hobby
projects, research, charitable and educational organizations, public
institutions). Commercial use needs a license of its own from the licensor.
Versions published before 2026-11-29 were under MIT OR Apache-2.0 and stay
so.

Required Notice: Copyright 2026 Alexander Huthansl
