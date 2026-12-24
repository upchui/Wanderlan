[← README](../README.md) · [Documentation](README.md)

# Box interfaces

A box only carries the frames of the network: it has no address in the
VLANs. With a **box interface** it gets one of its own in a VLAN, as if a
network card of the box were plugged into a switch port of that VLAN. So
you reach the box itself there, also through the tunnels (SSH to the box at
the other site), and the box reaches the devices of the VLAN.

```
                     box
  trunk ──┐   ┌── tunnel ══ other site
         br0 ─┤
              └── wlhp10 ─── wlh10   192.0.2.57/24   (VLAN 10)
```

To the network it is one more device of the VLAN, with a MAC address of its
own. Over which tunnel and which [lane](how-it-works.md#wireguard-lanes)
its packets go is decided as for every other device. A connection to the
box uses all lanes where both boxes run the lane relay; a connection the box
opens itself uses one lane.

## One in a minute

```sh
wanderlan interface add 10 --confirm     # VLAN 10, address by DHCP
wanderlan interface                      # what it got
ssh admin@192.0.2.57                     # from a device in VLAN 10
```

In the terminal UI: VLANs (`3`), `b` for the list, `n` for a new one; or
`b` in the window of a VLAN. `⌂` marks the VLANs in which the box has an
address.

Without more, the box gets its address by DHCP, has a MAC address that
stays the same, and lets in **SSH and ping**. With a gateway this includes
all networks routed to the VLAN. Box interfaces are settings of this box
(`[interfaces.<VLAN>]` in `local.toml`): the other sites do not see them
among the settings, and need no new version for them. Each VLAN has one at
most (and one more per [trunk of its own](#several-networks-trunks-of-their-own)).

```toml
[interfaces.10]
ipv4 = "dhcp"

[interfaces.20]
ipv4 = "192.0.2.57/24"
gateway = "192.0.2.1"
routes = ["198.51.100.0/24"]
allow = ["ssh", "ping", "https"]
```

| Key | Default | Meaning |
|-----|---------|---------|
| `mac` | `"derived"` | Its MAC address: `"derived"`, `"random"` or one of your own, see [The MAC address](#the-mac-address). |
| `ipv4` | `"dhcp"` | `"dhcp"`, an address with the prefix of its subnet (`"192.0.2.57/24"`), or `"off"`. |
| `gateway` | what DHCP names | The VLAN gateway for replies beyond the subnet and for outgoing routes. |
| `ipv6` | `"off"` | `"off"`, `"slaac"` (from the router of the VLAN), or an address with its prefix. |
| `gateway6` | with `"slaac"` the router that advertises itself | The same for IPv6; may be link-local. |
| `routes` | none | Additional networks for new connections from the box through this gateway. |
| `default_route` | `false` | `true`: new connections of the box to everywhere else leave here too. |
| `dns`, `dns_domains` | what DHCP names; none | DNS servers, and the domains they are asked for. |
| `allow` | `["ssh", "ping"]` | What is open: `ssh`, `ping`, `http`, `https`, `snmp`, or ports such as `"tcp/8443"`, `"udp/5000-5010"`; `[]`: nothing. |
| `allow_from` | everyone the box answers | Only these addresses or networks. |

`wanderlan interface set 20 --allow ssh,ping,https` changes one, only what
is given; `wanderlan interface remove 20` removes it. A change holds
without a restart, and interfaces it does not touch go on undisturbed. It
is confirmed like every other change; where somebody is connected to the
box through the interface that changes, `--confirm` leaves the countdown
running and says so.

## Who reaches the box

**Since 1.5.1, including on upgrade**, any network routed to the VLAN can
reach the services in `allow` when the box interface has a gateway.
The box replies with its VLAN address through that gateway. If the gateway
is missing or expires, only the local subnet can reach it. Replies with
that address never fall back to the uplink. This applies independently
to IPv4 and IPv6 on each interface.

For example, a PC at `198.51.100.7` in VLAN 11 connects by SSH to the client
box at `192.0.2.57` in VLAN 10. The existing firewall allows SSH and routes
the packet into VLAN 10. The wanderlan server carries VLAN 10 through the
tunnel to the client box. The SSH server sees `198.51.100.7` unchanged. The
reply goes through VLAN 10 to the firewall at `192.0.2.1`. No NAT, entry
for VLAN 11 in `routes`, or `default_route = true` is needed. The SSH server
must already listen on the VLAN address. wanderlan leaves SSH settings alone.

Choose one of these commands on the client box.

```sh
# DHCP gives 192.0.2.57/24 and names 192.0.2.1 as the router
wanderlan interface add 10 --ipv4 dhcp --gateway auto --confirm
# Static address and gateway
wanderlan interface add 10 --ipv4 192.0.2.57/24 --gateway 192.0.2.1 --confirm
```

**To keep the 1.5.0 limit**, set `allow_from` before updating. For just
the local subnet use `wanderlan interface set 10 --allow-from 192.0.2.0/24
--confirm`. If you also accepted networks listed in `routes`, include
those too, e.g. `allow_from = ["192.0.2.0/24", "198.51.100.0/24"]`. Include
the desired IPv6 prefixes as well. Keep any narrower restrictions in place.
An empty `allow_from` removes the source limit. An empty `allow` closes
all services.

## The uplink keeps its routes

A route or a gateway from a VLAN can never take the box its uplink, and
with it the tunnel. The main routing table of the box does not change (but
for the link-local network `fe80::/64` the kernel gives every interface
where IPv6 is on). Each box interface has a routing table of its own, and
rules decide what goes there:

* what has the address of the interface, or is bound to it (`ping -I
  wlh10 …`);
* new connections of the box to the subnet of the VLAN and to `routes`,
  unless the main table knows a way there other than its default route (the
  box is in that subnet with another interface too): then that one is used,
  and a note in the status says so;
* with `default_route = true` also new connections to everywhere the main
  table has only its default route for. Only while a tunnel that carries
  the VLAN is up: else they leave by the uplink as before. One interface of
  the box can have it.

Never there, whatever is set: the packets to the other sites and everything
wanderlan itself sends outside the tunnels.

Nothing is forwarded between a box interface and any other interface of the
box. That holds too where Docker or another program has switched forwarding
on.

## What is open

The filter stands at the interface itself (nftables, the table `netdev
wanderlan-box`), so the frames of the tunnels never pass it, and it needs
no connection tracking: a box interface costs the traffic of the tunnels
nothing. It lets in

* what `allow` names, from those `allow_from` names;
* the answers to what the box itself sends: of TCP what is no first packet
  of a connection, of UDP what comes back from the address and port the box
  sent to within the last 60 s, of ICMP echo replies and errors.

Linux 6.6.47 and older 6.6 let no answer in to a UDP request over IPv4 of
less than 6 bytes: the kernel takes so short a packet for a broken one when
it goes out, so the filter does not learn of it. DNS, DHCP and NTP send
more. (6.6.51 and later have no such limit.)

The ports of wanderlan itself (51821 and the ones after it) stay closed
there, also where `allow` names them.

Another firewall on the box (ufw, the one of Proxmox VE) comes after this
one. What it drops does not reach the box either: allow it there too (a
note in the status names its chain).

Does another program empty the rules of the box (`nft flush ruleset`, a
restart of `nftables.service`), wanderlan hears it and puts the filter back
at once, as [all its tables](how-it-works.md#nftables-watch).

## The MAC address

A DHCP server recognises the box by it, and so can always give it the same
address.

* **`derived`** (the default) is computed from the box, the network and
  the VLAN, and stored nowhere. It stays the same after a restart, an
  update, a new installation of the package, `apt purge` and a new join.
  It changes with a new image (a new machine id) and **on another board:
  who moves the SD card or the disk to another box gets a new MAC address**,
  and has to renew the reservation in the DHCP server. Two boxes from one
  image have different ones.

  It is made from the machine id (`/etc/machine-id`) and a serial number of
  the hardware: that of the board on a Raspberry Pi and other boards with a
  device tree, the product UUID of the firmware on a PC or a VM. Values that
  many boards share (empty, all zeros, all `F`, `To be filled by O.E.M.`)
  do not count. Where there is no usable one, the identity of the site takes
  its place; then the MAC address changes with `apt purge`, `wanderlan
  reset` and a new join. `wanderlan interface` says which parts went in
  (`MAC address from: machine id and serial number of the board`), never
  their values.
* **`random`** is drawn once and then kept in `local.toml`
  (`mac = "random:02:…"`). It moves with a
  [backup](installation.md#backup-and-moving-a-box).
* **One of your own**: `--mac 02:00:5e:00:53:1e`.

Those wanderlan makes are locally administered unicast addresses, so none
collides with the one of a manufacturer.

## The address

**DHCP.** wanderlan asks by itself, with the name of the box in the request;
no DHCP client has to be installed, and the one of the box is not involved.
After a restart the box asks for the address it had. Without an answer it
asks again, at least every minute, and at once when a tunnel with the VLAN
comes up; `wanderlan interface renew 10` (`g` in the terminal UI) asks now.
When wanderlan stops, the lease is not given back: the server keeps the
address for the next start.

The gateway comes with the lease: the first router the server names that is
in the subnet. Each renewal, as a rule after half of the lease, brings the
one the server names then, or takes it away where it names none; the address
and the connections in the subnet stay. `wanderlan interface renew` does not
wait for that. A `gateway` you enter goes first. Routes the server gives by
option 121 are not used.

**Static.** Enter the address and prefix. For replies beyond the local
subnet set `gateway` or `gateway6` as well: with an address you enter,
neither DHCP nor a router of the VLAN is asked for one.

**IPv6.** `slaac` takes the prefix the router of the VLAN advertises and
makes the address from the MAC address, or enter one. Addresses that only
DHCPv6 gives are not asked for; the status says so where the router wants
it. An advertised default router carries IPv6 replies in the routing table
of this interface until its router lifetime expires.

The interface has one address, also where several prefixes are advertised:
the first that is not on its way out. It keeps it until the router names
another instead, as after a new prefix of the provider. Of two routers with
a prefix each, the first one heard counts, for the address and the replies,
until its router lifetime is over. Which one that is cannot be set
(router preferences are not looked at): enter address and `gateway6` where
it matters.

Before an address is used, the box asks in the VLAN whether another device
has it. If one does, the interface is red and names the MAC address of the
other: `192.0.2.57 is in use by 02:00:5e:00:53:07`. A static address is
tried again every minute, one from DHCP is refused and the server asked for
another. If another device takes the address later, the status says so too,
and the box keeps its own.

Any device in a VLAN can answer as a DHCP server. The box therefore takes no
address from one that it has or needs elsewhere: that of another interface
of the box or of its other end (PPP), that of a gateway of the box, that of
another site, one in `240.0.0.0/5` (the sites have theirs inside WireGuard
there), and that of the DHCP server itself or of the router it names. Else
the replies of the box from that address, those of its tunnels too, would
leave into the VLAN. It declines such an address, asks for another one, and
says why: `the DHCP server 192.0.2.1 gives 198.51.100.7: refused, it is the
address of eth0 on this box`. Where another interface gets the address only
later, the one from DHCP goes at once. An address you enter is up to you.

Only the server that gave the address can take it back, and only when the
box asks to keep it; at the end of the lease, when all are asked, another
server can renew it.

**DNS.** The DNS servers of the VLAN are shown, and asked only for the
domains in `dns_domains`, and only where the box runs systemd-resolved:
`--dns-domains lab.example`. The DNS of the box itself is never replaced:
wanderlan finds the other sites with it.

## Its state

`wanderlan interface` (`--json` for scripts), `wanderlan status --json`
(`box_interfaces`) and the list in the terminal UI show the address, the
MAC address with its kind, and

| State | Meaning |
|-------|---------|
| `ok` (green) | It has its address. |
| `waiting` (yellow) | `no answer of a DHCP server for 4m, and no tunnel with this VLAN is up`, `is 192.0.2.57 free?` |
| `error` (red) | With the reason: the address or the MAC address is in use by another device, the box has the address elsewhere, another program configures the interface, a step failed. |
| `idle` (grey) | It is not there because the site has no such VLAN now, or the tunnel whose trunk it is at is not there. |

Notes below it say what else is worth knowing: that another firewall on the
box drops, that the box has another way to the subnet, that no gateway is
known for `routes`.

## With a local breakout

A VLAN can have a [local breakout](local-breakout.md) and a box interface.
They do not get in each other's way: the devices break out, while the
box's own connections out of the interface go to the gateway of the VLAN.
Devices also reach the box where its address in the VLAN is a public one.

The [breakout check](local-breakout.md#breakout-check) is about the devices
behind the box, not about the box: what the box opens itself is never held,
tested or cut, in [strict mode](local-breakout.md#strict-mode) neither.
Which way it takes, and which firewall sees it, is up to `default_route`:

| | New connections of the box to the internet | The firewall at the server site |
|--|--------------------------------------------|---------------------------------|
| `default_route = false` | leave by the uplink of the box, as without a box interface | does not see them |
| `default_route = true` | go through the tunnel to the gateway of the VLAN | decides on them itself, as on those of any device there without a breakout |
| `default_route = true`, no tunnel with the VLAN up | leave by the uplink again | does not see them, also while a strict breakout of that VLAN is closed |

And the devices reach the box at its address in the VLAN also while a strict
breakout is closed: those behind the box always, those at the other site as
soon as the tunnel is up.

A [port forward](port-forwards.md) to the address of the box itself does not
work; the check of the configuration warns.

## Several networks, trunks of their own

Each network of the box has its own box interfaces (`wanderlan --net lab
interface add 10`). Where a tunnel has a [trunk of its
own](everyday-tasks.md), its VLANs are others than those of the network:
`--tunnel <site>` means the VLAN there (`[tunnels."<identity>".interfaces.10]`
in `local.toml`).

| Where | Interface | Its port at the bridge |
|-------|-----------|------------------------|
| VLAN 10 of the default network | `wlh10` | `wlhp10` |
| VLAN 10 of a further network (with the tag `a`) | `wlh10-a` | `wlhp10-a` |
| VLAN 10 at the trunk of one tunnel | `wlh10-k7mq` | `wlhp10-k7mq` |

Two interfaces with the same subnet (two networks that both use
192.0.2.0/24) both answer. New connections of the box to that subnet take
the first one; a note says so. `ping -I` or `ssh -b` chooses the other.

## When wanderlan stops

Box interfaces, their addresses, routes, rules and filters go when the
service stops, for whatever reason, and with `wanderland --cleanup`; a
start removes first what a power failure or a crash left. **So the box is
not reachable in the VLAN while wanderlan does not run**: keep a way to the
box that does not need it (its uplink). An update interrupts a connection to
the box interface for some seconds; the address and the MAC address stay the
same.

An interface goes down first, then its filter goes, then the interface
itself. Leave that to wanderlan where the box runs Linux 6.6.62 (Raspberry
Pi OS had it): this kernel panics where an interface is deleted that still
has a filter, as `ip link del wlh<VLAN>` does. A newer kernel of the box has
the fault no more (6.6.74, 6.12 and 6.18 were checked).

Names that begin with `wlh` and a number belong to wanderlan; an interface
of that name made by somebody else is left alone, and the box interface says
that it is in the way. NetworkManager and systemd-networkd leave them alone
([drop-ins](installation.md#networkmanager-systemd-networkd-and-dhcpcd)).
A dhcpcd that runs for all interfaces takes them, with an address and a
default route of its own: wanderlan takes both away again and says so, and
`wanderlan kernel` names the `denyinterfaces` line that keeps dhcpcd off.
systemd-networkd removes routing rules and routes it does not know when it
restarts; wanderlan puts its own back within 30 s
(`ManageForeignRoutingPolicyRules=no` and `ManageForeignRoutes=no` in the
section `[Network]` of `/etc/systemd/networkd.conf` avoid the gap).

1.4.0 and older refuse a `local.toml` with them: remove them before a
downgrade (`wanderlan interface remove <vlan>`, see
[Versions and updates](installation.md#versions-and-updates)).
