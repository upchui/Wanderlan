[← README](../README.md) · [Documentation](README.md)

# Local breakout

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
* IPv6 to the /48 of the device's own address: the global prefixes of the
  network (its other VLANs, the server site) are reached through the tunnel
  too. A neighbour of the same provider in that /48 does as well; a prefix
  of the network outside it goes into the exceptions. The /48 is that of
  the source address, whatever its prefix: a device that also takes an
  address of the provider at its own site (from a router of that site in
  the VLAN) and sends from it into that provider's /48 keeps this in the
  tunnel too, where the network's gateway does not route it back. The
  exceptions cannot change that: they only keep more in the tunnel;
* the **exceptions** of the VLAN, e.g. a service that only lets in the
  public address of the central site (`except = ["203.0.113.0/24"]`).

IPv6 breaks out only what goes **to a router of the VLAN**: the box learns
its MAC address from its router advertisements and its neighbour
advertisements (router flag), for 2 hours from the last one (renewed at
most once an hour, so a router that keeps advertising never drops out), and
`wanderlan status` lists those it knows per VLAN. So
devices of the VLAN with global addresses still reach each other directly,
and until a router was seen IPv6 stays in the tunnel (also for a while
after the service restarted: it learns them anew). The router's own public
address breaks out too; add it to the exceptions if it must be reached
through the tunnel. The routers of all VLANs share one map of 1024
entries, and when it is full the oldest go (1.1.x kept 64 per VLAN in
nftables and took no more).

Which frames go to the router is decided by the BPF program of the trunk
port as they come in, the routers of IPv6 are learned by the programs of
the trunk ports and tunnels, and the programs of the tunnels, trunk ports
and breakout ports keep the frames of the routers where they belong (see
[How it works](how-it-works.md#on-each-site)): the same on every kernel, Raspberry Pi
kernels too.

The programs do what the rules of nftables of 1.1.x did, two quirks
included, which stay as they are ([Project
decisions](design-decisions.md#bpf-instead-of-nftables)): a multicast
ICMPv6 frame from the box's end of a breakout (`wlbo<vid>`) that is no
neighbour solicitation or advertisement reaches a trunk port where the
VLAN is tagged, but not one where it is the native VLAN (untagged); and
with UPnP and NAT-PMP on, every IPv4 UDP packet to port 5351 goes to the
box, whatever its destination address.

The **uplink** is the interface of the box's default route, or one chosen
per VLAN (`uplink = "ens20"`, e.g. a second line; it needs a default route
of its own, with any metric, or a point-to-point link such as WireGuard).
Only frames from the trunk of the site break out, never what comes from a
tunnel, and nothing of a breakout ever reaches a tunnel: the central site
does not see it at all. If a family cannot break out (no IPv6 uplink, no
default route on the chosen interface, forwarding cannot be switched on), it
goes through the tunnel as before, and the status says why. The client
reports that to its server too (when it changes, else every 5 minutes):
the Breakout view (`4`) and `wanderlan breakout` of the server show what
the breakouts of its clients do, also a firewall there that drops them.

Another firewall of the box that drops forwarded packets stops a breakout
too. **Docker** does so (the policy of its chain `FORWARD`): where its chain
`DOCKER-USER` exists (iptables on nftables, its default) and its `FORWARD`
drops, wanderlan puts two rules there, first, for as long as a client site
of the box (a server has none) has a breakout or a port forward configured
that is not switched off (`enabled = false`), also while its VLAN is not on
the trunk yet: out of the
routers (`wlbo+`) everything (its own table lets only what goes to public
destinations out of the uplink), into them the answers and what a port
forward or UPnP port sends there. It writes them with `iptables-nft` (or
`iptables` where that is the one on nftables) and checks in every round
(every 30 s by default, and when an interface or address of the box
changes) that they are still the first two: a rule inserted later
(`iptables -I DOCKER-USER …`, as Docker's documentation shows) would come
before them, so they go back on top, before the old ones go. Where that
fails, the status names Docker's chain and says why. On a box with ufw as
well they come before ufw's rules. Other firewalls (ufw, firewalld) are the admin's: the status
names their chain, which must let the traffic of `wlbo*` through.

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

![The Breakout view of the terminal UI: the breakouts of all sites per VLAN, with uplink, exceptions and where IPv4 and IPv6 leave](screenshots/breakout.svg)

*The Breakout view (`4`): the breakouts per tunnel and VLAN, and for this site where IPv4 and IPv6 leave now.*

## UPnP and NAT-PMP of a breakout

Without a breakout, UPnP is up to the gateway of the network: the devices
find it through the tunnel (SSDP), it opens the ports on its WAN, and what
comes in there reaches them through the tunnel, as their answers go back.
With a breakout their answers to the internet leave locally, so ports
opened at the gateway of the network do not work for them.

`upnp = true` on a breakout (Breakout `4`, field "UPnP", or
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

Only IPv4 (IGD 1 and NAT-PMP have no IPv6 port mappings). Breakout (`4`)
shows the number of open ports (`UPNP`); `p` opens the ports of the
selected VLAN: each port, its device (address, MAC, whether it is there),
how long it has left, and how the ports reach the internet. There `d`
closes a port, `D` every port of a device, `e` the UPnP and NAT-PMP
switches. On the command line: `wanderlan upnp` lists them,
`wanderlan upnp close 44 tcp 18080` closes one,
`wanderlan upnp close 44 10.44.0.23` every one of a device. A device that
still wants a port asks for it again; for good, switch UPnP off.

Nothing stays open that no device wants any more (a port that closes cuts
its open connections too):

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
client's tunnel: **who changes the tunnel decides** ("Changes", see [Who may change
what](concepts.md#who-may-change-what);
Breakout (`4`), or `wanderlan breakout`).
