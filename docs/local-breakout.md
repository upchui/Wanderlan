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
advertisements (router flag), as far as they are valid by RFC 4861 (a hop
limit of 255, a router advertisement from a link-local address), for 2
hours from the last one (renewed at most once an hour, so a router that
keeps advertising never drops out), and
`wanderlan status` lists those it knows per VLAN. So
devices of the VLAN with global addresses still reach each other directly,
and until a router was seen IPv6 stays in the tunnel (also for a while
after the service restarted: it learns them anew). The router's own public
address breaks out too; add it to the exceptions if it must be reached
through the tunnel. The routers of all VLANs share one map of 1024
entries, a VLAN learns at most 16 new routers an hour (the status says
when it learned as many: `routers6_full`), and when the map is full the
oldest go (1.1.x kept 64 per VLAN in nftables and took no more).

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

## Restarts and updates

A restart or an update of wanderlan, or a crash of its daemon, does not end
the connections of the breakouts, nor those of the port forwards, and each
keeps its port at the uplink. For the seconds without the
daemon the box has nothing that translates their addresses: a small table
(`inet wanderlan-pause`) takes the place of the breakout's and drops what
comes for them without a word, so that the box does not answer in their
place. The far end sends it again, and the connection goes on with the next
start. Nothing of a breakout leaves the box meanwhile, and nothing new
begins.

After a stop for good (also with the service disabled, or after a crash it
does not come back from) nothing of that is left after 60 s:
`wanderland-pause.service` removes the table and the connections and ends
too. Removing the package or `wanderland --cleanup` does it at once. `breakout_keep` in
`local.toml` (`wanderlan settings breakout-keep 20`, or Settings `8`) sets a
shorter time; `0` ends the connections with the stop. The first update from
a version before 1.5.3 still ends them: the old version stops without the
table.

Connections of a device to the box itself, and TCP that the
[lane relay](how-it-works.md#the-lane-relay) carries, are not kept.

## UPnP and NAT-PMP of a breakout

Without a breakout, UPnP is up to the gateway of the network: the devices
find it through the tunnel (SSDP), it opens the ports on its WAN, and what
comes in there reaches them through the tunnel, as their answers go back.
With a breakout their answers to the internet leave locally, so ports
opened at the gateway of the network do not work for them.

`upnp = true` on a breakout (Breakout `4`, field "UPnP", or
`wanderlan breakout <site> <vlan> on --upnp on`; off by default) makes the
box the gateway of that VLAN for it:

* it answers UPnP (Internet Gateway Device 1, at 192.0.0.8:2869), and
  NAT-PMP where that is switched on (to the gateway address of the device;
  PCP falls back to it), and hides the UPnP of the gateway of the network
  from the VLAN;
* a port a device opens is forwarded from the uplink of the breakout to it;
  only to the device that asks, ports from 1024 on and none the box uses
  (those of its networks, and what listens on it), at most 16 per device
  and 64 per breakout; never to an address that is the box's own or that no
  device can have (loopback, link-local, multicast); leases as asked, UPnP at
  most 7 days (one asked for without end too, as UPnP IGD 2 says), NAT-PMP
  at most a day;
* a device that lists the ports sees its own; one that asks for a port of
  another device learns that it is taken, not whose it is;
* behind a router of its own (a private address on the uplink) it asks that
  router for the same ports by UPnP (again a few minutes after it
  restarted and lost them); where it offers none, the ports are open only
  up to it, and the status says so. That router is the gateway of the
  uplink (the next hop of its default route), and nothing else: what
  another device in that network answers, or a UPnP answer that leads to
  another address, does not count.

NAT-PMP is UDP (RFC 6886): the sender address of a request is only a
claim. The box takes a request that opens, renews or closes a port only
from the MAC address it knows for that address (of the device with ports
there, which the device check keeps, else of its ARP entry at the router
end); one from another MAC address gets no answer. For an address it knows
no MAC address of yet, it asks by ARP and takes the request when the client
asks again (after 250 ms, as clients do). A device that sends with the MAC
address of another one as well, or answers ARP in its place, is still not
told apart from it where the switch lets it; a UPnP request needs a TCP
connection, for which it would have to get the other one's answers too. So
NAT-PMP is off by default: what switches UPnP on, the terminal UI and
`wanderlan breakout`, writes `natpmp = false`. Where the devices of the VLAN
trust each other and need it (some know NAT-PMP alone), switch it on (field
"NAT-PMP", or `wanderlan breakout <site> <vlan> on --natpmp on`).

A breakout from before this default keeps what it had: a `network.toml`
without `natpmp` means that NAT-PMP is on, at every version, and
`wanderlan breakout <site> <vlan> on --natpmp off` switches it off. The key
itself is of 30 November 2026: a site of an earlier 1.1 does not read a
network that has it. Such a site gets no network from a site of 1.2 or later
anyway (these talk to it no more), and `wanderlan status`, the terminal UI
and the log of its neighbours name it as too old: update it first.

A web page that a device opens in its browser opens no port. The gateway
takes a UPnP control request only with the `SOAPAction` header that UPnP
asks for (a browser does not send it for a page without asking the gateway
first), without an `Origin` (which browsers add), and only to 192.0.0.8
(not to a name of the page that leads there).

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

## Breakout check

A breakout bypasses the gateway of the network at the server site and its
firewall (pfSense, OPNsense, …): what its rules forbid a device, the device
still reaches through the client's own uplink. The **breakout check** lets
that firewall decide on the connections of the breakout too, with nothing
changed at the server:

* every new connection that leaves through the breakout passes at once:
  the device waits for nothing (so in fast mode, the default; in [strict
  mode](#strict-mode) it waits for the verdict);
* in the same moment the client sends a test packet of the same device
  (its MAC and address) to the same destination (protocol and port)
  into its tunnel to the server, to the MAC of the device's gateway
  (learned from the device's own frames; one it uses is held, another
  takes its place only after 30 seconds without frames through it),
  without payload. At the server
  site it is a frame of that device like any other: the firewall decides
  on it as it would for the device;
* the answer comes back through the tunnel, and the client catches it
  before the device sees it;
* where the firewall refuses, the client cuts the connection: its next
  packet gets a TCP reset (TCP) or an ICMP "administratively prohibited"
  (UDP, ICMP), and new connections of the same device to the same
  destination and port are refused at once for `check_remember` seconds.
  A connection that passed spares its successors the test just as long.
  What keeps sending to a refused destination stays refused, and is tested
  again once in that time: where the firewall lets it out now, the block
  goes.

One test per connection (a TCP connection, a UDP stream, an ICMP echo
identifier), never per packet; a running connection is never tested again.
Only what really leaves through the local breakout is checked: nothing of
the tunnels, of other sites or of the box itself, and nothing at a server
(it has no breakout).

The keys sit in the entry of the VLAN in `breakout`, e.g.
`breakout = { 20 = { check = "firewall" } }`; in the terminal UI the form of
the breakout (Breakout `4`, "Breakout check" and below it); on the command
line `wanderlan breakout <site> <vlan> on --check firewall` (`--check-mode`,
`--check-silent`, `--check-remember`, `--check-outage`, `--check-wait`,
`--check-gateway`; what is not given stays):

| Key | Default | Meaning |
|-----|---------|---------|
| `check` | `"off"` | Where the test packet ends: `"firewall"` (TTL 1), `"behind"` (TTL 2), `"destination"`, or `"off"`; `"on"` is `"firewall"`. See below. |
| `check_mode` | `"fast"` | `"fast"`: a new connection passes at once and is cut when the firewall refuses it. `"strict"`: it waits in the client until the firewall let its test through. See [Strict mode](#strict-mode). |
| `check_silent` | `"block"` | What a test without an answer within `check_wait` means: `"block"` refused (a Block rule of pfSense drops silently), `"allow"` passed (only an answer that refuses cuts). Either way only while the server answers: see below. |
| `check_remember` | `60` | Seconds a verdict holds for new connections of the same device, protocol, destination and port (1 to 86400). |
| `check_outage` | as `check_remember` | Only with strict: seconds after its last test a target the firewall let through still works while the server does not answer (0 to 86400; 0: nothing new leaves any more). It works only as long as the device still knows the address of its gateway, in the lab about 12 s after the outage began: see [Strict mode](#strict-mode). |
| `check_wait` | `1000` | Milliseconds a test waits for an answer (100 to 10000). |
| `check_gateway` | the gateway each device uses | The gateway of the VLAN at the server site whose firewall decides, e.g. `"10.20.0.1"`, or several (at most 8). See below. |

Which way:

* **`firewall`** (TTL 1): the test ends at the gateway itself. A firewall
  that filters before it looks at the TTL, pf and so **pfSense and
  OPNsense**, answers "time exceeded" only for what its rules let through
  and refuses the rest as its rules say. **Right only for pfSense/OPNsense**:
  a Linux firewall (nftables, iptables, firewalld, OpenWrt) answers "time
  exceeded" before its rules, so every test would pass; there use `behind`
  or `destination`.
* **`behind`** (TTL 2): the test ends at the router behind the firewall;
  right with any firewall. But routers limit these answers (Linux: about one
  a second per address, after a burst of 6), so of many new connections at
  once some get no answer and are judged as `check_silent` says.
* **`destination`**: a real attempt at the destination (a SYN, an echo
  request, an empty UDP datagram), closed again with a reset; the
  destination sees it. An empty UDP datagram often gets no answer: then
  `check_silent` decides.

**Which firewall decides.** A test goes to the gateway the device itself
uses. With `check_gateway` the network says which one: the tests of every
device go to the first gateway named there, and only those named answer. An
address is enough (the client asks for its MAC address through the tunnel,
every 30 seconds); a MAC address needs no question. A gateway counts as gone
after three questions in a row without an answer, unless it answered a test
in the meantime. The box has no address of its own in the VLAN, and some
gateways answer only their own subnet (Linux with `rp_filter = 1`, for one).
A gateway that does not answer the box is asked in the name of a device of the
VLAN too, as that device asks for it itself, and never counts as gone while no
device is there to ask for. (The MAC table of another site with 1.5.4 or older
can show the IPv4 address of that device at the box then.) The questions claim
no address: a gateway that starts again meanwhile keeps its own (up to 1.5.4 one
that checks for address conflicts could give it up). Two firewalls that share an
address (CARP, VRRP) answer with the addresses of their own: name the shared one
first, then both, e.g. `["10.20.0.1", "10.20.0.2", "10.20.0.3"]`. One address
serves IPv4 and IPv6. The status shows the MAC address of each; while none
answers, the check pauses.

How an answer is judged (an answer to the test itself: it comes back through
the tunnel the test went into, and to a TCP test with its sequence number;
anything else is passed over, and the test waits on):

| Answer to the test | Verdict |
|--------------------|---------|
| ICMP time exceeded that quotes the test | passed: the firewall let it through |
| TCP reset | refused; with `destination` only where its TTL is exactly 64, 128 or 255 (not routed: from the firewall itself), else it is the closed port of the destination: passed |
| ICMP unreachable "administratively prohibited", or any unreachable from the firewall | refused (port unreachable from the destination itself: passed) |
| SYN-ACK, echo reply, a UDP answer | passed |
| none within `check_wait` | as `check_silent` says; with `"block"` the test goes out once more (in fast mode) and the server is asked over the control connection whether it is there: where it does not answer either, or nothing came through the encrypted tunnel from it yet (right after a start), the test says nothing and the connection passes. In fast mode the same holds for the first 15 s after the tunnel carried first, or carried again after the server was away. [Strict mode](#strict-mode) refuses the connection in all these cases, and remembers nothing |

A test without an answer goes out again after 0.3 s and then every 0.175 s, five
times in all within the default `check_wait`: a full line loses two in a row
now and then.

A TCP connection that began in the tunnel (before the breakout was in place)
is tested as well when it comes to the breakout. The firewall may know it and
drop the test, so with `check_silent = "block"` no answer means nothing for
its destination: only this connection gets a TCP reset, nothing is remembered,
and the new one the device opens is tested like any other.

**Switch the firewall's Block rules to Reject.** In the words of pfSense:
"with reject, a packet (TCP RST or ICMP port unreachable for UDP) is
returned to the sender, whereas with block the packet is dropped silently".
With Reject wanderlan sees a refusal at once and unambiguously; with Block
the test waits `check_wait` for nothing, and no answer can also be a lost
packet or a router that limits its answers. `wanderlan breakout` and the
Breakout view give this advice where tests got no answer.

Limits (the first and the third in fast mode only; what strict mode does
instead is [below](#strict-mode)):

* The connection runs until the verdict: about one round trip through the
  tunnel with a Reject rule, up to `check_wait` with a silent Block rule.
  So a short request can get through before the cut; later ones to the
  same destination are refused at once while the verdict holds.
* Only rules that decide on the first packet apply: source, destination,
  port, protocol, aliases, schedules. Not an IDS or IPS (Suricata, Snort),
  content filters or limiters: what looks at what a connection carries
  never sees the test.
* A cut connection notices at its next packet; one on the fast path up
  to about a second later.
* In fast mode the check pauses, and new connections pass untested (the
  status says why), while the tunnel to the server is down or the server does not
  answer, and where the box lacks a kernel module (`nft_log` or
  `nfnetlink_log`, `nft_reject_inet`, `nf_reject_ipv6`). They also pass
  untested (counted as that) while the gateway MAC of their device is not
  learned yet, and while too many tests run at once (4096 waiting, 500 a
  second). A device that opens very many connections gets no more than four
  fifths of them: the rest is for devices that need few.
* That the server answers is all the client can ask: where the server is
  there but the firewall behind it is down (it restarts), a test without
  an answer counts as `check_silent` says.
* Other protocols than TCP, UDP and ICMP pass untested in fast mode. A new TCP, UDP or
  ICMPv6 connection whose first packet has IPv6 extension headers (hardly
  any has) is refused: the test has none, so its verdict would not be about
  that packet.
* No change at the server site is needed, but all sites must be updated
  before a network uses these keys: older sites do not read a network with
  them (as with `natpmp = false`).

What it does: `wanderlan breakout` (and `wanderlan status`) show per
breakout with the check its setting, why it pauses, the counters (tested,
passed, refused, without an answer, untested, cut) and the last
connections it cut (device, protocol, destination, the answer); a server
shows what its clients report. In Breakout (`4`) the column `CHECK` and the
lines below the table show the same; `--json`: `check` of each breakout
(see [API](api.md#breakout-check)).

### Strict mode

`check_mode = "fast"` (the default) costs no connection any time, and lets
each run until the verdict. `check_mode = "strict"` turns that around:
**without a verdict nothing leaves.**

| | `fast` | `strict` |
|--|--------|----------|
| A new connection to a target without a verdict | passes at once | its first packet waits in the client, about one round trip through the tunnel |
| The firewall lets it out | goes on | the packet leaves, the connection runs |
| The firewall refuses it | is cut at its next packet | is refused at once (TCP reset, ICMP "administratively prohibited"); no packet of it left |
| No answer within `check_wait` | as `check_silent` says | refused |
| A target with a verdict (`check_remember`) | passes or is refused at once | the same, without waiting |
| The server, or the gateway that decides, does not answer | passes untested | the breakout is **closed** for new connections |
| Running connections | never tested again | never tested again, also while it is closed |

What strict costs beside that wait: nothing that showed in the rate of
running connections. In the lab (Linux 6.12, at 45 to 90 Gbit/s, where the
processor is the limit) rate and processor time per gigabyte were those of
fast mode, to about 3 %; a ping under load took about a microsecond longer.
Before 1.5.1 downloads in strict mode ran about 4 % slower than in fast mode
on a box with `br_netfilter` (Docker loads it): see
[How it works](how-it-works.md#on-each-site).

```toml
breakout = { 20 = { check = "firewall", check_mode = "strict", check_gateway = "10.20.0.1" } }
```

```sh
wanderlan breakout office 20 on --check firewall --check-mode strict --check-gateway 10.20.0.1
```

In the terminal UI: Breakout `4`, `Enter`, "Check mode".

What it needs:

* **`check_gateway`**: only the gateway named there may say that a
  connection passes.
* **Neither UPnP nor NAT-PMP** on that VLAN: what comes in through a port a
  device opened never meets the firewall at the server site. [Port
  forwards](port-forwards.md) of your own stay possible: they are your
  decision.
* **Neither `check_silent = "allow"`**: without an answer nothing leaves.
* **1.5.0 or later on every site**: 1.4.0 and older do not read these
  keys. `wanderlan breakout` and the terminal UI refuse it while a
  neighbour runs an older one. Where a file sets it all the same, that
  neighbour goes on with the network it has, and `wanderlan breakout` on the
  server says that it runs fast or without the check. Before a box goes back
  to 1.4.0 or older these settings must go (see
  [Versions and updates](installation.md#versions-and-updates)).
* **Reject instead of Block** in the rules of the firewall. A Block rule
  drops silently, so every refused connection waits the whole `check_wait`
  (a second) first. The status says so where it sees that.

`firewall` (pfSense, OPNsense) is the way for it. With `behind` routers
limit the answers it needs, with `destination` a connection waits for its
destination too and most UDP is refused: allowed connections can fail.

**While the server does not answer** the breakout is closed for new
connections: they are refused at once, and the status says why and since
when. Running ones go on. What the firewall let through shortly before still
works: a target counts `check_outage` seconds from its last test, by default
as long as `check_remember`. `check_outage = 0` ends that: as soon as the
server counts as away (after a few seconds without an answer), everything new
is refused. A long time (it may be longer than `check_remember`) keeps the
targets of every day working through an outage, also those the firewall has
forbidden in the meantime. As soon as the server answers, only
`check_remember` counts again: what is older is tested at its next connection.

**`check_outage` works only as long as the device still knows the address of
its gateway.** The gateway is behind the tunnel. While the server is away
nobody answers a device that asks for the MAC address of its gateway (ARP),
and the client does not answer in its place. Once the device has lost that
address it opens nothing new until the server is back, however long
`check_outage` is. In the lab that was about 12 s after the outage began (a
Linux device). It is so for every breakout, with a check or without.

**After a change at the firewall** a target once let through stays open until
its verdict ends. `wanderlan breakout --forget 20` (or `all`) on the client
makes it test every device anew at once; with `--cut` the running
connections end too.

**A box for itself.** `wanderlan settings breakout-check-mode strict` makes
every check of one box strict, whatever the network says, and
`breakout-check-outage` shortens `check_outage` there. A box can only be
stricter than the network.

**Who may end it.** A client that may change its own tunnel (`changes =
"client"` or `"both"`) can also switch its strict mode off. Where the server
is to decide alone, set `changes = "server"`; the status says so at both
ends. And whoever is root at the client's box can do anything there: strict
mode binds the devices behind the box, not its owner.

More to know:

* A connection to a new target waits one round trip of the tunnel. With many
  targets at once (a web page) they wait side by side, not one after the
  other.
* Several UDP datagrams sent before the answer wait together and leave in
  their order (up to 16 of a connection, 64 KB). Of a ping one packet waits.
* Other protocols than TCP, UDP and ICMP, and IPv6 packets with extension
  headers, are refused: no test stands for them. A destination in `except`
  takes the tunnel instead, with every protocol.
* Where the firewall answers itself for a destination (a DNS redirect, a
  proxy), the answer does not say that the connection may leave: it is
  refused. Such destinations belong into `except`.
* A device that opens very many connections to new targets (more than 50 a
  second for a while) is refused beyond that; the others keep their share.
* A connection that started in fast mode is not stopped by the switch to
  strict (`--forget <vlan> --cut` does).
* Strict mode is about the devices behind the box. What the box opens itself
  is neither held nor tested, also where it has an
  [address of its own in the VLAN](box-interfaces.md#with-a-local-breakout):
  it leaves by its uplink, or, with the default route of that interface,
  goes through the tunnel to the gateway of the VLAN, whose firewall sees the
  connection itself. The devices reach the box at that address also while the
  breakout is closed.
* While the daemon is stopped or restarts, new connections to targets
  without a verdict wait in vain; running ones pause and go on after it
  ([Restarts and updates](#restarts-and-updates)). The same where
  someone deletes the rules: nothing passes until they are back.
* It needs the kernel modules `nft_queue` and `nfnetlink_queue` besides
  those above. Without them the VLAN does not break out: it stays in the
  tunnel, and the status says why.

`wanderlan breakout` shows with strict also how many connections wait, how
long they waited on average and at most, and what was refused without a
verdict and why; the column `CHECK` says `strict`, `fast` or `CLOSED`.
