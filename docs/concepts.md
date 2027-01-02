[← README](../README.md) · [Documentation](README.md)

# Concepts

For two sites the [example of the
README](../README.md#quick-start-a-second-site-in-your-network) is all there is. With more sites, wanderlan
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
addresses (only a [local breakout](local-breakout.md) routes, and only the
public destinations of its VLANs). A box itself has no address in the VLANs
either, unless it gets one as a [box interface](box-interfaces.md).

## Servers and clients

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

## Clients behind NAT

A client opens every connection to its server itself, and its server never
opens one towards it: the server only answers, and sends to where the
client's packets come from. So a client works behind NAT, at home behind a
router or on a mobile connection with a changing public address; several
clients behind the same NAT share its address and are told apart by their
identity.

An **encrypted** tunnel (the default for new tunnels, see
[Encryption](#encryption)) runs through WireGuard on the tunnel port + 1
(UDP 51823). The client sends to that port of its server, with a keepalive
every 25 s that keeps the NAT's mapping open; the server has no address
for the client and answers where the client's authenticated packets come
from. WireGuard follows them in the kernel, also when the NAT gives the
client another port or address; several clients behind one NAT each have
their NAT port and their key. Nothing else is needed for it: no modes, no
test frames, no learning in BPF. `wanderlan status` and the peer details
show the mode `wg`, the last handshake and where the client's packets
come from.

A **plain** tunnel is **VXLAN** on the tunnel port (UDP 51822), one
interface per neighbour. The tunnel between a client and its server runs in
one of two modes; the two daemons find out which one fits (a tunnel can be
set to stay `nat`, see below):

* **`nat`** (where every client tunnel starts): the client may sit behind
  NAT. It sends from the tunnel port, and every 15 s a small keepalive frame
  through its tunnel; that keeps the NAT's mapping open and shows the server
  which address and port the NAT uses for the client (a BPF program on the
  way in of each uplink of the server notes it in the kernel, the daemon
  reads it there; `wanderlan status` and the peer details show it, with how
  long ago the last keepalive came). An uplink is every interface that is
  up, has an IPv4 address (on a box with a tunnel over IPv6 also one with
  a global or unique local IPv6 address), is no port of a bridge, bond,
  team or Open vSwitch (a port of a VRF is one) and is not wanderlan's own. Where a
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
nobody else can send it. The server sends it only to the address where the
client answered a probe of the server (its challenge), never where only a
request came from (a copy of one may come from anywhere): after a start of
the server a tunnel that does not run `direct` says `nat: not tested yet`
until then, a moment. If it arrives, both ends switch the tunnel to
`direct`; after two failed tests in a row they go back to `nat`, and the
pause before the next test doubles (up to a day), so a NAT that only stays
open while the client sends from the tunnel port cannot make it flap. Where
the server sees the client at another address (it moved to another network,
maybe behind a NAT), both ends go back to `nat` at once, until a test gets
through to the new address. Behind
NAT the test frame simply ends at the NAT. An older server or client never
tests: its tunnels stay `nat`. The mode and why show in `wanderlan status`
(`Tunnel to … : VXLAN direct: reached at …`), in the peer details of the
terminal UI and in the log.

**Set to `nat`:** `direct` is not always faster. Its flows go one way each
and are never answered; `nat` is one flow from tunnel port to tunnel port,
answered both ways (see [Tunnel modes and
flows](how-it-works.md#tunnel-modes-and-flows)). A speed test before and
after shows which of the two the network carries faster.
`wanderlan settings tunnel-mode <site> nat` (or `n` in the peer details of
the terminal UI, or "Tunnel from here" in the form of the site) keeps the tunnel to that site in `nat` for good:
`[tunnels."<identity>"] mode = "nat"` in `local.toml` of this box. It takes
effect at once, without a restart. One end of a client tunnel is enough: a
client set so asks for no test, a server set so tests the client no more and
never tells it that the tunnel runs direct. `auto` sets it back; the next
test (at once at the client) finds out again. The status says `nat: through
NAT (set here)`. On an encrypted tunnel the setting has no effect until
the tunnel is plain: WireGuard is one flow from port to port either way.

Between servers the plain tunnels run `direct` (an end set to `nat` sends
from the tunnel port to the address of the other one; set it on both); the
encrypted ones send to the WireGuard port at the address of the other one.
Where
connection tracking
is loaded (a firewall), a server with clients exempts the tunnel packets
from it (`notrack`, table `ip wanderlan`): tracking them would cost every
packet. A stateful firewall on such a server must therefore accept UDP to
the tunnel port by its port, not only as an established connection. The
setting `skip_conntrack` changes it per site: `all` exempts on a server
every tunnel packet, both ways (also to other servers), `off` none.

A client with an IPv6 address behind a stateful firewall (no NAT, but
nothing comes in that it did not ask for) is reached the same way: an
encrypted tunnel as above; a plain one runs `nat`, its keepalives keep
the firewall's connection open and
show the server where they come from, and the test finds out whether the
firewall lets the server in without them (then `direct`). UPnP and NAT-PMP
of the [local breakout](local-breakout.md) open ports of a NAT of IPv4 only;
they play no part in it.

A site with clients of its own must be reachable for them: behind NAT,
its ports are forwarded to it (see [A server behind a
router](#a-server-behind-a-router)). A carrier-grade NAT that gives the
control traffic and the tunnel packets of one box different public
addresses is not supported (the status says so). **A plain tunnel crosses
the transport network unencrypted:** use one only where that network is
private (a LAN, a VPN).

## A server behind a router

A server with a private address (its LAN address, say 10.8.0.1) behind a
router whose public address forwards its ports to it keeps that LAN
address in the network: its LAN and VPN neighbours reach it there. A box
elsewhere cannot; it joins at the router's public address
(`wanderlan join 203.0.113.20 <code>`; [an
invitation](everyday-tasks.md#the-addresses-of-an-invitation) shows it where
the server finds it out) and keeps that address as where
it reaches the server: `[tunnels."<identity>"] address` in its
`local.toml`. Its probes, the sync, its tunnel and WireGuard go there, on
the server's own ports, so the router forwards them with the same numbers
(TCP 51821, UDP 51821 to 51823 by default); the server answers where the
box's packets come from. Nothing of it is synced: the other sites keep
reaching the server at its address in the network. A join through a
forward on the box itself (127.0.0.1, `ssh -L`) keeps nothing: the box
reaches the server at its address in the network.

`wanderlan status` shows `reached at …, set here (in the network: …)` under
the tunnel. `wanderlan settings tunnel-address <site> <address>|default`
and "Address from here" in the form of the site change it, also later (a
new public address of the router), and also between servers: where both
sit behind routers, each sets the other's public address. A box in the
server's own LAN joins at the internal address of the invitation; one that
joined at the router's address goes through the router until `wanderlan
settings tunnel-address <server> default`. Where the server does not
answer 10 s after a join, the joining box says which ports must lead to
it (`wanderlan join`, the setup and `wanderlan status`).

## IPv4 or IPv6

The address of a site in the transport network is an IPv4 or an IPv6
address. A site can have a second address of the other family. Both ends of
a tunnel always have the same family:

* **Between servers** a tunnel runs between their first addresses
  (`address`), so all servers have a first address of the same family.
* **Between a client and its server** it runs over the family the client
  joined with. `wanderlan join 10.8.0.1 <code>` makes a tunnel over IPv4,
  `wanderlan join 2001:db8::1 <code>` one over IPv6. It stays that way:
  wanderlan never chooses or changes the family on its own, and no tunnel
  uses both (see [Project
  decisions](design-decisions.md#one-family-per-tunnel)).

So one server can have some clients over IPv4 and others over IPv6. The
VLANs themselves carry both, whatever the tunnels run over.

A server with one address gets its second one from the first box that joins
over the other family. While an invitation is open, it also takes joins at
its addresses of that family (nothing else is served there), and the address
the box joined at becomes its second one. It has to be a stable address: a
join at a temporary address of the privacy extensions is refused. By hand:
`wanderlan site second-address <site> <address>`, or `none` to take it away.
From then on the site serves that family at this address alone. So where a
box has an internal and a public IPv6 address and boxes elsewhere are to join
over IPv6 too, set the public one by hand first: its LAN reaches it there as
well.
The second address is only for the clients of that family. Every server of
the network needs wanderlan 1.5.4 or later for it. While one runs an older
version, an invitation names no address of the other family, a join there is
refused and says so, and a box with an older version becomes no server where a
site has a second address.

To move a client to the other family, give it its address of that family on
its server, which needs one of that family too: `wanderlan site address
<client> <address>`. Or make an invitation that names it there (`wanderlan
invite --name <site>`), reset its box (`wanderlan reset`) and join again at
the other address. Both ways the site keeps its VLANs and mappings. A box that
was reset is a new one for the clients of its own: these join again too.

Over IPv6 a site sends its probes and tunnel packets from its own address
(there is no NAT), not from a temporary one, and a box that joins gives its
stable address. A server needs its addresses on the box: the other sites send
there. `wanderlan status` warns when one is gone. A client whose address is
gone (its provider gave it a new prefix; its address in the network is its
server's to change) sends from the address the box has now towards its
server, and its server finds it there as it finds a client behind NAT.
`wanderlan status` warns about it until the address is back or its server
changed it (`wanderlan site address <client> <address>` there).

Where a port follows, an address of IPv6 stands in brackets: `wanderlan join
[2001:db8::1]:41821 <code>`.

The servers of a network move from IPv4 to IPv6 with one change of all their
addresses at once (in the terminal UI, which applies its draft as one change,
or in `network.toml`; one address alone would leave tunnels between the
families). Each keeps its IPv4 address as its second one for as long as it
has clients there.

## VLANs like a switch trunk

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
decided. `wanderlan own-vlans <site> 50,60-70` sets them (`none` takes them
away).

## VLAN mappings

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

![The VLAN view of the terminal UI: the mappings grouped by tunnel, each by source VLAN](screenshots/vlans.svg)

*The VLAN view (`3`): the mappings grouped by tunnel (`hq → lab`), each by source VLAN.*

The translation is one way on every kernel: part of the BPF program of the
trunk port in each direction (see [How it works](how-it-works.md#on-each-site); `wanderlan
status` lists it at the trunk, ingress `wl i… vlan=20x,30x,130>30`: tagged 20
and 30 dropped, incoming 130 becomes 30; egress `wl e… vlan=30>130`). It looks
the VLAN ID up in a decision tree (a few comparisons also for many
mappings), rewrites it with its priority bits kept, or drops the frame; a
trunk without mappings gets none. It runs on standard, Raspberry Pi
(checked on Pi OS 6.12 and 6.18, `scripts/pi-kernels.sh`) and vendor
kernels alike. Without BPF there are no mappings (the status and
`wanderlan kernel` say why). Earlier versions translated in tc (flower and
the actions `vlan` and `gact`), in nftables, with VLAN interfaces of the
trunk (8021q, `wlm…`) or in a BPF filter of their own (`wl-vlan …`); what
they left in tc and nftables is removed with the next reconcile, their
interfaces when the service stops or starts (`wanderland --cleanup`
removes every interface labelled `wanderlan`).

The program counts the frames it drops so: `wanderlan status` says `Trunk
ens19: 12 frames tagged with a mapped source VLAN dropped` where there were
any (the overview of the terminal UI too; `--json`: `mapped_drops` of the
trunk, `null` where not known, as after a restart of the daemon until the
program changes; see [MTU and MSS](how-it-works.md#mtu-and-mss)).

A trunk port that carries tagged VLANs beside its untagged one has a
program on its egress against VLAN hopping: a frame the bridge forwards
that would leave untagged with an 802.1Q tag (or one of 0x9100) inside is
dropped, else a sender in the untagged VLAN that puts two tags on a frame
would reach the VLAN of the inner one on the next switch. One with an
802.1ad tag inside leaves and is counted. `wanderlan status` and the
overview say `Trunk ens19: 2 frames with an inner VLAN tag dropped (VLAN
hopping)` where there were any
(`--json`: `hop_drops` and `hop_seen` of the trunk), and the event log
tells it once an hour per trunk while more come.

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
[Troubleshooting, "DHCP replies get lost"](troubleshooting.md#dhcp-replies-get-lost).

## Who knows what

Servers know the whole network. A client knows only itself, its server and
the sites below it (its clients, their clients, ...): it never learns about
the clients of other sites, neither in the terminal UI nor in its
configuration files. Changes made on a client (to itself and to the sites
below it) reach the network through its server; a client + server passes the
changes of its clients on the same way, so they travel up through every site
on the way, and each checks them.

## Who may change what

The tunnel between a client and its server belongs to the two of them. The
option **Changes** of the client says who changes it: **only the server**
(the default of an invitation), **only the client**, or **both**. It covers
what goes through that tunnel, and the option itself:

| Change | Who |
|--------|-----|
| VLANs, mappings, the VLANs of its tunnel, local breakout, port forwards, online state and encryption of a client; its option "Changes" | as its option says: its server, the client itself, or both |
| Address of a client, its server (moving it, making it a server), removing it | its server |
| The same for a server, the tunnels between servers (also their encryption) | every server |
| The VLANs of the network | every site that is not *restricted* |
| Timeouts, MTU check, MSS, ports, invitations | every site, each for itself |
| The name of a site | the site itself, always; its server too |

"Its server" is always the other end of that tunnel: a client + server is
the server of its own clients, the sites above it have no say there, and a
client changes nothing above it. With "only the client", its server has no
say about the tunnel until the client gives it back. A client with "only the
server" is **restricted**: it does not change the VLANs of the network
either. Its own VLANs (see [VLANs like a switch
trunk](#vlans-like-a-switch-trunk)) are always its own business too. Every
site signs what it changes, and every site checks the signatures of a
network it takes over, also from a server (see [Signed
changes](#signed-changes)): someone with root on a site changes only what
that site may change; which box is behind a site is protected by its key
(see [Identities and keys](#identities-and-keys)).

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

## Identities and keys

Every box has an **identity**: a key pair it creates the first time it is
configured or joins (`/var/lib/wanderlan/identity`, readable by root only).
The public half names the site in `network.toml` (`[site."<identity>"]`),
like a WireGuard public key; `wanderlan status` shows it, the terminal UI its first
characters. The two sites of a tunnel derive the keys of that tunnel from
their identities; no key travels over the network or is written to a file:

* the **VNI** of the tunnel (24 bits): the kernel drops tunnel packets
  with another one, so a second box at the same address (behind the same
  NAT) or a cloned machine does not get into the network;
* the **probe keys**: every control probe is encrypted and authenticated
  with a key of the pair (XChaCha20-Poly1305), and a tunnel comes up only
  once the other site has answered with its key ("identity confirmed"). A
  box at its address that answers with another key keeps the tunnel down
  ("wrong key");
* the **sync key**: a site takes a network only from the neighbour that
  holds the key, and gives its own only to it; the exchange itself runs in
  a channel encrypted between the two identities (Noise);
* the **WireGuard key** of the pair: a preshared key on top of the
  handshake of WireGuard, whose own key pair each box derives from its
  identity (the key that signs never goes into the kernel).

Joins tell boxes apart the same way. The same box joins again (also from a
new address). A box that was reset (`wanderlan reset` deletes the identity:
it is a new box afterwards) takes over its old entry, with all its rules
and the role of a server where it was one, only with an invitation that
names that site (`wanderlan invite --name <site>`, nothing else: the entry
keeps its rules) and only if the old box does not answer any more (a client
through its server: once the network takes only signed changes, another
server may not give it another key); a second box at the address
of a site that is still running is refused. A box with the identity of a
site that runs elsewhere (a cloned machine) is refused too: run `wanderlan
reset` on it first. Identities are never edited by hand: a site written
by hand with its name keeps the identity it has.

The control traffic between the sites is always encrypted, the data of a
tunnel where the tunnel is (see [Encryption](#encryption)). A plain tunnel
is only as private as the transport network: its frames are readable on
the way, and its VNI tells boxes apart but does not stop someone who can
see the traffic.

A tunnel needs the identities of both sites: until a site knows that of a
neighbour (a site no box has joined as yet, a site added or written by
hand without the key of its box) there is no tunnel between them, and the
status says why; nor is the neighbour probed: it only gets a hello now and
then, which proves nothing and tells the revision of the network (its own
probes are answered). **No key is taken on trust.** A site added by hand
gets the key of its box in one of two ways: given when it is added
(`wanderlan site add <name> <address> --identity <key>`, or written in the
file as its table name `[site."<key>"]`; it starts online), or confirmed
later (`wanderlan online <site> --identity <key>`, or `o` in the terminal
UI, which shows the key and asks; until then it stays offline). The box
shows its identity with `wanderlan status`, also before it is configured.
A site known by its name only proves the key it holds when this site asks
it for its network; that key is shown in full (the log, `wanderlan
status`, the details of the peer in the terminal UI) for a user to compare
with the one its box shows, and the network of that site is taken only
from the box that proves the confirmed key, never by itself. An edit (the
files, `wanderlan apply`) gives no site a key; a box claims its own. A
neighbour gives its network to sites whose identity it knows, and to a
site it knows only by its name when that one asks from its address with
the key it claims (no site of the network has that key). Sites of older
versions without identities get no tunnel until they are updated (update
all sites).

## Encryption

The data of a tunnel can go through **WireGuard** in the kernel: the VXLAN
tunnel to the peer runs inside it, so its frames are encrypted and
authenticated on the way, and nothing per packet runs in user space. Every
tunnel is encrypted or plain on its own:

* **New tunnels are encrypted**: that of a site that joins with an
  invitation, of a site added by hand and of a site made a server or a
  client. `--plain` (`wanderlan invite --plain`, `wanderlan site add …
  --plain`, `wanderlan role … --plain`) or "Encryption: plain" in the
  invitation or site form of the terminal UI makes it plain. A site that
  joins again keeps what its tunnel was.
* **Tunnels of older versions stay plain** until they are switched:
  `wanderlan encrypt <client> on` (the tunnel of a client to its server;
  `wanderlan encrypt <site> <other site> on` the tunnel between the two,
  also between servers; `wanderlan encrypt --all on` every tunnel this
  site may change, which names the rest), or VLANs (`3`), `t`, `w` on the
  tunnel (`W` for all of
  them, "Encryption" in its form). Like every change it is applied at once
  and rolled back unless confirmed; the tunnel is built anew, a short
  interruption.
* **Plain tunnels** stay for a transport that is private already, a LAN or
  a VPN: VXLAN at the full speed of the box, with every offload of the
  cards (see [Performance](performance.md#encrypted-and-plain-tunnels)).

The encryption of a client's tunnel belongs to that tunnel, like its online
state: its option "Changes" says who switches it. The tunnels between
servers belong to every server (see [Who may change what](#who-may-change-what)).
In `network.toml` it is `encrypted = true` in the table of a client and
`encrypted_tunnels` in the table of one of two servers (see
[Configuration](configuration.md)).

**How.** Every network of a box with an encrypted tunnel has one WireGuard
device, `wlg` and the tag of the network (`wlgx` for the default network;
alias `wanderlan`), with a key pair derived from the identity of the box in that network. The
peers learn the public keys from the encrypted probes, and every pair adds
its preshared key. Inside, every site has an IPv4 address of its own
(one of 240.0.0.0/5, a reserved range no LAN or provider uses, derived from
its identity), and the VXLAN tunnel of an encrypted tunnel runs between
the two inner addresses on a port of its own, over IPv4 also in a network
over IPv6; to the peer only WireGuard packets go. A client behind NAT opens the
connection, its server answers where its packets come from (see [Clients
behind NAT](#clients-behind-nat)). WireGuard makes new session keys every
2 minutes; a restarted peer is set anew at once.

| Port (default) | What arrives there |
|----------------|--------------------|
| control port, UDP and TCP (51821) | the probes, the sync and joining, always encrypted |
| tunnel port, UDP (51822) | the plain tunnels (VXLAN) |
| tunnel port + 1, UDP (51823) | the encrypted tunnels (WireGuard) |
| tunnel port + 2, UDP (51824) | the VXLAN tunnels inside WireGuard: on the box only, nftables drops what comes there for the box other than out of a WireGuard device of wanderlan (what the box forwards, say for a LAN it routes, passes) |
| tunnel port + 3 to + 5, UDP (51825 to 51827), and + 9182 to + 9193 (61004 to 61015) from the fifth lane on | the WireGuard lanes of a tunnel that has them (`lanes`, see [WireGuard lanes](how-it-works.md#wireguard-lanes)): local on the box, no port forward and no firewall rule for them. At the server all lanes arrive at the WireGuard port; at the client only the answers to its own packets come in at these ports, which a stateful firewall lets in by itself |
| TCP 51824 to 51827 and 51804 to 51815 (fixed) at the inner address | the [lane relay](how-it-works.md#the-lane-relay)'s connections between two boxes, inside WireGuard only (51824 and 51825 to 51827 for the first four lanes, the others from the fifth on): no port forward; a firewall on the box that does not let in all of `wlg*` must let these in |

An encrypted tunnel needs the module `wireguard` and nftables (the guard
of the inner port), not IPv6: a box with IPv6 off (`ipv6.disable=1`, or
the sysctls and a read-only /proc/sys) runs it. A box without one of them
keeps its encrypted tunnels down and says why (`wanderlan status`,
`wanderlan kernel`); its plain tunnels run. A firewall must let UDP to the
tunnel port + 1 in at every site a peer has to reach (a server), and on
every box what comes in at `wlg*` (see
[Installation](installation.md#firewall-and-port-forwarding)).

**Lanes and the lane relay.** An encrypted tunnel is one UDP flow on the
path; *lanes* add up to 15 more (extra WireGuard devices `wlgx1` to
`wlgx15` on the same WireGuard port, see [WireGuard
lanes](how-it-works.md#wireguard-lanes)), and a flow stays on its lane.
The *lane relay* gives one TCP connection all of them: the box on the
device's side answers its SYN at once and carries the connection to the
other box as one MPTCP connection over all lanes, and that box connects
on to the server with the device's address. It runs by default on every
box that can (x86_64 or aarch64, MPTCP on;
`WANDERLAN_LANE_RELAY=0` turns it off), for the TCP of the devices over
IPv4 and IPv6 (IPv6 where both boxes have 1.3.29 or later; the legs
between the boxes are IPv4 inside WireGuard either way).
Where both boxes run it, a tunnel whose lanes are set at neither end finds
by itself [how many bring something](how-it-works.md#lanes-auto), else it has
one; a number set at one end holds for both. What a device sees: a closed port or a host that does
not answer looks open at first, then the connection is reset; a restart
or an update of either daemon resets the split connections (an SSH
session through the tunnel, too). See [The lane
relay](how-it-works.md#the-lane-relay).

**The control traffic is always encrypted**, whatever the tunnels are:
the probes with the probe keys of the pair, the sync, the state of a
client and the speed test in a channel between the two identities
(Noise), a join in a connection built from the invitation code first
(SPAKE2; see [How it works](how-it-works.md#control-probes)). There is
no plaintext fallback: a site of this version talks to no site of an
older version (before 1.2), so every site of a network is updated
together (see [Installation](installation.md#versions-and-updates)).

## Signed changes

Every site signs what it changes with the key of its identity (XEdDSA: the
X25519 key signs too, no second key goes around). The network is cut into
**parts** along the rules above, each changed by the same sites: the VLANs
and settings of the network; where a site is (its address and server, and
its removal); its name; its ports; its tunnel (its VLANs, mappings,
breakouts, port forwards, online state, encryption and the option
"Changes"); its own VLANs; the VLANs of each single tunnel; the encryption
of each tunnel between servers; and a site's identity. A signature covers
a part as
it is, with a number (the revision the change made) and the site that
signed it; the signatures travel with the network.

A site that takes over a network checks every part that changed: it must be
signed by a site that may change it, as the network the site has says, and
not be older than the signature it has (an old state sent again; only the
uplink of a client may set back what this site and the sites below it
signed, to a state that is signed, and remove what their own change added;
the newer network of another server that replaces a change made here only
the parts that change changed, to no older state than before it). The site
that sends the network does not count, nor does the way it came: a server that
rewrites the network of another server's client signs it with its own key,
and the others refuse it. A site signs only what it changed itself, and
parts that were never signed (the network as it was before an update): it
never signs anew what another site changed without a valid signature.

A signature counts only in the network it was made for, also where one key
has rights in two (a box whose files were replaced by hand, a copy of it).
For that every server gives the network a **name**, random and made once,
and a site signs with the name of its server. Nobody sets it: it goes
around with the network, stays whatever changes there (a site renamed or
with another key, sites that come and go) and is part of a backup; a reset
removes it.

Sites of versions before 1.3.8 sign without the name. Such signatures count
as before until **1 July 2027**; from then on a change counts only with it.
A client that still runs such a version stays in the network then and takes
what the others change, but its own changes, and those of the sites below
it, are refused: update it. A server that still runs one gives no name:
what it and the sites below it change counts without.

A site gets another key from its own old key, or with a join: the site that
invites the box (for a client its server, for a server another server)
signs the change, and the joining box signs with its new key that it takes
over the entry (older versions cannot; where only signed changes count,
they join as new sites). No site hands an entry to a key whose box did not
ask for it.

The signatures come in two stages, so that sites of different versions keep
working together:

1. Every site of this version signs its changes and checks those of the
   others, but takes a network with a part that is not signed as it must
   be all the same; it says so in its log and in `wanderlan status`. Sites
   of older versions ignore the signatures.
2. Once every site has an identity, every neighbour was heard in its
   probes (every site that speaks them signs), and every part this site
   checks is signed, it takes only signed changes. It stays so (a reset starts anew); a site of an older
   version may still run in the network then, but its own changes are
   refused: update it.

`wanderlan status` shows the stage (`Signed changes: stage 1 ...` with what
stage 2 waits for, or `stage 2`); the signatures are kept in
`/var/lib/wanderlan/signatures`, the names of the network next to them in
`network-names`.

**What the signatures protect, and what not.** They protect what the rules
above give to one site or to a client's server: the ports and the own
VLANs of a site, its name, its identity (only with the consent of the new
key), the tunnel of a client (as its option says), and where a client is
and whether it stays (its server). They do not limit what the rules give
to every server: a server may still change every other server (its VLANs,
its tunnel, where it is), the tunnels between servers and the VLANs of the
network, and remove another server; with it it removes that server's
clients (see [A server is gone for good](troubleshooting.md#server-gone)).
A server may also make another server its client: from then on it is that
site's server, with the rights of a server over its client, also over the
clients of that site, which now hang below its client. And a server that
runs a join itself can make up the box that consents: what a server can do
to another server, the signatures do not prevent; they make sure it is
signed by a server, and they keep a client's own parts and the clients of
a server out of reach of the other sites as long as nobody moves their
server.

## Online, offline and confirmed changes

A site that joins starts **offline**: its tunnel exists but stays down, while
the control channel already shows whether it is reachable, its round trip and
path MTU. Once everything is right, its server takes it online (or the client
itself, as its option "Changes" says); online stays
online, also across restarts, until someone takes it offline.

Every change is applied immediately and must be **confirmed** within the
commit timeout (60 s by default); otherwise the previous state comes back.
So a change that cuts you off undoes itself.

## Several networks on one box

One box can take part in several independent networks, all run by the one
daemon. The network in `/etc/wanderlan` is the **default network**; every
further one has a name and its files in `/etc/wanderlan/networks/<name>` and
`/var/lib/wanderlan/networks/<name>`: its own sites, its own identity of this
box (so its own keys and VNIs, and a WireGuard device of its own), its own
invitations and its own ports.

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
character instead of `vx`; its WireGuard device `wlg` and that character)
and its name in their alias (`wanderlan lab/hq`). Its ports are the next
free control port and the three after it (51831 to 51834). The site names
of the networks are their own: a box may be `hq`
in one network and `lab` in another.
