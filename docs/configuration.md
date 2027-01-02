[← README](../README.md) · [Documentation](README.md)

# Configuration

Two files in `/etc/wanderlan/`, both maintained by the daemon:

* `network.toml`: the network. A server holds the whole network; a client only
  its part of it (itself, its server, the sites below it). The daemons keep the
  files in sync.
* `local.toml`: this host only, never synchronised.

Every reference to a site is its **identity** (the public key of its box,
see [Identities and keys](concepts.md#identities-and-keys)): the name of a site is
only what it is called, it may change, and two sites may have the same one.
The daemon writes the names as comments next to the identities.

`local.toml`:

```toml
self = "Ab3dK9xQ…="  # hq: which site of network.toml this host is
trunk = "ens19"     # the interface carrying the VLANs (several: ["ens19", "ens22"])
# bridge = "lan0"   # the bridge of the trunk, where this box has a br0 of its own

# Optional: the tunnel to dc uses a trunk of its own (a segment of its own),
# always runs through NAT (one flow from tunnel port to tunnel port), and
# this box reaches dc at the public address of the router in front of it,
# which forwards dc's ports with the same numbers (not at dc's address in
# the network).
[tunnels."Hq7pR2mT…="]  # dc
trunk = "ens20"
mode = "nat"
address = "203.0.113.20"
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
encrypted_tunnels = ["Ab3dK9xQ…="]  # hq: the tunnel dc – hq goes through WireGuard

[site."Zp7mW2rT…="]
name = "office"
address = "10.8.0.11"
server = "Ab3dK9xQ…="  # hq     a client of hq
changes = "server"            # only hq changes its tunnel ("client", "both")
encrypted = true              # its tunnel to hq goes through WireGuard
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
# port 443 of lab's uplink leads to the camera in VLAN 30, its port 8443
forward = [
  { name = "camera", vlan = 30, proto = "tcp", port = 443, to = "10.30.0.5:8443" },
]
```

(The identities are 44 characters each; shortened here.) `map` reads like
the VLAN mapping view: `source VLAN = VLAN on the trunk of this site` (or
`"native"` for the untagged traffic). The `network.toml` of `lab` contains
only `hq` (as its server) and `lab`.

Names are for people. The daemon writes, sends and compares only this form;
a site without a box yet (added by hand) has a placeholder instead of an
identity (marked with a comment) until a box joins as it, or a user
confirms the key of its box (`wanderlan online <site> --identity <key>`).
Edited by hand, a file may name sites by their names: `server = "hq"` (a
name only one site has), `self = "hq"`, or a new site as `[site.hq]` with
its address. The daemon replaces them with the identities when it applies
or loads the file (also after `systemctl reload wanderland`) and writes it
back in this form. A new site written with the key of its box
(`[site."<key>"]` with `name`) has that key; an edit gives no other site a
key: a key written for a site that has a placeholder is not taken (the log
says so), and `wanderlan apply` refuses it.
The forms of older versions are read the same way: `[site.<name>]` tables
(1.0.21 and later) and `[[site]]` with `name`, `[[map]]`, `[[tunnel]]`
(1.0.20 and older); where the daemon starts with such a file, the file as
it was is kept as `network.toml.v1` or `.v2`. Versions before this one read only those forms: update all sites,
until then the older ones get no changes.

## Settings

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

![The Settings view of the terminal UI: the settings of this box, each with an explanation](screenshots/settings.svg)

*Settings (`8`): the settings of this box, each with an explanation.*

| Key | Default | Meaning |
|-----|---------|---------|
| `network.vlans` | all | VLANs of every site without its own list. Missing, empty or `"all"`: every VLAN and the untagged traffic. Otherwise e.g. `"native,10-50"`, `"10,20,30-40"` or `[10, "20-30"]`. |
| `network.commit_timeout` | `60s` | Default time to confirm a change (10 s to 1 h). |
| `network.mtu_probe_interval` | `5m` | Default interval of the path MTU measurement (at least 10 s). |
| `network.mss` | unset | Default fixed TCP MSS (536 to 1460) instead of the measured value. |
| `network.control_port` | `51821` | Default UDP and TCP port of the daemons. |
| `network.tunnel_port` | control port + 1 (`51822`) | Default UDP port of the plain tunnels (VXLAN); the encrypted ones use the port after it (WireGuard, `51823`), the VXLAN tunnels inside them the second one after it (`51824`). |
| `network.revision` | `0` | Revision counter of the sync; raised by the daemon. |
| `[site."<identity>"]` | | One table per site, by the identity of its box. |
| `site.<id>.name` | | What it is called: `a-z`, `0-9` and `-`, at most 12 characters. Two sites with identities may have the same one. |
| `site.<id>.address` | | Unique address of the site in the transport network, IPv4 or IPv6 (clients behind one NAT share it). The tunnels between servers run over it, so all servers have one of the same family; the tunnel of a client has the family of the client's address (see [IPv4 or IPv6](concepts.md#ipv4-or-ipv6)). Not a link-local, IPv4-mapped, multicast, loopback or unspecified address; IPv6 is written in the form of RFC 5952 (`2001:db8::1`). |
| `site.<id>.second_address` | unset | The address of the site in the other family, IPv6 for one at an IPv4 address and the other way round: its clients over that family reach it there. The first box that joins over that family sets it; `wanderlan site second-address <site> <address>\|none`. Every server needs 1.5.4 or later: older versions refuse a file with it. |
| `site.<id>.server` | none | The site this one is a client of (its identity); none: a server. |
| `site.<id>.changes` | `both` | Of a client: who changes its tunnel to its server (its VLANs, mappings, the VLANs of that tunnel, breakouts, port forwards, online state, encryption): `"server"`, `"client"` or `"both"`. Invitations write `"server"` unless chosen otherwise. A server has none (every server). |
| `site.<id>.online` | `true` | `false`: the tunnels of the site stay down. Sites that join start with `false`. |
| `site.<id>.encrypted` | `false` | Of a client: `true` runs its tunnel to its server through WireGuard (see [Encryption](concepts.md#encryption)); missing: plain. Invitations, `wanderlan site add` and `wanderlan role` write `true` unless `--plain`; `wanderlan encrypt` switches it. At a server: a warning (its tunnels to other servers are in `encrypted_tunnels`). Older versions do not read a network with it. |
| `site.<id>.encrypted_tunnels` | none | The tunnels between this server and other servers (their identities) that run through WireGuard, e.g. `["Ab3dK9xQ…="]`. At one of the two sites. `wanderlan encrypt <server> <server> on\|off` switches one. Older versions do not read a network with it. |
| `site.<id>.vlans` | `network.vlans` | VLANs this site takes part in. |
| `site.<id>.own_vlans` | none | The site's own VLANs: on its trunk and towards its own clients, never towards its server. The site itself may always change them. |
| `site.<id>.map` | none | VLAN mappings of a client: `{ <source VLAN> = <mapped VLAN> }`. The source VLAN is the VLAN in the network (one of the VLANs of the site, not 1), the mapped VLAN its ID on the site's trunk or `"native"` (untagged), e.g. `{ 30 = "native", 40 = 140 }`. At a server: a warning (new ones are refused). |
| `site.<id>.tunnel_vlans` | none | The most the tunnel to another site (its identity) carries (on top of the VLANs of both sites), e.g. `{ "Hq7pR2mT…=" = "30-40" }`; `"none"`: no VLAN at all. At one of the two sites. |
| `site.<id>.control_port` | `network.control_port` | UDP and TCP port of this site's daemon; at a site with encrypted tunnels none of the two ports after its tunnel port. Only the site itself changes it (`wanderlan settings control-port`). |
| `site.<id>.tunnel_port` | its own control port + 1; without one, `network.tunnel_port` | UDP port of this site's tunnels (at most 65534; a tunnel through NAT sends from it too). Only the site itself changes it. |
| `site.<id>.breakout` | none | [Local breakout](local-breakout.md) per VLAN of a client (not of a server; its ID in the network; untagged: 1): `{ <VLAN> = { uplink = "<interface>", except = [<networks>], upnp = true } }`, all optional, e.g. `{ 10 = {}, 20 = { uplink = "ens20", except = ["203.0.113.0/24"], upnp = true } }`; `upnp`, `natpmp` (missing: `true`; what switches UPnP on writes `false`): see [UPnP](local-breakout.md#upnp-and-nat-pmp-of-a-breakout). Older sites do not read a network with it: update all sites first. |
| `site.<id>.breakout.<VLAN>.check` | `"off"` | The [breakout check](local-breakout.md#breakout-check) of that VLAN: every new connection of the breakout passes at once, a test packet of the same device to the same destination goes through the tunnel and the firewall of the server site, and what that firewall refuses is cut. Where the test ends: `"firewall"` (TTL 1, at the gateway; only for pfSense and OPNsense, which filter before they look at the TTL), `"behind"` (TTL 2, at the router behind it; any firewall), `"destination"` (a real attempt without payload, closed again; the destination sees it); `"on"` is `"firewall"`. Older sites do not read a network with it: update all sites first. |
| `site.<id>.breakout.<VLAN>.check_mode` | `"fast"` | What a new connection does until that firewall has answered: `"fast"` passes at once and is cut when it is refused, `"strict"` waits in the box and leaves only once the firewall let the test through; without an answer it is refused (see [Strict mode](local-breakout.md#strict-mode)). Strict needs `check_gateway` and goes neither with `upnp` nor with `check_silent = "allow"`. Older sites do not read a network with it: update all sites first. |
| `site.<id>.breakout.<VLAN>.check_silent` | `"block"` | What a test without an answer within `check_wait` means: `"block"` refused (a pfSense Block rule drops silently), `"allow"` passed (only an answer that refuses cuts). |
| `site.<id>.breakout.<VLAN>.check_remember` | `60` | Seconds a verdict holds for new connections of the same device, protocol, destination and port (1 to 86400). |
| `site.<id>.breakout.<VLAN>.check_outage` | as `check_remember` | With `check_mode = "strict"`: seconds after its last test a target the firewall allowed still counts while the server is away (0 to 86400; 0: every new connection is refused as soon as the server counts as away). It works only as long as the device still knows the address of its gateway, in the lab about 12 s after the outage began (see [Strict mode](local-breakout.md#strict-mode)). Older sites do not read a network with it: update all sites first. |
| `site.<id>.breakout.<VLAN>.check_wait` | `1000` | Milliseconds a test waits for an answer (100 to 10000). |
| `site.<id>.breakout.<VLAN>.check_gateway` | the gateway each device uses | The gateways of the VLAN at the server site whose firewall decides (an address or a MAC address, or an array of at most 8): the tests go to the first, and only they answer. Older sites do not read a network with it: update all sites first. |
| `site.<id>.forward` | none | [Port forwards](port-forwards.md) of a client (not of a server), one per line: `{ vlan = <VLAN>, proto = "tcp", port = 443, to = "<device>" }` with `proto` `"tcp"` (the default), `"udp"` or `"both"`; `port` one port or a range (`"8000-8010"`: the device gets the same ports); `to` the device (`"10.30.0.5"`, another port `"10.30.0.5:8443"`, IPv6 `"[2001:db8::5]:8443"`, only with a breakout of the VLAN). Optional: `name`, `from` (only these senders, e.g. `["198.51.100.0/24"]`), `uplink` (the interface it comes in at; default: that of the breakout of the VLAN, else the default route), `reflection = false` (no NAT reflection), `enabled = false` (kept but closed). Older sites do not read a network with it: update all sites first. |
| `self` (local) | | Which site of `network.toml` this host is (its identity). |
| `trunk` (local) | | The interface carrying the VLANs, or several (`["ens19", "ens22"]`, bridged like switch ports, the first is the main port). |
| `bridge` (local) | `"br0"` | The name of the bridge of the trunk and the tunnels, for a box that has a `br0` of its own: at most 15 characters, not `wl-…`, not the name of a tunnel, a breakout or a trunk port, not the uplink of a breakout (that one may not be called `br0` either: older versions refuse it). Set it before the setup on such a box (the setup keeps it), or later with `wanderlan settings bridge <name>`: a new name makes a new bridge, and the trunk and the tunnels are off a bridge for a moment. Only the default network of a box has this bridge; further networks bridge their trunks in `wl-<trunk>`. |
| `tunnels."<identity>".trunk` (local) | `trunk` | A trunk of its own for the tunnel to that site: one interface or several. A port belongs to one segment. |
| `tunnels."<identity>".mode` (local) | `"auto"` | How the tunnel from this box to that site runs: `"auto"` direct where the other end is reached, else through NAT (a client tunnel direct where its server reaches the client; between servers direct), `"nat"` always through NAT: one answered flow from tunnel port to tunnel port (see [Tunnel modes](how-it-works.md#tunnel-modes-and-flows)). On a client tunnel one end is enough; between two servers it sets how this end sends, so set it on both. An encrypted tunnel is one WireGuard flow from port to port either way: there the mode counts only once the tunnel is plain (`wanderlan settings tunnel-mode` says so). Without a trunk the table holds only `mode`, `loss_budget`, `relay_queue`, `split_size`, `shape`, `lanes`, `address` or some of them. `wanderlan settings tunnel-mode <site> nat\|auto`, "Mode" in the tunnel settings of the terminal UI (`s` in the peer details; `n` there switches it alone), or "Tunnel from here" in the form of the site (Sites, `e`; through the draft). `"auto"` is never written. Older versions refuse a `local.toml` with `mode`: set it back to `auto` (or remove the line) before a downgrade. |
| `tunnels."<identity>".loss_budget` (local) | `"auto"` (1 %) | The share of its segments the tunnel from this box to that site may send again: `"1%"` (`"0.1%"` to `"10%"`, at most two decimals; also `"1"` or `"1 %"`), `"auto"` (1 %) or `"off"`. The pacer of the tunnel holds the TCP through it to this budget: its window stays a headroom below where more than that is lost, and fq paces it (see [Pacing and windows in the tunnel](how-it-works.md#pacing-and-windows-in-the-tunnel)). `"off"`: the tunnel is only measured. `wanderlan status` and the peer details put the retransmissions it counts beside the budget. `wanderlan settings loss-budget <site> <share>\|auto\|off`, "Loss budget" in the tunnel settings of the terminal UI (`s` or `b` in the peer details), or "Loss budget" in the form of the site (Sites, `e`; through the draft). `"auto"` is never written. Older versions refuse a `local.toml` with `loss_budget`: set it back to `auto` (or remove the line) before a downgrade. |
| `tunnels."<identity>".relay_queue` (local) | `"auto"`: the box's `WANDERLAN_LANE_RELAY_QUEUE_MS`, else `10ms` (latency first) | The queue the [lane relay](how-it-works.md#the-lane-relay)'s connections from this box to that site (its legs) may keep at the narrowest point of the path: a choice of rate against round trip. `"10ms"` (`"1ms"` to `"1000ms"`; also `"10"` or `"10 ms"`): about that much queue, so a ping or a call beside a transfer waits less, at a small cost in rate (latency first; up to about 25 ms of queue where the path's round trip varies or a single connection needs it, and where the path takes longer under any load (a busy mobile cell) up to 75 ms over the idle path, see [The legs' cap](how-it-works.md#the-lane-relay)); `"off"` (also `"0"`): no cap, the legs send from their buffers, one connection gets the most rate (throughput first); `"auto"`: the box's default, `WANDERLAN_LANE_RELAY_QUEUE_MS` in the daemon's environment where it is set, else 10 ms. It caps what this box sends through the tunnel's splits (its upload to that site): for the most rate both ways set `"off"` at both ends. A change holds at once, for the splits that run too. `wanderlan status` says at the line `lane relay:` which one holds and where it comes from (`latency first (10 ms of queue, the default)`, `throughput first (legs not capped, set here)`, `… set by WANDERLAN_LANE_RELAY_QUEUE_MS` for the variable). `wanderlan settings relay-queue <site> auto\|off\|<ms>`, "Relay queue" in the tunnel settings of the terminal UI (`s` in the peer details; `l` there switches auto, off and 10 ms in turn), or in the form of the site (Sites, `e`; through the draft). `"auto"` is never written. Older versions refuse a `local.toml` with `relay_queue`: set it back to `auto` (or remove the line) before a downgrade. |
| `tunnels."<identity>".split_size` (local) | `"auto"` | How large the packets are into which this box cuts what does not fit the path to that site whole (full UDP packets, not TCP), as IP packets on the path. `"auto"`: as large as arrives in order there, which this box measures (some providers cut full packets out of sight, and their parts arrive out of order; see [MTU and MSS](how-it-works.md#mtu-and-mss)); as large as the path takes where all of them arrive in order. `"off"`: as large as the path takes, without a measurement. A number from `1280` to `1500`: that many bytes at most. It holds for what this box sends, with a peer that takes [bundles](how-it-works.md#the-rest-in-the-next-packet). `wanderlan settings split-size <site> auto\|off\|<bytes>`, "Split size" in the tunnel settings of the terminal UI (`s` in the peer details). `"auto"` is never written. Older versions refuse a `local.toml` with it: set it back to `auto` before a downgrade. |
| `tunnels."<identity>".shape` (local) | as `shape` of the box | The most this box sends into its tunnel to that site: `"off"`, `"auto"` or a rate such as `"90mbit"`, as `shape` below (see [The send limit](performance.md#the-send-limit)). It limits what this box sends: set it at both ends for both ways. Rates of several tunnels on one upload do not know of each other: keep their sum below what it carries. `wanderlan settings shape <site> <rate>\|off\|auto\|default`, "Shape" in the tunnel settings of the terminal UI (`s` in the peer details). Older versions refuse a `local.toml` with it: set it back to `default` before a downgrade. |
| `lanes` (local) | `"auto"` | Default [WireGuard lane count](how-it-works.md#wireguard-lanes) for this box. Use `"auto"` or an integer from `1` to `16`. Set it in Settings or with `wanderlan settings lanes <value>`. |
| `tunnels."<identity>".lanes` (local) | as on the box | The same choices for one encrypted tunnel. Explicit `"auto"` overrides a fixed box setting. A fixed count on either end applies in both directions. Two fixed counts use the smaller one. One lane disables splitting. With two automatic ends the [lane relay](how-it-works.md#lanes-auto) can compare counts in traffic. Without a common relay the default is one. Peers through 1.5.0 negotiate at most four. Use `wanderlan settings lanes <site> default` to restore inheritance or open the tunnel settings in peer details. Check the [firewall and downgrade instructions](installation.md) before changing versions. |
| `lanes_min`, `tunnels."<identity>".lanes_min` (local) | `2` | How few WireGuard lanes a tunnel without a fixed number (`lanes`) goes down to while it finds its own: `2` to `16`. This key and the five below are set for every tunnel of the box at the top of the file, or for one in its table, which then holds instead. They count for what this box sends; the other box goes by its own (only `lanes_max` holds both ways). They are not used where the number is fixed (a warning). What contradicts another one, the least above the most or a start outside of both, is refused, in the file, by `wanderlan settings` and in the terminal UI. `wanderlan settings lanes-min [<site>] <n>\|default`, and so on for the others; in the terminal UI in Settings for the box and in the tunnel settings (`s` in the peer details) for a tunnel. **Before a downgrade** to 1.5.0 or older set all six back to `default` (it removes the entry): older versions refuse a `local.toml` with a key they do not know. |
| `lanes_max`, `tunnels."<identity>".lanes_max` (local) | as many as both boxes can | The most lanes such a tunnel gets: `2` to `16`. The smaller number of the two ends holds, both ways. |
| `lanes_start`, `tunnels."<identity>".lanes_start` (local) | `"cores"` | How many lanes such a tunnel starts with, before anything is measured: `"cores"` uses the smaller usable CPU count up to 8, within the configured limits, or `2` to `16`. |
| `lanes_cpu`, `tunnels."<identity>".lanes_cpu` (local) | `"on"` | `"on"`: more lanes than cores only while no core is full, and back to the cores where one is and the lanes above them bring nothing. `"off"`: whatever the cores do. |
| `lanes_retest`, `tunnels."<identity>".lanes_retest` (local) | `"auto"` | When another number of lanes is tested again: `"auto"` 30 minutes after the last test, then twice as long each time up to 8 hours (5 minutes to an hour after one without a clear result), and at once where the line became another one; a time such as `"30m"` (`"1m"` to `"7days"`) always after it; `"never"`: the first result stays until the line is another one. |
| `lanes_gain`, `tunnels."<identity>".lanes_gain` (local) | `"10%"` | The gain from which on more lanes stay: `"3%"` to `"100%"`. |
| `tunnels."<identity>".address` (local) | its address in the network | Where this box reaches that site: its probes, the sync, its tunnel, WireGuard and speed tests go there, on the ports of that site. For a site behind a router that forwards its ports to it with the same numbers (TCP 51821, UDP 51821 to 51823 by default): its address in the network stays the one its LAN and VPN neighbours reach, and a box elsewhere reaches it at the router's public address (see [A server behind a router](concepts.md#a-server-behind-a-router)). `wanderlan join` writes it when the box joined at another address than the site's address in the network. Only for a site this box sends to (its server, or another server), in the family of the tunnel there; elsewhere it is not used (a warning). `wanderlan settings tunnel-address <site> <address>\|default`, "Address" in the tunnel settings of the terminal UI (`s` in the peer details), or "Address from here" in the form of the site (Sites, `e`; through the draft). Never synced. Older versions refuse a `local.toml` with `address`: take it back (`wanderlan settings tunnel-address <site> default`) before a downgrade. |
| `commit_timeout` (local) | `network.commit_timeout` | Time to confirm a change on this site (10 s to 1 h). |
| `mtu_probe_interval` (local) | `network.mtu_probe_interval` | How often this site measures the path MTU (at least 10 s). |
| `mss` (local) | `network.mss` | Fixed TCP MSS (536 to 1460) on this site's tunnels instead of the measured value. |
| `rps_transport` (local) | `"auto"` | Spread incoming tunnel traffic over the cores. [Automatic RPS](performance.md#automatic-receive-steering) follows local traffic and CPU load. `"on"` and `"off"` fix the choice. |
| `rps_trunk` (local) | `"auto"` | The same for the trunk ports. Choose `"auto"`, `"on"` or `"off"`. |
| `rps_tunnel` (local) | `"auto"` | The same for the flows inside each tunnel after unpacking. Choose `"auto"`, `"on"` or `"off"`. |
| `skip_conntrack` (local) | `"clients"` | Which tunnel packets skip connection tracking where it is loaded: `"clients"` (on a site with clients those that come in at its tunnel port, from clients and servers alike), `"all"` (on a server every tunnel packet, both ways), `"off"`. The VXLAN packets inside WireGuard skip it on every site but with `"off"`. A lane server of WireGuard lanes skips it for its WireGuard port at `"clients"` too (and for its lanes' ports where it is the lane server of every tunnel with lanes); with `"off"` it runs one lane. |
| `fragments` (local) | `"auto"` | Where IPv4 packets too large for the path are split: `"auto"` (by this box towards the peers whose path loses fragments, else the tunnel packets outside; towards a peer that [bundles](how-it-works.md#the-rest-in-the-next-packet) always between the two boxes; in a network over IPv6 always by this box, as no router fragments IPv6), `"inside"` (by this box towards every peer whose path is smaller than a full frame), `"outside"`. A tunnel with several [lanes](how-it-works.md#wireguard-lanes) splits them by this box or between the boxes with each of the three: no lane depends on fragments of the path. See [MTU and MSS](how-it-works.md#mtu-and-mss). |
| `shape` (local) | `"off"` | The most this box sends into each of its tunnels without a `shape` of its own: `"off"`, `"auto"` or a rate such as `"90mbit"`, `"1.5gbit"` (IP packets on the path). On an encrypted tunnel a [send limit](performance.md#the-send-limit) for everything in it over all its lanes, the [lane relay](how-it-works.md#the-lane-relay) too; `"auto"` learns it in running traffic. On a plain tunnel a shaper (`cake`) on its interface; `"auto"` is 90 % of what a speed test measured towards its peer. An encrypted tunnel of a box where VLANs have a class (`[priority]`) has the shaper as well, and offers no lane relay. |
| `breakout_fastpath` (local) | `"on"` | The fast path of the [local breakouts](local-breakout.md) of this box: their established connections skip connection tracking, routing and the firewall rules of the box until they end or have been idle for 30 s. `"on"` (where the kernel has flowtables), `"off"`. |
| `breakout_check_mode` (local) | `"network"` | The mode of the breakout checks on this box: `"network"` as `check_mode` of each VLAN says, `"strict"` every check of this box is strict. A box can only be stricter than the network. A VLAN whose check has no `check_gateway`, or with `upnp`, stays in the tunnel with it. `wanderlan settings breakout-check-mode strict`. Older versions refuse a `local.toml` with it: remove the line before a downgrade. |
| `breakout_check_outage` (local) | `"network"` | The longest `check_outage` of the strict breakout checks on this box, in seconds (0 to 86400); the shorter one of the two counts. Either works only as long as the device still knows the address of its gateway, in the lab about 12 s after the outage began. Older versions refuse a `local.toml` with it: remove the line before a downgrade. |
| `breakout_keep` (local) | `60` | How long the connections of the [local breakouts](local-breakout.md) and port forwards of this box outlive a stop of wanderlan, in seconds (0 to 60), so that [a restart or an update](local-breakout.md#restarts-and-updates) does not end them. Until the next start nothing of them passes; after that time nothing of them is left on the box. `0` or `"off"`: they end with the stop. Older versions refuse a `local.toml` with it: remove the line before a downgrade. |
| `fast_stop` (local) | `"auto"` | Whether the kernel hurries while wanderlan starts and makes its interfaces and programs, and while it stops and removes them. `"auto"`: `/sys/kernel/rcu_expedited`, a setting of the whole box, is 1 for that second, then as before, also after a crash; a box that has it on already keeps it (see [Project decisions](design-decisions.md#rcu-expedited)). `"off"`: wanderlan leaves it alone, a stop with many VLANs takes up to 4 s longer, and after a start the lane relay takes its first connections up to 3 s later (those before it run over one lane to their end). With several networks `"off"` in one of them is enough. Older versions refuse a `local.toml` with it: remove the line before a downgrade. |
| `spanning_tree` (local) | `"auto"` | The spanning tree messages of the switches, which the tunnels pass on. `"auto"`: a switch that names a worse root than one on another port, as after a restart of a box, waits until it heard the better one, at most 10 s, so that no switch blocks its port for that (see [The spanning tree of the switches](how-it-works.md#the-spanning-tree-of-the-switches)). `"pass"`: every message goes through at once, as before 1.5.5. Older versions refuse a `local.toml` with it: remove the line before a downgrade. |
| `tcp_congestion` (local) | `"bbr"` | The TCP congestion control with which this box itself sends, over the connections that start or end on it (the TCP of `wanderlan speedtest`, the sync, a service on the box); not that of the devices behind it, whose frames it only carries. `"bbr"` sets BBR as the default of its network namespace (`net.ipv4.tcp_congestion_control`) in place of the kernel's own (`CONFIG_DEFAULT_TCP_CONG`, nearly always `cubic`), where the kernel has it (`tcp_bbr`); a value someone else chose stays, also a `cubic` a sysctl file sets (one set by hand looks like the kernel's own). `"system"`: the box's own. The value before comes back with `"system"`, at a reset and when wanderlan stops; a container made meanwhile keeps `bbr` as its own. A box with several networks keeps its own while one of them has `"system"`. See [Performance](performance.md#tcp-of-the-box-itself). Older versions refuse a `local.toml` with it: remove the line before a downgrade. |
| `storm` (local) | `"off"` | The most broadcast and multicast frames per second of a VLAN that go into each tunnel of this box, e.g. `1000`; the rest is dropped. `"off"`: no limit. See [Broadcast storms](#broadcast-storms). |
| `[storm_vlans]` (local) | none | VLANs with a limit of their own instead of `storm`: `<VLAN> = <frames/s>` or `"off"` (none for that VLAN), e.g. `20 = 5000`, `40 = "off"`. `wanderlan settings storm-vlan <vlan> <frames/s\|off\|default>`; the configuration check warns of an entry for a VLAN this site does not have (it has no effect). |
| `loop_guard` (local) | `"auto"` | From how many broadcast and multicast frames a second that come in through a port the [loop guard](how-it-works.md#loops) shuts it down, while addresses keep moving there. `"auto"`: 1000, at a tunnel half the `storm` limit of the VLAN where that is less. `"off"`: it only warns. A number: from that many, whatever the limit is. |
| `loop_guard_return` (local) | `"auto"` | When a port the loop guard shut down comes up again on its own. `"auto"`: after a minute, then twice as long each time, up to an hour. `"never"`: only with `wanderlan unblock` or a confirmed change. A time from `"10s"` to `"7days"`: always after it. |
| `user_guard` (local) | `"on"` | Whether other users of this box are kept from the tunnels. `"on"`: only root sends to the inner addresses (`240.0.0.0/4`) and to the peers of plain tunnels, and only root binds a port of wanderlan; where the kernel has no cgroup programs, `wanderlan status` says that nobody is kept. `"off"`: every user can, e.g. for a monitoring agent without root. The box has one guard: with several networks it goes once each of them has `"off"`. |
| `pmtu_guard` (local) | `"on"` | Whether ICMP messages that a packet was too big are dropped where they would lower the path MTU of wanderlan's own packets below what this box measured. `"on"`: they are, so a forged one cannot slow the tunnels down; where one is dropped, the paths are measured again (at most once in 5 minutes). `"off"`: every such message counts, for a path whose MTU often changes. Messages about other traffic of the box (IPsec, GRE, 6in4, TCP) are affected only where it goes to the address of a peer. |
| `relay_share` (local) | `"auto"` | How many connections the [lane relay](how-it-works.md#the-lane-relay) of this box carries for one peer at once at most. `"auto"`: what the open files of the daemon leave room for (6 per connection; `LimitNOFILE` of the unit allows 524288 of them), shared alike among the peers, at least 64. A number (`16` to `1000000`): that many for each peer. The lower number of the two boxes counts. New connections beyond it go through the tunnel unsplit, on one lane, and `wanderlan status` says so. |
| `relay_mac_check` (local) | `"on"` | Whether the [lane relay](how-it-works.md#the-lane-relay) opens a connection to a server at this site only where the server answers to the MAC of the device that asked. `"on"`: a device cannot connect with the address of another one of its VLAN; one that sends from another MAC than it is answered at (a router with VRRP or CARP, some bonded network cards) goes past the relay, at the speed of one lane. `"off"`: every answer counts, as before 1.5.2, only where every device of the VLANs is trusted. |
| `relay_fresh_start` (local) | `"auto"` | Whether the [lane relay](how-it-works.md#the-lane-relay) lets the congestion control of a connection begin anew where BBR holds one of its lanes at a low rate after losses in the first 10 seconds (see [Slow starts](how-it-works.md#slow-starts)). `"off"`: such a lane is left to the kernel. For what this box sends; the other box has its own setting. Versions before 1.5.5 refuse a file with it. |
| `ask_public_address` (local) | `"on"` | Whether this box asks two services on the internet for its public address while an invitation is shown (see [The public address](#the-public-address)). `"off"`: never. Only in this file, not on the Settings page. Versions before 1.5.4 refuse a file with it. |
| `[priority]` (local) | none | The class of VLANs in the shaper of the tunnels (only with `shape`): `<VLAN> = "voice"`, `"video"` or `"bulk"`, e.g. `20 = "voice"`; every other VLAN is best effort. `wanderlan settings priority <vlan> <voice\|video\|bulk\|default>`; the configuration check warns of an entry for a VLAN this site does not have (it has no effect). See [Performance](performance.md). |
| `[interfaces.<VLAN>]` (local) | none | An address of this box itself in a VLAN of the network (its ID, or `native`): a [box interface](box-interfaces.md), one table per VLAN with the keys below, e.g. `[interfaces.10]` with `ipv4 = "dhcp"`. `wanderlan interface add\|set\|remove`, or `b` in the VLANs of the terminal UI. Older versions refuse a `local.toml` with it: remove the interfaces before a downgrade. |
| `[tunnels."<identity>".interfaces.<VLAN>]` (local) | none | The same in a VLAN of the trunk of its own of the tunnel to that site (only with `trunk` above). |
| `interfaces.<VLAN>.mac` (local) | `"derived"` | Its MAC address: `"derived"` (from the machine id and the serial number of the hardware, the network and the VLAN: the same after a new installation, another one with a new image or on another board), `"random"` (drawn once, then kept here as `"random:<MAC>"`) or an address such as `"02:00:5e:00:53:1e"`. See [The MAC address](box-interfaces.md#the-mac-address). |
| `interfaces.<VLAN>.ipv4` (local) | `"dhcp"` | `"dhcp"`, an address with the prefix of its subnet (`"192.0.2.57/24"`) or `"off"`. |
| `interfaces.<VLAN>.gateway` (local) | what DHCP names | The VLAN gateway for replies beyond the subnet and for outgoing routes. |
| `interfaces.<VLAN>.ipv6` (local) | `"off"` | `"off"`, `"slaac"` (the prefix a router of the VLAN advertises) or an address with its prefix (`"2001:db8::57/64"`). |
| `interfaces.<VLAN>.gateway6` (local) | with `"slaac"` the router that advertises itself | As `gateway`, for IPv6; may be link-local. |
| `interfaces.<VLAN>.routes` (local) | none | Additional networks for new connections from the box through the gateway, e.g. `["198.51.100.0/24"]`. Replies need no entry. |
| `interfaces.<VLAN>.default_route` (local) | `false` | `true`: new connections of the box to everywhere else leave here too, while a tunnel with the VLAN is up; the tunnels and what wanderlan itself sends stay on the uplink. One interface of the box can have it. |
| `interfaces.<VLAN>.dns` (local) | what DHCP names | DNS servers for `dns_domains`. |
| `interfaces.<VLAN>.dns_domains` (local) | none | The domains they are asked for, with systemd-resolved. Without them the servers are only shown; the DNS of the box is never replaced. |
| `interfaces.<VLAN>.allow` (local) | `["ssh", "ping"]` | What the VLAN reaches on the box: `"ssh"`, `"ping"`, `"http"`, `"https"`, `"snmp"`, ports such as `"tcp/8443"` or `"udp/5000-5010"`; `[]`: nothing. The ports of wanderlan stay closed. |
| `interfaces.<VLAN>.allow_from` (local) | everyone the box answers | Limit services to these sources, e.g. `["192.0.2.0/24"]`. By default [all routed networks](box-interfaces.md#who-reaches-the-box) with a VLAN gateway, otherwise only the local subnet. |

Every file is checked when it is loaded or applied; problems are reported
with file and line:

```
network.toml:24: error: site "office": vlans: VLAN ID 5000 is outside 1-4094
network.toml:26: error: map #2: source VLAN 60 is not one of the VLANs of site "office" (10,20)
```

Identities and addresses are unique (names too for sites without a box
yet), addresses are usable unicast addresses and both ends of every tunnel
have the same family, servers are existing sites and never form
a circle, mappings use VLANs of their site (at most one native mapping
per site, no mapped VLAN used twice, no source VLAN mapped twice per site),
`self` exists, and unknown keys are errors (typos). Older files load
too: `role` and `hub` (wanderlan 0.1) are ignored with a warning, and in the
old form (`[[site]]`) a site with `managed_by` but without `uplink` is a
client of its manager. `managed_by` and `self_managed` (before `changes`)
become `changes`: a manager alone `server`, with `self_managed` `both`, the
site itself `client`, none `both`.

## The public address

A box behind a router does not know the address the internet sees it at. While
an invitation is shown, it asks for that address, so that the invitation can
name it too: `wanderlan invite` and `wanderlan invite list`, and the window
"Open invitations" of the terminal UI. It asks again after a minute at the
earliest.

It asks two services, each with one UDP packet (STUN, RFC 8489):

| Service | Provider |
|---------|----------|
| `stun.cloudflare.com`, UDP 3478 | Cloudflare |
| `stun.l.google.com`, UDP 19302 | Google |

They see the public address of the box, the port of its router and the time,
as every server does that a packet reaches. The packet contains a random number
and nothing about wanderlan, the network or the invitation. The names are
looked up with the DNS server of the box. The address counts only if both say
the same one and it is an address of the internet; after two seconds the box
gives up. Without an answer the invitation shows the internal addresses only.

Nothing is asked where the box has a public address itself or does not reach
the internet by the interface of its address in the network, nor by
`wanderlan invite list --json`. `ask_public_address = "off"` in `local.toml`
ends it for good.

## Broadcast storms

A loop behind a trunk port, or a device gone wrong, can flood a VLAN with
broadcasts. The bridge sends every one of them into every tunnel, and so
to every other site, where they fill the uplink and the CPUs. `storm`
limits the broadcast and multicast frames of each VLAN that go into each
tunnel of this box, per second; `[storm_vlans]` gives single VLANs a limit
of their own, or none:

```toml
storm = 1000          # every VLAN: at most 1000 frames/s into each tunnel

[storm_vlans]
20 = 5000             # VLAN 20 carries much multicast (video)
40 = "off"            # VLAN 40: no limit
```

The BPF program on each tunnel counts the frames of each VLAN in windows
of one second and drops those beyond the limit as they leave (the program
shows `storm=1000,20:5000,40:off` in `wanderlan status`). Each tunnel has
its own count: a storm toward one site leaves the others their share.
Frames the box sends itself are not counted. While frames are dropped,
the log warns at most once a minute per tunnel and VLAN (`VLAN 30:
broadcast storm toward office, 1520 frames dropped (limit 1000
frames/s)`), the details of the tunnel (`wanderlan status`, the terminal
UI) show what was dropped per VLAN, and `wanderlan check` warns while
there were drops in the last minute.

Unicast to an address the bridge has not learned yet is flooded too, but
it leaves a tunnel like any other unicast frame and cannot be told apart
there: it is not limited. A limit set too low drops ARP, DHCP and the
neighbour discovery of IPv6 too: set it well above what the VLAN carries
normally (a few hundred frames per second are a lot for most VLANs). The
CPUs of the box count without locks, so the limit is a rate, not an exact
number. A program the kernel refuses for a tunnel with the split horizon
is loaded without the limit (see `wanderlan status`).

## Limits without a setting

These hold on every box and have no key: a switch would help whoever floods
the box more than its owner. The log names refused connections to the control
port and to the API (at most once a minute) and refused joins; what is held
back at the probes shows nowhere.

| What | Limit |
|------|-------|
| Connections to the control port at once | 64, of them 16 only for addresses of known peers; 8 per source (an IPv4 address, an IPv6 /64), 32 per IPv6 /48 |
| Time from such a connection to its request | 5 s; 60 s for the whole connection |
| Attempts to join | 5 a minute per source, 20 per IPv6 /48, 120 in all |
| Key derivations for boxes not known yet | 8 a second per IPv4 /24 or IPv6 /64, 64 in all |
| Answers to probes that prove nothing | 4 a second per IPv4 /24, IPv6 /64 and /48, 256 in all |
| Answers to probes of a known peer that do not count (copies, a box that just started) | 64 a second per IPv4 /24, IPv6 /64 and /48, 256 in all |
| Challenges to a new address of a client | 1 a second per source, 4 per client |
| A client ahead of its server | 64 revisions; beyond that it takes the state of the server |
| A step of the revision of the network | 2^20 |
| Lists and tables inside each other in a message | 32 |
| Addresses the loop guard tracks | 65536 per bridge; those seen longest ago go first |
| Floor of the path MTU under `pmtu_guard` | 80 bytes below the lowest measured path; 1280 (IPv6: 1281) before a measurement |
| Verdicts of the breakout check | one line a second per router; a gateway stays for 30 s after its last sign |
| New IPv6 routers in a VLAN | 16 an hour |
| UPnP at a breakout | 16 connections per gateway, 4 per device; names of 8192 devices |
| Connections to the API | 64, 16 per user, 4 more for root |
| What waits for a client of the API | 8 MiB or 1024 messages, 30 s unread; a request line 4 MiB, its end within 10 s |
| Entries in an answer to `mac_table` | 16384, the newest; `mac_table_total` has the number of all |
