[← README](../README.md) · [Documentation](README.md)

# Terminal UI

`wanderlan` without arguments starts the TUI: keyboard first, works over SSH
and needs at least 80×24 (larger terminals show more). `?` shows all keys,
starting at the section of the current view; the bar at the bottom shows the
most important ones of each view (in the Overview those of the selected row:
a neighbour or a site), and ends in `? more` when not all of them fit. Columns are as wide as their content; a
text cut short ends with `…` and the line below the list shows the selected
row in full. Every list
scrolls with Up/Down, PgUp/PgDn, Home and End and shows a scrollbar when it
holds more than fits; `/` searches in Sites, VLANs, MACs and Log. `--mouse`
enables the mouse: a click selects a row (a second click opens it), the
wheel scrolls the list under the pointer, the keys in the bottom bar can be
clicked. Pasted text goes into the text field that has the keys (a form, a
search, the setup) as one line, its lines joined by `, `; elsewhere it is
dropped, so that it never acts as keys. In a text field Ctrl-A/Ctrl-E (or
Home/End) go to the start or the end, Ctrl-U and Ctrl-K delete before or
after the cursor, Ctrl-W the word before it.

![The overview of the terminal UI on hq: the tunnel neighbours with round trip, path MTU and traffic, a graph of all tunnels and the known sites](screenshots/overview.svg)

*The overview (`1`): the tunnel neighbours live, the traffic of all tunnels and every known site.*

## Views

| Key | View |
|-----|------|
| `1` | Overview: this site with its role, the tunnel neighbours live (reply, round trip, path MTU, MSS, port state, MAC addresses, throughput, config in sync or `refused`; from 128 columns on the version of wanderlan of each, marked where it is another than this site's), traffic of the tunnels (with what the [lane relay](how-it-works.md#the-lane-relay) carries past their VXLAN device) and of every trunk, a graph of all tunnels and the LOAD of each over time (`z`: 2 min, 10 min, 1 h), and all known sites with role and link (`via hq` for sites without a tunnel from here), each server with its clients indented below. Above them the header names the problems of this site, each on a line: blocked ports with when they come back (`vx-lab, again in 4m (3rd)`: shut down the third time, up again in 4 minutes) and where to unblock them, identities that collide (their tunnels are not built), sites added by hand whose box offers an identity not confirmed yet, other users of the box not kept from the tunnels, and notes such as the frames a trunk dropped against VLAN hopping; where it does not fit about a third of the window, it keeps the problems first and `… N more lines` says how many it leaves out (`wanderlan status` shows them all). One cursor runs through the neighbours and the sites. `Enter` on a neighbour: traffic graph, the VLANs of the tunnel with their live traffic (Up/Down, `Enter` opens one: every port, MACs, graph; `m` its MAC table, PgUp/PgDn scroll its ports), round-trip graph with the lost probes, min/avg/max round trip, jitter, probe loss, counters, the broadcasts dropped beyond the [storm limit](configuration.md#broadcast-storms) per VLAN, its identity and version of wanderlan (for a site added by hand the identity its box offers, in full on a line of its own, to compare with the one `wanderlan status` shows there), where it is probed (its address and control port; `(set here; in the network …)` where this box reaches it at an address of its own) and, without answers, what to check on a line of its own, with the ports that matter for that tunnel (this site's own for a client of this site), which ports the tunnel needs open, or forwarded with the same numbers by a router in front (`Open ports`: at the ends that listen, the server of a client tunnel or both servers, the control port, UDP and TCP, and the WireGuard port of an encrypted tunnel (`all N lanes` at the lane server, where every lane arrives on the wire; between two servers the other gets lane 1 there) or the tunnel port of a plain one; `✓` where the probes are answered or WireGuard shook hands, `✗` where not, nothing where this box cannot tell; a client needs nothing; for an encrypted tunnel also what it does not need, the tunnel port and the ports after the WireGuard port, and that the firewall of each box must let in what comes out of `wlg*`), how the tunnel runs and why (`wg` for an encrypted tunnel, with its last WireGuard handshake, where its packets come from and what went through), and its mode (`auto`, or `nat (set here)`: `n` switches between the two, applied at once like a setting, `c` keeps it; no effect while the tunnel is encrypted; see [Tunnel modes and flows](how-it-works.md#tunnel-modes-and-flows)), its WireGuard lanes (a row `Lanes` below `Encryption` with what both ends offer and agreed, see [WireGuard lanes](how-it-works.md#wireguard-lanes), and, with more than one, a table with a row per lane, counted from 1: its state, its traffic now (`IN b/s`, `OUT b/s`), its way on the wire (`here :<port> ↔ <address>:<port>`: every lane reaches the lane server at its WireGuard port), its last handshake, its traffic since it was set up, the subflows of the lane relay on it (`RELAY`) and the law of the pacer for it (`LAW`); a narrow terminal leaves out the totals, then the subflows, the handshake and the way on the wire), a row `Lane relay` whether the [lane relay](how-it-works.md#the-lane-relay) splits the devices' TCP connections through the tunnel, its splits and bytes, or why not, what the box measures of the TCP it sends through the tunnel (`Pacer`: rate, round trip, data in flight, connections, the share retransmitted beside the loss budget, first sightings, D-SACKs, the share not TCP, or why it measures nothing; see [What the box measures in each tunnel](how-it-works.md#what-the-box-measures-in-each-tunnel)) and what its law does for the whole tunnel (`Steering`), and, at the top, the row `Settings` with what this box sets for the tunnel; `s` opens its **tunnel settings**: "Relay queue" (`auto (default)`: a short queue on the path, 10 ms unless the daemon's environment sets another, for a short ping beside a transfer at a small cost in rate; `off`: the lane relay sends uncapped for the most rate; `own value`: as auto, with "Own value (ms)", 1 to 1000; it counts for what this box sends, so set it at both ends; the row `Lane relay` says which holds), "Shape" (the most this box sends into the tunnel, see [The send limit](performance.md#the-send-limit): `as the box`, `off`, `auto`, or `own rate` with "Own rate", e.g. `90mbit`; for what this box sends, so set it at both ends), "Loss budget" (a share such as `1%`, `auto` for 1 %, or `off`), "Lanes" (the WireGuard lanes, `1` to `4` or `default`), "Mode" (`auto` or `nat`) and "Address" (where this box reaches the site, if not at its address in the network), applied at once like a setting, `c` keeps them (`b` opens the same window on the loss budget, `l` switches the relay queue alone: `auto`, `off`, `10ms` in turn, `n` the mode) (Left/Right: the next neighbour; PgUp/PgDn scroll all this where the terminal is too small for it); on a site: its details. `o` on a site takes it online or offline (to the review), `u` / `U` unblock the port of a neighbour / a trunk port, `p` measures the path MTU, `S` runs a speed test to the selected neighbour and `P` shows what limits the throughput of this box (the results of `wanderlan speedtest` and `wanderlan perf`, in a window), `t` optimizes the tunnel to the selected neighbour again (with `rps_transport` or `rps_tunnel` = `"auto"` here or there; also in its details). While a tunnel is optimized (about 30 s), a line above the neighbours, `tuning…` in its row and the status line of every view show it; its details show what was measured and kept, or the setting. |
| `2` | Sites: name, address, VLANs, role, who changes it ("Changes"), tunnel; clients indented below their server. `Enter`: details (role, address and ports, VLANs, every tunnel with what it carries, mappings, who may change it, how the tunnel from this box to it runs: direct, through NAT or through NAT (set here), and "Address from here" where this box reaches it at an address of its own; Up/Down: the next site). Invite (`i`; "Encryption": encrypted (WireGuard), the default, or plain), open invitations (`I`), online/offline (`o`; a site added by hand goes online only with the identity its box offers: `o` shows it in full and asks, `y` takes it at once, to confirm like every change; its details show the key it offers), new (`n`, with "Encryption" too; it starts offline until the identity of its box is confirmed), edit (`e`: name, address, VLANs, "Server", "Changes", "Encryption" (of a client its tunnel; made a server, its tunnels to the other servers), "Own VLANs", and for a site this box has a tunnel to "Tunnel from here": `auto` or `nat`, "Loss budget" (`auto`, a share such as `1%`, or `off`) and "Relay queue" (`auto`, the default, `off` for the most rate, or a value of your own in ms, as in the tunnel settings of the peer details), settings of this box that go into the draft like the rest; for its server or another server "Address from here": where this box reaches it, e.g. the public address of a router in front of it that forwards its ports (empty: its address in the network; see [A server behind a router](concepts.md#a-server-behind-a-router)), the same way), rename (`N`), delete (`d`), the VLANs of the network (`m`), trunk ports of this host (`l`), unblock the tunnel port to the site (`u`). |
| `3` | VLANs: the VLANs of the network (`v`) and the mappings (`n`, `Enter`, `d`), grouped by tunnel (server → client), with search (`/`) and one tunnel after the other (`f`); conflicts are marked right away. Where this site has [own VLANs](concepts.md#vlans-like-a-switch-trunk), a line names them; `wanderlan own-vlans` sets them (and "Own VLANs" in the form of the site, `2` and `e`, where this site may change its own entry). `t` switches to the tunnels: what each carries, its limit and in the column `DATA` whether it is `encrypted` or `plain` (`*` where the draft differs); `Enter` or `e` edits a tunnel (its limit and "Encryption"), `d` lifts the limit, `w` switches the encryption of the selected tunnel and `W` that of every tunnel this site may change (it asks first), into the draft (see [Encryption](concepts.md#encryption)). `b` opens the list of the [box interfaces](box-interfaces.md), the addresses of this box itself in VLANs: per row the VLAN, the name, the MAC address with its kind, DHCP or static, the address and the state (green: it has its address, yellow: it waits, red: an error with the reason), below the chosen one from where the box is reached and what else to know; `n` adds one, `Enter` or `e` edits it, `d` removes it (asks first), `g` asks for the address again. The form names the network and the VLAN it is for. They are settings of this box: applied at once, `c` keeps them. A VLAN in which the box has an address is marked `⌂`, also in the VLANs of a tunnel (peer details); `b` in the window of a VLAN goes to its box interface, or to the form of a new one. |
| `4` | Breakout: the [local breakouts](local-breakout.md) of all sites, grouped by tunnel (server → client), per VLAN, with uplink and exceptions; for this site where IPv4 and IPv6 leave now (or why they go through the tunnel) and the traffic, above it the uplinks of this box. New (`n`), edit (`Enter`; `Enter` on the uplink lists the interfaces of this box to choose from), remove (`d`), search (`/`), one tunnel after the other (`f`). With UPnP on, the column `UPNP` and the detail lines show the ports its devices opened. The form's "Breakout check" and the fields below it set the [breakout check](local-breakout.md#breakout-check) (those only with the check on; "Server away (s)" only with the mode `strict`); the column `CHECK` shows its mode (`fast`, [`strict`](local-breakout.md#strict-mode); `paused` while it pauses, `CLOSED` while a strict one lets nothing new out; `fast` in yellow where the network says strict), the detail lines the setting, why it pauses or is closed, the counters, with strict what waits and how long, the last connections it cut, where tests got no answer the advice to switch the firewall's Block rules to Reject, and for `firewall` that it is right only for pfSense/OPNsense. |
| `5` | NAT: the [port forwards](port-forwards.md) of the clients, grouped by tunnel (server → client): name, protocol, the port outside, the device, VLAN; for this site whether it is open now (or why not, and what to know: a private uplink address, a port the box uses itself), above it the uplinks of this box with their addresses. New (`n`), edit (`Enter`; `Enter` on the uplink lists the interfaces of this box to choose from), on/off (`Space`), remove (`d`), search (`/`), one tunnel after the other (`f`). |
| `6` | MAC addresses, grouped by VLAN or by site (`g`): each device with its IP address (IPv4, else one that is not link-local, `+2` for two more), the name of its DHCP request, the vendor of its card (with the package ieee-data), the site or VLAN and its age; below, the selected device with all its addresses, its port and site. The addresses come from its ARP and neighbour discovery as they come in at a trunk port or a tunnel (only that to a group: of IPv6 mostly the link-local address, a global one only where the device resolves a neighbour from it or announces it to a group), the name from its DHCP request (kept for a day after it was last seen, also over a restart). Search (`/`: a MAC, also as `5254.0012.3456` or without separators, a part of an IP address, a name, vendor, port or site; `vlan:20` for one VLAN), sort within the groups (`s`, `o`). Where the daemon sends only its newest 16384 addresses, the count reads `120 of 20000 (newest 16384 only)`: the search covers those. |
| `7` | Log: live events in local time (`t`: UTC), filter by level (`l`), site (`p`) and text (`/`). `h` switches to the changes of the network and back: the revisions this site kept (the last 100), the newest first, each with when it was confirmed here, how it came (made here and by which user, via a neighbour, a join, the files), which sites signed it and the lines it changed; `Enter` shows what one changed, coloured as in the review (`wanderlan revert` takes one back, see [Everyday tasks](everyday-tasks.md)). |
| `8` | Settings of this host only (this site, trunk, bridge, commit timeout, path MTU check, MSS, its ports, RPS transport, RPS trunk, RPS tunnel, skip conntrack, fragments, shape, breakout fast path, TCP congestion with what the box has now and who set it, storm limit, storm VLANs, priority, and what the kernel lacks and which way wanderlan takes instead), each with an explanation (in full where it fits; `?` shows the one chosen in full), the trunk and the mode of every tunnel (`Enter` on a mode: `auto` or always through NAT, at once), and the role and rights of this site. `Enter` on a trunk lists the interfaces of the host to choose from (`Space`, `m`: main port). Saved, a setting (also a trunk) is applied at once, not kept in the draft; `c` keeps it. |
| `9` | Setup: new network or join; on a configured site invite (`i`, with "Encryption"), open invitations (`I`) and reset (`R`). |

<table>
  <tr>
    <td width="50%"><img src="screenshots/peer.svg" alt="The details of a peer: its traffic and round trips as graphs, the VLANs of the tunnel"><br><sub>The details of a peer (<code>Enter</code> in the overview): traffic, round trips with the lost probes, the VLANs of the tunnel.</sub></td>
    <td width="50%"><img src="screenshots/sites.svg" alt="The Sites view: every server with its clients indented below it"><br><sub>Sites (<code>2</code>): every server with its clients below it.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="screenshots/log.svg" alt="The Log view: the events of the network in local time"><br><sub>Log (<code>7</code>): live events, filtered by level, site and text.</sub></td>
    <td width="50%"><img src="screenshots/help.svg" alt="The help window: every key, starting at the section of the current view"><br><sub>Help (<code>?</code>): every key, starting at the section of the current view.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="screenshots/macs.svg" alt="The MAC table: the devices grouped by VLAN, each with IP address, DHCP name and vendor"><br><sub>MAC table (<code>6</code>): the devices grouped by VLAN, with IP address, DHCP name and vendor.</sub></td>
    <td width="50%"></td>
  </tr>
</table>

## Changes, networks and messages

Changes of the network are collected in a draft (the settings of this host
and its trunk ports are applied when saved); the status line says how many it holds,
and new or changed rows are marked `+` or `*`. `a` shows the difference to
the running configuration (every part of it names the sites whose lines
change, as in `@@ -18,7 +18,7 @@ site shop`) and applies it; a banner counts down until it is
confirmed (`c`) or rolled back (`r`, asks first), also while a window is
open. The banner names what was applied where it fits (the draft, a
setting), and while the change waits `a` shows again what it changed on
the system and the warnings of the daemon. A join in the setup waits on
its page until the inviting site answers: then the Overview, or, rolled
back, the summary again with what to check. `x` discards the draft, `q` quits; where a wrong "yes" would lose
something (reset, discard, roll back, quitting with a draft, closing a form
with input) Enter means no and only `y` is yes. `B` lists the networks of
the box and switches to another (`wanderlan --net <name>` starts there); the
top line names the network when the box has several. Messages that do not fit get
a second line, `M` shows the last ones, and the status line of every view
names problems of this site (an error, blocked ports, identities that
collide, refused changes, sites added by hand without a confirmed identity,
tunnels that are down). When the daemon is not reachable (`no daemon` in the
status line), the TUI shows the state of the service and its last log lines
and keeps trying; where the daemon refuses the connection (it takes no
more), the window says so and the TUI tries again.

## Firewall

`F`, from every view, shows what the firewalls must let in. First this box:
each port it listens at, by what it carries (`UDP+TCP 51821` control,
`UDP 51823` WireGuard of the encrypted tunnels with all their lanes,
`UDP 51822` VXLAN of the plain tunnels), each with the peers that come to it
there. A peer is marked `✓` where something came through (its probes are
answered, WireGuard shook hands), `✗` where nothing did, and `…` while it
waits. A peer without a mark is one this box cannot check: between two
servers the peer's own probes check this end. A client opens nothing (it
only connects out). A router in front forwards the same numbers. Below that
come what an encrypted tunnel does not need (the tunnel port, and the ports
inside the box that never go on the wire) and the rule that lets in what
comes out of WireGuard on the box's own firewall (`iifname "wlg*" accept`).
Then every other site in short, with the ports its firewall or router lets
in, marked where its tunnel to this box tells. Up/Down and PgUp/PgDn
scroll, Esc closes. The same per tunnel: "Open ports" in the peer details
(Overview, Enter); the table is under [Firewall and port
forwarding](installation.md#firewall-and-port-forwarding).
