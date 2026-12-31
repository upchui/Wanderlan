[← README](../README.md) · [Documentation](README.md)

# Everyday tasks

Keys refer to the terminal UI (`wanderlan`); every change ends with `a`
(review: the difference), `Enter` or `y` (apply) and `c` (confirm). The
commands that change something take `--confirm` (confirm right away),
`--timeout 5m` (longer to confirm) and `--dry-run` (only show the
difference and what the check finds; see [Command line](cli.md)).

**Invite a site.** Sites, `i`: name, VLANs, untagged VLAN, translations,
"Changes" (who changes its tunnel later, its VLANs, mappings, breakouts,
port forwards and online state: only this site, only the new site, or both;
a client allowed to can open ports of its uplink to its VLANs) and
"Encryption" (encrypted with WireGuard, the default, or plain for a LAN).
CLI: `wanderlan invite --name lab --native 30 --map 40:140` (`--plain`: a
plain tunnel). A code works once and
is valid for a day (`--valid 2h`, `--valid 7d` or `--valid never`); expired
codes are removed. Open codes with the time they are still valid: Sites, `I`
(`d` deletes), or `wanderlan invite list` / `wanderlan invite delete <code>`.
The logs name only the start of a code. Codes can be created on any site; the
new site becomes a client of that site.

<a id="the-addresses-of-an-invitation"></a>An invitation shows up to four
commands, one per address a new site can join at, in this order: the internal
IPv4 and IPv6 address of the site (its LAN or VPN), then its public IPv4 and
IPv6 address. A line is there only if joins are served at that address. Which
one you take decides over what the tunnel runs: [over IPv4 or
IPv6](concepts.md#ipv4-or-ipv6).

The public lines work only if the router lets the ports of the site through:
TCP 51821 and UDP 51821 to 51823 (with other ports, those that the
invitation names), over IPv4 as a port forward with the same numbers. Behind a
router the site does not know its public address and
[asks two services on the internet](configuration.md#the-public-address). The
internal lines are there at once, the public ones follow within two seconds.
If the address cannot be told, only the internal ones are shown.

![Output of wanderlan invite: the invitation and the command to run on the new site](screenshots/cli-invite.svg)

*`wanderlan invite`: the invitation and the command for the new site.*

**Take a site online or offline.** `o` on the site in Sites or in the
list of sites of the Overview (the Overview goes straight to the review);
or `wanderlan online <site> --confirm` / `wanderlan offline <site> --confirm`.
A site that joined with an invitation starts offline; the Overview names
the sites that are offline.

**Add or remove a site by hand.** Sites, `n` (a client of this site unless
"Server" says otherwise) or `d` (not while it has clients). CLI:
`wanderlan site add lab 10.8.0.5 --server hq --vlans 10,20 --identity
<key>`, `wanderlan site remove lab`. The key is the identity of the box of
`lab`: `wanderlan status` there shows it, also before that box is
configured. Without it the site starts offline, and no key is taken for
it on trust: once its box answers, `wanderlan status` here shows the key
it offers in full; compare it with the one its box shows, then `wanderlan
online lab --identity <key>` (or `o` on it in Sites, which shows the key
and asks). A server that is gone for good goes with its
clients: `wanderlan site remove <server> --with-clients` (see
[Troubleshooting](troubleshooting.md#server-gone)).

**Choose the VLANs of a site.** Sites, `e` on the site, field "VLANs"
(empty: the VLANs of the network). The VLANs of the network: VLANs (`3`),
`v`, or Sites (`2`), `m`. CLI: `wanderlan site vlans lab 10,20` (`default`:
those of the network), `wanderlan vlans native,10-50` (`all`: every VLAN).

**Give a site VLANs of its own.** Sites (`2`), `e` on the site, field "Own
VLANs": VLANs on that site's trunk and towards its own clients, never to its
server; the site itself may set them even when only its server changes its
tunnel. CLI: `wanderlan own-vlans <site> 50,60` (`none` removes them).

**Put untagged traffic into a VLAN, translate a VLAN.** VLANs (`3`), `n`:
site, source VLAN (e.g. `30`), mapped VLAN `native` (or the VLAN ID on that
site's trunk, e.g. `130`). CLI: `wanderlan map add lab 30 native`,
`wanderlan map add lab 40 140`, `wanderlan map del lab 30`.

**Let a VLAN of a client use the internet of its own site.** Breakout (`4`),
`n`: client,
VLAN, uplink (empty: the default route; `Enter` on it lists the interfaces of
this box to choose from, with their addresses and default routes) and
exceptions; `Enter` changes one, `d` removes it. The view
shows for this site where IPv4 and IPv6 leave now and the traffic. CLI:
`wanderlan breakout office 10,20 on`, `wanderlan breakout office 20 on
--uplink ens20 --except 203.0.113.0/24`, `wanderlan breakout office 20 off`;
`wanderlan breakout` shows the breakouts of this site.

**Forward a port to a device, as a router does.** NAT (`5`), `n`: client,
protocol, the port outside (or a range), VLAN and address of the device, its
port if another one; optional the senders it takes and the uplink. `Enter`
changes one, `Space` switches it off and on, `d` removes it. The view shows
for this site whether each is open, and where the box has only a private
address (forward the port at the router in front too). CLI:
`wanderlan forward add office 20 tcp 443 10.20.0.5:8443 --name camera`,
`wanderlan forward off office camera`, `wanderlan forward remove office 1`;
`wanderlan forward` lists them. See [Port forwards](port-forwards.md).

**Reach the box itself in a VLAN.** VLANs (`3`), `b`, `n`: the VLAN, DHCP or
an address, and what is open (SSH and ping); then `c`. CLI: `wanderlan
interface add 10 --confirm` (DHCP), `wanderlan interface add 20 --ipv4
192.0.2.57/24 --confirm`; `wanderlan interface` shows the address, `wanderlan
interface remove 10` removes it. A VLAN gateway lets the box answer other
networks too. Use `wanderlan interface set 10 --allow-from 192.0.2.0/24` to
limit access to one subnet. The route to the uplink stays the same. See [Box
interfaces](box-interfaces.md).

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

**Send a tunnel through NAT.** `auto` runs a tunnel direct where the other
end is reached (a flow per inner connection, each one way), else through
NAT; `nat` always runs it through NAT (one flow from tunnel port to tunnel
port). Settings (`8`), "Mode per tunnel", `Enter` on the tunnel (or `n` in
the details of the neighbour), then `c`; or Sites (`2`), `e` on the site,
"Tunnel from here" `nat`, then `a` and `c` (through the draft); `wanderlan
settings tunnel-mode <site> nat --confirm`. A speed test (`S`) before and after shows whether it
helps; `auto` sets it back. An encrypted tunnel is one WireGuard flow either way: there the mode
has no effect. See [Tunnel modes and flows](how-it-works.md#tunnel-modes-and-flows).

**Encrypt a tunnel, or make one plain.** VLANs (`3`), `t`: the column
`DATA` says whether a tunnel is `encrypted` or `plain`; `w` switches the
selected one, `W` every tunnel this site may change (or `Enter` on the
tunnel, "Encryption"), then `a` and `c`. CLI: `wanderlan encrypt office on
--confirm` (the client office and its server), `wanderlan encrypt dc lab
off --confirm` (the tunnel between two sites, e.g. two servers),
`wanderlan encrypt --all on --confirm` (after the update to 1.2: the
tunnels of before stay plain until then). The tunnel is built anew, a
short interruption. An encrypted tunnel needs UDP on the tunnel port + 1
(51823) open at the server, between servers at both; the command names
where ("WireGuard needs UDP open at hq (port 51823).", see [Firewall and
port forwarding](installation.md#firewall-and-port-forwarding)).

**Change the ports.** Settings (`8`), "Control port" or "Tunnel port", or
`wanderlan settings control-port 52821`; the other sites follow at once.
Open the new ports towards them before confirming (the tunnel port + 1
too, for the encrypted tunnels).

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

**Undo a change.** A change that waits for confirmation goes back with `r`
or `wanderlan rollback`. Every confirmed revision of the network is kept on
each site (the last 100): Log (`7`), `h` lists them, the newest first, with
when each was confirmed here, how it came (made here and by which Unix
user, via a neighbour, a site that joined, the files edited by hand), which
sites signed it and how many lines it changed; `Enter` shows what one
changed. CLI: `wanderlan history`, `wanderlan history 42` (what revision 42
changed). `wanderlan revert 42` takes that change back and keeps the later
ones; where a later change changed the same part again (the same site, its
tunnel, the settings of the network), it is refused and names the part, and
so is a revision whose predecessor this site did not keep (it missed
revisions while it was away).
`wanderlan revert --to 41` puts the whole network back as it was at
revision 41: the later changes go too, the sites that joined since go, and
sites removed since come back with their old keys (it names both). Both are a new change like any other (`--dry-run`
shows it first): who may change what counts, and a part of another site
that this site may not sign is refused (see
[Signed changes](concepts.md#signed-changes)). A reset removes the history.

**Start over on a site.** Setup (`9`), `R`, or `sudo wanderlan reset`: the
bridges, tunnels, all rules, the configuration and the invitations are
removed and the site is unconfigured again, like after the installation.
Join again with a new invitation that names the site
(`wanderlan invite --name <site>`): only such an invitation lets the new
box take over the entry, with its rules and the role of a server where it
was one; a client that joins through another site becomes that site's
client. If the site leaves for good, delete it on its server (Sites, `d`).

**Edit the files by hand.** Edit `/etc/wanderlan/network.toml` or `local.toml`,
check with `wanderlan validate /etc/wanderlan/network.toml --local
/etc/wanderlan/local.toml`, then `sudo wanderlan apply` and
`sudo wanderlan confirm`. Edits that are not confirmed are restored and kept
as `*.rejected`; edits not applied yet when another change is confirmed (one
from another site, or one made with `wanderlan`) are kept as `*.edited`.
