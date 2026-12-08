[← README](../README.md) · [Documentation](README.md)

# Command line

`wanderlan` without arguments starts the [terminal UI](terminal-ui.md);
these are its commands. On a box, `man wanderlan` has all of them with
every option, and every key of the configuration files; `wanderlan
<command> --help` shows the help of one.

![Output of wanderlan status: this site, the known sites, the tunnel neighbours and the BPF programs](screenshots/cli-status.svg)

*`wanderlan status`: this site, the known sites and the tunnel neighbours.*

| Command | Purpose |
|---------|---------|
| `wanderlan status [--json]` | This site with the version of its daemon, all known sites with role and link, the tunnel neighbours with the version of wanderlan each runs (a `WARNING` where it is another one; `--json`: `version` of each peer, empty where its probes say none) and, in a line `pacer:` at each, what the box measures of the TCP it sends through the tunnel (`measuring: 412mbit (best 480mbit), RTT 18.2 ms (min 17.9 ms), 1.2 MB in flight, 6 connections (2 of this box); retransmitted 0.31 % over 60 s, 0.12 % since the start (budget 1 %); 40 first sightings, 12 D-SACKs; 3 % not TCP`, or `none: <why>`; `--json`: `pacer`; see [What the box measures in each tunnel](how-it-works.md#what-the-box-measures-in-each-tunnel) and [Troubleshooting](troubleshooting.md#the-pacer-line-of-a-tunnel)) and in a line `steering:` what its law does about it (`cruise, window 1.2 MB (edge 1.3 MB), class cubic, paced`, `… window only: <why>`, or `off: <why>`; see [Pacing and windows in the tunnel](how-it-works.md#pacing-and-windows-in-the-tunnel) and [Troubleshooting](troubleshooting.md#the-steering-of-a-tunnel)), what the BPF programs counted (frames split, Packet Too Big sent, frames dropped for the mappings), how they get at the frames (directly or through helpers, why, and those that fell back; `--json`: `bpf_access`), where they hang (TCX links or filters of cls_bpf, and why; `bpf_attach`) and each program per interface and direction with what it does (`bpf_programs`) |
| `wanderlan check [--json] [--timeout 10s]` | A check for monitoring (Nagios, Icinga, a systemd timer): `OK`, `WARNING` or `CRITICAL` with what is wrong, in the words of the status line of the terminal UI, then a line per problem; exit code 0, 1, 2 (also when the daemon does not run or answer), or 3 (`UNKNOWN`: no permission, no such network, wrong arguments). See [Monitoring](troubleshooting.md#monitoring) |
| `wanderlan log [-f\|--follow] [--json]` | Event log; `--json`: each event as a JSON object on a line of its own, also with `-f` |
| `wanderlan vlan <vid> [--json]` | Traffic of one VLAN on every port of this site now, its counters and MAC addresses (with the IP address, name and vendor of each device) |
| `wanderlan macs [FILTER] [--json]` | The learned MAC addresses grouped by VLAN, each with the IP addresses the device sent from, the name of its DHCP request and the vendor of its card (with the package ieee-data); FILTER takes those that match every word, as the search of the MAC table in the terminal UI (a MAC also as `5254.0012.3456`, a part of an IP address, a name, vendor, port or site; `vlan:20`) |
| `wanderlan invite [--name N] [--vlans V] [--native VID] [--map SOURCE:MAPPED]... [--changes server\|client\|both] [--valid DURATION\|never] [--plain]` | Create an invitation with rules (valid for a day by default); prints `wanderlan join <address> <code>`, and for a private address that a box outside the LAN or VPN of this site joins at the public address of the router in front of it (which forwards its ports with the same numbers). The tunnel of the new site runs through WireGuard unless `--plain` |
| `wanderlan invite list [--json]` / `wanderlan invite delete <code>` | Open invitations of this site |
| `wanderlan new [--name N] [--address IP] [--trunk IF] [--vlans V] [--confirm]` | Start a new network with this site (on an unconfigured site), like the setup wizard; `--address` IPv4 or IPv6 (the network then runs over that family) |
| `wanderlan join <address>[:port] <code> [--name N] [--trunk IF]` | Join a network (on an unconfigured site); an IPv6 address with a port in brackets: `[2001:db8::1]:51821`. An address other than the inviting site's address in the network (the public address of a router in front of it) is kept as where this box reaches that site (`tunnel-address` below); 10 s without an answer from it, it says which ports must lead there (`wanderlan status` too). A join through a forward on this box (127.0.0.1) keeps nothing |
| `wanderlan online <site>` / `wanderlan offline <site>` | Take a site online or offline |
| `wanderlan manage <site> [server\|client\|both]` | Who changes the tunnel of a client to its server (without a value: who does now) |
| `wanderlan rename <site> <new-name>` | Rename a site: this site always, a client of this site too |
| `wanderlan role <site> server\|client <server> [--plain]` | Make a site a server or a client; its new tunnels run through WireGuard unless `--plain` (a client that moves keeps how its tunnel runs) |
| `wanderlan site add <name> <address> [--server S\|none] [--vlans V] [--plain]` | Add a site by hand (default: a client of this site, changed by it; its tunnel through WireGuard unless `--plain`) |
| `wanderlan site address <name> <address>` | The address a site is reached at in the transport network (its server decides) |
| `wanderlan site remove <name> [--with-clients]` | Remove a site with its mappings (with its clients and theirs only with `--with-clients`: a server gone for good) |
| `wanderlan site vlans <name> <vlans\|default>` | The VLANs of a site |
| `wanderlan vlans <vlans\|all>` | The VLANs of the network |
| `wanderlan map add <client> <source> <mapped\|native>` / `wanderlan map del <site> <source>` | VLAN mappings: source VLAN = mapped VLAN on the trunk of a client |
| `wanderlan settings [<setting> <value\|default>] [--json]` | The settings of this site (`--json`: all of them, each with its value and a note such as `network default`; `commit-timeout`, `mtu-check`, `mss`, `control-port`, `tunnel-port`, `rps-transport`, `rps-trunk`, `rps-tunnel`, `skip-conntrack`, `fragments`, `shape`, `breakout-fastpath`, `tcp-congestion`, `bridge`, `storm`, `storm-vlan`, `priority`, `tunnel-mode`, `tunnel-address`, `loss-budget`, `lanes`): shown, or one changed. Only this site's: every site sets its own |
| `wanderlan settings tcp-congestion <bbr\|system\|default>` | The TCP congestion control with which this box itself sends, over the connections that start or end on it (not that of the devices behind it): `bbr` (the default, in place of the kernel's own, `cubic`) or `system` (the box's own; what wanderlan set goes back; with several networks, `system` in one of them is enough). `wanderlan settings` lists it, `wanderlan status` shows what the box has and who set it. See [Performance](performance.md#tcp-of-the-box-itself) |
| `wanderlan settings storm-vlan <vlan> [<frames/s>\|off\|default]` | The broadcast limit of one VLAN instead of that of every VLAN (`storm`): a number of frames per second, `off` (none), `default` (that of every VLAN again). Without a value: shown. See [Broadcast storms](configuration.md#broadcast-storms) |
| `wanderlan settings priority <vlan> [voice\|video\|bulk\|default]` | The class of a VLAN in the shaper of the tunnels (with `shape`): `voice`, `video`, `bulk`, `default` (best effort again). Without a class: shown. See [Performance](performance.md) |
| `wanderlan settings tunnel-mode <site> [nat\|auto]` | How this box's tunnel to a site runs: `nat` always through NAT (one answered flow from tunnel port to tunnel port), `auto` direct where the other end is reached, else through NAT. On a client tunnel one end is enough, between servers set it on both. An encrypted tunnel is one WireGuard flow from port to port either way: there `nat` has no effect until the tunnel is plain (it says so). Without `nat`/`auto`: shown. See [Tunnel modes and flows](how-it-works.md#tunnel-modes-and-flows) |
| `wanderlan settings tunnel-address <site> [<address>\|default]` | Where this box reaches a site instead of at its address in the network, e.g. the public address of a router in front of it that forwards its ports with the same numbers; `default` (or its address in the network): there again. Only for its server or another server, in the family of the network; never synced. Without a value: the address in use and where it comes from. See [A server behind a router](concepts.md#a-server-behind-a-router) |
| `wanderlan trunk <site> <interfaces\|default>` | Trunk ports of the tunnel to a site, or (this site's name) of the default trunk; several separated by commas |
| `wanderlan own-vlans <site> <vlans\|none>` | Own VLANs of a site (trunk and its own clients only) |
| `wanderlan tunnel-vlans <site> <site> <vlans\|all\|none>` | The most the tunnel between two sites carries |
| `wanderlan encrypt <site> [<site>] on\|off` / `wanderlan encrypt --all on\|off` | Let a tunnel run [through WireGuard](concepts.md#encryption) or in the clear: one site the tunnel of a client to its server, two sites the tunnel between them, `--all` every tunnel this site may change (it names the others). UDP on the tunnel port + 1 (51823) must be open at the server of a client, at both servers between servers |
| `wanderlan breakout [<site> <vlans> on\|off [--uplink IF\|auto] [--except NETS\|none] [--upnp on\|off] [--natpmp on\|off]]` / `wanderlan breakout [--json]` | Local breakout of VLANs of a site; without arguments the breakouts of this site, the ports its devices opened (UPnP) and its uplinks (`--json`: `breakout`, `client_breakouts` and `uplinks` of the status). `--natpmp off`: UPnP alone (NAT-PMP takes the sender address on trust) |
| `wanderlan upnp [list [--json]]` / `wanderlan upnp close <vlan> tcp\|udp <port>` / `wanderlan upnp close <vlan> <device>` | The ports the devices opened at the breakouts of this site (UPnP, NAT-PMP), and closing one port or every port of a device (a device that still wants one asks again; for good: `--upnp off`) |
| `wanderlan forward [list [--json]\|add <site> <vlan> <tcp\|udp\|both> <port[-port]> <device[:port]> [--name N] [--from NETS] [--uplink IF\|auto] [--reflection on\|off] [--off]]` | [Port forwards](port-forwards.md) of a client; without arguments those of the network, for this site whether each is open (`--json`: a list with the site and number of each, and `state` for those of this site) |
| `wanderlan forward remove\|on\|off <site> <number\|name>` | Remove a port forward, or switch it on or off (it stays in the list) |
| `wanderlan apply [--network F] [--local F]` | Apply files (default: those in `/etc/wanderlan`); `--dry-run` needs the files |
| `wanderlan confirm` / `wanderlan rollback` | Confirm or revert the pending change |
| `wanderlan history [<revision>] [-n\|--count N] [--json]` | The [changes of the network](everyday-tasks.md) this site kept (the last 100 revisions): when each was confirmed here, how it came (made here and by which Unix user, via a peer, a site that joined, the files edited by hand), which sites signed it and how many lines it changed; the newest 20 by default. With a revision: what it changed, a diff against the revision kept before it |
| `wanderlan revert <revision>` / `wanderlan revert --to <revision>` | Take back the change of a revision; the changes after it stay. Refused where a later change changed the same part again (it names it), or where this site did not keep the revision before it (it missed revisions; it names them): then `--to` puts the whole network back as it was at a revision, later changes included: the sites added since go, those removed since come back with their old keys (it names both) |
| `wanderlan validate <network.toml> [--local <local.toml>] [--json]` | Check files without applying them; exit code 1 with errors |
| `wanderlan settings loss-budget <site> [<share>\|auto\|off]` | The loss budget of this box's tunnel to a site: the share of its segments it may send again, `1%` (0.1 % to 10 %, at most two decimals), `auto` (1 %, the default; also `default`) or `off`. The pacer of the tunnel holds the TCP through it to the budget; `off`: the tunnel is only measured. Without a value: shown. See [Pacing and windows in the tunnel](how-it-works.md#pacing-and-windows-in-the-tunnel) |
| `wanderlan settings lanes <site> [<1-4>\|default]` | The WireGuard lanes of this box's tunnel to a site: `2` to `4` extra WireGuard devices of the tunnel, each its own UDP flow on the path; `1` never more than one; `default` as the other end sets. The tunnel gets as many as both ends can; this version runs one (it has no data path for lanes yet). Without a value: shown. See [WireGuard lanes](how-it-works.md#wireguard-lanes) |
| `wanderlan kernel [--json]` | What this kernel has for wanderlan: each module (loaded, built in, loadable, missing) and which function works here, and what it lacks where it does not; without the daemon, also before setting up; as root also whether the BPF programs can read the frames directly (without `CAP_PERFMON`; else they go through helpers), whether they can hang on TCX links (and why not), whether they can give a frame its departure time with its clock (`bpf_skb_set_tstamp`; for the pacing of the tunnels), whether the programs of the tunnels load with the blocks that measure and steer their TCP for the pacer (`Measuring of the tunnels  ok: …`, or `not possible: the kernel refuses it (<reason>); the BPF programs of the tunnels run without it`), and the programs of wanderlan on the interfaces now (TCX or cls_bpf), with what of other software runs before them. Exit code 1 if wanderlan cannot run on it |
| `wanderlan init [--dir D] [--force]` / `wanderlan export` | Print or write the example configuration / print the running `network.toml` |
| `wanderlan perf [--seconds 1-30] [--json]` | What limits the throughput of this box: the load of the cores (with WireGuard's workers), receive queues and the RPS settings, full send queues, packet sockets that copy every sent packet, split packets, connection tracking, with what helps |
| `wanderlan speedtest <site> [--seconds 1-10] [--json]` | Throughput to a peer both ways: TCP over the transport network and frames through the tunnel, what it means (the CPU of a box as the limit, a sender that could not send faster, a tunnel far below TCP with losses: direct, compare `nat`; one flow already, as every encrypted tunnel, its UDP packets lost on the way, compare UDP without the tunnel; a tunnel above what one TCP connection reached, which does not fill a long way; an asymmetric uplink, split frames), and the test before with that peer for comparison (`previous` in `--json`) |
| `wanderlan tune <site> [--json]` | With `rps_transport = "auto"` (or `rps_tunnel`) here or there: measure with a peer whether RPS helps, both cards keep what all their tunnels speak for (about 30 s; the tunnel interfaces 30 s more) |
| `wanderlan probe` / `wanderlan unblock <site\|port>` | Measure the path MTU now / re-enable a port the loop guard shut down (the tunnel to a site, or a trunk port) |
| `wanderlan reset [--yes]` | Remove everything wanderlan set up on this site |
| `wanderlan networks [list [--json]\|add <name>\|remove <name> [--yes]]` | The [networks of this box](concepts.md#several-networks-on-one-box) |
| `wanderlan backup [-o\|--output F] [--passphrase-file F]` | Back up this box (as root): the identity, the confirmed configuration, the signatures and the open invitations of every network it is part of, in one file encrypted with a passphrase (asked twice; at least 8 characters). The file is readable by its owner only; it holds the keys of the box. See [Backup and moving a box](installation.md#backup-and-moving-a-box) |
| `wanderlan restore <file> [--trunk [NETWORK=]IF]… [--passphrase-file F]` | Put a backup back (as root), on a new box or on this one after `wanderlan reset`: its networks must not be configured here, and nothing of them may clash with another network of the box (a port of the site, a trunk port; it names the conflict and the network). They come back with the same identity and configuration; a network the box does not have is added. `--trunk`: this box's trunk instead of the one in the backup (other hardware), `IF` where the backup holds one network, else `NETWORK=IF` for each that takes another one; trunks of single tunnels with ports the box does not have are dropped. Where one network fails after others came back, it says which were restored and which not |
| `wanderlan support [-o\|--output F]` | Write a [support bundle](troubleshooting.md#support-bundle): an archive with the status, check, log and configuration of every network, the kernel, the interfaces, routes and rules of this box and the journal of the daemon; no keys |

Commands that change the configuration (`apply`, `new`, `online`,
`offline`, `manage`, `role`, `rename`, `site`, `vlans`, `map`, `trunk`,
`own-vlans`, `tunnel-vlans`, `encrypt`, `breakout`, `forward`, `settings`, `revert`) take the
same three flags: `--confirm` confirms right away, except where the change
attaches a trunk port that carries the box's addresses, its default route
or the tunnel packets (one is attached already where it is in a trunk of
the confirmed configuration and a port of a bridge; the daemon warns of the
others; `apply` and `trunk` also look which ports the tunnels run over):
then the change is applied
and its countdown runs, with the reason, and the command still ends with
exit code 0. Without it, run
`wanderlan confirm` within the commit timeout, or within `--timeout`
(e.g. `--timeout 5m`). `--dry-run` applies nothing: it prints the diff
against what runs and what the daemon's check finds (exit code 1 if it
would refuse the change). After an apply they print what changed on the
system. They wait for a change that is still being synchronised; a dry
run and the commands that only show do not. The daemon's socket can be chosen with
`--socket` or `WANDERLAN_SOCKET`, the network of the box with `--net` or
`WANDERLAN_NET` (without it: the default network); `wanderlan --mouse`
starts the terminal UI with mouse support. `--json` prints what the
daemon answers, as the [API](api.md) describes it (`log --json` one
event per line); scripts can also talk to the daemon's socket
themselves.

![Output of wanderlan perf: the load of the cores, the drops and the receive queues of a box, with what helps](screenshots/cli-perf.svg)

*`wanderlan perf`: what limits the throughput of this box, and what helps (see [Performance](performance.md)).*
