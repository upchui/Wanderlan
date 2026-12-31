[← README](../README.md) · [Documentation](README.md)

# API of the daemon

The terminal UI and the command line talk to the daemon `wanderland` over
a Unix socket, one JSON object per line; a script or a monitoring system
can do the same. The `--json` of the commands of `wanderlan` prints the
same types (see [Command line](cli.md)), so `wanderlan status --json`
shows what the method `status` answers. The fields of every type are
documented in
[`crates/wanderlan-core/src/api.rs`](../crates/wanderlan-core/src/api.rs).

## The socket

The socket is `/run/wanderlan/wanderlan.sock`; `WANDERLAN_SOCKET` (or
`--socket`, for `wanderland` and `wanderlan`) names another one. It
belongs to root and the group `wanderlan`, mode 0660, in a directory of
mode 0750 of the same group: root and the members of the group may use
it, and they may do everything the terminal UI does, also change the
configuration, create invitations and reset the box. The only other
check: `backup` and `restore` hand out and take the private key of the
box in clear, which on disk only root reads, so they answer only a
client that runs as root (the daemon asks the socket for its user); a
member of the group gets an error. The daemon makes the socket again within 5 s when it is removed
or replaced.

## Requests and answers

Each line is one JSON object in UTF-8, ending in a newline, in both
directions. A request names its method and, for the methods that take
them, its parameters:

```json
{"id":1,"method":"status"}
{"id":2,"method":"vlan_traffic","params":{"vid":20}}
{"id":3,"network":"lab","method":"status"}
```

* `id`: a number of the client's choice (0 to 2⁶⁴−1), sent back with the
  answer.
* `network`: the network of the box the request is for (`wanderlan
  networks`); without it the default network. `networks`, `add_network`
  and `remove_network` are for the whole box and ignore it.
* `method`, `params`: what to do, see [Methods](#methods). A method with
  parameters needs `params`, also where all of them are optional (`{}`).

The daemon answers each request with its `id` and either `result` or
`error` (here the result shortened):

```json
{"id":1,"result":{"version":"1.1.3 (c463aa1)","state":"running","site":"hq"}}
{"id":13,"error":{"message":"ens20 is not blocked by the loop guard: nothing is"}}
```

An error has a `message` in plain language and, where a configuration is
invalid, its `diagnostics`: each with `severity` (`error` or `warning`),
`file` (`network` or `local`), `path` (where in the file), `line` (or
`null`) and `message`. A line that is no request (not JSON, an unknown
method, a missing parameter) gets an error with `id` 0, `invalid request:
…`; the connection stays open. An error with `closed` (`true`; missing:
`false`) is the last line of its connection: the daemon closes the
connection after it.

* The requests of one connection are answered one after the other, in
  their order. A method that takes long (`speedtest`, `tune`, `perf`,
  `join`) holds the connection meanwhile: use another one for the rest.
* The daemon takes 64 connections at most, and 16 of one user; root gets
  4 more of both, so that it still gets in. One more gets an error with
  `id` 0 and `closed` at once, and is closed (`wanderlan check` is
  CRITICAL then).
* A line may be 4 MiB at most, and once it started it must end within
  10 s; between two requests a connection may wait as long as it likes.
  A longer or slower line gets an error with `id` 0 and `closed`, and the
  connection is closed.
* At most 1024 lines and 8 MiB (a larger answer only on its own) wait for
  a client, none of them longer than 30 s: a client that does not keep up
  is closed, without more events. `wanderlan log -f` and the terminal UI
  connect again.
* Newer versions add fields (with defaults, so older clients still read
  the answers): a client should ignore fields it does not know.
* Many texts hold what other sites sent. In every answer and event a
  control character, and any other that reorders or hides what a terminal
  shows (every format character and default ignorable code point of
  Unicode, except a variation selector or joiner within an emoji), is a
  `?` (a line break a space; a diff keeps its lines). Only the files of
  `get_config`, `revision_text` and `backup` come as they are.

## Events

`subscribe` answers with the events the daemon remembers of the network
(the last 1000, oldest first), and from then on it sends every new event
on that connection as a line of its own, without an `id`:

```json
{"event":{"time_ms":1764950400123,"level":"warn","peer":"office","message":"Site \"office\" runs wanderlan 1.1.2 (0f3e5d1); this site runs 1.1.3 (c463aa1): update every site of the network to the same version"}}
```

`level` is `info`, `warn` or `error`; `peer` names the site the event is
about, or is `null`. A `message` has 2048 characters at most: a longer
one is cut, its last character `…`. The reason another site gives for a
refusal is cut so at 1 KiB, in the events and in `status` (`sync_problem`,
`refused` of a peer). An event line may come right before the answer to
`subscribe`; no event is lost between the two. A second `subscribe` on
the same connection replaces the first. The history takes 4 MiB at
most: where long texts make it more, it holds the newest events that
fit, after a `warn` event that says how many older ones are left out.
`wanderlan log --json` prints the same objects, one per line.

## Methods

Parameters marked `?` are optional. The results are the types of
`api.rs`; `Done` is `{}`.

| Method | Parameters | Result |
|--------|------------|--------|
| `status` | | `Status`: this site (`site_id`, the identity of this box, also before it is configured: asked for, the daemon makes it), its peers (each with its `address`, where this box reaches it, `offered_identity` for a peer known by its name only (added by hand): the identity its box proved in full, 44 characters, which this site takes only once a user confirms it (missing where none was offered, and from a daemon before 1.5.2),and `network_address`, its address in the network, only where `local.toml` sets the two apart; `in_order`, the largest packets that arrive in order at the peer where those of the path MTU do not (after a start what the run before found, until this one has measured), and `split_size`, how large the packets are into which this box cuts what does not fit the path, where that is less than the path MTU (both missing where not, and from a daemon before 1.5.3); `order`, the measurement of that order: `found` (`all`, `up_to` a size, `none`) `found_secs` ago since the start of the daemon, and while one runs the size it is `testing` with its probes so far (`answers`, how many of them came `late`, how many were `lost`) and `next_secs` until it goes on after many were lost (missing where the order is not measured, and from a daemon before 1.5.3); its `version`, whether its tunnel is `encrypted` (missing: plain), and for an encrypted one `wireguard`: `handshake_secs` since its last handshake, `set_secs` since this daemon put it into the device, `ready_secs` since it may shake hands (it answers, its tunnel interface is up, the same network on both sides, no change pending here, and it does not say that it has no WireGuard; missing while not), `endpoint` where it is, `rx_bytes` and `tx_bytes`, `waits` where this site waits for it to reach it, `port` the WireGuard port the handshakes go to, `none_there` where the peer says in its probes that its kernel has no WireGuard, `lanes` (`LanesStatus`, every encrypted tunnel): `offer`, `follow`, `set`, `peer_offer`, `peer_follow`, `relay` and `peer_relay` (the relay bit of this site's offer and of the peer's: it runs the lane relay on the tunnel; set at neither end, the tunnel has more than one lane only where both do), `relay_why` (why this site does not), `agreed`, `role`, `fewer` (why this site offers fewer than set, or than four where nothing is set), `decides` (whose number holds: `here` or `peer`, a number set at that end, for both directions; `both`, the smaller of the two; `auto`, each end finds its own; `rest`, nothing is set and nothing is found), `active` and `peer_active` (on how many of them this site and the peer send), `auto` (`LanesAutoStatus`, what [`lanes = auto`](how-it-works.md#lanes-auto) does here: `on`, `why_not`, `cores` of the end with fewer, `core_full`, `core_busy` (the busiest core here, in percent, while there is traffic), `why` (`start`, `kept`, `gain`, `no-gain`, `cpu-full`, `set`) with `why_text` and `since_secs`, `test` (`off`, `running`, `waiting`, `no-load`, `lanes`, `cores`, `ping` for missing or slower replies, `memory` for a binding relay buffer budget, `other`) with `test_of` (the two numbers compared), `test_secs` (until the next one, or its next pair, at the earliest) and `test_pairs` (how often the two were compared so far, once a test has begun), and `settings`, each with its `value` and `from`: `default`, `box` or `tunnel`) and per lane `lane` (from 0: lane 0 is the network's own device `wlg<tag>`, which the status, the log and the terminal UI call lane 1), `state` (`waiting`, `up`, `stalled`), `port`, `wire_port`, `endpoint`, `handshake_secs`, `rx_bytes`, `tx_bytes`, `set_secs` since this daemon put it into its device, `weak`, `rerolls`, and at the lane client `failed` (how often in a row it got no handshake in time while another lane did, each time taking a new port on the wire) with `retry_secs` (until it fails again without one), `compress` (`CompressStatus`, the [compression](how-it-works.md#compression-between-the-wireguard-devices) of the tunnel's VXLAN packets; missing from a daemon before 1.3.28): `sends` (this box compresses what goes to the peer), `peer_decodes` (the peer says it decodes), `decodes` (this box says so to the peer), `off` (`WANDERLAN_COMPRESS=0` here), `undecodable` and `failed` (packets dropped that did not decode, or whose compression failed halfway, on the network's WireGuard devices: all its tunnels), `table` (`CompressTable`, the [table](how-it-works.md#the-table) of the compression with the peer; missing where the peer has no slot here, or from a daemon before 1.3.29): `off` (`WANDERLAN_COMPRESS_TABLE=0` or `WANDERLAN_COMPRESS=0` here), `sends` (this box defines entries towards the peer), `peer_decodes` (the peer says it decodes the table), `waiting_secs` (no index before this many seconds: a start that is not the first since the boot), `entries` and `defining` (towards the peer: confirmed, and defined but not confirmed yet), `received` (the peer's entries kept here), `sent_short`, `sent_defining`, `sent_without` (packets to the peer: by an entry, defining one, without one), `received_short`, `received_defining`, and `dropped` (short packets from the peer without their entry here, dropped; counters of this run of the daemon), `bundle` (`BundleStatus`, the [bundling](how-it-works.md#the-rest-in-the-next-packet) of the tunnel packets larger than the path; missing from a daemon before 1.4.0): `sends` (this box cuts and bundles what goes to the peer), `peer_takes` (the peer says it takes bundles), `takes` (this box says so to the peer), `off` (`WANDERLAN_BUNDLE=0` here), `frames` (packets cut), `joined`, `alone` and `late` (their rests: in the packet of the next one, at once in one of their own, sent by the timer), `wait_mean_us` and `wait_max_us` (how long those of `joined` and `late` waited), `apart` (of `frames`, those cut on their own, their rests in `alone`, because another CPU was at it), `eased` (every rest goes on its own for now: the line gets more than it carries, and more arrives so), `lost` and `failed` (pieces that came without their other, packets that could not be cut, on the network's WireGuard devices: all its tunnels), `came` and `missing` (bundles that came from the peer, and those lost on the way, by their sequence numbers), `behind` and `behind_most` (of those that came, the ones after a later one, and the most packets one was behind); and for an encrypted one `relay` (`RelayStatus`, the [lane relay](how-it-works.md#the-lane-relay) of the tunnel): `on` (its programs split the devices' new TCP connections into it), `ready` (a warm leg answered, new connections are split now), `why` (why it is off or not ready; `this box: …` where the relay does not run on this box), `active` (splits now), `splits` and `failed` (since the start; a failed one reset the device's connection), `tx_bytes` and `rx_bytes` (what the splits carried to the peer and back), `warm` (warm legs now), `replaced` (legs closed for a lane without its subflow), `capped` (legs the peer opened that this box reset at once because the peer had as many splits and legs with it as one peer may: its share of the splits, `relay_share`, and a quarter of it beyond, 64 at least; from its share on, new connections to it pass unsplit; missing where none, and from a daemon before 1.5.2), `queue_ms` (the queue the legs to the peer may keep, in ms: 0 no cap, throughput first; else latency first, 10 by default; missing from a daemon before 1.3.2 or where this box does not split), `queue_set` (`true`: that queue is the tunnel's own `relay_queue` in `local.toml`) and `queue_env` (`true`: it comes from the box's `WANDERLAN_LANE_RELAY_QUEUE_MS`, the tunnel sets none; neither: the default of 10 ms), `cap_bytes`, `rate_bps`, `rtt_floor_us` and `rtt_aim_us` (where the legs' send buffers are capped: their cap together, the rate they deliver, the round trip floor of the lanes and the round trip of a ping that the cap aims at while they are busy; `rtt_aim_us` is missing from a daemon before 1.3.28), `ipv6` (`true`: the devices' connections of IPv6 are split too, both boxes take them; `false`: IPv4 only, with why in `ipv6_why`; missing from a daemon before 1.3.29, where the relay is off, and until the peer answered a leg's hello), `ipv6_splits` (of `splits`, those of IPv6; missing where none), `past` (the devices here whose new connections pass unsplit because a server answered to another MAC, each as `<MAC> in VLAN <n>`; missing where none), `short` (`true`: the packets of the legs go [without the MPTCP option](how-it-works.md#the-legs-packets-without-the-mptcp-option) both ways, on every lane whose data gets answers; `false`: with it, or on a lane that carries data; why in `short_why`, which while `short` is `true` names the lanes without an answer; missing from a daemon before 1.4.0 and where the relay is off), `short_drops` (the packets the programs dropped because they did not fit their subflow, on the network's WireGuard devices: all its tunnels; missing where none), `outages` and `outage_ms` (the outages of the path after which the legs' subflows that waited on this box went on at once, since the start, and how long the last one took; missing where none, and from a daemon before 1.4.0), `memory` (`RelayMemory`, the box's TCP memory as the relay sees it; missing from a daemon before 1.5.0 and where the kernel does not say: `used_bytes` (what all TCP of the box holds), `low_bytes` (the first mark of `net.ipv4.tcp_mem`), `granted_bytes` and `budget_bytes` (what the splits' legs have of their budget, half of the first mark, as set), `plain` (`true`: new connections go the plain way now, the budget has no room for one more or the kernel is under pressure; missing while not) and `plain_times` (how often that began since the start; missing where never)), and per lane `lane`, `subflows`, `tx_bytes`, `rx_bytes` (the subflows of the legs) and `short` (the packets on this lane go without the MPTCP option; missing from a daemon before 1.5.1)), sites (each with its `address`, and `second_address` where it has one of the other family; the same two for this site at the top; missing from a daemon before 1.5.4), breakouts, forwards, `box_interfaces` (the addresses of this box in VLANs, see [Box interfaces](#box-interfaces)), problems, `tcp_congestion` (the congestion control of the TCP of the box itself: `value`, and in `note` who set it or why it is not BBR), `collisions` (tunnels not built because an identity collides with another: the same VNI, inner address or WireGuard key as another tunnel of this site, as this box, or as an earlier network of the box; missing where none, and from a daemon before 1.5.1), `guard_problem` (why other users of the box are not kept from the tunnels' inner addresses and ports, such as sockets of other users that hold a port of wanderlan, named with protocol, port, uid and socket inode, or, where the cgroup programs are missing, ports that could not be reserved; missing where they are, and from a daemon before 1.5.2), `firewall_problem` (the program that changes wanderlan's rules in nftables again and again, and which tables; missing while no one does, and from a daemon before 1.5.2), per trunk in `trunks` `hop_drops` (frames the bridge would have forwarded out of it untagged with a VLAN tag of 802.1Q or 0x9100 inside, dropped since the daemon put its program in place) and `hop_seen` (the same with an 802.1ad tag inside, passed; both missing where the trunk carries no tagged VLAN beside an untagged one, and from a daemon before 1.5.2), `blocked_retry` (each port of `blocked` that comes up again on its own: `port`, `seconds` until then, `count` of its shutdowns, 1 the first time; missing without one, and from a daemon before 1.5.2), `pending` (the change waiting for confirmation; `first` where it is the first configuration of this site, which a rollback leaves unconfigured; for a join of this box `note`, once the inviting site did not answer for 10 s: what to forward and open); `wanderlan status --json` |
| `subscribe` | | `[Event]`, then the events as they come (see [Events](#events)) |
| `get_config` | | `ConfigTexts`: the running `network.toml` and `local.toml`, revision and fingerprint |
| `validate` | `network`, `local` (the texts), `base_revision?`, `identity?` (as for `apply`) | `Validation`: `valid`, `diagnostics`, `diff` against what runs; nothing is applied |
| `apply` | `network`, `local`, `base_revision?`, `timeout_secs?`, `identity?` (`{"site":"<name>","identity":"<key>"}`: the identity of the box of a site added by hand that a user confirms, 44 characters of base64; missing: none. From then on the network of that site is taken from the box that proves it; refused where the site has another identity already, or another site has this one; a daemon before 1.5.2 ignores it) | `Applied`: the seconds left to confirm, the diff, what changed on the system, the warnings. Refused where this site has a revision newer than `base_revision`; where a peer has a newer network that the daemon fetches (not that of a client with a key, which sends its changes itself, nor one refused here or too far ahead), it fetches it first (up to 15 s) and puts the change onto it (refused where both changed the same part, or where it does not come in time). No edit gives a site that has a placeholder a key (a box claims its own) |
| `apply_files` | `timeout_secs?` | `Applied`, for the files in `/etc/wanderlan` |
| `confirm` | | `Confirmed`: the revision now in effect |
| `rollback` | | `Done`: the change waiting for confirmation is undone |
| `interfaces` | | `[Interface]`: the network interfaces of the host |
| `mac_table` | | `[MacEntry]`: the MAC addresses learned, with VLAN, port, age and the site behind it, and of each device the IP addresses it sent from (`ips`), the name of its DHCP request (`name`) and the vendor of its card (`vendor`, with the package ieee-data); the newest 16384 at most. Where there are more, the next `status` says how many in `mac_table_total` (a count of entries; missing where the answer held all of them, and from a daemon before 1.5.2) |
| `vlan_traffic` | `vid?`, `peer?` | `VlanTraffic`: the traffic per VLAN and port (with neither, every VLAN on every port) |
| `history` | `since_ms?` | `History`: the traffic of the tunnels and trunk ports and the round trips of the last hour |
| `unblock` | `port` (a trunk port or tunnel interface, or the site of the tunnel) | `Done`: the port shut down by the loop guard is enabled again |
| `probe_now` | | `Done`: the path MTU to every peer is measured again |
| `perf` | `seconds?` | `Perf`: what limits the throughput of this box, watched for that long (default 3 s, at most 30) |
| `speedtest` | `site`, `seconds?` | `SpeedtestResult`: the throughput to a peer, both ways (`runs`; for TCP with `congestion`, the congestion control of the sending box, where it told it); for a plain tunnel `mode`, how this box sends into it (`direct` or `nat`; between servers, `between_servers`, the other end sends as set there), and `port`, the UDP port of the peer for the tunnel (its WireGuard port where `encrypted`) |
| `tune` | `site`, `detach?` | `Tune`: whether RPS helps with that peer, and what was kept; with `detach`, `Done` as soon as it measures |
| `invite` | `name?`, `vlans?`, `native?`, `translations?` (`[{"local":130,"shared":30}]`), `changes?` (`server`, `client`, `both`), `valid_secs?`, `plain?` (`true`: the tunnel of the new site is plain; without it encrypted) | `Invitation`: the code, the command to run on the new site with the address of this site in the network, `ways` (one per address a new site can join at, each with `address`, `public` and its `command`: the internal IPv4 and IPv6 address, then the public ones; a public one behind a router only while it is known from `invites_public`), `router` (with a public address: which ports a router in front must forward), and `note`: for an invitation that names an existing site, that the box that joins with it from that site's address takes it over (with the role of a server where it is one; such an invitation carries no other rules), and for a site at a private address without a known public one, that a box outside its LAN or VPN joins at the public address of the router in front of it, which forwards its ports. `ways` and `router` are missing where empty, and from a daemon before 1.5.4 |
| `invites` | | `[Invitation]`: the open invitations of this site |
| `invites_public` | | `[Invitation]`: the same with the public addresses of this site, which the daemon asks [two services on the internet](configuration.md#the-public-address) for (at most two seconds, again after a minute at the earliest; never with `ask_public_address = "off"`). Whatever goes wrong, the answer is that of `invites`. For who shows an invitation to a user; a daemon before 1.5.4 does not know it |
| `delete_invite` | `code` | `Done` |
| `join` | `target`, `code`, `name`, `name_is_default?`, `trunk` | `Joined`: the name of this site, the site that let it join (and its `version`), the number of sites, the revision and `notes` (where this box reaches that site, if it joined at another address than the site's in the network; a join at another port than its control port). Only on an unconfigured site |
| `reset` | | `ResetReport`: what was removed, and what could not be |
| `networks` | | `[NetworkInfo]`: the networks of the box, with tag and site |
| `add_network` | `name` | `NetworkInfo`: the new network, unconfigured |
| `remove_network` | `name` | `ResetReport`: the network is reset and removed (not the default network) |
| `upnp_close` | `router` (the router end of the breakout, `wlbo44`), and `port` (`["tcp",18080]`) or `device` (its address) | `UpnpClosed`: the ports closed |
| `renew_box_interface` | `name` (`wlh10`, as in `box_interfaces`) | `Done`: that box interface asks the DHCP server or the router of its VLAN for an address now; what it has stays meanwhile. Refused for one whose addresses were entered |
| `breakout_forget` | `vlans?` (the VLANs in the network, e.g. `[20,30]`; none: all), `cut?` (`true`: their running connections end too) | `BreakoutForgotten`: `vlans`, the breakouts of this box whose [check](local-breakout.md#breakout-check) forgot its verdicts, and `cut`, how many connections ended |
| `changes` | | `[ChangeEntry]`: the confirmed revisions of the network this site keeps (the last 100), the newest first: when, how it came (`source`, `via`, `user`), the sites that signed it, the lines changed |
| `change_diff` | `revision` | `RevisionDiff`: what a kept revision changed against the one kept before it (unified diff of `network.toml`) |
| `revision_text` | `revision` | `KeptRevision`: `network.toml` of a kept revision, its signatures as header lines |
| `backup` | | `NetworkBackup`: the site, the revision and the files of the network for a backup, the identity (the private key of this box) in clear; a configured network only, for root only. `wanderlan backup` encrypts it |
| `restore` | `identity`, `network`, `local`, `signatures?`, `network_names?`, `invites?`, `measured?` (the files of `backup`), `trunk?` | `Restored`: the site, the revision, the number of sites and notes; an unconfigured network only, for root only, which then starts with these files |

An example request of each:

```json
{"id":1,"method":"status"}
{"id":2,"method":"subscribe"}
{"id":3,"method":"get_config"}
{"id":4,"method":"validate","params":{"network":"[network]\nrevision = 3\n","local":""}}
{"id":5,"method":"apply","params":{"network":"[network]\nrevision = 3\n","local":"","base_revision":3,"timeout_secs":120}}
{"id":6,"method":"apply_files","params":{}}
{"id":7,"method":"confirm"}
{"id":8,"method":"rollback"}
{"id":9,"method":"interfaces"}
{"id":10,"method":"mac_table"}
{"id":11,"method":"vlan_traffic","params":{"peer":"office"}}
{"id":12,"method":"history","params":{"since_ms":1764950400000}}
{"id":13,"method":"unblock","params":{"port":"ens20"}}
{"id":14,"method":"probe_now"}
{"id":15,"method":"perf","params":{"seconds":10}}
{"id":16,"method":"speedtest","params":{"site":"office","seconds":5}}
{"id":17,"method":"tune","params":{"site":"office"}}
{"id":18,"method":"invite","params":{"name":"lab","vlans":"20,30","valid_secs":7200}}
{"id":19,"method":"invites"}
{"id":20,"method":"invites_public"}
{"id":21,"method":"delete_invite","params":{"code":"K7F3Q-9QX2M"}}
{"id":22,"method":"join","params":{"target":"10.8.0.1","code":"K7F3Q-9QX2M","name":"lab","trunk":"ens19"}}
{"id":23,"method":"reset"}
{"id":24,"method":"networks"}
{"id":25,"method":"add_network","params":{"name":"lab"}}
{"id":26,"method":"remove_network","params":{"name":"lab"}}
{"id":27,"method":"upnp_close","params":{"router":"wlbo44","device":"10.44.0.3"}}
{"id":28,"method":"changes"}
{"id":29,"method":"change_diff","params":{"revision":42}}
{"id":30,"method":"revision_text","params":{"revision":42}}
{"id":31,"method":"backup"}
{"id":32,"method":"restore","params":{"identity":"…","network":"[network]\nrevision = 3\n","local":"","trunk":"ens19"}}
{"id":33,"method":"renew_box_interface","params":{"name":"wlh10"}}
{"id":34,"method":"breakout_forget","params":{"vlans":[20],"cut":false}}
```

## IPv6 routers of a breakout

Each breakout of `status` (`breakout`) has `routers6`, the IPv6 routers
its VLAN learned (`mac`, `age_secs`), and `routers6_full` where the VLAN
learned 16 new routers within the hour, as many as a VLAN may: a text that
says for how many more minutes no new router is learned (missing where it
learns them, and from a daemon before 1.5.2).

## Breakout check

Each breakout of `status` (`breakout`) with the [breakout
check](local-breakout.md#breakout-check) on has `check`
(`BreakoutCheckStatus`), and so has each one a client reports to its
server (`client_breakouts[].breakouts[]`; missing: the check is off, or the
daemon is older): `mode` (`firewall`, `behind`, `destination`), `silent`
(`block`, `allow`), `remember_secs`, `wait_ms`, `gateways` (those of
`check_gateway`, each with `gateway` as configured and `mac`; `mac` missing:
it does not answer), `paused` (why new
connections pass untested now; missing: the check runs; never with strict),
the counters since the start `checked`, `passed`, `refused`, `unanswered` (of those tested:
without an answer), `unchecked` (passed without a test) and `cut` (also a TCP
connection that began in the tunnel and got no answer: reset, and not counted
as tested), and
`recent`, the last connections it cut, the newest first (at most 8): `at`
(seconds since the epoch), `device` (its address), `proto` (`tcp`, `udp`,
`icmp`, `icmpv6`), `destination` (`203.0.113.5:25`, `[2001:db8::5]:25`)
and `answer` (`tcp reset`, `icmp unreachable <type>/<code>`, `no answer`).

`check_mode` is `fast` or `strict` (missing: a daemon of 1.4.0 or older,
which knows only the first). With [strict](local-breakout.md#strict-mode) there
are besides: `outage_secs` (`check_outage`), `closed` while the breakout is
closed for new connections (`reason`: `server_away`, `no_gateway` or
`not_ready`; `text`, the reason in words; `since`, seconds since the epoch;
`remembered`, how many targets still work, and `remembered_secs`, the last of
them so long), `held` (`now` and `total`: the connections that wait and
waited; `wait_mean_ms` and `wait_max_ms`, how long in the last ten minutes;
missing: none did), `refused_closed` (new connections refused without a
verdict, by their reason: `server_away` (also where a test got no answer in
the first 15 s after the tunnel carried), `no_gateway`, `too_many`,
`protocol`, `not_syn`) and `silent_firewall` (`true`: the firewall drops in
silence, every refused connection waits `wait_ms`). `notes` of a breakout
says what to know of its settings: that the client may switch strict mode
off by itself, or (at its server) that it still runs fast or without the check.
The connections cut lately:

```sh
echo '{"id":1,"method":"status"}' \
  | socat - UNIX-CONNECT:/run/wanderlan/wanderlan.sock \
  | jq '.result.breakout[] | select(.check) | {vid, recent: .check.recent}'
```

## Box interfaces

Each [box interface](box-interfaces.md) in `box_interfaces` of `status`
(`BoxInterfaceStatus`; missing from a daemon without them) has `vid`,
`tunnel` (the site whose tunnel has the trunk of its own it is at; missing
for the trunk of the network), `name` (`wlh10`), `port` and `bridge`, `mac`
with `mac_kind` (`derived`, `random`, `manual`) and `mac_parts` (what a
derived one was made from: `machine id`, and `serial number of the board`,
`product UUID` or `identity of the site`), `ipv4` (`dhcp`, `static`,
`off`) and `ipv6` (`off`, `slaac`, `static`), `addresses` (each with
`address` and prefix, `from` and `valid_secs`), `gateways` (for replies
beyond the subnet, per address family), `dhcp_server`, `renew_secs`, `routes`,
`default_route` and `default_route_active` (for new connections from the box), `dns`,
`dns_domains` and `dns_applied` (the resolver of the box asks them),
`allow`, `allow_from`, `state` (`ok`, `waiting`, `error`, `idle`) with
`reason`, and `notes`. `wanderlan interface --json` prints the list. To set
one, change `local.toml` (`[interfaces.<VLAN>]`) with `apply`.

From 1.5.1 a gateway lets any routed source of its family reach the services
in `allow` unless `allow_from` limits the sources. Without a gateway only
the local subnet can reach them. An empty `allow` closes all services.

## Examples with socat

One request, the answer pretty-printed (as a member of the group
`wanderlan`, or with `sudo`):

```sh
echo '{"id":1,"method":"status"}' \
  | socat - UNIX-CONNECT:/run/wanderlan/wanderlan.sock | jq .result
```

The peers that do not answer, by name:

```sh
echo '{"id":1,"method":"status"}' \
  | socat - UNIX-CONNECT:/run/wanderlan/wanderlan.sock \
  | jq -r '.result.peers[] | select(.reachable | not) | .name'
```

socat waits half a second for the answer after its input ends; a method
that takes longer needs more (`-t`):

```sh
echo '{"id":1,"method":"speedtest","params":{"site":"office"}}' \
  | socat -t 60 - UNIX-CONNECT:/run/wanderlan/wanderlan.sock | jq .result
```

The events of the network `lab` as they come (Ctrl-C ends it):

```sh
(echo '{"id":1,"network":"lab","method":"subscribe"}'; sleep infinity) \
  | socat - UNIX-CONNECT:/run/wanderlan/wanderlan.sock \
  | jq -c 'select(.event) | .event'
```
