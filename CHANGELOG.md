# Changelog

All notable changes to wanderlan are documented in this file.

## [1.5.5] - 2027-01-02

After a restart of a box, new connections use the lane relay and all lanes
again after two to six seconds; before, most of them did not for half a minute.
A transfer that starts on a disturbed line no longer waits for seconds on one
lane that the kernel keeps slow. An encrypted tunnel no longer stays down after
a join, one without encryption works again within seconds after its client moved
behind a NAT, and large packets of devices without a VLAN tag arrive where the
box runs Docker. A restart of a box no longer makes a switch at another site
shut its port for some seconds.

### Before you upgrade from 1.5.4

- **There is nothing to prepare.** Boxes with 1.5.4 and 1.5.5 work together, so
  update them in any order; the files of a network stay as they are. Each fix
  works from the update of the box that its entry names, or of the box itself
  where it names none. After a restart both ends have a part in how soon the
  relay carries new connections: all of it counts once both run 1.5.5.
- **Until all boxes run 1.5.5**, `wanderlan macs` on one with an older version
  can show the IP address of a device at a wrong MAC address, that of the box
  that asked in the name of the device, until the device says its address again.
  The traffic of the devices is not affected.
- **`fast_stop` also holds for the start of the daemon now** (see Connections
  right after a start). `relay_fresh_start` is new (see Transfers on disturbed
  lines), and so is `spanning_tree` (see The spanning tree of the switches).
- **Before you go back to 1.5.4**, reset `relay_fresh_start` and
  `spanning_tree` on each box where you set them: `wanderlan settings
  relay-fresh-start default --confirm`, `wanderlan settings spanning-tree
  default --confirm`. 1.5.4 refuses files and backups with them (see [Versions
  and updates](docs/installation.md#versions-and-updates)). Nothing else is
  needed: the new files `relay-devices.json`, `spanning-tree.json` and
  `client-views.json` in the state directory can stay, 1.5.4 does not read them.

### Connections right after a start

- **The bridges forget only the devices that do not answer.** After a start,
  and after each change of the topology, they forgot all devices twice more, 10
  and 30 s later, and a connection to a device passed the [lane
  relay](docs/how-it-works.md#the-lane-relay) unsplit, at the speed of one lane,
  until the device was known again. Now the daemon asks for the devices first. A
  device that moved to another site is still found.
- **A box that starts knows its devices from before.** It keeps them in
  `/var/lib/wanderlan/relay-devices.json` (bridge, VLAN, MAC, tunnel, addresses
  and when it was there last, nothing else) for a day and asks for them as soon
  as their tunnels are there. The first connection to a device that the box
  never saw still passes unsplit.
- **Silent devices are no longer left out.** A device that does not answer the
  relay's own address, such as one with `rp_filter` 2 and no default route, is
  asked again in the name of a neighbour at the same site. Where the box knows
  no such neighbour, the first connection to it still passes unsplit.
- **A box that restarted gets connections over the relay at once.** The other
  end sent it none for 30 s when three of them had failed meanwhile. A box that
  runs and refuses connections gets none for 30 s, as before.
- **The daemon starts faster.** It makes the pairs of interfaces of the relay,
  one for each VLAN and up to 64, in a second or less (it took up to 6 s): the
  inner end begins in the relay's namespace, where it was moved to before, and
  the kernel waited for each. For the start, as for a stop since 1.5.4, the
  kernel does not wait for the ticks of its CPUs (`/sys/kernel/rcu_expedited` is
  1 until the interfaces are there, 10 s at most); [`fast_stop =
  "off"`](docs/configuration.md) leaves that alone.
- **A client whose server restarts finds it again sooner.** It asks every 0.4 s
  for up to 20 s once all its connections to the server ended at once. At other
  times it asks no more often than before.
- **The first connections after a start go on after a rest like any other.**
  Until 16 MiB had gone through in all, they went on slowly.

### Transfers beside others

- **A transfer over the relay holds its own beside an upload past the tunnel
  that keeps a long queue on the line.** With 1.5.4 it was slower than with
  1.5.3: in the lab 19 Mbit/s instead of 48 beside a queue of 170 ms. A
  connection that the relay had kept ready for 9 s or more took the shortest
  round trip of the last minutes for that of now when its transfer came, and
  sent too little. Now it does so only where no such queue stands on the line:
  beside the queue it gets 47 Mbit/s, and without one the first transfer starts
  as fast as with 1.5.4.

### Transfers on disturbed lines

- **A lane that the kernel keeps slow begins anew.** Where one lane lost about a
  fifth of its packets for a moment, as a start on a disturbed line may do, the
  kernel's BBR took the line for a limited one and sent on that lane at a few
  hundred kbit/s for seconds, and the whole transfer waited for it. In the first
  10 s of a connection the relay sees that and lets its congestion control begin
  anew, three times at most, where the lane is kept at 1 Mbit/s or less: in the
  lab no lane stayed so for longer than 1.3 s (with 1.5.4 for up to 6.2 s, and
  for 1.5 s or longer in 19 of 28 disturbed starts). Later, and where a line
  really has a limit, all is left to BBR.
- **The new setting `relay_fresh_start = "off"`** in `local.toml` (`wanderlan
  settings relay-fresh-start off`, or Settings `8`) leaves this to the kernel
  alone, for what this box sends. The default is `"auto"`. See [Slow
  starts](docs/how-it-works.md#slow-starts).

### Tunnels, joins and the firewall of the box

- **An encrypted tunnel no longer stays down after a join.** In rare cases the
  inviting site never took note that the new box had proved its identity
  (`the identity of site ... is not confirmed yet`), although both reached each
  other; only a new start of its daemon helped. The version of the inviting
  site counts.
- **A site that leaves the network and comes back within a few minutes gets its
  encrypted tunnel again**, as where its removal is taken back. The tunnel could
  stay down, waiting for the WireGuard key of that site, until the daemon was
  restarted: 1.5.4 named that as a known limitation. The version of the box that
  waits for the key counts.
- **A change made at a client is no longer lost because its server starts again
  within seconds of it**, while something was changed at the server too. Most of
  all that happened to one that took back what the client had changed just
  before: 1.5.4 named it as a known limitation. Where both changed the same, the
  server's still counts, and the client says so. The server keeps what its
  clients sent last in `client-views.json` in its state directory. It is the
  version of the server that counts.
- **A tunnel without encryption works again within seconds after its client
  moved behind a NAT** (another line, a mobile one). After some seconds the
  server sent directly again, although nothing of that arrived, and the tunnel
  carried no data for about 40 s. The version of the client counts; its server
  can be older.
- **Large UDP packets and other IP fragments of devices without a VLAN tag
  arrive where the box runs Docker**, or anything else that has bridged frames
  pass the box's firewall (`net.bridge.bridge-nf-call-iptables = 1`). The box
  put the fragments together and then dropped the packet as too large for the
  tunnel. 1.5.3 fixed that for the packets of the box itself. Your own firewall
  rules keep counting for all other untagged frames; they do not see fragments,
  as they never saw frames with a tag (see [The box's own rules for bridged
  frames](docs/how-it-works.md#the-boxs-own-rules-for-bridged-frames)).
- **The breakout check no longer disturbs a gateway that is starting.** It asked
  for the gateway's MAC address the way a device asks whether an address is
  free. A gateway that checked its own IPv4 address at that moment could take it
  for used and give it up. Now the box asks in a way that claims no address, and
  for gateways that answer only their own subnet also in the name of a device of
  the VLAN. A healthy gateway no longer counts as gone because no device was
  there to ask for.
- **Where `nft` is a script that starts the real one, wanderlan knows its own
  changes again.** It took each of them for another program's, wrote its rules
  again at every sync and reported an error when a network was removed. Changes
  of other programs are noticed as before.

### The spanning tree of the switches

- **A restart of a box no longer makes a switch shut its port for some
  seconds.** The tunnels pass the spanning tree messages of the switches on. A
  switch that missed them during a restart took itself for the root, and the
  RSTP switch at the other site then shut the port towards the box for 3 to
  4 s, with the uplink of the box behind it. Now such a message waits until its
  switch has heard the better one again, for 10 s at most. All other messages
  pass at once as before, and a second path between two sites is still blocked
  (see [The spanning tree of the
  switches](docs/how-it-works.md#the-spanning-tree-of-the-switches)). The
  version of the box at the site of the root counts. `spanning_tree = "pass"`
  in `local.toml` (`wanderlan settings spanning-tree pass`, Settings `8`) lets
  everything pass as before. Known limitation: with switches at three sites or
  more, the port at a site without the root can still be shut for some seconds
  when the box at the root's site restarts.

### Crates

- `tokio` 1.55.1, `curve25519-dalek` 5.1.1 and `thiserror` 2.0.28. Nothing
  changes for a network.

## [1.5.4] - 2026-12-31

A network can have sites over IPv4 and over IPv6: the address a box joins at
decides over what its tunnel runs, and an invitation shows every address to
join at. A join that fails leaves nothing behind. Changes made at several sites
at once come together again also where 1.5.3 still named a known limitation, and
a new connection after a pause starts faster. **wanderlan needs Linux 6.12 or
later from now on.**

### Before you upgrade from 1.5.3

- **wanderlan needs Linux 6.12 or later**; what counts is the kernel that runs
  (`uname -r`). On an older one the update is refused before anything is
  stopped: the version there, its daemon and its tunnels go on. Install the
  newer kernel, reboot, then update:
  - Ubuntu 24.04 with its own 6.8: `sudo apt install linux-generic-hwe-24.04`.
    On a Raspberry Pi Ubuntu 24.04 has no newer kernel: upgrade it to Ubuntu
    26.04, or stay on 1.5.3.
  - Raspberry Pi OS with 6.6: `sudo apt full-upgrade`.
  - Proxmox VE 8 with its own 6.8 (never tested, but it ran until now):
    `sudo apt install proxmox-kernel-6.14`, or an upgrade to Proxmox VE 9.
  - Debian 13, Proxmox VE 9 and Raspberry Pi OS with 6.12 or 6.18 need nothing.
- **1.5.3 is the last version for Linux 6.6 to 6.11**, as 1.3.31 is for those
  before 6.6. Both stay in the APT repository for good. To stay on such a
  kernel: `sudo apt install wanderlan=1.5.3`, then `sudo apt-mark hold
  wanderlan`, so that updates leave it alone (see [Older
  kernels](docs/installation.md#older-kernels)).
- **Update the servers first, then their clients.** Boxes with 1.5.3 and 1.5.4
  work together meanwhile, so they need not change at the same time. Several of
  the fixes below count from the server on.
- **A network stays as it is.** Nothing changes for a network without a second
  address.
- **Set a second address only once every server of the network runs 1.5.4**, and
  every client that has clients of its own below it with one. While a neighbour
  with an older version could not read it, wanderlan refuses it: the command, the
  terminal UI and a join over the other family say which site to update. The
  same holds for making such a box a server where a site has one already. A
  server that is off at that time cannot be checked; it takes no more changes
  of the network until it is updated. A client with 1.5.3 can join over the
  second address: it sees its server at the address it joined at.
- **While an invitation is open, a site also listens on TCP port 51821 at its
  addresses of the other family**, where only a join is served. A firewall that
  is open for IPv4 only stays in charge.
- **While an invitation is shown, the box asks two services on the internet**
  (Cloudflare and Google, STUN) for its public address. `ask_public_address =
  "off"` in `local.toml` prevents that (see [The public
  address](docs/configuration.md#the-public-address)).
- **`wanderlan invite` can print more than one `wanderlan join` command** and
  takes up to 2 s longer to end. Each command works on its own and has the same
  code. `wanderlan invite list --json` keeps its fields and asks nobody.
- **A filter for spans or fields in `RUST_LOG`** of the daemon is not read any
  more; levels and modules are, as documented (see Crates).
- **Before you go back to 1.5.3**, take the second addresses,
  `ask_public_address` and `fast_stop` away where you set them: that version
  refuses files and backups with them (see [Versions and
  updates](docs/installation.md#versions-and-updates)). After a crash or a kill
  of the daemon, also start the service once and stop it normally before.

### IPv4 and IPv6

- **The address a box joins at decides over what its tunnel runs.**
  `wanderlan join 10.8.0.1 <code>` makes a tunnel over IPv4, `wanderlan join
  2001:db8::1 <code>` one over IPv6, both to the same server. It stays that
  way: nothing chooses or changes the family on its own, and no tunnel uses
  both. Until now a whole network ran over one of the two.
- A server can have a second address, of the other family, for its clients
  there. The first box that joins over that family sets it; by hand: `wanderlan
  site second-address <site> <address>|none`, "Second address" in the form of a
  site, or `second_address` in `network.toml`. The tunnels between servers keep
  running over their first addresses.
- A client moves to the other family with `wanderlan site address <client>
  <address>` on its server, or with an invitation that names it, once its box
  was reset and joins at the other address. It keeps its VLANs and mappings.

### Invitations

- **An invitation shows every address a new site can join at**, in the terminal
  UI and in `wanderlan invite`: the internal IPv4 and IPv6 address, then the
  public IPv4 and IPv6 address, with a command for each. A line is there only
  if joins are served at that address. The public lines name the ports that
  the router must forward.
- Behind a router the site asks for its public address, only while an
  invitation is shown. The internal lines are there at once, the public ones
  follow within 2 s. If the address cannot be told, only the internal lines are
  shown.

### Joining

- A join counts at the inviting site only once the new site says that it is
  set up. Until now it counted 2 s after the answer to the new site, as soon
  as that one answered a probe. Where the setup of the new box failed later,
  its site stayed in the network and its invitation was used up. Now the site
  is taken out again and the code still works. This holds for new sites with
  an older version too. The log of the inviting site tells a box that is not
  reached from one whose setup failed.
- A join has at least 30 s for this, also where the commit timeout is shorter.
- The inviting site takes no other change until the new site is set up:
  1 to 3 s, up to 7 s where the new site runs 1.5.3 or older.

### Changes made at several sites

The cases in which sites could stay with different settings, which 1.5.3 named
as rare cases and known limitations, are gone. Four others are left, named at
the end of this list:

- **Sites no longer stay apart after a change of a role.** Where one server
  made a site a client (or a client a server) while another one changed the
  VLANs of that site, as after a broken line or a crash, both refused each
  other's network from then on (`changed without a signature` or `goes back to
  an older signed state` in the log). Now the server that hears of the other's
  network puts both changes together and signs the result. Where it may not, it
  leaves that to a server that may; the log names it. A change that the site
  may not make in its new role gives way to the role and is put aside in
  `network.toml.lost-<revision>`. Both servers need 1.5.4 for this. Servers
  that went apart with an earlier version come together again once both run
  1.5.4. Where the server that had put them together still took unsigned
  changes then (`Signed changes: stage 1`), make the same change of the role
  once more, at the server that took the VLANs.
- A change made at a server within seconds after one at its client reaches that
  client by itself, mostly within seconds. The client could keep the earlier
  settings until the next change at the server. The server needs 1.5.4 for this.
- A setting of a client that is switched twice within about 10 s, while
  something is changed at its server too, is the same at both sides. The server
  could keep the first of the two. The server needs 1.5.4 for this.
- A change made at a client is not lost where the daemon of the client starts
  again within seconds of it. The client needs 1.5.4 for this.
- Of several changes made at a client one after another, each has its 15 s to
  reach the server. Until now the time ran on from the first one, and the last
  could be put aside. The client needs 1.5.4 for this.
- A client that changed something and took it back brings its settings to a
  server that was put back from an older backup. The server refused them. The
  client needs 1.5.4 for this.
- Known limitation, as in 1.5.3: where a site that has clients of its own is
  made a server within seconds after one of these clients changed its VLANs, it
  can keep its earlier role, while the other servers take it for a server. What
  usually helps: take the change of the VLANs back at that client, make any
  change at one of the servers, then set the VLANs at the client again.
- Known limitation, as in 1.5.2 and 1.5.3: where a site leaves the network that
  a box knows and comes back within a few minutes, as with two changes of a role
  within seconds, the encrypted tunnel to it can stay down. `wanderlan status`
  on that box then shows its port as `down` and says that it waits for the
  WireGuard key of that site. Restart the daemon on that box (`sudo systemctl
  restart wanderland`): the site tells its key again.
- Known limitation, as in 1.5.3: where a server is cut off from the others while
  two roles change, first that of another server, which becomes a client, and
  then its own, which becomes a client of that one, it can keep the network it
  had before once the line is back, if their tunnel was encrypted. It still
  takes itself for a server then, and its log says `Not using the configuration
  from …: the encryption of the tunnel between … changed without a signature`.
  Make any change at one of the servers: with the next revision it asks again.
  Should it still keep the old one, make one more.
- Known limitation: where a server starts again within seconds after a change
  of its client, while something was changed at both, the last change of the
  client can still give way. The client says so and puts it aside in
  `network.toml.lost-<revision>`.

### Lane relay and tunnels

- A new connection after a pause of 10 s or more starts as fast as one right
  after another. The lane relay keeps connections to the other end ready. The
  kernel no longer trusted what it had measured on one that had waited that
  long, and in about two of three cases sent slowly on one lane for the first
  200 ms or more. In the lab (100 Mbit/s, 40 ms) the first half second of the
  first download 17 to 29 s after a start of the daemon ran at 53 instead of
  42 Mbit/s, its first 4 s at 91.0 instead of 89.3. It is the version of the end
  that sends that counts: for a download that of the site the data comes from.
  A connection that stays open and pauses itself starts as before.
- A plain tunnel (one without encryption) that runs direct is no longer made
  anew twice while its client already runs a newer version than its server, as
  during an update. The client asked such a server something without saying that
  the tunnel runs direct, and the server took it for one through NAT. Each time
  the tunnel was gone for about 0.2 s. The client needs 1.5.4 for this.

### Stop and restart

- The daemon removes the veth pairs of the [lane
  relay](docs/how-it-works.md#the-lane-relay) in one step instead of one by
  one, and has more time for it: with many VLANs a stop on Linux 6.12 took
  longer than the relay had, and each one said `The lane relay did not stop in
  time; the cleanup removes the rest`.
- A stop is faster: with 64 VLANs about 1 s on Linux 6.12 (it took more than
  5) and 0.9 s on 7.3 (2.3). While the daemon takes down what it made, and
  while the cleanup does after a crash, the kernel does not wait for the ticks
  of its CPUs before it frees an interface or a program
  (`/sys/kernel/rcu_expedited` is 1 for that second, then as before; a box
  that has it on already keeps it). See [Project
  decisions](docs/design-decisions.md#rcu-expedited).
- `fast_stop = "off"` in `local.toml` (`wanderlan settings fast-stop off`, or
  Settings `8`) leaves that setting of the kernel alone; a stop then takes
  longer. The default is `"auto"`.
- The programs that keep other users of the box from the tunnels
  (`user_guard`) are pinned in `/sys/fs/bpf/wanderlan`, as those of the tunnels
  are, and go after the tunnels.

### Terminal UI

- The firewall view (`F`) names all lanes a firewall on the box has to let in,
  `wlgx1` to `wlgx15`; it still stopped at `wlgx3`.

### Kernels

- The refusal of an update, and of a daemon that starts on a kernel too old
  (exit status 78), name the last version for the kernel that runs: 1.5.3 or
  1.3.31.
- The APT repository keeps 1.5.3 for good. It would have dropped it after 20
  more versions.
- The [lane relay](docs/how-it-works.md#the-lane-relay) has no version check of
  its own any more: it runs on every kernel wanderlan runs on, with MPTCP on.
  Without MPTCP, or switched off, the tunnels run without it as before.
- What existed only for Linux 6.6 to 6.11 is gone from the tests and the
  documentation. Nothing changes on 6.12 and later: the BPF programs loaded
  there are byte for byte those of 1.5.3.

### Crates

- `humantime`, which is no longer maintained (RUSTSEC-2026-0542), is gone:
  wanderlan reads and writes durations (`90s`, `1h 30m`) and points in time
  itself. What was read before is read the same and written the same; only the
  reason why something is no duration has other words.
- `RUST_LOG` of the daemon takes a level and levels of modules, as documented
  (`info,wanderland::relay=debug`). It took filters for spans and fields too,
  which needed the crates for regular expressions; those are gone, and the
  daemon logs at `info` where it finds such a filter. Fewer parts of `ratatui`
  are built in as well (no calendar).
- The other crates are at their newest compatible versions, among them `mio`
  and `socket2` (the sockets of the daemon). Nothing changes for a network.

## [1.5.3] - 2026-12-25

A restart, an update or a crash of wanderlan no longer ends the connections of
the local breakouts, and the tunnels are back sooner. The TCP connections that
the lane relay carries through the tunnels are still reset, as before. Uploads
keep their rate where `shape = "auto"` limited the other end by mistake, a
transfer is soon at full rate again after the line stood for a moment, and full
UDP packets arrive in order on more lines.

### Before you upgrade from 1.5.2

- **This update itself still ends connections of the local breakouts** whose
  far end sends while the daemon restarts, as every update before it: 1.5.2
  stops without the table that keeps them. From 1.5.3 on they stay (see
  Restarts and updates).
- **Send limits that `shape = "auto"` learned before are not used any more**,
  as they may be far too low. Each tunnel learns its limit anew once, in its
  next transfers.
- **A network with a number that begins with a zero is refused**, such as
  `010.1.0.0/16`: in the `except` list of a breakout, the sources of a port
  forward, and the address, `routes` and `allow_from` of a box interface.
  1.5.2 read it as `10.1.0.0/16`. Where you wrote one into a file by hand, take
  the zero out before you upgrade: the daemon does not take a configuration
  with it. What the commands and the terminal UI wrote has none.
- **Rules of your own in a chain of wanderlan's nftables tables** (`ip
  wanderlan`, `inet wanderlan-breakout` and the others with that name) are
  removed at the start of the daemon, and within seconds when somebody adds one
  later. Put them into a table of your own.
- **Before you go back to 1.5.2**, reset `breakout_keep` and `split_size` where
  you set them: that version refuses them (see [Versions and
  updates](docs/installation.md#versions-and-updates)).

### Restarts and updates

- A restart or an update of wanderlan, or a crash of its daemon, no longer
  ends the connections of the [local
  breakouts](docs/local-breakout.md#restarts-and-updates) and port forwards.
  Where the far end sent something meanwhile, the box itself answered it with
  a reset. Now a small nftables table (`inet wanderlan-pause`) drops these
  packets until the daemon is back, and the far end sends them again. Without
  a new start it is gone after 60 s at most, and with it the connections; the
  new unit `wanderland-pause` sees to that. The new setting `breakout_keep`
  (`wanderlan settings breakout-keep`, 0 to 60 s) shortens the time or turns
  it off.
- After a start of a box or of its daemon the other end uses its lanes and
  takes its requests after one round trip. Before, a server sent on the lanes
  of the run before for up to 10 s, and what went there was lost. Both ends
  need 1.5.3 for this.
- After a restart of a server alone its tunnels carry sooner, and with all
  their lanes. The first WireGuard handshake of the other end came before the
  server knew it, and was tried again only 1 to 2 s later; now it is after
  0.2 s, for each lane on its own. A box whose control probe got no answer
  asks on every 0.5 s; before, the next probe came 6 s later, and only then
  the server knew where a client behind NAT is. The server probes a client as
  soon as it knows that, takes what the client says of its tunnel in one step
  instead of four, and uses new lanes, and with them the lane relay, from their
  first handshake on, not up to 5 s later.
- After a crash of the daemon every lane of the lane relay is back at once.
  Closed connections of the crashed run held the ports of the lanes for up to
  a minute.
- After a change of the topology (and 10 and 30 s after it, so also after a
  start) the daemon makes its bridges forget the devices, and the next
  connection to each one passed the lane relay by, on one lane to its end. Now
  the box asks for the devices behind its tunnels right away, and that
  connection uses all lanes too.
- The breakout check in fast mode tests afterwards what it had to let pass
  while no test said anything, and what ran before the start of the daemon:
  no connection stays unchecked for good. And after a restart of the server
  alone neither mode takes its missing answers for a refusal before the tunnel
  carries again. Both modes ask for the gateways of `check_gateway` as soon as
  the tunnel is there, not up to 2 s later: until one answers, strict mode
  refuses every new connection.
- A connection through a port forward is cut where the answers of its device
  no longer come to the box: its breakout was switched off, or got an exception
  that has the sender, and the forward stayed. The connection hung; now the
  sender connects again.
- Known limitation: where the very first download begins 17 to 18 s after a
  start of the daemon, its first half second is slower than with 1.5.1 (47
  instead of 54 Mbit/s in the lab), as the lane relay has been ready for longer
  by then. A little later there is no difference any more.
- A gateway given in `check_gateway` by its IPv6 address keeps that address
  when it starts while a box asks for it. The box asked as a device does that
  is about to take the address itself, and the gateway gave it up.

### The send limit, large packets and the number of lanes

- `shape = "auto"` no longer takes lost acknowledgements of an upload for the
  limit of the line, however long the line loses up to a tenth of them. The
  limit could fall from 100 to 2 Mbit/s that way on a line that loses 1 % at
  any rate, and the upload and the downloads after it were slower until it was
  back. The same holds where the upload begins right after a download.
- `shape = "auto"` is back at the rate of the line sooner after that carried
  less for a moment: a pause in the traffic no longer throws away how far a try
  for more had come, and what is lost far below the known rate right after the
  limit was lowered does not lower it once more.
- `shape = "auto"` no longer falls to 1 Mbit/s after the line was gone for some
  seconds, or where the first packets of a transfer are lost: what a transfer
  that gives way loses then is no measure of the line. Where such a loss goes on
  for more than 5 s the limit is lowered as before, but goes back up within
  seconds once the loss is over, and the transfers through the lane relay go up
  with it. Where the line does carry less from then on, a queue or the way the
  packets are lost mostly shows it within a second, and the limit follows without
  that wait.
- A send limit gives UDP that comes in bursts its whole rate. A stream that
  sends what is due every 15 ms at once, as programs on Windows do, got 60 %
  of the limit, and the rest was dropped, also far below the limit and with
  nothing else in the tunnel. That was so in every version with a send limit,
  for `shape = "auto"` and for a rate you set.
- Full UDP packets arrive in order on lines that cut large packets on the
  way, out of sight. Each box measures up to which size its packets keep
  their order, and sends the parts of what does not fit the path whole no
  larger than that; where a busy line leaves it in doubt, it takes the smaller
  size. In the lab almost no packets of a download of 80 Mbit/s came out of
  order, with 1.5.1 about 1,600 of 27,000. Where nothing comes out of order,
  nothing changes, and TCP goes as before. The size stays over a restart, and
  `wanderlan status` and the log say how its measurement stands. The new
  setting `split_size` of a tunnel turns this off or sets a size (`wanderlan
  settings split-size`, "Split size" in the tunnel settings of the terminal
  UI).
- `lanes = "auto"` tests again 30 minutes after its first clear result, also
  where tests before it were open; that could take 8 hours.
- `lanes = "auto"` notices a line that got faster also where it found no send
  limit, and tests more lanes at least once an hour where the line limits
  each lane.
- `shape = "auto"` that is switched on while `lanes = "auto"` compares two
  numbers of lanes begins with the limit of the number that holds.
- On a box with Docker (`net.bridge.bridge-nf-call-iptables = 1`), UDP packets
  of more than 1476 bytes that the box itself sends from its [address in a
  VLAN](docs/box-interfaces.md) arrive. All of them were lost. Those that
  devices send to another site without a VLAN tag are still lost there; the
  warning of the daemon now says so, and [what
  helps](docs/troubleshooting.md).
- With a send limit, a program that opens a second connection to steer its
  transfer by, as iperf3 does, has the full rate after 0.1 s. For up to a second
  the lane relay kept half of its window for that connection, though it had
  nothing to send. In the lab, the second and the third download of 4 s after a
  start ran at 94.7 and 94.8 Mbit/s, with 1.5.1 at 93.9 and 93.6.

### Changes made at a client

- Three ways in which a change made at a client could be lost are gone. After
  each of them the client had its earlier settings again, though the command
  had said that the change was made:
  - A change that follows within a few seconds on one that was taken back, such
    as a setting that is switched on, off and on again. The client took an
    older message of its server for the current one and gave the change a number
    that was too low, and the server refused it.
  - A change that takes the one before back while that is still being sent. The
    client took it for sent with the first.
  - The same, where the server made two changes of its own before it had the
    last one of the client.

  The first two came with 1.5.2, the third is older. Two rare cases are left.
  Where the daemon of the client starts again within seconds of such a change,
  the change can still be lost. And where something is changed at the server and
  a setting of the client is switched twice within about 10 s, both sides can
  have different settings until the next change at the server; then those of the
  server hold.
- Known limitation, as in 1.5.2: a change at a server that is made within
  seconds after a change at one of its clients can reach that client late. Both
  can count on to the same revision then, and the client keeps the earlier
  settings of the server until the next change there. Nothing is lost at the
  server.
- Known limitation, as in 1.5.2: sites can stay apart after a change of a role.
  It takes a site that is made a client or a server, a line that breaks or a
  daemon that ends before this is confirmed, and then a change to the VLANs of
  that site while it still has the earlier role. From then on they refuse each
  other's network, and the log says `changed without a signature` or `goes back
  to an older signed state`.
  In the lab two such servers came together again once one of them was reset
  (`sudo wanderlan reset`) and joined anew with an invitation of the other one
  that names it (`wanderlan invite --name <site>`). The settings of the other
  one hold then. Its clients need the same after it, with an invitation of it.

### The firewall rules

- Whatever another program changes in wanderlan's nftables rules is undone
  within seconds. So far only what was deleted was noticed, and not all of
  that: a rule replaced by another with the same comment, a rule put before the
  others, or an older saved ruleset loaded again stayed until the next restart
  or longer. The log and `wanderlan status` name the program, as before.
- The daemon writes its rules anew at every start, whatever it finds there.

## [1.5.2] - 2026-12-24

Security fixes. Other users of a box no longer reach the tunnels, the
members of a network and devices in its LANs have fewer ways to disturb
other sites, and the APT repository and the installation commands check the
signing key.

### Before you upgrade from 1.5.1

- **Update the servers first, then the sites that invite others, then the
  rest.** Several fixes are enforced by the server or the inviting site; an
  older one keeps the old behaviour. Boxes of 1.5.1 and 1.5.2 work together
  meanwhile.
- **Sites that joined with an invitation need nothing**: their keys are in the
  network already. A **site added by hand** whose key the network does not hold
  yet gets no tunnel until a user confirms the key once, with
  `wanderlan online <site> --identity <key>` or `o` in the terminal UI.
  `wanderlan status` names such sites and shows the key they offer; compare it
  with the one `wanderlan status` shows on that box.
- **A box that was reset or replaced** gets its site back only with an
  invitation that names it: `wanderlan invite --name <site>`.
- **Run monitoring that probes the inner addresses (240.0.0.0/4) as root**,
  ping included. Where that is not possible, `user_guard = "off"` in the local
  configuration (`wanderlan settings user-guard off`) lets every user of the
  box reach the tunnels again.
- **Without cgroup programs in the kernel** nothing keeps other users of the
  box from the tunnels; `wanderlan status` says so. The rest works as before.
- Keep monitoring of the API within its connection limits, and **review the
  members of the group `wanderlan`**: they control the daemon through its API.
- **Check the APT keyring** of boxes set up with the earlier installation
  commands (see the entry under Installation and releases).
- **Check the names of your interfaces**: a configuration that names one with
  other characters than letters, digits, `.`, `-`, `_` and `@` is refused
  (see the entry under Box interfaces and the firewall of the box). Linux
  and its tools give no such names on their own.
- **An `nft` or `iptables` of your own under `/usr/local`** is no longer the
  one the daemon starts (see the same section).
- **Before you go back to 1.5.1**, reset `loop_guard`, `loop_guard_return`,
  `user_guard`, `pmtu_guard`, `relay_share` and `relay_mac_check` where you set
  them: that version refuses them (see [Versions and
  updates](docs/installation.md#versions-and-updates)).

### Other users of the box

- Other users of the box no longer reach the tunnels. Only root sends to the
  inner addresses (240.0.0.0/4, except the box's own and the limited
  broadcast 255.255.255.255) and to the peers of plain tunnels at their
  tunnel port, and only root binds a port of wanderlan, of every network of
  the box and from the start of the daemon; another user gets "operation not
  permitted", or "address in use" for a port. Sockets of other users that
  reached the tunnels before are closed. A monitoring agent that probes the
  inner addresses has to run as root. What a program sends to another site
  through a [box interface](docs/box-interfaces.md) passes for every user, as
  before. Where the kernel has no cgroup programs or no cgroup v2 hierarchy
  is mounted, **nothing keeps other users from the tunnels**, and
  `wanderlan status` and `wanderlan check` warn, as they do where the guard
  covers only the cgroup of a container. The unit loads `udp_diag` for this.
  The new setting `user_guard = "off"` turns this off for a box where a
  program without root has to reach the inner addresses.
- When a socket of another user holds a port of wanderlan,
  `wanderlan status` names its protocol, port, uid and socket inode;
  wanderlan cannot take the port back, so close that socket. A sweep that
  leaves something is reported and tried again. A reservation of the ports
  that fails is logged, and reported in the status where the cgroup programs
  are missing.
- New chains in the nftables tables `ip wanderlan` and `ip6 wanderlan` drop
  what the box would forward into a WireGuard device of wanderlan, what it
  sends with IP options to an inner address or to a plain tunnel's peer, and
  what it sends to itself at the port of a plain tunnel. Containers and hosts
  the box routes for no longer reach the inner addresses, and nothing the box
  forwards or masquerades reaches a plain tunnel's peer at its tunnel port.
  The chains are written in a transaction of their own: where nftables
  refuses them, the rest of the tables stays in place and the reconcile
  reports the error. A downgrade removes them when the daemon stops cleanly; after a
  crash or a kill, run `wanderland --cleanup` before the older version
  starts.
- The ports of wanderlan are reserved while the daemon runs
  (`net.ipv4.ip_local_reserved_ports`): no other socket gets one of them as
  its own port. Ports the box reserved before stay reserved, and the value
  before comes back when the daemon stops.
- The records of what the daemon changed on the box (sysctls of the
  breakouts, RPS, the TCP congestion control, the IPv4 reassembly, clsact
  qdiscs) are written with mode 0640, so the group `wanderlan` can no longer
  change them. The daemon and `wanderland --cleanup` put back only values of
  the kind wanderlan sets, also from records an older version wrote, and
  ignore anything else in them. The lock of the daemon is open to root only
  and never through a symbolic link, and the record of the lane relay is
  checked when it is read.
- The lane relay's own `proc`, which it needs for the settings of its
  namespace, is read-only once they are made. Where the kernel or the
  container (such as an unprivileged LXC container) refuses both a read-only
  remount and an unmount of it, the relay stays off and `wanderlan status`
  says why. The unit allows `umount2` for this.
- wanderland sets `no_new_privs` itself at its start, also where it runs
  outside its systemd unit.

### Membership and identities

- Only an invitation that names a site (`wanderlan invite --name <site>`)
  lets a box take over the entry of that site when it no longer answers;
  such an invitation carries no other rules. `wanderlan invite` says when
  the name is that of an existing site, and names the role of a server where
  the site is one. A reset box rejoins with such an invitation. Update every
  site that invites.
- A site added by hand no longer takes the key of the first box that
  answers: it starts offline, and its key is taken once a user confirms it
  (`wanderlan online <site> --identity <key>`, or `o` in the terminal UI),
  or when it is added with
  `wanderlan site add <name> <address> --identity <key>`. A change that is
  refused confirms no key. `wanderlan status` shows the key a site offers,
  and the identity of a box also before it is configured. Edits and files no
  longer give a site a key. Confirm the keys of sites added by hand;
  networks written by hand name the sites with the keys of their boxes.
  Update every site; an older one still takes a key on trust.
- Two sites whose identities collide (the same inner address, VNI or
  WireGuard key, also with this box or with another network of the box) no
  longer get a tunnel; the status names this as CRITICAL, and
  `wanderlan status --json` lists them in the new field `collisions`.
  Servers refuse such identities when a box joins, when a site is added with
  `--identity` and when a key is confirmed. A peer whose WireGuard key
  another peer announced first gets its tunnel once that peer announces
  another key or leaves the network. The route to an inner address no longer
  replaces the route of another interface. Update every server; an older one
  still admits them.
- A control channel ends as soon as the key of the peer is no identity,
  before this side sends its own, and a key whose point has a torsion part
  is no identity. Keys of real boxes are not affected.

### Signed networks and sync

- A client takes the signatures of parts it does not see on trust only from
  its uplink: no longer from a client below it, and never for a change of
  the settings of `[network]` besides the VLANs. Update every site that has
  clients of its own.
- A record signed by a key that belongs to no site no longer replaces a
  valid signature, and refused records that a client sends no longer count
  the revision of the network on. Update every server; an older server keeps
  the old behaviour.
- A site removed long ago can no longer come back with the signatures it had
  before its removal, and a signed part no longer takes another state under
  the same number. A server keeps the highest number of the history it let
  go in its signatures file; older versions ignore that line. A network
  merged from two changes that other servers signed with the same number is
  still taken. Update every server.
- A server takes the view of a client at most 64 revisions above its own,
  and a view with the same content one revision on at most, so a client can
  no longer push the revision of the network far ahead; a client takes the
  revision its uplink gave its content. Update every server.
- A network fetched from a server or the uplink is held to the same bound as
  an announced one: a revision more than 2^20 above that of this site is not
  taken, and the status of the peer says to reset the site whose revision is
  wrong and let it join again. `wanderlan status` lists it as
  `sync failed:`. Each site needs this version for it.
- A hello of a peer whose identity is not known yet no longer counts the
  revision of the network on; the revision of such a peer comes only with
  its network, fetched.
- A change made here no longer waits for or fails over a newer network that
  this site does not fetch, such as one a client with a key announces, one
  refused here or too far ahead, or one a server announced and did not
  bring. The log names such a peer once an hour at most.
- A network that nests tables, keys and arrays deeper than 32 levels is
  refused before it is read; such a text from another site could end the
  daemon. Valid configurations are not affected.

### Box interfaces and the firewall of the box

- An interface of the box in a VLAN takes no address from DHCP that the box
  has or needs elsewhere: one of another interface, the inner or tunnel
  address of a site, the address of a gateway. A DHCP server in the VLAN
  could give the box the address of its uplink before, and the box lost its
  internet and its tunnels. An address that comes to another interface later
  goes from the box interface at once. The status says which address was
  refused and why. A DHCP server that takes an address back (NAK) is heard
  only where the box asked it, and only the server that gave the address.
- Where another program empties or deletes wanderlan's nftables tables (`nft
  flush ruleset`, `nft delete table`, a restart of `nftables.service`) or
  empties one of their chains, the rules come back at once, for every table
  and also without box interfaces; before, the guard of the inner tunnel
  ports was missing for up to 30 seconds, and the tables of the breakouts, of
  their check and of the box interfaces never got the rules of an emptied
  chain back. The log names the program. One that does so all the time gets
  them back every 5 seconds, and `wanderlan status` names it
  (`firewall_problem` in `--json`).
- While another program keeps the table of the strict breakout check away, the
  daemon tries to write the closed breakouts once a second, no longer without
  a pause, which took most of a CPU core.
- Names of interfaces in the configuration have letters, digits, `.`, `-`,
  `_` and `@` only. Quotes, semicolons and braces, which mean something to
  nftables, are refused.
- The daemon starts `nft`, `iptables`, `resolvectl` and `zcat` from
  `/usr/sbin`, `/usr/bin`, `/sbin` and `/bin` only (`PATH` in the unit), no
  longer from `/usr/local`, which the group `staff` may write to on some
  systems. For one of your own there, set `Environment=PATH=…` with
  `systemctl edit wanderland`.
- The directory of the API socket is writable by root only from its first
  moment, also where the daemon makes it itself.

### The control port, probes and joins

- The control port serves 64 connections at once, together with the former
  control ports: 8 from one IPv4 address or IPv6 /64, 32 from one IPv6 /48,
  and the last 16 only from the addresses of known peers. A connection has 5
  seconds until its request. Connections closed for these limits are logged
  once a minute at most. A site or a joining box whose connection is closed
  at once now says "closed the connection at once (busy or a firewall)", and
  says that the other side runs an older wanderlan only where its probes say
  so.
- Join attempts count from their start: at most 5 per minute from one IPv4
  address or IPv6 /64, and 20 from one IPv6 /48, that do not prove the
  invitation code, and at most 120 a minute from everywhere together. A box
  with the code gets its attempt back. Beyond that the joining box sees "too
  many join attempts from this network; try again in a minute" or "too many
  join attempts right now; try again in a minute".
- A site derives the keys of identities claimed in probes at most 8 times a
  second per IPv4 /24 or IPv6 /64, and 64 times a second in all.
- A site answers hellos, probes that do not open and probes of peers whose
  identity it does not know at most 4 times a second per IPv4 /24, IPv6 /64
  and /48, and 256 times a second in all. Probes of a known peer that do not
  count, copies and those of a box that just started again, get at most 64
  answers a second per network, so that box still knows the size of its path
  before its tunnels come up. The
  identity that answered this site's hello at a peer's address keeps its
  answers whatever others claim from there. Hosts behind NAT64 or Teredo
  count by their own IPv4 address.
- Probes of an older version that arrive while the encrypted probes of a
  peer count no longer mark the peer as running an older wanderlan. One that
  names no version is only logged.
- A former control port tells a peer the current ports at each of its
  addresses, and a copied probe no longer suppresses that; there only hellos
  are limited.
- Answers in the clear on the control port and the answers to a join name
  the release of wanderlan without the commit.

### Clients behind NAT

- A server tests whether it reaches a client directly only at the address
  where the client answered its challenge, and challenges a client at once
  where its probes come from (at most once a second per address). Copies of
  a client's probes sent from elsewhere no longer run its tunnel direct to
  that address or take the place of its own probes. Once a peer answered a
  probe, only the probes of the run of its daemon that answered count. Right
  after a server starts, a client tunnel that does not run direct shows
  "nat: not tested yet" for a moment. Update every server.
- Keepalives with the VNI of a client from other addresses no longer push
  out the client's own endpoint: the entries from the address of its control
  traffic are kept first, and the last endpoint at that address stays, so
  the tunnel of the client no longer goes down.

### Tunnels and paths

- At the inner port of the encrypted tunnels the box takes only what a peer
  sends into its own tunnel: from its inner address with the VNI of the
  tunnel to it (chain `wl-input` of the table `ip wanderlan`). Before, a
  member of the network could send into the tunnel between this box and
  another peer. A packet that comes in fragments needs the VNI in the first of
  them, else it is dropped; what wanderlan sends always has it there. Where
  nftables refuses the rule, the other chains go in all the same and the
  reconcile reports the error.
- ICMP "fragmentation needed" and "packet too big" messages that report a
  path MTU more than 80 bytes below the narrowest measured path to a peer
  are dropped where they quote a UDP packet of a port of wanderlan, a ping of
  the box, a UDP packet with IP options or extension headers, or any packet to
  the address of a peer. ICMP "fragmentation needed" (ICMPv6 "packet too big")
  to the box that comes in fragments itself is dropped whatever it quotes; no
  router sends one so. Before, a
  forged message from anywhere lowered the path MTU towards a peer for ten
  minutes. Messages for other tunnels of the box (IPsec, GRE, 6in4), for TCP
  and for other UDP ports pass where those go to other addresses.
  The floor is never above the measured path, and a peer without a
  measurement keeps the default (1280 bytes, 1281 over IPv6). The rules are
  in a chain of their own, `wl-pmtu`, written in a transaction of their own.
  When such a message is dropped, the paths are measured again, at most once
  in five minutes. The new setting `pmtu_guard = "off"` turns this off for
  a path whose MTU often changes.
- A copied old message of the compression table or of the send limit no
  longer disturbs the current one.
- With `shape = "auto"`, what one tunnel lends another of its send limit for
  a loss goes back as soon as the loss turns out not to depend on the rate,
  a pair of tunnels lends again at most once within two minutes, and a
  tunnel that keeps reporting loss, real or not, no longer stops the other
  tunnels of the box from raising their limits to their share of the upload.
- The pacer reads a TCP window scale of 255 as 14, like any other value
  above 14; before, the windows of such a connection were read unscaled.

### Lanes and the lane relay

- The lanes of a tunnel are no longer switched off because a NAT or a second
  uplink moves the address of the peer; only a move of lane 0 to or from the
  address of a lane counts.
- The lane relay limits each peer to its share of the file descriptors of
  the box (at least 64 connections at once). Each box tells the other its
  number; at the lower one, new connections to the peer pass unsplit. Legs
  far beyond the share (a quarter of it, at least 64) are reset and counted
  in the new status field `relay.capped`. The new setting `relay_share`
  sets a number for each peer instead. A split header must arrive completely
  within 5 seconds.
- The lane relay no longer lets a split overwrite the relay entries of the
  flow of another peer or of the connection of a local device.
- The accept tasks and the splice workers of the lane relay end with their
  listener and engine.
- The relay's nftables chains `relay-pre` and `relay-out` are now
  `wl-relay-pre` and `wl-relay-out`, behind the chains `pre` and `out`.
  `relay-in` is gone; its rule (`wl relay join`) is in `wl-relay-pre`. The
  rules for the ports that skip connection tracking are one each way now, with
  all ports in it (comments `wl notrack local ports` and `wl notrack out
  ports`). So a packet passes one base chain of wanderlan at prerouting, at
  output and where the box forwards it, none at input, and only what a set of
  rules is about gets to it. Only scripts of your own that read these chains
  need a change.
- The lane relay takes the answer of a server only where it goes to the MAC
  address of the device that asked. Before, a device could open connections
  through the relay with the IP address of another device of its VLAN, whose
  answers it never sees without the relay. Both ends need this version. A
  device that sends from another MAC address than the one it is reached at
  (a router with VRRP, CARP or HSRP, some bonded network cards) has its first
  connection reset; its next ones go past the relay, over one lane, for 24
  hours. `wanderlan status` names it (`relay.past` in `--json`). The new
  setting `relay_mac_check = "off"` at the site of the servers takes every
  answer again.

### The loop guard and the trunks

- The loop guard shuts a tunnel or trunk port down only while at least 1000
  broadcast and multicast frames a second come in through it (the program of
  every trunk port and tunnel counts them), at a tunnel half the `storm`
  limit of the VLAN where that is less. Addresses that move without such a
  storm, or where that count cannot be read, only give a warning, and the
  guard counts again after 3 seconds while they move. The new setting
  `loop_guard` takes another number, or `off` for only the warning. A port
  it shut down comes up again on its own after 1 minute, then twice as long
  each time up to an hour; the new setting `loop_guard_return` takes a fixed
  time or `never`, and `wanderlan unblock` still takes it up at once.
  `wanderlan status --json` has the new field `blocked_retry`, and the
  overview shows a blocked port on one row.
- The loop guard tracks at most 65536 addresses per bridge; a flood of new
  source addresses no longer grows its memory without limit, and the count
  that finds a storm is not affected by it.
- On a trunk port that carries tagged VLANs beside its untagged one, frames
  the bridge would forward out untagged with a VLAN tag inside are dropped;
  before, a sender in the untagged VLAN could reach another VLAN on the next
  switch. `wanderlan status`, the overview and the event log (once an hour
  per trunk) name them; `--json` has `hop_drops` and `hop_seen` per trunk.

### UPnP and NAT-PMP at a breakout

- The NAT-PMP socket of a breakout's gateway no longer shares its port with
  other sockets on the box; SSDP still does. Where the NAT-PMP port is
  taken, UPnP keeps running, the status says why NAT-PMP does not answer,
  and it is tried again every 30 seconds.
- A device keeps its UPnP and NAT-PMP ports only while the device check
  finds it or its own checked NAT-PMP requests show that it is there; a port
  renewed over UPnP no longer counts.
- A device holds at most four UPnP connections at once, all its addresses
  together; more are answered with 503.
- A UPnP request still under way when its gateway stops no longer changes
  anything.
- A UPnP gateway reports changes of its devices at most once a second.

### The breakout check and the devices

- The breakout check holds the learned gateway of a device while the device
  uses it; another gateway takes over only after 30 seconds.
- IPv6 routers of a breakout VLAN are learned only from advertisements valid
  by RFC 4861, and a VLAN learns at most 16 new routers an hour; the status
  of the breakout, `wanderlan status` and the terminal UI say when that
  share is used up (`routers6_full`).
- Verdict lines of the breakout check are limited to one per second per
  router.
- The DHCP watch without BPF reads at most 1040 frames of each tap per pass
  and keeps at most 16 waiting requests per client.
- At most 8192 device names are kept; a known name never gives way to a new
  one, and a new name comes only where there is room.
- The breakout check in [strict mode](docs/local-breakout.md#strict-mode) no
  longer refuses an allowed target for 10 s because its test got lost. In the
  first 15 s after the tunnel carried first (or again, after the server was
  away) no answer refuses only the connection that waits, and nothing is
  remembered: right after a restart of the box answers to some devices are
  still lost. Nothing leaves untested, as before.
- On a line that loses packets the breakout check finds its verdicts more
  surely, in both modes. A test without an answer goes out five times within
  the default `check_wait`, not twice, so an allowed connection is cut or
  refused less often. And one lost question to the server no longer counts as
  an outage: fast mode let targets the firewall drops in silence pass for
  15 s after each. A firewall that drops in silence is noticed after the same
  time; it sees more tests of such a connection.
- The breakout check no longer takes a gateway of `check_gateway` for gone that
  still answers the tests. On a line that loses packets three questions for
  its MAC address in a row got lost now and then, and until the next one was
  answered strict mode refused everything without a verdict, and fast mode let
  new connections pass untested.

### The API

- The API socket takes at most 64 connections, 16 per user; root gets 4 more
  of both. A request line must end within 10 s once it started. A client is
  disconnected when more than 8 MiB or 1024 messages wait for it, or when it
  leaves a message unread for 30 s; `wanderlan log -f` and the terminal UI
  connect again. A refused connection gets an error with `"closed": true`,
  which the command line and the terminal UI show as a refusal, and
  `wanderlan check` reports CRITICAL. Monitoring that keeps many connections
  open must stay within these limits.
- The history `subscribe` sends takes 4 MiB at most; where it would take
  more, it starts with a warning that says how many older events are left
  out. An API connection that waits for its next request keeps at most 64
  KiB of the memory of a long request line.
- The answer to `mac_table` holds the newest 16384 entries at most; where
  there are more, `status` gives the total in the new field
  `mac_table_total`. The MAC view of the terminal UI shows "N of M", and
  `wanderlan macs` and `wanderlan vlan` say so on stderr; their JSON is
  unchanged.

### What other sites write to the terminal

- Texts from other sites show format characters and other default ignorable
  characters as `?`; variation selectors and joiners within emoji stay.
- Events and the journal keep at most 2048 characters of a message, and a
  reason another site gives for a refusal at most 1 KiB; longer texts end in
  `…`.

### The terminal UI

- The terminal UI draws once for a burst of events or answers instead of
  once per message, so it keeps up with a busy network.
- The overview of the terminal UI gives its header about a third of the
  window at most, so the peers stay in view however many problems are
  listed; it keeps the problems first and says how many lines it leaves out.
  It now also shows identities that collide, the guard of other users and
  identities not confirmed yet.
- The terminal UI wraps text by terminal columns in linear time, handles
  large lists without quadratic scans, and cleans the journal lines it shows
  while the daemon is not reachable.

### The command line

- `wanderlan support` leaves out networks whose names are not valid and
  names the archive after the host when the site name is not valid;
  errors.txt lists what was left out.

### Installation and releases

- The installation commands in the README install the signing key of the
  repository only after checking its fingerprint
  (`F6C4 00CF 318B FD47 E3A6  B8A7 7BC2 D7AE 6699 82D4`). A box set up with
  the earlier commands keeps working; check that
  `gpg --show-keys /usr/share/keyrings/wanderlan.gpg` shows exactly this
  key, else run the first command of the README again (see
  [Installation](docs/installation.md)).
- A publication first checks the APT repository as published against the
  signing key: InRelease must carry exactly one good signature of it, the
  indices the hashes it signs, every file in the pool must be a package they
  list, and no other file may be on the branch; otherwise nothing is
  published. A branch without InRelease is published only with an empty
  pool, or with `APT_BOOTSTRAP=1` set by hand (see docs/releases.md).
- The release workflows keep no token in their checkouts: only the commands
  that push the tag and the APT repository get it, and the signing of the
  repository runs without network and sees the packages read-only.
- The workflows run their actions at fixed commits, and the builds and tests
  start from images at fixed digests; maintainers update them as described
  in docs/development.md. Dependabot proposes new versions of the actions
  and the crates every week, and a daily audit with cargo-deny (deny.toml)
  checks the crates for advisories, yanked versions, licenses and sources.
- Both jobs that sign the APT repository name the GitHub environment `apt`,
  where a maintainer may ask for an approval before each publication
  (docs/releases.md). Without its settings nothing changes.
- SECURITY.md says how to report a vulnerability in private.

### Crates

- serde_json goes to 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650 and
  RUSTSEC-2026-0659; none applied to the way wanderlan uses it), and the
  crate toml to 1.2.3.
- The lock holds no yanked crate versions: serde 1.0.230, pin-project-lite
  0.2.19, ecdsa 0.17.1.

## [1.5.1] - 2026-12-23

### Before you upgrade from 1.5.0

- **More networks reach a [box interface](docs/box-interfaces.md#who-reaches-the-box).**
  With a VLAN gateway, SSH and ping (or what `allow` names) are now open to
  every network that is routed to the VLAN, not to its subnet and `routes`
  only. Existing `allow` and `allow_from` still hold. To keep access as it
  was, set `allow_from` before the update: the subnet of the VLAN, e.g.
  `["192.0.2.0/24"]`, and the networks you let in by `routes`, for IPv4 and
  IPv6.
- **Receive steering is on `"auto"`** where `rps_transport`, `rps_trunk` and
  `rps_tunnel` are not set; before, that meant `"off"`. Set them to `"off"`
  to keep it that way.
- **An encrypted tunnel without a fixed number of lanes finds its own**, 2 to
  16, once both boxes run 1.5.1. It starts with as many as the box with fewer
  cores has, up to eight, so not always with the four of 1.5.0. To keep four,
  set them at one end with `wanderlan settings lanes <site> 4` (1.5.0 has this
  setting too): a number holds for both directions and switches `auto` off at
  the other end. With a box of 1.5.0 or older there are four lanes at most and
  no test, as before.
- **A firewall of your own on the box** has to let in, inside the tunnel, TCP
  51804 to 51815 (the lane relay on the lanes from the fifth on), if it names
  the ports of wanderlan. The UDP ports of these lanes on the box (61004 to
  61015 for the default network) need no rule: at the server the lanes arrive
  at the WireGuard port, at the client only answers come in there. Nothing
  more is forwarded at the router.
- **Rules of your own for bridged packets** (iptables `PREROUTING` on the
  bridge, with `br_netfilter`) no longer see the downloads of a local
  breakout. The uploads from a tagged trunk they never saw. Rules for what the
  box routes hold as before.
- In the JSON of the status, `relay.short` stays `true` while a single lane is
  out, and `short_why` names the lane; before it was `false` then. New are
  `short` per lane under `relay.lanes` and what `auto` found about the lanes.
- **Before you go back to 1.5.0**, reset the new settings of the lanes and an
  explicit `rps_trunk = "auto"`: that version refuses them (see [Versions and
  updates](docs/installation.md#versions-and-updates)).

### New

- [`lanes = auto`](docs/how-it-works.md#lanes-auto) finds how many lanes bring
  something on the line, each box for what it sends. It compares two numbers in
  turns in the traffic that runs, without a speed test, and looks at
  throughput, ping and the load of the cores. It needs a transfer through the
  lane relay that fills the line, and has a first result after two to six
  minutes of it. After a clear result it compares again after 30 minutes, then
  less and less often, up to every 8 hours, or when the line changes. The send
  limit holds meanwhile.
- `wanderlan status`, the JSON and the terminal UI say whose number of lanes
  holds, what `auto` found and why, and what the next test waits for. The least
  and the most lanes, the start, the rule of the cores, the time between tests
  and the gain it asks for can be set, for the box or for one tunnel
  (`wanderlan settings lanes-min`, `lanes-max`, `lanes-start`, `lanes-cpu`,
  `lanes-retest`, `lanes-gain`).
- A tunnel has up to 16 lanes instead of four. One connection of the lane relay
  goes over up to 16 of them with Linux 7.2 or later at both ends, over 8 else.
  A site with more than 50 encrypted tunnels has fewer for each.
- [Automatic receive steering](docs/performance.md#automatic-receive-steering)
  for transport, trunk and tunnel interfaces follows the traffic and the load
  of the cores on this box, and waits for a quiet moment to switch. It sends
  nothing of its own: with `"auto"`, a tunnel that comes up no longer starts a
  test at full load. `wanderlan tune <site>` runs one on request. A box of
  1.5.0 or older at the other end that is set to `"auto"` can still start one.
- A box interface answers through the gateway of its own VLAN, so other
  networks reach it without an entry in `routes` and without NAT. It never
  answers through the uplink instead.

### Faster

- Downloads of a [local breakout](docs/local-breakout.md) on a box with
  `br_netfilter` (`net.bridge.bridge-nf-call-iptables = 1`, as Docker sets it):
  about 15 % in the lab, where the processor is the limit, and another 4 % in
  [strict mode](docs/local-breakout.md#strict-mode). Their packets passed
  connection tracking and the prerouting chains of the box once more. Without
  `br_netfilter` nothing changes.
- A request or an answer that a program writes in two or more small pieces no
  longer waits in the lane relay for the delayed ACK of the other end (40 ms on
  Linux): the relay sends to devices and servers at once. A UDP test with
  `iperf3 -R` no longer loses its first datagrams in its own receive buffer.
  `WANDERLAN_LANE_RELAY_NODELAY=none` brings back the way before.
- The lane relay takes new connections to a device about a millisecond after
  the bridge learned its MAC behind the tunnel (0.1 s where many are learned at
  once), not up to a second later. In the first half minute after a tunnel came
  up, the first connection back to a device could stay outside the relay to its
  end.

### Fixed

- **Local breakout**: a breakout that is in place keeps the traffic of its
  devices while something else changes on the box. A new network interface
  (those of the lane relay after a start, that of a container), IPv6 that came
  to the uplink later than IPv4 and a new port forward sent the traffic of all
  breakouts through the tunnel for 0.1 to 0.7 s, and connections opened in such
  a moment broke afterwards.
- **[Breakout check](docs/local-breakout.md#breakout-check)**: a TCP connection
  that began in the tunnel and gets no answer to its test no longer blocks its
  destination for a minute in fast mode. Only this connection is reset, as in
  strict mode, and the next one is tested like any other.
- No answer to a test is no refusal while nothing came through the encrypted
  tunnel from the server yet, in fast mode until 15 s after something did
  (after a start, and after the server was silent). What a firewall drops
  silently goes out untested in that time; [strict
  mode](docs/local-breakout.md#strict-mode) lets nothing out without an answer
  of the firewall.
- **Packet size**: a tunnel begins with the size its path takes at that moment,
  measured at the first contact with the other box. Until the first measurement
  was over it went by the box's own interface, and connections opened right
  after a restart could keep packets too large for the path. After a narrower
  path a tunnel sends larger packets again only once the kernel does too: the
  kernel keeps the smaller size for up to 10 minutes and cut the packets in two
  meanwhile, which a path that loses fragments did not let through.
- **One lane that is out** no longer costs the others: only the lane whose data
  gets no answer sends packets with their MPTCP option (28 bytes) again, not
  all lanes for half a minute at least. It carries data again within some
  seconds after it is back, where that took up to two minutes
  (`WANDERLAN_LANE_RELAY_RESUME=0` turns this off with the rest). ARP takes the
  live lanes in turn, so a lane that lost one direction no longer swallows an
  answer and all its retries.
- A few bytes that wait for their answer on a full line no longer bring that
  option back on all lanes for half a minute.
- The lane relay judges a connection by what arrived where other traffic, such
  as a video, fills the send limit beside it. Its congestion control could
  start anew there, and a comparison made while the number of busy connections
  changed no longer counts.
- A device that moves from one site to another no longer gets its connections
  answered twice, by itself and by the lane relay, which broke them. The first
  connection to a device the bridge has forgotten now passes beside the relay,
  the next ones go through it. `relay-destinations.json` in
  `/var/lib/wanderlan` is not used any more and goes at the start.
- A box interface with `ipv6 = "slaac"` takes the prefix that is in use where
  the router still advertises the one before it, and keeps its address where
  two routers of the VLAN advertise a prefix each. Its address can change once
  with the update because of that.
- With more than about 110 encrypted tunnels of four lanes, Linux 6.12 and
  later refused the program that sends their packets, and wanderlan took that
  for a lack of memory that passes. The program loads now.
- `wanderlan perf` and receive steering find the network card of the transport
  behind an IPv4 NAT too, where the address of the site belongs to the router.
- Where the rest of a frame travels in the packet of the next one, a congestion
  mark (ECN) of the later packet no longer lands on the earlier frame too.
- A box puts the limits of its IPv4 reassembly (`net.ipv4.ipfrag_time`,
  `ipfrag_high_thresh` and `ipfrag_max_dist`, widened for encrypted tunnels)
  back itself when it stops. Since 1.3.30 only the cleanup after the service
  and the next start did: without systemd, in a container for example, they
  stayed as wanderlan had set them.

## [1.5.0] - 2026-12-22

- A box can have an address of its own in VLANs of its network: a [box
  interface](docs/box-interfaces.md). It is reached there like any device,
  also through the tunnels, for example by SSH from the main site, and
  reaches the devices of the VLAN itself. `wanderlan interface add 10` (DHCP)
  or `--ipv4 192.0.2.57/24`, `b` in the VLANs of the terminal UI,
  `[interfaces.10]` in `local.toml`; in the status `box_interfaces`. `⌂`
  marks the VLANs where the box has an address. Changes hold without a
  restart.
- The route of the box to its uplink never changes by it, whatever DHCP
  or the settings say: each box interface has a routing table of its own.
  The box is reached from the subnet of the VLAN only; `routes` names
  networks behind its gateway that it answers and reaches too, and
  `default_route` lets new connections of the box leave there, while the
  tunnels stay on the uplink.
- Open are SSH and ping; `allow` and `allow_from` open more, or less. The
  filter needs no connection tracking, and the packets of the tunnels do
  not pass it.
- Its MAC address stays the same, so a DHCP server can always give it the
  same address: `derived` from the machine id and the serial number of the
  hardware (the same after a purge or a new join, another one with a new
  image or on another board), `random` (drawn once and kept), or one of
  your own.
- When wanderlan stops, the box interfaces go with everything else.
- With Linux 6.6.47 or an older 6.6, a box interface lets no answer in to a
  UDP request over IPv4 of less than 6 bytes (DNS, DHCP and NTP send more).
  With 6.6.62, leave the removal of a box interface to wanderlan: that
  kernel panics where one is deleted by hand (`ip link del`), with its
  filter still on it.
- The VLANs of the terminal UI have no key `o` for the own VLANs of this
  site any more and name them only where it has some; `wanderlan own-vlans`
  still sets them.
- The breakout check has a strict mode: with `check_mode = "strict"` the
  first packet of a new connection waits in the client until the firewall at
  the server site has let its test through. What it refuses is refused at
  once and never leaves, and without an answer nothing leaves. Verdicts that
  are remembered count without waiting, and running connections are never
  held. `"fast"` stays the default. Per VLAN, or for every check of a box
  with `wanderlan settings breakout-check-mode strict` (see [Strict
  mode](docs/local-breakout.md#strict-mode)).
- While the server does not answer, a strict breakout is closed for new
  connections, and the status says why and since when. What the firewall let
  through before still works for `check_outage` seconds after its last test.
  This works only as long as the device still knows the address of its
  gateway, in the lab about 12 s after the outage began.
- `check_gateway` names the gateway at the server site whose firewall decides
  (several for a pair of firewalls). Strict mode needs it, fast mode can have
  it.
- `wanderlan breakout --forget <vlans>` tests every device anew after a change
  at the firewall, with `--cut` the running connections end too.
- The breakout check, in both modes: an answer counts where it comes back
  through the tunnel its test went into and is about that very test; the
  tests are shared between the devices; at most 65536 verdicts of a kind are
  remembered; the check is ready before a new breakout runs; new connections
  with IPv6 extension headers are refused.
- A local breakout sends out only packets that belong to a connection.
- Every site of a network needs this version before one of `check_mode`,
  `check_gateway` and `check_outage` is set: 1.4.0 and older do not read them
  (`wanderlan breakout` and the terminal UI refuse it until then).
- Before a box goes back to 1.4.0 or older, its box interfaces and the new
  settings of the breakout check have to go: those versions refuse a
  configuration with them (see [Versions and
  updates](docs/installation.md#versions-and-updates)).
- A new connection through the lane relay has all four WireGuard lanes at
  once. Between a box with Linux 6.12 and one a real distance away, many
  got one of them only after a second, and a short transfer was over by
  then. The box that joins the lanes announced ports of its own too, which
  nobody may use, and that brought the announcements of the other box out
  of step; it announces none any more. This needs the new version on the
  box that joins: a client site, or the one of two servers with the smaller
  identity. A server that is also a client of the lanes of another one
  announces as before.
- The kernel log of a box with a Linux 6.18 before 6.18.17 no longer has a warning
  `REG INVARIANTS VIOLATION` when the lane relay starts (a harmless fault of
  the kernel's BPF verifier, which the relay's program set off).
- A fast connection through the lane relay stands still far less often on a
  box with little RAM (seen with 2 GB, and at 3 Gbit/s with 1 GB, where eight
  at once stood until the end). In the lab with 1 GB, one of 36 single
  connections at 3 Gbit/s still sent less than 1 Mbit/s in three
  quarter-second intervals in a row and in one more soon after, where with
  1.4.0 each one stood for a second or more. The relay gave every
  connection the same large buffers. Now each gets what it needs, and all
  together stay within half of what the kernel allows TCP before it steps in
  (the first mark of `net.ipv4.tcp_mem`). Connections that are idle or carry
  little count nothing, however many are open.
- Where there is no room for one more, new connections go through the tunnel
  as without the relay: with 1 GB of RAM beside about 160 that carry much at
  the same time (78 with 512 MB, 350 with 2 GB, 700 with 4 GB). `wanderlan
  status` says so (`memory` in `--json`), and the log too.
- Buffers by need take the new version at both ends of a tunnel; towards
  1.4.0 and older they stay as they were.
- Where a client behind NAT and its server had started at about the same time
  (an update of both), the client missed the server's next start 1 time in
  15. The tunnel then came back only once WireGuard took a new key by
  itself: some seconds later than otherwise, and up to two minutes where the
  client's side sent nothing. It notices the start now.
- `docs/how-it-works.md` says why some UDP datagrams reach a device behind a
  later one on a box with a kernel before 6.16 (about 1 in 1,000, mostly by
  one place), with the bundling and without: the kernel changes their order
  behind WireGuard. Nothing changed in the program.

## [1.4.0] - 2026-12-20

- wanderlan needs Linux 6.6 or later; what counts is the kernel that runs
  (`uname -r`). Supported are Debian 13, Ubuntu 24.04, Proxmox VE 9 and
  Raspberry Pi OS with its kernels 6.6 (from 6.6.47 on), 6.12 and 6.18.
  Dropped are Debian 12 with its own kernel 6.1 and Raspberry Pi OS with 6.1
  or 5.15. Proxmox VE 8 is no longer tested or named as supported, but its
  kernel 6.8 is new enough: the package installs and updates there as
  before. A site with 1.3 and one with 1.4 go on talking to each other, so
  the boxes of a network need not change at the same time.
- 1.3.31 is the last version for older kernels. It stays in the APT
  repository for good: `sudo apt install wanderlan=1.3.31`, then `sudo
  apt-mark hold wanderlan`, so that updates leave it alone (see
  [Older kernels](docs/installation.md#older-kernels)).
- On a box that runs an older kernel an update ends before anything is
  stopped: APT reports an error of wanderlan that names the kernel needed,
  the one that runs and the last version for it, the version there stays,
  and its daemon and its tunnels go on without a break. Where a newer
  kernel is installed and only the reboot is missing, it says that and
  names the kernel. What else came in the same run of APT is unpacked then,
  but not set up (APT stops after an error): `sudo apt --fix-broken
  install` finishes it, as the message says, and is to be run before a
  reboot into a kernel that came with it. A first installation ends the
  same way. In a chroot or a container without an init, where images are
  built, and with `dpkg --root` the package installs on any kernel: the one
  that runs there is that of the machine that builds.
- The daemon does not start on an older kernel (a box that updated and
  then boots an old one): it ends with exit status 78 before it touches
  the network, says why in the journal, and systemd does not try it again
  and again. `wanderlan status`, `wanderlan check` and `wanderlan kernel`
  say the same. `wanderland --cleanup` still works there. After a start on
  a newer kernel everything is as before.
- `wanderlan kernel` has a line `Kernel version` and no longer one for the
  departure times of frames: every kernel from 6.6 on has their clock.
- What existed only for older kernels is gone: the second way to give a
  frame its departure time, the probe for it and the choice between the
  two, the bridge without counters per VLAN, the memory limit for BPF
  (`LimitMEMLOCK` of the unit), the version checks of the reordering and
  of the held acknowledgements. On its own this changes nothing on 6.6
  and later.
- Full UDP packets go through an encrypted tunnel with nearly as little
  around them as TCP. A full frame (1500 bytes of IP) does not fit the path
  inside WireGuard and went as two packets, the second with 60 bytes of
  headers and padding for some 90 of the frame: of what the line carried
  86.4 % was data. Between two boxes of 1.4.0 the rest of one frame travels
  in the packet of the next one, 16 full frames in 17 packets: 92.5 % (TCP
  through the lane relay: 93.3 % with this version, see below). On a line of
  100 Mbit/s in the lab 91 Mbit/s of data arrived where 83 did. The frame is
  cut after the compression, so datagrams of up to 1390 bytes go in one
  packet (1358 before).
  Nothing waits where little goes through: a rest waits for the next frame
  only where large UDP frames come at more than 16 Mbit/s (8 of them more
  than one every 0.75 ms), and then at most 1 ms; every other leaves at once,
  as before. TCP and small packets never wait, and a flow keeps its order. A
  lost packet costs the one or two frames with a part in it, as before, and
  one that comes late, on a line that reorders, none: its frames are put
  together up to 0.2 s later. Where a line gets far more than it carries,
  the peer counts which way brings more frames through, bundled or not, and
  has the box take that one. The BPF programs of the WireGuard devices do it
  all, nothing passes the daemon; a timer needs a veth pair of the daemon
  (`wlrest`, `wlrestb`), which goes when it stops. It does not ask whether
  the path loses fragments: the bytes are saved on any. Towards a box of
  1.3.31 or older the split stays as it was, and `WANDERLAN_BUNDLE=0` turns
  the bundling off on a box (`WANDERLAN_BUNDLE_HOLD=0`: no rest waits).
  `wanderlan status` says `bundling: both ways; 16000 packets cut, the rest
  of 15000 in the next one (waited 0.1 ms, at most 1.0 ms)` (`bundled`,
  `wireguard.bundle`; there also how many of the peer's packets the line
  lost, and how many came late: `missing`, `behind`, `behind_most`).
- Where the path to a peer gets smaller under the lane relay's connections,
  the box no longer keeps that size for ten minutes for everything else it
  sends to the peer through WireGuard: the MTU of their routes is locked
  (`mtu lock`), so the packets on their way are fragmented once instead of
  answered by the box's own ICMP.
- The packets of the lane relay's connections carry 1400 bytes of data
  instead of 1372 on a path of 1500, 2 % more through the same line, and
  their pure ACKs take 92 bytes instead of 124. The MPTCP option of 28
  bytes in every full segment stays at home: BPF programs of the WireGuard
  devices take it out on the way out and write it back at the other box,
  checked against the connection it belongs to; the kernels' MPTCP sees
  what it always saw. Towards a peer of 1.3.31 or older, and where a box's
  programs are missing, the packets go as before, also in the middle of a
  transfer. `wanderlan status` says whether it is in use (`packets without
  the MPTCP option`, `short` in `--json`), or why not;
  `WANDERLAN_LANE_RELAY_HEADERS=0` turns it off on a box, for both
  directions. Encrypted tunnels with the relay only.
- A device's connection from source port 51830 is no longer reset by the
  lane relay. The relay's own listeners had that port for every address of
  their network, and the box on the server's side could not open the
  connection on as the device. The box on the server's side needs the
  update.
- A limit for what a box sends into an encrypted tunnel, for lines that
  drop what is too much instead of queueing it: `shape`, which now works
  together with the lane relay and the lanes. It counts everything in the
  tunnel over all its lanes together, as IP packets on the path: the
  relay's connections, UDP, TCP that is not split, small packets with their
  overhead. What takes little (a ping, a call, the start of a connection)
  goes first; the relay's connections are held back in their sockets, so
  their TCP loses nothing at the limit. However many they are, they hold
  half a second of the rate at most, so that the lanes of each stay close
  together. It is `off` by default, and then nothing of it is loaded. What it
  does not do well yet is in
  [The send limit](docs/performance.md#the-send-limit), under *Known limits*.
- `shape` can be set per tunnel: `wanderlan settings shape <site>
  off|auto|<rate>|default`, "Shape" in the **Tunnel settings** of the
  terminal UI, `shape` in `[tunnels."<identity>"]` of `local.toml`. The value
  of the box holds for the tunnels without one. It limits what this box
  sends; set it at both ends for both ways. Older versions refuse a
  `local.toml` with a value per tunnel: set it back to `default` before a
  downgrade.
- `auto` learns the limit of an encrypted tunnel by itself, in running
  traffic and without a speed test: just below the rate above which the
  path drops. It tells that from loss that does not come from the rate (a
  mobile cell) and from packets that only come late or in another order,
  follows a line that gets faster or slower, shares the upload between
  tunnels that lose together, and keeps what it learned for the next start
  (7 days). Where you know what the line carries and that stays the same, a
  rate of your own loses less. An outage under load counts as too high a rate
  too, and after any outage the tunnel starts gently: 70 % of the last good
  rate, all of it after 4 s. Both ends need this version; with an older peer
  `auto` sets no limit, and the status says so.
- **What changes for a box that has `shape` set already**: its plain
  tunnels keep the shaper (cake) as it was. Its encrypted tunnels get the
  send limit instead of cake: a rate means the same (IP packets on the
  path), but it now holds for all lanes together, and the box offers the
  lane relay and four lanes again, which it did not with `shape`. `auto`
  there no longer takes 90 % of the last speed test; it has no limit until
  it has learned one. Where VLANs have a class (`[priority]`) an encrypted
  tunnel keeps cake, and goes without the relay, as before.
- A transfer through the lane relay goes on as soon as the path is back
  after an outage. Where the internet connection of a box was gone for
  some seconds, all four subflows of a connection between the boxes waited
  for their retransmission timers, which had doubled with every try
  meanwhile: the next one came seconds after the path was back. Now the
  box that sends makes them try again once the peer answers its probes
  (five a second while a transfer runs). In the lab (kernels 6.12 and
  6.18) a transfer stood for 0.3 s after an outage of 3 s instead of about
  2 s, and for at most 0.9 s after one of 10 s instead of up to 10 s. A
  congested path gets no more load: each subflow sends one segment, none
  sooner than its plain timer allows, and with 1 % loss or less it never
  steps in. The log says `Lane relay: the path to … is back after 3.2 s: 4
  waiting subflows went on at once` (once a minute per peer at most), and
  the line `lane relay:` of `wanderlan status` counts it (`went on at once
  after 2 outages of the path (the last 3.2 s)`; `outages`, `outage_ms`).
  Each box does this for what it sends. Where a firewall of the box drops
  the ICMP messages the box sends itself for that, all is as before, and
  the log says so once. `WANDERLAN_LANE_RELAY_RESUME=0` turns it off.
- A server that lost a client for about 10 s noticed only with the
  client's next request, up to 5 s after the path was back, that it
  answers again. The round trips the lane relay measures beside a transfer
  now still go to where the client was, for a minute.
- After a restart of one box its tunnel is back sooner where the box is
  busy. The other box sets the WireGuard of the peer anew every second for
  10 s until it shakes hands. Before it did so three times; where the peer
  needed some seconds to start, traffic stood until WireGuard's own retry
  5 s later (8.2 to 8.5 s in the test network).
- After a restart of both boxes (as an update does it) the lane relay is
  ready again within seconds, not after 50 to 60 s. TCP connections opened
  in that time were not split and stayed slow for as long as they lived.
  The box that was up first dialed its four legs while the other did not
  listen yet, and each of the four failures doubled the wait: the next try
  came 40 s later, not after the 5 s the log names. Until then it answered
  the other box "busy" as well. Now the failures of one round count as one,
  and the peer's own hello ends the wait, as does an answer to the daemon's
  probes after the path was gone (there the relay took up to a minute). And
  a box that answers "busy" no longer resets the leg right behind the
  answer, which could overtake it and cost another 5 s. A
  peer that stays away is tried with one leg at a time instead of the whole
  pool, so it costs less than before.
- A line that gets slower in a transfer gets its short ping back within
  seconds. The relay's cap (`relay-queue`, `auto` by default) kept the
  window of the faster line: on an emulated line that went from 50 to 300
  Mbit/s and back to 50, the ping beside one connection stayed at about
  138 ms and beside four at 175, as without a cap, for more than three
  minutes, where 95 to 103 and 82 to 97 were before. Now it is back after
  4 to 7 s, at 80 to 92 ms. The check of whose queue it is (a dip) now
  leaves no more on the way than the line holds without a queue at its
  rate of now, and lasts until what was written before has left; where it
  finds the queue the relay's own, the window goes down at once. What the
  line did before it got slower no longer counts, and no push comes before
  that check. That also holds where the line gets slower in the very second
  of such a check, or seconds after it got faster: both hid it, and the ping
  then came back late or, in some runs, not at all.
- Beside another upload that fills the line the relay's transfers compete
  for it as without a cap. The cap (`relay-queue`, `auto` by default) aimed
  at a short ping there that the other's queue does not allow, and gave the
  rate away for nothing: on an emulated line of 50 Mbit/s with 200 ms of
  buffer one connection got 4 and four got 9 beside an upload that ran
  before them, where 19 and 36 were without a cap, at the same ping of about
  200 ms. Now they get 17 and 31. The check of whose queue it is (a dip)
  tells it: where the ping stays far above that of the idle line although
  the relay holds back, the queue is another's, and there is no cap until a
  check finds the transfers alone again. After such an upload the ping is
  back within seconds. A busy mobile cell, a line whose ping varies and a
  stuck lane are not taken for one.
- A line that gets faster in a transfer gives its rate within about a
  second. On an emulated line that went from 50 to 300 Mbit/s one connection
  through the relay took 2 to 7 s for 90 % of it, sometimes more than 30:
  two of its four lanes got next to nothing of the window while it grew, and
  the connection waited for them. Now the window and the congestion control
  of the lanes begin a new start there.
- The first transfer on a busy mobile cell after a start of the daemon gets
  most of the line within seconds. Such a cell takes longer under any load,
  which the relay's cap did not know yet: it took that for a queue of its
  own and kept the window at about its first size until its first check, 8
  to 16 s later. Now it tries half as much more window for about a second
  there, and goes on where that brings clearly more; where it brings little
  more, or a later check finds the line clearly slower, another check
  follows at once and has to find it too. While the window stays that small
  with a ping over the aim, the test comes once more. A line whose ping does
  not vary never sees it.

## [1.3.31] - 2026-12-19

- **Update both boxes of a tunnel.** Each may come first, and a tunnel
  works while only one has this version, but one thing gets a little worse
  until the other has it too: a box with this version sends its full UDP
  frames over all lanes, and one still on 1.3.30 lost 0.3 % of them where
  very many flows started at once (209 of 62,400; at most 11 of 1,560 in
  one burst; 5 of 940,000 of steady flows). Between two boxes of 1.3.30 on
  a path that loses fragments these arrived, as they all went over lane 1.
  With this version at both ends none of 1.6 million was lost. The kernel
  of a box of 1.3.30 gives a packet up where more than 64 other fragments
  come in between its parts, as four lanes side by side bring them (below).
- This is the last version for kernels older than Linux 6.6: the next ones
  need 6.6 or later. A box that stays on an older kernel keeps this one
  (`sudo apt-mark hold wanderlan`).
- Full UDP frames arrive on every lane of a tunnel. **Affected:
  1.3.0 to 1.3.30**, encrypted tunnels over IPv4 with more than one lane
  (four are the default) whose path is too small for a full frame (any of
  1500 bytes) and carries IP fragments, with `fragments` at `auto` or
  `outside`: UDP datagrams of more than 1358 bytes, and every other IPv4
  packet of more than 1386 that is not TCP, from the side of the lane
  client (a box behind NAT, as a rule) to that of the lane server were
  lost, all of a flow, where the flow was on lane 2, 3 or 4; on lane 1 they
  arrived. Nothing counted or logged it. The other direction, TCP, frames
  that fit, plain tunnels and tunnels with one lane were fine, and so were
  paths that lose fragments, so it could come and go with the path. **Until
  a box has this version: `wanderlan settings fragments inside` at the lane
  client** (`wanderlan settings fragments default` takes it back).
  The cause: such a frame's WireGuard packet went in two fragments, and the
  lane server tells the lane of a packet by a mark in its first bytes, one
  packet at a time, before its kernel puts fragments together. It let them
  pass, and the packet put together, still marked, came to the WireGuard
  device of lane 1, which dropped it. Now:
  - A tunnel with several lanes never depends on fragments of the path.
    Frames too large for it are split between the boxes, or by the box
    towards one that cannot put them together (1.3.29 or older), whatever
    the test of the fragments found last and whatever `fragments` says.
    `outside` so has no effect on such a tunnel, and the command, the
    terminal UI and `wanderlan status` (`the tunnel has lanes: none depends
    on fragments of the path`) say so. Where fragments did arrive that is
    70 bytes more per full frame on the line (1704 for 1634, 4.3 %) and a
    second packet for WireGuard (no more CPU that could be measured at 400
    Mbit/s; about a tenth less at the limit of the CPU).
  - The lane server takes fragments too: it gives the first one the port of
    the lane's own device, where the kernel delivers what it puts together.
    So a server with this version gets the full frames of a client of 1.3.30
    or older, and those of a path that got smaller since it was measured. (A
    firewall on the lane server that lets in only the WireGuard port, not
    51825 to 51827, still drops these.)
  - The parts of a frame split between the boxes take the lane of their
    flow. In 1.3.30 they all went over lane 1, past the smaller packets of
    the same flow on its own lane.
  - The box that puts them together lets up to 4096 other fragments of its
    peer come in between the parts of a packet, instead of 64
    (`net.ipv4.ipfrag_max_dist`, widened and put back as the two limits of
    1.3.30; the unit of systemd lets it write it). Lanes run side by side,
    and with 64 the kernel dropped a few full frames: in the lab 0.02 % of
    800 Mbit/s, up to 0.8 % where 120 flows sent at the same moment. A peer
    still on 1.3.30 loses some of what it gets until it is updated (see
    above); behind one of 1.3.29 or older the devices themselves put the
    packets together, with the limit of their own kernels, and lose about
    as much. After a downgrade to 1.3.30 or older the limit stays at 4096
    until the box restarts: those versions do not know it.
- A connection that finds no warm connection of the lane relay no longer
  runs over one that became plain TCP. The relay dialed one and sent the
  device's data at once; where the last packet of the handshake and the
  first one with data were lost or overtaken on the line, the peer's
  kernel took the connection for plain TCP, with one lane (4 to 5 of 3000
  at 5 % loss each way, about half of them where packets overtake each
  other by milliseconds). On a kernel newer than those supported (7.3),
  such connections also lost some bytes without an error; on 6.12 and
  6.18 that was not seen. The relay now sends the data once the other box
  answered its hello (a round trip more for the first byte of such a
  connection), and dials anew what became plain TCP all the same.
- A change of the settings, such as another control port, no longer fails
  now and then with "put the BPF program for … frames in place: … Bad file
  descriptor" and goes back to the state before. It could happen where the
  programs do not hang on TCX links, as in a container without a BPF file
  system: the watch of the detour, which runs every 5 seconds, closed a
  program that was just being put in place.

## [1.3.30] - 2026-12-18

- Full frames through an encrypted tunnel whose path loses fragments
  arrive under load. Between two boxes of 1.3.30 a frame larger than the
  path goes into the tunnel whole: the kernel fragments its VXLAN packet
  inside WireGuard (the route to the peer's address in WireGuard has the
  MTU of the path through it), and the peer puts it together before
  VXLAN, so that the device behind it gets the frame as it left. Before,
  the box split the frame's IP packet for the device, and under overload
  with loss the device's own reassembly (30 s, 4 MB in Linux) filled
  within seconds with the halves of lost packets: nearly every split
  packet was lost until it freed up, and full UDP datagrams above the
  line got 2 of 70 Mbit/s through. On a real line with a mobile cell, 110
  Mbit/s offered, full datagrams (1472 bytes) now arrived at 85 to 88
  Mbit/s, 1400 bytes at 75 to 87, about 102 Mbit/s on the wire for both;
  what was lost was lost on the cell. The box that reassembles lets the parts of a packet wait 1 s
  instead of 30, in up to 1/32 of its memory (at most 64 MiB;
  `net.ipv4.ipfrag_time` and `ipfrag_high_thresh`, only widened, put back
  when no tunnel is encrypted any more, when the daemon stops, and by the
  cleanup after a crash; the unit of systemd lets it write them), and
  says so in the answers to its peer's probes; towards a box of 1.3.29 or
  older, or one that cannot set them, the box splits as before.
  Fragments to the box's address in WireGuard that did not come out of
  WireGuard are dropped before any reassembly (nftables, chain
  `wl-fragments`). `wanderlan status` says `frames larger than 1386 bytes
  go whole, their tunnel packets split between the boxes`
  (`split_between`); `WANDERLAN_TUNNEL_SPLIT=0` turns it off on a box.
- UDP datagrams larger than the path from a VM or container on the box
  itself (a tap or veth port of the bridge) reach peers whose path loses
  fragments: the box split them only where their checksum was complete,
  and such a VM or container sends nearly every one with the checksum
  still to be computed (as it leaves the host), so they left unsplit,
  were fragmented outside and lost. Above about 1380 bytes on a path of
  1500 through WireGuard none arrived, ping and UDP of the box or a router
  behind it did. Such a packet now goes through a veth pair of the daemon
  without checksum offload (`wlsum`, `wlsumb`) first, where the kernel
  completes its checksum, and is split as it comes back; a GSO packet of
  UDP (a burst of datagrams in one, `UDP_SEGMENT` or UDP GRO on the way)
  whose segments are larger than the limit too, which the kernel cuts into
  its datagrams there. The box tells such a packet by the kernel's own
  state of it, no longer by its checksum field, so UDP-Lite and other
  protocols with a checksum still to be computed are no longer split into
  parts WireGuard drops. IPv6 the same: such a packet gets its Packet Too
  Big as it comes back (it went on unanswered and was lost). `wanderlan
  status` counts them (`through the detour 5`, `detoured`); the pair goes
  when the daemon stops. Where it cannot be made such packets leave as
  before, and the log says why.
- Packets that need more than two parts to fit the path are split into as
  many as they need, up to the largest IPv4 packet (one put together
  before the box, a jumbo frame): they left whole and were lost where the
  path loses fragments. So is a UDP datagram that comes as one GSO packet
  of its fragments (the legacy UFO of a tap or virtio) with fragments
  larger than the limit: it goes through the detour, where the kernel cuts
  it into its fragments, and each is split as it comes back.
- The test whether fragments reach a peer is made again after 30 s where
  the peer did not answer while it ran (its daemon starting, for one):
  such a box went without the split until the next measurement of the
  path, five minutes later (or `wanderlan probe`).
- The terminal UI has one place for what a box sets for a tunnel,
  **Tunnel settings**: the relay queue (`auto`, the default, `off` or a
  value of your own in ms, with what it trades: rate against ping, for
  what this box sends), the loss budget, the lanes, the mode and the
  address. The peer details name it in a row `Settings` at the top, with
  what holds, and `s` opens it. Before, the relay queue, the loss budget
  and the lanes were behind `b` and `l` there; `b` opens the new window on
  the loss budget, `l` and `n` work as before. The relay queue in the form
  of a site is the same choice. The help of `wanderlan settings
  relay-queue` and the docs say what each value costs and gives.

## [1.3.29] - 2026-12-18

- The lane relay carries the devices' TCP connections of IPv6 too, as
  those of IPv4: one connection rides all lanes to the other box, which
  connects on to the server with the device's address. Only between two
  boxes that both take it: a box says so in its answer to the other box's
  first connection, so a box of 1.3.28 or older gets the devices' IPv6
  through VXLAN as before, both ways, and no connection is lost. IPv6
  with an extension header or a fragment, between link-local addresses
  or with a hop limit below 32 passes unsplit, as before; the connections
  between the boxes stay IPv4 between the inner addresses. A box whose
  kernel has no IPv6 (`ipv6.disable=1`) splits IPv4 only;
  `WANDERLAN_LANE_RELAY_IPV6=0` turns IPv6 off on a box (it then takes
  none from its peers either). `wanderlan status` says at the end of the
  line `lane relay:` whether both are split (`; IPv4 and IPv6`) or why
  IPv4 only (`; IPv4 only (the peer does not take IPv6: 1.3.28 or older,
  or off there)`), and counts the splits of IPv6 (`7 since the start (3
  of IPv6)`; `--json`: `ipv6`, `ipv6_why`, `ipv6_splits` in `relay`); the
  log's counts of the interception (`Lane relay: interception …`) have
  `split-v6` and `not-ready-v6`.
- One TCP connection through the lane relay on a busy mobile cell gets
  most of the rate it gets without the cap: where the line takes longer
  under any load (the cell's grants, the others' traffic: on a real cell a
  ping beside a transfer took 45 ms more than on the idle line, 122
  against 77 ms in the median), the cap took that for a queue of its own,
  cut its window by a third, the round trip stayed, and an upload got 31
  Mbit/s where it got 40 without the cap. Now, where the pings stay above
  the aim though the window went down, the relay halves the window for a
  second (a dip): where the pings take about as long then, the line takes
  that long under load, and the cap aims at that and its queue, 75 ms over
  the idle line at most; a dip a minute checks it, and it holds ten
  minutes without one, so a cell that calms down gets its short ping
  back. Where a dip takes the pings down to the idle line the queue was
  the cap's own, and dips come ever less often. On an emulated busy cell
  (40 Mbit/s up, 60 down, 42 ms and a wait of up to 70 more, 45 ms more
  under load, a wait of 150 to 500 ms now and then) the later of three
  transfers got 82 to 97 % of the rate without the cap where they got 46
  to 61 %, the first in each direction learns it within 10 to 15 s, and a
  ping beside them took 60 to 120 ms more than on the idle line (without
  the cap: 130 to 250 ms more; before: 45 to 70 ms more at half the
  rate). On a quiet line no dip comes, and rate and ping stay as they
  were.
- A download through a tunnel no longer crawls at a few hundred kbit/s
  after a connection through the same tunnel ended without the box
  seeing its end (its RST lost on a congested line, a device gone without
  a word): the pacer kept what that connection had in flight in the sum
  of its lane, every 5 s anew, until the box restarted, and gave every new
  connection on that lane the least window, 2 segments (`snd_wnd:2816` at
  the sender, its window 11 with a scale of 8). A connection that sent no
  segment for 3 s now counts nothing in flight there; its next segment
  counts it again. The same for IPv4 and IPv6; 1.3.28 and older did the
  same.
- Encrypted tunnels carry everything but TCP in 32 bytes less per packet
  than plain VXLAN between two boxes of 1.3.29, 18 more than with 1.3.28:
  the two boxes agree on a short number for each conversation (its VNI,
  MAC addresses and VLAN tag), and its packets carry that number instead
  (2 bytes after the IP header, IP protocol 254). A ping of 56 bytes takes
  172 bytes on the path (188 with 1.3.28, 204 plain), a datagram of 64
  bytes 188 (204, 220), a frame that fits 1468 instead of 1500; in the
  lab a line of 20 Mbit/s carried 8 % more datagrams of 64 bytes than
  with 1.3.28 (16 % more than plain), 5 % more of 200 bytes. A
  conversation gets its number after 3 packets within a second; its
  packets go as definitions (which decode by themselves) until the other
  box confirms exactly what it holds, and only then short. A short packet
  whose entry the receiver does not hold whole is dropped and counted,
  never rebuilt from half an entry or another conversation's; the sender
  hears of it within 50 ms and defines the entry again. After a restart
  of the receiving daemon its peers define all entries again as soon as
  they see the new run. A box uses the table only towards a peer that
  says it decodes it, so a peer of 1.3.28 or older gets its packets as
  before. `wanderlan status` shows it per tunnel (`table: 12 entries to
  the peer (0 defining), 9 from it; sent … short …`), with the short
  packets dropped, if any; `WANDERLAN_COMPRESS_TABLE=0` turns the table
  off on a box and keeps the compression without it.
- A restart of a peer's daemon costs less. A box sees it in the peer's
  first answer to a probe, not up to 10 s later with its requests, so the
  compression to it no longer goes off and on again after such a start.
  Where no handshake follows, the box sets the peer's WireGuard anew once
  more a second later (up to three times): the peer learns the box's key
  from the same probe whose answer tells of its new run, so the first
  handshake could come too early, and WireGuard tried again only 5 s
  later. In the test network a restart of a server cut its client's
  traffic for 1.4 to 6.5 s, 6.4 to 11.5 s between two boxes of 1.3.28.
- The lab scripts: `scripts/relay-cap.sh` emulates a busy cell
  (`--loaded MS`: a way takes that much longer while it carries more than
  6 Mbit/s; `--spike P`: that part of the drift's waits 150 to 500 ms
  long) and runs the devices' connections over IPv6 (`--family 6`);
  `scripts/compress-lab.sh` compares the table, the compression without
  it (`stateless`) and none.

## [1.3.28] - 2026-12-18

- One TCP connection through the lane relay gets about the rate of the
  line with the default `relay_queue`, on lines whose round trip varies
  (cable, mobile) too: the cap on the relay's connections took every
  longer round trip for a queue of its own, lowered itself, then took the
  lower rate for that of the line, and an upload fell to a third. The cap
  now goes by what a ping beside the transfer takes, measured five times a
  second, against what it takes on the idle line, and never shrinks while
  the rate is below its best. On a line of about 100 Mbit/s down and 70 up
  with 46 ms of round trip, one connection got about 92 Mbit/s down (TCP
  outside the tunnel: 92.9) and 64 up, as much as four, and a ping beside
  it took 16 to 38 ms more than on the idle line, against 90 to 130 ms
  more without the cap.
- The idle line is one on which no connection of the relay has a backlog
  and its subflows carry less than a quarter of what they carried at most
  lately: a video or a sync of some Mbit/s beside no longer keeps the cap
  from measuring it, uploads without the cap before no longer make the aim
  and the ping creep up by 30 ms, and switching `relay_queue` to `off` and
  back no longer makes it measure anew.
- A transfer gets the rate of the line within two to three seconds, the
  first after a start or a long idle too: the window grows with every ping
  while the round trip stays below the aim, as far as the rate of the
  connections says, and the median of the last three pings decides, so
  single longer pings on a line whose ping grows under any load (cable) no
  longer stop it. After a long idle or a restart it starts from three
  quarters of the window of the transfers before, kept for a week in
  `/var/lib/wanderlan/relay-caps.json`: the first download after a restart
  reaches the full rate within its first 5 seconds, where it got half of
  it. The first transfer after a start is capped from its first second on;
  it ran uncapped for two.
- A transfer whose rate stays low because one of its lanes got stuck (the
  congestion control took it for next to empty) gets out of it: the relay
  gives it three times the window for a second, and a longer queue (25 ms
  at most) for some minutes where the lane gets stuck again. Four
  connections that only keep less on the way than assumed are no longer
  taken for such a transfer and cut by a third.
- Connections whose device takes nothing no longer take a share of the
  cap from the others.
- `wanderlan status` says which round trip the cap aims at (`aimed at …`,
  `rtt_aim_us` in `--json`). `scripts/relay-cap.sh` measures rate and ping
  of the relay on an emulated line whose round trip varies.
- Each box caps what it sends: an upload needs the update at the devices'
  box, a download at the server's.
- A peer that is away for a few seconds (its daemon restarts, its line
  drops out) no longer leaves the lane relay of a box with Linux 6.12 or
  later on one lane for up to an hour (`degraded: lane 2 has no subflow,
  lane 3 has no subflow, lane 4 has no subflow`): where a connection's
  first SYNs went unanswered and the next one was, the kernel took the
  path for one that drops MPTCP and dialed every new connection as plain
  TCP (`MPTcpExtBlackhole`, `MPTcpExtMPCapableSYNTXDisabled`). While the
  relay runs, that detection is off (`net.mptcp.blackhole_timeout` at 0,
  the value before back at the stop): the relay's connections run inside
  WireGuard, where no middlebox sees their options. It is a setting of the
  box, so its other programs that dial MPTCP lose the detection too; one
  whose path really drops MPTCP then waits about 3 s for each connection,
  which goes on as plain TCP. Each box needs the update for the
  connections it dials itself.
- TCP through the lane relay carries about 1 % more over the same line:
  every packet between the two boxes carries 1372 bytes of the transfer in
  1500 on a path of 1500, where it carried 1340 in 1480. The relay's
  connections fill the path as measured (they kept 20 bytes free on every
  path of 1500 and more over IPv4, and 8 to 12 over PPPoE, DS-Lite or IPv6
  outside) and run without TCP timestamps (12 bytes in every packet),
  which WireGuard makes needless. A connection opened before the path was
  measured, after a start, no longer keeps the smaller packets for its
  whole life. Each box takes the timestamps out of the connections that
  come to it, so a peer of 1.3.27 gets part of it, both boxes on 1.3.28
  all of it. A box that answers every connection with a SYN cookie
  (`net.ipv4.tcp_syncookies` 2) keeps them;
  `WANDERLAN_LANE_RELAY_TIMESTAMPS=1` keeps them on any box.
- Encrypted tunnels carry everything but TCP in 14 bytes less per packet
  between two boxes of 1.3.28: the headers of a frame's VXLAN packet that
  the other end knows (the port, the UDP length and checksum, VXLAN's
  flags, the TPID of the VLAN tag, the EtherType) stay out of what
  WireGuard encrypts, and the other end writes them back before VXLAN sees
  the packet. VXLAN, the tunnel interfaces and the trunks see the same
  frames as before. Each packet decodes by itself, lost or reordered ones
  change nothing. As WireGuard pads to 16 bytes, a packet is 16 bytes
  shorter on the path or as long as before: on a real line small UDP
  datagrams got 8 to 20 % more through, large ones 1 to 2 %, full frames
  nothing; TCP is not compressed, and the round trip does not change. A
  box compresses only towards a peer that says it decodes, so a peer of
  1.3.27 or older gets its packets as before. `wanderlan status` shows it
  per tunnel (`compression: both ways (all but TCP)`), with the packets
  dropped that did not decode, if any. `WANDERLAN_COMPRESS=0` turns it off
  on a box (it still decodes).
- Performance in the documentation lists the bytes of every kind of packet
  through a tunnel (TCP through the relay, TCP and UDP through VXLAN,
  split frames, ACKs, what the boxes send themselves).

## [1.3.27] - 2026-12-17

- Devices that stop taking data (a paused download, a computer that is gone
  without a word) no longer stall the lane relay of a box with little
  memory: what waited for four of them was more than the kernel lets all
  the TCP of a box with 2 GB of RAM hold, and then no connection through
  the relay began or got any further (`lane relay: on, not ready`) until
  the kernel gave those devices up, after about a quarter of an hour. What
  waits for such a device now gets a share of the memory that is left; every
  other connection keeps its full buffer.
- Where the TCP memory of the box runs short all the same, the relay resets
  connections that moved nothing for 10 seconds, the one that holds the most
  first, until enough is free: a download paused just then breaks off. The
  log says so (`the TCP memory of this box is short`).
- On Linux 6.12 (Debian 13) a device that takes nothing no longer keeps the
  lane relay's splice workers busy (one core each, up to eight).
- Each box protects its own memory: for downloads the box at the devices
  needs the update, for uploads the one at the server.

## [1.3.26] - 2026-12-15

- What a server took back stays taken back when another server changed
  something and undid it at the same time: the change came back, or (where
  only signed changes count) the server stayed apart from the others.
- Nor does it come back after that server had put the change of another one
  together with its own.
- A client that was a server for a while signs with the name that its server
  gives the network at once, not only after the next change from there.
- A client that restarts no longer sends a change again that its server had
  taken and took back meanwhile (it came back, or was shown as refused): it
  is kept in `network.toml.lost-<revision>`, with a warning.
- A change made in the files of a client and reloaded while it fetches a
  newer network is sent to its server first, as any other: it was kept
  aside, though the server had never got it.

## [1.3.25] - 2026-12-15

- A confirmed change made at a client is no longer lost without a word when
  its server restarts or crashes within seconds of taking it and then
  changes the network itself: the client sees that its server's newer
  network never had the change, and sends it once more. Where it cannot
  tell, or the server loses it again, it keeps its network in
  `network.toml.lost-<revision>`, with a warning. Servers of older versions
  take the change sent again too; the client needs the update.
- The same for a site that joined at a client with clients of its own: its
  entry is kept that way if the server above loses it, where it was gone
  without a word.
- A client whose server refused its change and then made it a server could
  stay on another network than the other servers for minutes: it took its
  server's network for a change of its own, and put it together with the
  next one.

## [1.3.24] - 2026-12-15

- On kernels before 7.0 (Debian 13's 6.12 among them), the lane relay's
  splice workers take about half the CPU for what comes in over the relay
  (a download through it) at 200 Mbit/s to 1 Gbit/s: a splice from the
  relay's connection asks only for what it holds, where the kernel
  allocated and zeroed up to 1 MiB of pages for each one.

## [1.3.23] - 2026-12-15

- The pacer of a tunnel takes each TCP frame with less CPU on x86 (about
  70 ns less of some 210 for a segment of data or an ACK): it keeps what it
  works with next to its counters, not on the stack, where the kernel puts
  a barrier against Spectre behind most writes.
- The lane relay's splice workers move a split connection with fewer
  system calls: only the ways that can move, each split once per batch of
  events, and the urgent mark asked for only after urgent data came (3
  calls a small message instead of 5).
- A split connection of the lane relay holds its pipes only while bytes
  move: idle ones (SSH, IMAP IDLE) no longer take the large pipes from
  the splits that move bytes, nor use up the pipe pages of root, beyond
  which processes of root without `CAP_SYS_ADMIN` (in containers, for
  one) got pipes of 8 KiB (a few hundred idle splits were enough).
- The lane relay keeps as many warm connections to each peer as
  connections to it began within a second at most over the last 10
  minutes, 2 to 8 (4 at the start; `WANDERLAN_LANE_RELAY_POOL` still sets
  a fixed number): where devices open up to eight at once again, the
  fifth to eighth no longer wait three to six round trips for one (with a
  round trip of 20 ms: 22 ms to their first byte instead of 62 to 133),
  and a quiet peer holds two.
- A connection that waits for a warm connection of the lane relay (all
  taken, a new one on its way) goes on as soon as the new one has its
  lanes: the kernel's MPTCP events wake it, not a look every 10 ms.

## [1.3.22] - 2026-12-15

- A calibration of RPS (`rps_transport` or `rps_tunnel` `auto`, `wanderlan
  tune`) whose test frames the sending box limited, with every setting
  within 10 % of the others, keeps what the box had (`inconclusive` in
  `wanderlan tune` and the status) instead of switching RPS off. A peer of
  an older version keeps its setting for the measurement a minute longer.
- `shape = "auto"` of a plain tunnel whose speed test or calibration the
  sending box limited takes what TCP carried where that is more: a slow
  sender no longer shapes a fast way below it. Encrypted tunnels take the
  frames' rate as before.
- With lanes, the daemon no longer lists every interface of the box each
  second, nor asks each for its offloads (3 ioctls an interface each
  second): it reads them again when the kernel tells of a change of an
  interface, and at least once a minute.

## [1.3.21] - 2026-12-15

Less CPU per packet.

- Where the lane relay runs (encrypted networks), the box takes in every
  packet with less CPU (on x86 about 65 ns less of some 650 for a small
  one): the relay's routing rules by port take only what the box sends
  itself (`iif lo`), and no more make the kernel look into every packet it
  routes on the way in for its ports. Where `rp_filter` is strict on the
  lane devices, they stay as they were.
- The pacer of a tunnel takes every frame that is no TCP (UDP and QUIC,
  ARP, ND) with less CPU: it sees that by its first bytes and passes it on
  before its lookups and the clock.
- Where connection tracking is loaded (Docker, iptables), the VXLAN
  packets inside encrypted tunnels skip it on every box, unless
  `skip_conntrack` is `"off"`: clients and servers without clients made two
  entries per connection that only waited to expire. A firewall on the box
  lets them in by the WireGuard devices (`wlg*`), as [the
  installation](docs/installation.md) says, not by connection state.
- The daemon's pacer reads the counters of a tunnel with fewer system
  calls (a tunnel with four lanes 6 a tick instead of some 27) and waits
  for the programs only after it wrote: less CPU on boxes with many
  tunnels.
- The pacer of a tunnel with lanes takes a pure ACK (no data) without
  the hash of its flow and the lookup of its lane.
- A lane client marks each of its WireGuard packets with one change of the
  UDP checksum instead of two.
- The lane relay's namespace looks for the socket of a segment only where
  it is a SYN (every other segment passed all the same).
- The lane relay's guards for what the box sends let everything that is
  no TCP (WireGuard's own packets among them) pass at their first rule.
- The encrypted channel between sites (the sync, the state, the speed
  test's requests) sends each message at once (`TCP_NODELAY`): a round
  trip less at its start, and no wait for a delayed ACK after it.
- The breakout check (up to 500 tests a second) and the keepalives of
  client tunnels send their frames over a kept socket: 2 system calls a
  frame instead of 7.
- The lane relay keeps four warm connections to each peer instead of two
  (`WANDERLAN_LANE_RELAY_POOL`, 1 to 8): the third and fourth of the
  connections a device opens at once no longer wait some three round trips
  for one.

## [1.3.20] - 2026-12-14

### Two networks on one box with a local breakout each

One network of a box breaks out at most.

- The network that lost its breakouts to the other one shows them going
  through the tunnel, as they do, in `wanderlan status`, `wanderlan
  breakout` and the terminal UI, and no longer reports them to its server.
  Where both had a breakout of the same VLAN it showed the traffic, the
  breakout check and the readiness of the other network's breakout as its
  own.
- The breakout check of the network that took the breakouts over keeps its
  status (setting, counters, the connections it cut). Where both networks
  had a breakout of the same VLAN, the check of the other network deleted
  it, until the breakouts changed again.
- The UPnP gateways of two networks with a breakout of the same VLAN keep
  their ports apart while the breakouts pass from one to the other. The one
  that ended took the ports of the new one out of those the box gave out
  (another gateway at the uplink could give them to other devices), and the
  new one could take up ports the other one still had.
- The breakout check catches the answers to its tests also while another
  network of the box is added or removed, or loses its breakouts. The check
  of that network set the count of the tests that wait on the box to 0: the
  answers went on to the devices, and a test without its answer could
  refuse its connection. Where the breakouts pass to another network, its
  check starts as soon as the other one lets the NFLOG group go, not up to
  30 s later with the advice to load nfnetlink_log.

## [1.3.19] - 2026-12-14

- NAT-PMP of a breakout opens, renews and closes ports only for the device
  that sent the request (the box knows it by its MAC address).

## [1.3.18] - 2026-12-14

- A server keeps its own name of the network however many servers it has.

## [1.3.17] - 2026-12-14

- A network that shares its trunk port with an earlier network of the box
  (its segment is in that one's bridge, `br0` for the default network) runs
  the breakout check and UPnP of its breakouts there. Neither started, and
  where the lane relay served that network it found no bridge of its
  tunnels and split none of their connections.

## [1.3.16] - 2026-12-14

- Where a network with the breakout check was removed (`wanderlan networks
  remove`) while nft was slow, the table of the check (`inet
  wanderlan-fwcheck`) could stay: the check did not get to delete it in the
  time the services of a removed network have, or a write of it that was
  still under way ended after the removal had deleted it. It is deleted also
  then, and no more where the breakouts of a later network of the box took
  over meanwhile: its check had to write the table again, up to 30 s later
  and with its verdicts lost.

## [1.3.15] - 2026-12-14

### Signed networks

- A site whose changes changed more than 4096 parts of the network (some
  800 sites) since another server last gave it a network takes a newer
  network of another server that replaces them. It had forgotten what they
  changed: where the network takes only signed changes it refused that
  network for going back to older signed states, else it warned of them.

## [1.3.14] - 2026-12-12

Fixes for rollbacks and the configuration files.

- After the rollback of a first configuration, `wanderlan rollback` and the
  terminal UI said that the previous configuration was back. They say now
  that the site is not configured any more. `wanderlan apply` says that a
  change it applied is rolled back unless it is confirmed, not that the
  previous configuration is restored.
- Where the copy of a confirmed change could not be written to
  `/var/lib/wanderlan` (the disk was full, for example), the next change
  of the configuration files kept them as `*.edited`, with a warning that
  they were edited by hand.
- Where the configuration files held an edit by hand and could not be
  written (the disk was full, for example), the warning that the edit was
  kept as `*.edited`, or the error that it could not be, came again with
  every try to write them. It comes once.

## [1.3.13] - 2026-12-12

Fixes for UPnP at a breakout, for signed networks and for the log.

### UPnP and NAT-PMP at a breakout

- Where breakouts of two networks of a box share an uplink, a port there
  goes to one device only. Each network gave out its ports on its own, and
  two devices could get the same port, of which one got nothing through it.
- A gateway that cannot listen yet (its interface is not up) closes ports
  by hand at once, and lets those go whose time is up or whose device is
  gone. They stayed until it could listen, and closing one by hand ended
  in a timeout.

### Signed networks and the log

- A client whose change added more than 256 sites or tunnel limits at once
  takes its uplink's network again where the uplink refuses the change. It
  had forgotten what it added: where the network takes only signed changes
  it refused the uplink's network for the removals, else it warned of them.
- A client whose network is longer than its uplink takes says so once, and
  tries again every minute. It tried every five seconds, each time with a
  warning.
- Where both sides changed the same parts of the network, the message names
  five of them and how many more, not all of them in one line.

## [1.3.12] - 2026-12-11

Fixes for clients behind NAT.

- A client behind NAT finds its server again within half a minute or so
  where that moved its control port several times in a row and took the
  last move back (it was not confirmed, or the server went down before it
  was). Where the client had not got the configuration of the move before
  that yet, it did not ask there, and its tunnel stayed down until the
  server moved again.
- A site that cannot fetch a newer configuration tries again after two
  seconds, and less and less often only where that goes on. It waited 30:
  a client whose server moved its control port at that moment, and also two
  sites that learn each other's identity at the same time, whose tunnel
  came up that much later.

## [1.3.11] - 2026-12-11

A fix for the lanes of encrypted tunnels.

- In the first half minute after a tunnel came up or changed, connections
  to a device could go through one lane only, although the one before used
  all of them: the MAC address of the device was forgotten in between.

## [1.3.10] - 2026-12-11

Fixes for very large networks, for the command line and for UPnP at a
breakout.

### UPnP and NAT-PMP at a breakout

- Where the uplink of a breakout, or its gateway, changes, the router in
  front there is asked for the ports at once. Where the one before offered
  no UPnP, that took four to five minutes.
- Where several breakouts share an uplink, a device of one can open a port
  with UDP that a device of another has with TCP, and the other way round.

### Networks with very many sites

- Where the network takes only signed changes (stage 2), the other sites
  refused a change that removes more than 256 sites at once, and stayed
  with the network before it.
- A network of more than 1 MiB with its signatures, which no other site
  takes over, is told of: a change that makes it that long warns, and the
  log says so where it is made and at the sites that cannot fetch it. Only
  these said something, "no valid length".
- Why a network is refused for its signatures fits into a line of the log:
  it names the first five parts, not all of them.

### The command line

- The warning that tunnels form a ring comes only where they do. It also
  came where the limit of a tunnel cuts off the only way of a VLAN, which
  is what a limit is for.
- `wanderlan history | head`, and any other command whose reader goes before
  the end, ends without a panic.
- Why the daemon refuses something is said once, no longer twice.

## [1.3.9] - 2026-12-11

Fixes for what a rollback or a reset leaves, for the lanes of encrypted
tunnels and for the terminal UI.

### Rollback and reset

- After a reset of a site with the breakout check, or a first configuration
  with it that was rolled back, the check wrote its nftables table again
  within 30 seconds. It ends with the configuration now.
- The spreading of the receive work over the cores (RPS) that a first
  configuration set on the network cards stayed when it was rolled back,
  and so did its check of the switch at the trunks. Both end with it now.
- The log no longer speaks of the previous configuration and the confirmed
  files where a first configuration is rolled back, but says that the site
  is unconfigured again.
- The log names files kept as `*.rejected` after a rollback only where
  there are some.
- Where `local.toml` of a first configuration could not be copied to
  `/var/lib/wanderlan` when it was confirmed (the disk was full, for
  example), the rollback of a later edit of the files left it empty, and
  the site came up unconfigured after the next restart. It is restored now.

### Sync and changes

- Where the files cannot be written while a site takes over a newer
  revision number, or claims its identity in the network, they stay as they
  are. What was written of it passed for an edit by hand, with a warning at
  each further try, and took the place of a real edit kept as `*.edited`.

### Encrypted tunnels

- A site that moves its control port three times within a minute keeps the
  lanes of its tunnels. The changes of port that come with the moves were
  taken for a path that changes the packets, and the lanes switched off
  for half an hour.

### The terminal UI

- A site added there whose server is removed at another site before the
  draft is applied becomes a client of the site the terminal UI runs on,
  and a message says so. It kept the server that was gone, and nothing of
  the draft could be applied until another one was picked.
- The edits of a site that has not joined yet stay in the draft where that
  site is renamed elsewhere meanwhile: the terminal UI took it for a
  removed one.

## [1.3.8] - 2026-12-11

A signature over a part of the network counts only in the network it was
made for.

- Where the key of a site has rights in two networks (its files replaced by
  hand, a copy of the box), what it signed in one could be replayed in the
  other, where it fits there. Every site now signs with a name of the
  network too, which each server gives it by itself and which goes around
  with the network. There is nothing to do or to set.
- Sites of versions before sign without the name, and the versions work
  together in one network, whichever is updated first. Until 1 July 2027 a
  signature without the name counts as before; from then on a change counts
  only with it. What is signed already stays so, and after its update a site
  signs with the name what it signed before, by itself. A client that still
  runs an older version after that day stays in the network, but its own
  changes are refused until it is updated; what a server with an older
  version and its clients change counts without the name.
- A backup holds the names of the network; going back to a version before
  keeps them.

## [1.3.7] - 2026-12-11

Fixes for clients behind NAT.

### Clients behind NAT

- A client behind NAT finds its server again where that took back a change
  of its control port (the change was not confirmed, or the server went
  down before it was). The client had heard of the new port at once, and
  asked there only: its tunnel stayed down until the server moved there
  again or the client was started anew. While its server does not answer,
  a client now also asks at the port of its own configuration.
- A client that was off, or without internet, while its server moved its
  control port finds it as well where the tunnels of the server need the
  old port, so that nothing answers there any more, and where the server
  was updated or started again meanwhile.
- The encrypted tunnel of a client is up again a few seconds after its
  server moved its control port or took that back, also where devices talk
  through it all the while: what the server sent from its old port in the
  last moment drew the client back there, for up to three minutes.

## [1.3.6] - 2026-12-11

Hardenings from a security audit, and fixes.

### UPnP and NAT-PMP at a breakout

- NAT-PMP is off where UPnP is switched on from now on, in the terminal UI
  or with `wanderlan breakout … --upnp on`: both write `natpmp = false`,
  unless NAT-PMP is asked for (field "NAT-PMP", `--natpmp on`). It takes
  the sender of a request on trust, so a device of the VLAN can open a
  port to another one. Breakouts that have UPnP keep what they have: a
  `network.toml` without `natpmp` still means on, at every version;
  `wanderlan breakout <site> <vlan> on --natpmp off` switches it off. A
  site of a 1.1 from before 30 November 2026 does not read a network with
  `natpmp = false`; no site of 1.2 or later exchanges the network with it
  anyway, and the status names it: update it first.
- A device sees only the ports it opened itself. Every device of the VLAN
  could list those of all others, with their addresses and what they
  called them. One that wants a port another device has still learns that
  it is taken, and takes the next one.
- No port is opened to an address that is the box's own or that no device
  can have (loopback, link-local, multicast), which a forged NAT-PMP
  request could ask for.
- Where two breakouts with UPnP come to share an uplink (`auto` follows
  the default route, or somebody changes it) and a device of each had
  opened the same port, one of them keeps it: the one whose uplink stays.
  The other loses it, the log says so, and its device can open another.
  Neither got its connections, and none could renew the port.
- A router in front that stops answering holds the UPnP gateway of a
  breakout for a few seconds only, not for as long for each port. A port
  that closes meanwhile is closed there once it answers again, and not at
  another router in front that was found since. One search for the router
  in front looks at four of the addresses it names at most.

### Encrypted tunnels

- A site whose encrypted tunnels have lanes can move its control port up
  by up to four (51818 to 51821). Its WireGuard device asked for a port
  that one of its lanes still had: the change was rolled back every time.
  Up by one, the site lost its lanes. Where a tunnel of the site had the
  new control port, the site also answers there at once after the move,
  and no longer only after up to ten seconds.

### Sync and changes

- A site that crashed while it wrote a change made there (or took an edit
  of its files) could take it for one of another site at the next start:
  parts of it had no valid signature, a client did not send it to its
  server, and a newer network replaced it without a word.
- A change made at a server no longer vanishes without a word where a
  newer network only says that it was made from it: as long as no other
  site has the change, both are put together, or the change is kept in
  `network.toml.lost-<revision>`, with a warning.
- Where the files of a change cannot be written when it is confirmed (the
  disk is full, for example), an edit by hand of `network.toml` or
  `local.toml` stays there for the next try, and is kept as `*.rejected`
  when the change is rolled back: it was lost, while the log said that it
  is kept. And the invitation of a site that joins can be used again after
  that, as the log said: it was used up.

### Secrets

- `wanderlan support` takes out of its archive what looks like a key, an
  invitation code or a passphrase, and names the parts it was in.
- The keys of a tunnel are wiped from memory in full when it goes.

### The terminal UI

- The window of a neighbour that does not answer names the key of the log
  (`7`): it named `5`, which is the NAT view.

### Several networks on a box

- A stop or a restart of the daemon during `wanderlan networks remove`
  begins at once. It waited for that network, for minutes where its site
  was busy, until systemd killed the daemon: the ports that devices had
  opened (UPnP) stayed open at the router in front.

### Kernels

- A kernel that refuses a program of wanderlan only for the learning of
  the devices (their IP addresses and names in the MAC table) gets it
  without that at once. A change at a trunk port with VLAN mappings was
  rolled back for it. No kernel is known that does this.

### The first configuration

- A first configuration that could not be applied (the setup, a join,
  `wanderlan apply`), as where the kernel or nftables refused a part of it,
  stayed half built: the bridge, the trunk port in it and the tunnels were
  up, while the answer said that the previous state was restored and the
  status that the site is not configured. What it built is removed now, and
  what other networks of the box have stays. The answer says so, and where
  that failed (or the restoring of the state before a later change) it says
  why.

## [1.3.5] - 2026-12-11

Security fixes: for breakouts with `upnp = true` behind a router of their
own (a private IPv4 address on the uplink), and for servers, whose clients
could crash the daemon (networks with very many sites).

### UPnP behind a router of its own

- Any host in the network of the uplink could pass for the router in front
  of the box, and so have the daemon, which runs as root, send what it
  chose to any address and port the box reaches, also to services that
  listen on 127.0.0.1 only. The daemon now takes the gateway of the uplink
  for that router and no other host. It connects to the address of the
  gateway only, out of the uplink, and refuses a UPnP answer that holds
  what has no place in a request. Where the uplink gets another gateway,
  the router there is searched for anew.
- A router in front that answers UPnP from another address than the one
  that is the gateway (some pairs of routers with a shared address) is no
  longer asked for ports: `wanderlan breakout` then says that it offers no
  UPnP, and the ports are open only up to it.

### The breakout and the port forwards

- An uplink with a `"` in its name, or a `*` at the end of it, is not put
  into the nftables rules any more: its breakouts and port forwards are
  off, and the status says why. With such an interface on a box, all its
  breakouts and port forwards could be without rules, or a rule of one
  without its drop. A name that is only in the configuration did nothing,
  wherever it came from: an uplink gets its rules once the box has it.

### What other sites write to the terminal

- A site of the network could write escape sequences into the terminal of
  another one (move the cursor, change what is shown): `wanderlan status`,
  `breakout` and `log` printed some texts as the other site sent them (why
  a change is refused, the breakout check in the report of a client, the
  name of an uplink). Everything the commands print is clean of control
  characters now, and so is every answer of the daemon (`--json` too) and
  every event in its log, wherever a text comes from. The terminal UI was
  not affected.
- A server keeps at most the last 8 refused connections that a client
  reports of its breakout check.
- A change of a client refused for a control character in it (in the name
  of a site) no longer leaves the client unable to read the network from
  its server.

### Encrypted tunnels

- A site with encrypted tunnels can move its control port to three
  below the old one (51821 to 51818). Its tunnels need the old port
  then, which the daemon kept open: the change was rolled back every
  time. Four to six below, a lane of the tunnels stayed out.

### Networks with very many sites

- A client could crash the daemon of its server, or keep it busy for
  minutes, with a network that has very many sites in one chain. However
  the sites hang off each other, the checks of a network now need no more
  stack, and the largest one that is taken over is checked in a fraction
  of a second.
- A network that comes from another site may have at most 1000 sites, and
  at most 10,000 VLAN mappings, tunnel limits, encrypted tunnels and port
  forwards together. A larger one is refused before anything is done with
  it, and the log says so; a join or a change that would make the network
  larger is refused too. A site whose own network is larger already starts
  and goes on with it.

### Sync and changes

- A site that crashed (or lost its power) while it wrote a change of
  another site to its files no longer takes it for one of its own at the
  next start. It signed the parts of it that it may sign, the others were
  left without a valid signature, and `wanderlan history` named the files
  as where it came from. The start writes the rest now, with the
  signatures that came with it. An edit of the files by hand still counts,
  also one made while the daemon does not run.

### The terminal UI

- Edits of a site that another site or session removes meanwhile no longer
  go without a word: the message names the site. A mapping or a tunnel
  limit of it no longer stays in the draft, where it kept everything else
  from being applied. Those of a site whose box was reset and joined
  again go on with it.

### The log

- Every line of the log that tells of a change to the box, such as an
  interface, a route or a program, has a mark now: `journalctl -u wanderland
  F_CHANGE=true` lists what wanderlan changed and nothing else. The text of
  the lines is the same.

## [1.3.4] - 2026-12-11

A security fix for breakouts with `upnp = true`.

- A web page opened on a device of the VLAN could open ports of the uplink
  to that device, through the UPnP gateway of the breakout. The gateway now
  refuses a control request without a `SOAPAction` header, one with an
  `Origin`, and one whose `Host` is not its own address (192.0.0.8): what
  a browser sends for a page has at least one of these, what a UPnP client
  sends has none. `wanderlan upnp` lists the ports that are open now,
  `wanderlan upnp close` closes one.

## [1.3.3] - 2026-12-11

Fixes of what a review of the whole program found. Nothing changes in the
configuration or between the sites.

### The breakout check

- An outage of the tunnel or of the server no longer cuts connections of a
  breakout: no answer to a test counts as refused only where the server
  answers the control probes in that moment (with `check_silent = "block"`,
  the default). Else the connection passes untested, and the status says
  "the server does not answer".
- What keeps sending to a refused destination is tested again once in
  `check_remember`, and gets out where the firewall lets it out now. It
  renewed its own block with every packet, and stayed blocked for good.
- A UDP stream that sent more than about 200 packets a second and got no
  answer kept the check from reading the answers to its tests, and took
  memory with every packet.
- The check's nftables table is written again within half a minute where
  another program took it away (`nft flush ruleset`), and so is what
  failed at the start (a kernel module that came later).
- Where several networks run on a box, only the one whose breakout runs
  there has the check.

### Sync and changes

- A change made while other sites were out of reach is no longer lost when
  the daemon restarts: a server merges it, a client sends it before it
  fetches. A change the server of a client does not take within 15 s is
  kept in `network.toml.lost-<revision>` where the newer network lacks it.
  Edits by hand count too.
- Where two servers change the same part at the same time, the log names
  what was replaced, and a change lost as a whole is kept in
  `network.toml.lost-<revision>`. A site removed on one server while
  another changed it no longer makes the servers refuse each other's
  network: the newer signature decides.
- The configuration files edited again while `wanderlan apply` waits for
  its confirmation no longer lose that edit: it goes onto the change after
  a reload, else it is kept as `*.edited`.
- A client that sends a network with thousands of sites in one chain no
  longer holds its server up.
- `wanderlan check` (WARNING) and the status line of the terminal UI ("1
  not applied") say where a neighbour's configuration cannot be applied
  here.

### Encrypted tunnels

- An encrypted tunnel whose server's packets come from another address or
  port than the configured one (a NAT in front of it) no longer has its
  endpoint set back by every reconcile. Under traffic that never settled,
  and no change could be applied. The endpoint stays while the WireGuard
  session lives, and goes back to the configured one after three minutes
  without a handshake.
- A change that puts the control port of a site with encrypted tunnels on
  one of the two ports after its tunnel port is refused: WireGuard and the
  VXLAN inside it use these. A network that has it already loads with a
  warning.

### Lanes, the lane relay and the pacer

- A box with `shape` no longer sends split TCP past its shaper where
  `lanes` is set by hand: a tunnel is split only where both ends run the
  lane relay on it, and `wanderlan status` says why not. Setting `shape`
  resets the split connections of the box's tunnels.
- A split connection is no longer reset because a device or a server read
  nothing for 15 minutes (a paused download) or missed a single keepalive
  after half an hour idle (a sleeping laptop).
- After a restart of one box, a device that connects again from the same
  port waits seconds instead of up to a minute.
- A change of the bridge's MTU no longer leaves split connections hanging.
- With more than 64 VLANs, one the lane relay had no veth left for gets one
  as soon as another goes, not only after a restart of the daemon.
- MPTCP limits set by hand while the daemon runs are kept when it stops.
- A lane that carried nothing for 10 s counted as unknown and far, so new
  flows joined the busy lane while the others were idle. It keeps the
  round trip and the edge measured on it.
- A tunnel with little traffic, or one that never loses a packet, made
  wanderland take up to 20 MB more memory every day: the pacer keeps the
  ticks of a probe for a minute, and an old peak no longer counts as the
  edge of the line.
- A speed test or calibration whose other end went away during the upload
  blocked every other one for about 15 minutes; the upload gives up 10 s
  after its time.

### UPnP and NAT-PMP at a breakout

- After a restart of the router in front, the ports of the devices are
  opened there again within a few minutes, not after up to half an hour.
- A gateway that did not stop in time no longer blocks its ports for the
  other breakouts on that uplink until the daemon restarts.

### The terminal UI

- Switching the encryption of a tunnel between two servers (`w`, `W` or its
  form) is a change of the draft again: `a` said that the draft had no
  changes. And the draft keeps it when a change from another site arrives
  meanwhile; it was lost, so a tunnel could come up in the clear.
- The reason why a form was refused shows in full, also on an 80×24
  terminal.
- The details of a peer scroll with PgUp and PgDn where the terminal is too
  small, and why a tunnel is down or a change was refused comes first.
  (PgUp and PgDn no longer page its VLAN list; Up, Down, Home, End and the
  mouse wheel do.)
- The last lines of long texts in the overview and in the help, speed test,
  site and firewall windows are no longer cut off.

## [1.3.0] - 2026-12-10

One TCP connection through an encrypted tunnel uses all four WireGuard
lanes: the lane relay splits it at the box and carries it to the box at
the other end as one MPTCP connection, with a subflow per lane. A tunnel
gets four lanes by default where both ends run 1.3. A box with 1.2.127
still keeps its tunnel and the sync with a box with 1.3 (on one lane,
nothing split), but update every site of a network together to get the
lanes and the relay. A restart or an update of wanderland resets the TCP
connections the relay split.

### A tunnel can be given WireGuard lanes

- `[tunnels."<identity>"] lanes = 1` to `4` in `local.toml`, `wanderlan
  settings lanes <site> <n>|default`, or "Lanes" in the form of the site
  and under `b` in the peer details of the terminal UI: the WireGuard
  lanes of the tunnel to that site, extra WireGuard devices (`wlgx1` to
  `wlgx3`, local UDP ports 51825 to 51827), each its own UDP flow on the
  path, for paths whose routers spread flows over links of their own.
  Without the key a tunnel follows its other end, and set at neither end
  it has four where both boxes run the lane relay (below), else one; `1`
  is never more than one. The two ends offer their counts in the probes
  and the tunnel gets as many as both can.
- On the wire every lane goes to the one WireGuard port of the lane
  server, from a source port of its own (at random, kept for 24 h in
  `lanes.json`), marked in a reserved byte of the WireGuard header; the
  server's uplinks hand it to its lane's device. No port forward and no
  rule at the router for the lanes; a firewall on the box lets in the
  lane devices as it does `wlgx` (`wlg*`).
- New flows inside the tunnel are pinned to a lane that is up, the one
  with the most room near the least round trip (what its pacer law says
  it carries, less what it sent; a quarter of that on a path more than
  2 ms longer than the best lane's), so small flows go to a short path;
  a flow never changes its lane. A kernel that refuses the lanes'
  programs (before 5.7) runs the tunnel on one lane until the daemon
  starts again; a box with `rx-gro-list` on an interface runs one lane
  while it is on; a box where no uplink takes them offers one lane for
  30 minutes, then tries again. The offer holds meanwhile: it went back
  to all lanes with the next reconcile, which refused them again, so the
  lanes came and went every reconcile and the relay's connections were
  reset each time.
- What a lane decrypts goes to the tunnels inside where it comes in, as
  what `wlgx` decrypts does: the guard of the inner port lets in the lane
  devices too, each by its name, and they carry the inner address of
  `wlgx`, so loose reverse path filtering lets it in. Only under strict
  reverse path filtering (`rp_filter` 1) it goes through `wlgx` (a
  redirect, which lets segments of a connection overtake each other more
  often: on a real line 20 to 110 late ones in 8 s). A strict reverse
  path check of the firewall itself (nftables `fib saddr . iif oif`,
  iptables `-m rpfilter`) must exempt `wlg*` or be loose.
- The lane server skips connection tracking for its WireGuard port also
  where `skip_conntrack = "clients"` would not (a server whose peers are
  servers), and for its lanes' ports where it is the lane server of every
  tunnel with lanes: for a tracked packet the kernel's NAT drops the
  socket the lane server's program chose, and the lane's handshakes went
  to lane 0. A firewall on such a box lets the WireGuard port in by the
  port, as at a server with clients. With `skip_conntrack = "off"` it
  offers one lane, and says why.
- The pacer runs a law per lane beside the tunnel's: each lane's path
  gets its own window, edge and knee, the tunnel's law keeps the links
  the lanes share; a connection takes the smaller room and the slower
  pacing of the two. A connection counts on the lane its flow's pin
  names at each frame: one the steering pins anew (its pin dropped by
  the LRU after idling, or a new flow hash of a socket of the box's own
  after a retransmission timeout) takes what it has in flight to its new
  lane with its next frame, instead of staying in the old lane's sums
  and under its window. Losses on one lane are its path's, losses on all
  busy lanes the shared link's; one law probes at a time. The status
  shows a line per lane.
- A lane of the lane client that gets no handshake within 60 s while
  another lane of its tunnel does fails alone: it takes another port on
  the wire and waits there, out of the steering (2 minutes, then 4, 8, 16
  and every 30, a new port each time; what the lane server still sends
  to the old port reaches the lane for a minute), and the other lanes
  carry on. Only where no lane shakes hands are the tunnel's lanes off
  for 30 minutes. A lane whose peer the lane server shook hands with
  before the client gave it its endpoint counts that handshake (the
  change keeps the session), as does one during the rest of the
  reconcile that put the peer there.
- `wanderlan status` (and `--json`: `lanes` in `wireguard`) and the
  peer details show the offer, what the peer offers, the
  agreement, why there are fewer lanes than set, and each lane.
- A box that set `lanes` must take it back before a downgrade: older
  versions refuse a `local.toml` with it.

### One TCP connection of a device uses all lanes of an encrypted tunnel: the lane relay

- A flow inside a tunnel stays on its lane, so one TCP connection got
  the room of one lane. The lane relay, on by default, splits a device's
  TCP connection through an encrypted tunnel at the two boxes: the box on
  the device's side answers the device's SYN itself, carries the
  connection as one MPTCP connection (a *leg*, one subflow per lane) to
  the box at the other end, and that box opens the connection on to the
  server with the device's address and port. The payload stays in the
  kernel (`splice(2)` through a pipe of 1 MiB); the daemon reads and
  writes only a header of 96 bytes and a reply of 8. On a real line (one
  box on 1 Gbit/s, the other with about 100 Mbit/s up and 500-600 down,
  30 ms) one CUBIC connection of iperf3 carried 241-250 Mbit/s up
  through the relay where it got 72-141 unsplit over four lanes (ten
  connections outside the tunnel: 317-374), and 86-89 down where it got
  about 50; a ping beside it had 57-73 ms in the median and 80-116 at
  the 90th percentile (33 idle), with the legs uncapped (the cap below
  keeps the round trip shorter by default). See [How it
  works](docs/how-it-works.md#the-lane-relay).
- **A device sees its connection open before the server answered.** A
  closed port, or a host that does not answer, looks open at first and
  then the connection is reset: a closed port as soon as the other box's
  answer is back, a host that does not answer after about 10 s (the
  other box tries that long). ICMP of the server's side does not come
  back. A peer that refuses three splits in a row gets none for 30 s.
- What is split: a new IPv4 TCP connection (a SYN without data, IP
  options or a fragment, a TTL of 32 or more, without the TCP options
  MD5, TCP-AO, MPTCP or a Fast Open cookie) that came in at a trunk port
  and goes to a MAC behind an encrypted tunnel with lanes, while the peer
  is ready (it answered with OK, a warm leg is there). IPv6, UDP, the
  box's own TCP, what goes from tunnel to tunnel and every connection of a
  tunnel with one lane pass as before.
- `WANDERLAN_LANE_RELAY=0` in the daemon's environment (`systemctl edit
  wanderland`, `Environment=WANDERLAN_LANE_RELAY=0`) turns it off;
  nothing of it is made then. `WANDERLAN_LANE_RELAY_PORTS`, `_CC`,
  `_SNDBUF`, `_RCVBUF`, `_NODELAY`, `_PIPE`, `_POOL` and `_QUEUE_MS`
  change it for a diagnosis (`man wanderlan`, ENVIRONMENT).
- **Four lanes by default where both ends run the relay.** The lane
  offer in the probes carries a relay bit: a tunnel set at neither end
  gets as many lanes as both can (four) where both boxes run the relay
  on it, else one, as before. A box that shapes its tunnels (`shape`)
  sends no relay bit (the relay's connections would pass by cake). Only
  one network of a box relays: the first by name of those with encrypted
  tunnels.
- **A restart or an update of the daemon resets every split
  connection** on both boxes, an SSH session through the tunnel
  included. Every push to `main` is published to the APT repository, so
  unattended upgrades do it too.
- It runs only on x86_64 and aarch64 with Linux 6.12 or later,
  `net.mptcp.enabled = 1` and the kernel's MPTCP path manager (not
  `mptcpd`'s), without MPTCP endpoints of the box's own that announce
  (`signal`, `fullmesh`); IPv4 TCP only. Where it does not run (another
  architecture, a vendor kernel without MPTCP, an older kernel, a
  container without `CAP_SYS_ADMIN`), the log says why once at info
  (`Lane relay: off on this box: …`), the status says it at every
  encrypted tunnel, and the tunnels set at neither end keep one lane.
- **On arm64 too** (since 1.3.1): a Raspberry Pi with the 64-bit
  Raspberry Pi OS (its kernels 6.12 and 6.18, also the Pi 5's with 16 KiB
  pages) runs the relay as an x86_64 box does, and its tunnels set at
  neither end get four lanes where the other end runs it too. Those
  kernels lack `CONFIG_INET_DIAG_DESTROY`: after a restart of the daemon
  a lane takes up to a minute for its subflows (`wanderlan kernel` says
  so).
- The unit grants `CAP_SYS_ADMIN` for the first moment of the start: the
  daemon makes the relay's network namespace with it in a thread of its
  own and then drops it for good, before it reads a file (a daemon that
  cannot drop it does not run; `NoNewPrivileges` keeps the programs it
  starts from getting it back). The unit also allows the namespaces
  `net` and `mnt` and the system call `mount`, raises `LimitNOFILE` to
  8192:524288 (6 descriptors per split), loads `nft_reject_ipv4`,
  `inet_diag`, `tcp_diag` and `mptcp_diag`, and may write
  `/proc/sys/net/mptcp/add_addr_timeout`. See [Design
  decisions](docs/design-decisions.md#cap-sys-admin).
- **It changes MPTCP for the whole box** while a network has tunnels with
  lanes: three signal endpoints of the path manager (the box's inner
  address at TCP 51825 to 51827), which the kernel announces on every
  MPTCP connection of the box, those of other programs too; the limits
  raised to 6 subflows and 3 accepted announcements (never lowered); and
  `net.mptcp.add_addr_timeout` at 1 s instead of 120 (a kernel drops an
  announcement that comes while it handles another,
  `MPTcpExtAddAddrDrop`, and that lane's subflow came two minutes late).
  Besides: rules by TCP port (priorities 1090 to 1097, `proto 88`) into
  a routing table per lane (`0x57470000` + the lane), chains in `ip
  wanderlan`, veths `wlr<k>` and a namespace, pins below
  `/sys/fs/bpf/wanderlan/relay`, and `relay.json` and
  `relay-destinations.json` in `/var/lib/wanderlan` (kept over a reset).
  All of it goes once no network has tunnels with lanes, at the stop, and
  with `wanderland --cleanup`.
- The legs go between the inner addresses inside WireGuard only: TCP
  51824 over `wlgx`, a subflow per lane at 51825 to 51827 over `wlgx1` to
  `wlgx3`, with BBR where the kernel has it, a send buffer of 4 MiB and a
  receive buffer of 32 MiB (up to Linux 7.4 an MPTCP sender can send
  past its peer's window, `MPTcpExtNoDSSInWindow`, and the connection
  crawls), two warm legs per peer. Every lane table ends in
  `unreachable 240.0.0.0/5` and the relay's chains drop what of these
  ports would leave by another device.
- **The legs keep about 10 ms of queue at the narrowest point of the
  path by default** (since 1.3.2; 1.3.0 and 1.3.1 sent uncapped by
  default). Uncapped, the legs send from their whole send buffer, and a
  ping beside one split waits for the queue their congestion control
  keeps there. The cap (`WANDERLAN_LANE_RELAY_QUEUE_MS`, default 10 ms;
  `0` no cap) limits the send buffers of a peer's busy legs once a
  second to 3/2 of the rate they delivered times the round trip floor of
  the lanes plus that queue. A second under the cap only ever raises
  that rate (taken from such seconds, the cap lowered itself on a real
  line from 250 Mbit/s to 10), a probe of half again the cap for a second
  raises the cap where it holds the rate (a path whose packets wait a
  varying time needs more than its lowest round trip), and where it still
  does at its highest the legs send uncapped for five minutes. In an
  emulation (100 Mbit/s, 28 ms, four lanes) a ping beside one connection
  through the relay took 7 ms more instead of 38, at 82.9 Mbit/s instead
  of 87.8. On a real line (a client of 1 Gbit/s, about 30 ms idle) the
  cap at 10 ms gave 223 to 263 Mbit/s with the ping at 42 to 49 ms,
  against 331 to 392 Mbit/s at 56 to 63 ms uncapped: a third of the rate
  for 15 ms of round trip. The default keeps the round trip (latency
  first); a box that wants the rate of 1.3.1 back sets `relay_queue =
  "off"` for its tunnels (below) or `WANDERLAN_LANE_RELAY_QUEUE_MS=0` for
  all of them. A box near its
  limit of descriptors lets new connections pass unsplit, takes those
  already in the queue once descriptors are free (it tries every 100 ms),
  and logs a failed accept once a minute at most.
- **Throughput or latency first, per tunnel** (since 1.3.2):
  `[tunnels."<identity>"] relay_queue` in `local.toml`, `wanderlan
  settings relay-queue <site> <ms>|off|auto`, `l` in the peer details of
  the terminal UI (auto, off, 10 ms in turn), or "Relay queue" in the
  form of the site and under `b`: `"off"` the legs to that site send
  uncapped (the most rate), `"10ms"` (1 to 1000 ms) they keep about that
  much queue (a short round trip beside a transfer, at a cost in rate),
  `"auto"` (the default, never written) the box's
  `WANDERLAN_LANE_RELAY_QUEUE_MS`, else 10 ms: capped by default. It
  caps what the box sends, so set it at both ends for both ways; a change
  holds at once, for the splits that run too. `wanderlan status` says at
  `lane relay:` which holds and where it comes from (`latency first (10
  ms of queue, the default)`, `throughput first (legs not capped, set
  here)`, `… set by WANDERLAN_LANE_RELAY_QUEUE_MS` for the variable;
  `--json`: `queue_ms`, `queue_set` and `queue_env` in `relay`). Older
  versions refuse a `local.toml` with `relay_queue`: set it back to
  `auto` before a downgrade.
- **Upgrade: a firewall on the box** that lets in `wlgx` by its name must
  let in `wlg*` too (the tunnels set at neither end now get lanes 1 to 3
  where both boxes run the relay), and one that filters by port inside
  the tunnel must let in TCP 51824 to 51827 at the inner address: without
  51824 nothing is split, without the others the legs run on fewer lanes.
- `wanderlan status` has a line `lane relay:` at every encrypted tunnel
  (`on, ready; 1 split now, 7 since the start (1 failed); 64.0 MB to the
  peer, 1.2 MB from it; 2 warm legs`, with the legs' cap where one holds,
  or `off (…)` with why) and a line
  per lane with the subflows of the legs; the line `lanes:` says `lane
  relay at both ends`, and why a tunnel has fewer than four lanes.
  `--json`: `relay` (`RelayStatus`, with `cap_bytes`, `rate_bps` and
  `rtt_floor_us` where the cap holds) at each peer, `relay`, `peer_relay`,
  `relay_why` and `fewer` in `lanes`. The peer details of the terminal UI
  have a row `Lane relay` below `Lanes`, and the lanes of a tunnel set at
  neither end read `default` there, no longer "follow the other end".
- `wanderlan kernel` has a line `Lane relay`: x86_64 or aarch64, Linux 6.12 or
  later, MPTCP on with the kernel's path manager, network namespaces,
  veth and nf_tables, and what the relay does without `inet_diag`,
  `tcp_diag`, `mptcp_diag` (or `CONFIG_INET_DIAG_DESTROY`) and
  `nft_reject_ipv4`. The support bundle holds `ip rule` (both families),
  the MPTCP endpoints and limits, the relay's sockets (`ss -Mtni`) and
  the kernel's MPTCP counters (`nstat`); [Troubleshooting](docs/troubleshooting.md#the-lane-relay)
  says how to read them.

### The pacer's law keeps a device's CUBIC below its losses, and a handful of segments moves nothing

- The law starts from the last edge of the tunnel only where a law
  measured it less than an hour ago (kept in `pacer.json` in the state
  directory over a restart, with the time it was measured: each save had
  stamped it anew, and no edge aged out; one of 4 segments or less, or
  measured while the tunnel delivered less than a segment per 100 ms, is
  none).
- Where devices with CUBIC send, a second of the cruise in which
  connections near their share of the window lose more than the budget
  brings the window to just below where they lost (at most to 0.7 × it
  per second, never below the last second's rate × the round trip) until
  the next probe: a device's CUBIC that overflowed a smaller queue below
  the window lost 2.4 % of a download on a WAN tunnel. And where the
  window holds them for 10 s without a loss over the budget, the next
  probe comes then, not at the doubled interval up to a minute away: a
  start from an edge below the line held a download there for 12.7 s.
- A handful of segments moves nothing: a loss counts as more than the
  budget only where the segments it is a share of hold three of the
  budget at least (those of the last second: 300 at 1 %), and the loss of
  a single 100 ms is three segments at least; an edge, a lower bound, the
  end of a start and a return from stepping aside need more than
  4 segments in flight. A near-idle tunnel (keepalives, a connection that
  retries into a dead host) got the edge 0.98 × 4 segments from one
  segment sent again, kept it as its seed, and a tunnel in a LAN that had
  stepped aside acted again at that window and capped the next transfer.
- A subflow of MPTCP keeps the window its receiver sent: that window is
  the MPTCP connection's, shared by all its subflows (RFC 8684), and the
  share of one connection as the window of each subflow held a whole
  MPTCP connection to about that share (a TCP connection relayed into 4
  subflows got 21–34 Mbit/s where TCP alone got 115–150). The programs
  tell one by an option of MPTCP in both halves of its handshake; it
  still counts in the tunnel's in flight and its segments leave paced.
- An experiment, off unless set: with
  `WANDERLAN_ACK_HOLD=<target ms>,<window ms>` in the environment of the
  daemon (kernel 6.5 on), the ACKs of a TCP connection out of a tunnel
  are held through the daemon's ifb `wlhold` with fq to the time the data
  they ack passed the box plus the target, for the first `window` ms of
  the connection, so that a sender's slow start sees an even round trip
  (see How it works). Data of the other side, a retransmission and a
  segment late at the box end it; data never waits behind a held ACK,
  nor does anything after data of the other side (its FIN too).
  `wanderland --cleanup` removes an ifb named `wlhold`, so none stays
  after a crash. Unset, the programs stay as they were, byte for byte.

### The pacer's programs scale with the cores and never read a control half written

- Every core that sent or received through a tunnel added to the same
  counters (about ten atomic adds per frame on the same cache lines): on
  8 cores at once a frame cost 5–8 times what it cost on one. The
  counters are now one copy per core (the daemon adds them up), and the
  cores share only the data in flight (one add per frame with new data
  and per ACK of it) and the retransmissions since the generation: from
  1 to 8 cores 1.0–1.1 times the cost of one, at 30–40 ns more for a
  frame on one core (two lookups more).
- The control of every tunnel was one entry of one map, and a program
  could read the control of one tunnel while the daemon wrote that of
  another into the same memory (the kernel reuses the element of an
  update). Each tunnel's control is now a map of its own, and the daemon
  waits after its writes of a tick until no program reads what it
  replaced (`membarrier`; the service allows that system call).

### The pacer runs a tunnel at its knee: the full rate, no standing queue

- On lines with a deep FIFO (a cable modem's upload) the law cruised just
  below the loss edge, the BDP plus the whole FIFO: on a real line of
  100 Mbit/s and 18 ms, 50–69 ms of round trip under load, and the knee
  test never held (it needed three passes 3 s apart, each judged on one
  tick of a line that grants in bursts, and one fail blocked every later
  test for a minute and more). The test now aims its step by the share of
  the round trip that is queue, judges the mean rate of three ticks after
  its first round trip against the five before, sets the knee after one
  pass whose round trip fell with the queue, descends a step per second
  from the new round trip, and a fail keeps later tests only above its
  own window. In the law's model of that line: 19.8 ms (median; 95 % of
  ticks under 21.1) instead of 55 ms, at the full rate.

### The packets of a connection leave a tunnel from one source port

- The program on the way out of every tunnel gives each frame the hash of
  its flow (`hash` in its name in `wanderlan status`), before the kernel
  puts the frame's VLAN tag into it. A VXLAN interface cannot send a tag
  beside the frame, and once the kernel moved it in, the hash it computed
  for the source port was one of the packet's length and TOS, not of its
  flow: a connection's packets left from as many ports as it had sizes of
  GSO packets (on a real line seven in 6 s), and all connections of the
  box sent their packets of one size from the same port. Where the port
  picks the path (the receive queue of the other box, a router's ECMP), a
  connection's packets could take several and come in out of order. A
  tunnel through NAT was not affected: its program set the hash already.

### A path MTU measured while the peer stopped answering is void

- After both boxes of a tunnel restarted at once (an update), one
  measured the path to the other as 1223 bytes instead of 1500 (TCP MSS
  1058) and kept it: the probes that went out while the peer's daemon
  restarted were lost, and each lost size counted as too large. A lost
  probe now counts against its size only where the peer answers a small
  probe right after it; where it does not, the measurement is void, keeps
  the last value (the MSS clamp stays) and is made again after 30 s. A
  size the kernel refuses to send (above the interface towards the peer)
  is no loss.
- A path narrower than the box sends (a size above it left the box and
  was lost on the way) is measured again after 30 s, then at twice the
  pause each time up to `mtu_probe_interval`; a result at the interface
  is measured every interval as before. The path is measured again at
  once where the peer's daemon started again or the peer became reachable
  again.

### A network that comes back to an earlier content no longer splits the sync

- After A, B, A (a site added and removed again, an option switched on
  and off) the A at the end had the fingerprint of the A before B, and
  the sync took the one for the other: a server took a newer network made
  from B for one made from its own A and took it over without a merge,
  the signed changes refused it at every site that had the removal, and
  the network stayed split; the other way round a merge started from the
  earlier A and brought the removed site back. A network in the ancestry
  is now its fingerprint and the revision it came about at, so the A
  after B is another network than the one before it; a newer network is
  taken without a merge only where it was made from this very network,
  and the base of a merge is the newest network both ancestries name
  alike. A refusal for the signatures holds for the revision refused: the
  same content at a later revision is fetched again.
- A site keeps that ancestry over a restart (`ancestry` in the state
  directory, with the fingerprint of the network it belongs to): after
  an upgrade or a reboot the revisions were unknown, and the same split
  came back.
- A client's change is taken as it is only where the view it was made
  from has the content of the uplink's current view, not where an older
  view in its ancestry has it: after A, B, A at the uplink a change the
  client made from B replaced the step back.
- A client's change made after it undid one of its own (A, B, A at the
  client, then more) is taken as it is where its uplink has the view it
  undid, not merged from an older view with the same content: the merge
  brought the undone change back, lost the newer one, and the client
  refused its own changes until it fetched the result.

### The terminal UI shows what the firewalls must let in

- `F`, from every view (since 1.3.2): the ports this box listens at, by
  what they carry (control UDP and TCP 51821, the WireGuard 51823 of the
  encrypted tunnels with all their lanes, the VXLAN 51822 of the plain
  ones), each with the peers that come to it and `✓` where their probes
  were answered or WireGuard shook hands. Below that, what an encrypted
  tunnel does not need, the rule for the box's own firewall (`wlg*`), and
  every other site in short. A client opens nothing.

### The firewall of the server site decides on the connections of a breakout too: the breakout check

- `check = "firewall"`, `"behind"` or `"destination"` in the entry of a
  VLAN of `breakout` (since 1.3.2; `wanderlan breakout <site> <vlan> on
  --check firewall`, or "Breakout check" in the form of the breakout in
  the terminal UI): every new connection of the breakout passes at once,
  the client sends a test packet of the same device to the same
  destination, without payload, into its tunnel to the gateway of the
  device, and cuts the connection (TCP reset, ICMP administratively
  prohibited at its next packet) where the firewall there refuses it; new
  connections of the device to that destination are then refused at once
  for `check_remember` seconds (default 60). One test per connection,
  never per packet; nothing changes at the server. `firewall` (TTL 1) is
  right only for pfSense and OPNsense, which filter before they look at
  the TTL; for a Linux firewall use `behind` (TTL 2) or `destination`.
  `check_silent` (`block`, the default, or `allow`) says what a test
  without an answer within `check_wait` (default 1000 ms) means.
- `wanderlan breakout`, `wanderlan status` and the Breakout view (column
  `CHECK`, the lines below the table) show the setting, why the check
  pauses (the tunnel down, a module missing, too many tests at once), the
  counters and the last connections it cut, and where tests got no answer
  the advice to switch the firewall's Block rules to Reject; `--json` and
  the API: `check` of each breakout. Older sites do not read a network
  with these keys: update all sites first.

### A push to main is one version, not every commit

- A push to `main` that CI publishes is one version, however many
  commits it brings: `publish.yml` tags its head commit `apt/<version>`
  before it puts the packages into the APT repository, and the commits
  after it share the next number until a push of them is published
  (`scripts/version.sh`). Major and minor come from `Cargo.toml`; the
  first push with 1.3.0 there is 1.3.0, the next 1.3.1. `wanderlan
  --version` and the status still name the commit beside the number.
- A push that comes while the one before is being published counts the
  same number; `publish.yml` refuses it (the tag is on another commit)
  and publishes nothing, and the next push gets the next number.
- CI's systemd test updates from what `main` was before the push (the
  version published last) and downgrades back to it, not from the commit
  before; `scripts/systemd-test.sh` takes the newest published commit
  before the checked-out one (`scripts/previous.sh`).
- A release tag `v<version>` goes on the published commit, the one tagged
  `apt/<version>`; `release.yml` refuses it on any other.
- See [Releases](docs/releases.md).

## [1.2.0] - 2026-12-05

Over the internet without a VPN: the data of a tunnel goes through
WireGuard in the kernel (new tunnels by default), the control traffic
between the sites is always encrypted, and a join builds an encrypted
connection from the invitation code first. Update every site of a network
together: 1.2 talks to older versions no more. Every commit on main
after it was a version of its own, up to 1.2.127.

### Tunnels can be encrypted with WireGuard, each on its own

- The VXLAN tunnel to a peer can run inside WireGuard: one WireGuard
  device per network (`wlg` and the tag of the network, alias
  `wanderlan`), on the tunnel port + 1 (UDP 51823 by default). The frames
  stay in the kernel all the way (VXLAN, then WireGuard with its own
  handshake, Noise IK, new keys every 2 minutes); nothing per packet runs
  in user space. Published measurements of WireGuard in the kernel (not
  ours): per tunnel about 5 Gbit/s on a server CPU of 2.4 GHz, up to about
  10–12 on a fast desktop CPU, with one flow as with many (each peer has
  one worker that sends and one that receives; the crypto runs on every
  core), 2.6–3 on a Raspberry Pi 5, 0.7–0.9 on a Pi 4. In our bench the
  VXLAN inside cost 13–25 % of what WireGuard alone carried: the kernel's
  WireGuard takes no GSO for tunnels.
- **New tunnels are encrypted**: the tunnel of a site that joins with an
  invitation, of a site added by hand (`wanderlan site add`) and of a site
  made a server or a client (`wanderlan role`), unless `--plain` says
  otherwise; the invitation form and the site form of the terminal UI
  have the field "Encryption" (encrypted (WireGuard) or plain). A site that
  joins again keeps what its tunnel was.
- **Existing tunnels stay plain** until they are switched: `wanderlan
  encrypt <site> [<other site>] on|off` (one site: the tunnel of a client
  to its server; two: the tunnel between them), `wanderlan encrypt --all
  on|off` (every tunnel this site may change; it names the others), with
  `--confirm`,
  `--dry-run` and `--timeout` like every change: applied at once and rolled
  back unless confirmed. In the terminal UI the tunnels of VLANs (`3`,
  `t`) have the column `DATA` (`encrypted` or `plain`, `*` where the draft
  differs), `w` switches the selected tunnel, `W` all of them (it asks
  first), and the form of a tunnel (`Enter`, `e`) has "Encryption" too. A
  tunnel that changes is built anew, a short interruption.
- Plain tunnels stay, for a LAN or a VPN where the transport is private
  already: the full speed of VXLAN with every offload of the cards.
- The encryption of a client's tunnel belongs to the tunnel, like its
  online state (its option "Changes" says who switches it); the tunnels
  between servers to every server. In `network.toml` it is `encrypted =
  true` in the table of the client, `encrypted_tunnels = ["<identity>",
  …]` in that of one of two servers; no key: plain. A plain tunnel signs
  as before, so the signatures of a network stay valid.
- The private key of the WireGuard device is derived from the identity of
  the box (the key that signs never goes into the kernel), the peers learn
  the public keys from the encrypted probes, and every pair adds a
  preshared key derived from both identities.
- Clients behind NAT open the connection: a client sends to its server's
  WireGuard port, with a keepalive every 25 s; the server has no address
  for it and answers where its authenticated packets come from, so
  several clients behind one NAT work (each has its NAT port and its key),
  as does a NAT address that changes. Encrypted tunnels need no keepalive
  frames, no learning in BPF, no fixed source port and no test for
  `direct`: `wanderlan status` and the overview show the mode `wg`, the
  details of a peer its last handshake, where its packets come from and
  what went through.
- The VXLAN tunnels inside WireGuard run over IPv4, in a network over
  IPv6 too, between inner addresses (a /32 per site out of 240.0.0.0/5,
  derived from the identities: reserved, so no LAN, provider or CGNAT
  uses it, and it never leaves the box but encrypted) on a port of their
  own, the tunnel port + 2 (51824). They need no IPv6: a box booted with
  `ipv6.disable=1`, or with IPv6 off and a read-only /proc/sys (a
  container, a hardened unit), runs encrypted tunnels; the daemon sets no
  sysctl for them. A VXLAN socket tells its tunnels apart by the VNI
  alone; nftables (table `ip wanderlan`, which keeps no chain without
  rules) drops what comes to that port other than out of a WireGuard
  device of wanderlan, so a forged plain packet never reaches an
  encrypted tunnel.
- An encrypted tunnel carries up to 129 bytes more than the IP packet in
  its frame over IPv4, up to 149 over IPv6 (54 and 74 plain): WireGuard
  pads what it encrypts to a multiple of 16 bytes, never beyond the MTU of
  its device (1554; the VXLAN tunnel inside keeps 1500). The MSS, the
  splitting of packets, the speed test and `wanderlan perf` count the
  padding exactly (a path of 1500: MSS 1346, 1314 over IPv6; a full frame
  needs 1614, 1634 over IPv6), the shaper the most for every packet.
- `wanderlan perf` gives the advice on a card's tunnel offloads
  (`host-tunnel` of a VM, `ethtool -K`, the port table) only where a plain
  tunnel leaves by it, and names those tunnels; WireGuard hands the card
  single UDP datagrams, no VXLAN. The advice is a hint only while those
  plain tunnels carry traffic themselves (an encrypted tunnel beside them
  does not count) and a core is busy with the network.
- `wanderlan perf` shows per second the packets WireGuard carries next to
  the tunnel packets. The tunnel interfaces count a bundle of segments
  (GRO, GSO) as one, WireGuard counts every datagram (at one flow in a VM:
  17164 tunnel packets/s against about 58 000).
- `wanderlan perf` counts the kernel time of WireGuard's workers in the
  network work of the cores where WireGuard carries at least 10 000
  packets/s (on the encrypting site of a VM at four flows: busiest core
  60 % instead of 40 %, all cores 50 % instead of 21 %). A core limits
  only where it is at least 85 % busy and spends at least half of its time
  on network work, and nearly limits from 80 % busy (a hint); of several
  such cores the busiest counts. One core limits where the other cores
  have room on average or programs keep them busy, the CPU where they are
  as busy, mostly with network work (the encryption: a plain tunnel where
  the way is private, or a faster CPU), the host where its steal takes
  their time. For one core it names what moves the work: more queues;
  where an encrypted tunnel comes in, as one flow on one core that takes
  it in and decrypts a share like every core, more queues for the other
  flows of that card, the endpoint off the box, RPS of the transport only
  as measured, and `rps_tunnel` only for the work after WireGuard. It
  tells WireGuard's one send worker per tunnel, which more queues do not
  spread, from its receiving, and that, where WireGuard receives in
  softirq (no threaded NAPI, the default before Linux 6.16), other kernel
  time that leads on one core is a program on the box. In the lab the
  receiving site's core 3 limited at 85-90 % busy while the others were
  28-34 % idle; at one flow it was 26 % idle and no limit; with the
  transfer reversed the decrypting site's core sat at 81-87 % from run to
  run. Little traffic (below 2000 tunnel packets/s and 10 000 of
  WireGuard's) is an ok line now, not a hint.
- A tunnel that cannot be encrypted stays down and says why: the
  WireGuard key of the peer has not come yet, or the kernel has no module
  `wireguard`; without nftables (the guard of the inner port) it does not
  come up either. Two sites whose inner addresses meet by chance (about
  1 in 27 000 among 100 peers): the tunnel to the second stays down with
  `its inner address 24x.… is that of site "Y" too (re-join one of
  them)`. A peer that answers the probes but has had
  no handshake for 5 minutes: `no WireGuard handshake with "X" for N s:
  is UDP 51823 open at "X"?` (on a server: `"X" has not reached this
  site over WireGuard for N s: is UDP 51823 open here?`).

### The control traffic between the sites is always encrypted

- The probes are version 4 (`WLP4`): XChaCha20-Poly1305 with a key of the
  pair and a random nonce; only the kind, the sequence number, the length
  and the identity of the sender (to find the key) stay readable. What
  they announce (the revision, the fingerprint, the ports, the version,
  the public WireGuard key) no longer crosses the transport network in
  the clear. A hello to a site whose identity is not known yet stays in
  the clear, as it was: it carries the identity claimed and the revision
  and fingerprint of the network.
- The sync, the state of a client and the speed test talk over TCP inside
  a Noise channel (`Noise_XX_25519_ChaChaPoly_SHA256`) between the two
  identities: the network, which went in the clear, is encrypted now, and
  the identity a peer names must be the key it holds. The bytes of a TCP
  speed test (zeros) go on a connection of their own beside it, opened
  once with a token from the channel, so the test measures the line, not
  the encryption in user space. The token counts from any address: a NAT
  with a pool of public addresses may give that connection another one.
- **Strict: no plaintext with older versions.** A site of this version
  answers no probe of 1.1.x and refuses its sync: `"X" runs wanderlan
  1.1.N, which sends its control traffic in the clear; this site (1.2.0)
  talks to other sites only encrypted: update "X" (sync and tunnels with
  it stay stopped until then)`. An older site gets a readable refusal of
  its connections (update wanderlan on this site).
- **Update every site of a network.** Until a site runs 1.2 too, its sync
  and its tunnels with the sites already updated stand still; they come
  back once it is updated. Update the servers and their clients in one
  go. **A downgrade** to 1.1.x needs every tunnel plain first (`wanderlan
  encrypt --all off --confirm` on a server, for the tunnels of each
  client as its option "Changes" says): older versions do not read a
  network with encrypted tunnels.

### A join builds an encrypted connection from the invitation code first

- The joining box and the inviting site run SPAKE2 with the code first
  (join protocol 5); only inside the connection that comes of it (Noise
  with a key from the code) the request and the network go, which went in
  the clear. Who reads along learns nothing to try the code against later;
  who sits in between has one guess. Both ends are authenticated: the
  joining box checks that the inviting site is in the network it gets
  with its key and signatures, the inviting site that the code and the
  identity of the box match. Still at most 5 wrong codes per minute and
  address.
- The first two characters of a code choose the invitation (a site may
  have several open ones); two codes of before the update that start
  alike are refused with "create a new invitation".
- The messages: `the site at <address> did not accept the invitation code:
  wrong, expired or already used`, and for an inviting site of an older
  version `… runs an older wanderlan that does not join encrypted (join
  protocol 5); update it first`. Both ends need this version.

### Ports, firewall and kernel modules for the encrypted tunnels

- **UDP on the tunnel port + 1 (51823) must be open** where a peer must be
  reached: at every server, from its clients and the other servers, and
  in front of it where it sits behind a port forwarding; a client needs it
  outgoing only. The tunnel port + 2 (51824) is kept free; it is never
  used on the wire. Every site keeps both free of other networks of the
  box, with or without encrypted tunnels.
- A firewall on the box must accept what comes in at the WireGuard
  devices (`wlg*`): the VXLAN packets of the encrypted tunnels, IPv4 to
  the tunnel port + 2 (without connection tracking where the tunnels skip
  it). A firewall of IPv4 alone that drops by default in INPUT drops them
  too: the handshakes work, the tunnel carries nothing.
  docs/installation.md has a table of the ports.
- The module `wireguard` (part of the kernel since 5.6; the standard and
  Raspberry Pi kernels have it); the service loads it with the others,
  and `wanderlan kernel` names it. The drop-ins for NetworkManager and
  systemd-networkd keep the managers off `wlg*` too.

### A site behind a router with port forwards is joined at the router's address

- A server with a private address behind a router that forwards its
  ports keeps that address in the network, where its LAN and VPN
  neighbours reach it. A box elsewhere joins at the router's public
  address (`wanderlan join 203.0.113.20 <code>`) and keeps it as
  `[tunnels."<identity>"] address` in its `local.toml`: its probes, the
  sync, its tunnel and WireGuard go there, on the server's own ports.
  Before, the box sent everything to the server's address in the network,
  which it could not reach, and the join was rolled back after the commit
  timeout. Only the joining box needs this version: an inviting site of
  an older 1.2 answers it where its packets come from (with this version
  it says more, and the connection ends without a reset). Nothing of it
  is synced: the network and the protocols stay as they are. A join
  through a forward on the box itself (127.0.0.1, `ssh -L`) keeps
  nothing.
- `wanderlan settings tunnel-address <site> <address>|default` and
  "Address from here" in the form of a site (Sites, `e`) change it, also
  later (a new public address) and between servers (where both sit behind
  routers, each sets the other's). `wanderlan status` shows `reached at
  …, set here (in the network: …)` under the tunnel. In the status JSON,
  `peers[].address` is where this box reaches the peer, and
  `network_address` its address in the network where the two differ.
- The router forwards the ports with the same numbers (TCP 51821, UDP
  51821 to 51823); a join at another port says so at once. A box that
  joins over another family than the network's is refused before
  anything is applied. An invitation of a site at a private address says
  that a box outside its LAN or VPN joins at the router's public address.
- 10 s after a join without an answer, the joining box says what that
  tells (TCP took the join, the probes to UDP 51821 get no answer: what to
  forward and open); `wanderlan join`, the setup of the terminal UI,
  `wanderlan status` (which no longer asks to confirm a change from the
  sync or a join by hand) and the text after a rollback show it, and a
  failed connection to a private address says to join at the router's
  public address. The inviting site says which port it waits for probes
  on and, after a rollback, whether any probe of the new site arrived.
- The control connections end without a reset: the side that answers
  reads up to the end of the other (for at most 3 s) before it closes.
  Before, the end of the joining box hit a closed socket, and where a
  firewall dropped the reset, the box sent its end again for a minute
  (harmless, but it looked like a failure in every capture).
- Older versions refuse a `local.toml` with `address`: take it back
  (`wanderlan settings tunnel-address <site> default`) before a downgrade.

### `wanderlan perf` names what holds a box back under load, without wrong advice

- `wanderlan perf` no longer advises turning `rps_trunk` off or comparing
  it with a speed test, which never crosses a trunk. For a trunk with one
  queue it says what RPS does there and points to more queues. With RPS
  set by someone else, or `rps_transport = "on"`, it no longer says that
  RPS costs more than it gives in a VM; for `rps_transport` it points to
  `auto`. Where an encrypted tunnel leaves by a card, it says that more
  queues do not spread that tunnel: WireGuard sends it as one flow, which
  RPS gives one core, so with `rps_transport = "on"` it points to
  `rps_tunnel` as well. A single receive queue is a hint only while
  tunnels carry traffic and a core is busy with the network. In a Proxmox
  VM with one queue, `rps_trunk = "on"` carried 1120 instead of 788 Mbit/s
  with four flows. The help of `rps_tunnel` names an encrypted tunnel
  beside one through NAT, that of `rps_transport` in the terminal UI no
  longer says that RPS cost a third in a VM.
- `wanderlan perf` names a transport or trunk card whose send queue was
  full: the requeues of its root qdisc, an mq with all its queues, at
  least 100 per second, on a virtio card also 5 per 1000 packets sent
  (other drivers count every segment sent, the qdisc a bundle once); more
  requeues than packets sent, or another root qdisc than at the start,
  mean a qdisc made anew and no count. WireGuard sends each encrypted
  tunnel from one worker, on a core picked by the number of its peer,
  which XPS (virtio sets it) ties to one send queue. So where one
  encrypted tunnel that carried traffic leaves by the card and nothing
  else does, it points to the host's vhost thread in a VM and to a larger
  ring on a card. More queues (Multiqueue, `ethtool -L`) it names only
  where the card has fewer than the cores: for a trunk, plain tunnels that
  carried traffic, other traffic (the card counted at least a quarter
  more packets than WireGuard: the return trip, an endpoint, a breakout)
  and several encrypted tunnels, which they may spread, never one. A
  speed test meanwhile, which fills the narrowest queue on purpose, is
  named with it. In the lab VM the sending site's ens18, which carried
  only the encrypted tunnel, requeued 12.6-14.3k times per run at four
  flows; where 765k plain packets came in beside the tunnel's 811k in
  8 s, 17-20 times per 1000 packets sent, and perf names Multiqueue there
  now, for the plain flows.
- `wanderlan perf` names a packet socket for all protocols on a transport
  or trunk card, or on all interfaces, while the card sends at least
  20 000 packets/s: the kernel copies every packet sent there for it,
  unless the socket ignores outgoing packets (`/proc/net/packet` does not
  show that). dhcpcd on the uplink of a VM cost about 3 % of a core at one
  flow (7 % of the busy time of the core that sent, about 0.5 µs per
  copy). It names the program where it can see it; otherwise `ss -0 -p`
  does. Several such sockets on one interface are one finding with their
  number: those of a fanout group (the workers of one program, such as an
  IDS) share one copy, and `/proc/net/packet` lists each of them.
  wanderlan's own taps copy nothing the box sends and are left out.
- `wanderlan perf` no longer raises alarms on an idle box over what the
  box does by itself. Split packets count against the traffic of the
  tunnels (as their interfaces count it, or WireGuard's datagrams, the
  more), only while the tunnels carry traffic and not during a speed test:
  a hint from 1 %, a problem from one in ten. A single fragment was a
  hint, and on an idle box a problem, though the fragment test after each
  path MTU measurement splits a full frame each way (the capture in the
  docs showed 2 fragments beside 10 735 tunnel packets). Failed
  reassemblies count from 10 in the window, also only under load: where
  the path loses fragments, the peer's test fails here three times per
  measurement, half a minute later. Outgoing drops of an
  interface count only above 10 and one in a thousand sent, as incoming
  ones do: a tunnel interface counts what WireGuard refuses below it, to
  a peer without an endpoint yet (a server's to a client before its first
  handshake) or while a peer is replaced, which gave a problem, the hint
  on lost packets and the one on VMs.
- docs/performance.md has a section for test labs in VMs (Proxmox): the
  endpoint behind the trunk, fq on the test senders, repeated runs with
  several flows, Multiqueue, the host's drops (tap, firewall, dropwatch),
  a DHCP client's packet socket, and what lanes would and would not do.

### Over the internet the speed test, the details of a peer and the status say what an encrypted tunnel needs

- `wanderlan speedtest` and `S` no longer send an encrypted tunnel that
  carries far less than TCP and loses frames to `tunnel-mode nat`:
  WireGuard is one UDP flow from port to port whatever the mode. They say
  that TCP gets through but WireGuard's UDP packets (to port 51823 of the
  peer, or back from it) are lost on the way, and to compare UDP without
  the tunnel at the rate TCP had, in datagrams as large as the path takes
  (`iperf3 -s` on the peer, here `iperf3 -c <peer> -u -b 900M -l 1410`;
  back with `-R`, so that the peer sends, also to a box behind NAT): lost
  too, a VPN or a policer on the way limits UDP; `wanderlan perf` on the
  receiver during a test says whether it drops them itself. A plain
  tunnel through NAT, one flow as well, gets the same; one that runs
  direct the comparison with `nat` as before, between servers for the way
  back with `nat` at the other end (each end sets how it sends). The
  daemon says how the tunnel ran (`mode`, `between_servers` and `port` in
  `--json`).
- A tunnel that carries more than one TCP connection reached (from
  120 %) is an ok line of its own: the tunnel is not the limit, one TCP
  connection does not fill the way (after each loss it grows back only
  round trip by round trip). Over the internet a test with 82 Mbit/s of
  TCP and 226 through the tunnel said `about as much as TCP (275 %): the
  transport is the limit`.
- `wanderlan settings tunnel-mode <site> nat` on an encrypted tunnel takes
  the setting, which counts once the tunnel is plain, and says so instead
  of the sentence of a plain tunnel (`The tunnel to hq is set to nat here,
  with no effect while it is encrypted: WireGuard carries it as one UDP
  flow from port to port either way`; it said that the tunnel runs
  through NAT). The details of a peer (`no effect while encrypted; n: back
  to auto`), the row of the tunnel in Settings (`auto (encrypted: one
  WireGuard flow)`, not `direct now`) and the review of a draft (`Tunnel
  to hq: nat (this box; no effect while encrypted)`) say the same.
- The details of a peer in the terminal UI named the plain tunnel port for
  every tunnel (`tunnel UDP 51822`), which an encrypted tunnel does not use
  and which need not be open for it. For an encrypted one they name its
  WireGuard port, which its handshakes check, not the probes (`to
  192.0.2.1 UDP/TCP 51821, WireGuard UDP 51823 (checked by its handshakes,
  not probed)`; for a client of this site `its WireGuard comes to UDP 51823
  here`). Without answers, what to check stands on a line of its own with
  the ports that matter for that tunnel: those of the peer, or this site's
  own for a client (`that this site lets UDP/TCP 51821 and UDP 51823 in`);
  at the end of the line it was cut off in most terminals. The port state
  (`PORT` in `wanderlan status`) is that of the tunnel interface, as it
  was: up once the tunnel is built, also before a WireGuard handshake.
- An encrypted tunnel whose peer answers the probes while WireGuard gets
  no first handshake is named after 30 s instead of 5 minutes, on both
  ends: `no WireGuard handshake with "hq" 30 s after it was set, though
  its control port answers: is UDP 51823 forwarded to it at the router in
  front of it, and open?`, on the server `client "office" answers, but
  its WireGuard has not reached this site 30 s after it was set: is UDP
  51823 forwarded to this box at the router in front of this site, and
  open?`. With 51821 forwarded and 51823 not, a tunnel said up and
  carried nothing for 5 minutes. The 30 s count from when the peer was
  put into the device and is ready: it answers, its tunnel is up, both
  ends run the same network and no change waits for confirmation here
  (the peer may not have the tunnel yet). So the start, a peer set anew,
  a change before it is confirmed and a peer that answers again (its
  WireGuard tries with the next keepalive) give no false alarm
  (`ready_secs` in the status). `wanderlan status` prints it as a
  WARNING, the overview of the terminal UI in full (the status line said
  `1 no WireGuard (see 1)`, and the overview did not), the details of the
  peer `no handshake 45 s after it was set`. The log, which said nothing
  of it, has it once when it starts and the handshake that ends it once
  (`First WireGuard handshake with "hq", 52 s after it was set`), also
  where the peer was set anew meanwhile (it restarted). A tunnel that had
  handshakes keeps the rule of 5 minutes, now logged the same way
  (`WireGuard handshake with "hq" again`), and like the early one only
  once the peer has answered for 30 s: right after an outage it said so
  until the next keepalive brought a handshake.
- A box whose kernel has no WireGuard says so in its probes, and the
  other end of an encrypted tunnel names that instead of a port to open:
  `"lab" has no WireGuard, its kernel lacks it: the encrypted tunnel stays
  down there`, with `wanderlan kernel` on that box for what is missing.
  Versions before ignore the flag.

### The TCP of the box itself runs with BBR, the devices behind it keep theirs

- A new setting of the box, `tcp_congestion` (`wanderlan settings
  tcp-congestion bbr|system`, Settings `8`): `bbr`, the default, makes
  BBR the congestion control with which the box itself sends over TCP
  (the TCP measurement of `wanderlan speedtest`, the sync, a service on
  the box), in place of the kernel's own default (nearly always `cubic`).
  CUBIC cuts its window to 70 % at each loss and grows it back slowly;
  BBR sends at the rate it measured, so one connection fills a line whose
  provider drops early. It paces only what the box sends (what comes to
  it, its sender paces) and does nothing for the devices behind the
  trunk: the box carries their frames, their TCP is their own, and a PC
  behind a box gets no faster by it. `system` leaves the box its own.
  Older versions refuse a `local.toml` with `tcp_congestion = "system"`:
  take it back (`wanderlan settings tcp-congestion default`) before a
  downgrade.
- The daemon sets the default of its network namespace
  (`net.ipv4.tcp_congestion_control`; the kernel loads `tcp_bbr` for it)
  only where it is the kernel's own (`CONFIG_DEFAULT_TCP_CONG`) and no
  sysctl file sets it: a value someone chose stays, and the status says
  so. Connections the box accepts afterwards take it too, so a service in
  that network namespace needs no restart; open ones keep theirs. A
  container made while it is set keeps `bbr` as its own default. The
  value before is written down first (`tcp-congestion-before` in the
  state directory, with the boot and the network namespace; without it
  nothing is set) and comes back with `system`, a reset and every stop
  (after a crash or a kill by the cleanup); not where someone changed it
  since. A box with several networks keeps its own while one of them has
  `system`. The unit may write that one sysctl (`ReadWritePaths`).
- Without `tcp_bbr` (`wanderlan kernel`: "BBR for the TCP of the box"),
  where `/proc/sys` is read-only (a container), or in a network namespace
  of its own where the host does not allow `bbr`, the box keeps its own:
  the log says it once, `wanderlan status` (`TCP congestion control of
  this box: …`) and the Settings page say it always.
- `wanderlan speedtest` names the congestion control of the sending box
  in its TCP row (`912.4 Mbit/s with bbr`), and the legend says that the
  devices behind the boxes use their own. Where the two ways sent with
  different ones, its hint names them instead of the uplink, and the
  comparison with the test before says when TCP sent with another. Where
  the tunnel carries more than one TCP connection of BBR reached, the ok
  line says `one TCP connection with bbr does not fill this way`, nothing
  of a window that grows back after each loss (that is CUBIC). A peer
  of an older 1.2 does not name its own (the row `<peer> → here` shows
  none) and ignores what this version says.

### `wanderlan kernel` checks what the pacing of the tunnels needs

- Two more lines, for the pacing of the tunnels:
  "Departure times of frames" (as root: whether the BPF programs can give
  a frame its departure time with its clock, `bpf_skb_set_tstamp`, 5.18
  and later; else by a store, which does as well) and "Pacing of the
  tunnels" (the module `sch_fq`, among the modules). Neither is needed:
  the daemon warns of neither.
- The service loads `sch_fq` at its start, with the other modules.

### The box measures the TCP through each tunnel, beside a loss budget

- The BPF programs of every tunnel follow the TCP that the box sends
  through it: the handshakes, the sequence numbers (data sent again, and
  holes that were lost or reordered before the box), the ACKs with SACK
  and D-SACK, and one round trip per round of a connection. The daemon
  reads what they counted every 100 ms, in one thread for all tunnels.
  The measuring itself changes no frame; the pacer of the tunnel acts on
  it (see the next section, and [What the box measures in each
  tunnel](docs/how-it-works.md#what-the-box-measures-in-each-tunnel)).
- `wanderlan status` shows it at each tunnel in a line `pacer:`
  (`--json`: `pacer`), the peer details of the terminal UI in the row
  `Pacer`: the rate over the last second and the best 100 ms, the round
  trip (smoothed, and the least of 10 s), the data in flight, the
  connections and how many of them are the box's own, the share
  retransmitted over 60 s and since the start (less what the receivers
  got twice) beside the loss budget, the first sightings (lost or
  reordered before the box: no loss of the tunnel), the D-SACKs and the
  share that is not TCP; or why it measures nothing (`none: …`).
- **A loss budget per tunnel**: `loss_budget` in the table of the tunnel
  in `local.toml` (`[tunnels."<identity>"]`): `"auto"` (1 %, the
  default, never written), `"0.1%"` to `"10%"`, or `"off"`. `wanderlan
  settings loss-budget <site> <share>|auto|off`, `b` in the peer details
  of the terminal UI, or "Loss budget" in the form of the site. It
  steers the pacer of the tunnel (see the next section) and stands beside
  the retransmissions in the status. Older versions refuse a
  `local.toml` with it: set it back to `auto` before a downgrade.
- The daemon gives the programs of each tunnel a lease of 3 s, renewed
  every 100 ms: they stop measuring and steering by themselves when it
  hangs or ends, and a stop ends it at once. Where the kernel refuses
  the programs with the measuring, a tunnel gets them without it (its
  MSS clamping, splitting and the rest stay), and the status says why;
  `wanderlan kernel` says whether the kernel of the box takes them
  (`Measuring of the tunnels`).

### The pacer steers the TCP through each tunnel within its loss budget

- Every 100 ms the law of each tunnel decides how much its TCP may have
  in flight (the window); the programs of the tunnel hold each connection
  to its share through the window of the ACKs coming back, and where
  wanderlan's fq is the root qdisc of the tunnel they give each segment a
  departure time, which fq keeps: a window leaves at the rate of the line
  instead of in bursts. Nothing of it runs per packet in user space (see
  [Pacing and windows in the
  tunnel](docs/how-it-works.md#pacing-and-windows-in-the-tunnel)).
- What a connection sends past its lead limit leaves at the rate of the
  line: the last speed test's with the peer; without one, once the law
  found the edge, 1.25 × the highest bandwidth of the last hour (or the
  one at the last edge where that is higher), and at least 1 Gbit/s only
  until then. A burst on a line of 100 Mbit/s that delivers in slots
  left at 1 Gbit/s into a small buffer on the way; at 1.25 × the line it
  adds a fifth of itself to the queue. The rate stays above the pace the
  bandwidth gives a connection, and a faster line's bandwidth grows by a
  quarter every 100 ms (1 to 10 Gbit/s in about a second).
- The law probes for the edge now and then (every 10 s, doubling to
  60 s, with the CUBIC of devices; every 2.5 s where only the box's own
  BBR sends) and keeps a headroom below where a probe lost more than the
  budget: 5 %, 2 % for the box's BBR, 15 % while that yields to an upload
  outside the tunnel; knee tests step it back where a queue grows without
  loss. Where the senders change class (a device's CUBIC upload ends and
  the box's BBR begins one, or the other way), the new class's first
  probe comes within its first interval (2.5 s, 10 s with CUBIC), not at
  the old class's next one up to a minute away, and the first 2.5 s of
  the box's BBR after it set no lower bound (after a device's upload the
  losses of its start had held it at about a quarter of the line until
  the old class's probe).
  The law starts with the first connection, from the last edge of the
  tunnel where that is under an hour old (kept in `pacer.json` in the
  state directory over a restart), else from the last speed test with
  the peer, else from 32 segments, doubled every round trip; where that
  loses, the edge is at least half the peak in flight of the tick that
  lost, and where only the box's own BBR sends half what was in flight at
  the loss until its first probe finds the edge. A loss of a device's
  slow start while the tunnel's fq is on the way (up to 5 s), or within
  three round trips after fq began to pace, sets no edge: the start goes
  on (one from the last edge or a speed test at its window), paced once
  fq is there. The first probe after a start that lost comes once the
  senders lost nothing for a second (at least 10 round trips) and grows
  the window by a step that doubles every
  100 ms or round trip (up to a sixteenth of it) while the senders fill
  it: a start that lost far below the line reaches it within seconds,
  not after 10 s and more. The senders fill the window of a probe also
  where most ACKs come from connections at the edge it sets: at a small
  window ACKs that cover several segments (a receiver's GRO, a line that
  delivers in slots) kept the in flight measured at them below the test,
  and no probe grew it.
- The loss budget steers: `auto` (1 %), `"0.1%"` to `"10%"`, or `off`:
  the tunnel is only measured. A tunnel in a LAN (the least round trip
  of its probes and its TCP under 2 ms) without loss over its budget and
  without a queue for 10 min steps aside (only measured) until the next
  loss over it or the next queue; the law of any other tunnel acts as
  long as it runs, so the next transfer through it leaves paced, under
  the window the law kept. Where `shape` is set the shaper paces the
  tunnel and the law only measures, as it does while a speed test or
  calibration runs through the tunnel.
- The daemon asks for wanderlan's fq on a tunnel while its law acts,
  from its first connection on (a slow start leaves paced, not in bursts
  that overflow a small buffer on the way); on a tunnel in a LAN (the
  least round trip of its probes and its TCP under 2 ms) only where it
  lost more than its budget within the last 10 min. fq comes with the
  limits the window needs, and the reconcile puts it in the place of the
  kernel's default in one step (with `nopacing`: the box's own TCP keeps
  pacing itself, also once fq is gone); fq then paces the tunnel while
  the law acts (in no LAN as long as the law runs), and the reconcile
  takes it away once the law no longer acts (a tunnel in a LAN that
  stepped aside) and nothing waits in it. In a LAN without such a loss,
  without `sch_fq` (`wanderlan kernel`), or under a root qdisc of
  someone else, the law sets the windows only.
- `wanderlan status` says what it does in a line `steering:` at each
  tunnel (`--json`: `steering`, `paced`, `why_not`, `phase`,
  `window_bytes`, `edge_bytes`, `competition` in `pacer`), the peer
  details of the terminal UI in a row `Steering`: the phase, the window
  and the edge, the class, the competition, and `paced` or `window only:
  …`; or `off: …` with why it does not steer. A daemon before shows no
  such line.
- At its stop the daemon clears the steering of every tunnel and waits
  until nothing waits in fq with a departure time (at most 1 s, the
  horizon of fq). The lease of 3 s stays: a daemon that hangs leaves no
  tunnel steered for longer.

## [1.1.0] - 2026-11-30

VLAN mappings on every kernel (tc, nftables or 8021q subinterfaces; Raspberry
Pi and vendor kernels of small boards) and `wanderlan kernel` to check a box;
UPnP and NAT-PMP for a local breakout; measurements in the terminal UI; under
the PolyForm Noncommercial License from now on. Every commit from here on is
1.1.x.

### A newer revision number from two peers comes with its signatures

- Where two servers (or a server and the uplink) announced a newer
  revision with the content a site had, one that signs and one whose
  probes do not say so (an older version, or not known yet), the site
  could take the number over from the latter without a fetch: it had the
  revision without the signatures numbered with it, and never fetched
  them, as no peer announced anything newer. Later changes made there
  were refused for their signatures. The site now fetches the signatures
  from the peer that signs first; the revision comes with them.

### The screenshots show the views as they are now

- The screenshots of Breakout (`4`; the breakout of a VLAN with its
  uplink), Log (`7`; `h` for the changes) and Settings (`8`; the storm
  limits and the priority of the VLANs) are drawn anew.
- The details of a neighbour (`peer.svg`) and `wanderlan status`
  (`cli-status.svg`) show the version it runs, the status the version of
  the daemon too.
- `wanderlan kernel` and `wanderlan perf` (`cli-kernel.svg`,
  `cli-perf.svg`) are captured anew in the same run: the programs that
  learn the devices on the trunk ports, the port forwards of the local
  breakout and the hint on IP fragments.
- `scripts/screenshots.sh cli` renamed the second site right after the
  first and failed where the sync had not brought it that change yet
  (the rename was refused as outdated); it tries again for 30 s now.

### `--json` of `wanderlan breakout` and `wanderlan settings` refuses the options of a change

- `wanderlan breakout --json --upnp on` (or with `--uplink`, `--except`,
  `--natpmp`, `--confirm`, `--dry-run`, `--timeout`) went the way of a
  change and failed for want of a site; `wanderlan settings --json
  --confirm` printed the settings and ignored the flag. `--json` only
  shows, so the command line now refuses it together with these options
  (exit code 2), and zsh no longer offers them after `--json`.

### `man wanderlan` names the files of the history and of the device names

- FILES of the manual lists the state files that came with this release:
  `history/` (a file per kept revision and `history.json`) and
  `names.json` (the DHCP names of the devices). The test of the manual
  now finds each option in the part of its own command, not just
  anywhere in the page.

### Sites of the same release run the same version, whatever their commit

- A neighbour counted as another version where its version line differed
  in any way: `1.1.42 (c463aa1)` beside `1.1.42 (0f3e5d1)`, a build of a
  changed tree (`-modified`) or one without its commit. The status line
  of the terminal UI, `wanderlan check` (exit code 1), `wanderlan status`
  and the log warned, while the tables showed `1.1.42` beside `1.1.42`.
  Only the release counts now, in all of them and in the warning of
  `wanderlan join`; the details of a neighbour still show its commit.
- A version in the probes with a character the terminal does not show as
  it is (an escape sequence, a bidi control) made the neighbour look like
  an older version. Such characters become `?` now; only a neighbour
  whose probes say no version at all is an older one.
- The version the inviting site names in its answer to a join went to
  the log and to `wanderlan join` as it came. It is cut to 48
  characters, as long as a probe carries one, and its hidden characters
  become `?` as well.

### The name of a device no longer reorders or hides what the terminal shows

- The MAC table took the name of a DHCP request without its control
  characters only: a bidi control (U+202E shows the rest of the line
  backwards), a line separator or an invisible character (`et`, U+200B,
  `h0` looks like `eth0`) reached the terminal UI and `wanderlan macs`.
  Such characters are now left out of a name, as they were already
  replaced in what a client reports of its breakouts; both share one
  check in `wanderlan-core` (`text`).

### The MAC table shows the IP addresses, names and vendors of the devices

- The MAC table (view `6`) showed a MAC with its VLAN, port, site and
  age. The programs of the trunk ports and tunnels now learn, as frames
  come in, the IP addresses the devices send from (ARP; neighbour
  solicitations and advertisements to a multicast address) and the name
  of their DHCP request (option 12, else 81; requests sent as broadcast).
  Unicast neighbour discovery is not read (for its cost), so of IPv6 the
  table mostly sees the link-local address: a global one only where the
  device resolves a neighbour from it or announces it to a group.
  The table shows each device with its IP address (IPv4, else one that is
  not link-local, `+2` for two more), its name and the vendor of its card
  (from the IEEE list of the package ieee-data, now recommended; none for
  a random MAC), grouped by VLAN or by site (`g`) and sorted within the
  groups (`s`, `o`); below it the selected device with all its addresses,
  its port and site. The search (`/`) finds a MAC also as
  `5254.0012.3456` or without separators, a part of an IP address, a
  name, vendor, port or site. An address goes an hour after the device
  last sent from it; a name is kept while the device is in the table and
  a day after, also over a restart (`names.json` in the state directory).
- `wanderlan macs [FILTER] [--json]` prints the same, grouped by VLAN;
  `wanderlan vlan <vid>` names the IP address, name and vendor of each
  MAC.
- A kernel that refuses a program with this learning gets it without (the
  status says so); the rest of the program stays.
- The daemon reads the maps of the devices and the list of the vendors
  beside its other work, not in its way (the terminal UI asks every 2 s
  while the view is open). The list is read once into a compact table and
  again when it changes, also when ieee-data is installed later; it was
  searched for every new vendor, and a missing file meant no vendors
  until the next restart.
- The columns of the MAC table and of `wanderlan macs` stay in line with
  names of wide characters (CJK, emoji): they are measured by the columns
  they take on the terminal, not by their characters.
- A word of the search with a dot finds a MAC only as Cisco writes it, in
  groups of four (`5254.0012`): `10.20` finds the IP addresses, no longer
  also the MACs with `10:20`. The selection stays on its device when the
  table is grouped (`g`), sorted or searched anew and when it is
  refreshed (every 2 s, which moved it while sorted by age).

### VLANs get a class in the shaper of the tunnels

- `[priority]` in `local.toml` (`wanderlan settings priority 20 voice`,
  Settings `8` in the terminal UI) gives VLANs the class `voice`, `video`
  or `bulk` in the shaper (`shape`). Where a VLAN has one, cake runs with
  four tins (`diffserv4`), and the BPF program of each tunnel puts every
  frame into the tin of its VLAN (`skb->priority`): voice before all
  others, video before best effort, bulk last; every other VLAN is best
  effort, whatever DSCP its devices set. The plan puts the tins right in
  place when the classes come or go. Without `shape` the classes have no
  effect, and the configuration check warns. Older versions refuse a
  `local.toml` with it.
- A tunnel whose program cannot give the classes keeps one tin in its
  cake: where the kernel refused the program of a tunnel with the split
  horizon (only that runs then) or runs no BPF programs, four tins chose
  by the DSCP inside the tunnel, which the classes are to override. The
  note of the status on such a tunnel also names the classes and the
  limit of the broadcasts it goes without.

### Broadcasts and multicasts into the tunnels can be limited per VLAN

- A loop behind a trunk port flooded every other site with its broadcasts.
  `storm = <frames/s>` in `local.toml` (`wanderlan settings storm 1000`,
  Settings `8` in the terminal UI) limits the broadcast and multicast
  frames of each VLAN that go into each tunnel of the box; `[storm_vlans]`
  (`wanderlan settings storm-vlan 20 5000`, `… 40 off`) gives single VLANs
  a limit of their own or none. The BPF program of each tunnel counts
  them per VLAN in windows of a second and drops the rest as they leave
  (`storm=…` in its name). While frames are dropped, the log warns at
  most once a minute per tunnel and VLAN, the status and the details of
  the tunnel in the terminal UI show the drops per VLAN, and `wanderlan
  check` warns while there were drops in the last minute. Unicast to an
  unknown address, which the bridge floods too, cannot be told apart in
  the tunnel and is not limited. Off by default; older versions refuse a
  `local.toml` with it.
- A restarted daemon loads the program of a tunnel with a limit anew, in
  place of the one its predecessor left: that one counted its drops into
  the map of the daemon before, which nobody read, so the status, the log
  and `wanderlan check` stayed quiet during a storm.
- The configuration check warns of an entry of `[storm_vlans]` or
  `[priority]` for a VLAN the site does not have: it has no effect, and
  a typo there went unnoticed.

### A box is backed up and restored with its identity

- `wanderlan backup` writes what makes this box a site, for every network
  it is part of: its identity, the confirmed configuration, the
  signatures, the open invitations and what was measured towards the
  peers. The file is encrypted with a passphrase (Argon2id and
  XChaCha20-Poly1305; asked twice on the terminal, or
  `--passphrase-file`) and readable by its owner only; an output file
  that exists is named before the passphrase is asked, and one that
  cannot be written completely goes again. Backup and restore run as
  root: the daemon hands the files out over its socket in clear, the
  private key included, which on disk only root reads; a member of the
  group `wanderlan` is refused. The passphrase stays with the command
  line.
- `wanderlan restore` puts a backup back where its networks are not
  configured (a new box, or this one after `wanderlan reset`; a network
  the box does not have is added): the same identity and configuration,
  the tunnels come up again as after a restart. `--trunk` takes another
  trunk on other hardware (`--trunk <network>=<interface>` for each
  network of a backup of several) and drops the trunks of single tunnels
  whose ports the box lacks. A backup that clashes with another network
  of the box (a port of the site, which its peers know; a trunk port, the
  breakout) is refused before anything is written, naming the conflict
  and the network; where one network fails after others came back, the
  output says which. A backup whose header asks for a key derivation
  beyond 1 GiB, 10 passes or 4 lanes is refused before the passphrase is
  asked. The daemon takes request lines of up to 4 MiB (it was 1 MiB):
  the restore of a network near the 1 MiB the sync takes, with its
  signatures, fits. The output says how old the backup is, that the
  old box must not run any more, and how a new address and the changes
  since the backup come back. The installation guide describes moving a
  box and the loss of a server.

### A support bundle collects what helps to find a problem

- `wanderlan support` writes an archive with the status, the check, the
  log, the configuration and the kept changes of every network, the kernel, the
  interfaces, routes, VLANs, qdiscs and filters of the box, the state and
  the journal of the service and the nftables rules. Every part is
  collected on its own, also without the daemon; what fails is named in
  `errors.txt` (as root it holds more). It holds no keys: no identity, no
  invitation codes, no backups; nor the Unix users who made the changes
  (kept on this box only). An output file that exists is named before
  anything is collected.

### `wanderlan revert` takes a change back

- `wanderlan revert <revision>` takes back the change that made a
  revision and keeps the changes after it; where one of them changed the
  same part again (a site, its tunnel, the settings of the network), it
  is refused and names the part, and so is a revision whose predecessor
  this site did not keep (it missed revisions; it names them).
  `wanderlan revert --to <revision>` puts the whole network back as it
  was at a revision; the sites that joined since go, those removed since
  come back with their old keys, and it names both. Both are a change
  like any other (`--dry-run`, `--confirm`, `--timeout`): who may change
  what counts, and so do the signatures. `wanderlan rollback` still
  takes back the change that waits for confirmation.
- In the Log view of the terminal UI, `h` switches to the changes of the
  network and back; `Enter` shows what one changed, coloured as in the
  review.

### `wanderlan history` shows the changes of the network

- No site kept what changed in the network: the diff of a change went to
  the user who applied it, and the log named only the peer a change came
  through. Every site now keeps each confirmed revision (the last 100, at
  most 10 MiB of texts) in its state directory: the network with its
  signatures, when it was confirmed here, how it came (made here, via a
  peer, a site that joined, the files edited by hand), which sites signed
  it, the Unix user who made it here (kept on this box only) and how many
  lines it changed. `wanderlan history [--json] [-n N]` lists them, the
  newest first; `wanderlan history <revision>` shows what one changed. A
  reset removes them.
- An older `network.toml` read at a start or a reload (a backup put back,
  say) is not kept, and the revisions after it stay: they went, just when
  `wanderlan revert --to` needed them. The newest revision number with
  another content replaces only that one.
- The log names who signed a change from a peer:
  `Revision 42 from "office" (via "hq") was applied (3 system changes)`.

### `--json` for every command that lists, and the API of the daemon described

- `wanderlan log`, `breakout` (without arguments), `upnp list`,
  `forward list`, `networks list`, `invite list`, `settings` and
  `validate` take `--json`, like `status` before them: they print what
  the daemon answers (`breakout`: the breakouts, those of the clients and
  the uplinks of the status; `upnp list`: the breakouts with UPnP), and
  `log --json` each event as a JSON object on a line of its own, also
  with `-f`. The forwards and the settings, which the daemon does not
  send as such, come as small objects of their own (`settings`: each
  setting with its value and a note such as `network default`);
  `validate --json` gives the validation with its diagnostics and the
  same exit code.
- [docs/api.md](docs/api.md) describes the socket of the daemon for
  scripts: its rights, the requests and answers (`id`, `network`,
  `method`, `params`, `result`, `error` with its diagnostics), the events
  after `subscribe`, every method with its parameters and result, the
  limits (4 MiB a line, 1024 lines waiting) and examples with `socat`. A
  test makes sure it names every method, with an example request the
  daemon reads.

### The status shows the version of every neighbour

- Each request of the control probes now carries the version of wanderlan
  its sender runs, behind its tag and under a tag of its own (`WLPV`, at
  most 48 bytes); earlier versions of `WLP3` take it for padding. The
  reachability probes grow from 146 to 215 bytes (IPv4) for it.
- `wanderlan status` shows the version of the daemon (it was only in
  `--json` and the terminal UI) and of each neighbour, in the table and
  in the lines of its tunnel; `--json` has it as `version` of each peer
  (empty where its probes say none: an older version). The terminal UI
  shows it in the details of a neighbour and, from 128 columns on, in the
  table of the overview.
- A neighbour on another version, or an older one that does not say, is a
  warning in the status line of the terminal UI (`1 other version`), in
  `wanderlan check` (`office runs 1.1.40; this site runs 1.1.42: update
  every site to the same version`) and in `wanderlan status`. The log
  says when a neighbour runs another version than this site, and when it
  runs the same again.
- The inviting site sends its version with the network; `wanderlan join`
  warns where it is another one (or none: an older version), and so does
  the log of the joining site.

### `man wanderlan`: one page with everything, and completions for the shells

- The package brings a manual: `man wanderlan` is one page with every
  command and subcommand of `wanderlan` (its synopsis, each argument and
  option, what it does), the global options and the flags of the changes,
  every key of `network.toml` and `local.toml` with its type, default and
  meaning (the forms of older versions too), the concepts in short, the
  daemon (its options, the service, `systemctl reload`, the group
  `wanderlan`, the journal), the environment, the files, the exit status
  and examples. `man wanderland` shows the same page; `apropos` and
  `whatis` find it.
- bash, zsh and fish complete the commands, subcommands and options of
  `wanderlan` (the files of the package; site names are not completed).
- `--help` of `status`, `check`, `apply`, `init`, `log`, `perf`,
  `kernel`, `tune`, `speedtest`, `invite`, `new`, `join` and of
  `--confirm` and `--dry-run` says more, as the command reference does.
- The page and the completions are generated from the command lines, a
  list of the keys and parts of the text in `packaging/man/`, and checked
  in: a test compares them, and another one checks that the list has every
  key the parser of the files takes.

### `--confirm` waits only for a trunk port the change attaches

- The daemon warned of every trunk port with an address of the box, also
  of one attached long ago that keeps an address for a while (an IPv6
  address until its lifetime ends, say). As `--confirm` waits for such a
  port, every change of the configuration was left to the countdown and
  rolled back unless confirmed. The warning, and with it the wait, now
  come only for a port that the change attaches: one that is not both in
  a trunk of the confirmed configuration and a port of a bridge now. A
  bridged port that only moves to another trunk does not hold it; the
  port of a tunnel's own trunk does when the tunnel comes (until then it
  is on no bridge). The warning in the log of each round no longer comes
  for an attached port either (it came again with each new temporary
  address). `wanderlan apply` and `wanderlan trunk` judge the ports the
  tunnels run over the same way.

### `--confirm` waits in every command for a trunk port it attaches that carries the box

- `wanderlan apply --confirm` already left a change unconfirmed when the
  daemon warned that it attaches a trunk port that carries the addresses
  of the box, its default route or the tunnel packets;
  `wanderlan trunk … --confirm` and the other commands that edit the
  configuration still confirmed it at once, and a change that cut the box
  off stayed. They now leave it to the countdown too, with the reason.

### A server judges a push by the network it gets

- A server made a client of another site sends that site its network at
  once, often before its next probe (every 5 s) announces it there. The
  other site, which still took it for its server, judged the push by the
  network announced last, the old one: it refused the change, and the
  new client fetched its network and lost the change. It now judges by
  the network it gets (or a newer one announced since). And a network
  that could not be applied there was refused at the first failure,
  though it is tried again after a pause: the push is now answered
  `busy` while it is tried again, and refused from the third failure in
  a row on (after about a minute and a half; a failure that passes gets
  two more tries, one that lasts does not keep the change waiting long).
- The site that sends the change counted the `busy` answers for its
  warning from the first one on, also across pushes that got no answer:
  after those it warned at once, and a later long run of `busy` answers
  was never said. It now counts anew after a push without an answer or a
  longer pause than a push can take (an uplink whose daemon is stuck
  answers only after 30 s).

### The rules in Docker's chain go at every stop

- The stop and `wanderland --cleanup` took wanderlan's rules out of
  Docker's `DOCKER-USER` only where something of a breakout was in place
  in the kernel. They go in as soon as a client has a breakout or an
  enabled port forward configured, though: with its VLAN not on the
  trunk yet, or a stop between the two, they stayed behind. They now go
  at every stop and cleanup, first, also where the interfaces of the box
  cannot be read. And while the daemon runs, a breakout or port forward
  removed before its VLAN was on the trunk left them too, as did a reset
  or the removal of its network while other networks of the box stayed:
  they now go with the last one configured on the box, also by a reset
  or removal (another network's keeps them, also one not in place yet).

### The rules of the breakouts stay first in Docker's chain

- A rule the admin inserted into `DOCKER-USER` after wanderlan's (as
  Docker's documentation shows: `iptables -I DOCKER-USER -i eth0 … -j
  DROP`) came before them and silently dropped the answers and port
  forwards of the breakouts, while the warning stayed hidden. wanderlan
  now checks in every round that its two rules are the first ones (one
  `iptables -S` instead of two `-C`) and puts them back on top otherwise,
  one network of the box at a time: two at once took each other's copies
  and left the chain empty for a round. Where nft names the old pair, the
  new one goes on top before the old one goes (by its handle), so no
  packet of a breakout is dropped meanwhile; where it does not (another
  rule on the routers with a comment of its own, say), the old pair
  still goes first. An old pair that stays goes in the next round,
  without a warning.
- They are written with `iptables-nft` (or `iptables` where that is the
  one on nftables), never with an `iptables` of the old tables (legacy)
  that happens to come first in the PATH: there they did not reach
  Docker's chain. Where they cannot go in, the warning about Docker's
  `FORWARD` stays and now says why.

### UPnP ports that waited for their uplink come back only as their gateway takes them

- The ports of a gateway whose uplink was missing for a moment went
  back into the rules as they were when it came back, before the gateway
  checked them again: one whose port a port forward took meanwhile, or
  one of NAT-PMP after NAT-PMP was switched off, was forwarded again until
  the gateway reported. They now stay out: another round right after the
  one that brings the gateway back takes them out of the rules. Where
  that round applied a change of the configuration, the next round that
  succeeds does (every 30 s by default).

### A family that does not break out never leaves by a router

- Where IPv4 or IPv6 of a breakout goes through the tunnel (no IPv6
  uplink, say), a device that sent that family to the router of the VLAN
  anyway reached the main routing table of the box and could leave by its
  default route (Docker's `FORWARD` policy hid that so far). The table of
  the breakouts now drops such packets.

### A server shows what the breakouts of its clients do

- Only a client knows what its breakouts do; its server, where they are
  often set (as from its terminal UI), showed "-" for them. A client now
  reports the state of its breakouts to its server over the control port
  (authenticated like the sync; when it changes, else every 5 minutes):
  where IPv4 and IPv6 leave or why they go through the tunnel, whether
  the frames reach its router, and the warning about another firewall
  that drops what it forwards (Docker's `FORWARD` policy, say), or that
  none of them is in place (skipped, say). The Breakout view (`4`) and
  `wanderlan breakout` of the server show it, `wanderlan status --json`
  has it as `client_breakouts`. A client of an older version reports
  nothing: the Breakout view shows "no report" for it ("no report yet"
  in the first minutes after the server started, `client_reports_awaited`
  in `wanderlan status --json`), `wanderlan breakout` leaves it out.

### A breakout passes Docker's firewall by itself

- Docker sets the policy of the chain `FORWARD` to drop: on a client that
  runs Docker, the devices of a breakout reached its router but never the
  internet, and only `wanderlan breakout` on that box said why. Where
  Docker's chain `DOCKER-USER` exists (iptables on nftables, Docker's
  default) and Docker's `FORWARD` drops, wanderlan now puts two rules of
  its own there, first: the
  packets out of the routers (`wlbo+`), and into them the answers and
  what a port forward or UPnP port sends there. They go with the last
  breakout or port forward and at the stop. ufw and firewalld still only
  get the warning.

### A port forward moved to another uplink cuts its connections over the old one

- The open connections of a port forward or UPnP port are cut when the
  settings close them, but a move to another uplink (the `uplink` of the
  forward or of the breakout) was not among those: what came in at the
  old uplink stayed open, its answers leaving by the new one. Such a
  connection is now cut too. Only a fixed uplink counts: the interface
  of the default route changing for a moment cuts nothing.

### Unreadable output of nft no longer leaves the port forwards behind

- Output of `nft -j` that could not be read still counted as "no table"
  for the tables of the breakout and of the UPnP ports, and as "none"
  for the flowtable and the firewalls in the way: when the daemon
  stopped, the rules of the port forwards and UPnP ports could stay. It
  is now an error, which the reconciliation reports, and the stop
  removes the tables all the same.

### An interface plugged in later asks for its IPv6 router again

- With a breakout over IPv6, every interface that takes router
  advertisements gets `accept_ra` 2. An interface counted only once it had
  a carrier, so one set up without (a cable plugged in later, a USB
  adapter) got 2 a moment after its carrier came: too late for the router
  solicitation the kernel sends then, and its IPv6 default route waited
  for the next advertisement of its router, up to several minutes. An
  interface now counts once it is set up, and setting one up makes the
  networks look at once.

### UPnP ports wait for an uplink that is missing for a moment

- While the uplink of a breakout with UPnP was missing (a DHCP lease
  renewed), its gateway stopped and its ports were forgotten, also in
  `upnp.json`. When the uplink came back, the open connections of the
  ports were cut and the devices had to ask for them again. The ports now
  wait for the uplink, with their leases: their connections stay, and the
  gateway takes them up again. A port whose lease ends meanwhile goes.

### `wanderlan apply --confirm` also waits when it attaches a trunk port that carries the box

- `wanderlan apply` warns of a trunk port it attaches that carries the
  addresses of the box, its default route or its tunnel packets. With
  `--confirm` it still confirmed such a change at once unless the port
  carried the tunnels of this network; over a port with the box's address
  or default route the tunnels of another network of the box may run.
  `--confirm` now waits for those ports too and names them;
  `wanderlan confirm` keeps the change once everything still works.

### `--dry-run` refuses a change while one waits, and an outdated one

- A dry run said "Would: ..." for a change the daemon then refused: while
  a change made on this box waits for confirmation, and where the
  configuration changed since the command read it (here or at a peer).
  It now refuses both, as the change does (exit code 1). A dry run of a
  first configuration (`wanderlan new --dry-run`) checks the bridge that
  `local.toml` names, as the setup does, and an error there points at
  `local.toml`.

### `wanderlan check --net` is CRITICAL when the daemon goes away

- `wanderlan check --net <name>` answered UNKNOWN (exit code 3) when the
  daemon closed the connection while the network was chosen. Without
  `--net` that is CRITICAL (exit code 2): a daemon that goes away is a
  site that does not work. With `--net` it is CRITICAL now too.

### The stop also ends in time while a speed test runs

- After everything was removed, the daemon still waited for the work it
  runs outside its own tasks, such as a speed test that sends, without a
  limit. That could take it past systemd's 30 seconds, and systemd killed
  it. It now waits only for what is left of the 28 s of the stop.

### A busy network no longer costs the others their UPnP ports at a stop

- At a stop each network writes its UPnP and NAT-PMP ports to `upnp.json`
  for the next start. The daemon asked the networks one after the other
  within one wait of 5 s, so one busy with something else could use it
  all, and the networks after it kept nothing. All networks are now asked
  at once within the same 5 s. Then they get 2 s of their own to end, and
  the log says how long one that did not end had.

### The state files of an older version are no longer writable by the group

- The daemon writes the files of its state 0640, but those an older
  version wrote (0660) stayed so: the tags of the networks for good, the
  others until they were written again. At its start, and when a network
  is added, the daemon now takes the group's write permission from the
  files in its state directories (symbolic links are not followed). The
  configuration files in `/etc/wanderlan` keep their mode.
- What `wanderlan status` says about the files of the box ("WARNING:
  files of the box: …") was found at the start of the daemon and stayed
  so. It is found again when a network is added.

### No symbolic link at the confirmed copy, nor for a new network

- A network with a symbolic link where one of its directories belongs is
  left out, but one at its confirmed copy (`confirmed/` in its state
  directory) was followed: the daemon wrote the copy to the link's target
  and put back what it found there. Such a network is left out now too;
  the default network (which is never left out) neither writes nor reads
  a confirmed copy there, and the warning says why.
- `wanderlan network add` made the directories of the new network through
  a link where `networks` or that directory was. It refuses now ("… is
  no directory of its own"), also where a state directory left behind has
  a link at its confirmed copy (the daemon would leave that network out).

### A site known only by its name may be renamed meanwhile

- A site that knows a peer only by its name (a network written by hand)
  takes the peer's network only if it gives that site the identity of the
  box that answered at its address. A peer renamed meanwhile was refused
  for good (`... its network has no entry of that site with it; not
  used`). Its network is now also taken if its entry with that identity
  has the address it was fetched from.

### A change that is never fetched is refused instead of sent without end

- A site made a client of another one sends that one its changes. While
  the other one did not know the site as its client yet, it answered
  `busy`, also when it would never fetch the site's network: one it had
  rolled back or refused, one that could not be applied there (three
  times in a row), or one that does not replace its own. The site sent
  its change every 5 seconds without end, and nobody was told. The other
  one answers `busy` now only while it fetches that network, and
  otherwise refuses the change with the reason; the site takes it back,
  as before. A change answered `busy` for over a minute is now said once
  in the events of the site.

### A join and the sync also pass a path that loses large packets

- `wanderlan join` waited 40 s and failed with "timeout while waiting for
  …:51821" where the path between the two boxes has less MTU than their
  interfaces (a VPN or tunnel on the way without MSS clamping) and the
  ICMP that says so does not come back: the request and the handshake
  passed, the answer of several full packets (the network) did not. The
  MTU between the two boxes is not known when they connect, so the
  connections of the join and the sync now use the least MSS that every
  path carries, both ways: 536 bytes over IPv4 (packets of 576 bytes),
  1220 over IPv6 (1280, the least MTU of IPv6). The tunnels measure
  their path MTU themselves as before, and the speed test keeps the full
  MSS. The error now says that the request arrived but no answer did.

### `--dry-run` refuses what the change itself would be refused for

- A dry run (`wanderlan apply --dry-run` and the `--dry-run` of the other
  commands) said "Would: ..." for a change the daemon then refused: one
  this site may not make (a site managed elsewhere), one it could not
  sign for the others, or one that takes what another network of the box
  has. The daemon's check of a dry run now makes the same checks as the
  change, and says why it would be refused (exit code 1).

### The terminal UI names only its own unconfirmed change

- The banner "UNCONFIRMED CHANGE" of the terminal UI names what its last
  apply changed, and `a` shows it again. Where that change was confirmed
  or rolled back elsewhere and another one applied (`wanderlan apply`)
  before the UI looked again, the new change got the old name and the old
  review. The name now belongs to what runs while the change waits;
  another change shows the banner without it.

### `wanderlan check` answers UNKNOWN to wrong arguments

- A monitoring check that cannot ask is UNKNOWN (exit code 3). `wanderlan
  check` with a wrong `--net` (or `WANDERLAN_NET`) ended with exit code 1,
  read as WARNING, and with an argument it does not take (`--timeout
  soon`) with clap's 2, read as CRITICAL. Both now print `UNKNOWN: ...`
  (with `--json` as the object) and end with 3; help and version stay as
  they were.

### The stop stays within systemd's 30 seconds with several networks

- At a stop the daemon waited up to 5 s for each network of the box in
  turn, and the removal of what it made could wait without limit for a
  network that did not end. With several networks systemd could kill it
  before it had removed anything (the cleanup after the service did it
  then). All networks now share one wait of 5 s, and the whole stop,
  including the removal, ends within 28 s.

### UPnP ports with short leases come back after a restart

- `upnp.json` keeps the UPnP and NAT-PMP ports of a breakout for the next
  start, but while the daemon runs a renewal is written at most every ten
  minutes. It was meant to be written when the daemon stops too, but
  nothing did: a port with a lease shorter than that could have ended in
  the file by the next start, and its device had to ask for it again.
  Each network now writes the file when the daemon stops.

### The APT repository keeps the indices of the last hour

- The copies of the package indices by hash were meant to stay an hour
  after they were replaced, for an `apt update` that got the signed list
  of a publication just before. `apt-ftparchive` by itself kept only the
  newest three of them, so after a few publications in a row such an
  `apt update` could fail with a missing index. It now leaves the
  removal to the hour of the publishing script.

### `wanderlan apply --confirm` waits when the trunk carries the tunnels

- `wanderlan trunk --confirm` does not confirm a trunk port the tunnels
  run over: bridged, it no longer carries this host's own traffic, and a
  site cut off that way is rolled back only without confirmation.
  `wanderlan apply --confirm` confirmed such a change right away. It now
  waits in that case too and says which port carries the tunnels to
  which sites; `wanderlan confirm` keeps the change once everything still
  works.

### A tunnel that moved to another card is optimized there from both ends

- Between two servers only the one with the smaller identity optimized a
  tunnel by itself. When the tunnel packets of the other one came in by
  another card (a new route, a second uplink), its RPS setting for the
  old card ended, but nothing measured the new one. The box whose card
  changed now starts the optimization of the moved tunnels itself. (A
  server still cannot start one with its client; the client does when its
  own card changes or by hand with `t`.)

### "Press 9" leads to the setup

- A site without a configuration said "Press 6 to start a new network or
  join one" in the overview and in the editing views, and "Setup left.
  Press 6 to return to it." when the setup was left. Since the views have
  their new order, 6 shows the MAC table and the setup is 9. The texts now
  take the number from the view, as does "S in 1" in the settings.

### A new client whose server does not know it as one yet tries again

- A site made a client of another one sends that one its changes. If the
  other one did not have that network yet and still took the site for a
  server (or its uplink), it answered `refused: only a client sends its
  network`, and the site took its change back. It answers `busy` now:
  the site sends it again shortly, and the other one fetches the network
  meanwhile.

### The group reads the state of the daemon but does not write it

- The daemon wrote the files of its state (`signatures`, the confirmed
  copy in `confirmed/`, the marker of a pending file change,
  `upnp.json`, `measured.json`, `direct.json`, the tags of the networks)
  under the unit's umask, 0660: a member of the group `wanderlan` could
  edit them, the confirmed copy a rollback puts back say. They are 0640
  now. The configuration files in `/etc/wanderlan` stay as they were.
- What the daemon finds wrong with the directories of the networks at its
  start (one it cannot make writable by root only, a symbolic link where
  one belongs, a network left out) was only in the log. `wanderlan
  status` says it now ("WARNING: files of the box: …"), as do the status
  line of the terminal UI ("files") and `wanderlan check` (a warning).

### A network in a symbolic link is left out

- A symbolic link where the directory of a network belongs (under
  `/var/lib/wanderlan/networks` or `/etc/wanderlan/networks`) was named
  in the log, but the daemon still ran the network from the link's
  target, and made the `confirmed/` directory there writable by root
  only. Such a network is left out now ("network … is left out: … is no
  directory of its own"), as are all networks besides the default one if
  `networks` itself is a link, and nothing below a link is touched.

### A former control port answers hellos again

- After another control port the old one keeps answering the probes of
  the peers that still send there, but a hello (from a peer that does not
  know this site's identity yet, a network written by hand) got no
  answer there: such a peer heard nothing of this site until its network
  named the new port. The old port now answers a hello too, with what
  this site announces, so the peer fetches the network with the new port.

### A site known only by its name must have the identity that answered

- A site that knows a peer only by its name (a network written by hand)
  fetches the network from the peer's address and takes the identity the
  box there proves. It took the network even if that network gave the
  peer another identity, or none of its own. It now takes it only if the
  peer's entry carries exactly the identity that answered; else it says
  "Cannot fetch the configuration from …: the box there answers as
  identity …, but its network gives that site …".

### The shaper's overhead is read back and put right

- The shaper of a tunnel got the overhead of its encapsulation (54 bytes,
  74 over IPv6) only where the box could read its interfaces at that
  moment, and kept a missing one for good: small packets then counted
  for less than they take. The overhead is now read back from the kernel
  and put right where it differs.

### Unreadable output of nft no longer counts as the old table gone

- Output of `nft -j` that could not be read counted as "no table `bridge
  wanderlan`", which is not looked for again while the daemon runs: what
  1.1.x left in it stayed. It is now an error, and the next round reads
  again.

### An interface that goes away no longer fails the breakout

- An interface that went away while the breakout was put in place (a
  container stopped) failed it with "No such file or directory" at its
  `accept_ra`, again every round. Its sysctls now count as gone with it.
  Only interfaces that are up are taken into account for `accept_ra`, so
  one that is made and still down (a container that starts) no longer
  changes the breakouts.

### An uplink missing for a moment no longer cuts the connections of port forwards

- The open connections of a port forward, of NAT reflection and of a UPnP
  or NAT-PMP mapping were cut whenever the uplink of their breakout was
  missing for a moment (a DHCP lease renewed, a router advertisement run
  out). They are now cut only when the settings close them: a forward
  removed, switched off, narrowed or sent to another device, a mapping
  that closed, UPnP switched off.

### A new network reaches the peers together with its signatures

- A site offered a new network (a change, the claim of its identity, its
  files edited by hand) to its peers a moment before it signed it. A peer
  that fetched it right then got the change without its signature: a
  site written by hand with its name does so at once, with the answer to
  its hello, so with a network written by hand nearly every claim went
  out so. The peer took it over with "not signed as it must be: site …
  has another identity without a signature", which stayed in its
  `wanderlan status` as a warning, or in stage 2 refused it and did not
  fetch it again for a while. The peers now learn of a new network only
  with its signatures.

### The screenshots show the views in their new order

- The images of the terminal UI in `docs/screenshots` and the demo are
  made again (`scripts/screenshots.sh tui` and `gif`): the tabs in the new
  order, the help bar as it is now, the mode of a tunnel in the peer
  window without IPsec, "Settings 8" where the settings are view 8. The
  outputs of the command line (`cli`) are as they were.

### The form of a site sets how the tunnel from here runs

- "Edit site <name>" in the terminal UI (Sites, `e`) has a last field
  "Tunnel from here" for a site this box has a tunnel to: `auto` (direct
  where the other end is reached, else through NAT) or `nat` (always
  through NAT, one flow), only on this box. Saved, it goes into the draft
  (`[tunnels."<identity>"] mode` in `local.toml`) and through the review,
  which names it ("Tunnel to lab through NAT (this box)"), apply and
  confirm. The form opens for such a site also where the rights leave
  nothing else to change, on its first field that can be changed.
- The details of a site say how the tunnel from this box to it runs:
  "Tunnel from here: direct", "through NAT" or "through NAT (set here)".
  `n` in the peer window and "Mode per tunnel" in the settings still set
  it at once.

### The NAT pin of a tunnel is explained by what it does

- The peer window says `Mode  auto   (direct where reached; n pins it to
  NAT)`, pinned `Mode  nat (set here)   (n: back to auto)`. The help, the
  explanation of "Mode per tunnel" in the settings, `wanderlan settings
  --help`, the docs and the example `local.toml` say what `auto` (direct
  where the other end is reached, else through NAT) and `nat` (always
  through NAT, one flow from tunnel port to tunnel port) do, and no longer
  name IPsec, VPNs or kinds of routers as a reason; a speed test before
  and after shows which of the two is faster.
- The hint of `wanderlan perf` for a direct tunnel that leaves by an
  interface without Ethernet names that interface ("leaves by wg0
  (wireguard)") instead of speaking of VPNs, and the verdict of a speed
  test with a tunnel far below TCP no longer names IPsec.

### The views of the terminal UI follow the tasks

- The tabs are in a new order: 1 Overview, 2 Sites, 3 VLANs, 4 Breakout,
  5 NAT, 6 MACs, 7 Log, 8 Settings, 9 Setup (before 4 MACs, 5 Log,
  6 Setup, 7 Breakout, 8 NAT, 9 Settings). The digit keys, the tab bar,
  the mouse, the help and every text and page of the docs that names a
  view by its number follow it; a test checks those numbers, also in the
  first line of the module of each view.

### A network written by hand with names comes up again

- Since the control probes of version 3 and the end of the plain
  `NETWORK` request, two sites that knew each other only by their names
  (the sites of a network written by hand, at their first start) neither
  probed each other nor gave each other their network: no claim of an
  identity got through, and no tunnel came up.
- A site sends a neighbour whose identity it does not know a **hello**
  every 5 s: `WLP3` kind 3, 82 bytes, without a tag, with the identity it
  claims and the revision and fingerprint of its network. Every hello
  from the address of a neighbour gets an answer as large (kind 4) with
  the identity and the announce of the responder. Of a neighbour whose
  identity is not known only what it announces there counts (it starts
  the sync); a hello confirms no identity, answers no request with a tag,
  makes no neighbour reachable and says nothing about a neighbour whose
  identity is known. Once the identity is known, only requests with a tag
  go there.
- A site gives a box that asks from the address of a neighbour it knows
  only by its name (`SYNC`) what that neighbour may see, with the identity
  the box claims: a key that no site of the network has, which it proves
  with the sync tag; it fetches only, nothing it sends is taken. With the
  identity the other answers with, the two sites get each other's claims.

### The note under a speed test says that its frames speed up

- The note under the table of `wanderlan speedtest` (and of the terminal
  UI) said that the frames are sent as fast as the sender can; since the
  speed test paces them it says that they speed up while they arrive.

### A speed test over IPv6 says when full frames are split

- The note of `wanderlan speedtest` (and of the terminal UI) that full
  frames are split outside compared the path MTU with that of IPv4
  (1554): over IPv6 a full frame takes 1574 bytes, and a path between the
  two got no note. `perf` takes at most `PERF_MAX_SECONDS` (30 s) in the
  daemon as on the command line.

### A reload reads the files without converting them first

- `systemctl reload wanderland` (SIGHUP) no longer runs the conversion of
  the files of older versions (`mesh.toml`, the formats with names) before
  it reads them; that runs at the start of the daemon. A file edited by
  hand with names is read as before and written back with the identities,
  only without a copy `network.toml.v1`/`.v2`.

### The terminal UI names an unconfirmed change, follows a join, and a speed test says what it means

- After an apply the banner names what was applied where it fits ("the
  draft (2 changes)", "Commit timeout 2m", "the tunnel to lab through
  NAT"), and while the change waits `a` shows again what the daemon
  changed on the system and its warnings; before, that answer was dropped
  when no review was open (every setting, the trunk ports, `n`). Only the
  review that applies takes the answer, and a second apply waits for the
  first.
- A join in the setup stays on its page ("hq accepted: this site is barn,
  7 sites. Waiting until hq answers its probes (37 s left)") until it is
  confirmed (then the Overview) or rolled back: then the summary again,
  its fields kept, with the ports to open, in the words of `wanderlan join`.
- `wanderlan speedtest` and `S` say what the result means: the busiest
  core of a box as the limit, a sender that could not send faster, a
  tunnel far below TCP with losses (a slow path for its flows: try
  `tunnel-mode nat`), the transport as the limit, an uplink slower one way,
  split frames. Each test shows the one before with the same peer for
  comparison: the daemon keeps the last test per peer (in memory) and
  answers with `previous` (`SpeedtestResult`, the test itself unchanged).

### The help bar says when keys are left out, and settings explain in full

- The bar at the bottom of the terminal UI ends in `? more` when not every
  key fits; the search (`/`) and the draft keys stay before the rest, the
  cursor keys are the first left out. Its keys are closer together (two
  columns less per key). In the Overview it offers what the selected row can do: on a
  neighbour `t`, `S` and `u` (only where it is blocked), on a site `o`;
  `U` while a trunk port is blocked. In the tunnel list of VLANs `t`
  (back to the mappings) stays.
- Settings (`9`): an explanation is no longer cut after three lines without
  a word: the area below the list grows with it, and what still does not
  fit ends in `… ? shows all`; `?` there opens the help at the chosen
  setting, which now explains every setting in full at its end.
- Settings has a "Mode per tunnel" row for every tunnel: `auto` (and how
  it runs now) or `nat`; `Enter` switches it at once, like `n` in the
  details of a neighbour.
- A paste no longer acts as keys (with `a` and `y` in it, it applied the
  draft): the terminal UI asks the terminal for bracketed paste, and the
  pasted text goes into the text field that has the keys, as one line (its
  lines joined by `, `, control characters as spaces), or is dropped with a
  message. In text fields Ctrl-W deletes the word before the cursor,
  Ctrl-K the rest of the line.
- "Changes" (who changes the tunnel of a client) names the port forwards
  everywhere: the forms, the help, `wanderlan manage` and `invite
  --changes`; a client allowed to may open ports of its uplink.
- everyday-tasks.md says how to send a tunnel through NAT and how to
  change the ports.

### wanderlan check for monitoring, and --dry-run and --timeout for every change

- `wanderlan check [--json] [--timeout 10s]`: `OK`, `WARNING` or
  `CRITICAL` with what is wrong, a line per problem, and the exit code of a
  Nagios plugin (0, 1, 2, or 3 for `UNKNOWN`). A daemon that does not run or
  answer is `CRITICAL`, no permission or an unknown network `UNKNOWN`. It
  says the problems in the words of the status line of the terminal UI:
  both come from one place now. Every tunnel down (none taken offline)
  turns the status line red.
- Every command that changes the configuration takes `--confirm`,
  `--dry-run` and `--timeout <duration>`: `--dry-run` prints the diff
  against what runs and what the daemon's check finds (exit code 1 if it
  would be refused; who may change what is checked here too) and applies
  nothing, without waiting for a pending change (`new --dry-run` adds no
  network to the box); `--timeout` gives longer (or shorter) to confirm. `apply` takes
  `--confirm` and `--dry-run` (with files) too. After an apply the commands
  print what changed on the system.
- `docs/cli.md` names `check`, `upnp`, `breakout --natpmp`, `settings
  breakout-fastpath`, `forward list`, `--mouse` and the ranges of
  `--seconds`; a test checks it against the commands and flags of the
  command line. troubleshooting.md has a section on monitoring.

### A speed test in the terminal UI no longer holds up confirm and rollback

- The daemon answers the requests of one connection one after the other: a
  speed test (about 35 s), `P`, `t` and a join in the terminal UI held up
  everything behind it, the countdown froze and a `c` could reach the
  daemon only after the rollback. They run on a connection of their own
  now.
- The peer and VLAN windows ask only for their own traffic per VLAN (the
  request `vlan_traffic` takes `vid` and `peer`), not for every VLAN on
  every port every 2 s (with all VLANs and a few tunnels some 24 000
  entries); `wanderlan vlan <vid>` asks for its VLAN and waits for rates
  only while the daemon has none. Up/Down in the VLAN window go through the
  VLANs of this site. The CLI and the daemon of a box must have the same
  version for it (as always after an update).
- Every part of the diff in the review names the sites (or `network`,
  `this host`) whose lines it changes: the context above a change could be
  that of the next site.
- Closing a review that waits for a change from another site to settle
  (Esc) no longer applies it later, and no longer closes a window opened
  meanwhile with its input.
- The texts that sent to the settings by `8` (NAT since that view came)
  say `9`; a test checks every view number in the terminal UI and the docs.
- While the search of the NAT view is typed, the banner no longer offers
  `c` and `r`.
- The terminal UI no longer keeps workarounds for older daemons (the
  history request given up after an error, MAC entries named by their port,
  "no key (older version)"), and uses the diff of wanderlan-core instead of
  its own copy (one dependency less).

### Commands that only show no longer wait for a pending change

- `wanderlan forward` (and `forward list`), `wanderlan settings` without a
  value, `settings tunnel-mode <site>` without a mode and `wanderlan manage
  <site>` without a value only show: they no longer fail while a change of
  this site waits for confirmation, and no longer wait up to two minutes
  while a joining site or a change from another site is confirmed (like
  `status`, `breakout` and `upnp`). They show what runs, a change still to
  be confirmed included.
- `wanderlan settings <name> <value>` with the value the setting already
  has says "Unchanged" and applies nothing, as `tunnel-mode` and the other
  commands did; it no longer makes a change that must be confirmed.
- `--seconds` of `wanderlan speedtest` (1–10) and `wanderlan perf` (1–30)
  is checked: the daemon measures no longer than that, and the time
  announced was wrong (or overflowed) above it.
- `wanderlan tunnel-vlans <a> <b> all` removes a limit left for two sites
  that no longer have a tunnel with each other (validation warns about it);
  before only editing the file did.
- `wanderlan --net <name> join` resets the network it added only when the
  join did not go through (refused, or rolled back because the inviting
  site did not answer). An error after that (the daemon restarted, no
  confirmation seen in time) ends with exit code 1 and leaves the joined
  network alone.
- The status no longer carries `trunk_traffic`: it was the first entry of
  `trunks`.

### RPS follows a tunnel to its new card and keeps its record in the state directory

- A tunnel whose packets come in by another card now (a route to its peer
  changed, a second uplink) drops out of the RPS decision of the old card
  and is calibrated on the new one; its measurement on the old card kept
  RPS there on, or off, for a tunnel it no longer carried. Only where the
  new card is known, and only the tunnels of the network that moved.
- The record of the RPS values before wanderlan (`rps-before`) is in the
  state directory of the daemon (`--state-dir`, `/var/lib/wanderlan` by
  default; the directory is made where it is missing), and the log warns
  where it cannot be written: without it RPS stayed as set after a crash,
  and the next start took it for set by someone else.

### The daemon takes one lock per box and stops its networks before the teardown

- The lock that keeps a second daemon from running is
  `/run/wanderlan/wanderland.lock`, whatever `--socket` says: a daemon or
  `--cleanup` with another socket took a lock of its own and tore down the
  network of the running one.
- Only the socket directory of wanderlan (the default, or one the daemon
  made) gets group `wanderlan` and mode 0750: with `--socket /tmp/x.sock`
  it took /tmp from everyone else.
- At a stop, and when a network is removed, its controller has stopped
  before the teardown, before RPS is put back and before its files go (an
  aborted one could still change the box or write into its state
  directory). The removal waits 150 s at most for the reset of the
  network, and a reset that removes everything is bounded like a
  reconcile (it held the lock of the box without a limit).
- A change of the files is not applied where its pending marker cannot be
  written (a full or read-only state directory): a restart would have kept
  it as an edit by hand, also one that cuts the box off. Where a first
  configuration from the files is rolled back, the commented templates of
  `network.toml` and `local.toml` come back.
- Warnings are logged once (the events log them already), the one about
  bridge netfilter once per box, not per network; errors of the start go
  to stderr or the journal once.
- At the start the box is read once for both seeds of a run before (two
  full reads per network before, also unconfigured); the MSS rules of
  nftables of 1.1.x are no longer read. The path MTU seeded from the MSS
  of an IPv6 tunnel is no longer 20 bytes too small (it took the overhead
  of IPv4, so the box split sooner until the next measurement).
- `upnp.json` is no longer written for every renewal of a port (two
  fsyncs on a busy box, flash writes on small ones): a change of the ports
  or devices at once, one of their ends only at most every 10 minutes and
  when the daemon stops.
- Wrong invitation codes count per /64 for IPv6, and their warning comes
  at most once a minute, with how many came: from many addresses they
  buried every other event.
- The DHCP watch of a shared switch keeps 4096 clients at most: a device
  that floods requests from made-up addresses no longer fills the memory.
- The rates of the interfaces come from `/proc/net/dev` every 2 s (a full
  dump of the links with all their attributes before; the links only
  while someone watches the VLANs).

### wanderlan perf suggests a larger budget and keeps a speed test apart

- The hint for a round of network work that ran out of time suggested
  `netdev_budget_usecs=4000`: half the default on kernels with HZ=250
  (8000 µs: Debian, Proxmox, arm64), so rounds ran out of time more often.
  It now suggests twice what is set (and `netdev_budget` at least 600 or
  twice), never less.
- While a speed test runs, its drops are hints that say so (its frames are
  more than the way takes, on purpose), and its losses get no advice about
  CUBIC, BBR or the tap device of a VM host. The hint for little traffic
  suggests a transfer between devices behind the trunks.
- The receive queues and RPS of a trunk that is a VLAN interface or a bond
  are those of the cards below it, as `rps_trunk` sets them (it showed the
  queues of the VLAN interface and advice that could not take effect).
- The drops of the backlogs are taken off the drops of all interfaces
  together, once: taken off each one, they hid what another interface
  dropped for reasons of its own.

### The shaper counts the tunnel packets

- **Update every site of a network together:** what a box tells its peer
  it measured through the tunnel is now in bit/s of the tunnel packets.
- wanderlan's cake gets `overhead 54` (74 over IPv6): it takes the
  Ethernet header off each frame and adds outer IP, UDP, VXLAN, the inner
  Ethernet header and the VLAN tag, so it counts the outer IP packets.
  Before, it counted the frames: a TCP ACK of 66 bytes is a tunnel packet
  of 106, so a download's ACKs and a call on a slow uplink overran a
  shaper at 90 % of the capacity.
- What the speed test and the calibration measure is converted to that
  for `shape = auto`; a fixed rate means the same. A value in
  `measured.json` of an older version counted the frames: it shapes about
  3 % lower until the next measurement. A cake already in place keeps its
  options until its rate changes (the unit removes everything before each
  start).

### The speed test paces its frames and counts what arrives steadily

- **Update every site of a network together:** the speed test and the
  calibration speak a new protocol; with an older peer they fail (it
  refuses, or answers something else).
- The frames through the tunnel are paced: at first twice what TCP carried
  that way, twice as fast again while at least 90 % of them arrive (three
  times at most, the last time as fast as the sender can). Sent at the full
  speed of a fast card straight away, a router or policer in front of a
  slower uplink could give way and let through a fraction of what it
  carries otherwise, and `shape = auto` took that. The calibration
  measures TCP each way first (2 s) for the same pace.
- The receiver looks at the count every 10 ms: the rate is what arrived
  per second while the frames came steadily (from a fifth to nine tenths
  of the sending time after the first one), the busiest core that of the
  same time. Before, it was all that arrived until a moment after the end,
  over the sending time: a buffer of half a second on the way added 25 %
  to a calibration run of 2 s (and `shape = auto` shaped above the
  capacity), and the connection and the lift of the shaper lowered the
  share of the busiest core.
- `shape = auto` takes no rate that is less than half of what TCP carried
  the same way where test frames were lost on the way (fewer than 90 %
  arrived: it collapsed under them); the log says so. Where nearly all of
  them arrived, the sender sent no more (single frames cost a box more
  than TCP with its offloads), and the rate is taken.
- A calibration whose shaper cannot be lifted measures nothing (it
  measured the shaper and let the peer's RPS decide by that).
- A box sends test traffic for one peer (TCP and frames towards it) for at
  most 300 s within 10 minutes; a peer holds the RPS of a card for its
  measurements at most 10 minutes in a row (then it waits a minute and the
  others get their turn); the result of a peer's calibration is kept only
  right after it measured with the card, and only rates that can be. A
  peer can still make RPS look worse for its tunnel than it is (it sends
  the frames), which keeps RPS of that card off; `docs/performance.md`
  says so.
- No more ways for older peers: an answer to `rps-*` says whether the box
  has the third setting (no extra measurement with it to find out), one
  `keep-rps` and one `keep-rps-tunnel`, six values in its answer.

### The group wanderlan writes no directory of the daemon, and no link is followed

- The daemon made its directories (`confirmed/` and those of the other
  networks under `/etc/wanderlan/networks` and `/var/lib/wanderlan/networks`)
  0770 under the unit's umask. A member of the group could put a symbolic
  link to a file of root's there (the identity of the box, say), and a
  rollback copied that file to `local.toml`, which the group reads. The
  daemon makes them 0750 now, and takes the write permission of the group
  from those an older version made at its start.
- The daemon follows no symbolic link when it reads its files: a link is
  refused with "it is a symbolic link, which wanderland does not follow".

### Joins speak one protocol and take only identities that are keys

- **Update every site of a network together:** the join protocol is
  version 4, over IPv4 and IPv6 alike (2 and 3 are gone, and with them
  the case for older boxes over IPv6); an inviting site refuses another
  version with "update both sites to the same version". The request must
  carry the identity of the joining box, and the answer names the network
  `network` only (no more `mesh`).
- An inviting site refuses a joining box whose identity is no key: the
  placeholder of a site named by hand (it was added without keys, its
  tunnel without proof, and the next reading of the network gave it
  another placeholder), or a point of small order. A placeholder in the
  network also kept the network out of stage 2.
- A box that takes over the entry of another identity always consents
  with its key; without the consent the join is refused (before, only in
  stage 2).
- A change that brings an IPv6 address no longer waits until every direct
  peer said in its probes that it knows such sites: every site of this
  version does, and the wait refused such a change while one peer was off
  (an edit, files read with SIGHUP, a client's change, a join).

### A site gives its network only to sites that prove their key

- **Update every site of a network together:** the plain `NETWORK`
  request is gone; a site of an older version that does not know the
  identity of a peer gets nothing from a site of this version.
- `NETWORK` answered with the network (a server's whole network, a
  client's view) to every connection from the address of a peer, also of
  a peer with a key. Every box behind the same NAT as a client, or behind
  a server's address, got it without a key. A site now gives it only with
  `SYNC`, to a peer whose identity it knows and that proves its key.
- A site that does not know the identity of a peer yet (a site written by
  hand with its name, as in the sync case of the integration test) takes
  the one the peer answers `SYNC` with; the peer still serves only sites
  it knows.
- Only a client of a site sends it its network (`SYNC` with a body). A
  server or the uplink that did so was merged as if it were a client; it
  gets `refused` now.

### The fingerprint of a network leaves out the comments

- **Update every site of a network together:** the fingerprint of every
  network changes once, sites of this version and of an older one take
  each other's network for another one.
- The fingerprint is made of the content without the revision and without
  any comment: the help at the top of `network.toml`, the names after the
  identities and the note of a placeholder. Every new wording of the help
  (the lines about port forwards, say) changed the fingerprint of every
  network, and two builds on either side fetched from each other every
  second without end. A test pins the fingerprint of a network with every
  field.
- A server or uplink that announces another fingerprint at the same
  revision for the content a site has (a version that computes it
  otherwise) counts as having the same network: no fetch every second.
- The doc of the sync rules says what happens to a rejected network: not
  fetched again for 10 minutes, one that did not fit this site again after
  a change made here.

### The signatures keep the history they need and nothing made up

- A client gets the tombstone of the VLAN limit of the tunnel to its
  server with its view. Without it a client in stage 2 refused for good
  every network of its server after the server removed that limit.
- A tombstone without a change of the network is taken only from a server
  (a client's come with the change that removed the sites below it), and
  only for a site or for the limit of a tunnel between two sites of the
  network. A client could fill the history with tombstones of sites that
  never were and push the real ones out. The parts of a network text are
  sorted out before their signatures are checked, and no more signatures
  are checked than the network has parts plus the history; the signatures
  taken without a change are settled at once (before, only at the next
  change).
- The newer network of another server that replaces a change of this
  site sets back only the parts that change (and the changes of clients
  taken over with it) changed, to no older state than before it. Before,
  any server could set back everything this site and its clients had
  signed by sending a network that does not say what it was made from.
  The parts and their numbers are kept in `signatures` (`changed` lines)
  until a server or the uplink gives this site a network.
- An XEdDSA signature counts only with its scalar below the group order:
  the same signature with the order added checked too, and could go
  around in two forms.

### The path MTU is measured again from its last value

- Every `mtu_probe_interval` (5 min) each end searched the path MTU to
  each neighbour from 576 bytes (1280 over IPv6) up: seven probes and
  their answers on a path of 1500, more behind a smaller hop (each size
  too large waited three times), and a full frame without DF after each
  search. A later measurement now starts at the last result: where the
  path is as it was, two probes tell (that size arrives, one byte more,
  sent once, does not), else the search goes on above or below it. The
  probe of fragments still follows each measurement: a path may begin or
  stop losing fragments with its MTU the same. On a path of 1500 some
  23 KB per pair of neighbours every 5 minutes become about 5 KB.
- `wanderlan probe` (`p` in the terminal UI) searches anew.

### The control probes are smaller and speak one version

- **Update every site of a network together**: the control probes are
  version 3 (`WLP3`), which older versions do not read, nor this one
  theirs. A neighbour of an older version counts as not answering, and the
  log says once per neighbour that it "sends control probes of an older
  version of wanderlan".
- The ports of the sender go under the tag of the request (before: behind
  it, with a magic and a tag of their own, so that older versions took
  them for padding); the reply no longer carries the identity of the
  responder (its tag covers it, so a request sent back to its sender still
  gets no valid answer there). A request without padding is 118 bytes
  instead of 138, a reply 68 instead of 100: a probe and its answer take
  242 bytes over IPv4 instead of 294, every 5 s each way per neighbour, and
  a request costs one HMAC instead of two.
- Version 1 (`WLP1`, without a tag) is gone: a site that no box has joined
  as yet (no identity) is not probed; its requests are answered with the
  identity they claim, as before.
- The flags that told older versions apart are gone: a neighbour counts as
  signing its changes (stage 2 of the signatures waits for it) once one of
  its probes counted, and as knowing sites with IPv6 addresses once it sent
  a request since the start; every version that speaks these probes does
  both.
- `docs/how-it-works.md` describes the probes and their format.

### A request from a former control port no longer ends a direct client tunnel

- After a client moved its control port, a request its old socket sent
  back to its server (with the new ports) counted at the server as a
  test that no longer reached the client: the server took a direct tunnel
  through NAT and back again a few seconds later (after a restart of the
  server: for 20 s or more). Such a request now brings the ports only.
- Whether a peer signs its changes is taken only from a request that
  counts: a copy of an old request (from before an update of the peer)
  could make it look unsigned until its next request.
- The probe of fragments clears DF on the socket of the control probes
  for one packet; a probe task stopped while that packet waited to leave
  left the socket without DF, and every later probe of the path MTU
  measured the largest size. DF now comes back however the send ends.

### Probe answers count for the peer probed, not for their address

- A client whose public address changed (a new one of its DSL or mobile
  line, an IPv6 client that took the public address it has towards its
  server) answered the challenge of its server from there, but the server
  took answers only from the address in the network and dropped it: it
  never learned the client's new place and sent the tunnel packets to the
  old one until the address was changed by hand. An answer now counts for
  the peer that was probed (where the probe went, its sequence number),
  wherever it comes from.
- Two clients behind one NAT: what one of them answered counted for the
  first of the two by identity. Its network version was taken for the
  other's, and while that one was offline its server counted the network
  revision on every 30–40 s.

### Every run of nft has a timeout, and the nftables crate is gone

- Every read of nftables (`nft -j list …`: the tables, the tables of the
  breakout and of the learning, the flowtable, the chains for the status)
  runs within 30 seconds, as the writes did; a hung `nft` stopped the
  reconciliation for good before.
- A round of the reconciliation lists the tables once instead of up to
  four times (the breakout, the port mappings, the learning, the table of
  1.1.x share it; a write of the daemon forgets it).
- The table `bridge wanderlan` of 1.1.x is looked for until it is found
  gone or deleted, then no more while the daemon runs (it was listed
  every two minutes for good).
- The `nftables` crate and the nine crates behind it (three of them
  proc-macro crates) are gone: `nft` is run directly, its JSON read with
  `serde_json`. The package still depends on the `nftables` package for
  the `nft` program.

### A port forward that closes cuts its open connections

- A port forward removed, switched off, narrowed (`from`) or sent to another
  device, and a UPnP or NAT-PMP mapping that closes, now cut their open
  connections in connection tracking (ctnetlink, by their marks). Before, a
  connection that was open kept going until its timeout (days for an
  established TCP connection), past the forward that was gone.
- IPv6 to the /48 of the device's own address stays in the tunnel: the
  global prefixes of the network (its other VLANs, the server site) were
  sent out of the box's uplink with NAT66, where they were blocked at the
  edge of the network. A prefix of the network outside that /48 goes into
  the exceptions.
- A learned IPv6 router is renewed by its advertisements once its time is
  older than an hour: it no longer drops out two hours after it was first
  seen, which sent IPv6 through the tunnel until its next advertisement
  and broke the connections that had broken out.
- The table of the port mappings looks up the address of a packet of the
  uplink (`fib`) only after its protocol, port and state matched, with one
  rule per protocol and breakout instead of one lookup per mapping for
  every packet; the input chain of the breakout looks at the routers once.

### The split of packets leaves short and fitting frames alone

- IPv4 split for a path that loses fragments: a frame shorter than its
  packet says (cut, or a header that lies) is left as it is; before, its
  parts carried copied or zeroed data that the receiver put together as a
  valid datagram.
- The parts of a datagram that was no fragment get an ID of their own
  (random, never 0). Linux sends DF datagrams of a socket without a peer
  (QUIC, DNS, games) with ID 0: the parts of two of them were put together
  wrong at the receiver where one part was lost.
- IPv6: a packet that fits, in a frame with a trailer (padding, the FCS a
  card left), goes on; before, it was answered with a Packet Too Big that
  its sender could not follow (a black hole for full-size segments).
- The ECN and the flow hash of tunnel packets for another host (a macvlan
  of the uplink) are left to their own decapsulator.
- Savings: learning on the uplinks drops frames too short for a keepalive
  before it loads anything (TCP acknowledgements, minimum-size frames); a
  count of the programs adds to the value it found instead of writing it
  back with a second helper; the VLAN rewrite no longer reads the tag
  protocol it already knows. The blocks share their helpers (`be16`, the
  loads, the port match) in `sys/bpf.rs`.

### A BPF probe that fails for the moment is tried again

- The daemon finds out once whether the kernel runs its BPF programs at
  all. A failure of the moment there (no memory on a small board at its
  start, `EAGAIN` from a signal while the verifier ran) switched every
  program off until a restart: no VLAN mappings, no split horizon, no
  breakout, no MSS clamping. Now only a lasting failure is kept; after one
  of the moment the next reconcile probes again.
- A program too large for the jumps of BPF (a trunk port with many VLANs
  that break out, each with many exceptions) counts as refused by the
  kernel, as one the verifier finds too complex: its helper variant
  (smaller) is tried, and for a tunnel the reduced program after that.
  Before, the reconcile stopped at it in every round.
- Gone: `caps::access` and `BpfWay::label` (no callers); `hookgen::program`
  is for the tests only.

### A set of VLANs is a bitmap

- `VlanSet` holds a bit per VLAN ID (512 bytes) instead of a tree of up to
  4094 entries: the sets of all VLANs every reconcile, status request and
  change derives (the VLANs of a site, of each tunnel, of each trunk) cost
  no allocation, a lookup is one bit, an intersection 64 words.
- The VLANs of each tunnel are computed from the tunnel itself, without
  working out (and sorting) all tunnels of the site once more per tunnel.

### A tunnel needs the identities of both sites

- A peer without a key (a site no box has joined as yet, a site of a much
  older version) got a tunnel with a VNI from the two names, which came up
  without any proof of identity; anyone who could reach the tunnel port
  and knew the two names could compute the VNI. Now there is no tunnel to
  such a peer, and the status says why ("no box has joined as site … yet",
  or that this site does not carry the identity of this box yet). Every
  site of a network updates together: a site of a version without
  identities gets no tunnel.
- A network written by hand gets its tunnels once the sites have claimed
  their identities and exchanged them (a few seconds after the start),
  not before with a VNI from the names.
- The GRETAP tunnels (`gt-…`) and the VLAN interfaces of mappings
  (`wlm….<vid>`) of older versions are no longer looked for in every
  reconcile: the cleanup at every stop and start of the service removes
  every interface labelled `wanderlan`, whatever its name. An interface
  of the admin named `gt-…` or `wlm….<vid>` is no longer taken for one of
  wanderlan's (as trunk port, bridge, uplink).

### An IPv6 breakout leaves every interface its router advertisements

- When a breakout switches IPv6 forwarding on, the kernel drops the
  default routes learned from router advertisements on every interface
  whose `accept_ra` is not 2. wanderlan set 2 only on the uplinks it read;
  a second interface with the kernel's own SLAAC (`wlan0`, `wwan0`) lost
  its IPv6 default route while the breakout ran. Now every interface that
  takes them (`accept_ra = 1`) gets 2 and has it put back after, but the
  trunk ports, wanderlan's own (the routers of other breakouts, the
  bridges of further trunks) and the default of new interfaces; and
  nothing changes where IPv6 forwarding was on before.
- The names, marks, tables and MAC address of a breakout no longer depend
  on where the trunks of other tunnels sort in: an own trunk of a client
  whose ports sort before those of the tunnel to the server rebuilt the
  breakout (`wlbo20s1` became `wlbo20s2`) and cut its connections. Only
  the segment of the tunnel to the server breaks out, so it is 0 on the
  default trunk and 1 on a trunk of its own.

### Port forwards leave the ports of the other networks alone

- A port forward of a breakout could take the control or tunnel port of
  another network of the box (its DNAT took that network's sync, probes
  and tracked tunnel packets to the device). The networks of a box now
  keep their order for forwards too: a network whose port a forward of an
  earlier network takes gets nothing (as for any port of an earlier
  network), a forward of a later network that takes a port of an earlier
  one is left out, and the status of that network says which.
- A forward is checked against the ports of its own site by protocol: the
  control port with TCP and UDP, the tunnel port with UDP only (a TCP
  forward on the tunnel port is fine now).
- The port above the tunnel port is no longer reserved: a tunnel through
  NAT sends from its tunnel port only (the kernel takes the range of its
  source ports with an end one above, which it never sends from). A
  tunnel port right below the control port and a forward on the port
  above the tunnel port are fine now. Update every site of a network
  together: older versions refuse a network with such a tunnel port. For
  a control port of 65534 or 65535 the tunnel port that goes with it is
  now the one below (65533 or 65534, was 65532 or 65533): there too
  update every site together.
- `wanderlan join <address>:0` is refused at once (it failed in the
  connect).
- `network.toml` is written with the mappings and tunnel limits of each
  site in one order, also before the fingerprint sorts them.

### A new interface gets its label even when the daemon stops meanwhile

- The kernel takes no alias with a new interface, so wanderlan labels a
  bridge, tunnel or breakout pair right after creating it. Both steps now
  run in a task of their own: a reconcile that runs into its timeout, or
  the stop of the daemon, no longer leaves an interface with one of
  wanderlan's names but without its label, which stopped every reconcile
  after ("was not created by wanderlan") until it was removed by hand. The
  label is set by name in one request; where that fails, the interface is
  deleted again by name. A failed look at a new bridge (whether the kernel
  gave it the counters per VLAN) no longer fails its creation.
- A program whose move between a filter of `cls_bpf` and a TCX link the
  kernel refuses keeps its clsact qdisc too: the old program stays, as
  intended, instead of going with the qdisc.
- After it creates or deletes an interface, a reconcile reads only the
  interfaces again, not everything (the VLANs, the addresses, the tc
  state, the remotes of every tunnel, the breakout with its `nft` calls):
  a server that starts with 30 tunnels no longer reads the whole state 30
  times more. One dump of the addresses gives both families.
- The dumps of interfaces, addresses, bridge VLANs, FDB remotes and tc run
  again when the kernel marks them as interrupted (`NLM_F_DUMP_INTR`: on
  5.15 and 6.1 an interface removed during the dump can make another one
  skip, a trunk port then seemed missing for a round).
- The link watch has a larger buffer, and where it still overflows (a
  burst of containers or addresses) the networks look anew a second
  later, instead of waiting for the periodic reconcile.

### CI compiles each version once and keeps the compiled dependencies

- The integration and systemd jobs install the .deb of the build job
  (the build context `artifacts` of the Dockerfile) instead of compiling
  the release binaries again; the .deb of the commit before, for the
  update and downgrade, is built in a job of its own at the same time as
  the build. A run compiled the amd64 binaries four times, two of them
  one after the other in the systemd job.
- The dependencies are compiled in stages of their own (`check-deps`,
  `build-deps`), whose layers the cache of CI keeps; a new cache mount of
  `target/` starts from them, so CI compiles only the workspace while
  `Cargo.lock` stays the same. On a build box the cache mounts stay as
  they are.
- The checks no longer see `scripts/`, `tests/`, `.github/`, `docker/`
  and `CHANGELOG.md`: a commit that changes only those finds them in the
  cache.
- testnode and systemdnode mount the .deb instead of copying it into a
  layer, and fetch no package lists for it again.
- CI runs on pushes to main and on pull requests (and by hand), no longer
  twice for each push to a branch with an open pull request. A cache that
  cannot be written no longer fails a build. The artifacts are kept a
  week and hold only the .deb, unless a release needs the binaries.

### The acceptance test waits for the tunnel by the status, bench.sh numbers like version.sh

- `tests/repotest/run.sh` waited 30 rounds for an interface `vx-buero`,
  which a site that joined with an invitation never has (its tunnel is
  named after its identity): about 40 s that checked nothing. It now
  waits until `wanderlan status` says the tunnel to buero is up.
- `scripts/bench.sh` numbers a commit with `scripts/version.sh --ref`
  instead of a rule of its own, which went back after a commit that added
  a line `version = …` of a dependency to `Cargo.toml`.

### The APT repository serves its indices by hash

- Every publication rewrote `InRelease` and `Packages(.gz)` under the same
  names, and GitHub Pages caches each file on its own for up to 10
  minutes: an `apt update` right after a publication could get an
  `InRelease` and a `Packages.gz` of two publications and fail with "Hash
  Sum mismatch". The indices are now also under
  `by-hash/SHA256/<sha256>` (`Acquire-By-Hash: yes`), so apt fetches
  exactly the files its `InRelease` names; those of earlier publications
  stay an hour after they were replaced.
- `Release` lists only SHA256, like Debian's archive (no MD5Sum, SHA1 or
  SHA512), and no longer the `Release` of the publication before.

### apt remove leaves no lock file, and postrm forgets versions before 1.1.31

- `apt remove` left `/run/wanderlan/wanderland.lock` (and the directory)
  until the next reboot: the cleanup in prerm runs after systemd removed
  the directory and made it again for its lock. When the cleanup got the
  lock (no daemon runs), prerm removes both.
- postrm no longer removes the pins in `/sys/fs/bpf/wanderlan` on a
  downgrade to a version before 1.1.31. The cleanup of the installed
  version in prerm already removes them where no daemon runs, and a
  running daemon removes its own when it stops.

### The service starts without IPv6 and keeps /sys/devices/system read-only

- On a kernel booted with `ipv6.disable=1` the service never started
  (status 226/NAMESPACE, again every 2 s): the unit made
  `/proc/sys/net/ipv6/conf` writable, which such a kernel does not have.
  It is optional now, like the pins in `/sys/fs/bpf/wanderlan`; the
  daemon itself already worked without IPv6.
- `/sys/devices/system` (CPUs and memory on and off line) is read-only for
  the daemon. The rest of `/sys/devices` stays writable for RPS: NICs
  hang anywhere below it, and systemd takes no patterns.

### A tunnel can be set to always run through NAT

- `[tunnels."<identity>"] mode = "nat"` in `local.toml` keeps the tunnel
  to that site in `nat`: one answered flow from tunnel port to tunnel port,
  whatever the test finds. A direct tunnel sends a flow per inner
  connection, each one way and never answered; IPsec, routers that take
  only answered connections the fast way (MikroTik FastTrack, OpenWrt flow
  offloading) and connection tracking carry those far slower (a client
  tunnel over a site-to-site IPsec: 15–60 Mbit/s with losses direct, an
  even 140 Mbit/s through NAT). `"auto"`, the default, is never written; a
  `[tunnels."<identity>"]` table may hold only `mode`.
- `wanderlan settings tunnel-mode <site> nat|auto`, and `n` in the peer
  details of the terminal UI (a line "Mode" shows it), change it; it takes
  effect at once, without a restart.
- One end of a client tunnel is enough, also against an older version: a
  client set so asks for no test and never says it is reached; a server set
  so tests that client no more and never tells it that the tunnel runs
  direct. What ran direct goes through NAT with the next reconcile and is no
  longer kept as direct for the next start. Between two servers the end set
  so sends from its tunnel port to the address of the other one (no
  learning); set it on both.
- `wanderlan status` says `nat: through NAT (set here)`, the status carries
  the setting (`tunnel_setting`), and `wanderlan perf` suggests `nat` for a
  direct tunnel that leaves by a VPN interface. The status of a client
  whose server is set so says that it may be set to nat there.
- Older versions refuse a `local.toml` with `mode`: set the tunnels back to
  `auto` before a downgrade.

### Every open question is decided

- `docs/OPEN-QUESTIONS.md` is gone: what was built is in the blocks
  below (IPv6 as transport, signed changes, the name of the bridge, RPS
  without the cores of the card's interrupts, the loop guard that warns
  first, the link watch, the programs of others before wanderlan's, the
  BPF programs without `CAP_PERFMON`, the clsact record, the scripts of
  the package), what was decided against or left as it is is in
  `docs/design-decisions.md` with its reasons.

### Changes are signed by the site that makes them

- Every site signs each part of the network it changes with the key of its
  identity (XEdDSA with the X25519 key, no second key): the VLANs and
  settings of the network, where a site is and its removal, its name, its
  ports, its tunnel (VLANs, mappings, breakouts, port forwards, online
  state, "Changes"), its own VLANs, each tunnel limit, an identity change.
  The signatures travel as `# wanderlan: sig` header lines with the
  network, which older versions skip; the fingerprint stays the same.
- Every site checks a network it takes over, also from a server: each part
  that changed must be signed by a site that may change it, and not be
  older than the signature it has (numbered at most the revision it comes
  with); its uplink, or a newer network that replaces a change made here,
  may set it back to an older signed state only. A site signs only what it
  changed itself and parts never signed before. Before, a server took what
  another server sent unchecked, so root on one server could give another
  server's client a key of its own. A server still changes the other
  servers and the VLANs of the network, and may make another server its
  client; the signatures protect identities, ports, names and the clients
  of other servers.
- Two stages, so that mixed versions keep working: first every change is
  signed and checked, and what is not signed as it must be is only
  reported (log, `wanderlan status`); once every site has an identity,
  says in its probes that it signs (a flag older versions ignore) and every
  part is signed, a site takes only signed changes. `wanderlan status`
  shows the stage; the signatures are kept in
  `/var/lib/wanderlan/signatures`.
- A site gets another identity from its old key or with a join, and the
  joining box consents with its new key (asked by the inviting site;
  older versions cannot). A client joins again through its server once
  only signed changes count (another server refuses the join and says
  so); a server through another server. Two changes made at once are put
  together part by part, the newer signature winning where both changed
  the same.
- `wanderlan site remove <server> --with-clients` removes a server that is
  gone for good together with its clients, which join again as new sites;
  a server may remove another server's clients only so. The terminal UI
  shows the stage of the signatures in its header.

### The tunnels run over IPv6 where the sites have IPv6 addresses

- A site's address may be an IPv6 address. Both ends of every tunnel have
  the same family, so a network runs over IPv4 or over IPv6 (the servers
  share one, the clients join over it). `network.toml` takes both and
  writes IPv6 as RFC 5952 has it; link-local, IPv4-mapped, multicast,
  loopback and unspecified addresses are refused, and so is a tunnel
  between the families.
- `wanderlan join [2001:db8::1]:51821 <code>` (without a port also without
  brackets), `wanderlan new --address`, `wanderlan site add` and `site
  address`, the setup and the site form of the terminal UI take IPv6
  addresses; the invitation shows the command with brackets where a port
  follows. A join over IPv6 speaks version 3 of the join protocol, one over
  IPv4 version 2 as before; the joining box gives its public address, not
  a temporary one.
- Older versions cannot read a network with an IPv6 address (they refuse
  it in their log and keep the last one). Every probe now says that its
  sender knows such sites (a flag older versions ignore); a change that
  brings an IPv6 address (an edit, files read again with SIGHUP, a
  client's change, a join) is refused with "update <site> first" while a
  peer whose address is still IPv4 has not said so; files refused so leave
  the network in effect as it is.
- Over IPv6 every site listens on its address and its probes, sync and
  speed tests leave from there; the VXLAN interfaces send from it (`local`)
  and take packets without a UDP checksum. A client whose address is not
  on the box any more (a new prefix of its provider) takes the public
  address it has towards its server instead, for all of it, and its server
  finds it there as it finds a client behind NAT; the status and the log
  say so. A server keeps its address. The path MTU is searched from
  1280 to 1574 bytes, the MSS takes the 20 bytes of the longer outer header
  into account (1386 on a path of 1500), and `fragments = "auto"` splits
  the packets inside towards every peer whose path is smaller than a full
  frame: no router fragments IPv6.
- The exceptions of connection tracking of a network over IPv6 are in the
  table `ip6 wanderlan`; the uplinks of a box with a tunnel over IPv6 also
  count with a global or unique local IPv6 address, and their programs look
  at tunnel packets over IPv6 (`v6`). A client behind a stateful firewall
  of IPv6 is reached like one behind NAT; UPnP and NAT-PMP stay IPv4.
- The address columns of the status and of the terminal UI are as wide as
  an IPv6 address needs, and an endpoint of IPv6 is written with brackets
  (`[2001:db8::1]:51822`). The setup offers the global and unique local
  IPv6 addresses of the box too (not temporary or deprecated ones), after
  those of IPv4.

### Port forwards of a client, in a NAT view of their own

- A client forwards ports of its uplink to devices of its VLANs, as a
  router at home does it, with or without a local breakout:
  `forward = [{ vlan = 30, proto = "tcp", port = 443, to =
  "10.30.0.5:8443" }]` at the site; TCP, UDP or both, one port or a range
  (a range keeps its numbers), optional a name, only some senders
  (`from`), the uplink it comes in at (default: that of the breakout of
  the VLAN, else the default route), NAT reflection (on by default) and
  on/off. IPv6 devices only with a breakout of the VLAN. Only clients: a
  server has the gateways (a forward of a server is ignored with a
  warning, and a site made a server loses its forwards). Who changes the
  client's tunnel decides.
- Without a breakout the device sees the box (192.0.0.8) as the sender,
  so its answers come back; with one the real sender where the breakout
  reaches it. The box has a router in such a VLAN for the forwards only:
  it forwards nothing the devices start, and the programs of the trunk
  ports send it only what goes to 192.0.0.8.
- NAT reflection: with a breakout the devices of the VLAN reach a forward
  by the public address of the box too; without one through the gateway
  of the network and the internet.
- The terminal UI has a view of its own, NAT (`8`; Settings is `9` now):
  the forwards of the clients grouped by tunnel, for this site whether each
  is open, the uplinks of the box with a hint where one has only a private
  address (forward the port at the router in front too). `n`, `Enter`,
  `Space` (on/off), `d`. On narrow terminals the tabs lose the space after
  each.
- `wanderlan forward` lists, adds, removes and switches them;
  `wanderlan status` shows those of this site.
- The ports of forwards are never given to UPnP or NAT-PMP (a port a device
  opened that a new forward takes closes); their established connections
  take the fast path.
- Sites of an earlier version do not read a network with `forward`: update
  all sites first.

### The programs of the uplinks are ready for tunnel packets over IPv6

- Not usable yet: the tunnels still run over IPv4 (site addresses,
  sockets, the VXLAN interfaces and nftables follow). Until a box has
  tunnels over IPv6 the daemon builds the programs of its uplinks without
  the parts for IPv6, as before.
- Learning where the clients behind NAT are takes keepalives over IPv6 as
  `ip6_rcv_core` lets them through: version 6, the payload within the
  frame, UDP right after the header (one behind an extension header is not
  learned), for this host, no VLAN tag but one of VLAN 0, a source that is
  no multicast, loopback or IPv4-mapped address.
- The map of the learned endpoints (`wl_learn`) has keys of 24 bytes for
  both families, the source of a packet over IPv4 mapped
  (`::ffff:a.b.c.d`). The map is not pinned: every daemon makes its own and
  loads the programs that learn into it anew, so after an upgrade or a
  downgrade no program writes keys of the other layout into it. The daemon
  reads an endpoint over IPv6 but uses it only once tunnels can take one.
- Clearing the flow hash of the tunnel packets (`rps_tunnel`) and carrying
  their ECN into the tagged frames inside work over IPv6 too: the ECN bits
  of the traffic class are combined as RFC 6040 says and cleared outside;
  no checksum of IPv6 covers them (the pseudo header of UDP neither), the
  NIC's checksum over the frame follows.
- An IPv4 frame costs the programs what it cost before: the code for IPv6
  is reached through the comparison of the protocol only (a keepalive that
  is learned four instructions more, for the longer key). A program with
  the parts for IPv6 says `v6` in its name.
- Kernel tests of the new ways, among them a tunnel over IPv6 whose UDP
  checks the checksums. Over IPv6 every kernel tested leaves the ECN of a
  tagged frame as over IPv4 (16 of 64 cases not as RFC 6040 says without
  the program).

### The bridge of the default trunk can have another name

- `bridge` in `local.toml` names the bridge of the default trunk and its
  tunnels (`br0` by default), for a box that has a `br0` of its own.
  `wanderlan settings bridge <name>` and the Settings of the terminal UI
  change it. A new name makes a new bridge and removes the old one: the
  trunk and the tunnels are off a bridge for a moment, the review warns
  about it and the log says why the old one goes.
- The name is checked: at most 15 characters, none that wanderlan gives
  its other interfaces (`wl-…`, the tunnels, the breakouts), not a trunk
  port, not the uplink of a breakout.
- The setup (a new network, a join) keeps a `bridge` that `local.toml`
  already has, so it can be set before on such a box. A `br0` of someone
  else stops the configuration with an error that names the setting.
- The status carries the name (an older daemon sends none: `br0`); the
  command line and the terminal UI take it from there. They tell
  wanderlan's bridges from others by their alias, whatever their name.
- Only the default network of a box has this bridge; further networks
  bridge their trunks in `wl-<trunk>` as before. The names of the tunnels
  stay as they are (see the project decisions).

### The calibration also measures RPS without the cores of the card's interrupts

- With `rps_transport` or `rps_tunnel` = `auto`, a card with interrupts of
  its own is measured with a third setting: RPS on over the cores without
  those that take its interrupts (the IRQ cores). That core runs the NAPI
  poll of the card and is the busiest anyway; without it in the mask it
  hands on all of its frames.
- The IRQ cores come from the MSI interrupts of the card
  (`device/msi_irqs`), or without MSI from the lines of `/proc/interrupts`
  named after it (a Pi), with `/proc/irq/<n>/effective_affinity_list` (else
  `smp_affinity_list`); an interrupt that comes less than 1 % as often as
  the busiest of the card does not count. For a VLAN interface or a bond
  the cards below it count, for a tunnel interface those of its transport.
- No third setting where there are no interrupts of the card's own (a veth,
  a card on USB) or where they go to every core: the calibration measures
  off and on only, as before. With it, a calibration takes half as long
  again.
- A card keeps it only where it got at least 10 % more than what it keeps
  without it, no tunnel at least 10 % less, and every tunnel of the card
  measured it. Where irqbalance moves the interrupts, the mask follows them
  with the next round of the daemon.
- The protocol of the speed test has `rps-noirq`, `keep-rps-noirq` and the
  same for the tunnel interfaces, a third value in the note of `keep-rps-*`
  and in the answer. An older peer answers `NO` to them: it is measured
  with off and on only, and it is sent two values. An older box that
  calibrates with a newer one sends two values, which keeps the newer one's
  card from the third setting until a newer peer measures that tunnel
  again.
- `wanderlan tune` shows what each box received with each setting and says
  `RPS on without IRQ cores` where it was kept (new fields `noirq` and
  `noirq_bps` of the result, left out where not set; an older client reads
  it as on); so do the status, the log and the terminal UI. `wanderlan
  perf` names the cores it leaves out.

### An empty clsact qdisc of someone else stays

- Where the programs hang on cls_bpf, the clsact qdisc of an interface
  went with the last of them where nothing else was on it, also one other
  software had added (on an uplink, say). Now only a qdisc wanderlan added
  goes: it adds one only where there is none, and notes it in
  `/var/lib/wanderlan/clsact` with the interface, its index and the boot.
  The reconcile, the teardown at a stop and `wanderland --cleanup` remove
  a qdisc only where the record of this boot names it with that index; a
  record of another boot is discarded, an entry whose qdisc is gone drops
  out. A daemon after a crash and the cleanup know what the daemon before
  added. A reset keeps the record (it belongs to the box, as
  `rps-before`).
- The qdiscs an older version added are in no record: one it left behind
  stays, empty (it does nothing). On TCX links wanderlan adds no qdisc,
  as before.

### A refused program of a tunnel leaves its split horizon in place

- The program of a tunnel of a site that passes VLANs on between servers
  carries the split horizon together with the MSS clamping, the splitting
  of packets and the DHCP rewrite. Should the kernel's verifier refuse it
  (none of the tested ones does), the reconcile no longer stops: the
  tunnel gets a program with the split horizon alone (and the drops of a
  local breakout), and its port loses `isolated` only once that is in
  place, as before.
- The log says it once, and `wanderlan status` (Kernel) and Settings
  (`8`) of the terminal UI: "The program of the tunnel to heim (vx-heim)
  was refused by the kernel; only its split horizon is loaded (no MSS
  clamping, splitting or DHCP rewrite on it)". The refusal counts for the
  rest of the run of the daemon; a change of what the program does tries
  the whole of it again. Refused too, the split horizon stops the
  reconcile as before.

### The status names programs of other software that run before wanderlan's

- A program or filter of other software that runs before a program of
  wanderlan on its hook keeps the frames it lets pass (`TC_ACT_OK`,
  `TCX_PASS`) or drops from it: no VLAN mapping, split horizon or MSS
  clamping for them. `wanderlan status` (Kernel), Settings (`8`) of the
  terminal UI and the log (once) say so per interface and direction, and
  `wanderlan status` and `wanderlan kernel` list them below the program
  (`after other software: …`).
- On TCX: the TCX programs before its link, by id (`TCX program 42`; a
  name needs `CAP_SYS_ADMIN`). On cls_bpf: every TCX program on the hook
  (they run before every filter of tc, also where the programs of
  wanderlan hang on cls_bpf on a kernel with TCX) and the filters at a
  lower priority than `0xc200`, by name and priority (`cil_from_netdev
  (tc pref 1)`). Not wanderlan's own: the counter of a speed test and the
  filters of the switch check, the filters older versions left.
- `bpf_programs[].before` in `wanderlan status --json` and `programs` of
  `wanderlan kernel --json`; an older daemon sends none, an older client
  ignores it (the note comes as a kernel note all the same).

### The BPF programs never take CAP_PERFMON and write only through helpers

- Where the kernel takes programs that read the frames directly only with
  `CAP_PERFMON` (5.15 and early 6.1, Raspberry Pi OS 11), they read them
  through helpers instead. The daemon no longer raises it while it loads
  such a program: what the verifier took so, it left without its
  hardening against Spectre (variants 1 and 4). `wanderlan status` and
  `wanderlan kernel` say so, with the verifier's reason.
- The unit grants no `CAP_PERFMON` any more, and the daemon drops it at
  its start should an override grant it: neither its threads nor the
  processes it starts (`nft`) have it.
- The direct variant reads the headers directly and writes the frame
  through helpers, as the other one does: the breakout of a trunk port
  rewrites the MAC for the router with `bpf_skb_store_bytes`. A program
  that wrote directly got a prologue from the verifier that copied every
  cloned frame (a flood of the bridge, a tap such as tcpdump) before it
  ran, whether it wrote it or not, about 95 ns per such frame on x86; the
  helper copies only a frame it writes. The probe at the start checks
  direct reads only.
- The programs of the breakouts of trunk ports get new hashes: a daemon
  that starts replaces them in place. `bpf_access.way` of the status is
  `direct` or `helper`; the `direct_perfmon` of an older daemon is shown
  as before.

### A new interface or address makes the networks reconcile at once

- The daemon watches the interfaces of the box and their addresses
  (RTNLGRP_LINK, RTNLGRP_IPV4_IFADDR, RTNLGRP_IPV6_IFADDR), one watch for
  the box: a change that settled for a second makes every network
  reconcile. A PPP or WireGuard interface made anew gets its program (the
  learning behind NAT) within a second or two, not only with the periodic
  reconcile up to 30 s later.
- What does not count: wanderlan's own interfaces (the bridges, the
  tunnels, the breakouts), what changes while a reconcile changes the box
  and a second after, and what is no change (an address renewed, a link
  message with the same state).
- If the kernel refuses the watch, the log says so once and the periodic
  reconcile does it as before.

### An update or a downgrade removes what a dead daemon left

- The package runs `wanderland --cleanup` before an update, a downgrade
  or a deconfigure too, not only before a removal, while no daemon runs
  (the version installed so far, which knows all it built). A running
  service is left alone (its lock would refuse the cleanup anyway): it
  removes everything itself when it is restarted.
- A downgrade to a version before 1.1.31, which knows neither the TCX
  links nor their pins, removes `/sys/fs/bpf/wanderlan` afterwards where
  no `wanderland` runs: after a crash its programs on filters of cls_bpf
  would otherwise run after the stale links (the VLAN rules twice).

### The loop guard warns about one moving address, and blocks only a loop

- One MAC address that moves between a tunnel and the trunk (or two
  tunnels, or two trunk ports) 20 times within 10 s while the others stay
  put is most likely the same address at two sites (a cloned VM): the
  guard only warns, naming the address, its VLAN, the ports and the peer
  ("the same MAC address at two sites? If it is a loop, more addresses
  will follow and the port is blocked"), once in 10 minutes per address.
  `wanderlan status` and the overview of the terminal UI name it for 15
  minutes (`suspect_macs` in `--json`; an older client ignores it).
- A loop moves every address that sends a broadcast: 3 addresses that move
  5 times each within 10 s, or 1000 moves of all addresses together (also
  of one), shut the port down as before, with the same hold-off of 30 s.
- How it works said 5 moves within 10 s; it was 20.

### Decisions on six of the open questions

- Documentation only, no change of behaviour. `docs/design-decisions.md`
  has new entries, and the pages where it happens say it.
- The differences of the BPF programs from the nftables rules of 1.1.x
  (MSS clamping, the quirks and the router map of the breakout, learning
  the clients behind NAT) are the known behaviour, described in How it
  works and Local breakout.
- The bridge and the VXLAN devices of the kernel stay: a prototype in BPF
  gained nothing on TCP or lost up to 19 % (no GRO without a VXLAN
  socket); the numbers are in the entry.
- Raspberry Pi OS 11 is not supported (no VLAN filtering in the bridge of
  its kernels); its kernels stay in `scripts/pi-kernels.sh`.
- RPS of the tunnel interfaces stays calibrated on top of the transport's.
- The ECN of tagged frames stays in wanderlan's program of the uplinks;
  what it does not handle is listed.
- The gap of a millisecond when a program with VLAN rules moves between
  TCX and cls_bpf stays: no second variant of the code.

### The documentation: a short README with pictures, the details under docs/

- The README is a short page: a banner, badges, a demo of the terminal UI,
  what wanderlan is for, its features with a link each, a diagram of how
  the sites connect, the requirements, the installation (the APT commands
  as before, so `verify-apt.yml` and the repository test still run them),
  the quick start and screenshots of the terminal UI and the command line.
- What it said in detail is under `docs/`, nearly word for word, a page per
  topic: installation (the kernel, versions, what the package installs, the
  network managers), concepts, local breakout, everyday tasks,
  configuration, how it works, performance, terminal UI, command line,
  troubleshooting, project decisions, development and releases.
  `docs/README.md` lists them, with the open questions.
- Links between the pages lead to the sections they name; "see below" and
  "see Troubleshooting" have become links too.
- The package installs the pages to `/usr/share/doc/wanderlan/docs/` beside
  the README, so its links work on a box too; the unit names them as its
  documentation.

### `wanderlan perf` says what the network cards can take over

- `wanderlan perf` names, per interface the tunnel packets leave by, what
  the network cards below it take over: whether they segment tunnel
  packets (tunnel TSO, also with an outer UDP checksum) and whether the
  tunnel port is in their table of UDP tunnel ports (inner checksums,
  spreading by the inner flows). A VPN (WireGuard, tun, PPP), a virtual
  interface of a container and the cards below a VLAN interface, bond or
  bridge are told apart.
- Advice only where it helps: a port table without the tunnel port (it
  may be full, `ethtool --show-tunnels`), tunnel offloads offered but off
  (`ethtool -K`), a virtio device of a VM whose host does not segment for
  it (a guest kernel 6.18.y or 7.1+; in Proxmox `host-tunnel=1`).
- A card that segments tunnel packets only without an outer UDP checksum
  is reported as segmenting, with the note that wanderlan leaves the
  checksum off on its tunnels. `ethtool -K` is advised only where it
  helps: a VLAN interface, bond or bridge asks for the tunnel offloads
  also where the card below lacks them (`off [requested on]`), and a
  Raspberry Pi or NanoPi R2S with a VLAN uplink is told it has no tunnel
  offloads, as without the VLAN.
- Read with the ethtool ioctls and ethtool's generic netlink, by hand: no
  new dependency, no capability. `wanderlan perf --json` has it in
  `offloads`; an older daemon sends none, an older client ignores it.
- The README has a new section, Hardware acceleration: what network cards
  take over where, and why wanderlan uses no tc flower, switchdev or XDP.

### Tunnels over an Ethernet underlay carry an outer UDP checksum

- A tunnel whose packets leave by an Ethernet interface sends a UDP
  checksum outside (they were all made without one). The NIC computes
  it; the NIC of the other end checks it, and the kernel there takes the
  sum over the whole packet from it, so the checksum of an inner TCP
  segment needs no pass over its data of its own (macb on the Raspberry
  Pi 5, stmmac and r8152 on the NanoPi R2S, virtio on a plain underlay).
- Through WireGuard, PPP or tun it stays off: WireGuard would compute it
  in software and gains nothing on the way in. So it does while the route
  to a peer is not known yet. A tunnel keeps what it was made with until
  it is made anew (every stop removes the tunnels), also when its
  underlay changes.
- Sites with older versions work with it: IPv4 takes tunnel packets with
  and without a checksum alike. Only the ECN of tagged inner IPv6 packets
  from a newer site is left to the kernel at an older one (which loses it
  for tagged frames), as before for every packet with a UDP checksum.
- The ECN of the outer header also reaches an inner IPv6 packet in a
  tunnel packet with a UDP checksum (the checksum is updated with it).
- Not where the network card segments tunnel packets only without an
  outer UDP checksum (`tx-udp_tnl-segmentation` without
  `tx-udp_tnl-csum-segmentation`, also a virtio device whose host offers
  only that): with it the CPU would segment them instead of the card.
  What the cards take over is read again every 10 minutes; a tunnel keeps
  what it was made with.

### The local breakout takes a fast path for its connections

- Established connections of the devices of a local breakout take a fast
  path: a flowtable of nftables in the table of the breakout forwards
  their packets between the uplink and the router, past connection
  tracking, routing and filtering (in software; published numbers put it
  at about 2.8 times the forwarding per core). A connection enters it only
  once it is established and every forward chain of the box (its own,
  iptables, Docker, ufw, firewalld) has let it through; ports opened by
  UPnP or NAT-PMP never take it. The BPF programs still see every packet.
- The trade-off: such a connection passes the other firewall rules of the
  box no more until it ends or has been idle for 30 s; a rule added
  meanwhile reaches it only then. A change of the breakout (an exception,
  the uplink, UPnP) or of the setting writes the table anew and takes
  every connection back to the full way at once.
- IPv6 answers find their way back to the router through a routing rule by
  the interface out (`oif wlbo<vid>`, protocol 87), one per router and
  family.
- `breakout_fastpath = "off"` in local.toml (`wanderlan settings
  breakout-fastpath off`, or Settings `8`) turns it off; on by default.
  `wanderlan breakout` says whether it is on and why not. It needs
  `nf_flow_table_inet` and `nft_flow_offload`, which `wanderlan kernel`
  lists; without them the breakout works as before. Up to kernel 6.15 a
  flowtable that lost an interface which came back is written anew.
- A connection in the fast path sends straight to the MAC address of the
  gateway, past routing, so the kernel would not notice a new one: a new
  gateway of the uplink (by DHCP, a new default route) or a new MAC
  address of it (another router with the same address) writes the table
  anew within one round of the reconciliation, and every connection takes
  the full way to the new one at once.

### A tunnel that is measured keeps its mode until the measurement ends

- A client tunnel that its test finds direct (or no longer direct) is
  made anew in the other mode. Where that happened while a speed test or
  a calibration measured through it, the interface went away under the
  measurement and it failed ("No such device"), which an automatic
  calibration right after a tunnel came up could meet. The change now
  waits until the measurement ended (from either end); the two modes
  carry each other's frames meanwhile.

### One implementation of the settings

- `wanderlan settings` and the Settings view (`8`) read, check, write and
  show the settings of this site with one implementation
  (`wanderlan_core::config::settings`), so they no longer disagree.
- A fixed MSS is 536 to 1460 everywhere, as documented:
  `wanderlan settings mss` refuses anything else at once (it took 1 to
  65535 and left the rest to the daemon), and the form says so while it
  is typed.
- `wanderlan settings` shows `mtu-check off (fixed MSS)` when the MSS is
  fixed, and whether the tunnel port follows the control port or is the
  network's, like the terminal UI. The terminal UI marks the settings of
  this host that are at their default with `(default)`, like the command
  line.
- The exceptions of a breakout are separated by commas or spaces in
  `--except` as in the form (the command line took commas only); the
  form takes `none` too.

### Builds leave the worktrees out

- The Docker builds no longer take `.claude/` (the git worktrees of
  parallel work, each a copy of the repository with its own `target/`)
  nor any nested `target/` into their context. Every build of the
  checks, the package and the tests copied them into its image before,
  tens of gigabytes each time.

### The daemon in modules

- The controller of the daemon is split by topic into modules (sync, join,
  change, status, calibration, publish); what the sync knows is kept
  together and a reset starts it anew in one step. Nothing changes in what
  the daemon does.
- The probes and the sync keep serving at former control ports with the
  same code; those listeners now also end when their service is aborted.

### The terminal UI in modules

- The logic of the terminal UI (`tui/app.rs`, about 5 000 lines) is split
  into modules by concern: its types, the connection, the daemon's
  answers, measurements, rights, rows, applying, the windows, the forms,
  the mouse and the keys of each view (`app/keys/`). Nothing changes in
  behaviour.

### The command line in modules

- The command line of `wanderlan` (`cli.rs`, 3 600 lines) is split into
  modules: the arguments, editing and applying the configuration, one
  module per group of commands (`cli/cmd/*`), and `report.rs` for the
  text the command line and the terminal UI share. Nothing changes in
  what it does.

### Network managers leave wanderlan's interfaces alone; a trunk with the box's address is warned about

- The package brings drop-ins for NetworkManager
  (`/usr/lib/NetworkManager/conf.d/90-wanderlan.conf`) and
  systemd-networkd (`/usr/lib/systemd/network/10-wanderlan.network`): the
  bridges of further trunks, the tunnels and both ends of the breakouts
  are unmanaged there. A catch-all of an image no longer puts DHCP on
  them. They take effect at the manager's next start; a file of the same
  name in /etc replaces them.
- Neither names `br0`: an admin's own `br0` keeps its configuration, and
  the box its management access. NetworkManager's patterns cannot tell
  the tunnels named after identities from other names of 15 characters,
  so it gets only the fixed prefixes; it leaves those tunnels alone
  anyway.
- Where dhcpcd runs for all interfaces (Raspberry Pi OS 11) and
  `/etc/dhcpcd.conf` does not keep it off wanderlan's interfaces,
  `wanderlan kernel`, the log and the status name the `denyinterfaces`
  line to add, without `br0`, where the box's own address may be. The
  package does not edit the file.
- A trunk port that has the box's addresses, its default route or the
  tunnel packets is warned about before it is attached to the bridge: in
  the review of a change, in the answer of `wanderlan` to an applied
  change (the first configuration of a box, or one after a reset, too),
  and once in the log. As a bridge port it carries none of that,
  and the box may be cut off until an unconfirmed change rolls back. A
  warning, not an error.

### The status costs less with many clients; a reconcile reads the links once

- The status reads the BPF programs, their counters, the shapers and the
  IPv6 routers of a breakout at most once a second, for every client of
  the API together, and again at once after a reconcile changed
  something. Whether a counter belongs to this daemon and which VLANs
  break out come from that one read, not from a netlink request per port.
- A reconcile keeps the links it saw last: the loop guard, the status and
  the API take them from there, so a round reads the links once (where
  the routes to the peers lead to an interface it does not know, it reads
  them again). The routes to the peers are asked once per address and
  kept for a second; clients behind one NAT share one.
- The network a peer gets, and the view of each client, are made once per
  confirmed network and what it was made from, not every time the probes
  and the sync are told something. With many clients this was the
  costliest part of the daemon.

### Frames with an 802.1ad tag pass the VLAN mappings untouched; a reconcile looks only at wanderlan's interfaces

- The VLAN mappings of a trunk port act on 802.1Q tags only, as the
  flower rules of older versions did. A frame with an 802.1ad (QinQ)
  service tag of a mapped VLAN was translated or dropped; it now passes
  untouched.
- Splitting packets too large for the path tells its own copies from
  frames with a trailer (padding, the FCS a card left) exactly: a copy has
  a fragment offset and carries exactly the payload of the parts before
  its own. A real fragment with a trailer was cut right after its IP
  header and corrupted; a packet with a trailer was never split. Both are
  now cut to their packet and split as any other. GSO packets are told by
  their segment size, as those of a tap, vhost or veth may not count their
  segments yet.
- The programs with VLAN mappings and those that split packets change
  with this, so their hash changes: the update replaces them in place.
  The other programs stay as they are.
- A program too large for the jumps of BPF (many VLANs that break out,
  each with hundreds of exceptions) is refused with a reason before it is
  loaded, and the reconcile reports it. Before, its jumps were cut short
  silently.
- A reconcile reads the tc filters only of wanderlan's interfaces (trunk
  ports, tunnels, breakouts, the ports of its bridges, the uplinks) and of
  those where something of it was found; those of every interface the
  first time after a start and every ten minutes, which finds what older
  versions left on an interface that is no longer wanderlan's. Hosts with
  hundreds of container interfaces no longer pay for all their filters in
  every round. It asks only its own VXLAN interfaces where they send to:
  one of flannel or Cilium that goes away meanwhile no longer stops it.
  The hash of a program is computed once per spec, not several times per
  round.
- The table `ip wanderlan` is looked for every five seconds: after `nft
  flush ruleset` (a reload of nftables.service) its exceptions of
  connection tracking come back within seconds, not minutes.
- The loop guard forgets addresses not learned for ten minutes, also
  where the deletions from the FDB were lost: it no longer grows.
- `wanderlan kernel` names `nft_fib_ipv4` for skipping connection
  tracking (its rule matches the local addresses with `fib`).

### A removed network leaves nothing running; a reset leaves nothing behind; a crash while writing breaks nothing

- `wanderlan networks remove` stopped the network but not all of its
  services: its loop guard went on watching the bridges until the daemon
  stopped. Every service of a network now ends with it; each first ends
  by itself and closes its sockets, what still runs after 10 s is stopped.
- `wanderlan reset` also removes `network.toml.edited`, `local.toml.edited`,
  `network.toml.lost-<revision>`, every `network.toml.v<n>` and the
  temporary files of a write cut short, and its report names a file that
  is still there. The files of the other networks stay. It also forgets
  what the daemon kept of the old network in memory: where its clients
  were, what went to the uplink, a rename, the proofs asked of joining
  boxes.
- A server whose own identity cannot be loaded refuses a box that joins
  with the identity of an existing site ("this site has no identity yet").
  Before, it let it in without the proof that it holds that key.
- A server follows the tunnel packets of a client with a key only from
  the address where the client answered a challenge of its probes. Before,
  after every start of the server, the newest keepalive from any address
  counted, and keepalives are not authenticated. After a restart of the
  server, the tunnel of a client behind NAT waits for that challenge: up
  to about 7 s after the server listens again (the client probes every
  5 s). A tunnel the restart left in place keeps its endpoint meanwhile.
- A box that joins with a code another site is joining with right now
  hears "a site is joining with this invitation right now; it works again
  if that join fails" and asks again for 30 s. Before, it heard "unknown,
  expired or already used", and the attempt counted toward the limit of 5
  wrong codes per minute.
- A server reads a change pushed by a client only once it is not busy and
  the client has a key. The same refused change sent again within ten
  minutes gets the same answer at once: it is not read again, and there is
  no new warning or status.
- A crash between writing `network.toml` and `local.toml` (a confirmed
  change, the site claiming its identity) left files that do not load
  together, and the site came up unconfigured. Now, at the start, files
  that do not load are replaced by the confirmed copy if that loads; the
  files are kept as `network.toml.rejected` and `local.toml.rejected`
  where they differ, and the log says why. This changes what an invalid
  edit by hand does at a restart: the site keeps running on the confirmed
  configuration, and the edit is kept as `.rejected`. Before, the site
  came up unconfigured.
- The daemon writes the templates of `network.toml` and `local.toml` where
  they are missing (the package no longer ships them). The marker of a
  pending file change reaches the disk before the change is applied, and
  `invites.json` is readable by root only from the moment it is created.

### Copies of old probes change nothing; NAT-PMP costs less; a push ends in time

- A probe request counts only if it is newer than every request of its
  peer before it. A copy of an old one, sent again from the transport
  network, still gets its answer: the round trip and the path MTU are
  measured with it, and a client is still told whether its tunnel runs
  direct. But it no longer moves the peer's ports back, sets where its
  daemon listens, gets a test frame or counts as a restart.
- A request with another nonce (the peer's daemon started again) counts
  once the run before it has been quiet for 10 seconds: a peer's new
  ports after a restart, and the restart itself, are taken up to 10 s
  later than before. A daemon keeps its nonce when its control port
  moves, so its peers still follow a new port at once. A client that
  just started makes its first test of the direct tunnel after these 10
  seconds, when its server sends the test frame.
- Right after a daemon starts it knows nothing of its peers: a copy of
  an old run sent from then on could count for as long as the copy
  lasts. A run counter in the requests would close that; it is left for
  later.
- NAT-PMP: an answer, or a datagram too short to have an opcode, is
  dropped before it reaches the table, and the ports the box listens on
  are read at most once a second. A device in a breakout VLAN can no
  longer keep the daemon busy reading `/proc` with a flood to UDP 5351.
- A sync exchange (a push to the server, a fetch) ends after 70 seconds
  at the latest: a server that accepts but stops reading no longer holds
  back this site's pushes and resyncs for minutes.

### A restart no longer takes direct client tunnels through NAT for a while

- A daemon that stops removes its tunnels. A server that started again
  (a restart of the service, an update) knew no client tunnel that ran
  direct: it answered the client's probes without "direct", the client
  went through NAT, and only its next test, some 20 s later, brought it
  back. Each change made the tunnel anew on both ends. A restart of a
  client did the same from its side. Which client tunnels run direct is
  now kept in `direct.json` in the state directory and taken again at
  the start where the tunnel ports are still the same; the tests go on
  as before and take a tunnel through NAT where it is no longer reached
  directly. `wanderlan reset` removes the file.
- Builds and tests: the cache of `target/` that every build on the box
  shares is taken by one build at a time, so two builds at once (two
  worktrees) can no longer test each other's binaries. A failed check of
  the systemd test shows what its command said.

### Who may take a new site online is said right; a refused setting comes back

- `wanderlan invite`, `wanderlan join` and the terminal UI say who may
  take a new site online: the inviting site, the new site itself (an
  invitation with "only the client"), or either of them. Before, they
  always named the inviting site, which with "only the client" may not.
- A setting of the terminal UI that the daemon refuses (a control port
  that another network of the box uses, say) comes back in its form, with
  what was typed and the reason. Where another window with input is open,
  the setting shows it once it is opened again. Before, the input was lost.
- `wanderlan log -f` waits for the daemon when it restarts and goes on
  with the new events, without printing again what it printed. Before, it
  ended without a word and with exit status 0. Without permission, or when
  the network is gone, it ends with an error.
- `wanderlan vlan --json` exits with 1 where the text exits with 1 (no
  traffic per VLAN, or the VLAN on no port of this site); the JSON is
  printed as before. Scripts that took the exit status 0 for granted see
  the failure now.
- The setup wizard keeps the trunk it was given by name: an interface that
  appears while it runs and sorts above it no longer makes it set up
  another one.
- An answer of the daemon that the CLI or the terminal UI cannot read
  ends its request with an error instead of leaving it waiting forever.

### The configuration files are no conffiles any more; versions never go back

- The package no longer ships `/etc/wanderlan/network.toml` and
  `local.toml`. dpkg treated them as conffiles, but the daemon rewrites
  them all the time: a change to the templates would have made every
  configured site ask about them on update, and the answer "install the
  package maintainer's version" would have replaced the live network with
  an empty one. The package now only creates `/etc/wanderlan`, and the
  daemon writes the files at its first start.
- Existing installations keep their files as they are: dpkg leaves them in
  place as obsolete conffiles, without a prompt, and removes them on purge.
  A downgrade to an older package may ask about them once; keep the
  current version there.
- `apt purge wanderlan` now removes everything in `/etc/wanderlan` that
  wanderlan wrote (also `network.toml.v0`, files left half written, the
  old `mesh.toml`) and the directory itself if nothing else is in it.
- The unit creates `/etc/wanderlan` again if it is missing
  (`ConfigurationDirectory=`), so the service no longer fails to start
  without it.
- A version number can no longer go back: only the version in
  `[workspace.package]` of Cargo.toml starts the count anew, not any line
  `version = ` in it. The APT repository refuses a package that is not
  newer than the newest one of its architecture (tagged releases
  excepted) and publishes nothing then.
- Scripts: `scripts/pi-kernels.sh` shows why the build of its test binary
  failed instead of ending without a word, `scripts/kernel-tests.sh` with
  filters runs only the kernel tests they name, and `scripts/cargo.sh`
  works on a fresh Docker volume.
- Invitation codes: the README now says that they are valid for a day
  unless the invitation says otherwise (`--valid`).

### A move between TCX and cls_bpf never leaves a port without its program

- A program that moves between a TCX link and a filter of `cls_bpf` (a
  daemon before decided otherwise, TCX failed, an update onto a kernel
  with TCX) is loaded and verified before the old one goes: where that
  fails, the old one stays, and the gap of a move that takes the old one
  away first is that of the two calls, without the verifier. Before, a
  port with VLAN mappings could be left without any program.
- The old program goes first whenever either of the two translates VLANs,
  or the old one on a TCX link is known only by its hash (the names in
  `/run/wanderlan/tcx-names` missing): no program sees a VLAN the other
  one translated already. Before, such an unknown program counted as one
  without VLAN rules, and a frame of a mapped VLAN could be translated
  twice.
- `CAP_PERFMON` is raised while a program is loaded only where it reads
  the frame directly; programs that only map VLANs, set the hash for NAT
  or split packets keep the verifier's hardening against Spectre.
- Only a refusal of the kernel (the verifier's, or a JIT that cannot
  compile the program) puts a program on its variant with helpers for the
  rest of the run; a failure of the moment (`ENOMEM`, `EAGAIN`, `EBUSY`,
  `EINTR`, `EPERM`, `CAP_PERFMON` not raised) is tried again with the next
  reconcile. A move whose new program cannot be loaded no longer logs a
  move.
- A pin of a TCX link is removed only where its link is gone (detached,
  its interface deleted). A failed query, or a live link that this
  network namespace does not list, leaves it alone: daemons in different
  network namespaces that share one BPF file system no longer detach each
  other's programs, at the start or at the cleanup (where their pins
  collide, the second one takes `cls_bpf`). An interface that vanishes
  during an update (`ENOLINK`, `ENXIO`) no longer moves all programs to
  `cls_bpf`, and a failed pin of the program after its link is in place
  is only a warning.

### The benchmarks report on every host and see the changes on TCX

- `scripts/bench.sh` writes its report on a box without cpufreq or
  energy preference too (Raspberry Pi 5, acpi-cpufreq, VMs): a value that
  is not there is `unknown` or `none`. Before, the script ended after all
  the measurements, before the report. A bad `--cores` or
  `--server-cores` stops it at once with the reason, not after the setup.
- The changes of the daemons while measuring (`scripts/bench.sh`,
  `scripts/vm-bench.sh`) count those of the programs on TCX
  (`On <dev> (TCX): …`) and of the shaper too.
- The sites of `scripts/bench.sh` have `CAP_PERFMON` and a BPF file system
  of their own, as the service has: their programs hang on TCX links where
  the kernel has them, and read the frames directly where the kernel takes
  that only with `CAP_PERFMON` (5.15, early 6.1; there `--access-a helper`
  compared helpers with helpers before). The report says per site how the
  programs get at the frames and where they hang (`bpf_access`,
  `bpf_attach`).
- Packets per second with the offloads off: an entry of `/sys/class/net`
  that is no interface (`bonding_masters` of the bonding module) no longer
  stops the tool before it turns anything off. A namespace where GSO, TSO
  or GRO stay on, or do not come back, goes to the failures and is marked
  at the UDP runs of the report.
- `scripts/vm-bench.sh`: a status of site-b without its peer no longer
  ends the run before the report. On host kernels before 6.4, whose vhost
  workers are kernel threads, the report says they are neither pinned nor
  counted.
- `scripts/bpf-cost.sh` keeps the output of a test that fails
  (`target/bench/<name>.log`, and on the terminal), writes what it
  measured and exits with the status of the test. `--veth` writes
  `bpf-cost-veth.md` with a heading of its own instead of overwriting the
  full report.
- Tests: the systemd test skips a thread of the daemon that ends while its
  capabilities are read; the integration test no longer looks for pins of
  TCX links its sites cannot have (no BPF file system).
- README and the unit: `CAP_PERFMON` is in effect in a thread of the
  daemon only while it loads a program, but where the kernel needs it for
  that, the processes the daemon starts (`nft`) have it. `rehash=<port>`
  shows in `wanderlan status` (on TCX `tc filter show` lists nothing).

### The shaper stays lifted while any measurement runs, and what was measured survives a restart

- A shaper lifted for a measurement comes back 10 s after the last one
  that holds it, not after the first that ends: the lifts of a tunnel are
  counted. A speed test asked for while a calibration runs (refused as
  busy) no longer brings the shaper back in the middle of it; it lifts it
  only once it runs. Before, `shape = auto` could take the shaper's rate
  and shape about 10 % lower with each such test.
- A test measures only once the shaper is really gone: no cake of
  wanderlan on the tunnel interface after the reconcile. Where it is still
  there (the reconcile failed, or it took more than 5 s), what the test
  measured is not taken for `auto` (the log says so), and a peer asked to
  send frames through its tunnel for a test refuses (`ERR`) instead of
  sending through its shaper.
- What was measured through each tunnel towards its peer is kept in
  `measured.json` in the state directory and read at the start: after a
  restart (an update) `auto` shapes at once instead of waiting for the
  next measurement. Peers no longer in the network drop out of it; a reset
  removes it.
- A calibration whose stage of the tunnel interfaces fails keeps what the
  stage of the transport kept on both boxes (before, it ended without a
  result): the tunnel interfaces show as unchanged with why, and `auto`
  takes the rate of the transport's stage. An automatic calibration is
  tried again then, as one that failed as a whole. While the transport is
  measured, RPS of the tunnel interfaces stays off here and at the peer for
  the whole stage (its lease is renewed; before, it could run out after
  60 s and the rest was measured with it on).
- A tunnel interface built anew under its name (a change between direct
  and through NAT, another port) keeps its measurements and what was
  decided for RPS, and gets that setting again; before, it fell back to
  off without a new calibration.
- The status of a calibration started by the peer shows the result of the
  tunnel interface together with the transport's only for the same
  calibration; with `rps_transport` fixed here it no longer grows by one
  entry per calibration.
- A tunnel not measured yet names `wanderlan tune <site>` as a way to
  measure it only where `rps_transport` or `rps_tunnel` is `auto` here
  (with RPS fixed at both ends, the defaults, it measures nothing); the
  help of the setting and the README say so too.

### The BPF programs hang on TCX links where the kernel has them

- On kernels with TCX (Linux 6.6 and later; Debian 13, Ubuntu 24.04,
  Raspberry Pi OS 12 and later) the program of each interface and
  direction hangs on a TCX link (`BPF_LINK_CREATE` with `BPF_TCX_INGRESS`
  or `BPF_TCX_EGRESS`) instead of a filter of `cls_bpf` on a clsact
  qdisc: the kernel calls it straight from the hook of the interface,
  without the classifier layer of tc. Measured with
  `scripts/bpf-cost.sh --veth` (x86, kernel 7.3, five runs; frames sent
  through a veth pair, ns per frame, both ways right after each other
  round by round, the median of the differences with its 95 % confidence
  interval): the hook with an empty program costs 45–59 ns on cls_bpf
  and 12–40 on TCX, 11–51 less (median 31), beyond the noise in every
  run; the program of a trunk port with a breakout 15 less on average
  (per run −10 to +35; 17–22, beyond the noise, in the quieter runs);
  with a tap (cloned frames, some 300 ns more) no difference shows. A
  frame passes two hooks per box, so TCX is the default where the kernel
  has it.
- Pins: a TCX link detaches with its last reference, so the daemon pins
  each one in `/sys/fs/bpf/wanderlan` as `<ifindex>-<i|e>`, and the
  program in it as `<ifindex>-<i|e>-prog` (a link names only the id of
  its program, and opening a program by its id needs `CAP_SYS_ADMIN`: the
  pinned program tells its name, so the hash of its spec, and is the old
  program for `BPF_LINK_UPDATE`). So the programs stay in place while the
  daemon restarts or is killed, as filters do. What a program does (the
  name with its parts, `wl i… vlan=…`) the daemon keeps in
  `/run/wanderlan/tcx-names`, for one that starts while they are there
  (the MSS it takes over, the VLANs a breakout diverts, the status).
  Nothing else is pinned: the maps stay the daemon's, and a new daemon
  puts its own programs in place of those that use one, as before.
- A daemon that starts finds them by their pins and uses a pin only where
  its link is a TCX link of that interface and direction (its info,
  `BPF_OBJ_GET_INFO_BY_FD`) that the kernel lists there (its id among the
  links of `BPF_PROG_QUERY` on that interface, in the namespace of the
  daemon): the pin of an interface that is gone (its link detached with
  it) or of an index another interface has now is removed, nothing is
  attached through it. A changed program goes into its link with
  `BPF_LINK_UPDATE` (atomic), with the pinned program as the old one
  (`BPF_F_REPLACE`) where it is the one in place. The stop of the daemon
  and `wanderland --cleanup` remove the links (`BPF_LINK_DETACH`) and the
  pins where they remove the filters, the cleanup also the directory.
- Order: a link of wanderlan goes last among the TCX programs of its hook
  (after those of other software there), before every filter of tc;
  `TC_ACT_UNSPEC` is `TCX_NEXT`, so what comes after still sees the frames.
  The counter of a speed test, the marker and the DHCP watch of the switch
  check go on TCX too (never a program of wanderlan on TCX with them on a
  filter, which would run after it): a link of the daemon with
  `BPF_F_BEFORE` the link of the program of wanderlan there (first where
  there is none), not pinned (it goes with the daemon; a crash leaves
  nothing to remove).
- No clsact qdisc on TCX, and no place of tc to be taken: a classic
  `ingress` qdisc (SQM with an IFB) or a filter of someone else at
  `0xc200` no longer keeps the programs off an interface (on cls_bpf they
  still do). The flower rules of older versions that translate VLANs go
  before a TCX program, as they would run after it.
- Moving between the two ways (a daemon that finds the programs of one
  before it the other way: started without the cleanup of the unit, TCX
  failed, `WANDERLAN_BPF_ATTACH` changed; under systemd a stop removes
  everything, so an update or a downgrade builds anew): a program moves at
  once, the new one first, where not both the old and the new one
  translate VLANs (every other part does the same to a frame a second
  time); with VLAN rules both ways the old one goes first, a gap of the
  two calls (a millisecond or so) in which frames of that port and
  direction pass untranslated, as translated twice a frame of a mapped
  VLAN would be dropped or, with mappings in a chain (130 > 30, 30 > 20),
  land in another VLAN. The same the other way round. The reconcile tests
  check both orders, both ways.
- cls_bpf where the kernel has no TCX (5.15, 6.1: Raspberry Pi OS 11,
  Debian 12), where no BPF file system is mounted at `/sys/fs/bpf` (the
  containers of the integration tests), where the probe at the start
  fails (a link of the smallest program on the loopback interface, pinned,
  opened again, checked, removed), and for the rest of the run once a
  link fails (the programs on TCX move to filters then).
  `WANDERLAN_BPF_ATTACH=cls_bpf` in the environment of the service
  (`systemctl edit wanderland`) keeps every program on cls_bpf.
- The unit makes `/sys/fs/bpf/wanderlan` (`ExecStartPre=-+/bin/mkdir -p
  -m 0700 …`: the BPF file system is root's, 0700) and lets the daemon
  write only there (`ReadWritePaths=-/sys/fs/bpf/wanderlan`; the whole of
  `/sys/fs/bpf` stays read-only under `ProtectKernelTunables=` whatever
  `ReadWritePaths=` says); pinning needs no capability, only the right to
  write there. systemd binds the directory onto itself also in the mount
  namespace it runs `ExecStopPost=+` in: the cleanup detaches that mount
  (it is busy there, `EBUSY`) before it removes the directory.
- Where: `wanderlan status` says where the programs hang and why (`BPF
  programs: on TCX links (…)`; `--json`: `bpf_attach`) and lists each
  program per interface and direction, `tcx` or `cls_bpf`, with its name
  (`bpf_programs`; `tc filter show` no longer shows those on TCX, `bpftool
  net show` lists them by the name of the program); Settings (`8`) of the
  terminal UI under Kernel. `wanderlan kernel` (as root) says whether the
  programs can hang on TCX links here and why not, and lists those in
  place.
- A downgrade to a version before this one: the running daemon removes
  its links, their pins and the directory when it stops (a version
  before knows none of them); only a daemon that crashed just then would
  leave them (docs/OPEN-QUESTIONS.md).
- Tests: a kernel test puts programs on TCX links of a veth pair with the
  capabilities of the service (frames translated and dropped, no qdisc),
  replaces one in place (the same link), puts a program before it and
  checks the order, finds them as a new daemon would (names too) and
  replaces from there, removes a pin of an interface that is gone and one
  of another index, and leaves nothing after the cleanup
  (`scripts/kernel-tests.sh` mounts a BPF file system of its own, a
  Docker volume of type bpf); `scripts/pi-kernels.sh` mounts one in each
  VM and prints `BPF attach on <release>: …` per kernel. The hosts of the
  systemd test have a BPF file system of their own (TCX there: links,
  pins, the update from and the downgrade to a version on cls_bpf, nothing
  left after every end); the integration tests run on cls_bpf. Their
  checks read the programs with `wl-hooks` (from the status, however they
  hang) instead of `tc filter show`.
- `scripts/bpf-cost.sh` measures the veth pair both ways, round by round
  right after each other, with the median of the differences and its 95 %
  confidence interval (`--veth`: only that).

### ECN through the tunnels: a CE set on the way reaches the frame

- The kernel combines the ECN of the outer and the inner header when it
  unpacks a VXLAN packet (RFC 6040: an outer CE makes an inner ECT packet
  CE, an outer ECT(1) makes an inner ECT(0) ECT(1), an inner Not-ECT
  packet under CE is dropped) only for untagged inner frames, and every
  frame through a tunnel of wanderlan has a VLAN tag. A kernel test
  (`ecn.rs`; VXLAN over a veth pair, a bridge with VLAN filtering, frames
  in VLANs 20 to 23, IPv4 and IPv6, every outer and inner ECN) shows it
  the same on every kernel tested (x86 7.3; with `scripts/pi-kernels.sh`
  5.15, 6.1 of Raspberry Pi OS 11 and Debian 12, 6.6, 6.8 of Ubuntu 24.04,
  6.12, 6.18): of 96 unpackings 16 not as RFC 6040 says, all of tagged
  frames (an outer CE or ECT(1) not taken in 12 times, an inner Not-ECT
  packet under CE passed on 4 times; the VLAN and the rest of the frame
  untouched). The way into the tunnel works: the inner ECN goes outside
  (CE as ECT(0)) for a tagged frame too, through the bridge and sent on the
  VXLAN interface directly. So where a queue on the path marks instead of
  dropping, its CE was lost: the senders did not slow down, and the queue
  filled until it dropped.
- A new block of the BPF program on the ingress of every uplink (on every
  box with tunnels; `ecn` in the name of the filter, no setting: it only
  does what the kernel does for untagged frames) does the combination for
  a tunnel packet (IPv4, UDP to a tunnel port, no options, no fragment)
  with ECN bits outside and a tag (802.1Q or 802.1ad) inside with IPv4 or
  IPv6 behind it, and then clears the outer ECN bits, so that a kernel that
  does it one day finds nothing left to do. The checksums with
  `bpf_l3_csum_replace` (outer and inner IPv4; the sum over the packet stays
  the same, so a UDP checksum and the NIC's stay right), an inner IPv6 byte
  with `BPF_F_RECOMPUTE_CSUM` and only without a UDP checksum (the tunnels
  send none). Two tags: the outer bits cleared only. A frame without ECN
  bits outside costs reading its first two bytes. Nothing on the way out.
  The upstream gap and what is not handled: docs/OPEN-QUESTIONS.md.
- Tests: the kernel test above, then with the block on the uplink in both
  variants: every inner frame as RFC 6040 says, in its VLAN, nothing else
  changed (the IPv4 checksum right); the planning (on every uplink of a box
  with tunnels, also alone, none without tunnels); the invariants of the
  programs with the block in both variants (alone, after learning and
  clearing the hash, among every other block); four tunnel packets with
  ECN in the frames on which both variants must agree.
- `scripts/bpf-cost.sh` (x86, kernel 7.3, core 4; ns per run, the empty
  program 4; a new column, a tunnel packet with CE outside around a tagged
  IPv4 ECT(0) frame, which the first run writes): the block alone directly
  5 on every frame without ECN bits outside (IPv4 or not), with the helpers
  9 on IPv4, 5 on IPv6; writing (the first run on a fresh frame, the empty
  program 18) directly 53, with the helpers 78. An uplink with learning,
  the hash cleared and ECN: directly 6–7, with the helpers 16–23.

### RPS on the tunnel interfaces, also for the flows of a tunnel through NAT

- New setting `rps_tunnel` (`off`, `on`, `auto`; default `off`; `wanderlan
  settings rps-tunnel`, Settings `8` of the terminal UI, `local.toml`): RPS
  on the receive queue of every tunnel interface (`vx…`), for the work
  after a packet is unpacked (bridge, trunk, tc), spread by the flows
  inside. A tunnel through NAT has one outer source port, so the receiving
  box takes all its packets on one queue and one core, which neither more
  queues nor `rps_transport` change; the unpacking stays on that core.
- For it, the BPF program on the ingress of every uplink clears the flow
  hash of the tunnel packets (IPv4, UDP to a tunnel port;
  `bpf_set_hash_invalid`; `rehash=<port>` in the name of the filter), only
  where `rps_tunnel` is not `off`: the kernel keeps a hash of layer 4 when
  it unpacks a packet (`__iptunnel_pull_header`), so every frame of a
  tunnel through NAT would keep that of its one outer flow, and RPS of the
  tunnel interface would put them all on one core again. RPS of the
  transport picked its core before tc ingress runs (`get_rps_cpu` in
  `netif_receive_skb_internal`), so that stays; nothing between tc ingress
  and the tunnel interface reads the hash, and the source port of a tunnel
  through NAT is set on the egress of the tunnel, on other skbs.
- `auto` is calibrated like `rps_transport = auto`: a second round of the
  same measurements (the test frames are counted on the ingress of the
  tunnel interface, after its RPS), right after the transport's and on top
  of what it kept (about 30 s more; while the transport is measured, RPS of
  the tunnel interfaces is off), kept per tunnel only where it brings at
  least 10 % more. Not every combination of both (twice as long again; see
  docs/OPEN-QUESTIONS.md). The speed test protocol has `rps-tunnel-on/off`
  and `keep-rps-tunnel-on/off` for it; an older peer refuses them and its
  tunnel interface is left as it is. `wanderlan tune` (`--json`:
  `here_tunnel`, `there_tunnel`), the status and the terminal UI show both
  rounds.
- A transport that is a VLAN interface or a bond takes no RPS of its own
  (its frames are handed on from the card they came in on, in
  `__netif_receive_skb_core`, after that card's RPS): `rps_transport` now
  sets the cards below it (`lower_*` in `/sys/class/net`, down to one that
  is neither), and `wanderlan perf` reports their queues. Before, RPS was
  set on the VLAN interface, where it did nothing, and a bond was skipped
  for its 16 queues.
- `wanderlan perf`: the finding of a tunnel through NAT that carries most
  of the tunnel packets names `wanderlan settings rps-tunnel auto` (or
  `on`) where it is off.
- Not built: a third variant of the calibration that leaves the cores of
  the card's receive interrupts out of the mask (docs/OPEN-QUESTIONS.md).
- Tests: the planning (the block on every uplink with `on` and `auto`,
  with or without learning, nothing else changed; none with `off`), the
  settings in `local.toml`, VLAN interfaces and bonds resolved to their
  cards, the new measurements of the protocol; the invariants of the
  programs cover the block in both variants (alone, after learning, among
  every other block). A kernel test runs the block between a hash set with
  `bpf_set_hash` and a read of `__sk_buff.hash` (`BPF_PROG_TEST_RUN` gives
  no hash back): a tunnel packet (also behind IP options, to either of two
  ports) loses its hash, UDP to another port, TCP, IPv6 and a frame too
  short keep it, the frame unchanged.
- `scripts/bpf-cost.sh` (x86, kernel 7.3, core 4; ns per run, the empty
  program 5–6; a new column: a tunnel packet of 1500 bytes to the port):
  the block alone directly 5–6 (the floor; its own 46 instructions), with
  the helpers 9–10, 13 on a tunnel packet (the helper that clears the
  hash); after learning on the same uplink directly 6–7, with the helpers
  10–17.

### A shaper on the tunnels

- `shape` (`off`, `auto` or a rate like `500mbit`, `1.5gbit`; default
  `off`), a new setting of each site (`wanderlan settings shape`, Settings
  `8`, `local.toml`): a `cake` root qdisc on every tunnel interface,
  `bandwidth <rate> besteffort nonat`, handle `574c:`. Where a buffer on the
  way overflows (the tap device of a busy VM host towards the receiving VM:
  TCP retransmit storms that more cores or queues do not cure), the queue is
  then in this box, where cake drops early and per flow, or marks with ECN
  where both endpoints negotiated it. It costs a little of the peak
  throughput. The rate counts the frames in the tunnel as the speed test
  does, no overhead.
- `auto`: 90 % of the latest measurement through each tunnel towards its
  peer (`wanderlan speedtest`, `wanderlan tune` or the calibration of
  `rps_transport = auto`, started on either box: the box that measures
  tells the peer, with a new request `measured` of the speed test that an
  older peer refuses without harm; kept while the daemon runs). A tunnel
  not measured yet has none, and the status says how to measure it. While
  a test sends frames through a tunnel, from either side, its shaper is
  lifted (it would measure the shaper) and comes back 10 s after.
- Through the reconcile like the rest: put in place, its rate changed in
  place, removed with `off` and with its tunnel; the BPF programs on the
  clsact qdisc of the tunnel stay as they are. A root qdisc of someone else
  on a tunnel is never replaced or removed (the log and the status say
  so). Without `sch_cake` (`wanderlan kernel` checks it) the setting has
  no effect and the log and the status say so; the start does not warn
  about it where the setting is off.
- `wanderlan status` (and the details of a peer in the terminal UI) shows
  each tunnel's shaper: its rate, what it dropped and marked with ECN (from
  cake's statistics), or why there is none; `wanderlan perf` what it
  dropped and marked while watching, and where packets were lost without a
  shaper it names `shape auto`.

### The BPF programs read and write the frames directly, CAP_PERFMON only while loading

- Every BPF program of the interfaces comes in two variants with the same
  verdict and frame. The direct one reads the headers at constant offsets
  in the frame itself (`data`, `data_end`: a bounds check; where the frame
  is not linear that far, the helper as before) and writes the destination
  MAC of a frame a breakout sends to its router directly; the other reads
  and writes through helpers (`bpf_skb_load_bytes`, `bpf_skb_store_bytes`)
  as before. With the helpers in both stay: what lies at a variable offset
  (behind IPv4 options and IPv6 extension headers, the TCP options: without
  `CAP_PERFMON` the verifier takes no variable offset added to a packet
  pointer, and walking them directly would multiply its work) and the
  other writes (the MSS, its checksum with `bpf_l4_csum_replace`; the
  broadcast flag of DHCP; the headers of a split packet), all of them rare
  ways; splitting packets reads with the helper too (only frames that do
  not fit, whose header it changes on the stack). The variant is part of
  the code, so of the hash in the filter's name: this version replaces the
  programs of an older one in place, as any change of the code does.
- The service has `CAP_PERFMON` too (`CapabilityBoundingSet`,
  `AmbientCapabilities`), never in effect: `wanderland` lowers it from the
  effective and the ambient set first thing in `main`, before any other
  thread (a thread inherits the capabilities of the one that makes it),
  and loads a small program that reads and writes directly. Taken without
  `CAP_PERFMON` (6.1.53 on, 6.6 and later): the direct variant,
  `CAP_PERFMON` dropped for good, also from the permitted set. Taken only
  with it (5.15, 6.1 before its later stable releases: Raspberry Pi OS 11):
  the direct variant, `CAP_PERFMON` raised into the effective set of the
  thread that loads a program around the call that loads it (a guard
  lowers it again, also on an error or a panic). Neither: the helpers,
  `CAP_PERFMON` dropped. A program the kernel refuses in its direct variant
  gets the helper one (the reason in the log and the status; the next time
  at once). What the verifier loads with `CAP_PERFMON` it leaves without
  its hardening against Spectre (variants 1 and 4): README "Project
  decisions", docs/OPEN-QUESTIONS.md.
- `WANDERLAN_BPF_ACCESS=helper` in the environment of the service
  (`systemctl edit wanderland`) keeps every program on the helpers;
  `scripts/bench.sh --ref . --ref . --access-a helper` compares both
  variants on one build (A with the helpers).
- Which way, why and the programs that fell back: `wanderlan status` (`BPF
  programs: the frames are read and written directly (the kernel takes it
  without CAP_PERFMON)`; `--json`: `bpf_access` with `way` `direct`,
  `direct_perfmon` or `helper`, `why` and `fallbacks`), Settings (`8`) of
  the terminal UI under Kernel, and the log at the start. `wanderlan
  kernel` (as root) says which way this kernel allows.
- Tests: the invariants of the programs hold for both variants (the direct
  one gets at the frame only after its bounds check, and writes it only
  there; other stores only to the stack and to a value of a map). The
  kernel tests run both variants of every program over the same 20 frames,
  as forwarded from three interfaces, and compare verdict and frame, and
  load both without and with `CAP_PERFMON`; `scripts/pi-kernels.sh` does
  the same on its 9 kernels, with a line per kernel which way the daemon
  takes there. The systemd test checks that no thread of the daemon has
  `CAP_PERFMON` in effect, and on its kernel not even permitted.
- `scripts/bpf-cost.sh` (x86, kernel 7.3, core 4; ns per run, repeated
  runs, helpers → direct; the empty program 5): the MSS clamp 10–11 → 5–6
  (a SYN it clamps 36 → 29), MSS, splitting and NAT 10–12 → 6, everything a
  tunnel can have 20–21 → 8–9, learning 9–10 → 5–6, the VLAN rules and
  breakouts of a trunk 12–14 → 8–10 (outgoing 11 → 8), the port of a
  router 12–13 → 6; first runs on a fresh frame 5–20 less. A frame sent
  through a veth pair to the program of a trunk port with a breakout (it
  keeps that frame): 602 ns with an empty program, 617 with the helpers,
  607 directly; with a tap on that port (the frames arrive cloned) 835, 831
  and 927: the prologue that copies a cloned frame for a program that
  writes directly costs about 95 ns per cloned frame, the writing it saves
  a few ns per frame it writes.

### A benchmark with virtual machines

- `scripts/vm-bench.sh` measures the datapath in VMs like a Proxmox setup:
  four VMs on KVM (QEMU in a container, the host's bridges and taps in its
  network namespace; virtio-net with vhost, one queue and the CPU model
  `qemu64` by default), each booting Debian 13 with systemd, the real
  service and the .deb of the commit (an ext4 image made with `mke2fs -d`,
  a copy-on-write overlay per VM; built in Docker, cached per commit). A
  server and its client (tunnel direct) with a device in VLAN 20 behind
  each; iperf3 through the tunnel (TCP -P 1, -P 4, -P 8, -R; UDP at a few
  rates), three rounds. The guests are driven through the QEMU guest
  agent, never through the network measured; the vCPUs are pinned to host
  CPUs of one kind where they fit.
- Variants: `--vcpus`, `--queues` (multiqueue), `--cpu host`, `--rx-ring`
  (the receive ring of the NICs: 256, QEMU's default, or 1024, what Proxmox
  sets from machine version 7.1), `--endpoint-on-box` (the iperf3 server
  on the client box itself, at its transport address: VLAN 20 and the
  transport one L2 network, so the box receives the data twice), `--ref
  <commit>`.
- Before and after every run it reads the counters of every guest (the
  backlog per CPU, the CPU time per CPU, interfaces, qdiscs, the queues of
  the NICs and their interrupts, nstat) and of the host (its taps: TX
  dropped = the guest did not take the frames; the CPU time of the vCPU
  and vhost threads). The report (`target/vm-bench/<name>.md`) has the
  median and spread of every measurement, the retransmits per segment and
  per second, and the drops by place.
- Measured on 9b87767 (x86 laptop, kernel 7.3, guests Debian 13 with
  6.12; device to device through the tunnel, TCP with 1 / 4 / 8 flows,
  Gbit/s): 2 vCPUs with one queue 6.7 / 7.8 / 7.6; with 2 queues 7.4 /
  8.0 / 8.7; CPU type host 8.0 / 8.0 / 6.0; a receive ring of 1024
  9.5 / 9.8 / 8.7; 4 vCPUs with one queue 7.4 / 9.6 / 9.4, with 4 queues
  7.0 / 8.6 / 9.8; 8 vCPUs with 8 queues 9.4 / 10.8 / 11.8 (UDP at 4
  Gbit/s: 31 % lost with 2 vCPUs, 0.1 % with 8). The retransmits (1–4
  per 1000 segments) come in every variant from frames the host's tap
  could not hand to the receiving box (its ring full): more cores and
  queues raise the throughput, not the retransmits.

### Cheaper BPF blocks, and the parts of a split packet keep their flow

- The blocks of the BPF programs take shortcuts that give the same verdict
  and frame as before: the MSS clamp lets the frames of the box itself go
  first, on the way out (5 instructions instead of about 19); learning
  where the clients behind NAT are skips every frame longer than a
  keepalive can be (150 bytes) before it reads a byte (docs/OPEN-QUESTIONS.md:
  a keepalive padded beyond that would no longer be learned); the source
  port through NAT leaves a flow hash that has the form already as it is
  (no `bpf_set_hash` for half the flows; only the flags of the hash, of
  layer 4 and of software, then stay what they were); the breakout of a
  trunk looks at the protocol, the address of UPnP and the port of
  NAT-PMP before it looks for the transport header of a frame to a local
  address (24 instructions less for most of them); the counter of a speed
  test adds one through the pointer of its map lookup instead of a second
  helper call (the programs store into memory only on the stack and into a
  value of a map that a lookup found; the tests check that on every way).
- Fix: the parts of an IPv4 packet the tunnel splits keep the hash of its
  flow (`bpf_get_hash_recalc` before the first header is written). Before,
  the tunnel computed the hash of each part from its fragment header (the
  addresses alone), so the parts left from another source port than the
  rest of the flow, reached the peer on another receive queue and could be
  reordered against the packets of the flow around them. A kernel test
  checks the ports.
- `scripts/bpf-cost.sh` before and after, one session, core 4 (x86,
  kernel 7.3; ns per run, repeated runs; the empty program 4): learning
  on a frame of 1500 bytes 9 → 5 (the floor), the breakout of a trunk
  for UDP to a local address 16 → 13, everything a tunnel can have 20–21
  → 18–21; the MSS clamp (frames forwarded from a trunk) and NAT (a frame
  with a hash) stay at 9–10 and 5, the first run of NAT on a frame without
  a hash (the flow dissector) at 65–70.

### `wanderlan perf` sees drops, steal and the VM

- `wanderlan tune` (and the calibration of `rps_transport = auto`)
  measures with frames that fit the path, like the speed test: where the
  path MTU is below 1550, the full frames it used were split outside, and
  RPS spreads IP fragments by their addresses only, so all of them landed
  on one core and the measurement spoke against RPS. Older peers take
  these sizes already (the speed test sends them). A calibration that
  waited for the tunnel asks for the path MTU as measured by then (right
  after a tunnel comes up it is not measured yet).
- `wanderlan perf` also watches, over its window: drops of the backlog
  of each core (`/proc/net/softnet_stat`) and its time squeezes (named
  only where packets are lost: under load a round runs out of time now
  and then anyway), steal time (a problem from 5 % of a core) and hard
  interrupts (from 10 %), the drops of the transport, trunk and tunnel
  interfaces (`rx_dropped`, `tx_dropped`, `rx_missed_errors`,
  `rx_fifo_errors`; incoming drops only above 10 and one in a thousand,
  as the kernel counts frames no protocol takes as dropped too, and
  without those of the backlogs, named there already), failed and timed
  out reassemblies (IPv4 and IPv6; IPv6 fragments now count next to the
  IPv4 ones), the TCP segments and retransmits of the box itself.
- New findings: a tunnel through NAT that carries most of the tunnel
  packets (one outer source port: one receive queue and one core at the
  receiver, which neither more queues nor RPS change); an endpoint on the
  box (its TCP segments over 30 % of the tunnel packets: measure from a
  device behind the trunk; not while a speed test runs on the box, whose
  TCP runs between the boxes); a generic CPU type of a VM (QEMU Virtual CPU,
  kvm64, or no PCID under PTI: CPU type `host`); on losses BBR at the
  senders and, in a VM, the tap device of the host, a receive ring of 1024,
  Multiqueue and CPU type `host`. A one-queue virtio device names Proxmox
  "Multiqueue" as the fix. qdisc drops are not read: nothing in wanderlan
  reads qdisc statistics yet.
- README: "Measuring and setting up a VM" in Performance.

### A benchmark that can tell

- `scripts/bench.sh --ref A --ref B` compares two commits in one session:
  both images are built first, both topologies run side by side, and every
  measurement runs on A and on B right after each other, in the order ABBA
  over 7 rounds of 6 s (`--rounds`, `--duration`). Per measurement the
  report gives the median of the paired differences B − A with a bootstrap
  95 % confidence interval, and "not significant" where it contains 0. The
  same ref twice (A/A) shows the noise floor of the box. One ref alone
  still works (each run, median, spread).
- The noise floor here (x86 laptop, kernel 7.3, Docker restricted to the
  E-cores; A/A of 9b87767, 7 rounds of 6 s; half the width of the
  interval of B − A): TCP with 1 flow ±1 %, with 4 flows ±3 %, IPv6 and
  the other way ±3 %; packets per second ±3 % with 64-byte and ±0.5 %
  with 256-byte datagrams; the softirq time of all cores ±1–2 %; short
  connections ±10–40 %; the tunnel speed test ±5–20 %. With 7 rounds the
  interval holds the true median in about 88 % of cases, not 95 %: 5 of
  57 measurements came out "significant" with A and B the same.
- Every flow is an iperf3 process of its own, pinned with `-A` to a client
  and a server core (`--cores`, `--server-cores`; by default the fastest
  cores), N flows at once (`--flows`, default 4), so that a change that
  spreads the work over the cores shows. The report names the governor,
  energy preference, turbo and platform profile.
- New: packets per second with 64 and 256 byte UDP datagrams in N flows,
  with GSO, TSO and GRO off in every namespace, so that one skb is one
  packet (TCP over veth carries super-packets, and one UDP sender was
  limited by itself): kpps received, loss, and the CPU per packet.
- Around each measurement the counters of every namespace (router, sites,
  clients) as deltas: link and qdisc drops and errors, the TCP and UDP
  counters of `nstat` (retransmits, backlog and receive queue drops, SACK
  reordering, buffer errors, failed reassemblies) and per CPU the drops and
  time squeezes of softnet_stat. TCP retransmits as loss events (seconds of
  a flow with retransmits) and per 1000 segments sent, instead of a median
  that was either 0 or hundreds.
- The CPU of every core over a window inside each run (/proc/stat: busy,
  softirq; NET_RX per second), how far the softirq work spreads (all cores
  ÷ the busiest), instead of the host-wide share scraped from `wanderlan
  perf`.
- `scripts/bpf-cost.sh`: what each block of the BPF programs costs on the
  kernel of the box. Programs with more and more blocks (none, MSS, MSS and
  splitting, NAT, the split horizon, DHCP and breakout of a tunnel,
  learning, VLAN rules and breakouts of a trunk port) run 10^6 times on
  typical frames (`BPF_PROG_TEST_RUN`, pinned to one core): ns per run, and
  the first run on a fresh frame (a clamp, a split). On x86 (kernel 7.3,
  an E-core at 3.7 GHz), above the 5 ns of an empty program: the MSS
  clamp 5–6 ns for a frame it leaves (32 for a SYN at the limit, about
  50 for one it clamps), splitting 2–3 ns for a frame that fits (about
  500 for one it splits, its parts sent included), learning 5–6, the
  breakouts of a trunk port 9–15, everything a tunnel can have 18. NAT
  costs 1 ns once the frame has a hash, and about 60 ns where it has to
  compute one (the VXLAN interface would compute it anyway). With
  `bpf_stats_enabled` the same MSS programs showed 50–60 ns per run in the
  benchmark, against 11 here: most of that is likely the statistics
  themselves (a clock read before and after every run) and colder caches.
  A 64-byte packet costs about 12 µs of CPU on its way through the Docker
  topology (veth pairs, bridges, VXLAN, the router): the programs are well
  below 1 % of that, under the noise floor of the benchmark.

### The switch check watches in BPF

- The marker of the switch check is looked for by a small BPF program on
  the ingress of the trunk, right before the program of wanderlan (`tc
  filter show dev <trunk> ingress`: `wl marker <VLAN>`, tc priority
  0xc1ff, handle 2), only while a check waits for it (2 s at most, every
  30 s; it goes as soon as the marker came): the same frame as before
  (tagged with the source VLAN, its ethertype, destination, magic, version
  and the nonce of the check), noted in a map of the check. Before, a
  packet socket (AF_PACKET) took it.
- The DHCP of the mapped VLAN of a shared trunk is watched by small
  programs on the ingress of the trunk (requests and replies in its VLAN of
  the mapping) and of its tunnels that carry the source VLAN (replies),
  `wl watch …` (handle 3), instead of a thread with packet sockets that
  took every DHCP frame. They count per device (`chaddr`) into a map of the
  daemon (`wl_watch`, an LRU hash): requests, replies and when the last of
  each came. The daemon reads it every second and decides as before (3
  unanswered requests in a row ask for broadcast replies; unanswered all
  the same, a warning). The filters go when the trunk is alone again or
  its mapping goes.
- What a frame on the trunk and those tunnels costs while the trunk is
  shared: the VLAN, IPv4 and the length come from the metadata (a few
  instructions); only an IPv4 frame of the VLAN that is long enough for a
  BOOTP message (236 bytes before its options) is read, with one helper
  call (the IPv4 header, UDP, BOOTP up to the address of the device; a
  second one behind IPv4 options). A shorter frame no longer counts as
  DHCP (the packet socket took it).
- Without BPF packet sockets look and watch as before. A filter of the
  switch check that a daemon stopped while it checked or watched left is
  removed by the next reconcile and by `wanderland --cleanup`; one this
  daemon holds is left alone by the reconcile (a filter of someone else,
  it keeps the qdisc) and removed by the teardown with everything else.

### Counters of the BPF programs in the status

- The programs count their rare ways per interface into a map of the
  daemon (`wl_count`, a hash with a value per CPU): a frame split on the
  way into a tunnel (once, not per part), an IPv6 Packet Too Big sent, a
  frame a trunk port drops because it came tagged with a source VLAN the
  trunk reaches through a mapping. `wanderlan status` shows them below the
  note at a tunnel that splits (`frames split 12, Packet Too Big sent 3`)
  and at a trunk that dropped any; `--json` as `split_frames`, `ptb_sent`
  (peers) and `mapped_drops` (trunks); the terminal UI in the peer details
  (`Counted`) and in the overview.
- The way of a frame that fits or that no rule drops is the same as before;
  a count costs a lookup and an update of the map (24 instructions, two
  helper calls). The program takes the interface from the frame
  (`__sk_buff.ifindex`), so it stays the same on every interface.
- The counters run from when the daemon put the program in place and go
  with its last program on the interface. After a restart of the daemon
  they are not known (`-`, `null`) until the program changes: the program
  in place counts into the map of the daemon before, and is not replaced
  only for that (a restarted daemon still changes nothing).

### UPnP asks the neighbour table whether a device is still there

- Whether a device with UPnP or NAT-PMP ports is still there, the kernel
  asks now, in the neighbour table of the router end of the breakout
  (`ip neigh show dev wlbo44`): an entry with a MAC address is probed at
  that address (`NUD_PROBE`, unicast, as the kernel does itself before it
  gives up an entry), any other is resolved anew by broadcast (`NTF_USE`).
  Two seconds later the entry tells who answered: one confirmed since then
  names the MAC address (shown by `wanderlan upnp`), an incomplete or
  failed one is no answer. The same on every kernel from 5.15. What goes
  and when stays as it was; the packet socket that sent the ARP requests and
  read the replies is gone.

### The speed test counts in BPF

- The receiver of the frames of `wanderlan speedtest` (and of the
  measurements of `wanderlan tune`) counts them in a small BPF program on
  the ingress of its tunnel interface, right before the program of
  wanderlan, into a map with a value per CPU (`tc filter show dev <tunnel>
  ingress`: `wl speed <magic>`, only while a test runs). Before, a packet
  socket (AF_PACKET) took every test frame into its queue, which loaded the
  receiver during the measurement. The frames still go on to the bridge,
  which drops them; `arrived` is what arrived, as before. Without BPF the
  packet socket counts them.
- A test on a tunnel without a clsact qdisc adds one and removes it again.
  A counter a daemon stopped during a test left is removed by the next
  reconcile and by `wanderland --cleanup`, and never keeps a qdisc from
  going.

### The datapath in BPF: what stays, and what it costs

- What wanderlan does to the frames in the bridge now runs in its BPF
  programs, on every kernel from 5.15 on, without kernel modules of
  nftables for bridges. nftables keeps only what needs connection tracking:
  `notrack` for the tunnel packets (table `ip wanderlan`), the IP part of a
  local breakout and UPnP/NAT-PMP (tables `inet wanderlan-breakout`,
  `inet wanderlan-upnp`). Why, and what is still open: README "Project
  decisions", docs/OPEN-QUESTIONS.md.
- Measured with `scripts/bench.sh` (two sites in Docker, x86, kernel 7.3,
  three rounds each, medians; 1.1.8 and this version right after each
  other on the same box; the programs here clamp the MSS on the tunnels):

  | Measurement | 1.1.8 | now | |
  |---|---:|---:|---:|
  | TCP IPv4 -P 1 (Gbit/s) | 16.97 | 16.39 | −3.4 % |
  | TCP IPv4 -P 4 (Gbit/s) | 61.17 | 62.64 | +2.4 % |
  | TCP IPv4 -R (Gbit/s) | 17.34 | 16.73 | −3.5 % |
  | TCP IPv6 -P 1 (Gbit/s) | 18.11 | 17.47 | −3.5 % |
  | UDP 1400 B (Mbit/s received) | 762 | 704 | −7.6 % |
  | UDP 64 B (kpps received) | 73 | 68 | −6.8 % |
  | 1000 TCP connections IPv4 (µs each) | 176.5 | 176.4 | ±0 |
  | Tunnel speed test, 1464 B frames (Mbit/s) | 7896 / 8166 | 7305 / 7453 | −8 % |

  Runs of the same version vary by about 3 % on this box. A program run
  costs 55–75 ns with `bpf_stats_enabled` (which adds its own time): most
  of it reading the headers with a helper call, as the verifier of some
  kernels refuses direct packet access under the capabilities of the
  service (docs/OPEN-QUESTIONS.md). For a Raspberry Pi 5/CM5:
  `scripts/bench.sh --ref 358b5a2 && scripts/bench.sh` on the box itself.

### Local breakout: its bridge part in BPF

- Which frames of a VLAN with a local breakout go to its router is decided
  by the BPF program of the trunk port as they come in
  (`tc filter show dev <trunk> ingress`: `wl i… bo=44`), instead of the
  table `bridge wanderlan-breakout` of nftables: the same frames (unicast
  from a trunk port in the VLAN, tagged or untagged in its native VLAN,
  public IPv4 and IPv6 destinations but the exceptions, UPnP and NAT-PMP
  where the box answers them) get the MAC address of the router. The same
  drops in the programs of the tunnels, trunk ports and breakout ports on
  the way out (`bodrop`): a frame for a router goes to its port and nowhere
  else (also while its port is gone), nothing of a router enters a tunnel,
  only its answers, ARP and neighbour discovery reach a trunk port, a
  router gets only the frames for it from a trunk port, and a VLAN with UPnP
  of its own does not see the SSDP of the gateway of the network, nor it
  theirs. What is for the UPnP of the box (the SSDP of its router passes,
  the searches reach it, the gateway of the network is hidden) holds while
  its router gets frames, as the table of 1.1.x had it for the breakouts in
  place.
- The IPv6 routers of a VLAN are learned in the programs of its trunk ports
  and tunnels (`gw6=44`), from their router advertisements and their
  neighbour advertisements with the router flag, into a map of the daemon
  (`wl_rtr6`), for 2 hours from the first one as before. `wanderlan status`,
  `wanderlan breakout` and the details of the Breakout view (`7`) list them
  per VLAN (MAC address, when seen first). A restart of the service forgets
  them until their next advertisement, as before (the cleanup at the stop
  deleted the sets).
- A router gets frames only once everything else of its breakout is in
  place (the table `inet wanderlan-breakout`, the routes, its address, its
  forwarding entry, the sysctls), one round of the reconcile later; when a
  breakout goes, its frames stop first, then its routes go, its veth pair
  last. Where the table is gone (`nft flush ruleset`, a firewall started
  anew), no frame goes to the routers from the next reconcile on, until it
  is written anew. A program of the breakout that the kernel refuses holds
  the rest of it, from that moment of the reconcile on: no router is set up
  or taken down, no veth pair deleted, and it is all tried again with the
  next reconcile. The teardown deletes the routers first (the programs of
  the trunk ports go only after the tunnels), then the rest.
- The status calls a breakout ready (`wanderlan breakout`: rates instead
  of "being set up") once the programs of its trunk ports send frames to
  its router, no longer as soon as its veth pair is there: not where a
  filter of other software holds the place of the program. A kernel that
  runs no BPF programs breaks out nothing: both families go through the
  tunnel, and the status says why.
- Raspberry Pi kernels without the bridge meta of nftables
  (`nft_meta_bridge`) get the same path as all others: no variant that
  names the trunk ports, no note in the log or the status, and
  `WANDERLAND_NO_BRIDGE_META` is ignored. Nothing of the breakout needs
  nftables for bridges any more; `wanderlan kernel` no longer checks for
  it, names `nft_nat` among the modules of the breakout (NAT-PMP and the
  port mappings use it), and names the local breakout among what the BPF
  programs do; the status too.
- The table `bridge wanderlan-breakout` of 1.1.x goes with the next
  reconcile, after the programs are in place, in the same step that writes
  the table `inet wanderlan-breakout` anew.

### Clients behind NAT in BPF

- A tunnel through NAT sends from the tunnel port by its BPF program
  (`tc filter show dev <tunnel> egress`: `wl e… nat=51822`): the VXLAN
  interface still has the tunnel port and the one above as its range, and
  the program gives every packet a flow hash from which the kernel picks the
  tunnel port, instead of the rule in nftables that rewrote the port
  (`wl fixed`). Both ends of the tunnel, as before.
- A server with clients behind NAT learns where they are on the way in of
  each uplink (an interface that is up, with an IPv4 address, not the
  loopback, not of wanderlan, no port of a bridge, bond, team or Open
  vSwitch; a port of a VRF counts):
  its program (`wl i… learn=51822`, `l3` on WireGuard, PPP and other
  interfaces without an Ethernet header) puts the source address and port of
  the keepalives of the clients, by tunnel port and VNI, into a map of the
  daemon (`wl_learn`, with the time of the last one), instead of the rules
  and sets of nftables (`wl learn`, `ep-<tunnel>`). The daemon reads the map
  as it read the sets: the newest endpoint of a client from the address of
  its control traffic wins, entries go after 90 s, at most 8 per client. A
  filter of someone else in the place of the program on an uplink, or a
  classic `ingress` qdisc there, is left alone (the log says so once); a
  refused program, or one whose uplink went away meanwhile, does not stop
  the rest. A classic `ingress` qdisc on a trunk port with VLAN mappings
  (or a tunnel of the split horizon) stops with an error that says so.
- Connection tracking exceptions (`notrack`) stay in nftables: no program
  of tc can untrack a packet. The table `ip wanderlan` holds only those now;
  what 1.1.x had there besides (`wl learn`, its gates and the sets `ep-…`,
  `wl fixed`) goes with the next reconcile, after the programs that do it
  now are in place, so the clients are learned and the tunnels send from
  their port all along.
- Nothing is pinned, so the programs a daemon before left learn into its
  map: a new daemon (a restart without the cleanup) puts its own programs
  that learn in their place; the others it adopts as before.
- `wanderlan kernel` and the status name the clients behind NAT among what
  the BPF programs do (nftables: connection tracking exceptions and the
  local breakout). `wanderlan status` and the peer details of the terminal
  UI show how long ago the last keepalive of a client came from the endpoint
  in use.
- The teardown and `wanderland --cleanup` remove the programs on the
  uplinks too, and their clsact qdisc where nothing else is on it (an
  empty one that other software added there goes too: it does nothing, and
  wanderlan leaves nothing behind).

### Split horizon in the BPF programs of the tunnels

- A site that passes VLANs on between servers keeps the split horizon of the
  other VLANs in the BPF programs of its tunnels, on their way out
  (`tc filter show dev <tunnel> egress`: `wl e… split=2`), instead of the
  rules in nftables (`wl split`). The same drops: a frame of a VLAN of a
  group that came in through one tunnel of the group does not leave through
  another. A tunnel still loses `isolated` only once the programs are in
  place, and gets it back before they go.
- The table `bridge wanderlan` is gone: wanderlan writes nothing there any
  more. What 1.1.x left in it (split horizon, MSS, DHCP and VLAN rules)
  goes with the next reconcile, after the programs that do it now are in
  place, so the split horizon holds all along (the VLAN translation before
  the programs that translate). A table that cannot be read no longer fails
  the reconcile: it stays, and the log says why.
- The programs know a tunnel by its interface index, which it only has once
  it exists: while a tunnel of such a site is new (or built anew), the
  other tunnels of its groups get their VLANs only once the programs know
  it, one round of the reconcile later. A table of 1.1.x that cannot be
  deleted no longer stops the rest (the log says why).
- nftables for bridges (`CONFIG_NF_TABLES_BRIDGE`) is no longer needed,
  only for a local breakout. `wanderlan kernel` no longer names nftables as
  required (connection tracking exceptions, clients behind NAT, local
  breakout), and names the split horizon among what the BPF programs do;
  the status too. Without BPF a site that passes VLANs on stops with an
  error, as VLAN mappings do; so does a filter of someone else in the place
  of the program of such a tunnel, or a refused program of the split
  horizon.

### Broadcast DHCP replies in the BPF programs

- The DHCP requests of a trunk in one switch network with a peer ask for
  broadcast replies in the BPF programs of the other ports of its bridge
  (the tunnels and further trunk ports), as they leave there
  (`tc filter show dev <port> egress`: `wl e… dhcp=ens19.30`), instead of
  the rules in nftables (`wl dhcp-bcast`). The same behaviour on the ports of
  wanderlan: the same requests (to the broadcast address, from that trunk
  in that VLAN) get the broadcast flag and no UDP checksum.
- The rules of 1.1.x go with the next reconcile, after the programs are in
  place, so the requests ask for broadcast replies all along.
- nftables now only holds the split horizon of a site that passes VLANs on
  between servers. `wanderlan kernel` says so, and names the broadcast DHCP
  replies among what the BPF programs do; the status too.

### The BPF programs load under the capabilities of the service everywhere

- Fixed: on kernels up to 6.1 (Debian 12, and the 5.15 and 6.1 of Raspberry
  Pi OS) the verifier refused the program that splits packets where it also
  answers IPv6 (limits from 1280 bytes) under the capabilities of the
  service (no `CAP_PERFMON`): 5.15 and early 6.1 refuse to compare packet
  pointers, Debian's 6.1 a narrow store into an 8-byte stack slot that
  holds a constant. The programs now read and write packets through
  helpers only and never write into a slot that holds a constant; a test
  checks that on every path. The tests load every program on every kernel
  (`scripts/pi-kernels.sh`) with only these capabilities.
- One program the kernel refuses no longer counts as "this kernel runs no
  BPF programs" (which also stopped the VLAN mappings): whether it runs
  them is decided once with a program that does nothing. A refused program fails its
  own change, with the reason of the verifier in the log; one that maps no
  VLANs (MSS clamping, splitting packets) does not stop the rest of the
  reconcile (a filter of 1.1.x that splits the packets there stays), and it
  is tried again with the next one.
- The status shows no MSS on a kernel without BPF (nothing is clamped
  there).

### MSS clamping in the BPF program of the tunnel

- The BPF program of each tunnel clamps the MSS of TCP SYNs both ways
  (`tc filter show`: `wl i… mss=1406/1386`, `wl e… mss=1406/1386`),
  instead of the rules in nftables (table `bridge wanderlan`, chain
  `wl-mss`). The same values as before, for the same packets: SYNs and
  SYN-ACKs with a larger MSS, entering or leaving the tunnel, IPv4 and IPv6.
- The rules of 1.1.x go with the next reconcile, after the programs are in
  place, so SYNs are clamped all along (where the table still holds VLAN
  rules of an older version, it goes first, so no frame is translated
  twice). A daemon that starts again reads the MSS back from the names of
  the programs (or from the rules of 1.1.x) and changes nothing.
- Also clamped now (harmless: the value fits the tunnel): SYNs that arrive
  through a tunnel for the box itself, and the packets the box routes into
  the bridge. The SYNs the box sends itself are not, as before.
- Other small differences: an MSS option at an odd offset gets a correct
  checksum (nftables got it wrong); IPv6 with an authentication header is
  not clamped (as with nftables), nor is IPv6 with more than 8 extension
  headers before TCP.
- `nft` is no longer needed for the MSS: nftables only holds the split
  horizon of a site that passes VLANs on between servers and the broadcast
  DHCP replies.
- A kernel without BPF no longer clamps the MSS. `wanderlan kernel` names
  BPF as required: one function "BPF programs on the interfaces" (MSS
  clamping, VLAN mappings, splitting packets) instead of the two optional
  ones before; the status says it too.
- Measured (`scripts/bench.sh`, x86, Docker, right after 1.1.8 on the same
  box): TCP through the tunnel within 2 % of before; the tunnel speed test
  with 1464-byte frames 7 % lower. The program reads the headers of every
  packet with one helper call (direct reads are refused by the verifier of
  some kernels under the capabilities of the service); with
  `bpf_stats_enabled` a run costs about 65 ns there.

### One BPF program per interface and direction

- Every interface wanderlan acts on gets at most one BPF program per
  direction, which does everything wanderlan does there: the VLAN mappings
  of a trunk port, splitting the packets on a tunnel. What it does is
  constants in its code; a change replaces it in place. `tc filter show`
  names it with what it does (`wl i… vlan=20x,30x,130>30`, `wl e…
  frag=1446`), `bpftool prog show` as `wl_i_…`/`wl_e_…`. The same behaviour
  as before.
- A frame the program has nothing to do with goes on to the filters after
  it (of other software): it no longer ends the classification.
- The filters of 1.1.x (`wl-vlan …`, `wl-frag-…`) and the flower rules of
  older versions go with the next reconcile, after the program is in place
  (the oldest flower rules, a tc priority per VLAN, from VLAN 512 on
  before: they would run after it), so no frame is translated or split
  twice and none goes without. A daemon that starts again finds its
  programs in place and changes nothing.
- A filter of someone else in the place of the program is never replaced:
  the VLAN mappings of that port stop with an error that names it;
  splitting packets is left out there (a `wl-frag-…` filter of 1.1.x there
  stays and splits).
- Fixed: on a box in several networks only the tunnels of the first network
  split the packets towards a path that loses fragments; those of the
  others now do too.

### Checks before the datapath moves to BPF

- The systemd test updates from the previous version and downgrades back
  (each built from its commit), removes the package, and checks after every
  end (stop, kill, crash, update, downgrade, remove) that nothing of
  wanderlan is left: links, tc filters, nftables tables, BPF programs and
  maps.
- The BPF programs are also checked on the kernels of Debian 12 and 13 and
  Ubuntu 24.04 (arm64, in QEMU) and on the kernel of the machine
  (`scripts/kernel-tests.sh`).
- New integration checks hold today's behaviour: the split horizon of a site
  that passes VLANs on between servers (case 25: passed on, a broadcast
  arrives once), the MSS of IPv6, the fixed source port of tunnels through
  NAT, no frame of a breakout in a tunnel.
- `scripts/bench.sh`: throughput and cost per frame of two sites, for a
  commit or the working tree, to compare before and after.

### VLAN mappings in BPF on every kernel

- The VLAN mappings of a trunk port are two small BPF programs (incoming,
  outgoing) on its clsact qdisc: a decision tree over the VLANs of the
  mappings rewrites the VLAN ID (its priority bits kept) or drops the
  frame. One way on every kernel instead of three: tc (flower, act_vlan,
  act_gact) on standard kernels, nftables on Raspberry Pi and vendor
  kernels from 6.1.93/6.6.33/6.10, and VLAN interfaces of the trunk (8021q)
  on older ones (Raspberry Pi OS 11: 5.15, 6.1). Checked on all of them,
  Raspberry Pi kernels in QEMU (`scripts/pi-kernels.sh`).
- What an older version left is removed with the next reconcile: its
  flower rules, its VLAN rules in nftables, its VLAN interfaces (`wlm…`).
- The service no longer loads cls_flower, act_vlan, act_gact and 8021q;
  `wanderlan kernel` checks sch_ingress, cls_bpf and BPF for the mappings.
  Without BPF there are no mappings (the status says why).

### Large packets where fragments are lost

- A path that loses fragments (a NAT, a firewall, a provider) lost every
  packet whose tunnel packet was larger than the path: UDP of a VPN
  (IPsec/ESP, WireGuard), QUIC, video calls, ping; MSS clamping only reaches
  TCP in the clear. After each path MTU measurement the box now sends a
  full frame without DF; where no answer comes, it splits the IPv4 packets
  towards that peer itself (in the kernel: a BPF program on the tunnel
  interface, DF cleared), so that every part fits the tunnel. A packet that
  fits costs one comparison.
- IPv6, which only its sender may split: towards such a peer an IPv6
  packet too large is answered with an ICMPv6 Packet Too Big to its sender
  (in the same program), which then sends smaller.
- Checked on the kernels of Raspberry Pi OS (5.15, 6.1, 6.6, 6.12, 6.18; Pi
  3/4 and Pi 5) in QEMU: `scripts/pi-kernels.sh`. Kernels before 6.6 cannot
  cut the end of a frame that lost bytes before: the parts are made from
  the last to the first, the frame only cut at its end.
- Setting `fragments` (`auto`, `inside`, `outside`; `wanderlan settings`,
  Settings `8`). The status and the peer details say where the box splits.
- The service has `CAP_BPF` (and the call `bpf`) in addition; `wanderlan
  kernel` checks `cls_bpf` and BPF.

### UPnP ports are cleaned up

- A device with UPnP or NAT-PMP ports that does not answer ARP for 10
  minutes, or whose address another device has now, loses its ports, also
  at the router in front. The box asks the devices every few minutes from
  the router end of the breakout.
- A UPnP lease asked for without end lasts 7 days (as UPnP IGD 2 says);
  before, it stayed until the breakout or the daemon ended.
- The ports survive a restart of the daemon (also an update): they are kept
  in `upnp.json` in the state directory and taken up at the next start.
  When the daemon stops, it closes them at the router in front, and a
  router in front found at another uplink (or one no longer needed) gets
  its ports deleted before it is forgotten. A reset, a removed network, and
  a site without configuration stop every gateway.
- Ports are closed by hand: Breakout (`7`), `p`, a window with each port,
  its device (MAC, whether it is there) and its time left; `d` closes one,
  `D` every port of a device, `e` the switches. `wanderlan upnp` lists them,
  `wanderlan upnp close <vlan> tcp|udp <port>` or `… <device>` closes them
  (a new request: the daemon must be of this version).
- The form of a breakout says what UPnP and NAT-PMP do, on and off; NAT-PMP
  is greyed out while UPnP is off. A form field that may not be changed
  says why (before: "not used here").

### Fixes, sixth review

- UPnP of a breakout:
  - a device can no longer take a port the box uses: the one above the
    tunnel port (the source ports through NAT) and every port something
    on the box listens on (e.g. SSH on 2222) are refused too, and only
    what comes for the box itself is forwarded, not what passes through
    it;
  - two breakouts with UPnP on one uplink no longer give the same port to
    two devices;
  - a mapping no longer writes the tables of the breakout anew: it has a
    table of its own (`inet wanderlan-upnp`), and IPv6 of the breakout no
    longer falls back to the tunnel until the next router advertisement;
  - NAT-PMP no longer takes over another port of the same device, and a
    renewal no longer changes the rules;
  - an answer of the router in front with a character split between two
    chunks no longer ends the gateway, a slow or flooding device no
    longer holds its HTTP server, and the router in front is searched for
    again after it stopped answering or got another address;
  - a router end created anew gets the gateway back within 30 seconds;
    names with control characters no longer reach the terminal.
- NAT-PMP takes the sender address on trust (UDP, as every NAT-PMP
  gateway): it can be switched off per breakout, keeping UPnP
  (`natpmp = false`; field "NAT-PMP"; `wanderlan breakout … --natpmp
  off`), on by default.
- VLAN mappings with VLAN interfaces (8021q):
  - frames tagged with the VLAN of a native mapping are dropped there too
    (in nftables), as with tc: no loop through the tunnel, and the switch
    check sees the mapping;
  - a VLAN interface goes down with its trunk port when the loop guard
    blocks it;
  - one the kernel refuses (e.g. one of the user's own has that VLAN of
    the port) stops only its mapping;
  - their names take 6 hex digits (fewer collisions; those of 1.0 are
    replaced), and a restart without teardown keeps them.
- `wanderlan kernel` and the status of the daemon: a module in neither list
  is "missing" only where both lists are there, and an unknown 8021q no
  longer says "not possible". Under systemd the daemon takes the check the
  unit makes with full rights (`/run/wanderlan/kernel.json`) instead of
  "unknown" for everything.
- Terminal UI:
  - the result of a measurement goes to its window only, and one at a
    time (`S` or `P` while one runs shows it); a window closed while it
    ran opens again with the result; a lost connection says so; long
    results scroll to their end;
  - the search of the breakouts keeps the selected one, no longer jumps
    with the status, and `c`/`r` no longer confirm while it is typed;
  - `f` no longer gets stuck at a group of a site that is gone.

### UPnP and NAT-PMP of a local breakout

- A breakout can have UPnP of its own (`upnp = true`; Breakout `7`, field
  "UPnP"; `wanderlan breakout … --upnp on`), off by default. The box then
  answers the devices of that VLAN as their gateway (UPnP IGD 1 at
  192.0.0.8:2869, NAT-PMP; PCP falls back to it) and hides the UPnP of the
  gateway of the network from them. The ports they open are forwarded from
  the uplink of the breakout to them: only for the device that asks, from
  port 1024, none of the box's own, at most 16 per device and 64 per
  breakout. Behind a router of its own the box asks that router for the
  ports by UPnP. Before, ports opened at the gateway of the network did not
  work for a VLAN that breaks out (its answers left locally). IPv4 only.
  Sites of an earlier version do not read a network with `upnp`: update
  all sites before turning it on.
- `wanderlan breakout` and Breakout (`7`, column `UPNP`) show the open
  ports and how they reach the internet.

### VLAN mappings on kernels that translate neither in tc nor in nftables

- A kernel without the tc action vlan (or flower, gact, clsact) that is
  also too old for the translation in nftables (before 6.1.93, 6.6.33,
  6.10: vendor kernels of small boards) gets the mappings with VLAN
  interfaces of the trunk (8021q): VLAN L of the trunk is a port of the
  bridge of its own (`wlm<hash>.<L>`) with the source VLAN untagged; the
  trunk carries neither. Before, the mappings could not work there. It is
  found as the other ways (the first rule the kernel refuses), said once
  and kept in the status; nothing is rolled back.
- The service loads `8021q` at its start too.

### What the kernel has: `wanderlan kernel`

- `wanderlan kernel` checks a box, also before it is set up (no daemon
  needed): every module wanderlan uses (loaded, built in, loadable,
  missing; from the module lists and, where there is one, the kernel
  configuration) and the way each function takes on it: VLAN mappings in
  tc, in nftables or not at all, the breakout with or without the bridge
  meta. For small boards with the kernel of their vendor.
- The daemon says at the start what the kernel lacks, by module, and
  `wanderlan status` and Settings (`8`) keep saying which way it took
  instead (before only once in the log).
- `wanderlan site address <name> <address>`; an invitation in the terminal
  UI gets its validity ("Valid": `2h`, `7d`, `never`), like `--valid`.
- The terminal UI measures too: `S` on a neighbour in the overview runs a
  speed test to it, `P` shows what limits the throughput of this box, each
  in a window with the result of `wanderlan speedtest` / `wanderlan perf`.

### License

- wanderlan is under the PolyForm Noncommercial License 1.0.0
  (`LICENSE.md`; Required Notice: Copyright 2026 Alexander Huthansl): free
  for any noncommercial purpose, commercial use needs a license of its own.
  The versions published before were under MIT OR Apache-2.0 and stay so.

### Fixes, fifth review

- A configuration of a peer that cannot be applied here is no longer
  fetched again every second: its pause held only while the peer
  announced exactly the revision the result of a merge or of an identity
  claimed here had, and any other configuration of that peer skipped every
  pause (also after a failed fetch). "SYNC FAILED" goes once the peer has
  another configuration or ours. A client that corrects its change is
  taken at once instead of being told "busy" for up to 10 minutes.
- Changes made at the same time are put together also where this server
  took over a change of one of its clients before (e.g. a client that moved
  its own ports); before, that change was lost.
- VLAN mappings without the tc action vlan: nftables translates on Linux
  6.1.93, 6.6.33 and 6.10 and later (the patch went back into both series;
  before only from 6.10, so Raspberry Pi OS 6.6 kernels were refused). A
  kernel without flower, gact or the clsact qdisc is found too, not only
  one without the action vlan. A table that failed once (only the MSS
  clamping) no longer holds back the translation, and after a restart
  without teardown the translation stays in place.
- Several networks on one box: without the bridge meta of nftables, the
  breakout of a network no longer takes frames from a trunk port that went
  to another network.
- The terminal UI tells a mapping whose site is gone from one of a server.

### Throughput: settings, perf and speedtest

- Spreading the receive work over the cores (RPS) is a setting of each
  site, no longer switched on by itself: `rps_transport` (`off`, `on`,
  `auto`) for the interfaces the tunnel packets come in by, `rps_trunk`
  (`off`, `on`) for the trunk ports, both `off` by default. Switched on
  automatically (as for a short while) it doubled the throughput on bare
  metal but cost a third in VMs with two vCPUs. `auto` measures it with each
  peer when its tunnel comes up (about 30 s, each tunnel at most every 10
  minutes; `wanderlan tune <site>` or `t` in the terminal UI by hand): each
  box keeps per network card what all its tunnels speak for (at least 10 %
  more in total, no tunnel more than 10 % less). The old values come back
  when wanderlan stops or resets, or the setting goes back to `off`.
- `skip_conntrack` (`clients`, `all`, `off`): which tunnel packets skip
  connection tracking; `all` spares it on a server for every tunnel, both
  ways (before: only on a site with clients, for what comes in at its
  tunnel port; still the default).
- `wanderlan perf` names what limits the throughput of the box (the load of
  the cores, receive queues and the RPS settings, split packets, connection
  tracking) and what helps; `wanderlan speedtest <site>` measures TCP over
  the transport and frames through the tunnel (in 64 flows, like real
  traffic), both ways.
- The terminal UI shows the optimization of a tunnel while it runs (a line
  above the peers, `tuning…` in its row, the status line of every view) and
  in the peer details what was measured and kept, or the setting.

### VLAN mappings without the tc action vlan (Raspberry Pi)

- A kernel without the tc action `vlan` (module `act_vlan`; Raspberry Pi
  kernels do not build it) gets the VLAN translation of its trunk in the
  nftables table `bridge wanderlan` instead (chains `pre` and `post`,
  Linux 6.10 or later); every other kernel keeps tc. Before, the mapping
  could not be applied there: the box stayed on the older revision, took
  it back every 30 s, and refused every change of its own with "wait for
  the sync".
- The local breakout works there too: without the bridge meta of
  nftables (`meta ibrname`, `meta ibrpvid`; module `nft_meta_bridge`, not
  built into Raspberry Pi kernels) its rules name the trunk ports of the
  segment instead; every other kernel keeps them as they are. Before, the
  whole change was refused there ("Operation not supported"). The VLAN
  translation in nftables now comes before the breakout (priority -300),
  so the breakout sees the VLAN of the network as with tc.
- A configuration of a peer that cannot be applied here is shown with the
  reason (`wanderlan status`: "SYNC FAILED", the peer details in the
  terminal UI), a change refused for it says so, and it is tried again
  less and less often (at most every 10 minutes, at once when the peer has
  another revision).

### VLAN mappings per tunnel; mappings and breakouts grouped

- A VLAN mapping belongs to the tunnel of a client (`hq → lab`), on the
  client's trunk: a server has the VLANs of the network. The terminal UI
  offers only those tunnels; a new or changed mapping on a server is
  refused (TUI, `wanderlan map add`, the API). One there already (of an
  earlier version, or of a client made a server: its switch still uses
  those VLAN IDs) still works and warns until it is removed.
- **`wanderlan invite --map` names the source VLAN first now**, as
  `network.toml` and `wanderlan map add` do: `--map 30:130` is source VLAN
  30 = VLAN 130 on the trunk of the new site (before: `130:30`; an old
  command is read the other way around). The field "Mappings" of the
  invitation in the terminal UI too.
- The VLAN mappings (`3`) and the breakouts (`7`) in the terminal UI are
  grouped by tunnel, in the order of the Sites view; `/` searches (in the
  breakouts too, new), `f` shows one tunnel after the other, then all again.

### Fixes in the throughput tools and the switch check

- The speed test and the calibration authenticate before a box counts as
  busy (anyone who reached the control port could block them), and their
  tags name both sites (a request could be turned back on its sender).
- `auto` on one side is enough: the side that starts measures also when
  its own setting is fixed, the other side's card is measured. With `auto`
  on neither side nothing is shown. One calibration at a time per box; one
  that finds a box busy waits instead of failing. Switching to `auto`
  measures the tunnels that are up. A tunnel that is down keeps its
  measurement (it does not count meanwhile); a reset forgets everything of
  the network, and its RPS values come back.
- RPS set by wanderlan comes back also after a crash or a kill (the old
  values are kept in `/var/lib/wanderlan/rps-before`, put back by the
  cleanup). A network card made anew is not written with the old values.
- A measurement where nothing arrived is an error, not 0 bit/s. A client
  is measured from the client (`speedtest`, `tune` say so). `t` in the
  terminal UI does not block it for the 30 s, and says what came out.
- The DHCP broadcast rule only touches requests to 255.255.255.255:
  unicast renewals (whose checksum the card may still finish) stay as they
  are. The DHCP watch opens its taps again when an interface is made anew,
  forgets what it reported before, and does not run without a tunnel; a
  check that sends nothing counts as a miss.
- The packet filters of the taps are built without an arithmetic overflow
  (a debug build stopped there).

### Both sites in one switch network

- A site with VLAN mappings checks every 30 s whether its trunk and the
  trunk of a peer are in one switch network: a marker frame in the source
  VLAN through its tunnels that comes back at the trunk. Harmless as such
  (the status notes it), but a switch that binds devices to ports (DHCP
  snooping, UniFi "Rogue DHCP Server Detection", port security) then sends
  DHCP replies to the wrong port, and devices lose their address one by
  one. While a trunk is shared, wanderlan watches the DHCP of the mapped
  VLAN: requests of a device that go unanswered 3 times in a row make the
  requests from there ask for broadcast replies (nftables rule
  `wl dhcp-bcast`); if they stay unanswered, the status, the TUI and the
  log warn.

### Fixes, fourth review

- A mapping that comes while the tunnels run has its rules before its VLAN
  reaches the trunk (and the VLAN leaves before them): the trunk never
  takes the source VLAN as it is, not even for a moment. Where both sites
  are in one network (a test with two boxes on one switch), that moment
  was a loop through the tunnel, after which switches and bridges had
  devices at the wrong port.
- A copy of a client's probe sent again from elsewhere no longer counts:
  what a request of a client says (the test of its tunnel, its ports)
  counts only from the address where it answered a challenge. Before, a
  copy sent from another address could point the client's tunnel there.
- The direct test of a client tunnel: a test the server did not answer
  (the line was down) no longer counts as failed, and the pause between
  tests, which doubles after each fall back to NAT, is short again once
  the tunnel ran direct for as long as that pause (it grew up to a day).
- The old control port after a port change sends its requests with the
  nonce in use (a peer took every one of them for a restart), and closes
  when another network of the box takes its port.
- Several networks: if the first network cannot be applied on its own
  (its trunk port is missing), the others are applied without it instead
  of not at all. A network whose ports another network took, or that gets
  them back, closes or opens its sockets at once (not only after the next
  change). The VLAN window and the MAC table of a network no longer show
  the tunnels of another network in a bridge both share as trunk ports.
- Stop and reset: a trunk port the loop guard shut comes up again; the
  breakout is removed also when its state cannot be read (the sysctls of
  the uplink are restored), and an error reading nftables is reported
  instead of leaving its table behind silently. A breakout being removed
  whose state cannot be read is reported instead of waiting silently.
- Clients behind NAT that serve clients of their own: all packets of
  their uplink tunnel skip connection tracking (some were still tracked).
- Several networks: sites without an identity of their own (placeholders,
  sites of older versions) in a further network got the same tunnel
  interface name; each has its own now.
- A server can make a client that changes its own tunnel ("only the
  client") a server, and remove it also when its tunnel has a VLAN limit
  (both were refused on either side).
- A client that changed an older state of the network gets back the
  merged one with a revision above its own (before, it kept what it sent
  until the next change).
- A box that was reset and joins through a client again stays below the
  client it hung off where moving it would be refused by the server
  (the join seemed to work, then the site was out).
- Invitations: one used through a client whose server already took the
  new site is used up at once, also if the client restarts before the
  new site is up (before, it could be used a second time). A client
  waits at most 20 s for its server to take a joining site.
- Hand edits: a crash or restart while edited files are applied starts
  from the confirmed files again (before, the edit counted as confirmed
  and was passed on). Edits not applied yet when another change is
  confirmed are kept as `network.toml.edited` / `local.toml.edited` with a
  warning (they were overwritten). `wanderlan apply` refuses a
  `network.toml` with a revision below the current one (an editor that
  saved an older state would undo the changes since).
- `systemctl reload` while a change waits for confirmation (one from
  another site, confirmed in a moment) is no longer ignored: it waits for
  that change, and the edit is put onto it (kept as `*.edited` only where
  both changed the same).
- Sync: a client no longer takes back its uplink's older network right
  after its uplink took its change (the change was undone for a moment,
  and a refusal could go unnoticed). A fetch that ends while a change made
  here waits for confirmation is left for later (it reported that it
  replaced that change).
- Validation: a breakout on a VLAN number that a mapping takes at the
  site's trunk does nothing, which is now warned about; a tunnel listed
  twice in `local.toml` (by name and by identity) is an error.
- `wanderlan new`, `wanderlan join` and the setup wizard no longer choose
  the interface of the default route as the trunk when the address is that
  of a VPN running over it (the only network port was bridged and the box
  cut off).
- The commands the CLI suggests next (`wanderlan confirm`, `online ...
  --confirm`, `invite delete`, `status`, ...) carry `--net <name>` when
  another network was chosen; before, following them acted on the default
  network (and confirmed or missed the wrong change).
- The CLI no longer waits forever when the daemon cannot read a request
  (an older version that does not know it): the error is shown.
- `wanderlan breakout <site> on` with the VLANs missing is an error instead
  of showing the breakouts and succeeding; `init --dir` writes neither file
  if one of them exists; `reset` names the clients also when names repeat.
- Invitations of older versions that let the new site change itself keep
  that when the invitations are saved again, and `invite list` shows it.
- Terminal UI, site form:
  - The fields follow the rights in the running network, not edits in the
    draft. The name and the own VLANs are greyed out like the others where
    this site may not change them.
  - Fields that were not touched keep what a sync brought in the meantime.
    Before, saving put back the values from when the form was opened.
  - A rename there no longer gives two sites known only by their name the
    same identity.
  - `e` in a site's details window opens the form where Sites does.
- Terminal UI, elsewhere:
  - Editing a mapping or a breakout offers only sites this site may change
    (for a breakout only clients).
  - A sync merged into the draft keeps this site's own ports as they run.
  - The details window from the overview finds a site renamed in the
    draft.
  - Messages name sites, not their identities.
  - The wizard takes a pasted join line with `sudo` and `--net`.
  - The event log shows the oldest events at the top.
  - Changed mappings are marked as changed, not as new.
  - The VLAN window lists the tunnels by site.
  - A broken time zone file can no longer crash the terminal UI.

### Changes made at the same time are kept

- Every network the sites exchange carries the fingerprints it was made
  from (a comment line, not part of its fingerprint; older versions ignore
  it). A server that gets a newer network lacking a change of its own puts
  both together: each setting, each field of each site, each mapping and
  tunnel limit; where both changed the same, the newer one's is kept and
  the log names it. If where both started is not known any more (e.g. after
  a restart), the newer network applies and the change made here is kept in
  `network.toml.lost-<revision>` with a warning.
- A client sends its change to its server before it fetches a newer
  network, and a change made on an older view is put onto the current one
  instead of replacing what changed meanwhile. A client always gets back a
  revision above its own when its view differs from what it sent.
- A server made a client while it was away (it takes its new server for a
  server and sends nothing) gets a revision above its own from its server
  after 30 s, so that it fetches its view; no more hanging there.
- A refusal names the network it is about (a client that changed again
  since sends the new one); a refused push counts at the next resync; a
  newer network from the server tells why a change was refused. What was
  rolled back or refused is no longer fetched again after every change made
  here, what did not fit still is.
- A join that is rolled back after the server took it is sent to the server
  again (it no longer comes back with the server's next network).
- `network.toml` edited by hand with the revision it had gets the next one,
  so the edit reaches the other sites instead of being replaced; a file
  with a lower revision (an old copy put back) still takes the peers'
  network. A change made here gets a revision above what the servers
  announce.

### Admin flows

- `wanderlan new [--name] [--address] [--trunk] [--vlans] [--confirm]`
  starts a network from the command line (also with `--net`), as the
  wizard does. Both suggest the address of a VPN interface, list the
  addresses of the box and warn about a public one or the default route's.
- Invitations are valid for a day (`--valid 2h|7d|never`) and are removed
  when they expire; the logs name only the start of a code; `invite list`
  and the TUI show how long a code is still valid.
- `wanderlan unblock <site>` (or a port); the loop guard's warning names
  the command. `wanderlan status` has a SYNC column and names the interface
  of every tunnel and whether the peer has the same network.
- The TUI shows what another network of the box has (overview and status
  line) and who takes an offline site online where this site may not.
- Hints where they help: a join on a configured box points to `--net`; the
  join output names the site that takes the new one online; the reset
  prompt names the network and the clients that lose their way in;
  `networks remove` reminds of the other sites; "daemon not running" points
  to `systemctl status` and `journalctl`.
- `wanderlan role <site> client <server>`; `wanderlan manage <site>` without
  a value shows who changes the tunnel.
- Texts: VXLAN instead of GRETAP in the package descriptions; the key
  sequence `a`, `Enter`, `c`; the loop guard also shuts further trunk
  ports; mappings as `map = { <source> = <mapped> }`; settings of
  `[network]` are defaults; `apt purge` also removes `*.rejected`,
  `network.toml.v1`/`.v2` and `network.toml.lost-*`.

### Terminal UI

- Breakout: `Enter` on the uplink of a breakout lists the interfaces of
  this box to choose from (the default route first, then those that can
  take the traffic, with their addresses and default routes; point-to-point
  links such as WireGuard count), or a name typed in; trunk ports are not
  offered.
- The traffic graphs stand still between two samples: every sample of the
  daemon has columns of its own (whatever the moment of drawing, the
  jitter of the sampling time or the width of the terminal), and the graph
  moves by whole samples when a new one comes, instead of every second
  re-sorting the samples into columns. The scales keep their width, the
  LOAD column of the overview has a round scale, and the VLAN window
  records each sample of the daemon once, at its time.
- The graph of the VLAN window tells download from upload: it shows the
  traffic of the VLAN over the tunnels (in from the other sites, out to
  them). It added up all ports, and as the bridge sends out on one port
  what came in on another, in and out were always the same. Its tunnels
  are named by their site, not by their interface.

### Several networks on one box

- One daemon takes part in several independent networks:
  `wanderlan networks add|remove|list`, every command (and the TUI) takes
  `--net <name>` or `WANDERLAN_NET`, `B` in the TUI switches. A further
  network keeps its files in `/etc/wanderlan/networks/<name>` and
  `/var/lib/wanderlan/networks/<name>` with an identity of its own; the
  network in `/etc/wanderlan` stays as it is (the default network).
- A further network has a trunk of its own (then its VLANs may overlap) or
  shares one with other VLANs; one reconcile applies what all networks want,
  the earlier network keeps what two want. A change that takes something of
  another network is refused, the status names what a network lost.
- Ports another network of the box has are given up when a network is set
  up or joined (the next free ones in steps of 10); tunnels of a further
  network are called `v<tag>…` with the alias `wanderlan <network>/<site>`.
- The table `ip wanderlan` has its rules per tunnel port (rewritten once
  after the update).

### Identities instead of names

- Every reference to a site is its identity: `network.toml` has a table
  `[site."<identity>"]` per site with its `name` inside, `server`,
  `managed_by` and `tunnel_vlans` name sites by their identities (the
  names as comments), `local.toml` too (`self`, `[tunnels."<identity>"]`).
  Names are labels: a rename changes only the name, and two sites may have
  the same one once both have an identity (a server with two clients
  `c1`); where a name is not unique the UI shows `c1#Ab3dK9xQ`, and the
  command line takes that form, an identity, or a name only one site has.
- The daemon writes and sends only this form, also for a site without a
  box yet (a placeholder that follows its name, marked with a comment).
  Names are for people: in a file edited by hand a site may be named by its
  name (`server = "hq"`, `self = "hq"`, a new site as `[site.hq]`), and
  the older forms are read; the daemon replaces the names with the
  identities when it loads (also on `systemctl reload`) or applies the
  file and writes it back (the old file is kept as `network.toml.v1`/`.v2`).
- Tunnels are named by the identity of the peer (`vx` and 13 characters,
  alias `wanderlan <site>` in `ip link`): after the update every tunnel is
  built anew once (a few seconds), afterwards a rename keeps it up. The
  sets of the clients behind NAT are named by their tunnels.
- The sites exchange the network in this form only: **update all sites**.
  Until then the older ones get no changes, and a newer site asks an older
  one for the same network every 30 s (their fingerprints differ).
- `wanderlan vlan` shows a tunnel by the site it leads to.

### Fixes, third review

- Who changes a client's tunnel to its server is one option with three
  choices, `changes = "server" | "client" | "both"` (TUI: "Changes";
  `wanderlan manage <site> server|client|both`; `wanderlan invite --changes`).
  It covers what goes through that tunnel (VLANs, mappings, its tunnel
  VLANs, breakouts, online state) and the option itself; the address, the
  server and removing the client stay with its server, servers are changed
  by every server. It replaces `managed_by`/`self_managed`, which are read
  once and become `changes`. Older sites do not read it: update all sites.
- Settings take effect at once. The probes of a site carry its control
  and tunnel port (behind their tag, older versions ignore them), so its
  peers follow a change right after the apply (and a rollback) instead of
  after the confirmation and the sync. After another control port the old
  one keeps answering (probes and sync) until every peer probes the new
  one: a server no longer loses its clients (they never get contacted
  first, behind NAT the old port was the only way to it). A new interval
  of the path MTU check counts at once, and after another tunnel port a
  client tunnel runs through NAT until its test finds it direct again. In
  the TUI the settings of this host (Settings `8`, the trunk ports) are
  applied when saved, like `wanderlan settings`; `c` keeps them.
- Breakout only at clients: a server is where the gateways of its devices
  are, a breakout there would only bypass them. The Breakout view and
  `wanderlan breakout` offer only clients, a site that becomes a server
  loses its breakouts, one of a server from an earlier version is ignored
  with a warning; a client + server breaks out only towards its own server.
- Breakout: a frame for a router never floods the tunnels (also while its
  port is gone; the pair of a breakout goes only after its rules); IPv6
  breaks out only what goes to a router of the VLAN (learned from its
  advertisements), devices with global addresses reach each other directly;
  switching IPv6 forwarding on keeps the default routes learned from router
  advertisements; router traffic leaves only by its uplink; the way back
  only from the uplink (no clash with tools that copy conntrack marks),
  ICMP errors of the box reach the device; breakout UDP to the tunnel port
  is masqueraded again; works with `ipv6.disable=1`; a ULA-only uplink does
  not count for IPv6; forwarding switched on by another tool stays; another
  firewall that drops forwarded packets is named in the status.
- Join: a client that invites asks its own server before the new box gets
  its answer (no half-admitted site); a box that claims an identity of the
  network proves that it holds its key; a cloned box is refused also behind
  the same address; a rejoin without changes keeps the code; a rename is
  recognised when the old name went to a new box; mapped VLANs are VLAN
  IDs; a rolled-back first configuration from files is set aside; files do
  not run ahead of the configuration in effect when writing fails.
- Client + server: removing a site with tunnel limits works again; a
  refusal goes down to the clients only when the push held nothing of this
  site; grace times end again.
- Graphs: the VLAN window records only its VLAN (with all VLANs it held
  hundreds of MB); a renamed peer keeps its history; a clock going back
  starts it again; no gaps between parts narrower than the samples; less
  work per second.

### Traffic graphs

- The daemon records the traffic of its tunnels and trunk ports and every
  round trip of the last hour (`history` request): the graphs are full as
  soon as the terminal UI starts, with a real time axis.
- Graphs mirrored: in above the line, out below it, each on a round scale
  of its own, with now, mean and peak in the title; nothing hides the other
  direction any more. `z` switches between 2 minutes, 10 minutes and an
  hour.
- The Overview shows all tunnels together (on a tall enough terminal) and a
  LOAD sparkline per neighbour; the details of a neighbour show its round
  trips over the same time with the lost probes.

### Fixes found in a review

- Sync: a change a client of a client made and the top server refused is
  refused at every site on the way (it no longer goes round and round); a
  rolled-back change of a client stays rolled back (the client learns it);
  a client that is busy or failed is not sent the same change every second.
- A removed peer behind the same NAT address as another client gets its
  grace time too; the grace starts when the change is confirmed; a peer
  that comes back is tested anew (direct or NAT); a client that became a
  server is probed again; the probes restart without "Address in use".
- Rights: the VLANs of the network are decided with the rights of the site
  that passes a change on (a released site below a restricted one does not
  open them); a site new below a client brings its own ports; a tunnel limit
  towards a site a client does not see stays; a rename by a manager the
  client does not see is taken over.
- Validation: two servers at one address are found also with a client in
  between; a VLAN mapping may use one of the site's own VLANs. A native
  mapping drops tagged frames of its VLAN on the trunk.
- `wanderlan vlan <vid>` shows the rates (it measured nothing before); a
  peer that does not answer shows no round trip; rates round to the right
  unit everywhere (`1.0M`, not `1000.0k`).
- TUI: the cursor of the Overview and of the breakouts stays on its row;
  the ports of the VLAN window scroll; the VLANs of a peer keep their order;
  a site renamed in the draft finds its tunnel; an unconfigured site says
  so.

### Client + server: clients with clients of their own

- A client with clients of its own is their server in every respect: it
  knows all sites below it (also the clients of its clients), may change
  them like a server, and its server takes over the changes it passes on
  with the rights of the site that made them. Before, a change only a client
  of a client may make (its own ports) was refused by the server on top, and
  a third level of clients was lost again.
- The role shows it: `client of hq + server` (TUI, `wanderlan status`).
- A site is no longer moved away from under a client + server (it would
  never learn where it went): the change is refused and says how to do it.
- A server made a client of a client + server learns it from its old peers:
  they refused its fetch ("unknown identity"), as they no longer kept the
  keys of a peer in its grace time, and now give it its own view.
- The daemon's socket for the tests of the client tunnels could get the
  tunnel port of its own site by chance (a free port is picked at random);
  that site's tunnels then did not come up ("Address in use") until a
  restart. It now never takes the ports of its site.

### TUI: fixes and easier to use; sites and mappings on the command line

- Editing a site in the TUI kept neither its own ports nor its breakouts (a
  site with its own ports could not be edited by its manager at all).
- A rolled-back change comes back with what was edited during the
  countdown, also when a confirm or rollback comes too late; a review shows
  the draft as it is after a sync; changes of `local.toml` by the CLI are
  noticed (status: `local_fingerprint`); a draft that a sync overtook keeps
  the ports and identities of the other sites. Changes from a peer and joins
  are confirmed by the daemon itself: the TUI says so and waits for them.
- Selections follow their site, mapping or breakout after a sync; new
  mappings and breakouts only offer sites this site may change; the
  invitation form survives a lost connection.
- Site form: "Server" and "Changes" (nobody, a site as manager, or the
  manager and the site itself). "This site" in Settings has a form of its
  own; list and form use the same names.
- From a join to a running site: the server says when the site joined and
  that it starts offline, the Overview names offline sites, and `o` on a
  site of the Overview goes straight to the review.
- Finding out why a tunnel is down: the peer details show where it is
  probed (address, control and tunnel port of that site) and what to check;
  site details show its ports; the status line counts tunnels that are down;
  the reason is under the Sites list.
- Tables size their columns to the content and cut with `…`; the line below
  shows the selected row in full. `?` opens the help at the current view;
  without a daemon the status line says `no daemon`. Popups keep a blank
  margin. The breakout view has one row per segment, `native` for VLAN 1 and
  all uplinks; the daemon reports the uplinks before the first breakout.
- The warning about a ring of tunnels names the limit of a direct tunnel
  when that limit is what leaves the VLANs out.
- CLI: `wanderlan site add|remove|vlans`, `wanderlan vlans` and
  `wanderlan map add|del`, checked by the daemon like every other change;
  `wanderlan reset` names `wanderlan site remove` for the other sites.

### Local internet breakout per VLAN

- A VLAN of a site can reach the internet through that site's own uplink
  instead of the tunnel (`breakout = { <VLAN> = { uplink, except } }` in
  `[site.<name>]`), completely transparently: the devices keep their
  gateway, DHCP and DNS; frames from the trunk to public IPv4 and IPv6
  destinations leave through the uplink, masqueraded, private destinations
  and the exceptions of the VLAN go through the tunnel as before. The
  uplink is the interface of the default route or one chosen per VLAN (a
  second line with a default route of its own). Nothing of a breakout
  reaches a tunnel; a family that cannot break out stays on the tunnel and
  the status says why.
- In the kernel: a veth pair per VLAN and segment (`wlbo<vid>` in the IP
  stack, `wlbp<vid>` in the bridge), the nftables tables `bridge
  wanderlan-breakout` and `inet wanderlan-breakout`, routing rules of
  protocol 87 for the answers, forwarding where it is needed (put back
  afterwards, written down in `/var/lib/wanderlan/breakout-sysctl`). The
  unit may write `/proc/sys/net/ipv{4,6}/conf` and loads `veth`.
- Its manager decides, like for the VLANs of a site. TUI: new view Breakout
  (`7`, before Settings `8`); CLI: `wanderlan breakout`; `wanderlan status` shows it. With eight
  views the brand in the tab bar shows from 90 columns on.
- Update all sites before using it: older ones do not read a network with
  a breakout (networks without one stay as they were).

### Settings of a site only on that site

- Every setting of the Settings view (`8`) changes this site only, in the
  TUI and with `wanderlan settings [<setting> <value|default>]`: the commit
  timeout, the path MTU check and a fixed MSS go into `local.toml`; the
  control port and the tunnel port into the site's own entry of the network
  (`site.<name>.control_port` / `tunnel_port`), which only the site itself
  may change; the other sites learn them with the network and connect
  there (also right after a change: they fetch from where its probes come
  from).
- The values of `[network]` (ports, commit timeout, MTU check, MSS) are only
  the defaults of the sites without their own and cannot be changed any
  more; the network VLANs stay where they were (VLANs `3` → `v`, Sites `2` →
  `m`), with the rights of before.

### Tunnel mode found out by itself; fixes

- No `tunnel_mode` setting and no `wanderlan tunnel-mode` any more: a client
  and its server find out themselves whether the tunnel can run `direct`.
  The client asks for a test in an authenticated probe and listens at its
  tunnel interface for two seconds; the server sends a test frame to the
  client's address at the tunnel port from another port (a tag of the
  tunnel's keys over the request). If it arrives, both run `direct`; two
  failed tests in a row bring them back to `nat`, with a growing pause.
  `wanderlan status`, the TUI (peer details) and the log tell the mode and
  why. Old `tunnel_mode` lines are read and ignored with a warning; with
  mixed versions a network that had `direct` set differs in its
  fingerprint until all sites are updated.
- Sync and joins: a revision cannot run past the largest one (a client's
  view far ahead is refused); a push is answered "refused" or "busy" when it
  was not taken over (it said "ok"); a join never takes over the entry of
  the inviting site; a released client may not change who manages it or
  its server; a client's tunnel port is taken over; the fingerprint does not
  depend on the order of the mappings and tunnel limits (a client re-pushed
  every 15 s); a fetched network that is not newer is not used.
- Control port: at most 8 connections per address and 3 s for a line an
  honest peer sends at once; a push waits for its server's decision.
  Unauthenticated (version 1) announces count only for peers without a
  key; a forged answer no longer ends a probe as "wrong key"; the probe
  service never waits for the controller; a client that is gone is not
  probed at its old NAT mapping forever; a restarted server gets the next
  keepalive at once.
- A renamed client keeps its tunnel up (identity, endpoint and mode move
  with the name). `tunnel_port` must be at most 65534 and neither it nor
  the port above may be the control port.
- `ip_gre` is no longer unloaded (it would remove GRE tunnels of others).
- Faster: a reconcile reads the remote of each tunnel interface with one
  small request instead of every forwarding table of the box; a client that
  is gone costs no `nft` every 2 s; the TUI sums the VLAN traffic in one
  pass and does not redraw for mouse moves.
- CLI: edit commands print why the daemon refused a change and its
  warnings; `wanderlan trunk <site>` needs a tunnel to that site; join and
  rename texts fixed.
- TUI: forms find their site or mapping by name (a sync no longer makes them
  edit another one); editing a site keeps who manages it unless "Changes"
  is changed, a rename there follows the rename rights; a change that was
  rolled back (also by the countdown) comes back into the draft; a draft
  that a sync overtook builds on the new configuration; after a reset no
  old draft is left; c and r work where the banner says so; no frozen
  countdown without the daemon; quitting tells what would be lost; a reset
  shows that it runs; the overview says why tunnels are down (offline, key)
  and a blocked trunk port is freed with `U`; the setup's trunk list
  scrolls, refuses what the port window refuses and takes the whole
  `wanderlan join …` line; the invitation form keeps its input when refused
  and a new invitation opens the list; a server with clients is not
  deleted; the tunnel port is in Settings; site details scroll; the log
  window stays full; the round-trip history shows the newest samples;
  secondary text uses the terminal's dim colour.

### VXLAN tunnels, clients behind NAT

Update all sites and open UDP 51822 (the tunnel port, `network.tunnel_port`)
between the sites: every tunnel is VXLAN now (`vx-<site>` instead of
`gt-<site>`); GRE between the servers is no longer needed.

- Every tunnel is a VXLAN interface on the tunnel port, the VNI from the two
  identities. VXLAN is segmented and aggregated (GSO/GRO) by every kernel
  and offloaded by many network cards. The GRE tunnels of an older version
  are removed on the update.
- A client's tunnel runs in one of two modes, `tunnel_mode` in
  `network.toml`, `wanderlan tunnel-mode <client> nat|direct` or the site
  form of the TUI (its manager decides):
  - `nat` (the default, also right after joining): the client may sit behind
    NAT, several behind the same one, also with a changing public address.
    It opens every connection to its server; its server never contacts it
    first, it answers and sends where the client's packets come from. A
    keepalive frame every 15 s keeps the NAT open; the server learns the
    NAT's port from it in the kernel (nftables table `ip wanderlan`) and
    follows a new port in place.
  - `direct`: the server sends to the client's address, both ends from a
    source port per connection, which spreads the load over the receive
    queues; no keepalives. Between servers always.
- Cheap per packet: only the keepalives reach the learning rule (data frames
  stop at one compare of their inner ethertype), and where connection
  tracking is loaded the server exempts the tunnel packets from it
  (`notrack`). The table is written in the syntax of `nft -f`, so nftables
  1.0 (Debian 12) works too.
- The MSS is 94 bytes below the path MTU for every tunnel; larger packets are
  fragmented outside as before, also with DF.
- Through NAT both ends send from the tunnel port. A VXLAN interface cannot
  be held to one source port any more (Linux includes the upper end of the
  range since March 2026), so a rule in `ip wanderlan` sets the tunnel port
  in the packets of these tunnels.
- A client sends its changes to its server itself (`SYNC` with a body); the
  server no longer fetches them. Its probes are answered, and the server
  probes it only where its authenticated probes come from, once that place
  answered a challenge.
- Several clients may share an address when they have identities; a box
  that joins behind the NAT of a client becomes a client of its own (with the
  same host name it needs `--name`).
- The service also has `CAP_NET_RAW` and `AF_PACKET` (for the keepalives)
  and loads the module `vxlan` instead of `ip_gre`.

### Identities and keyed tunnels

Update all sites: an older version cannot read a `network.toml` with
identities, and joins need the new join protocol (2) on both sides.

- Every box has an identity, an X25519 key pair created when it is first
  configured or joins (`/var/lib/wanderlan/identity`); its public key is the
  site's `id` in `network.toml`. A site of an older version claims its
  identity at its first start.
- The keys of a tunnel derive from the two identities and never travel: the
  VNI of the tunnel (the kernel drops packets of another box), the key of
  the control probes (version 2, `WLP2`: every probe and answer carries a
  tag) and the key of the configuration sync (`SYNC`, both sides prove their
  key over fresh nonces).
- A tunnel to a site with an identity comes up only once that site has
  answered the probes with its key. Something at its address that answers
  with another key keeps it down ("wrong key"); `wanderlan status`, the TUI
  (peer details) and the log say so.
- Joins tell boxes apart by their identity: the same box joins again (also
  from a new address); a reset box takes over its old entry only if the old
  box does not answer any more; a second box at the address of a running
  site, or a cloned machine with the identity of a running site, is refused.
  Before, a second box at the same address (behind the same NAT) took over
  the first one's site silently when it joined with its host name.
- Renames are recognised by the identity; a `network.toml` written without
  the `id` lines keeps the identities.

### Several trunk ports

- `trunk = ["ens19", "ens22"]` in `local.toml`: several interfaces form the
  trunk, bridged like the ports of a switch (the first is the main port).
  The same for a tunnel with a trunk of its own (`[tunnels.<site>] trunk =
  [...]`), so a server says for each site exactly which ports carry it and
  a client which ports are its trunk. A port belongs to one segment.
- Settings (7) and Sites `l` list the interfaces of the host to choose the
  trunk ports from, several at once (`Space`, `m` for the main port, a
  name that is not there yet in the last row). Ports of a bridge of
  someone else are grey with the reason. A port of another segment (the
  default trunk, the trunk of another tunnel) moves here when chosen; that
  segment keeps the rest, and a tunnel left without ports uses the default
  trunk. The window, like `wanderlan trunk <site> ens20,ens21`, says what
  changes elsewhere.
- An interface the tunnels run over can be a trunk port again, marked with
  a warning ("tunnels to office, site2"). Which interface that is, the
  daemon asks the kernel the way the tunnel packets are routed, with the
  policy rules: behind a VPN such as Tailscale or WireGuard the default
  route's interface is no longer taken for it. `wanderlan trunk` warns
  instead of refusing, and with `--confirm` leaves such a change
  unconfirmed, so the rollback can still save the site.
- A further port that is missing (unplugged) is shown and left out instead
  of stopping the site; a loop between two trunk ports shuts the further
  one down (BLOCKED, `wanderlan unblock <port>`), never the main port.
- Fix: an interface that is no longer a trunk port is taken off the bridge;
  before, it stayed bridged after the trunk was changed.

### Renaming sites

- A site can always rename itself, also a client that is restricted:
  Sites (2), `N` (a window with only the new name), or `wanderlan rename
  <site> <new-name>`. Its manager (`managed_by`, "Changes") may rename it
  too; other sites may not, and a client never renames its server. Before,
  a client could not rename itself at all. (`rename_by_manager` of 1.0.22
  is read and ignored with a warning.)
- The rename reaches every site: a renamed site is recognised by its
  address. The server takes over the new name of its client (also where
  others refer to it, e.g. `managed_by`), the client follows a rename by
  its server (its `self` in local.toml), and every site moves the trunk of
  the tunnel to the renamed site in its local.toml along. Before, the
  server refused the client's change and the client refused the server's
  network, so they stayed apart.
- Fix: after a site was renamed (or replaced by one with the same
  address), its old name kept answering for the address, so the renamed
  site was given an empty network and fetched it again every second.
- A renamed site shows as changed (`*`) in the draft, not as a new site
  and a removed one.
- The site window no longer offers "any site" under "Changes" and has no
  "Connected to" any more: a site added by hand is a client of this site,
  an edit keeps the role (`wanderlan role` changes it). `wanderlan manage
  --anyone` is gone too.

### A more readable network.toml

- Every site is a table `[site.<name>]` with everything about it:
  `server = "hq"` for a client (a server has no `server`; no more
  `uplink = ""`), its VLANs, its mappings as `map = { <source VLAN> =
  <mapped VLAN> }` (e.g. `map = { 13 = 113, 20 = "native" }`, read like the
  mapping view) and the limits of its tunnels as `tunnel_vlans = { hq =
  "30-40" }`. Before: `[[site]]` with `name`, separate `[[map]]` blocks with
  `site`, `local` and `shared`, and `[[tunnel]] between = [...]`.
- The old form is still read. The daemon writes an old file in the new form
  when it starts (the revision stays) and keeps it as `network.toml.v1`; an
  older version can only read that one.
- The sites exchange the network in the old form, byte for byte as before,
  so sites with older and newer versions keep syncing during an update.
- Messages say `server` where they said `uplink`, and name the sites of a
  tunnel limit instead of its number.

### VLAN mappings: source VLAN and mapped VLAN

- A mapping now speaks of the **source VLAN** (the VLAN of the network,
  before "shared") and the **mapped VLAN** (its name on the site's trunk,
  `native` or a VLAN ID; before "local"): in the mapping table (columns
  Site, Source VLAN, Mapped VLAN; meaning `source VLAN 15 = VLAN 115 at
  site2`), the edit window (the same order), the site details, the
  invitations, the help, the check messages, the log lines of the
  translation, `wanderlan invite --map MAPPED:SOURCE` and the README.
- `network.toml` keeps its keys (`local`, `shared`); existing files load
  unchanged.

### The system stays clean

- Whenever the service ends (stop, update, crash, kill), systemd runs
  `wanderland --cleanup`: bridges, tunnels, tc rules and the nftables
  table go, also what a crashed daemon left, and the kernel's `gre0`,
  `gretap0` and `erspan0` when nothing else needs `ip_gre`. A start
  builds everything anew; before, a crash left the network running.
- The cleanup also runs before every start, for when the one after the
  end could not run: after `systemctl kill`, some kernels kill a process
  started into the service's cgroup at once.
- A step of the teardown that fails no longer stops the others: the
  bridge and the tunnels go anyway, the error lists what failed
  (`Cleanup failed: ...` in the journal).
- An internal error removes everything before the daemon exits.
- The kernel modules are loaded when the service starts, not at every
  boot (no `gre0` while wanderlan does not run).
- `apt remove` runs the cleanup also when the daemon was not running.
- An update restarts the daemon (as before; now tested).

### Faster and more robust

- Forwarding: every bridged frame of the host passes one nftables rule;
  only TCP SYNs go on to the MSS rules (before: four rules per tunnel for
  every frame). All VLAN translations of a direction share one tc
  priority: one lookup per frame instead of one per translation. Both
  are rebuilt once after the update.
- MSS clamping from the start (from the MTU of the interface towards the
  peer until the path is measured), kept when a re-measurement fails.
- New VLANs reach the tunnel ports only after the split horizon covers
  them; teardown removes the tunnels before the split horizon; without
  nftables only the MSS clamping is missing.
- Loop guard: blocks of further trunk ports survive configuration
  changes and automatic confirmations; it works after a failed reconcile
  too; threshold 20 moves per 10 s (roaming devices and duplicated MAC
  addresses no longer cut a tunnel); bounded memory in a broadcast storm.
- The daemon restarts itself (through systemd) when its netlink
  connection dies; the sync server and the API have limits (connections,
  time, size); timeouts and revisions from the network are range-checked;
  a rolled back client change is not fetched again at once; the status
  is computed again only after a change; files are synced to disk.
- TUI: a request while the daemon is away no longer hangs ("Applying"
  forever); the tunnel search can be changed when it matches nothing; a
  delete question removes exactly the site or mapping it named; the trunk
  port window reloads after a reconnect and refuses typed ports of a
  foreign bridge; several small fixes (VLAN window navigation, scrolling,
  the second status line, Space in the key bar).
- Configuration: the same ports in another order for two segments, and an
  empty trunk list for a tunnel, are errors; a warning for an own VLAN
  that is also the local side of a mapping; tunnel trunks are checked
  against the real tunnels; `wanderlan vlan native`; `wanderlan status`
  shows all trunk ports; `wanderlan trunk` drops duplicate ports.

### Live traffic per VLAN

- The peer details (Overview, `Enter`) list the VLANs of the tunnel with
  their traffic now, the busiest first; `Enter` opens one: every port of
  this site with that VLAN, in and out now, bytes, packets, the MAC
  addresses behind each port, a graph, the mapping at this site, the
  tunnels that carry it and where it is passed on. `m` opens its MAC table
  (filter word `vlan:20`). Left/Right go to the next peer (was Up/Down).
- `wanderlan vlan <vid> [--json]` prints the same.
- The bridges count per VLAN and port (`vlan_stats_per_port`). The kernel
  takes that only from a new bridge: after the update the bridge is built
  anew once, a short interruption. A kernel without the counters keeps its
  bridge and shows no traffic per VLAN.

## [1.0.0] - 2026-11-25

Simpler: the sites behave like one switch, and a new site joins with a
single command. Update all sites; 0.1 and 1.0 do not sync with each other.

### Version numbers

- wanderlan is 1.0.0, and every commit on `main` raises the last number:
  1.0.1, 1.0.2, ... (`scripts/version.sh` counts the commits since the
  version in `Cargo.toml` was set; CI, packages and `--version` show it).
  The APT repository keeps the newest 20 and every tagged release.
- Packages are named exactly like the version (`1.0.2`, no `-1`), and
  `wanderlan --version`, the daemon's log and status, the CI job names and
  summaries name the commit too: `wanderlan 1.0.2 (c463aa1)`.

### network.toml

- wanderlan is no mesh, so nothing is called that any more: the shared
  configuration is `/etc/wanderlan/network.toml` with a `[network]` table,
  `wanderlan apply --network`, "network revision" everywhere.
- Upgrading moves an existing `mesh.toml` (also the confirmed copy and
  `*.rejected`) to `network.toml` at the first start and renames its `[mesh]`
  table; files and sites with the old table name are still read. Sites with
  an older version cannot read `[network]`: update all sites, until then
  changes do not reach the old ones (their tunnels keep running).

### Like a switch: no hubs and spokes

- Every site has a tunnel to every other site; all tunnel ports are isolated
  (split horizon), so the network stays loop-free. All sites must reach each
  other in the transport network.
- VLANs per site (`[[site]] vlans = "20,30"`), like the allowed VLANs of a
  switch port; a tunnel carries the VLANs both of its sites take part in.
  `network.vlans` is the default. Mappings (native → VLAN, VLAN → VLAN) as
  before, checked against the VLANs of their site.
- `role` and `hub` in existing configurations are ignored with a warning.
- The loop guard also detects MAC addresses moving between the trunk and a
  tunnel (a loop through the LANs of two sites) and always shuts down the
  tunnel, never the trunk.

### Invitations and joining

- `wanderlan invite` on any site creates a one-time code and prints the
  command for the new site: `wanderlan join <address> <code>`. Codes do not
  expire; they are used up or deleted (`wanderlan invite list`, `wanderlan
  invite delete`). They survive restarts (`/var/lib/wanderlan/invites.json`,
  mode 0600).
- `wanderlan join <address> <code>`: the new site takes its name from the
  host name and picks the trunk itself (the interface that does not lead to
  the inviting site); the inviting site adds it with the source address of
  the request and answers with the configuration. Both confirm
  automatically once they reach each other; a site that never comes up is
  removed again after `commit_timeout` and its code becomes usable again.
  Wrong codes are rate-limited.
- The setup wizard offers "Start a new network" (name, trunk and address
  suggested; afterwards it creates the first invitation) and "Join an
  existing network". The overview shows the open invitation; `i` creates one
  (Sites and Setup views).

### Reset

- `wanderlan reset` (and `R` in the Setup view) removes the bridge, the
  tunnels, all VLAN and MSS rules, the configuration and the invitations; the
  site is unconfigured again, like after the installation.

### VLANs like a switch trunk

- Without `vlans` (or empty, or `"all"`) every VLAN and the untagged traffic
  pass. This is the new default of the setup wizard.
- `native` in a VLAN list is the untagged traffic (carried as VLAN 1 between
  the sites, like the default native VLAN of switches), e.g.
  `vlans = "native,10-50"`. A site's own native mapping takes precedence.

### Invitations with rules, online/offline, managed sites

- An invitation carries rules for the new site: name, VLANs, VLAN for its
  untagged traffic, translations (`wanderlan invite --name … --vlans …
  --native … --map L:S`; TUI: Sites, `i`). Open invitations can be listed
  and deleted in the TUI (Sites, `I`).
- New sites start offline (`[[site]] online = false`): their tunnels stay
  down until a user takes them online (`wanderlan online <site>`, TUI: `o`).
  The state is part of the shared configuration and survives restarts.
- The inviting site manages the new site (`managed_by`): only it may change
  the new site's VLANs, mappings and online state, unless it allowed the site
  to manage itself (`--self-managed`).

### Robust operation

- Reset under systemd: the unit protects `/var/lib` (`ProtectSystem=strict`),
  so the reset failed with "Read-only file system"; it now empties
  `/var/lib/wanderlan` instead of removing it. Every step of the reset runs
  even if an earlier one fails, and the daemon checks the end state and
  reports what is left. As root and outside containers the reset also
  unloads the kernel module `ip_gre` if no other GRE tunnel uses it, so the
  kernel's devices `gre0`, `gretap0` and `erspan0` disappear.
- Starting a new network after a reset was refused ("peer … has a newer network
  configuration") because announcements of the old network were kept; only
  reachable peers of the new configuration count now.
- Only one daemon runs: a second `wanderland` (e.g. typed instead of
  `wanderlan`) stops without touching anything; it used to take over the API
  socket and tear down the network when it was stopped. Started from a shell
  without `--foreground`, `wanderland` only explains what it is. A deleted
  API socket is created again within seconds.
- `wanderlan join` returns once the inviting site has confirmed the new
  site too, so `wanderlan online <site>` works right after it; `apply`,
  `online`, `offline` and `manage` wait for a pending join or synchronised
  change instead of failing.
- The daemon exits for a restart by systemd if one of its services stops;
  panics are logged. The unit restarts it always (also after a kill) and
  never gives up.
- TUI: when the daemon is not reachable it shows the state of the service
  and its last log lines; after a reset (also a failed one) everything is
  reloaded; interface lists are always current and never offer the kernel's
  fallback devices (`gre0`, …).
- Tests: `scripts/systemd-test.sh` runs the package's hardened unit under
  systemd through the steps users take (also in CI).

### Who may change what

- A site that joined with an invitation and was not released is restricted:
  it cannot change any VLANs, mappings or online state, neither its own nor
  those of other sites, nor the VLANs of the network (before it could change
  the network's VLANs and those of the first site); only those of sites it
  invited itself. Released (`self_managed`), it has the same rights as the
  site that invited it. Timeouts, MTU check, MSS, port and invitations stay
  open to every site.
- Visible and adjustable: the Sites view has a column MANAGED BY and the site
  form a field "Changes" (only the manager / the manager and the site /
  any site); Settings shows who manages this site and which sites it
  manages; a restricted site shows it in the overview and the VLAN view, and
  the edit keys explain why they refuse. CLI: `wanderlan manage <site>
  [--by S | --anyone] [--self-managed yes|no]`.
- After "Start a new network" the setup opens the invitation form (rules and
  who may change them) instead of creating an invitation without rules.
- Sites added by hand are managed by the site that added them (field
  "Changes").
- A site managed by itself ("only hq may change hq") is not
  restricted: it changes the network's VLANs and its mappings as before
  (it was shown read-only and its edits were refused).

### Servers and clients

- A site that joins with an invitation is a client of the site that invited
  it (`[[site]] uplink = "hq"`): its only tunnel leads there, so it only
  has to reach that site. Sites without uplink are servers, connected with
  each other as before (split horizon). Clients have no tunnel to each other;
  every tunnel carries the VLANs both ends take part in, so two clients meet
  only in a VLAN they and their server share.
- Configurations without `uplink`: a site with a manager (`managed_by`)
  becomes a client of it. Update all sites: older 0.2 builds refuse the new
  key.
- Visible everywhere: column ROLE (`server`, `client of hq`) in Sites and
  in the overview, the own role in the overview header and in Settings
  (with its clients), `via hq` for sites without a tunnel from here, also
  in `wanderlan status`. Change it in the site form ("Connected to") or with
  `wanderlan role <site> server|client <site>`.
- A client that joins again through another site becomes a client of that
  site.
- Clients never see the clients of other servers: a client's configuration
  (TUI, status, `network.toml`) contains only itself, its server and its own
  clients; servers keep the whole network. Each peer gets its view in the
  sync; a client's changes are merged by its server (only its own entry,
  its own clients and the network settings, checked against its rights).
  A client may only change itself and its own clients.
- VLAN mappings (table and form) show whether a site is a server or a client:
  `office (client)`.
- Sync: a higher revision with the same content (e.g. a site taken offline
  and online again quickly) is adopted, so the revisions agree everywhere;
  a local change is no longer refused as outdated because a peer only has a
  higher revision number with the same content.
- The log names why a tunnel is down: blocked by the loop guard, this site
  offline, or the peer offline (before it always said loop guard).

### Trunk per tunnel

- A tunnel can have a trunk of its own (`local.toml`: `[tunnels.<site>]
  trunk = "ens20"`): it becomes a segment of its own at this site, with a
  bridge `wl-<trunk>` that carries the same VLANs and mappings as the
  default trunk. Only that network reaches the site at the other end through
  this site. The default trunk stays in `br0`, so existing installations do
  not change.
- TUI: Settings lists the trunk of every tunnel ("Trunk per tunnel"),
  Enter changes it; the overview shows the traffic of every trunk, the peer
  details the trunk of the tunnel. CLI: `wanderlan trunk <site>
  <interface|default>`. The interface that leads to the other site is
  refused.
- The loop guard watches every bridge of wanderlan; the MAC table, the
  flushes after topology changes and the cleanup cover all of them.
- Renaming a site in the TUI also renames it where it manages other sites
  (`managed_by`) and in `[tunnels.<site>]`.

### Own VLANs

- A site can have own VLANs (`[[site]] own_vlans = "50"`): on its trunk and
  towards its own clients, never towards its server. The site itself may
  always set them, also when its server manages everything else (a
  restricted client). TUI: VLANs, `o`, and the site form; CLI:
  `wanderlan own-vlans <site> <vlans|none>`. The Sites view shows them as
  `13 +50`.

### Documentation

- README rewritten around what wanderlan is today: concepts (servers and
  clients, VLANs like a switch trunk, mappings, who knows and who may
  change what), a quick start that follows the wizard, everyday tasks, a
  complete configuration reference, how it works, and the project
  decisions. The TUI help and the open questions follow suit.

### VLANs per tunnel

- A tunnel can carry less than the VLANs both of its sites take part in:
  `[[tunnel]] between = ["dc", "lab"] vlans = "30-40"` (or `"none"`). So
  `dc – hq` can carry 10-20 and `dc – lab` 30-40. With a trunk of its own
  for a tunnel, the same VLAN IDs on another interface reach another site.
- VLANs (`3`), `t`: every tunnel with what it carries and its limit
  (`Enter` limits, `d` lifts); `wanderlan tunnel-vlans <site> <site>
  <vlans|all|none>`; the peer details mark a limited tunnel.
- Whoever may change one of the two sites may limit their tunnel; a client
  sees and changes only its own tunnels.
- Passing on over servers: a server passes a VLAN on between two other
  servers when it is the only way between them for that VLAN (e.g. VLAN 30
  only on `hq – dc` and `dc – lab`: `hq` and `lab` meet through `dc`). Per
  VLAN, tunnels in the same block (every pair with its own tunnel, or a
  ring) keep the split horizon, tunnels of different blocks pass on: no
  loops. A ring without every direct tunnel is not passed on; `validate`
  and the TUI warn. Such a site keeps the split horizon with nftables
  (`wl split` rules, read back on every reconcile, set before `isolated` is
  dropped); all others keep the kernel's `isolated` flag as before.

### Faster, and sync problems in plain sight

- A server that cannot take over a change of its client says so: `refused`
  in its overview (CONFIG column), the reason in the peer details and in
  `wanderlan status`. The client learns the reason with its next fetch,
  takes the server's configuration back after 15 s and shows "Your change
  was not taken over by …" in its overview and status. Before, the client
  kept its change silently and never got in sync again.
- A refused configuration is not fetched again for 10 minutes, then it gets
  another chance; before, it was skipped until the next restart.
- A newer revision with the same content is taken over without fetching,
  applying or a countdown (clients saw "applied (0 system changes)" for
  every change elsewhere in the network).
- The status reuses the forwarding table for 5 s instead of reading it on
  every request; the MSS rules are read from `nft` at most every 2 minutes
  (written ones are remembered), so a firewall reload is still repaired.
  The expected version of each client is computed once per change instead
  of every second.
- Sites (2), the network list of the overview and `wanderlan status` show
  each server with its clients indented below (`└ shop`); Up/Down follow
  that order.
- Log: a site that joined again through another site and did not come up in
  time "stays a client of" its old server; the message no longer claims it
  was removed.

### A better terminal UI

- The bottom bar always shows `? help` and `q quit` and drops the least
  important keys when it is narrow; missing keys are in it.
- Messages that do not fit get a second line; `M` shows the last 20. The
  status line of every view names problems of this site (an error, blocked
  ports, refused changes, a change not taken over). The draft says how many
  changes it holds; new and changed mappings and tunnel limits are marked.
- Below 80×24 the TUI says the terminal is too small instead of cutting.
- Every list keeps its scroll position, shows a scrollbar when it overflows
  and moves with PgUp/PgDn/Home/End. The overview shares its space between
  the neighbours and the sites, with one cursor through both; it shows all
  sites now. Sites lost the boxes that repeated Settings (7). Forms wrap
  their hints and scroll; wide terminals show VLANs and trunk per tunnel.
- `c` and `r` work while a window is open; `r` asks, deleting an invitation
  asks, Esc in a form with input asks; Enter means no where a wrong yes
  loses something.
- `/` searches in Sites, the VLAN mappings, the tunnels and the log. The log
  shows local time (from `TZ` or `/etc/localtime`; `t` switches to UTC).
- Site details (Sites, Enter, or Enter on a site in the overview): role,
  VLANs, every tunnel with what it carries, mappings, rights; Up/Down goes
  to the next site, as in the peer details. Edit is `e`.
- With `--mouse` a click selects a row (a second click opens it), the
  wheel scrolls the list under the pointer instead of moving the focus of a
  form, and the keys of the bottom bar can be clicked.

### More to see

- Settings view (7): every setting with an explanation.
- Peer details (Overview, Enter): traffic graph, round-trip history,
  min/avg/max round trip, jitter, probe loss, estimated latency, byte,
  packet, error and drop counters. The overview shows the total traffic of
  the tunnels and the trunk.

## [0.1.0] - 2026-11-24

First release. Everything below this line went into it.

### Continuous delivery

- Every commit on `main` whose CI run is green is published to the APT
  repository automatically (`publish.yml`), as version
  `<version>+<CI run>.g<commit>-1`; the binaries report the same version.
  The newest 20 commit builds per architecture stay in the repository,
  tagged releases forever; a published file never changes.
- After every publication `verify-apt.yml` installs from the repository on
  Debian 13, Debian 12 and Ubuntu 24.04 (README commands, exactly this
  version, downgrade) and runs two hosts with the example configuration.
- CI and Release build through the same workflow (`build.yml`): native
  amd64 and arm64 builds with a smoke test of the package
  (`scripts/smoke-test.sh`).
- Fix: the release smoke test validated the examples under
  `/usr/share/doc`, which slim Debian images do not install; it now checks
  the unpacked package and the installation separately.
- Workflows use the Node 24 versions of the Docker and artifact actions,
  without provenance attestation and build records.

### Fixes

- Loop guard: the FDB watch socket has a 4 MiB buffer and NETLINK_NO_ENOBUFS,
  so a broadcast storm cannot overflow it, and the watch is set up again if
  it ever ends.
- Integration test of the loop guard: the loop is started with ARP
  broadcasts; before, known unicast never entered the second path and the
  test only passed by chance.

### Milestone 7 – TUI and CLI

- Interactive terminal UI (`wanderlan` without arguments, ratatui +
  crossterm, keyboard first, `--mouse` optional, works in 80×24 and over
  SSH): overview with live peer status, sites with forms and in-field
  validation, network and local settings, VLAN range and mapping table with
  immediate conflict marking, MAC table (filter, sort), live log (filter by
  level and peer), setup wizard on first start.
- Changes are collected in a draft; `a` shows the diff against the running
  configuration and applies it; a countdown banner shows pending changes
  (also those from the sync), `c` confirms, `r` rolls back; `?` help.
- Without a daemon the TUI explains why and reconnects every 2 s.
- CLI: `status [--json]`, `validate`, `apply`, `confirm`, `rollback`, `init`,
  `export`, `unblock`, `log [-f]`, `probe`.
- Tests: state machine unit tests, snapshot tests of every screen at 80×24,
  and an integration test that drives the TUI in tmux.

### Milestone 6 – Daemon API, commit with rollback, loop guard, sync

- Unix socket API `/run/wanderlan/wanderlan.sock` (JSON lines, mode 0660,
  group `wanderlan`): status, event subscription, get/validate/apply
  configuration, apply edited files, confirm, rollback, interfaces, MAC
  table, unblock, MTU probe.
- Commit with rollback: every change must be confirmed within
  `commit_timeout`, otherwise the previous state is restored; edited files
  that are not confirmed are restored and kept as `*.rejected`, also across
  a restart. Confirming a local change raises the network revision.
- Loop guard: MAC addresses flapping between GRETAP ports shut down the
  offending port (spoke ports first) until `wanderlan unblock`.
- Automatic sync of `network.toml`: probes announce revision and fingerprint,
  sites fetch a newer network from a direct peer over TCP, apply it with the
  commit timer and confirm it automatically once a peer is reachable;
  rejected versions are not fetched again, removed peers may fetch for 5
  minutes, changes based on an outdated revision are refused.
- Event log (ring buffer, also to journald), throughput per port.
- Netlink dumps on one socket are serialised (concurrent dumps fail with
  EBUSY); a restarted daemon keeps the existing MSS rules.
- Integration tests: rollback after the deadline, rollback of edited files,
  invalid configurations with line numbers, an external layer-2 loop cut by
  the loop guard, sync of a change to all sites, refusal of outdated
  changes, a new site fetching the network from its hub.

### Milestone 5 – MTU and MSS

- Control probes between the daemons (UDP on `<address>:control_port`, only
  from direct peers): reachability and RTT every 5 s, path MTU by binary
  search with the DF bit set (`IP_PMTUDISC_PROBE`) at start, every
  `mtu_probe_interval` and whenever a peer becomes reachable again.
- MSS = path MTU − 82, clamped with nftables in table `bridge wanderlan`
  for SYNs entering and leaving each tunnel port (IPv6: −20); ports without
  a measurement use the smallest measured value; `mss` in the configuration
  replaces the measurement. The table is replaced atomically and recognised
  by rule comments.
- Works around swapped `<`/`>` operators in the `nftables` crate 0.6.3.
- GRETAP fragmentation stays on as safety net.
- Integration tests: spoke3 with a 1400-byte underlay measures 1400 and
  clamps to 1318, a 100 MB TCP transfer arrives intact with MSS 1318 in the
  SYN, 1500-byte inner packets with DF and 4000-byte UDP datagrams arrive
  (fragment counters prove the GRE fragmentation).

### Milestone 4 – VLAN mappings

- Native mapping: untagged traffic on the trunk is mapped to a shared VLAN
  (`pvid untagged` on the trunk).
- VLAN translation with tc `clsact`, `flower` and `action vlan modify` via
  netlink (local → shared on ingress, shared → local on egress). Frames that
  arrive tagged with a translation target are dropped (`gact drop`) so the
  local VLAN and the translated VLAN never merge; chained translations keep
  their targets on the trunk.
- wanderlan recognises its tc rules by an action cookie (`wl:i130>30`) and
  never touches foreign filters; the clsact qdisc is removed only if no
  other filters use it.
- Integration tests: untagged client reaches VLAN 20 at other sites, local
  VLAN 130 reaches VLAN 30, tagged VLAN 30 at the translating site does not
  leak, conflicting mappings are rejected, reload is idempotent.

### Milestone 3 – Hubs and spokes

- Five-site integration topology: two hubs, two spokes at the first hub, one
  spoke at the second hub, each site with its own underlay network behind a
  router (standing in for the existing transport network/VPN).
- Tests: VLAN 20 between spokes at the same hub and at different hubs, split
  horizon (`isolated` on hub-to-hub ports, own broadcasts never return, also
  with three hubs, all connected with each other), topology check via `wanderlan validate`,
  hub container restart, daemon crash with adoption of existing interfaces.
- After a topology change the daemon flushes the learned MAC addresses of
  the bridge, immediately and again after 10 s and 30 s, so that entries
  learned while the sites switch one after another do not blackhole traffic.

### Milestone 2 – Two hubs

- System access behind the `NetOps` trait: an rtnetlink backend for links,
  bridge options, GRETAP, bridge port isolation and bridge VLANs, and an
  in-memory fake kernel for tests without root.
- Desired state derived from the configuration and a reconciler that only
  changes what differs; applying the same configuration twice changes
  nothing. On stop the daemon removes every interface it created (marked
  with the alias `wanderlan`) and leaves foreign interfaces alone.
- Daemon `wanderland`: periodic reconciliation, reload on SIGHUP, cleanup on
  SIGTERM, every system change logged at info level, journald under systemd.
- Docker stages `build` (static musl binaries and .deb for amd64/arm64),
  `artifacts`, `testnode` (the .deb installed with apt) and `modloader`.
- .deb with systemd unit (CAP_NET_ADMIN only, hardened), conffiles in
  `/etc/wanderlan`, group `wanderlan`, examples in `/usr/share/doc`.
- Integration tests with Docker Compose: two hubs, ping in VLAN 20, VLANs
  outside the range and untagged traffic are not bridged, idempotent
  reload, cleanup on stop. CI runs them with the installed package.

### Milestone 1 – Skeleton and configuration

- Cargo workspace with the library `wanderlan-core`, the daemon `wanderland`
  and the TUI/CLI `wanderlan`; clippy denies `unwrap`/`expect` outside tests.
- Docker build with the stages `base` and `check` (fmt, clippy, tests);
  `scripts/check.sh` runs it locally, `ci.yml` on every push and pull request.
- Loading and validation of `network.toml` and `local.toml` with line numbers:
  unique names and addresses, hub/spoke references, topology check, VLAN
  ranges and mappings, durations, MSS, unknown keys.
- `wanderlan validate <file> [--local <file>]` and `wanderlan init`.
- Scope: wanderlan builds no VPN. An existing transport network (usually a
  VPN set up beforehand) connects the sites; wanderlan only handles layer 2
  and VLANs on top of it.
