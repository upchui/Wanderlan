[← README](../README.md) · [Documentation](README.md)

# How it works

## On each site

The daemon creates, and removes again whenever the service ends (a stop,
an update, a crash or a kill: systemd then runs `wanderland --cleanup`, and
once more before every start in case that could not run):

* `br0` (another name where `bridge` in `local.toml` gives one, see
  [Configuration](configuration.md)): a bridge with VLAN filtering, no
  spanning tree of its own (it passes the messages of the switches on, see
  [The spanning tree of the switches](#the-spanning-tree-of-the-switches)),
  no default VLAN and no netfilter calls of its own (but see
  [the box's own rules](#the-boxs-own-rules-for-bridged-frames)), counting
  the traffic per VLAN and port
  (`vlan_stats_per_port`), with the trunk as a port. The kernel takes the
  counters only from a new bridge, so a bridge of an older version is built
  anew once (a short interruption); on a kernel without them the bridge
  stays as it is and the traffic per VLAN is not shown;
* `wl-<interface>`: the same for every further trunk ("trunk per tunnel");
* `vx<identity>`: a VXLAN tunnel, named by the start of the identity of
  the peer (13 characters of base32, `vxk3fa…`; `ip link` shows its
  alias `wanderlan <peer>`; none to a peer without an identity), so a
  rename keeps it and two peers with the same name have
  their own (UDP 51822, the VNI of the two identities,
  no learning, no DF outside, a UDP checksum only over Ethernet, MTU 1500) to its server,
  to each of its clients and, on a server, to every other server. It sends
  from any address of the box (over IPv6 from the site's IPv6 address: `local
  2001:db8::1` in `ip -d link`; it takes packets without a UDP checksum,
  `udp6zerocsumrx`, and sends none where it has no UDP checksum,
  `udp6zerocsumtx`); where to is its default FDB entry
  (`bridge fdb show dev <tunnel>`: `00:00:00:00:00:00 dst …`), for a client
  behind NAT the address and port its packets come from. In `nat` mode
  both ends send from the tunnel port, otherwise from a port per
  connection. The ports between servers are `isolated` (split horizon: a
  frame from one server is never forwarded to another server); the ports of
  clients and uplinks are ordinary ports, a tree that is loop-free by itself.
  The VXLAN tunnel of an encrypted peer runs inside WireGuard, over IPv4
  (also in a network over IPv6): from the inner address of this site to
  that of the peer (`local 24x.…` in `ip -d link`), on the tunnel port + 2,
  without a UDP checksum (WireGuard authenticates every packet), a fixed
  source port or learning; `wanderlan status` shows its mode as `wg`;
* `wlg<tag>` (`wlgx` in the default network; alias `wanderlan`, in a
  further network `wanderlan lab`): the WireGuard device of the network,
  there while one of its tunnels is encrypted, on the tunnel port + 1 (UDP
  51823), MTU 1554, with the inner address of the site (a /32 out of
  240.0.0.0/5, derived from its identity: a reserved range no LAN,
  provider or CGNAT uses, which never leaves the box but encrypted) and a
  route (/32, `proto static`) to the inner address of every encrypted
  peer, added only where the box has no route to that address through
  another interface (it replaces only one of its own). Only root sends to
  the inner addresses (240.0.0.0/4, the box's own and the limited
  broadcast 255.255.255.255 excepted) and binds a port of wanderlan:
  cgroup programs on the connect, sendmsg and bind calls keep other users
  of the box from the tunnels, as from the peers of
  plain tunnels at their tunnel port. Where the kernel cannot run them
  (no cgroup v2, a kernel without the programs), nothing keeps other users
  of the box from the tunnels, and `wanderlan status` warns. While the box
  has tunnels the programs are pinned next to those of the tunnels
  (`/sys/fs/bpf/wanderlan/guard-…`), and a stop, a reset and the cleanup
  remove the pins after the tunnels. The programs
  see the destination a program names, not the tunnel packets: what a
  program sends to another site from an [address of the box in a
  VLAN](box-interfaces.md) passes, whoever runs it. The chains `wl-forward`
  and `wl-local` of the nftables
  table `ip wanderlan` drop what the box would forward into a WireGuard
  device (comment `wl forward`), and what it sends to an inner address
  with IP options (`wl options`: a source route would take it past the
  programs). The chain `wl-input` takes
  at the inner port only what comes out of a WireGuard device of the
  network to the box's inner address from the
  inner address of a peer with the VNI of the tunnel to that peer (comment
  `wl senders 51824`, which also exempts it from connection
  tracking) and drops all else to the box (`wl others`): a VXLAN socket
  tells its tunnels apart by the VNI alone, and a peer could otherwise
  send into the tunnel to another peer. A packet in fragments needs the whole
  VXLAN header in the first of them. Where nftables refuses that rule
  (it reads the VNI as raw payload), the other chains go in all the same
  and the reconcile reports the error. Its private key is derived from the
  identity; each peer has the public key from its probes, the preshared
  key of the pair and its inner address as allowed IP (/32). A server or a
  client has the address and WireGuard port of its server as endpoint (a
  client with a keepalive every 25 s), as do servers among each other; a
  server has none for its clients and takes the address their packets come
  from. WireGuard also follows a server whose packets come from elsewhere
  (a NAT in front of it that gives them another source port): the endpoint
  is left there while the session lives, and set again at once where
  another one is wanted, or once there was no handshake for three minutes.
  (A server that moves its ports says so a moment before it moves: what it
  still sent from the old one draws the endpoint back there. So it is set
  once more three seconds later, where it is the one it was before.) A
  peer whose probes say it restarted is set anew at once (no wait for the
  next handshake), in the device and in those of its
  [lanes](#wireguard-lanes). Each of them that waits for its first handshake,
  there or because it was just put in, is looked at every 0.1 s, for 10 s, and
  set anew after 0.2 s, then after 0.4, 0.8 and every 0.9 s: the peer learns
  this site's key from the same probe whose answer tells of its new run, so
  the first handshake mostly comes before it put this site into its device,
  and its lanes come a little later still. WireGuard itself would try again
  only 5 s later. (Never sooner than two round trips of the path: set anew,
  the peer drops the answer on its way.) A lane that shook hands is taken into
  use at once, at both ends. A device of the
  run before is taken over as it is, its sessions kept. A rule in the
  chain `pre` of the nftables table `ip wanderlan` drops UDP to the tunnel
  port + 2 that did not come in at the device or, with
  [lanes](#wireguard-lanes), at one of its lane devices that takes in what
  it decrypts (comment `wl guard 51824 wlgx`, `wl guard 51824
  wlgx,wlgx1,wlgx2`). Nothing of it needs IPv6, nor a sysctl: a box with IPv6
  off (`ipv6.disable=1`, or `disable_ipv6` and a read-only /proc/sys)
  runs it. Two peers with one inner address, one VNI or one WireGuard
  key, or a peer with those of this box (by chance, or an identity chosen
  for it): neither tunnel is built, and the status says so as CRITICAL
  (`collisions`). Between the networks of a box the inner addresses of the
  network added first stay its own: a later one loses the tunnels to them.
  A server refuses a join, a site added with `--identity` and a confirmed
  identity whose inner address a site has or whose tunnel to it would get
  the VNI of another of its tunnels; a peer that announces the WireGuard
  key of another peer or of this box gets no tunnel;
* the VLANs of the site on the trunk (VLAN 1 untagged as the native VLAN) and
  on every tunnel the VLANs both ends take part in;
* on the trunk ports, the tunnels and the uplinks, at most one BPF program
  per interface and direction,
  on a TCX link (called straight from the hook of
  the interface, after the TCX programs of other software there, before
  every filter of tc; the link and its program pinned in
  `/sys/fs/bpf/wanderlan` as `<ifindex>-<i|e>` and `<ifindex>-<i|e>-prog`)
  or else on its `clsact` qdisc (tc priority `0xc200`, handle 1, direct
  action), that does everything wanderlan does there: the VLAN mappings of a trunk
  port; on a tunnel, clamping the MSS of TCP SYNs (both ways) and splitting
  the packets; on the way out of a tunnel through NAT, its source port
  (`nat=51822`: the VXLAN interface sends from the tunnel port or the port
  above, as Linux includes the upper end of a port range since March 2026;
  the program gives every packet a flow hash from which the kernel picks
  the tunnel port); on the way out of every other tunnel, the hash of the
  flow of each frame (`hash`: the kernel puts the VLAN tag into the frame
  only after the program, and the hash it computes from a frame with the
  tag inside is one of the packet's length, not of its flow; see
  [`flowhash`](../crates/wanderlan-core/src/sys/flowhash.rs)); on the way in of every uplink (an interface that is up,
  with an IPv4 address, on a box with a tunnel over IPv6 also one with a
  global or unique local IPv6 address, not the loopback, not of wanderlan
  and no port of a
  bridge, bond, team or Open vSwitch, but maybe of a VRF: the bridge or bond
  itself; not where a classic `ingress` qdisc or a filter of other software
  is in its place, which the log says once), the keepalives of the clients (`learn=51822`, `l3`
  on one without an Ethernet header such as WireGuard or PPP; a frame longer
  than a keepalive can be, 150 bytes, costs it a comparison and is not
  looked at, so a keepalive padded beyond that on the way would not be
  learned; no NAT is known to pad; on a box with a tunnel over IPv6 the
  program looks at tunnel packets over IPv6 too, `v6` in its name): their source
  address and port go into a map of the daemon (`wl_learn`, by tunnel port
  and VNI, with the time of the last one; 4096 entries for all clients,
  where 1.1.x kept 8 per client, and when it is full the oldest go: a
  flood of forged keepalives for one client could push out others, whose
  last endpoint then stays, see [Project
  decisions](design-decisions.md#bpf-instead-of-nftables)); there too, with `rps_tunnel`,
  the flow hash of the tunnel packets is cleared (`rehash=51822`, see
  [Performance](performance.md)), and on every box with tunnels the ECN of
  a tunnel packet reaches the tagged frame inside (`ecn`: the kernel
  combines the ECN of the outer and the inner header as RFC 6040 says only
  for untagged frames, and every frame through a tunnel has a tag; so a CE
  that a queue on the way set outside goes into the IPv4 or IPv6 header
  behind the tag, an outer ECT(1) makes an inner ECT(0) ECT(1), an inner
  Not-ECT packet under CE is dropped, and the outer ECN bits are cleared,
  so a kernel that does it itself one day finds nothing left to do; not
  handled: an outer header with IP options, and fragments of tunnel
  packets, whose ECN must stay the same in every fragment; an outer IPv6
  header (its traffic class) only on a box with a tunnel over IPv6, `v6`;
  see [Project decisions](design-decisions.md#ecn-tagged);
  a frame without ECN bits outside costs it reading two bytes; on the way
  into the tunnel the kernel takes the inner ECN outside already); on the
  way out of a tunnel of a site that passes VLANs on between servers, its split horizon
  (`split=2`: frames of the VLANs of its groups that came in through
  another tunnel of the group, here from two, go no further, see
  [Loops](#loops)); on the way out of
  the other ports of the bridge of a trunk in one switch network with a
  peer, the broadcast flag in its DHCP requests (`dhcp=ens19.30`, see
  [Troubleshooting, "DHCP replies get lost"](troubleshooting.md#dhcp-replies-get-lost)); on the way in
of every trunk port and tunnel, the devices for the MAC table (`neigh`:
the sender of an ARP packet or of a neighbour solicitation or
advertisement to a multicast address, and the DHCP requests sent as
broadcast, go into maps of the daemon, `wl_neigh` and `wl_dhcp_seen`, by
port, VLAN and MAC; any other frame costs it a comparison or two; a kernel
that refuses the program with it gets it without, which the status says).
What it does is constants in
  its code, so a frame it has nothing to do with leaves after a comparison
  or two, and goes on to the programs and filters after it (of other
  software); a change loads a new program that replaces the old one in
  place (`BPF_LINK_UPDATE` of its TCX link, with the program in place as
  the old one; on cls_bpf a replace of its filter). `wanderlan status`
  (`BPF programs:`, per interface and direction, `tcx` or `cls_bpf`) shows
  it with what it does, `wl i… vlan=20x,30x,130>30` (the direction, the
  hash of what it does, then each part: here the VLAN rules) or `wl e…
  mss=1406/1386 frag=1446`; on cls_bpf `tc filter show dev <interface>
  ingress|egress` shows that name too, on TCX `bpftool net show` lists the
  link; `bpftool prog show` names the programs `wl_i_…` and `wl_e_…`
  (the hash: the daemon keeps what they do in
  `/run/wanderlan/tcx-names`, for one that starts while they are there).
  A TCX link goes with its last reference, hence the pins: the programs
  stay while the daemon restarts, as filters do; a daemon that starts uses
  a pin only where its link is a TCX link of that interface and direction
  that the kernel lists there (the pin of an interface that is gone, or of
  an index another one has now, goes). Frames split,
  Packet Too Big sent and frames the VLAN rules drop are counted per
  interface into a map of the daemon (`wl_count`, one value per CPU; the
  status shows them). On cls_bpf a filter of other
  software in that place, or a classic `ingress` qdisc instead of
  `clsact`, is left alone (the mappings of that port, or the split horizon
  of that tunnel, then stop with an error that says so); a TCX link takes
  no such place. What of other software runs before a program (on TCX
  the TCX programs before its link; on cls_bpf every TCX program and the
  filters at a lower priority) the log, `wanderlan status` and `wanderlan
  kernel` name: a frame it passes on or drops never reaches the program. The qdisc goes
  with the last program where nothing else is on it, on an uplink too,
  but only one wanderlan added (it adds one only where there is none, and
  notes it with the boot in `/var/lib/wanderlan/clsact`, which the
  cleanup and a daemon after a crash read): an empty `clsact` qdisc of
  other software stays. The
  filters of older versions (flower rules recognised by their action cookie
  `wl:…`, `wl-vlan …`, `wl-frag-…`) are removed or replaced with the next
  reconcile, after the program is in place (flower rules that would run
  after it before; those that translate VLANs before a TCX program, after
  which they would run). A program found the other way (TCX or cls_bpf) by
  a daemon that decided otherwise moves: at once where not both translate
  VLANs (the new one first; every other part does the same to a frame
  twice), else the old one first (a gap of a millisecond or so; translated
  twice, a frame could land in another VLAN). That gap is accepted: it
  comes once, where a daemon finds the programs of an earlier run the
  other way (started without the cleanup of the unit, or a TCX link
  failed), and closing it would take a second variant of the code (see
  [Project decisions](design-decisions.md#tcx-or-cls-bpf)). Right before it a small
  program of wanderlan may be there for a while, which looks and lets
  every frame pass: the counter of a speed test on a tunnel (`wl speed
  …`), the marker of the switch check on a trunk (`wl marker …`, at most
  2 s every 30 s) and its DHCP watch on a trunk and its tunnels (`wl watch
  …`, while the trunk is in one switch network with a peer). On TCX each
  is a link of the daemon right before the program of wanderlan (first
  where there is none), not pinned: it goes with the daemon. On cls_bpf
  it is a filter at `0xc1ff` (handles 1, 2, 3); one a stopped daemon left
  goes with the next reconcile;
* no nftables table `bridge wanderlan` any more. What 1.1.x had there (the
  split horizon `wl split`, the MSS clamping in chain `wl-mss`, the
  broadcast flag of DHCP requests `wl dhcp-bcast`, on some kernels the VLAN
  translation) goes with the next reconcile: after the programs that do it
  now are in place, the VLAN translation before the programs that
  translate;
* with a [local breakout](local-breakout.md), per VLAN and segment a veth
  pair: `wlbp<vid>` is a port of the bridge (only in that VLAN, untagged,
  with a static forwarding entry), `wlbo<vid>` its other end in the IP stack
  of the box (MAC `02:77:6c:…`, address `192.0.0.8/32`, the IPv4 dummy
  address of RFC 7600, as the sender of its ARP requests, so no real
  address gets into the caches of the devices). The BPF program of the
  trunk port rewrites the destination MAC of the frames that come in with a
  public destination to that of `wlbo<vid>` (`bo=44`: the VLANs; IPv6 only
  to a router of the VLAN, which it and the programs of the tunnels learn,
  `gw6=44`, into a map of the daemon, `wl_rtr6`), so the bridge delivers
  them there instead of to the tunnel; only once everything else of the
  breakout is in place, and it stops before that goes. The programs of the
  tunnels and trunk ports on the way out (`bodrop`) keep everything of the
  breakout away from the tunnels (a frame for a router, even while its port
  is gone, or one from its port), let only its answers, ARP and neighbour
  discovery (and SSDP of its own UPnP) reach the trunk ports, and hide the
  SSDP of the gateway of the network from a VLAN with UPnP of its own; that
  of `wlbp<vid>` lets only the frames from a trunk port to its router
  through. Where `br_netfilter` hands bridged frames to iptables, a second
  program there, for the frames the router sends, gives them the tag of
  their VLAN (`botag=44`), which the bridge would give them a moment later:
  tagged frames are left alone, so a download on the fast path does not pass
  conntrack and every prerouting chain of the box once more. Each reconcile
  looks at the switch; without it the program is not there. The table
  `inet wanderlan-breakout` marks their connections,
  clamps the MSS and masquerades them; the table `bridge
  wanderlan-breakout` of 1.1.x goes with the next reconcile, once the
  programs are in place. The answers find
  `wlbo<vid>` by their mark (routing rules and tables of protocol 87, so the
  box never needs to know the addresses of the VLAN; a chosen uplink gets a
  table with its default route). Forwarding is switched on where it is
  needed (IPv4 on `wlbo*` and the uplinks, IPv6 for the whole box: the
  kernel has no switch per interface; `accept_ra = 2` on every interface
  that takes router advertisements, so they keep them and their default
  routes, but on the trunk ports and wanderlan's own; nothing where IPv6
  forwarding was on before); what was changed is written down
  first (`/var/lib/wanderlan/breakout-sysctl`) and put back when the
  breakout ends or the service stops. The unit may write
  `/proc/sys/net/ipv{4,6}/conf` for that (and
  `/proc/sys/net/ipv4/tcp_congestion_control`, see below), the rest of
  `/proc/sys` stays read-only. All of it runs in the kernel; only the
  breakout traffic is connection-tracked;
* with a [box interface](box-interfaces.md), an address of the box itself in
  a VLAN: a veth pair, `wlhp<vid>` a port of the bridge (only in that VLAN,
  untagged), `wlh<vid>` its other end, a network card of the box. No BPF
  program is on either, and those of the trunk and the tunnels do not
  change: to them it is one more device. (Only where `br_netfilter` hands
  bridged frames to iptables, `wlhp<vid>` has the program that gives the
  frames of the box the tag of their VLAN, as the port of a router has it:
  connection tracking would put the fragments of a large packet together, and
  the bridge drops the whole as too large.) The main routing table does not
  change either. Each has a table of its own (from `0x57800000` on) with
  its subnet, its `routes`, a default via its gateway when known and
  `unreachable default` last. Routing rules of protocol 89 lead there.
  Rule 1110 sends replies with its address and traffic bound to it through
  this table, even with no `routes` and `default_route = false`. Then come
  1111 the peers (always the main table), 1112 the main table for the
  networks of the interface, without its default route, 1113 and after
  those networks, the longest prefix first, and only with `default_route`
  32700 to 32702, just before the main table. IPv4 rules for new
  connections match the source `0.0.0.0`, which a packet has only until the
  kernel chose one. The rules and the `unreachable` are there before the
  address, and the filter before the interface goes up. The filter is the
  nftables table `netdev wanderlan-box`, with a chain at the ingress and one
  at the egress hook of each `wlh<vid>` alone, without connection tracking
  (the sets `asked4_…` and `asked6_…` remember for 60 s where the box sent
  UDP); the table `inet wanderlan-box` drops what would be forwarded from or
  to one, the table `arp wanderlan-box` keeps the uplink from answering ARP
  for its address. The daemon does DHCP, the question whether an address
  is free (RFC 5227) and the router advertisements itself, over a packet
  socket per interface, and hears from the kernel when another program
  changes the ruleset, an address or a route there. The addresses DHCP gave
  are kept in `/var/lib/wanderlan/box-interfaces.json`, to ask for the same
  after a restart;
* with a [breakout check](local-breakout.md#breakout-check) on a VLAN of
  a breakout: the nftables table `inet wanderlan-fwcheck` (its own, so the
  verdicts in its sets stay when the table of the breakouts is written
  anew) reports the first packet of each new connection that leaves through
  the router of such a VLAN to the daemon (NFLOG group `0x5748`, only the
  headers), unless a verdict for the same device, protocol, destination and
  port holds (its sets `allow` and `block`, for `check_remember`). The
  daemon builds the test: a frame of the device (its MAC and address) to
  the destination, to the MAC of its gateway (which the program of the
  trunk port writes into the map `wl_bo_gw` where it sends a frame of such
  a VLAN to the router; a device has two places there, and another
  gateway takes the place of one only once the device has not sent
  through it for 30 seconds), tagged with the VLAN, with the TTL of the way,
  without payload, and sends it into the tunnel to the server (marked
  `0x57480001`: the lane relay leaves it alone). The egress programs of the
  trunk ports catch the answer before it reaches the device (the map
  `wl_fwprobe` holds the tests waiting, `wl_fwpend` says whether any wait,
  so a frame costs one lookup otherwise). A refused destination goes into
  `block` and the connection's tracking entry is deleted (from the
  flowtable of the fast path too): its next packet meets the reject rule,
  as does every new one while the verdict holds. Each of them renews the
  block; so one in each `check_remember` (the sets `asked`) is reported
  too, and tested, and the block goes where the firewall lets it out now.
  Before no answer counts as a refusal, the daemon asks the server over the
  control port whether it is there, and looks whether anything came from it
  through the WireGuard device yet. And only tests count that began 15 s
  after something did or later (`SETTLE`), and again after the server was
  away (it did not answer, and three of the control probes in a row got lost:
  one question lost on a full line is not enough) or was seen to start again
  (its answers name its run): it answers at its control port before its
  tunnel carries, and a server of 1.5.2 or older spreads its packets over the
  [WireGuard lanes](#wireguard-lanes) of the run before for up to 10 s, until
  the box that started has them again, and an answer on such a lane is lost.
  What passed unchecked, and what ran already when the daemon started, is
  tested after that: up to 20 tests a second per breakout, from a port of its
  own, each refused target's connections are cut, and no answer counts as a
  refusal only after three tests 5 s apart. A
  TCP connection whose first packet here
  is no SYN began in the tunnel: where its test gets no answer, the firewall
  may know it, and only this connection goes into a set of its own (`reset`)
  for a minute, by its addresses and ports; its next packet gets a TCP
  reset. A table that is gone (a `nft flush
  ruleset`) is [written again at once](#nftables-watch). The maps are the
  daemon's, not pinned; the check needs `nft_log` (or `nfnetlink_log`),
  `nft_reject_inet` and `nf_reject_ipv6` and pauses without them. Nothing
  changes at the server;
* with that check in [strict mode](local-breakout.md#strict-mode): the
  nftables table `inet wanderlan-strict` instead, before a packet is
  routed. A running connection has the connection mark of the breakout
  (`0x5742…`) and passes its first rules: no counter, no limit and no set is
  on its way, and on the fast path it meets none of it. A new one gets the
  mark `0x574a…` ("held"). To a target in the set `allow` it passes, to one
  in `block` it is refused; any other goes into a queue of the kernel
  (NFQUEUE 22344), which keeps the packet whole and gives the daemon its
  headers. The daemon sends the test as above and answers the queue. In the
  15 s after the tunnel carried first, no answer refuses only what waits;
  nothing is remembered. The packet runs through the same chain once more, with a mark that lets it
  through (the connection gets the mark of the breakout there) or has it
  refused (a TCP reset or an ICMP message). Datagrams that waited behind the
  first one of their connection keep its port at the uplink
  (`masquerade to :<source port>`). Each device has limits there (new
  targets, waiting packets, refusals a second), so one that scans leaves the
  others their share. While the server does not answer, the router is in the
  set `closed`: only what is in the sets `away…` passes, with a timeout of
  `check_outage` from its test on. The daemon renews that entry every 3 s
  for 10 s, and takes it out at the first answer. In the table of the
  breakouts only a connection with the mark of the breakout, or of a port
  forward, is forwarded, masqueraded and put on the fast path. And only
  its packets get the packet mark that gives them a route, in the last
  chain of that table before the route (`route`): what comes from the router
  of such a VLAN without it meets a `blackhole` rule. So where either table
  is gone (a `nft flush ruleset`), or nobody reads the queue, nothing new
  leaves. A last chain (`masked`) drops what would leave without the address
  of the box. The
  source checks of the kernel (`rp_filter`) look up the way back to a server
  from that router, so they go by the mark of the packet there
  (`net.ipv4.conf.<interface>.src_valid_mark = 1` on the uplink and on
  `wlbo<vid>`, put back like the other sysctls of a breakout): an answer has
  one. It needs `nft_queue` and `nfnetlink_queue` besides; without them the
  VLAN stays in the tunnel;
* where connection tracking is loaded and tunnel packets skip it
  (`skip_conntrack`): the nftables table `ip wanderlan`, only its `notrack`
  rules, and for a network over IPv6 the same in the table `ip6 wanderlan`
  (those of the tunnels inside WireGuard, which run over IPv4, and their
  guard in `ip wanderlan`; each table, and each of its chains, only while it
  has rules). A base chain costs every packet of the box a call, even an
  empty one, so there is one at each hook: `pre` (prerouting), `out`
  (output) and `wl-forward`, and none at input, as `pre` sees what comes to
  the box too; only the fragments have one of
  their own before connection tracking (`wl-fragments`). Its first rules
  (comments `wl way …`) lead a packet to the chain for its kind: `wl-local`
  (IP options, or to the box itself), `wl-input` (the inner port),
  `wl-pmtu` (ICMP to the box, over IPv6 also to a multicast or anycast
  address) and those of the lane relay, `wl-relay-pre`
  and `wl-relay-out` (TCP). WireGuard's own packets match
  none of them and meet one rule for all its ports. With plain tunnels, a rule
  in the chain `wl-local` drops what the box sends to itself at their
  tunnel port (comment `wl plain 51822`): their VXLAN socket takes every
  packet to that port. The rule `wl peers` in `wl-forward`
  drops what the box forwards or masquerades to a plain tunnel's peer at
  its tunnel port, and over IPv4 `wl peer options` in `wl-local` what it
  sends there with IP options. What 1.1.x had there besides (the rules
  `wl learn` with their sets `ep-<tunnel>` and gates, `wl fixed` for the
  source port) goes with the next reconcile, after the programs that do it
  now are in place;
* <a id="nftables-watch"></a>a watch over all its nftables tables (`ip`
  and `ip6 wanderlan`, `inet wanderlan-breakout`, `wanderlan-upnp`,
  `wanderlan-fwcheck` and `wanderlan-strict`, and those of the box
  interfaces, `wanderlan-box`): the kernel tells of every change of
  nftables, and where another program changes one of them, they are written
  anew at once, not with the next look half a minute later: after `nft flush
  ruleset`, `nft delete table` or a restart of `nftables.service` (also one
  that loads a saved ruleset with older rules of wanderlan), and after a
  single chain, rule or set element deleted or replaced, or a rule put into
  one of the chains. Its own changes the daemon knows by the process of its
  `nft`. Where `nft` is a script, which may start the real one, each of them
  also makes and deletes an empty table `wl-own-…` in the same transaction,
  which only `nft monitor` shows. So rules of your own belong into a table of
  your own. (A
  chain of its own that somebody adds to `ip wanderlan` stays. It can open
  nothing: what the other chains drop is dropped.) The daemon also writes the rules
  anew once at its start, so none of another version stay. A program that
  changes them all the time is not
  raced: after six looks, 0.25 s apart at least, there is one every 5 s,
  and the status names the program. One that does so every 5 s or less
  often is answered at once each time;
* with `shape` on an encrypted tunnel (see [The send
  limit](performance.md#the-send-limit)): a block at the end of the program
  on the way out of the network's WireGuard device and of each of its lane
  devices (`limit=<slots>` in the name of the program), and an `fq` root
  qdisc on them, handle `5746:`, which keeps each packet until the time
  the block gave it. Both go with the setting. It comes last, so it counts
  what the line carries: the legs' packets after their MPTCP option is out,
  a frame that was cut as the packets its parts travel in. The copies and
  the timer of the [bundling](#the-rest-in-the-next-packet) send through the
  same program again, so each of their packets meets it once. Only whether
  a large frame may go at all is asked before the cut: dropped whole it
  costs one frame, a part dropped later two. Where the kernel refuses the
  program, the part it does not take goes alone (tried without are first
  the packets without the option, then the bundling, then the limit). The
  other end of a tunnel whose limit is learned counts what arrives: first
  of all in the program on the way in of the same devices
  (`got=<slots>`), for every encrypted tunnel, whatever is set at this end.
  It also takes the number of the round out of the packet again, so a
  packet a lane device hands on counts once. A kernel that refuses the
  program with it runs it without, and says so to the peer that asks;
* with `shape` on a plain tunnel, and on an encrypted one where VLANs have
  a class (see [Performance](performance.md)): a `cake` root qdisc on
  the tunnel interface, handle `574c:` (`tc qdisc show dev <tunnel>`:
  `qdisc cake 574c: root … bandwidth … besteffort … nonat`). It goes with
  the tunnel, and with `shape = "off"`; a root qdisc with another handle
  is someone else's and is never replaced or removed (but an `fq` with
  handle `5746:`: wanderlan's own, see below);
* for the pacer of a tunnel, while it asks for it: an `fq` root qdisc on
  the tunnel interface, handle `5746:` (`tc qdisc show dev <tunnel>`:
  `qdisc fq 5746: root … limit …p flow_limit …p … orphan_mask 65535 …
  nopacing … horizon 1s horizon_cap`), which sends each segment at the
  departure time the programs gave it, and paces no socket by itself
  (`nopacing`: the box's own TCP keeps pacing itself, also once fq is
  gone). It goes once the pacer no longer asks for it, and with the
  tunnel; where `shape` is set, the cake takes its place (see [Pacing
  and windows in the tunnel](#pacing-and-windows-in-the-tunnel));
* with `tcp_congestion = "bbr"` (the default, see
  [Performance](performance.md#tcp-of-the-box-itself)): `bbr` as the TCP
  congestion control of its network namespace
  (`net.ipv4.tcp_congestion_control`, which loads `tcp_bbr`), only in
  place of the kernel's own default (`CONFIG_DEFAULT_TCP_CONG`, nearly
  always `cubic`) and not where a sysctl file sets it. The value before
  is written down first (`/var/lib/wanderlan/tcp-congestion-before`, with
  the boot and the network namespace) and put back when a network of the
  box has `system` or none is configured any more (a reset), when the
  service stops, and by the cleanup or the next start after a crash or a
  kill; each time only if the box still has `bbr` (a value someone set
  since stays). It concerns what the box itself sends over TCP, not the
  frames it carries. A network namespace made while it is set (a
  container started meanwhile, also at the boot) takes `bbr` as its own
  default and keeps it after the box's is put back.

Everything it creates carries the interface alias `wanderlan` (a tunnel
`wanderlan <peer>`; the kernel takes no alias with a new interface, so it
is set right after, in a task that a stop of the daemon does not cut
short, and an interface that cannot get it is deleted again); foreign
interfaces are never touched (a foreign `br0` or `vx*` stops the
configuration with an error; the bridge can then have another name). After a restart it adopts what is there
without changes, but the programs that use a map of the daemon that loaded
them (those that learn where the clients are, those that learn the IPv6
routers of a breakout or send IPv6 to them; the maps are not pinned, only
the TCX links): a new daemon puts its own in their place, all that share a
map. After a topology
change it flushes the learned MAC addresses, and after 10 s and 30 s, while
the other sites follow, once more those that did not show since (where the
lane relay runs: it asks for its devices first, below; else all).

It checks all of it every 30 s, and a second after an interface of
someone else or an address of the box changes (a PPP or WireGuard
interface made anew is an uplink with its program at once); not after
what it changes itself, and not for its own interfaces.

### The box's own rules for bridged frames

wanderlan's bridges hand nothing to iptables or nftables' IP families by
themselves. Where `br_netfilter` is loaded with
`net.bridge.bridge-nf-call-iptables = 1` (Docker sets it), the kernel takes
every frame that comes into a bridge **without a VLAN tag** through
`PREROUTING` and connection tracking of the box, whatever wanderlan sets, and
through `FORWARD` and `POSTROUTING` where it leaves by a port without a tag
again. The daemon warns about it, since it costs throughput. A firewall rule
of the box for those packets counts, with these exceptions, which get the tag
of their VLAN before the bridge looks (from the programs `fragtag=` of a trunk
port and `botag=` of a port of the box, there only while the switch is on):

* **fragments** of large packets, IPv4 and IPv6, that devices send without a
  tag. Connection tracking would put them together, the bridge does not cut
  the whole again for a tunnel, and it would be dropped as too large (up to
  1.5.4 it was: UDP packets of more than 1472 bytes never arrived);
* the downloads of a [local breakout](local-breakout.md);
* the frames of the box itself from a [box
  interface](box-interfaces.md) (`OUTPUT` and `POSTROUTING` see them before
  they get to the bridge).

Frames with a VLAN tag never pass these rules. To filter bridged traffic
without exceptions, use the family `bridge` of nftables: it sees every
frame, with and without a tag.

## Tunnel modes and flows

An encrypted tunnel has no modes: its packets are one WireGuard flow
between the WireGuard ports of the two boxes (from a client to its server
through NAT as well), which WireGuard spreads over the cores itself. A
`tunnel-mode` set for it stays in `local.toml` and counts once the tunnel
is plain (`wanderlan settings tunnel-mode` says that it has no effect
meanwhile). What follows is about the plain tunnels.

Both modes are VXLAN to the same address and tunnel port of the peer (see
[Clients behind NAT](concepts.md#clients-behind-nat)); they differ in the
UDP flows the transport sees:

* **`direct`**: each end sends from a source port per inner connection
  (the kernel picks it by the hash of the inner flow, which the program on
  the tunnel computes before the VLAN tag goes into the frame) to the tunnel port of
  the other end: A:x → B:51822 and B:y → A:51822. Those are many flows,
  each one way and never answered. They spread over the receive queues and
  cores of the network cards, which is why `direct` is the default where
  it works.
* **`nat`**: both ends send from the tunnel port to the tunnel port:
  A:51822 ↔ B:51822 is one flow, answered both ways (the client also sends
  a keepalive every 15 s). The receiver takes it on one queue and one core
  (`rps_tunnel` spreads what comes after the unpacking, see
  [Performance](performance.md)).

Which of the two a network carries faster depends on the boxes between the
sites, not on wanderlan: `wanderlan speedtest <site>` before and after a
change shows it.

`wanderlan settings tunnel-mode <site> nat` (`[tunnels."<identity>"] mode =
"nat"` in `local.toml`) keeps a tunnel in `nat`:

* a **client** set so asks its server for no test and never says it is
  reached; its tunnel goes through NAT at once (it was direct: with the
  next reconcile) and is no longer kept as direct for the next start;
* a **server** set so sends no test frame to that client, never tells it
  that the tunnel runs direct (the client goes through NAT with its next
  probe), and forgets that it ran direct;
* between two **servers**, the end set so sends from its tunnel port to the
  tunnel port at the address of the other one (no learning: the address is
  known), with the program `nat=51822` on the way out of its tunnel. The
  other end still sends from a port per flow unless it is set so too: set
  it on both.

One end of a client tunnel is enough, so it also works against an older
version on the other end. `wanderlan perf` names a direct tunnel that
leaves by an interface without Ethernet (a tun, PPP, WireGuard or xfrm
interface), with the interface: compare `nat` there with `wanderlan
speedtest <site>`. The speed test suggests the same comparison where a
direct tunnel carries far less than TCP and loses frames; between servers,
for the way back, the setting at the other end. Where the tunnel is one
flow already (through NAT, or encrypted), it says instead that its UDP
packets get lost on the way while TCP gets through (see
[Troubleshooting](troubleshooting.md)).

## Control probes

Every daemon listens on UDP at its site address and control port (51821)
and sends each tunnel neighbour whose identity it knows a request every
5 s; the neighbour answers. The probes measure reachability, the round
trip and the path MTU, announce the revision and fingerprint of the
sender's configuration (the sync starts from there), carry the test of a
client tunnel (see [Tunnel modes and flows](#tunnel-modes-and-flows)),
the ports their sender uses now (its peers follow a change at once) and
the version of wanderlan it runs (the status shows it per neighbour and
warns where one runs another version). A neighbour that did not answer is
asked on every 0.5 s until it does, for a minute at most, so that one that
starts again is found at once: a server knows only from its requests where a
client behind NAT is. A client whose legs of the [lane
relay](#the-lane-relay) to a server all end at once does not wait for the next
request to go unanswered: it asks every 0.4 s from then on until the server
started again or takes a leg, for 20 s at most. (Only the probes every 5 s
count as lost.) An answer counts for the neighbour that was asked, and only from
where the request went (with its sequence number): a client at a new public
address is asked there and answers its server from there. A copy of a request may
come from anywhere: a server challenges a client at once where its
requests come from, with a probe no larger than the request (at most once
a second per address, and four times a second per client at addresses
that do not vouch for it; the endpoint WireGuard learned for it and the
source of its last channel do), and tests its tunnel only where it
answered. Once a neighbour answered a probe, only the requests of the run
of its daemon that answered count (its answers carry a tag of the run).

A neighbour whose identity a site does not know yet (a site written by
hand with its name, until the sites have exchanged their claims; one that
no box has joined as yet) gets a **hello** every 5 s instead: the
identity the sender claims and the revision and fingerprint of its
configuration, without a tag. A site answers every hello from the address
of one of its neighbours alike, with its own identity and what it
announces to that one. Of a neighbour whose identity is not known only
what it announces in hellos and their answers counts: it starts the sync,
whose exchange proves the keys (see [Synchronisation](#synchronisation)),
and the claims of the identities come with the networks. A hello is a
kind of its own: its answer never answers a request with a tag, it
confirms no identity, makes no neighbour reachable (no round trip, no
path MTU) and says nothing about a neighbour whose identity is known
(where it is, its ports, that it signs). Once a site knows the identity
of a neighbour, it sends it requests with a tag only; a request with a
tag of a neighbour whose identity the receiver does not know yet is
answered with the keys of the identity it claims, and of it too only what
it announces counts (anyone may send one from the neighbour's address,
with a key of its own). The keys of a new claimed identity cost curve
math: a site derives them at most 8 times a second per network of the
source (an IPv4 /24, an IPv6 /64) and 64 times in all, and keeps those of
the last 64. A site answers what proves nothing of its source (a hello, a
request that does not open, a copy of one, a request of a neighbour whose
identity it does not know, anything at a former control port) at most 4
times a second per network of the source (an IPv4 /24, an IPv6 /64 and
/48) and 256 times in all: no box gets a flood of answers to what others
sent in its name. The identity that answered a hello of the site at the
address of such a neighbour (it got the hello there) is not limited: its
keys are always derived and its requests answered, so others who claim
identities from that address do not keep it out. At a former control
port only hellos count against the limit; a request that opens with the
key of a neighbour is answered.

The probes are version 4 (`WLP4`) and encrypted: XChaCha20-Poly1305 with
the probe key of the pair (see [Identities and
keys](concepts.md#identities-and-keys)) and a random nonce of 24 bytes
per probe, so that no counter has to be kept across restarts:

| Probe | In the clear (authenticated with the rest) | Then | Encrypted |
|-------|--------------------------------------------|------|-----------|
| request | `WLP4`, kind (1), sequence number (4 bytes), identity of the sender (32; the receiver finds the key by it), length (2) | nonce (24) | flags, revision (8), fingerprint (32), nonce of its run (16), control and tunnel port, public key of its WireGuard device (32), its version of wanderlan (at most 48) |
| reply | `WLP4`, kind (2, 6 with a second byte of flags, 7 with the run of the responder too), sequence number, length | nonce (24) | flags, how large the request arrived, revision, fingerprint, (kinds 6 and 7) the second byte of flags, (kind 7) the nonce of the responder's run (16) |

The first byte of a reply's flags is full (among them whether the
responder reads the compression's table, and a tag of its run). A site
that reads a second byte says so in the nonce of its run (bytes 1 to 4
are `WLm1`), and only such a requester gets a reply of kind 6, one byte
longer, with it: whether the responder puts fragments together for the
split between the boxes. A version before reads kind 2 only and gets
that. From 1.5.3 on bytes 5 to 8 of that nonce are `WLr1`: such a requester
gets kind 7, which names the whole run of the responder instead of only its
tag.

The tag (16 bytes) follows the encrypted part, and the zeros up to the
size measured (path MTU probes) follow outside the encryption, so a large
probe costs as much to open as a small one. A reply is bound to the run
nonce and sequence number of its request and to the identity of the
responder (associated data, not sent): it proves that the peer holds its
key now, and a request sent back to its own sender gets no valid answer.
A hello and its answer (kinds 3 and 4) stay as they were, in the clear: a
neighbour whose identity is not known has no key yet, so they carry
nothing of the network but the identity claimed and the revision and
fingerprint of the configuration.

Older versions (`WLP1` to `WLP3`) do not read them, and a site of this
version answers none of theirs: it reads only the version a `WLP3` probe
names, for the status and the log ("… runs wanderlan 1.1.N, which sends
its control traffic in the clear …"). Anyone may send such a probe from
the address of a neighbour: while the probes of version 4 of a neighbour
count (one counted within the last minute), those of an older version say
nothing of it, and one that names no version is only logged. A request
counts only if it is of the run of the peer's daemon that gave its last
answer, and newer than every one before it (nonce and sequence number), so a
copy sent again changes nothing, however old it is and also right after a
start of the site that gets it. A request of another run (the peer started
again, or this site did) gets a request back where it came from, and counts
as soon as the answer names that run: one round trip after a start. A peer
of 1.5.2 or older names only the tag of its run (4 bits). There a copy of an
older run with the same tag (one run in 15) may count too, once the run
that counts was quiet for 10 s; and such a peer itself takes the requests of a
site that started again only after 10 s. After a change of the control port the old socket answers on and
sends the peer a request with the new ports, until every neighbour uses
them (over a restart of the daemon too: a neighbour that is off finds the
site there when it comes back). Where the site needs the old port for its
tunnels now, it tells the clients the new ports from there and closes it
at once. A server never contacts a client first, so a client looks for a
server that did not answer two probes in a row: it also asks (with every
probe for a minute, then with every sixth) at the control port of the
server's entry in its own network and at the last eight where it knew the
server (it keeps them over a restart), where a server is that took a
change back, and at the ports (up to six below) from which a site needs
the one it was at for its tunnels, where a server is that moved while the
client was off. Where the server is, it answers with a request of its own,
with the ports it uses.

## Synchronisation

The daemons talk to their tunnel neighbours over UDP on the control port
every 5 s (see [Control probes](#control-probes)): reachability, round
trip, path MTU and the revision and fingerprint of their configuration
(SHA-256 over its canonical form without the revision and without
comments, so that a new wording of the help in `network.toml` changes no
fingerprint; a peer that announces another fingerprint for the content a
site has, another version that computes it otherwise, is not fetched from
again and again). Every probe is encrypted with the probe key and every
answer refers to the nonce of its request, so an answer proves that the
neighbour holds its key now. The configuration is fetched over TCP, in a
channel encrypted between the two identities (Noise XX: `WLC1`, then the
handshake; the identity a peer names must be the key it holds), with an
authenticated exchange (`SYNC`): a site gives it to a neighbour whose
identity it knows, which proves it holds its key. A site that does not
know the identity of the neighbour yet (one added or written by hand with
its name) learns the one the neighbour proves, and takes its network only
where a user confirmed that identity (`wanderlan online <site> --identity
<key>`); otherwise it only shows it (the log, the status) and asks again
after a while. A neighbour that a site knows only by its name gets what it
may see from that site when it asks from its address, with the identity
it claims (a key that no site of the network has, which it proves; the
address is all such a site is known by). So a network written by hand
names the sites with the identities of their boxes (`[site."<key>"]`,
which `wanderlan status` shows on each box before it is configured), or
each site confirms those of its neighbours; there is no unauthenticated
request any more. Only a client sends its network to its
server (a client known only by its name sends nothing). Each
neighbour is told the version it should have: servers and the uplink the
whole configuration of this site, a client only its own part. A site that sees a newer version fetches it over
TCP and applies it; a server that sees changes of one of its clients fetches
the client's part and takes over what the client is responsible for (itself,
the sites below it, the network settings), checked against the rights of the
client and of the sites below it (their changes come through it). Changes
received this way are confirmed automatically as soon as a neighbour answers
with them in effect. A newer revision with the same content (a change
elsewhere in the network that does not concern this site) is taken over
without applying anything.

A site serves 64 connections at its control port at once (with the former
ports): 8 from one source (an IPv4 address, an IPv6 /64), 32 from one IPv6
/48, and the last 16 only for connections from the address of a known
peer. Until it named its request in the channel (or sent the first message
of a join), a connection has 5 s; a site closes one beyond the limits at
once and logs that once a minute at most. A site that finds the
connection closed at once says so ("… closed the connection at once (busy
or a firewall)"), or that the peer runs an older wanderlan where its
probes say so.

A site with a [second address](concepts.md#ipv4-or-ipv6) listens there too,
with the same ports, and answers a client from the address the client
reaches it at. A site without one listens at its addresses of the other
family (`[::]:51821`, for a site at an IPv6 address `0.0.0.0:51821`) while
an invitation is open. Only a join is served there, TCP only. The first box
that joins so gives the site its second address: the one its connection came
in at. Where a server of the network runs a version before 1.5.4, the join
is refused with that reason.

Over IPv6 every site listens on its address, and its probes and
connections leave from there (not from a temporary address of the privacy
extensions, which its peers would not know). A client whose address is not
on the box any more (a new prefix) takes the public address the box has
towards its server instead, for its probes, its tunnel and its connections
alike: its server learns it from them as it learns a client behind NAT. A
server keeps its address (the others send there); the status says when it
is gone. A join speaks version 5 of the join protocol (SPAKE2 with the
invitation code first, then the request and the network in a Noise
channel keyed with it; see [Project decisions](design-decisions.md#spake2-join)),
over IPv4 and IPv6 alike. Only the first two characters of the code go
in the clear (they choose the invitation); the exchange runs over the
whole code, so only a box with the code gets through the handshake, and
a wrong code counts like one typed wrong ("… did not accept the
invitation code: wrong, expired or already used"). An inviting site that
closes the connection at once is busy or behind a firewall ("… closed the
connection at once (busy or a firewall)"), or, where the probes of the
joining box say so, runs an older wanderlan ("… runs an older wanderlan
that does not join encrypted (join protocol 5); update it first"); an
inviting site refuses a joining box of an older version (it asks in the
clear) and an identity of the joining box that is no key (the
placeholder of a site named by hand, a point of small order).

A join counts at the inviting site once the new site says that it is set
up. The inviting site applies the network with the new site before it
answers, and keeps the invitation reserved. The new site applies what it
got, confirms it as soon as the inviting site answers its probes, and
announces the revision of its confirmed network from then on (0 before, in
every version since 1.2). The first such announcement after the answer
confirms the join at the inviting site and uses the invitation up; that the
new site answers probes does not suffice, as it does so while its setup
still runs or fails. Both probe each other every 0.5 s until then, so this
takes one to three seconds; a new site with 1.5.3 or older confirms after 5 s
and takes up to 7 s. The inviting site takes no other change meanwhile.
Without the announcement it takes the new site out again after the commit
timeout, at least 30 s, and the code works again. The same where it starts
again in between: it comes back with the network without the new site, which
has to join again (`wanderlan reset` first).

Every network text carries the signatures of its parts as header lines
(`# wanderlan: sig <number> <signer> <signature> <part>`), which older
versions skip like the other `# wanderlan:` lines; they are no part of the
fingerprint. The site that changes a part signs it (on the confirmation of a
change made there; the inviting site the new site of a join; a site its own
claimed identity, and with an identity change the parts that read otherwise
with the new key; the joining box consents to a takeover with its new key);
a site also signs what it may sign and that was never signed (the network
as it was before an update), never what another site changed without a
valid signature.
Before a site takes over a network (from a server, from its uplink, or the
changes of a client), it checks every part that changed against the
signatures (see [Signed changes](concepts.md#signed-changes)): identity
changes first (the old key signs nothing afterwards), then every other part
by the rights in the network it has, and no signature numbered after the
revision it comes with. In stage 1 it only reports what is not
signed as it must be; in stage 2 it refuses that network like one that
cannot be applied here, and a client's change as `refused`. Where two
servers changed the same part at the same time, the one with the newer
signature is kept. Signatures that came without a change of the network
spread too: a site that signed parts without a signature counts the
revision on, a peer that signs fetches a network with the same content for
its signatures (instead of only taking the revision over), and a client
sends its uplink the signatures it made. Every site that speaks the probes
of this version signs: a neighbour counts as signing once one of its
probes counted. The signatures of the
network in effect and its stage are kept in `signatures` in the state
directory.

A site signs a part twice: once as every version does (over the part, the
number and the content), and once more with the name of the network in front
(see [Signed changes](concepts.md#signed-changes)). The second signature
stands at the end of the line (` proof <signature>`), where the consent of
a joining box is too: the versions before keep and pass on what is there
for every part, and look at it only for a consent. An identity change with
a consent has no room for it: there the ports of the site, which the same
site signs with it, must carry the name. A network text has the names as
header lines (`# wanderlan: name <server> <name>`): of a server's text
another server takes only the name of that server itself (one could pass
off the name of another network as that of a third), a client takes all its
uplink gives and signs with the first. A site fetches the network of every
server and of its uplink for their names once after a start, and from one
that gave none again after an update of that peer, else every half hour; a
server that becomes a client asks its uplink at once. It
adds the name to what it signed before (the number and the first signature
stay: no change of the network), and that spreads like other signatures
without a change. `network-names` in the state directory holds the names;
an older version leaves the file alone, so a box that goes back to one and
forth again has the same. From 1 July 2027 on
([`NAMED_FROM`](../crates/wanderlan-core/src/signed.rs)) the check of a
change asks for the name where the server of the site that signed it gave
one; not for a signature this site has already, and at a client only for
its own parts and those of the sites below it (not where its uplink sets
these back). A refusal for it asks that server for its name again, in case
it has a new one. A box whose files were replaced by hand by those of a
network with no other site in common makes a new name.

If a server cannot take over a change of its client (e.g. a new client with a
name that is already used in the network), it marks the client as `refused`
and tells it why. After 15 s the client takes the server's configuration
back and shows the reason in its overview and in `wanderlan status`. A
refused configuration is not fetched again for 10 minutes.

A network that comes from another site may have at most 1000 sites, and at
most 10,000 VLAN mappings, tunnel limits, encrypted tunnels and port
forwards together: a larger one is refused before anything is done with
it, so that no site can keep another one busy with it. (1 MiB, the most
the sites send each other, has room for some 600 sites with their
signatures.) A network text that nests tables, keys and arrays deeper than
32 levels is refused before it is read (the files of wanderlan take five).
A join or a change that would make the network larger is refused too. A
site whose own network is larger already goes on with it, and takes one as
large.

A change that is based on an outdated revision of this site is refused
("reload it and try again"). One made while a peer has a newer network
that this site has not fetched yet waits for it: the daemon fetches it at
once, and once it is confirmed here the change goes onto it, part by part,
and is applied (the command waits up to 15 s). It is refused where both
changed the same part, or where the newer network does not come in time
("try again in a moment"). It waits only for a network that this site
fetches: not for another network that a client with a key announces (the
client sends its changes itself, and they go onto the network here), one
refused here, one too far ahead, or one that a server announced and a
fetch did not bring; the log tells of such a peer once an hour at most.
Changes made at two servers at the same time
(neither knew the other's yet) are put together: every network carries the
fingerprints it was made from, so a server that gets a newer network lacking
its own change merges both, part by part (each part is signed as a whole);
where both changed the same (or one removed a site the other changed), the
newer one's is kept (with the signatures: the newer signature), and the log
names it. The option who changes a tunnel and its encryption go with the
role of a site: where one server made a site a client while another took
new VLANs of that site, both are kept, and the client has the option and the
encryption it was given. That is a part nobody signed as it is now, so the
server that puts both together signs it, where both networks let it do
that. Where one does not, it leaves the two to a server that may (the log
says to which: the server of that client) and waits up to 30 s for what that
one makes of them. A change that its site may not
make as the other network has it is not kept, nor a part older than the one
here that the server it comes from may not change itself. Where a server took
back something it may not change, the server that may change it brings it
back. A server that made
neither change but only took one of them over does the same where the newer
network would set that back. If nothing of the change made here is left
then, or where both started is not known any more (e.g. many changes ago),
the newer network applies and the change made here is kept in
`network.toml.lost-<revision>` with a warning. A change that one of them took back meanwhile stays taken
back. (It can return where two servers made the same change, neither
knowing the other's, and only one took it back, or where servers put the
same changes together in another order.) What a network was made from is the
word of the site that sends it: as long as no other site has a change made
here (none fetched it from here, none announces it), a newer network that
says it was made from it counts as made at the same time. A client sends
its change to its server before it fetches a newer network, also one that
was made while it fetched (one the server does not take within 15 s is kept
the same way if that network lacks it), and a change made on an older view
is put onto the current one.

A server holds a change it took from another site in memory until a peer
answers it (up to 5 s or so): if its daemon stops or crashes before that, it
starts without the change. The change is not lost with it: the site it came
from still has it. Another server puts it together with the newer network as
above. A client sees from the signatures of its server's newer network that
the change never got into it, and sends it once more, with a line in the
log. Where the signatures do not tell (both changed the same since, the
client had added a site that is gone there, parts without a signature), or
where the server loses it a second time, the client takes the server's
network and keeps its own in `network.toml.lost-<revision>` with a warning.
What the server had for good and changed or took back itself since is the
server's to decide: a client that has heard that the server had it takes
that over without a word.

A restart of the daemon where a change was made changes none of this, nor
does a crash while it writes a network to its files. One of another site,
and what came with it, it noted in its state directory (`taken.json`)
before: the next start writes the rest, and the change stays one of the
site it came from. A client also remembers that its server took its change,
and does not send it unasked again: if the server's newer network had it
and has it no more, it is kept in `network.toml.lost-<revision>` with a
warning. (Stopped before the server's answer arrived, the client sends it
again, also where the server took it back meanwhile.) A change made here
stays one made here: the copy of the files in the state directory is
written last, and a start takes files newer than that copy for an edit by
hand.

A server keeps what each of its clients sent last (`client-views.json` in its
state directory), also over a start: it may have put that together with a
change of its own, and the client may change something again before it hears
of that. The next change is compared with what the client had, not with an
older network, so that a change taken back is seen as one. The file belongs to
the network in effect: one left behind by another network, or that cannot be
read, is not used.

`systemctl reload wanderland` (SIGHUP) takes the files as confirmed, without
a countdown and rollback. A file edited by hand with the revision it had gets
the next one, so that it reaches the other sites; a file with a lower
revision (an old copy put back) takes the network of the peers instead.
Invalid files change nothing; the log and the journal say why. While a change
waits for confirmation a reload waits too: once the change is confirmed, the
edit is put onto it (if both changed the same, the edit is kept as
`*.edited` instead), or after a rollback the files are read as they are.

## MTU and MSS

The daemon measures the path MTU to every neighbour with UDP probes that
have the DF bit set: at start, every `mtu_probe_interval`, when a
neighbour becomes reachable again and when its daemon starts again
(another run or version). With the first answer of a neighbour, before
the tunnel to it is built, the usual sizes (a full frame, 1500, 1492,
1480, 1420 and 1280 bytes) go out all at once: the tunnel begins with the
largest that arrives, so a restart neither starts below the path nor
trusts a size from before it. This takes one round trip, and up to 0.4 s
(at least two round trips) where a larger one is lost. The first
measurement is a binary search from there; a later one starts at the last
result: where the path is as it was, two probes tell (that size arrives,
one byte more does not; that one is sent once), else the search goes on
above or below it. `wanderlan probe` (`p` in the terminal UI) searches
anew. A size counts as too large
only where the neighbour answers a small probe after each lost probe of
it: a measurement during which it stopped answering at all (its daemon
restarts, as when both boxes take an update at once) is void, keeps the
last value and is made again after 30 s. A path that takes less than the
box sends (the size above the result left the box and was lost on the
way) is measured again after 30 s, then at twice the pause each time up
to `mtu_probe_interval`, so that a value lowered by losses that were not
the path's comes back up. An ICMP "fragmentation needed" (ICMPv6
"packet too big") to the box that reports more than 80 bytes below the
narrowest path the probes measured (at least 553 bytes, over IPv6 1281,
never above the path itself; 1280 before a measurement, and with a fixed
`mss` at most that) is dropped in the chain `wl-pmtu` (comments `wl pmtu
<floor> ports`, `wl pmtu <floor> other` and `wl pmtu <floor> peers`; a new
floor writes this chain
alone, in a transaction of its own; one that comes in fragments is dropped
whatever it says, `wl pmtu <floor> fragments`) where it quotes a UDP packet
from a port of wanderlan (control, tunnel, WireGuard, lanes), a ping of
the box, UDP behind IP options or extension headers, or any packet to the
address of a peer:
the kernel keeps the path MTU per destination, whatever the packet was,
and such a message from
anywhere would lower it towards a peer for ten minutes. (So `ping -M do`
on the box gets no answer instead of the size where a path takes less than
the floor.) The chain also sees the messages about masqueraded connections,
of devices behind a local breakout and of containers, since the kernel
translates them back only later: of those too it drops the ones in
fragments and the ones below the floor that quote any of these packets, the
others reach the device. What the kernel keeps for a route does not lower
the floor.
It moves
only by 8 bytes or more. Where the rules drop one, the daemon measures
the paths again (at most once in 5 minutes): a path that really got
narrower is found that way. Messages about other tunnels of the box
(IPsec, GRE, 6in4), about TCP and about other UDP ports pass where those
go to other addresses than the peers'. TCP SYNs
(and SYN-ACKs)
entering or leaving a tunnel port are clamped to

`MSS = path MTU − 20 (outer IP) − 8 (UDP) − 8 (VXLAN) − 18 (Ethernet + VLAN tag) − 40 (inner IP + TCP)`

(inner IPv6: 20 bytes less; ports without a measurement use the smallest
measured path). Over IPv6 the outer header takes 40 bytes instead of 20:
the probes search from 1280 (the IPv6 minimum) to 1574 bytes instead of
from 576 to 1554, and a path of 1500 gives an MSS of 1386 instead of
1406. Through WireGuard come its 32 bytes and the VXLAN tunnel inside over
IPv4 (54), and WireGuard pads what it encrypts to a multiple of 16 bytes
(never beyond the MTU of its device, 1554): what it may encrypt is the
path MTU less the outer headers and its 32 bytes, rounded down to a
multiple of 16. So the overhead is 114 to 129 bytes instead of 54 (134 to
149 instead of 74 over IPv6), by the path MTU: a path of 1500 gives an MSS
of 1346 (1440 − 54 − 40; 1314 over IPv6), and a full frame needs a path of
1614 bytes (1634 over IPv6); the probes search up to it, and the splitting
below counts it the same way. The BPF program of the tunnel does it, both ways (`wanderlan
status` shows `mss=1406/1386` at the tunnel, IPv4/IPv6). SYNs that
arrive through a tunnel for the box itself and the packets the box routes
into the bridge are clamped too (harmless: the value fits the tunnel); the
SYNs the box sends itself are not. A kernel without BPF (`wanderlan
kernel`) clamps nothing. Larger packets still arrive, also with DF set: the
tunnel packets are fragmented on the way (no DF outside) and put together
at the other end.

The TCP connections of the join and the sync (to the control port) use the
least MSS every path carries, as the MTU between the two boxes is not
known when they connect: 536 bytes over IPv4 (packets of 576 bytes, what
every host takes), 1220 over IPv6 (1280, its least MTU). Set at the
connecting end, its SYN announces it and both ways keep to it. Their
answers (the network) are several packets, and a path with less MTU than
its interfaces whose ICMP "fragmentation needed" is lost would carry the
handshake and the request but not full ones. The speed test keeps the
full MSS: it measures the path.

Besides clamping the SYNs to the box and the packets it routes into the
bridge, the program differs from the MSS rules of nftables in 1.1.x in
two more places, and that is how it stays ([Project decisions](design-decisions.md#bpf-instead-of-nftables)):
an IPv6 packet with more than 8 extension headers before TCP is not
clamped (the program has no loops, its walk over them ends there), and an
MSS option at an odd offset (behind a single NOP; no stack sends that)
gets the right checksum, where nftables updated it as if the offset were
even.

MSS clamping only reaches TCP that the box sees in the clear. UDP (a VPN of
the devices such as IPsec/ESP or WireGuard, QUIC, video calls) and ping have
no MSS, and TCP inside a VPN is encrypted: their packets depend on the
fragments. Some paths lose them (a NAT, a firewall, a provider), and then
every packet whose tunnel packet is larger than the path is lost, without
a word to the sender. The box finds such a path: after each measurement of a
path smaller than a full frame (also one that found the path as it was) it
sends one more probe of a full frame
without DF. If it gets no answer, it logs `Fragmented packets to "<peer>"
are lost on the way` and from then on splits the IPv4 packets towards that
peer itself: a packet larger than the path MTU − 54 (1446 bytes on a path
of 1500) leaves as IPv4 fragments (DF cleared, as VPN gateways do), each
of which fits the tunnel: two for a full frame, as many as it needs for a
larger packet (one put together before the box, a jumbo frame); the
destination puts them together. (Between two encrypted boxes of 1.3.29 on,
the boxes do that instead, see below.) The fragments
keep the hash of their flow, so the tunnel sends them from the source port of
the flow's other packets (the same receive queue at the peer, no
reordering). This runs in
the kernel, in the BPF program on the tunnel interface (`wanderlan status`
shows `wl e… frag=1446` at the tunnel, egress); a packet that fits costs one
comparison. The status says it at the tunnel (`wanderlan status`, the peer
details of the terminal UI), and the log when the path heals. The setting
`fragments` decides it per box (`wanderlan settings fragments …`, Settings
`8`): `auto` (the default) as described, `inside` towards every peer whose
path is smaller than a full frame, `outside` never. A tunnel with several
[lanes](#wireguard-lanes) splits with each of the three, whatever the test
found: none of its lanes depends on fragments of the path. Over IPv6 no router
fragments a tunnel packet, only the box that sends it, and only after an
ICMPv6 Packet Too Big came back (lost where a firewall drops those or the
fragments): there `auto` splits inside like `inside`, at the path MTU − 74
(1426 bytes on a path of 1500), and no probe without DF is sent.

IPv6 may only be split by its sender. Towards such a peer the box answers an
IPv6 packet too large as an IPv6 router does: it does not send it on, its
sender gets an ICMPv6 Packet Too Big with the size (as if from the
destination) and sends smaller (UDP and ping fragmented by the sender, TCP
with a smaller MSS). TCP needs none of it: its MSS is clamped, every segment
fits. Not split, fragmented outside as before: IPv4 with options. A kernel
without BPF (`wanderlan kernel`) fragments outside only; the status says
so.

**Packets that arrive out of order.** Some paths take full packets and
still cut them on the way, out of sight: a provider that carries IPv4
inside IPv6 has room for 1460 bytes in a frame of 1500. Every probe
arrives there, but on such a line one packet in ten above that size came
behind the one sent after it, whatever the rate, and none below. After the
path MTU the daemon therefore measures the order towards every peer that
takes [bundles](#the-rest-in-the-next-packet): 24 times four probes of one
size leave at once, without DF as the tunnel packets do, and the answers
tell in which order they arrived.
Where those of the path MTU come mixed, it looks for the largest size that
keeps its order, down to 96 bytes less (at most five sizes, 140 to 280 kB
every few seconds); where that size is mixed too, the size is not the cause
and nothing follows.

A cut packet changes places with the one right behind it. On a busy line that
is mostly a packet of somebody else, so far fewer probes are seen to come
late, and a size that is too large would pass for a good one. So probes of
the path MTU leave between those of each smaller size, and a size counts as
one that keeps its order only where theirs come mixed at the same time (at
least eight, and four more for each late one of its own). Where that cannot
be told, the smaller size is taken: too small costs a few bytes, too large
is worse than none. The smallest is in use after one round in which nothing
spoke against it, about 15 seconds after the start, and larger ones as they
are found.

Where a round does not decide, the next one adds to it: at once, or after a
pause of 10 seconds that grows to 10 minutes while many are lost. What was
found is checked again after a minute, 10 minutes and an hour, and measured
anew every 6 hours, when the path MTU or the address of the neighbour
changes, and with `wanderlan probe`. The size stays in use until another one
is found, also over a start of the daemon: `packet-order.json` is written
when a size is found, and the new run tests that one first. The status names
the size (`packets of more than 1452 bytes arrive out of order`) and how the
measurement stands (`order of the packets to it`), the log its beginning and
its result.

The frames that do not fit the path whole go in packets of that size then,
so a stream of full UDP packets arrives in order. All else stays as it is:
what fits the path goes whole, and TCP keeps its MSS and the [lane
relay](#the-lane-relay) its packets, as TCP puts them in order itself and
smaller ones carry less per byte. Each box measures the way it sends on:
where nothing comes mixed nothing changes. The smaller packets take 0.2 %
more of the line for full frames (1452 instead of 1500 bytes). `split_size`
of the tunnel in `local.toml` sets it by hand (`wanderlan settings
split-size <site> auto|off|<bytes>`, "Split size" in the tunnel settings of
the terminal UI): `auto` (the default) as described, `off` as large as the
path takes, without a measurement, or 1280 to 1500 bytes.

A VM or container on the box itself (a tap or veth port of the bridge)
sends nearly every packet with its checksum still to be computed: the
kernel leaves that to the device the packet leaves through
(`CHECKSUM_PARTIAL`, the field holds only the sum of the pseudo header),
and often sends a burst of UDP datagrams as one GSO packet (`UDP_SEGMENT`,
or UDP GRO put them together on the way). Split as it is, such a packet
would get its checksum over one part only, or WireGuard would drop the
parts. No BPF helper can complete it, so the box keeps a veth pair for it:
`wlsum` without checksum offload and `wlsumb`. The program of the tunnel
tells such a packet by the kernel's own state of it (a checksum update
without the pseudo header leaves it as it is and changes any other) and
sends it out of `wlsum`, where the kernel computes the checksum (and cuts a
GSO packet whose segments are larger than the limit into its segments, also
a datagram that comes as one GSO packet of its fragments, the legacy UFO of
a tap or virtio);
the program on `wlsumb` sends each back into the tunnel, where it is split
(IPv4) or answered with a Packet Too Big (IPv6) as any other. TCP is not
sent there: it is clamped. The daemon makes the pair at its start and puts
it back where it went; while it is not in place such packets leave unsplit
and are fragmented outside, as before. It goes when the daemon stops, and
`wanderland --cleanup` removes it after every end of the service.

Between two boxes that both can, an encrypted tunnel splits between the
boxes instead: a frame larger than the limit, up to a full one, goes into the
tunnel whole, and the kernel fragments its VXLAN packet between the two
boxes' addresses in WireGuard, before WireGuard encrypts the parts (the
route to the peer's address in WireGuard has the MTU of the path through
WireGuard, 1440 on a path of 1500; a frame of the bridge is marked for this
host on its way into VXLAN, which would otherwise answer it with an ICMP
error as from the path and drop it). The peer's kernel puts the VXLAN
packet together before VXLAN, and the device behind it gets the frame as it
left: the devices reassemble nothing. Where the box split the IP packets,
the parts of a packet whose other part was lost stayed in the reassembly of
the device that got them, in Linux for 30 s in at most 4 MB: under overload
with loss that memory fills within seconds, and from then on nearly every
split packet is lost. The box that reassembles has its own limits: the parts
of a packet wait 1 s instead of 30, in up to 1/32 of the memory (at most
64 MiB) instead of 4 MB, and up to 4096 other fragments of the same sender
may come in between them instead of 64 (beyond that the kernel takes the
first part for one of an older packet with the same ID and drops it: over
several lanes, which the cores serve at the same time, a burst has more than
64). These are `net.ipv4.ipfrag_time`, `ipfrag_high_thresh` and
`ipfrag_max_dist` of its network namespace, so for every IPv4 reassembly
there, also connection tracking's (only widened, the values before written
down in the state directory first and put back when no tunnel is encrypted
any more, when the daemon stops, and by `wanderland --cleanup` after a
crash). It says so in the answers to its peer's probes; a box of a version
before, one that cannot set the first two (a read-only `/proc/sys`) and one
with `WANDERLAN_TUNNEL_SPLIT=0` do not, and their peers split the IP packets
as described above. Fragments to the box's address in WireGuard that did not
come out of the WireGuard device are dropped before any reassembly (the
chain `wl-fragments` of the nftables table `ip wanderlan`, before the defragmenting
of connection tracking): one from outside could otherwise complete a tunnel
packet that came out of WireGuard. The box itself still splits IPv4 packets
larger than a full frame, and answers IPv6 ones with a Packet Too Big of
1500. `wanderlan status` says `frames larger than 1386 bytes go whole, their
tunnel packets split between the boxes` (`--json`: `split_between`); the
frames sent so count as split. A tunnel with several lanes splits so all the
time, also where fragments arrive (what that costs:
[Performance](performance.md#split-between-the-boxes)).

Two boxes of 1.4.0 on go a step further and send the rest of such a
tunnel packet in the packet of the next one: see [The rest in the next
packet](#the-rest-in-the-next-packet).

The program counts what it does there, per tunnel: `wanderlan status` shows
`frames split 12, Packet Too Big sent 3` below the note at the tunnel (the
peer details of the terminal UI: `Counted`; `--json`: `split_frames`,
`ptb_sent`), each frame once however many parts it became, and where packets
went through the detour first `, through the detour 5` (`detoured`; a GSO
packet once, its segments as frames split). The counters run
from when the daemon put the program in place and go with it. After a
restart of the daemon they are not known (`-`, `null`) until the program
changes: the program in place still counts into the map of the daemon
before, and is not replaced only for that. A frame that fits passes as
before; a count costs a lookup and an update of a BPF map.

The programs are checked on the kernels of Raspberry Pi OS (Pi 3/4/400/Zero
2/CM4 and Pi 5; 6.12, 6.18), Debian 13 and Ubuntu 24.04 (arm64), each
booted in QEMU with its own verifier and JIT, loaded with only the
capabilities of the service, in both variants (through helpers and
directly):
`scripts/pi-kernels.sh` says per kernel which way the daemon takes there.
`wanderlan kernel` says it for the kernel of the box (run as root), and
`wanderlan status` and Settings (`8`) of the terminal UI the way the
daemon took, why, and the programs that fell back to helpers.

### The rest in the next packet

A full frame of a device (1500 bytes of IP) is 1554 bytes as a VXLAN packet,
and WireGuard carries 1440 over a path of 1500. Fragmented by the kernel it
goes as 1436 and 138 bytes, which are 1500 and 204 on the path: 1472 bytes
of data in 1704 (86.4 %). The second packet costs 60 bytes of headers and
padding for some 90 of the frame. Between two boxes of 1.4.0 on that packet
is saved: the BPF programs of the network's WireGuard device and its lanes
cut the tunnel packet themselves, and its rest travels at the end of the
packet of the next one (the principle of the AGGFRAG payload of RFC 9347,
with at most two pieces in a packet).

**The bytes.** The programs cut after the
[compression](#compression-between-the-wireguard-devices), so a full frame
is 1522 bytes by the table, not 1554, and an inner packet of up to 1418
bytes goes whole (1386 before). Of the 1440 bytes 20 are the IP header, 4
the bundle's, 1416 carry pieces. The frame's 1502 (without its IP header)
fill them and leave 86; the next one has 1330 left beside these and leaves
172, and so on: after 16 frames the rest is as large as a packet can take,
and it goes on its own. 16 full frames go in 17 packets, 23,552 bytes of
data in 25,468 on the path: 92.5 %. (TCP through the lane relay has 93.3 %.)
The packets are a multiple of 16 bytes, as WireGuard pads them: 1424 on a
path of 1492 (PPPoE), 13 frames in 14 packets, 92.4 %, and 1408 on one of
1500 over IPv6, 11 in 12, 91.1 %.

**Nothing waits where little goes through.** A rest waits only where the next
frame is about to come: where 8 large UDP frames more came to that peer on
that lane than one every 0.75 ms (16 Mbit/s of full frames). Each that comes
sooner after the one before counts one up, to 32 at most; a longer pause
takes one away for every 0.75 ms. So a flow has to start with 8 of them, and
a sender whose timer wakes it only every 15.6 ms (Windows), for all that its
rate owes, is bundled from the first frame of each turn. Any other rest
leaves at once in a packet of its own, as the kernel sends it. One that waits leaves with the next large frame, or by a timer
after 4 times the mean gap of the frames, at least 0.25 and at most 1 ms
after it was cut. Small packets never wait and are sent as they were; one of
the very flow whose rest waits is cut itself, takes the rest along and
leaves at once, so a flow keeps its order. TCP never waits. (One exception: a
sender on the box itself, a VM or a container, whose large frames take the
detour for their checksum. Where it changes its CPU, a small packet may pass
the large one before it, in the lab up to 4 of 18,800.)

The timer needs no daemon: a packet of a few bytes lies in the `fq` qdisc of
`wlrest`, one end of a veth pair of the daemon, until the time it was given,
and comes in on the other end, `wlrestb`, whose program sends the rest. The
daemon makes the pair at its start and puts it back where it went; while it
is not in place the kernel fragments as before. It goes when the daemon
stops, and `wanderland --cleanup` removes it after every end of the service.

**The packets.** Inside WireGuard a bundle is an IP packet of protocol 254
(that of the table, whose decoders drop this version of it): its ID is a
sequence number per lane and peer, 4 bytes say what the frame was, the epoch
of the sender and the length of the rest; then the first piece of one
frame, then the rest of the one whose first piece came in the packet with
the number before. The peer keeps the first pieces, and the rests that
overtook theirs, for at most 0.2 s in a ring per lane and peer (64 and 32
pairs of slots, 301 KB in all). Nearly every piece finds its other in the next
packet; one whose other is late keeps its slot, and the packets after it take
the other of the pair. So a packet may come late by that time, however many
overtook it. (The kernel gives a fragment up once 64 others of the same
sender came after it, some 6 ms at 60 Mbit/s, where the box did not widen
that, as it does since 1.3.31.) What it puts together is the packet as it was cut, compressed as
it was, so the rules of the table hold for it as for any other: one frame
never gets to the device or VLAN of another. A box that starts again has
another epoch, and pieces of two runs never meet.

**The order behind WireGuard.** Where the kernel of the box that receives
lets WireGuard receive in softirq (the default before Linux 6.16:
`/sys/class/net/wlg*/threaded` says 0), some datagrams reach the devices
behind a later one, bundled or not. WireGuard decrypts on every core, and the
core that finished last hands on what is ready, so its delivery moves from
core to core. The queues behind it (the GRO cells of the VXLAN interface, the
backlogs of the veths) are one per core, and two cores empty theirs each in
its own time. The bundles are still in order where the program puts them
together: `behind` in the status stays 0. In VMs of three cores it was some
10 of 10,000 datagrams at 50 Mbit/s and 70 at 1.4 Gbit/s (6.12), four of
five by one place, half of them by less than 10 µs. TCP, QUIC and the
jitter buffer of a call take that nearly always without a loss;
`iperf3 -u` counts it as out of order. From 6.16 on WireGuard receives in a
kernel thread per peer (threaded NAPI, `threaded` says 1): with it none of
1.9 million datagrams came late (6.18, and 6.12 with it switched on by
hand). The daemon leaves the setting as the kernel has it: 6.12 had the
thread by default for some releases and took it back, since under heavy load the packets of a peer could stop for good (CVE-2026-52945).

**Loss.** A lost packet costs the frames that had a piece in it, two at most;
the next packet stands for itself. Of packets lost at random that is as many
as with the kernel's fragments, whose loss costs the frame too. It differs
where the queue of a line runs full: the kernel's second packets are small,
and what is dropped is mostly two packets of one frame, where a bundle takes
two frames with it. On a line that falls from 65 to 20 Mbit/s for 0.3 s now
and then 4.7 % of the frames were lost in the lab, and 4.0 % as fragments;
where the line only just carries the flow, the bytes saved count for more
([performance](performance.md)). The status tells the two apart
(`wireguard.bundle` in `--json`): `missing` counts the bundles the line lost,
`lost` the pieces whose other never came, `behind` the bundles that came after
a later one, `behind_most` by how many packets at most.
Where a line gets far
more than it carries, a queue counted in bytes drops the small second
packets least, so more frames may arrive with every rest on its own; one
counted in packets drops all alike, and bundled more arrive. So the receiver
counts, per peer, the frames it put together and the pieces whose other
never came. Where more than 25 pieces are lost per 100 frames two seconds in
a row (in the first the queue of the line may still be filling) it has the
sender try the other way for a second (a message sealed as those of the
table), keeps the one that brought more, and tries again after 5 s, then
less and less often (at most every 40 s) while it lasts. A [send
limit](performance.md#the-send-limit) on the tunnel drops whole frames before
they are cut, as a shaper does: with it the line carries full frames at any
overload.

**When.** Towards a peer that says in the answers to its probes that it
takes bundles and reassembles, wherever a full frame does not fit the path
and the path carries 1100 bytes or more inside WireGuard, also where it
carries fragments (the bytes are saved there too). With `fragments =
"outside"` only a tunnel with several lanes does it, which depends on no
fragments of the path whatever the setting says. To any other peer, and while a program is not in place, the
tunnel packets go as described above.
The route to the peer's address in WireGuard loses the MTU of the
path only once the programs of all its devices are in place, and gets it
back before one goes. `WANDERLAN_BUNDLE=0` turns it off on a box, both ways.
Frames that several cores send to one peer on one lane at once wait for each
other, some 10 to 20 µs at most (a lock per lane and peer). One that waited
that long is cut by its core on its own, its rest in a packet right behind
(`apart` in the status; those have sequence numbers of their own): no full
frame leaves uncut, so none depends on fragments of the path.
`wanderlan status` shows `bundling: both ways; 16000 packets cut, the rest of
15000 in the next one (waited 0.1 ms, at most 1.0 ms)` at the tunnel (the
peer details of the terminal UI: `Bundling`; `--json`:
`wireguard.bundle`, and `bundled` beside `split_between`).
`scripts/bundle-lab.sh` measures it against the kernel's fragments.

## What the box measures in each tunnel

The BPF programs of every tunnel interface follow the TCP that this box
sends into the tunnel: on the way in its segments with data, on the way
back the ACKs (the other way the box at the other end measures). The
daemon reads what they counted every 100 ms
(one thread for all tunnels of the box) and makes of it what `wanderlan
status` shows at each tunnel (`pacer:`) and the peer details of the
terminal UI in the row `Pacer`. The law of the tunnel acts on it (see
[Pacing and windows in the tunnel](#pacing-and-windows-in-the-tunnel));
the measuring itself changes, holds back or drops no frame.

* **Connections**: each is followed by its addresses, ports and VLAN from
  its handshake (the SYN of a device or of the box, or the SYN-ACK of one
  that a device at the other end opened), or from its next segment with
  data where it began before (a restart of the daemon), until its RST or
  the ACK of its FIN. IPv4 and IPv6 without extension headers, whole
  packets only: a fragment counts as not TCP.
* **Sequence numbers**: the highest sent so far tells new data from data
  sent again. A segment beyond it leaves a gap (a hole): what is in between
  was lost or reordered before the box (in the LAN, a WiFi). What fills a
  hole later the box sees for the first time (a *first sighting*), which is
  no loss of the tunnel; everything else sent again is a retransmission
  (each connection keeps two holes, further gaps are only counted).
* **ACKs, SACK and D-SACK**: the ACKs and their SACK blocks say what
  arrived; the rest of what was sent is in flight. A D-SACK (RFC 2883)
  says that a segment arrived twice: it was sent again although it had
  arrived. The share retransmitted is (segments sent again − segments
  reported twice) / segments sent, over the last 60 s and since the
  tunnel is measured; the status puts it beside the loss budget of the
  tunnel (`loss_budget`, see [Configuration](configuration.md)).
* **Round trips**: one sample per round of a connection, from the
  departure of a segment to the ACK that covers it, never from a segment
  sent again (Karn's rule: its ACK may be that of the first one). Shown
  smoothed (every 100 ms an eighth of the way to the mean of the new
  samples) and the least of the last 10 s.
* **Rate and bandwidth**: what was delivered per 100 ms, shown over the
  last second; the best 100 ms of the last second is the bandwidth the
  tunnel showed.
* **Own and forwarded**: the connections of the box itself are counted
  apart from those of the devices behind it, which it only carries. Its
  own TCP reaches a tunnel only where the box has an address in a network
  the tunnel carries (a service on the box that a device at the other site
  uses). The sync runs between the boxes' own addresses, beside the
  tunnels, and a speed test through a tunnel sends frames, not TCP
  connections: neither is measured here. `class` in
  `--json`: `free` where every connection that sends is the box's own and
  its TCP is BBR, else `cubic` (the congestion control of a device is its
  own, mostly CUBIC).
* **TCP only**: only TCP has sequence numbers and ACKs that tell what got
  through. UDP (QUIC, calls, DNS), a VPN inside the tunnel and other
  protocols are counted as bytes: the share not TCP.

Why: over a long round trip one TCP connection of a device behind a box
often does not fill an internet line. A sender with CUBIC fills the
buffers on the way until they overflow, loses packets in bursts, cuts its
window to 70 % each time and grows it back slowly; the shaper (`shape`)
helps with a rate measured once, while the rate, the round trip and the
losses of a tunnel change with the line and with what else runs on it.
So the pacer acts on what is measured here: it caps the data in flight
through the window of the ACKs coming back and gives the segments a
departure time as they leave into the tunnel, within the loss budget of
the tunnel.

The daemon writes the control of each tunnel every 100 ms (that of an
idle tunnel once a second, and every 100 ms again as soon as TCP moves)
with a lease of 3 s: the programs measure and steer only while it runs, so
a daemon that hangs or ends leaves them doing nothing after 3 s at the
most, and a stop clears it at once. Every 5 s it adds up
the data in flight of all connections it follows and corrects the sum of
each tunnel and each lane by it (connections that a full table forgot: it
holds 16384, for at most 1024 tunnels). A connection that sent no segment
for 3 s (no new data, no retransmission, no FIN) counts nothing in flight
there: it ended without the box seeing it (its RST lost on a congested
line, a device gone without a word) or waits out a retransmission
timeout, and what it had in flight left the network; its next segment
counts it again. Before, such a connection kept its bytes in the sum of
its lane until its entry was evicted, and every new connection on that
lane got the least window of the pacer, 2 segments. The
maps of the measuring belong to the daemon: made at its start, gone with
it. The measuring scales with the cores: each core that sends or receives
through a tunnel counts into a copy of its own (the daemon adds them up
every 100 ms), and what the cores share is one sum per packet with new
data or an ACK of it (the data in flight, which every connection's
window needs as it is now) and one per retransmission; on 8 cores at
once a frame costs as much as on one (before, about seven times as
much: every core wrote the same counters). The control the daemon
writes is read whole, never half old and half new: each tunnel has a
map of its own for it, and after its writes of a tick the daemon waits
until no program still reads what it replaced (`membarrier`, one system
call per tick). Where the kernel refuses the programs of a tunnel with the measuring,
the tunnel gets them without it (its MSS clamping, splitting and the rest
stay), and the status says why (`pacer: none: …`); `wanderlan kernel`
says whether this kernel takes them (`Measuring of the tunnels`).

## Pacing and windows in the tunnel

The pacer of each tunnel holds the TCP that the box sends into it to the
loss budget of the tunnel (`loss_budget`, 1 % by default; see
[Configuration](configuration.md)). Every 100 ms its law decides how much
the connections through the tunnel may have in flight together: the
window. The programs of the tunnel hold each connection to its share of
it through the window in the ACKs coming back (a sender has no more in
flight than the receiver allows), and where wanderlan's `fq` is the root
qdisc of the tunnel they give each segment a departure time as it leaves
into the tunnel (EDT): fq sends it at that time, so a window leaves at
the rate of the line instead of in a burst that overflows a buffer on the
way. The box holds back no data of its own and nothing runs per packet in
user space; the end points keep their TCP.

A subflow of MPTCP (from a device with MPTCP behind the box or on the
other side: Linux with `mptcpize`, Apple's devices for some services)
keeps the window its receiver sent. That window is the one of the whole
MPTCP connection, counted from its data ACK and shared by all its
subflows (RFC 8684), not the subflow's own: a connection's share of the
tunnel's window as the window of each subflow held the whole MPTCP
connection to about that share (a TCP connection relayed into 4 subflows
got 21–34 Mbit/s through a tunnel where TCP alone got 115–150). The
programs tell a subflow by an option of MPTCP (`MP_CAPABLE` or
`MP_JOIN`) in both halves of its handshake, whichever side opened it; one
whose SYN-ACK has no such option fell back to TCP and is steered as TCP.
Everything else holds for a subflow as for any connection: it counts in
the tunnel's in flight (the others' shares leave room for it), its
segments leave paced at the rate of its own rounds, and its losses count.
How much it has in flight is up to its receiver and its sender's
congestion control: the window of the tunnel does not bound it.

* **The edge**: now and then the law probes with a little more in flight
  (every 10 s, doubling to every 60 s while the probes find the same
  edge, where devices with CUBIC send; every 2.5 s where only the box's
  own BBR sends; ± 20 % at random).
  Where the senders change class (the `class` of the status: a device's
  CUBIC upload ends and the box's own BBR begins one, or the other way),
  the new class's schedule starts with the change: its first probe comes
  within its first interval (2.5 s, 10 s with CUBIC, at least 10 round
  trips; 20 s and more in the competition mode below), not at the old
  class's next one, up to a minute away, and a change back before that
  probe sets it anew (a device's CUBIC that pauses for 100 ms beside the
  box's BBR is not probed 2.5 s later). That probe clears the lower
  bound of the old senders (below), as every probe does. A probe's
  window grows only while the senders fill it: what they have in
  flight reaches 97 % of it less two segments (measured at the ACKs, after
  the bytes an ACK covers left), or most ACKs come from connections whose
  sender reached the edge the window sets (an ACK that covers several
  segments, behind a receiver's GRO or a line that delivers in slots,
  keeps the measured in flight further below a small window). A probe
  that is due starts only where the senders fill the window so, by the
  most they had in flight in the 100 ms or by the ACKs: on a real line
  the ACKs of a device's CUBIC that the window held came in bunches, few
  of them at the edge, while its peak in flight was 97–99.6 % of the
  window, and a probe that waited for the ACKs never started. Where
  devices with CUBIC fill the window so for 10 s (at least 10 round
  trips, and the time CUBIC needs to recover from a probe's loss) at a
  start from an edge or in the cruise, without a loss over the budget,
  the next probe comes then, not at a doubled interval: they use all the
  window gives them, and a line that got faster, or a start from an edge
  below the line, waits no minute for the probe. Where
  a probe loses more than the budget, 0.98 × what was in flight then is
  the edge, and the window stays a headroom below it: 5 %, 2 % where only
  the box's own BBR sends, 15 % while that yields to an upload outside the
  tunnel (the competition mode: it found that the line got slower while
  it gave way for a while). A cruise that loses more than the budget sets
  a lower bound from what was in flight then (where the box's own BBR
  loses more than the budget below the window, the line got slower: the
  next probe comes all the same and finds the edge from what BBR had in
  flight), but not from the first 2.5 s (at least 10 round trips) of the
  box's BBR after a change of class: its start overshoots the line and
  loses, which says nothing of the window, and the probe due by then
  finds the edge (while BBR yields to an upload outside the tunnel each
  loss of the cruise lowers the bound all the same). Where devices with
  CUBIC send, the bound counts the retransmissions of connections with
  80 % of their share of the window in flight or more, over a second of
  the cruise with enough of them: the window comes down to just below
  what they had in flight when they lost, at most to 0.7 × the window per
  such second and never below the last second's rate × the shortest
  round trip, until the next probe. Where devices with CUBIC send, that
  probe comes 10 s (at least 10 round trips, and the time CUBIC needs to
  recover from a loss) after the last such second, once the bound holds
  the senders, not at a doubled interval (not while the box's BBR yields
  to an upload outside the tunnel, where the bound is that yield, even
  when a device sends beside it for a moment). And the bound goes once the
  tunnel carried no transfer for a second (at least 10 round trips; a
  pause of a sender within its transfer is mostly shorter), except while
  the box's BBR yields to an upload outside the tunnel: the senders it
  held ended, or start anew from a part of their window (Linux does so
  after it sent nothing for longer than its retransmission timeout), and
  a new transfer that loses more than the budget sets it again within
  its first second. On a real line uploads of 10 s, a few seconds apart,
  met bounds that their slow starts set, down to 45 % of the edge, and
  every upload after them ran at that for more than 15 minutes. A
  device's CUBIC that overflows a smaller queue on the way below the
  window (on a WAN tunnel 2.4 % of a download sent again, at a budget of
  1 %) is held just below where it lost instead of losing on until a
  probe. That cuts no sender more than
  its own loss did (CUBIC took 30 % of its window there); beside an
  upload outside the tunnel each loss event costs a CUBIC flow a few
  segments, under the budget over a second, and the bound stays away.
  Where the round trip grows without loss (a queue in front of the
  line), knee tests step the window back as long as the rate holds: the
  tunnel runs at the knee, the smallest window that still gives the
  line's rate, not at the loss edge, so it adds no more delay than that
  rate needs. A test aims its step by the share of the round trip that is
  queue (the window × the least round trip of the last 10 min ÷ the
  current one, + 5 %, within 0.6 and 0.92 of the window; above that no
  test runs) and is judged by the rate alone: the mean of three ticks
  after its first round trip against the five ticks before, 97 % passes.
  One pass whose round trip fell by half the queue it took away sets the
  knee at 1.05 × the window that passed, and the next step follows a
  second later from the new round trip, until no queue is left worth a
  step; a fail is tried once more, and two in a row only keep later tests
  above that window (they do not block the tests for minutes). On a line
  of 100 Mbit/s and 18 ms with a deep FIFO (500 KB) the law's model runs
  at 19.8 ms instead of 55 ms at the full rate. On a line that schedules
  its sending (its round trip under load below the idle one) the least
  loaded round trip is the reference, and no test steps below the rate
  it gives.
* **The start**: a tunnel's law starts with its first connection: at the
  last edge of the tunnel less the headroom where a law measured that
  edge less than an hour ago (the edges are kept in `pacer.json` in the
  state directory, over a restart of the daemon, with the time they were
  measured; an edge of 4 segments or less, or one measured while the
  tunnel delivered less than a segment per 100 ms, is none), else at
  0.9 × the rate of the last speed test
  with the peer × the round trip of the probes, else at 32 segments,
  doubled every round trip until a loss over the budget. A slow start
  sees its loss about a round after the line began to drop, with up to
  twice as much in flight by then: where devices send, the edge is at
  least half the peak in flight of the tick that lost; where only the
  box's own BBR sends, half what was in flight at the loss (its slow
  start ran on to 1.5–2 × the edge) until its first probe finds the
  edge. A loss of a device's slow start while the tunnel's fq is on the
  way (asked for and not in place yet, for 5 s at most), or within three
  round trips after fq began to pace (what left before is dropped, seen
  lost and sent again within them), sets no edge: its rounds left in
  bursts, and a small buffer on the way dropped them far below the edge;
  the start goes on (one from an edge or a speed test at its window),
  paced once fq is there. The first probe after a start that lost comes
  early: once the senders lost nothing for a second (at least 10 round
  trips: they recovered from that loss) and fill the window. Its window
  grows by a step that doubles every 100 ms, or every round trip where
  that is longer (1.5 %, 3 %, 6 % of it, at most a sixteenth), as long
  as the senders fill it, past where the start lost, until it loses more than
  the budget (the edge is then the middle of its last step) or the
  senders stop following it for a second (as after any probe, the edge
  is then the most they had in flight where that is higher; a device
  that lost on its way sets no edge below the start's). A start that
  lost far below the line reaches it within seconds instead of the 10 s
  and more of the regular probes; one that lost at the edge costs one
  probe's loss. Every later probe is a regular one.
* **The rate of the line**: a connection's segments leave at its pace up
  to a lead limit ahead of now (twice the round trip, within 20 to
  200 ms; 3 ms while it ramps up; one GSO unit at the line on top). What
  it sends past that leaves at the rate of the line behind what it has
  waiting, for the rest of its round, and so does what waits in fq after
  the law stopped acting, up to the lead limit after the stop. That rate
  is the last speed test's with the peer; without one it is 1.25 × the
  highest bandwidth the tunnel delivered within the last hour, or the
  bandwidth at the law's last edge where that is higher (after an hour
  without traffic it stands for the line), and at least 1 Gbit/s until
  the law found the edge. A burst on a line of 100 Mbit/s thus leaves at
  125 Mbit/s, not at 1 Gbit/s into a small buffer on the way: a line
  that delivers in slots of 16 ms clumps the ACKs, and the burst a
  sender releases at such a clump adds a fifth of itself to the queue at
  the line at 1.25 × its rate, nine tenths at 1 Gbit/s. The rate stays
  above the pace the bandwidth gives a connection (1.1 ×), and where the
  line has room the bandwidth grows by a quarter every 100 ms: from 1 to
  10 Gbit/s in about a second.
* **Stepping aside**: a tunnel in a LAN (the least round trip of its
  probes and its TCP under 2 ms) without loss over its budget and
  without a queue for 10 min is only measured (phase `measure`), and the
  next loss over its budget or the next queue (the round trip more than
  5 ms, and more than half, above its least of the last 10 s) makes it
  act again, from what is in flight then. The law of any other tunnel
  acts as long as it runs: its fq stays, and the next transfer leaves
  paced, under the window the law kept, not in bursts that a small
  buffer on the way drops far below the edge.
* **A few segments**: a loss counts as more than the budget only where
  it rests on enough segments: those the tunnel sent in the last second
  (or in the stretch the loss is a share of) hold three segments of the
  budget at least (300 at 1 %, about 3.5 Mbit/s), and the loss of a
  single 100 ms is three segments at least. An edge, a lower bound, the
  end of a start and a return from stepping aside need more than
  4 segments in flight (the least window, below which the window never
  goes). A near-idle tunnel (keepalives, a connection that retries into
  a dead host and sends its segment again and again) loses "more than the
  budget" in every 100 ms in which it sends anything again: its edge
  would be 0.98 × 4 segments, its window the least one, and a tunnel in
  a LAN that stepped aside would act again at that window and cap the
  next transfer. Such a tunnel keeps the edge it has, its start sets
  none, and a tunnel in a LAN stays aside.
* **fq**: the daemon asks for wanderlan's fq on a tunnel while its law
  acts: from its first connection on, so that a slow start through the
  tunnel leaves paced instead of in bursts that overflow a small buffer
  on the way far below the edge; a tunnel in a LAN (the least round trip
  of its probes and its TCP under 2 ms) only where it lost more than its
  budget within the last 10 min (a fast tunnel in a LAN that loses
  nothing pays nothing for a qdisc). fq comes with the limits the window
  needs (`limit` and `flow_limit`, raised in steps and never lowered
  while it is there; `nopacing`, `orphan_mask 65535`, `horizon 1s` with
  `horizon_cap`), and the reconcile puts it in the place of the kernel's
  default in one step, within about a second. Then fq paces the tunnel
  as long as its law acts (in no LAN as long as the law runs); once the
  law no longer acts (a tunnel in a LAN that stepped aside), the programs
  write no more departure times, and when nothing waits in fq with one,
  the reconcile takes it away again. In a LAN without such a loss, where
  the kernel has no `sch_fq` (`wanderlan kernel`, "Pacing of the
  tunnels"), or where a root qdisc of someone else is on the tunnel, the
  law sets the windows only.
* **Only measured**: where the loss budget is `off`, where the tunnel has
  a shaper (`shape` on a plain tunnel: its cake stays, and takes the place
  of fq once that drained), and while a speed test or calibration runs
  through the tunnel. (A [send limit](performance.md#the-send-limit) is no
  shaper: the law takes it for the line.)

`wanderlan status` says at each tunnel what the pacer does, in a line
`steering:` (`--json`: `steering`, `paced`, `why_not`, `phase`,
`window_bytes`, `edge_bytes` and `competition` in `pacer`), the peer
details of the terminal UI in the row `Steering` (the law of each lane:
in the column `LAW` of the table of the lanes): the phase (`startup`;
`seeded`, the first probe from a seed; `refill` and `up` while it probes;
`down` after a probe; `cruise`), the window and the edge, the class, the
competition mode, and `paced` or `window only: …` with why fq does not
pace it; or `off: …` with why it does not steer. At its stop the daemon
clears the steering of every tunnel and waits until nothing waits in fq
with a departure time (at most 1 s, the horizon of fq), then keeps the
edges.

**Holding the ACKs (an experiment).** With
`WANDERLAN_ACK_HOLD=<target ms>,<window ms>` (say `45,3000`) in the
environment of the daemon, the programs of the tunnels hold the ACKs of
a TCP connection for the first `window` ms of it, so that the sender's
slow start (CUBIC's HyStart) sees an even round trip of about the
target. Its data teaches the program the sender's clock of timestamps
(the least of now less its TSval); a pure ACK leaves at the time the
data it acks passed the box (from its TSecr) plus the target, at most
30 ms after it came, never before the ACK before it. The hold of a
connection ends for good once its window passed, once it sent a segment
again, once a segment of it passed late (one the box never saw, below
what it sent: lost or reordered before the box), once the other side
sent data on it, or once an ACK tells a time that is none (in the
future, more than a second back).

Data from the other side never waits behind a held ACK: it ends the
hold and passes at once (it acks at least what the held ACKs ack, which
then come as old ones), and every frame of the connection after it
passes at once as well (a FIN after the answer waits for nothing). A request whose answer follows its ACK (an HTTP
request, a TLS ClientHello) gets its answer as without the hold: at most
the ACK of the request is held, nothing behind it. A connection is not
judged by how much it sent first: CUBIC's delay_min is the least round
trip of all its ACKs, so a hold that began after the first ones would
itself be the rise of the delay that ends the slow start (and iperf3
sends 37 bytes on a connection before its bulk). What a held connection
pays is the round trip of the target in place of its own while the hold
is on.

A held ACK (and while the hold is on every other frame of the connection
without payload) leaves through `wlhold`, an ifb the daemon makes at its
start (or takes where an ifb of that name is there; one of another kind
is never taken), without IPv6, set up and with wanderlan's fq as its root
(`limit 100000 flow_limit 10000`: room for every held frame; the 30 ms
bound what waits there). The ifb hands it back to the receive path of
the tunnel, past its filters. No ACK is dropped or changed by it; the
pacer measures before the hold. Every 5 s the daemon puts the device
back where it went (made anew with its index, set up, its fq back) and
holds nothing while it cannot (also where its qdisc cannot be read). It
has no alias of wanderlan, so no reconcile touches it; the daemon
removes it when it stops, where it made it, and `wanderland --cleanup`
(after every end of the service, a crash too, and before every start)
removes an ifb named `wlhold` in any case (one of another kind stays).
The first ifb loads the module `ifb`, which then makes
`ifb0` and `ifb1` as well (unless `options ifb numifbs=0`).

Where the device cannot be put in place or the value is not valid, the log
says so and nothing is held:
the programs are those without the switch, byte for byte (also where the
kernel refuses a program with the hold: it runs without the hold only).
(The form of before, `<device>,<target ms>,<window ms>`, is taken too;
the device is the daemon's all the same.) While it is set, the log has
a line per tunnel every 10 s where something was held (`ACK hold`: the
frames, the mean and longest hold, the holds ended by a retransmission,
by a late segment, by data of the other side, by the window and by an
odd timestamp).

## WireGuard lanes

A router on the way may spread flows over links of their own by the
addresses and ports of each packet (its 5-tuple), stably: one flow always
takes the same link. An encrypted tunnel is one UDP flow, so it gets one
of them. **Lanes** give a tunnel up to 15 more flows: extra WireGuard
devices of the network (`wlgx1` to `wlgx15`; `wlg`, the tag of the network
and the lane), with the key pair of `wlgx`, a preshared key of their own
derived from that of the pair, and a local UDP port each (tunnel port + 3
to + 5, 51825 to 51827 by default, and from the fifth lane on 61004 to
61015; on the box only: on the wire every
lane arrives at the lane server's WireGuard port, see below, so nothing
beyond that port is opened or forwarded for them). The status, the log
and the terminal UI count the lanes from 1: lane 1 is `wlgx` itself (the
VXLAN tunnel, the probes and everything else stay there), lanes 2 to 16
are `wlgx1` to `wlgx15` (the JSON of the status counts from 0). A flow
stays on its lane; the [lane relay](#the-lane-relay) carries one TCP
connection over several of them.

**Agreement.** Each end says per tunnel what it can (its kernel, free
ports), the number set in `local.toml` (`[tunnels."<identity>"] lanes`, see
[Configuration](configuration.md)) or that none is, and whether it
runs the [lane relay](#the-lane-relay) on that tunnel (the relay bit).
Who wins:

| this end | the other end | the tunnel has |
|---|---|---|
| a number | a number | the smaller of the two |
| a number | `auto` | that number, in both directions |
| `auto` | a number | that number, in both directions |
| `auto` | `auto` | where both run the lane relay, as many as one of them wants (below), else one |

Never more than both ends can. So **a number set at one end switches `auto`
off at the other one too**: there are as many lanes as it says, both ends
send on all of them, and nothing is tested. To let a tunnel find its number,
set `auto` at both ends. `wanderlan status` says at `lanes:` which of these
holds (`the number set at the other end holds for both directions`), the
JSON in `decides`. A box says it in its probes as far as they have room for
it (up to four lanes), and all of it in a message of its own to a peer that
reads one. With a box of 1.5.0 or older, which does not, a tunnel has four
lanes at most and finds no number: four where both run the relay and none is
set, as before. One that says nothing gets one lane. A box sends the relay bit
for the tunnels of the network its relay serves (the first by name of
those with encrypted tunnels), but not for one with a shaper (`shape` on a
box where VLANs have a class: the relay's connections would pass by cake;
the send limit, what `shape` is else on an encrypted tunnel, has them in
it). The lane client
(the client of a client tunnel; of two servers the one with the smaller
identity) sends to its lane server; the server answers where the packets
come from.

<a id="lanes-auto"></a>**`lanes = auto`.** Where no number is set at either
end and both run the lane relay, each box finds how many lanes bring
something for what it sends, in the traffic that runs. It sends nothing of
its own for it.

* By default it starts with the smaller usable CPU count on the two
  boxes, at least two and at most eight within the negotiated limits.
  A saved choice on this path (`lanes-auto.json`, a week) can lower that
  starting point. The final step to 16 needs evidence under current load.
  Explicit `lanes_start` and `lanes_min` can override the starting point.
* A test compares two numbers, half as many or twice as many against what it
  has, in turns: 5 s with the one, 5 s with the other, the order by chance,
  at least four such pairs (eight below four lanes). It counts the bytes the
  other box acknowledged on the relay's connections. What a line carries
  changes by itself, and two blocks next to each other see the same line.
  Two tests in a row have to agree before the number changes. Each
  pair also compares median round trips from fresh relay probe replies
  after the first two seconds of each block. A missing block result or a
  median increase above 5 ms vetoes the change (where that may be chance, more
  pairs tell); more lanes may take as long as
  the caps of the relay's connections aim at, as they fill a line that fewer
  did not. A binding relay buffer
  budget (of connections that carry a tenth of the traffic or more: a console
  beside an upload does not count) or concurrent CPU tuning interrupts the
  pair. Fewer lanes that clearly carry less are given up after three pairs.
* It needs a transfer through the relay that fills the line for 20 s; without
  one nothing is tested, and the number stays. The first result takes two to
  six minutes of such traffic, a change about twice that: the more the line
  varies by itself, the more pairs it takes. Pairs before a break count for
  half an hour.
* The caps of the relay's connections and a `shape = auto` try something on
  the line all the time too, so they take turns with it. Where a test is due
  they are asked to hold still: they begin nothing that can wait. After three
  pairs, or where they have to do something for the ping, they have the line
  for 10 s. Where they do not hold still for 20 s, they are left alone for
  30 s, twice as long each time, up to 5 minutes.
* The [send limit](performance.md#the-send-limit) holds during a test too, so
  that no more is lost than otherwise, and each of the two numbers has one of
  its own. That fewer lanes carry as much shows at the limit that was found
  with more. Where they carry less, theirs goes down to that. With more lanes
  it goes up as far as nothing is lost, in steps of 8, 24 and 64 %, and only
  while the tunnel sends on them. The limit of the number that wins stays, so
  nothing has to be found anew. A test begins only once the limit has found
  what the line carries.
* The window of the relay's connections stays as it is on the lanes there are
  and on fewer. On more lanes it follows the round trip the caps aim at, from
  half to twice as large, as they may carry more. The test gives
  way, and the caps see to the line, where the round trip gets long for a few
  seconds: by a quarter over what it was before the test on the lanes it had
  then, or by more than twice on any number.
* Where another's upload fills the line beside the relay's connections, it
  tests nothing until that is over: more lanes would carry more there, but
  only what they take from the other.
* More lanes stay from a gain of 10 % on (`lanes_gain`). The next test comes
  after 30 minutes, then twice as long each time, up to 8 hours
  (`lanes_retest`); after 5 minutes to an hour where a test had no clear
  result. At once where the line became another one: it has another address,
  carries half as much or clearly more than after the last test (from a
  quarter more on, twice as much where its rate varies a lot by itself), or
  the send limit was found at a place a quarter higher or a fifth lower. A
  line that limits each lane does not show that it carries more now, so there
  more lanes are tested every hour at least.
* More lanes than the relay's running connections have subflows for are tested
  with the next ones: from the first test on that kept the number, the next
  larger one is set up ahead, and connections that begin then can use it.
* More lanes than cores are tried only while no core of either box is nearly
  full (70 %). Where one is full with network work (85 % for 8 of 10 s), the
  smaller number is tested at once, and the lanes above the cores go unless
  they bring the gain (`lanes_cpu`). A fixed number does not look at the
  cores.
* Another number moves the subflows of the relay's running connections to
  the lanes sent on now; nothing of them is lost and they go on. Every other
  flow stays on its lane until it ends, and only new ones take the lanes sent
  on. The tunnel keeps its provisioned devices throughout automatic
  selection so long-lived flows can finish. Failed lanes, explicit changes
  to the negotiated limit and eviction of flow state can still move a flow.
* It goes up to 16 lanes where both boxes run Linux 7.2 or later, to 8 else
  (one connection of the kernel's MPTCP has no more subflows), and to four
  where the reverse path filtering of a box is strict
  (`net.ipv4.conf.*.rp_filter = 1`). There it tests nothing and keeps four:
  such a box drops a subflow that does not come by the lane its own route
  says.
* A site with many encrypted tunnels has fewer lanes for each, also where a
  number is set, as the program that spreads the flows, and shortens, bundles
  and limits what goes out, has to fit into the kernel: 16 up to 50 tunnels of
  a network, 8 up to 85, four up to 140, two up to 190, then one. `wanderlan
  status` says so. (From about 120 tunnels on Linux 6.12 has no room for all of
  the rest, whatever the lanes, and on ARM Linux 6.18 and 7.0 have none either.
  There the daemon leaves out one after the other until the kernel takes the
  program: the short headers, the bundling, the send limits, the compression.
  On x86 Linux 6.18 and later have room for all of it.)

`wanderlan status` has a line `lanes = auto:` with the number, why and since
when, what the next test waits for, the cores, and the settings that are not
the default; the peer details of the terminal UI a row `Lanes auto`, the JSON
`auto` with all settings and where each comes from.

**Health.** Every 5 s the daemon reads the lane devices: a lane is
waiting until its first handshake after its peer was put into its device
(a later change of the peer there, such as the endpoint the lane client
gives it once the lane's mark is in place, keeps its session, and the
handshake of that session counts), up while it shakes hands and what it
sends comes back, stalled when it sends more than 512 bytes beyond what
it gets for 15 s, has no handshake for 240 s, or its device is gone. When
the daemon at the other end started again (its next answer to a probe says
so), no lane above the first takes flows until it is heard again: by a
handshake, or by data where the other end kept the lane over its start. A
lane of a client that gets no handshake within 60 s while lane 1 runs and
another lane of the tunnel shook hands fails alone: the path and the
other end take the lanes, so what fails is this lane's 5-tuple. It takes
another port on the wire at once and waits there, out of the steering,
for 2 minutes, then 4, 8, 16 and every 30, a new port each time, until it
shakes hands (`wanderlan status` says so at the lane); the other lanes
carry on, and the two ends keep their agreement (it counts the lanes from
lane 1 on, so one less would take the lanes above it along; the lane
server learns the new port from the lane's next packet, and what it sent
to the old one meanwhile still reaches the lane for a minute). The 60 s
count from when the lane's peer was put into its device, or from when
the daemon first saw the lane where that is later. Where no lane
of a client's tunnel gets a handshake within 60 s while lane 1 runs (the
path or the other end drops or changes their packets, whatever their
ports), or lane 1 of a server moves three times within a minute (the
path changes the packets of the lanes so that the server takes them for
lane 1; a move that comes with one of a site's own ports does not
count), the lanes of that tunnel are off for 30 minutes (after no
handshake, with new ports then). A lane that cannot be built (its port
taken) is left out; lane 1 never waits for one.

**On the wire.** Every lane reaches the lane server on its one WireGuard
port: the uplinks of the lane client give a lane's packets a source port
of its own on the wire (chosen at random in 49152–65535, kept in
`lanes.json` beside the pacer's seeds for 24 h) and the server's
WireGuard port as destination, and mark them (`0xA0` and the lane in a
reserved byte of the WireGuard header); the uplinks of the lane server
clear the mark and hand each packet to its lane's device (`bpf_sk_assign`:
it keeps its ports, so the firewall and the port forward see only the
WireGuard port), and its lanes answer from that port. The client's
uplinks give the answers back the ports its lane device expects, before
connection tracking sees them: a firewall on the client finds them at the
lane's port on the box (51825 to 51827, 61004 to 61015), as answers to what
the box sent from there. A stateful one lets them in by itself; only one
without connection tracking needs a rule for these ports, as it needs one
for the answers at the WireGuard port. No
packet waits anywhere for this: each is rewritten in place (its UDP
checksum with it) as it passes. <a id="lanes-and-fragments"></a>None of it
depends on fragments of the path: a frame too large for the path is split
[between the boxes](#mtu-and-mss) or by this box, whatever `fragments` says
and whether the path carries fragments or not, so every WireGuard packet of
a lane fits the path. (The mark is in the first bytes of a packet, and a
socket chosen for a first fragment is lost when the kernel puts the packet
together. Up to 1.3.30 a tunnel with lanes sent its packets in fragments
where the path carried them, and the lane server dropped those of lanes 2 to
4.) Where fragments come all the same (from a lane client of 1.3.30 or
older, on a path that got smaller since the boxes measured it, of a frame
no box can split), the lane server gives the first one the port of its
lane's device as destination (51825 to 51827, 61004 to 61015), and the kernel puts the
packet together for that device. A firewall on the lane server sees such a
packet at that port: one that lets in only the WireGuard port drops it, as
it was lost before. The lane server skips connection tracking
for its WireGuard port (also where `skip_conntrack` would not, but `off`,
where it runs one lane), and for its lanes' ports where it is the lane
server of every tunnel with lanes: for a tracked packet the kernel's NAT
drops the socket the program chose (it checks that early demux found the
right one by the port of the connection, which an unconnected socket has
not), and UDP would hand the packet to lane 1. As at a server with
clients, a firewall on the box then lets the WireGuard port in by the port,
not by the state of a connection.

**Steering.** A program on the way out of `wlgx` pins each new flow
inside the tunnel (by the flow hash of its VXLAN packets) to a lane that
is up, and every later packet of the flow follows its pin, so no flow is
ever reordered. The parts of a frame split between the boxes share the hash
and take the same lane (in 1.3.30 they all took lane 1, past the flow's
smaller packets). Ordinary ARP requests and replies are the exception.
Even for a split TCP connection the server needs the other device's MAC
to send ACKs to its own box. A lane can still receive packets when it
has lost the way out. To keep an ARP reply and all its retries from
staying on that lane, the sending box takes the live lanes in turn,
changing about once a second. Each packet still goes once. This covers
Ethernet ARP frames of 42 to 64 bytes with or without one VLAN tag.

What a lane decrypts goes to the VXLAN tunnels inside
where it comes in, as what `wlgx` decrypts does (the guard of the inner
port lets in `wlgx` and its lane devices, each by its name; a firewall on
the box must let in the lane devices as it does `wlgx`, `wlg*` takes them
all). For this each lane device has the inner address of `wlgx`: reverse
path filtering drops what comes in at a device without an address
unless the route back to its source leaves there, and the peer's inner
address is routed through `wlgx`. Strict reverse path filtering drops it
even so (`rp_filter` 1, where the kernel takes the larger of `all` and
the device's own value: 1 on a lane device or `default` with `all` at 0
or 1, or `all` at 1 with neither at 2): then each lane hands it to `wlgx`
(a redirect, the lane without an address), at a cost: the redirect adds a stop in the backlog of the CPU
at hand, and WireGuard's delivery of a peer moves between CPUs, so a
connection's segments overtake each other more often. A strict reverse
path check in the firewall itself (nftables `fib saddr . iif oif missing
drop`, iptables `-m rpfilter` without `--loose`, NixOS
`networking.firewall.checkReversePath = true`) drops what a lane takes in
whatever `rp_filter` says, and the daemon does not see it (the lane stays
up, the flows pinned to it get nothing through): exempt `wlg*` from it
(`iifname "wlg*" accept` ahead of it in its chain) or make it loose. New flows go
to the lane with the most room near the least round trip (every 5 s):
what the lane's law of the pacer says it carries less what it sent (from
the WireGuard counters of each lane; a ceiling before its law knows it),
a quarter of that for a lane whose least round trip is more than 2 ms
(or 8 %) above the best lane's, each new flow counted against its lane
until then. A lane that carries nothing at the moment keeps the round trip
and the edge measured on it before. So a small flow (DNS, a web request,
SSH) goes to a lane on the shortest path that has room, and a lane on a
longer path takes new flows only with four times the room. A kernel that refuses the programs
of the lanes runs the tunnels on lane 1 until the daemon starts again (it
refuses them as long); a box where no uplink takes them offers one lane
for 30 minutes, then tries again (with one lane no tunnel has lanes left
to judge, so the offer holds: it does not come and go with every
reconcile); an interface with `rx-gro-list` on keeps the box at one lane
(a list of packets comes in as one, and only its first would be
rewritten).

**Striping (an experiment).** With `WANDERLAN_LANE_STRIPE=N` in the
daemon's environment (N from 1 to 255, e.g. `Environment=` in
`systemctl edit wanderland`; unset, 0 or anything else: off, as above)
the steering spreads every flow over the live lanes: a new flow is pinned
as above, and its packets then go round the live lanes, N on each,
starting with N on the lane it was pinned to (a packet at `wlgx` is often
a GSO packet of up to 64 KB, so 1 is about a burst). Each lane is a UDP
flow of its own on the wire, so where a bottleneck gives each flow its
share, one connection gets the shares of all lanes. The risk is
reordering: where the lanes' paths or queues differ, a connection's
segments arrive out of order, which TCP takes for loss until it learns
the reordering (Linux's RACK widens its window after D-SACKs), and the
receiver holds back what overtook. The pacer runs such a tunnel as one
path, by the tunnel's law alone (no lane laws, no lanes under its line in
the status). Only what the box sends is striped; the other end steers its
own flows as it is set.

**Resequencing (an experiment on top of striping).** With
`WANDERLAN_LANE_RESEQ=D` (D in ms, 1 to 200; unset, 0 or anything else:
off) the receiving box puts a striped flow back in order. The sending
box writes the time a packet leaves (`CLOCK_MONOTONIC` in µs-sized ticks,
32 bits) into the reserved bits of its VXLAN header, but only for the
large packets of striped flows (1000 bytes or more, a plain VXLAN header,
no UDP checksum); small ones (pure ACKs) stay on the flow's lane,
unstamped, and never wait. The receiving box's programs on `wlgx` and its
lane devices clear every stamp (Linux's VXLAN drops a header with
reserved bits set, so **both boxes need the variable**), learn a tunnel's
offset (the earliest arrival less stamp over the last 4 to 8 s: the two
clocks plus the fastest lane's delay), and give each stamped packet the
departure time stamp + offset + D (never more than D from now; one that
came later than that passes at once). They hand it through the ifb
`wlhold` of the hold of the ACKs, whose fq keeps each flow's packets
sorted by that time, and the ifb hands it back to the receive path. So a
striped flow leaves in the order it was sent, about D after the fastest
lane could have brought it: D must cover the spread of the lanes' delays
plus their jitter. Without the ifb the stamps are only cleared. The daemon logs per tunnel every
10 s: stamped, held (mean, longest), late, only cleared, and how far
behind the fastest lane they came.

**The pacer with lanes.** Lanes lie on paths of different room, so the
pacer runs a law per lane beside the tunnel's law: each lane's law for
its own path (its window, edge, knee, probes, seed), the tunnel's law, as
on every tunnel, for the links all lanes share (the uplinks of both
boxes). The pacer's programs keep the lane of each connection (from the
steering's pin, read at every frame of its data: where the steering pins
its flow anew, after the pins' LRU dropped the pin of an idle flow or
after Linux gave a socket of the box's own a new flow hash at a
retransmission timeout, the connection and what it has in flight move to
the new lane with its next frame; the ACKs count on the lane its data
took, whatever lane they came back on), and a connection gets the
smaller room and the slower pacing of its lane's window and the
tunnel's. Each second the daemon
reads where the losses were: on every busy lane at once they are the
shared links' (the tunnel's law takes them, the lanes' laws hold), on
some lanes while the others stay within the budget they are those
lanes' paths (their laws take them alone, the tunnel's window stays:
where the programs cut it before the daemon read the second, its law
begins a new generation, which that cut caps no more).
On a lane busy alone its law takes every loss, so the tunnel's window
leaves that lane's window a few segments of room, also above the
tunnel's edge: the tunnel's law could not raise an edge that held such a
lane (its probe stalls at the lane's window and meets no loss). So the
tunnel's law holds its probes meanwhile, and takes the edge the lane's
law measured as its own where that is higher (the shared links carried
it): once a second lane gets busy, the tunnel's window holds both there,
not at the edge it had before.
One law of a tunnel probes or tests its knee at a time: of the laws
whose window holds their senders (as the start of a probe reads it) the
one whose probe is due first (a law that stepped aside sets no window
and holds none; a start, STARTUP or seeded, holds the others only while
its window holds the senders); a tunnel whose lanes are gone holds its
probes for none. A lane's law starts from its seed (`pacer.json`, under
`<interface>/<lane>@<port>`: a lane on another port is another path and
starts anew; one older than the oldest seed a tunnel's law takes counts
as none), else from the tunnel's whole edge (not split by the lanes: one connection on one lane
would run at that part for many seconds, and the tunnel's window caps
the lanes' sum anyway). That edge is no measurement of the lane's path:
the law's first probe from it is the early one, as after a start that
lost (once its senders fill the window for a second, its step doubling),
not one that grows 1.5 % per 100 ms.
A tunnel's law without a seed of its own starts from the sum of its
lanes' seeds where each lane has one, as old as the oldest of them.
`wanderlan status` and the peer
details show a line per lane under the pacer's.

`wanderlan status` (and `--json`: `lanes` in `wireguard`)
and the peer details say what each end offers, what they agreed, why
there are fewer lanes than set, and each lane's state, port on the wire
and traffic.

## The lane relay

A flow inside a tunnel stays on the lane it was pinned to, so one TCP
connection gets the room of one lane, and a provider that holds each
flow to a share holds it to one share. The **lane relay** splits a
device's TCP connection through an encrypted tunnel at the two boxes and
carries it between them as one MPTCP connection with one subflow per
lane. It runs on every box that can (see *Where it runs*), without a
setting; `WANDERLAN_LANE_RELAY=0` in the daemon's environment turns it
off. On a real line (one box on 1 Gbit/s, the other with about
100 Mbit/s up and 500–600 down, 30 ms) one CUBIC connection of iperf3
through the relay carried 241–250 Mbit/s up where it got 72–141 unsplit
over four lanes, as over one (ten connections to the other box's address
outside the tunnel: 317–374), and 86–89 down, the other box's uplink
(unsplit about 50); a ping beside it had 57–73 ms in the median, 80–116
at the 90th percentile (33 idle), with the legs uncapped (by default they
keep a short queue for a shorter round trip: see *The legs' cap*).

**What is split.** The first block of the program on the way out of the
tunnel's VXLAN port (B1) takes a new connection of a device: a SYN alone
(no data) of TCP over IPv4 (without IP options, not a fragment, with a
TTL of 32 or more) or over IPv6 (the TCP header right after the IPv6
header, so no extension header and no fragment; a hop limit of 32 or
more; neither address link-local), without the TCP options MD5, TCP-AO,
MPTCP (the device's own) or a Fast Open cookie, that came in at a trunk
port of the network and goes to a MAC the bridge has behind this tunnel
(not a copy of a flood), while the peer is ready (below; for IPv6: and
takes it), to every port (`WANDERLAN_LANE_RELAY_PORTS` names some).
Everything else passes as before: IPv6 to a peer that does not take it
(1.3.28 and older; see *IPv6*), UDP, the box's own TCP, what goes from
one tunnel to another, connections open before the relay was ready, and
every connection of a tunnel with one lane or of one where an end sends
no relay bit (such as a box with `shape` and `[priority]`), whatever lanes are set
there.

The program looks the MAC up in a copy of the bridges' tables. The relay
reads them again every second, and at once when a bridge learns a MAC at
the port of a tunnel, but then at most ten times a second (for 2 s after a
flush, below, as often as a tenth of its time allows). A connection
to a MAC that is not in the copy yet passes unsplit to its end, as the
very first to a device that had to be found by ARP does. Measured in a
virtual machine, a learned MAC was in the copy after 0.2 to 0.6 ms (1.4 ms
at most), and after up to 100 ms where another one had been learned just
before.

The copy never has a MAC the bridge has forgotten. The bridge floods a SYN to
such a MAC: into the tunnel, where the relay would answer it, and out of the
ports of this box, where the device itself would if it moved here from the other
site and has not sent anything since. The client would get two answers and the
connection would break. So the daemon empties the copy before it makes the
bridges forget what they learned, as it does when the topology changes, and
fills it from what they learn afterwards. A MAC that the bridge has at another
port now, or no more, goes from the copy as soon as the bridge says so, and one
that nothing came from for almost the ageing time of the bridge (5 min) goes 6 s
before the bridge forgets it. The first connection to a device after that passes
unsplit to its end; from its answer the bridge learns the MAC, and the
connections after it are split (as above: after 0.1 s at the latest). What is
split already goes on: the copy counts for new connections only.

After it emptied the bridges the daemon asks for the devices the copy had: an
ARP request to each one's own MAC (a neighbour solicitation where only an IPv6
address is known), into the tunnel it was behind, at once, after 0.3 s and
after 1 s, until the device is back in the copy. The box has no address in the
VLAN, so the request comes from 192.0.0.170, an address no device anywhere has
(RFC 8880), and a solicitation from the link-local address of the tunnel's
interface. Two others would not do. An ARP probe, from 0.0.0.0, says that the
box is about to take the address itself: a device that is just checking
whether its address is free, as after a start, would give it up. And 192.0.0.8
is the address of the router of the local breakouts: a box that has one does
not answer who asks from it. So a device is unknown for about a round trip
only, not until the next connection to it. The daemon takes the address from
the ARP and ND of the last hour, else from the last split to the device; a
device with neither, such as a router nobody asked for, stays unknown until it
sends something, and at most 1024 are asked. What the daemon remembered
decides nothing by itself: the bridge learns a MAC from the device's own
answer only, so one that moved meanwhile, or is off, is not looked for in the
wrong place. Those that did not answer are asked again 10 and 30 s later.

Then the bridges are to forget only what is wrong. The daemon asks for the
devices of the copy as above, but the bridges and the copy keep them
meanwhile, and 1.5 s after it began it removes the addresses no frame came
from since: a device that answers, or sends anything, is known all along, and
one that moved or is off is forgotten. Two such rounds within 2 s are made
once.

The bridges are new after a start and know no device. So the daemon keeps those
of the copy for the next start (at its stop, a minute after its start and every
10 minutes, in `/var/lib/wanderlan/relay-devices.json`: bridge, VLAN, MAC,
tunnel, addresses, when it was there last) and asks for them as above once their
tunnels are there: for each within a day after it was there last, however often
the box starts. Those it does not know yet, such as after the first start, are
found with the first connection to each: that one is unsplit.

A Linux device answers a request from 192.0.0.170 only where its reverse path
filtering lets that address in. With `rp_filter` 2 (as on Ubuntu) it does not
where the device has no default route at all, with `rp_filter` 1 also where its
default route leaves through another interface than the one in this VLAN. So a
device that did not answer the first request is asked again in the name of
others: up to two devices at the ports of this box, of the same VLAN and with
the addresses nearest to its own, whose ARP came in the last 10 minutes (and
nobody's for the same address after it). It has a way to them, and what it notes
of the request, their address with their MAC, is true. The frame still comes
from the tunnel's own MAC, so no switch or bridge learns theirs from it, and it
has a mark in the field for the MAC asked for, which nothing reads in a request,
by which the boxes know that it teaches no address (those up to 1.5.4 note the
address with the tunnel's MAC until the device says it again). Where the box
knows no such neighbour the first connection to that device after the bridges
were emptied passes unsplit; everything else is as before. A route for that
address through the VLAN lets the device answer: `ip route add 192.0.0.170/32
dev <its interface there>`.

**A split.** The box on the device's side (A) diverts the SYN into the
relay's own network namespace (a veth pair per network VLAN, `wlr<k>`
on the box, `rv<k>` in the namespace, at most 64), where the relay's
listener of that VLAN accepts it at once: the device gets its SYN-ACK
from A, not from the server. A takes a warm leg to the peer (or dials
one), writes a header of 96 bytes on it (the addresses and ports of the
device and the server, the VLAN, the MACs, the options, MSS, window
scale, TOS and TTL of the SYN) and passes on what the device sends at
once. The box on the server's side (B) connects to the server from its
namespace with the device's address and port, through the tunnel as if
the device had sent it (a program on its `wlr<k>`, B3, gives the frames
their MACs and VLAN and hands them to the tunnel's way in); the server's
answers to the device go into B's relay (B1 of B's tunnel). B tries for
10 s (a lost SYN is sent again after 1, 3 and 7 s) and answers A with a
status of 8 bytes before any byte of the server: OK, or refused,
unreachable, timeout, busy, policy or another MAC (next), on which A resets
the device's connection.

**The server has to mean this device.** The relay gives a device nothing
it would not get without it. Until the connection to the server is open, B1
of B's tunnel takes an answer of the server only where it goes to the MAC
the device's SYN came from. An answer to another MAC goes into the tunnel
as without the relay, to whoever has the address there, B refuses the
split, and A resets the device's connection. So a device that uses the
address of another one opens no connection through the relay, as long as
the server knows the right MAC of that address. This also meets devices
that do nothing wrong but send from another MAC than they are answered at:
a router with a shared address (VRRP, CARP, HSRP) whose frames carry the MAC
of its port, a network with one gateway out and another one back, or a host
with several ports that sends from one and receives at another (load
balancing without LACP, as `balance-alb`). After the first refusal A
therefore leaves the new connections of that MAC in that VLAN alone for 24
hours: they work and pass unsplit, at the speed of one lane. The status
names it (`the plain way for 02:00:5e:00:53:01 in VLAN 10 …`), and the log
says which server answered it. A restart of the daemon forgets it: the next
such connection is reset once again. Where such a device needs the speed of all
lanes and every device of its VLAN is trusted, `relay_mac_check = "off"` at
the site of the servers (`wanderlan settings relay-mac-check off`) takes
every answer; restart the daemon at the device's site then, so that it
forgets the refusal. An open connection is not looked at any more, so one that moves to another MAC goes on, and it costs its packets
nothing. A MAC that moves to another port or site, and VLANs with another
number at the other site, are no matter here.

**IPv6.** A device's connection of IPv6 is split the same way, with
maps of its own in the kernel (those of IPv4 are as before). The legs
stay IPv4 between the inner addresses: the header names the family and
carries the addresses of IPv6 as they are. The relay's namespace has
IPv6 without an address of its own (no router advertisements taken, no
link-local addresses, `rv<k>` without ARP or neighbour discovery): a
listener of IPv6 per veth beside that of IPv4, its rules and a route
`::/0` per veth, a local route `::/0` in its table 100. A box takes the
splits of IPv6 where that namespace has IPv6 (not where the kernel was
booted with `ipv6.disable=1`) and `WANDERLAN_LANE_RELAY_IPV6` is not
`0`; it says so in its answer to the other box's first leg (the hello),
and the other box splits the devices' IPv6 to it only then. A box of
1.3.28 or older answers without it: its devices' IPv6 goes through
VXLAN both ways as before, and nothing of it is lost (a header of IPv6
it would refuse never reaches it). The MSS a device gets from the
listener is that of IPv6 (the veth's MTU less 60); B connects with the
device's own MSS, as for IPv4.

So a device sees its connection open before the server answered: **a
closed port or a host that does not answer looks open, then the
connection is reset** (a closed port as soon as B's answer reached A, a
host that does not answer after 10 s), and the ICMP of the server's side
does not come back (a smaller MTU there, or an unreachable host, shows
as a timeout). A peer that refuses three splits in a row (busy, policy,
no reply: not the server's answers) gets no new splits for 30 s, or until it
answers hellos again after it did not (it started anew; where it had refused one
of the three itself, only once it was seen to have started again); the
devices' connections pass unsplit meanwhile. So do new connections while
as many are split with the peer as one of the two boxes allows
(`relay_share`; from 1.5.2 on each tells the other its number in the
answer to the hello). Those a box accepted just before are still split:
it takes a quarter of the number beyond it, 64 at least, with the warm
legs, and resets the legs that come beyond these.

**The payload stays in the kernel.** Each split joins its two sockets
with `splice(2)` through a pipe (1 MiB), both ways, each pipe taken while
bytes move and given back once empty (an idle split holds none; before
Linux 7.0, whose MPTCP splices by itself, a splice from the leg asks for
what the leg holds: the kernel's fallback allocates, and on Debian zeroes,
a page for every slot it may fill); the
daemon reads and writes only the header and the reply. A FIN passes as a
half close; an error or a reset at one side resets the other (an MPTCP
fast close on a leg). A split lives as long as its connection: half an
hour idle before the first keepalive, a quarter of an hour of silence
ends it (a device or server that answers but reads nothing, such as a
paused download, keeps it, as long as the box has the memory: see *Devices
that take nothing* below). The
connections of the device and of the server are the namespace's TCP
(CUBIC, buffers autotuned) and send at once (`TCP_NODELAY`: a message
its sender writes in two pieces does not wait for a delayed ACK of the
other end, 40 ms on Linux); the legs coalesce with Nagle.
`RUST_LOG=info,wanderland::relay=debug` logs each split with its bytes.

**Its traffic counts to the tunnel.** What a split carries passes the
tunnel's VXLAN device by, so its counters miss it; every 2 s the daemon
adds what the splits of each tunnel moved since (their payload, both
ways) to the rate of the tunnel: the rates of the status, the graphs
and LOAD of the terminal UI and the history count it (not the TCP and
IP headers of a split, a few per cent). The byte and packet counts of
the tunnel stay the device's own; the relay's bytes are in its status
(`lane relay: …`) and beside them in the peer details of the terminal
UI. The rates per VLAN need no addition: a split's frames
pass the bridge, whose counters per VLAN of the tunnel's port count
them.

**The legs.** A leg is an MPTCP connection between the inner addresses
of the two boxes, inside WireGuard: opened to TCP 51824 over lane 1
(`wlgx`). It has one subflow per lane of the tunnel, up to eight, and up to
sixteen where both boxes run Linux 7.2 or later (a kernel before that takes
eight beside the first); four with a box of 1.5.0 or older, and where
reverse path filtering is strict on the lane devices of one. The MPTCP path
manager of the lane server has a signal endpoint for each but the first, its inner
address at TCP 51825 to 51827, then 51804 to 51815, and the lane client's
kernel joins those of the lane server: subflow `n` has the port of its
number at one end. (The endpoints are as many as a leg of this box can
have, and stay until the box is no longer a lane server and no
leg has a join there. A client with no such joins has no endpoints. The kernel announces them one after the other, 51825 first, so
a leg with fewer subflows has its own at once. The chain `wl-relay-out`
keeps from each peer what it has no
use for: the announcements of endpoints above the subflows of its leg, all
of them where this box is the lane client, and refuses joins above that
number.) Rules by TCP port (`proto 88`; priorities 1060 + `n` − 1 for the
port as source, 1076 + `n` − 1 as destination) send each port into the
routing table of its subflow (`0x57470000` + `n` − 1), where the peer's
inner address leaves by the device of the lane that carries it: the subflows
spread evenly over the lanes the box sends on, each on its own where there
are as many. Where that number changes (`lanes = auto`, a lane that goes),
the routes change and the subflows of the running legs go on by other
lanes, unnoticed by the connections they carry. The rules take only what the box sends itself (`iif lo`): a
rule by port for every input interface would make the kernel take apart
every packet it routes on the way in, to find its ports. Only where
reverse path filtering is strict on the lane devices (`rp_filter` 1)
they take every interface: that check of a subflow coming in on a lane
needs them. A lane that takes no flows (waiting, failed) rides the
next live one. Every lane table ends in `unreachable 240.0.0.0/5`, and
the relay's chains in the table `ip wanderlan` drop what of these ports
comes in or would leave by another device: nothing of a leg leaves
outside WireGuard. Their join guard resets the joins of the lane server
(with `nft_reject_ipv4`; else it drops them), so every leg has exactly
one subflow per number. A leg's routes have the MTU that the path to the
peer carries through WireGuard as the probes measured it (see [MTU and
MSS](#mtu-and-mss)): the path less the outer IP and UDP headers and
WireGuard's 32 bytes: 1440 on a path of 1500 over IPv4 (1420 over IPv6),
1432 over PPPoE, 1554 where every frame fits, 1420 until the path is
measured (1408 over IPv6; 1.3.27 and older: a multiple of 16, 1420 at
most). WireGuard pads a packet to a multiple of 16 only up to the MTU of
the route it took, so a segment of a leg stays within the path padded
too; the tunnel's own traffic, routed at the device's MTU, keeps a
multiple of 16 (up to 15 bytes less). Its SYNs announce an MSS of
1514 (what the WireGuard device carries), so each end sends what its own
route allows and a leg follows the measured path for its whole life. The
MTU of these routes is locked (`mtu lock`): the segments go without DF, so
where the path gets smaller under a leg the few that are on their way are
fragmented once. With DF the box answered itself by ICMP, and its kernel
kept that MTU for ten minutes for everything to the peer's address in
WireGuard. Each
box takes the TCP timestamps out of the SYNs that come to its leg ports
through WireGuard (`reset tcp option timestamp`, comment `wl relay ts` in
the chain `wl-relay-pre`) and answers without them, so the legs run without
them, whichever version opened them: 12 bytes more payload in every
segment. What they guard against, an old segment arriving after the
sequence numbers wrapped, cannot get through WireGuard's replay window,
and Linux takes the round trip from when it sent each segment. A box
that sends a SYN cookie for every connection (`net.ipv4.tcp_syncookies`
2) keeps them, as a cookie without them loses the window scale, and so
does one whose nftables cannot write the rule (the log says so);
`WANDERLAN_LANE_RELAY_TIMESTAMPS=1` keeps them. On a path of 1500 a
segment of a leg so carries 1372 bytes of payload in 1500 on the path,
and 1400 between two boxes from 1.4.0 on, whose legs leave the MPTCP
option at home ([below](#the-legs-packets-without-the-mptcp-option); see
[Bytes per packet](performance.md#bytes-per-packet)). A leg sends with BBR where the kernel has it, else
CUBIC (set on the MPTCP socket, which gives it to every subflow), from a
send buffer of 4 MiB into a receive buffer of 32 MiB (on a real line one
split carried about 72 % of ten direct connections with 2 MiB, about
93 % with 4 MiB): up to Linux 7.4 an
MPTCP sender can send past the window its peer announced, which the peer
drops after its subflow acknowledged it (`MPTcpExtNoDSSInWindow`), and
only the MPTCP retransmission brings it, a fragment per 200 ms; with
8 MiB each way, runs on a real line went at 5–45 Mbit/s where the line
gave 80. A send buffer a quarter of the peer's window never comes near
its edge. Each box keeps warm legs to each peer, as many as splits to
the peer began within a second at most over the last 10 minutes (2 to 8;
4 at the start), each opened with a
hello the peer answered with OK, so a split waits for no handshake; a
split takes one that has all its subflows, each once (where none has,
the one with the most, degraded, while the pool dials on), and the
pool refills at once: every leg it lacks in parallel, one more for each
split that waits. A leg that waited for 9 s or longer begins its
congestion control anew at both ends as its split comes: BBR takes the
round trip it measured for too old after 10 s, and would in most cases send
only four packets at a time on the lane of the hello until it has a new one,
for 200 ms at least. It does not where the daemon's last probe took twice the
leg's shortest round trip, and 10 ms more than it: another transfer keeps a
queue on the line then, and BBR, which would take that shortest round trip for
the one of now, for 10 s, and has two of them on the way at most, would leave
the line to it. The kernel measures first there. Where no
warm leg is left, the split of the lane client
dials its own and uses it once the peer answered its hello (it is that
leg's active end and joins the announcements as they come; data sent
before that answer could reach the peer's kernel ahead of what tells it
that the leg is MPTCP, and it would take the leg for plain TCP); the
split of the lane server waits for the refill, up to 250 ms, and takes it
once it has every lane, since the lane client's kernel may fail to join
the announcements of a leg it has not accepted yet
(`MPTcpExtMPJoinSynTxCreatSkErr`), and such a leg would ride fewer
lanes for its life. The listener of the legs is a thread of its own
that accepts a leg at once. A peer that takes no legs is tried again after
5 s, then after 10, 20, 40 and at most 60 s, with one leg and not the
whole pool. Two signs of the peer end that wait, and the box tries again
within a second: the peer's own hello (both boxes restarted, and the one
that was up first found no listener at the other), and an answer to the
daemon's probes after at least two in a row went unanswered (the path is
back). A peer that answers "busy" relays but does not have its veths or its
tunnel's programs in place yet: it is asked again after 0.1 s, from the 51st
time in a row on after half a second. A box puts the programs in place once the
peer answered a hello or sent one, while it still makes its veths. After a start
no step waits for the next second of the relay's task: a tunnel that gets its
lanes, an answer, a hello, the joins of the first leg and the programs in place each
call the next one. While the relay runs, the path manager sends an
announcement again after 1 s (`net.mptcp.add_addr_timeout`, 120 s by
default): a kernel drops an announcement that comes while it still
handles another (`MPTcpExtAddAddrDrop`), and that lane's subflow came
two minutes late. And while it runs, the kernel's detection of MPTCP
blackholes is off (`net.mptcp.blackhole_timeout` at 0, 3600 s by
default): where the SYNs of an MPTCP connection with
`MP_CAPABLE` go unanswered three times and the next one, without it, is
answered (about 3 s later, as a SYN goes again every second at first),
the kernel takes the path for one that drops MPTCP and opens every MPTCP
connection the box dials as plain TCP for an hour, twice as long when it
happens again right after. A peer away for two or three seconds (its
daemon restarts, its line drops out) when the pool dials is enough: on a
real Debian 13 box every leg it dialed for up to an hour after had lane 1
only (`degraded: lane 2 has no subflow, …`). The legs run inside
WireGuard, where nothing on the path sees their options, and a leg of
plain TCP is of no use to the relay; without the detection the leg that
met the peer away still goes on as plain TCP by itself, the pool replaces
it, and the next one is MPTCP again.

**The legs' cap.** The legs pass by the tunnel's pacer, and a leg's
congestion control fills the queue at the narrowest point of the path
as any bulk TCP does: uncapped, a ping beside one transfer waits for that
queue (on a real line with 200 ms of buffer it took 170 to 230 ms instead
of 45 to 60). So by default the relay caps what its legs have on the way
(latency first): about the rate of the uncapped legs, with a ping that
takes 10 to 30 ms longer than on the idle line (the table below). On a real
line one connection got 44.7 Mbit/s up with the cap and 49.1 without, 86.0
and 90.2 down; the ping beside it took 102 and 170 ms up, 103 and 124 ms
down. It is a choice per tunnel: `relay_queue` of the tunnel in `local.toml`
(`wanderlan settings relay-queue <site> auto|off|<ms>`, "Relay queue" in the
tunnel settings of the terminal UI, `s` in the peer details; see
[Configuration](configuration.md)) sets
`"off"` (no cap, throughput first) or a queue such as `"10ms"` (latency
first); `"auto"`, the default, takes the box's
`WANDERLAN_LANE_RELAY_QUEUE_MS` (unset: 10 ms; `0`: no cap). It caps what
a box sends on the tunnel's legs, its upload, so both ends set it for both
ways. A change holds from the relay's next second on, for the splits that
run too.

Where the tunnel has a [send limit](performance.md#the-send-limit), its rate
bounds the legs' buffers as well, with `relay_queue` at `"off"` too: together
they hold what leaves at that rate in half a second and two round trips, each
busy leg its share (16 KB at least). The limit paces what leaves, not what
MPTCP has given to a lane before. Without this bound 60 legs had some 3 MB
each waiting on single lanes, the lanes of a connection ran seconds apart,
and the line was full of data that could only wait at the other end for what
came before it. A leg has its share from its first byte on. While `auto`
knows no rate yet, the legs together hold what one leg may, or what the most
that the tunnel carried lately takes in that time. Connections that send
nothing count for a quarter, but fully in their first 10 s, as a program may
open all of them before it sends on any. Of this bound and the cap below the
smaller one holds, also while the legs go without a cap beside another
upload. What waits in the box for the limit takes no time from the probes, so
the cap does not take it for a queue on the line. Nor does it take it for
bytes that the path does not keep: while the tunnel carries what its limit
lets out, the window does not grow because of it, and where the line falls
below the limit the ping gets short again within seconds.

With traffic such as a video beside the relay, both together can fill the
send limit while the relay alone carries much less. The box counts the
bytes sent by the whole tunnel and the bytes its limit allowed over the
same time, including brief changes of rate by `auto`. At 90 % of that
allowance, or when the legs alone carry 80 % of the limit, the relay uses
what their subflows delivered to judge their rate. A burst into the sockets
then cannot start the congestion control anew. The relay keeps this rule
for five seconds after the last such sample. Turning the limit off ends it
at the next tick.

How the cap works: an MPTCP connection keeps each byte it was given in
its send buffer until the peer acknowledged it, so the send buffers of the
busy legs together are a window (`SO_SNDBUF`, which holds for the
subflows that join later too; `SO_MAX_PACING_RATE` is refused on an MPTCP
socket, and `TCP_NOTSENT_LOWAT` bounds only what is not sent yet). The
relay steers that window by a round trip, not by a rate:

* **The round trip seen** is that of the daemon's own probes of the peer
  (the packets of its peer probes), one every 200 ms while the legs are
  busy: just what another packet takes beside them.
* **The round trip aimed at** is that of the path without load and a
  queue. Without load: the median of the probes that came while none of
  the relay's connections to the peer had a backlog (in the last second,
  and since the probe before: the probes of a transfer's first second,
  before it was counted as one, took its queue) and their subflows
  carried next to nothing on the line to it and back (one every 5 s, 120
  in quick succession at first), not the lowest round trip. Next to nothing
  is a quarter of the most they carried in a second lately (64 KB at
  least): a video or a sync beside of some Mbit/s keeps no queue, and on a
  real line one ran all the time. What the line carried counts (the bytes
  the kernel saw acknowledged), not what went into the connections'
  buffers: uncapped ones took 30 MB in the first second of an upload over
  a line of 60 Mbit/s, a quarter of that was more than a capped transfer
  moved, its pings counted as ones of the idle line, and the aim crept up
  from 75 to 105 ms. Until five such probes came (after a start beside such
  a stream: until a transfer told what the line carries), those that came
  while none of the relay's connections to the peer had a backlog stand in.
  What the relay learned of the path holds when `relay_queue` goes to
  `off` and back. Where packets wait a varying time (a cable modem's
  grants, a radio) nearly all of them take longer than the lowest without
  any queue: a real line had a floor of 34 to 42 ms and pings of 45 to
  60 ms in the median. The queue: that of `relay_queue`, and what the
  probes without load spread, 25 ms together at most; but at least
  what keeps the path busy while the writers sleep (the kernel wakes one
  only once a third of its buffer is free: one connection needs nine
  tenths of the floor, four a quarter of it).
* With every probe (five a second) a window that the legs fill grows:
  in a start while the median of the last three probes took less than
  aimed at, up to a quarter more than what the rate of the legs since the
  probe before needs at the aim (up to twice); after it while they took
  less than half of the queue aimed at (by up to 15 %): one that is a
  tenth of what the line needs reaches it in about two seconds. The rate,
  not the round trip, says how far the window of a start is from the line:
  on a real line whose wait grows by some 15 ms under any load, single
  probes took 75 to 86 ms where 74 was aimed at, and a window of a fifth
  of what the line needed stayed for 3 s. In a start the legs fill it where they
  had a backlog most of the time since the probe before and keep about the
  most on the way per byte of it that they kept in the start: what they
  keep per byte is learned later (four connections on a real line kept 0.5
  to 0.9 per byte of their buffers where 1.7 was assumed: the window of a
  first download never seemed full and stayed at its start for 5 s), and a
  lane that is stuck keeps the same on the way, whatever the window. What
  they keep per byte is learned per peer in the seconds at their best
  rate, down to 0.3 of what was assumed.
  Where the probes of the idle line varied, and a start would end on about
  its first window with probes clearly over the aim, the legs get half as
  much more window for about a second: where they deliver a tenth more
  with it, the line may take that long under load: the start goes on, and
  the first dip, below, confirms it or not. Three tenths more are no chance
  any more, and the aim is that time and the queue at once. A start that ends
  before that is told goes back to the smaller window. Where the window
  stays below 256 KiB with probes as far over the aim, the try comes once
  more, 6 seconds after the last one, then 12, 24 and 48. (A busy mobile cell
  takes 45 ms longer
  under any load: the first transfer after a start of the daemon stayed at
  a third of the line for 10 to 30 s, until a dip, below, told that.)
* Where the line gets faster in a transfer the queue of the legs is gone and
  their rate rises by a third or more: the window begins a new start from
  what it is, and their congestion control begins anew. (While it grew by 15
  % a probe, the lanes that were the faster ones took all of it, the others
  stayed at 2 to 5 Mbit/s, and the connection waited for them in order: on
  an emulated line that went from 50 to 300 Mbit/s one connection took 2 to
  7 s, sometimes more than 30, for 90 % of it, and takes 1 s now.)
* Once a second the window goes by (aimed at / seen), damped once the
  queue is half of the one aimed at, between 32 KiB a leg and the send
  buffer set (4 MiB); the receive buffer is not
  touched. It never goes down while the legs deliver less than they did
  lately: a smaller window takes no queue away then, and costs rate. (Only
  a dip, below, tells that the line got slower and the queue is theirs.)
* Where the legs stay 10 % below their best for five seconds, keep clearly
  less of their window on the way than usual, or no probe told the wait of
  the path yet, they get three times
  the window for one second (a **push**). It frees a lane whose BBR takes
  its bandwidth for next to nothing: with a bounded window such a lane
  gets one chunk of 64 KB a round trip, which is the bandwidth it then
  measures, and the whole connection waits for it in order. Where the rate
  rises with the push and falls again after it, the window was the limit
  or the lane is stuck again: the aim rises for one to ten minutes, to
  25 ms over the unloaded round trip at most. Where only the round trip
  rises the path got slower or the window was more than the legs use, and
  it may go down again, by what the legs kept per byte; less than that
  counts as a stuck lane only below four fifths of it (four connections on
  a real line kept 0.6, each push took them for stuck and a third of their
  window). Pushes that find nothing come ever less often, every 48 s at
  last. The relay keeps separate best rates for one and for several busy
  legs. When it switches between the two during a push or before it can
  judge the result, it discards the comparison.
* Where the probes stay above the aim by half its queue though the window
  went down by a fifth (or may not go down, or the transfer just began),
  the legs get half the window for one second (a **dip**), and no more
  than the path holds without a queue at their rate: their queue drains,
  and the probes of its second half tell what the line takes under load
  without it. On a busy mobile cell they took 45 ms longer
  beside any transfer than on the idle line (122 against 77 ms in the
  median): the cell's grants and the others' traffic, no queue of the
  legs. The window went down by a third there, the round trip stayed,
  and an upload got 31 Mbit/s where uncapped legs got 40. Where the dip
  takes most of that time too and clearly longer than the aim (by a
  quarter of its queue), another one follows as soon as a second is over
  the aim again. Where that finds it as well, the aim is what the line
  takes under load and the queue, 75 ms over the idle line at most
  (uncapped legs: 180 more); a dip a minute checks it, and it holds 10
  minutes without one, so a cell that calms down gets its short round trip
  back. One dip that takes less than the aim without that takes it away at
  once, and one that takes just longer takes half of it. (One dip alone
  says little: on a line whose rate moves all the time three of 13 took long
  by chance, and each would have lifted the aim by 20 to 30 ms, for the
  transfers after it too. Nor do two that take one or two milliseconds
  longer than the aim: they lifted it from 74 to 100 ms there.) Where the
  dip takes the probes down to the idle line the queue was the legs' own,
  and dips come ever less often (once a minute at last). On a quiet line
  the probes stay at the aim and no dip comes.
* Where the line gets slower in a transfer (a plan's limit, a cell, a
  dearer path) the legs' rate falls and their own queue grows. Once the
  rate fell by more than two fifths with a round trip over the aim, the
  seconds before it no longer count, and a dip comes before any push (of
  up to three seconds, until what the legs wrote before has left). Where
  it finds the queue the legs' own, the window goes at once to what their
  rate of now needs at the aim, and the next seconds tell their best rate
  anew. Where the rate fell by less than half a push checks once that no
  stuck lane was it; below a quarter the window follows as ever. A line
  that gets slower in the second of a dip or a push shows in the first
  second after it, against the ones before: such a dip has told nothing,
  and another one asks. So does one whose probes took longer than before
  it, where the legs had more than half of their best rate until then.
  Where they carry as much in the dip as before it and the probes fall,
  the queue is theirs, whatever is left of it: legs may keep more on the
  way per byte of their window than they did on the faster line. After a
  new start (above) what the line carried counts as the best rate until
  steady seconds tell it.
* Where another upload fills the line beside the legs, its queue stays
  whatever they do, and their part of the line is their part of that queue:
  a cap gives the rate away there and takes nothing off the ping. So where
  a dip leaves the probes more than 75 ms over the idle line (further than
  any aim goes), or (a smaller buffer, on a line whose ping varies little)
  leaves a queue that the legs' own bytes do not explain while they are far
  below their best rate, the legs send without a cap, and their congestion
  control begins anew. Once a while, and at once where the
  round trip falls by itself, a check of one second leaves them half of what
  they had on the way: alone on the line they deliver as much with it and the
  round trip falls, and the cap holds again; beside the other their rate
  falls and its queue stays. A busy cell is not taken for another upload: it
  takes less than that longer under load, and its ping varies more.
* A leg that moved nothing for three seconds though it had bytes to send
  (its device at the other end takes nothing) has no share of the window;
  it gets one again in the second in which it moves.
* A transfer starts with the window of the one before (kept 10 minutes),
  the first with three quarters of the window of the transfers before
  where that is known (kept a week, also over a restart in
  `/var/lib/wanderlan/relay-caps.json`, with what the legs keep per byte;
  it grows no further in the start), else with 256 KiB, and grows with the
  probes until the median of the last five takes as long as aimed at (the
  first download of four connections after a restart began at 154 KB
  where the line needed 1.3 MB); the probes of its first one and
  a half seconds do not count for that, and it grows four times at most in
  that time (four legs at once had 1.2 MB on the way in their first
  second, before their caps held: the start ended there, and a download
  over 95 Mbit/s took ten seconds to get its rate).
* The lowest round trip of each lane's subflows over 150 to 300 s (the
  floor) is checked once in that window by a drain of one second; it
  stands for the round trip without load until five probes told that (and
  pushes find out whether the aim is too short then).

The cap before this one (up to 1.3.27) was rate × (floor + 10 ms), with the
rate the legs delivered under it. On a line whose round trip varies that
window is less than the path itself holds, and one second that found no
more lowered the rate it was made from, the cap with it, and the rate
again: on a real line an upload went from 53 to 17 Mbit/s within 30 s.

What that costs and gives on emulated lines (`scripts/relay-cap.sh`, two
daemons in Docker, four lanes, one line each way with one deep FIFO;
iperf3 with CUBIC, the mean of two or three runs of 30 to 45 s after each
other): the rate of the receiver in Mbit/s, its share of the uncapped one,
and how much longer a ping beside it took in the median than on the idle
line.

| Line (Mbit/s; round trip) | Way | Connections | No cap | Cap up to 1.3.27 | Cap now |
|---|---|---:|---:|---:|---:|
| 52 up, 111 down; 36 ms, up to 40 ms more on the way up | up | 1 | 45, +55 ms | 35 (77 %), +14 ms | 41 (91 %), +32 ms |
| | up | 4 | 45, +116 ms | 44 (98 %), +15 ms | 46 (103 %), +28 ms |
| | down | 1 | 96, +64 ms | 93 (97 %), +58 ms | 92 (96 %), +24 ms |
| | down | 4 | 97, +72 ms | 87 (90 %), +23 ms | 96 (99 %), +22 ms |
| the same, the wait on the way down | up | 1 | 45, +69 ms | 40 (88 %), +22 ms | 43 (94 %), +29 ms |
| | up | 4 | 45, +107 ms | 44 (98 %), +25 ms | 46 (101 %), +27 ms |
| | down | 1 | 96, +54 ms | 94 (98 %), +31 ms | 93 (97 %), +29 ms |
| | down | 4 | 97, +61 ms | 88 (92 %), +14 ms | 97 (100 %), +29 ms |
| the same, both ways, the packets in bunches | up | 1 | 45, +72 ms | 28 (62 %), +16 ms | 42 (93 %), +24 ms |
| | up | 4 | 45, +120 ms | 41 (92 %), +36 ms | 43 (95 %), +20 ms |
| | down | 1 | 96, +65 ms | 93 (97 %), +34 ms | 91 (95 %), +23 ms |
| | down | 4 | 96, +86 ms | 95 (98 %), +28 ms | 92 (95 %), +22 ms |
| 100; 28 ms, lanes of 60 to 120 | up | 1 | 88, +41 ms | 78 (89 %), +15 ms | 84 (96 %), +26 ms |
| | up | 4 | 88, +58 ms | 89 (101 %), +18 ms | 89 (101 %), +11 ms |
| | down | 1 | 88, +41 ms | 77 (88 %), +9 ms | 84 (96 %), +28 ms |
| | down | 4 | 88, +58 ms | 89 (101 %), +21 ms | 89 (101 %), +11 ms |
| 100; 16 ms, up to 40 ms more on the way up | up | 1 | 87, +37 ms | 79 (92 %), +8 ms | 85 (98 %), +22 ms |
| | up | 4 | 88, +48 ms | 88 (101 %), +29 ms | 88 (100 %), +26 ms |
| | down | 1 | 87, +50 ms | 77 (88 %), +10 ms | 87 (99 %), +23 ms |
| | down | 4 | 88, +63 ms | 88 (101 %), +24 ms | 88 (100 %), +22 ms |
| 400; 30 ms | up | 1 | 350, +38 ms | 343 (98 %), +16 ms | 345 (98 %), +26 ms |
| | up | 4 | 352, +39 ms | 299 (85 %), +7 ms | 347 (99 %), +20 ms |
| | down | 1 | 346, +38 ms | 321 (93 %), +38 ms | 342 (99 %), +28 ms |
| | down | 4 | 355, +41 ms | 337 (95 %), +28 ms | 345 (97 %), +23 ms |
| 100; 28 ms, beside 4 connections whose devices take nothing | up | 1 | 88, +37 ms | 75 (86 %), +43 ms | 85 (97 %), +29 ms |
| | up | 4 | 88, +59 ms | 88 (100 %), +67 ms | 89 (101 %), +12 ms |
| | down | 1 | 88, +37 ms | 79 (89 %), +37 ms | 84 (95 %), +24 ms |
| | down | 4 | 88, +55 ms | 88 (100 %), +54 ms | 89 (101 %), +12 ms |

Several connections get the rate of the line. One alone gets 91 to 99 % of
it: its writer sleeps until a third of its buffer is free, and where the
wait varies the queue runs dry now and then. With `relay_queue = "40ms"` it
got 94 to 99 % on the first four lines, and a ping beside it took 40 to
45 ms longer. With four connections each way at the same time on the first
line the legs got 37 up and 85 down with the ping at 82 ms (uncapped 42 and
44 at 150 to 190 ms). With one each way they got 40 up and 49 down at 84 to
90 ms, uncapped 42 and 71 at 92 to 104 ms: each end sees the other's queue
in its round trip too.

The cap belongs to the box that sends: a box with this cap and one with an
older one work together, each way as its sender's version does it.

**Memory.** The kernel counts the buffers of all TCP and MPTCP sockets of
the box together, over every network namespace, against the three marks of
`net.ipv4.tcp_mem`: by default about 4.7, 6.2 and 9.4 % of the RAM (40, 54
and 81 MiB of 1 GB; the same in bytes with pages of 16 KiB). Beyond the
second mark it clamps the windows of all of them to a few segments until
they hold less than the first; beyond the third it refuses every socket to
send, while MPTCP goes on receiving. A connection's buffers are only
limits, but a receive buffer cut below what it holds and what is on the way
makes its subflows drop segments, and the connection stands for seconds. Up
to 1.4.0 a leg received with 32 MiB as set (64 in the kernel), more than
the first mark of a box with 1 GB: one connection at 3 Gbit/s whose device
lagged held 45 MiB within a second there, the relay cut the leg, and the
connection stood for 1 s or more in 2 of 6 runs (and for 0.75 s in the
others). Eight at once took the box beyond the second mark, where each
waited for a segment the kernel no longer took: all stood until the end of
the run. A box with 2 GB stood in the same way, for up to 1.25 s in 2 of 3
runs with one connection. So since 1.5.0 the relay sizes its buffers by
what they need and by the marks, not by fixed numbers:

* A leg receives with 8 times what it delivered into the LAN in a round
  trip, as its worker measures it every 100 ms. The round trip here is twice
  the mean of the daemon's probes over the last seconds and 2 ms, at least
  the same of the floor of the lanes (20 ms until one is known) and at most
  three times that; while the legs carry much both boxes probe once a
  second for it. The leg receives at least with an equal
  share of the budget (below) among the splits that count, half of the
  budget at most; its full buffer is the limit (32 MiB as set,
  `WANDERLAN_LANE_RELAY_RCVBUF`). Up to Linux 6.18 a window can grow no
  further than the kernel measured last, with the first data and after a
  run of small segments: so a leg keeps its full buffer until 32 KiB came,
  and is limited only then.
* The other box sends with a quarter of the window its leg is offered (up
  to Linux 7.4 MPTCP may send beyond the window, see the send buffer
  below), and the cap where it is less. But a window stays offered,
  whatever buffer the leg has since: a warm leg offers its full one before
  any split has it, an idle one what it had when it was busy. A sender that
  went by it sent 1.3 MB to a leg that had 64 KiB; the lanes dropped it
  there and waited longer and longer to send it again, up to 39 s. So the
  window counts only once it ends later than it did at the start of the
  split. Until then the sender takes a quarter of what the split's header
  or its OK said the leg receives with (half of that with each second), or
  what the other box got of it in a round trip lately (the same as above);
  four times of that the other box gives a leg whatever is left of its
  budget. With twice the floor alone this was too little: on a line with a
  floor of 33 ms and 70 to 170 ms under load two or three of four downloads
  fell from 20 to 3 to 6 Mbit/s, as a smaller buffer made the leg slower and
  the lower rate its buffer smaller, until 30 MB had gone by and the window
  counted. Once nothing moved for a second and the other box has all of
  it, that box did limit its leg, and only what was sent until then can have
  moved the end: whatever moves it further is the window of now. (Without
  this the first connection after a start, told 4 MiB, sent with 24 KiB
  after a rest of 12 s, until 16 MiB had gone by in all.)
  A leg that sent little for a
  second starts over so, with a sixteenth of what it started with, 16 to 64
  KiB. The connection in the LAN at the sender receives with twice the
  leg's send buffer, 128 KiB to 4 MiB (the kernel lets it grow to 6 MiB:
  eight connections whose legs were slower than their devices held 47 MiB
  on a box of 1 GB).
* A leg that is full while nothing of it is in order gets room for as much
  again within 100 ms, whatever is left of the budget. MPTCP takes nothing
  from the lanes while a connection holds more than its buffer, not even
  the one segment all the rest waits for, and a segment takes up to 4.6
  times its bytes in memory: with 64 KiB as set and 128 KiB on the way 72
  of 100 connections stood so, up to 12 s.
* The splits share a budget: half of the first mark as set (the kernel
  doubles it). A split costs its leg's receive buffer and four times its
  send buffer. A new split starts with a share of what is left below three
  quarters of the budget, divided by the splits that count and two (alone
  2 MiB with 512 MB of RAM, 4 MiB with 1 GB, 16 MiB with 2 GB, 32 MiB with
  4 GB), and 64 KiB at least. Where all splits together need more than the budget, each gets
  that part of its need, 64 KiB to receive and 16 KiB to send at least, and
  the others give up what they hold beyond it. A buffer grows at once, by
  what is left, and shrinks by half at most once a second, and only while it
  holds less than a quarter of itself: what the other box may still have on
  the way fits, nothing is dropped. (Where more than three quarters of the
  budget are given out, one whose device is slower than the path shrinks so
  too, full as it is.) So however many connections begin at once and however
  slow their devices are, they hold less than the second mark together.
* Only splits that need more than those 64 KiB count (25 Mbit/s in a LAN, 1
  Mbit/s on a line of 30 ms, 0.6 where it has 110 ms under load; for this
  the round trip is not doubled), or whose device does not take what came, and
  each for 2 s after. The others hold no more than what they have on the
  way, so they count nothing, however many are open. One that moves more
  again gets a share like a new split.
* The connection in the LAN holds a quarter of what the leg receives with
  for a device that has no room for it yet, at least 16 KiB
  (`TCP_NOTSENT_LOWAT`): the kernel lets it hold up to 4 MiB, which no
  budget counted.
* A new connection goes the plain way, through the tunnel as without the
  relay, only where one more split would not find 128 KiB in the budget
  beside those that count (about 78 at the same time on a box with 512 MB of
  RAM, 160 with 1 GB, 350 with 2 GB, 700 with 4 GB), or where the box's TCP
  holds more than the second mark already (or than the first, where the
  budget is all given out), until it holds an eighth less than the first.
  The connections the relay carries go on. `wanderlan status` says so (`new
  connections go the plain way: the TCP memory of this box is short`, and
  how often that happened since the start), and so does the log (`Lane
  relay: the TCP memory of this box is short for more splits (…)`, once a
  minute at most, and `ride the relay again` when it ends).
* A leg is cut down only where its device takes nothing (a paused
  download, a computer that is gone without a word): the connection in the
  LAN took nothing for a second while the leg had bytes for it. Then it
  gets half of what is left below half of the first mark as its receive
  buffer, in powers of two, at least 128 KiB, at once. On a box with plenty
  of memory that is its full need. Once its device takes again, it grows
  again. It is never cut beneath what it holds: MPTCP takes nothing from
  the lanes while a connection holds more than its buffer, not even the one
  segment all the rest waits for, so such a leg stood still for seconds.
  (Toward a peer of 1.4.0 or older, whose buffers no budget bounds, a leg
  with 1 MiB or more in order for a device that lags is cut so at once
  while the memory is short.)
* Beyond the second mark all the same, until less than the first is held,
  each splice worker resets one split a second that moved nothing for 10
  s, the one whose leg holds the most first, and the log says so.
* A peer of 1.4.0 or older says nothing of its buffers and sends with its
  own: toward it a leg keeps the buffers of 1.4.0, and its share of the
  budget counts them.

A leg is read only while its pipe is empty: on Linux 6.12 every look into a
leg whose buffer is full takes one more packet in and wakes the worker
again, which kept the workers busy and filled the leg past its buffer. Each
box looks after its own memory, whatever version the other one runs: what a
download leaves waits on the box at the device, what an upload leaves on the
box at the server.

**When a peer is ready.** A tunnel relays only where both ends send the
relay bit for it (see [WireGuard lanes](#wireguard-lanes)), also where
`lanes` is set; where one end stops sending it (its tunnel gets a shaper),
both ends reset the tunnel's splits, and its new connections pass
unsplit. A box splits toward a peer only while the peer
answered a hello with OK, the relay's blocks are
in the programs of the tunnel both ways, a warm leg is there, fewer
connections are split with the peer than `relay_share` allows here and
there, and the
peer did not refuse three splits in a row lately. Each box splits its
own devices' connections and serves the other's.

**Where it runs.** x86_64 or aarch64 with `net.mptcp.enabled = 1`, the kernel's MPTCP path manager (not the userspace one of
`mptcpd`), no MPTCP endpoints of the box's own that do more than open
subflows (NetworkManager's `subflow` ones are fine: the guard refuses
them on a leg; `signal` or `fullmesh` ones keep the relay off), a
congestion control for the legs, the relay's network namespace (it
needs `CAP_SYS_ADMIN` at the daemon's start, see
[Operation](#operation): not in a container without it), and its
programs, interception and splits. `wanderlan kernel` checks what a
kernel has for it (the line `Lane relay`). Only one network of a box
relays: the first by name of those with encrypted tunnels. Without
`CONFIG_INET_DIAG_DESTROY` (not set in the kernels of Raspberry Pi OS)
or without `inet_diag` and `tcp_diag` it runs, but the closed sockets of
the run before at the lane ports (in TIME_WAIT, after a crash in FIN_WAIT2)
stay after a restart of the daemon, and a lane takes up to a minute for its
subflows. Where it does not run
(another architecture, a vendor kernel without MPTCP, the switch at `0`), the log says why once, at info, and every encrypted tunnel says it
in its status (`lane relay: off (this box: …)`); its tunnels set at
neither end have one lane.

**What it changes on the box**, while a network has tunnels with lanes:
the MPTCP path manager's signal endpoints, one for each subflow but the
first that a leg of this box can have: seven, or fifteen from Linux 7.2 on
(only while the box is the lane server of a peer), which it announces on
every MPTCP connection of the box, those of other programs too; its limits
per connection, raised to 6 subflows and 3 accepted announcements with legs of
four subflows, 8 and 7 with eight, 30 and 15 with sixteen (never lowered);
`net.mptcp.add_addr_timeout` at 1 s;
`net.mptcp.blackhole_timeout` at 0 (the detection of MPTCP blackholes
off, for the box's other programs too: one that dials MPTCP over a path
that really drops it waits about 3 s for each connection, which then
goes on as plain TCP); the rules and
routes above; the relay's chains in `ip wanderlan`; its veths and
namespace, and its maps pinned below `/sys/fs/bpf/wanderlan/relay`;
and `relay.json` (what it added to the path manager, for the cleanup) in
`/var/lib/wanderlan`. Once no network has tunnels with lanes and no leg
is left (a reset, the last tunnel gone), all of it goes, the limits and
the two settings back; the stop removes it all, and `wanderland
--cleanup` what a killed run left. Both remove the veths in one step, as
an interface group: its number is drawn for this one step, none that an
interface has, and only once nothing but the relay's veths is in it does
the group go (else they go one by one). The relay's pipes count for root's
pipe pages, its descriptors (up to 6 per split, 2 while it idles) for
the daemon's limit, which it raises up to the unit's 524288; within 256
of that limit, or for 10 s after an accept that ran out of descriptors,
the box is ready for no peer and new connections pass unsplit (the log
says so once a minute at most); the connections already in the
listener's queue are tried again every 100 ms and taken once descriptors
are free. A device that floods SYNs through a ready tunnel fills the
relay listener's queue of its VLAN (no SYN cookies there) for up to half
a minute.

**An outage of the path.** Where the internet connection of one of the
boxes is gone for some seconds, all four subflows of a leg lose the path
at once. Each sends its first segment again after its retransmission
timeout (200 to 300 ms), then after twice that, four times, and so on, so
after an outage of 3 s the next try may be 4 s away though the path is
back; and MPTCP moves nothing to another subflow while each has data of
its own on the way. So the daemon tells the subflows. While legs are busy
it probes the peer five times a second; once a probe is answered after
three or more in a row were not, every subflow to that peer that waits
with a doubled timer tries again at once. It takes the kernel's own way
for that (RFC 6069): an ICMP "host unreachable" for the first segment not
acknowledged says that it was lost to a path that was gone, not to
congestion, and takes one doubling back. The daemon sends these messages
to its own address; a small BPF program that hangs on no device reads the
sequence number each needs. What goes out is one segment per subflow, none
sooner than its plain timer allows, so a congested path gets no more load.

In the lab (kernels 6.12 and 6.18, 30 ms each way, 100 and 50 Mbit/s) a
transfer stood for 0.3 s after an outage of 3 s instead of about 2 s, and
for 0.4 s after one of 10 s instead of 5 to 8 s (the medians; at most 0.9 s
instead of 10). After one of 1 s there is little to gain. With 1 % loss or
less it never stepped in; at 30 % and more it did now and then. A server
probes a client that stopped answering where it was for a minute still, for
this alone. Each box does this for what it sends, so for both ways it takes
the version on both.

Where only one lane is gone (a router or a provider that drops one of the
ports), the probes go on over another lane and the connections over the
rest. The subflows on it would wait up to two minutes after the lane is
back, and it would carry nothing until then. So once a second one of them
tries again, one segment, and as soon as the peer acknowledges data on the
lane all of them do.

The log says it (`Lane relay: the path to 240.0.0.2 is back after 3.2 s: 4
waiting subflows went on at once`, once a minute per peer at most; `Lane
relay: lane 4 to 240.0.0.2 carries again after 40 s: …`), and the
line `lane relay:` of the status counts it (`…; went on at once after 2
outages of the path (the last 3.2 s)`). Where a firewall of the box drops
the messages (they come in on `lo`), the subflows wait for their timers, as
before 1.4.0, and the log says so once. `WANDERLAN_LANE_RELAY_RESUME=0`
turns it off.

**A restart resets the splits.** The splits end with the daemon: a
restart or an update resets every split connection on both boxes (an
SSH session through the tunnel, a download). Every push to `main` is
published to the APT repository, so unattended upgrades reset them too.

**Status.** `wanderlan status` has a line `lane relay:` at every
encrypted tunnel (`on, ready; 1 split now, 7 since the start (1 failed,
3 of IPv6); 64.0 MB to the peer, 1.2 MB from it; 4 warm legs; latency
first (10 ms of queue, set here); legs capped at 302.2 KB
(100.0 Mbit/s, round trip floor 30.3 ms, aimed at 45.0 ms); IPv4 and
IPv6`, or at the end `IPv4 only (…)` with why: `the peer does not take
IPv6: 1.3.28 or older, or off there`, or this box's reason), and after an
outage of the path `went on at once after 1 outage of the path (the last
3.2 s)`; where nothing sets the queue
`…; latency first (10 ms of queue, the default)`, where `WANDERLAN_LANE_RELAY_QUEUE_MS` sets it
`(…, set by WANDERLAN_LANE_RELAY_QUEUE_MS)`, where the tunnel's
`relay_queue` is `off` `…; throughput first (legs not capped, set
here)`; or `off (…)` with why)
and a line per lane with the subflows of the legs (`relay lane 2: 2
subflows, 19.0 MB out, 400.0 KB in`); the peer details of the terminal UI
have the row `Lane relay` and the subflows of each lane in the column
`RELAY` of the table of the lanes; `--json`: `relay` (see [API](api.md)). The
line `lanes:` says whether both ends run the relay (`lane relay at both
ends`), which end's number holds, and why a tunnel has fewer than four lanes;
the line `lanes = auto:` what [`auto`](#lanes-auto) does. See
[Troubleshooting](troubleshooting.md#the-lane-relay) for how to check
it.

### Slow starts

Where a lane loses a fifth of its packets for some round trips, as at a start on
a disturbed line, BBR takes the line for one that limits it, and sends on that
lane at the rate that came through then for 48 round trips, whatever the line
carries since. The connection waits for what that lane was given, for seconds.
With [`relay_fresh_start = "auto"`](configuration.md) the relay then lets the
congestion control of the leg begin anew, as that of a new connection, on all
its subflows (the kernel does it only for all of them).

Only in the first 10 seconds of a connection, up to three times: the relay looks
at the subflows of a leg that sends five times a second then. One that sent a
byte again for every eight that came through at least, but none for the last 16
kB, and whose rate, 1 Mbit/s at most, stays the same to the byte for nine round
trips (0.5 s at least) while its data is acknowledged and more waits for it, is
held so. (On a line that is too full or policed the lanes lose on, and are left
to BBR.) In the first 10 seconds of the leg itself, which may be older than the
connection, 1.2 s are enough, unless nine of its shortest round trips take
longer: until then BBR goes by the one it began with, and changes the rate of a
healthy lane more often than that. Later the relay leaves it to the kernel:
where others keep a queue on the line, a lane that begins anew has too small a
window for 10 seconds, as BBR takes the shortest round trip of the last minutes
for that of now.

Where more than 32 connections send in their first 10 seconds at once, the relay
looks at each more rarely, by as much: 300 it looks at every 1.9 s. So the looks
never take more than those at 32 do, and a held lane is found a few seconds
later there.

The setting is about what this box sends, and about these lanes alone. The relay
also lets a leg begin anew that waited for its connection for 9 seconds or more,
before it sends the first byte, and those of a peer whose send cap goes away.

### The legs' packets without the MPTCP option

Every full segment of a leg has an MPTCP option of 28 bytes: which bytes
of the connection it carries, and up to where the sender got the other
direction. Between two boxes from 1.4.0 on it stays at home: a BPF program
on the way out of the WireGuard devices (the network's and each lane's)
takes it out and puts what it says into fields that are the same in every
packet of a leg, and a program on the way in at the other box writes it
back before its kernel sees the packet. The kernels' MPTCP knows nothing
of it. A packet of 1500 bytes on the path then carries 1400 bytes of data
instead of 1372, and a pure ACK takes 92 bytes instead of 124 (inside
WireGuard 32 instead of 64).

These packets have addresses from 248.0.0.0/5, where the inner addresses
end: 20 bits of each address are data. Each box gives each peer a /12 of
it, which WireGuard takes from that peer besides its own address (`wg
show` lists it under the allowed IPs), so that a peer can send as little
in the name of another as before. The pure ACKs have the IP protocol 252.
Both are only seen inside WireGuard.

**Who does it.** A box says in its OK to the hello of a leg that it
restores such packets. Towards a peer that does, a box puts the programs
and the range of the peer in place, and from then on marks each packet of
a leg it sends (in TCP's urgent pointer, which without its flag no TCP
reads). A box sends a leg's packets without the option only once it got a
marked one on that subflow, and stops for good at the first that comes
without the mark: that subflow goes on as it would have without any of
this. So a peer of an older version gets what it always got, and so does
one whose programs are gone. Where the programs of a box were gone and
come back, the daemon first forgets the subflows they knew: only new legs
go without the option again.

**The MTU.** The routes of the legs get 28 bytes more MTU (1468 on a path
of 1500, 1452 over PPPoE) so that the kernel fills the packet: only while
the programs and the ranges are in place here and every established
subflow to the peer goes without the option both ways. The relay looks at
that every second, in the table of the programs, and takes the 28 bytes
back at the first subflow for which it does not hold, also where the
programs count nothing while the sockets send, and for ten minutes
where large packets leave with the option all the same. The warm legs that
stood before the programs were in place are dialed anew.
Where the data of a subflow got no answer for a second, the routes of its
lane give the 28 bytes back, and only those: what is sent again there goes
whole and has to fit, while the other lanes go on as they are. (Where all
that waits fits into one packet whole, a few bytes on a line that is full,
nothing changes.) If nothing
at all was heard of the peer since the last look, it may be gone with its
programs, and all lanes give them back. A lane gets them again with the
first data the peer acknowledges on it; if it was out twice within half a
minute, only half a minute after the second time, because each change
costs every busy subflow of the lane a block that is sent twice. The
status names such a lane (`packets without the MPTCP option (with it on
lane 4: 1 subflow got no answer for a second)`).
Where the path gets smaller, the routes have the MTU without the 28 bytes
for the first five seconds and the warm legs from before are dialed anew:
a subflow learns of it only as it sends, the kernel fragments what it
sends first, and a fragment keeps the option.

**What keeps it right.** The receiving box knows each subflow from its
SYN. It checks every restored packet against the first sequence number of
the subflow, how often its numbers have wrapped and the high half of
MPTCP's own numbers, which it restores in 64 bits. One that does not fit
(of an older connection with the same ports, or later than its numbers
are good for) is dropped and sent again by TCP; it never reaches the
connection with a guessed place. Every segment sent again carries all it
says in itself, and after half a second without an answer it goes whole.
Each packet reaches the kernel with a data ACK and, on such a subflow,
with the mapping of its own bytes, whole packets too: without the first
the kernel may take the connection for plain TCP, and two mappings for
one byte make it reset the subflow. Where a box lost its table, it
answers with an ACK without the mark, and the peer sends whole packets.
nftables drops what comes out of WireGuard in this format where
no program restored it (the chain `wl-relay-pre`).

The kernel refuses one of the programs: the box does without all of them
and tells its peers so. The packets of the tunnels themselves (VXLAN) and
WireGuard's format stay as they are.

**Not done yet**: legs over IPv6 (the legs are IPv4 between the inner
addresses, also for the devices' IPv6), the devices' IPv6 behind
extension headers (they pass unsplit), ICMP of
a split flow, urgent data (a split whose device sends it is reset),
keeping the splits over a restart of the daemon, the congestion control
and the buffers of the legs per tunnel (the variables below are per box;
only the queue has a setting per tunnel, `relay_queue`).

**The environment** of the daemon (`systemctl edit wanderland`,
`Environment=…`) may change it, for a diagnosis:

| Variable | Value |
|---|---|
| `WANDERLAN_LANE_RELAY` | unset or `1`: on where the box can; `0`: off, nothing of it is made |
| `WANDERLAN_LANE_RELAY_IPV6` | unset or `1`: the devices' connections of IPv6 are split too where the relay's namespace has IPv6; `0`: IPv4 only (this box says so to its peers, which then split no IPv6 to it either: as a box of 1.3.28) |
| `WANDERLAN_LANE_RELAY_CC` | the congestion control of the legs (default `bbr` where the kernel has it, else `cubic`) |
| `WANDERLAN_LANE_RELAY_SNDBUF` | `SO_SNDBUF` of the legs in bytes (default 4 MiB; keep it a quarter of the other end's receive buffer or less) |
| `WANDERLAN_LANE_RELAY_RCVBUF` | `SO_RCVBUF` of the legs in bytes at most (default 32 MiB; each leg receives with what it needs, within the box's budget, see *Memory* in [The lane relay](#the-lane-relay)) |
| `WANDERLAN_LANE_RELAY_NODELAY` | which relay sockets send at once instead of with Nagle: `none`, `msk` (the legs), `lan` (default: the device's and the server's connections), `all` |
| `WANDERLAN_LANE_RELAY_PIPE` | bytes of each splice pipe (default 1 MiB) |
| `WANDERLAN_LANE_RELAY_POOL` | warm legs per peer, 1 to 8 (default: per peer as many as its splits began within a second at most over the last 10 minutes, 2 to 8; 4 at the start) |
| `WANDERLAN_LANE_RELAY_SUBFLOWS` | the most subflows of a leg, 1 to 16 (default 8, 16 from Linux 7.2 on; never more than the kernel takes) |
| `WANDERLAN_LANE_RELAY_PORTS` | the destination ports split, a comma list (default all) |
| `WANDERLAN_LANE_RELAY_QUEUE_MS` | the queue the legs to a peer may keep at the narrowest point of the path, in ms (default 10: latency first; `0`: no cap, the legs send from their buffers, throughput first), for the tunnels whose `relay_queue` is `auto`: a tunnel's own wins |
| `WANDERLAN_LANE_RELAY_HEADERS` | unset or `1`: the legs' packets leave their MPTCP option at home towards the peers that restore it; `0`: they keep it, both ways (this box says so to its peers: as a box of 1.3.31) |
| `WANDERLAN_LANE_RELAY_RESUME` | unset or `1`: after an outage of the path the legs go on as soon as the peer answers again, after one of a single lane within some seconds; `0`: when the kernel's retransmission timers run out, up to some seconds later, on a single lane up to two minutes |
| `WANDERLAN_LANE_RELAY_TIMESTAMPS` | `1`: the legs keep their TCP timestamps; unset or `0`: the box takes them out of the SYNs that come to its leg ports (not where `net.ipv4.tcp_syncookies` is 2) |

## Compression between the WireGuard devices

Every frame through an encrypted tunnel goes as a VXLAN packet inside
WireGuard: IPv4 between the inner addresses of the two sites, UDP to the
port of the tunnels inside, VXLAN, the Ethernet header with the VLAN tag,
54 bytes before what the frame carries. 14 of them the other end knows or
can compute itself. From 1.3.28 on a box leaves them out of every such
packet that is not TCP, towards a peer that says it decodes them; the
peer writes them back before VXLAN sees the packet. VXLAN itself does not
change at either end: the tunnel interfaces, the bridges and the trunks
see the same frames and the same VXLAN packets as before, and only the
packet WireGuard encrypts is shorter.

**What is left out**: the destination port (the receiver's own port of the
tunnels inside), the UDP length and checksum (the IP length less 20; none),
the flags and reserved bytes of VXLAN, the TPID of the tag (`0x8100`), and
the EtherType of IPv4, IPv6 or ARP, as a code. The IPv4 header stays as it
was, ECN and TTL included, with the IP protocol 253 (for experiments, RFC
3692) as the mark and its length and checksum adjusted; after it 18 to 22
bytes instead of 54:

| Bytes | What |
|---|---|
| 2 | the UDP source port (the hash of the flow inside, which the lanes and the receiver's queues go by) |
| 3 | the VNI |
| 1 | the kind: the version, whether a VLAN tag follows, the code of the EtherType (IPv4, IPv6, ARP, or another one that follows) |
| 12 | destination and source MAC |
| 2 | the tag's TCI (with a tag) |
| 2 | the EtherType (another one than the three) |

So a frame with a tag (every frame through a tunnel of wanderlan has one)
loses 14 bytes, without a tag 12, 2 less with another EtherType. Every
packet decodes by itself: the VNI and the source port travel along, there
is no table at either end and no state per peer or flow, and a packet lost
or overtaken changes nothing for the others.

**What is compressed**: UDP, ICMP, ICMPv6, ARP, broadcasts and frames of any
other protocol, the parts of a frame the box split itself, over IPv4 and
IPv6 inside, also with IPv6 outside (the packets inside WireGuard are IPv4
either way). **What is not**: TCP (it leaves in GSO packets of up to 64 KB
and comes in merged by GRO, which only work on packets of UDP; the lane
relay's connections are TCP between the boxes, not VXLAN, with savings of
their own, [MTU and timestamps](#the-lane-relay)), the
plain tunnels, and every packet to a peer that does not decode.

**Where**: a block of the BPF program on the way out of the network's
WireGuard device and of each of its lane devices, the last in each (after
the steering to the lanes), compresses; a block on the way in of the
network's device and of each lane device that hands on itself, the first,
decodes. Both run on TCX links, on kernels without TCX on filters of
cls_bpf, and work with `bpf_skb_adjust_room` right after the IP header,
which leaves the payload where it is in memory. A packet of protocol 253 that does not decode cleanly is dropped
and counted, never passed on half rebuilt; the status shows the count.

**Who decodes**: each box decodes, always, from the moment its program is
in place; it says so in its answers to the control probes of a peer (a
bit of the answer, per tunnel). A box compresses towards a peer only once
that peer's answer said it, and stops when an answer no longer says it or
the peer started again (until it says it again; from 1.3.29 on every
answer carries a tag of the daemon's run, from 1.5.3 on the whole nonce of
it, so a box sees a new run in its first answer). A peer of 1.3.27 or older
never says it and gets its packets as before; a box of 1.3.28 decodes what
a peer sends either way. Only a peer that goes back to an older version
can lose a few packets: those its old self gets before the next probe
(5 s at most), which its kernel drops.

### The table

From 1.3.29 on two boxes also agree on short numbers for what repeats in
every frame of a conversation: the VNI, the destination and source MAC
and the VLAN tag. A packet of a conversation that has its entry goes with
2 bytes after the IP header (the IP protocol 254: the kind, the index)
instead of 18 to 22, so a frame with a tag and IPv4, IPv6 or ARP is 32
bytes shorter than plain VXLAN (without a tag 28, 2 less with another
EtherType, which follows). The UDP source port does not travel either: the
receiver writes its own port of the tunnels inside.

**How an entry comes about**: the program on the way out notes every
conversation without an entry (at most 1024 of them, an LRU); the daemon
looks every 100 ms and gives those with 3 packets within a second an
index, 256 per peer, as long as one is free. The packets of a new entry go
as *definitions*: everything the stateless compression carries, the index
and its generation, 1 byte less than without the table. A definition
decodes by itself, and writes the receiver's entry where it differs. The
receiver's daemon looks at its entries every 50 ms after definitions came
and tells the sender exactly what it holds (a message on the control port,
sealed with the keys of the pair for the sender's run, so a copy from
before a start opens nowhere); the sender takes an entry as confirmed only
where that matches what it defined to the last byte, and only then sends
*short* packets for it. An entry unused for 10 minutes is freed (30 s
where all 256 are taken and other conversations wait); its index is given
out again 150 s later, with the other generation.

**Why a short packet never decodes wrong**: the receiver keeps an entry in
three words of 8 bytes, each written and read with one store and one load
and each with a version byte; a definition that changes it writes all
three with the next version. The decoder rebuilds a short packet only from
an entry whose three versions are the same, which is valid and of the
packet's generation, and drops (and counts) every other one, so it never
reads half an entry as a whole one. A short packet only leaves for an
entry the receiver confirmed with that very content, and a definition of
other content for the same index and generation cannot be on the way
then: an index is given out again only 150 s after it was freed (longer
than WireGuard keeps a packet), with the other generation, and a daemon
that started again since the boot gives no index for 150 s (its boot id
in `/var/lib/wanderlan/compress-table`). After a boot the packets of the
run before are gone, and the new run sends short packets only for what the
receiver confirmed to it.

**When the receiver lost its entries** (its daemon started again, or a
short packet overtook its own definition on another lane): it drops the
short packets without their entry, counts them, notes when, and tells the
sender within 50 ms, which defines those entries again; a new run of the
receiver's daemon makes the sender define all of them again, as soon as
it sees the new run (in the first answer to a probe; its table messages
carry the new run too). Where the unit restarts the receiver, its
WireGuard device goes with the old sessions, so nothing reaches the new
run before the sender saw it and set its WireGuard anew: no short packet
is dropped then (in the test network a ping found no way for 1.4 to 6.5 s
at such a restart, as long as the next probe takes, 6.4 to 11.5 s between
two boxes of 1.3.28). Each box defines towards a peer only where the
peer says in its answers that it decodes the table (a bit, per tunnel):
a peer of 1.3.28 or older never says it and gets its packets as before.
Where an answer does not say it for a while, the entries define again;
the peer's table is still the one it confirmed from, so its next message
confirms them again (only a new run of the peer brings a new table).

**Memory**: per box 128 peers with a table (a peer beyond them is
compressed without it), 256 entries per peer. The maps take about 1.4 MB
(the entries on the way in, 32 bytes each, and the states of those on the
way out), and the hash of the entries on the way out up to 2.6 MB more as
they are used; they are made only where a program uses them.

**The status**: `wanderlan status` shows per tunnel `table: <n> entries
to the peer (<m> defining), <k> from it; sent … short, … defining, …
without; received … short, … defining`, and the short packets dropped
without their entry where there are any; `--json`:
`wireguard.compress.table`; the terminal UI: the row `Table` of the peer.

**The environment**: `WANDERLAN_COMPRESS_TABLE=0` turns the table off on
the box: it defines nothing, keeps no entries and no longer says it
decodes the table; the compression without it stays. `WANDERLAN_COMPRESS=0`
turns both off.

**What it saves** on the path: WireGuard pads what it encrypts to a
multiple of 16 bytes, so a packet is 16 bytes shorter where the 14 cross
such a step, and as long as before where they do not; 14 bytes per packet
on average. That counts where packets are small: a ping of 56 bytes takes
188 bytes on the path instead of 204, a datagram of 64 bytes (a call, a
game) 204 instead of 220 (7 % less). A full packet gains nothing: the box
splits frames at the same size as without the compression (so that a peer
that stops decoding still gets packets that fit), and WireGuard pads the
14 bytes back. With the table a packet is always 32 bytes shorter than
plain: a ping of 56 bytes 172, a datagram of 64 bytes 188, one of 200
bytes 316 instead of 348, and a frame that fits 1468 instead of 1500; in
the lab a line of 20 Mbit/s carried 8 % more datagrams of 64 bytes than
with the compression without the table, 16 % more than plain, and a
datagram of 1380 bytes went in one packet instead of two. See
[Performance](performance.md#bytes-per-packet). The blocks cost about
100 ns per packet, both together (encode on one box, decode on the other),
on the x86 of the test lab, the table about 50 ns more; TCP and the
packets of the lane relay pass them in a few ns.

**The status**: `wanderlan status` shows per encrypted tunnel
`compression: both ways (all but TCP)`, `to the peer only`, `from the peer
only (it does not decode: an older version, or off there)` or `off here
(WANDERLAN_COMPRESS=0)`, with the packets that did not decode where there
are any; `--json`: `wireguard.compress` (see [API](api.md)); the terminal
UI: the row `Compression` of the peer.

**The environment**: `WANDERLAN_COMPRESS=0` (`systemctl edit wanderland`,
`Environment=…`) turns it off on the box, for a diagnosis: it compresses
nothing and no longer says it decodes, so its peers send their packets as
before too; it still decodes what comes. Unset or `1`: on.

## Loops

The network itself is loop-free: split horizon between the servers, a tree
below them. With limits per tunnel the rule is the same per VLAN: the
tunnels that carry it fall into blocks (parts in which every two tunnels
lie on a common cycle); a site passes a VLAN on only between tunnels of
different blocks, so a frame crosses each block in one hop and never comes
back. Usually the kernel's `isolated` port flag does this; a site that
passes VLANs on between servers drops those frames in the BPF programs of
its tunnels instead, on their way out (`wanderlan status` at the tunnel,
egress: `wl e… split=2`, from two other tunnels; checked on every
reconcile), and only then drops `isolated`. Should the kernel refuse the
program of such a tunnel, the tunnel gets one with the split horizon alone
(and the drops of a breakout; no MSS clamping, splitting of packets or
DHCP rewrite there), which the log and `wanderlan status` say. The programs know a tunnel by
its interface index, so while a tunnel of such a site is new (or built
anew), the other tunnels of its groups get their VLANs only once the
programs know it, one round of the reconcile later.
The LANs of two sites may still be connected by another path: where their
switches run a spanning tree, they block it (see below).
The loop guard watches the forwarding database of every bridge for MAC
addresses that move between the trunk and a tunnel, between two tunnels or
between two trunk ports. One address that moves 20 times within 10 s while
the others stay put is most likely the same MAC address at two sites (a
cloned VM, say): the guard only warns, in the log and in `wanderlan status`
(once in 10 minutes per address). In a loop every address that sends a
broadcast moves: if 3 addresses move 5 times each within 10 s, or all
addresses together 1000 times, it looks at the port it would shut down
(the tunnel; between trunk ports only the further one, never the main
trunk port). Only where at least 1000 broadcast and multicast frames come
in there within a second (the program of every trunk port and tunnel
counts them as they come in) does it shut the port down: a loop sends the
broadcasts round as fast as its slowest link takes them, and addresses
that move without such a storm (forged ones can) only give a warning. With
too few of them it counts again every few seconds while the addresses
move, as a loop that only begins grows. A `storm` limit also holds a loop
down, so at a tunnel half the limit of the VLAN is enough where that is
less than 1000: round the ring no direction carries more than the lowest
limit of its boxes, so the box with the lowest one always gets that much
back and shuts its port. [`loop_guard`](configuration.md) sets another
number, or `off` for only the warning. A port it shut down comes up again
on its own after a minute, after each further shutdown twice as long, up
to an hour; a day without one starts at a minute again
(`loop_guard_return` sets a fixed time, or `never`). While the loop is
there the guard shuts it down again. It logs it with the command that takes the port up
again at once and shows it in the TUI ("vx-lab, again in 4m (3rd)") until
then, `wanderlan unblock <site|port>` (`u` on the peer in the TUI; a
blocked trunk port: `U`) or a confirmed change.

### The spanning tree of the switches

The bridges of wanderlan run no spanning tree, but they pass its messages on
(BPDUs of STP, RSTP and MSTP, frames to `01:80:c2:00:00:00`), like every other
frame of the VLAN they come in with: untagged ones in the VLAN of the
untagged frames of the trunk, tagged ones in theirs. So the switches of all
sites that share that VLAN make one tree with one root, and where their LANs
are connected by another path too, they block a port of it. A site whose
trunk has no VLAN for untagged frames, or whose tunnel does not carry it,
keeps a tree of its own. (The messages of Cisco's PVST+ go to another address
and pass as ordinary multicast.)

A restart of a box interrupts these messages for some seconds. The switches
that hear the root through its tunnel then take themselves for the root (after
three missed hellos of 2 s) and say so. The switch at the other site knows
better, but one with RSTP answers such a message with care: it takes its port
out of forwarding until the other one has agreed. Behind that port is the
box, and often its uplink: then the answer cannot arrive, and the port stays
shut for 3 to 4 s. So the box compares what the switches say, per bridge and
VLAN, as they do (the root with the lowest identifier is the best one):

* The best claim is the lowest root a designated port named within the last
  6 s, whichever trunk port or tunnel it came in on.
* While the best claim is from a switch of its own site (a trunk port), a
  claim of a worse root from another port waits: the box drops it until
  that switch has heard the better one and names the same root, usually after
  one hello, and for 10 s at most. Then it passes, whatever the reason. The
  other boxes on the way pass it at once, so these 10 s do not add up.
* Everything else passes at once: the better claim, every claim of the same
  root, the answers of root and alternate ports, topology changes, and a new
  root at the site whose old root failed.

The switches of two sites with another path between them agree on one root
over that path, so their claims pass and one of them blocks a port as before.
That holds also where the box knows of a better root that is gone by then: a
claim passes at once when a second port names the same root.

The first hello of the box's own switch can come later than the wrong claim
through the tunnel. So the daemon keeps the root its own switches name, per
bridge and VLAN, in `spanning-tree.json` in its state directory (it looks
every 10 s), and a start begins with it: for 2.5 s from the first worse claim
on, unless its own switch speaks before. The box never sends a message of its
own. The log says once that a claim waited, with its port, VLAN and root.

It is the version of the box at the site of the root that counts, whichever
box restarts. Ordinary frames cost nothing more: the program of every trunk
port and tunnel looks at the protocol of each frame anyway, and only what is
neither IPv4, IPv6 nor ARP goes on to the comparison.
[`spanning_tree = "pass"`](configuration.md) lets every message through at
once, as versions before 1.5.5 do.

Known limitation, with switches at three sites or more: while the root is
away, the switches of the other sites agree on one of their own. Once it is
back, one of them can name itself for a moment longer than another one, which
has heard the root already. The box of that one passes the message, since the
root is not at its site. Some switches remember it and take the port out of
forwarding for some seconds at the next interruption.

## Operation

`wanderland` runs as the systemd service `wanderland`, as root with
`CAP_NET_ADMIN`, `CAP_NET_RAW` (for the keepalive frames of the client
tunnels) and `CAP_BPF` (for the BPF programs on the interfaces: MSS
clamping, VLAN mappings, split horizon, splitting packets, broadcast DHCP
replies, clients behind NAT) as its only capabilities (no `CAP_PERFMON`,
see [Project decisions](design-decisions.md#cap-perfmon); `wanderlan
status` says which way the programs took) and a hardened unit. The unit
also grants `CAP_SYS_ADMIN`, for the first moment of the daemon only:
the [lane relay](#the-lane-relay) makes its network namespace with it
(and, as `/proc/sys` is read-only under the unit, a mount namespace with
a `proc` of its own for that namespace's settings), then every thread
of the daemon drops it for good, before any other thread is made; a
daemon that cannot drop it does not run (see [Project
decisions](design-decisions.md#cap-sys-admin)). A program is released as soon as no
interface uses it, the map of the clients with the daemon. The TCX links
and their programs are pinned in `/sys/fs/bpf/wanderlan`, which the unit
makes before the start and lets the daemon write (besides `/sys/devices`
and `/sys/kernel/rcu_expedited` nothing else of `/sys`); a stop removes them
and the cleanup the directory, so a stop leaves nothing behind. A stop takes
a second or two: for each interface and each program that goes, the kernel
waits until no CPU uses it any more. While the daemon stops, while the
cleanup removes what a run left, and at a start until the lane relay has its
veths (10 s at most), `/sys/kernel/rcu_expedited` is 1, so that the kernel
asks the CPUs instead of waiting for their ticks (see [Project
decisions](design-decisions.md#rcu-expedited));
[`fast_stop = "off"`](configuration.md) leaves it alone. systemd restarts
it after a crash: the cleanup removes what the crashed daemon left, the new
one builds the network again within seconds. An update restarts it the
same way. (Such a stop or cleanup leaves one table behind for a minute at
most, `inet wanderlan-pause`, where the box has [local
breakouts](local-breakout.md#restarts-and-updates): it drops the packets of
their connections, and the transaction that brings the breakout's table back
removes it. Its rules match only as long as the elements of its set last,
which the kernel ends itself, and the unit `wanderland-pause` then removes
the table and the connections.) Only one daemon
runs at a time: `wanderland` started from a shell only explains that it is
the daemon. Logs go to the journal (`journalctl -u wanderland`) and to the
event log (`wanderlan log`: the last 1000 events of a network, `--net` for
another one, kept while the daemon runs); both name only the start of an
invitation code. What the daemon changes of the box is marked in the
journal: `journalctl -u wanderland F_CHANGE=true` lists that alone.
