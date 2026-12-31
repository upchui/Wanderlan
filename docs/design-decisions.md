[← README](../README.md) · [Documentation](README.md)

# Project decisions

* **Several networks in one daemon.** One process owns the kernel state of
  the box: every network derives what it wants, and one reconcile applies
  all of it together, so two networks never undo each other's bridges and
  rules. The earlier network wins a conflict (the default network first).
* <a id="wireguard"></a>**Encryption inside wanderlan: WireGuard in the
  kernel, per tunnel.** wanderlan left transport and encryption to an
  existing VPN; to run over the internet without one, it encrypts by
  itself now. The data of a tunnel goes through WireGuard in the kernel:
  its handshake (Noise IK) gives forward secrecy and new session keys every
  2 minutes, it follows a peer to a new address (a client behind NAT is
  answered where its authenticated packets come from), and it spreads its
  crypto over the cores without a byte in user space. IPsec (ESP in the
  kernel) would have needed a key exchange of its own (IKE, or one of
  wanderlan's) and was 2–4 times slower on a Raspberry Pi 4, which has no
  AES instructions (ChaCha20 is fast without them); MACsec is missing in the
  kernels of Raspberry Pi OS; crypto in BPF needs BTF
  (the programs of wanderlan run without), and a
  kernel module of wanderlan's own would have to be built for every kernel
  and would never be as well reviewed. The VXLAN tunnel stays, inside
  WireGuard: the bridge, the split horizon, the BPF programs and the shaper
  work as before. Per tunnel, not per network: WireGuard costs CPU (a Pi 4
  carries 0.7–0.9 Gbit/s through it), and a tunnel within a LAN or an
  existing VPN keeps the full speed of VXLAN with the offloads of the
  cards. New tunnels are encrypted; the tunnels of before stay plain until
  they are switched, so an update changes nothing in the data path by
  itself.
* **The WireGuard key derived from the identity.** A WireGuard device gets
  a private key of its own, derived from the identity of the box
  (HKDF-SHA256), not the key of the identity: the key that signs the
  changes of a site never goes into the kernel, where root reads it with
  `wg show` and where WireGuard needs nothing but its own. The peers learn
  the public key from the encrypted probes, which only the holder of the
  identity sends; a preshared key per pair, derived from both identities,
  adds a secret no third site knows.
* **The VXLAN inside WireGuard on a port of its own, guarded.** A VXLAN
  socket tells its tunnels apart by the VNI alone, and the VNI of a tunnel
  is no secret: on the port of the plain tunnels, a forged plain packet
  with the VNI of an encrypted tunnel would go into it past WireGuard. So
  the tunnels inside WireGuard listen on the tunnel port + 2, and one
  nftables rule drops what comes to that port other than out of a
  WireGuard device of wanderlan. They run over IPv4 between inner
  addresses (a /32 per site out of 240.0.0.0/5, 27 bits of a hash of its
  identity): no plan of addresses, one route and one allowed IP per peer.
  IPv4 because no kernel lacks it: IPv6 inside failed where it is off
  (`ipv6.disable=1`, or the sysctls with a read-only /proc/sys in a
  container), which many boxes do. The range is reserved (class E): no
  LAN, provider or CGNAT uses it, so its routes clash with none, yet Linux
  takes it as unicast, and it never leaves the box but encrypted. Two
  sites of a network meet in it by chance (about 1 in 27 000 among 100
  peers): the tunnel to the second stays down and says to join one of
  them anew (a new identity, another address).
* <a id="encrypted-control"></a>**The control traffic always encrypted,
  and strict.** The probes carried the revision, the ports and the version
  in the clear, the sync the whole network (addresses, VLANs, the rules of
  every site). The probes are encrypted now with a key of the pair
  (XChaCha20-Poly1305 with a random nonce per probe, so that nothing has
  to be counted across restarts; only the kind and the identity of the
  sender stay readable, to find the key), and the TCP exchanges run in a
  Noise channel (`Noise_XX_25519_ChaChaPoly_SHA256`, with the identities as
  the static keys: each end learns the key of the other in the handshake
  and checks it against the identity it names). No fallback to the clear
  for older versions: anyone in between could force it. So a site of 1.2
  talks to no older one, and every site of a network is updated together;
  the message names the version of the older site. The data of a speed
  test (zeros, no information) goes on a connection of its own
  beside the channel, opened with a token from it: in user space the
  encryption would be what the test measures on a small box.
* <a id="spake2-join"></a>**Joining with SPAKE2.** The invitation code went
  in the clear, with the request and the network, and the joining box did
  not check who answered. Now the code first builds a key with SPAKE2, a
  password-authenticated key exchange: who reads along cannot try codes
  against what they saw, who sits in between gets one guess per attempt.
  Only inside a Noise channel keyed with it (`XXpsk0`) go the request and
  the network, and the joining box checks that the inviting site is in that
  network with its key and its signatures. The first two characters of the
  code go in the clear and choose the invitation (a site may have several
  open ones); the exchange runs over the whole code, and the 40 bits beyond
  those two are plenty with one guess per attempt and 5 attempts per
  minute and address (an IPv6 /64; 20 per IPv6 /48) that do not prove the
  code, each counted from its start. A longer code would not make a
  recorded join safer: the key hangs on a secret of each box that never
  leaves it, so with the recording even the right code looks like any
  other, and nothing can be tried out later. What a code needs is a short
  life, not more characters. It works once, for a day unless the invitation
  says otherwise; until then whoever has it can join in place of the box it
  is meant for, so send it as you would send a password, and delete an
  invitation you no longer need (`wanderlan invite delete <code>`).
* <a id="one-family-per-tunnel"></a>**One address family per tunnel.** The
  tunnel of a client runs over the family it joined with, IPv4 or IPv6, and
  stays there. A server has at most one address of each; the tunnels between
  servers run over their first addresses. No tunnel uses both, and nothing
  chooses for the user: a tunnel over both families would need two VXLAN
  interfaces per peer (the kernel fixes the family of one when it makes it)
  or a choice per packet, two sets of probes, of path MTUs and of MSS values,
  and a rule which family wins. The address in the join command is that
  choice, made once and seen by who makes it. Until 1.5.3 the whole network
  had one family.
* <a id="public-address"></a>**The public address is asked for, only while an
  invitation is shown.** A box behind a router does not know the address it has
  on the internet, but whoever invites a site from outside needs it. So
  wanderlan asks two independent STUN services and shows the address only if
  both say the same. STUN needs one packet each way without content of the
  user, and no library. Nothing is asked at any other time, and
  [`ask_public_address = "off"`](configuration.md#the-public-address) ends it.
  A service of its own would have to run for as long as any box does.
* **VXLAN for every tunnel.** L2 over UDP that every kernel segments and
  aggregates (GSO/GRO) and many network cards offload, through NAT as well.
  GRE inside UDP (FOU) was the first try: on kernels before October 2026
  (Debian 13 among them) GRO loses the UDP tunnel type of aggregated GRE
  packets and the kernel drops them, which cut a 10 Gbit/s LAN down to
  13 Mbit/s.
* **The client opens every flow (`nat`).** A server never contacts a client
  in `nat` mode first, so clients work behind NAT; the server learns the
  NAT's port from the client's keepalives in the kernel (the BPF programs of
  its uplinks), so nothing per packet runs in user space. A client that its server reaches
  directly runs `direct`, like the servers among each other; the daemons
  find that out by themselves with a test frame (no setting). An encrypted
  tunnel needs none of that: the WireGuard peer of a client has no address
  at its server, which answers where the client's authenticated packets
  come from (the client sends a keepalive every 25 s), and WireGuard
  spreads the packets of one flow over the cores itself.
* <a id="signed-changes"></a>**Signed changes, with the key of the
  identity, in two stages.** Before, a site took the rights of the hop a
  network came through for granted, and a server took what another server
  sent without a check: root on one server could rewrite every site, give
  another server's client a key of its own. Now the site that changes a
  part of the network signs it, and every site checks every part that
  changed against the rights in the network it has. The signature is XEdDSA
  (Signal's specification) with the X25519 key of the identity: no second
  key to create, keep and distribute, every site checks with the identity
  it knows already; the code is checked against libsignal's test vector.
  The parts are cut like the rules of who may change what (the network's
  VLANs and settings, where a site is and its removal, its name, its ports,
  its tunnel, its own VLANs, each tunnel limit, an identity change), so
  that one signature stands for one decision, and a merge of two
  concurrent changes takes whole parts. A number per part (the revision
  the change made) keeps an old state from being sent again. The
  signatures travel as header lines older versions skip, outside the
  fingerprint, so mixed versions keep their sync; the network takes only
  signed changes by itself once every site has an identity, says in its
  probes that it signs and every part is signed (stage 2), and stays so.
  A site signs only what it changed itself and parts that were never
  signed; an identity changes with the consent of the new key. A server
  still changes the other servers and the network's VLANs, may make
  another server its client (and then is its server) and removes a server
  that is gone with its clients: the rules let it, so its signature counts
  there. The signatures protect the parts the rules give to one site or to
  a client's server: ports, own VLANs, names, identities, the tunnels and
  places of the clients of other servers.
* **A signature names the network by its servers, and has to from a fixed
  day on.** A signature used to say nothing of its network: with one key in
  two networks, a change signed in one could be replayed in the other.
  Nothing a network has is the same at every site for its whole life (its
  settings and sites change, a client sees only its part), a new field in
  `network.toml` is refused by older versions, and one name for all would
  have to be agreed on by servers that update on their own at any hour. So
  each server names the network itself, and any of these names will do: no
  agreement, nothing to go wrong when two do it at once. A name counts from
  the server itself only. The first signature stays what it was, so sites of
  both versions check each other's, and the one with the name is where older
  versions keep it without looking. When signatures without it stop to count
  cannot be told from the network: a site that claims to run an older
  version looks like one that does, and a site that was off knows least. So
  it is a day (1 July 2027), months after every box that updates by itself
  has; until then a replay is possible as before. Nothing is refused that a
  site has already, and where a server gives no name (it runs an older
  version, or is never reached) its sites' signatures count without, so that
  a forgotten box or a downgrade costs at most its own changes. The names
  keep apart networks that came about apart: the halves of one that was
  split by hand have the same, and a server that is in both networks can
  give both the same.
* **A site is a box with a key, not an address.** Every box has an X25519
  identity; the keys of a tunnel are derived from the two identities
  (Diffie-Hellman, HKDF-SHA256), so they never travel and no third site knows
  them. They encrypt and authenticate the probes, authenticate the sync,
  add a preshared key to WireGuard and (as VNI) tell the tunnel packets
  apart; they cost nothing per packet.
* **Servers and clients, like plugging switches together.** Roles are not
  configured up front: a site that joins is a client of the site that invited
  it and only has to reach it; servers are all connected with each other,
  with split horizon. There are no tunnels between clients; the VLANs decide
  who meets whom.
* **Clients only know their part.** A client's configuration contains its
  server and the sites below it only; servers merge the changes of their
  clients, a client + server passes those of its clients on.
* **Who changes a client's tunnel**: one option per client, "Changes":
  only its server, only the client, or both. Its address, its server and
  removing it stay with its server; servers are changed by every server.
  Every site signs what it changes and checks the signatures of what it
  takes over (see [signed changes](#signed-changes)): someone with root on
  a site changes only what that site may change.
* **New sites start offline**, so a site is checked before its traffic flows.
* **Native = VLAN 1 between the sites**, like the default native VLAN of
  switches; an empty VLAN list means all VLANs plus native.
* **Joining with invitation codes**: the inviting site adds the new site with
  the address the request came from, so no address has to be typed. Codes
  work once and are valid for a day unless the invitation says otherwise
  (`--valid`); they never travel: the two boxes prove to each other that
  they know the same code (see [Joining with SPAKE2](#spake2-join)).
* **Changes must be confirmed**, so nobody locks themselves out through the
  tunnel they are changing.
* **UDP probes instead of ICMP** for reachability and path MTU (DF set via
  `IP_PMTUDISC_PROBE`): no raw sockets for them, and the same probes carry
  the sync announcements (`CAP_NET_RAW` is for frames of their own: the
  keepalives of the plain client tunnels, the marker and DHCP of the switch
  check, the frames of a speed test, the tests of the breakout check and the
  test frame a client gets from its server).
* **MSS clamping on entering and leaving SYNs** per tunnel port, so both
  directions get the smaller value. Only what goes through a tunnel is
  clamped: the local breakout keeps the MSS of the devices and lowers it only
  where its uplink itself is smaller (to the MTU of the route, e.g. PPPoE);
  no interface MTU is changed.
* <a id="bpf-datapath"></a>**The datapath in BPF programs of our own.** What wanderlan does to the
  frames in the bridge (VLAN mappings, the split horizon, MSS clamping,
  broadcast DHCP replies, splitting packets, the fixed source port through
  NAT, learning where the clients are, the ECN of the tunnel packets for
  the tagged frames inside, the bridge part of a local breakout)
  runs in one tc program per interface and direction, assembled by
  wanderlan itself (no compiler, no BTF), its settings as constants: a
  frame nothing concerns costs a few instructions, and it works the same on
  every kernel from 6.12 on, without kernel modules of nftables for bridges
  and without vendor options. The programs hang on TCX links where the
  box lets them, else on `clsact` with `cls_bpf` (see [below](#tcx-or-cls-bpf)): they stay
  in place while the daemon is restarted or killed (a filter by itself, a
  TCX link by its pin), and a daemon that starts again finds them by the
  hash in their name (on TCX: of the program). Only the maps of the lane
  relay are pinned, while a network has tunnels with lanes.
* <a id="tcx-or-cls-bpf"></a>**TCX where it is measurably faster, cls_bpf otherwise.** A TCX link
  has the kernel call the program straight from the hook
  of the interface, without the classifier layer of tc. Measured on x86
  (kernel 7.3, `scripts/bpf-cost.sh --veth`, five runs, frames through a
  veth pair, both ways right after each other round by round): the hook
  with an empty program costs 45–59 ns per frame on cls_bpf and 12–40 on
  TCX, 11–51 ns less (median 31; beyond the noise in every run); the
  program of a trunk port with a breakout 15 ns less on average (−10 to
  +35 per run, beyond the noise in the quieter runs); with a tap (cloned
  frames) no difference shows. A frame passes two hooks per box (in at
  one interface, out at another). The price: links in the BPF file
  system, so a path the daemon writes (`/sys/fs/bpf/wanderlan`, made by
  the unit; besides `/sys/devices` the only part of `/sys` it may write),
  and a probe at the start. So TCX is the default where a
  BPF file system is mounted at `/sys/fs/bpf` (systemd mounts one) and the
  probe passes; cls_bpf without a BPF file system (most containers), on a
  kernel built without TCX, or once a link fails. `WANDERLAN_BPF_ATTACH=cls_bpf` in
  the environment of the service (`systemctl edit wanderland`) keeps
  cls_bpf. Each link is pinned with its program (the program tells the
  hash of what it does, which a link does not, and is the old one for
  `BPF_LINK_UPDATE`); the small programs that are there for a while (a
  speed test, the switch check) go on TCX before it, not pinned. A
  program that moves from one way to the other moves at once, but where
  both translate VLANs (twice, a frame could land in another VLAN): then
  the old one goes first, a gap of about a millisecond (it happens only
  when a daemon finds the programs of one before it the other way; under
  systemd every stop removes everything). That gap stays: it comes once,
  for a port with VLAN rules, where a daemon was started without the
  cleanup of the unit or a TCX link failed, and a seamless move (a
  program that ends the processing of the frames while it moves) would
  need a second variant of the code.
* <a id="cap-perfmon"></a>**The programs read the frames directly, without
  `CAP_PERFMON`, and write them through helpers.** Every program
  comes in two variants that give the same verdict and frame: one reads the
  headers in the frame itself (`data`, `data_end`, a bounds check, the
  helper where the frame is not linear that far), the other through
  helpers (`bpf_skb_load_bytes`); both write through helpers
  (`bpf_skb_store_bytes`, also the MAC a breakout rewrites). The service
  has `CAP_BPF` but not `CAP_PERFMON` (the daemon drops it first thing,
  should an override of the unit grant it): what the verifier loads with
  it, it leaves without its hardening against Spectre (variants 1 and 4:
  no masking of pointer arithmetic, no barrier after stores to the stack).
  The kernels wanderlan runs on take direct access without it; the daemon
  checks it at its start with a small program, and on a kernel that does not
  (one of a vendor, say) every program takes the helper variant. A program
  the kernel refuses in its direct variant gets the helper one, with the
  reason in the log and the status. `WANDERLAN_BPF_ACCESS=helper` in the
  environment of the service (`systemctl edit wanderland`:
  `Environment=WANDERLAN_BPF_ACCESS=helper`) keeps every program on the
  helpers. On x86 the direct variant takes 4–12 ns less per frame and
  program (`scripts/bpf-cost.sh`: the program of a tunnel with every block
  8–9 ns instead of 20–21). Writes stay with the helpers: a program that
  wrote the frame directly would get a prologue from the verifier that
  copies every cloned frame (a flood of the bridge, a tap such as tcpdump)
  before it runs, whether it writes that frame or not, about 95 ns per
  such frame, against a few ns saved per frame it writes; the helper
  copies only a frame it writes. Both variants are checked on every kernel
  of `scripts/pi-kernels.sh`, with and without `CAP_PERFMON`.
* <a id="rcu-expedited"></a>**The kernel hurries during a stop.** Before the
  kernel gives an interface or a BPF program free it waits until no CPU can
  be using it any more (an RCU grace period), about 20 ms where it has 250
  ticks a second. The [lane relay](how-it-works.md#the-lane-relay) has up to
  64 veth pairs with two programs each: a stop took more than 5 s on Linux
  6.12, during which the site has no network. The pairs now go in one step
  (an interface group with a number drawn for it; the daemon first checks
  that nothing else has it, and removes them one by one if so), which leaves
  one of the three waits per pair. The other two are for its programs, and
  the kernel makes them one after the other whatever removes them. So the
  daemon sets `/sys/kernel/rcu_expedited` to 1 for as long as it takes
  things down: the kernel then asks the CPUs at once instead of waiting for
  their ticks. It is a setting of the whole box, and each such question
  interrupts the CPUs for some microseconds. That is why it is on only for
  the second of a stop, a cleanup or a start (which attaches as many programs:
  the lane relay takes connections once all its veths are there), and stays as
  it is on a box that has it on already. The value before comes back at the end, after a kill from its
  record. A real-time kernel goes by its own `rcu_normal` and does not hurry.
  A box where even that disturbs something sets [`fast_stop =
  "off"`](configuration.md).
* <a id="cap-sys-admin"></a>**`CAP_SYS_ADMIN` for the first moment of the daemon only, for the
  lane relay's namespace.** The [lane relay](how-it-works.md#the-lane-relay)
  ends the devices' TCP connections on the box and opens the onward ones
  with a device's address: its listeners take every destination address
  (every address is local there), and its TCP runs without SYN cookies,
  TIME-WAIT, forwarding and reverse path filtering, with CUBIC, and with
  IPv6 but without router advertisements and addresses of its own. None
  of that may touch the box's own network, so the
  relay has a network namespace of its own, joined to the bridges by a
  veth pair per VLAN. Making it (`unshare(CLONE_NEWNET)`) needs
  `CAP_SYS_ADMIN`, and under the unit's read-only `/proc/sys`
  (`ProtectKernelTunables=yes`, which stays) its settings need a `proc`
  of its own in a mount namespace of its own. Once they are made, that
  `proc` is made read-only (or taken away where a remount is refused;
  where neither works, the relay stays off): every thread of the daemon
  reaches the mounts of that thread. So the unit grants
  `CAP_SYS_ADMIN` beside `CAP_NET_ADMIN`, `CAP_NET_RAW` and `CAP_BPF`,
  allows those two namespaces (`RestrictNamespaces=net mnt`) and the calls
  `mount` and `umount2`; the daemon makes the namespace first of all, in a
  thread of its own, before any other thread, and then that thread and the
  main one drop the capability for good (effective, permitted,
  inheritable, and so ambient); every thread made afterwards has none of
  it. It drops it also where the relay is off or cannot run, and a daemon
  that cannot drop it does not run. `NoNewPrivileges=yes` keeps a program
  the daemon runs (`nft`) from getting it back from the bounding set. The
  systemd test checks the effective and permitted sets of every thread of
  the running daemon for it, as for `CAP_PERFMON`. A unit or drop-in that
  does not grant it (a container, `RestrictNamespaces=yes`) keeps the
  relay off: it says why, and everything else runs as before.
* **What needs connection tracking stays in nftables**: the IP part of a
  local breakout (marks for the way back, masquerade, the MSS towards its
  uplink, the filters of its router), UPnP/NAT-PMP (port forwardings) and
  the port forwards of the clients.
  The connection tracking and NAT of the kernel do that, with fragments,
  ICMP errors and other firewalls; a NAT of our own in BPF would need BTF
  and newer kernels, and still the NAT hooks of netfilter.
* **Skipping connection tracking stays in nftables.** Everything else
  wanderlan does to packets runs in its BPF programs, but no program of tc
  can untrack a packet: connection tracking runs after tc in the hooks of
  netfilter and keeps its entries by itself, and only a `notrack` rule
  before it (raw priority) exempts a packet. So the table `ip wanderlan`
  holds those rules, where connection tracking is loaded, and the guard
  per inner port of the encrypted tunnels, which drops what did not come
  out of the WireGuard device of its network.
* <a id="bpf-instead-of-nftables"></a>**The BPF programs instead of the nftables rules of 1.1.x.** The
  programs do what the rules did, as the kernel evaluated them; the few
  places where they differ are the known behaviour, not bugs to fix. The
  MSS clamping also reaches the SYNs to the box itself and the packets it
  routes into the bridge, leaves IPv6 with more than 8 extension headers
  alone and gets the checksum of an MSS at an odd offset right ([MTU and
  MSS](how-it-works.md#mtu-and-mss)); the breakout keeps two quirks of its
  rules and holds the IPv6 routers of all VLANs in one map ([Local
  breakout](local-breakout.md)); the endpoints of all clients behind NAT
  share one map, and only frames of up to 150 bytes are looked at for
  keepalives ([On each site](how-it-works.md#on-each-site)). Why: none of
  it is known to do harm (the MSS fits the tunnel either way, no stack
  sends an MSS at an odd offset, no NAT is known to pad a keepalive), the
  quirks of the breakout keep what the devices see as it was, and an
  exact copy would cost every frame: the programs have no loops, so the
  walk over the extension headers has an end, and the limit of 150 bytes
  lets the data of the tunnels pass the learning after four instructions.
  A flood of forged keepalives for one client could push out the
  endpoints of others (the last endpoint of a tunnel stays meanwhile); it
  needs the VNI of that client's tunnel, and a client with a key is
  followed only to the address of its authenticated control traffic.
* <a id="kernel-bridge-and-vxlan"></a>**The bridge and the VXLAN devices of the kernel stay, measured.** A
  bridge of BPF programs (`bpf_redirect` between the ports, an FDB in a
  map) or VXLAN in tc would make wanderlan independent of more of the
  kernel. A prototype beside the daemon was measured in the Docker bench
  (`scripts/bench.sh`: kernel 7.3, veth pairs, cores pinned; frames at
  wire size, the router between the sites segments in software) against
  the datapath of today, three ways: A0, BPF that redirects past the
  bridge straight to the VXLAN device of the peer, changed nothing (TCP
  ±0 % with 1 and 4 flows, UDP datagrams of 64 bytes +3 % packets per
  second, not significant); A, one external VXLAN device with the tunnel
  key set from BPF, gained nothing, the route lookup per packet
  (`TUNNEL_NOCACHE`) ate it; B, encapsulation and decapsulation in BPF
  without a VXLAN device, lost 10 % of TCP with one flow and 19 % with
  four and gained 34 % of packets per second with UDP of 64 bytes. B loses
  on TCP because without a VXLAN socket there is no GRO: it handed the
  client packets of 1445 bytes where today's path hands about 22 KB.
  (With frames of 64 KB on the veth pairs, segmented nowhere, B looked
  16–22 % faster on TCP, which is misleading.) So the bridge and the VXLAN
  devices stay: their GRO, GSO and flooding are worth more than what
  skipping them saves. A bypass of the bridge for known unicast would gain
  under 5 % and cost a second implementation of the learning and of the
  loop handling.
* <a id="overhead"></a>**54 bytes per packet (74 over IPv6), and every VLAN stays tagged in the
  tunnels.** A frame through a tunnel carries an outer IPv4 header (20),
  UDP (8), VXLAN (8), its Ethernet header (14) and its VLAN tag (4). That is
  about the least a layer-2 tunnel through NAT can carry with the VXLAN of
  the kernel and its offloads (GRO, GSO, checksums of the cards). The tag
  could go for one VLAN (it crossing the tunnels untagged), saving 4 bytes,
  0.3 % of a full frame: the split horizon, the DHCP rewrite, the breakout
  and the switch check find the VLAN by the tag, the control frames rely on
  untagged frames being dropped at the tunnel ports, and the kernel's
  path-MTU handling for bridged frames would start answering big frames of
  that VLAN with ICMP instead of letting them be split. The VLAN in the VNI
  instead of the tag needs one tunnel device for all peers (no split
  horizon, shaper or counters per tunnel). GRE, FOU or L2TPv3 over UDP are
  as large as VXLAN once they cross NAT and tell two clients behind one NAT
  apart; without UDP they do not cross NAT. An encapsulation of its own in
  BPF loses GRO and GSO (measured 10–19 % less TCP). What was cut instead
  is the waste around the packets: the control probes (one version, one
  tag), the path MTU measured again from its last value, and a shaper that
  counts the tunnel headers. An encrypted tunnel carries up to 129 bytes
  (149 over IPv6): the outer IP and UDP headers, 32 of WireGuard, the VXLAN
  tunnel inside over IPv4 (54) and up to 15 of padding. WireGuard pads
  what it encrypts to a multiple of 16 bytes, which hides the length of
  the packets a little; the MSS counts the padding exactly (1346 on a path
  of 1500).
* <a id="ecn-tagged"></a>**ECN of the tagged frames in wanderlan's own program.** The kernel
  combines the ECN of the outer and the inner header when it unpacks a
  VXLAN packet (`vxlan_rcv`) only for an untagged inner frame, and every
  frame through a tunnel of wanderlan has a tag, so a CE set on the way
  would be lost. The BPF program of every uplink does the combination for the
  tagged frames, on every kernel tested, and clears the outer ECN bits
  ([On each site](how-it-works.md#on-each-site), `ecn`). Reporting it
  upstream is optional and outside wanderlan: a kernel that does it
  itself one day finds the outer bits cleared and nothing left to do. Not
  handled: an outer header with IP options, fragments of tunnel packets
  (their ECN must stay the same in every fragment). An outer IPv6 header
  is handled where a tunnel of the box runs over IPv6 (`v6`).
* <a id="pacing"></a>**The pacing of the tunnels: windows and departure
  times from the BPF programs, fq on the tunnel device, nothing in user
  space.** The pacer holds the TCP that a box sends into a tunnel to its
  loss budget without touching the data: the programs of the tunnel lower
  the window of the ACKs coming back (a sender has no more in flight than
  the receiver allows) and give each segment a departure time (EDT), which
  wanderlan's fq on the tunnel interface keeps. On the tunnel interface,
  not on the uplink: there the frames are still those of each connection,
  before VXLAN and WireGuard make one flow of them, so fq paces each
  connection apart, and nothing else of the box waits behind a tunnel.
  Departure times, not a shaper: a fixed rate (cake, HTB) must be known
  and drops what exceeds it, while a departure time follows the window of
  the moment; `shape` stays for a rate set by hand (the law then only
  measures). No proxy that ends the TCP of the devices at the box (a split
  TCP, as PEPs do): it would hold every byte in the daemon, copy it twice,
  acknowledge data that has not arrived and fail with the daemon. The
  daemon only reads counters and writes one control per tunnel every
  100 ms, with a lease of 3 s: a daemon that hangs or ends leaves the
  tunnels as they would be without it.
* <a id="kernel-6-12"></a>**Linux 6.12 is the oldest kernel.** Until 1.3.31
  wanderlan ran from 5.15 on, until 1.5.3 from 6.6 on. 6.6 cost a version
  check of its own for the lane relay (which needs 6.12), tests that left out
  what the verifier of 6.6 gives up on, and checks of the programs on more
  kernels, while the systems wanderlan is made for have 6.12 or later or can
  have it. The fallbacks that a newer kernel needs too stayed: no BPF file
  system, a program the verifier finds too complex, a kernel built without an
  option (MPTCP, say: the tunnels run without the lane relay then). So did two
  precautions that the first releases of 6.12 need: the box interfaces lose
  their filter before they are deleted (Linux 6.12.0 to 6.12.5 panic
  otherwise), and the programs never write in parts into a slot of the stack
  they wrote whole (6.12.0 to 6.12.4 refuse such a program). The limit is the
  kernel, not the distribution, and the package refuses the update before it
  stops anything: a box that cannot run the new version keeps its tunnels
  ([Installation](installation.md#older-kernels)). A kernel from 6.12 on that
  is built without something a site needs is not refused: no version ran there
  (`wanderlan kernel` says what is missing).
* <a id="rps-tunnel-on-top"></a>**Manual RPS calibration tests the tunnel interfaces on top of the
  transport's**, in a second round with what the transport kept, not over
  every combination of both (twice as long again): the tunnel interface
  takes only the work after a packet is unpacked, so its best setting
  hardly depends on the transport's
  ([Performance](performance.md)).
* **netlink everywhere except nftables**: links, bridges, VLANs, VXLAN with its FDB entry and tc
  use rtnetlink; nftables is driven by the `nft` program (hence the
  dependency on the `nftables` package): tables written as a whole with
  `nft -f`, read with `nft -j` (its JSON, read with `serde_json`), every
  run of it within 30 seconds. Connections of port forwards that close are
  cut through ctnetlink.
* **The history for the graphs lives in the daemon**: an hour of samples
  per tunnel and trunk port in memory (a few tens of KB each), fetched by
  the terminal UI once and then only what is new (`history` request).
* **Fixed interface names** `wl-<interface>`, `vx<identity>`,
  `wlg<tag>` (the WireGuard device of a network) and
  `wlbo<vid>`/`wlbp<vid>`; `br0` by default, another name where `bridge`
  in `local.toml` gives one (a box with a `br0` of its own). A tunnel is
  named by the identity of its peer, not by its name: names may repeat
  and change, the tunnel stays; its alias tells the site. Site names keep
  at most 12 characters (older sites check that).
* **The names of the tunnels cannot be changed.** wanderlan knows its
  interfaces by their alias `wanderlan`, not by their names: an interface
  of someone else whose name looks like one of its tunnels is never taken
  over or removed. Only one with the very name of a tunnel stops the
  configuration, and those names hold 13 characters of the identity of
  the peer. The bridge can have another name because `br0` is a common
  name for a bridge of the admin.
* **Identities in the files, names for people.** Every reference to a
  site is its identity, in the files and in what the sites exchange; the
  name is a label for people (shown everywhere, accepted by the commands
  and in files written by hand, then replaced by the identity).
* **Local breakout by destination, not by gateway.** The devices keep their
  gateway; the box takes the frames to public destinations out of the
  bridge before they reach the tunnel, and masquerades them (IPv6 too, so
  dual-stack devices do not keep using the tunnel). The answers return by a
  connection mark, so the box needs no address in the VLAN; a family that
  cannot break out stays on the tunnel. Only a client breaks out (towards
  its server); a server has the gateways itself. The manager of a site
  decides about it, like about its VLANs.
* **The breakout check tests through the client's own tunnel.** The
  client sends the test packet of a device into its tunnel itself, as a
  frame of that device, instead of asking the server to test: the server
  needs no change, no new message and no version of its own, it works with
  plain and encrypted tunnels alike, and the firewall sees exactly what it
  would see from the device (its MAC, address, VLAN and gateway). The
  default way is TTL 1 (`firewall`): the test ends at the gateway, the
  destination never sees it, and pf (pfSense, OPNsense), the firewall
  behind most such networks, filters before it answers "time exceeded";
  `behind` and `destination` are there for the firewalls that answer
  first. It is optimistic: a connection passes at once and is cut on a
  refusal, so the devices never wait for a test (a round trip through the
  tunnel, or `check_wait` with a silent Block rule), at the price that a
  short request can get through before the verdict; a verdict then holds
  for new connections (`check_remember`). No answer says as little about
  the firewall as about the path, so it refuses only while the server
  answers the control probes: an outage of the tunnel must not cut what
  has nothing to do with it.
* <a id="box-interfaces"></a>**A box interface never touches the main
  routing table.** An address in a VLAN brings a subnet with it, and DHCP a
  gateway; either in the main table could take the packets of the tunnel
  the VLAN comes through, and the box would cut itself off. So each [box
  interface](box-interfaces.md) has a routing table of its own, and rules
  lead there only what belongs there. Replies with the VLAN address can
  always use its gateway. This lets a firewall route to the box without
  changing the source address. `allow_from` restricts which sources may
  connect. `routes` selects additional destinations for new connections
  from the box. The veth pair is an ordinary port of the bridge, so the BPF
  programs know nothing of it. The filter is at the ingress of the interface
  itself and works without connection tracking, which the kernel switches on
  for the whole network namespace as soon as one rule asks for it, and
  which would cost every packet of the tunnels. The price: an answer to UDP
  is let in by address and ports for 60 s, and TCP by its flags (a packet
  without a connection is answered with a reset by the kernel, as on every
  open host). DHCP is done by the daemon: a client of the box's own would
  write the gateway and the DNS servers into the box.
* **The derived MAC address from the machine id and the hardware, not from
  the identity.** A DHCP server knows the box by it, and the identity of
  the site goes with `apt purge`, a reset and a new join. The machine id
  stays, and the serial number of the hardware tells two boxes from one
  image apart; so the medium in another board gives another address, as
  another network card would.
* **Strict mode holds the packet in the kernel, not the connection in the
  daemon.** `check_mode = "strict"` is for who needs the opposite of the
  optimistic way: nothing leaves without a verdict. The first packet waits
  in a queue of the kernel and goes on as it came, with its options and its
  data; no proxy stands between the two ends. Whatever fails, fails closed:
  no daemon, no table, no answer, a full queue, a device beyond its limit.
  Only the gateway named in `check_gateway` may say yes. All of it is in the
  way of new connections only; a running one, on the fast path or off it,
  meets a comparison of its mark. It is a setting per VLAN and not the
  default: every connection to a new target waits a round trip, and an
  outage of the server closes the breakout.
