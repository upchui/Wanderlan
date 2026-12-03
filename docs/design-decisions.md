[← README](../README.md) · [Documentation](README.md)

# Project decisions

* **Several networks in one daemon.** One process owns the kernel state of
  the box: every network derives what it wants, and one reconcile applies
  all of it together, so two networks never undo each other's bridges and
  rules. The earlier network wins a conflict (the default network first).
* **No VPN inside wanderlan.** Transport and encryption belong to the existing
  VPN; wanderlan only does layer 2 and VLANs, and VXLAN runs unencrypted on
  top of that trusted network.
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
  find that out by themselves with a test frame (no setting).
* **A site is a box with a key, not an address.** Every box has an X25519
  identity; the keys of a tunnel are derived from the two identities
  (Diffie-Hellman, HKDF-SHA256), so they never travel and no third site knows
  them. They authenticate the probes, the sync and (as VNI) the tunnel
  packets; they cost nothing per packet.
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
  The daemons enforce this among themselves; someone with root on a site
  could bypass it.
* **New sites start offline**, so a site is checked before its traffic flows.
* **Native = VLAN 1 between the sites**, like the default native VLAN of
  switches; an empty VLAN list means all VLANs plus native.
* **Joining with invitation codes**: the inviting site adds the new site with
  the address the request came from, so no address has to be typed. Codes
  work once and are valid for a day unless the invitation says otherwise
  (`--valid`); they travel in clear text through the trusted transport
  network.
* **Changes must be confirmed**, so nobody locks themselves out through the
  tunnel they are changing.
* **UDP probes instead of ICMP** for reachability and path MTU (DF set via
  `IP_PMTUDISC_PROBE`): no raw sockets for them, and the same probes carry
  the sync announcements (`CAP_NET_RAW` is only for the keepalive frames of
  the client tunnels).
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
  every kernel from 5.15 on, without kernel modules of nftables for bridges
  and without vendor options. The programs hang on TCX links where the
  kernel has them, else on `clsact` with `cls_bpf` (see [below](#tcx-or-cls-bpf)): they stay
  in place while the daemon is restarted or killed (a filter by itself, a
  TCX link by its pin), and a daemon that starts again finds them by the
  hash in their name (on TCX: of the program). No map is pinned.
* <a id="tcx-or-cls-bpf"></a>**TCX where it is measurably faster, cls_bpf otherwise.** A TCX link
  (6.6 and later) has the kernel call the program straight from the hook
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
  and a probe at the start. So TCX is the default where the kernel has it, a
  BPF file system is mounted at `/sys/fs/bpf` (systemd mounts one) and the
  probe passes; cls_bpf on 5.15 and 6.1, without a BPF file system (most
  containers), or once a link fails. `WANDERLAN_BPF_ATTACH=cls_bpf` in
  the environment of the service (`systemctl edit wanderland`) keeps
  cls_bpf. Each link is pinned with its program (the program tells the
  hash of what it does, which a link does not, and is the old one for
  `BPF_LINK_UPDATE`); the small programs that are there for a while (a
  speed test, the switch check) go on TCX before it, not pinned. A
  program that moves from one way to the other moves at once, but where
  both translate VLANs (twice, a frame could land in another VLAN): then
  the old one goes first, a gap of about a millisecond (it happens only
  when a daemon finds the programs of one before it the other way; under
  systemd every stop removes everything).
* <a id="cap-perfmon"></a>**The programs read and write the frames directly, `CAP_PERFMON` only
  while loading.** Every program comes in two variants that give the same
  verdict and frame: one reads the headers in the frame itself (`data`,
  `data_end`, a bounds check, the helper where the frame is not linear that
  far) and writes the MAC a breakout rewrites, the other reads and writes
  through helpers (`bpf_skb_load_bytes`, `bpf_skb_store_bytes`). The
  service has `CAP_BPF` and `CAP_PERFMON`, but `CAP_PERFMON` never stays
  in the effective set of a thread of the daemon: it lowers it first
  thing, before any other thread, and checks with a small program whether
  the kernel takes direct access without it (6.1.53 on, 6.6 and later:
  then it drops it for good, nobody has it), only with it (5.15 and early
  6.1, the kernels of Raspberry Pi OS 11: it raises it into the effective
  set of the thread that loads a program, around the call that loads it,
  and lowers it right after; it stays permitted, so the processes the
  daemon starts, such as `nft`, as root have it in their effective set) or
  not at all (the helper variant: dropped for good). A program the kernel
  refuses in its direct variant gets the helper one, with the reason in the
  log and the status. The price on 5.15 and early 6.1: what the verifier
  loads with `CAP_PERFMON` it leaves without its hardening against Spectre
  (variants 1 and 4: no masking of pointer arithmetic, no barrier after
  stores to the stack); the programs come from wanderlan itself, loaded
  by a daemon that can change the network anyway.
  `WANDERLAN_BPF_ACCESS=helper` in the environment of the service
  (`systemctl edit wanderland`:
  `Environment=WANDERLAN_BPF_ACCESS=helper`) keeps every program on the
  helpers and drops `CAP_PERFMON` at once. On x86 the direct variant
  takes 4–12 ns less per frame and program (`scripts/bpf-cost.sh`: the
  program of a tunnel with every block 8–9 ns instead of 20–21). A program
  that writes the frame directly gets a prologue from the verifier that
  copies every cloned frame (a flood of the bridge, a tap such as
  tcpdump) before it runs, about 95 ns per such frame; only the breakout
  of a trunk port writes directly ([OPEN-QUESTIONS.md](OPEN-QUESTIONS.md)). Both variants
  are checked on every kernel of `scripts/pi-kernels.sh`, with and without
  `CAP_PERFMON`.
* **What needs connection tracking stays in nftables**: the IP part of a
  local breakout (marks for the way back, masquerade, the MSS towards its
  uplink, the filters of its router) and UPnP/NAT-PMP (port forwardings).
  The connection tracking and NAT of the kernel do that, with fragments,
  ICMP errors and other firewalls; a NAT of our own in BPF would need BTF
  and newer kernels, and still the NAT hooks of netfilter.
* **Skipping connection tracking stays in nftables.** Everything else
  wanderlan does to packets runs in its BPF programs, but no program of tc
  can untrack a packet: connection tracking runs after tc in the hooks of
  netfilter and keeps its entries by itself, and only a `notrack` rule
  before it (raw priority) exempts a packet. So the table `ip wanderlan`
  holds only those rules, where connection tracking is loaded.
* **netlink everywhere except nftables**: links, bridges, VLANs, VXLAN with its FDB entry and tc
  use rtnetlink; nftables is driven through its JSON interface (the
  `nftables` crate, hence the dependency on the `nftables` package).
* **The history for the graphs lives in the daemon**: an hour of samples
  per tunnel and trunk port in memory (a few tens of KB each), fetched by
  the terminal UI once and then only what is new (`history` request).
* **Fixed interface names** `br0`, `wl-<interface>`, `vx<identity>` and
  `wlbo<vid>`/`wlbp<vid>`. A tunnel is named by the identity of its peer,
  not by its name: names may repeat and change, the tunnel stays; its
  alias tells the site. Site names keep at most 12 characters (older
  sites check that).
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

Open questions are collected in [OPEN-QUESTIONS.md](OPEN-QUESTIONS.md).
