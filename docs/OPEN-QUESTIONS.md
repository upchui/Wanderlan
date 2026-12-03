[← README](../README.md) · [Documentation](README.md)

# Open questions

Points that were deliberately not decided during the implementation and
need a decision by the project owner.

1. **IPv6 in the transport network.** Site addresses are IPv4 only (VXLAN
   over IPv4, path MTU probes and sync over IPv4). IPv6 would need VXLAN over
   IPv6, a different overhead in the MSS formula (70 instead of 50 bytes of
   outer headers) and IPv6 addresses in `network.toml`. Traffic *inside* the stretched
   VLANs may of course be IPv6 (it is layer 2); its TCP MSS is clamped too.
2. **Configurable interface names** for hosts that already use `br0`, `vx*`
   or `v<tag>*` (the tunnels of further networks) for something else.
3. **Trust model of the sync.** Who may change what is enforced by the
   daemons among themselves (who changes a client's tunnel, clients only
   change themselves and their own clients, servers check the changes of
   their clients), and clients only receive their part of the configuration.
   Neighbours prove their identity with keys derived from it (probes and
   sync); invitation codes are valid for a day and travel in clear text in
   the transport network (VPN), which is assumed to be trusted. A change is
   authenticated hop by hop, not signed by the site that made it: a server
   takes what another server sends, so someone with root on a server can
   change anything. Should changes be signed by their author?
4. **Duplicate MAC addresses.** The loop guard cannot tell a real loop from
   two hosts with the same MAC address at different sites; both shut down a
   tunnel port. Is that acceptable or should the guard only warn first?
5. **Other software's tc programs before ours.** wanderlan's BPF programs
   hang on TCX links (6.6 on: the last of the TCX programs of a hook when
   they are put there) or else at tc priority `0xc200` of the `clsact`
   qdisc. A TCX program of other software before ours that returns
   `TCX_PASS` or `TCX_DROP`, and on cls_bpf also a filter at a lower
   priority that ends the classification (`TC_ACT_OK`), keeps frames from
   them: no VLAN mapping, no split horizon (a loop is possible), no MSS
   clamping, no learning for those frames. nftables could not be bypassed
   this way. On TCX ours run before every filter of tc, also those of
   other software at lower priorities that ran before them on cls_bpf. On
   cls_bpf a program of someone else in wanderlan's own place stops the
   VLAN mappings and the split horizon with an error and leaves out the
   rest with a log line (on TCX there is no such place). Should the status
   warn about programs before ours?
6. **A refused program of a tunnel stops the site.** The program of a
   tunnel that passes VLANs on carries the split horizon together with the
   MSS clamping, the DHCP rewrite and the splitting of packets. Should a
   kernel's verifier refuse it (none of the tested ones does), the reconcile
   stops; it could load the split horizon alone instead.
7. **Direct packet access and `CAP_PERFMON`.** The programs read the
   headers and write the MAC of a breakout directly where the kernel takes
   it (a probe at the start of the daemon, see [Project
   decisions](design-decisions.md#cap-perfmon)). On 5.15 and early 6.1 (Raspberry Pi OS 11) the verifier
   takes that only with `CAP_PERFMON`, which the daemon raises only while it
   loads such a program; but what it loads so, it leaves without its
   hardening against Spectre (variants 1 and 4: no masking of pointer
   arithmetic, no barrier after stores to the stack). The programs are
   wanderlan's own and the daemon could change the network anyway, so this
   was taken as acceptable; should those kernels rather keep the helpers
   (`WANDERLAN_BPF_ACCESS=helper`)? Second: a program that writes the frame
   directly (only the breakout of a trunk port) gets a prologue from the
   verifier that copies every cloned frame (a tap such as tcpdump, a flood
   of the bridge) before it runs, whether it writes that frame or not;
   with helpers a frame is copied only where it is written. Measured on
   x86 (`scripts/bpf-cost.sh`): about 95 ns per cloned frame, against a
   few ns saved per frame it writes; reading directly saves about 10 ns
   per frame. Should the direct variant read directly but write with the
   helper?
8. **What the BPF programs do slightly differently from the nftables rules
   of 1.1.x** (all harmless, as far as known):
   * MSS: SYNs that arrive through a tunnel for the box itself, and packets
     the box routes into the bridge, are clamped too; IPv6 with more than 8
     extension headers is not; an MSS option at an odd offset now gets a
     correct checksum.
   * The breakout copies the quirks of its old rules: multicast ICMPv6 of a
     router passes to a trunk where its VLAN is tagged but not where it is
     the native one; NAT-PMP is diverted without looking at the
     destination address.
   * The learned IPv6 routers of a breakout share one map of 1024 entries
     (before: 64 per VLAN, refusing more), and the endpoints of the clients
     behind NAT one of 4096 (before: 8 per client): a flood of forged
     keepalives for one client could push out others.
   * Learning where the clients behind NAT are looks at frames of up to
     150 bytes only (the longest keepalive: Ethernet, IPv4 with 40 bytes of
     options, UDP, VXLAN and the keepalive frame of 60 bytes), so that the
     data of the tunnels costs it four instructions: a keepalive padded
     beyond that on the way would not be learned (no NAT is known to pad).
9. **Uplinks that come and go.** Where the clients behind NAT are is learned
   in the programs of the uplinks; a new uplink (a PPP or WireGuard
   interface that is built anew) gets its program with the next periodic
   reconcile, up to 30 seconds later (the last endpoint stays meanwhile).
   Interfaces with a link layer other than Ethernet or none (IPoIB, NBMA
   GRE, a VLAN with `reorder_hdr off`) learn nothing. Should link events
   start a reconcile?
10. **An empty `clsact` of someone else** on an uplink is removed with
    wanderlan's last program there (on cls_bpf): wanderlan cannot tell who
    added a qdisc that holds no filters, and it leaves nothing behind. On
    TCX links it adds no qdisc and removes none.
11. **Replacing the bridge, VXLAN and veth by BPF** (not built). A bridge of
    BPF programs (`bpf_redirect` between the ports, an FDB in a map) or
    VXLAN encapsulation in tc would make wanderlan independent of more of
    the kernel, but would give up what the kernel does well: flooding,
    learning and ageing, STP-free loop handling, GRO/GSO, offloads.
12. **Raspberry Pi OS 11** (bullseye) cannot run wanderlan with its own
    kernels (5.15, 6.1): they are built without the VLAN filtering of the
    bridge. Its kernels are still part of the BPF checks.
13. **RPS without the cores of the card's interrupts** (not built). Where
    RPS is on for a card (`rps_transport`) or the tunnel interfaces
    (`rps_tunnel`), its mask holds every usable core, also the one that
    takes the card's receive interrupts and runs its NAPI poll (the
    unpacking of a tunnel packet runs there too). A third variant for the
    calibration would leave those cores out (`/proc/interrupts` for the
    queues of the card, `/proc/irq/<n>/effective_affinity_list`): the core
    that is busiest anyway would hand on all of its frames. It needs a third
    setting per card in the measurement and in what a card keeps, the
    protocol of the speed test to ask a peer for it, and a calibration a
    third longer; for a VLAN interface or a bond the interrupts of the cards
    below, for a tunnel interface those of the transport. Worth it?
14. **RPS of the tunnel interfaces is measured on top of the transport's**
    (`rps_tunnel = "auto"`): a second round after the transport's, with
    what that kept, not every combination of both (twice as long again).
    The tunnel interface takes over only the work after the core of the
    transport unpacked a packet, so its best setting should hardly depend
    on the transport's; where it does, the calibration may keep a pair that
    is not the best.
15. **ECN of VXLAN for tagged frames, upstream.** The kernel combines the
    ECN of the outer and the inner header when it unpacks a VXLAN packet
    (`vxlan_rcv`, `IP_ECN_decapsulate`) only for an untagged inner frame:
    for one with a VLAN tag (every frame through a tunnel of wanderlan) an
    outer CE is lost, an outer ECT(1) does not reach it, an inner Not-ECT
    packet under CE is not dropped (`crates/wanderlan-core/src/sys/ecn.rs`,
    its kernel test, on every kernel tested). The way in works: the inner
    ECN goes outside for a tagged frame too. wanderlan does the combination
    in the BPF program of the uplinks and clears the outer ECN bits, so a
    kernel that does it one day finds nothing left to do. Should this go
    upstream (the network header of a tagged frame at its IP header in
    `vxlan_rcv`, or `IP_ECN_decapsulate` past the tag)? Not handled: an
    outer header with IP options or IPv6 extension headers, fragments of
    tunnel packets (their ECN must stay the same in every fragment). Over
    IPv6 the kernel leaves tagged frames alike (the kernel test, every
    kernel tested); the program handles an outer IPv6 header where the box
    has tunnels over IPv6 (prepared: the tunnels run over IPv4 so far).
16. **Moving between TCX and cls_bpf while the daemon runs.** It happens
    only where a daemon finds the programs of one before it the other way
    (started without the cleanup of the unit, which removes everything at
    every stop; or a TCX link failed): a program without VLAN rules moves
    at once (the new one first, both do the same to a frame), one with
    VLAN rules leaves its old place first, a gap of the two calls (about a
    millisecond) in which frames of that port and direction pass without
    the rules. A program that ends the processing of the frames only while
    it moves (`TC_ACT_OK` keeps every filter of tc after a TCX program
    away) would make it seamless, at the price of a second variant of the
    code. Worth it?
17. **A downgrade right after a crash of the daemon.** A version before TCX
    knows neither the TCX links nor their pins: its cleanup leaves them,
    and its programs on filters of cls_bpf then run after them (VLAN rules
    twice). An update or downgrade stops the running daemon first, which
    removes them (the cleanup of the newer version too); only a daemon
    that crashed just then leaves them, until a reboot or the start of a
    version with TCX. Should the package scripts remove the pins
    themselves (`/sys/fs/bpf/wanderlan`)?
