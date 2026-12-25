[← README](../README.md) · [Documentation](README.md)

# Performance

What limits the throughput is mostly the box, not the tunnel. These
settings of each site (`wanderlan settings`, Settings `8`; the mode of a
tunnel also with `n` in its details) tune it; all of them only change the
box itself:

* **`rps_transport`** spreads incoming tunnel traffic over the cores on
  a network card with a single receive queue. The unit of distribution
  is a flow. A plain direct tunnel can have many outer flows. An encrypted
  tunnel has one per lane.
* **`rps_trunk`** spreads frames received on the trunk ports. A speed
  test between the boxes never crosses the trunks. Use a transfer between
  devices behind them for comparisons.
* **`rps_tunnel`** spreads work on the tunnel
  interfaces (`vx…`, each with one receive queue), for the work after a
  packet is unpacked (the bridge, the trunk, tc), spread by the flows
  inside. It is for a tunnel through NAT: all its packets have one outer
  source port, so the receiving box takes them on one receive queue and
  one core, which neither more queues nor `rps_transport` change, and the
  unpacking stays on that core. An encrypted tunnel is one flow too, one
  per lane where it has [lanes](how-it-works.md#wireguard-lanes):
  WireGuard sends from its port to that of the peer, and the receiving
  box takes each in on one core. But WireGuard decrypts on every core and
  goes on with each lane's packets where its receiving (NAPI) runs, one
  core at a time: in softirq on one of the cores that decrypt, from Linux
  6.16 on in a kernel thread. There RPS on the tunnel interfaces moves
  only the work after WireGuard. A plain direct tunnel has a source port
  per flow and is spread by the transport already. So that RPS on the
  tunnel interfaces spreads by the flows inside, the BPF program on every
  uplink clears the flow hash of the tunnel packets as they come in
  (`wanderlan status` shows `rehash=<port>` in the program of the uplink,
  ingress; RPS of the transport picked its core before, so that stays):
  the kernel keeps a hash of layer 4 when it unpacks a packet, and every
  frame of the tunnel would keep that of its one outer flow. All three
  settings default to [passive auto](#automatic-receive-steering).
* **`skip_conntrack`** (`clients`, `all`, `off`; default `clients`): see
  [Clients behind NAT](concepts.md#clients-behind-nat).
* **`tunnel-mode <site>`** (`auto`, `nat`; per tunnel, default `auto`):
  `auto` runs the tunnel direct where the other end is reached, else
  through NAT; direct sends a flow per inner connection, each one way and
  never answered (`wanderlan status`: `VXLAN direct`). `nat` always runs it
  through NAT: one answered flow from tunnel port to tunnel port (between
  two servers, set it on both). Which is faster depends on the network
  between the sites: compare with `wanderlan speedtest <site>` before and
  after; `auto` sets it back. `wanderlan perf` suggests the comparison for
  a direct tunnel that leaves by an interface without Ethernet and names
  that interface. An encrypted tunnel is one WireGuard flow per lane
  either way: there the mode has no effect. See [Tunnel modes and
  flows](how-it-works.md#tunnel-modes-and-flows).
* **`shape`** (`off`, `auto` or a rate like `90mbit`, `1.5gbit`; default
  `off`): the most this box sends into a tunnel, counted as IP packets on
  the path. The value of the box holds for every tunnel without one of its
  own (`wanderlan settings shape <site> <value>`, "Tunnel settings" in the
  terminal UI). An encrypted tunnel gets a **send limit**: one for
  everything in it, the lane relay's connections, UDP and what is not
  split, over all its lanes together; see [The send
  limit](#the-send-limit). A plain tunnel gets a **shaper**, and so does an
  encrypted one on a box where VLANs have a class (`[priority]`, below):
  the classes are the tins of cake. Such a tunnel offers no lane relay,
  whose connections would pass the shaper by.
  The shaper: where a buffer on the way is the bottleneck (the tap
  device of a busy VM host towards the receiving VM, a slow uplink), TCP
  with CUBIC fills it until it overflows, and the losses come in bursts:
  retransmit storms that more cores or queues do not cure. With a shaper
  the queue is in this box instead: a `cake` qdisc on the tunnel interface
  (`bandwidth <rate> besteffort overhead 54 nonat`, `overhead 74` over
  IPv6, 129 and 149 for an encrypted tunnel) queues per flow and, with COBALT
  (CoDel's way), drops early and few; where both endpoints of a connection
  negotiated ECN it marks the packets instead of dropping them (wanderlan
  cannot switch ECN on: that is up to the end devices). It costs a little
  of the peak throughput (the rate is below the capacity, and each packet
  goes through the qdisc). `auto` shapes such a tunnel to 90 % of what was
  measured through it towards its peer: by `wanderlan speedtest <site>`
  started on either box, or by an explicit `wanderlan tune <site>` where
  RPS can be measured. Passive RPS never measures a shaping rate. The
  latest measurement counts, kept for the next start of the daemon
  (`measured.json` in the state directory). A tunnel not measured yet has
  no shaper (the status says `not measured yet`); towards a client, start
  the test on the client. While a test sends through a tunnel, from either
  side, its shaper is lifted (else the test would measure the shaper),
  and it comes back 10 s after the last test. Where it cannot be lifted
  (or not within 5 s), what the test measured is not taken (the log says
  so), and a peer that cannot lift its own refuses to send for the test
  (a calibration then measures nothing). Nor is a rate taken that
  collapsed under the test frames: frames were lost on the way (fewer
  than 90 % arrived) and less than half of what TCP carried the same way
  arrived (a router or policer that gave way under them; the log says
  so). Where nearly all of them arrived, nothing gave way: the sender sent
  no more (single frames cost a box more than TCP with its offloads, so
  on a fast way they may stay far below it). Through a plain tunnel the
  larger of the frames' rate and TCP's is then taken: the way carried at
  least what TCP did, and VXLAN costs a box next to nothing. Through an
  encrypted tunnel the frames' rate is taken: WireGuard costs the boxes
  more than the frames, and TCP between them did not pay it. A
  fixed rate of the box shapes every tunnel alike.
  The rate counts the tunnel packets as they leave the box (the outer IP
  packets: what a slow uplink carries, without its own framing): cake
  takes the Ethernet header off each frame and adds the encapsulation, 54
  bytes over IPv4 (IP, UDP, VXLAN, the inner Ethernet header and the VLAN
  tag), 74 over IPv6, 129 and 149 through WireGuard (with the most of its
  padding, see [Encrypted and plain tunnels](#encrypted-and-plain-tunnels)). A small packet costs the way much more than its
  frame: a TCP ACK of 66 bytes is a tunnel packet of 106, so a download's
  ACKs and a call on a slow uplink would overrun a rate that counts the
  frames only. A fixed rate means the same; what the speed test measured
  is converted to it for `auto` (`measured.json` keeps it so; a value of
  an older version, which counted the frames, shapes about 3 % lower until
  the next measurement).
  The BPF programs of the tunnel run before the qdisc; both stay as they
  are when the other changes. Where the kernel has no cake (module
  `sch_cake`; `wanderlan kernel`), the setting has no effect, and the log
  and the status say so; a root qdisc of someone else on a tunnel is left
  alone (the log and the status say that too). `wanderlan status` shows
  each tunnel's shaper with what it dropped and marked, `wanderlan perf`
  what it dropped and marked while watching.
* **`[priority]`** (per VLAN `voice`, `video`, `bulk`; default none): the
  class of the frames of a VLAN in the shaper, for a VLAN of telephones
  or cameras next to one of backups. Only with `shape`; without it the
  configuration check warns that it has no effect. Where a VLAN has a
  class, cake runs with four tins (`diffserv4` instead of `besteffort`),
  and the BPF program of each tunnel gives every frame the tin of its
  VLAN before cake sees it (`skb->priority`, `prio=20:voice,…` in the name
  of the program): `voice` goes before all others, up to a quarter of the
  rate; `video` before best effort, up to half; `bulk` last, with at least
  a sixteenth; every other VLAN, and the frames of the box itself, is best
  effort. A tin that is not full lends the rest to the others. The DSCP of
  the packets inside the tunnel does not count: a device cannot put
  itself first by marking its packets. Where the program of a tunnel
  cannot give the classes (the kernel refused it and only its split
  horizon runs, which the status says, or the kernel runs no BPF
  programs), its cake keeps one tin: there neither the classes nor the
  DSCP inside count. `tc -s qdisc show dev <tunnel>`
  lists the tins in the order Bulk, Best Effort, Video, Voice, with their
  packets and drops. The packets of the tunnel keep this priority on the
  uplink: a `pfifo_fast` qdisc there, or an `fq` from kernel 6.7 on (its
  bands), puts all but voice into its last band (`pfifo_fast` sends it
  after the other traffic of the box, `fq` gives it the smallest share);
  `fq` of 6.6 and `fq_codel`, the usual default, do not
  look at it. `wanderlan settings priority 20 voice`,
  `… 20 default`; in the terminal UI the field Priority of Settings `8`
  (`20=voice, 40=bulk`).
* **`tcp_congestion`** (`bbr`, `system`; default `bbr`): the congestion
  control with which this box itself sends over TCP, not that of the
  devices behind it, see [TCP of the box itself](#tcp-of-the-box-itself).

## Automatic receive steering

Each of the three settings accepts `auto` (default), `on` and `off`.
`auto` starts with steering off and observes ordinary traffic on this box.
It sends no probes or test traffic. `on` spreads flows across the usable
cores. `off` leaves the system setting alone. Choose these independently
in `local.toml`, under Settings (`8`) in the terminal UI or with
`wanderlan settings`. For example, these give the same choices on one site.

```toml
rps_transport = "off"
rps_trunk = "on"
rps_tunnel = "auto"
```

```sh
wanderlan settings rps-transport off --confirm
wanderlan settings rps-trunk on --confirm
wanderlan settings rps-tunnel auto --confirm
```

**Upgrading from 1.5.0.** An omitted setting used to mean `off`. Set it to
`"off"` explicitly after upgrading if you want to keep that behaviour.
Check the files on each site because older versions omitted default values
when writing the file. The new writer omits `auto`. Remove an explicit
`rps_trunk = "auto"` before a downgrade. Older peers can still start a
calibration when a tunnel comes up. Upgrade both ends to avoid that load.

The daemon uses its existing two-second interface sampler. It reads
`/proc/net/dev` before adding any relay traffic. A substantial burst
starts a shared CPU sample from `/proc/stat`. The table gives the initial
thresholds for **consecutive** intervals after that baseline.

| Usable cores | RX rate on this interface | Busy and softirq on the same core | Idle on another core | Intervals |
| --- | --- | --- | --- | --- |
| 3 or more | ≥ 10,000 packets/s or 100 Mbit/s | ≥ 85% busy and ≥ 50% softirq | ≥ 40% | 3 |
| 2 | ≥ 20,000 packets/s or 250 Mbit/s | ≥ 95% busy and ≥ 90% softirq | ≥ 80% | 5 |

A VM with two cores pays a large share of its CPU time for hand-offs.
Any eligible core losing 5% or more to hypervisor steal blocks activation.
Speed tests in the sample window, missing data, changed CPU sets, counter
resets and long gaps break a streak. An even spread of work after enabling
RPS is a reason to keep it. Five busy receive intervals with steal or
too little spare capacity (every eligible core below 15% idle, 25% on
two cores) request a return to off. A full minute of quiet also turns
steering off.

A pending change expires after 30 seconds without fresh evidence. Auto
holds each new setting for at least 30 seconds. It only changes a mask
after an interval with at most 16 packets/s and 16 KiB/s received, and
checks the RX packet counter again before writing. This reduces the risk
of packets overtaking each other when a flow moves cores. The counters
cannot prove that every queue has drained. A continuous first transfer
can run entirely with the initial setting. A subsequent burst can use
what auto learned. For a known steady workload, compare fixed settings
with real traffic and watch latency as well as throughput.

When both layers qualify together, auto prefers the transport for a direct
plain tunnel and the tunnel interface for WireGuard or a fixed outer
source port. It avoids adding another hand-off where the other layer is
already steering. If several paths or networks share one physical queue,
a fixed choice wins over auto and `on` wins over `off`. `wanderlan perf`
shows the active mask as on or off alongside the setting. CPU counters
cover the whole box, so unrelated traffic can influence the choice.

RPS only touches cards with one receive queue, on a box with more than one
core, where nobody set it before; the old value comes back when the
setting goes back to `off` and when wanderlan stops or resets (after a
crash or a kill: by the cleanup, from `rps-before` in the state directory,
`/var/lib/wanderlan` or `--state-dir`; the log warns where it cannot be
written).

For each peer, wanderlan uses the interface of the route to that peer's
outer address, including any local address override. Check it with
`ip route get <peer>` on IPv4, where Linux chooses the source (the site's
published address may belong to a NAT router). On IPv6 use
`ip -6 route get <peer> from <source>` with the site's current source.
If the lookup gives no interface, that peer contributes no transport card
to `wanderlan perf` or to receive steering, even with `rps_transport = "on"`.

A transport that is a VLAN interface or a bond takes no RPS itself (the
kernel hands their frames on from the card they came in on, after its RPS):
`rps_transport` sets the cards below it, and `wanderlan perf` reports their
queues.
More queues
are better than RPS: in a Proxmox VM "Multiqueue" = number of vCPUs on the
network devices.

### Manual calibration

`wanderlan tune <site>` (or `t` on a peer) explicitly loads the link
for about 30–45 s per stage. It compares RPS settings on each end that
allows `auto`, first on the transport, then on the tunnel interface
[over the chosen transport setting](design-decisions.md#rps-tunnel-on-top).
Each box keeps a setting only if it receives at least 10% more across
all measured tunnels on the card and no tunnel loses more than 10%.
An inconclusive measurement leaves the previous choice in place.
A manual result takes precedence over passive decisions on that interface
while its measured tunnel is up. Changing the mode away from auto clears
the result, as does restarting the daemon. Fixed settings stay fixed.
The status and terminal UI show the calibration and its result.

**RPS on without the IRQ cores.** The core that takes the interrupts of a
card runs its NAPI poll: it takes every frame from the card and hands it
on. With RPS on over every core it also gets its share of the frames back,
on top of that. So where a card has interrupts of its own, `tune` measures
a third setting: RPS on over the cores without those that take them (the
IRQ cores).

* **The IRQ cores** come from the MSI interrupts of the card
  (`/sys/class/net/<card>/device/msi_irqs`), or without MSI from the lines
  of `/proc/interrupts` named after the card (a card of the SoC, as on a
  Pi). Each interrupt has its cores in
  `/proc/irq/<n>/effective_affinity_list`. An interrupt that comes rarely
  (the link state) does not count.
* **For a VLAN interface or a bond** the cards below it count; for a tunnel
  interface (`rps_tunnel`) the cards of its transport.
* **No third setting** for an interface without interrupts of its own (a
  veth; a card on USB, whose interrupts are those of the USB controller),
  nor where the interrupts go to every core or to none RPS uses. The
  calibration then measures off and on only, as before.
* **It takes longer:** the third round makes a calibration half as long
  again.
* **Kept** only where it brings at least 10 % more than what the card keeps
  without it, and no tunnel loses more than 10 %. Every tunnel of the card
  must have measured it.
* **irqbalance** may move the interrupts later; the setting follows them
  within 30 s.

`wanderlan tune`, the status and the terminal UI say
`RPS on without IRQ cores`; `wanderlan perf` names the cores it leaves out.

Packets are also split outside: a full Ethernet frame needs a path MTU of
1554 bytes (1500 + 18 Ethernet and VLAN + 8 VXLAN + 8 UDP + 20 IP; 1614
through WireGuard); on a smaller path every such frame becomes two
packets. TCP is clamped below that, UDP (streaming, games) is not. Where
the transport can take it (a LAN: jumbo frames on the switch, the Proxmox
bridge and the VM network device), an MTU of at least 1554 avoids it, 1614
for an encrypted tunnel (1574 and 1634 over IPv6).

`wanderlan perf` watches the box for a few seconds (best during a transfer
between devices behind the trunks) and names what limits it, with what
helps: the network work, hard
interrupts and steal time of each core, every drop it can see (the backlogs
of the cores, the transport, trunk and tunnel interfaces, fragments that
were never put together), full send queues of the cards of the transport
and the trunks (the requeues of their root qdisc), lost TCP segments of
the box, the receive queues, packet sockets for all protocols on the
transport or a trunk, one finding per interface (the kernel copies every
packet the box sends there for each, once for the sockets of a fanout
group; a DHCP client may keep one),
a tunnel through NAT that carries most of the traffic (its packets all go
to one queue and one core of the receiver; `rps_tunnel` spreads what comes
after the unpacking), an endpoint on the box itself
and the CPU type of a VM. The network work of a core is its softirq; with
traffic through WireGuard (at least 10 000 of its packets per second) also
the other kernel time, where WireGuard's workers encrypt, decrypt and send
(system calls of programs count there too). A core limits where it is at
least 85 % busy (neither idle nor waiting for I/O) and spends at least
half of its time on network work; from 80 % busy it nearly limits (a
hint). Of several such cores the busiest counts: one core limits while the
others have room or programs keep them busy, the CPU where the others are
as busy, mostly with network work, the host where its steal takes their
time. For one core perf names what moves the work: more queues. Where an
encrypted tunnel comes in (one flow, on one core, which takes it in and
decrypts a share like every core): more queues for the other flows of
that card, the endpoint off the box, RPS of the transport under
load, and `rps_tunnel` only for the work after WireGuard. Where
WireGuard's one send worker per tunnel holds the core, which more queues
do not spread: a plain tunnel where the way is private, or a faster CPU.
Where the system calls of a program fill it (before Linux 6.16 WireGuard
receives in softirq, not in a kernel thread): the endpoint off the box.
perf names split packets (IP fragments made and put together) and failed
reassemblies only while the tunnels carry traffic, fragments from 1 % of
the tunnel packets (or of WireGuard's, the more), failures from 10 in the
window: the fragment test after each path MTU measurement splits a full
frame each way, on an idle box too, and where the path loses fragments
the peer's test fails here three times per measurement.
`wanderlan speedtest <site>`
measures the throughput to a peer both ways: TCP between the boxes over
the transport network, and frames through the tunnel (full ones and,
where they are split, ones that fit), with the busiest core of the
receiver. The frames are untagged IPv4/UDP in 64 flows, like real traffic:
the bridge of the peer drops them at the tunnel port, they never reach a
LAN. The receiver counts them before, in a small BPF program on the
ingress of its tunnel interface that is there only while the test runs
(right before the program of wanderlan: a TCX link `wl_speed`, on
cls_bpf `tc filter show dev <tunnel> ingress`: `wl speed …`), so counting
costs it next to nothing; without BPF a
packet socket counts them. It looks at the count every 10 ms: the rate is
what arrived per second while the frames came steadily (from a fifth to
nine tenths of the sending time after the first one), and the busiest core
is that of the same time; what a full buffer on the way still lets through
after the sender stopped does not count. The frames are paced: at first
twice what TCP carried that way, twice as fast again while at least 90 %
of them arrive (the way takes more; three times at most, the last time as
fast as the sender can). Sent at the full speed of a fast card straight
away, a router or policer in front of a slower uplink can give way and let
through far less than it carries otherwise. The calibration measures TCP
each way first (2 s) for the same pace. A box sends test traffic for one
peer (TCP and frames towards it) for at most 300 s within 10 minutes, a
peer holds the RPS of a card here for its measurements at most 10 minutes
in a row (then the others get their turn), and the result of a peer's
calibration is kept here only right after it measured with it; a peer can
still say that RPS is worse for its tunnel than it is (it sends the
frames), which keeps RPS of that card off. Towards a client, start it on
the client (also `wanderlan tune`).

![Output of wanderlan perf: the load of the cores, the drops and the receive queues of a box, with what helps](screenshots/cli-perf.svg)

*`wanderlan perf`: what limits the throughput of this box, and what helps.*

A change to the datapath is measured with `scripts/bench.sh --ref <before>
--ref <after>` (two sites in Docker, see [Development](development.md)): TCP with one and
several flows, packets per second with small UDP datagrams in several flows
(offloads off, so that every packet costs what it costs), the CPU of every
core, and every drop on the way; per measurement it says whether the
difference stands out of the noise. `scripts/bpf-cost.sh` gives what each
block of the BPF programs costs per packet on the kernel of the box, in
both variants (through helpers and directly), and what the program of a
trunk port costs per frame on a veth pair without and with a tap (cloned
frames), as a filter of
cls_bpf and through a TCX link, round by round right after each other
(`--veth`: only that, to repeat it), and what the blocks of the pacer cost
per frame (`--pacer`: only that).
`scripts/bench.sh --ref . --ref . --access-a helper` compares the variants
on one build: A with `WANDERLAN_BPF_ACCESS=helper`, B as the daemon
decides. `scripts/compress-lab.sh` measures the
[compression](how-it-works.md#compression-between-the-wireguard-devices)
of an encrypted tunnel on and off (`IMAGE2=…`: an older version at one
end): per size of UDP datagram the bytes and packets on the path, the
datagrams a line of `--rate` Mbit/s carries, and the run time of the
programs of the WireGuard devices per packet.

The programs of every tunnel measure its TCP for the pacer of the
tunnels, a block each way: the data that leaves into the tunnel and the
ACKs that come back (`wanderlan kernel` says whether the kernel takes
them; where it does not, the tunnels run without them and the status says
why). They count only while the daemon asks for it; else a frame costs
one lookup. What they cost per frame, loaded as the daemon loads them,
the empty program subtracted (`scripts/bpf-cost.sh --pacer` on a laptop,
x86 of 4.8 GHz at most, kernel 7.3; measured in its low-power profile,
where the empty program takes 22 ns per run instead of 5, so these are
high):

| Frame | Through helpers | Directly |
|---|---:|---:|
| Data, a new segment | 525 ns | 453 ns |
| Data sent again | 607 ns | 559 ns |
| An ACK | 590 ns | 507 ns |
| An ACK with a SACK block | 846 ns | 731 ns |
| Not TCP | 197 ns | 170 ns |
| The tunnel not measuring | 30 ns | 31 ns |

About half of that is the hardening against Spectre that the verifier
puts into the programs of a process without CAP_PERFMON, as the daemon
is: with it, directly, data costs 201 ns, an ACK 216 ns and an ACK with
SACK 429 ns. The prototype of the controller, loaded as root, took 303 ns
for data, 306 ns for an ACK and 523 ns for an ACK with SACK. On a
Raspberry Pi 4 or a NanoPi R2S the blocks are not measured yet: an
estimate of 4 to 6 times that gives about 2 % of a core at 250 Mbit/s.
The table is of the blocks before they gave the data departure times and
rewrote the windows of the ACKs; what a tunnel costs where the box acts
on it (a time per frame, a window and its checksum per ACK) is not
measured yet.

**The pacer on many cores.** Each tunnel's control is a map of its own
that the daemon rewrites once per tick, with a barrier after it, so no
program reads it torn. The pacer's counters are per CPU, per tunnel and
lane, and the daemon sums them; one add per packet is left shared, the
lane's bytes in flight. What a block costs from several cores at once,
all on one tunnel, each with its own connection
(`scripts/bpf-cost.sh --threads`, ns per run, host 7.3, 16 cores):

| Threads | ACK sent again, before | after | Segment sent again, before | after |
|---:|---:|---:|---:|---:|
| 1 | 222 | 260 | 196 | 228 |
| 2 | 514 | 350 | 350 | 229 |
| 4 | 775 | 403 | 391 | 276 |
| 8 | 1713 | 295 | 1093 | 229 |
| 16 | 4788 | 291 | 3163 | 250 |

Before, the cost grew 7.7 and 5.6 times from 1 to 8 threads; now it stays
within 1.13 times. One thread pays 30–40 ns more, for the two more lookups.

The pacer's `fq` stays the root of the tunnel's device, which has one TX
queue: every frame of the tunnel takes its lock, and one core at a time
sends what leaves it (for an encrypted tunnel with WireGuard's work of
handing off each segment). An `mq` with an `fq` per TX queue is not
built, for three reasons. Bulk TCP comes as GSO frames, so the lock is
taken once per 20 to 45 segments; by estimate the one sending core binds
at about 4 to 6 Gbit/s of encrypted traffic in one tunnel, about what
WireGuard carries per peer on a fast x86 (see below). The number of TX queues of
a device is fixed when it is made, so every existing tunnel would keep
one until it is made anew. And lanes already move WireGuard's work to a
worker per lane. In the bench (`scripts/bench.sh --ref . --ref .
--budget-a off --encrypt-a --encrypt-b --flows 8 --rounds 3`, two sites
in Docker on a laptop of 16 cores, both tunnels encrypted, A with the
pacer off, B with it on) the pacer cost no case anything that stood out
of the noise: TCP with 1 flow 1.12 against 1.21 Gbit/s, with 8 flows
0.98 against 1.48, reverse 1.23 against 1.09 (not significant), small
UDP packets within the noise. One core carried WireGuard's worker and
was busy to 96–99 % in both, so the bench measures that core, not the
pacer's lock; the gains of B are the lottery of that core (see
[Encrypted and plain tunnels](#encrypted-and-plain-tunnels)) more than
the pacing.

`scripts/vm-bench.sh` measures in VMs on KVM like a Proxmox setup (QEMU in
a container, virtio-net with vhost; one queue, receive rings of 256 and the
CPU model `qemu64` unless `--queues`, `--vcpus`, `--rx-ring 1024` or `--cpu
host` say otherwise; with `--endpoint-on-box` the receiver is the box
itself) and shows where packets are dropped: in the backlog of a guest, at
its interfaces, or at the tap of the host when a guest does not keep up.

## TCP of the box itself

`tcp_congestion` (`wanderlan settings tcp-congestion bbr|system`, Settings
`8`) sets the congestion control with which the box itself sends over TCP:
the TCP measurement of `wanderlan speedtest`, the sync between the sites,
iperf3 or a service run on the box. It paces what the box sends; what
comes to the box, its sender paces (a PC that uploads to a service on the
box keeps its own). It does nothing for the devices behind the trunk: the
box carries their frames over UDP, their TCP is their own, and a PC behind
a box gets no faster by it (BBR on the PC itself would change its
uploads).

* **What BBR does:** CUBIC, the kernel's own default, cuts its window to
  70 % at each loss (once per round trip with losses) and grows it back
  slowly; where a provider drops early (a policer, a small buffer), one
  connection rarely reaches the line. BBR measures the rate of the
  bottleneck and the round trip and sends at that rate; a loss alone does
  not slow it down, so one connection fills such a line. On a clean line
  both fill it.
* **What changes:** `bbr` (the default) sets the default of the network
  namespace wanderland runs in, normally the host's
  (`net.ipv4.tcp_congestion_control`), where the kernel has BBR (module
  `tcp_bbr`, which the kernel loads when the daemon sets it). Every
  connection the box opens afterwards takes it, and every connection it
  accepts afterwards: a listener that did not choose one itself gives each
  connection the default of the moment it comes in, so a service in that
  network namespace need not restart. A connection keeps what it started
  with, and a program that sets its own (`iperf3 -C cubic`) keeps its own.
* **Containers:** a container or service with a network namespace of its
  own (Docker without `--network host`, LXC, `PrivateNetwork=`) took the
  host's default once, when it was made. One made before keeps its own
  until it is made anew; one made while wanderlan has set `bbr` (also at
  the boot, by the order of the services) keeps `bbr` after the value
  before came back. A container that must have another sets it itself
  (`docker run --sysctl net.ipv4.tcp_congestion_control=cubic`).
* **Only the kernel's own default is replaced:** the one the kernel was
  built with (`CONFIG_DEFAULT_TCP_CONG`, `cubic` on nearly every kernel),
  and not where a sysctl file sets it (`/etc/sysctl.d`, `/etc/sysctl.conf`
  and the like). Another value someone chose on the box (`htcp`, `reno`,
  or `bbr` already) stays, and the status says so. A `cubic` set by hand
  (`sysctl -w`) looks like the kernel's own: wanderlan leaves it while it
  runs, but its next start sets `bbr` again. Whoever wants CUBIC sets
  `system`, or writes it into a sysctl file.
* **Given back:** the value before is written down first
  (`tcp-congestion-before` in the state directory, with the boot and the
  network namespace; where it cannot be written, nothing is set) and comes
  back with `system`, a reset, and when wanderlan stops (after a crash or a
  kill: by the cleanup or the next start); not where someone changed it
  since. A box with several networks keeps its own while one of them has
  `system`.
* **Where it cannot:** without `tcp_bbr` (`wanderlan kernel`: "BBR for the
  TCP of the box"; `modprobe tcp_bbr` where the daemon may not have it
  loaded), where `/proc/sys` is read-only (a container), or in a network
  namespace of its own where the host does not allow `bbr` (the host's
  `net.ipv4.tcp_allowed_congestion_control`), the box keeps its own; the
  log says it once, and the status.

`wanderlan status` shows it: `TCP congestion control of this box: bbr (set
by wanderlan; was cubic, back when it stops)`. `wanderlan speedtest`
names the congestion control of the sending box in the TCP row (`912.4
Mbit/s with bbr`): each box sends with its own. A peer of an older version
names none for its row (`<peer> → here`); where the two ways sent with
different ones, the test says so instead of blaming the uplink.

## Encrypted and plain tunnels

An encrypted tunnel costs CPU on both boxes: WireGuard encrypts and
authenticates every packet (ChaCha20-Poly1305, in the kernel). It encrypts
and decrypts on every core, but each peer, and so each tunnel or, where
it has [lanes](how-it-works.md#wireguard-lanes), each of its lanes, has
one worker that sends its packets in order and one NAPI instance that
takes them in, each on one core at a time: more flows in one peer do not
make it faster (one peer stays at about 5 Gbit/s from 1 to 32 flows on a
server with 32 cores, Netdev 0x18), more peers do (more tunnels, or the
lanes of a tunnel, over which its flows spread). The kernel picks the
core of each peer's worker by a count of the peers made on the box, not
by load, and on a CPU with performance and efficiency cores that can swing
the rate of a tunnel. In our bench that made a tunnel from 20 % slower to
25 % faster, but there both sites ran on one laptop and that core also
carried the whole way to the other site; between two boxes the worker
only sends the packets to the card. `wanderlan perf` counts the time of
WireGuard's workers in the network work of the cores and says whether one
core limits or all of them. What WireGuard in the kernel carries
by published measurements (not ours; TCP with full frames, a path of 1500
bytes), as a guide to what an encrypted tunnel without lanes, or one
lane of a tunnel, can carry at most:

| Box | WireGuard in the kernel |
|-----|------------------------------|
| x86 | about 5 Gbit/s per peer on a server CPU of 2.4 GHz, up to about 10–12 on a fast desktop CPU; with one flow as with many |
| Raspberry Pi 5 | 2.6–3 Gbit/s |
| Raspberry Pi 4 | 0.7–0.9 Gbit/s |
| NanoPi R2S (RK3328) | 0.25–0.3 Gbit/s |

The VXLAN inside costs against WireGuard alone on the same path: the
kernel's WireGuard takes no GSO for tunnels, so it gets every segment of
the VXLAN tunnel on its own and encrypts and hands off each one by itself
(TCP straight through WireGuard comes in batches of about 45). In our
bench (two sites in Docker on one laptop) that cost about 20–25 % where
the way between the sites ran on cores of its own, 13 % where the worker's
core carried it too. There an encrypted tunnel of wanderlan carried within
a few percent of the same VXLAN in WireGuard built by hand; `wanderlan
speedtest <site>` measures what a tunnel carries between two boxes.

A plain tunnel carries what VXLAN carries on the box, with the offloads
of the cards (see [below](#hardware-acceleration)): in a LAN that is
private already, or through an existing VPN (which encrypts the packets
anyway: WireGuard inside WireGuard encrypts twice), a plain tunnel is the
faster choice. `wanderlan invite --plain` makes one, `wanderlan encrypt
<site> off` switches one (see [Encryption](concepts.md#encryption)).

**Overhead.** An encrypted tunnel carries up to 129 bytes more than the IP
packet in its frame over IPv4, up to 149 over IPv6 (a plain one 54 and 74):
the outer IP and UDP headers, 32 bytes of WireGuard, the VXLAN tunnel
inside, over IPv4 between the inner addresses (54), and 0 to 15 bytes of
padding: WireGuard fills what it encrypts up to a multiple of 16 bytes, but
never beyond the MTU of its device. The WireGuard device has an MTU of 1554
(a full frame in VXLAN over IPv4, which gets no padding), the VXLAN tunnel
inside 1500 as every tunnel. What a tunnel loses of the path so depends on
the path MTU: on a path of 1500 bytes the MSS is 1346 instead of 1406 (over
IPv6 1314 instead of 1386); a full frame needs a path MTU of 1614 (1634
over IPv6) not to be split. The MSS clamping, the splitting of packets and
the speed test count the padding exactly, the shaper the most (129 and 149)
for every packet.

<a id="bytes-per-packet"></a>**Bytes per packet**, by what a packet carries, on a path of 1500 over
IPv4 (what each byte on the path brings of payload decides what a line
carries; the bytes of Ethernet around a packet, 38 on a wire, come on
top of all alike):

| What | Headers on the path | Payload | On the path | Payload share |
|------|---------------------|--------:|------------:|--------------:|
| TCP between the two boxes outside the tunnel (to compare) | IP 20, TCP 20, timestamps 12 | 1448 | 1500 | 96.5 % |
| TCP through the [lane relay](how-it-works.md#the-lane-relay), a segment of a leg between two boxes from 1.4.0 on | IP 20, UDP 8, WireGuard 32; inside IP 20, TCP 20 (the MPTCP option [stays at home](how-it-works.md#the-legs-packets-without-the-mptcp-option)) | 1400 | 1500 | 93.3 % |
| TCP through the [lane relay](how-it-works.md#the-lane-relay), with a peer of 1.3.28 to 1.3.31 | IP 20, UDP 8, WireGuard 32; inside IP 20, TCP 20, MPTCP 28 (DSS: data ACK, mapping) | 1372 | 1500 | 91.5 % |
| the same with 1.3.27 and older | as above, timestamps 12 | 1340 | 1480 | 90.5 % |
| TCP the relay does not take (MSS 1346) | IP 20, UDP 8, WireGuard 32; VXLAN inside 54 (IP 20, UDP 8, VXLAN 8, Ethernet 14, VLAN tag 4); IP 20, TCP 20, timestamps 12 | 1334 | 1500 | 88.9 % |
| UDP in a frame that fits (1404 bytes) | as above, UDP 8 | 1358 | 1500 | 90.5 % |
| the same [compressed](how-it-works.md#compression-between-the-wireguard-devices) (1.3.28) | VXLAN inside 40 (IP 20, its compressed header 20), UDP 8, WireGuard's padding 14 | 1358 | 1500 | 90.5 % |
| the same short, by the [table](how-it-works.md#the-table) (1.3.29) | VXLAN inside 22 (IP 20, kind and index 2), UDP 8, no padding | 1358 | 1468 | 92.5 % |
| UDP of 64 bytes (a call, a game) | VXLAN inside 54, IP 20, UDP 8, WireGuard's padding 14 | 64 | 220 | 29.1 % |
| the same compressed (1.3.28) | VXLAN inside 40, IP 20, UDP 8, padding 12 | 64 | 204 | 31.4 % |
| the same short, by the table (1.3.29) | VXLAN inside 22, IP 20, UDP 8, padding 14 | 64 | 188 | 34.0 % |
| a ping of 56 bytes, compressed (1.3.28) | VXLAN inside 40, IP 20, ICMP 8, padding 4 | 56 | 188 (204 without) | 29.8 % |
| the same short, by the table (1.3.29) | VXLAN inside 22, IP 20, ICMP 8, padding 6 | 56 | 172 | 32.6 % |
| UDP in a full frame (1514), split by the box | two packets as above, each with its own IP header | 1472 | 1500 + 268 | 83.3 % |
| the same [split between the boxes](#split-between-the-boxes) (1.3.30) | the VXLAN packet of 1554 in two parts, an IP header of its own on the second, each a WireGuard packet | 1472 | 1500 + 204 | 86.4 % |
| the same fragmented outside, where fragments pass | one packet of 1614 in two fragments | 1472 | 1500 + 134 | 90.1 % |
| the same with [the rest in the next packet](how-it-works.md#the-rest-in-the-next-packet) (1.4.0), under load | 16 frames in 17 packets of WireGuard; VXLAN inside 22 per frame, 24 per packet (IP 20, bundle 4) | 1472 | 1592 on average | 92.5 % |
| an ACK of a leg (no SACK) | inside IP 20, TCP 20, MPTCP 12, padding 12 | 0 | 124 | |
| an ACK of TCP in the VXLAN tunnel | 54 inside, IP 20, TCP 20, timestamps 12, padding 6 | 0 | 172 | |

The compression of the VXLAN packets (all but TCP, between boxes that
both decode) leaves 14 bytes out of each; WireGuard pads what it encrypts
to a multiple of 16, so a packet is 16 bytes shorter on the path or as long
as before, 14 on average, and a full one gains nothing (the box splits at
the same size, WireGuard pads the 14 back): it counts for small packets.
With the [table](how-it-works.md#the-table) (1.3.29) a packet of a
conversation that has its entry leaves 32 bytes out (a frame with a tag):
two of WireGuard's steps of 16, so it is exactly 32 bytes shorter on the
path at every size, a frame that fits too.
Over IPv6 outside every packet through WireGuard carries 20 bytes more of
header, and a leg segments at 1420 (1352 bytes of payload in 1500; 1.3.27
took 1328 in 1488). A full frame is
the costly case for UDP that the devices send at 1500 (TCP is clamped to
fit): beyond the second packet's 268 bytes, each frame is two packets for
WireGuard to encrypt and the line to carry, and is lost where either is
lost (between two boxes of 1.4.0 a stream of them is 17 packets for 16
frames). What the boxes send themselves is next to nothing beside that: the
control probes (a request of about 210 bytes and its reply of 122, every
5 s per peer, up to five a second while the lane relay's cap measures),
WireGuard's keepalives (60 bytes every 25 s from an idle client), the
path MTU probes (two every `mtu_probe_interval`) and a header of 96 bytes
per split of the lane relay: under 15 kbit/s per peer, 0.02 % of a line
of 100 Mbit/s.

**What the bundling costs the boxes.** CPU time per datagram of 1472 bytes
through the tunnel, of the whole box, with [the rest in the next
packet](how-it-works.md#the-rest-in-the-next-packet) and with the kernel's
fragments between the boxes (`WANDERLAN_BUNDLE=0`): two virtual machines
with 4 vCPUs (Debian 13, kernel 6.12) on a laptop, 3 rounds in turn:

| Offered | Sender, bundled | Sender, fragments | Receiver, bundled | Receiver, fragments |
|---:|---:|---:|---:|---:|
| 100 Mbit/s | 33 µs | 30 µs | 21 µs | 29 µs |
| 200 Mbit/s | 23 µs | 23 µs | 16 µs | 27 µs |
| 400 Mbit/s | 14 µs | 19 µs | 11 µs | 19 µs |

The programs take some 1.4 µs per datagram on either side where the kernel
fragments outside of them, but WireGuard encrypts, sends and decrypts 17
packets where it had 32.

**On a line like the uplink of a mobile cell** the datagrams of one flow that
were lost, bundled and with the split of 1.3.30, both at once on the same
line in the lab: 60 to 70 Mbit/s (another rate every 0.2 s), 25 to 28 ms, the
data handed on in blocks of 1 ms, every tenth of them sent again 8 ms later
but where the table says otherwise; the mean of 3 runs of 10 s (2 for the
sender woken every 15.6 ms):

| The line | Offered | Bundled | 1.3.30 |
|---|---:|---:|---:|
| in order | 40, 50, 55 Mbit/s | 0.00 % | 0.00 % |
| in order, no block sent again, a sender woken every 15.6 ms | 60 Mbit/s | 0.00 % | 5.24 % |
| the late blocks out of order | 40 Mbit/s | 0.00 % | 0.05 % |
| | 55 Mbit/s | 0.00 % | 1.33 % |
| no block sent again, every tenth packet up to 8 ms late | 40 Mbit/s | 0.00 % | 0.00 % |
| | 55 Mbit/s | 0.00 % | 2.54 % |
| 0.2 % of the packets lost | 55 Mbit/s | 0.39 % | 0.40 % |
| 20 Mbit/s for 0.3 s, every 2 s on average | 40 Mbit/s | 4.66 % | 4.01 % |
| | 55 Mbit/s | 7.46 % | 7.21 % |

60 Mbit/s of such datagrams need 66 Mbit/s of the line bundled (with the
Ethernet header), and 71 split. The bundled ones that were lost had a packet
lost on the line, every one of them; the split ones on the lines that reorder
all arrived and were given up by the kernel (more than 64 fragments later).
**A known limit:** where the rate of a line falls far below what is sent for
a moment (the last two rows), bundling loses somewhat more than the split
does. The queue that runs full drops whole packets, and one of a bundle
holds parts of two frames. Nothing in the boxes makes up for it; a shaper
([`shape`](configuration.md)) below the rate the line keeps avoids the drops.

<a id="split-between-the-boxes"></a>**Full frames split between the
boxes** ([how](how-it-works.md#mtu-and-mss)) are what an encrypted tunnel
sends where its path loses fragments and, since 1.3.31, all the time where
it has several lanes: its lanes depend on no fragments of the path
([why](how-it-works.md#lanes-and-fragments)). (Between two boxes of 1.4.0
they go with the rest in the next packet instead, above.) Against one
WireGuard packet in two fragments, on a path that carries those, a full
frame costs 70 bytes more on the line (1704 for 1634, 4.3 %: the second part
has headers of WireGuard and IP of its own), and both boxes encrypt, decrypt
and pass on two packets for one. Between two VMs of 4 vCPUs, one lane, 400 Mbit/s of
datagrams of 1472 bytes, both ways of it took the same CPU within the
spread of ten rounds (11 µs per frame at the sender, 22 at the receiver: the
kernel cuts and puts together once per frame with either). Beyond what the
VMs carried (2 Gbit/s offered) the sender took about a quarter more, and
1.55 Gbit/s arrived where 1.75 did in fragments (other work on the same
computer, so these two are rough). Where a part is lost the frame is lost,
with either.

**The speed test** measures both: TCP between the boxes over the
transport network (the line; its bytes go on a connection of their own
beside the encrypted control channel, so a small box measures
its line and not encryption in user space), and the frames through the
tunnel, which go through WireGuard where the tunnel is encrypted. Where
the tunnel carries much less than TCP, with the busiest core of a box near
100 %, the encryption is the limit: a plain tunnel, or a faster box.
Where an encrypted tunnel has a shaper (`shape` with `[priority]`), `auto`
takes the rate of the tunnel, so it fits what WireGuard carries. Much less with lost frames and no core near its limit:
WireGuard's UDP packets get lost on the way while TCP gets through (see
[Troubleshooting](troubleshooting.md), slower than expected).

## The send limit

Some lines do not queue what is too much: they drop it, and a few seconds
at full rate can take the whole line down for a moment, the tunnel with it.
The queue the lane relay keeps short (`relay_queue`) does not help there,
as there is none. What helps is to send a little less than the line
carries. `shape` does that for an encrypted tunnel:

| `shape` | |
|---|---|
| `off` (default) | no limit, and nothing of it is loaded |
| `90mbit` | never above that rate |
| `auto` | learned in running traffic: just below the rate above which the path drops |

Set it for the box, or for one tunnel:

```
wanderlan settings shape site2 auto
wanderlan settings shape site2 90mbit
wanderlan settings shape site2 default
```

It limits what this box sends, its upload. For the other way set it at the
other end.

**What it counts.** Everything the box sends into the tunnel, over all its
lanes together, as the IP packets of WireGuard on the path: the lane
relay's connections, UDP, TCP the relay does not split, small packets with
their whole overhead. Each counts with the size it leaves with: the relay's
packets without the MPTCP option, where they [go without
it](how-it-works.md#the-legs-packets-without-the-mptcp-option), full UDP
frames with [the rest of one in the packet of the
next](how-it-works.md#the-rest-in-the-next-packet). A rate of 100 Mbit/s on the line is therefore about
98 here for full packets on Ethernet (which adds its header to each), and
about 90 of TCP data.

**Who waits.** Every packet gets a time at which it leaves, and fq on the
WireGuard devices keeps it until then. What takes less than its share goes
at once: a ping, a call, the start of a connection, acknowledgements. The
bulk gives way to it. The relay's connections are held back where they
begin, in their sockets: TCP sees a slower line, not a loss. What the box
only passes on (UDP, TCP that is not split) has a clock of its own, so it
does not wait for what the relay has waiting; where both want all of the
limit, each gets half. The longest waits at the limit:

| | |
|---|---|
| small flows (ping, call, acknowledgements) | none |
| UDP, TCP that is not split | 15 ms, then dropped |
| the relay's connections | 100 ms; with many connections the time four packets of each take, 500 ms at most |

(Below about 9 Mbit/s a few packets take longer than 15 ms, and may wait
that long.)

So UDP that comes in bursts has all of the limit, as long as a burst takes no
longer than those 15 ms at it. (iperf3 on Windows sends every 15.6 ms what is
due by then: at 100 Mbit/s it loses nothing up to the limit.) What a longer
burst has beyond that is dropped.

**How `auto` learns.** Every packet into the tunnel carries the number of the
134 ms it left in (inside WireGuard, in bits of the headers that nothing else
uses: the DSCP of a packet stays as it is), and the peer counts what arrives of
each number. While
a tunnel is busy, the box asks the peer ten times a second for those counts.
What is missing of a number once everything had the time to arrive was lost,
and nothing else: a packet that comes late, on another lane or behind others,
is counted to its own number whenever it comes. How long that may take is
learned too (0.3 s at least, 1.6 s at most). From that:

* Loss that goes on means too much was sent, until shown otherwise. The limit
  becomes 1 % less than what arrived while the path dropped. Where what was
  missing comes after all, the limit goes back at once.
* A full buffer also drops when the tunnel happens to send little for a moment.
  So a loss counts as one at any rate only where every moment loses about the
  same share, or once the tunnel sent less than what came out before and still
  lost as much.
* Then it looks whether the loss went. If it did, that is the limit. If as
  much is lost at a lower rate, the rate was not the reason (a mobile cell
  loses some packets at any rate): the limit goes back to what it was, and
  that share counts as the path's own from then on.
* The first limit of a path may be far too low: the bursts a transfer begins
  with overflow a small buffer long before the line is full. It is no less than
  half of the most that arrived, and the first try for more comes at once and
  asks for up to twice as much, until one shows what the line carries. What is
  still lost at it counts as the path's own only where much less is sent than
  before; else the limit goes down further.
* Loss while the tunnel sends less than half of what the path is known to carry
  does not come of the rate: the ACKs of an upload the other way are little, and
  a mobile cell loses some of them for a moment. It makes no limit, unless the
  path shows that it carries that much less by now. That shows at once where a
  queue of 80 ms stands beside the loss, and by how packets are lost: a full
  buffer lets the same through whatever is sent, so all that is too much is
  missing, as much in every round of a steady stream and one more with every
  packet more. By chance a share of what is sent is missing, and it scatters.
  Where neither shows, the loss has to go on for 5 s. What counts is what was
  sent where it was lost, not before or after it: a loss is known late, and a
  download that just ended says nothing of the ACKs that follow it. For a tunnel
  that gets more than ten times what it sends the queue does not count, as it may
  be that of the upload, and the same holds while no limit is known. Where
  such a tunnel sends nothing but ACKs, less than 10 % of them are lost and no
  queue of 80 ms stands on their way, no limit comes of it however long it goes
  on: ACKs do not slow down, so where the path carried less than they take, more
  of them would be missing. What they lost counts as the path's own as soon as
  twice as much gets through, in the next transfer.
* A limit that was cut for so little traffic, or for a loss with no queue beside
  it, may be far too low: the loss may have ended by itself. So it goes back up
  to what it was at once, first to twice the rate, then to four times of it.
  Where one of these steps does not arrive, the path is still slow, and the
  tries go on in small steps until a larger one arrives whole. What came late by
  the queue of the slow time holds up no step: each is judged by the delay it
  makes itself. The windows of the relay's legs grow with each step.
* Loss that comes and goes by itself looks as if a lower limit had helped.
  Nothing is done for a loss that ended while the tunnel sent as much as
  before, and where it comes back at the limits found for it, after the
  third time the limit goes back to what it was before the first. A loss that
  goes on at more than a few per cent is looked at with a lower limit every
  time, whatever the path lost before.
* At the limit and without loss it tries a little more, 2 % first, then 4 %,
  then larger steps as long as each arrives whole: 5 s after the last change, up
  to 15 s apart once it keeps finding the same edge. A large step counts only
  where that much more comes out at the other end at once: a deep buffer on the
  line takes far more than the line carries for a while. So it follows a line
  that gets faster. One that gets slower drops, and the limit follows within a
  second or two. Where the traffic pauses during a try, the steps that arrived
  whole before hold.
* A rate that it found twice at about the same place (within 6 %) it trusts.
  Where the delay did not show that edge, only a loss, a deep buffer hides a
  step that is too large until much is lost. There the next tries go over the
  rate by 4 % at a time, a second each, and grow faster only from 10 % above it.
* Connections that pause after a loss send little for a moment. What arrives
  then says nothing about the line, so it does not count.
* A deep buffer takes what is too much for a long time without a loss. The
  questions pass such a queue on many lines, so their time does not show it, but
  the counts do: what left before a question and had not arrived when it came.
  Where that takes 80 ms or more at its least over 2 s, the limit goes down by
  6 % at most, and no try begins. The least counts, not the mean: a delay that
  moves by itself is next to nothing at times, a queue that stands is not. Where
  it stays after the tunnel sent less for a moment, the packets just take that
  much longer than a question on this path, and nothing more is made of it. That
  never makes a first limit.
* Far below what the path has carried before, or at a limit it only knows
  from an earlier run, the tries come every 2 s and grow faster, until a loss
  shows that the path carries no more.
* A longer delay alone makes no limit. It ends a try, or lowers a limit, only
  where it grows by more than it does anyway on this path.
* An outage (no answer and no packet comes back from the peer): where the
  tunnel was at its limit, or lost before it, that was too much as well, and
  the limit is 5 % less until a try shows more. After any outage the tunnel
  starts gently: 70 % of the last good rate for 2 s, then more, up to all of
  it 4 s after the path is back. That holds from the first packet on, as it
  is set while the path is still dead. A rate of your own is not lowered; it
  holds from the first packet after an outage too.
* While it knows nothing there is no limit. What it learned is kept for the
  next start, for 7 days (`send-limits.json` in the state directory; what a
  version learned another way is not used). The next start goes by the rate it
  trusts, not by a lower one that was found once just before the end.

It needs the peer's answers: one of an older version gives none, and one whose
kernel refuses the program that counts says so. The tunnel then has no limit
(the status says why). During a speed test or a
calibration through the tunnel there is none either.

**Several tunnels on one upload.** Two tunnels, each below its own limit,
can together be more than the line carries. With `auto` they notice: where
tunnels lose at the same time, or one finds the line full while a smaller one
may want more, what they get through together is shared out, the same to each
that wants it. A new tunnel has its share a few seconds after it starts, and
what one leaves the others take over after 1 to 4 s. A try for more that the
other tunnels give way to is taken back. Often only a new tunnel loses, as the
even stream of the one at its limit leaves its bursts no room. Then the one
that sends most gives it some for a moment: where the loss goes, they share an
upload, and it stays so; where it does not, that has its limit back at once,
and is left alone for 2 minutes. **Rates of your own do not know of each other**: keep
their sum below what the upload carries (two tunnels on 100 Mbit/s: 49 each),
or use `auto`. Other traffic of the box and of the site on the same line is
in no limit; leave room for it in a rate of your own.

**With the other parts.** `relay_queue` looks at the waiting time and
shortens a queue on the path, the send limit looks at loss: on a line with a
deep buffer the first acts, on one that drops the second, and where both
could, the limit keeps the line from filling, so there is no queue left to
shorten. Where the line falls below a limit of your own the queue is there
again, and `relay_queue` takes it away: in the lab (`47mbit`, a line that
falls from 50 to 25 Mbit/s, 60 ms without load) a ping beside one connection
was back at about 95 ms after 2 s, at 24.2 Mbit/s, and beside four after 2
to 4 s. In the first 20 s after such a fall it can rise again in single
seconds, to 180 ms there. The pacer of the tunnel (the loss budget) paces
the connections the relay does not split, and takes the limit for the line.

**If the daemon ends** or hangs, the limit ends with it, after 3 s at the
latest.

**Measured** in the lab: an upload of 100 Mbit/s that drops what does not fit
100 KB, a round trip of 20 ms, four lanes, the lane relay on. Each cell:
Mbit/s of data, pings lost beside it, the median ping and the one 99 % stay
below.

| | `off` | `98mbit` | `auto` |
|---|---|---|---|
| one connection | 88, 2.4 %, 28 and 29 ms | 88, 0 %, 20 and 21 ms | 89, 0.1 %, 20 and 28 ms |
| 60 connections | 74 to 78, 4.0 %, 28 and 29 ms | 89 to 90, 0 %, 21 and 27 ms | 89 to 90, 0.2 %, 21 and 28 ms |
| one connection, 30 Mbit/s of UDP | 61 + 28, 1.6 % | 59 + 30, 0 % | 57 + 30, 0 % |
| one connection, 150 Mbit/s of UDP | 0 + 90, 0 % | 44 + 45, 0 % | 44 + 45, 0 % |
| two tunnels, one connection each | 88 and 1, 4.2 % | 45 and 44, 0 % (49 each) | 45 and 43, 0.1 % |
| one connection, 1 % lost by chance | 89 | 87 | 88 |

Of what was sent the line dropped 13 % (one connection) to 34 % (60) without
a limit, 0.1 % or nothing at 98 Mbit/s, and 0.2 to 1.6 % with `auto`, most of
it at the start, while it did not know the limit yet, and in its tries.

60 connections get what 4 do, in each of ten runs: 89.0 to 90.3 Mbit/s and 88.3
to 88.9 at `98mbit`, 22.2 to 22.7 and 22.3 to 22.5 at 24.5 Mbit/s on a line of
25 (with `auto` there 21.8 to 22.2). On that slow line their first 10 s bring
only half to 70 % of it: the lanes of each connection have to settle first.
For this the relay's connections hold half a second of the rate at most
([The legs' cap](how-it-works.md#the-lane-relay)).

`auto` has the limit of a new path after 5 to 15 s of traffic. After the line
went from 50 to 100 Mbit/s it was there 5 to 12 s later in 18 cases (it waits up
to 15 s for the next try, and goes up in small steps first), after the way back
within 2 s.

Lines that are harder to learn, both ways loaded at once, the means of three
runs each with 1, 4 and 60 connections (Mbit/s of data, one way):

| | `off` | a rate 2 % below the line | `auto` |
|---|---|---|---|
| 100 Mbit/s, 100 KB, an outage of 3 s | 42 to 80 | 80 to 81 | 78 to 80 |
| 100 Mbit/s, a delay that swings by 80 ms and changes the order | 63 to 80 | 80 to 84 | 73 to 85 |
| the same with 50 Mbit/s | 25 to 40 | 42 to 43 | 35 to 41 |
| 50 Mbit/s, for 25 s 100, then 50 again | 36 to 61 | 43 to 44 (49 Mbit/s) | 50 to 56 |

So a rate of your own is the better choice where you know what the line
carries and that stays the same: it loses next to nothing and keeps the delay
low. `auto` is for a line you do not know, or one that changes.

**Known limits:**

* Where the delay of the line swings by much (a mobile cell), `auto` may take up
  to a minute to find that the line got faster: it cannot tell soon there
  whether a step was too far.
* On a line that loses about 3 % by chance, a transfer that begins with bursts
  may stay slow for its first 10 s: `auto` takes their loss for that of the line
  being full until it has looked.
* Where a limit is taken away in a transfer (`shape` set to `off`, or the daemon
  ends), packets that wait still leave at their time, and the next ones of the
  same connection may go ahead of them, once. Nothing is lost by that, and TCP
  puts them in order again.
* On a path with a round trip below about 3 ms a line with a small buffer can
  still lose packets just below its rate, with much TCP and UDP at the same
  time. The kernel sizes what a connection hands over at once by the smallest
  round trip it saw in the last 5 minutes: below about 0.5 ms up to 64 KB, which
  is 5 ms of a line of 100 Mbit/s, then less and less, and from about 3 ms on
  nothing more than usual. In the lab (`98mbit` on a line of 100 with a buffer
  of 8 ms) 0.8 % were lost at 0.1 ms and 0.07 % at 2 ms.
* The same happens where the path was that short and then got longer. The relay
  keeps some connections to the peer open and waiting, and those that were
  opened on the short path still count with it. In the lab, where the round trip
  went from 0.1 to 20 ms just before the transfers began, 1 to 4 % were lost for
  as long as they lasted. New transfers are free of it once the waiting
  connections from before are used up (2 to 8 per peer). It did not show where
  the round trip went from 10 to 40 ms, nor with 30 and 60 ms in turns.
* Where many connections begin in the same moment as the UDP (60 in the lab),
  about 1 % can be lost in their first seconds, and about 0.3 % once where the
  UDP begins beside 60 connections that run.

**What it costs.** About half a microsecond for each packet handed to
WireGuard (one of up to 64 KB for TCP) on a desktop CPU: at 1 Gbit/s 1.3 %
of a core. The receiving box's relay gets its data in smaller pieces, which
took 6 % of a core more there. Without a limit set nothing of it is loaded.

`wanderlan status` says what holds (`shaper: send limit 98mbit (learned:
just below what the path carries); 0 packets dropped; the longest wait: the
relay's connections 15 ms`), the log what `auto` found.

## Test labs in VMs (Proxmox)

Measure between devices behind the trunks, the way the sites will be
used. During such a transfer `wanderlan perf` on both boxes names what
limits them; `wanderlan speedtest <site>` measures the tunnel between the
boxes alone; `wanderlan tune <site>` measures RPS off and on again. The
numbers below come from our lab: two sites in Proxmox VMs on one host (4
vCPUs each, one queue per network device) with an encrypted tunnel
between them.

* **The endpoint behind the trunk, not on a site**: an iperf3 on a box
  itself costs it every segment twice (as router and as endpoint), and the
  box shares its cores with it. With the iperf3 server on the receiving
  site, its one receive queue carried 217k packets/s at four flows, the
  tunnel and the return trip; moving only the server off the busy vCPU
  gave 22 % more (1409 instead of 1158 Mbit/s) and 10 % more with one
  flow (699 instead of 637). `wanderlan perf` names an endpoint on the
  box.
* **fq on the test senders**: `tc qdisc replace dev <nic> root fq`, or
  `net.core.default_qdisc=fq`, on the devices that send (not on the
  boxes). The bursts of a sender without pacing can be lost in the host
  before they reach wanderlan (in the lab 63-177 segments in 15-19 bursts
  per run of 10 s), and CUBIC slows down hard at every single drop: fq
  instead of fq_codel on the sender, still with CUBIC, carried 1133
  instead of 627 Mbit/s with one flow (+81 %) and 1321 instead of 1167
  with four. BBR (`net.ipv4.tcp_congestion_control=bbr`) does not slow
  down at every drop.
* **Repeated runs and several flows**: at least three runs of each,
  alternated, with one flow and with four (`iperf3 -P 4`); compare the
  medians with their ranges. In the lab the median of four flows moved
  between 1032 and 1285 Mbit/s from one session to the next, and two
  single runs with one flow gave 0.62 and 1.15 Gbit/s.

In a Proxmox VM most of the limits are the VM's:

* **Multiqueue** = number of vCPUs on each network device (Hardware →
  Network Device → Advanced): with one queue, one vCPU takes every packet.
  Each lane of an encrypted tunnel is one UDP flow and stays on one queue
  on each side whatever Multiqueue says: a tunnel with one lane stays on
  one, a tunnel with four (it has several by default where both boxes run
  the lane relay, see below) can spread over four where the ports of its
  lanes hash to different queues. Multiqueue also spreads the flows of the
  trunk, the return trip and several tunnels. For the work after the
  unpacking `rps_tunnel = "auto"` follows local load. With one queue
  compare `rps_trunk = "on"` against off. In this lab, with off, four
  flows carried 788 instead of 1120 Mbit/s. Threaded NAPI, set by hand on
  a card, moves its receive work into kernel threads: `wanderlan perf`
  counts it as network work only with traffic through WireGuard.
* **CPU type `host`** (Hardware → Processors → Type; at least
  `x86-64-v2-AES` where the VM moves between different hosts): the generic
  types (`kvm64`, `qemu64`, "QEMU Virtual CPU") lack AES-NI, AVX and PCID;
  without PCID every system call and interrupt flushes the TLB under PTI.
* **A receive ring of 1024**: Proxmox gives the virtio devices one from
  machine version 7.1 on; `qm showcmd <vmid> --pretty | grep queue_size`
  shows it. With an older machine type: a newer one, or `qm set <vmid>
  -args '-global virtio-net-pci.rx_queue_size=1024'`. The transmit ring
  stays at 256 with the tap backend (QEMU takes no more there); `wanderlan
  perf` names a full one.
* **Drops in the host**: `ip -s link show tap<vmid>i<n>` on the host
  (`net0` is `i0`): TX drops there are packets the guest did not take in
  time; the VM does not see them, only the retransmits they cause. The
  Firewall checkbox of the network device puts the firewall's bridge
  (`fwbr<vmid>i<n>`) and a veth pair in the path: switch it off for a
  test, and set no rate limit on the device. `dropwatch -l kas` (then
  `start`) on the host and in the guest, or Linux's `perf record -e
  skb:kfree_skb -ag`, shows where packets are dropped. In the guest the
  drops of a full WireGuard peer queue show at
  `wg_packet_send_staged_packets` (no counter has them; an overflow of its
  staged queue counts in `tx_dropped`).
* **vhost** on (the default for virtio): the host's kernel moves the
  packets, not QEMU.
* **A DHCP client's packet socket on the uplink**: dhcpcd, Debian 13's
  client, keeps a packet socket for all protocols on the interface it
  serves, and the kernel copies every packet sent there for it: about 3 %
  of a core at one flow in the lab (7 % of the busy time of the core that
  sent). `ss -0 -p` names the holder; give the uplink of a test VM a
  static address. `wanderlan perf` names such a socket.

**What lanes and the lane relay do and do not do.** Each WireGuard peer
has one worker on one core that sends its packets, from a queue of 1024.
The VXLAN tunnel inside reaches WireGuard as single segments (WireGuard
takes no GSO for tunnels), one entry each, so the bursts of several flows
overflow that queue: in the lab, with one peer per tunnel, 281-415
packets per run of 10 s at four flows, in no counter (neither
`tx_dropped` nor `tx_errors`). An encrypted tunnel has several [WireGuard
lanes](how-it-works.md#wireguard-lanes) (`wlgx`, `wlgx1` and so on) by
default where both boxes run the lane relay, else one: it starts with as
many as the box with fewer cores has, two to eight, and [finds its
number](how-it-works.md#lanes-auto) from there, 2 to 16. Each lane is a
peer of its own, with its own worker and queue, and a UDP flow of its
own on the wire. Each flow inside the tunnel stays in the lane it was
pinned to: several flows spread over the lanes, one flow alone gets the
room of one lane. The [lane relay](how-it-works.md#the-lane-relay) lifts
that for TCP, over IPv4 and IPv6: it splits a device's TCP connection at
the two boxes and carries it between them as one MPTCP connection with a
subflow per lane, so one connection uses all lanes. UDP (and so QUIC) is
not split: each of its flows stays in one lane. On a real line one
TCP connection through an encrypted tunnel with the relay carried
331-392 Mbit/s up with its connections uncapped, a ping beside it at
56-63 ms in the median (about 30 ms idle), where ten connections outside
the tunnel got 237-374, and about 90 Mbit/s down, from an uplink of
100 Mbit/s at the other end. By default the relay's connections between
the boxes (its legs) keep a short queue at the narrowest point of the
path: on emulated lines a ping beside them took 10 to 32 ms longer than
on the idle line, at 95 % of the uncapped rate and more with four
connections, and 91 to 99 % with one (latency first; the legs' cap in [The lane
relay](how-it-works.md#the-lane-relay) has the table and how to repeat
it, `scripts/relay-cap.sh`). Uncapped they send from a send buffer of
4 MiB into a receive buffer of 32 MiB, and their congestion control fills
the queue there as any bulk TCP does. `relay_queue = "off"` of the tunnel
in `local.toml` (`wanderlan settings relay-queue <site> off`, or "Relay
queue" in the tunnel settings of the terminal UI, `s` in the peer details;
at both ends for both ways) turns the cap off (throughput first): on a real
line one connection got 49.1 instead of 44.7 Mbit/s up so, and 90.2
instead of 86.0 down, with the ping beside it at 170 instead of 102 ms up
and 124 instead of 103 ms down. In a VM with one queue per
network device lanes add workers, not queues: all lanes arrive on the
one receive queue of the receiving site, which carries the return trip
too. As an upper bound there, plain WireGuard between the boxes
themselves (no VXLAN, no return trip, no client hop; its sender hands
WireGuard whole TCP bundles) carried 1846 instead of 1640 Mbit/s at four
flows with two lanes, and its receiving core was already 92-94 % busy;
on wanderlan's path the lab expected 0 to +13 % at four flows there (not
measured). Multiqueue gives each lane a queue of its own where the ports
of the lanes hash to different ones.

## Hardware acceleration

What a network card takes over of the tunnel packets depends on the
interface they leave by and on the card below it. wanderlan sets nothing
for it; `wanderlan perf` shows what applies (see [What `wanderlan perf`
shows](#what-wanderlan-perf-shows)).

* **An encrypted tunnel**, and **a VPN as the transport** (WireGuard, a
  tun or tap device, PPP): no offload of a network card applies to the
  tunnel packets inside it; the cards see WireGuard packets (UDP to the
  tunnel port + 1). WireGuard segments and checksums them in software and
  spreads its crypto over the cores; a VPN in user space does all of it
  there. The VXLAN tunnel inside an encrypted tunnel carries no UDP
  checksum: WireGuard authenticates every packet.
* **Small boards** (Raspberry Pi 4 and 5: `bcmgenet`, `macb`; RK3328 like
  the NanoPi R2S: `stmmac`; USB adapters with `r8152`) have no tunnel
  offloads: the CPU segments and checksums every tunnel packet.
* **Server cards on a plain transport** (ice, i40e, mlx5, some ixgbe):
  every VXLAN socket announces its port to the cards that keep a table of
  UDP tunnel ports, so 51822 gets there by itself while the table has room
  (`ethtool --show-tunnels <card>`). Such a card segments the tunnel
  packets (tunnel TSO), checks their inner checksums and spreads them over
  its receive queues by their inner flows (inner RSS), which also spreads
  a tunnel through NAT (one outer source port) on the receiving box.
  Behind a VLAN interface, bond or bridge the cards below it count.
* **A VM with virtio**: a guest hands unsegmented tunnel packets to its
  host from Linux 6.17 on, where the host offers it (`host_tunnel`, QEMU
  10.2). A guest kernel 6.18.y or 7.1+ is needed (6.17 and 7.0 lack the
  fix 86c51f0f2313 for the checksums of tunnel packets that are not
  segmented); Debian 13's 6.12 has none of it. Proxmox VE turns
  `host_tunnel` off from machine type 11.0+pve1 on and offers it per
  network device: `host-tunnel=1`, with a QEMU machine type of 10.2 or
  newer.
* **The outer UDP checksum**: a tunnel whose packets leave by an Ethernet
  interface carries one (the card computes it); the receiving kernel takes
  the sum over the whole packet from the card's check of it, so the inner
  TCP checksum costs no pass over the data of its own. Through WireGuard,
  PPP or tun the tunnels are made without one: WireGuard would compute it
  in software and gain nothing. So they are where the cards segment tunnel
  packets only without one (`tx-udp_tnl-segmentation` on,
  `tx-udp_tnl-csum-segmentation` off): with it the CPU would segment them.
* **The fast path of a [local breakout](local-breakout.md)** (an nftables
  flowtable) forwards established connections past connection tracking,
  routing and filtering, in software: a veth pair is on the way, and no
  card offloads a flowtable through one.

wanderlan uses no tc flower, switchdev or XDP:

* **tc flower and switchdev** (unpacking VXLAN and forwarding in the
  card's eSwitch) need cards with an eSwitch and take the frames past the
  bridge and the BPF programs of wanderlan: MSS clamping, the VLAN
  mappings, the learning of clients and the breakout would be gone for
  every offloaded flow.
* **XDP** has no bridge, no unpacking of VXLAN with GRO and no IP stack for
  the breakout; all of that would have to be built again in BPF, and of
  the small boards only `stmmac` has native XDP (`bcmgenet`, `macb` and
  `r8152` do not).

### What `wanderlan perf` shows

`wanderlan perf` names, per interface the tunnel packets leave by (with
the peers whose tunnels do, where there are several), whether it is a VPN,
a virtual interface without a card of this box (a container), or which
cards are below it with their driver; whether they segment tunnel packets
(also with an outer UDP checksum) and whether the tunnel port is in their
port table. Advice comes only where it helps: a port table without the
tunnel port (it may be full), tunnel offloads offered but switched off
(`ethtool -K`), a virtio device whose host does not segment for it. An
interface that carries only encrypted tunnels gets none: WireGuard hands
its cards single UDP datagrams, no VXLAN; where plain tunnels leave by it
too, the advice names them. It is a hint only while the tunnels it
concerns carry traffic themselves and a core is busy with the network.
`wanderlan perf --json` has the same in `offloads` (`interface`, `peers`,
`driver`, `l3`, `tunnel_tso`, `tunnel_csum_tso`, `port_known`,
`rx_queues`).
