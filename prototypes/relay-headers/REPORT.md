# The lane relay's packets with less overhead: report of phase 1

**Recommendation: build it.** The MPTCP option (28 bytes) can leave every
full segment between the two WireGuard devices and be written back at the
other end, with MPTCP itself untouched. A segment then carries **1400 bytes
of data instead of 1372, 2.04 % more on the wire**, the same as plain TCP
per lane would reach, without writing a transport of our own.

| | Today | New |
|---|---|---|
| data in a packet of 1500 | 1372 (91.5 %) | 1400 (93.3 %) |
| a pure ACK on the path | 124 bytes | 92 bytes |
| rate on a 100 Mbit/s line, mean of four tests | | +2.0 % |
| CPU of a box per Gbit at full speed, 6.12 and 6.18 | | -1.8 to +3.5 % |
| wrong or lost bytes in the tests | 0 | 0 |

- **More is possible and not worth it:** up to 1417 bytes, for 64 to 109 %
  more CPU on the sender (measured). The ceiling of any way is 1420.
- **The ACKs gain more than the data.** A download over one connection at
  100 Mbit/s sends 6.8 % of its rate back, nearly all of it ACKs, and 4.8 %
  with the short ones (four connections: 7.4 and 5.7 %). That counts on
  lines with a slow upload.
- **The main risk is not in the packets but around them:** the larger route
  MTU and the wider allowed IPs must hold exactly as long as both boxes have
  the programs. See [Risk](#risk).

This is a prototype: BPF in C, attached by a script, switched on by an
environment variable. Nothing of it runs without that.

**It is built for the daemon now**, see [Phase 2](#phase-2-built-for-the-product).
Two things below were wrong, and five more faults were found on the way
(listed there):

1. *"Every WireGuard device has one peer."* It has one per encrypted tunnel,
   the lane devices too. With two such tunnels both peers would have got
   240.0.0.0/5, and WireGuard gives a range to one of them only: the other
   one's packets would have been lost. In the daemon each box gives each
   peer a range of its own (a /12 of 248.0.0.0/5), and tells it which.
2. *The mapping with 32-bit numbers is covered by the check.* The check here
   only covers the numbers of the subflow. A lane that was down while the
   connection went on by 4 GB (34 s at 1 Gbit/s) sends its old mapping
   again afterwards, and the kernel would have filled up the missing half of
   the number from where the connection is now: **old bytes in a new
   place.** No test of this phase looked for it. The daemon's format always
   restores 64 bits and checks the upper half as well, and its test has such
   outages.

What was built differs in more points; the module `sys/headers.rs` describes
the format as it is. The measurements from here on are those of the
prototype; those of what was built are in the section of phase 2.

## The byte budget

A full segment of a leg on a path of 1500, today:

| Part | Bytes | Can it go? |
|---|---|---|
| outer IPv4, UDP | 28 | no (fixed) |
| WireGuard: type, receiver, counter, tag | 32 | no (fixed) |
| inner IPv4 | 20 | the kernel needs the 20 bytes, most of what is in them is free |
| inner TCP | 20 | the same |
| MPTCP DSS, 64-bit numbers, padded | 28 | yes, all of it |
| data | 1372 | 91.47 % |

Every field of the 68 inner bytes:

| Field | Bits | What it is on a leg | Needed on the wire |
|---|---|---|---|
| IP version, header length | 8 | constant | WireGuard reads the version, GSO both |
| DSCP | 6 | constant 0 | free |
| ECN | 2 | changes | yes |
| total length | 16 | changes | yes, WireGuard trims its padding by it |
| IP ID | 16 | not needed (DF) | GSO counts it up, GRO compares it |
| fragment field | 16 | constant (DF) | GRO takes no packet with other bits |
| TTL | 8 | constant 64 | free |
| protocol | 8 | constant | GSO and GRO need TCP |
| header checksum | 16 | derived | GRO checks it |
| source, destination | 2 x 27 | constant per tunnel | free, if both ends allow the range |
| source, destination, top 5 bits each | 10 | constant (240.0.0.0/5) | yes, the allowed range |
| ports | 32 | lane (2 bits), side (1), port (16) | 19 bits |
| sequence | 32 | changes | yes |
| ACK number | 32 | changes | yes |
| header length | 4 | constant | GSO needs it |
| reserved bits | 4 | constant 0 | free, they say how to read the packet |
| flags | 8 | changes | yes |
| window | 16 | changes | yes |
| TCP checksum | 16 | derived | not needed (WireGuard has authenticated the packet), but GSO writes it |
| urgent pointer | 16 | constant 0 | free |
| DSS kind, length, flags | 32 | constant but one bit | 1 bit: DATA_FIN |
| DSS data ACK | 64 | changes | 32 bits (MPTCP's short form) |
| DSS data sequence | 64 | subflow sequence + an offset that stays for a mapping | 32 bits: the offset |
| DSS subflow sequence | 32 | TCP sequence - first sequence number | derived |
| DSS length | 16 | how far the mapping goes | derived: the receiver writes one for exactly what came |
| DSS padding | 16 | constant | no |

So 65 bits of the option have to travel, and the IPv4 and TCP headers have
84 free bits (54 in the addresses, 8 TTL, 6 DSCP, 16 urgent pointer)
besides the reserved ones. **The whole option goes, and nothing has to be
guessed.**

The fewest bytes:

| Way | Inner header | Data in 1500 | On the wire | Against today |
|---|---|---|---|---|
| today | 68 | 1372 | 91.47 % | |
| **the option out, GSO and GRO kept (recommended)** | 40 | **1400** | **93.33 %** | **+2.04 %** |
| B: plain TCP per lane, GSO and GRO kept | 40, and about 8 per block of 64 KB | 1400 | 93.32 % | +2.03 % |
| A in full: one packet at a time, no GSO, no GRO | about 23 to 28 | 1412 to 1417 | 94.1 to 94.5 % | +2.9 to 3.3 % |
| the ceiling (WireGuard 60, an IPv4 header 20) | 20 | 1420 | 94.67 % | +3.5 % |

Corrections to the estimates of the task: A does not end at 1395 but
reaches B's 1400, because the two addresses can carry data. A and B
combined do not add up to more than A in full: below 40 bytes the kernel's
GSO and GRO are lost for either (`tcp_gso_segment` wants 20 + 20 bytes), and
that is what costs.

On other paths (WireGuard pads to 16 bytes up to the route's MTU, so the
inner packet has to be a multiple of 16):

| Path | Today | New |
|---|---|---|
| 1500 | 1372 | 1400 |
| 1492 (PPPoE) | 1364 | 1384 |
| 1460 (DS-Lite) | 1332 | 1352 |

## How it works

Two small programs on every WireGuard device of a tunnel with the lane
relay ([hdr.bpf.c](hdr.bpf.c)):

- **Way out** (tc egress, before WireGuard, on the GSO block): takes the
  DSS option out and writes its two numbers into the low 27 bits of the two
  addresses, the TTL and the DSCP. GSO copies that into every segment.
- **Way in** (tc ingress, after WireGuard and GRO): writes the addresses
  and the option back, with a mapping for exactly the bytes that came.

The addresses are free because every WireGuard device has one peer.
WireGuard compares them with the allowed IPs only, so both ends allow the
peer 240.0.0.0/5 instead of its one address. **What the narrow allowed IPs
did, the way in has to do:** it takes no other packet whose source is not
the tunnel's peer. Without that check an authenticated peer could send in
the name of another site.

The route of the legs gets an MTU 24 bytes larger than fits, and the
segments fit again once the option is out.

MPTCP stays as it is: order, reinjection, flow control, half-close, stalls
and the scheduler are the kernel's, as today.

State: one entry per subflow with the first sequence number of both ends,
learned from SYN and SYN/ACK and constant for its life. Nothing is derived
from earlier packets. (My first version did that: it took the top bits of
the sequence and ACK numbers from the last ones seen. The fuzzer showed
that a packet 64 MB late is then read wrongly, and every one after it too.
It is gone.)

Pure ACKs leave as 32 bytes under IP protocol 252, without any state.

## Correct data

How the prototype proves it:

- **[rt.c](rt.c)** runs random packets through both programs, out of one box
  and into the other, and compares every field that TCP and MPTCP read:
  2.3 million packets over the whole number space, 9500 wraps of the
  sequence numbers, packets lost, twice, out of order, cut where GSO cuts
  them, over the 4 GB mark of a subflow. 0 wrong. Packets more than 2 GB
  late (2722) were all refused. Two programs broken on purpose fail it.
- The same on the arm64 kernels 6.6, 6.8, 6.12 (two) and 6.18 (two), 100 000
  packets each: the verifier takes both programs (about 2800 and 1500
  instructions of 1 million), 0 wrong.
- **[xfer.c](xfer.c)** sends data in which every 8 bytes are a function of
  their place, so a byte that is wrong, lost, repeated or moved is seen
  ([proof.sh](proof.sh), on the build rebased onto 1.3.30). A byte flipped
  on purpose is found.

| Case | Result |
|---|---|
| 1, 5 and 10 % loss, four connections both ways | complete and right |
| lanes of 10, 30, 60 and 110 ms, also with 1 % loss | complete and right |
| out of order, 2 % twice, 1 % lost | complete and right |
| 1000 short connections, and 400 with one byte each way, 1 % loss | complete and right |
| 25 GB on one connection, subflows beyond 4 GB | complete and right |
| devices on IPv6, 1 % loss | complete and right |
| the programs of one box gone in the middle, no loss | complete and right, the other box goes back to full packets by itself (with loss see the MTU below) |
| the state of one box gone in the middle | the four connections are cut after about a minute, what came was right |
| one box's daemon restarts in the middle | the four connections are cut, as today, what came was right |

Why a mistake cannot become a wrong byte:

- A mapping is written for exactly the bytes of the packet it is written
  on, never for more.
- A packet of another subflow with the same ports, or one so late that the
  numbers have wrapped, fails the check in the urgent pointer and is
  dropped. The chance to miss one is 1 in 65536, and it would need such a
  packet first.
- A segment without its option (no state, no program) is a case MPTCP was
  made for: it resets the subflow and sends the data again on another.

What the tests found in my own prototype, all fixed: the guessed top bits
(above); a checksum the kernel still had to fill in, which landed in the
destination address of some short ACKs; 26 good segments of 18 million
refused at the 4 GB mark, which TCP sent again.

One thing I could not pin down: while the line under the lanes changed, one
short iperf3 connection was cut in the new mode, in a warm-up that was not
counted. So I counted short transfers in both modes, 225 each (75 clean, 75
with 1 % and 75 with 5 % loss, 3 starts of the daemons, resets.sh): today's
format lost one of them, at 5 % loss, the new one none. So today's format
can lose one too, but the numbers are too small to compare the two, and
whether both have the same cause is open.

What they do not show: weeks of running, real lines, middleboxes outside
(they see only WireGuard, so nothing changes for them).

## Measurements

Four VMs (two sites with 4 vCPUs, two devices) on one computer, pinned.
**Other workers used 3 to 10 of its 16 CPUs all the time**, so I measured
what neighbours do not change where I could: instructions, counted by the
host while the guest runs, for a fixed amount of data. Both modes took
turns. `today` and `new` are the same build, the second with the programs
and the larger route MTU: 1.3.29 for the CPU on 6.12 and the bytes, 1.3.30
for everything else.

**CPU at full speed, 6.12, 3 rounds** (1e9 instructions per Gbit of data in
the VM of the site):

| Test | Sender today | new | Receiver today | new |
|---|---|---|---|---|
| 1 connection, down | 1.79 | +1.3 % | 2.73 | -0.6 % |
| 1 connection, up | 1.81 | +2.2 % | 2.76 | -0.5 % |
| 4 connections, down | 1.92 | +0.2 % | 2.78 | -1.8 % |
| 4 connections, up | 1.87 | +3.4 % | 2.78 | +0.4 % |

The same on 6.18 (3 rounds, the build on 1.3.30), where the receiver needs
about 10 % less in both modes:

| Test | Sender today | new | Receiver today | new |
|---|---|---|---|---|
| 1 connection, down | 1.78 | +1.7 % | 2.48 | -1.7 % |
| 1 connection, up | 1.78 | +3.1 % | 2.50 | +0.4 % |
| 4 connections, down | 1.84 | +1.1 % | 2.51 | -1.8 % |
| 4 connections, up | 1.82 | +3.5 % | 2.54 | +0.3 % |

At 100 Mbit/s the blocks are smaller and everything costs two and a half to
three times as much per Gbit; there the new way took 0 to 10 % more on the
sender and up to 14 % more on the receiver, in two rounds only. At that
rate it is about one percent of a CPU.

**What A in full would cost** (the new way with one packet at a time
through the programs, as headers below 40 bytes need it): the sender takes
64 to 109 % more instructions, the receiver 20 to 38 % more. For at most
1.2 % more data on the wire.

**Rates at 100 Mbit/s, 20 ms, 3 rounds, the cap as the product has it:**

| Test | Today | New | |
|---|---|---|---|
| 1 connection, down | 87.5 | 89.0 | +1.8 % |
| 1 connection, up | 87.5 | 88.3 | +1.0 % |
| 4 connections, down | 88.5 | 90.8 | +2.6 % |
| 4 connections, up | 88.8 | 91.3 | +2.8 % |

**The same line with loss, and with lanes of other round trips** (20, 40,
70 and 120 ms), 3 rounds each:

| Test | 1 % loss today | new | 5 % loss today | new | Lanes today | new |
|---|---|---|---|---|---|---|
| 1 connection, down | 87.1 | +4.0 % | 89.0 | -0.2 % | 88.9 | +0.8 % |
| 1 connection, up | 87.9 | +2.1 % | 88.1 | +0.0 % | 88.4 | +2.4 % |
| 4 connections, down | 88.6 | +3.3 % | 88.1 | -1.7 % | 90.7 | +0.9 % |
| 4 connections, up | 89.4 | +0.2 % | 88.4 | +0.9 % | 90.1 | +2.5 % |

Single runs of one mode lie up to 10 % apart here, so one of these numbers
says little; together they say: the gain is there without loss, with 1 %
and on unequal lanes, and at 5 % loss the noise covers it.

**As fast as the lab goes** the rates were between 2.1 and 5.3 Gbit/s in
both modes, and moved more with the neighbours than with the mode. The lab
cannot show a difference there. The instructions say there is none worth
naming.

**On the wire:** 1.0725 bytes of IP per byte of data that arrived, where
today takes 1.0941 (1500/1400 and 1500/1372 are 1.0714 and 1.0933).

**The first second** of a download (100 Mbit/s, 20 ms, 12 each): 9.5 MB
today (7.6 to 10.9), 10.3 MB new (6.7 to 11.1). The same within the spread.

**Pings while four connections run:** median 21.2 to 21.3 ms today, 21.4 ms
new, with 21.2 ms on the idle line. 95 % below 23.1 and 23.2 ms.

## Pure ACKs

During a download over one connection at 100 Mbit/s the way back carries
about 0.75 packets per segment of data, 68 000 per Gbit: at 87 Mbit/s about 6000 packets
and 740 KB a second, **6.8 % of the download's rate**. (At full speed GRO
merges more, 6000 to 10 000 per Gbit, 0.6 to 1 %.)

- **Shorter, safe:** 92 bytes instead of 124 on the path (-26 %), in the
  prototype. Measured: 23 to 34 % fewer bytes back without loss. With loss
  the gain goes away, because ACKs with SACK blocks travel as they are.
  WireGuard pads to 16 bytes, so 32 bytes inside are the least possible.
- **Half of that at once, with old peers too:** if the way in writes the
  mapping of a full packet with 32-bit numbers, the kernel answers with a
  data ACK of 4 bytes instead of 8: 108 instead of 124 bytes. No protocol
  change, no hello bit.
- **Fewer: not recommended.** Leaving ACKs out in BPF has no timer, so the
  last one of a burst can go missing, and the sender then waits for its
  timeout. Letting GRO wait longer merges more and delays every packet.

## What it means for the rest

- **The cap (`relay_queue auto`)** needs no change. It steers by bytes sent
  and round trips; its windows hold 2 % more data for the same time on the
  line. Pings under load stayed the same, above.
- **Older peers** work as today. A box says "I write it back" in its OK to
  the hello: the next bit of the byte that has `HELLO_IPV6` since 1.3.29
  (older boxes send 0 there and do not read it). Tested with the program on one box and
  1.3.28 on the other: complete and right with 1, 5 and 10 % loss. Repeated on
  top of 1.3.30, with short and one-byte transfers too: none failed.
- **The larger route MTU must follow that bit, both ways.** With it towards
  a peer that does not write back, packets of 1524 bytes are fragmented
  outside WireGuard, and at 5 % loss all four runs had connections that
  stood still for two minutes: the fragments' 16-bit IDs wrap within
  seconds, and halves that lost their partner wait for 30. (With 1 s
  instead of 30 both runs passed.) So the daemon has to take the MTU back
  at once when a peer stops saying it.
- **A restart of one box** cuts the split connections, as today. New legs
  learn the peer's state from its SYN. The daemon has to load the programs
  before the first leg, and to remove entries of finished subflows: the
  prototype had 9661 after one test, its table holds 16 384.
- **Strict reverse path filtering:** there wanderlan's program of a lane
  redirects what is not the relay's TCP to the network's device. The way in
  has to come before it, in the same program.
- **IPv6 of the devices** does not matter to it: the legs are IPv4 inside
  the tunnel, whatever they carry.
- **The verifier** is no risk on 6.6 to 6.18, see above. The functions of
  the kernel it leans on are the same from 6.6 to 7.3.

## B, plain TCP per lane

I did not build it; this is from the kernel's code and the numbers above.
It ends at the same 1400 bytes (a block header every 64 KB instead of an
option per segment), because the 40 bytes of the segment are what GSO wants
from it too. For that the relay would have to do what MPTCP does now:
which lane gets the next block, order at the far end, blocks of a stalled
lane again on another, windows, half-close and reset. I put that at 1500 to
3000 lines, in the part where a mistake is a wrong byte. What speaks for it
is not the overhead: kernels without MPTCP, and how the relay recovers
after an outage. If the study of short outages asks for it, the two go
together: B's legs are plain TCP, and the short ACKs work for them too.

## Risk

| Risk | How bad | What holds it |
|---|---|---|
| The larger MTU towards a peer that does not write back | connections stand still under loss | the bit in the hello decides it, and the MTU goes back as soon as the bit is gone |
| Wider allowed IPs without the program | an authenticated peer could use another site's address | program first, then the range; on the way back the range first |
| A box loses its table | its split connections end after about a minute | the daemon keeps the table as long as the legs, and cuts the legs when it makes a new one |
| A future kernel compares or sets another field in GSO or GRO | the packets no longer merge, or the option is wrong and MPTCP resets the subflow | rt.c as an in-kernel test of the repository, on every supported kernel, with GSO blocks as well |
| Reading a capture on the lane devices | addresses, TTL and DSCP there look wrong | the docs say it; on the path nothing changes |
| `net.mptcp.checksum_enabled=1` | the option is longer and stays, full packets would not fit | the old MTU on such a box |

For the data itself one thing is weaker than today, and I would close it in
phase 2. The numbers of MPTCP travel with 32 bits, which the kernel fills up
from what it has. Data packets carry a check against being a wrap of 4 GB
late. The short ACK carries none: if one came about 4 GB of the connection
late (34 s at 1 Gbit/s), and its lane had been idle since, its data ACK
could count for data that has not arrived. WireGuard refuses packets that
are 8192 behind, so it would have to be held back over a change of its key
as well. MPTCP allows 32 bits, and tells senders to use 64 where the
numbers can wrap that fast. The short ACK has 54 free bits in its addresses,
enough for the same check.

Apart from that the numbers travel in full, and where something does not
agree, the packet is dropped, or MPTCP resets the subflow and sends again.

## Phase 2: built for the product

All seven points of the list this section had are in the daemon. The format
is described where it is written (`crates/wanderlan-core/src/sys/headers.rs`),
the behaviour in `docs/how-it-works.md`.

| Point | Where |
|---|---|
| 1. the bit in the OK to the hello, the MTU that follows | `relay.rs` (`HELLO_HEADERS`), `relay/headers.rs` of the daemon (`Follow`) |
| 2. both programs in the daemon's assembler, the way in before the redirect of strict reverse path filtering | `sys/headers.rs`, called by `sys/hookgen.rs` |
| 3. the allowed IPs with a range per peer | `reconcile.rs`, `datapath.rs` |
| 4. the table | `sys/headers.rs` (`Subflow`), swept by the follower |
| 5. the late short ACK | it carries all 64 bits of the data ACK: there is nothing to guess |
| 6. SACK blocks | up to three, 8 bytes each |
| 7. the tests | `sys/headers/tests/`, case 96 with `wl-xfer` |

The switch is `WANDERLAN_LANE_RELAY_HEADERS=0` on either box, for both
directions; `wanderlan status` says `packets without the MPTCP option`, or
`packets with the MPTCP option` and why.

### What was wrong on the way

Beyond the two errors named at the top, each found by a test of this phase,
and each a fault of the prototype too, whose tests used warm legs only:

3. **A packet restored without a data ACK.** Where it is the first one the
   active end sees, its kernel takes the connection for plain TCP while the
   other goes on with MPTCP: a stall, or an early end without an error.
   Every restored packet has a data ACK now.
4. **Two mappings for one byte.** A restored packet has the mapping of its
   own bytes, one that left whole that of the kernel's block of 64 KB. Where
   they met, the kernel reset the subflow. Whole packets get their own now.
5. **Refused by kernel 6.6 without CAP_PERFMON**, as the unit runs: the
   verifier follows a branch that is never taken. Seen only there (arm64),
   not on 6.12 and later.
6. **Programs that vanish during a transfer** at the receiving box (and come
   and go): after 24 s a transfer of 6 s had not ended. One stamp was enough
   to trust the peer again, and packets were cut in the middle of a block
   that had arrived whole. Now the first packet without a stamp ends it on
   its subflow for good, the daemon forgets the entries before it puts
   programs back, and the MTU falls where data gets no answer for a second.
   The same transfer takes 7.8 s, of 6.4 s that the line allows.
7. **A packet more than 2 GB late** from the first 64 KB of a subflow passed
   the second try of the check and was restored 4 GB off. Found by the test
   with random packets; no transfer met it.

### The order of the programs on one device

With `upchui/relay-bundle`, on the WireGuard devices:

- **in**: unbundle → **restore** → the redirect to the base device →
  decompress → the rest;
- **out**: **take out** → steering … → compress → cut for the bundle (last).

The two do not meet in one packet: the bundling takes the VXLAN packets to
the tunnel port, this the TCP of the relay's ports and the range
248.0.0.0/5. Its locked MTU and missing DF on the legs' routes change
nothing here: the program writes the IP ID and DF of its packets itself,
and nothing of it relies on either in what the kernel sends. What must stay: the way in has to see a
packet before the redirect, and the route of the legs needs the 28 bytes on
top of whatever the bundling sets (`leg_mtu_short`).

Merging (tried without a commit): `kernel-6.6` conflicts in the changelog
and `hookgen.rs`, `relay-lanefrag` in the changelog, `relay-resume-proto` in
`leg.rs`, `api.rs` and the docs, `relay-bundle` in ten files, most in
`hookgen.rs` and `hook.rs`. The numbers of the maps do not clash (39, 40 and
43 there, 41 and 42 here); the two new counters take the same numbers on
both sides (after `Detoured`), which git shows as a conflict.

### Findings about today's relay (1.3.30)

**The cut short connection** is a fault of today's relay, in both formats
alike. A split without a warm leg dialed its own and sent the data at once.
Where the third packet of the handshake and the first one with data are lost
or overtaken, the peer's kernel never learns that the connection is MPTCP
and takes it for plain TCP (`MPCapableFallbackACK` there,
`MPCapableDataFallback` at the dialing box).

| 1.3.30 | became plain TCP |
|---|---|
| 5 % loss each way | 4 to 5 of 3000 connections |
| 10 % loss each way | 7 to 8 of 1440 |
| no loss, packets overtake each other (10 ms ± 3 ms) | 35 of 60, 53 of 100 |

Such a connection has one lane. On this computer's kernel (7.3) some of them
also **lost bytes without an error**, 8 to 72 or about 1350 at a time: in 2
of 15 rounds with reordering alone, in 27 of 60 with 5 % loss on top (4
connections a round). In VMs with 6.12 and 6.18 none of 114 such connections
did, so on the supported kernels it is not shown. The likely cause is in the
kernel's path for such connections (`subflow_check_data_avail` numbers a
segment that overlaps from its start); not proven.

Fixed in a commit of its own (`leg.rs`, `split.rs`), which needs nothing of
the rest: the own leg says hello first and sends the data after the answer,
one round trip later, and a leg that became plain TCP is dialed anew. After it, none of
the same rounds had a wrong byte or a reset.

Two more, not fixed here:

- **A device's connection from port 51830 is reset** by the other box
  (`Address in use`): it is the port of the relay's own listeners in its
  namespace. With ports by chance one connection in 14,000 to 28,000; it
  happened twice in the tests of this phase, once in case 96.
- **After a path grew again** (1492 to 1500), transfers of 0.2 s took 0.6 to
  52 s, for up to 10 minutes: the kernel still fragments every full tunnel
  packet, and those of lanes 1 to 3 are lost to the last one. It is the
  fault that `upchui/relay-lanefrag` fixes for UDP frames (the mux marks a
  first fragment and leaves its port); the legs are another symptom of it.
  With the packets of this phase it stands still for one to three seconds,
  then the MTU falls.

### The numbers

The same package in both columns, with the switch off and on in turn. Four
VMs as in phase 1, one site on kernel 6.12 and the other on 6.18; others
used 2 to 4 CPUs of the computer meanwhile.

**On the wire**: 1.0724 bytes of IP per byte of data that arrived instead of
1.0943, as calculated (1400 and 1372 bytes in 1500). What goes back during a
transfer: 24 to 28 % fewer bytes at 100 Mbit/s, 32 to 35 % at full speed.

**Rates**, 100 Mbit/s and 20 ms, 3 rounds each, the cap as the product has
it:

| Test | No loss: off | on | 1 % loss: off | on | 5 % loss: off | on |
|---|---|---|---|---|---|---|
| 1 connection, down | 87.4 | +2.2 % | 86.2 | +2.8 % | 86.9 | +1.2 % |
| 1 connection, up | 88.3 | +1.0 % | 86.4 | +1.1 % | 86.0 | +3.4 % |
| 4 connections, down | 88.6 | +2.7 % | 88.2 | +1.1 % | 82.0 | +5.9 % |
| 4 connections, up | 89.6 | +2.0 % | 87.2 | +3.1 % | 84.5 | +3.2 % |
| mean | | **+2.0 %** | | **+2.0 %** | | **+3.4 %** |

At 5 % loss single runs of one mode lie up to 12 Mbit/s apart: that the gain
is there too is shown, how large it is not. In phase 1 it was lost there,
when ACKs with SACK blocks still travelled whole.

**CPU** (1e9 instructions per Gbit of data in the VM of the site), at full
speed:

| Test | Sender off | on | Receiver off | on |
|---|---|---|---|---|
| 1 connection, down | 1.81 | +1.6 % | 2.78 | -1.6 % |
| 1 connection, up | 1.82 | +1.1 % | 2.58 | -2.1 % |
| 4 connections, down | 1.96 | +1.2 % | 2.86 | -1.9 % |
| 4 connections, up | 1.91 | +0.3 % | 2.63 | -2.8 % |

At 100 Mbit/s the sender took -0.2 to +2.9 % and the receiver -0.6 to
+2.3 %. **Pings** while four connections run, 100 Mbit/s: median 21.1 ms off
and 21.0 ms on, 95 % below 22.4 in both. The first second of a download:
10.2 MB in both.

### What was tested

| Test | Result |
|---|---|
| checked transfers with the kernel of this computer, 5 and 10 % loss each way and packets out of order, 12 connections at once | 160 rounds, 1920 connections: every byte right, none reset (the same for 430 rounds with the programs before their last change, the rules for programs that vanish) |
| the same between 6.12 and 6.18 in VMs, from both sides | 608 connections: every byte right, no fallback, no mapping that does not match |
| one box becomes the real 1.3.30 and comes back while transfers run, each of the two | what ran ends with a reset, as with every restart of the daemon; nothing wrong; whole packets of today's size until both are new |
| the programs of one box taken away during transfers, at either box, with 0, 1 and 5 % loss and out of order | all end in order, all bytes right; MTU back within 0.5 to 1.3 s |
| random packets through both programs in the kernel | 180,000 on both ways to read a packet |
| the in-kernel tests on arm64: Raspberry Pi OS 6.6, 6.12 and 6.18 (both builds), Debian 13, Ubuntu 24.04 | those of this phase pass on all; two others that depend on the time failed once each under load and passed alone |
| integration, all cases; systemd with the update from 1.3.30 and back; `check.sh` | pass, but for what the next paragraph says |

Case 96 still fails its six checks of full frames at a path of 1492: that is
what `upchui/relay-lanefrag` fixes. In one run three more failed because the
client's port was 51830 (see the findings above).

With the real 1.3.30 at the dialing box, one connection had a wrong byte on
this computer's kernel (7.3): the plain TCP of the findings above,
which the new box cannot prevent from the other end.

### What is left open

- **Programs taken away while packets are lost** may cost subflows: 1 to 6 of
  16 were reset then, none without losses. The connection goes on over the others. It takes
  somebody who deletes the filters by hand; a restart of the daemon resets
  the splits anyway.
- **After that the MTU takes a while to come back**: 20 to 30 s, up to some
  minutes when it happens again and again (the warm legs are renewed less
  and less often).
- **Not tested**: the real line, Raspberry Pi hardware (its kernels only),
  more than two peers with the relay at once in an integration case (only in
  the kernel, with three).
- **The merge**: `WANDERLAN_LANE_RELAY_HEADERS` has to be off and on once on
  a tree with the bundling, with both programs on one device.

### What to look at on the real line

1. `wanderlan status` on both boxes: `packets without the MPTCP option` in
   the line of the lane relay, a few seconds after both run the version.
2. `ip route show table 1464270849`: MTU 1468 on a path of 1500, 1452 at
   1492.
3. The rate with the switch off and on in the same hour, each way, with one
   and with four connections: about 2 % more. Single runs differ by more than
   that, so several in turn.
4. Both ways at once and the upload during a download: the ACKs take a
   quarter less.
5. `nstat -asz | grep MPTcpExt` before and after: `DSSNotMatching`,
   `DssReset` and `MPCapable…Fallback` stay where they were.
6. `wanderlan status --json`: `relay.short_drops` stays away or small;
   `short_why` says why where it is not in use.
7. Nothing stands still: a long transfer and a ping beside it for some
   minutes, also while the mobile line changes cells.

## The merge for 1.4.0

`upchui/next-1.4.0`: first the port of the findings above, then
`upchui/relay-bundle` (with `upchui/relay-lanefrag` in it), then
`upchui/kernel-6.6`, each as a merge commit.

### The port 51830

The relay's two listeners were bound to every address of their namespace, so
the box on the server's side could not bind the device's address with that
port for the connection to the server. They are bound to the loopback
addresses now, where nothing else comes; the BPF program that hands them the
connections looks them up there. A connection from port 51830, IPv4 and
IPv6, is in the in-kernel tests (both fail with the listeners as they were:
`Address already in use`) and one in case 96. The box on the server's side
needs the update.

### What was read together

**Both programs on one device.** The order is the one above. In the built
program it is checked by a test of the instructions, and the kernel takes
the combined programs in both ways to read a packet, also without
CAP_PERFMON. Each looks at packets the other never takes: the IP protocols
differ (252 the short ACKs, 253 compressed, 254 table and bundle), and the
bundling takes only what goes to the tunnel port.

- *Found*: where the kernel refuses a program, the daemon leaves parts out
  and tries again. With both in one program it left out the short packets
  first, and then, if that was refused too, the bundling, and the short
  packets did not come back although only the bundling was at fault. Fixed
  (`bundling_refused` in `datapath.rs`), with a test.
- *Found*: the error `Bad file descriptor`, which 1.3.31 fixes for the watch
  of the detour, was open for the timer of the bundling too: it puts its
  program in place the same way. Both use the one fixed function now.

**The numbers git does not compare.** All 44 map placeholders differ: 37 to
40 and 43 the bundling, 41 and 42 the headers. The two counters that had the
same numbers on both sides are 11 and 12 (bundling), 13 and 14 (headers); a
test says that all 14 kinds differ.

**The MTU of the legs beside the bundling.** Both count from the same
function (`relay::leg_mtu`: 1440 at 1500, 1432 at 1492). The bundling takes
the MTU off the main route to the peer once its programs run; the legs have
routes of their own in the table of the lanes, with the MTU locked, so the
one does not reach the other. The 28 bytes of the headers come on top:
1468 and 1452. Locked means that the kernel sends the legs without DF; the
programs of the headers write DF and the ID themselves.

- *Found by case 96*, and in neither branch alone: a path that gets
  smaller. A subflow learns the MTU of its route only as it sends, so a warm
  leg's first packets are still as large as the old route allowed. With the
  MTU locked the kernel fragments them to the new one. Without the headers
  such a fragment fits the path. With them it was 1452 bytes, kept its
  option (a fragment cannot leave it at home) and left with 1512 on a path of
  1492: 30 packets, lost where fragments are lost, and sent again. The routes
  now have the plain MTU for the first five seconds, and the warm legs from
  before are dialed anew. What stays: a connection that is silent for these
  five seconds loses its first packets once.

**After a restart of one box.** The short packets come back only when both
ends know of each other again. In the VMs that took 14 to 106 s after the
daemon of the lane client started again, for two reasons in a row:

- *Today's behaviour, not touched here*: after a restart the other box dials
  four legs at once, all four are refused, and each doubles the wait: the
  log says `tried again in 5 s`, the next try comes after 40 to 60 s. Until
  then it relays nothing to that box.
  `upchui/relay-sendlimit-resume` counts such a round once and dials as soon
  as the peer is heard.
- *Fixed here*: the warm legs from before the peer restored such packets
  were dialed anew at 3, 15, 39 and 87 s. Now it happens at once when the
  first subflow goes without the option both ways.

**One box with only one of the two.** Each is announced on its own: the
bundling by a bit in the answers to the probes, the headers by one in the OK
to the relay's hello. Either works without the other, in both directions.

**A box that changes between this version and 1.3.30.** 1.3.30 takes a
locked route with the MTU it wants for its own and replaces the others; the
wider ranges of the allowed IPs and the programs it replaces as well; the
pair of the timer (`wlrest`) goes when the daemon stops. The other box falls
back by itself.

**Kernels below 6.6.** Neither the bundling nor the headers carry anything
that is only for them. The notes `before 6.17` and `before 6.18` in
`bundle.rs` stay: 6.6 and 6.12 are supported.

### What was tested on the merged tree

| Test | Result |
|---|---|
| fmt, clippy, all unit tests | pass |
| integration, all cases | 1985 checks pass, one fails: the look for BPF programs left in the kernel, see below. The fix for the waits after a restart came after it; the relay cases were run again with it: 492 pass, none fails |
| case 96 at a path of 1492 | passes, full frames too; the first run found the fault with the smaller path |
| systemd, with the update from 1.3.30 and back | 520 pass, none fails |
| in-kernel tests on arm64: Raspberry Pi OS 6.6, 6.12 and 6.18 (both builds), Debian 13, Ubuntu 24.04 | pass; two that depend on the time failed once each (6.6 and 6.18) and passed alone, three times of three |
| VMs, 6.12 and 6.18, full UDP frames both ways beside the transfers, 1 and 5 % loss, packets out of order | 896 connections with 12.8 GB, 5.8 million datagrams: every byte right, none reset, no fallback to plain TCP |

The VMs went through: both programs on; the headers off at either box, and
on again; the bundling at one box and the headers at the other; the headers
alone; one box as 1.3.30, and back. In all of them both programs were busy
on the same devices (some 2000 full frames a second each way, 9 of 10 rests
in the packet of the next frame), and the bundling failed to cut none.

**The programs left in the kernel** are not of the run. All containers share
the kernel of this computer (7.3), and it keeps the network namespaces of
containers that are gone: about 1000, the oldest five days old, with what hung
on their devices. Where a lab beside ends during a run, its programs count
as left. In a short run of its own the case listed nine, all loaded ten
minutes before it began. On 6.12 and 6.18 nothing stays: the count was
the same after eight restarts and two kills of the daemon, half of them
during transfers.

**A warning of the kernel 6.18**, once per boot as the programs of the relay
are loaded: `verifier bug: REG INVARIANTS VIOLATION (true_reg2)`, with a
trace. The program loads and works. It is there with the headers and the
bundling off too, and with 1.3.30; not on 6.12, not with the relay off. Not
looked into further.

### The switch under the systemd unit

On **one** box, either one; it holds for both directions. Only this box's
daemon is restarted, the other follows by itself. The restart ends the
connections that run through the relay.

Off:

```
sudo mkdir -p /etc/systemd/system/wanderland.service.d
printf '[Service]\nEnvironment=WANDERLAN_LANE_RELAY_HEADERS=0\n' |
  sudo tee /etc/systemd/system/wanderland.service.d/headers.conf
sudo systemctl daemon-reload
sudo systemctl restart wanderland
```

On again:

```
sudo rm /etc/systemd/system/wanderland.service.d/headers.conf
sudo systemctl daemon-reload
sudo systemctl restart wanderland
```

Then wait, on both boxes, until `wanderlan status` says in the line of the
lane relay `on, ready` and `packets with the MPTCP option (…)` after
switching off, `packets without the MPTCP option` after switching on. It took
up to 75 s in the VMs, most of it the wait of the other box's pool (above). A
measurement before that runs without the relay or with the other format.

### For the branches that come later

Tried without a commit, against this head:

- `upchui/release-1.3.31`: five places in `detour.rs`, `netlink_tc.rs` and
  `leg.rs`. In all of them this branch's side is the right one: it has what
  1.3.31 has, and what came since. The changelog's section 1.3.31 is the same
  word for word.
- `upchui/relay-sendlimit-resume`: 17 files, 17 of the places in
  `hookgen.rs`. Nearly all are two additions at one place, and both stay.
  Where that is not enough:
  - `FETCH` is defined in `bpf.rs` by both: one of them goes.
  - Both collect the WireGuard devices for their programs, each in a list of
    its own: one list is enough.
  - The order on the way out: the limit has to count **after** the option is
    taken out and **before** the bundling. A cut frame leaves the program in
    the bundling's block (a redirect, a clone), so what stands behind it does
    not see every packet.
  - Where the kernel refuses a program: the limit needs its place in the
    order in which parts are left out, and `bundling_refused` compares with
    the program without the headers as it is then.
  - The numbers do not clash: its maps are 50 to 53, its bit in the OK to the
    hello is another. The digest and the lengths of the programs in the tests
    of `hookgen.rs` have to be taken anew.
- `upchui/relay-cap-beside`: the changelog and one place in case 96.

## To run it

`build.sh`; then `lab.sh up`, `lab.sh mode hdr`, `proof.sh` (containers);
`rt` in a privileged container, `rt-arm64` with the image of
`scripts/pi-kernels.sh`; `vmbench.sh`, `vmsum.py` and `vmfeel.py` (four VMs
from `scripts/vm-bench.sh` with KEEP=1). The daemon takes the range and the
MTU with `WANDERLAN_LANE_RELAY_HEADERS=1`.
