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

## Phase 2, if it is wanted

1. The bit in the OK to the hello, and the route MTU of the legs that
   follows it both ways.
2. Both programs in the daemon's own assembler, inside its programs of the
   lane devices: the way in before the redirect of strict reverse path
   filtering.
3. The allowed IPs, with the check of the source address.
4. The table: entries go with their subflow, and survive what the legs
   survive.
5. A check in the short ACK against one that is gigabytes late.
6. Short ACKs with SACK blocks too, where the gain is lost now with loss.
7. rt.c and the checked transfers as tests of the repository.

The rewriting of the mapping to 32-bit numbers (ACKs of 108 bytes instead of
124, and by calculation 1376 bytes of data) needs none of 1, 3 and 4 and
works with older peers. It could come first.

## To run it

`build.sh`; then `lab.sh up`, `lab.sh mode hdr`, `proof.sh` (containers);
`rt` in a privileged container, `rt-arm64` with the image of
`scripts/pi-kernels.sh`; `vmbench.sh`, `vmsum.py` and `vmfeel.py` (four VMs
from `scripts/vm-bench.sh` with KEEP=1). The daemon takes the range and the
MTU with `WANDERLAN_LANE_RELAY_HEADERS=1`.
