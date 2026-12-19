# The lane relay's packets with less overhead: report of phase 1

<!-- SUMMARY -->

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

<!-- MEASUREMENTS -->
