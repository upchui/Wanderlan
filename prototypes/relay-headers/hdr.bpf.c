// SPDX-License-Identifier: GPL-2.0
// PROTOTYPE, for the lab only (see REPORT.md): the packets of the lane
// relay's legs without the MPTCP option, between the WireGuard devices.
//
// Way out (tc egress of every lane device, after wanderlan's program): a
// data segment, a GSO block of up to 64 KB too, loses its DSS option. What
// the other end cannot know of it goes into fields of the IPv4 and TCP
// headers that are constant on these connections; GSO copies them into every
// segment, GRO at the other end merges only segments that agree in them.
// Way in (tc ingress of every lane device): the option is written back.
//
//   delta = data sequence - subflow sequence (32 bits, one for a mapping)
//   dack  = data ACK (32 bits)
//     source address       240.0.0.0/5 | delta >> 5
//     destination address  240.0.0.0/5 | dack >> 5
//     TTL                  delta & 31 << 3 | dack >> 2 & 7
//     DSCP                 dack & 3 << 4 | PSH was set << 3 | DATA_FIN << 2 | 0
//     urgent pointer       a check of the subflow: its first sequence number
//                          and how often its numbers have wrapped
//   reserved TCP bit 8: compressed
// The addresses are free because every WireGuard device has one peer: both
// ends let that peer have all of 240.0.0.0/5 (allowed IPs), and the way in
// puts the two real addresses of the tunnel back (hdr_devs) and takes no
// packet with another source (what the narrow allowed IPs did).
//
// Every block ends with PSH, so GRO passes it up at once: blocks with other
// numbers are other flows for GRO, and one must not overtake another.
//
// State: an entry per subflow with the ISN of both ends (from SYN and
// SYN/ACK, constant) and the highest sequence numbers in 64 bits, for the
// check only. Every uncompressed packet of a subflow whose peer's ISN is
// known carries the reserved bit 4 ("I write back"); only after that the
// other end leaves the option out.
//
// A pure ACK leaves as 32 bytes under IP protocol 252, with no state needed.

#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define TCP 6
#define ACKPROTO 252
#define PORT0 51824
#define NET5 0xf0000000u
#define LOW27 0x07ffffffu
#define FIXED_FLAGS (BPF_F_ADJ_ROOM_FIXED_GSO | BPF_F_ADJ_ROOM_NO_CSUM_RESET)

#define F_FIN 0x01
#define F_SYN 0x02
#define F_RST 0x04
#define F_PSH 0x08
#define F_ACK 0x10

#define R_COMP 0x08
#define R_STAMP 0x04 /* uncompressed: "I write back" */

#define C_PSH 8
#define C_FIN 4

struct ip4 {
	__u8 vihl, tos;
	__be16 len, id, frag;
	__u8 ttl, proto;
	__be16 csum;
	__be32 s, d;
} __attribute__((packed));

struct tcp {
	__be16 sp, dp;
	__be32 seq, ack;
	__u8 off, fl;
	__be16 win, csum, urg;
} __attribute__((packed));

struct key {
	__u32 dev;
	__be16 lport, rport;
};

#define HAVE_ISN 1
#define PEER_RESTORES 2
struct val {
	__u32 isn; /* the peer's first sequence number */
	__u32 own; /* ours */
	__u32 flags, pad;
	__u64 oseq; /* the end of what was sent, from `own`, in 64 bits */
	__u64 iseq; /* the end of what came, from `isn` */
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct key);
	__type(value, struct val);
} hdr_subflows SEC(".maps");

/* the two addresses of the tunnel of a device */
struct dev {
	__be32 own, peer;
};
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, struct dev);
} hdr_devs SEC(".maps");

enum {
	OUT_GSO, OUT_SINGLE, OUT_SEGS, OUT_FULL, OUT_BIG, OUT_ACK, OUT_ACK_FULL,
	OUT_FAIL, IN_COMP, IN_MERGED, IN_ACK, IN_FULL, IN_DSN32, IN_NOENTRY,
	IN_FAIL, IN_DATAFIN, OUT_DATAFIN, IN_STALE, IN_SPOOF, STATS
};
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STATS);
	__type(key, __u32);
	__type(value, __u64);
} hdr_stats SEC(".maps");

/* 1: no pure ACKs under protocol 252; 2: no DSS left out; 4: full packets
 * as they come (no 32-bit numbers) */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} hdr_conf SEC(".maps");

static __always_inline void count(__u32 i, __u64 n)
{
	__u64 *v = bpf_map_lookup_elem(&hdr_stats, &i);

	if (v)
		*v += n;
}

static __always_inline __u32 conf(void)
{
	__u32 z = 0, *v = bpf_map_lookup_elem(&hdr_conf, &z);

	return v ? *v : 0;
}

static __always_inline __be16 ipsum(const struct ip4 *ip)
{
	const __u16 *p = (const __u16 *)ip;
	__u32 s = 0;
	int i;

#pragma unroll
	for (i = 0; i < 10; i++)
		if (i != 5)
			s += p[i];
	s = (s & 0xffff) + (s >> 16);
	s = (s & 0xffff) + (s >> 16);
	return ~s;
}

static __always_inline int lane_of(__be16 port)
{
	__u16 l = bpf_ntohs(port) - PORT0;

	return l < 4 ? l : -1;
}

static __always_inline __be32 get32(const __u8 *p)
{
	return *(const __be32 *)p;
}

/* The 64-bit number nearest to `ref` whose low half is `low`. */
static __always_inline __u64 expand(__u64 ref, __u32 low)
{
	return ref + (__s64)(__s32)(low - (__u32)ref);
}

/* What a packet says of its subflow: another one, or the same 4 GB ago,
 * gives another number. */
static __always_inline __u16 check(__u32 isn, __u64 rel)
{
	return (isn + (__u32)(rel >> 32)) * 0x9e3779b1u >> 16;
}

/* (rt.c runs the programs on frames with an Ethernet header: -DOFF=14) */
#ifndef OFF
#define OFF 0
#endif
#define LEN (skb->len - OFF)
static __always_inline long ld(struct __sk_buff *skb, __u32 off, void *to, __u32 n)
{
	return bpf_skb_load_bytes(skb, OFF + off, to, n);
}
static __always_inline long st(struct __sk_buff *skb, __u32 off, const void *from, __u32 n)
{
	return bpf_skb_store_bytes(skb, OFF + off, from, n, 0);
}

/* ------------------------------------------------------------- way out */

SEC("tc/egress")
int hdr_egress(struct __sk_buff *skb)
{
	struct {
		struct ip4 ip;
		struct tcp t;
	} h;
	struct key k = { .dev = skb->ifindex };
	struct val *e;
	__u32 hl, payload, strip, seq, gso = skb->gso_size, off, cf;
	__u8 o[28] __attribute__((aligned(8)));
	__u64 rel = 0;
	int dir, lane;

	if (skb->protocol != bpf_htons(0x0800))
		return TC_ACT_UNSPEC;
	if (ld(skb, 0, &h, sizeof(h)))
		return TC_ACT_UNSPEC;
	if (h.ip.vihl != 0x45 || h.ip.proto != TCP)
		return TC_ACT_UNSPEC;
	lane = lane_of(h.t.sp);
	dir = 0;
	if (lane < 0) {
		lane = lane_of(h.t.dp);
		dir = 1;
		if (lane < 0)
			return TC_ACT_UNSPEC;
	}
	k.lport = h.t.sp;
	k.rport = h.t.dp;
	seq = bpf_ntohl(h.t.seq);

	if (h.t.fl & F_SYN) {
		e = bpf_map_lookup_elem(&hdr_subflows, &k);
		if (!(h.t.fl & F_ACK)) {
			/* ours: a new subflow (the same SYN again: as it is) */
			struct val n = { .own = seq };

			if (!e || e->own != seq)
				bpf_map_update_elem(&hdr_subflows, &k, &n, BPF_ANY);
			return TC_ACT_UNSPEC;
		}
		if (!e || !(e->flags & HAVE_ISN))
			return TC_ACT_UNSPEC;
		if (e->own != seq) {
			e->own = seq;
			e->oseq = 0;
		}
		goto stamp;
	}
	e = bpf_map_lookup_elem(&hdr_subflows, &k);
	if (!e || !(e->flags & HAVE_ISN))
		return TC_ACT_UNSPEC;
	hl = 20 + (h.t.off >> 4) * 4;
	if (LEN < hl)
		return TC_ACT_UNSPEC;
	payload = LEN - hl;
	if (payload) {
		rel = expand(e->oseq, seq - e->own);
		if ((__s64)(rel + payload - e->oseq) > 0)
			e->oseq = rel + payload;
	}
	cf = conf();
	if (!(e->flags & PEER_RESTORES) || h.t.off & 0x0f)
		goto full;

	if (!payload) {
		/* a pure ACK with nothing but the data ACK */
		struct {
			__be16 zero;
			__be16 eph;
			__be32 ack, dack;
		} c;
		__be32 dack;

		if (cf & 1 || h.t.fl != F_ACK)
			goto full;
		if (hl == 48) {
			if (ld(skb, 40, o, 8))
				goto full;
			if (get32(o) != bpf_htonl(0x1e082001))
				goto full;
			dack = get32(o + 4);
		} else if (hl == 52) {
			if (ld(skb, 40, o, 12))
				goto full;
			if (get32(o) != bpf_htonl(0x1e0c2003))
				goto full;
			dack = get32(o + 8);
		} else {
			goto full;
		}
		c.zero = 0;
		c.eph = dir ? h.t.sp : h.t.dp;
		c.ack = h.t.ack;
		c.dack = dack;
		h.ip.len = bpf_htons(32);
		h.ip.proto = ACKPROTO;
		h.ip.ttl = 0x10 | dir << 2 | lane;
		h.ip.id = (__be16)(h.t.seq & 0xffff);
		h.ip.frag = (__be16)(h.t.seq >> 16);
		h.ip.csum = h.t.win;
		/* Down to 24 bytes and up to 32: the kernel drops the pending
		 * checksum only where its start falls before the packet's
		 * (more than 20 bytes gone). Else it would write it into the
		 * address or the fields here. */
		if (bpf_skb_adjust_room(skb, -(int)(hl - 24), BPF_ADJ_ROOM_NET, FIXED_FLAGS))
			goto full;
		if (bpf_skb_adjust_room(skb, 8, BPF_ADJ_ROOM_NET, FIXED_FLAGS) ||
		    st(skb, 0, &h.ip, sizeof(h.ip)) || st(skb, 20, &c, sizeof(c))) {
			count(OUT_FAIL, 1);
			return TC_ACT_SHOT;
		}
		count(OUT_ACK, 1);
		return TC_ACT_UNSPEC;
	}

	/* data: nothing but ACK, PSH and FIN, and the DSS option last */
	if (cf & 2 || (h.t.fl & ~(F_PSH | F_FIN)) != F_ACK || h.t.urg || h.ip.tos & 0xfc)
		goto full;
	if (hl == 64 || hl == 76)
		strip = 24;
	else if (hl == 68 || hl == 80)
		strip = 28;
	else
		goto full;
	off = hl - strip;
	if (off != 40 && off != 52)
		goto full;
	{
		__u32 delta, dack, dseq, ssn, dlen, fin;

		if (strip == 24) {
			if (ld(skb, off, o, 24))
				goto full;
			fin = o[3] & 0x10;
			if (o[0] != 30 || o[1] != 22 || o[2] != 0x20 || (o[3] & ~0x10) != 0x0d ||
			    o[22] != 1 || o[23] != 1)
				goto full;
			dack = bpf_ntohl(get32(o + 4));
			dseq = bpf_ntohl(get32(o + 12));
			ssn = bpf_ntohl(get32(o + 16));
			dlen = o[20] << 8 | o[21];
		} else {
			if (ld(skb, off, o, 28))
				goto full;
			fin = o[3] & 0x10;
			if (o[0] != 30 || o[1] != 26 || o[2] != 0x20 || (o[3] & ~0x10) != 0x0f ||
			    o[26] != 1 || o[27] != 1)
				goto full;
			dack = bpf_ntohl(get32(o + 8));
			dseq = bpf_ntohl(get32(o + 16));
			ssn = bpf_ntohl(get32(o + 20));
			dlen = o[24] << 8 | o[25];
		}
		if (!dlen || !ssn)
			goto full;
		/* the whole block lies in its mapping (an infinite or a strange
		 * one travels as it is) */
		{
			__u32 at = (__u32)rel - ssn, end = dlen - (fin ? 1 : 0);

			if (at > 0xffff || at + payload > end)
				goto full;
			fin = fin && at + payload == end;
		}
		delta = dseq - ssn;
#ifdef BREAK /* (the negative test of rt.c) */
		dack &= ~1;
#endif

		h.ip.len = bpf_htons(LEN - strip);
		h.ip.s = bpf_htonl(NET5 | delta >> 5);
		h.ip.d = bpf_htonl(NET5 | dack >> 5);
		h.ip.ttl = (delta & 31) << 3 | (dack >> 2 & 7);
		h.ip.tos = (h.ip.tos & 3) |
			   ((dack & 3) << 4 | (h.t.fl & F_PSH ? C_PSH : 0) | (fin ? C_FIN : 0)) << 2;
		h.ip.csum = 0;
		h.ip.csum = ipsum(&h.ip);
		h.t.urg = bpf_htons(check(e->own, rel));
		h.t.off = ((off - 20) << 2) | R_COMP;
		h.t.fl |= F_PSH;
		/* (the SACK block before the option first: it stays in front) */
		if (off == 52) {
			if (ld(skb, 40, o, 12))
				goto full_again;
		}
		if (bpf_skb_adjust_room(skb, strip == 24 ? -24 : -28, BPF_ADJ_ROOM_NET, FIXED_FLAGS))
			goto full_again;
		if (st(skb, 0, &h, sizeof(h)) || (off == 52 && st(skb, 40, o, 12))) {
			count(OUT_FAIL, 1);
			return TC_ACT_SHOT;
		}
		count(gso ? OUT_GSO : OUT_SINGLE, 1);
		count(OUT_SEGS, gso ? (payload + gso - 1) / gso : 1);
		if (fin)
			count(OUT_DATAFIN, 1);
		return TC_ACT_UNSPEC;
	}

full_again:
	/* (the packet itself has not changed yet) */
	if (ld(skb, 0, &h, sizeof(h)))
		return TC_ACT_UNSPEC;
full:
	count(payload ? OUT_FULL : OUT_ACK_FULL, 1);
	if (payload && (gso ? gso + hl : LEN) > 1440)
		count(OUT_BIG, 1);
stamp:
	if (h.t.off & 0x0f)
		return TC_ACT_UNSPEC;
	h.t.off |= R_STAMP;
	st(skb, 32, &h.t.off, 1);
	return TC_ACT_UNSPEC;
}

/* -------------------------------------------------------------- way in */

/* A full data packet: its mapping with 32-bit numbers, so that the kernel
 * here acknowledges with 32-bit ones (8 bytes of option, not 12). */
static __always_inline void dsn32(struct __sk_buff *skb, __u32 hl)
{
	__u8 o[28] __attribute__((aligned(8)));
	__u8 n[28] __attribute__((aligned(8)));

	if (hl != 64 && hl != 68)
		return;
	__builtin_memset(n, 1, sizeof(n));
	if (hl == 68) {
		if (ld(skb, 40, o, 28))
			return;
		if (o[0] != 30 || o[1] != 26 || o[2] != 0x20 || (o[3] & ~0x10) != 0x0f)
			return;
		n[0] = 30;
		n[1] = 22;
		n[2] = 0x20;
		n[3] = o[3] & ~0x08;
		__builtin_memcpy(n + 4, o + 4, 8);
		__builtin_memcpy(n + 12, o + 16, 4);
		__builtin_memcpy(n + 16, o + 20, 4);
		__builtin_memcpy(n + 20, o + 24, 2);
		st(skb, 40, n, 28);
	} else {
		if (ld(skb, 40, o, 24))
			return;
		if (o[0] != 30 || o[1] != 22 || o[2] != 0x20 || (o[3] & ~0x10) != 0x0d)
			return;
		n[0] = 30;
		n[1] = 18;
		n[2] = 0x20;
		n[3] = o[3] & ~0x08;
		__builtin_memcpy(n + 4, o + 4, 4);
		__builtin_memcpy(n + 8, o + 12, 4);
		__builtin_memcpy(n + 12, o + 16, 4);
		__builtin_memcpy(n + 16, o + 20, 2);
		st(skb, 40, n, 24);
	}
	count(IN_DSN32, 1);
}

static __always_inline int in_ack(struct __sk_buff *skb, struct ip4 *ip)
{
	struct {
		__be16 zero, eph;
		__be32 ack, dack;
	} c;
	struct {
		struct ip4 ip;
		struct tcp t;
		__be32 dss, dack;
	} n;
	__u8 kind = ip->ttl;
	__be16 lane;

	if (LEN != 32 || (kind & 0xf8) != 0x10 || ld(skb, 20, &c, 12))
		goto bad;
	lane = bpf_htons(PORT0 + (kind & 3));
	n.ip = *ip;
	n.ip.len = bpf_htons(48);
	n.ip.proto = TCP;
	n.ip.ttl = 64;
	n.ip.id = 0;
	n.ip.frag = bpf_htons(0x4000);
	n.ip.csum = 0;
	n.ip.csum = ipsum(&n.ip);
	n.t.sp = kind & 4 ? c.eph : lane;
	n.t.dp = kind & 4 ? lane : c.eph;
	n.t.seq = (__u32)ip->frag << 16 | ip->id;
	n.t.ack = c.ack;
	n.t.off = 7 << 4;
	n.t.fl = F_ACK;
	n.t.win = ip->csum;
	n.t.csum = 0;
	n.t.urg = 0;
	n.dss = bpf_htonl(0x1e082001);
	n.dack = c.dack;
	if (bpf_skb_adjust_room(skb, 16, BPF_ADJ_ROOM_NET, FIXED_FLAGS) || st(skb, 0, &n, sizeof(n)))
		goto bad;
	count(IN_ACK, 1);
	return TC_ACT_UNSPEC;
bad:
	count(IN_FAIL, 1);
	return TC_ACT_SHOT;
}

SEC("tc/ingress")
int hdr_ingress(struct __sk_buff *skb)
{
	struct {
		struct ip4 ip;
		struct tcp t;
		__u8 opt[32];
	} n;
	struct key k = { .dev = skb->ifindex };
	struct val *e;
	struct dev *d;
	__u32 seq, hl, payload;

	if (skb->protocol != bpf_htons(0x0800))
		return TC_ACT_UNSPEC;
	if (ld(skb, 0, &n.ip, sizeof(n.ip)) || (n.ip.vihl & 0xf0) != 0x40)
		return TC_ACT_UNSPEC;
	d = bpf_map_lookup_elem(&hdr_devs, &k.dev);
	if (!d)
		return TC_ACT_UNSPEC;
	if (n.ip.vihl != 0x45 || n.ip.proto != TCP || ld(skb, 20, &n.t, sizeof(n.t)) ||
	    !(n.t.off & R_COMP)) {
		/* (WireGuard lets the peer have more addresses than its own.) */
		if (n.ip.s != d->peer) {
			count(IN_SPOOF, 1);
			return TC_ACT_SHOT;
		}
		if (n.ip.vihl != 0x45)
			return TC_ACT_UNSPEC;
		if (n.ip.proto == ACKPROTO)
			return in_ack(skb, &n.ip);
		if (n.ip.proto != TCP || ld(skb, 20, &n.t, sizeof(n.t)))
			return TC_ACT_UNSPEC;
		if (lane_of(n.t.sp) < 0 && lane_of(n.t.dp) < 0)
			return TC_ACT_UNSPEC;
		k.lport = n.t.dp;
		k.rport = n.t.sp;
		seq = bpf_ntohl(n.t.seq);
		e = bpf_map_lookup_elem(&hdr_subflows, &k);
		if (n.t.fl & F_SYN) {
			__u32 fl = HAVE_ISN | (n.t.off & R_STAMP ? PEER_RESTORES : 0);

			if (n.t.fl & F_ACK) {
				/* the answer to our SYN */
				if (e && bpf_ntohl(n.t.ack) == e->own + 1 && !(e->flags & HAVE_ISN)) {
					e->isn = seq;
					e->iseq = 0;
					e->flags = fl;
				}
			} else if (!e || !(e->flags & HAVE_ISN) || e->isn != seq) {
				struct val v = { .isn = seq, .flags = fl };

				bpf_map_update_elem(&hdr_subflows, &k, &v, BPF_ANY);
			}
			return TC_ACT_UNSPEC;
		}
		hl = 20 + (n.t.off >> 4) * 4;
		if (e) {
			if (n.t.off & R_STAMP)
				e->flags |= PEER_RESTORES;
			else
				e->flags &= ~PEER_RESTORES;
			if (LEN > hl) {
				__u64 end = expand(e->iseq, seq - e->isn) + LEN - hl;

				if ((__s64)(end - e->iseq) > 0)
					e->iseq = end;
			}
		}
		if (LEN > hl) {
			count(IN_FULL, 1);
			if (!(conf() & 4))
				dsn32(skb, hl);
		}
		return TC_ACT_UNSPEC;
	}

	/* the option left out */
	{
		__u32 delta, dack, dlen, psh, fin;
		__u64 rel;
		__be32 *w;

		k.lport = n.t.dp;
		k.rport = n.t.sp;
		hl = 20 + (n.t.off >> 4) * 4;
		if (LEN <= hl || (hl != 40 && hl != 52) || n.ip.tos & 0x0c)
			goto bad;
		payload = LEN - hl;
		delta = (bpf_ntohl(n.ip.s) & LOW27) << 5 | n.ip.ttl >> 3;
		dack = (bpf_ntohl(n.ip.d) & LOW27) << 5 | (n.ip.ttl & 7) << 2 | n.ip.tos >> 6;
		psh = n.ip.tos >> 2 & C_PSH;
		fin = n.ip.tos >> 2 & C_FIN;
		n.ip.s = d->peer;
		n.ip.d = d->own;
		n.ip.ttl = 64;
		n.ip.tos &= 3;
		n.ip.csum = 0;
		seq = bpf_ntohl(n.t.seq);
		e = bpf_map_lookup_elem(&hdr_subflows, &k);
		if (!e || !(e->flags & HAVE_ISN)) {
			/* No such subflow here: the stack resets it, as it would
			 * without the program (it has no socket, or sees no
			 * mapping). */
			count(IN_NOENTRY, 1);
			n.ip.csum = ipsum(&n.ip);
			n.t.off &= 0xf0;
			n.t.urg = 0;
			st(skb, 0, &n, 40);
			return TC_ACT_UNSPEC;
		}
		rel = expand(e->iseq, seq - e->isn);
		/* (The check is that of the start of the sender's block, which
		 * may lie before the 4 GB that this segment is behind.) */
#ifndef BREAK2
		if (n.t.urg != bpf_htons(check(e->isn, rel)) &&
		    (rel < 0xffff || n.t.urg != bpf_htons(check(e->isn, rel - 0xffff)))) {
#else /* (the negative test of rt.c) */
		if (n.t.urg != bpf_htons(check(e->isn, rel))) {
#endif
			/* of another subflow with these ports, or so late that
			 * the numbers have wrapped since */
			count(IN_STALE, 1);
			return TC_ACT_SHOT;
		}
		/* (DATA_FIN: only if the end of the block came) */
		fin = fin && n.t.fl & F_PSH;
		if (!psh)
			n.t.fl &= ~F_PSH;
		dlen = payload + (fin ? 1 : 0);
		if (dlen > 0xffff || LEN + 20 > 0xffff)
			goto bad;

		__builtin_memset(n.opt, 1, sizeof(n.opt));
		n.ip.len = bpf_htons(LEN + 20);
		n.ip.csum = ipsum(&n.ip);
		n.t.off = hl << 2; /* (20 more than now, without the IP header) */
		n.t.urg = 0;
		if (hl == 52) {
			if (ld(skb, 40, n.opt, 12))
				goto bad;
			w = (__be32 *)(n.opt + 12);
		} else {
			w = (__be32 *)n.opt;
		}
		w[0] = bpf_htonl(0x1e122005 | (fin ? 0x10 : 0));
		w[1] = bpf_htonl(dack);
		w[2] = bpf_htonl((__u32)rel + delta);
		w[3] = bpf_htonl((__u32)rel);
		w[4] = bpf_htonl(dlen << 16 | 0x0101);
		if (bpf_skb_adjust_room(skb, 20, BPF_ADJ_ROOM_NET, FIXED_FLAGS))
			goto bad;
		if (hl == 52 ? st(skb, 0, &n, 72) : st(skb, 0, &n, 60))
			goto bad;
		if ((__s64)(rel + payload - e->iseq) > 0)
			e->iseq = rel + payload;
		count(IN_COMP, 1);
		if (skb->gso_size)
			count(IN_MERGED, 1);
		if (fin)
			count(IN_DATAFIN, 1);
		return TC_ACT_UNSPEC;
	}
bad:
	count(IN_FAIL, 1);
	return TC_ACT_SHOT;
}

char LICENSE[] SEC("license") = "GPL";
