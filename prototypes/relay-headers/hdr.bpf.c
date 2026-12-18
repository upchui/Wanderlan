// SPDX-License-Identifier: GPL-2.0
// PROTOTYPE, for the lab only (see REPORT.md): the packets of the lane
// relay's legs without the MPTCP option, between the WireGuard devices.
//
// Way out (tc egress of every lane device, after wanderlan's program): a
// data segment, a GSO block of up to 64 KB too, loses its DSS option. What
// the other end cannot know of it (64 bits) goes into fields of the IPv4 and
// TCP headers that are constant on these connections. GSO copies them into
// every segment, GRO at the other end merges only segments of one block.
// Way in (tc ingress of every lane device): the option is written back.
//
//   delta = data sequence - subflow sequence (32 bits, one for a mapping)
//     lane port 14 | TTL 8 | DSCP 6 | added to the top 4 bits of the sequence
//   data ACK (32 bits)
//     urgent pointer 16 | upper 10 bits of the IP ID | added to the top 6
//     bits of the ACK number
//   reserved TCP bits: 8 compressed, 4 direction, 2 DATA_FIN at the end
//
// State: a map entry per subflow with the ISN of both ends and the last
// sequence and ACK numbers seen (they tell the bits added on top). Every
// uncompressed packet of a subflow whose peer's ISN is known carries the
// reserved bit 4 ("I write back"); only after that the other end leaves the
// option out.
//
// A pure ACK leaves as 32 bytes under IP protocol 252, with no state needed.

#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define TCP 6
#define ACKPROTO 252
#define PORT0 51824
#define FIXED_FLAGS (BPF_F_ADJ_ROOM_FIXED_GSO | BPF_F_ADJ_ROOM_NO_CSUM_RESET)

#define F_FIN 0x01
#define F_SYN 0x02
#define F_RST 0x04
#define F_PSH 0x08
#define F_ACK 0x10

#define R_COMP 0x08
#define R_STAMP 0x04 /* uncompressed: "I write back" */
#define R_DIR 0x04   /* compressed: the lane port is the destination */
#define R_FIN 0x02   /* compressed: DATA_FIN at the end of the mapping */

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
	__be32 peer;
	__be16 lport, rport;
};

#define HAVE_ISN 1
#define PEER_RESTORES 2
struct val {
	__u32 isn;  /* the peer's first sequence number */
	__u32 own;  /* ours */
	__u32 hseq; /* the highest sequence number seen from the peer */
	__u32 hack; /* the highest ACK number seen from the peer */
	__u32 flags;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct key);
	__type(value, struct val);
} hdr_subflows SEC(".maps");

enum {
	OUT_GSO, OUT_SINGLE, OUT_SEGS, OUT_FULL, OUT_BIG, OUT_ACK, OUT_ACK_FULL,
	OUT_FAIL, IN_COMP, IN_MERGED, IN_ACK, IN_FULL, IN_DSN32, IN_NOENTRY,
	IN_FAIL, IN_DATAFIN, OUT_DATAFIN, STATS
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

/* ------------------------------------------------------------- way out */

SEC("tc/egress")
int hdr_egress(struct __sk_buff *skb)
{
	struct {
		struct ip4 ip;
		struct tcp t;
	} h;
	struct key k = {};
	struct val *e;
	__u32 hl, payload, strip, seq, gso = skb->gso_size, off, cf;
	__u8 o[28] __attribute__((aligned(8)));
	int dir, lane;

	if (skb->protocol != bpf_htons(0x0800))
		return TC_ACT_UNSPEC;
	if (bpf_skb_load_bytes(skb, 0, &h, sizeof(h)))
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
	k.peer = h.ip.d;
	k.lport = h.t.sp;
	k.rport = h.t.dp;
	seq = bpf_ntohl(h.t.seq);

	if (h.t.fl & F_SYN) {
		e = bpf_map_lookup_elem(&hdr_subflows, &k);
		if (!(h.t.fl & F_ACK)) {
			/* ours: a new subflow (the same SYN again: as it is) */
			struct val n = { .own = seq, .hack = seq };

			if (!e || e->own != seq)
				bpf_map_update_elem(&hdr_subflows, &k, &n, BPF_ANY);
			return TC_ACT_UNSPEC;
		}
		if (!e || !(e->flags & HAVE_ISN))
			return TC_ACT_UNSPEC;
		if (e->own != seq) {
			e->own = seq;
			e->hack = seq;
		}
		goto stamp;
	}
	e = bpf_map_lookup_elem(&hdr_subflows, &k);
	if (!e || !(e->flags & HAVE_ISN))
		return TC_ACT_UNSPEC;
	hl = 20 + (h.t.off >> 4) * 4;
	if (skb->len < hl)
		return TC_ACT_UNSPEC;
	payload = skb->len - hl;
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
			if (bpf_skb_load_bytes(skb, 40, o, 8))
				goto full;
			if (get32(o) != bpf_htonl(0x1e082001))
				goto full;
			dack = get32(o + 4);
		} else if (hl == 52) {
			if (bpf_skb_load_bytes(skb, 40, o, 12))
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
		    bpf_skb_store_bytes(skb, 0, &h.ip, sizeof(h.ip), 0) ||
		    bpf_skb_store_bytes(skb, 20, &c, sizeof(c), 0)) {
			count(OUT_FAIL, 1);
			return TC_ACT_SHOT;
		}
		count(OUT_ACK, 1);
		return TC_ACT_UNSPEC;
	}

	/* data: nothing but ACK, PSH and FIN, and the DSS option last */
	if (cf & 2 || (h.t.fl & ~(F_PSH | F_FIN)) != F_ACK || h.t.urg || h.ip.tos & 0xfc)
		goto full;
	if (gso && payload > 64 * gso)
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
		__u32 delta, dack, dseq, ssn, dlen, fin, x, y;
		struct {
			struct ip4 ip;
			struct tcp t;
			__u8 sack[12];
		} n;
		__u16 p;

		if (strip == 24) {
			if (bpf_skb_load_bytes(skb, off, o, 24))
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
			if (bpf_skb_load_bytes(skb, off, o, 28))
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
			__u32 rel = seq - e->own, end = dlen - (fin ? 1 : 0);

			if (rel - ssn > 0xffff || rel - ssn + payload > end)
				goto full;
			fin = fin && rel - ssn + payload == end;
		}
		delta = dseq - ssn;

		x = delta & 15;
		y = dack & 63;
		n.ip = h.ip;
		n.t = h.t;
		__builtin_memset(n.sack, 0, sizeof(n.sack));
		n.ip.len = bpf_htons(skb->len - strip);
		n.ip.ttl = delta >> 4 & 0xff;
		n.ip.tos = (h.ip.tos & 3) | (delta >> 12 & 0x3f) << 2;
		n.ip.id = bpf_htons((dack >> 6 & 0x3ff) << 6);
		n.ip.csum = 0;
		n.ip.csum = ipsum(&n.ip);
		p = delta >> 18 << 2 | lane;
		if (dir)
			n.t.dp = bpf_htons(p);
		else
			n.t.sp = bpf_htons(p);
		n.t.seq = bpf_htonl(seq + (x << 28));
		n.t.ack = bpf_htonl(bpf_ntohl(h.t.ack) + (y << 26));
		n.t.urg = bpf_htons(dack >> 16);
		n.t.off = ((off - 20) << 2) | R_COMP | (dir ? R_DIR : 0) | (fin ? R_FIN : 0);
		/* (the last segment ends its block for GRO; a single packet never
		 * waits there for another one) */
		if (fin || !gso)
			n.t.fl |= F_PSH;
		if (off == 52 && bpf_skb_load_bytes(skb, 40, n.sack, 12))
			goto full;
		if (bpf_skb_adjust_room(skb, strip == 24 ? -24 : -28, BPF_ADJ_ROOM_NET, FIXED_FLAGS))
			goto full;
		if (off == 52 ? bpf_skb_store_bytes(skb, 0, &n, 52, 0)
			      : bpf_skb_store_bytes(skb, 0, &n, 40, 0)) {
			count(OUT_FAIL, 1);
			return TC_ACT_SHOT;
		}
		count(gso ? OUT_GSO : OUT_SINGLE, 1);
		count(OUT_SEGS, gso ? (payload + gso - 1) / gso : 1);
		if (fin)
			count(OUT_DATAFIN, 1);
		return TC_ACT_UNSPEC;
	}

full:
	count(payload ? OUT_FULL : OUT_ACK_FULL, 1);
	if (payload && (gso ? gso + hl : skb->len) > 1440)
		count(OUT_BIG, 1);
stamp:
	if (h.t.off & 0x0f)
		return TC_ACT_UNSPEC;
	h.t.off |= R_STAMP;
	bpf_skb_store_bytes(skb, 32, &h.t.off, 1, 0);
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
		if (bpf_skb_load_bytes(skb, 40, o, 28))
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
		bpf_skb_store_bytes(skb, 40, n, 28, 0);
	} else {
		if (bpf_skb_load_bytes(skb, 40, o, 24))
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
		bpf_skb_store_bytes(skb, 40, n, 24, 0);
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

	if (skb->len != 32 || (kind & 0xf8) != 0x10 || bpf_skb_load_bytes(skb, 20, &c, 12))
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
	if (bpf_skb_adjust_room(skb, 16, BPF_ADJ_ROOM_NET, FIXED_FLAGS) ||
	    bpf_skb_store_bytes(skb, 0, &n, sizeof(n), 0))
		goto bad;
	{
		struct key k = { .peer = ip->s, .lport = n.t.dp, .rport = n.t.sp };
		struct val *e = bpf_map_lookup_elem(&hdr_subflows, &k);
		__u32 seq = bpf_ntohl(n.t.seq), ack = bpf_ntohl(n.t.ack);

		if (e) {
			if ((__s32)(seq - e->hseq) > 0)
				e->hseq = seq;
			if ((__s32)(ack - e->hack) > 0)
				e->hack = ack;
		}
	}
	count(IN_ACK, 1);
	return TC_ACT_UNSPEC;
bad:
	count(IN_FAIL, 1);
	return TC_ACT_SHOT;
}

SEC("tc/ingress")
int hdr_ingress(struct __sk_buff *skb)
{
	struct ip4 ip;
	struct tcp t;
	struct key k = {};
	struct val *e;
	__u32 seq, ack, hl, payload;

	if (skb->protocol != bpf_htons(0x0800))
		return TC_ACT_UNSPEC;
	if (bpf_skb_load_bytes(skb, 0, &ip, sizeof(ip)) || ip.vihl != 0x45)
		return TC_ACT_UNSPEC;
	if (ip.proto == ACKPROTO)
		return in_ack(skb, &ip);
	if (ip.proto != TCP || bpf_skb_load_bytes(skb, 20, &t, sizeof(t)))
		return TC_ACT_UNSPEC;
	k.peer = ip.s;
	seq = bpf_ntohl(t.seq);
	ack = bpf_ntohl(t.ack);

	if (!(t.off & R_COMP)) {
		if (lane_of(t.sp) < 0 && lane_of(t.dp) < 0)
			return TC_ACT_UNSPEC;
		k.lport = t.dp;
		k.rport = t.sp;
		e = bpf_map_lookup_elem(&hdr_subflows, &k);
		if (t.fl & F_SYN) {
			__u32 fl = HAVE_ISN | (t.off & R_STAMP ? PEER_RESTORES : 0);

			if (t.fl & F_ACK) {
				/* the answer to our SYN */
				if (e && ack == e->own + 1 && !(e->flags & HAVE_ISN)) {
					e->isn = seq;
					e->hseq = seq;
					e->hack = ack;
					e->flags = fl;
				}
			} else if (!e || !(e->flags & HAVE_ISN) || e->isn != seq) {
				struct val n = { .isn = seq, .hseq = seq, .flags = fl };

				bpf_map_update_elem(&hdr_subflows, &k, &n, BPF_ANY);
			}
			return TC_ACT_UNSPEC;
		}
		if (e) {
			if ((__s32)(seq - e->hseq) > 0)
				e->hseq = seq;
			if (t.fl & F_ACK && (__s32)(ack - e->hack) > 0)
				e->hack = ack;
			if (t.off & R_STAMP)
				e->flags |= PEER_RESTORES;
			else
				e->flags &= ~PEER_RESTORES;
		}
		hl = 20 + (t.off >> 4) * 4;
		if (skb->len > hl) {
			count(IN_FULL, 1);
			if (!(conf() & 4))
				dsn32(skb, hl);
		}
		return TC_ACT_UNSPEC;
	}

	/* the option left out: the ports and the entry of the subflow first */
	{
		struct {
			struct ip4 ip;
			struct tcp t;
			__u8 opt[32];
		} n;
		__u32 delta, dack, x, y, rel, dlen, dss, fin;
		__u8 dirbit = t.off & R_DIR;
		__u16 p = bpf_ntohs(dirbit ? t.dp : t.sp);
		__be16 lane = bpf_htons(PORT0 + (p & 3));
		__be32 *w;

		if (dirbit)
			t.dp = lane;
		else
			t.sp = lane;
		k.lport = t.dp;
		k.rport = t.sp;
		e = bpf_map_lookup_elem(&hdr_subflows, &k);
		hl = 20 + (t.off >> 4) * 4;
		if (skb->len <= hl || (hl != 40 && hl != 52))
			goto bad;
		payload = skb->len - hl;
		if (!e || !(e->flags & HAVE_ISN)) {
			/* No such subflow here: the stack resets it, as it would
			 * without the program (it sees no mapping). */
			count(IN_NOENTRY, 1);
			t.off &= 0xf0;
			t.urg = 0;
			bpf_skb_store_bytes(skb, 20, &t, sizeof(t), 0);
			return TC_ACT_UNSPEC;
		}
		x = (seq - e->hseq + (1u << 27)) >> 28;
		seq -= x << 28;
		y = (ack - e->hack + (1u << 25)) >> 26;
		ack -= y << 26;
		delta = (__u32)(p >> 2) << 18 | (__u32)(ip.tos >> 2) << 12 | (__u32)ip.ttl << 4 | x;
		dack = (__u32)bpf_ntohs(t.urg) << 16 | (__u32)(bpf_ntohs(ip.id) >> 6) << 6 | y;
		rel = seq - e->isn;
		fin = (t.off & R_FIN) && (t.fl & F_PSH);
		dlen = payload + (fin ? 1 : 0);
		if (dlen > 0xffff || skb->len + 20 > 0xffff)
			goto bad;

		__builtin_memset(&n, 1, sizeof(n));
		n.ip = ip;
		n.ip.len = bpf_htons(skb->len + 20);
		n.ip.ttl = 64;
		n.ip.tos = ip.tos & 3;
		n.ip.id = 0;
		n.ip.csum = 0;
		n.ip.csum = ipsum(&n.ip);
		n.t = t;
		n.t.seq = bpf_htonl(seq);
		n.t.ack = bpf_htonl(ack);
		n.t.off = ((hl - 20 + 20) << 2);
		n.t.urg = 0;
		dss = 0x1e122005 | (fin ? 0x10 : 0);
		if (hl == 52) {
			if (bpf_skb_load_bytes(skb, 40, n.opt, 12))
				goto bad;
			w = (__be32 *)(n.opt + 12);
		} else {
			w = (__be32 *)n.opt;
		}
		w[0] = bpf_htonl(dss);
		w[1] = bpf_htonl(dack);
		w[2] = bpf_htonl(rel + delta);
		w[3] = bpf_htonl(rel);
		w[4] = bpf_htonl(dlen << 16 | 0x0101);
		if (bpf_skb_adjust_room(skb, 20, BPF_ADJ_ROOM_NET, FIXED_FLAGS))
			goto bad;
		if (hl == 52 ? bpf_skb_store_bytes(skb, 0, &n, 72, 0)
			     : bpf_skb_store_bytes(skb, 0, &n, 60, 0))
			goto bad;
		if ((__s32)(seq + payload - e->hseq) > 0)
			e->hseq = seq + payload;
		if ((__s32)(ack - e->hack) > 0)
			e->hack = ack;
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
