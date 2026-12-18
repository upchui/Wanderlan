// PROTOTYPE, lab tool: both programs of hdr.bpf.c on random packets, way out
// of one box and way in of the other, every field of what comes out compared
// with what went in. Two boxes, many subflows over the whole sequence space
// (wraps of both numbers), packets lost, sent twice and out of order.
//   rt load                  only the verifier (OFF 0, as on WireGuard)
//   rt [subflows] [steps] [jump] [seed]
// jump: the most a sequence number moves between two packets. A compressed
// packet that comes more than 2 GB late must be refused, any other one right.
// rt-broken has a program that loses a bit: it must fail (the negative test).
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/bpf.h>
#include <sys/resource.h>
#include <sys/utsname.h>

__asm__(".section .rodata\n.balign 16\n.global o0\no0: .incbin \"hdr.o\"\n.global o0e\no0e:\n"
        ".balign 16\n.global o14\no14: .incbin \"hdr14.o\"\n.global o14e\no14e:\n.previous\n");
extern const char o0[], o0e[], o14[], o14e[];

// (Debian's static libelf misses these two of its own: trees of sections
// looked up by offset, not used here.)
void eu_search_tree_init(void *t) { (void)t; }
void eu_search_tree_fini(void *t, void (*f)(void *)) { (void)t; (void)f; }

static uint64_t rs = 88172645463325252ull;
static uint32_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs >> 16; }
static uint32_t upto(uint32_t n) { return n ? (uint32_t)(((uint64_t)rnd() * n) >> 32) : 0; }
static int one_in(uint32_t n) { return upto(n) == 0; }

struct box { struct bpf_object *o; int out, in; };
static int load(struct box *b, const char *p, const char *e, int say) {
  LIBBPF_OPTS(bpf_object_open_opts, oo);
  b->o = bpf_object__open_mem(p, e - p, &oo);
  if (!b->o) return -1;
  struct bpf_program *g;
  static char log[2][65536];
  int i = 0;
  bpf_object__for_each_program(g, b->o) {
    bpf_program__set_type(g, BPF_PROG_TYPE_SCHED_CLS);
    bpf_program__set_log_buf(g, log[i], sizeof log[i]);
    bpf_program__set_log_level(g, 4);
    i++;
  }
  int r = bpf_object__load(b->o);
  i = 0;
  bpf_object__for_each_program(g, b->o) {
    if (say || r) { char *q = strstr(log[i], "processed"); printf("  BPF %s: %s\n", bpf_program__name(g), r || !q ? log[i] : q); }
    i++;
  }
  if (r) return r;
  b->out = bpf_program__fd(bpf_object__find_program_by_name(b->o, "hdr_egress"));
  b->in = bpf_program__fd(bpf_object__find_program_by_name(b->o, "hdr_ingress"));
  return 0;
}

static unsigned long runs;
static int run(int fd, uint8_t *pkt, int n, uint8_t *to, int max) {
  LIBBPF_OPTS(bpf_test_run_opts, t, .data_in = pkt, .data_size_in = n, .data_out = to, .data_size_out = max);
  int r = bpf_prog_test_run_opts(fd, &t);
  runs++;
  if (r) { printf("test_run: %d\n", r); exit(1); }
  if ((int)t.retval != -1) return -1; /* dropped */
  return t.data_size_out;
}

struct side { uint64_t pos; uint32_t isn, nxt, una; uint64_t dnxt; uint32_t rcv; uint64_t drcv; uint32_t addr; uint16_t port; uint64_t key; };
static void w16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v; }
static void w32(uint8_t *p, uint32_t v) { w16(p, v >> 16); w16(p + 2, v); }
static void w64(uint8_t *p, uint64_t v) { w32(p, v >> 32); w32(p + 4, v); }
static uint16_t r16(const uint8_t *p) { return p[0] << 8 | p[1]; }
static uint32_t r32(const uint8_t *p) { return (uint32_t)r16(p) << 16 | r16(p + 2); }
static uint16_t sum(const uint8_t *p, int n) { uint32_t s = 0; for (int i = 0; i < n; i += 2) s += r16(p + i); while (s >> 16) s = (s & 0xffff) + (s >> 16); return s; }

struct pkt { uint8_t b[1600]; int n; };
#define ETH 14
// A packet of side `a` to `b`: options of `ol` bytes, payload of `pl`.
static void build(struct pkt *k, struct side *a, struct side *b, uint32_t seq, uint32_t ack, int fl, int ecn, const uint8_t *opt, int ol, int pl) {
  uint8_t *p = k->b;
  memset(p, 0, ETH); p[12] = 8;
  p += ETH;
  memset(p, 0, 40);
  p[0] = 0x45; p[1] = ecn; w16(p + 2, 40 + ol + pl); w16(p + 4, rnd()); w16(p + 6, 0x4000); p[8] = 64; p[9] = 6;
  w32(p + 12, a->addr); w32(p + 16, b->addr); w16(p + 10, ~sum(p, 20));
  w16(p + 20, a->port); w16(p + 22, b->port); w32(p + 24, seq); w32(p + 28, ack);
  p[32] = (20 + ol) << 2; p[33] = fl; w16(p + 34, rnd()); w16(p + 36, rnd());
  memcpy(p + 40, opt, ol);
  for (int i = 0; i < pl; i++) p[40 + ol + i] = rnd();
  k->n = ETH + 40 + ol + pl;
}

struct dss { int there, fin; uint32_t dack, dsn, ssn, dlen; };
static int parse(const uint8_t *p, int hl, struct dss *d, uint8_t *sack) {
  int i = 40; memset(d, 0, sizeof *d); sack[0] = 0;
  while (i < hl) {
    if (p[i] == 1) { i++; continue; }
    if (p[i] == 0) break;
    int l = p[i + 1]; if (l < 2 || i + l > hl) return -1;
    if (p[i] == 5) memcpy(sack, p + i, l);
    if (p[i] == 30 && p[i + 2] >> 4 == 2) {
      int f = p[i + 3], o = i + 4; d->there = 1; d->fin = !!(f & 0x10);
      if (f & 1) { if (f & 2) o += 4; d->dack = r32(p + o); o += 4; }
      if (f & 4) { if (f & 8) o += 4; d->dsn = r32(p + o); d->ssn = r32(p + o + 4); d->dlen = r16(p + o + 8); o += 10; }
      if (o != i + l) return -2;
    }
    i += l;
  }
  return 0;
}

static unsigned long n_comp, n_ack, n_full, n_wrong, n_pkts, n_drop, n_fin, n_sack, n_wrap, n_old, n_cut, n_over;
static char why[200];
// Compares what came out with what went in. 0: the same for TCP and MPTCP.
static int same(const struct pkt *a, const struct pkt *b, uint32_t isn) {
  const uint8_t *p = a->b + ETH, *q = b->b + ETH;
  if (b->n < ETH + 40 || q[0] != 0x45 || q[9] != 6) return sprintf(why, "no TCP: n %d %02x proto %d", b->n, q[0], q[9]);
  int ha = 20 + (p[32] >> 4) * 4, hb = 20 + (q[32] >> 4) * 4, pa = a->n - ETH - ha, pb = b->n - ETH - hb;
  if (r16(q + 2) != b->n - ETH) return sprintf(why, "length");
  if (sum(q, 20) != 0xffff) return sprintf(why, "IP checksum");
  if (memcmp(p + 12, q + 12, 8)) return sprintf(why, "addresses");
  if (memcmp(p + 20, q + 20, 4)) return sprintf(why, "ports %d %d, %d %d", r16(p + 20), r16(p + 22), r16(q + 20), r16(q + 22));
  if (r32(p + 24) != r32(q + 24)) return sprintf(why, "seq %u, %u", r32(p + 24), r32(q + 24));
  if (r32(p + 28) != r32(q + 28)) return sprintf(why, "ack %u, %u", r32(p + 28), r32(q + 28));
  if ((p[33] | 8) != (q[33] | 8)) return sprintf(why, "flags %x %x", p[33], q[33]);
  if (r16(p + 34) != r16(q + 34)) return sprintf(why, "window");
  if ((p[1] & 3) != (q[1] & 3) || r16(q + 6) != 0x4000) return sprintf(why, "ECN or DF");
  if (pa != pb || memcmp(p + ha, q + hb, pa)) return sprintf(why, "payload %d %d", pa, pb);
  struct dss x, y; uint8_t sx[40] = {}, sy[40] = {};
  if (parse(p, ha, &x, sx) || parse(q, hb, &y, sy)) return sprintf(why, "options");
  if (memcmp(sx, sy, 40)) return sprintf(why, "SACK");
  if (x.there != y.there) return sprintf(why, "DSS there %d %d", x.there, y.there);
  if (x.there && x.dack != y.dack) return sprintf(why, "data ACK %u %u", x.dack, y.dack);
  if (x.there && pa) {
    uint32_t rel = r32(q + 24) - isn;
    // every byte of this packet belongs to the same byte of the connection,
    // none beyond the mapping sent, the end at the same place
    if (rel - y.ssn + y.dsn != rel - x.ssn + x.dsn) return sprintf(why, "mapping %u:%u, %u:%u", x.ssn, x.dsn, y.ssn, y.dsn);
    uint32_t ex = x.dsn + x.dlen, ey = y.dsn + y.dlen;
    if (y.fin && (!x.fin || ex != ey)) return sprintf(why, "DATA_FIN");
    if ((int32_t)(ey - ex) > 0) return sprintf(why, "mapping too long");
    if (rel < y.ssn || rel + pb > y.ssn + y.dlen - y.fin) return sprintf(why, "payload beyond its mapping");
    if (x.fin && !y.fin && rel + pa == x.ssn + x.dlen - 1) return sprintf(why, "DATA_FIN lost");
  }
  return 0;
}

int main(int c, char **v) {
  struct utsname u; uname(&u);
  struct rlimit rl = { RLIM_INFINITY, RLIM_INFINITY }; setrlimit(RLIMIT_MEMLOCK, &rl);
  setvbuf(stdout, 0, _IOLBF, 0);
  libbpf_set_print(0);
  struct box w;
  printf("kernel %s %s\n", u.release, u.machine);
  // (tests/pi/boot-kernels starts it as it starts the tests of the crate,
  // and shows lines with "BPF" or "test result")
  int boot = c > 1 && !strncmp(v[1], "--", 2);
  if (boot) c = 1;
  if (load(&w, o0, o0e, 1)) { printf("RT LOAD FAILED\n"); return 1; }
  if (c > 1 && !strcmp(v[1], "load")) { printf("RT LOAD OK\n"); return 0; }
  int flows = c > 1 ? atoi(v[1]) : 100, steps = c > 2 ? atoi(v[2]) : 1000;
  uint32_t jump = c > 3 ? strtoul(v[3], 0, 0) : 4000000;
  if (c > 4) rs ^= strtoull(v[4], 0, 0) * 0x9e3779b97f4a7c15ull;
  struct box x[2];
  if (load(&x[0], o14, o14e, 0) || load(&x[1], o14, o14e, 0)) { printf("RT LOAD FAILED (14)\n"); return 1; }
  static struct { struct pkt in, wire; int n; int to; uint32_t isn; uint64_t pos; } late[8];
  static struct pkt k, o, t;
  for (int f = 0; f < flows; f++) {
    struct side s[2];
    for (int i = 0; i < 2; i++) {
      s[i].isn = one_in(3) ? -upto(20000000) : rnd(); s[i].nxt = s[i].una = s[i].isn + 1;
      s[i].key = (uint64_t)rnd() << 32 | (one_in(3) ? -upto(20000000) : rnd()); s[i].dnxt = s[i].key;
      s[i].addr = 0xf0000000u | ((upto(0x08000000u) & ~1u) + i); s[i].pos = 0;
    }
    for (int i = 0; i < 2; i++) {
      uint32_t dev = 1, ad[2] = { htonl(s[i].addr), htonl(s[!i].addr) };
      if (bpf_map_update_elem(bpf_object__find_map_fd_by_name(x[i].o, "hdr_devs"), &dev, ad, 0)) { printf("no hdr_devs\n"); return 1; }
    }
    int lane = 51824 + upto(4), srv = upto(2);
    s[srv].port = lane; s[!srv].port = 32768 + upto(28000);
    for (int i = 0; i < 2; i++) { s[i].rcv = s[!i].nxt; s[i].drcv = s[!i].dnxt; }
    int nl = 0;
    // the handshake: SYN, SYN/ACK, ACK (none lost here)
    for (int h = 0; h < 3; h++) {
      int a = h == 1 ? srv : !srv;
      build(&k, &s[a], &s[!a], h == 2 ? s[a].nxt : s[a].isn, h ? s[a].rcv : 0, h == 0 ? 2 : h == 1 ? 0x12 : 0x10, 0, 0, 0, 0);
      int n = run(x[a].out, k.b, k.n, o.b, sizeof o.b);
      if (n < 0) { printf("handshake dropped (way out)\n"); return 1; }
      n = run(x[!a].in, o.b, n, t.b, sizeof t.b);
      if (n < 0) { printf("handshake dropped (way in)\n"); return 1; }
    }
    for (int st = 0; st < steps; st++) {
      int a = upto(2); struct side *m = &s[a], *y = &s[!a];
      uint8_t opt[40]; int ol = 0, pl = 0, fl = 0x10; uint32_t seq = m->nxt;
      int d8 = one_in(2), ecn = upto(4);
      uint64_t dack = m->drcv;
      if (one_in(3)) {  // a pure ACK
        opt[0] = 30; opt[1] = d8 ? 12 : 8; opt[2] = 0x20; opt[3] = d8 ? 3 : 1;
        if (d8) w64(opt + 4, dack); else w32(opt + 4, dack);
        ol = opt[1];
      } else {          // data: new, or old again
        pl = one_in(4) ? 1 + upto(1400) : 1400;
        int sack = one_in(3), fin = one_in(50), more = upto(3) * 1400, off = upto(3) * 1400;
        uint64_t dsn;
        if (one_in(5) && m->nxt != m->una) seq = m->una + upto(m->nxt - m->una);
        // the mapping began `off` before this packet and goes on `more` after it
        uint32_t rel = seq - m->isn; if (off >= (int)rel) off = 0;
        dsn = m->dnxt + upto(1 << 20) - (1 << 19);
        if (sack) { memset(opt, 1, 2); opt[2] = 5; opt[3] = 10; w32(opt + 4, rnd()); w32(opt + 8, rnd()); ol = 12; n_sack++; }
        uint8_t *q = opt + ol;
        q[0] = 30; q[2] = 0x20; q[3] = 0x0c | (d8 ? 3 : 1) | (fin ? 0x10 : 0); int z = 4;
        if (d8) { w64(q + z, dack); z += 8; } else { w32(q + z, dack); z += 4; }
        w64(q + z, dsn); w32(q + z + 8, rel - off); w16(q + z + 12, off + pl + more + fin); z += 14; q[1] = z; q[z] = q[z + 1] = 1; ol += z + 2;
        if (one_in(8)) fl |= 8;
        if (seq == m->nxt) { uint32_t was = m->nxt, by = pl + upto(jump), left = -(m->nxt - m->isn);
          // (often to just before the next 4 GB of the subflow)
          if (left > 3000 && left < 200000000) by = left - 1 - upto(1300);
          m->nxt += by; m->pos += by; m->dnxt = dsn + pl; if (m->nxt < was) n_wrap++; }
        if (fin && !more) n_fin++;
      }
      uint64_t pos = m->pos;
      build(&k, m, y, seq, m->rcv, fl, ecn, opt, ol, pl);
      int n = run(x[a].out, k.b, k.n, o.b, sizeof o.b);
      if (n < 0) { printf("dropped on the way out\n"); n_wrong++; continue; }
      n_pkts++;
      if (o.b[ETH + 9] == 252) n_ack++; else if (o.b[ETH + 32] & 8) n_comp++; else n_full++;
      // a later segment of the block: GSO copies the header, with its sequence
      if (pl > 1 && o.b[ETH + 9] == 6 && o.b[ETH + 32] & 8 && one_in(2)) {
        int j = 1 + upto(pl - 1), hw = 20 + (o.b[ETH + 32] >> 4) * 4, hk = 40 + ol;
        struct { struct pkt *p; int h; } two[2] = { { &o, hw }, { &k, hk } };
        o.n = n;
        for (int i = 0; i < 2; i++) {
          uint8_t *q = two[i].p->b + ETH;
          memmove(q + two[i].h, q + two[i].h + j, two[i].p->n - ETH - two[i].h - j);
          two[i].p->n -= j; w16(q + 2, two[i].p->n - ETH); w16(q + 10, 0); w16(q + 10, ~sum(q, 20)); w32(q + 24, r32(q + 24) + j);
        }
        n = o.n; n_cut++;
        if ((uint32_t)(r32(k.b + ETH + 24) - m->isn) < (uint32_t)j) n_over++;
      }
      int at = -1, lost = 0;
      if (one_in(10)) { n_drop++; lost = 1; }              // lost
      else if (one_in(4) && nl < 8) at = nl++;   // late
      for (int pass = 0; pass < 2; pass++) {     // this one, then maybe a late one
        struct pkt *in = &k, *wire = &o; int to = !a; uint32_t isn = m->isn; int i = -1;
        if (pass == 0) {
          if (at >= 0) { late[at].in = k; late[at].wire = o; late[at].n = n; late[at].to = !a; late[at].isn = m->isn; late[at].pos = pos; continue; }
          if (lost) continue;
        } else {
          if (!nl || !one_in(3)) continue;
          i = upto(nl); in = &late[i].in; wire = &late[i].wire; n = late[i].n; to = late[i].to; isn = late[i].isn;
        }
        int g = run(x[to].in, wire->b, n, t.b, sizeof t.b);
        t.n = g;
        // (what it is behind now; new packets within `jump` of the last one)
        int64_t behind = i >= 0 ? (int64_t)(s[!to].pos - late[i].pos) : 0;
        int comp = wire->b[ETH + 9] == 6 && wire->b[ETH + 32] & 8;
        if (comp && g < 0 && behind > (1ll << 31) - 2 * (int64_t)jump - 420000000) { n_old++; if (!one_in(4)) late[i] = late[--nl]; continue; }
        if (comp && g >= 0 && behind > (1ll << 31) + 2 * (int64_t)jump + 420000000) { if (n_wrong++ < 5) printf("WRONG: subflow %d step %d: taken %lld behind\n", f, st, (long long)behind); }
        if (g < 0 || same(in, &t, isn)) {
          if (g < 0) strcpy(why, "dropped on the way in");
          if (n_wrong++ < 5) printf("WRONG: subflow %d step %d: %s\n", f, st, why);
        }
        if (i >= 0 && !one_in(4)) late[i] = late[--nl];  // (else it comes a second time)
      }
      // what the other side has by now (its ACKs are never below)
      if (one_in(2)) { y->rcv = m->nxt; y->drcv = m->dnxt; m->una = m->nxt - upto(m->nxt - m->una < 8000000 ? m->nxt - m->una : 8000000); }
    }
  }
  printf("packets %lu: compressed %lu, short ACKs %lu, full %lu; SACK %lu, DATA_FIN %lu, sequence wraps %lu, later segments of a block %lu (%lu over the 4 GB), over 2 GB late and refused %lu; %lu runs\n",
         n_pkts, n_comp, n_ack, n_full, n_sack, n_fin, n_wrap, n_cut, n_over, n_old, runs);
  printf("RT %s: %lu wrong\n", n_wrong ? "FAILED" : "OK", n_wrong);
  if (boot) printf("test result: %s. %d passed; %d failed; BPF packets %lu, compressed %lu, short ACKs %lu\n", n_wrong ? "FAILED" : "ok", !n_wrong, !!n_wrong, n_pkts, n_comp, n_ack);
  return n_wrong ? 2 : 0;
}
