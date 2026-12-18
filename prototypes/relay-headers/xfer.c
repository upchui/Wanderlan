// PROTOTYPE, lab tool: checked transfers through the relay. Every 8 bytes of
// a stream are a function of the connection's seed and their offset, so a
// byte that is wrong, lost, repeated or moved is seen at its place, also in
// a connection that ends early.
//   xfer -s <port>
//   xfer -c <addr> <port> <up bytes> <down bytes> [connections] [rounds]
// Exit: 0 all complete and right; 2 a wrong byte or a clean end too early
// (CORRUPT / SHORT); 3 connections reset or refused, what came was right.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct head { uint64_t magic, seed, up, down; };
struct tail { uint64_t magic, got; };
#define MAGIC 0x57584645523031ull
static uint64_t mix(uint64_t s, uint64_t i) {
  uint64_t z = s + (i + 1) * 0x9e3779b97f4a7c15ull;
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
  return z ^ (z >> 31);
}
static void fill(uint8_t *b, size_t n, uint64_t seed, uint64_t at) {
  size_t i = 0;
  while (i < n) {
    uint64_t w = mix(seed, (at + i) / 8);
    unsigned o = (at + i) % 8;
    if (o == 0 && n - i >= 8) { memcpy(b + i, &w, 8); i += 8; }
    else b[i++] = (uint8_t)(w >> (8 * o));
  }
}
static int64_t check(const uint8_t *b, size_t n, uint64_t seed, uint64_t at) {
  static uint8_t w[1 << 18];
  fill(w, n, seed, at);
  if (!memcmp(b, w, n)) return -1;
  for (size_t i = 0; i < n; i++) if (b[i] != w[i]) return (int64_t)(at + i);
  return -1;
}
static uint64_t rnd(uint64_t *s) { *s = *s * 6364136223846793005ull + 1442695040888963407ull; return *s >> 33; }

// Only a transfer that is complete ends with a clean close: every other end
// here (a stall, an error, the time limit) is a reset, so that a clean end
// too early at the other end (SHORT) can only come from in between.
static int cur = -1;
static const char *cur_who = "";
static void hard(int fd) { struct linger l = { 1, 0 }; setsockopt(fd, SOL_SOCKET, SO_LINGER, &l, sizeof l); close(fd); }
static void killed(int s) { (void)s; if (cur >= 0) { hard(cur); dprintf(1, "%s ended by the time limit\n", cur_who); } _exit(3); }

// Sends `out` bytes (seed so) and takes `in` bytes (seed si) at once, then
// the tail each way. 0 right, 2 wrong, 3 cut off.
static int run(int fd, const char *who, uint64_t so, uint64_t out, uint64_t si, uint64_t in) {
  static uint8_t ob[1 << 18], ib[1 << 18];
  uint64_t sent = 0, got = 0, r = so ^ 77;
  size_t chunk = 0, done = 0;
  struct tail mine = { MAGIC, 0 }, theirs;
  size_t mt = 0, tt = 0;
  int wr = 1;
  fcntl(fd, F_SETFL, O_NONBLOCK);
  cur = fd; cur_who = who;
  signal(SIGTERM, killed);
  for (;;) {
    struct pollfd p = { fd, 0, 0 };
    int tail_ready = sent == out && got == in;
    if (sent < out || (tail_ready && mt < sizeof mine)) p.events |= POLLOUT;
    p.events |= POLLIN;
    int n = poll(&p, 1, 120000);
    if (n == 0) { printf("%s STALL sent %lu/%lu got %lu/%lu\n", who, sent, out, got, in); return 3; }
    if (p.revents & (POLLIN | POLLHUP | POLLERR)) {
      if (got < in) {
        size_t want = in - got < sizeof ib ? in - got : sizeof ib;
        ssize_t k = recv(fd, ib, want, 0);
        if (k == 0) { printf("%s SHORT: clean end after %lu of %lu\n", who, got, in); return 2; }
        if (k < 0 && errno != EAGAIN) { printf("%s cut: %s, sent %lu got %lu of %lu, all right\n", who, strerror(errno), sent, got, in); return 3; }
        if (k > 0) {
          int64_t bad = check(ib, k, si, got);
          if (bad >= 0) { printf("%s CORRUPT at byte %ld of %lu\n", who, bad, in); return 2; }
          got += k;
        }
      } else if (tt < sizeof theirs) {
        ssize_t k = recv(fd, (char *)&theirs + tt, sizeof theirs - tt, 0);
        if (k == 0) { printf("%s SHORT: no tail\n", who); return 2; }
        if (k < 0 && errno != EAGAIN) { printf("%s cut at the tail: %s\n", who, strerror(errno)); return 3; }
        if (k > 0) tt += k;
        if (tt == sizeof theirs && (theirs.magic != MAGIC || theirs.got != out)) { printf("%s CORRUPT tail: the other end got %lu of %lu\n", who, theirs.got, out); return 2; }
      } else {
        ssize_t k = recv(fd, ib, 1, 0);
        if (k > 0) { printf("%s CORRUPT: more than was sent\n", who); return 2; }
        if (k < 0 && errno != EAGAIN) { printf("%s cut at the end: %s\n", who, strerror(errno)); return 3; }
        if (k == 0 && mt == sizeof mine) return 0;
      }
    }
    if (p.revents & POLLOUT) {
      if (sent < out) {
        if (done == chunk) {
          chunk = 1 + rnd(&r) % ((rnd(&r) & 3) ? sizeof ob : 3000);
          if (chunk > out - sent) chunk = out - sent;
          fill(ob, chunk, so, sent);
          /* XFER_FLIP=<offset>: one wrong byte, to see that it is found */
          const char *flip = getenv("XFER_FLIP");
          if (flip && strtoull(flip, 0, 0) >= sent && strtoull(flip, 0, 0) < sent + chunk)
            ob[strtoull(flip, 0, 0) - sent] ^= 1;
          done = 0;
        }
        ssize_t k = send(fd, ob + done, chunk - done, MSG_NOSIGNAL);
        if (k < 0 && errno != EAGAIN) { printf("%s cut: %s, sent %lu got %lu of %lu, all right\n", who, strerror(errno), sent, got, in); return 3; }
        if (k > 0) { done += k; sent += k; }
      } else if (got == in && mt < sizeof mine) {
        mine.got = got;
        ssize_t k = send(fd, (char *)&mine + mt, sizeof mine - mt, MSG_NOSIGNAL);
        if (k < 0 && errno != EAGAIN) { printf("%s cut at the tail: %s\n", who, strerror(errno)); return 3; }
        if (k > 0) mt += k;
        if (mt == sizeof mine && wr) { shutdown(fd, SHUT_WR); wr = 0; }
      }
    }
  }
}
static int full(int fd, void *b, size_t n, int w) {
  size_t d = 0;
  while (d < n) {
    ssize_t k = w ? send(fd, (char *)b + d, n - d, MSG_NOSIGNAL) : recv(fd, (char *)b + d, n - d, 0);
    if (k <= 0) return -1;
    d += k;
  }
  return 0;
}
int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  signal(SIGPIPE, SIG_IGN);
  if (argc == 3 && !strcmp(argv[1], "-s")) {
    int l = socket(AF_INET6, SOCK_STREAM, 0), one = 1, zero = 0;
    struct sockaddr_in6 a = { .sin6_family = AF_INET6, .sin6_port = htons(atoi(argv[2])) };
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    setsockopt(l, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero);
    if (bind(l, (void *)&a, sizeof a) || listen(l, 128)) { perror("bind"); return 1; }
    signal(SIGCHLD, SIG_IGN);
    for (;;) {
      int fd = accept(l, NULL, NULL);
      if (fd < 0) continue;
      if (fork() == 0) {
        struct head h;
        close(l);
        if (full(fd, &h, sizeof h, 0) || h.magic != MAGIC) { printf("server: no head\n"); _exit(1); }
        char who[64];
        snprintf(who, sizeof who, "server %lx", h.seed);
        int e = run(fd, who, h.seed ^ 1, h.down, h.seed, h.up);
        if (e) hard(fd);
        _exit(e);
      }
      close(fd);
    }
  }
  if (argc < 6 || strcmp(argv[1], "-c")) { fprintf(stderr, "usage: see the source\n"); return 1; }
  uint64_t up = strtoull(argv[4], 0, 0), down = strtoull(argv[5], 0, 0);
  int conns = argc > 6 ? atoi(argv[6]) : 1, rounds = argc > 7 ? atoi(argv[7]) : 1, worst = 0, ok = 0, cut = 0, bad = 0;
  for (int c = 0; c < conns; c++) {
    if (fork()) continue;
    int w = 0;
    for (int r = 0; r < rounds; r++) {
      struct addrinfo hint = { .ai_socktype = SOCK_STREAM }, *ai;
      if (getaddrinfo(argv[2], argv[3], &hint, &ai)) _exit(1);
      int fd = socket(ai->ai_family, SOCK_STREAM, 0);
      struct head h = { MAGIC, ((uint64_t)getpid() << 32) ^ (time(NULL) * 1000003ull) ^ r, up, down };
      char who[64];
      snprintf(who, sizeof who, "client %lx", h.seed);
      int e = 3;
      if (connect(fd, ai->ai_addr, ai->ai_addrlen) || full(fd, &h, sizeof h, 1)) { printf("%s: %s\n", who, strerror(errno)); sleep(1); }
      else e = run(fd, who, h.seed, up, h.seed ^ 1, down);
      cur = -1;
      if (e) hard(fd); else close(fd);
      freeaddrinfo(ai);
      if (e == 2) _exit(2);
      if (e > w) w = e;
    }
    _exit(w);
  }
  int st;
  while (wait(&st) > 0) {
    int e = WIFEXITED(st) ? WEXITSTATUS(st) : 2;
    if (e == 0) ok++; else if (e == 3) cut++; else bad++;
  }
  worst = bad ? 2 : cut ? 3 : 0;
  printf("xfer: %d clients ok, %d cut off (what came was right), %d WRONG\n", ok, cut, bad);
  return worst;
}
