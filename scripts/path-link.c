// Link simulator for scripts/path-bench.py: one TUN device per node, routed by
// the last octet of 10.77.0.X. Every ordered pair has its own delay queue.
// Every node has its own speed and tail-drop queue. Loss is independent for
// each packet of up to 1,500 bytes, also inside the large batches that the
// kernel hands over whole, as it does to a network card.
// usage: path-link nodes oneway_us loss_ppm rate_mbit buffer_us seed name
// A line "oneway_us loss_ppm no_udp" on its input changes the link: 1 for
// no_udp drops everything over UDP, as a firewall can.
// SIGUSR1 turns an outage on and off. SIGTERM prints counters.
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <time.h>
#include <pthread.h>
#include <stdatomic.h>
#include <arpa/inet.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <linux/virtio_net.h>

#define MAXN 16
#define ENTRIES (1u << 17)
#define HDR ((int)sizeof(struct virtio_net_hdr))
#define FRAME (HDR + 65600)
#define MAXSEG 512

typedef struct { uint64_t due, at; uint32_t len; } entry;
// One producer, one consumer. `at` is the frame's place in `bytes`.
typedef struct {
  entry *e; uint8_t *bytes;
  _Atomic uint32_t head, tail;
  uint64_t write_at; _Atomic uint64_t read_at;
} ring;

static int n, fds[MAXN];
static ring r[MAXN][MAXN];
static _Atomic uint64_t delay_ns, loss_ppm;
static uint64_t buffer_ns, seed, ring_bytes;
static _Atomic int no_udp;
static double ns_per_byte;
static _Atomic int blackout, stop;
static _Atomic uint32_t wake[MAXN];
static _Atomic uint64_t pk[MAXN], by[MAXN], lost[MAXN], full[MAXN], werr[MAXN], late[MAXN];

static uint64_t now(void) {
  struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec * 1000000000ull + t.tv_nsec;
}
static uint64_t next_random(uint64_t *s) {
  uint64_t x = *s; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return *s = x;
}
static uint16_t fold(uint32_t s) { while (s >> 16) s = (s & 0xffff) + (s >> 16); return s; }
static uint32_t sum16(const uint8_t *p, int len) {
  uint32_t s = 0; for (int i = 0; i + 1 < len; i += 2) s += (p[i] << 8) | p[i + 1]; return s;
}

static void push(int s, int d, const uint8_t *frame, int len, uint64_t due) {
  ring *q = &r[s][d];
  uint32_t h = q->head;
  uint64_t place = q->write_at % ring_bytes;
  if (place + len > ring_bytes) q->write_at += ring_bytes - place, place = 0;
  if (h - q->tail >= ENTRIES || q->write_at + len - q->read_at > ring_bytes) { full[s]++; return; }
  memcpy(q->bytes + place, frame, len);
  q->e[h & (ENTRIES - 1)] = (entry){due, q->write_at, len};
  q->write_at += len;
  q->head = h + 1;
}

// Send packets a..b of the batch in `frame` as a batch of their own.
static void push_part(int s, int d, uint8_t *frame, int len, int a, int b, int count, uint64_t due) {
  if (a == 0 && b == count) { push(s, d, frame, len, due); return; }
  static _Thread_local uint8_t out[FRAME];
  struct virtio_net_hdr h; memcpy(&h, frame, HDR);
  uint8_t *ip = frame + HDR;
  int ihl = (ip[0] & 15) * 4, tcp = ip[9] == 6;
  int head = ihl + (tcp ? (ip[ihl + 12] >> 4) * 4 : 8), size = h.gso_size;
  int from = head + a * size, to = b == count ? len - HDR : head + b * size;
  int total = head + to - from;
  uint8_t *o = out + HDR;
  memcpy(o, ip, head); memcpy(o + head, ip + from, to - from);
  if (b - a == 1) h.gso_type = VIRTIO_NET_HDR_GSO_NONE, h.gso_size = 0;
  memcpy(out, &h, HDR);
  o[2] = total >> 8; o[3] = total;
  int id = ((o[4] << 8) | o[5]) + a; o[4] = id >> 8; o[5] = id;
  o[10] = o[11] = 0;
  uint16_t c = ~fold(sum16(o, ihl)); o[10] = c >> 8; o[11] = c;
  int l4 = total - ihl;
  uint8_t *t = o + ihl;
  if (tcp) {
    uint32_t q; memcpy(&q, t + 4, 4); q = htonl(ntohl(q) + a * size); memcpy(t + 4, &q, 4);
    if (b != count) t[13] &= ~0x09;  // FIN and PSH belong to the last packet
    if (a != 0) t[13] &= ~0x80;      // CWR belongs to the first
  } else { t[4] = l4 >> 8; t[5] = l4; }
  // The kernel finishes the checksum from the sum of the pseudo header.
  uint16_t p = fold(sum16(o + 12, 8) + o[9] + l4);
  uint8_t *check = t + (tcp ? 16 : 6); check[0] = p >> 8; check[1] = p;
  push(s, d, out, total + HDR, due);
}

static void *reader(void *arg) {
  int s = (intptr_t)arg;
  uint8_t *p = malloc(FRAME);
  if (!p) _exit(1);
  uint64_t rng = seed * 7919 + s * 104729 + 88172645463325252ull, free_at = 0;
  while (!stop) {
    int l = read(fds[s], p, FRAME);
    if (l < 0 && errno == EINTR) continue;
    if (l <= 0) { perror("tun read"); _exit(1); }
    uint8_t *ip = p + HDR;
    if (l < HDR + 20 || (ip[0] >> 4) != 4) continue;
    int d = ip[19] - 1;
    if (ip[16] != 10 || d < 0 || d >= n || d == s) continue;
    struct virtio_net_hdr h; memcpy(&h, p, HDR);
    int ihl = (ip[0] & 15) * 4, count = 1, head = 0;
    if (h.gso_type != VIRTIO_NET_HDR_GSO_NONE && h.gso_size) {
      head = ihl + (ip[9] == 6 ? (ip[ihl + 12] >> 4) * 4 : 8);
      count = (l - HDR - head + h.gso_size - 1) / h.gso_size;
      if (count < 1) count = 1;
      if (count > MAXSEG) continue;
    }
    pk[s] += count;
    uint64_t t = now();
    if (free_at < t) free_at = t;
    if (blackout || (no_udp && ip[9] == 17)) { lost[s] += count; continue; }
    int start = -1;  // the first packet of a run that survives
    for (int i = 0; i <= count; i++) {
      int keep = 0;
      if (i < count) {
        int bytes = count == 1 ? l - HDR
          : i + 1 < count ? head + h.gso_size : l - HDR - (count - 1) * h.gso_size;
        by[s] += bytes;
        if (ns_per_byte > 0 && free_at - t > buffer_ns) full[s]++;
        else {
          free_at += (uint64_t)(bytes * ns_per_byte);
          if (loss_ppm && next_random(&rng) % 1000000 < loss_ppm) lost[s]++; else keep = 1;
        }
      }
      if (keep) { if (start < 0) start = i; }
      else if (start >= 0) { push_part(s, d, p, l, start, i, count, free_at + delay_ns); start = -1; }
    }
    if (atomic_exchange(&wake[d], 1) == 0) syscall(SYS_futex, &wake[d], FUTEX_WAKE_PRIVATE, 1, 0, 0, 0);
  }
  return 0;
}

static void *writer(void *arg) {
  int d = (intptr_t)arg;
  prctl(PR_SET_TIMERSLACK, 1000);
  while (!stop) {
    atomic_store(&wake[d], 0);
    uint64_t best = ~0ull; int bs = -1;
    for (int s = 0; s < n; s++) {
      ring *q = &r[s][d];
      if (q->head != q->tail) {
        uint64_t u = q->e[q->tail & (ENTRIES - 1)].due;
        if (u < best) { best = u; bs = s; }
      }
    }
    uint64_t t = now();
    if (bs < 0) {
      struct timespec ts = {0, 50000000};
      syscall(SYS_futex, &wake[d], FUTEX_WAIT_PRIVATE, 0, &ts, 0, 0); continue;
    }
    if (best > t) {
      uint64_t w = best - t;
      if (w > 30000) {
        struct timespec ts = {0, (long)(w > 50000000 ? 50000000 : w - 20000)};
        // a packet from another source may be due sooner, so sleep on the futex
        if (n > 2) syscall(SYS_futex, &wake[d], FUTEX_WAIT_PRIVATE, 0, &ts, 0, 0); else nanosleep(&ts, 0);
      }
      continue;
    }
    if (t - best > 1000000) late[d]++;
    ring *q = &r[bs][d];
    entry *e = &q->e[q->tail & (ENTRIES - 1)];
    if (write(fds[d], q->bytes + e->at % ring_bytes, e->len) < 0) werr[d]++;
    q->read_at = e->at + e->len;
    q->tail = q->tail + 1;
  }
  return 0;
}

static void *changes(void *arg) {
  (void)arg;
  char line[128]; unsigned long d, l; int u;
  while (fgets(line, sizeof line, stdin))
    if (sscanf(line, "%lu %lu %d", &d, &l, &u) == 3) delay_ns = d * 1000, loss_ppm = l, no_udp = u;
  return 0;
}

static void term(int s) { (void)s; stop = 1; }
static void usr(int s) { (void)s; blackout = !blackout; }

int main(int c, char **v) {
  if (c < 8) return 1;
  n = atoi(v[1]); delay_ns = atoll(v[2]) * 1000; loss_ppm = atoll(v[3]);
  if (n < 2 || n > MAXN) return 1;
  double m = atof(v[4]); ns_per_byte = m > 0 ? 8000.0 / m : 0;
  buffer_ns = atoll(v[5]) * 1000; seed = atoll(v[6]) + 1;
  // Room for what the link and its queue hold at once, and as much again. The
  // link may become a long one later.
  uint64_t longest = delay_ns > 50000000 ? delay_ns : 50000000;
  ring_bytes = 2 * (uint64_t)((longest + buffer_ns) / (ns_per_byte > 0 ? ns_per_byte : 0.8)) + (16 << 20);
  for (int i = 0; i < n; i++) {
    fds[i] = open("/dev/net/tun", O_RDWR);
    struct ifreq f = {0};
    f.ifr_flags = IFF_TUN | IFF_NO_PI | IFF_VNET_HDR;
    snprintf(f.ifr_name, IFNAMSIZ, "%s%d", v[7], i);
    if (ioctl(fds[i], TUNSETIFF, &f) < 0) { perror("tun"); return 1; }
    if (ioctl(fds[i], TUNSETOFFLOAD, TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_USO4 | TUN_F_USO6) < 0) {
      perror("offload"); return 1;
    }
  }
  for (int i = 0; i < n; i++) for (int j = 0; j < n; j++) if (i != j) {
    r[i][j].e = calloc(ENTRIES, sizeof(entry));
    r[i][j].bytes = malloc(ring_bytes);
    if (!r[i][j].e || !r[i][j].bytes) return 1;
  }
  signal(SIGTERM, term); signal(SIGINT, term); signal(SIGUSR1, usr);
  pthread_t t;
  for (intptr_t i = 0; i < n; i++) {
    if (pthread_create(&t, 0, reader, (void *)i) ||
        pthread_create(&t, 0, writer, (void *)i)) return 1;
  }
  if (pthread_create(&t, 0, changes, 0)) return 1;
  puts("ready"); fflush(stdout);
  while (!stop) usleep(20000);
  for (int i = 0; i < n; i++)
    printf("{\"node\":%d,\"packets\":%lu,\"bytes\":%lu,\"lost\":%lu,\"buffer_drops\":%lu,\"write_errors\":%lu,\"late\":%lu}\n",
           i, pk[i], by[i], lost[i], full[i], werr[i], late[i]);
  fflush(stdout); _exit(0);
}
