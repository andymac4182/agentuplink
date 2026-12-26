// Bad links between relays on one Linux machine, in one network namespace.
//
// Relay i (from 1) binds 10.66.0.i, which is local, and is reached by the
// others at 10.77.0.i, which is not: those packets come here through a TUN
// device, are delayed, lost or dropped as asked, get the addresses of the
// other side, and go back to the kernel. Every ordered pair has its own link.
//
// usage: relay-link NODES; then lines on stdin:
//   FROM TO key=value ...     (FROM and TO are numbers or *)
//     delay=MS (one way) loss=PERCENT burst=MS (the loss comes in
//     spells of about this long, in which nothing gets through; 0 = one by one)
//     rate=MBIT queue=MS (tail drop) cut=0|1 maxudp=BYTES maxtcp=BYTES (0 = any)
//   count                     prints and clears the counters
//   say TEXT                  prints it with the time, as every change is
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#define MAXN 8
#define RING (1u << 16)
#define PKT 1600
typedef struct { uint64_t due; uint16_t len; uint8_t b[PKT]; } entry;
typedef struct {
  entry *e; _Atomic uint32_t head, tail;
  _Atomic uint64_t delay, loss, queue, maxudp, maxtcp; _Atomic double burst, ns_per_byte; _Atomic int cut;
  int bad; uint64_t until, rng, free_at;
  _Atomic uint64_t packets, bytes, lost, cutoff, full, large;
} link_t;
static link_t l[MAXN][MAXN];
static int n, tun[MAXN];
static _Atomic uint32_t wake[MAXN];
static _Atomic int plain;
static uint64_t now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000000ull + t.tv_nsec; }
static double wall(void) { struct timespec t; clock_gettime(CLOCK_REALTIME, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static double rnd(link_t *k) { uint64_t x = k->rng; x ^= x << 13; x ^= x >> 7; x ^= x << 17; k->rng = x; return (x >> 11) * (1.0 / 9007199254740992.0); }
static int drops(link_t *k, uint64_t t) {
  double p = k->loss / 1e8, b = k->burst * 1e6; if (p <= 0) return 0; if (b <= 0) return rnd(k) < p;
  if (k->until + 10000000000ull < t) k->until = t, k->bad = 1;
  while (k->until <= t) { k->bad = !k->bad; k->until += 1 + (k->bad ? b : b * (1 - p) / p) * -log(1 - rnd(k)); }
  return k->bad;
}
static void sum_fix(uint8_t *at, const uint8_t *old, const uint8_t *new, int len) {
  uint32_t s = (uint16_t)~((at[0] << 8) | at[1]);
  for (int i = 0; i < len; i += 2) { s += (uint16_t)~((old[i] << 8) | old[i + 1]); s += (new[i] << 8) | new[i + 1]; }
  while (s >> 16) s = (s & 0xffff) + (s >> 16); s = ~s & 0xffff; at[0] = s >> 8; at[1] = s;
}
// Every relay has a queue of the one device, so a busy one holds up no other.
static void *reader(void *a) {
  int q = (intptr_t)a; uint8_t p[PKT * 2];
  for (;;) {
    int len = read(tun[q], p, sizeof p); if (len < 20 || (p[0] >> 4) != 4 || len > PKT) continue;
    // 10.66.0.s to 10.77.0.d
    // A program that binds no address comes from 10.77.0.254 and is relay 1.
    int s = p[15] - 1, d = p[19] - 1; if (p[13] == 77 && p[15] == 254) { s = 0; plain = 1; p[13] = 66; }
    if (p[13] != 66 || p[17] != 77 || s < 0 || d < 0 || s >= n || d >= n || s == d) continue;
    link_t *k = &l[s][d]; k->packets++; k->bytes += len; uint64_t t = now();
    static _Atomic int lock[MAXN][MAXN]; while (atomic_exchange(&lock[s][d], 1)) ;
    if (k->cut) { k->cutoff++; goto out; }
    uint64_t most = p[9] == 17 ? k->maxudp : p[9] == 6 ? k->maxtcp : 0; if (most && (uint64_t)len > most) { k->large++; goto out; }
    if (k->free_at < t) k->free_at = t;
    if (k->ns_per_byte > 0) { if (k->free_at - t > k->queue) { k->full++; goto out; } k->free_at += len * k->ns_per_byte; }
    if (drops(k, t)) { k->lost++; goto out; }
    uint32_t h = k->head; if (h - k->tail >= RING) { k->full++; goto out; }
    entry *e = &k->e[h & (RING - 1)]; memcpy(e->b, p, len); e->len = len; e->due = k->free_at + k->delay;
    uint8_t to[8]; memcpy(to, e->b + 12, 8); to[1] = 77; to[3] = s + 1; to[5] = 66; if (plain && d == 0) to[5] = 77, to[7] = 254;
    if (plain && s == 0) e->b[13] = 77; int ihl = (p[0] & 15) * 4;
    sum_fix(e->b + 10, e->b + 12, to, 8);
    if (p[9] == 6) sum_fix(e->b + ihl + 16, e->b + 12, to, 8);
    if (p[9] == 17 && (e->b[ihl + 6] || e->b[ihl + 7])) sum_fix(e->b + ihl + 6, e->b + 12, to, 8);
    memcpy(e->b + 12, to, 8); k->head = h + 1;
    if (!atomic_exchange(&wake[d], 1)) syscall(SYS_futex, &wake[d], FUTEX_WAKE_PRIVATE, 1, 0, 0, 0);
  out: atomic_store(&lock[s][d], 0);
  }
}
static void *writer(void *a) {
  int d = (intptr_t)a; prctl(PR_SET_TIMERSLACK, 1000);
  for (;;) {
    atomic_store(&wake[d], 0); uint64_t best = ~0ull; link_t *from = 0;
    for (int s = 0; s < n; s++) { link_t *k = &l[s][d]; if (k->e && k->head != k->tail) { uint64_t u = k->e[k->tail & (RING - 1)].due; if (u < best) best = u, from = k; } }
    uint64_t t = now(), wait = !from ? 50000000 : best > t ? best - t : 0;
    if (wait) { if (from && wait < 30000) continue; if (from) wait -= 20000; if (wait > 50000000) wait = 50000000;
      struct timespec ts = {0, wait}; syscall(SYS_futex, &wake[d], FUTEX_WAIT_PRIVATE, 0, &ts, 0, 0); continue; }
    entry *e = &from->e[from->tail & (RING - 1)]; if (write(tun[d], e->b, e->len) < 0) {} from->tail = from->tail + 1;
  }
}
static void address(int s, const char *name, const char *ip, const char *mask, int up) {
  struct ifreq f = {0}; snprintf(f.ifr_name, IFNAMSIZ, "%s", name); struct sockaddr_in *a = (void *)&f.ifr_addr; a->sin_family = AF_INET;
  if (ip) { inet_pton(AF_INET, ip, &a->sin_addr); if (ioctl(s, SIOCSIFADDR, &f)) perror(name); inet_pton(AF_INET, mask, &a->sin_addr); ioctl(s, SIOCSIFNETMASK, &f); }
  if (up) { ioctl(s, SIOCGIFFLAGS, &f); f.ifr_flags |= IFF_UP | IFF_RUNNING; ioctl(s, SIOCSIFFLAGS, &f); }
}
static void set(link_t *k, const char *key, double v) {
#define IS(x) !strcmp(key, x)
  if (IS("delay")) k->delay = v * 1e6; else if (IS("loss")) k->loss = v * 1e6; else if (IS("burst")) k->burst = v;
  else if (IS("rate")) k->ns_per_byte = v > 0 ? 8000 / v : 0; else if (IS("queue")) k->queue = v * 1e6; else if (IS("cut")) k->cut = v;
  else if (IS("maxudp")) k->maxudp = v; else if (IS("maxtcp")) k->maxtcp = v; else fprintf(stderr, "no such setting: %s\n", key);
}
int main(int c, char **v) {
  n = c > 1 ? atoi(v[1]) : 2; if (n < 2 || n > MAXN) return 1; prctl(PR_SET_PDEATHSIG, SIGKILL);
  int s = socket(AF_INET, SOCK_DGRAM, 0); address(s, "lo", 0, 0, 1);
  for (int i = 0; i < n; i++) {
    char name[16], ip[16]; snprintf(name, 16, "lo:%d", i + 1); snprintf(ip, 16, "10.66.0.%d", i + 1); address(s, name, ip, "255.255.255.255", 1);
    tun[i] = open("/dev/net/tun", O_RDWR); struct ifreq f = {.ifr_flags = IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE}; strcpy(f.ifr_name, "links");
    if (ioctl(tun[i], TUNSETIFF, &f)) { perror("tun"); return 1; }
  }
  struct ifreq f = {.ifr_qlen = 20000}; strcpy(f.ifr_name, "links"); ioctl(s, SIOCSIFTXQLEN, &f); address(s, "links", "10.77.0.254", "255.255.255.0", 1);
  for (int i = 0; i < n; i++) for (int j = 0; j < n; j++) if (i != j) { link_t *k = &l[i][j]; k->e = malloc(sizeof(entry) * RING); k->queue = 50000000; k->rng = 88172645463325252ull + i * 7919 + j * 104729; }
  pthread_t t; for (intptr_t i = 0; i < n; i++) { pthread_create(&t, 0, reader, (void *)i); pthread_create(&t, 0, writer, (void *)i); }
  printf("%.3f ready\n", wall()); fflush(stdout); char line[512];
  while (fgets(line, sizeof line, stdin)) {
    line[strcspn(line, "\n")] = 0;
    if (!strcmp(line, "count")) { for (int i = 0; i < n; i++) for (int j = 0; j < n; j++) if (l[i][j].packets) { link_t *k = &l[i][j];
        printf("%.3f count %d>%d packets=%lu bytes=%lu lost=%lu cut=%lu full=%lu large=%lu\n", wall(), i + 1, j + 1, k->packets, k->bytes, k->lost, k->cutoff, k->full, k->large); k->packets = k->bytes = k->lost = k->cutoff = k->full = k->large = 0; } fflush(stdout); continue; }
    printf("%.3f %s\n", wall(), line); fflush(stdout); if (!strncmp(line, "say", 3)) continue;
    char *save, *a = strtok_r(line, " ", &save), *b = strtok_r(0, " ", &save), *w; if (!a || !b) continue;
    char *words[16]; int count = 0; while ((w = strtok_r(0, " ", &save)) && count < 16) words[count++] = w;
    for (int i = 0; i < n; i++) for (int j = 0; j < n; j++) if (i != j && (*a == '*' || atoi(a) == i + 1) && (*b == '*' || atoi(b) == j + 1))
      for (int m = 0; m < count; m++) { char key[32]; double value; if (sscanf(words[m], "%31[^=]=%lf", key, &value) == 2) set(&l[i][j], key, value); }
  }
}
