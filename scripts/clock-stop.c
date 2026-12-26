// The clocks of a machine that was suspended, for one process.
//
//   cc -O2 -shared -fPIC -o target/clock-stop.so scripts/clock-stop.c
//
// A process that is only stopped finds its clocks where they should be when
// it goes on. On a suspended machine the monotonic clock stood still, and the
// wall clock may be behind too until something sets it. Preloaded, with
// CLOCK_STOP_DIR set, this subtracts two numbers of nanoseconds from what the
// clocks say: the ones that DIR/PID holds, for the monotonic and the wall
// clock. scripts/relay-faults.py writes them.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static _Atomic int64_t *behind;

__attribute__((constructor)) static void start(void) {
  const char *directory = getenv("CLOCK_STOP_DIR");
  char path[4096];
  if (!directory) return;
  snprintf(path, sizeof path, "%s/%d", directory, getpid());
  int file = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  if (file < 0 || ftruncate(file, 16)) return;
  void *shared = mmap(0, 16, PROT_READ, MAP_SHARED, file, 0);
  close(file);
  if (shared != MAP_FAILED) behind = shared;
}

int clock_gettime(clockid_t clock, struct timespec *at) {
  long failed = syscall(SYS_clock_gettime, clock, at);
  if (failed || !behind) return (int)failed;
  int wall = clock == CLOCK_REALTIME || clock == CLOCK_REALTIME_COARSE;
  int monotonic = clock == CLOCK_MONOTONIC || clock == CLOCK_MONOTONIC_COARSE || clock == CLOCK_MONOTONIC_RAW;
  if (!wall && !monotonic) return 0;
  int64_t now = at->tv_sec * 1000000000LL + at->tv_nsec - behind[wall];
  at->tv_sec = now / 1000000000LL;
  at->tv_nsec = now % 1000000000LL;
  return 0;
}
