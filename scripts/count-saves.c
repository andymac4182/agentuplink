/* Counts the disk saves of a program, and makes each take at least SAVE_MS.
 * For scripts/relay-fleet.py, which says how to build it. Linux only. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

static uint64_t *count;
static double least_ms;

__attribute__((constructor)) static void start(void) {
    const char *path = getenv("SAVES_FILE"), *ms = getenv("SAVE_MS");
    least_ms = ms ? atof(ms) : 0;
    int fd = path ? open(path, O_RDWR | O_CREAT, 0600) : -1;
    if (fd < 0 || ftruncate(fd, 8)) return;
    void *at = mmap(NULL, 8, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (at != MAP_FAILED) count = at;
    close(fd);
}

static double now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
}

static int save(const char *name, int fd) {
    int (*real)(int) = (int (*)(int))dlsym(RTLD_NEXT, name);
    double began = now_ms();
    int result = real(fd);
    double left = least_ms - (now_ms() - began);
    if (left > 0) {
        struct timespec t = {(time_t)(left / 1e3), (long)(left * 1e6) % 1000000000L};
        nanosleep(&t, NULL);
    }
    if (count) __atomic_add_fetch(count, 1, __ATOMIC_RELAXED);
    return result;
}

int fdatasync(int fd) { return save("fdatasync", fd); }
int fsync(int fd) { return save("fsync", fd); }
