#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <malloc/malloc.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

static int request_fd;
static int response_fd;

static int descriptor(const char *key)
{
    const char *value = getenv(key);
    if (value == NULL || *value == '\0')
        return -1;
    char *end;
    errno = 0;
    const long number = strtol(value, &end, 10);
    if (errno != 0 || *end != '\0' || number < 3 || number > INT_MAX)
        return -1;
    return (int)number;
}

static void *serve(void *unused)
{
    (void)unused;
    for (;;) {
        unsigned char command;
        ssize_t received;
        do {
            received = read(request_fd, &command, sizeof(command));
        } while (received < 0 && errno == EINTR);
        if (received != sizeof(command) || command != 'r')
            break;

        malloc_statistics_t stats = {0};
        malloc_zone_statistics(NULL, &stats);
        const uint64_t snapshot[] = {
            stats.blocks_in_use, stats.size_in_use,
            stats.max_size_in_use, stats.size_allocated,
        };
        ssize_t written;
        do {
            written = write(response_fd, snapshot, sizeof(snapshot));
        } while (written < 0 && errno == EINTR);
        if (written != sizeof(snapshot))
            break;
    }
    close(request_fd);
    close(response_fd);
    return NULL;
}

__attribute__((constructor))
static void start(void)
{
    request_fd = descriptor("AGENTUPLINK_HEAP_PROBE_REQUEST_FD");
    response_fd = descriptor("AGENTUPLINK_HEAP_PROBE_RESPONSE_FD");
    if (request_fd < 0 || response_fd < 0 || request_fd == response_fd)
        return;
    if (fcntl(request_fd, F_SETFD, FD_CLOEXEC) != 0
        || fcntl(response_fd, F_SETFD, FD_CLOEXEC) != 0)
        _exit(125);
    pthread_t reporter;
    if (pthread_create(&reporter, NULL, serve, NULL) != 0)
        _exit(125);
    if (pthread_detach(reporter) != 0)
        _exit(125);
}
