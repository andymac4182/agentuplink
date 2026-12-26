// Standalone copy of the host probe's process counter interface.
#include <libproc.h>
#include <stdint.h>
#include <sys/resource.h>
#include <unistd.h>

int measured_counts(uint64_t out[2]) {
    struct rusage_info_v4 snapshot = {0};
    if (proc_pid_rusage(getpid(), RUSAGE_INFO_V4, (rusage_info_t *)&snapshot) != 0)
        return -1;
    out[0] = snapshot.ri_instructions;
    out[1] = snapshot.ri_cycles;
    return 0;
}
