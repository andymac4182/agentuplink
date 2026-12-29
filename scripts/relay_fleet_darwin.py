"""Read macOS process and host counters without forking a sampler per exit group."""

import ctypes as c
import errno
import os


# Darwin's <sys/resource.h>, RUSAGE_INFO_V0. Read the child directly so
# sampling neither forks a process per tick nor rounds CPU to centiseconds.
class Usage(c.Structure):
    _fields_ = [("uuid", c.c_uint8 * 16)] + [
        (field, c.c_uint64)
        for field in ("user", "system", "idle_wakeups", "interrupt_wakeups",
                      "pageins", "wired", "resident", "footprint", "start", "exit")
    ]


# Darwin <sys/proc_info.h>, PROC_PIDTASKINFO and PROC_PIDLISTFDS.
class TaskInfo(c.Structure):
    _fields_ = [(name, c.c_uint64) for name in (
        "virtual", "resident", "user", "system", "threads_user", "threads_system"
    )] + [(name, c.c_int32) for name in (
        "policy", "faults", "pageins", "cow_faults", "messages_sent", "messages_received",
        "syscalls_mach", "syscalls_unix", "switches", "threads", "running", "priority"
    )]


class FileInfo(c.Structure):
    _fields_ = [("fd", c.c_int32), ("kind", c.c_uint32)]


lib = c.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
lib.proc_pid_rusage.argtypes = [c.c_int, c.c_int, c.POINTER(Usage)]
lib.proc_pidinfo.argtypes = [c.c_int, c.c_int, c.c_uint64, c.c_void_p, c.c_int]
timebase = (c.c_uint32 * 2)()
if lib.mach_timebase_info(c.byref(timebase)):
    raise RuntimeError("cannot read Mach clock scale")
seconds_per_tick = timebase[0] / timebase[1] / 1e9
host = lib.mach_host_self()


def sample(pid):
    usage = Usage()
    if lib.proc_pid_rusage(pid, 0, c.byref(usage)):
        if c.get_errno() == errno.ESRCH:
            return None
        raise OSError(c.get_errno(), "proc_pid_rusage")
    return (usage.resident / 1024, (usage.user + usage.system) * seconds_per_tick,
            usage.footprint / 1024, usage.idle_wakeups, usage.interrupt_wakeups)


def file_count(pid):
    # The size query includes spare slots. Count only the entries actually
    # returned, retrying if the descriptor table grew since the size query.
    size = lib.proc_pidinfo(pid, 1, 0, None, 0)
    while size > 0:
        buffer = c.create_string_buffer(size)
        used = lib.proc_pidinfo(pid, 1, 0, buffer, size)
        if used <= 0:
            break
        if used < size:
            return used // c.sizeof(FileInfo)
        size *= 2
    raise OSError(c.get_errno(), f"cannot count descriptors of process {pid}")


def usage(pid):
    task = TaskInfo()
    if lib.proc_pidinfo(pid, 4, 0, c.byref(task), c.sizeof(task)) != c.sizeof(task):
        raise OSError(c.get_errno(), f"cannot read counters of process {pid}")
    row = sample(pid)
    if row is None:
        raise ProcessLookupError(pid)
    return {
        "cpu": row[1],
        "mib": row[0] / 1024,
        "footprint_mib": row[2] / 1024,
        # The peak physical footprint in proc_pid_rusage is distinct from peak RSS.
        "peak_mib": None,
        "files": file_count(pid),
        "threads": task.threads,
    }


def busy():
    # <mach/host_info.h>, HOST_CPU_LOAD_INFO. CPU ticks use CLK_TCK, whereas
    # process times above use the Mach clock. Darwin has no steal counter.
    ticks = (c.c_uint32 * 4)()
    count = c.c_uint32(len(ticks))
    if lib.host_statistics(host, 3, ticks, c.byref(count)) or count.value != len(ticks):
        raise RuntimeError("cannot read host CPU counters")
    user, system, _, nice = ticks
    return (user + system + nice) / os.sysconf("SC_CLK_TCK"), None
