"""syscalls.py SECONDS PID CALLS_A_SECOND: system calls of a process for one call, by name, from the kernel's own counters."""
import collections, os, sys, time
T = "/sys/kernel/tracing/instances/race"
seconds, pid, rate = float(sys.argv[1]), sys.argv[2], float(sys.argv[3])
names = {0: "read", 1: "write", 20: "writev", 45: "recvfrom", 44: "sendto", 46: "sendmsg", 47: "recvmsg", 202: "futex", 232: "epoll_wait",
         233: "epoll_ctl", 281: "epoll_pwait", 426: "io_uring_enter", 24: "sched_yield", 7: "poll", 271: "ppoll", 230: "clock_nanosleep", 441: "epoll_pwait2",
         286: "timerfd_settime", 28: "madvise", 9: "mmap", 11: "munmap"}
def put(path, text):
    with open(path, "w") as file: file.write(text)
os.makedirs(T, exist_ok=True)
put(f"{T}/tracing_on", "0")
put(f"{T}/buffer_size_kb", "65536")
put(f"{T}/set_event_pid", "\n".join(os.listdir(f"/proc/{pid}/task")))
put(f"{T}/trace", "")
put(f"{T}/events/raw_syscalls/sys_enter/enable", "1")
put(f"{T}/tracing_on", "1")
time.sleep(seconds)
put(f"{T}/tracing_on", "0")
put(f"{T}/events/raw_syscalls/sys_enter/enable", "0")
count = collections.Counter()
with open(f"{T}/trace") as file:
    for line in file:
        if ": NR " in line:
            number = int(line.split(": NR ")[1].split()[0])
            count[names.get(number, number)] += 1
total = sum(count.values())
print(f"{total / seconds / rate:.2f} a call:", ", ".join(f"{k} {v / seconds / rate:.2f}" for k, v in count.most_common(6)))
