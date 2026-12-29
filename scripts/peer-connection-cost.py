"""Sample a release connection_cost test process on macOS. Output JSON lines."""
import argparse
import ctypes
import errno
import itertools
import json
import os
import re
import statistics
import subprocess
import threading
import time


# Darwin's <sys/resource.h>, RUSAGE_INFO_V0. Read the child directly so
# sampling neither forks a process per tick nor rounds CPU to centiseconds.
class Usage(ctypes.Structure):
    _fields_ = [("uuid", ctypes.c_uint8 * 16)] + [
        (field, ctypes.c_uint64)
        for field in ("user", "system", "idle_wakeups", "interrupt_wakeups",
                      "pageins", "wired", "resident", "footprint", "start", "exit")
    ]


lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
lib.proc_pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.POINTER(Usage)]
timebase = (ctypes.c_uint32 * 2)()
if lib.mach_timebase_info(ctypes.byref(timebase)):
    raise RuntimeError("cannot read Mach clock scale")
seconds_per_tick = timebase[0] / timebase[1] / 1e9


def sample(pid):
    usage = Usage()
    if lib.proc_pid_rusage(pid, 0, ctypes.byref(usage)):
        if ctypes.get_errno() == errno.ESRCH:
            return None
        raise OSError(ctypes.get_errno(), "proc_pid_rusage")
    return (usage.resident / 1024, (usage.user + usage.system) * seconds_per_tick,
            usage.footprint / 1024, usage.idle_wakeups, usage.interrupt_wakeups)


def measure(binary, count, rounds, idle):
    env = dict(os.environ, PEER_LINKS=str(count), PEER_ROUNDS=str(rounds),
               PEER_IDLE_SECONDS=str(idle))
    with subprocess.Popen(
        [binary, "--exact", "connection_cost", "--ignored", "--nocapture"],
        stdout=subprocess.PIPE, text=True, env=env
    ) as proc:
        samples = []
        stop = threading.Event()

        def monitor():
            while not stop.is_set():
                reading = sample(proc.pid)
                if reading:
                    samples.append((time.monotonic(), *reading))
                stop.wait(0.05)

        observer = threading.Thread(target=monitor, daemon=True)
        observer.start()
        marks = {}
        for line in proc.stdout:
            match = re.search(r"cost (idle|active|done)", line)
            if match:
                marks[match[1]] = time.monotonic()
            if "cost done" in line:
                completed = int(re.search(r"(?:echoes|requests)=(\d+)", line)[1])
                if completed != count * rounds:
                    raise RuntimeError("unexpected operation count")
                seconds = float(line.split("seconds=")[1])
        stop.set()
        observer.join()
        if proc.wait() or len(marks) != 3:
            raise RuntimeError(f"failed run of {binary}")
    result = dict(binary=binary, links=count, operations=rounds * count,
                  seconds=seconds, operations_per_second=rounds * count / seconds)
    for phase, end in [("idle", "active"), ("active", "done")]:
        rows = [r for r in samples if marks[phase] < r[0] < marks[end]]
        if len(rows) < 3:
            raise RuntimeError("increase rounds or idle time to sample both phases")
        duration = rows[-1][0] - rows[0][0]
        cpu = (rows[-1][2] - rows[0][2]) / duration
        result[phase + "_rss_kib"] = statistics.median(r[1] for r in rows)
        result[phase + "_footprint_kib"] = statistics.median(r[3] for r in rows)
        result[phase + "_cpu_cores"] = cpu
        result[phase + "_idle_wakeups"] = rows[-1][4] - rows[0][4]
        result[phase + "_interrupt_wakeups"] = rows[-1][5] - rows[0][5]
        result[phase + "_samples"] = len(rows)
    result["cpu_us_per_operation"] = result["active_cpu_cores"] * 1e6 / result["operations_per_second"]
    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", nargs="+")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--repeats", type=int, default=3)
    mode.add_argument("--three-way", action="store_true",
                      help="measure three binaries in all six orders at --links only")
    parser.add_argument("--idle", type=int, default=12)
    parser.add_argument("--links", type=int, default=128)
    parser.add_argument("--rounds", type=int, default=500)
    args = parser.parse_args()
    if not 2 <= args.links <= 512 or min(args.repeats, args.idle, args.rounds) < 1:
        parser.error("choose 2..512 links and positive repeats, idle seconds and rounds")
    if args.three_way:
        if len(args.binaries) != 3:
            parser.error("--three-way needs exactly three binaries")
        for order in itertools.permutations(args.binaries):
            for binary in order:
                measure(binary, args.links, args.rounds, args.idle)
        raise SystemExit(0)
    for run in range(args.repeats):
        for binary in args.binaries[::1 if run % 2 == 0 else -1]:
            for count in [1, args.links]:
                measure(binary, count, max(args.rounds, (10000 + count - 1) // count), args.idle)
