"""Profile a fixed number of authenticated loopback exchanges on macOS."""

import argparse
import asyncio
import contextlib
import ctypes
import importlib.util
import json
import math
import os
from pathlib import Path
import sys
import time


def sibling(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


echo = sibling("echo-benchmark")
probe = sibling("exit_resource_profile")


class TaskInfo(ctypes.Structure):
    # Darwin sys/proc_info.h, struct proc_taskinfo.
    _fields_ = [
        ("sizes_and_times", ctypes.c_uint64 * 6),
        ("policy_through_messages", ctypes.c_int32 * 6),
        ("mach", ctypes.c_uint32),
        ("unix", ctypes.c_uint32),
        ("switches", ctypes.c_uint32),
        ("threads", ctypes.c_int32),
        ("running", ctypes.c_int32),
        ("priority", ctypes.c_int32),
    ]


def counters(lib, pid):
    usage = (ctypes.c_uint64 * 37)()
    task = TaskInfo()
    # RUSAGE_INFO_V4 and PROC_PIDTASKINFO both have value 4.
    if lib.proc_pid_rusage(pid, 4, ctypes.byref(usage)):
        raise OSError(ctypes.get_errno(), "proc_pid_rusage")
    if lib.proc_pidinfo(pid, 4, 0, ctypes.byref(task), ctypes.sizeof(task)) != ctypes.sizeof(task):
        raise OSError(ctypes.get_errno(), "proc_pidinfo")
    # sys/resource.h, ri_instructions follows ri_lifetime_max_phys_footprint.
    return usage[31], task.switches, task.threads, task.mach, task.unix


def delta(before, after):
    instructions, switches, threads, mach, unix = after
    if instructions <= before[0]:
        raise RuntimeError(f"retired instructions did not advance: {before[0]} → {instructions}")
    return dict(instructions=instructions - before[0], threads=threads,
                switches=(switches - before[1]) % 2**32,
                mach_calls=(mach - before[3]) % 2**32,
                unix_calls=(unix - before[4]) % 2**32)


def memory(process, *, per_thread=False):
    snapshot = probe.memory_counters(process, per_thread=per_thread)
    entry = dict(heap_bytes=snapshot["heap bytes"], stack_kib=snapshot["stack KiB dirty + swapped"])
    if per_thread:
        entry["stack_kib_by_thread"] = snapshot["stack KiB by thread"]
    return entry


def settled(stack, streams, *, retry_transient_queue=False):
    metrics = echo.soak.scrape_metrics(stack.metrics_port)
    keys = ("streams", "device_sessions", "device_sockets", "queue_bytes", "replay_bytes")
    actual = {k: metrics["tunnel_relay_" + k] for k in keys}
    topology = (streams, 1, 2)
    observed = tuple(actual.values())
    if observed == (*topology, 0, 0):
        return True
    if (retry_transient_queue and observed[:3] == topology
            and actual["queue_bytes"] > 0 and actual["replay_bytes"] == 0):
        print(json.dumps({"streams": streams, "warmup_queue_retry_bytes": actual["queue_bytes"]}),
              file=sys.stderr)
        return False
    raise RuntimeError(f"expected {streams} settled streams, observed {actual}")


async def settled_after_warmup(stack, streams):
    await asyncio.sleep(.45)
    if not settled(stack, streams, retry_transient_queue=True):
        await asyncio.sleep(.05)
        settled(stack, streams)


def libproc():
    lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    lib.proc_pid_rusage.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_void_p)
    lib.proc_pidinfo.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
                                ctypes.c_void_p, ctypes.c_int)
    return lib


async def check_counters():
    # Keep a child alive and idle on each side of a short CPU-only workload.
    # Sampling a child exercises the same libproc calls as sampling a server.
    lib = libproc()
    workload = (
        "import sys; print('ready', flush=True); sys.stdin.readline(); "
        "sum(range(1_000_000)); print('done', flush=True); sys.stdin.readline()"
    )
    process = await asyncio.create_subprocess_exec(
        sys.executable, "-IB", "-c", workload,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
    )
    try:
        async with asyncio.timeout(5):
            if await process.stdout.readline() != b"ready\n":
                raise RuntimeError("counter probe did not start")
            before = counters(lib, process.pid)
            process.stdin.write(b"go\n")
            await process.stdin.drain()
            if await process.stdout.readline() != b"done\n":
                raise RuntimeError("counter probe did not finish its workload")
            return delta(before, counters(lib, process.pid))
    finally:
        if process.returncode is None:
            process.stdin.close()
        try:
            await asyncio.wait_for(process.wait(), timeout=1)
        except TimeoutError:
            if process.returncode is None:
                process.kill()
            await process.wait()


async def run(stack, args, *, measure_counters=True):
    lib = libproc() if measure_counters else None
    processes = {"relay": stack.relay, "exit": stack.devices["a"]["proc"]}

    def read():
        return {k: counters(lib, p.pid) for k, p in processes.items()}

    before_open = None
    if args.stack_details:
        await asyncio.sleep(.45)
        settled(stack, 0)
        if not args.skip_ready_memory:
            before_open = {k: memory(p, per_thread=True) for k, p in processes.items()}
        settled(stack, 0)

    pads = [bytes([i % 251]) * (args.size - 12) for i in range(args.streams)]
    async with echo.clients(echo.connection(stack), range(args.streams)) as sockets:
        async def batch(seq):
            async with asyncio.timeout(20):
                return await asyncio.gather(*(echo.exchange(i, ws, seq, pads[i]) for i, ws in sockets))

        for seq in range(8):
            await batch(seq)
        await settled_after_warmup(stack, args.streams)
        samples = []
        checked = 0
        if measure_counters:
            before = read()
            start = time.perf_counter_ns()
        for seq in range(8, 8 + args.rounds):
            replies = await batch(seq)
            checked += len(replies)
            if measure_counters:
                samples.extend(b - a for a, b in replies)
        if measure_counters:
            elapsed = time.perf_counter_ns() - start
            after = read()
        await asyncio.sleep(.45)
        settled(stack, args.streams)
        count = args.rounds * args.streams
        if checked != count:
            raise RuntimeError("incomplete exchange count")
        result = dict(streams=args.streams, size=args.size, count=count,
                      workers=os.environ.get("TOKIO_WORKER_THREADS", "default"))
        if measure_counters:
            samples.sort()
            result.update(elapsed_ns=elapsed, p50_ns=samples[math.ceil(count * .50) - 1],
                          p99_ns=samples[math.ceil(count * .99) - 1])
        for name, process in processes.items():
            if process.poll() is not None:
                raise RuntimeError("server exited during sample")
            entry = {}
            if measure_counters:
                try:
                    entry = delta(before[name], after[name])
                except RuntimeError as error:
                    raise RuntimeError(f"{name}: {error}") from error
            if before_open is not None:
                entry["before_open"] = before_open[name]
            if not args.timing_only:
                entry.update(memory(process, per_thread=args.stack_details))
            result[name] = entry
    await asyncio.sleep(.65)
    settled(stack, 0)
    if args.after_close:
        for name, process in processes.items():
            result[name]["after_close"] = memory(process, per_thread=args.stack_details)
        settled(stack, 0)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bin_dir", nargs="?", type=Path)
    parser.add_argument("--check-counters", action="store_true",
                        help="verify retired instructions on a short child process and exit")
    parser.add_argument("--streams", type=echo.positive_int, default=8)
    parser.add_argument("--rounds", type=echo.positive_int, default=512)
    parser.add_argument("--size", type=int, default=1024)
    parser.add_argument("--redis-transport", choices=("off", "maintenance", "authorization"))
    parser.add_argument("--device-quiet-tls", action="store_true")
    parser.add_argument("--stack-details", action="store_true",
                        help="include a pre-client snapshot and stack KiB by vmmap thread index")
    parser.add_argument("--skip-ready-memory", action="store_true",
                        help="omit only the pre-client snapshot, preserving the wait and gauge checks")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--timing-only", action="store_true")
    mode.add_argument("--after-close", action="store_true",
                      help="also measure retained memory after all consumer streams close")
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("requires macOS")
    if args.check_counters:
        if args.bin_dir is not None:
            parser.error("--check-counters does not take a binary directory")
        try:
            result = asyncio.run(check_counters())
        except (OSError, RuntimeError, TimeoutError) as error:
            parser.exit(1, f"macOS process counter preflight failed: {error}\n")
        print(json.dumps(result, sort_keys=True))
        return
    if args.bin_dir is None:
        parser.error("a binary directory is required")
    if args.stack_details and args.timing_only:
        parser.error("--stack-details requires a memory sample")
    if args.skip_ready_memory and not args.stack_details:
        parser.error("--skip-ready-memory requires --stack-details")
    if not 12 <= args.size <= 65536:
        parser.error("requires 12..65536 bytes per request")
    os.umask(0o077)
    # Keep stdout to one machine-readable result after successful teardown.
    with contextlib.redirect_stdout(sys.stderr):
        with echo.fixture(args.bin_dir.resolve(), 4 * 1024**2,
                          redis_transport=args.redis_transport, quiet_tls=args.device_quiet_tls) as stack:
            result = asyncio.run(run(stack, args))
    result.update(redis_transport=args.redis_transport or "default", device_quiet_tls=args.device_quiet_tls)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
