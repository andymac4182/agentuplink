"""Observe stack-tagged Darwin regions while a pinned relay waits for config."""

import argparse
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


U32 = ctypes.c_uint32
U64 = ctypes.c_uint64

# macOS SDK sys/proc_info.h and mach/vm_statistics.h.
PROC_PIDREGIONINFO = 7
VM_MEMORY_STACK = 30


class Region(ctypes.Structure):
    _fields_ = [
        ("protection", U32), ("max_protection", U32), ("inheritance", U32),
        ("flags", U32), ("offset", U64), ("behavior", U32), ("user_wired_count", U32),
        ("user_tag", U32), ("pages_resident", U32), ("pages_shared_now_private", U32),
        ("pages_swapped_out", U32), ("pages_dirtied", U32), ("ref_count", U32),
        ("shadow_depth", U32), ("share_mode", U32), ("private_pages_resident", U32),
        ("shared_pages_resident", U32), ("obj_id", U32), ("depth", U32),
        ("address", U64), ("size", U64),
    ]


def stack_regions(pid):
    lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    pidinfo = lib.proc_pidinfo
    pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, U64, ctypes.POINTER(Region), ctypes.c_int]
    pidinfo.restype = ctypes.c_int
    address = 0
    stacks = []
    for _ in range(8192):
        region = Region()
        ctypes.set_errno(0)
        received = pidinfo(pid, PROC_PIDREGIONINFO, address, ctypes.byref(region), ctypes.sizeof(region))
        if received == 0 and ctypes.get_errno() in (0, errno.EINVAL) and address:
            return {
                "page_bytes": os.sysconf("SC_PAGESIZE"),
                "stack_regions": stacks,
            }
        if received != ctypes.sizeof(region):
            raise OSError(ctypes.get_errno(), "proc_pidinfo region query failed")
        end = region.address + region.size
        if end <= address:
            raise RuntimeError("nonadvancing VM region")
        address = end
        if region.user_tag == VM_MEMORY_STACK:
            stacks.append({
                "mapped_bytes": region.size,
                "resident_pages": region.pages_resident,
                "dirtied_pages": region.pages_dirtied,
                "swapped_out_pages": region.pages_swapped_out,
            })
    raise RuntimeError("region traversal exceeded its scan limit")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("relay", type=Path, help="release tunnel-relay binary")
    parser.add_argument("--sha256", required=True, help="expected binary SHA-256")
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("this diagnostic requires macOS")
    binary = args.relay.resolve()
    with binary.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    if digest != args.sha256:
        parser.error("relay binary does not match the pinned SHA-256")
    environment = dict(os.environ, TOKIO_WORKER_THREADS="1", RUST_LOG="warn")
    for repeat in range(1, 4):
        with tempfile.TemporaryDirectory(prefix="relay-preconfig-") as folder:
            config = Path(folder) / "synthetic.toml"
            os.mkfifo(config, 0o600)
            with subprocess.Popen([binary, "serve", "--config", config], env=environment,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  stdin=subprocess.DEVNULL) as relay:
                try:
                    deadline = time.monotonic() + 5
                    while True:
                        if relay.poll() is not None or time.monotonic() >= deadline:
                            raise RuntimeError("relay did not reach private FIFO")
                        try:
                            writer = os.open(config, os.O_WRONLY | os.O_NONBLOCK)
                        except OSError as error:
                            if error.errno != errno.ENXIO:
                                raise
                            time.sleep(.025)
                        else:
                            break
                    with os.fdopen(writer, "wb") as release:
                        stacks = stack_regions(relay.pid)
                        if not stacks["stack_regions"]:
                            raise RuntimeError("no stack-tagged regions at config read")
                        release.write(b"[invalid\n")
                    stdout, stderr = relay.communicate(timeout=5)
                    if (relay.returncode != 1 or b"tunnel-relay listening" in stdout + stderr
                            or (b"TOML" not in stderr and b"invalid" not in stderr)):
                        raise RuntimeError("relay did not reject the synthetic invalid configuration")
                    print(json.dumps({
                        "repeat": repeat, "relay_exit": relay.returncode,
                        **stacks,
                    }), flush=True)
                finally:
                    if relay.poll() is None:
                        relay.kill()
                        relay.wait(timeout=3)


if __name__ == "__main__":
    main()
