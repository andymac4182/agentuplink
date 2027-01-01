"""Read allocator totals in an owned child using two inherited pipes."""
from contextlib import ExitStack
import errno
import os
from pathlib import Path
import select
import struct
import subprocess
import time

SNAPSHOT = struct.Struct("=4Q")


def read_bytes(fd, size, timeout):
    chunks = bytearray()
    deadline = time.monotonic() + timeout
    while len(chunks) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
            raise TimeoutError("the allocation reporter stopped responding")
        piece = os.read(fd, size - len(chunks))
        if not piece:
            raise EOFError("the allocation reporter pipe closed")
        chunks.extend(piece)
    return bytes(chunks)


def close(fd):
    try:
        os.close(fd)
    except OSError as error:
        if error.errno != errno.EBADF:
            raise


class ReportChannel:
    def __init__(self, request, response):
        self.request = request
        self.response = response

    def memory(self):
        if os.write(self.request, b"r") != 1:
            raise RuntimeError("could not send one allocation sample request")
        values = SNAPSHOT.unpack(read_bytes(self.response, SNAPSHOT.size, 3))
        if values[0] <= 0 or not 0 < values[1] <= values[3]:
            raise RuntimeError(f"invalid allocation counters: {values!r}")
        return dict(zip(("blocks", "live_bytes", "high_water_bytes", "reserved_bytes"), values, strict=True))

    def close(self):
        if self.request is not None:
            close(self.request)
            close(self.response)
            self.request = None
            self.response = None


def launch(command, library, spawn=subprocess.Popen, **kwargs):
    source_env = kwargs.pop("env", None)
    env = dict(os.environ if source_env is None else source_env)
    library = str(Path(library).resolve(strict=True))
    if env.get("DYLD_INSERT_LIBRARIES"):
        raise RuntimeError("the owned child already has a library injection setting")
    with ExitStack() as child_ends, ExitStack() as parent_ends:
        request_reader, request_writer = os.pipe()
        child_ends.callback(close, request_reader)
        parent_ends.callback(close, request_writer)
        response_reader, response_writer = os.pipe()
        child_ends.callback(close, response_writer)
        parent_ends.callback(close, response_reader)
        env.update(
            DYLD_INSERT_LIBRARIES=library,
            AGENTUPLINK_HEAP_PROBE_REQUEST_FD=str(request_reader),
            AGENTUPLINK_HEAP_PROBE_RESPONSE_FD=str(response_writer),
        )
        inherited = (*kwargs.pop("pass_fds", ()), request_reader, response_writer)
        process = spawn(command, env=env, pass_fds=inherited, **kwargs)
        parent_ends.pop_all()
    return process, ReportChannel(request_writer, response_reader)
