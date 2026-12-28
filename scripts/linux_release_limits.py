"""Resource and ownership checks for the opt-in E1-81 Docker trial."""
import os
import re
import shutil
import signal
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path


GIB = 1024 ** 3
SCRATCH_BYTES = 8 * GIB
RESERVE_BYTES = 12 * GIB
TRIAL_SECONDS = 45 * 60
POLL_SECONDS = 5
OWNER = "agentuplink.e181-owner"
# A terminal interrupt should reach the runner without also killing the
# attached Docker client or the commands that confirm cleanup.
CHILD_OPTIONS = {"stdin": subprocess.DEVNULL, "start_new_session": True}
# Wall seconds, memory MiB (including tmpfs), /tmp MiB. Stages run serially.
LIMITS = {"build": (2400, 2816, 512), "verify_install": (240, 1536, 768), "clean_install": (60, 384, 32)}


class CleanupUnconfirmed(RuntimeError):
    """Keep scratch intact if the engine cannot confirm the writer is gone."""


class RunGuard:
    """Only the runner's main thread changes these fields."""

    def __init__(self):
        self.pending = None
        self.may_clean = True

    def request_stop(self, signum, frame):
        # Raising here can lose the Popen handle or interrupt stop confirmation.
        self.pending = signum

    def checkpoint(self):
        if self.pending is not None:
            raise InterruptedError(f"received {signal.Signals(self.pending).name}")


@contextmanager
def guarded_run():
    """Act on termination at stage boundaries and polling points, never mid-cleanup."""
    guard = RunGuard()
    previous = {}
    try:
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous[sig] = signal.signal(sig, guard.request_stop)
        yield guard
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    # Report a late stop on an otherwise successful run. Preserve failures,
    # especially CleanupUnconfirmed, if a signal arrived during recovery.
    guard.checkpoint()


def scratch_parent():
    return Path("/private/tmp") if Path("/private/tmp").is_dir() else Path("/tmp")


def check_disk(root=None):
    # Docker layer quotas do not apply to bind mounts. Count only this run's
    # files, including extracted crate sources, never the shared cache.
    free = shutil.disk_usage(root or scratch_parent()).free
    if free < RESERVE_BYTES + (SCRATCH_BYTES if root is None else 0):
        raise ValueError("insufficient free space for trial scratch and host reserve")
    if root is None:
        return
    used = 0
    pending = [root]
    while pending:
        try:
            with os.scandir(pending.pop()) as entries:
                for entry in entries:
                    try:
                        stat = entry.stat(follow_symlinks=False)
                    except FileNotFoundError:  # compiler scratch files turn over
                        continue
                    used += max(stat.st_size, stat.st_blocks * 512)
                    if used > SCRATCH_BYTES:
                        raise ValueError("trial scratch exceeded its disk budget")
                    if entry.is_dir(follow_symlinks=False):
                        pending.append(entry.path)
        except FileNotFoundError:
            continue


def options(phase, owner, root):
    _, memory, tmp = LIMITS[phase]
    name = f"agentuplink-e181-{owner}-{phase}"
    return ["--name", name, "--label", f"{OWNER}={owner}", "--cidfile", str(root / f"{phase}.cid"),
            "--cpus=1", f"--memory={memory}m", f"--memory-swap={memory}m", "--pids-limit=256",
            "--read-only", "--tmpfs", f"/tmp:rw,exec,nosuid,nodev,mode=1777,size={tmp}m",
            "--shm-size=32m", "--ulimit", f"fsize={GIB}:{GIB}", "--log-driver=none",
            "--cap-drop=ALL", "--security-opt=no-new-privileges", "--init"]


def watchdog(phase):
    # With --init the Python controller is not PID 1. Its kernel timer also
    # ends the stage if the host runner disappears while Docker is attached.
    return ("import signal\nsignal.signal(signal.SIGALRM, signal.SIG_DFL)\n"
            f"signal.alarm({LIMITS[phase][0]})\n")


def stop_owned(docker, command):
    """On CLI failure, identify our container again before stopping it by full ID."""
    name = command[command.index("--name") + 1]
    label = command[command.index("--label") + 1]
    cidfile = Path(command[command.index("--cidfile") + 1])

    def lookup(expected):
        template = '{{.ID}} {{.Names}} {{.Label "' + OWNER + '"}}'
        # Once known, track that exact ID even if the name changes or is reused.
        selector = f"id={expected}" if expected else f"name=^/{name}$"
        query = [*docker, "container", "ls", "--all", "--no-trunc", "--filter", selector, "--format", template]
        row = subprocess.check_output(query, text=True, timeout=8, **CHILD_OPTIONS).strip()
        recorded = cidfile.read_text().strip() if cidfile.exists() else None
        if expected and recorded is not None and recorded != expected:
            raise CleanupUnconfirmed(f"container ID changed for {name}")
        if not row:
            return None
        cid, *identity = row.split()
        if (not re.fullmatch("[0-9a-f]{64}", cid) or identity != [name, label.removeprefix(OWNER + "=")]
                or (expected is not None and cid != expected)
                or (recorded is not None and recorded != cid)):
            raise CleanupUnconfirmed(f"refusing to stop a different container named {name}")
        return cid

    try:
        # An empty listing can race an in-flight create. A complete private
        # ID must predate the listing for absence to be conclusive. Retry a
        # transient miss once, without ever guessing which container to stop.
        expected = None
        for attempt in range(2):
            if expected is None and cidfile.is_file():
                recorded = cidfile.read_text().strip()
                if re.fullmatch("[0-9a-f]{64}", recorded):
                    expected = recorded
            try:
                cid = lookup(expected)
            except InterruptedError:
                if attempt:
                    raise
                continue
            if cid is not None:
                break
            if expected:
                return
        else:
            raise CleanupUnconfirmed(f"no confirmed container creation or removal for {name}")
        # Exit and --rm can race either operation. Confirm absence by listing.
        subprocess.run([*docker, "stop", "--time", "5", cid], timeout=12, check=False, **CHILD_OPTIONS)
        if lookup(cid) is not None:
            subprocess.run([*docker, "rm", cid], timeout=8, check=False, **CHILD_OPTIONS)
            if lookup(cid) is not None:
                raise CleanupUnconfirmed(f"still present after cleanup: {name}")
    except (OSError, UnicodeError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        raise CleanupUnconfirmed(f"cannot confirm cleanup of {name}") from error


def stop_stage(docker, command, proc):
    """Try both cleanups. Neither a missing handle nor a failed reap is safe."""
    try:
        if proc is None:
            raise CleanupUnconfirmed("launch interrupted before obtaining the Docker client handle")
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
    except (OSError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        raise CleanupUnconfirmed("cannot confirm Docker client exit") from error
    finally:
        stop_owned(docker, command)


def run_stage(docker, command, root, deadline, guard=None):
    """Bound the attached CLI and stop its container before releasing binds."""
    if guard is None:
        with guarded_run() as guard:
            return run_stage(docker, command, root, deadline, guard)
    phase = Path(command[command.index("--cidfile") + 1]).stem
    end = min(deadline, time.monotonic() + LIMITS[phase][0])
    check_disk(root)
    if time.monotonic() >= end:
        raise ValueError(f"trial deadline reached before {phase}")
    name = command[command.index("--name") + 1]
    print(f"starting {name}, at most {LIMITS[phase][0]}s", flush=True)
    guard.checkpoint()
    proc = None
    guard.may_clean = False
    try:
        proc = subprocess.Popen(command, **CHILD_OPTIONS)
        while True:
            guard.checkpoint()
            remaining = end - time.monotonic()
            if remaining <= 0:
                raise ValueError(f"{phase} exceeded its time budget")
            try:
                code = proc.wait(timeout=min(remaining, POLL_SECONDS))
                break
            except subprocess.TimeoutExpired:
                guard.checkpoint()
                check_disk(root)
        if code:
            raise ValueError(f"{phase} exited {code}")
        guard.checkpoint()
    except BaseException:
        # A timed-out Docker client does not imply a stopped container.
        stop_stage(docker, command, proc)
        guard.may_clean = True
        raise
    guard.may_clean = True
    check_disk(root)
