"""Resource and ownership checks for the opt-in E1-81 Docker trial."""
import os
import re
import shutil
import subprocess
import time
from pathlib import Path


GIB = 1024 ** 3
SCRATCH_BYTES = 8 * GIB
RESERVE_BYTES = 12 * GIB
TRIAL_SECONDS = 45 * 60
POLL_SECONDS = 5
OWNER = "agentuplink.e181-owner"
# Wall seconds, memory MiB (including tmpfs), /tmp MiB. Stages run serially.
LIMITS = {"build": (2400, 2816, 512), "verify_install": (240, 1536, 768), "clean_install": (60, 384, 32)}


class CleanupUnconfirmed(RuntimeError):
    """Keep scratch intact if the engine cannot confirm the writer is gone."""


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

    def lookup():
        template = '{{.ID}} {{.Names}} {{.Label "' + OWNER + '"}}'
        row = subprocess.check_output([*docker, "container", "ls", "--all", "--no-trunc", "--filter",
                                       f"name=^/{name}$", "--format", template], text=True, timeout=8).strip()
        if not row:  # --rm already removed it
            return None
        cid, *identity = row.split()
        if (not re.fullmatch("[0-9a-f]{64}", cid) or identity != [name, label.removeprefix(OWNER + "=")]
                or (cidfile.exists() and cidfile.read_text().strip() != cid)):
            raise CleanupUnconfirmed(f"refusing to stop a different container named {name}")
        return cid

    try:
        cid = lookup()
        if cid:
            # Exit and --rm can race either operation. Confirm absence below.
            subprocess.run([*docker, "stop", "--time", "5", cid], timeout=12, check=False)
            if lookup() == cid:
                subprocess.run([*docker, "rm", cid], timeout=8, check=False)
            if lookup():
                raise CleanupUnconfirmed(f"still present after cleanup: {name}")
    except (OSError, subprocess.SubprocessError) as error:
        raise CleanupUnconfirmed(f"cannot confirm cleanup of {name}") from error


def run_stage(docker, command, root, deadline):
    """Bound the attached CLI and stop its container before releasing binds."""
    phase = Path(command[command.index("--cidfile") + 1]).stem
    end = min(deadline, time.monotonic() + LIMITS[phase][0])
    check_disk(root)
    if time.monotonic() >= end:
        raise ValueError(f"trial deadline reached before {phase}")
    name = command[command.index("--name") + 1]
    print(f"starting {name}, at most {LIMITS[phase][0]}s", flush=True)
    proc = subprocess.Popen(command, stdin=subprocess.DEVNULL)
    try:
        while True:
            remaining = end - time.monotonic()
            if remaining <= 0:
                raise ValueError(f"{phase} exceeded its time budget")
            try:
                code = proc.wait(timeout=min(remaining, POLL_SECONDS))
                break
            except subprocess.TimeoutExpired:
                check_disk(root)
        if code:
            raise ValueError(f"{phase} exited {code}")
    except BaseException:
        # A timed-out Docker client does not imply a stopped container.
        try:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
        finally:
            stop_owned(docker, command)
        raise
    check_disk(root)
