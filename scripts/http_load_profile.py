#!/usr/bin/env python3
"""Bounded, child-scoped profiling for the local HTTP load fixture.

The load driver owns the fixture processes.  This module deliberately does not
start a fixture, inspect a configuration, or read an environment value.  It
only accepts process handles that the local fixture already owns and
uses their live PIDs when invoking a profiler.

The report is intentionally an aggregate.  Profiler output can contain paths,
dynamic symbol names, and other host details, so no raw sample, perf, or
malloc-history record is copied into the JSON result.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import threading
from typing import Any, Iterable


MODES = frozenset({"alloc-relay", "alloc-exit", "cpu", "cpu-path"})
ROLES = ("relay", "a", "b", "redis", "originA", "originB", "caller")
CPU_ROLES = ("relay", "a")
CPU_PATH_ROLES = ("relay", "a", "b", "redis", "originA", "originB", "caller")
ALLOC_ROLES = {"alloc-relay": "relay", "alloc-exit": "a"}

# Deliberately small public vocabulary.  Symbol names are never JSON keys.
CATEGORIES = (
    "wait",
    "crypto",
    "http",
    "io",
    "tunnel",
    "redis",
    "runtime",
    "memory",
    "other",
)
STACK_KINDS = ("cpu", "wall")
# Split the crypto total without attributing a shared hash to a specific
# caller. Only these labels and counts may leave the profiling process.
CRYPTO_GROUPS = (
    "sha256", "aesGcm", "chachaPoly", "otherDigest", "postQuantum",
    "publicKey", "handshake", "record", "tlsLibrary", "provider",
)
ERRORS = frozenset(
    {
        "already_started",
        "allocation_incomplete",
        "caller_not_started",
        "invalid_ok",
        "malloc_history_failed",
        "malloc_history_timeout",
        "output_missing",
        "output_invalid",
        "output_truncated",
        "perf_report_failed",
        "perf_report_timeout",
        "profiler_failed",
        "profiler_start_failed",
        "profiler_timeout",
        "scratch_unavailable",
        "target_not_live",
        "tool_unavailable",
        "unsupported_platform",
    }
)

MAX_STREAM_LINES = 2_500_000
MAX_STREAM_LINE_BYTES = 1024 * 1024
MAX_REPORT_BYTES = 16 * 1024 * 1024
MAX_REPORT_LINES = 500_000
MAX_ALLOCATION_BYTES = 1 << 40
MAX_COUNTER = 1 << 60
MALLOC_HISTORY_TIMEOUT = 65.0
SAMPLE_TIMEOUT = 15.0
PERF_RECORD_TIMEOUT = 15.0
PERF_REPORT_TIMEOUT = 10.0
# Keep fixture startup out of the path profile while allowing the caller
# process to run.  This is deliberately a timer rather than a foreground
# sleep in start_caller().
CPU_PATH_STAGGER = 2.0
CPU_PATH_START_TIMEOUT = CPU_PATH_STAGGER + 2.0

_SIZE_RE = re.compile(rb"\[size=([0-9]{1,20})\]")
_SAMPLE_ROW_RE = re.compile(r"^\s*(.*?)\s+\(in [^)]*\)\s+([0-9]+)\s*$")
_SAMPLE_TREE_ROW = re.compile(r"^([ |!:;*+.\-#]*)([0-9]{1,19})\s+(.+)$")
_PERF_SYMBOL_RE = re.compile(r"\[[.kgu]\]\s+")

# Keep blocking stacks out of CPU totals while retaining a fixed vocabulary.
_WAIT_RE = re.compile(
    r"(?:__psynch_|__ulock_|cond_wait|epoll_wait|futex|kevent|mach_msg|nanosleep|"
    r"pthread_(?:cond|mutex)_|park(?:_|$)|select(?:_|$)|sleep(?:_|$)|"
    r"(?<![a-z0-9])wait(?:$|[^a-z0-9]))"
)
_IO_RE = re.compile(r"(?<![a-z])(?:read|readv|recv(?:from|msg)?|send(?:msg|to)?|write(?:v)?)(?![a-z])")
_CATEGORY_TERMS = {
    "crypto": (
        "aead",
        "aws_lc",
        "compress256",
        "crypto",
        "evp_",
        "gcm",
        "openssl",
        "pkey",
        "rustls",
        "sha2",
        "sha256",
        "aes_gcm",
        "aes_v8",
        "aesni",
        "ghash",
        "poly1305",
        "ml_kem",
        "mlkem",
        "ml_dsa",
        "mldsa",
        "ed25519",
        "x25519",
    ),
    "http": ("axum", "h2", "http", "hyper", "tungstenite", "websocket"),
    "tunnel": ("carrier", "frame", "stream", "tunnel"),
    "redis": ("catalog", "redis"),
    "runtime": ("futures", "mio", "mpsc", "notify", "runtime", "scheduler", "tokio", "watch"),
    "memory": (
        "alloc",
        "bytes",
        "bzero",
        "free",
        "malloc",
        "memcpy",
        "memmove",
        "memset",
        "raw_vec",
        "realloc",
    ),
}
_ALLOCATOR_TERMS = (
    "alloc",
    "calloc",
    "free",
    "malloc",
    "memalign",
    "realloc",
    "xzm_",
    "zone_",
    "<deduplicated_symbol>",
)


class ProfileError(RuntimeError):
    """A caller-contract or private-profile setup failure."""


def _platform() -> str:
    if sys.platform == "darwin":
        return "darwin"
    if sys.platform.startswith("linux"):
        return "linux"
    return "other"


def _zero_counts() -> dict[str, int]:
    return {category: 0 for category in CATEGORIES}


def _bounded_add(values: dict[str, int], category: str, amount: int) -> None:
    if category not in values or type(amount) is not int or amount < 0:
        return
    values[category] = min(MAX_COUNTER, values[category] + amount)


def classify_symbol(symbol: str) -> str:
    """Map a symbol or stack line to one fixed category."""
    lowered = symbol.lower()
    if _WAIT_RE.search(lowered):
        return "wait"
    if _IO_RE.search(lowered):
        return "io"
    # Thread-local storage helpers also use the abbreviation TLS.
    if "__tls_get_addr" in lowered or "thread_local" in lowered:
        return "runtime"
    for category, terms in _CATEGORY_TERMS.items():
        if any(
            (re.search(rf"(?<![a-z0-9]){re.escape(term)}(?![a-z0-9])", lowered) is not None)
            if term in {"h2", "http"}
            else term in lowered
            for term in terms
        ):
            return category
    return "other"


def crypto_group(symbol: str) -> str:
    """Classify one crypto sample by the most specific visible symbol."""
    name = symbol.lower()
    if any(term in name for term in ("mlkem", "ml_kem", "mldsa", "ml_dsa", "kyber", "dilithium")):
        return "postQuantum"
    if any(term in name for term in ("ed25519", "x25519", "ecdsa", "ecdh", "p256", "rsa_", "curve25519")):
        return "publicKey"
    if any(term in name for term in ("hkdf", "hmac", "sha512", "sha384", "keccak", "sha3", "digest")):
        return "otherDigest"
    if any(term in name for term in ("sha256", "sha_256", "compress256", "aarch64_sha2")):
        return "sha256"
    if any(term in name for term in ("aes", "gcm", "ghash")):
        return "aesGcm"
    if "chacha" in name or "poly1305" in name:
        return "chachaPoly"
    if any(term in name for term in ("handshake", "certificate", "certverify", "cert_verify", "key_exchange")):
        return "handshake"
    if any(term in name for term in ("record_layer", "deframer", "fragmenter", "aead", "encrypt", "decrypt")):
        return "record"
    if "rustls" in name:
        return "tlsLibrary"
    return "provider"


def _add_sample(counts: dict[str, int], crypto: dict[str, int], symbol: str, count: int) -> None:
    category = classify_symbol(symbol)
    if category == "crypto":
        # The detail total must equal the category total even at saturation.
        count = min(count, MAX_COUNTER - counts["crypto"])
        _bounded_add(crypto, crypto_group(symbol), count)
    _bounded_add(counts, category, count)


class _AllocationSnapshot:
    def __init__(self) -> None:
        self.counts = _zero_counts()
        self.sizes = _zero_counts()
        self.lines = 0
        self.events = 0


def _empty_snapshot() -> _AllocationSnapshot:
    return _AllocationSnapshot()


def _allocation_category(raw: bytes) -> str:
    """Classify the nearest non-allocator tunnel frame only.

    malloc_history separates frames with `` | `` and includes module names in
    each frame.  Walking from the nearest frame to its caller avoids making a
    generic malloc/free frame look like application allocation work.
    """
    fallback = "other"
    for frame in reversed(raw.decode("ascii", "ignore").split(" | ")):
        module = re.search(r"\((?:in\s+)?(tunnel-[^)]+)\)\s*(.*)$", frame)
        if module is None:
            continue
        symbol = module.group(2).strip()
        # Older sample output puts the symbol before ``(in tunnel-relay)``;
        # the tail is then only an address offset.
        if not symbol or symbol.startswith("+"):
            symbol = frame[: module.start()].strip()
        symbol = re.sub(r"^ALLOC\s+", "", symbol, flags=re.IGNORECASE)
        symbol = re.sub(r"\s+\+\s+[0-9]+\s*$", "", symbol)
        lowered = symbol.lower()
        if any(term in lowered for term in _ALLOCATOR_TERMS):
            continue
        category = classify_symbol(symbol)
        if category != "other":
            return category
        fallback = category
    return fallback


def _consume_allocation_line(snapshot: _AllocationSnapshot, raw: bytes) -> None:
    """Consume one malloc_history line without retaining its contents."""
    if not raw.startswith(b"ALLOC "):
        return
    match = _SIZE_RE.search(raw)
    if match is None:
        return
    try:
        size = int(match.group(1))
    except (TypeError, ValueError):
        return
    if size < 0 or size > MAX_ALLOCATION_BYTES:
        return
    category = _allocation_category(raw)
    snapshot.events = min(MAX_COUNTER, snapshot.events + 1)
    _bounded_add(snapshot.counts, category, 1)
    _bounded_add(snapshot.sizes, category, size)


def parse_malloc_history(lines: Iterable[bytes]) -> dict[str, Any]:
    """Parse bounded malloc_history events into fixed counters."""
    snapshot = _empty_snapshot()
    for raw in lines:
        if not isinstance(raw, bytes) or len(raw) > MAX_STREAM_LINE_BYTES:
            raise ValueError("allocation record is too large")
        snapshot.lines += 1
        if snapshot.lines > MAX_STREAM_LINES:
            raise ValueError("allocation record stream is too large")
        _consume_allocation_line(snapshot, raw)
    return {
        "counts": dict(snapshot.counts),
        "bytes": dict(snapshot.sizes),
        "events": snapshot.events,
        "lines": snapshot.lines,
    }


def _parse_sample_row(line: str) -> tuple[str, int] | None:
    match = _SAMPLE_ROW_RE.match(line)
    if match is None:
        return None
    try:
        count = int(match.group(2))
    except ValueError:
        return None
    if count < 0 or count > MAX_COUNTER:
        return None
    return match.group(1), count


def _fingerprint_samples(text: str, sha_tops: dict[str, int]) -> int | None:
    """Count visible SHA-256 tops under FrameFingerprint::of on macOS.

    The tree uses inclusive counts. Subtract immediate children to count
    each top once, even when two or more digest functions are nested.
    Keep the detail only if every reported SHA symbol reconciles with the
    collapsed section. A missing or unrecognizable tree is inconclusive.
    """
    if not sha_tops or "Call graph:" not in text:
        return None
    graph = text.partition("Call graph:")[2].partition("Total number in stack")[0]
    graph = graph.partition("Sort by top")[0]
    remaining = sha_tops.copy()
    hits = 0
    # Each row carries indentation, inclusive time left, fingerprint
    # ancestry and the matching SHA symbol, if any. No symbols are exported.
    stack: list[tuple[int, int, bool, str | None]] = []
    for index, line in enumerate(graph.splitlines()):
        if index >= MAX_REPORT_LINES:
            return None
        if not line.strip():
            continue
        match = _SAMPLE_TREE_ROW.match(line)
        if not match:
            return None
        prefix, count, label = match.groups()
        depth, samples = len(prefix), int(count)
        if samples > MAX_COUNTER:
            return None
        while stack and stack[-1][0] >= depth:
            stack.pop()
        under_fingerprint = False
        if stack:
            level, left, under_fingerprint, parent = stack[-1]
            if samples > left or len(stack) >= 512:
                return None
            stack[-1] = (level, left - samples, under_fingerprint, parent)
            if parent is not None:
                remaining[parent] += samples
                if under_fingerprint:
                    hits -= samples
        symbol = label.partition(" (in ")[0].rstrip()
        if ("tunnel_protocol" in symbol and "sequence" in symbol
                and re.search(r"FrameFingerprint(?:::of\b|2of(?:$|17h))", symbol)):
            under_fingerprint = True
        sha = symbol if symbol in remaining else None
        if sha is not None:
            remaining[sha] -= samples
            if under_fingerprint:
                hits += samples
        stack.append((depth, samples, under_fingerprint, sha))
    return hits if not any(remaining.values()) and 0 <= hits <= sum(sha_tops.values()) else None


def parse_sample(text: str) -> dict[str, Any]:
    """Parse macOS sample's ``Sort by top`` wall-stack section."""
    if not isinstance(text, str) or len(text.encode("utf-8", "replace")) > MAX_REPORT_BYTES:
        raise ValueError("sample report is too large")
    counts = _zero_counts()
    crypto = dict.fromkeys(CRYPTO_GROUPS, 0)
    sha_tops: dict[str, int] = {}
    in_top_section = False
    rows = 0
    for line in text.splitlines():
        if line.startswith("Sort by top"):
            in_top_section = True
            continue
        if not in_top_section:
            continue
        if line.startswith("Binary Images:"):
            break
        parsed = _parse_sample_row(line)
        if parsed is None:
            continue
        symbol, count = parsed
        rows += 1
        if rows > MAX_REPORT_LINES:
            raise ValueError("sample report has too many rows")
        before = crypto["sha256"]
        _add_sample(counts, crypto, symbol, count)
        if crypto["sha256"] > before:
            sha_tops[symbol] = sha_tops.get(symbol, 0) + count
    report = {"kind": "wall", "samples": sum(counts.values()), "categories": counts, "cryptoGroups": crypto}
    if sum(sha_tops.values()) == crypto["sha256"]:
        hits = _fingerprint_samples(text, sha_tops)
        if hits is not None:
            report["fingerprintSha256"] = hits
    return report


def _perf_row(line: str) -> tuple[str, int] | None:
    if "%" not in line or line.lstrip().startswith("#"):
        return None
    match = _PERF_SYMBOL_RE.search(line)
    if match is None:
        return None
    # perf pads its columns to the longest demangled symbol. Matching the
    # entire padded tail with a lazy group can spend longer than the capture
    # itself backtracking over whitespace. Trim it in one pass instead.
    symbol = line[match.end():].rstrip()
    if not symbol:
        return None
    before = line[: match.start()].split()
    numbers: list[int] = []
    for token in before:
        numeric = token.replace(",", "")
        if numeric.isdigit():
            try:
                numbers.append(int(numeric))
            except ValueError:
                pass
    count = numbers[-1] if numbers else 1
    if count < 0 or count > MAX_COUNTER:
        return None
    return symbol, count


def parse_perf_report(text: str) -> dict[str, Any]:
    """Parse a bounded ``perf report --stdio`` CPU symbol table."""
    if not isinstance(text, str) or len(text.encode("utf-8", "replace")) > MAX_REPORT_BYTES:
        raise ValueError("perf report is too large")
    counts = _zero_counts()
    crypto = dict.fromkeys(CRYPTO_GROUPS, 0)
    rows = 0
    for line in text.splitlines():
        parsed = _perf_row(line)
        if parsed is None:
            continue
        symbol, count = parsed
        rows += 1
        if rows > MAX_REPORT_LINES:
            raise ValueError("perf report has too many rows")
        _add_sample(counts, crypto, symbol, count)
    return {"kind": "cpu", "samples": sum(counts.values()), "categories": counts, "cryptoGroups": crypto}


def _stack_pair(kind: str, report: dict[str, Any] | None) -> dict[str, Any]:
    empty = {"kind": None, "samples": 0, "categories": _zero_counts()}
    if kind == "cpu":
        cpu = report if report is not None else {"kind": "cpu", "samples": 0, "categories": _zero_counts()}
        return {"cpu": cpu, "wall": empty}
    wall = report if report is not None else {"kind": "wall", "samples": 0, "categories": _zero_counts()}
    return {"cpu": empty, "wall": wall}


def _safe_ok(ok: int) -> tuple[int, bool]:
    if type(ok) is int and ok >= 0 and ok <= MAX_COUNTER:
        return ok, True
    return 0, False


def _normalise_counts(values: Any) -> dict[str, int] | None:
    if not isinstance(values, dict):
        return None
    result: dict[str, int] = {}
    for category in CATEGORIES:
        value = values.get(category, 0)
        if type(value) is not int or value < 0 or value > MAX_COUNTER:
            return None
        result[category] = value
    return result


def _diff_counts(before: dict[str, int], after: dict[str, int]) -> dict[str, int] | None:
    before_values = _normalise_counts(before)
    after_values = _normalise_counts(after)
    if before_values is None or after_values is None:
        return None
    if any(after_values[category] < before_values[category] for category in CATEGORIES):
        return None
    return {
        category: after_values[category] - before_values[category]
        for category in CATEGORIES
    }


def allocation_delta(before: dict[str, Any], after: dict[str, Any], ok: int) -> dict[str, Any]:
    """Return a bounded allocation delta and fixed per-request counters."""
    counts = _diff_counts(before.get("counts", {}), after.get("counts", {}))
    sizes = _diff_counts(before.get("bytes", {}), after.get("bytes", {}))
    if counts is None or sizes is None:
        return {
            "status": "incomplete",
            "events": None,
            "bytes": None,
            "categories": {category: {"count": None, "bytes": None} for category in CATEGORIES},
            "eventsPerOk": None,
            "bytesPerOk": None,
        }
    events = sum(counts.values())
    total_bytes = sum(sizes.values())
    result: dict[str, Any] = {
        "status": "complete",
        "events": events,
        "bytes": total_bytes,
        "categories": {category: {"count": counts[category], "bytes": sizes[category]} for category in CATEGORIES},
    }
    if type(ok) is int and ok > 0:
        result["eventsPerOk"] = round(events / ok, 4)
        result["bytesPerOk"] = round(total_bytes / ok, 4)
    else:
        result["eventsPerOk"] = None
        result["bytesPerOk"] = None
    return result


def _process_for(stack: Any, role: str) -> Any | None:
    try:
        if role == "relay":
            child = stack.relay
        elif role == "a":
            child = stack.clients["a"]
        elif role == "b":
            child = stack.clients["b"]
        elif role == "redis":
            child = stack.redis
        elif role == "originA":
            child = stack.status["a"].child
        elif role == "originB":
            child = stack.status["b"].child
        else:
            return None
        process = child.process
        pid = process.pid
        if type(pid) is not int or pid <= 0 or process.poll() is not None:
            return None
        return process
    except (AttributeError, KeyError, OSError, ProcessLookupError, TypeError, ValueError):
        return None


def _stop_reap(process: Any, timeout: float = 2.0) -> None:
    """Best-effort termination of a profiler process, always followed by reap."""
    try:
        if process.poll() is None:
            process.terminate()
    except (AttributeError, OSError, ProcessLookupError):
        pass
    try:
        process.wait(timeout=timeout)
        return
    except (AttributeError, OSError, subprocess.TimeoutExpired, ProcessLookupError):
        pass
    try:
        if process.poll() is None:
            process.kill()
    except (AttributeError, OSError, ProcessLookupError):
        pass
    try:
        process.wait(timeout=timeout)
    except (AttributeError, OSError, subprocess.TimeoutExpired, ProcessLookupError):
        pass


def _kill_quiet(process: Any) -> None:
    try:
        process.kill()
    except (AttributeError, OSError, ProcessLookupError):
        pass


class Profile:
    """Optional profiling session for the already-started local fixture."""

    def __init__(self, mode: str, workdir: Path):
        if type(mode) is not str or mode not in MODES:
            raise ProfileError("profile mode is unsupported")
        self.mode = mode
        try:
            self.workdir = Path(workdir)
        except (TypeError, ValueError) as error:
            raise ProfileError("profile workdir is invalid") from error
        self._scratch: Path | None = None
        self._started = False
        self._closed = False
        self._unsupported = False
        self._platform = _platform()
        self._errors: list[str] = []
        self._processes: dict[str, Any] = {}
        self._pids: dict[str, int] = {}
        self._alloc_before: dict[str, dict[str, Any]] = {}
        self._alloc_after: dict[str, dict[str, Any]] = {}
        self._profiler_processes: dict[str, tuple[Any, str, Path]] = {}
        self._cpu_reports: dict[str, dict[str, Any]] = {}
        self._caller_registered = False
        self._capture_timer: threading.Timer | None = None
        self._capture_ready = threading.Event()
        self._capture_cancelled = False
        self._result: dict[str, Any] | None = None

    def _record_error(self, code: str) -> None:
        if code not in ERRORS:
            code = "profiler_failed"
        if code not in self._errors:
            self._errors.append(code)

    def _ensure_scratch(self) -> Path | None:
        if self._scratch is not None:
            return self._scratch
        try:
            root = self.workdir.expanduser().resolve()
            root.mkdir(mode=0o700, parents=True, exist_ok=True)
            if not root.is_dir() or stat.S_IMODE(root.stat().st_mode) & 0o077:
                raise OSError("profile workdir is not private")
            scratch = root / ".http-load-profile"
            if scratch.exists() and (scratch.is_symlink() or not scratch.is_dir()):
                raise OSError("profile scratch is not a directory")
            scratch.mkdir(mode=0o700, exist_ok=True)
            if stat.S_IMODE(scratch.stat().st_mode) & 0o077:
                raise OSError("profile scratch is not private")
            self._scratch = scratch
            return scratch
        except (OSError, RuntimeError, ValueError):
            self._record_error("scratch_unavailable")
            return None

    def environment(self, role: str) -> dict[str, str]:
        """Return only profiling variables for the selected child."""
        if self._closed:
            raise ProfileError("profile is closed")
        if role not in ROLES:
            raise ProfileError("profile role is unsupported")
        if self.mode not in ALLOC_ROLES or ALLOC_ROLES[self.mode] != role:
            return {}
        scratch = self._ensure_scratch()
        if scratch is None:
            return {}
        return {
            "MallocStackLoggingNoCompact": "1",
            "MallocStackLoggingDirectory": str(scratch),
        }

    def _live_targets(self, stack: Any, roles: tuple[str, ...], *, save_pids: bool = True) -> None:
        for role in roles:
            process = _process_for(stack, role)
            if process is None:
                self._record_error("target_not_live")
                continue
            self._processes[role] = process
            if save_pids:
                self._pids[role] = process.pid

    def start(self, stack: Any) -> None:
        """Start collection without changing the owned fixture processes."""
        if self._started:
            self._record_error("already_started")
            return None
        if self._closed:
            raise ProfileError("profile is closed")
        self._started = True
        if self._ensure_scratch() is None:
            return None
        if self.mode == "cpu-path":
            # The caller is launched after this method.  Save only the
            # already-owned handles here; PIDs are resolved and revalidated
            # together in start_caller() immediately before profiler launch.
            self._live_targets(stack, CPU_PATH_ROLES[:-1], save_pids=False)
        else:
            roles = CPU_ROLES if self.mode == "cpu" else (ALLOC_ROLES[self.mode],)
            self._live_targets(stack, roles)
        if self._platform == "other":
            self._unsupported = True
            self._record_error("unsupported_platform")
            return None
        if self.mode == "cpu-path":
            return None
        if self.mode in ALLOC_ROLES:
            if self._platform != "darwin":
                self._unsupported = True
                self._record_error("unsupported_platform")
                return None
            for role in roles:
                pid = self._pids.get(role)
                if pid is None:
                    continue
                snapshot = self._malloc_snapshot(pid)
                if snapshot is not None:
                    self._alloc_before[role] = snapshot
            return None
        for role in roles:
            pid = self._pids.get(role)
            if pid is not None:
                self._start_cpu(role, pid)
        return None

    @staticmethod
    def _live_pid(process: Any) -> int | None:
        try:
            pid = process.pid
            if type(pid) is not int or pid <= 0 or process.poll() is not None:
                return None
            return pid
        except (AttributeError, OSError, ProcessLookupError, TypeError, ValueError):
            return None

    def start_caller(self, caller: Any) -> None:
        """Register the just-launched caller and schedule a path capture.

        ``start()`` runs before the local generator exists.  The delayed
        callback waits only for the bounded startup stagger, then validates
        every fixture handle and PID before starting any profiler.  This keeps
        a dead child from turning a reused PID into a capture of an unrelated
        process and does not hold up the caller's communicate() call.
        """
        if self.mode != "cpu-path":
            raise ProfileError("caller target is only supported for cpu-path")
        if self._closed:
            raise ProfileError("profile is closed")
        if not self._started:
            raise ProfileError("profile has not started")
        if self._caller_registered:
            self._record_error("already_started")
            return None
        self._caller_registered = True
        pid = self._live_pid(caller)
        if pid is None:
            self._record_error("target_not_live")
            self._capture_ready.set()
            return None
        self._processes["caller"] = caller
        if self._unsupported:
            self._capture_ready.set()
            return None
        timer = threading.Timer(CPU_PATH_STAGGER, self._start_cpu_path)
        timer.daemon = True
        self._capture_timer = timer
        timer.start()
        return None

    def _start_cpu_path(self) -> None:
        """Check the whole fixture, then check each target again at launch."""
        try:
            if self._capture_cancelled or self._closed:
                return
            roles = CPU_PATH_ROLES
            # Do not launch even one profiler until every expected target was
            # found live.  Each process is then checked again immediately
            # before its own profiler is started below.
            if any(role not in self._processes for role in roles):
                self._record_error("target_not_live")
                return
            pids: dict[str, int] = {}
            for role in roles:
                pid = self._live_pid(self._processes[role])
                if pid is None:
                    self._record_error("target_not_live")
                    return
                pids[role] = pid
            for role in roles:
                if self._capture_cancelled:
                    return
                pid = self._live_pid(self._processes[role])
                if pid is None or pid != pids[role]:
                    self._record_error("target_not_live")
                    continue
                self._pids[role] = pid
                self._start_cpu(role, pid)
        except (AttributeError, OSError, ProcessLookupError, TypeError, ValueError):
            self._record_error("profiler_failed")
        finally:
            self._capture_ready.set()

    def _await_cpu_path_start(self) -> None:
        if self.mode != "cpu-path":
            return
        if not self._caller_registered:
            self._record_error("caller_not_started")
            self._capture_ready.set()
            return
        if not self._capture_ready.wait(timeout=CPU_PATH_START_TIMEOUT):
            self._record_error("profiler_timeout")
            self._capture_cancelled = True
            timer = self._capture_timer
            if timer is not None:
                timer.cancel()
                timer.join()

    def _malloc_snapshot(self, pid: int, before: dict[str, Any] | None = None) -> dict[str, Any] | None:
        try:
            inspector = subprocess.Popen(
                ["/usr/bin/malloc_history", str(pid), "-forkCorpse", "-allEvents", "-noContent", "-quiet"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
        except FileNotFoundError:
            self._record_error("tool_unavailable")
            return None
        except (OSError, subprocess.SubprocessError):
            self._record_error("profiler_start_failed")
            return None

        snapshot = _empty_snapshot()
        # With non-compacting logging the initial ALLOC events form an
        # immutable prefix. Symbolication of those same events can change
        # between captures. Verify the prefix by event headers only and
        # classify only the new tail. Never persist an address or digest.
        prefix = hashlib.sha256()
        skipped = 0
        if before is not None:
            snapshot.counts.update(before["counts"])
            snapshot.sizes.update(before["bytes"])
            snapshot.events = before["events"]
        timeout_hit = threading.Event()

        def timeout() -> None:
            timeout_hit.set()
            _kill_quiet(inspector)

        timer = threading.Timer(MALLOC_HISTORY_TIMEOUT, timeout)
        timer.daemon = True
        timer.start()
        oversize = False
        try:
            stream = inspector.stdout
            if stream is None:
                self._record_error("malloc_history_failed")
                _stop_reap(inspector)
                return None
            while True:
                raw = stream.readline(MAX_STREAM_LINE_BYTES + 1)
                if not raw:
                    break
                if not isinstance(raw, bytes) or len(raw) > MAX_STREAM_LINE_BYTES:
                    oversize = True
                    _kill_quiet(inspector)
                    break
                snapshot.lines += 1
                if snapshot.lines > MAX_STREAM_LINES:
                    oversize = True
                    _kill_quiet(inspector)
                    break
                if not raw.startswith(b"ALLOC "):
                    continue
                if before is None or skipped < before["events"]:
                    match = _SIZE_RE.search(raw)
                    if match is None or int(match[1]) > MAX_ALLOCATION_BYTES:
                        continue
                    prefix.update(raw[:match.end()])
                    if before is not None:
                        skipped += 1
                        continue
                _consume_allocation_line(snapshot, raw)
        except (OSError, ValueError, TypeError):
            self._record_error("malloc_history_failed")
            _stop_reap(inspector)
            return None
        finally:
            timer.cancel()
        try:
            return_code = inspector.wait(timeout=3)
        except (OSError, subprocess.TimeoutExpired, ProcessLookupError):
            _stop_reap(inspector)
            self._record_error("malloc_history_timeout")
            return None
        if timeout_hit.is_set():
            self._record_error("malloc_history_timeout")
            return None
        if oversize:
            self._record_error("output_truncated")
            return None
        if return_code != 0:
            self._record_error("malloc_history_failed")
            return None
        if not snapshot.events or (before is not None and (
            skipped != before["events"] or prefix.digest() != before["prefix"]
            or snapshot.events == skipped
        )):
            self._record_error("allocation_incomplete")
            return None
        return {
            "prefix": prefix.digest(),
            "counts": dict(snapshot.counts),
            "bytes": dict(snapshot.sizes),
            "events": snapshot.events,
            "lines": snapshot.lines,
        }

    def _start_cpu(self, role: str, pid: int) -> None:
        scratch = self._scratch
        if scratch is None:
            self._record_error("scratch_unavailable")
            return
        if self._platform == "darwin":
            output = scratch / f"{role}-sample.txt"
            command = ["/usr/bin/sample", str(pid), "5", "1", "-file", str(output)]
            kind = "wall"
        else:
            output = scratch / f"{role}-perf.data"
            command = [
                "perf",
                "record",
                "-e",
                "cpu-clock:u",
                "-F",
                "99",
                "-p",
                str(pid),
                "-o",
                str(output),
                "--",
                "sleep",
                "6",
            ]
            kind = "cpu"
        try:
            process = subprocess.Popen(
                command,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except FileNotFoundError:
            self._record_error("tool_unavailable")
            return
        except (OSError, subprocess.SubprocessError):
            self._record_error("profiler_start_failed")
            return
        self._profiler_processes[role] = (process, kind, output)

    def _wait_profiler(self, process: Any, timeout: float, timeout_code: str) -> bool:
        try:
            return_code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self._record_error(timeout_code)
            _stop_reap(process)
            return False
        except (OSError, ProcessLookupError, AttributeError):
            self._record_error("profiler_failed")
            _stop_reap(process)
            return False
        if return_code != 0:
            self._record_error("profiler_failed")
            return False
        return True

    def _read_report(self, process: Any, timeout_code: str) -> bytes | None:
        """Read a bounded report stream while ensuring the process is reaped."""
        stream = process.stdout
        if stream is None:
            self._record_error("output_invalid")
            _stop_reap(process)
            return None
        timeout_hit = threading.Event()

        def timeout() -> None:
            timeout_hit.set()
            _kill_quiet(process)

        timer = threading.Timer(PERF_REPORT_TIMEOUT, timeout)
        timer.daemon = True
        timer.start()
        chunks: list[bytes] = []
        total = 0
        lines = 0
        oversize = False
        try:
            while True:
                raw = stream.readline(MAX_STREAM_LINE_BYTES + 1)
                if not raw:
                    break
                if not isinstance(raw, bytes) or len(raw) > MAX_STREAM_LINE_BYTES:
                    oversize = True
                    _kill_quiet(process)
                    break
                lines += 1
                total += len(raw)
                if lines > MAX_REPORT_LINES or total > MAX_REPORT_BYTES:
                    oversize = True
                    _kill_quiet(process)
                    break
                chunks.append(raw)
        except (OSError, TypeError):
            self._record_error("output_invalid")
            _stop_reap(process)
            return None
        finally:
            timer.cancel()
        try:
            return_code = process.wait(timeout=3)
        except (OSError, subprocess.TimeoutExpired, ProcessLookupError):
            _stop_reap(process)
            self._record_error(timeout_code)
            return None
        if timeout_hit.is_set():
            self._record_error(timeout_code)
            return None
        if oversize:
            self._record_error("output_truncated")
            return None
        if return_code != 0:
            self._record_error("perf_report_failed")
            return None
        return b"".join(chunks)

    def _finish_cpu(self) -> None:
        for role, (process, kind, output) in self._profiler_processes.items():
            timeout = SAMPLE_TIMEOUT if kind == "wall" else PERF_RECORD_TIMEOUT
            if not self._wait_profiler(process, timeout, "profiler_timeout"):
                continue
            if kind == "wall":
                try:
                    if not output.is_file() or output.stat().st_size > MAX_REPORT_BYTES:
                        self._record_error("output_truncated" if output.is_file() else "output_missing")
                        continue
                    with output.open("rb") as stream:
                        raw = stream.read(MAX_REPORT_BYTES + 1)
                    if len(raw) > MAX_REPORT_BYTES:
                        self._record_error("output_truncated")
                        continue
                    text = raw.decode("utf-8", "replace")
                    self._cpu_reports[role] = parse_sample(text)
                except (OSError, UnicodeError, ValueError):
                    self._record_error("output_invalid")
            else:
                try:
                    report = subprocess.Popen(
                        [
                            "perf",
                            "report",
                            "--stdio",
                            "--no-children",
                            "--sort",
                            "symbol",
                            "--percent-limit",
                            "0",
                            "--show-nr-samples",
                            "-i",
                            str(output),
                        ],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                    )
                except FileNotFoundError:
                    self._record_error("tool_unavailable")
                    continue
                except (OSError, subprocess.SubprocessError):
                    self._record_error("profiler_start_failed")
                    continue
                raw = self._read_report(report, "perf_report_timeout")
                if raw is None:
                    continue
                try:
                    self._cpu_reports[role] = parse_perf_report(raw.decode("utf-8", "replace"))
                except (UnicodeError, ValueError):
                    self._record_error("output_invalid")
            if role in self._cpu_reports and not self._cpu_reports[role]["samples"]:
                self._record_error("output_invalid")
                del self._cpu_reports[role]

    def _finish_alloc(self) -> None:
        if self._platform != "darwin":
            return
        role = ALLOC_ROLES[self.mode]
        before = self._alloc_before.get(role)
        process = self._processes.get(role)
        pid = self._pids.get(role)
        if before is None or process is None or pid is None:
            return
        try:
            if process.pid != pid or process.poll() is not None:
                self._record_error("target_not_live")
                return
        except (AttributeError, OSError):
            self._record_error("target_not_live")
            return
        after = self._malloc_snapshot(pid, before)
        if after is not None:
            self._alloc_after[role] = after

    def _status(self) -> str:
        if not self._started:
            return "not_started"
        if self._unsupported:
            return "unsupported"
        if self.mode in ("cpu", "cpu-path"):
            measured = set(self._cpu_reports)
            expected = set(CPU_ROLES if self.mode == "cpu" else CPU_PATH_ROLES)
        else:
            measured = {
                role for role in self._alloc_before if role in self._alloc_after
            }
            expected = {ALLOC_ROLES[self.mode]}
        if not measured:
            return "error"
        if self._errors or measured != expected:
            return "partial"
        return "ok"

    def _build_result(self, ok: int, valid_ok: bool) -> dict[str, Any]:
        if not valid_ok:
            self._record_error("invalid_ok")
        targets: dict[str, Any] = {}
        roles = (CPU_ROLES if self.mode == "cpu" else CPU_PATH_ROLES
                 if self.mode == "cpu-path" else (ALLOC_ROLES[self.mode],))
        for role in roles:
            if role not in self._pids:
                continue
            entry: dict[str, Any] = {}
            if self.mode in ("cpu", "cpu-path"):
                default_kind = "wall" if self._platform == "darwin" else "cpu"
                report = self._cpu_reports.get(role)
                entry["stacks"] = _stack_pair(report["kind"] if report else default_kind, report)
            else:
                before = self._alloc_before.get(role)
                after = self._alloc_after.get(role)
                delta = allocation_delta(before, after, ok) if before is not None and after is not None else None
                if delta is not None and delta["status"] == "incomplete":
                    self._record_error("allocation_incomplete")
                entry["allocation"] = delta
            targets[role] = entry
        return {
            "schema": 1,
            "mode": self.mode,
            "platform": self._platform,
            "status": self._status(),
            "ok": ok,
            "errors": list(self._errors),
            "targets": targets,
        }

    def _cleanup(self) -> None:
        scratch = self._scratch
        if scratch is None:
            return
        try:
            shutil.rmtree(scratch)
        except (OSError, FileNotFoundError):
            pass
        self._scratch = None

    def close(self) -> None:
        """Idempotently reap profiler helpers and remove private scratch."""
        if self._closed:
            return None
        self._closed = True
        self._capture_cancelled = True
        timer = self._capture_timer
        if timer is not None:
            timer.cancel()
            timer.join()
        for process, _kind, _output in self._profiler_processes.values():
            _stop_reap(process)
        self._cleanup()
        return None

    def finish(self, ok: int) -> dict[str, Any]:
        """Stop collection and return JSON-safe, payload-free diagnostics."""
        if self._result is not None:
            return dict(self._result)
        safe_ok, valid_ok = _safe_ok(ok)
        if self._started:
            if self.mode == "cpu-path":
                self._await_cpu_path_start()
                self._finish_cpu()
            elif self.mode == "cpu":
                self._finish_cpu()
            else:
                self._finish_alloc()
        self._result = self._build_result(safe_ok, valid_ok)
        self._cleanup()
        return dict(self._result)


__all__ = [
    "CATEGORIES",
    "CPU_PATH_ROLES",
    "MODES",
    "Profile",
    "ProfileError",
    "allocation_delta",
    "classify_symbol",
    "parse_malloc_history",
    "parse_perf_report",
    "parse_sample",
]
