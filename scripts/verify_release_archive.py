"""Verify one CI release archive from its UNPACKED contents on a native host.

docs/tasks.md M6-C13 (applied by default pending owner confirmation,
2026-09-25).  The release workflow used to smoke-test `target/<triple>/release`
and then pack what it had tested; nothing ran a binary *out of the archive a
tester downloads*.  This script is that check.  `.github/workflows/release.yml`
runs it in a separate job, on a fresh hosted runner of the target's own OS and
architecture that never built anything, against the archive and checksum file
the build job uploaded.  So every check below executes the shipped bytes on a
machine with no `target/` directory, from a working directory outside the
archive and the checkout, with `PATH` narrowed to the system directories and
`cargo` proven unreachable before any binary runs.

The checks are the CI archive's counterparts of the maintainer gate's
(`scripts/m6-release-artifact.py verify`), adapted to the CI archive's format,
which has no `SHA256SUMS`, `PROVENANCE.txt`, `Cargo.lock` or reconciled
`NOTICE`.  What that leaves unverified is stated in the `scope` line every run
prints, not left to a reader to infer:

  checksums    the adjacent `.sha256` file names the archive and its digest
  layout       safe member paths; exactly the target's binaries (no relay in
               a device-half archive: Windows, M6-C83, and every CI-only
               target, M6-C115; an additional target, E1-77, is a full
               archive); `release.json` agrees with
               the archive name and the expected commit and run
  targets      every binary's executable format and CPU architecture match
               the triple, and the verifying host is that OS and architecture,
               so every probe below is a native execution
  notices      `notices/dependencies.json` is complete enough to be real and
               every third-party crate either ships licence text or is listed
  assets       `tunnel-deadman` resolves beside the client and passes the
               usage probes (also --pin at EOF in the glibc trial).
               Every example the shipped documents name is present
               (M6-C102); every relative link in the shipped documents resolves
  cli          help, version, every subcommand's `--help` (D6), `config check`
               on the shipped client example, and (Unix) the relay's help and
               `check-serve-config` on every shipped serving example, plus the
               separate authority's offline approval and online service help
  portability  every binary's dynamic dependencies are system libraries a
               clean machine of that OS has (ELF DT_NEEDED, Mach-O `otool -L`,
               PE import table)
  glibc        (--check-glibc-2-28 only) on Linux, compare the ELF version
               requirements with objdump's undefined dynamic symbols and
               refuse imports newer than the npm addons' baseline. Check
               the loader, library names and embedded search paths (E1-81)
  signature    (macOS) what README.txt says of the programs' signatures is so.
               With `--macos-team`, every program is signed with that team's
               Developer ID, with the hardened runtime and Apple's timestamp,
               and Apple says that it notarized it (T3C-57)

`--self-test` re-runs the checks against deliberately damaged copies of the
unpacked archive and requires each to fail with its own witness, so a green
run is evidence that each check could have gone red on these bytes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent))
from package_release import (  # noqa: E402
    BUILT_TARGETS, MACOS_UNSIGNED, macos_signed, binaries_for, device_only, device_side_example,
    named_examples, unresolved_links,
)

TOP_LEVEL = {"LICENSE", "README.txt", "bin", "docs", "examples", "notices", "release.json"}
# The dependency graph is ~360 crates; a list far below that was not produced
# by `cargo metadata` over this workspace.
MIN_DEPENDENCIES = 250
MIN_LICENCE_DIRECTORIES = 200
CLIENT_SUBCOMMAND_HELP = (
    ["connect", "--help"],
    ["config", "check", "--help"],
    ["doctor", "--help"],
    ["credentials", "--help"],
    ["credentials", "create", "--help"],
    ["credentials", "import", "--help"],
)
RELAY_SUBCOMMAND_HELP = (["serve", "--help"], ["check-serve-config", "--help"],
                         ["provision-catalog", "--help"], ["recover", "--help"])

SCOPE = (
    "scope: the CI archive's own contents, executed natively. NOT covered: "
    "per-file checksums and a PROVENANCE.txt (the CI archive carries neither; "
    "build provenance is the GitHub attestation, verified with `gh attestation "
    "verify`), a lockfile reconciliation of notices, and a launched relay and "
    "device doing a real operation and a rotation from the archive"
)


@dataclass
class Result:
    name: str
    ok: bool
    summary: str = ""
    witness: str | None = None
    notes: list[str] = field(default_factory=list)

    def render(self) -> str:
        head = f"{'ok    ' if self.ok else 'FAILED'}  {self.name}: {self.summary}"
        if self.witness and not self.ok:
            head += f"  [witness={self.witness}]"
        return "\n".join([head] + [f"          {line}" for line in self.notes])


def fail(name: str, witness: str, summary: str) -> Result:
    return Result(name, False, summary, witness)


# ---------------------------------------------------------------- targets
def windows(target: str) -> bool:
    return target.endswith("windows-msvc")


def exe(target: str, name: str) -> str:
    return name + (".exe" if windows(target) else "")


def target_os_arch(target: str) -> tuple[str, str]:
    arch = target.split("-", 1)[0]
    if "apple-darwin" in target:
        return "macos", arch
    if "linux" in target:
        return "linux", arch
    if windows(target):
        return "windows", arch
    raise ValueError(f"unknown target OS: {target}")


def host_os_arch() -> tuple[str, str]:
    system = {"Darwin": "macos", "Linux": "linux", "Windows": "windows"}.get(platform.system(), platform.system())
    machine = platform.machine().lower()
    arch = {"amd64": "x86_64", "x64": "x86_64", "arm64": "aarch64"}.get(machine, machine)
    return system, arch


ELF_MACHINES = {62: "x86_64", 183: "aarch64"}
MACHO_CPUS = {0x01000007: "x86_64", 0x0100000C: "aarch64"}
PE_MACHINES = {0x8664: "x86_64", 0xAA64: "aarch64"}


def binary_format(path: Path) -> tuple[str, str]:
    """(format, architecture) read from the executable's own header."""
    data = path.read_bytes()[:4096]
    if data[:4] == b"\x7fELF":
        if data[4] != 2 or data[5] != 1:
            return "elf", "not-64-bit-little-endian"
        (machine,) = struct.unpack_from("<H", data, 18)
        return "elf", ELF_MACHINES.get(machine, f"machine-{machine}")
    if data[:4] in (b"\xcf\xfa\xed\xfe",):
        (cpu,) = struct.unpack_from("<I", data, 4)
        return "macho", MACHO_CPUS.get(cpu, f"cpu-{cpu:#x}")
    if data[:2] == b"MZ":
        (offset,) = struct.unpack_from("<I", data, 0x3C)
        whole = path.read_bytes()[: offset + 6]
        if whole[offset:offset + 4] != b"PE\0\0":
            return "pe", "no-pe-header"
        (machine,) = struct.unpack_from("<H", whole, offset + 4)
        return "pe", PE_MACHINES.get(machine, f"machine-{machine:#x}")
    return "unknown", "unknown"


EXPECTED_FORMAT = {"linux": "elf", "macos": "macho", "windows": "pe"}


# ---------------------------------------------------------------- unpacking
def unpack(archive: Path, destination: Path) -> list[str]:
    """Extract safely; return the member names. Refuses links and escapes."""
    destination.mkdir(parents=True, exist_ok=True)
    names: list[str] = []
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as handle:
            for info in handle.infolist():
                names.append(info.filename)
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode):
                    raise ValueError(f"archive member {info.filename!r} is a symbolic link")
            for name in names:
                check_member_name(name)
            handle.extractall(destination)
    else:
        with tarfile.open(archive) as handle:
            for member in handle.getmembers():
                names.append(member.name)
                check_member_name(member.name)
                if not (member.isfile() or member.isdir()):
                    raise ValueError(f"archive member {member.name!r} is not a file or directory")
            handle.extractall(destination, filter="data")
    return names


def check_member_name(name: str) -> None:
    posix = PurePosixPath(name.replace("\\", "/"))
    if posix.is_absolute() or ".." in posix.parts or re.match(r"^[A-Za-z]:", name):
        raise ValueError(f"archive member {name!r} escapes the extraction directory")


# ---------------------------------------------------------------- checks
def check_checksums(archive: Path, checksum: Path) -> Result:
    if not checksum.is_file():
        return fail("checksums", "checksum-missing", f"no {checksum.name} beside the archive")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    expected = f"{digest}  {archive.name}\n".encode()
    # Bytes, not text: read_text's universal newlines turn CRLF into LF on
    # every OS, so a file `shasum -c` cannot read passed here (M6-C217).
    actual = checksum.read_bytes()
    if actual != expected:
        return fail("checksums", "checksum-mismatch",
                    f"{checksum.name} does not state this archive's SHA-256 and name")
    return Result("checksums", True, f"{archive.name} SHA-256 {digest[:16]}... matches {checksum.name}")


def check_layout(root: Path, archive: Path, target: str, sha: str | None, run: str | None) -> Result:
    top = {entry.name for entry in root.iterdir()}
    if top != TOP_LEVEL:
        return fail("layout", "top-level", f"top level is {sorted(top)}, expected {sorted(TOP_LEVEL)}")
    shipped = sorted(entry.name for entry in (root / "bin").iterdir())
    expected = sorted(exe(target, name) for name in binaries_for(target))
    if shipped != expected:
        return fail("layout", "binary-set", f"bin/ holds {shipped}, expected {expected}")
    try:
        manifest = json.loads((root / "release.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        return fail("layout", "release-json", f"release.json unreadable: {error}")
    extension = "zip" if windows(target) else "tar.gz"
    if archive.name != f"agentuplink-{manifest.get('version')}-{target}.{extension}":
        return fail("layout", "release-json", f"release.json version {manifest.get('version')!r} "
                                              f"does not name {archive.name}")
    if manifest.get("target") != target or manifest.get("channel") != "development":
        return fail("layout", "release-json", f"release.json target/channel {manifest.get('target')!r}/"
                                              f"{manifest.get('channel')!r}")
    if sha is not None and manifest.get("sourceSha") != sha:
        return fail("layout", "release-json", f"release.json sourceSha {manifest.get('sourceSha')!r} is not {sha}")
    if run is not None and manifest.get("ciRun") != run:
        return fail("layout", "release-json", f"release.json ciRun {manifest.get('ciRun')!r} is not {run}")
    if not windows(target):
        for name in expected:
            if not os.access(root / "bin" / name, os.X_OK):
                return fail("layout", "not-executable", f"bin/{name} has no execute bit after unpacking")
    return Result("layout", True, f"{len(top)} top-level entries, bin/ = {expected}, release.json "
                                  f"names {manifest['version']} at {manifest['sourceSha'][:12]}")


def check_targets(root: Path, target: str) -> Result:
    want_os, want_arch = target_os_arch(target)
    for name in binaries_for(target):
        fmt, arch = binary_format(root / "bin" / exe(target, name))
        if (fmt, arch) != (EXPECTED_FORMAT[want_os], want_arch):
            return fail("targets", "wrong-architecture",
                        f"bin/{exe(target, name)} is {fmt}/{arch}, expected {EXPECTED_FORMAT[want_os]}/{want_arch}")
    host = host_os_arch()
    if host != (want_os, want_arch):
        return fail("targets", "not-native-host",
                    f"this host is {host[0]}/{host[1]}; {target} must be verified on {want_os}/{want_arch}")
    return Result("targets", True, f"{len(binaries_for(target))} binaries are "
                                   f"{EXPECTED_FORMAT[want_os]}/{want_arch}, and so is this host")


def check_notices(root: Path) -> Result:
    try:
        dependencies = json.loads((root / "notices" / "dependencies.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        return fail("notices", "dependencies-json", f"notices/dependencies.json unreadable: {error}")
    if not isinstance(dependencies, list) or len(dependencies) < MIN_DEPENDENCIES:
        count = len(dependencies) if isinstance(dependencies, list) else 0
        return fail("notices", "dependencies-floor", f"{count} dependencies listed, floor {MIN_DEPENDENCIES}")
    third_party = [d for d in dependencies if d.get("source")]
    unlicensed = [f"{d.get('name')}-{d.get('version')}" for d in third_party if not d.get("license")]
    if unlicensed:
        return fail("notices", "licence-missing", f"{len(unlicensed)} third-party crates list no licence: {unlicensed[:3]}")
    directories = {entry.name for entry in (root / "notices").iterdir() if entry.is_dir()}
    with_text = [d for d in third_party if f"{d['name']}-{d['version']}" in directories]
    if len(with_text) < MIN_LICENCE_DIRECTORIES:
        return fail("notices", "licence-text-floor",
                    f"{len(with_text)} third-party crates ship licence text, floor {MIN_LICENCE_DIRECTORIES}")
    empty = sorted(name for name in directories if not any((root / "notices" / name).iterdir()))
    if empty:
        return fail("notices", "licence-text-empty", f"{len(empty)} notice directories are empty: {empty[:3]}")
    if not (root / "LICENSE").is_file() or (root / "LICENSE").stat().st_size == 0:
        return fail("notices", "project-licence", "no project LICENSE")
    result = Result("notices", True, f"{len(dependencies)} dependencies listed, {len(third_party)} "
                                     f"third-party each with a licence expression, {len(with_text)} "
                                     f"shipping licence text")
    result.notes.append(f"{len(third_party) - len(with_text)} third-party crates publish no licence "
                        "file and are listed by expression only; not reconciled against a lockfile")
    return result


def check_sentinel(sentinel: Path, work: Path, *, glibc_trial: bool = False) -> Result:
    """Probe usage and, in the Linux trial, pin mode without watching a PID."""
    if not sentinel.is_file():
        return fail("assets", "sentinel-missing", "no tunnel-deadman beside the client")
    env = stranger_env(work)
    probes = [([], "no argument", 2), (["not-a-pid"], "a non-numeric leader", 2)]
    summary = "sentinel beside the client exits 2 on both usage probes"
    if glibc_trial:
        # tunnel-authority also returns 2 on both usage probes. A real pin
        # exits successfully at EOF without signalling a process group.
        env["LD_BIND_NOW"] = "1"
        probes.append((["--pin"], "--pin at EOF", 0))
        summary += " and 0 on --pin at EOF"
    for args, label, expected in probes:
        try:
            completed = subprocess.run([str(sentinel), *args], cwd=work, env=env,
                                       stdin=subprocess.DEVNULL, capture_output=True, timeout=10, check=False)
        except OSError as error:
            return fail("assets", "sentinel-not-executable", f"tunnel-deadman ({label}) could not run: {error}")
        except subprocess.TimeoutExpired:
            return fail("assets", "sentinel-timeout", f"tunnel-deadman ({label}) did not exit")
        if completed.returncode != expected:
            witness = "sentinel-pin" if args == ["--pin"] else "sentinel-not-the-sentinel"
            return fail("assets", witness,
                        f"tunnel-deadman answered {label} with exit {completed.returncode}, not {expected}")
    return Result("assets", True, summary)


def check_assets(root: Path, target: str, work: Path, *, glibc_trial: bool = False) -> Result:
    sentinel = check_sentinel(root / "bin" / exe(target, "tunnel-deadman"), work, glibc_trial=glibc_trial)
    if not sentinel.ok:
        return sentinel
    texts = [path.read_bytes().decode("utf-8") for path in sorted((root / "docs").rglob("*.md"))]
    if not texts:
        return fail("assets", "guide-missing", "no documents in docs/")
    named = named_examples(texts)
    missing = []
    for path in named:
        if device_only(target) and not device_side_example(path):
            continue
        location = root.joinpath(*path.rstrip("/").split("/"))
        present = location.is_dir() and any(location.iterdir()) if path.endswith("/") else location.is_file()
        if not present:
            missing.append(path)
    if missing:
        return fail("assets", "example-missing", f"the shipped documents name {missing}, absent from the archive")
    dangling = unresolved_links(root)
    if dangling:
        return fail("assets", "doc-link-unresolved", f"{len(dangling)} shipped links resolve to nothing: {dangling[:3]}")
    return Result("assets", True, f"{sentinel.summary}; "
                                  f"{len(named)} example paths named by {len(texts)} shipped documents, "
                                  f"every one required here present; every relative link resolves")


def stranger_env(work: Path) -> dict[str, str]:
    """An environment with no toolchain: system PATH only, no CARGO_*/RUST*."""
    if os.name == "nt":
        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        return {"PATH": rf"{system_root}\System32;{system_root}", "SystemRoot": system_root,
                "USERPROFILE": str(work), "TEMP": str(work), "TMP": str(work)}
    return {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": str(work), "TMPDIR": str(work)}


def probe(binary: Path, args: list[str], work: Path) -> subprocess.CompletedProcess:
    return subprocess.run([str(binary), *args], cwd=work, env=stranger_env(work), stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, timeout=60, check=False)


def check_cli(root: Path, target: str, work: Path) -> Result:
    env = stranger_env(work)
    if shutil.which("cargo", path=env["PATH"]) is not None:
        return fail("cli", "environment-not-scrubbed", f"cargo is reachable on {env['PATH']!r}")
    client = root / "bin" / exe(target, "tunnel-exit-node")
    manifest = json.loads((root / "release.json").read_text(encoding="utf-8"))
    base = re.match(r"v([0-9]+\.[0-9]+\.[0-9]+)-", manifest["version"])
    probes = 0
    completed = probe(client, ["--help"], work)
    probes += 1
    if completed.returncode != 0 or "Usage:" not in completed.stdout:
        return fail("cli", "help", f"tunnel-exit-node --help exited {completed.returncode}")
    completed = probe(client, ["--version"], work)
    probes += 1
    if completed.returncode != 0 or completed.stdout.strip() != f"tunnel-exit-node {base.group(1) if base else '?'}":
        return fail("cli", "version", f"tunnel-exit-node --version printed {completed.stdout.strip()!r} "
                                      f"for release {manifest['version']}")
    for args in CLIENT_SUBCOMMAND_HELP:
        completed = probe(client, args, work)
        probes += 1
        if completed.returncode != 0 or "Usage:" not in completed.stdout:
            return fail("cli", "subcommand-help", f"tunnel-exit-node {' '.join(args)} exited {completed.returncode}")
    example = root / "examples" / "m1-client.toml"
    completed = probe(client, ["config", "check", "--config", str(example), "--json"], work)
    probes += 1
    try:
        verdict = json.loads(completed.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        verdict = {}
    if completed.returncode != 0 or verdict.get("ok") is not True:
        return fail("cli", "config-check", f"config check on the shipped m1-client.toml exited "
                                           f"{completed.returncode}: {(completed.stderr or completed.stdout)[:160]}")
    # Verify the actual shipped executable, including device-only targets.
    # A source build without the optional transport must fail this check.
    for mode in ("masque", "masque-h2", "auto"):
        profile = work / f"device-{mode}.toml"
        profile.write_text(example.read_text(encoding="utf-8")
                           + f'\n[connection]\ntransport = "{mode}"\n', encoding="utf-8")
        completed = probe(client, ["config", "check", "--config", str(profile), "--json"], work)
        probes += 1
        if completed.returncode != 0:
            return fail("cli", "transport-config", f"packaged client refused {mode}")
    serving = []
    if "tunnel-relay" in binaries_for(target):
        relay = root / "bin" / "tunnel-relay"
        for args in (["--help"], *RELAY_SUBCOMMAND_HELP):
            completed = probe(relay, list(args), work)
            probes += 1
            if completed.returncode != 0 or "Usage: tunnel-relay" not in completed.stdout:
                return fail("cli", "subcommand-help", f"tunnel-relay {' '.join(args)} exited {completed.returncode}")
        serving = sorted((root / "examples").glob("*-relay.toml"))
        if not serving:
            return fail("cli", "serving-example-missing", "no *-relay.toml serving example shipped")
        for config in serving:
            completed = probe(relay, ["check-serve-config", "--config", str(config)], work)
            probes += 1
            if completed.returncode != 0:
                return fail("cli", "serving-config-check", f"check-serve-config on {config.name} exited "
                                                           f"{completed.returncode}: {completed.stderr[:160]}")
    if "tunnel-authority" in binaries_for(target):
        completed = probe(root / "bin" / "tunnel-authority", ["--help"], work)
        probes += 1
        required = ("generate-key", "sign-recovery-approval", "initialize-membership",
                    "approve-membership", "check-config", "serve")
        if (completed.returncode != 0 or any(
                f"tunnel-authority {command}" not in completed.stdout for command in required)):
            return fail("cli", "authority-help", "tunnel-authority --help lacks required authority commands")
    result = Result("cli", True, f"{probes} probes from the unpacked archive, including "
                                 f"{len(CLIENT_SUBCOMMAND_HELP)} client subcommand --help, config check "
                                 f"and {len(serving)} serving dry run(s)")
    result.notes.append(f"cwd outside the archive and checkout, PATH={env['PATH']!r}, no CARGO_*/RUST*; "
                        "cargo proven unreachable on that PATH before any probe")
    return result


# The dynamic libraries a clean machine of each OS provides.  Linux: glibc's
# own libraries and the GCC runtime every glibc distribution installs.
LINUX_SYSTEM = re.compile(r"^(libc|libm|libdl|librt|libpthread|libutil|libgcc_s)\.so\.[0-9]+$"
                          r"|^ld-linux-(x86-64|aarch64)\.so\.[0-9]+$")
MACOS_SYSTEM_PREFIXES = ("/usr/lib/", "/System/")
# Windows: DLLs every supported Windows ships in System32.  The Visual C++
# runtime (vcruntime*/msvcp*) is a redistributable, absent on a clean machine.
WINDOWS_REDISTRIBUTABLE = re.compile(r"^(vcruntime|msvcp|concrt|vccorlib)[0-9_]*\.dll$", re.I)


def elf_sections(data: bytes) -> list[tuple]:
    (shoff,) = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum = struct.unpack_from("<HH", data, 0x3A)
    return [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]


def elf_dynamic(data: bytes) -> tuple[list[str], bool]:
    """Return the required shared objects and whether a search path is embedded."""
    sections = elf_sections(data)
    dynamic = [s for s in sections if s[1] == 6]  # SHT_DYNAMIC
    if not dynamic:
        return [], False
    _, _, _, _, offset, size, link, _, _, entsize = dynamic[0]
    strtab = sections[link]
    names = []
    search_path = False
    for index in range(size // entsize):
        tag, value = struct.unpack_from("<qQ", data, offset + index * entsize)
        if tag == 0:
            break
        if tag in (15, 29):  # DT_RPATH, DT_RUNPATH
            search_path = True
        if tag == 1:  # DT_NEEDED
            start = strtab[4] + value
            names.append(data[start:data.index(b"\0", start)].decode())
    return names, search_path


def elf_needed(path: Path) -> list[str]:
    return elf_dynamic(path.read_bytes())[0]


GLIBC_FLOOR = (2, 28)
GLIBC_TARGETS = tuple(t for t in BUILT_TARGETS if t.endswith("-unknown-linux-gnu"))
GLIBC_LOADERS = {"aarch64": "/lib/ld-linux-aarch64.so.1", "x86_64": "/lib64/ld-linux-x86-64.so.2"}
# The same runtime libraries as the addon job, plus the target's own loader.
GLIBC_LIBRARIES = {"libc.so.6", "libm.so.6", "libdl.so.2", "libpthread.so.0", "librt.so.1", "libgcc_s.so.1"}


def elf_interpreter(data: bytes) -> str:
    """Read the single ELF64 PT_INTERP path that the kernel will use."""
    offset, = struct.unpack_from("<Q", data, 0x20)
    size, count = struct.unpack_from("<HH", data, 0x36)
    if size != 56 or offset + size * count > len(data):
        raise ValueError("invalid program headers")
    paths = []
    for index in range(count):
        kind, _, start, _, _, length, _, _ = struct.unpack_from("<IIQQQQQQ", data, offset + size * index)
        if kind == 3:  # PT_INTERP
            path = data[start:start + length]
            if len(path) != length or not path.endswith(b"\0") or b"\0" in path[:-1]:
                raise ValueError("invalid interpreter path")
            paths.append(path[:-1].decode("ascii"))
    if len(paths) != 1:
        raise ValueError("expected one interpreter")
    return paths[0]


def glibc_version(name: str) -> tuple[int, ...]:
    # Do not silently discard e.g. GLIBC_PRIVATE or GLIBC_ABI_DT_RELR.
    if not re.fullmatch(r"GLIBC_[0-9]+(?:\.[0-9]+)+", name):
        raise ValueError("unrecognized glibc requirement")
    return tuple(map(int, name[6:].split(".")))


def elf_glibc_versions(path: Path) -> set[tuple[int, ...]]:
    """Read SHT_GNU_verneed records, ignoring unrelated strings in the file."""
    data = path.read_bytes()
    if data[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", data, 0x3A)[0] != 64:
        raise ValueError("expected little-endian ELF64 section headers")
    sections = elf_sections(data)

    def contents(section):
        offset, size = section[4:6]
        if offset + size > len(data):
            raise ValueError("truncated ELF section")
        return data[offset:offset + size]

    versions = set()
    for section in sections:
        if section[1] != 0x6FFFFFFE:  # SHT_GNU_verneed
            continue
        link, count = section[6:8]
        if link >= len(sections) or sections[link][1] != 3 or not count:
            raise ValueError("invalid version needs or string table")
        needs, strings = contents(section), contents(sections[link])
        need = 0
        for group in range(count):
            version, entries, _, first, following = struct.unpack_from("<HHIII", needs, need)
            if (version != 1 or not entries or first < 16 or
                    bool(following) != (group + 1 < count)):
                raise ValueError("invalid version need chain")
            end = need + following if following else len(needs)
            entry = need + first
            for index in range(entries):
                if entry + 16 > end:
                    raise ValueError("truncated version auxiliary record")
                _, _, _, name, step = struct.unpack_from("<IHHII", needs, entry)
                if not name or name >= len(strings) or strings[name] == 0:
                    raise ValueError("invalid version name")
                if (step and step < 16) or bool(step) != (index + 1 < entries):
                    raise ValueError("invalid version auxiliary chain")
                text = strings[name:strings.index(b"\0", name)].decode("ascii")
                if text.startswith("GLIBC_"):
                    versions.add(glibc_version(text))
                entry += step
            need = end
    return versions


def objdump_glibc_versions(path: Path) -> set[tuple[int, ...]]:
    """Independently read versioned imports, as in the Linux addon job."""
    output = subprocess.run(["objdump", "-T", str(path)], env={**os.environ, "LC_ALL": "C"},
                            capture_output=True, text=True, check=True, timeout=30).stdout
    versions = set()
    for line in output.splitlines():
        match = re.search(r"\*UND\*\s+[0-9a-fA-F]+\s+\(?(GLIBC_[^\s)]+)\)?\s+", line)
        if match:
            versions.add(glibc_version(match[1]))
    return versions


def check_glibc(root: Path, target: str) -> Result:
    """Local E1-81 trial. The normal release verifier needs no binutils."""
    if target not in GLIBC_TARGETS:
        return fail("glibc", "glibc-target", "the glibc trial requires a GNU/Linux release target")
    loader = GLIBC_LOADERS[target_os_arch(target)[1]]
    allowed = GLIBC_LIBRARIES | {PurePosixPath(loader).name}
    notes = []
    for name in binaries_for(target):
        binary = root / "bin" / name
        try:
            versions = elf_glibc_versions(binary)
        except (OSError, ValueError, struct.error):
            return fail("glibc", "glibc-unreadable", f"invalid ELF version requirements in bin/{name}")
        if not versions:
            return fail("glibc", "no-glibc-versions-read", f"no glibc versions in bin/{name}")
        try:
            imports = objdump_glibc_versions(binary)
        except (OSError, subprocess.SubprocessError, ValueError):
            return fail("glibc", "objdump-failed", f"cannot read objdump -T imports for bin/{name}")
        if imports != versions:
            return fail("glibc", "glibc-disagreement",
                        f"bin/{name} ELF version requirements and objdump -T imports disagree")
        newest = max(versions)
        dotted = ".".join(map(str, newest))
        if newest > GLIBC_FLOOR:
            return fail("glibc", "glibc-too-new", f"bin/{name} needs glibc {dotted}, above 2.28")
        try:
            data = binary.read_bytes()
            interpreter = elf_interpreter(data)
            needed, search_path = elf_dynamic(data)
        except (OSError, ValueError, IndexError, struct.error, ZeroDivisionError):
            return fail("glibc", "runtime-unreadable", f"invalid runtime headers in bin/{name}")
        if interpreter != loader:
            return fail("glibc", "wrong-loader", f"bin/{name} must use {loader}")
        if search_path:
            return fail("glibc", "runtime-search-path", f"bin/{name} embeds RPATH or RUNPATH")
        if not needed:
            return fail("glibc", "runtime-libraries", f"no shared libraries found in bin/{name}")
        unsupported = sorted(set(needed) - allowed)
        if unsupported:
            return fail("glibc", "runtime-libraries", f"bin/{name} needs unsupported libraries {unsupported}")
        notes.append(f"bin/{name} newest GLIBC_{dotted}, {len(versions)} distinct versions, "
                     f"loader {loader}, needs {', '.join(needed)}")
    return Result("glibc", True, f"{len(notes)} binaries within glibc 2.28 by both readers", notes=notes)


def pe_imports(path: Path) -> list[str]:
    data = path.read_bytes()
    (pe,) = struct.unpack_from("<I", data, 0x3C)
    (sections_count,) = struct.unpack_from("<H", data, pe + 6)
    (optional_size,) = struct.unpack_from("<H", data, pe + 20)
    optional = pe + 24
    if struct.unpack_from("<H", data, optional)[0] != 0x20B:
        raise ValueError("not a PE32+ image")
    import_rva, _ = struct.unpack_from("<II", data, optional + 112 + 8)
    sections = []
    for index in range(sections_count):
        base = optional + optional_size + index * 40
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, base + 8)
        sections.append((vaddr, max(vsize, rawsize), rawptr))

    def offset(rva: int) -> int:
        for vaddr, size, rawptr in sections:
            if vaddr <= rva < vaddr + size:
                return rva - vaddr + rawptr
        raise ValueError(f"RVA {rva:#x} is in no section")

    names = []
    cursor = offset(import_rva)
    while True:
        descriptor = struct.unpack_from("<IIIII", data, cursor)
        if descriptor == (0, 0, 0, 0, 0):
            break
        start = offset(descriptor[3])
        names.append(data[start:data.index(b"\0", start)].decode())
        cursor += 20
    return names


def read_dependencies(binary: Path, target_os: str) -> list[str]:
    """The dynamic dependencies a binary's own headers declare."""
    if target_os == "linux":
        return elf_needed(binary)
    if target_os == "windows":
        return pe_imports(binary)
    tool = shutil.which("otool")
    if tool is None:
        raise FileNotFoundError("otool")
    listing = subprocess.run([tool, "-L", str(binary)], capture_output=True, text=True, check=False)
    return [line.strip().split(" (")[0] for line in listing.stdout.splitlines()[1:] if line.strip()]


def non_system(dependencies: list[str], target_os: str) -> list[str]:
    """The dependencies a clean machine of `target_os` does not provide."""
    if target_os == "linux":
        return [d for d in dependencies if not LINUX_SYSTEM.match(d)]
    if target_os == "windows":
        system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
        return [d for d in dependencies if WINDOWS_REDISTRIBUTABLE.match(d)
                or (system32.is_dir() and not (system32 / d).exists() and not d.lower().startswith("api-ms-win-"))]
    return [d for d in dependencies if not d.startswith(MACOS_SYSTEM_PREFIXES)]


def check_portability(root: Path, target: str, reader=read_dependencies) -> Result:
    """`reader` is the dependency reader; the self-test wraps the real one."""
    target_os, _ = target_os_arch(target)
    total = 0
    for name in binaries_for(target):
        binary = root / "bin" / exe(target, name)
        try:
            dependencies = reader(binary, target_os)
        except FileNotFoundError:
            return fail("portability", "otool-missing", "otool is unavailable; dependencies not inspected")
        bad = non_system(dependencies, target_os)
        if not dependencies:
            return fail("portability", "no-dependencies-read",
                        f"read no dynamic dependencies from bin/{exe(target, name)}; the parser saw nothing")
        if bad:
            return fail("portability", "non-system-dependency",
                        f"bin/{exe(target, name)} needs {bad}, which a clean {target_os} machine lacks")
        total += len(dependencies)
    return Result("portability", True, f"{len(binaries_for(target))} binaries, {total} dynamic "
                                       f"dependencies, all provided by a clean {target_os} system")


def signature_problem(details: str, team: str) -> str | None:
    """What `codesign -dvv` says that a Developer ID release may not say."""
    lines = details.splitlines()
    if f"TeamIdentifier={team}" not in lines:
        return f"it is not signed by team {team}"
    if not any(line.startswith("Authority=Developer ID Application: ") for line in lines):
        return "its certificate is not a Developer ID Application"
    if not any(re.search(r"\bflags=0x[0-9a-f]+\([^)]*\bruntime\b", line) for line in lines):
        return "it lacks the hardened runtime"
    if not any(line.startswith("Timestamp=") for line in lines):
        return "it lacks Apple's timestamp"
    return None


def codesign(*args) -> subprocess.CompletedProcess:
    return subprocess.run(["/usr/bin/codesign", *map(str, args)], capture_output=True, text=True,
                          timeout=120, check=False)


def check_signature(root: Path, target: str, team: str | None, tool=codesign) -> Result:
    """`team` signed this release, or None for one that says it is unsigned."""
    readme = (root / "README.txt").read_text(encoding="utf-8")
    if (macos_signed(team) if team else MACOS_UNSIGNED) not in readme:
        return fail("signature", "signature-claim",
                    f"README.txt does not say that the programs are {'signed by ' + team if team else 'unsigned'}")
    if team is None:
        return Result("signature", True, "none, and README.txt says so")
    for name in binaries_for(target):
        binary = root / "bin" / name
        checked = tool("--verify", "--strict", binary)
        problem = (checked.stderr.strip() if checked.returncode
                   else signature_problem(tool("-dvv", binary).stderr, team))
        if problem:
            return fail("signature", "not-developer-id", f"bin/{name}: {problem}")
        checked = tool("--verify", "--strict", "-R=notarized", "--check-notarization", binary)
        if checked.returncode:
            return fail("signature", "not-notarized", f"bin/{name}: {checked.stderr.strip()}")
    return Result("signature", True, f"{len(binaries_for(target))} programs signed by team {team} "
                                     "and notarized by Apple")


def run_checks(root: Path, archive: Path, checksum: Path, target: str, sha: str | None,
               run: str | None, team: str | None = None, *, glibc_trial: bool = False) -> list[Result]:
    with tempfile.TemporaryDirectory(prefix="verify-cwd-") as workdir:
        work = Path(workdir)
        results = [check_checksums(archive, checksum), check_layout(root, archive, target, sha, run)]
        if not results[-1].ok:
            return results
        if glibc_trial:
            # Diagnose a too-new binary before the first loader failure.
            results.append(check_glibc(root, target))
            if any(not result.ok for result in results):
                return results
        targets = check_targets(root, target)
        results.append(targets)
        if glibc_trial and not targets.ok:
            return results
        results.append(check_notices(root))
        results.append(check_assets(root, target, work, glibc_trial=glibc_trial))
        if targets.ok:
            results.append(check_cli(root, target, work))
        results.append(check_portability(root, target))
        if target_os_arch(target)[0] == "macos":
            results.append(check_signature(root, target, team))
        return results


# ---------------------------------------------------------------- self-test
def _copy(root: Path, into: Path) -> Path:
    copy = into / "copy"
    shutil.copytree(root, copy, symlinks=True)
    return copy


def _decoy(path: Path, exit_code: int) -> None:
    """Replace a binary with one of the same OS that exits `exit_code`."""
    if os.name == "nt":
        shutil.copy2(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "whoami.exe", path)
    else:
        path.write_text(f"#!/bin/sh\nexit {exit_code}\n")
        path.chmod(0o755)


def controls(root: Path, archive: Path, checksum: Path, target: str,
             witnesses: set[str] | None = None, team: str | None = None, *,
             glibc_trial: bool = False) -> list[tuple[str, str, bool | None, str]]:
    """(control, witness wanted, passed or None if skipped, detail) per planted defect.

    `witnesses` runs only the controls wanting those witnesses; the unit
    tests use it to run the host-independent controls on synthetic binaries
    outside the release workflow (docs/tasks.md M6-C216).
    """
    out = []

    def expect(label, witness, check):
        if witnesses is not None and witness not in witnesses:
            return
        with tempfile.TemporaryDirectory(prefix="verify-control-") as tmp:
            result = check(Path(tmp))
        if result is None:
            out.append((label, witness, None, "not applicable on this OS"))
            return
        passed = (not result.ok) and result.witness == witness
        out.append((label, witness, passed, result.render().splitlines()[0]))

    def flipped_checksum(tmp):
        bad = tmp / checksum.name
        bad.write_text("0" * 64 + f"  {archive.name}\n")
        return check_checksums(archive, bad)
    expect("checksum names another digest", "checksum-mismatch", flipped_checksum)

    def unexpected_top_level(tmp):
        # A document shipped from outside docs/ lands at a new top-level
        # directory, as `packages/` did from 0d30a4e2 (docs/tasks.md M6-C216).
        copy = _copy(root, tmp)
        (copy / "packages" / "client").mkdir(parents=True)
        (copy / "packages" / "client" / "README.md").write_text("# not part of the archive\n")
        return check_layout(copy, archive, target, None, None)
    expect("an unexpected top-level entry (M6-C216)", "top-level", unexpected_top_level)

    def relay_in_wrong_half(tmp):
        copy = _copy(root, tmp)
        relay = copy / "bin" / exe(target, "tunnel-relay")
        if device_only(target):
            relay.write_bytes(b"not the relay")
        else:
            relay.unlink()
        return check_layout(copy, archive, target, None, None)
    expect("relay added to a device-only archive / removed from a full one", "binary-set", relay_in_wrong_half)

    def wrong_arch(tmp):
        copy = _copy(root, tmp)
        client = copy / "bin" / exe(target, "tunnel-exit-node")
        data = bytearray(client.read_bytes())
        fmt, _ = binary_format(client)
        if fmt == "elf":
            struct.pack_into("<H", data, 18, 3)  # EM_386
        elif fmt == "macho":
            struct.pack_into("<I", data, 4, 0x07)  # CPU_TYPE_X86 (32-bit)
        else:
            (pe,) = struct.unpack_from("<I", data, 0x3C)
            struct.pack_into("<H", data, pe + 4, 0x14C)  # i386
        client.write_bytes(bytes(data))
        return check_targets(copy, target)
    expect("client header rewritten to another CPU", "wrong-architecture", wrong_arch)

    def notices_stripped(tmp):
        copy = _copy(root, tmp)
        for entry in (copy / "notices").iterdir():
            if entry.is_dir():
                shutil.rmtree(entry)
        return check_notices(copy)
    expect("licence texts removed", "licence-text-floor", notices_stripped)

    def sentinel_removed(tmp):
        copy = _copy(root, tmp)
        (copy / "bin" / exe(target, "tunnel-deadman")).unlink()
        return check_assets(copy, target, tmp)
    expect("sentinel removed", "sentinel-missing", sentinel_removed)

    def sentinel_decoy(tmp):
        copy = _copy(root, tmp)
        _decoy(copy / "bin" / exe(target, "tunnel-deadman"), 0)
        return check_assets(copy, target, tmp)
    expect("sentinel replaced by a program exiting 0", "sentinel-not-the-sentinel", sentinel_decoy)

    if glibc_trial and "tunnel-authority" in binaries_for(target):
        def authority_as_sentinel(tmp):
            copy = _copy(root, tmp)
            shutil.copy2(copy / "bin" / "tunnel-authority", copy / "bin" / "tunnel-deadman")
            return check_assets(copy, target, tmp, glibc_trial=True)
        expect("authority substituted for the sentinel (E1-81)", "sentinel-pin", authority_as_sentinel)

    def example_removed(tmp):
        copy = _copy(root, tmp)
        (copy / "examples" / "m1-client.toml").unlink()
        return check_assets(copy, target, tmp)
    expect("a named example removed (M6-C102)", "example-missing", example_removed)

    def help_broken(tmp):
        copy = _copy(root, tmp)
        client = copy / "bin" / exe(target, "tunnel-exit-node")
        # A wrapper that answers --help/--version like the client but exits
        # 2 on a subcommand --help, as the pre-D6 client did.
        if os.name == "nt":
            return None  # no shell to wrap the client with; reported as skipped
        real = copy / "bin" / "real-client"
        client.rename(real)
        client.write_text('#!/bin/sh\nd="$(dirname "$0")"\nif [ "$#" -gt 1 ]; then "$d/real-client" "$@"; exit 2; fi\n'
                          'exec "$d/real-client" "$@"\n')
        client.chmod(0o755)
        return check_cli(copy, target, tmp)
    expect("a subcommand --help exits 2 (D6)", "subcommand-help", help_broken)

    def authority_help_broken(tmp):
        if "tunnel-authority" not in binaries_for(target):
            return None
        copy = _copy(root, tmp)
        _decoy(copy / "bin" / "tunnel-authority", 0)
        return check_cli(copy, target, tmp)
    expect("authority replaced by a program exiting 0", "authority-help", authority_help_broken)

    def authority_offline_only(tmp):
        if "tunnel-authority" not in binaries_for(target) or os.name == "nt":
            return None
        copy = _copy(root, tmp)
        authority = copy / "bin" / "tunnel-authority"
        authority.write_text("#!/bin/sh\nprintf '%s\\n' 'tunnel-authority generate-key' "
                             "'tunnel-authority sign-recovery-approval'\n")
        authority.chmod(0o755)
        return check_cli(copy, target, tmp)
    expect("authority exposes only the old offline commands", "authority-help", authority_offline_only)

    def planted_import(tmp):
        # Through check_portability itself: the real reader parses the real
        # client's headers, and one import a clean machine lacks is added to
        # what it returns, so the classification and the verdict both run.
        target_os, _ = target_os_arch(target)
        planted = {"linux": "libssl.so.3", "windows": "VCRUNTIME140.dll",
                   "macos": "/opt/homebrew/lib/libssl.3.dylib"}[target_os]

        def reader(binary, os_name):
            found = read_dependencies(binary, os_name)
            return found + [planted] if binary.name == exe(target, "tunnel-exit-node") else found
        return check_portability(root, target, reader=reader)
    expect("a planted import the clean OS lacks", "non-system-dependency", planted_import)

    if glibc_trial:
        def newer_glibc(tmp):
            # Change version names in a disposable copy, keeping offsets
            # intact. Only read this copy's headers, never execute it.
            copy = _copy(root, tmp)
            sentinel = copy / "bin" / "tunnel-deadman"
            sentinel.write_bytes(re.sub(rb"GLIBC_2(?=\.[0-9])", b"GLIBC_9", sentinel.read_bytes()))
            return check_glibc(copy, target)
        expect("a newer glibc import in the sentinel (E1-81)", "glibc-too-new", newer_glibc)

    def signature_replaced(tmp):
        if team is None:
            return None
        copy = _copy(root, tmp)
        codesign("--sign", "-", "--force", copy / "bin" / "tunnel-deadman")
        return check_signature(copy, target, team)
    expect("a program signed again by nobody (T3C-57)", "not-developer-id", signature_replaced)
    return out


# ---------------------------------------------------------------- main
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--checksum", type=Path, help="default: <archive>.sha256")
    parser.add_argument("--sha", help="the source commit release.json must name")
    parser.add_argument("--run", help="the CI run release.json must name")
    parser.add_argument("--macos-team", default="",
                        help="the Apple team that must have signed the programs; empty for an unsigned release")
    parser.add_argument("--self-test", action="store_true", help="also run the planted-defect controls")
    parser.add_argument("--check-glibc-2-28", action="store_true", dest="glibc_trial",
                        help="check glibc 2.28 imports, loader, libraries and sentinel pin mode in a local Linux trial")
    args = parser.parse_args()
    if args.glibc_trial and args.target not in GLIBC_TARGETS:
        parser.error("--check-glibc-2-28 requires a GNU/Linux release target")
    archive = args.archive.resolve()
    checksum = (args.checksum or archive.with_name(archive.name + ".sha256")).resolve()
    print(f"verify_release_archive: {archive.name} for {args.target} on {'/'.join(host_os_arch())}")
    print(SCOPE)
    with tempfile.TemporaryDirectory(prefix="verify-unpacked-") as unpacked:
        root = Path(unpacked)
        try:
            unpack(archive, root)
        except (ValueError, OSError, tarfile.TarError, zipfile.BadZipFile) as error:
            print(f"FAILED  unpack: {error}  [witness=unsafe-archive]")
            return 1
        results = run_checks(root, archive, checksum, args.target, args.sha, args.run,
                             args.macos_team or None, glibc_trial=args.glibc_trial)
        for result in results:
            print(result.render())
        failed = [r.name for r in results if not r.ok]
        ran = [r.name for r in results]
        control_failures = 0
        if args.self_test and not failed:
            print("self-test: each planted defect must fail with its own witness")
            for label, witness, passed, detail in controls(root, archive, checksum, args.target,
                                                          team=args.macos_team or None,
                                                          glibc_trial=args.glibc_trial):
                control_failures += passed is False
                status = "SKIPPED" if passed is None else "ok    " if passed else "FAILED"
                print(f"  {status}  {label} -> want {witness}: {detail}")
    print(f"summary: {len(ran) - len(failed)} of {len(ran)} checks passed ({', '.join(ran)})"
          + (f"; failed: {failed}" if failed else "")
          + (f"; {control_failures} control(s) did not go red as planted" if control_failures else ""))
    return 1 if failed or control_failures else 0


if __name__ == "__main__":
    sys.exit(main())
