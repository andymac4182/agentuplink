"""Preflight a local, offline Linux release trial on glibc 2.28 (E1-81).

Only --run starts containers. Build, verify and exercise the same installed
files in a minimal root using the native, already cached addon image.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import uuid
from contextlib import contextmanager
from pathlib import Path

import linux_release_limits as limits
import linux_release_runtime as runtime
import package_release as pack
import verify_release_archive as verify

ROOT = pack.ROOT
RUST = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
PYTHON = "/opt/python/cp312-cp312/bin/python3"
RUN = "1"  # local placeholder required by the archive format
PROFILES = {"CARGO_PROFILE_DEV_DEBUG": "0", "CARGO_PROFILE_TEST_DEBUG": "0", "CARGO_INCREMENTAL": "0"}


def addon_image(target, workflow):
    arch = target.split("-")[0]
    matches = re.findall(rf"^ +manylinux: (quay\.io/pypa/manylinux_2_28_{arch}@sha256:[0-9a-f]{{64}}) *$",
                         workflow, re.MULTILINE)
    if len(matches) != 1:
        raise ValueError(f"expected one digest-pinned {arch} manylinux_2_28 image in napi.yml")
    return matches[0]


def output(*args, env=None):
    return subprocess.check_output(args, text=True, cwd=ROOT, env=env, timeout=15).strip()


def host_cargo_env():
    # Use the same local toolchain for preflight and cleanup. A rustup
    # proxy on PATH alone does not show that the pinned Cargo is installed.
    return {**os.environ, **PROFILES, "CARGO_NET_OFFLINE": "true", "RUSTUP_AUTO_INSTALL": "0"}


def require_host_cargo():
    if shutil.which("cargo") is None:
        raise ValueError("missing host Cargo on PATH for cargo clean")
    try:
        version = output("cargo", "--locked", "--offline", "--version", env=host_cargo_env())
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError(f"cannot run host Cargo for cargo clean ({type(error).__name__})") from error
    if version.split()[:2] != ["cargo", RUST]:
        raise ValueError(f"expected host Cargo {RUST} for cargo clean")
    print(f"host Cargo {RUST} available for cleanup", flush=True)


def local_docker():
    endpoint = os.environ.get("DOCKER_HOST") or output(
        "docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
    if not endpoint.startswith("unix:///"):
        raise ValueError("the trial requires a local Docker Unix socket")
    return ["docker", "--host", endpoint]


def preflight(target, toolchain, registry, image):
    require_host_cargo()
    limits.check_disk()
    arch = target.split("-")[0]
    platform = {"aarch64": "linux/arm64", "x86_64": "linux/amd64"}[arch]
    errors = []
    if verify.host_os_arch()[1] != arch:
        errors.append("a native host of the target architecture is required")
    print(f"target {target}, Rust {RUST}, local image {image}", flush=True)
    for program in ("rustc", "cargo"):
        binary = toolchain / "bin" / program
        if (not binary.is_file() or not os.access(binary, os.X_OK) or binary.stat().st_size < 64
                or verify.binary_format(binary) != ("elf", arch)):
            errors.append(f"missing Linux {arch} {program} under --toolchain")
    if not any((toolchain / "lib" / "rustlib" / target / "lib").glob("libstd-*.rlib")):
        errors.append(f"missing {target} standard library under --toolchain")

    packages = tomllib.loads((ROOT / "Cargo.lock").read_text())["package"]
    crates = [f"{p['name']}-{p['version']}.crate" for p in packages if p.get("source")]
    caches = [d for d in (registry / "cache").glob("index.crates.io-*")
              if (registry / "index" / d.name / ".cache").is_dir()]
    missing = sum(not any((d / name).is_file() for d in caches) for name in crates)
    print(f"locked crate archives with local sparse index directory: {len(crates) - missing}/{len(crates)}",
          flush=True)
    if missing:
        errors.append("incomplete offline registry cache")
    try:
        docker = local_docker()
        engine = output(*docker, "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}")
        print(f"local Docker engine {engine}", flush=True)
        if engine != platform:
            errors.append(f"need a native {platform} Docker engine")
        actual = output(*docker, "image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", image)
        if actual != platform:
            errors.append(f"cached image must be {platform}")
        resources = json.loads(output(*docker, "info", "--format", "{{json .}}"))
        needed = ("MemoryLimit", "SwapLimit", "CpuCfsQuota", "PidsLimit")
        if (resources.get("MemTotal", 0) < limits.LIMITS["build"][1] * 1024 ** 2
                or not all(resources.get(key) is True for key in needed)):
            errors.append("local engine cannot enforce the trial CPU, memory, swap and PID limits")
    except (OSError, subprocess.SubprocessError) as error:
        errors.append(f"local Docker engine or pinned image unavailable ({type(error).__name__})")
    if errors:
        raise ValueError("\n".join(errors))
    return docker, platform


def mount(source, dest, *, writable=False):
    if "," in str(source):
        raise ValueError("Docker bind paths cannot contain commas in this trial")
    return ["--mount", f"type=bind,src={source},dst={dest}" + ("" if writable else ",readonly")]


def commands(docker, platform, image, root, toolchain, registry, target, sha):
    source, work = root / "src", root / "work"
    owner = uuid.uuid4().hex
    base = [*docker, "run", "--rm", "--pull=never", "--network=none", "--platform", platform,
            "--entrypoint", PYTHON, "--env", "HOME=/tmp"]
    build_mounts = [*mount(source, "/src"), *mount(toolchain, "/rust"),
                    *mount(work, "/work", writable=True)]
    for part in ("cache", "index"):
        build_mounts += mount(registry / part, f"/work/cargo/registry/{part}")
    check_mounts = [*mount(source / "scripts", "/src/scripts"), *mount(source / "Cargo.toml", "/src/Cargo.toml"),
                    *mount(source / "rust-toolchain.toml", "/src/rust-toolchain.toml"),
                    *mount(work / "dist", "/dist"), *mount(root / "runtime", "/runtime", writable=True)]
    build_cmd, verify_cmd = [
        [*base, *limits.options(stage, owner, root), "--user", f"{os.getuid()}:{os.getgid()}",
         "--workdir", "/src/scripts", *mounts, image, "-B", "-c",
         limits.watchdog(stage) + f"import sys, linux_release_trial as trial; trial.{stage}(*sys.argv[1:])",
         target, sha]
        for stage, mounts in (("build", build_mounts), ("verify_install", check_mounts))
    ]
    # Only the installed tree crosses into the final container. The small
    # controller comes from the same Git snapshot, with no checkout mount.
    controller = (source / "scripts/linux_release_runtime.py").read_text()
    version = tomllib.loads((source / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    clean_cmd = [*base, *limits.options("clean_install", owner, root), "--user", "0:0",
                 "--cap-add=SYS_CHROOT", "--cap-add=SETUID", "--cap-add=SETGID",
                 *mount(root / "runtime", "/runtime"), image, "-I", "-B", "-c",
                 limits.watchdog("clean_install") + controller + "\nclean_install(*sys.argv[1:])", version, sha]
    return build_cmd, verify_cmd, clean_cmd


def snapshot(sha, destination):
    # Never mount a live checkout, its ignored files or the user's Cargo home.
    with tempfile.TemporaryFile(dir=destination.parent) as stream:
        subprocess.run(["git", "archive", sha], cwd=ROOT, stdout=stream, check=True, timeout=60)
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r|") as archive:
            archive.extractall(destination, filter="data")


def archive_identity(dist, expected=None):
    archives = list(dist.glob("*.tar.gz"))
    if len(archives) != 1:
        raise ValueError("expected exactly one trial archive")
    archive = archives[0]
    checksum = archive.with_name(archive.name + ".sha256")
    if archive.is_symlink() or checksum.is_symlink() or not archive.is_file() or not checksum.is_file():
        raise ValueError("expected a regular trial archive and checksum")
    with archive.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if checksum.read_bytes() != f"{digest}  {archive.name}\n".encode() or (expected is not None and expected != digest):
        raise ValueError("trial archive or checksum changed")
    return archive, digest


def verified_install(dist, digest, directory, target):
    """Bind the minimal root to the archive pinned before verification."""
    archive, _ = archive_identity(dist, digest)
    hashes = runtime.hashes(directory)
    loader = verify.GLIBC_LOADERS[verify.target_os_arch(target)[1]]
    bins = {"/bin/" + name for name in pack.binaries_for(target)}
    expected = bins | {loader}
    for library in verify.GLIBC_LIBRARIES:
        matches = {prefix + library for prefix in ("/lib/", "/lib64/")} & hashes.keys()
        if len(matches) != 1:
            raise ValueError(f"expected one system copy of {library}")
        expected.update(matches)
    if hashes.keys() != expected:
        raise ValueError("unexpected runtime contents")
    seen = set()
    with tarfile.open(archive, mode="r|gz") as bundle:
        for member in bundle:
            path = "/" + member.name
            if path in bins:
                if not member.isfile() or path in seen:
                    raise ValueError(f"invalid archive member {path}")
                with bundle.extractfile(member) as stream:
                    if hashlib.file_digest(stream, "sha256").hexdigest() != hashes[path]:
                        raise ValueError(f"installed {path} differs from archive")
                seen.add(path)
    if seen != bins:
        raise ValueError("archive lacks an installed binary")
    print(f"installed files match archive SHA-256 {digest}", flush=True)
    for path in sorted(hashes):
        print(f"runtime {path} SHA-256 {hashes[path]}", flush=True)
    return hashes


@contextmanager
def trial_scratch():
    with limits.guarded_run() as guard:
        root = Path(tempfile.mkdtemp(dir=limits.scratch_parent(), prefix="agentuplink-toucan-"))
        try:
            yield root, guard
        except limits.CleanupUnconfirmed:
            guard.may_clean = False
            raise
        finally:
            if guard.may_clean:
                clean_scratch(root)
            else:
                print(f"cleanup unconfirmed, preserving private scratch {root}", file=sys.stderr)


def reproduce(docker, platform, image, toolchain, registry, target):
    deadline = time.monotonic() + limits.TRIAL_SECONDS
    if output("git", "status", "--porcelain"):
        raise ValueError("commit the trial inputs before running")
    sha = output("git", "rev-parse", "--verify", "HEAD")
    print(f"local trial source {sha}", flush=True)
    limits.check_disk()
    with trial_scratch() as (root, guard):
        work = root / "work"
        for part in ("cache", "index"):
            (work / "cargo" / "registry" / part).mkdir(parents=True)
        guard.checkpoint()
        snapshot(sha, root / "src")
        install = root / "runtime"
        install.mkdir()
        install.chmod(0o755)  # inside the private 0700 parent, traversable after the UID drop
        build_cmd, verify_cmd, clean_cmd = commands(docker, platform, image, root, toolchain, registry, target, sha)
        limits.run_stage(docker, build_cmd, root, deadline, guard)
        _, digest = archive_identity(work / "dist")
        limits.run_stage(docker, [*verify_cmd, digest], root, deadline, guard)
        hashes = verified_install(work / "dist", digest, install, target)
        limits.run_stage(docker, [*clean_cmd, json.dumps(hashes)], root, deadline, guard)


def clean_scratch(root):
    target_dir = root / "work" / "target"
    try:
        if target_dir.is_dir() and not target_dir.is_symlink():
            subprocess.run(["cargo", "clean", "--locked", "--offline", "--target-dir", str(target_dir)],
                           cwd=ROOT, check=True, timeout=90, **limits.CHILD_OPTIONS,
                           env={**host_cargo_env(), "CARGO_TARGET_DIR": str(target_dir)})
    except (OSError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        raise limits.CleanupUnconfirmed(f"host cleanup failed, preserving private scratch {root}") from error
    shutil.rmtree(root)


def require_runtime(target):
    if verify.host_os_arch() != verify.target_os_arch(target) or os.confstr("CS_GNU_LIBC_VERSION") != "glibc 2.28":
        raise ValueError(f"expected {target} on glibc 2.28")
    print(f"running {target} with glibc 2.28", flush=True)


def build_command(target):
    # Each released executable has a package of the same name. Avoid
    # picking up unrelated bin targets if a package adds a local helper.
    selected = [arg for name in pack.binaries_for(target) for arg in ("-p", name, "--bin", name)]
    return ["cargo", "build", "--release", "--locked", "--offline", "--jobs", "1", "--target", target,
            *selected, "--features", "tunnel-exit-node/masque"]


def build(target, sha):
    """Inside the build container, with a read-only snapshot of exactly sha."""
    require_runtime(target)
    for key in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS",
                "ZSTD_SYS_USE_PKG_CONFIG", "ZSTD_SYS_NO_HIDE_SYMBOLS"):
        if key in os.environ:
            raise ValueError(f"release build refuses {key}")
    os.environ.update(PROFILES, PATH="/rust/bin:" + os.environ["PATH"], CARGO_HOME="/work/cargo",
                      CARGO_BUILD_JOBS="1", CMAKE_BUILD_PARALLEL_LEVEL="1", RAYON_NUM_THREADS="1",
                      CARGO_NET_OFFLINE="true", CARGO_TARGET_DIR="/work/target", AGENTUPLINK_BUILD_COMMIT=sha)
    rustc = output("rustc", "-vV").splitlines()
    if (f"host: {target}" not in rustc or f"release: {RUST}" not in rustc or
            output("cargo", "--version").split()[1] != RUST):
        raise ValueError("wrong Linux Rust toolchain")
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--offline", "--format-version", "1"], cwd=ROOT))
    subprocess.run(build_command(target), cwd=ROOT, check=True)
    archive = pack.package(ROOT, target, sha, RUN, Path("/work/dist"), metadata,
                           binaries=Path("/work/target") / target / "release", glibc_trial=True)
    print(archive.with_name(archive.name + ".sha256").read_text().strip(), flush=True)


def installed_probes(unpacked, work, target, sha, install):
    """Exercise a bin-only installation away from the archive with eager binding."""
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    probes = {
        "tunnel-exit-node": ("--version", f"tunnel-exit-node {version}"),
        "tunnel-relay": ("--version", f"tunnel-relay {version} commit={sha}"),
        "tunnel-authority": ("--help", None),
    }
    names = pack.binaries_for(target)
    directory = install / "bin"
    directory.mkdir(parents=True)
    directory.chmod(0o755)
    for name in names:
        shutil.copy2(unpacked / "bin" / name, directory / name)
        (directory / name).chmod(0o555)
    for name in names:
        if name == "tunnel-deadman":
            sentinel = verify.check_sentinel(directory / name, work, glibc_trial=True)
            if not sentinel.ok:
                raise ValueError(f"installed {sentinel.render()}")
            print(f"installed {name} {sentinel.summary}, LD_BIND_NOW=1")
            continue
        arg, expected = probes[name]
        result = subprocess.run([str(directory / name), arg], cwd=work, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=30,
                                env={**verify.stranger_env(work), "LD_BIND_NOW": "1"})
        if result.returncode != 0 or (expected and result.stdout.strip() != expected):
            raise ValueError(f"installed {name} {arg} failed its runtime or identity check")
        print(f"installed {name} {arg} exit 0, LD_BIND_NOW=1" + (f", matched {expected}" if expected else ""))


def stage_system_runtime(install, target, system=Path("/")):
    """Flatten only base OS loader and library symlinks. Never search /opt or LD_LIBRARY_PATH."""
    arch = verify.target_os_arch(target)[1]
    loader = verify.GLIBC_LOADERS[arch]
    roots = [system / name for name in ("lib64", "lib", "usr/lib64", "usr/lib")]

    def copy(source, relative):
        resolved = source.resolve(strict=True)
        if resolved.parent not in roots or not resolved.is_file() or verify.binary_format(resolved) != ("elf", arch):
            raise ValueError(f"expected a base system {arch} ELF for {relative}")
        dest = install / relative
        dest.parent.mkdir(exist_ok=True)
        dest.parent.chmod(0o755)
        shutil.copyfile(resolved, dest)
        dest.chmod(0o555)
        print(f"runtime /{relative} from {resolved}", flush=True)

    copy(system / loader[1:], loader[1:])
    for name in sorted(verify.GLIBC_LIBRARIES):
        for directory in roots:
            source = directory / name
            if source.is_file():
                copy(source, f"{directory.name}/{name}")
                break
        else:
            raise ValueError(f"missing base system library {name}")


def verify_install(target, sha, digest):
    """In a fresh container with neither the build tree nor the Rust mount."""
    require_runtime(target)
    archive, _ = archive_identity(Path("/dist"), digest)
    subprocess.run([sys.executable, "-B", str(ROOT / "scripts/verify_release_archive.py"),
                    "--archive", str(archive), "--target", target, "--sha", sha, "--run", RUN,
                    "--check-glibc-2-28", "--self-test"], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        unpacked = work / "unpacked"
        verify.unpack(archive, unpacked)
        if pack.GLIBC_TRIAL_NOTE not in (unpacked / "README.txt").read_text():
            raise ValueError("missing local trial label")
        install = Path("/runtime")
        installed_probes(unpacked, work, target, sha, install)
        stage_system_runtime(install, target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=verify.GLIBC_TARGETS,
                        default=verify.host_os_arch()[1] + "-unknown-linux-gnu")
    parser.add_argument("--toolchain", type=Path, help="installed Linux Rust toolchain root with bin/ and lib/")
    parser.add_argument("--run", action="store_true", help="after preflight, build and verify offline")
    args = parser.parse_args()
    try:
        if args.target not in verify.GLIBC_TARGETS:
            raise ValueError("unsupported Linux release architecture")
        image = addon_image(args.target, (ROOT / ".github/workflows/napi.yml").read_text())
        rustup = Path(os.environ.get("RUSTUP_HOME", Path.home() / ".rustup"))
        toolchain = (args.toolchain or rustup / "toolchains" / f"{RUST}-{args.target}").resolve()
        registry = (Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry").resolve()
        docker, platform = preflight(args.target, toolchain, registry, image)
        if args.run:
            reproduce(docker, platform, image, toolchain, registry, args.target)
        else:
            print("local inputs found, no container started; use --run for the live trial")
        return 0
    except (OSError, ValueError, subprocess.SubprocessError, tarfile.TarError, limits.CleanupUnconfirmed) as error:
        print(f"trial stopped: {error}", file=sys.stderr)
        return 1 if args.run else 2


if __name__ == "__main__":
    sys.exit(main())
