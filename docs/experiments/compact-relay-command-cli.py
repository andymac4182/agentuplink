"""Compare relay help and failure behavior on disposable configuration inputs."""
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

control, candidate = (Path(word).resolve() / "tunnel-relay" for word in sys.argv[1:])
def version(binary):
    line = subprocess.check_output([binary, "--version"], timeout=5).strip()
    if not line.startswith(b"tunnel-relay ") or b" commit=" not in line:
        raise RuntimeError("unexpected relay build identity")
    return line


identities = {binary: version(binary) for binary in (control, candidate)}
with TemporaryDirectory(prefix="relay-command-parity-") as tmp:
    cfg = Path(tmp) / "invalid.toml"
    cfg.write_text("invalid = [\n")
    missing = Path(tmp) / "missing.toml"
    status = Path(tmp) / "status.sock"
    cases = (
        (),
        ("--help",),
        ("-h",),
        ("serve", "--help"),
        ("serve", "--config", cfg, "--status-socket", "--help"),
        ("check-serve-config", "--help"),
        ("check-credentials", "--help"),
        ("recover", "--help"),
        ("initialize", "--help"),
        ("no-such-command", "--help"),
        ("serve", "--config", cfg),
        ("serve", "--config", cfg, "--status-socket", status),
        ("serve", "--config", missing),
        ("serve", "--config", cfg, "--bogus", status),
        ("check-serve-config", "--config", cfg),
        ("check-credentials", "--config", cfg),
        ("recover", "--config", cfg),
    )
    for arguments in cases:
        results = []
        for binary in (control, candidate):
            result = subprocess.run(
                [binary, *arguments], capture_output=True, timeout=5, check=False,
            )
            startup = identities[binary] + b" starting\n"
            stderr = result.stderr.removeprefix(startup)
            results.append((result.returncode, result.stdout, stderr, stderr != result.stderr))
            if status.exists():
                raise RuntimeError(f"status endpoint remained after {arguments}")
        if results[0] != results[1]:
            raise RuntimeError(f"CLI behavior differed for {arguments}: {results!r}")
        print(f"matched {arguments[0] if arguments else 'default help'} exit={results[0][0]}")
