"""Speed beside today's client on a Redis of its own, over TLS and loopback."""

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def certificates(home: Path) -> None:
    def openssl(*arguments: str) -> None:
        subprocess.run([os.environ.get("OPENSSL", "openssl"), *arguments], cwd=home, check=True, capture_output=True)

    key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    openssl("req", "-x509", *key, "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=measure")
    openssl("req", *key, "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN=localhost")
    (home / "names").write_text("subjectAltName=DNS:localhost\n")
    openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-out", "server.pem", "-days", "2", "-extfile", "names")


def main() -> None:
    program = str(Path(sys.argv[1]).resolve())
    delays = [int(delay) for delay in (sys.argv[2] if len(sys.argv) > 2 else "0").split(",")]
    cases = sys.argv[3] if len(sys.argv) > 3 else "0,1"
    started = []
    with tempfile.TemporaryDirectory() as folder:
        home = Path(folder)
        certificates(home)
        plain, secure = port(), port()
        files = ["--tls-cert-file", "server.pem", "--tls-key-file", "server.key", "--tls-ca-cert-file", "ca.pem", "--tls-auth-clients", "no"]
        server = ["--port", str(plain), "--tls-port", str(secure), *files, "--save", "", "--bind", "127.0.0.1"]
        started.append(subprocess.Popen([shutil.which("redis-server"), *server], cwd=home, stdout=subprocess.DEVNULL))
        try:
            time.sleep(0.5)
            for delay in delays:
                address = secure
                if delay:
                    address = port()
                    started.append(subprocess.Popen([program, "proxy", f"127.0.0.1:{address}", f"127.0.0.1:{secure}", str(delay)]))
                    time.sleep(0.2)
                print(f"\nTLS, 4 connections, answers {delay} ms late\n")
                print("| Case | Callers | Client | Commands/s | Median us | p99 us | Worst us | Processor us |")
                print("|---|---:|---|---:|---:|---:|---:|---:|", flush=True)
                subprocess.run([program, f"127.0.0.1:{address}", str(home / "ca.pem"), cases], check=True)
        finally:
            for process in started:
                process.terminate()
                process.wait()


if __name__ == "__main__":
    main()
