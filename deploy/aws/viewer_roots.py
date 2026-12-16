#!/usr/bin/env python3
"""Extract Amazon Trust Services WebPKI roots from the local system bundle."""
import hashlib
from pathlib import Path
import ssl
import subprocess
import sys

# Public SPKI fingerprints from https://www.amazontrust.com/repository/
# for Amazon Root CA 1 through 4. Never trust a downloaded viewer leaf.
ROOTS = (
    "fbe3018031f9586bcbf41727e417b7d1c45c2f47f93be372a17b96b50757d5a2",
    "7f4296fc5b6a4e3b35d3c369623e364ab1af381d8fa7121533c9d6c633ea2461",
    "36abc32656acfc645c61b71613c4bf21c787f5cabbee48348d58597803d7abc9",
    "f7ecded5c66047d28ed6466b543c40e0743abe81d109254dcf845d4c2c7853c5",
)


def openssl(data, *args):
    return subprocess.run(["openssl", *args], input=data, stdout=subprocess.PIPE,
                          check=True, timeout=10).stdout


def viewer_roots(cafile=None):
    roots = {}
    context = ssl.create_default_context(cafile=cafile)
    for der in context.get_ca_certs(binary_form=True):
        if b"Amazon Root CA " not in der:
            continue
        public = openssl(der, "x509", "-inform", "DER", "-pubkey", "-noout")
        spki = openssl(public, "pkey", "-pubin", "-outform", "DER")
        key_hash = hashlib.sha256(spki).hexdigest()
        if key_hash in ROOTS:
            openssl(der, "x509", "-inform", "DER", "-checkend", "2764800", "-noout")
            roots[key_hash] = ssl.DER_cert_to_PEM_cert(der)
    if len(roots) != len(ROOTS):
        raise SystemExit("Refresh the system CA bundle or provide a current ATS CA file")
    return "".join(roots[pin] for pin in ROOTS)


if __name__ == "__main__":
    dest = Path(sys.argv[1]) / "device/credentials/viewer-server-roots.pem"
    dest.write_text(viewer_roots(sys.argv[2] if len(sys.argv) > 2 else None), encoding="ascii")
