#!/usr/bin/env python3
"""Join public enrollment files to an unprovisioned host bundle.

Create a separate, always available demo client on this host. The operator's
own device key and signing key never travel with the four public files.
"""
import json
import os
from pathlib import Path
import sys
import tempfile
import tomllib
import uuid

import prepare
from viewer_roots import viewer_roots


def pair(root, public, distribution):
    prepare._validate_host(distribution)
    relay, device = root / "relay", root / "device"
    if device.exists() or (relay / "records.toml").exists():
        raise ValueError("pair only a fresh host bundle")
    records = tomllib.loads((public / "records.toml").read_text())
    tenant = uuid.UUID(records["tenant"]["id"])
    user = uuid.UUID(records["user"]["id"])
    if records["user"]["oidc_subject"] != prepare.OIDC_SUBJECT:
        raise ValueError("wrong demo issuer subject")
    if records["device"]["certificate"] != "credentials/device-cert.pem":
        raise ValueError("wrong device leaf path")
    keys = json.loads((public / "credentials/oidc-jwks.json").read_text())["keys"]
    if len(keys) != 1 or set(keys[0]) != {"kid", "kty", "alg", "use", "n", "e"}:
        raise ValueError("expected a single public issuer key")
    roots = viewer_roots()
    device_id, service_id = str(uuid.uuid4()), str(uuid.uuid4())
    creds = device / "credentials"
    prepare._mkdir(device)
    prepare._mkdir(creds)
    prepare._write_device_config(root, device_id, service_id, distribution, "http://127.0.0.1:19485")
    prepare._write(creds / "viewer-server-roots.pem", roots)
    cert = relay / "credentials/hosted-cert.pem"
    with tempfile.TemporaryDirectory(dir=root) as scratch:
        tmp = Path(scratch)
        key, ca = tmp / "ca.key", tmp / "ca.pem"
        algorithm = prepare._config_certificate_algorithm(device / "client.toml")
        prepare._ca(key, ca, "Agent Uplink hosted demo device CA", algorithm=algorithm)
        csr = prepare._make_device_key(device, device / "client.toml")
        prepare._sign(csr, ca, key, cert, prepare._extensions(
            "client", f"URI:urn:agent-tunnel:device:{device_id}", algorithm=algorithm), tmp)
        csr.unlink()
        prepare._write(creds / "device-cert-chain.pem", cert.read_bytes() + ca.read_bytes())
        operator_ca = (public / "credentials/device-ca.pem").read_bytes()
        prepare._write(relay / "credentials/device-ca.pem", operator_ca + ca.read_bytes())
    for leaf in ("records.toml", "credentials/device-cert.pem", "credentials/oidc-jwks.json"):
        prepare._copy(public / leaf, relay / leaf)
    prepare._write(relay / "add-device.toml", f"""[device]
tenant = "{tenant}"
owner = "{user}"
id = "{device_id}"
display_name = "Hosted demo client"
certificate = "credentials/hosted-cert.pem"
""")
    prepare._write(relay / "add-service.toml", f"""[service]
tenant = "{tenant}"
device = "{device_id}"
id = "{service_id}"
type = "http-forward"
display_name = "Hosted demo status"
operations = ["http:invoke"]
http_forward_profile = "http-proxy-v1"
""")
    prepare._write(relay / "set-grant.toml", f"""[grant]
tenant = "{tenant}"
user = "{user}"
device = "{device_id}"
service = "{service_id}"
operations = ["http:invoke"]
""")
    return device_id, service_id


if __name__ == "__main__":
    os.umask(0o077)
    ids = pair(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), sys.argv[3])
    print("demo device=" + ids[0])
    print("demo service=" + ids[1])
