#!/usr/bin/env python3
"""Two exit nodes × two independent Envoys, through a real local relay.

No AWS account, external issuer, credentials or live device is involved.
See README.md for the pinned images and test dependencies.
"""
from __future__ import annotations

import base64
import http.client
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import tomllib
import uuid

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / "deploy/aws"))
from gateways import ENVOY, NODE, Gateway, docker  # noqa: E402
import local_demo as demo  # noqa: E402
import prepare  # noqa: E402

TARGET = "/status?detail=1"
HOSTS = ("orders", "reports")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def openssl(*args, data=b""):
    result = subprocess.run(
        ["openssl", *args], input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        timeout=30, check=False,
    )
    require(result.returncode == 0, "synthetic signing operation failed")
    return result.stdout


def segment(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def jwt(key, **changes):
    now = int(time.time())
    claims = dict(iss="https://ci.example.invalid", aud="agentuplink-envoy-demo",
                  sub="repo:example/demo:ref:refs/heads/main", iat=now, nbf=now, exp=now + 90)
    claims.update(changes)
    head = segment(b'{"alg":"RS256","typ":"JWT","kid":"ci-demo"}')
    signed = head + b"." + segment(json.dumps(claims).encode())
    signature = openssl("dgst", "-sha256", "-sign", str(key), data=signed)
    return (signed + b"." + segment(signature)).decode("ascii")


def prepare_public(root, key):
    public = root / "public"
    public.mkdir()
    public.chmod(0o755)
    openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(key))
    prepare._write(public / "workload-public.pem", openssl("pkey", "-in", str(key), "-pubout"))
    for name in ("envoy.yaml", "services.cjs"):
        prepare._write(public / name, (HERE / name).read_bytes())
    return public


class EnvoyDemo(demo.LocalDemo):
    """Retain the original status services as readiness and isolation controls."""

    def __init__(self, layout, first, second):
        super().__init__(layout)
        self.nodes = {"a": layout.client_a_id, "b": layout.client_b_id}
        self.routes = {name: str(uuid.uuid4()) for name in HOSTS}
        self.context = ssl.create_default_context(cafile=str(layout.consumer_ca))
        for label, path in (("a", layout.client_a_config), ("b", layout.client_b_config)):
            dial = "127.0.0.1" if label == "a" else "localhost"
            origins = [f"http://{dial}:{gateway.port}" for gateway in (first, second)]
            config = path.read_text()
            for name, service in self.routes.items():
                config += f'''
[exports."{service}"]
type = "http-forward"
[exports."{service}".proxy]
upstreams = {json.dumps(origins)}
host_header = "{name}.demo.internal"
forward_authorization = true
'''
            prepare._write(path, config, 0o600)

    def _provision_catalog(self):
        super()._provision_catalog()
        records = tomllib.loads(self.layout.records.read_text())
        tenant, user = records["tenant"]["id"], records["user"]["id"]
        for label, device in self.nodes.items():
            for name, service in self.routes.items():
                add = f'''[service]
tenant = "{tenant}"
device = "{device}"
id = "{service}"
type = "http-forward"
display_name = "{name} via Envoy {label}"
operations = ["http:invoke"]
http_forward_profile = "http-proxy-v1"
exit_node_group_id = "{self.layout.group_id}"
forward_authorization = true
'''
                grant = f'''[grant]
tenant = "{tenant}"
user = "{user}"
device = "{device}"
service = "{service}"
operations = ["http:invoke"]
'''
                for command, text in (("add-service", add), ("set-grant", grant)):
                    path = self.layout.root / "relay" / f"{command}-{label}-{name}.toml"
                    prepare._write(path, text, 0o600)
                    self._relay_command(command, path)

    def call(self, name, selector, workload, *, status=200, extra=(), caller=None, target=TARGET):
        relay = caller if caller is not None else demo.fresh_token(self.layout.root).decode("ascii")
        exit_header = (demo.EXIT_NODE_GROUP_HEADER, self.layout.group_id) if selector == "group" else (
            demo.EXIT_NODE_ID_HEADER, self.nodes[selector])
        service = self.layout.service_id if name == "plain" else self.routes[name]
        conn = http.client.HTTPSConnection(
            "127.0.0.1", self.layout.consumer_port, context=self.context, timeout=15)
        try:
            conn.putrequest("GET", target, skip_accept_encoding=True)
            conn.putheader("Authorization", "Bearer " + relay)
            conn.putheader(*exit_header)
            conn.putheader(demo.SERVICE_ID_HEADER, service)
            if workload is not None:
                conn.putheader("X-Authorization", "Bearer " + workload)
            for field, value in extra:
                conn.putheader(field, value)
            conn.endheaders()
            response = conn.getresponse()
            body = response.read(8193)
            require(len(body) <= 8192, "response exceeded fixture bound")
            require(response.status == status,
                    f"{name}/{selector} expected {status}, received {response.status}")
            for field in ["Authorization", "X-Authorization", demo.EXIT_NODE_ID_HEADER,
                          demo.EXIT_NODE_GROUP_HEADER, demo.SERVICE_ID_HEADER]:
                require(field not in response.headers, "private header was returned")
            for token in (relay, workload):
                if token:
                    require(token.encode() not in body + response.headers.as_bytes(),
                            "credential was returned")
            if status == 200:
                require(json.loads(body) == dict(status="ok", service=name, exchanged=True,
                                                path="/status", detail=1),
                        "wrong virtual host, credential, path or query")
        finally:
            conn.close()

    def sdk_call(self, name, token):
        """Call the same synthetic proxy through the source Node SDK."""
        node = shutil.which("node")
        require(node is not None, "node is required for the @agentuplink/sdk probe")
        script = self.layout.root / "sdk-probe.cjs"
        script.write_text(
            "const fs = require('node:fs')\n"
            "const { createRelayClient } = require(process.env.AGENT_UPLINK_SDK)\n"
            "const client = createRelayClient({\n"
            "  origin: process.env.AGENT_UPLINK_ORIGIN,\n"
            "  ca: fs.readFileSync(process.env.AGENT_UPLINK_CA),\n"
            "  token: () => process.env.AGENT_UPLINK_TOKEN,\n"
            "  requireHybrid: true,\n"
            "  timeoutMs: 10000,\n"
            "})\n"
            "client.call({\n"
            "  exitNodeGroupId: process.env.AGENT_UPLINK_GROUP,\n"
            "  serviceId: process.env.AGENT_UPLINK_SERVICE,\n"
            "  path: '/status?detail=1',\n"
            "  workloadToken: process.env.AGENT_UPLINK_WORKLOAD,\n"
            "}).then((response) => {\n"
            "  const body = JSON.parse(Buffer.from(response.body).toString('utf8'))\n"
            "  if (response.status !== 200 || body.status !== 'ok' || body.service !== 'orders' ||\n"
            "      body.path !== '/status' || body.detail !== 1 || body.exchanged !== true) {\n"
            "    process.exitCode = 1\n"
            "    return\n"
            "  }\n"
            "  process.stdout.write('ok\\n')\n"
            "}).catch(() => { process.exitCode = 1 })\n",
            encoding="utf-8",
        )
        script.chmod(0o700)
        # Keep the probe's environment to non-secret process plumbing plus the
        # synthetic values below.  In particular, do not inherit an operator's
        # cloud or package credentials into the child that loads the SDK.
        env = {
            "PATH": os.environ.get("PATH", ""),
            "LANG": os.environ.get("LANG", "C"),
            "AGENT_UPLINK_SDK": str(HERE.parents[1] / "packages/sdk/client.js"),
            "AGENT_UPLINK_ORIGIN": f"https://127.0.0.1:{self.layout.consumer_port}",
            "AGENT_UPLINK_CA": str(self.layout.consumer_ca),
            "AGENT_UPLINK_TOKEN": demo.fresh_token(self.layout.root).decode("ascii"),
            "AGENT_UPLINK_WORKLOAD": token,
            "AGENT_UPLINK_GROUP": self.layout.group_id,
            "AGENT_UPLINK_SERVICE": self.routes[name],
        }
        try:
            result = subprocess.run(
                [node, str(script)], cwd=str(HERE.parents[1]), env=env,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, timeout=30, check=False,
            )
            require(result.returncode == 0 and result.stdout.strip() == "ok",
                    "Node SDK proxy call failed")
        finally:
            try:
                script.unlink()
            except FileNotFoundError:
                pass


def check(demo_run, key, first, second):
    gateways = (first, second)

    def snapshot():
        return [g.counts() for g in gateways]

    def balanced(selector, service, requests):
        before = snapshot()
        for _ in range(requests):
            demo_run.call(service, selector, jwt(key))
        for previous, current in zip(before, snapshot()):
            for field in ("checks", "allowed", "orders", "reports"):
                expected = requests // 2 if field in ("checks", "allowed", service) else 0
                require(current[field] - previous[field] == expected,
                        f"{service}/{selector} unexpected {field} distribution")

    for node in ("a", "b"):
        for name in HOSTS:
            balanced(node, name, 2)
        print(f"PASS exit node {node.upper()} reached both Envoys for both virtual hosts", flush=True)
    for name in HOSTS:
        balanced("group", name, 4)
    print("PASS grouped requests split across both Envoys", flush=True)

    valid = jwt(key)
    demo_run.sdk_call("orders", valid)
    print("PASS @agentuplink/sdk called the grouped HTTP proxy", flush=True)

    before = snapshot()
    relay = demo.fresh_token(demo_run.layout.root).decode("ascii")
    demo_run.call("orders", "group", valid, caller=valid, status=401)
    demo_run.call("orders", "a", relay, caller=relay, status=400)
    demo_run.call("plain", "a", valid, status=403)
    demo_run.call("orders", "a", valid, extra=[("X-Authorization", "Bearer " + valid)], status=400)
    demo_run.call("orders", "b", valid, extra=[("X-Destination-Host", "reports.demo.internal")], status=400)
    require(snapshot() == before, "a relay denial contacted the check service")
    print("PASS relay authentication, separated credentials, service policy and fixed destinations", flush=True)

    now = int(time.time())
    unsigned, signature = valid.rsplit(".", 1)
    invalid = [None, unsigned + "." + ("A" if signature[0] != "A" else "B") + signature[1:],
               jwt(key, iss="https://other.example.invalid"), jwt(key, aud="other"),
               jwt(key, sub="repo:example/other:ref:refs/heads/main"),
               jwt(key, iat=now-60, nbf=now-60, exp=now-1), jwt(key, nbf=now+60)]
    for token in invalid:
        demo_run.call("orders", "group", token, status=403)
    demo_run.call("orders", "group", valid, target="/other", status=403)
    after = snapshot()
    require(sum(c["checks"] for c in after) - sum(c["checks"] for c in before) == len(invalid) + 1,
            "unexpected number of authorization checks")
    for previous, current in zip(before, after):
        for field in ("orders", "reports", "allowed"):
            require(previous[field] == current[field], "a rejected request reached a backend")
    print("PASS rejected workloads and paths made zero backend calls", flush=True)

    first.stop()
    start = second.counts()
    for node in ("a", "b"):
        for _ in range(2):
            demo_run.call("orders", node, jwt(key))
    require(second.counts()["orders"] == start["orders"] + 4,
            "each exit node must still reach the remaining Envoy")
    demo_run.stop_client("a")
    require(demo_run._only_group_label("local-demo-b"), "exit node B was not the sole online member")
    for _ in range(2):
        demo_run.call("reports", "group", jwt(key))
    require(second.counts()["reports"] == start["reports"] + 2, "wrong survivor after two failures")
    print("PASS one Envoy offline, then one exit node offline, surviving path served requests", flush=True)

    second.stop_check_service()
    before = second.counts()
    demo_run.call("orders", "group", jwt(key), status=503)
    require(second.counts() == before, "check service outage reached an application")
    print("PASS unavailable ext_authz denied the request without a backend call", flush=True)


def main():
    os.umask(0o077)
    for image in (ENVOY, NODE):
        docker("image", "inspect", "--format", "{{.Id}}", image)
    with tempfile.TemporaryDirectory(prefix="uplink-envoy-", dir="/tmp") as tmp:
        root = Path(tmp).resolve()
        key = root / "workload-private.pem"
        public = prepare_public(root, key)
        layout = demo._build_layout(root)
        with Gateway(public) as first, Gateway(public) as second:
            run = EnvoyDemo(layout, first, second)
            try:
                run.start()
                check(run, key, first, second)
            finally:
                run.cleanup()


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired,
            http.client.HTTPException) as error:
        # Never emit subprocess arguments, headers, response bodies or tokens.
        detail = str(error) if type(error) in {RuntimeError, demo.DemoError} else type(error).__name__
        sys.exit("Envoy check failed: " + detail)
