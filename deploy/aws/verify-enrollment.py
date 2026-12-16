#!/usr/bin/env python3
"""Verify the opt-in local demo enrollment path.

This is a disposable, loopback-only integration check.  It reuses the local
HTTP demo's synthetic layout and starts its temporary TLS Redis, relay and
status fixtures; it never contacts AWS or an external issuer.  Enrollment
requests are sent to the issuer command over ``socketpair`` so no local TCP
listener is added for the test.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
import tomllib
import uuid

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import local_demo  # noqa: E402
import enroll  # noqa: E402
import prepare  # noqa: E402


REPO_ROOT = Path(__file__).resolve().parents[2]
RELAY_BINARY = REPO_ROOT / "target/debug/tunnel-relay"
CLIENT_BINARY = REPO_ROOT / "target/debug/tunnel-exit-node"
ENROLLMENT_KID = "demo-enrollment-test-1"
ENROLLMENT_ISSUER = "https://issuer.demo.invalid/"
ENROLLMENT_SUBJECT = "demo-enrollment-tester"
ENROLLMENT_AUDIENCE = "agent-tunnel"
MAX_ISSUER_RESPONSE = 256 * 1024


class VerifyError(RuntimeError):
    """A safe, payload-free verifier failure."""


def _fail(message: str) -> None:
    raise VerifyError(message)


def _checked(
    args: list[str], *, cwd: Path, timeout: float = 60, label: str = "local command"
) -> None:
    try:
        result = subprocess.run(
            args,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise VerifyError(f"{label} failed") from error
    if result.returncode != 0:
        _fail(f"{label} failed")


def _write_enrollment_ca(root: Path) -> tuple[Path, Path]:
    """Create the dedicated ML-DSA-65 issuer CA for direct enrollment."""
    private = root / "private-ca"
    key = private / "demo-enrollment-ca-key.pem"
    certificate = private / "demo-enrollment-ca.pem"
    prepare._ca(
        key,
        certificate,
        "Agent Uplink demo enrollment CA",
        algorithm=prepare.ML_DSA_65,
        pathlen=0,
    )
    return certificate, key


def _write_cloudfront_enrollment_ca(root: Path) -> tuple[Path, Path]:
    """Create the explicit classical CA for the CloudFront demo profile."""
    private = root / "private-ca"
    key = private / "demo-cloudfront-enrollment-ca-key.pem"
    certificate = private / "demo-cloudfront-enrollment-ca.pem"
    prepare._ca(
        key,
        certificate,
        "Agent Uplink demo enrollment CA",
        algorithm=prepare.CLASSICAL_P256,
        pathlen=0,
    )
    return certificate, key


def _write_device_ca_bundle(
    layout: local_demo.Layout, name: str, *certificates: Path
) -> Path:
    """Write one algorithm-homogeneous device trust bundle."""
    credentials = layout.root / "relay/credentials"
    bundle = credentials / name
    data = b"\n".join(path.read_bytes().rstrip() for path in certificates)
    prepare._write(bundle, data + b"\n")
    return bundle


def _merge_device_ca(layout: local_demo.Layout, *enrollment_cas: Path) -> Path:
    """Keep the direct fixture root and append direct ML-DSA issuer roots."""
    config = layout.root / "relay/relay.toml"
    bundle = _write_device_ca_bundle(
        layout,
        "device-ca-with-enrollment.pem",
        layout.root / "relay/credentials/device-ca.pem",
        *enrollment_cas,
    )
    text = config.read_text(encoding="utf-8")
    text = local_demo._replace_once(
        text,
        r'^device_tls_client_ca = "[^"]+"$',
        'device_tls_client_ca = "relay/credentials/device-ca-with-enrollment.pem"',
        label="enrollment device CA",
    )
    prepare._write(config, text)
    return bundle


def _write_cloudfront_relay_config(
    layout: local_demo.Layout, enrollment_ca: Path
) -> Path:
    """Make a parser-valid CloudFront view for the explicit compatibility test."""
    certificate = layout.root / "import-to-acm/cloudfront-origin-client-cert.pem"
    pin = prepare._spki_from_certificate(certificate)
    cloudfront_ca = _write_device_ca_bundle(
        layout,
        "device-ca-with-cloudfront-enrollment.pem",
        enrollment_ca,
    )
    source = layout.root / "relay/relay.toml"
    destination = layout.root / "relay/cloudfront-relay.toml"
    text = source.read_text(encoding="utf-8")
    text = local_demo._replace_once(
        text,
        r'^device_tls_client_ca = "[^"]+"$',
        'device_tls_client_ca = "relay/credentials/' + cloudfront_ca.name + '"',
        label="CloudFront device CA",
    )
    text = text.rstrip() + "\n\n"
    text += (
        "[cloudfront]\n"
        'origin_client_ca = "relay/credentials/origin-client-ca.pem"\n'
        f'origin_client_spki_sha256 = ["{pin}"]\n'
    )
    prepare._write(destination, text)
    return destination


def _merge_enrollment_jwks(layout: local_demo.Layout, token_key: Path) -> None:
    """Add the temporary RSA test signer without removing the local demo key."""
    generated = layout.root / "private-ca/demo-enrollment-jwks.json"
    prepare._jwks(token_key, generated)
    current_path = layout.root / "relay/credentials/oidc-jwks.json"
    current = json.loads(current_path.read_text(encoding="utf-8"))
    new = json.loads(generated.read_text(encoding="utf-8"))
    keys = current.get("keys")
    new_keys = new.get("keys")
    if not isinstance(keys, list) or not isinstance(new_keys, list) or len(new_keys) != 1:
        _fail("generated JWKS has an invalid shape")
    candidate = new_keys[0]
    if not isinstance(candidate, dict):
        _fail("generated JWKS key has an invalid shape")
    candidate["kid"] = ENROLLMENT_KID
    if any(isinstance(item, dict) and item.get("kid") == ENROLLMENT_KID for item in keys):
        _fail("enrollment JWKS kid is already present")
    keys.append(candidate)
    prepare._write(current_path, json.dumps(current, separators=(",", ":")) + "\n")


def _write_add_user(layout: local_demo.Layout, owner: str) -> Path:
    records = layout.root / "relay/add-user-enrollment.toml"
    source = tomllib.loads(layout.records.read_text(encoding="utf-8"))
    tenant = source.get("tenant", {}).get("id")
    if not isinstance(tenant, str):
        _fail("local demo records have no tenant identifier")
    prepare._write(
        records,
        f'''[user]
tenant = "{tenant}"
id = "{owner}"
display_name = "Demo enrollment tester"
oidc_subject = "{ENROLLMENT_SUBJECT}"
role = "member"
''',
    )
    return records


@dataclass(frozen=True)
class EnrollmentFixture:
    owner: str
    settings: Path
    cloudfront_settings: Path
    token_key: Path
    receipts: Path
    ca_certificate: Path
    ca_key: Path
    add_user: Path


def _prepare_enrollment(layout: local_demo.Layout) -> EnrollmentFixture:
    owner = str(uuid.uuid4())
    ca_certificate, ca_key = _write_enrollment_ca(layout.root)
    cloudfront_ca_certificate, cloudfront_ca_key = _write_cloudfront_enrollment_ca(
        layout.root
    )
    _merge_device_ca(layout, ca_certificate)
    cloudfront_relay_config = _write_cloudfront_relay_config(
        layout, cloudfront_ca_certificate
    )
    token_key = layout.root / "private-ca/demo-enrollment-test-1-key.pem"
    prepare._rsa_key(token_key)
    receipts = layout.root / "enrollment/receipts"
    prepare._mkdir(receipts.parent)
    prepare._mkdir(receipts)
    add_user = _write_add_user(layout, owner)
    common = {
        "tenant": _tenant(layout),
        "owner": owner,
        "service": layout.service_id,
        "group": layout.group_id,
        "relay_config": "relay/relay.toml",
        "token_key": "private-ca/demo-enrollment-test-1-key.pem",
        "receipts": "enrollment/receipts",
    }
    settings = layout.root / "enrollment/settings.json"
    prepare._write(
        settings,
        json.dumps(
            {
                **common,
                "ca_certificate": "private-ca/demo-enrollment-ca.pem",
                "ca_key": "private-ca/demo-enrollment-ca-key.pem",
                "issuance_profile": "ml-dsa-65",
            },
            separators=(",", ":"),
        ),
        mode=0o600,
    )
    cloudfront_settings = layout.root / "enrollment/cloudfront-settings.json"
    prepare._write(
        cloudfront_settings,
        json.dumps(
            {
                **common,
                "relay_config": str(cloudfront_relay_config.relative_to(layout.root)),
                "ca_certificate": "private-ca/demo-cloudfront-enrollment-ca.pem",
                "ca_key": "private-ca/demo-cloudfront-enrollment-ca-key.pem",
                "issuance_profile": "cloudfront-classical-p256",
            },
            separators=(",", ":"),
        ),
        mode=0o600,
    )
    return EnrollmentFixture(
        owner=owner,
        settings=settings,
        cloudfront_settings=cloudfront_settings,
        token_key=token_key,
        receipts=receipts,
        ca_certificate=ca_certificate,
        ca_key=ca_key,
        add_user=add_user,
    )


def _tenant(layout: local_demo.Layout) -> str:
    try:
        records = tomllib.loads(layout.records.read_text(encoding="utf-8"))
        tenant = records["tenant"]["id"]
    except (OSError, KeyError, TypeError, ValueError):
        _fail("local demo records could not be read")
    if not isinstance(tenant, str):
        _fail("local demo tenant identifier is invalid")
    return tenant


def _issuer_request(
    binary: Path,
    settings: Path,
    layout: local_demo.Layout,
    request: dict[str, object],
    *,
    expect_success: bool = True,
) -> dict[str, object] | None:
    """Send one bounded JSON request over a private socketpair."""
    parent, child = socket.socketpair()
    process: subprocess.Popen[bytes] | None = None
    try:
        process = subprocess.Popen(
            [str(binary), "demo-enrollment", "--settings", str(settings.relative_to(layout.root))],
            cwd=layout.root,
            stdin=child,
            stdout=child,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
        child.close()
        child = None  # type: ignore[assignment]
        encoded = json.dumps(request, separators=(",", ":")).encode("utf-8")
        if len(encoded) > 8192:
            _fail("issuer request exceeded the bounded size")
        parent.settimeout(20)
        parent.sendall(encoded)
        parent.shutdown(socket.SHUT_WR)
        response = bytearray()
        while True:
            chunk = parent.recv(16 * 1024)
            if not chunk:
                break
            response.extend(chunk)
            if len(response) > MAX_ISSUER_RESPONSE:
                _fail("issuer response exceeded the bounded size")
        process.wait(timeout=20)
    except (OSError, subprocess.TimeoutExpired) as error:
        if process is not None and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=5)
        raise VerifyError("issuer command failed") from error
    finally:
        if child is not None:
            child.close()
        parent.close()

    assert process is not None
    if not expect_success:
        if process.returncode == 0 or response:
            _fail("issuer accepted a request that should be refused")
        return None
    if process.returncode != 0 or not response:
        _fail("issuer refused an expected request")
    try:
        value = json.loads(bytes(response))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise VerifyError("issuer returned an invalid response") from error
    if not isinstance(value, dict):
        _fail("issuer returned an invalid response shape")
    return value


def _enrollment_client(
    layout: local_demo.Layout,
    name: str,
    device: str,
    upstream_port: int,
    require_hardware: bool,
) -> tuple[Path, Path]:
    directory = layout.root / f"enrollment/{name}"
    credentials = directory / "credentials"
    if not directory.parent.exists():
        prepare._mkdir(directory.parent)
    prepare._mkdir(directory)
    prepare._mkdir(credentials)
    config = directory / "client.toml"
    prepare._write(config, layout.client_a_config.read_text(encoding="utf-8"))
    local_demo._rewrite_client_config(
        config,
        device_id=device,
        device_port=layout.device_port,
        upstream_port=upstream_port,
    )
    prepare._copy(layout.relay_ca, credentials / "relay-server-ca.pem")
    if require_hardware:
        text = config.read_text(encoding="utf-8")
        if text.count("[credentials]") != 1:
            _fail("cannot set hardware key policy on fixture")
        config.write_text(text.replace("[credentials]", '[credentials]\nkey_policy = "require-hardware"'), encoding="utf-8")
    csr = prepare._make_device_key(directory, config)
    if require_hardware:
        reference = (credentials / "device-key.pem").read_bytes()
        if not reference.startswith(b"AGENTUPLINK-HARDWARE-P256\x00") or b"PRIVATE KEY" in reference:
            _fail("hardware fixture did not persist an opaque key reference")
    return config, csr


def _enroll_one(
    binary: Path,
    layout: local_demo.Layout,
    fixture: EnrollmentFixture,
    *,
    name: str,
    grouped: bool,
    upstream_port: int,
    require_hardware: bool,
) -> tuple[str, Path, Path]:
    device = str(uuid.uuid4())
    config, csr = _enrollment_client(layout, name, device, upstream_port, require_hardware)
    csr_text = csr.read_text(encoding="utf-8")
    inspected = _issuer_request(
        binary,
        fixture.settings,
        layout,
        {"kind": "inspect", "device": device, "csr": csr_text},
    )
    if inspected is None or not isinstance(inspected.get("fingerprint"), str):
        _fail("issuer did not inspect the enrollment CSR")
    fingerprint = inspected["fingerprint"]
    if require_hardware:
        # OpenSSL cannot export or re-sign with this platform handle.
        second = {"device": device, "csr": csr_text}
    else:
        # Two correctly signed CSRs, each naming its assigned v4 ID, can be
        # waiting at the same time. Recheck the key binding at approval too.
        other = str(uuid.uuid4())
        _checked(
            ["openssl", "req", "-new", "-batch", "-subj", "/CN=device\\/" + other,
             "-key", "credentials/device-key.pem", "-out", "credentials/second.csr"],
            cwd=config.parent,
            label="second synthetic signing request",
        )
        second_csr = (config.parent / "credentials/second.csr").read_text(encoding="ascii")
        second = {"device": other, "csr": second_csr}
        if _issuer_request(binary, fixture.settings, layout, {"kind": "inspect", **second}) != inspected:
            _fail("the second synthetic request did not identify the same public key")
    wrong = "0" * len(fingerprint)
    if wrong == fingerprint:
        wrong = "1" * len(fingerprint)
    _issuer_request(
        binary,
        fixture.settings,
        layout,
        {
            "kind": "approve",
            "device": device,
            "name": name,
            "grouped": grouped,
            "csr": csr_text,
            "fingerprint": wrong,
            "deadline": int(time.time()) + 300,
        },
        expect_success=False,
    )
    if any(fixture.receipts.glob(f"{device}.*")):
        _fail("mismatched enrollment left a receipt")
    approved = _issuer_request(
        binary,
        fixture.settings,
        layout,
        {
            "kind": "approve",
            "device": device,
            "name": name,
            "grouped": grouped,
            "csr": csr_text,
            "fingerprint": fingerprint,
            "deadline": int(time.time()) + 300,
        },
    )
    if approved is None or not isinstance(approved.get("certificate"), str):
        _fail("issuer did not return an enrollment certificate")
    _issuer_request(
        binary, fixture.settings, layout,
        {"kind": "inspect", **second},
        expect_success=False,
    )
    if not require_hardware:
        _issuer_request(
            binary, fixture.settings, layout,
            {"kind": "approve", **second, "name": name, "grouped": grouped,
             "fingerprint": fingerprint, "deadline": int(time.time()) + 300},
            expect_success=False,
        )
        if any(fixture.receipts.glob(f"{other}.*")):
            _fail("duplicate enrollment created a second device receipt")
    directory = config.parent
    certificate_path = directory / "credentials/enrolled-chain.pem"
    prepare._write(certificate_path, approved["certificate"], mode=0o600)
    _checked(
        [
            str(CLIENT_BINARY),
            "credentials",
            "import",
            "--config",
            "client.toml",
            "--certificate",
            "credentials/enrolled-chain.pem",
            "--server-ca",
            "credentials/relay-server-ca.pem",
        ],
        cwd=directory,
        label="credential import",
    )
    return device, config, certificate_path


@dataclass
class _EnrollCliState:
    device: str
    claim: str
    csr: str | None = None
    fingerprint: str | None = None
    approved: bool = False


def _run_enroll_cli(
    issuer_binary: Path,
    layout: local_demo.Layout,
    fixture: EnrollmentFixture,
    require_hardware: bool,
) -> None:
    """Exercise enroll.py's real create/code/submit/collect/import path.

    The helper's HTTPS transport is replaced only inside this process. Claim
    is a synthetic invitation response; submit and collect use the same local
    Rust issuer socket protocol as the direct and grouped checks above. The
    profile is enroll-only, so the CloudFront-shaped claim hostname is never
    resolved or connected to.
    """
    device = str(uuid.uuid4())
    invitation = uuid.uuid4().hex[:24]
    expected_invitation = enroll.normalize_invitation(invitation).replace("-", "")
    state = _EnrollCliState(device=device, claim=uuid.uuid4().hex * 2)
    output = layout.root / f"enrollment/cli-{device[:8]}"
    cloudfront_settings = fixture.cloudfront_settings

    original_post_json = enroll.EnrollmentClient.post_json
    original_viewer_roots = enroll.viewer_roots
    original_getpass = enroll.getpass.getpass

    def local_post_json(
        client: enroll.EnrollmentClient,
        endpoint: str,
        payload: dict[str, object],
    ) -> dict[str, object]:
        del client
        if endpoint == "/api/enroll/claim":
            if payload.get("invitation") != expected_invitation:
                _fail("enroll.py sent the wrong synthetic invitation")
            # There is no public claim route in the private demo issuer. The
            # inventory probe keeps this stub tied to the live local issuer.
            if _issuer_request(
                issuer_binary, cloudfront_settings, layout, {"kind": "inventory"}
            ) is None:
                _fail("local issuer did not answer the synthetic claim")
            return {
                "device": state.device,
                "service": layout.service_id,
                "group": layout.group_id,
                "edge": "dexample.cloudfront.net",
                "claim": state.claim,
                "expires_at": int(time.time()) + 300,
            }
        if endpoint == "/api/enroll/submit":
            if payload.get("claim") != state.claim:
                _fail("enroll.py submitted an unknown local claim")
            csr = payload.get("csr")
            if not isinstance(csr, str):
                _fail("enroll.py submitted an invalid CSR")
            inspected = _issuer_request(
                issuer_binary,
                cloudfront_settings,
                layout,
                {"kind": "inspect", "device": state.device, "csr": csr},
            )
            fingerprint = inspected.get("fingerprint") if inspected else None
            if not isinstance(fingerprint, str):
                _fail("local issuer did not inspect the enroll.py CSR")
            state.csr = csr
            state.fingerprint = fingerprint
            return {"ok": True}
        if endpoint == "/api/enroll/collect":
            if (
                payload.get("claim") != state.claim
                or state.csr is None
                or state.fingerprint is None
            ):
                _fail("enroll.py collected before submitting its CSR")
            approved_response = _issuer_request(
                issuer_binary,
                cloudfront_settings,
                layout,
                {
                    "kind": "approve",
                    "device": state.device,
                    "name": "enrolled-cli",
                    "grouped": True,
                    "csr": state.csr,
                    "fingerprint": state.fingerprint,
                    "deadline": int(time.time()) + 300,
                },
            )
            certificate = approved_response.get("certificate") if approved_response else None
            if not isinstance(certificate, str):
                _fail("local issuer did not issue the enroll.py certificate")
            state.approved = True
            return {"phase": "active", "certificate": certificate}
        _fail("enroll.py called an unexpected enrollment endpoint")

    stdout = io.StringIO()
    try:
        enroll.EnrollmentClient.post_json = local_post_json  # type: ignore[method-assign]
        enroll.viewer_roots = lambda: layout.relay_ca.read_text(encoding="utf-8")
        enroll.getpass.getpass = lambda _prompt: invitation
        with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
            result = enroll.main(
                [
                    "--server",
                    "https://demo.agentuplink.dev",
                    "--client",
                    str(CLIENT_BINARY),
                    "--out",
                    str(output),
                    "--enroll-only",
                    "--key-policy",
                    "require-hardware" if require_hardware else "software",
                ]
            )
    finally:
        enroll.EnrollmentClient.post_json = original_post_json  # type: ignore[method-assign]
        enroll.viewer_roots = original_viewer_roots
        enroll.getpass.getpass = original_getpass
        if state.approved:
            _issuer_request(
                issuer_binary,
                cloudfront_settings,
                layout,
                {"kind": "revoke", "device": state.device},
            )

    if result != 0 or not state.approved:
        _fail("enroll.py did not complete the local enrollment flow")
    if state.fingerprint is None:
        _fail("enroll.py did not compute an SPKI fingerprint")
    expected_code = enroll.matching_code(state.fingerprint)
    output_text = stdout.getvalue()
    expected_storage = "hardware" if require_hardware else "software"
    if f"Key storage: {expected_storage} " not in output_text:
        _fail("the helper did not use the requested storage")
    if (
        f"Enrollment code: {expected_code}" not in output_text
        or f"SPKI fingerprint: {state.fingerprint}" not in output_text
    ):
        _fail("enroll.py did not display the computed CSR code")

    config_path = output / "client.toml"
    credentials = output / "credentials"
    try:
        config = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise VerifyError("enroll.py did not write a valid client configuration") from error
    policy = config.get("credentials", {}).get("key_policy", "software")
    if policy != ("require-hardware" if require_hardware else "software"):
        _fail("the helper did not keep the requested key policy")
    exports = config.get("exports")
    if (
        config.get("device_id") != state.device
        or config.get("relay_url") != "wss://dexample.cloudfront.net/v1/tunnel/control"
        or not isinstance(exports, dict)
        or set(exports) != {layout.service_id}
        or not isinstance(exports[layout.service_id], dict)
        or exports[layout.service_id].get("type") != "http-forward"
    ):
        _fail("enroll.py wrote an invalid enrolled profile")
    for name in ("device-key.pem", "device-cert-chain.pem", "viewer-server-roots.pem"):
        path = credentials / name
        if not path.is_file() or path.stat().st_mode & 0o077:
            _fail("enroll.py did not import private enrolled credentials")
    if (credentials / "viewer-server-roots.pem").read_bytes() != layout.relay_ca.read_bytes():
        _fail("enroll.py did not use the local relay trust roots")


def _start_enrollment_client(
    demo: local_demo.LocalDemo, config: Path, name: str
) -> None:
    demo.clients[name] = local_demo._spawn(
        f"enrollment client {name}",
        [str(CLIENT_BINARY), "connect", "--config", "client.toml"],
        cwd=config.parent,
    )


def _status_request(
    layout: local_demo.Layout,
    token: str,
    *,
    device: str | None = None,
    group: str | None = None,
) -> tuple[int, dict[str, object] | None]:
    if (device is None) == (group is None):
        _fail("status request selector is ambiguous")
    headers = ["X-Service-ID: " + layout.service_id]
    if device is not None:
        headers.append("X-Exit-Node-ID: " + device)
    if group is not None:
        headers.append("X-Exit-Node-Group-ID: " + group)
    try:
        result = subprocess.run(
            [
                "curl",
                "--silent",
                "--show-error",
                "--noproxy",
                "*",
                "--http1.1",
                "--connect-timeout",
                "2",
                "--max-time",
                "6",
                "--cacert",
                str(layout.consumer_ca),
                "-H",
                "@-",
                "-H",
                headers[0],
                "-H",
                headers[1],
                "--write-out",
                "\n%{http_code}",
                f"https://127.0.0.1:{layout.consumer_port}/status",
            ],
            cwd=layout.root,
            input=("Authorization: Bearer " + token + "\n").encode("ascii"),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise VerifyError("local status request failed") from error
    lines = result.stdout.splitlines()
    if not lines:
        return 0, None
    try:
        status = int(lines[-1])
    except ValueError:
        return 0, None
    try:
        payload = json.loads(b"\n".join(lines[:-1]))
    except (UnicodeDecodeError, json.JSONDecodeError):
        payload = None
    return status, payload if isinstance(payload, dict) else None


def _wait_for_status(
    layout: local_demo.Layout,
    token: str,
    *,
    device: str | None = None,
    group: str | None = None,
    expected_client: str,
    demo: local_demo.LocalDemo,
    process_name: str,
) -> None:
    def ready() -> bool:
        child = demo.clients.get(process_name)
        if child is None or child.process.poll() is not None:
            return False
        status, payload = _status_request(layout, token, device=device, group=group)
        return status == 200 and payload is not None and payload.get("client") == expected_client

    local_demo._wait_for(ready, timeout=25, message="enrollment client did not serve status")


def _run_verification(issuer_binary: Path, require_hardware: bool) -> list[str]:
    checks: list[str] = []
    demo: local_demo.LocalDemo | None = None
    try:
        with tempfile.TemporaryDirectory(prefix="agent-uplink-enrollment-", dir="/tmp") as temporary:
            layout = local_demo._build_layout(Path(temporary))
            fixture = _prepare_enrollment(layout)
            _checked(
                [str(RELAY_BINARY), "check-serve-config", "--config", "relay/relay.toml"],
                cwd=layout.root,
                label="relay configuration check",
            )
            demo = local_demo.LocalDemo(layout)
            demo.start()
            demo.stop_client("a")
            demo.stop_client("b")
            if demo.relay is None:
                _fail("local relay did not remain available")
            demo.relay.stop()
            demo.relay = None
            _merge_enrollment_jwks(layout, fixture.token_key)
            demo.relay = local_demo._spawn(
                "relay with enrollment JWKS",
                [str(RELAY_BINARY), "serve", "--config", "relay/relay.toml"],
                cwd=layout.root,
            )
            local_demo._wait_for(
                demo._consumer_tls_ready,
                timeout=20,
                message="relay did not reload enrollment JWKS",
            )
            demo._relay_command("add-user", fixture.add_user)
            checks.append("local TLS Redis and relay started")

            inventory = _issuer_request(
                issuer_binary, fixture.settings, layout, {"kind": "inventory"}
            )
            if inventory is None or inventory.get("clients") != []:
                _fail("enrollment inventory was not initially empty")
            checks.append("empty inventory checked")

            direct_device, direct_config, _ = _enroll_one(
                issuer_binary,
                layout,
                fixture,
                name="enrolled-direct",
                grouped=False,
                require_hardware=require_hardware,
                upstream_port=layout.status_a_port,
            )
            checks.append("direct enrollment mismatch refusal and import")
            group_device, group_config, _ = _enroll_one(
                issuer_binary,
                layout,
                fixture,
                name="enrolled-group",
                grouped=True,
                require_hardware=require_hardware,
                upstream_port=layout.status_b_port,
            )
            checks.append("grouped enrollment and import")

            _start_enrollment_client(demo, direct_config, "enrolled-direct")
            _start_enrollment_client(demo, group_config, "enrolled-group")
            direct_response = _issuer_request(
                issuer_binary,
                fixture.settings,
                layout,
                {"kind": "token", "device": direct_device, "group": None},
            )
            group_response = _issuer_request(
                issuer_binary,
                fixture.settings,
                layout,
                {"kind": "token", "device": None, "group": layout.group_id},
            )
            if direct_response is None or group_response is None:
                _fail("issuer did not mint enrollment test tokens")
            direct_token = direct_response.get("token")
            group_token = group_response.get("token")
            if not isinstance(direct_token, str) or not isinstance(group_token, str):
                _fail("issuer returned invalid enrollment token data")

            _wait_for_status(
                layout,
                direct_token,
                device=direct_device,
                expected_client="local-demo-a",
                demo=demo,
                process_name="enrolled-direct",
            )
            _wait_for_status(
                layout,
                group_token,
                group=layout.group_id,
                expected_client="local-demo-b",
                demo=demo,
                process_name="enrolled-group",
            )
            checks.append("supervised clients served authenticated local status")

            inventory = _issuer_request(
                issuer_binary, fixture.settings, layout, {"kind": "inventory"}
            )
            clients = inventory.get("clients") if inventory else None
            if not isinstance(clients, list) or len(clients) != 2:
                _fail("enrollment inventory did not contain both active clients")
            checks.append("active inventory checked")

            _run_enroll_cli(issuer_binary, layout, fixture, require_hardware)
            inventory = _issuer_request(
                issuer_binary, fixture.settings, layout, {"kind": "inventory"}
            )
            clients = inventory.get("clients") if inventory else None
            if not isinstance(clients, list) or len(clients) != 2:
                _fail("enroll.py left an extra active enrollment")
            checks.append("real enroll.py enroll-only create/code/import checked")

            wrong_device = str(uuid.uuid4())
            _issuer_request(
                issuer_binary,
                fixture.settings,
                layout,
                {"kind": "revoke", "device": wrong_device},
                expect_success=False,
            )
            checks.append("out-of-scope revoke refused")
            _issuer_request(
                issuer_binary,
                fixture.settings,
                layout,
                {"kind": "revoke", "device": direct_device},
            )
            checks.append("scoped revoke completed")
            _issuer_request(
                issuer_binary,
                fixture.settings,
                layout,
                {"kind": "token", "device": direct_device, "group": None},
                expect_success=False,
            )
            status, _ = _status_request(layout, direct_token, device=direct_device)
            if status == 200:
                _fail("revoked direct enrollment still served status")
            group_response = _issuer_request(
                issuer_binary,
                fixture.settings,
                layout,
                {"kind": "token", "device": None, "group": layout.group_id},
            )
            if group_response is None or not isinstance(group_response.get("token"), str):
                _fail("group token could not be refreshed after direct revoke")
            group_token = group_response["token"]
            status, payload = _status_request(layout, group_token, group=layout.group_id)
            if status != 200 or payload is None or payload.get("client") != "local-demo-b":
                _fail("grouped enrollment was affected by direct revoke")
            checks.append("revocation refusal and grouped isolation checked")

            inventory = _issuer_request(
                issuer_binary, fixture.settings, layout, {"kind": "inventory"}
            )
            clients = inventory.get("clients") if inventory else None
            if not isinstance(clients, list) or len(clients) != 1:
                _fail("inventory did not remove the revoked enrollment")
            checks.append("post-revoke inventory checked")
    finally:
        if demo is not None:
            demo.cleanup()
    return checks


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="run the disposable loopback Rust demo-enrollment integration check"
    )
    parser.add_argument(
        "--issuer-bin",
        default=str(RELAY_BINARY),
        help="demo-enrollment-compatible issuer executable (default: target/debug/tunnel-relay)",
    )
    parser.add_argument("--require-hardware", action="store_true", help="create disposable hardware-backed enrolled identities and require successful mTLS")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(sys.argv[1:] if argv is None else argv)
    issuer_binary = Path(args.issuer_bin)
    if not issuer_binary.is_absolute():
        issuer_binary = REPO_ROOT / issuer_binary
    issuer_binary = issuer_binary.resolve()
    if not issuer_binary.is_file() or not os.access(issuer_binary, os.X_OK):
        print("verify-enrollment.py: issuer executable is unavailable", file=sys.stderr)
        return 2
    try:
        checks = _run_verification(issuer_binary, args.require_hardware)
    except VerifyError as error:
        print(f"verify-enrollment.py: {error}", file=sys.stderr)
        return 2
    except (local_demo.DemoError, prepare.PrepareError, OSError):
        print("verify-enrollment.py: disposable local fixture setup failed", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("verify-enrollment.py: interrupted", file=sys.stderr)
        return 130
    for check in checks:
        print(f"verify-enrollment.py: {check}")
    print("verify-enrollment.py: local enrollment integration passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
