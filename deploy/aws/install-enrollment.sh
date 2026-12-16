#!/bin/sh
# Run as root on the activated Arm64 demo host after install-replica.sh.
# Catalog writes are one-shot: a failed or ambiguous write leaves the marker
# for reconciliation and this script refuses to replay it.
set -eu
umask 077
test "$(id -u)" = 0
test "$(uname -m)" = aarch64

root=/root/agentuplink-setup
bin=/opt/agentuplink
etc=/etc/agentuplink
src=$root/source/deploy/aws
stage=$root/host/enrollment
commit=$root/enrollment-started
enroll_script=$root/enroll.sh
enroll_template=$src/enroll.sh.in

: "${DEMO_DOMAIN:?set the issued public hostname}"
: "${EDGE_DOMAIN:?set the CloudFront hostname}"
: "${ENROLLMENT_VERIFIER:?set the private verifier path}"
verifier=$ENROLLMENT_VERIFIER
case "$DEMO_DOMAIN" in *[!a-z0-9.-]*|.*|*..*|*.) exit 1 ;; esac
case "$EDGE_DOMAIN" in *[!a-z0-9.-]*|.*|*..*|*.) exit 1 ;; esac

test -f "$root/activation-started/catalog-ready"
test -f "$root/replica-started/catalog-ready"
test -f "$root/replica-started/services-ready"
test ! -e "$commit"
test -d "$stage"
test -x "$bin/tunnel-relay"
test -s "$etc/relay/relay.toml"
test -s "$etc/relay/credentials/device-ca.pem"
test -s "$etc/relay/credentials/oidc-jwks.json"
test -s "$etc/phone/tester.json"
test -s "$enroll_template"
test -f "$enroll_script"
test ! -L "$enroll_script"
test "$(stat -c '%u' "$enroll_script")" = 0
test -s "/etc/letsencrypt/live/$DEMO_DOMAIN/fullchain.pem"
test -s "/etc/letsencrypt/live/$DEMO_DOMAIN/privkey.pem"
test ! -e "$etc/phone/enrollment.json"
test -f "$verifier"
test ! -L "$verifier"
test "$(stat -c '%u' "$verifier")" = 0
test "$(stat -c '%a' "$verifier")" = 600

for file in \
    "$stage/metadata.json" \
    "$stage/relay/add-user.toml" \
    "$stage/relay/device-ca.pem" \
    "$stage/relay/oidc-jwks.json" \
    "$stage/private-ca/demo-enrollment-ca.pem" \
    "$stage/private-ca/demo-enrollment-ca-key.pem" \
    "$stage/private-ca/demo-enrollment-test-1-key.pem"; do
    test -s "$file"
done
for file in \
    "$src/enrollment.cjs" "$src/phone-server.cjs" \
    "$src/phone/app.js" "$src/phone/app.css" "$src/phone/index.html" \
    "$src/phone/enroll.html" "$src/phone/enroll.js" "$src/phone/enroll.css"; do
    test -s "$file"
done
test "$(stat -c '%a' "$stage/private-ca/demo-enrollment-ca-key.pem")" = 600
test "$(stat -c '%a' "$stage/private-ca/demo-enrollment-test-1-key.pem")" = 600

# The operator renders this launcher with render-enrollment.sh from the
# attestation-verified release checksums. Validate it before creating users,
# writing service files, or mutating the catalog. The complete rendered file
# is compared with enroll.sh.in so the four target-specific pins and the
# release/domain pins cannot be silently replaced with a lookalike script.
python3 -I - "$enroll_script" "$enroll_template" "$DEMO_DOMAIN" <<'PY'
from pathlib import Path
import re
import stat
import sys

script_path, template_path, demo_domain = sys.argv[1:]
script_path = Path(script_path)
template_path = Path(template_path)
try:
    script = script_path.read_text(encoding="utf-8")
    template = template_path.read_text(encoding="utf-8")
except (OSError, UnicodeDecodeError):
    raise SystemExit(2)
if len(script.encode("utf-8")) > 1_048_576:
    raise SystemExit(2)
if stat.S_IMODE(script_path.stat().st_mode) & 0o022:
    raise SystemExit(2)
host = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
if not re.fullmatch(rf"(?:{host}\.)+[a-z]{{2,63}}", demo_domain):
    raise SystemExit(2)
domain_matches = re.findall(r"^DEMO_DOMAIN='([^']+)'$", script, flags=re.MULTILINE)
release_matches = re.findall(r"^RELEASE_TAG='([^']+)'$", script, flags=re.MULTILINE)
if domain_matches != [demo_domain]:
    raise SystemExit(2)
if len(release_matches) != 1 or not re.fullmatch(
    r"v[0-9]+\.[0-9]+\.[0-9]+-main\.[1-9][0-9]*\.[a-f0-9]{12}",
    release_matches[0],
):
    raise SystemExit(2)
if re.search(r"@[A-Z0-9_]+@", script):
    raise SystemExit(2)
pin_matches = re.findall(
    r"^\s*expected_sha256='([0-9a-f]{64})'\s*$", script, flags=re.MULTILINE
)
template_tokens = re.findall(
    r"^\s*expected_sha256='(@SHA256_[A-Z0-9_]+@)'\s*$",
    template,
    flags=re.MULTILINE,
)
if len(pin_matches) != 4 or len(template_tokens) != 4:
    raise SystemExit(2)
expected = template.replace("@DEMO_DOMAIN@", demo_domain).replace(
    "@RELEASE_TAG@", release_matches[0]
)
for token, pin in zip(template_tokens, pin_matches):
    expected = expected.replace(token, pin)
if script != expected:
    raise SystemExit(2)
PY
test "$(grep -Fxc "DEMO_DOMAIN='$DEMO_DOMAIN'" "$enroll_script")" = 1
bash -n "$enroll_script"

python3 -I - "$DEMO_DOMAIN" "$EDGE_DOMAIN" "$verifier" "$stage/metadata.json" \
    "$etc/phone/tester.json" "$stage/relay/oidc-jwks.json" <<'PY'
import json
from pathlib import Path
import re
import stat
import sys
import uuid

demo_domain, edge_domain, verifier_path, metadata_path, tester_path, jwks_path = sys.argv[1:]
host = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
if not re.fullmatch(rf"(?:{host}\.)+[a-z]{{2,63}}", demo_domain):
    raise SystemExit(2)
if not re.fullmatch(r"[a-z0-9]{3,63}\.cloudfront\.net", edge_domain):
    raise SystemExit(2)
verifier = Path(verifier_path)
metadata = verifier.stat()
if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
    raise SystemExit(2)
if metadata.st_uid != 0 or stat.S_IMODE(metadata.st_mode) != 0o600:
    raise SystemExit(2)
try:
    verifier_document = json.loads(verifier.read_text(encoding="utf-8"))
except (OSError, UnicodeDecodeError, json.JSONDecodeError):
    raise SystemExit(2)
if not isinstance(verifier_document, dict) or set(verifier_document) != {"salt", "verifier"}:
    raise SystemExit(2)
if not isinstance(verifier_document["salt"], str) or not re.fullmatch(
    r"[a-f0-9]{32}", verifier_document["salt"]
):
    raise SystemExit(2)
if not isinstance(verifier_document["verifier"], str) or not re.fullmatch(
    r"[a-f0-9]{64}", verifier_document["verifier"]
):
    raise SystemExit(2)
try:
    document = json.loads(Path(metadata_path).read_text(encoding="utf-8"))
except (OSError, UnicodeDecodeError, json.JSONDecodeError):
    raise SystemExit(2)
expected = {"edge", "tenant", "owner", "service", "group", "kid"}
if not isinstance(document, dict) or set(document) != expected or document["edge"] != edge_domain:
    raise SystemExit(2)
if document["kid"] != "demo-enrollment-test-1":
    raise SystemExit(2)
for key in ("tenant", "owner", "service", "group"):
    try:
        parsed = uuid.UUID(document[key])
    except (ValueError, TypeError, AttributeError):
        raise SystemExit(2)
    if parsed.int == 0 or str(parsed) != document[key]:
        raise SystemExit(2)
if document["service"] == document["group"]:
    raise SystemExit(2)
try:
    tester = json.loads(Path(tester_path).read_text(encoding="utf-8"))
except (OSError, UnicodeDecodeError, json.JSONDecodeError):
    raise SystemExit(2)
if not isinstance(tester, dict) or tester.get("domain") != demo_domain:
    raise SystemExit(2)
try:
    jwks = json.loads(Path(jwks_path).read_text(encoding="utf-8"))
except (OSError, UnicodeDecodeError, json.JSONDecodeError):
    raise SystemExit(2)
keys = jwks.get("keys") if isinstance(jwks, dict) else None
if not isinstance(keys, list):
    raise SystemExit(2)
enrollment_keys = [key for key in keys if isinstance(key, dict) and key.get("kid") == document["kid"]]
if len(enrollment_keys) != 1:
    raise SystemExit(2)
enrollment_key = enrollment_keys[0]
if {enrollment_key.get("kty"), enrollment_key.get("alg"), enrollment_key.get("use")} != {
    "RSA", "RS256", "sig"
} or not isinstance(enrollment_key.get("n"), str) or enrollment_key.get("e") != "AQAB":
    raise SystemExit(2)
PY

for name in au-phone au-enroll; do
    if ! getent passwd "$name" >/dev/null; then
        useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$name"
    fi
    test "$(id -u "$name")" != 0
    test "$(id -gn "$name")" = "$name"
done

for unit in agentuplink-redis.service agentuplink-relay.service agentuplink-phone.service; do
    systemctl is-active --quiet "$unit"
done

incoming=$(mktemp -d "$root/.enrollment-incoming.XXXXXXXX")
trap 'rm -rf -- "$incoming"' EXIT
install -d -m 750 -o root -g au-enroll \
    "$incoming/enrollment" "$incoming/enrollment/redis"

# Give the restricted issuer a copy of only the relay fields it consumes. It
# cannot read the relay account's listener private keys or its original Redis
# credentials. Absolute paths avoid relative-path surprises in its account.
python3 -I - "$etc/relay/relay.toml" "$incoming/enrollment/relay.toml" <<'PY'
from pathlib import Path
import re
import sys

source, destination = map(Path, sys.argv[1:])
text = source.read_text(encoding="utf-8")
replacements = {
    "oidc_jwks_path": "/etc/agentuplink/enrollment/oidc-jwks.json",
    "redis_tls_root_ca_path": "/etc/agentuplink/enrollment/redis/redis-ca.pem",
    "redis_tls_client_cert_path": "/etc/agentuplink/enrollment/redis/redis-client-cert.pem",
    "redis_tls_client_key_path": "/etc/agentuplink/enrollment/redis/redis-client-key.pem",
    "device_tls_client_ca": "/etc/agentuplink/enrollment/device-ca.pem",
}
for field, value in replacements.items():
    text, count = re.subn(
        rf'^{re.escape(field)}\s*=\s*"[^"]*"$',
        f'{field} = "{value}"',
        text,
        count=1,
        flags=re.MULTILINE,
    )
    if count != 1:
        raise SystemExit(2)
destination.write_text(text, encoding="utf-8")
PY

install -d -m 750 -o root -g au-enroll \
    "$etc/enrollment" "$etc/enrollment/redis"
install -m 640 -o root -g au-enroll "$incoming/enrollment/relay.toml" \
    "$etc/enrollment/relay.toml"
install -m 640 -o root -g au-enroll "$stage/relay/device-ca.pem" \
    "$etc/enrollment/device-ca.pem"
install -m 640 -o root -g au-enroll "$stage/relay/oidc-jwks.json" \
    "$etc/enrollment/oidc-jwks.json"
for leaf in redis-ca.pem redis-client-cert.pem; do
    install -m 640 -o root -g au-enroll "$etc/relay/redis/$leaf" \
        "$etc/enrollment/redis/$leaf"
done
install -m 600 -o au-enroll -g au-enroll "$etc/relay/redis/redis-client-key.pem" \
    "$etc/enrollment/redis/redis-client-key.pem"
install -m 640 -o root -g au-enroll \
    "$stage/private-ca/demo-enrollment-ca.pem" "$etc/enrollment/"
install -m 600 -o au-enroll -g au-enroll \
    "$stage/private-ca/demo-enrollment-ca-key.pem" "$etc/enrollment/"
install -m 600 -o au-enroll -g au-enroll \
    "$stage/private-ca/demo-enrollment-test-1-key.pem" "$etc/enrollment/"
install -m 640 -o root -g au-relay "$stage/relay/device-ca.pem" \
    "$etc/relay/credentials/device-ca.pem"
install -m 640 -o root -g au-relay "$stage/relay/oidc-jwks.json" \
    "$etc/relay/credentials/oidc-jwks.json"
install -d -m 750 -o root -g au-relay "$etc/relay/enrollment"
install -m 640 -o root -g au-relay "$stage/relay/add-user.toml" \
    "$etc/relay/enrollment/add-user.toml"

python3 -I - "$stage/metadata.json" "$verifier" "$incoming/settings.json" \
    "$incoming/enrollment.json" <<'PY'
import json
from pathlib import Path
import sys

metadata_path, verifier_path, settings_path, phone_path = map(Path, sys.argv[1:])
metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
verifier = json.loads(verifier_path.read_text(encoding="utf-8"))
settings = {
    "tenant": metadata["tenant"],
    "owner": metadata["owner"],
    "service": metadata["service"],
    "group": metadata["group"],
    "relay_config": "/etc/agentuplink/enrollment/relay.toml",
    "issuance_profile": "cloudfront-classical-p256",
    "ca_certificate": "/etc/agentuplink/enrollment/demo-enrollment-ca.pem",
    "ca_key": "/etc/agentuplink/enrollment/demo-enrollment-ca-key.pem",
    "token_key": "/etc/agentuplink/enrollment/demo-enrollment-test-1-key.pem",
    "receipts": "/var/lib/agentuplink-enrollment",
}
phone = {
    "edge": metadata["edge"],
    "service": metadata["service"],
    "group": metadata["group"],
    "salt": verifier["salt"],
    "verifier": verifier["verifier"],
}
settings_path.write_text(json.dumps(settings, separators=(",", ":")) + "\n", encoding="utf-8")
phone_path.write_text(json.dumps(phone, separators=(",", ":")) + "\n", encoding="utf-8")
PY
install -m 640 -o root -g au-enroll "$incoming/settings.json" \
    "$etc/enrollment/settings.json"
install -m 640 -o root -g au-phone "$incoming/enrollment.json" \
    "$etc/phone/enrollment.json"
for private in \
    "$etc/enrollment/demo-enrollment-ca-key.pem" \
    "$etc/enrollment/demo-enrollment-test-1-key.pem" \
    "$etc/enrollment/redis/redis-client-key.pem"; do
    test "$(stat -c '%U' "$private")" = au-enroll
    test "$(stat -c '%a' "$private")" = 600
done
test "$(stat -c '%U' "$etc/enrollment/settings.json")" = root
test "$(stat -c '%a' "$etc/enrollment/settings.json")" = 640

# The socket-activated command receives exactly one JSON request on stdin and
# writes one bounded response to stdout. Only the phone account owns the
# client end; the issuer account owns the settings, copied Redis material and
# its own enrollment CA/token keys.
cat >"$incoming/agentuplink-enrollment.socket" <<'EOF'
[Unit]
Description=Agent Uplink demo enrollment socket

[Socket]
ListenStream=/run/agentuplink-enrollment.sock
SocketUser=au-phone
SocketMode=0600
Accept=yes
MaxConnections=1
Backlog=16
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
EOF
cat >"$incoming/agentuplink-enrollment@.service" <<'EOF'
[Unit]
Description=Agent Uplink demo enrollment issuer
Requires=agentuplink-redis.service
After=agentuplink-redis.service

[Service]
Type=exec
User=au-enroll
Group=au-enroll
WorkingDirectory=/etc/agentuplink
StateDirectory=agentuplink-enrollment
StateDirectoryMode=0700
ExecStart=/opt/agentuplink/tunnel-relay demo-enrollment --settings /etc/agentuplink/enrollment/settings.json
StandardInput=socket
StandardOutput=socket
StandardError=journal
RuntimeMaxSec=15s
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
PrivateDevices=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
IPAddressDeny=any
IPAddressAllow=localhost
IPAddressDeny=169.254.169.254/32
IPAddressDeny=fd00:ec2::254/128
UMask=0077
LimitCORE=0
KillMode=mixed

[Install]
WantedBy=multi-user.target
EOF
install -m 644 "$incoming/agentuplink-enrollment.socket" \
    /etc/systemd/system/agentuplink-enrollment.socket
install -m 644 "$incoming/agentuplink-enrollment@.service" \
    /etc/systemd/system/agentuplink-enrollment@.service
systemd-analyze verify agentuplink-enrollment.socket agentuplink-enrollment@.service >/dev/null 2>&1
systemctl daemon-reload

cd "$etc"
run_relay() {
    runuser -u au-relay -- "$bin/tunnel-relay" "$@"
}
run_relay check-serve-config --config relay/relay.toml >/dev/null
run_relay add-user --config relay/relay.toml \
    --records relay/enrollment/add-user.toml --dry-run >/dev/null

# Install the operator-reviewed launcher and the phone assets before the
# one-shot catalog mutation. The phone serves this exact file at /enroll.sh;
# no zipapp is assembled or downloaded by this host installer.
install -m 644 -o root -g root "$enroll_script" "$bin/phone/enroll.sh"
test ! -L "$bin/phone/enroll.sh"
test "$(stat -c '%u' "$bin/phone/enroll.sh")" = 0
test "$(stat -c '%a' "$bin/phone/enroll.sh")" = 644
install -m 644 "$src/enrollment.cjs" "$src/phone-server.cjs" "$bin/"
install -m 644 \
    "$src/phone/app.js" "$src/phone/app.css" "$src/phone/index.html" \
    "$src/phone/enroll.html" "$src/phone/enroll.js" "$src/phone/enroll.css" \
    "$bin/phone/"

# From this point the catalog mutation is committed exactly once. A failure
# keeps the marker and operation log so Redis can be reconciled before retry.
cd "$root"
mkdir "$commit"
(
    cd "$etc"
    runuser -u au-relay -- "$bin/tunnel-relay" add-user \
        --config relay/relay.toml --records relay/enrollment/add-user.toml
) >"$commit/add-user.log" 2>&1
touch "$commit/catalog-ready"

systemctl restart agentuplink-relay.service
curl -q -fsS --noproxy '*' --max-time 5 --retry 8 --retry-connrefused \
    --retry-delay 2 --resolve "$DEMO_DOMAIN:8443:127.0.0.1" \
    "https://$DEMO_DOMAIN:8443/readyz" -o "$incoming/readyz"
systemctl enable --now agentuplink-enrollment.socket >/dev/null
systemctl restart agentuplink-phone.service
curl -q -fsS --noproxy '*' --max-time 5 --retry 8 --retry-delay 1 \
    --retry-connrefused \
    --resolve "$DEMO_DOMAIN:443:127.0.0.1" \
    "https://$DEMO_DOMAIN/enroll" -o "$incoming/enroll.html"
grep -q 'Admin enrollment' "$incoming/enroll.html"
curl -q -fsS --noproxy '*' --max-time 5 --retry 8 --retry-delay 1 \
    --retry-connrefused --resolve "$DEMO_DOMAIN:443:127.0.0.1" \
    "https://$DEMO_DOMAIN/enroll.sh" -o "$incoming/enroll.sh"
cmp -s "$bin/phone/enroll.sh" "$incoming/enroll.sh"

# A phone-account inventory request proves the socket owner/mode, the accepted
# service instance, the settings paths and the empty durable receipt set.
runuser -u au-phone -- python3 -I - <<'PY'
import json
import socket

connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
connection.settimeout(10)
try:
    connection.connect("/run/agentuplink-enrollment.sock")
    connection.sendall(b'{"kind":"inventory"}')
    connection.shutdown(socket.SHUT_WR)
    response = bytearray()
    while True:
        part = connection.recv(16384)
        if not part:
            break
        response.extend(part)
        if len(response) > 65536:
            raise SystemExit(2)
finally:
    connection.close()
if json.loads(response.decode("utf-8")) != {"clients": []}:
    raise SystemExit(2)
PY

for unit in agentuplink-relay.service agentuplink-phone.service agentuplink-enrollment.socket; do
    systemctl is-active --quiet "$unit"
done
test -S /run/agentuplink-enrollment.sock
test "$(stat -c '%U' /run/agentuplink-enrollment.sock)" = au-phone
test "$(stat -c '%a' /run/agentuplink-enrollment.sock)" = 600
touch "$commit/services-ready"
echo 'demo enrollment installed'
