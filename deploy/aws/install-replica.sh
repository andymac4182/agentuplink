#!/bin/sh
# Run as root on an already activated demo host after install-release.sh and
# replica.py.  This is a one-way catalog change: every write is dry-run first,
# and a failed or ambiguous write leaves a marker that forbids replay.
set -eu
umask 077
test "$(id -u)" = 0
test "$(uname -m)" = aarch64

cd /root/agentuplink-setup
: "${DEMO_DOMAIN:?set the issued public hostname}"
case "$DEMO_DOMAIN" in
    *[!a-z0-9.-]*|.*|*..*|*.) exit 1 ;;
esac

root=/root/agentuplink-setup
bin=/opt/agentuplink
etc=/etc/agentuplink
src=$root/source/deploy/aws
host=$root/host
replica=$host/replica
commit=$root/replica-started
tls=/etc/letsencrypt/live/$DEMO_DOMAIN

test -f "$root/activation-started/catalog-ready"
test ! -e "$commit"
test -d "$replica"
test -x "$bin/tunnel-relay"
test -x "$bin/tunnel-exit-node"
test -s "$etc/relay/relay.toml"
test -s "$etc/device/client.toml"
test -s "$etc/relay/credentials/device-ca.pem"
test -s "$tls/fullchain.pem"
test -s "$tls/privkey.pem"
openssl x509 -in "$tls/fullchain.pem" -checkend 86400 -noout >/dev/null
openssl x509 -in "$tls/fullchain.pem" -checkhost "$DEMO_DOMAIN" -noout |
    grep -q 'does match'

for file in \
    "$replica/primary/client.toml" \
    "$replica/device/client.toml" \
    "$replica/device/credentials/device-key.pem" \
    "$replica/device/credentials/device-cert-chain.pem" \
    "$replica/device/credentials/viewer-server-roots.pem" \
    "$replica/relay/device-ca.pem" \
    "$replica/relay/credentials/replica-cert.pem" \
    "$replica/relay/add-replica.toml" \
    "$replica/relay/service-a.toml" \
    "$replica/relay/service-b.toml" \
    "$replica/relay/grant-a.toml" \
    "$replica/relay/grant-b.toml" \
    "$replica/phone/tester.json"; do
    test -s "$file"
done

python3 -I - "$DEMO_DOMAIN" "$replica/phone/tester.json" <<'PY'
import json
from pathlib import Path
import sys

expected, path = sys.argv[1:]
document = json.loads(Path(path).read_text(encoding="utf-8"))
if document.get("domain") != expected:
    raise SystemExit("replica phone tester domain does not match DEMO_DOMAIN")
targets = document.get("targets")
if not isinstance(targets, list) or len(targets) != 4:
    raise SystemExit("replica phone tester does not contain the grouped target set")
if set(targets[0]) != {"name", "group", "service"}:
    raise SystemExit("replica phone tester is missing its group target")
if any(set(target) != {"name", "device", "service"} for target in targets[1:]):
    raise SystemExit("replica phone tester has an invalid direct target")
PY

for file in \
    "$src/status.py" \
    "$src/phone-server.cjs" \
    "$src/phone/index.html" \
    "$src/phone/app.css" \
    "$src/phone/app.js"; do
    test -s "$file"
done

for name in au-relay au-device au-phone au-replica; do
    if ! getent passwd "$name" >/dev/null; then
        useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$name"
    fi
    test "$(id -u "$name")" != 0
    test "$(id -gn "$name")" = "$name"
done

for unit in \
    agentuplink-redis.service \
    agentuplink-relay.service \
    agentuplink-status.service \
    agentuplink-phone.service \
    agentuplink-device.service; do
    systemctl is-active --quiet "$unit"
done

device_unit=/etc/systemd/system/agentuplink-device.service
status_unit=/etc/systemd/system/agentuplink-status.service
test -s "$device_unit"
test -s "$status_unit"
grep -q '^User=au-device$' "$device_unit"
grep -q '^RuntimeDirectory=agentuplink-device$' "$device_unit"
grep -q '/etc/agentuplink/device/client.toml' "$device_unit"
grep -q -- '--hosted$' "$status_unit"

incoming=$(mktemp -d "$root/.replica-incoming.XXXXXXXX")
trap 'rm -rf -- "$incoming"' EXIT

# Prepare the two client documents without changing the paired bundle.  The
# generated primary document has no supervisor table because it came from the
# offline bundle, while the installed first client does; restore that isolated
# IPC path explicitly for both clients.
primary_config=$incoming/primary-client.toml
replica_config=$incoming/replica-client.toml
cp "$replica/primary/client.toml" "$primary_config"
if ! grep -q '^\[supervisor\]$' "$primary_config"; then
    printf '\n[supervisor]\nipc_path = "/run/agentuplink-device/supervisor.sock"\n' \
        >>"$primary_config"
fi
grep -Fq 'ipc_path = "/run/agentuplink-device/supervisor.sock"' "$primary_config"
cp "$replica/device/client.toml" "$replica_config"
if ! grep -q '^\[supervisor\]$' "$replica_config"; then
    printf '\n[supervisor]\nipc_path = "/run/agentuplink-replica/supervisor.sock"\n' \
        >>"$replica_config"
fi
grep -Fq 'ipc_path = "/run/agentuplink-replica/supervisor.sock"' "$replica_config"

sed \
    -e 's/^Description=Agent Uplink hosted demo client$/Description=Agent Uplink hosted replica client/' \
    -e 's/^User=au-device$/User=au-replica/' \
    -e 's/^RuntimeDirectory=agentuplink-device$/RuntimeDirectory=agentuplink-replica/' \
    -e 's#agentuplink-status.service#agentuplink-status-replica.service#g' \
    -e 's#/etc/agentuplink/device/client.toml#/etc/agentuplink/replica/device/client.toml#' \
    "$device_unit" >"$incoming/agentuplink-replica.service"
sed \
    -e 's/^Description=Agent Uplink synthetic HTTP service$/Description=Agent Uplink replica synthetic HTTP service/' \
    -e 's/--hosted/--replica/' \
    "$status_unit" >"$incoming/agentuplink-status-replica.service"

grep -q '^User=au-replica$' "$incoming/agentuplink-replica.service"
grep -q '^RuntimeDirectory=agentuplink-replica$' "$incoming/agentuplink-replica.service"
grep -q '/etc/agentuplink/replica/device/client.toml' "$incoming/agentuplink-replica.service"
grep -q -- '--replica$' "$incoming/agentuplink-status-replica.service"

install -d -m 750 -g au-relay "$etc/relay/replica" "$etc/relay/replica/credentials"
for record in add-replica service-a service-b grant-a grant-b; do
    install -m 640 -g au-relay \
        "$replica/relay/$record.toml" "$etc/relay/replica/$record.toml"
done
# The new device CA is needed by add-device's dry-run certificate check.  It
# is the complete prior trust bundle plus the replica CA, as produced by
# replica.py; no private CA key is installed.
install -m 640 -g au-relay \
    "$replica/relay/device-ca.pem" "$etc/relay/credentials/device-ca.pem"
install -m 640 -g au-relay \
    "$replica/relay/credentials/replica-cert.pem" \
    "$etc/relay/replica/credentials/replica-cert.pem"

# Validate the actual installed relay command and every catalog mutation
# without contacting Redis.  No activation or provision-catalog command is
# valid in this second-client path: activation-started/catalog-ready is the
# precondition above.
cd "$etc"
run_relay() {
    runuser -u au-relay -- "$bin/tunnel-relay" "$@"
}
run_relay check-serve-config --config relay/relay.toml >/dev/null
dry_run_catalog() {
    operation=$1
    record=$2
    run_relay "$operation" --config relay/relay.toml \
        --records "relay/replica/$record" --dry-run >/dev/null
}
dry_run_catalog add-device add-replica.toml
dry_run_catalog add-service service-a.toml
dry_run_catalog add-service service-b.toml
dry_run_catalog set-grant grant-a.toml
dry_run_catalog set-grant grant-b.toml

# Installing the unit files before the first catalog write lets systemd reject
# a malformed derived unit while the operation is still entirely reversible.
install -m 644 "$incoming/agentuplink-replica.service" \
    /etc/systemd/system/agentuplink-replica.service
install -m 644 "$incoming/agentuplink-status-replica.service" \
    /etc/systemd/system/agentuplink-status-replica.service
systemd-analyze verify agentuplink-replica.service agentuplink-status-replica.service
systemctl daemon-reload

# From here onward catalog writes are committed exactly once.  A failure leaves
# this marker and its bounded command logs; operators must reconcile Redis
# before taking any further action rather than replaying a partial sequence.
cd "$root"
mkdir "$commit"
run_catalog() {
    operation=$1
    record=$2
    (
        cd "$etc"
        runuser -u au-relay -- "$bin/tunnel-relay" "$operation" \
            --config relay/relay.toml --records "relay/replica/$record"
    ) >"$commit/$operation-$record.log" 2>&1
}
run_catalog add-device add-replica.toml
run_catalog add-service service-a.toml
run_catalog add-service service-b.toml
run_catalog set-grant grant-a.toml
run_catalog set-grant grant-b.toml
touch "$commit/catalog-ready"

install -d -m 750 -o au-replica -g au-replica \
    "$etc/replica" "$etc/replica/device" "$etc/replica/device/credentials"
install -m 640 -g au-device "$primary_config" "$etc/device/client.toml"
install -m 640 -o au-replica -g au-replica \
    "$replica_config" "$etc/replica/device/client.toml"
for leaf in device-key.pem device-cert-chain.pem viewer-server-roots.pem; do
    install -m 600 -o au-replica -g au-replica \
        "$replica/device/credentials/$leaf" "$etc/replica/device/credentials/$leaf"
done

# Reuse the existing phone server and static assets.  This deliberately does
# not copy or enable any enrollment UI.
install -m 644 "$src/status.py" "$src/phone-server.cjs" "$bin/"
install -m 644 "$src/phone/index.html" "$src/phone/app.css" "$src/phone/app.js" \
    "$bin/phone/"
install -m 640 -g au-phone "$replica/phone/tester.json" \
    "$etc/phone/tester.json"

systemctl restart agentuplink-relay.service
curl -q -fsS --noproxy '*' --max-time 5 --retry 8 --retry-connrefused \
    --retry-delay 2 --resolve "$DEMO_DOMAIN:8443:127.0.0.1" \
    "https://$DEMO_DOMAIN:8443/readyz" -o "$incoming/readyz"

systemctl enable --now agentuplink-status-replica.service
curl -q -fsS --noproxy '*' --max-time 5 --retry 8 --retry-connrefused --retry-delay 1 \
    http://127.0.0.1:19486/status \
    -o "$incoming/status.json"
python3 -I - "$incoming/status.json" <<'PY'
import json
from pathlib import Path
import sys

document = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
if document != {"status": "ok", "client": "aws-demo-replica"}:
    raise SystemExit("replica status service returned an unexpected synthetic response")
PY

systemctl restart agentuplink-device.service
systemctl enable --now agentuplink-replica.service
systemctl restart agentuplink-phone.service
curl -q -fsS --noproxy '*' --max-time 5 --retry 8 --retry-connrefused --retry-delay 1 \
    --resolve "$DEMO_DOMAIN:443:127.0.0.1" "https://$DEMO_DOMAIN/" \
    -o "$incoming/phone.html"
# A static page can load even if the session handler fails on its first tick.
curl -q -fsS --noproxy '*' --max-time 5 --resolve "$DEMO_DOMAIN:443:127.0.0.1" \
    "https://$DEMO_DOMAIN/api/session" -o "$incoming/session.json"
grep -Fq '"state":"signed_out"' "$incoming/session.json"

for unit in \
    agentuplink-relay.service \
    agentuplink-status.service \
    agentuplink-status-replica.service \
    agentuplink-phone.service \
    agentuplink-device.service \
    agentuplink-replica.service; do
    systemctl is-active --quiet "$unit"
done

touch "$commit/services-ready"
echo 'demo hosted replica installed'
