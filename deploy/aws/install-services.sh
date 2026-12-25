#!/bin/sh
# Run as root on the dedicated demo host, after pair.py, before activation.
# No provisioning, Redis resets, downloads or certificate creation here.
set -eu
umask 077
cd /root/agentuplink-setup
test "$(id -u)" = 0
test -s host/relay/set-grant.toml
test ! -e activation-started
: "${DEMO_DOMAIN:?set the issued public hostname}"
case "$DEMO_DOMAIN" in *[!a-z0-9.-]*|.*|*..*) exit 1 ;; esac
tls=/etc/letsencrypt/live/$DEMO_DOMAIN
openssl x509 -in "$tls/fullchain.pem" -checkend 86400 -noout >/dev/null
openssl x509 -in "$tls/fullchain.pem" -checkhost "$DEMO_DOMAIN" -noout | grep -q 'does match'
etc=/etc/agentuplink
bin=/opt/agentuplink
src=source/deploy/aws
redis_tls=$bin/runtime/openssl-3.5.10
test -f "$redis_tls/ssl/redis.cnf"
test -x "$bin/runtime/node"
for name in au-relay au-device au-phone; do
    if ! getent passwd "$name" >/dev/null; then
        useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$name"
    fi
    test "$(id -u "$name")" != 0
    test "$(id -gn "$name")" = "$name"
done
install -d -m 755 "$bin" "$bin/phone" "$etc"
install -d -m 750 -g au-phone "$etc/phone"
install -d -m 750 -g redis "$etc/redis"
install -d -m 750 -g au-relay "$etc/relay" "$etc/relay/credentials" "$etc/relay/operator-supplied" "$etc/relay/redis"
install -d -m 750 -g au-device "$etc/device"
install -d -m 700 -o au-device -g au-device "$etc/device/credentials"

# Do not copy CA keys, issuer keys or the ACM import bundle to any service.
for record in relay records add-device add-service set-grant; do
    install -m 640 -g au-relay "host/relay/$record.toml" "$etc/relay/"
done
# Its proof that a Redis which restarted with it is still its own.
state=/var/lib/agentuplink-relay
install -d -m 700 -o au-relay -g au-relay "$state"
sed -i "1i redis_restart_witness_path = \"$state/redis-restart-witness\"" "$etc/relay/relay.toml"
for leaf in origin-client-ca.pem device-ca.pem device-cert.pem hosted-cert.pem oidc-jwks.json; do
    install -m 640 -g au-relay "host/relay/credentials/$leaf" "$etc/relay/credentials/"
done
for listener in device consumer; do
    install -m 640 -g au-relay "$tls/fullchain.pem" "$etc/relay/operator-supplied/$listener-server-fullchain.pem"
    install -m 600 -o au-relay "$tls/privkey.pem" "$etc/relay/operator-supplied/$listener-server-key.pem"
done
install -m 640 -g au-relay host/relay/redis/redis-ca.pem host/relay/redis/redis-client-cert.pem "$etc/relay/redis/"
install -m 600 -o au-relay host/relay/redis/redis-client-key.pem "$etc/relay/redis/"
install -m 640 -g redis host/relay/redis/redis-ca.pem host/relay/redis/redis-server-cert.pem "$etc/redis/"
install -m 600 -o redis host/relay/redis/redis-server-key.pem "$etc/redis/"
sed -e 's@-file redis-@-file /etc/agentuplink/redis/redis-@' \
    -e 's/^bind 127.0.0.1 ::1$/bind 127.0.0.1 -::1/' host/relay/redis/redis.conf >redis.conf
install -m 640 -g redis redis.conf "$etc/redis/"
for leaf in device-key.pem device-cert-chain.pem viewer-server-roots.pem; do
    install -m 600 -o au-device "host/device/credentials/$leaf" "$etc/device/credentials/"
done
install -m 640 -g au-device host/device/client.toml "$etc/device/"
cat >>"$etc/device/client.toml" <<'EOF'

[supervisor]
ipc_path = "/run/agentuplink-device/supervisor.sock"
EOF

install -m 644 "$src/status.py" "$src/phone-server.cjs" "$bin/"
install -m 644 "$src/phone/index.html" "$src/phone/app.css" "$src/phone/app.js" "$bin/phone/"
install -m 640 -g au-phone "$tls/fullchain.pem" "$etc/phone/"
install -m 600 -o au-phone "$tls/privkey.pem" "$etc/phone/key.pem"
python3 -I - "$DEMO_DOMAIN" >tester.json <<'PY'
import json
from pathlib import Path
import sys
import tomllib

relay = Path("host/relay")
hosted = tomllib.loads((relay / "set-grant.toml").read_text())["grant"]
local = tomllib.loads((relay / "records.toml").read_text())
print(json.dumps({"domain": sys.argv[1], "targets": [
    {"name": "Hosted client", "device": hosted["device"], "service": hosted["service"]},
    {"name": "Local client", "device": local["device"]["id"], "service": local["service"]["id"]},
]}))
PY
install -m 640 -g au-phone tester.json "$etc/phone/"
echo 'demo runtime files installed'

# Each daemon gets only its own identity, paths and network access.
install_unit() {
    service="agentuplink-$1.service"
    cat >"$service"
    cat >>"$service" <<'EOF'
Type=exec
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
PrivateDevices=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
IPAddressDeny=169.254.169.254/32
IPAddressDeny=fd00:ec2::254/128
UMask=0077
LimitCORE=0
Restart=on-failure
KillMode=mixed

[Install]
WantedBy=multi-user.target
EOF
    install -m 644 "$service" /etc/systemd/system/
}

install_unit redis <<'EOF'
[Unit]
Description=Agent Uplink demo catalog (local Redis with mTLS)

[Service]
User=redis
StateDirectory=agentuplink-redis
StateDirectoryMode=0700
WorkingDirectory=/var/lib/agentuplink-redis
Environment=LD_LIBRARY_PATH=/opt/agentuplink/runtime/openssl-3.5.10/lib
Environment=OPENSSL_CONF=/opt/agentuplink/runtime/openssl-3.5.10/ssl/redis.cnf
ExecStart=/usr/bin/redis-server /etc/agentuplink/redis/redis.conf
IPAddressDeny=any
IPAddressAllow=localhost
RestartSec=5
EOF

install_unit status <<'EOF'
[Unit]
Description=Agent Uplink synthetic HTTP service

[Service]
DynamicUser=yes
ExecStart=/usr/bin/python3 -I -B /opt/agentuplink/status.py --hosted
IPAddressDeny=any
IPAddressAllow=localhost
RestartSec=5
EOF

install_unit phone <<'EOF'
[Unit]
Description=Agent Uplink phone tester
After=network-online.target
Wants=network-online.target

[Service]
User=au-phone
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
ExecStart=/opt/agentuplink/runtime/node /opt/agentuplink/phone-server.cjs /etc/agentuplink/phone
RestartSec=5
MemoryMax=160M
EOF

install_unit relay <<'EOF'
[Unit]
Description=Agent Uplink HTTP relay
Wants=network-online.target agentuplink-redis.service
After=network-online.target agentuplink-redis.service
StartLimitIntervalSec=0

[Service]
User=au-relay
StateDirectory=agentuplink-relay
StateDirectoryMode=0700
WorkingDirectory=/etc/agentuplink
ExecStart=/opt/agentuplink/tunnel-relay serve --config relay/relay.toml
TimeoutStopSec=45
SuccessExitStatus=130
RestartSec=10
EOF

install_unit device <<'EOF'
[Unit]
Description=Agent Uplink hosted demo client
Wants=network-online.target agentuplink-status.service agentuplink-relay.service
After=network-online.target agentuplink-status.service agentuplink-relay.service
StartLimitIntervalSec=0

[Service]
User=au-device
RuntimeDirectory=agentuplink-device
RuntimeDirectoryMode=0700
ExecStart=/opt/agentuplink/tunnel-exit-node connect --config /etc/agentuplink/device/client.toml --json
TimeoutStopSec=60
SuccessExitStatus=130
RestartSec=30
RestartPreventExitStatus=2 3 9
EOF

sh "$src/survive-upgrades.sh"
systemd-analyze verify agentuplink-redis.service agentuplink-status.service agentuplink-phone.service
systemctl enable --now agentuplink-redis.service agentuplink-status.service agentuplink-phone.service
sleep 2
for name in redis status phone; do
    systemctl is-active --quiet "agentuplink-$name.service"
    echo "demo $name active"
done
runuser -u au-relay -- env LD_LIBRARY_PATH="$redis_tls/lib" redis-cli --tls -h 127.0.0.1 --cacert "$etc/relay/redis/redis-ca.pem" \
    --cert "$etc/relay/redis/redis-client-cert.pem" --key "$etc/relay/redis/redis-client-key.pem" PING | grep -qx PONG
curl -fsS --noproxy '*' --max-time 5 http://127.0.0.1:19485/status -o /dev/null
curl -fsS --noproxy '*' --max-time 5 --resolve "$DEMO_DOMAIN:443:127.0.0.1" "https://$DEMO_DOMAIN/" -o /dev/null
curl -q -fsS --noproxy '*' --max-time 5 --resolve "$DEMO_DOMAIN:443:127.0.0.1" \
    "https://$DEMO_DOMAIN/api/session" | grep -Fq '"state":"signed_out"'
echo 'demo redis mtls, loopback service and phone https ready'
