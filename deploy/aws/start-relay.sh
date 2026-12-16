#!/bin/sh
# First activation only. A failed or ambiguous catalog write must be
# reconciled by the operator. This script never resets an incarnation.
set -eu
umask 077
test "$(id -u)" = 0
: "${DEMO_DOMAIN:?supply the issued hostname}"
case "$DEMO_DOMAIN" in *[!a-z0-9.-]*|.*|*..*) exit 1 ;; esac
root=/root/agentuplink-setup
bin=/opt/agentuplink
test -s "$bin/source-sha"
test ! -e "$root/activation-started"
systemctl is-active --quiet agentuplink-redis.service
systemd-analyze verify agentuplink-relay.service agentuplink-device.service
cd /etc/agentuplink
relay() {
    op=$1
    shift
    runuser -u au-relay -- "$bin/tunnel-relay" "$op" --config relay/relay.toml "$@"
}
plan() {
    relay provision-catalog --records relay/records.toml "$@"
    for change in add-device add-service set-grant; do
        relay "$change" --records "relay/$change.toml" "$@"
    done
}
relay check-serve-config >/dev/null
plan --dry-run >/dev/null
echo 'demo verified config and catalog inputs'
mkdir "$root/activation-started"
relay activate-first-incarnation >"$root/activation-started/activation.log" 2>&1
echo 'demo first incarnation active'
plan >"$root/activation-started/catalog.log" 2>&1
touch "$root/activation-started/catalog-ready"
echo 'demo catalog ready'
systemctl enable --now agentuplink-relay.service
curl -q -fsS --noproxy '*' --max-time 5 --retry 8 --retry-connrefused \
    --retry-delay 2 --resolve "$DEMO_DOMAIN:8443:127.0.0.1" \
    "https://$DEMO_DOMAIN:8443/readyz" -o /dev/null
echo 'demo relay https ready'
systemctl enable --now agentuplink-device.service
systemctl is-active --quiet agentuplink-device.service
echo 'demo hosted device started'
