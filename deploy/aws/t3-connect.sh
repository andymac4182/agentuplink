#!/bin/sh
# T3 Connect on the existing demo host.  See t3-connect.md, which says when to
# run each command and what to check.  Run as root in /root/agentuplink-setup.
#
#   backup       copy the relay's programs, configuration and catalog
#   certificate  get or renew the wildcard certificate, by DNS challenge
#   enable       add [t3_connect] to the relay and restart it
#   disable      take [t3_connect] out again and restart the relay
#   restore DIR  put the programs and configuration of a backup back
set -eu
umask 077
test "$(id -u)" = 0
cd /root/agentuplink-setup

bin=/opt/agentuplink
etc=/etc/agentuplink/relay
config=$etc/relay.toml
t3=$etc/t3
port=${T3_PORT:-8444}
programs='tunnel-relay tunnel-exit-node tunnel-deadman source-sha'

domains() {
    : "${T3_DOMAIN:?set the domain of the t3-connect stack}" "${DEMO_DOMAIN:?set the demo hostname}"
    for name in "$T3_DOMAIN" "$DEMO_DOMAIN"; do
        case "$name" in *[!a-z0-9.-]*|.*|*..*) echo 'bad name' >&2; exit 1 ;; esac
    done
}

relay() {
    # As the service: same user, directory and relative paths.
    (cd /etc/agentuplink && runuser -u au-relay -- "$bin/tunnel-relay" "$@")
}

restart() {
    systemctl restart agentuplink-relay.service
    curl -q -fsS --noproxy '*' --max-time 5 --retry 15 --retry-all-errors --retry-delay 2 \
        --resolve "$DEMO_DOMAIN:8443:127.0.0.1" "https://$DEMO_DOMAIN:8443/readyz" -o /dev/null
    echo 'demo relay ready'
}

without_t3() {
    # The table is the last thing in the file, between two markers.
    sed '/^# t3-connect begin$/,/^# t3-connect end$/d' "$1"
}

put_config() {
    chgrp au-relay "$1"
    chmod 640 "$1"
    relay check-serve-config --config "$1" >/dev/null
    mv -f "$1" "$config"
}

case "${1:-}" in
backup)
    dir=$PWD/t3-backup-$(date -u +%Y%m%dT%H%M%SZ)
    mkdir "$dir" "$dir/bin"
    for file in $programs; do cp -p "$bin/$file" "$dir/bin/"; done
    cp -a /etc/agentuplink/relay "$dir/relay"
    # A copy as a replica gets it: complete, and Redis keeps running.
    LD_LIBRARY_PATH=$bin/runtime/openssl-3.5.10/lib redis-cli --tls -h 127.0.0.1 \
        --cacert "$etc/redis/redis-ca.pem" --cert "$etc/redis/redis-client-cert.pem" \
        --key "$etc/redis/redis-client-key.pem" --rdb "$dir/catalog.rdb" >"$dir/redis.log" 2>&1
    redis-check-rdb "$dir/catalog.rdb" >>"$dir/redis.log"
    (cd "$dir" && find . -type f ! -name SHA256SUMS -exec sha256sum {} + >SHA256SUMS)
    echo "backup in $dir"
    ;;
certificate)
    domains
    : "${DEMO_ZONE:?set the hosted zone ID}"
    # With the account this host already has.  Whoever runs the demo accepted
    # the certificate authority's terms for it.
    DEMO_DOMAIN=$T3_DOMAIN certbot certonly --non-interactive \
        --manual --preferred-challenges dns --keep-until-expiring --cert-name "$T3_DOMAIN" \
        --manual-auth-hook '/usr/bin/python3 /root/agentuplink-setup/challenge.py CREATE' \
        --manual-cleanup-hook '/usr/bin/python3 /root/agentuplink-setup/challenge.py DELETE' \
        --key-type ecdsa --elliptic-curve secp256r1 -d "*.$T3_DOMAIN" >t3-issue.log 2>&1 || {
        echo 'issuing failed; see t3-issue.log' >&2
        exit 12
    }
    live=/etc/letsencrypt/live/$T3_DOMAIN
    openssl verify -purpose sslserver -verify_hostname "home.$T3_DOMAIN" \
        -untrusted "$live/chain.pem" "$live/cert.pem" >/dev/null
    install -d -m 700 -o au-relay -g au-relay "$t3" "$t3/secrets"
    # The relay reads both within an hour of a renewal.
    install -m 600 -o au-relay "$live/fullchain.pem" "$live/privkey.pem" "$t3/"
    openssl x509 -enddate -noout -in "$live/cert.pem"
    ;;
enable)
    domains
    test -s "$t3/fullchain.pem"
    "$bin/tunnel-relay" --help | grep -q 't3-connect COMMAND' || {
        echo 'the installed relay has no T3 Connect; run install-release.sh first' >&2
        exit 1
    }
    new=$config.new
    without_t3 "$config" >"$new"
    cat >>"$new" <<EOF
# t3-connect begin
[t3_connect]
domain = "$T3_DOMAIN"
bind = "0.0.0.0:$port"
public_port = $port
tls_cert_chain = "$t3/fullchain.pem"
tls_private_key = "$t3/privkey.pem"
state_dir = "$t3"
# t3-connect end
EOF
    put_config "$new"
    relay t3-connect init --config "$config"
    restart
    # Nobody is at a name without a tenant, which only T3 Connect says.
    answer=$(curl -q -sS --noproxy '*' --max-time 5 -o /dev/null -w '%{http_code}' \
        --resolve "none.$T3_DOMAIN:$port:127.0.0.1" "https://none.$T3_DOMAIN:$port/health")
    test "$answer" = 421
    echo 'demo T3 Connect ready'
    ;;
disable)
    domains
    without_t3 "$config" >"$config.new"
    put_config "$config.new"
    restart
    ;;
restore)
    domains
    dir=${2:?name the backup directory}
    (cd "$dir" && sha256sum --check --quiet SHA256SUMS)
    # The catalog stays: an older relay leaves T3 Connect's records alone.
    for file in $programs; do
        cp -p "$dir/bin/$file" "$bin/.$file.old"
        mv -f "$bin/.$file.old" "$bin/$file"
    done
    cp -p "$dir/relay/relay.toml" "$config.new"
    put_config "$config.new"
    restart
    for unit in agentuplink-device agentuplink-replica; do
        systemctl try-restart "$unit.service"
    done
    ;;
*)
    sed -n '2,11p' "$0" >&2
    exit 2
    ;;
esac
