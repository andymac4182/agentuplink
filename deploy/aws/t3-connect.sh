#!/bin/sh
# T3 Connect on the existing demo host.  See t3-connect.md, which says when to
# run each command and what to check.  Run as root in /root/agentuplink-setup.
#
#   backup       copy the relay's programs, configuration and catalog
#   certificate  get the wildcard certificate by DNS challenge, and keep it renewed
#   enable       add [public] to the relay and restart it
#   disable      take [public] out again and restart the relay
#   restore DIR  put the programs and configuration of a backup back
set -eu
umask 077
test "$(id -u)" = 0
cd /root/agentuplink-setup

bin=/opt/agentuplink
etc=/etc/agentuplink/relay
config=$etc/relay.toml
t3=$etc/t3
port=${T3_PORT:-9444}
renewal=agentuplink-t3-certificate
state=/var/lib/agentuplink-relay
wide='http_open_|http_window_|max_streams_|max_pending_|max_queue_'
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
    # What `enable` added is between markers, at the top and at the end.
    sed '/^# t3-connect begin$/,/^# t3-connect end$/d' "$1"
}

# Certbot keeps these with the certificate, so every renewal does the same.
hook() {
    echo "/usr/bin/env DEMO_DOMAIN=$T3_DOMAIN DEMO_ZONE=$DEMO_ZONE /usr/bin/python3 $PWD/challenge.py $1"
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
    case "${DEMO_ZONE:?set the hosted zone ID}" in *[!A-Z0-9]*) echo 'bad zone' >&2; exit 1 ;; esac
    live=/etc/letsencrypt/live/$T3_DOMAIN
    install -d -m 700 -o au-relay -g au-relay "$t3" "$t3/secrets"
    # The relay reads both files again within an hour.
    copy="/usr/bin/install -m 600 -o au-relay $live/fullchain.pem $live/privkey.pem $t3/"
    # With the account this host already has.  Whoever runs the demo accepted
    # the certificate authority's terms for it.
    certbot certonly --non-interactive \
        --manual --preferred-challenges dns --keep-until-expiring --cert-name "$T3_DOMAIN" \
        --manual-auth-hook "$(hook CREATE)" --manual-cleanup-hook "$(hook DELETE)" \
        --deploy-hook "$copy" \
        --key-type ecdsa --elliptic-curve secp256r1 -d "*.$T3_DOMAIN" >t3-issue.log 2>&1 || {
        echo 'issuing failed; see t3-issue.log' >&2
        exit 12
    }
    # CloudFront refuses the relay when this name or the chain is wrong.
    openssl verify -purpose sslserver -verify_hostname "t3-origin.$T3_DOMAIN" \
        -untrusted "$live/chain.pem" "$live/cert.pem" >/dev/null
    $copy
    # Of this certificate alone: certbot's own timer is off on this host, and
    # would try the demo's, which nothing here may renew.
    cat >"/etc/systemd/system/$renewal.service" <<EOF
[Unit]
Description=Renew the T3 Connect certificate when it is due
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/certbot renew --quiet --cert-name $T3_DOMAIN
EOF
    cat >"/etc/systemd/system/$renewal.timer" <<EOF
[Unit]
Description=Look daily whether the T3 Connect certificate is due

[Timer]
OnCalendar=daily
RandomizedDelaySec=6h
Persistent=true

[Install]
WantedBy=timers.target
EOF
    chmod 644 "/etc/systemd/system/$renewal.service" "/etc/systemd/system/$renewal.timer"
    systemctl daemon-reload
    systemctl enable --now "$renewal.timer"
    openssl x509 -enddate -noout -in "$live/cert.pem"
    ;;
enable)
    domains
    test -s "$t3/fullchain.pem"
    "$bin/tunnel-relay" --help | grep -q 'public COMMAND' || {
        echo 'the installed relay has no T3 Connect; run install-release.sh first' >&2
        exit 1
    }
    case "${T3_ORIGIN_PIN:?set what t3-origin.sh printed}" in *[!0-9a-f]*) echo 'bad pin' >&2; exit 1 ;; esac
    printf '%s' "${T3_ORIGIN_CA:?set what t3-origin.sh printed}" | openssl base64 -d -A >"$t3/.origin-ca.new"
    openssl x509 -noout -in "$t3/.origin-ca.new"
    chown au-relay "$t3/.origin-ca.new"
    mv -f "$t3/.origin-ca.new" "$t3/origin-client-ca.pem"
    # The relay may write nowhere but there.  It keeps a proof there that a Redis
    # which restarted with it is still its own, and starts until that works.
    install -d -m 700 -o au-relay -g au-relay "$state"
    dropin=/etc/systemd/system/agentuplink-relay.service.d
    install -d -m 755 "$dropin"
    cat >"$dropin/state.conf" <<EOF
[Unit]
StartLimitIntervalSec=0

[Service]
StateDirectory=${state##*/}
StateDirectoryMode=0700
EOF
    chmod 644 "$dropin/state.conf"
    systemctl daemon-reload
    new=$config.new
    {
        # A key of the relay itself has to stand before every table.
        cat <<EOF
# t3-connect begin
max_devices_per_user = 64
EOF
        # Without it, a relay whose Redis restarts is down until someone rebinds
        # the namespace.
        without_t3 "$config" | grep -q '^redis_restart_continuity_seconds' ||
            echo 'redis_restart_continuity_seconds = 5'
        # Nor does it start after Redis did, as after a reboot.  A release from
        # before 59c81b64 does not know this one.
        if grep -q redis_restart_witness_path "$bin/tunnel-relay" &&
            ! without_t3 "$config" | grep -q '^redis_restart_witness_path'; then
            echo "redis_restart_witness_path = \"$state/redis-restart-witness\""
        fi
        # A machine far away moves 128 KiB a round trip without these.  A relay
        # with nothing but public addresses has them by itself.
        without_t3 "$config" | grep -Eq "^($wide)" || cat <<EOF
http_open_profile = "small-256"
http_open_reservations = true
http_window_kib = 1024
http_window_large_pool = true
max_streams_per_device = 256
max_pending_operations = 512
max_pending_operations_per_owner = 256
max_queue_messages = 512
max_queue_bytes = 67108864
EOF
        echo '# t3-connect end'
        without_t3 "$config"
        cat <<EOF
# t3-connect begin
[public]
domain = "$T3_DOMAIN"
bind = "0.0.0.0:$port"
tls_cert_chain = "$t3/fullchain.pem"
tls_private_key = "$t3/privkey.pem"
state_dir = "$t3"
[public.cloudfront]
origin_client_ca = "$t3/origin-client-ca.pem"
origin_client_spki_sha256 = ["$T3_ORIGIN_PIN"]
# t3-connect end
EOF
    } >"$new"
    put_config "$new"
    relay public init --config "$config"
    restart
    # Only CloudFront gets further than the handshake.
    if curl -q -sk --noproxy '*' --max-time 5 -o /dev/null "https://127.0.0.1:$port/health"; then
        echo 'the listener answers without a client certificate' >&2
        exit 1
    fi
    printf '' | openssl s_client -connect "127.0.0.1:$port" -servername "t3-origin.$T3_DOMAIN" \
        -verify_return_error -verify_hostname "t3-origin.$T3_DOMAIN" 2>&1 | grep -q 'Verify return code: 0'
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
