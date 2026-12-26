#!/bin/sh
# The relay host's part of scripts/t3-connect/accept.mjs --deployed: a tenant of
# its own, "check", and what may break on the way.  See
# docs/t3-connect-acceptance.md.  Run as root on the demo host.
#
#   begin        add the tenant and invite its two people; prints secrets
#   cloudfront   close every connection that CloudFront has with the relay
#   relay        restart the relay
#   redis        restart Redis
#   reboot       stop the relay and Redis, and start both, as an upgrade did
#   remove       put the second person out
#   end          delete the tenant with its people, machines and addresses
#
# No other tenant is named in here.  All of them share the relay, though: the
# four that break it cut every tenant and the demo off for some seconds.
set -eu
umask 077
test "$(id -u)" = 0

label=check
config=relay/relay.toml
tenant=relay/t3/$label.toml
cd /etc/agentuplink

public() {
    command=$1
    shift
    runuser -u au-relay -- /opt/agentuplink/tunnel-relay public "$command" --config "$config" "$@"
}

case "${1:-}" in
begin)
    if test -e "$tenant"; then
        echo "$tenant is there already; run end first" >&2
        exit 1
    fi
    cat >"$tenant" <<EOF
label = "$label"
name = "Acceptance check"
[passkeys]
[adapter]
kind = "t3-connect"
EOF
    chown au-relay "$tenant"
    public add --tenant "$tenant"
    for person in one two; do public invite --label "$label" --person "$person"; done
    ;;
cloudfront)
    # It opens new ones for the next request.
    ss -K state established "( sport = :${T3_PORT:-9444} )" >/dev/null
    ;;
relay) systemctl restart agentuplink-relay.service ;;
redis) systemctl restart agentuplink-redis.service ;;
reboot)
    systemctl stop agentuplink-relay.service agentuplink-redis.service
    systemctl start agentuplink-redis.service agentuplink-relay.service
    ;;
remove) public remove-person --label "$label" --person two ;;
end)
    public suspend --label "$label"
    public remove --label "$label"
    rm -f "$tenant"
    echo 'left:'
    public list
    ;;
*)
    sed -n '2,16p' "$0" >&2
    exit 2
    ;;
esac
