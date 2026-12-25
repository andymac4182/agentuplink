#!/bin/sh
# Ask T3 Connect on the demo for an answer the way everybody does, through
# CloudFront.  Runs anywhere, with no AWS access; see t3-connect.md.
#
#   T3_DOMAIN=t3.agentuplink.dev RELAY_IPV4=... sh t3-connect-check.sh TENANT
set -u
: "${T3_DOMAIN:?set the domain of the t3-connect stack}" "${RELAY_IPV4:?set the RelayIPv4 output of the demo stack}"
tenant=${1:?name a tenant}
port=${T3_PORT:-9444}
failed=0

ask() {
    want=$1
    what=$2
    shift 2
    # Seconds, because a distribution may still be on its way to this edge.
    got=$(curl -q -s --max-time 15 -o /dev/null -w '%{http_code}' "$@")
    if [ "$got" = "$want" ]; then
        echo "ok   $what"
    else
        echo "FAIL $what: $got instead of $want"
        failed=1
    fi
}

ask 200 'the tenant answers' "https://$tenant.$T3_DOMAIN/health"
ask 421 'a name without a tenant is nobody' "https://none.$T3_DOMAIN/health"
ask 530 'a machine that is not connected is down, in the words T3 Code knows' \
    "https://t3-00000000-0000000000000000.$T3_DOMAIN/"
ask 200 'forged addresses and forwarding headers change nothing' \
    -H 'X-Forwarded-For: 127.0.0.1' -H 'X-Forwarded-Host: evil.invalid' "https://$tenant.$T3_DOMAIN/health"
ask 000 'the relay itself answers nobody else' -k \
    --resolve "$tenant.$T3_DOMAIN:$port:$RELAY_IPV4" "https://$tenant.$T3_DOMAIN:$port/health"
got=$(curl -q -s --http1.1 --max-time 15 -o /dev/null -w '%{http_code}' \
    -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' \
    -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
    -H 'Sec-WebSocket-Protocol: agent-tunnel.control.v1+keyproof' \
    "https://relay.$T3_DOMAIN/v1/tunnel/control")
case "$got" in
101) echo 'ok   machines can open a WebSocket' ;;
*) echo "FAIL machines can open a WebSocket: $got instead of 101"; failed=1 ;;
esac
exit "$failed"
