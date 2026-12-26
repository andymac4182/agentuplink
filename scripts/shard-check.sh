#!/bin/sh
# Ask a shard for an answer the way its customers and their machines do.  Runs
# anywhere, with no access to the shard; see docs/shards.md.
#
#   sh scripts/shard-check.sh RELAY_NAME CUSTOMER [ORIGIN]
#
# RELAY_NAME is the shard's public.relay_name, or relay.DOMAIN without one.
# CUSTOMER is the address of a customer on this shard, such as
# andy.t3.example.com.  Either may end in a port.  With ORIGIN, such as
# origin.syd1.shards.example.com:9444, it also sees that the shard answers
# nobody but its front.
#
# A shard without nested_addresses needs the older form of a machine's name:
# MACHINE=none--andy.t3.example.com
set -u
relay=${1:?name the address machines connect to}
customer=${2:?name the address of a customer}
origin=${3:-}
machine=${MACHINE:-none.$customer}
failed=0

ask() {
    want=$1
    what=$2
    shift 2
    # Seconds, because a front may still be on its way to where this runs.
    got=$(curl -q -s --max-time 15 -o /dev/null -w '%{http_code}' "$@")
    if [ "$got" = "$want" ]; then
        echo "ok   $what"
    else
        echo "FAIL $what: $got instead of $want"
        failed=1
    fi
}

ask 101 'machines can open a WebSocket' --http1.1 \
    -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' \
    -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
    -H 'Sec-WebSocket-Protocol: agent-tunnel.control.v1+keyproof' \
    "https://$relay/v1/tunnel/control"
ask 200 'the customer is served' "https://$customer/health"
ask 200 'forged addresses and forwarding headers change nothing' \
    -H 'X-Forwarded-For: 127.0.0.1' -H 'X-Forwarded-Host: evil.invalid' "https://$customer/health"
ask 503 'a machine that is not connected is away' "https://$machine/"
if [ -n "$origin" ]; then
    ask 000 'the shard answers nobody but its front' -k "https://$origin/health"
fi
exit "$failed"
