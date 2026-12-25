#!/bin/sh
# survive-upgrades.sh writes the two files, twice the same, and the relay's
# limit is above what the relay says it can need.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
run() { SURVIVE_UPGRADES_ROOT=$root sh "$here/survive-upgrades.sh" >/dev/null; }
if [ "$(id -u)" != 0 ]; then
    # The script insists on root; check that, then run its body as written.
    if run 2>/dev/null; then echo 'ran without root' >&2; exit 1; fi
    # shellcheck disable=SC2016
    sed '/^test "\$(id -u)" = 0$/d' "$here/survive-upgrades.sh" >"$root/script.sh"
    run() { SURVIVE_UPGRADES_ROOT=$root sh "$root/script.sh" >/dev/null; }
fi
run
first=$(cat "$root/etc/needrestart/conf.d/50-agentuplink.conf" \
    "$root/etc/systemd/system/agentuplink-relay.service.d/50-survive-upgrades.conf")
run
test "$first" = "$(cat "$root/etc/needrestart/conf.d/50-agentuplink.conf" \
    "$root/etc/systemd/system/agentuplink-relay.service.d/50-survive-upgrades.conf")"
unit=$root/etc/systemd/system/agentuplink-relay.service.d/50-survive-upgrades.conf
grep -qx 'StartLimitIntervalSec=0' "$unit"
limit=$(sed -n 's/^LimitNOFILE=//p' "$unit")
test "$limit" -ge 2216
grep -q 'agentuplink-redis' "$root/etc/needrestart/conf.d/50-agentuplink.conf"
if command -v perl >/dev/null; then
    perl -e 'our %nrconf; do $ARGV[0] or die "did not load: $@ $!"; my ($k) = keys %{$nrconf{override_rc}};
        "agentuplink-redis.service" =~ $k or die "no match"; "agentuplink-relay.service" =~ $k and die "too wide";' \
        "$root/etc/needrestart/conf.d/50-agentuplink.conf"
fi
grep -q 'survive-upgrades.sh' "$here/install-services.sh"
echo 'ok survive-upgrades'
