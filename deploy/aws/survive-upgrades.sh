#!/bin/sh
# Keep the demo serving across an automatic package upgrade.  Run as root on
# the demo host; safe to run again.  install-services.sh runs it for a new
# host.  It restarts nothing: the open-file limit applies from the relay's
# next start.
#
# Why: on 24 December 2026 an upgrade of libc made needrestart restart every
# service.  Redis came back with a new run identifier, the relay refused it
# five times in a minute and systemd stopped trying.  Nothing served for two
# days.
#
#   1. needrestart leaves Redis alone.  A relay that keeps running takes a
#      restarted Redis up again (redis_restart_continuity_seconds), and a
#      relay that restarts finds the Redis it knew.  Both at once is the case
#      to avoid.  Redis then keeps the old library until someone restarts it
#      on purpose, with the relay running.
#   2. systemd never gives up on the relay.  A refusal that someone has to
#      clear ends as soon as they have, with no second command to remember.
#   3. The relay may hold the 2,216 descriptors it says it can need.
set -eu
umask 022
test "$(id -u)" = 0
root=${SURVIVE_UPGRADES_ROOT:-}

install -d -m 755 "$root/etc/needrestart/conf.d" "$root/etc/systemd/system/agentuplink-relay.service.d"
cat >"$root/etc/needrestart/conf.d/50-agentuplink.conf" <<'CONF'
# From deploy/aws/survive-upgrades.sh.  0: never restart it automatically.
$nrconf{override_rc}{qr(^agentuplink-redis\.service$)} = 0;
1;
CONF
cat >"$root/etc/systemd/system/agentuplink-relay.service.d/50-survive-upgrades.conf" <<'CONF'
# From deploy/aws/survive-upgrades.sh.
[Unit]
StartLimitIntervalSec=0

[Service]
LimitNOFILE=4096
CONF
if test -z "$root"; then
    perl -c /etc/needrestart/conf.d/50-agentuplink.conf 2>/dev/null
    systemctl daemon-reload
fi
echo 'demo services will survive an automatic upgrade'
