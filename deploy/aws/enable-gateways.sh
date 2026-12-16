#!/usr/bin/env bash
# Attach two independent Envoy paths to an already paired demo. Catalog writes
# are never automatically repeated. Retain the original IDs on any ambiguity.
set -euo pipefail
umask 077
[[ $(id -u) == 0 && $(uname -m) == aarch64 ]]
root=/root/agentuplink-setup
src=$root/source/deploy/aws
etc=/etc/agentuplink
bin=/opt/agentuplink
stage=$root/gateway-profiles
commit=$root/gateway-started
records=$etc/relay/gateway

fail() { printf 'gateway setup: %s\n' "$*" >&2; exit 1; }
[[ $# == 0 ]] || fail 'expected no arguments'
[[ -f $root/replica-started/catalog-ready && -f $root/replica-started/services-ready ]]
[[ ! -e $commit && ! -L $commit ]] || fail 'check previous gateway catalog results before continuing'
[[ ! -e $etc/phone/gateway.json && -f $etc/phone/workload-key.pem ]]
[[ ! -e $records && ! -L $records && ! -e $stage && ! -L $stage ]] || fail 'review the previous gateway staging directory'
for unit in relay device replica phone envoy@1 envoy@2 workloads@1 workloads@2; do
  systemctl is-active --quiet "agentuplink-$unit.service"
done
cd "$etc"
python3 -I -B "$src/prepare-gateways.py" --etc "$etc" --out "$stage"
install -d -m 750 -o root -g au-relay "$records"
for record in "$stage"/{add-service,set-grant}-*.toml; do
  install -m 640 -o root -g au-relay "$record" "$records/"
done

# Preserve profile-relative paths for each user's real config parser.
stage_profile() {
  local role=$1 folder=$2 source=$3
  install -m 640 -o root -g "au-$role" "$stage/$source" "$folder/gateway-next.toml"
  runuser -u "au-$role" -- "$bin/tunnel-exit-node" config check \
    --config "$folder/gateway-next.toml" >/dev/null
}
stage_profile device "$etc/device" primary.toml
stage_profile replica "$etc/replica/device" replica.toml

catalog() {
  local mode=$1 action node service file
  local -a extra=()
  if [[ $mode == plan ]]; then extra+=(--dry-run); fi
  for action in add-service set-grant; do
    for node in a b; do
      for service in orders reports; do
        file="$action-$node-$service.toml"
        runuser -u au-relay -- "$bin/tunnel-relay" "$action" --config relay/relay.toml \
          --records "relay/gateway/$file" "${extra[@]}" >"$stage/$mode-$file.log" 2>&1 ||
          fail "$mode failed on $file, inspect private logs and reconcile before retrying"
        if [[ $mode == apply ]]; then touch "$commit/$file.done"; fi
      done
    done
  done
}
catalog plan
install -m 644 -o root -g root "$src/live-status.py" "$bin/live-status.py"
install -m 644 -o root -g root "$src/agentuplink-live@.service" /etc/systemd/system/
systemctl daemon-reload
systemd-analyze verify agentuplink-live@device.service agentuplink-live@replica.service
systemctl enable --now agentuplink-live@device.service agentuplink-live@replica.service

# Read status through each role's Unix socket. Never print the session or key.
wait_ready() {
  local role=$1 folder=$2
  for _ in {1..45}; do
    if runuser -u "au-$role" -- "$bin/tunnel-exit-node" status \
       --config "$folder/client.toml" --json 2>/dev/null |
       python3 -I -B -c 'import json,sys
d=json.load(sys.stdin)
sys.exit(0 if d["ok"] is True and d["result"]["state"]=="ready" else 1)' 2>/dev/null; then
      return 0
    fi
    sleep 2
  done
  fail "$role did not become ready, stop the rollout and inspect its state"
}
wait_ready device "$etc/device"
wait_ready replica "$etc/replica/device"
mkdir "$commit"
catalog apply
touch "$commit/catalog-ready"
echo 'demo gateway catalog ready'

# Only expose the new choices to the caller once both exit nodes are ready.
switch_profile() {
  local role=$1 folder=$2
  install -m 600 -o root -g root "$folder/client.toml" "$commit/$role.before.toml"
  mv -f "$folder/gateway-next.toml" "$folder/client.toml"
  systemctl restart "agentuplink-$role.service"
  wait_ready "$role" "$folder"
  systemctl is-active --quiet "agentuplink-live@$role.service"
  touch "$commit/$role.ready"
}
switch_profile device "$etc/device"
switch_profile replica "$etc/replica/device"
install -m 640 -o root -g au-phone "$stage/gateway.json" "$etc/phone/gateway.json"
systemctl restart agentuplink-phone.service
systemctl is-active --quiet agentuplink-phone.service
touch "$commit/services-ready"
echo 'demo gateway services ready'
