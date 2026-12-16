#!/usr/bin/env bash
# Install the two loopback-only Envoy gateways used by the AWS demo.
#
# Run from the repository root as root on the dedicated Ubuntu Arm64 host.
# `--render-dir DIR` is intentionally side-effect-free outside DIR and is used
# by the offline renderer tests; it does not download, install, or contact
# systemd.
set -Eeuo pipefail
umask 077

readonly ENVOY_VERSION='1.40.2'
readonly ENVOY_URL="https://github.com/envoyproxy/envoy/releases/download/v${ENVOY_VERSION}/envoy-${ENVOY_VERSION}-linux-aarch_64"
readonly ENVOY_SHA256='b9d6d1e06dd5838a3506de9f4deebad3de9a2ce6cadb87cd76222ca286213baf'
readonly ENVOY_DEST='/opt/agentuplink/gateway/envoy'
readonly SERVICES_DEST='/opt/agentuplink/gateway/services.cjs'
readonly CONFIG_ROOT='/etc/agentuplink/gateway'
readonly PHONE_ROOT='/etc/agentuplink/phone'
readonly WORKLOAD_KEY='/etc/agentuplink/phone/workload-key.pem'
readonly WORKLOAD_PUBLIC='/etc/agentuplink/gateway/workload-public.pem'
readonly UNIT_ROOT='/etc/systemd/system'

render_dir=''
if [[ "${1:-}" == '--render-dir' ]]; then
    if [[ $# -ne 2 || -z ${2:-} ]]; then
        printf 'usage: %s [--render-dir DIRECTORY]\n' "$0" >&2
        exit 2
    fi
    render_dir=$2
elif [[ $# -ne 0 ]]; then
    printf 'usage: %s [--render-dir DIRECTORY]\n' "$0" >&2
    exit 2
fi

repo=$(pwd -P)
source_root="$repo/examples/envoy"
source_config="$source_root/envoy.yaml"
source_services="$source_root/services.cjs"

fail() {
    printf 'gateway runtime: %s\n' "$*" >&2
    exit 1
}

require_sources() {
    [[ -s $source_config ]] || fail "missing verified Envoy source: $source_config"
    [[ -s $source_services ]] || fail "missing verified service source: $source_services"
    grep -Fq 'orders.demo.internal' "$source_config" || fail 'Envoy source is missing the orders virtual host'
    grep -Fq 'reports.demo.internal' "$source_config" || fail 'Envoy source is missing the reports virtual host'
    grep -Fq 'envoy.filters.http.ext_authz' "$source_config" || fail 'Envoy source is missing ext_authz'
}

write_rendered() {
    local destination=$1
    local temporary
    [[ ! -L $destination ]] || fail "refusing to replace symlink: $destination"
    temporary=$(mktemp "${destination}.tmp.XXXXXX")
    if ! cat >"$temporary"; then
        rm -f -- "$temporary"
        return 1
    fi
    chmod 0644 "$temporary"
    mv -f -- "$temporary" "$destination"
}

render_envoy_config() {
    local profile=$1
    local listener=$2
    local authz=$3
    local orders=$4
    local reports=$5
    local destination=$6
    local temporary

    [[ ! -L $destination ]] || fail "refusing to replace symlink: $destination"
    temporary=$(mktemp "${destination}.tmp.XXXXXX")
    if ! sed \
        -e 's/address: 0.0.0.0/address: 127.0.0.1/g' \
        -e "s/10000/${listener}/g" \
        -e "s/9191/${authz}/g" \
        -e "s/8081/${orders}/g" \
        -e "s/8082/${reports}/g" \
        "$source_config" >"$temporary"; then
        rm -f -- "$temporary"
        return 1
    fi
    chmod 0644 "$temporary"
    mv -f -- "$temporary" "$destination"
    printf 'gateway runtime: rendered Envoy profile %s\n' "$profile"
}

render_units() {
    local destination=$1
    mkdir -p -- "$destination"
    write_rendered "$destination/agentuplink-workloads@.service" <<'UNIT'
[Unit]
Description=Agent Uplink synthetic workload services (profile %i)
Wants=network-online.target
After=network-online.target
PartOf=agentuplink-envoy@%i.service

[Service]
Type=exec
DynamicUser=yes
WorkingDirectory=/opt/agentuplink/gateway
ExecStart=/opt/agentuplink/runtime/node /opt/agentuplink/gateway/services.cjs /etc/agentuplink/gateway/workload-public.pem %i
Restart=on-failure
RestartSec=2s
TimeoutStopSec=10s
MemoryHigh=48M
MemoryMax=64M
TasksMax=32
LimitNOFILE=1024
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectKernelLogs=yes
ProtectClock=yes
ProtectHostname=yes
PrivateDevices=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
LockPersonality=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
IPAddressDeny=any
IPAddressAllow=localhost
InaccessiblePaths=/etc/agentuplink/phone /root /home
ReadOnlyPaths=/opt/agentuplink/gateway /etc/agentuplink/gateway
UMask=0077
LimitCORE=0
OOMPolicy=stop
KillMode=mixed
StandardOutput=journal
StandardError=journal
LogRateLimitIntervalSec=30s
LogRateLimitBurst=100

[Install]
WantedBy=multi-user.target
UNIT

    write_rendered "$destination/agentuplink-envoy@.service" <<'UNIT'
[Unit]
Description=Agent Uplink Envoy gateway (profile %i)
Wants=network-online.target
Requires=agentuplink-workloads@%i.service
After=network-online.target agentuplink-workloads@%i.service
PartOf=agentuplink-workloads@%i.service

[Service]
Type=exec
DynamicUser=yes
WorkingDirectory=/opt/agentuplink/gateway
ExecStart=/opt/agentuplink/gateway/envoy --config-path /etc/agentuplink/gateway/envoy-%i.yaml --disable-hot-restart --concurrency 1 --log-level error
Restart=on-failure
RestartSec=2s
TimeoutStopSec=10s
MemoryHigh=96M
MemoryMax=128M
TasksMax=64
LimitNOFILE=4096
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectKernelLogs=yes
ProtectClock=yes
ProtectHostname=yes
PrivateDevices=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
LockPersonality=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
IPAddressDeny=any
IPAddressAllow=localhost
InaccessiblePaths=/etc/agentuplink/phone /root /home
ReadOnlyPaths=/opt/agentuplink/gateway /etc/agentuplink/gateway
UMask=0077
LimitCORE=0
OOMPolicy=stop
KillMode=mixed
StandardOutput=journal
StandardError=journal
LogRateLimitIntervalSec=30s
LogRateLimitBurst=100

[Install]
WantedBy=multi-user.target
UNIT
}

require_sources

if [[ -n $render_dir ]]; then
    mkdir -p -- "$render_dir"
    render_envoy_config 1 10000 9191 8081 8082 "$render_dir/envoy-1.yaml"
    render_envoy_config 2 10001 9291 8181 8182 "$render_dir/envoy-2.yaml"
    render_units "$render_dir"
    exit 0
fi

[[ $(id -u) -eq 0 ]] || fail 'the installer must run as root'
[[ $(uname -m) == 'aarch64' ]] || fail 'the gateway runtime is pinned to Linux aarch64'
for command in chown cmp cut curl grep install mktemp openssl sha256sum stat systemctl systemd-analyze; do
    command -v "$command" >/dev/null 2>&1 || fail "required command is unavailable: $command"
done
[[ $(/opt/agentuplink/runtime/node -p 'process.versions.node.split(".")[0]') == '26' ]] || fail 'install the pinned Node.js 26 runtime first'
/opt/agentuplink/runtime/node --check "$source_services" >/dev/null 2>&1 || fail 'services.cjs failed Node syntax validation'
getent group au-phone >/dev/null 2>&1 || fail 'the existing au-phone group is required'

if [[ -e $WORKLOAD_KEY || -L $WORKLOAD_KEY ]]; then
    [[ -f $WORKLOAD_KEY && ! -L $WORKLOAD_KEY ]] || fail 'workload private key must be a regular file'
else
    [[ ! -L $PHONE_ROOT ]] || fail 'the phone credential directory must not be a symlink'
    install -d -o root -g au-phone -m 0750 "$PHONE_ROOT"
fi
[[ ! -L $CONFIG_ROOT ]] || fail 'the gateway configuration directory must not be a symlink'
[[ ! -L /opt/agentuplink/gateway ]] || fail 'the gateway binary directory must not be a symlink'
install -d -o root -g root -m 0755 "$CONFIG_ROOT"
install -d -o root -g root -m 0755 /opt/agentuplink/gateway

temporary_root=$(mktemp -d /tmp/agentuplink-gateway.XXXXXXXX)
cleanup() {
    rm -rf -- "$temporary_root"
}
trap cleanup EXIT

validate_rsa_private_key() {
    [[ -f $WORKLOAD_KEY && ! -L $WORKLOAD_KEY ]] || fail 'workload private key is not a regular file'
    [[ $(stat -c '%u' "$WORKLOAD_KEY") == 0 ]] || fail 'workload private key is not root-owned'
    [[ $(stat -c '%G' "$WORKLOAD_KEY") == 'au-phone' ]] || fail 'workload private key group is not au-phone'
    [[ $(stat -c '%a' "$WORKLOAD_KEY") == 640 ]] || fail 'workload private key mode must be 0640'
    openssl pkey -in "$WORKLOAD_KEY" -check -noout >/dev/null 2>&1 ||
        fail 'workload private key failed validation'
    local public_candidate="$temporary_root/workload-public-derived.pem"
    openssl pkey -in "$WORKLOAD_KEY" -pubout -out "$public_candidate" >/dev/null 2>&1 ||
        fail 'workload private key could not produce a public key'
    openssl rsa -pubin -in "$public_candidate" -text -noout 2>/dev/null |
        grep -Fq 'Public-Key: (2048 bit)' || fail 'workload key must be RSA 2048'
}

if [[ ! -e $WORKLOAD_KEY && ! -L $WORKLOAD_KEY ]]; then
    workload_candidate="$temporary_root/workload-key.pem"
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$workload_candidate" \
        >/dev/null 2>&1 || fail 'could not generate the synthetic workload key'
    chmod 0640 "$workload_candidate"
    chown root:au-phone "$workload_candidate"
    if ! ln -- "$workload_candidate" "$WORKLOAD_KEY" 2>/dev/null; then
        [[ -e $WORKLOAD_KEY || -L $WORKLOAD_KEY ]] || fail 'could not install workload private key'
    fi
fi
validate_rsa_private_key

derived_public="$temporary_root/workload-public-derived.pem"
openssl pkey -in "$WORKLOAD_KEY" -pubout -out "$derived_public" >/dev/null 2>&1 ||
    fail 'could not derive workload public key'
openssl rsa -pubin -in "$derived_public" -text -noout 2>/dev/null |
    grep -Fq 'Public-Key: (2048 bit)' || fail 'derived workload key is not RSA 2048'

if [[ -e $WORKLOAD_PUBLIC || -L $WORKLOAD_PUBLIC ]]; then
    [[ -f $WORKLOAD_PUBLIC && ! -L $WORKLOAD_PUBLIC ]] || fail 'workload public key must be a regular file'
    [[ $(stat -c '%u' "$WORKLOAD_PUBLIC") == 0 && $(stat -c '%g' "$WORKLOAD_PUBLIC") == 0 ]] ||
        fail 'workload public key is not root-owned'
    [[ $(stat -c '%a' "$WORKLOAD_PUBLIC") == 644 ]] || fail 'workload public key mode must be 0644'
    canonical_existing="$temporary_root/workload-public-existing.pem"
    openssl rsa -pubin -in "$WORKLOAD_PUBLIC" -pubout -out "$canonical_existing" >/dev/null 2>&1 ||
        fail 'existing workload public key failed validation'
    cmp -s "$derived_public" "$canonical_existing" || fail 'workload public key does not match the private key'
else
    install -o root -g root -m 0644 "$derived_public" "$WORKLOAD_PUBLIC"
fi

sha256() {
    sha256sum -- "$1" | cut -d ' ' -f 1
}

validate_envoy_binary() {
    local binary=$1
    [[ -f $binary && ! -L $binary ]] || fail 'Envoy binary is not a regular file'
    [[ $(stat -c '%u' "$binary") == 0 && $(stat -c '%g' "$binary") == 0 ]] ||
        fail 'Envoy binary is not root-owned'
    [[ $(sha256 "$binary") == "$ENVOY_SHA256" ]] || fail 'Envoy binary SHA-256 does not match the release pin'
    chmod 0755 "$binary"
    "$binary" --version >/dev/null 2>&1 || fail 'pinned Envoy binary did not start'
}

if [[ -e $ENVOY_DEST || -L $ENVOY_DEST ]]; then
    validate_envoy_binary "$ENVOY_DEST"
elif [[ -n ${SOURCE_ENVOY:-} ]]; then
    [[ $SOURCE_ENVOY = /* ]] || fail 'SOURCE_ENVOY must be an absolute path'
    [[ -f $SOURCE_ENVOY && ! -L $SOURCE_ENVOY ]] || fail 'SOURCE_ENVOY is not a regular file'
    [[ $(sha256 "$SOURCE_ENVOY") == "$ENVOY_SHA256" ]] || fail 'SOURCE_ENVOY does not match the release pin'
    install -o root -g root -m 0755 "$SOURCE_ENVOY" "$ENVOY_DEST"
    validate_envoy_binary "$ENVOY_DEST"
else
    envoy_download="$temporary_root/envoy"
    curl --fail --silent --show-error --location --max-time 180 \
        --proto '=https' --proto-redir '=https' "$ENVOY_URL" -o "$envoy_download" ||
        fail 'could not download the pinned Envoy binary over HTTPS'
    validate_envoy_binary "$envoy_download"
    install -o root -g root -m 0755 "$envoy_download" "$ENVOY_DEST"
    validate_envoy_binary "$ENVOY_DEST"
fi

render_envoy_config 1 10000 9191 8081 8082 "$CONFIG_ROOT/envoy-1.yaml"
render_envoy_config 2 10001 9291 8181 8182 "$CONFIG_ROOT/envoy-2.yaml"
[[ ! -L $SERVICES_DEST ]] || fail 'refusing to replace a sidecar source symlink'
install -o root -g root -m 0644 "$source_services" "$SERVICES_DEST"
render_units "$temporary_root/units"

for profile in 1 2; do
    "$ENVOY_DEST" --mode validate --config-path "$CONFIG_ROOT/envoy-$profile.yaml" \
        --concurrency 1 --log-level error >/dev/null 2>&1 ||
        fail "Envoy configuration validation failed for profile $profile"
done

[[ ! -L "$UNIT_ROOT/agentuplink-workloads@.service" &&
    ! -L "$UNIT_ROOT/agentuplink-envoy@.service" ]] || fail 'refusing to replace a gateway unit symlink'
install -o root -g root -m 0644 "$temporary_root/units/agentuplink-workloads@.service" \
    "$UNIT_ROOT/agentuplink-workloads@.service"
install -o root -g root -m 0644 "$temporary_root/units/agentuplink-envoy@.service" \
    "$UNIT_ROOT/agentuplink-envoy@.service"
systemd-analyze verify \
    "$UNIT_ROOT/agentuplink-workloads@.service" \
    "$UNIT_ROOT/agentuplink-envoy@.service" >/dev/null ||
    fail 'systemd rejected the gateway unit files'

systemctl daemon-reload
systemctl enable agentuplink-workloads@1.service agentuplink-workloads@2.service \
    agentuplink-envoy@1.service agentuplink-envoy@2.service >/dev/null
systemctl restart agentuplink-workloads@1.service agentuplink-workloads@2.service
systemctl restart agentuplink-envoy@1.service agentuplink-envoy@2.service

for profile in 1 2; do
    systemctl is-active --quiet "agentuplink-workloads@$profile.service" ||
        fail "workload sidecar $profile is not active"
    systemctl is-active --quiet "agentuplink-envoy@$profile.service" ||
        fail "Envoy gateway $profile is not active"
done

for attempt in {1..30}; do
    ready=1
    for port in 9192 9292; do
        if ! curl --fail --silent --show-error --noproxy '*' --max-time 2 \
            "http://127.0.0.1:$port/counts" -o /dev/null; then
            ready=0
        fi
    done
    if [[ $ready == 1 ]]; then
        break
    fi
    [[ $attempt -lt 30 ]] || fail 'workload sidecars did not become ready'
    sleep 1
done

for profile_port in 10000 10001; do
    response=''
    for attempt in {1..30}; do
        response=$(curl --silent --show-error --noproxy '*' --max-time 2 \
            -o /dev/null -w '%{http_code}' -H 'Host: orders.demo.internal' \
            "http://127.0.0.1:$profile_port/status?detail=1" || true)
        if [[ $response == 403 ]]; then
            break
        fi
        [[ $attempt -lt 30 ]] || fail "Envoy gateway on port $profile_port did not become ready"
        sleep 1
    done
done

printf 'gateway runtime: Envoy %s and local workload sidecars are ready\n' "$ENVOY_VERSION"
