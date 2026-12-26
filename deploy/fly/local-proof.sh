#!/usr/bin/env bash
# Local proof of the Fly.io deployment (docs/deploy-fly.md, task row M6-C70).
#
#   TUNNEL_EXIT_NODE=/path/to/tunnel-exit-node deploy/fly/local-proof.sh
#
# Runs the two images from deploy/fly with Docker, as close to the Fly topology
# as one machine allows:
#   - Redis is TLS-only with a password and AOF on a volume, reachable only on
#     a private network under the name agentuplink-redis.internal;
#   - the relay's two listeners are published as plain TCP ports, so TLS
#     passes through to the relay exactly as a Fly service with no handlers;
#   - every secret reaches the containers as an environment variable, as
#     `fly secrets import` delivers it;
#   - provisioning runs in one-off containers of the relay image with the
#     records copied in, as deploy-fly.md 6.2's `fly machine run --restart no
#     --detach --file-local ...` does before the machine is destroyed.
# A real tunnel-exit-node on the host connects with a device certificate and a
# consumer request is echoed through it. Then `docker stop` must end the relay
# with its orderly SIGTERM path (exit 0), not a kill.
#
# Every key and certificate is generated at run time in a temporary directory
# outside the repository and deleted on exit; the containers, network and
# volume are removed on exit too. Each check prints `ok <name>` or exits 1.
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
client=${TUNNEL_EXIT_NODE:?set TUNNEL_EXIT_NODE to a host tunnel-exit-node binary}
# Free loopback ports, unless given: other local relays often hold the usual ones.
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
consumer_port=${CONSUMER_PORT:-$(free_port)}
device_port=${DEVICE_PORT:-$(free_port)}
relay_image=${RELAY_IMAGE:-agentuplink-relay:m6c60}
redis_image=${REDIS_IMAGE:-agentuplink-redis:m6c60}
nonce="m6c60-proof-$(date -u +%Y%m%dT%H%M%SZ)-$$"
echo "nonce=$nonce head=$(git -C "$repo" rev-parse --short HEAD) uncommitted_paths=$(git -C "$repo" status --porcelain | wc -l | tr -d ' ')"

work=$(mktemp -d "${TMPDIR:-/tmp}/m6c60-proof.XXXXXX")
case "$work/" in "$repo"/*) echo "refusing: key directory $work is inside the repository" >&2; exit 1 ;; esac
# PROOF_PREFIX names the containers, network and volume (default m6c60).
prefix="${PROOF_PREFIX:-m6c60}-$$"
net=$prefix-net
volume=$prefix-redis-data
redis=$prefix-redis
relay=$prefix-relay
client_pid=""
client2_pid=""

cleanup() {
  status=$?
  [ -n "$client_pid" ] && kill "$client_pid" 2>/dev/null || true
  [ -n "$client2_pid" ] && kill "$client2_pid" 2>/dev/null || true
  docker rm -f "$relay" "$redis" "$prefix-provision" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  docker volume rm "$volume" >/dev/null 2>&1 || true
  rm -rf "$work"
  echo "cleanup: removed containers, network $net, volume $volume and key directory (exit=$status)"
}
trap cleanup EXIT

ok() { echo "ok $*"; }
fail() { echo "FAILED $*" >&2; exit 1; }
# Whether a container's log has a line.  The log is captured first: under
# pipefail, `grep -q` closing a pipe early fails the pipeline at random.
logged() {
  local log
  log=$(docker logs "$1" 2>&1)
  grep -q -- "$2" <<<"$log"
}
b64() { base64 < "$1" | tr -d '\n'; }
b64url() { base64 | tr -d '\n=' | tr '+/' '-_'; }
uuid() { python3 -c 'import uuid; print(uuid.uuid4())'; }
tcp_check() {
  python3 -c 'import socket, sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5).close()' "$1"
}

echo "== images"
# PROOF_SKIP_BUILD=1 runs images built elsewhere (RELAY_IMAGE, REDIS_IMAGE),
# for example a deliberately broken one, to show a check can go red.
# The relay reports the commit it was built from only when the build is told
# one, and a build is told one only for a checkout that is exactly that commit.
# So a clean checkout must report HEAD, and any other must report `unknown`.
if [ -z "$(git -C "$repo" status --porcelain)" ]; then
  expected_commit=$(git -C "$repo" rev-parse HEAD)
else
  expected_commit=unknown
fi
if [ "${PROOF_SKIP_BUILD:-0}" != 1 ]; then
  build_commit=$expected_commit
  [ "$build_commit" != unknown ] || build_commit=""
  docker build -q -f "$repo/deploy/fly/relay/Dockerfile" -t "$relay_image" \
    --build-arg "AGENTUPLINK_BUILD_COMMIT=$build_commit" "$repo" >/dev/null
  docker build -q -t "$redis_image" "$repo/deploy/fly/redis" >/dev/null
fi
# An image with no USER has no `User` key at all on newer Docker engines, and
# naming a missing key is a template error there; `index` reads it as empty.
docker image inspect "$relay_image" "$redis_image" --format '{{.RepoTags}} {{.Id}} {{.Architecture}} user={{index .Config "User"}}'

echo "== keys (generated now, in $work)"
pki=$work/pki
mkdir -m 700 "$pki"
direct_openssl() {
  if ! openssl "$@" 2>/dev/null; then
    fail "TLS fixtures require OpenSSL 3.5+ with ML-DSA-65 support"
  fi
}
ca() {
  direct_openssl req -x509 -newkey ML-DSA-65 -nodes -days 2 -subj "/CN=$2" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
    -addext subjectKeyIdentifier=hash -keyout "$pki/$1-key.pem" -out "$pki/$1.pem"
}
server_cert() { # name ca san
  direct_openssl req -new -newkey ML-DSA-65 -nodes -subj "/CN=$1" \
    -keyout "$pki/$1-key.pem" -out "$pki/$1.csr"
  printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\nsubjectAltName=%s\n' "$3" > "$pki/$1.ext"
  direct_openssl x509 -req -in "$pki/$1.csr" -CA "$pki/$2.pem" -CAkey "$pki/$2-key.pem" \
    -CAcreateserial -days 1 -extfile "$pki/$1.ext" -out "$pki/$1.pem"
}
ca relay-ca "Synthetic direct relay CA $nonce"
ca device-ca "Synthetic device CA $nonce"
ca consumer-ca "Synthetic consumer CA $nonce"
ca redis-ca "Synthetic Redis CA $nonce"
server_cert device-server relay-ca "IP:127.0.0.1,DNS:localhost,DNS:agentuplink-relay.fly.dev"
server_cert consumer-server consumer-ca "IP:127.0.0.1,DNS:localhost,DNS:agentuplink-relay.fly.dev"
server_cert redis-server redis-ca "DNS:agentuplink-redis.internal"
direct_openssl verify -CAfile "$pki/relay-ca.pem" "$pki/device-server.pem"
direct_openssl verify -CAfile "$pki/consumer-ca.pem" "$pki/consumer-server.pem"
openssl verify -CAfile "$pki/redis-ca.pem" "$pki/redis-server.pem" >/dev/null
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$pki/oidc-key.pem" 2>/dev/null
modulus=$(openssl rsa -noout -modulus -in "$pki/oidc-key.pem" | sed 's/^Modulus=//')
n=$(printf '%s' "$modulus" | python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.stdin.read()))' | b64url)
printf '{"keys":[{"kid":"m6c60-issuer","kty":"RSA","alg":"RS256","n":"%s","e":"AQAB"}]}' "$n" > "$pki/oidc-jwks.json"
redis_password=$(openssl rand -hex 24)
ok "generated 4 ML-DSA-65 CAs, 3 server certificates, an issuer key and a ${#redis_password}-character Redis password"

# The env files are what `fly secrets import` reads: NAME=VALUE per line.
umask 077
cat > "$work/redis.env" <<EOF
REDIS_TLS_CERT_CHAIN_B64=$(b64 "$pki/redis-server.pem")
REDIS_TLS_KEY_B64=$(b64 "$pki/redis-server-key.pem")
REDIS_PASSWORD=$redis_password
EOF
cat > "$work/relay.env" <<EOF
AT_REDIS_URL=$(printf '%s://:%s@%s' rediss "$redis_password" agentuplink-redis.internal:6379/0)
AT_REDIS_CA_B64=$(b64 "$pki/redis-ca.pem")
AT_DEVICE_TLS_CERT_CHAIN_B64=$(b64 "$pki/device-server.pem")
AT_DEVICE_TLS_KEY_B64=$(b64 "$pki/device-server-key.pem")
AT_DEVICE_CLIENT_CA_B64=$(b64 "$pki/device-ca.pem")
AT_CONSUMER_TLS_CERT_CHAIN_B64=$(b64 "$pki/consumer-server.pem")
AT_CONSUMER_TLS_KEY_B64=$(b64 "$pki/consumer-server-key.pem")
AT_OIDC_JWKS_B64=$(b64 "$pki/oidc-jwks.json")
EOF
umask 022

echo "== no generated secret is in either image"
for key in redis-server-key device-server-key consumer-server-key; do
  needle=$(sed -n 2p "$pki/$key.pem")
  hits=$(docker save "$relay_image" "$redis_image" | grep -c -a -F -- "$needle" || true)
  [ "$hits" = 0 ] || fail "a line of $key.pem is in an image"
done
hits=$(docker save "$relay_image" "$redis_image" | grep -c -a -F -- "$redis_password" || true)
[ "$hits" = 0 ] || fail "the Redis password is in an image"
ok "no key line and no password in the saved images (the check greps the same bytes the containers receive)"

echo "== Redis: private network, TLS only, password, AOF on a volume"
docker network create "$net" >/dev/null
docker volume create "$volume" >/dev/null
docker run -d --name "$redis" --memory 256m --network "$net" --network-alias agentuplink-redis.internal \
  --env-file "$work/redis.env" -v "$volume:/data" "$redis_image" >/dev/null
for _ in $(seq 1 50); do
  logged "$redis" "Ready to accept connections tls" && break
  sleep 0.2
done
logged "$redis" "Ready to accept connections tls" || { docker logs "$redis"; fail "redis did not start"; }
ok "redis listening with TLS"
redis_cli() {
  docker exec "$redis" redis-cli --tls --insecure -h 127.0.0.1 -p 6379 "$@" 2>&1
}
# With the password, read from the container's own config into REDISCLI_AUTH.
redis_authed() {
  docker exec "$redis" sh -c 'REDISCLI_AUTH=$(sed -n "s/^requirepass //p" /run/agentuplink-redis/redis.conf) exec redis-cli --tls --insecure "$@"' sh "$@"
}
[ "$(redis_cli PING)" = "NOAUTH Authentication required." ] || fail "redis answered without the password"
ok "redis refuses a client without the password"
plain=$(docker exec "$redis" redis-cli -h 127.0.0.1 -p 6379 PING 2>&1 || true)
case "$plain" in PONG) fail "redis answered in plaintext" ;; esac
ok "redis has no plaintext port ($plain)"
for pair in appendonly:yes appendfsync:always aof-load-truncated:no maxmemory:100663296 maxmemory-policy:noeviction port:0 tls-port:6379; do
  got=$(redis_authed CONFIG GET "${pair%%:*}" | sed -n 2p | tr -d '\r')
  [ "$got" = "${pair#*:}" ] || fail "redis ${pair%%:*} is '$got', not '${pair#*:}'"
done
ok "redis durability and listener settings: appendonly yes, appendfsync always, aof-load-truncated no, maxmemory 96mb, maxmemory-policy noeviction, port 0, tls-port 6379"
# Prove capacity pressure refuses writes without deleting existing authority.
# Only this disposable proof instance is changed, before catalog provisioning.
[ "$(redis_authed SET proof-memory-canary retained)" = OK ] || fail "could not seed memory canary"
[ "$(redis_authed CONFIG SET maxmemory 1)" = OK ] || fail "could not set proof memory pressure"
refusal=$(redis_authed SET proof-memory-refused rejected)
case "$refusal" in OOM*) ;; *) fail "memory pressure did not refuse the write" ;; esac
[ "$(redis_authed GET proof-memory-canary)" = retained ] || fail "memory pressure evicted existing data"
[ "$(redis_authed CONFIG SET maxmemory 100663296)" = OK ] || fail "could not restore memory budget"
[ "$(redis_authed DEL proof-memory-canary)" = 1 ] || fail "could not remove memory canary"
ok "redis refuses writes under memory pressure and preserves existing data"
run_id_1=$(redis_authed INFO server | sed -n 's/^run_id://p' | tr -d '\r')
echo "redis run_id=$run_id_1"

echo "== provisioning in one-off relay containers (as fly machine run, then destroy)"
dev=$(uuid)
tenant=$(uuid)
user=$(uuid)
svc=$(uuid)
canary="m6c60-canary-$nonce"
device_dir=$work/device
mkdir -p "$device_dir"
cat > "$device_dir/client.toml" <<EOF
device_id = "$dev"
relay_url = "wss://127.0.0.1:$device_port/v1/tunnel/control"

[credentials]
client_certificate = "credentials/device-cert-chain.pem"
client_key = "credentials/device-key.pem"
server_ca = "credentials/relay-ca.pem"

[exports."$svc"]
type = "echo"
device_canary = "$canary"

[limits]
max_streams = 64
max_queue_frames = 128
max_queue_bytes = 8388608
grant_timeout_ms = 5000
operation_timeout_ms = 30000

[rotation]
interval_seconds = 300
handshake_timeout_seconds = 10
overlap_seconds = 30
EOF
"$client" credentials create --config "$device_dir/client.toml" --csr-out device.csr
printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName=URI:urn:agent-tunnel:device:%s\n' "$dev" > "$pki/device.ext"
direct_openssl x509 -req -in "$device_dir/device.csr" -CA "$pki/device-ca.pem" \
  -CAkey "$pki/device-ca-key.pem" -CAcreateserial -days 1 \
  -extfile "$pki/device.ext" -out "$device_dir/device-cert.pem"
direct_openssl verify -CAfile "$pki/device-ca.pem" "$device_dir/device-cert.pem"
"$client" credentials import --config "$device_dir/client.toml" --certificate device-cert.pem --server-ca "$pki/relay-ca.pem"
"$client" doctor --config "$device_dir/client.toml" --json | grep -q '"ok":true' || fail "doctor"
ok "device key created on the host, certificate issued with the device role SAN, imported"

provision=$work/provision
mkdir -p "$provision"
cp "$device_dir/device-cert.pem" "$provision/device-cert.pem"
cat > "$provision/catalog.toml" <<EOF
[tenant]
id = "$tenant"
display_name = "M6-C70 proof tenant"

[user]
id = "$user"
display_name = "M6-C70 proof user"
oidc_subject = "m6c60-user"
role = "member"

[device]
id = "$dev"
display_name = "M6-C70 proof device"
certificate = "device-cert.pem"

[service]
id = "$svc"
type = "echo"
display_name = "M6-C70 proof echo"
operations = ["echo:invoke"]

[grant]
operations = ["echo:invoke"]
EOF
chmod 644 "$provision"/*
one_off() { # args passed to the entrypoint; copies ${one_off_files:-$provision} to /tmp/provision
  docker create --name "$prefix-provision" --network "$net" --env-file "$work/relay.env" "$relay_image" "$@" >/dev/null
  docker cp "${one_off_files:-$provision}/." "$prefix-provision:/tmp/provision" >/dev/null
  set +e
  docker start -a "$prefix-provision" 2>&1
  code=$?
  set -e
  docker rm "$prefix-provision" >/dev/null
  return $code
}
out=$(one_off check-serve-config) || fail "check-serve-config: $out"
# The same image against the same secrets: the credentials load as serve loads them.
out=$(one_off check-credentials) || fail "check-credentials: $out"
printf '%s\n' "$out" | grep "^ok device_tls_cert_chain=.*key ML-DSA-65, signed with ML-DSA-65" >/dev/null \
  || fail "check-credentials did not name the device certificate's algorithm: $out"
echo "$out"
out=$(one_off activate-first-incarnation) || fail "activate: $out"
echo "$out"
case "$out" in "Activated deployment incarnation fly-1 as the first incarnation of namespace agentuplink-fly-1"*) ;; *) fail "activate output" ;; esac
out=$(one_off provision-catalog /tmp/provision/catalog.toml) || fail "provision: $out"
echo "$out"
case "$out" in "Provisioned namespace agentuplink-fly-1"*) ;; *) fail "provision output" ;; esac
ok "activated and provisioned through the image's entrypoint"

echo "== relay: both listeners published as plain TCP (passthrough)"
start_relay() {
  docker run -d --name "$relay" --memory 256m --network "$net" --env-file "$work/relay.env" \
    -p "127.0.0.1:$consumer_port:8443" -p "127.0.0.1:$device_port:9443" "$relay_image" >/dev/null
}
readyz() { curl -sS --max-time 3 --cacert "$pki/consumer-ca.pem" "https://127.0.0.1:$consumer_port/readyz" 2>/dev/null || true; }
wait_ready() {
  for _ in $(seq 1 100); do
    [ "$(readyz)" = '{"status":"ready"}' ] && return 0
    sleep 0.2
  done
  docker logs "$relay" 2>&1 | tail -20
  return 1
}
start_relay
wait_ready || fail "relay never answered ready"
ok "/readyz through the published consumer port: $(readyz)"
# Which code is running: the binary, the image label, the first log line and
# GET /version must all name one commit (deploy/check-deployment.py reads the
# same answers from a live deployment).
if [ "${PROOF_SKIP_BUILD:-0}" != 1 ]; then
  version_body=$(curl -sS --max-time 3 --cacert "$pki/consumer-ca.pem" "https://127.0.0.1:$consumer_port/version")
  reported=$(printf '%s' "$version_body" | python3 -c 'import json, sys; d = json.load(sys.stdin); assert d["name"] == "tunnel-relay" and d["version"], d; print(d["commit"])') \
    || fail "/version did not answer the relay's version document: $version_body"
  [ "$reported" = "$expected_commit" ] || fail "/version reports commit=$reported, expected $expected_commit"
  # Captured first: under pipefail, `grep -q` closing the pipe early would
  # fail the pipeline even though the line is there.
  relay_log=$(docker logs "$relay" 2>&1)
  printf '%s\n' "$relay_log" | grep "^tunnel-relay [^ ]* commit=$expected_commit starting\$" >/dev/null \
    || fail "the relay's log does not name its commit (expected $expected_commit): $(printf '%s\n' "$relay_log" | head -n 3)"
  set +e
  image_check=$(python3 "$repo/deploy/check-deployment.py" --image "$relay_image" --expect HEAD --no-fetch 2>&1)
  image_status=$?
  set -e
  if [ "$expected_commit" = unknown ]; then
    [ "$image_status" = 1 ] || fail "check-deployment accepted an image built from an unclean checkout: $image_check"
    ok "/version, the log and the image agree on commit=unknown, and check-deployment refuses it (the checkout has uncommitted paths)"
  else
    [ "$image_status" = 0 ] || fail "check-deployment refused the image: $image_check"
    ok "/version, the log, the image label and the binary all name $expected_commit"
  fi
fi
# The synthetic certificates last one day, so the relay must already be
# warning about both listeners' certificates.
for certificate in device_server consumer_server; do
  logged "$relay" "tunnel-relay certificate WARNING: certificate=$certificate .* state=expires_soon days_left=0\." \
    || fail "no expiry warning for the $certificate certificate in the relay's log"
done
ok "the relay warns at start that its device and consumer certificates expire within a day"
pid1=$(docker exec "$relay" sh -c 'sed -n "s/^Name:\t//p;s/^Uid:\t//p" /proc/1/status | tr "\t\n" "  "')
echo "container PID 1: $pid1"
case "$pid1" in "tunnel-relay 10001 "*) ;; *) fail "PID 1 is not tunnel-relay as uid 10001" ;; esac
leaked=$(docker exec "$relay" sh -c 'tr "\0" "\n" < /proc/1/environ | grep -c "^AT_" || true')
[ "$leaked" = 0 ] || fail "the relay process still has $leaked AT_ variables"
ok "tunnel-relay is PID 1 as uid 10001 and holds no AT_ secret variable in its environment"

# TLS 1.3 reports a missing client certificate after the handshake, on the
# first read, so send one byte and print what the server said.
noauth=$(printf 'x' | openssl s_client -tls1_3 -groups X25519MLKEM768 -connect "127.0.0.1:$device_port" -servername localhost \
  -CAfile "$pki/relay-ca.pem" -quiet 2>&1 | grep -i -E "alert|error" | head -2 | tr '\n' ' ' || true)
echo "device listener without a client certificate: ${noauth:-no alert text}"
case "$noauth" in *"certificate required"*) ok "the device listener refuses a TLS client with no certificate" ;; *) fail "device listener accepted a client with no certificate" ;; esac
lines_before=$(docker logs "$relay" 2>&1 | wc -l | tr -d ' ')
tcp_check "$device_port"
tcp_check "$consumer_port"
sleep 1
lines_after=$(docker logs "$relay" 2>&1 | wc -l | tr -d ' ')
echo "log lines added by two bare TCP connects (what a tcp_check does): $((lines_after - lines_before))"

echo "== device connects from the host with its certificate"
"$client" connect --config "$device_dir/client.toml" --json > "$work/connect.log" 2> "$work/connect.err" &
client_pid=$!
mint_token() { # SUB: a synthetic RS256 token from the proof's own issuer key
  now=$(date +%s)
  header=$(printf '{"alg":"RS256","kid":"m6c60-issuer","typ":"JWT"}' | b64url)
  claims=$(printf '{"iss":"https://issuer.example.test/","aud":"agent-tunnel","sub":"%s","iat":%s,"exp":%s,"scope":"echo:invoke"}' "$1" "$now" "$((now + 300))" | b64url)
  signature=$(printf '%s.%s' "$header" "$claims" | openssl dgst -sha256 -sign "$pki/oidc-key.pem" -binary | b64url)
  printf '%s.%s.%s' "$header" "$claims" "$signature"
}
token=$(mint_token m6c60-user)
payload="m6c60-payload-$nonce"
echo_once() {
  curl -sS --max-time 10 --cacert "$pki/consumer-ca.pem" -o "$work/echo.body" -w '%{http_code}' \
    -H "Authorization: Bearer $token" --data-binary "$payload" \
    "https://127.0.0.1:$consumer_port/v1/devices/$dev/services/$svc/echo" 2>/dev/null || true
}
code=""
for _ in $(seq 1 60); do
  code=$(echo_once)
  [ "$code" = 200 ] && break
  sleep 0.5
done
[ "$code" = 200 ] || { cat "$work/connect.log" "$work/connect.err"; fail "echo returned HTTP $code"; }
body=$(cat "$work/echo.body")
[ "$body" = "$canary$payload" ] || fail "echo body '$body'"
ok "consumer HTTPS -> relay -> device mTLS WebSocket -> echo: HTTP 200, body = canary + payload ($body)"
docker stats --no-stream --format '{{.Name}} mem={{.MemUsage}}' "$relay" "$redis"

echo "== day-2 catalog commands in one-off relay containers while serve runs (M6-C91)"
# Each command runs exactly as deploy-fly.md section 6.6's `fly machine run
# IMAGE ... --file-local /tmp/provision/NAME=FILE -- COMMAND ARGS` does: the
# entrypoint materialises the same secrets as `serve`, then execs tunnel-relay.
day2=$work/day2
mkdir -p "$day2"
day2_out=$work/day2-outputs.log
: > "$day2_out"
# day2_run EXPECTED_EXIT LABEL ARGS...: one one-off container, its exit code checked.
day2_run() {
  expected=$1
  label=$2
  shift 2
  set +e
  out=$(one_off_files=$day2 one_off "$@")
  code=$?
  set -e
  printf '%s\n' "$out" >> "$day2_out"
  echo "$label: exit=$code"
  printf '%s\n' "$out" | sed 's/^/  | /'
  [ "$code" = "$expected" ] || fail "$label exited $code, expected $expected"
}
set +e
out=$(one_off no-such-command --dry-run)
code=$?
set -e
echo "unknown command: exit=$code: $out"
[ "$code" = 1 ] || fail "an unknown command exited $code"
case "$out" in *"unknown command 'no-such-command'"*) ;; *) fail "unknown command output" ;; esac
ok "the entrypoint refuses an unknown command, exit 1"

user2=$(uuid)
dev2=$(uuid)
svc2=$(uuid)
dev3=$(uuid)
canary2="m6c91-canary-$nonce"
device2_dir=$work/device2
mkdir -p "$device2_dir"
sed -e "s/$dev/$dev2/" -e "s/$svc/$svc2/" -e "s/$canary/$canary2/" "$device_dir/client.toml" > "$device2_dir/client.toml"
"$client" credentials create --config "$device2_dir/client.toml" --csr-out device.csr
printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName=URI:urn:agent-tunnel:device:%s\n' "$dev2" > "$pki/device2.ext"
direct_openssl x509 -req -in "$device2_dir/device.csr" -CA "$pki/device-ca.pem" \
  -CAkey "$pki/device-ca-key.pem" -CAcreateserial -days 1 \
  -extfile "$pki/device2.ext" -out "$device2_dir/device-cert.pem"
direct_openssl verify -CAfile "$pki/device-ca.pem" "$device2_dir/device-cert.pem"
"$client" credentials import --config "$device2_dir/client.toml" --certificate device-cert.pem --server-ca "$pki/relay-ca.pem"
cp "$device2_dir/device-cert.pem" "$day2/device-2-cert.pem"
# A third device, only so revoke-credential has an active credential to revoke.
direct_openssl req -new -newkey ML-DSA-65 -nodes -subj "/CN=m6c91 device 3" \
  -keyout "$pki/device3-key.pem" -out "$pki/device3.csr"
printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName=URI:urn:agent-tunnel:device:%s\n' "$dev3" > "$pki/device3.ext"
direct_openssl x509 -req -in "$pki/device3.csr" -CA "$pki/device-ca.pem" \
  -CAkey "$pki/device-ca-key.pem" -CAcreateserial -days 1 \
  -extfile "$pki/device3.ext" -out "$day2/device-3-cert.pem"
direct_openssl verify -CAfile "$pki/device-ca.pem" "$day2/device-3-cert.pem"
# The user's file name carries a space, `$(...)`, a backquote and a quote, and
# the display names shell syntax: the path must reach tunnel-relay verbatim,
# and nothing in a records file is ever evaluated.
user_file='tester 2 $(touch pwned) `id` '"'"'q'"'"'.toml'
cat > "$day2/$user_file" <<EOF
[user]
tenant = "$tenant"
id = "$user2"
display_name = "Second tester \$(touch /tmp/pwned) \`id\`"
oidc_subject = "m6c91-tester-2"
EOF
cat > "$day2/device-2.toml" <<EOF
[device]
tenant = "$tenant"
owner = "$user2"
id = "$dev2"
display_name = "M6-C91 second device"
certificate = "device-2-cert.pem"
EOF
cat > "$day2/device-3.toml" <<EOF
[device]
tenant = "$tenant"
owner = "$user2"
id = "$dev3"
display_name = "M6-C91 third device"
certificate = "device-3-cert.pem"
EOF
cat > "$day2/service-2.toml" <<EOF
[service]
tenant = "$tenant"
device = "$dev2"
id = "$svc2"
type = "echo"
display_name = "M6-C91 second echo"
operations = ["echo:invoke"]
EOF
cat > "$day2/grant-2.toml" <<EOF
[grant]
tenant = "$tenant"
user = "$user2"
device = "$dev2"
service = "$svc2"
operations = ["echo:invoke"]
EOF
chmod 644 "$day2"/*

day2_run 1 "add-user with --config" add-user --records "/tmp/provision/$user_file" --config /tmp/provision/device-2.toml
grep -q "the entrypoint sets --config" "$day2_out" || fail "no --config refusal"
day2_run 1 "add-user with --config=" add-user --records "/tmp/provision/$user_file" --config=/tmp/provision/device-2.toml
[ "$(grep -c "the entrypoint sets --config" "$day2_out")" = 2 ] || fail "no --config= refusal"
for pair in "add-user:/tmp/provision/$user_file" add-device:/tmp/provision/device-2.toml \
  add-service:/tmp/provision/service-2.toml set-grant:/tmp/provision/grant-2.toml; do
  day2_run 0 "${pair%%:*} --dry-run" "${pair%%:*}" --records "${pair#*:}" --dry-run
done
day2_run 0 "revoke-grant --dry-run" revoke-grant --tenant "$tenant" --user "$user2" --device "$dev2" --service "$svc2" --dry-run
day2_run 0 "revoke-device --dry-run" revoke-device --tenant "$tenant" --device "$dev2" --dry-run
day2_run 0 "revoke-credential --dry-run" revoke-credential --tenant "$tenant" --device "$dev2" \
  --credential "$(uuid)" --dry-run
[ "$(grep -c 'This dry run contacted no Redis authority and wrote nothing.' "$day2_out")" = 7 ] || fail "not seven dry runs"
ok "all seven catalog commands pass --dry-run through the entrypoint, exit 0"

day2_run 0 add-user add-user --records "/tmp/provision/$user_file"
day2_run 1 "add-user again (refused duplicate)" add-user --records "/tmp/provision/$user_file"
day2_run 0 add-device add-device --records /tmp/provision/device-2.toml
day2_run 0 add-service add-service --records /tmp/provision/service-2.toml
day2_run 0 set-grant set-grant --records /tmp/provision/grant-2.toml
day2_run 0 "add-device (third)" add-device --records /tmp/provision/device-3.toml
credential3=$(printf '%s\n' "$out" | sed -n 's/.* credential=\([0-9a-f-]*\).*/\1/p')
[ -n "$credential3" ] || fail "add-device printed no credential"
ok "add-user, add-device, add-service and set-grant wrote the namespace; a duplicate add-user exits 1"

"$client" connect --config "$device2_dir/client.toml" --json > "$work/connect-2.log" 2> "$work/connect-2.err" &
client2_pid=$!
token2=$(mint_token m6c91-tester-2)
echo2_once() {
  curl -sS --max-time 10 --cacert "$pki/consumer-ca.pem" -o "$work/echo2.body" -w '%{http_code}' \
    -H "Authorization: Bearer $token2" --data-binary "$payload" \
    "https://127.0.0.1:$consumer_port/v1/devices/$dev2/services/$svc2/echo" 2>/dev/null || true
}
code=""
for _ in $(seq 1 60); do
  code=$(echo2_once)
  [ "$code" = 200 ] && break
  sleep 0.5
done
[ "$code" = 200 ] || { cat "$work/connect-2.log" "$work/connect-2.err"; fail "new tester's echo returned HTTP $code"; }
[ "$(cat "$work/echo2.body")" = "$canary2$payload" ] || fail "new tester's echo body"
ok "the new tester's echo through the new device: HTTP 200, body = canary + payload, no relay restart"

day2_run 0 revoke-grant revoke-grant --tenant "$tenant" --user "$user2" --device "$dev2" --service "$svc2"
code=$(echo2_once)
echo "echo after revoke-grant: HTTP $code $(head -c 200 "$work/echo2.body")"
case "$code" in 403 | 404) ;; *) fail "echo after revoke-grant returned HTTP $code" ;; esac
ok "revoke-grant: the next request is refused (HTTP $code)"
day2_run 0 revoke-device revoke-device --tenant "$tenant" --device "$dev2"
for _ in $(seq 1 60); do
  kill -0 "$client2_pid" 2>/dev/null || break
  sleep 0.5
done
if kill -0 "$client2_pid" 2>/dev/null; then fail "the revoked device's session is still open after 30 s"; fi
set +e
wait "$client2_pid"
client2_exit=$?
set -e
client2_pid=""
echo "revoked device: connect exit=$client2_exit"
grep -h -o '"code":"[A-Z_]*"' "$work/connect-2.log" "$work/connect-2.err" | uniq -c || true
# The session ends (TRANSPORT_ERROR), the device reconnects, and the relay
# refuses the revoked credential: CREDENTIAL_ERROR, exit 3 (operator.md 2.5).
[ "$client2_exit" = 3 ] || fail "the revoked device's connect exited $client2_exit, not 3"
grep -q '"code":"CREDENTIAL_ERROR"' "$work/connect-2.log" "$work/connect-2.err" || fail "no CREDENTIAL_ERROR from the revoked device"
ok "revoke-device: the live session closed and the reconnect was refused, CREDENTIAL_ERROR, connect exit 3"
day2_run 0 revoke-credential revoke-credential --tenant "$tenant" --device "$dev3" --credential "$credential3"
day2_run 1 "revoke-credential again (refused)" revoke-credential --tenant "$tenant" --device "$dev3" --credential "$credential3"
ok "revoke-credential revoked the third device's credential; again it exits 1"
code=$(echo_once)
[ "$code" = 200 ] || fail "the first tester's echo returned HTTP $code after the day-2 changes"
ok "the first tester is untouched: echo HTTP 200"

for key in redis-server-key device-server-key consumer-server-key; do
  needle=$(sed -n 2p "$pki/$key.pem")
  ! grep -q -F -- "$needle" "$day2_out" || fail "a line of $key.pem was printed"
done
! grep -q -F -- "$redis_password" "$day2_out" || fail "the Redis password was printed"
[ -z "$(docker ps -a --filter "name=^$prefix-provision\$" -q)" ] || fail "a one-off container was left behind"
# The hostile records path is evidenced above: add-user succeeded reading
# exactly that path, which it could not have if a shell had expanded it.
ok "no key line or Redis password in any day-2 output, no one-off container left"

echo "== docker stop sends SIGTERM; the relay must drain and exit 0"
ms() { python3 -c 'import time; print(int(time.time() * 1000))'; }
start=$(ms)
docker stop -t 60 "$relay" >/dev/null
elapsed=$(( $(ms) - start ))
state=$(docker inspect -f 'exit={{.State.ExitCode}} oom={{.State.OOMKilled}}' "$relay")
docker logs "$relay" 2>&1 | grep -E "tunnel-relay (stopping|stopped)" || true
echo "relay after docker stop: $state after ${elapsed} ms (docker would kill at 60 s)"
[ "$state" = "exit=0 oom=false" ] || fail "relay did not exit 0 on SIGTERM"
logged "$relay" "tunnel-relay stopped: signal=SIGTERM" || fail "no orderly stop line"
ok "orderly SIGTERM stop, exit 0, in ${elapsed} ms with one device connected"
# A tunnel-exit-node with reconnect (M6-C23) does not exit when the relay stops:
# it backs off and retries. Give it 5 s, then stop it, so this wait is bounded.
for _ in $(seq 1 10); do
  kill -0 "$client_pid" 2>/dev/null || break
  sleep 0.5
done
if kill -0 "$client_pid" 2>/dev/null; then
  if grep -q -E '"state":"(backoff|reconnecting)"' "$work/connect.log"; then
    echo "device still running after the relay stopped, reconnecting ($(grep -c -E '"state":"(backoff|reconnecting)"' "$work/connect.log") backoff/reconnecting events); sent it SIGTERM"
  else
    echo "device still running after the relay stopped with NO backoff or reconnect event (a hang, not a reconnect); sent it SIGTERM"
  fi
  kill -TERM "$client_pid"
fi
set +e
wait "$client_pid"
client_exit=$?
set -e
client_pid=""
echo "device after the relay stopped: exit=$client_exit last=$(tail -1 "$work/connect.log")"

echo "== relay restart on the same Redis serves again"
docker rm "$relay" >/dev/null
start_relay
wait_ready || fail "restarted relay never answered ready"
"$client" connect --config "$device_dir/client.toml" --json > "$work/connect2.log" 2> "$work/connect2.err" &
client_pid=$!
code=""
for _ in $(seq 1 60); do
  code=$(echo_once)
  [ "$code" = 200 ] && break
  sleep 0.5
done
[ "$code" = 200 ] || fail "echo after relay restart returned HTTP $code"
ok "restarted relay admitted the device again and echoed"
echo "== Redis stop, then a Redis restart, as a Fly host migration or redeploy would"
docker stop -t 30 "$redis" >/dev/null
echo "redis after docker stop: $(docker inspect -f 'exit={{.State.ExitCode}}' "$redis")"
docker logs "$redis" 2>&1 | grep -E "Received SIGTERM|ready to exit" || true
token=$(mint_token m6c60-user)
# Readiness is cached for at most 7 s (probe interval + deadline + margin).
# Poll beyond that window rather than assuming the next probe ran in 2 s.
down_deadline=$(( $(date +%s) + 10 ))
down_ready=""
while [ "$(date +%s)" -lt "$down_deadline" ]; do
  down_ready=$(readyz)
  [ "$down_ready" = '{"status":"unready"}' ] && break
  sleep 0.2
done
down_code=$(echo_once)
[ "$down_ready" = '{"status":"unready"}' ] || fail "relay did not withdraw readiness while Redis was down"
[ "$down_code" != 200 ] || fail "relay served an echo without its Redis authority"
ok "relay fails closed while Redis is down"
docker start "$redis" >/dev/null
for _ in $(seq 1 50); do
  docker logs "$redis" 2>&1 | grep -c "Ready to accept connections tls" | grep -q 2 && break
  sleep 0.2
done
run_id_2=$(redis_authed INFO server | sed -n 's/^run_id://p' | tr -d '\r')
keys=$(redis_authed DBSIZE)
echo "redis restarted: run_id=$run_id_2 (was $run_id_1), keys kept by AOF=$keys"
[ -n "$run_id_2" ] && [ "$run_id_2" != "$run_id_1" ] || fail "Redis did not start a new run"
[ "$keys" -gt 0 ] || fail "Redis lost its catalog on restart"
# Readiness alone is insufficient: the catalog may be rebound while the old
# device owner lease still prevents reconnect (M6-C125). Require traffic too.
token=$(mint_token m6c60-user)
recovery_started=$(date +%s)
recovery_deadline=$(( recovery_started + 60 ))
code=""
while [ "$(date +%s)" -lt "$recovery_deadline" ]; do
  code=$(echo_once)
  [ "$code" = 200 ] && break
  sleep 0.5
done
if [ "$code" != 200 ]; then
  # Say why before failing: without this the job log held only the verdict
  # (hosted run 47970533684). States, phases, codes and counts only; no
  # payloads, tokens or key material.
  echo "recovery diagnostics: last echo code=${code:-none} readyz=$(readyz) device_running=$(kill -0 "$client_pid" 2>/dev/null && echo yes || echo no)" >&2
  echo "device status, last 8 events (state phase error-code):" >&2
  tail -8 "$work/connect2.log" 2>/dev/null | python3 -c '
import json, sys
for line in sys.stdin:
    try:
        event = json.loads(line)
    except ValueError:
        print("  (unparsed line)")
        continue
    result = event.get("result") or {}
    error = event.get("error") or {}
    print("  ", event.get("command"), result.get("state"), result.get("phase"), error.get("code"))
' >&2 || true
  echo "relay log, last 15 non-JSON lines:" >&2
  docker logs "$relay" 2>&1 | grep -v '^{' | tail -15 >&2 || true
  fail "device traffic did not recover within 60 s after Redis restart"
fi
echo "device traffic recovered $(( $(date +%s) - recovery_started )) s after the Redis restart (budget 60 s)"
[ "$(( $(date +%s) - recovery_started ))" -le 60 ] || fail "recovered traffic exceeded the 60 s budget"
[ "$(cat "$work/echo.body")" = "$canary$payload" ] || fail "recovered echo payload changed"
# A session kept through the gap (M6-C905) can carry traffic before the next
# readiness probe has run, so give /readyz the time it had to go down.
up_started=$(date +%s)
up_ready=""
while [ "$(( $(date +%s) - up_started ))" -lt 10 ]; do
  up_ready=$(readyz)
  [ "$up_ready" = '{"status":"ready"}' ] && break
  sleep 0.2
done
[ "$up_ready" = '{"status":"ready"}' ] || fail "relay is not ready 10 s after recovered traffic"
echo "ready $(( $(date +%s) - up_started )) s after recovered traffic (budget 10 s)"
ok "Redis AOF restart recovered device traffic with the exact echo payload"
if kill -0 "$client_pid" 2>/dev/null; then
  kill -TERM "$client_pid"
  echo "device was still running after the Redis restart; sent it SIGTERM"
fi
set +e
wait "$client_pid"
client_exit=$?
set -e
client_pid=""
echo "device: exit=$client_exit last=$(tail -1 "$work/connect2.log")"
docker stop -t 60 "$relay" >/dev/null
docker rm "$relay" >/dev/null
start_relay
wait_ready || fail "fresh relay did not become ready on the rebound Redis namespace"
echo "a fresh relay on the restarted Redis: $(docker inspect -f 'running={{.State.Running}} exit={{.State.ExitCode}}' "$relay")"
docker logs "$relay" 2>&1 | grep -v '^{' | tail -3

echo "== failures a deploy can meet: each is refused or reported by name, with no secret in the output"
# run_once NAME ENV-FILE [NETWORK]: one relay container that is expected to
# exit; prints nothing, leaves its output in $work/NAME.log and its exit
# status in $once_status.
run_once() {
  once_name=$1 once_env=$2 once_network=${3:-$net}
  docker rm -f "$prefix-provision" >/dev/null 2>&1 || true
  set +e
  timeout_run 90 docker run --name "$prefix-provision" --memory 256m --network "$once_network" \
    --env-file "$once_env" "$relay_image" serve > "$work/$once_name.log" 2>&1
  once_status=$?
  set -e
  docker rm -f "$prefix-provision" >/dev/null 2>&1 || true
  if grep -q -e "$redis_password" -e "PRIVATE KEY" "$work/$once_name.log"; then
    fail "$once_name: the relay's output contains a secret"
  fi
}
timeout_run() { # SECONDS COMMAND...: a bound that does not depend on GNU timeout
  python3 -c 'import subprocess, sys
try:
    sys.exit(subprocess.run(sys.argv[2:], timeout=int(sys.argv[1])).returncode)
except subprocess.TimeoutExpired:
    sys.exit(124)' "$@"
}
env_with() { # OUTPUT NAME VALUE: relay.env with one variable replaced
  { grep -v "^$2=" "$work/relay.env"; printf '%s=%s\n' "$2" "$3"; } > "$1"
}

# 1. A second relay process where the first already holds the ports (an old
#    process that was never stopped). It must refuse to start, and the relay
#    that is serving must stay ready.
run_once port-bound "$work/relay.env" "container:$relay"
[ "$once_status" = 1 ] || { cat "$work/port-bound.log"; fail "a relay started although its ports were taken (exit $once_status)"; }
grep -q -i "address already in use\|address in use" "$work/port-bound.log" \
  || { cat "$work/port-bound.log"; fail "the port conflict is not named"; }
sleep 2
[ "$(readyz)" = '{"status":"ready"}' ] || fail "the serving relay stopped being ready after another process failed to bind"
ok "port already bound: the second relay exits 1 naming the address in use, and the serving relay stays ready"
docker stop -t 60 "$relay" >/dev/null
docker rm "$relay" >/dev/null

# 2. The wrong Redis password (a mistyped or stale secret).
env_with "$work/wrong-password.env" AT_REDIS_URL "rediss://:$(openssl rand -hex 24)@agentuplink-redis.internal:6379/0"
run_once wrong-password "$work/wrong-password.env"
[ "$once_status" = 1 ] || { cat "$work/wrong-password.log"; fail "a relay started with the wrong Redis password (exit $once_status)"; }
ok "wrong Redis password: exit 1 ($(grep -v "^tunnel-relay .* starting$" "$work/wrong-password.log" | tail -1 | cut -c1-160))"

# 3. Redis unreachable when the relay starts.
# printf, so this file holds no URL with a password in it for the secret scan to find.
env_with "$work/no-redis.env" AT_REDIS_URL "$(printf 'rediss://%s@no-such-redis.internal:6379/0' ":$redis_password")"
run_once no-redis "$work/no-redis.env"
[ "$once_status" = 1 ] || { cat "$work/no-redis.log"; fail "a relay started without Redis (exit $once_status)"; }
ok "Redis unreachable at start: exit 1 ($(grep -v "^tunnel-relay .* starting$" "$work/no-redis.log" | tail -1 | cut -c1-160))"

# 4. A secret that is not what its name says.
env_with "$work/bad-secret.env" AT_DEVICE_TLS_KEY_B64 "not base64!"
run_once bad-secret "$work/bad-secret.env"
[ "$once_status" = 1 ] || fail "the entrypoint accepted a secret that is not base64"
grep -q "secret AT_DEVICE_TLS_KEY_B64 is not valid base64" "$work/bad-secret.log" || fail "the bad secret is not named"
grep -v '^AT_OIDC_JWKS_B64=' "$work/relay.env" > "$work/missing-secret.env"
run_once missing-secret "$work/missing-secret.env"
[ "$once_status" = 1 ] || fail "the entrypoint started without a required secret"
grep -q "secret AT_OIDC_JWKS_B64 is not set" "$work/missing-secret.log" || fail "the missing secret is not named"
ok "a malformed secret and a missing secret: the entrypoint exits 1 naming the variable"

# 5. An expired certificate. The relay cannot refuse it without refusing to
#    restart during an incident, so it starts, says so in a line nobody can
#    miss, and a client is refused; the metric and the alert rule carry the
#    same fact to whoever is not reading the log.
direct_openssl x509 -req -in "$pki/consumer-server.csr" -CA "$pki/consumer-ca.pem" -CAkey "$pki/consumer-ca-key.pem" \
  -CAcreateserial -not_before 20200101000000Z -not_after 20200102000000Z \
  -extfile "$pki/consumer-server.ext" -out "$pki/consumer-server-expired.pem"
env_with "$work/expired.env" AT_CONSUMER_TLS_CERT_CHAIN_B64 "$(b64 "$pki/consumer-server-expired.pem")"
docker run -d --name "$relay" --memory 256m --network "$net" --env-file "$work/expired.env" \
  -p "127.0.0.1:$consumer_port:8443" -p "127.0.0.1:$device_port:9443" "$relay_image" >/dev/null
for _ in $(seq 1 100); do
  logged "$relay" "tunnel-relay listening:" && break
  sleep 0.2
done
logged "$relay" "tunnel-relay certificate ERROR: certificate=consumer_server not_after=2020-01-02T00:00:00Z state=expired" \
  || { docker logs "$relay" 2>&1 | tail -20; fail "the relay did not report its expired certificate"; }
set +e
expired_curl=$(curl -sS --max-time 5 --cacert "$pki/consumer-ca.pem" "https://127.0.0.1:$consumer_port/readyz" 2>&1)
expired_status=$?
set -e
[ "$expired_status" != 0 ] || fail "a client accepted the expired certificate"
case "$expired_curl" in *expired*) ;; *) fail "the client did not refuse the certificate as expired: $expired_curl" ;; esac
ok "expired certificate: the relay logs ERROR state=expired for consumer_server, keeps running, and curl refuses it as expired"

# 6. A device that still holds the credentials of an older deployment, after
#    the deployment's certificates were issued again as ML-DSA-65. It must not
#    be admitted, and what it is told must say why. Two devices:
#    old-pki: everything as it was (an RSA key, a certificate from the old RSA
#             device CA, the old relay CA as its trust);
#    resigned: its old RSA key with a certificate newly signed by the new
#             device CA and the new relay CA, the shortcut of signing an old
#             request again instead of enrolling the device again.
old_pki=$work/old-pki
mkdir -p "$old_pki"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=old relay CA" \
  -keyout "$old_pki/relay-ca-key.pem" -out "$old_pki/relay-ca.pem" 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=old device CA" \
  -keyout "$old_pki/device-ca-key.pem" -out "$old_pki/device-ca.pem" 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -subj "/CN=old device" \
  -keyout "$old_pki/device-key.pem" -out "$old_pki/device.csr" 2>/dev/null
openssl x509 -req -in "$old_pki/device.csr" -CA "$old_pki/device-ca.pem" -CAkey "$old_pki/device-ca-key.pem" \
  -CAcreateserial -days 1 -extfile "$pki/device.ext" -out "$old_pki/old-cert.pem" 2>/dev/null
direct_openssl x509 -req -in "$old_pki/device.csr" -CA "$pki/device-ca.pem" -CAkey "$pki/device-ca-key.pem" \
  -CAcreateserial -days 1 -extfile "$pki/device.ext" -out "$old_pki/resigned-cert.pem" 2>/dev/null
# old_device NAME CERTIFICATE RELAY-CA: run its connect for at most 20 s.
old_device() {
  old_dir=$work/$1
  mkdir -p "$old_dir/credentials"
  sed 's/^device_canary = .*/device_canary = "old-device"/' "$device_dir/client.toml" > "$old_dir/client.toml"
  cp "$old_pki/device-key.pem" "$old_dir/credentials/device-key.pem"
  cp "$2" "$old_dir/credentials/device-cert-chain.pem"
  cp "$3" "$old_dir/credentials/relay-ca.pem"
  chmod 600 "$old_dir/credentials/device-key.pem"
  admitted_before=$(docker logs "$relay" 2>&1 | grep -c '"phase":"session_admitted"' || true)
  set +e
  timeout_run 20 "$client" connect --config "$old_dir/client.toml" --json > "$old_dir/connect.log" 2>&1
  old_status=$?
  set -e
  admitted_after=$(docker logs "$relay" 2>&1 | grep -c '"phase":"session_admitted"' || true)
  [ "$admitted_before" = "$admitted_after" ] || fail "$1: the relay admitted a device with old credentials"
  [ "$old_status" != 0 ] || fail "$1: connect exited 0 with old credentials"
  ! grep -q "PRIVATE KEY" "$old_dir/connect.log" || fail "$1: the device printed key material"
  [ "$old_status" = 3 ] || fail "$1: connect exited $old_status, not 3 (a credential error)"
  grep -q '"code":"CREDENTIAL_ERROR".*require ML-DSA-65.*Enrol the device again' "$old_dir/connect.log" \
    || { cat "$old_dir/connect.log"; fail "$1: the refusal does not name the credential and the algorithm required"; }
}
old_device old-pki "$old_pki/old-cert.pem" "$old_pki/relay-ca.pem"
ok "old RSA device, old CAs: not admitted; connect exits 3 with CREDENTIAL_ERROR naming ML-DSA-65 and how to enrol again"
old_device resigned "$old_pki/resigned-cert.pem" "$pki/relay-ca.pem"
ok "old RSA key with a certificate signed again by the new CA: not admitted; connect exits 3 with CREDENTIAL_ERROR naming ML-DSA-65 and how to enrol again"
# This client refuses its own old credentials before it dials, so the relay
# sees nothing of either device.
# OLD_TUNNEL_CLIENT names a device client built before ML-DSA-65 (optional):
# the binary a device of an older deployment really runs. It does dial, so
# this prints what it says and what the relay logs for the refused handshake.
# old_binary NAME RELAY-CA: its RSA credentials, trusting the given relay CA.
old_binary() {
  old_dir=$work/$1
  mkdir -p "$old_dir/credentials"
  sed 's/^device_canary = .*/device_canary = "old-device"/' "$device_dir/client.toml" > "$old_dir/client.toml"
  cp "$old_pki/device-key.pem" "$old_dir/credentials/device-key.pem"
  cp "$old_pki/old-cert.pem" "$old_dir/credentials/device-cert-chain.pem"
  cp "$2" "$old_dir/credentials/relay-ca.pem"
  chmod 600 "$old_dir/credentials/device-key.pem"
  admitted_before=$(docker logs "$relay" 2>&1 | grep -c '"phase":"session_admitted"' || true)
  lines_before=$(docker logs "$relay" 2>&1 | wc -l | tr -d ' ')
  set +e
  timeout_run 20 "$OLD_TUNNEL_CLIENT" connect --config "$old_dir/client.toml" --json > "$old_dir/connect.log" 2>&1
  old_status=$?
  set -e
  admitted_after=$(docker logs "$relay" 2>&1 | grep -c '"phase":"session_admitted"' || true)
  [ "$admitted_before" = "$admitted_after" ] || fail "$1: the relay admitted an old client with RSA credentials"
  [ "$old_status" != 0 ] || fail "$1: the old client's connect exited 0"
  echo "-- $1: the old client's connect exited $old_status (124 means it was still retrying after 20 s) and printed:"
  grep -v '^$' "$old_dir/connect.log" | tail -4 | cut -c1-500
  echo "-- $1: the relay logged meanwhile:"
  docker logs "$relay" 2>&1 | tail -n "+$((lines_before + 1))" | cut -c1-500 | sort | uniq -c | head -6
}
if [ -n "${OLD_TUNNEL_CLIENT:-}" ]; then
  echo "old client: $("$OLD_TUNNEL_CLIENT" --version 2>&1 | head -1)"
  old_binary old-binary-old-ca "$old_pki/relay-ca.pem"
  old_binary old-binary-new-ca "$pki/relay-ca.pem"
  ok "an older client binary with RSA credentials is not admitted, whichever relay CA it trusts"
fi
# The device enrolled against the new CAs still connects beside them.
"$client" connect --config "$device_dir/client.toml" --json > "$work/connect3.log" 2> "$work/connect3.err" &
client_pid=$!
for _ in $(seq 1 100); do
  [ "$(docker logs "$relay" 2>&1 | grep -c '"phase":"session_admitted"' || true)" -gt "$admitted_after" ] && break
  sleep 0.2
done
[ "$(docker logs "$relay" 2>&1 | grep -c '"phase":"session_admitted"' || true)" -gt "$admitted_after" ] \
  || { tail -5 "$work/connect3.err"; fail "the device with ML-DSA-65 credentials was not admitted"; }
kill -TERM "$client_pid"; wait "$client_pid" 2>/dev/null || true
client_pid=""
ok "the device enrolled with ML-DSA-65 credentials is admitted by the same relay"
echo "proof complete nonce=$nonce"
