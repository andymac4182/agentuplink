#!/usr/bin/env bash
#
# Make a short-lived direct ML-DSA-65 certificate hierarchy and exercise the
# shipped device credential CLI.  All material is created below a private
# temporary directory and is removed on exit.  The script intentionally never
# prints a key, certificate, CSR, or command output.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: scripts/direct-pki-walkthrough.sh [--client-bin PATH]

Create and validate synthetic direct ML-DSA-65 server, peer, and device
credentials.  The exit-node binary defaults to target/debug/tunnel-exit-node;
TUNNEL_EXIT_NODE_BIN or --client-bin can select another existing binary.
EOF
}

die() {
    printf 'direct-pki: %s\n' "$1" >&2
    exit 1
}

script_dir="$(CDPATH=; cd -- "$(dirname -- "$0")" && pwd)"
repo_root="$(CDPATH=; cd -- "$script_dir/.." && pwd)"
client_bin=${TUNNEL_EXIT_NODE_BIN:-"$repo_root/target/debug/tunnel-exit-node"}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --client-bin)
            [ "$#" -ge 2 ] || die "--client-bin requires PATH"
            client_bin=$2
            shift 2
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            die "unknown argument (use --help)"
            ;;
    esac
done

command -v openssl >/dev/null 2>&1 || die "openssl is required"
if [ ! -x "$client_bin" ]; then
    die "an executable tunnel-exit-node is required; set TUNNEL_EXIT_NODE_BIN or --client-bin"
fi

openssl_version=$(openssl version | awk 'NR == 1 { print $2 }')
openssl_major=${openssl_version%%.*}
openssl_minor=${openssl_version#*.}
openssl_minor=${openssl_minor%%.*}
case "$openssl_major" in
    ''|*[!0-9]*) die "could not parse the OpenSSL version" ;;
esac
case "$openssl_minor" in
    ''|*[!0-9]*) die "could not parse the OpenSSL version" ;;
esac
if [ "$openssl_major" -lt 3 ] || {
    [ "$openssl_major" -eq 3 ] && [ "$openssl_minor" -lt 5 ]
}; then
    die "OpenSSL >= 3.5 is required for ML-DSA-65"
fi

umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/direct-pki.XXXXXX") || die "could not create a private temporary directory"
chmod 700 "$work"
cleanup() {
    if [ -n "${work:-}" ] && [ -d "$work" ]; then
        rm -rf "$work"
    fi
}
trap cleanup EXIT

if ! openssl list -public-key-algorithms 2>"$work/openssl.err" \
    | grep -Fqi 'ML-DSA-65'; then
    die "this OpenSSL build does not provide ML-DSA-65"
fi

quiet() {
    "$@" >"$work/command.out" 2>"$work/command.err" || die "a synthetic PKI command failed"
}

capture() {
    output=$1
    shift
    "$@" >"$output" 2>"$work/command.err" || die "a synthetic PKI command failed"
}

assert_text() {
    pattern=$1
    file=$2
    grep -Fqi -- "$pattern" "$file" || die "a generated certificate missed a required field"
}

assert_ml_dsa_certificate() {
    certificate=$1
    report=$2
    capture "$report" openssl x509 -in "$certificate" -noout -text
    assert_text 'ML-DSA-65' "$report"
    count=$(grep -Fci -- 'ML-DSA-65' "$report" || true)
    [ "$count" -ge 2 ] || die "a direct certificate did not use ML-DSA-65 for key and signature"
}

device_id=33333333-3333-4333-8333-333333333333
peer_id=relay-direct-pki

# The direct issuer is synthetic and disposable.  A production issuer key must
# be generated and stored outside the relay/device hosts, with an owner-only
# ACL and an offline backup policy; it must never be copied into a repository.
quiet openssl genpkey -algorithm ML-DSA-65 -out "$work/issuer-key.pem"
quiet openssl req -new -x509 -key "$work/issuer-key.pem" -days 2 \
    -subj '/CN=Agent Uplink direct walkthrough issuer' \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:1' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -addext 'subjectKeyIdentifier=hash' \
    -out "$work/issuer.pem"
assert_ml_dsa_certificate "$work/issuer.pem" "$work/issuer.txt"

# Direct listener certificate: its DNS SAN is the relay host used by the
# device URL, and serverAuth is required by the TLS client verifier.
quiet openssl genpkey -algorithm ML-DSA-65 -out "$work/server-key.pem"
quiet openssl req -new -key "$work/server-key.pem" \
    -subj '/CN=relay.direct-pki.test' -out "$work/server.csr.pem"
cat >"$work/server.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:relay.direct-pki.test
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EOF
quiet openssl x509 -req -in "$work/server.csr.pem" -CA "$work/issuer.pem" \
    -CAkey "$work/issuer-key.pem" -CAcreateserial -CAserial "$work/server.srl" \
    -days 1 -extfile "$work/server.ext" -out "$work/server.pem"
assert_ml_dsa_certificate "$work/server.pem" "$work/server.txt"
assert_text 'DNS:relay.direct-pki.test' "$work/server.txt"
quiet openssl verify -purpose sslserver -CAfile "$work/issuer.pem" "$work/server.pem"

# Private relay peers use one identity in both directions: clientAuth when a
# peer dials another relay and serverAuth when it accepts private H3.
quiet openssl genpkey -algorithm ML-DSA-65 -out "$work/peer-key.pem"
quiet openssl req -new -key "$work/peer-key.pem" \
    -subj '/CN=relay peer direct-pki' -out "$work/peer.csr.pem"
cat >"$work/peer.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=URI:urn:agent-tunnel:peer:$peer_id,DNS:relay-peer.direct-pki.test
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EOF
quiet openssl x509 -req -in "$work/peer.csr.pem" -CA "$work/issuer.pem" \
    -CAkey "$work/issuer-key.pem" -CAcreateserial -CAserial "$work/peer.srl" \
    -days 1 -extfile "$work/peer.ext" -out "$work/peer.pem"
assert_ml_dsa_certificate "$work/peer.pem" "$work/peer.txt"
assert_text "URI:urn:agent-tunnel:peer:$peer_id" "$work/peer.txt"
quiet openssl verify -purpose sslserver -CAfile "$work/issuer.pem" "$work/peer.pem"
quiet openssl verify -purpose sslclient -CAfile "$work/issuer.pem" "$work/peer.pem"

# Use the existing CLI for the device key and CSR.  The private ML-DSA-65 key
# is generated by the client in the private temporary profile directory; only
# the CSR is handed to the synthetic issuer below.
cat >"$work/client.toml" <<EOF
device_id = "$device_id"
relay_url = "wss://relay.direct-pki.test/v1/tunnel/control"

[credentials]
client_certificate = "$work/installed-device.pem"
client_key = "$work/device-key.pem"
server_ca = "$work/installed-server-ca.pem"
EOF
quiet "$client_bin" config check --config "$work/client.toml"
quiet "$client_bin" credentials create --config "$work/client.toml" \
    --csr-out "$work/device.csr.pem"
capture "$work/device-csr.txt" openssl req -in "$work/device.csr.pem" -noout -text
assert_text 'ML-DSA-65' "$work/device-csr.txt"

cat >"$work/device.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectAltName=URI:urn:agent-tunnel:device:$device_id
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EOF
quiet openssl x509 -req -in "$work/device.csr.pem" -CA "$work/issuer.pem" \
    -CAkey "$work/issuer-key.pem" -CAcreateserial -CAserial "$work/device.srl" \
    -days 1 -extfile "$work/device.ext" -out "$work/device.pem"
assert_ml_dsa_certificate "$work/device.pem" "$work/device.txt"
assert_text "URI:urn:agent-tunnel:device:$device_id" "$work/device.txt"
quiet openssl verify -purpose sslclient -CAfile "$work/issuer.pem" "$work/device.pem"

# Import exercises the real key-match, UUID-role, X.509-v3, validity, and
# direct ML-DSA-65 checks.  It also tests the atomic installation of the
# certificate and server trust bundle without contacting Redis or a relay.
quiet "$client_bin" credentials import --config "$work/client.toml" \
    --certificate "$work/device.pem" --server-ca "$work/issuer.pem"
[ -s "$work/installed-device.pem" ] || die "credential import did not install the certificate"
[ -s "$work/installed-server-ca.pem" ] || die "credential import did not install the server CA"
quiet "$client_bin" doctor --config "$work/client.toml" --json

printf '%s\n' 'direct-pki: synthetic ML-DSA-65 server, peer, and device provisioning passed'
