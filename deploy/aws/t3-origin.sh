#!/bin/sh
# Make the client identity that CloudFront shows the relay for T3 Connect, and
# import it into ACM.  Runs on the operator machine, once; see t3-connect.md.
# It prints the two things others need, which are no secrets.  The keys exist
# in a private directory for as long as this runs.  With --check it makes and
# judges them with this machine's OpenSSL, and imports nothing.
set -eu
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
cd "$work"

# The relay goes by this one key, and forgets it when its pin is taken out of
# the configuration, so the certificate need not end before the deployment.
days=3650
# A trial names its own, to find it again and leave the live one alone.
name=${T3_ORIGIN_NAME:-t3-connect-cloudfront.invalid}
cat >openssl.cnf <<EOF
[req]
distinguished_name = name
prompt = no
[name]
CN = Agent Uplink T3 Connect CloudFront origin
[ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign
subjectKeyIdentifier = hash
[client]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
subjectAltName = DNS:$name
authorityKeyIdentifier = keyid:always
EOF
for key in ca client; do
    openssl ecparam -genkey -name prime256v1 -noout -out "$key.ec"
    openssl pkcs8 -topk8 -nocrypt -in "$key.ec" -out "$key-key.pem"
done
openssl req -new -x509 -sha256 -config openssl.cnf -extensions ca -days "$days" \
    -key ca-key.pem -out ca.pem
# A subject of its own.  OpenSSL 4.1 takes a certificate that names itself as
# its issuer for a self-signed one, and refuses it.
openssl req -new -sha256 -config openssl.cnf -key client-key.pem -out client.csr \
    -subj '/CN=Agent Uplink T3 Connect CloudFront client'
openssl x509 -req -sha256 -in client.csr -CA ca.pem -CAkey ca-key.pem \
    -set_serial "0x$(openssl rand -hex 8)" -days "$days" \
    -extfile openssl.cnf -extensions client -out client.pem 2>/dev/null
openssl verify -purpose sslclient -CAfile ca.pem client.pem >/dev/null
pin=$(openssl x509 -in client.pem -pubkey -noout | openssl pkey -pubin -outform DER |
    openssl dgst -sha256 | sed 's/^.*= *//')
test "${#pin}" = 64
if test "${1:-}" = --check; then
    echo "ok   $(openssl version) makes a client certificate that it accepts"
    exit 0
fi

arn=$(aws acm import-certificate --region us-east-1 \
    --certificate fileb://client.pem --private-key fileb://client-key.pem \
    --certificate-chain fileb://ca.pem \
    --tags Key=AgentUplinkDemo,Value=t3-connect-origin \
    --query CertificateArn --output text)

echo '# For the stack, on this machine:'
echo "ORIGIN_CLIENT_ARN=$arn"
echo '# For t3-connect.sh, on the host:'
echo "export T3_ORIGIN_PIN=$pin"
echo "export T3_ORIGIN_CA=$(openssl base64 -A -in ca.pem)"
