#!/bin/sh
# Run once after the DNS A record is live. The operator must have accepted
# the current Let's Encrypt Subscriber Agreement before setting the flag.
set -eu
umask 077
test "${AGREE_LETS_ENCRYPT_TERMS:-no}" = yes
: "${DEMO_DOMAIN:?Set the new demo FQDN}" "${DEMO_ZONE:?Set the hosted zone ID}"
cd /root/agentuplink-setup
test -s challenge.py
certbot certonly --non-interactive --agree-tos --register-unsafely-without-email \
  --manual --preferred-challenges dns --keep-until-expiring \
  --manual-auth-hook '/usr/bin/python3 /root/agentuplink-setup/challenge.py CREATE' \
  --manual-cleanup-hook '/usr/bin/python3 /root/agentuplink-setup/challenge.py DELETE' \
  --key-type ecdsa --elliptic-curve secp256r1 -d "$DEMO_DOMAIN" >issue.log 2>&1 || {
  echo 'demo certificate issuance failed'
  exit 12
}
dir=/etc/letsencrypt/live/$DEMO_DOMAIN
test -s "$dir/privkey.pem"
openssl verify -purpose sslserver -verify_hostname "$DEMO_DOMAIN" \
  -untrusted "$dir/chain.pem" "$dir/cert.pem" >verify.log
openssl x509 -checkend 2764800 -noout -in "$dir/cert.pem" >>verify.log
echo 'demo server certificate ready'
