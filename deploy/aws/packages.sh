#!/bin/sh
# On a fresh Ubuntu 24.04 Arm demo host only, as root via Systems Manager.
# All installation traffic must use HTTPS. Never start the default plaintext
# Redis instance or leave a renewal job that needs ongoing DNS permissions.
set -eu
umask 077
test "$(uname -m)" = aarch64
. /etc/os-release
test "$ID" = ubuntu && test "$VERSION_ID" = 24.04
cloud-init status --wait >/dev/null
test ! -e /etc/agentuplink/relay/relay.toml
install -d -m 700 /root/agentuplink-setup
cd /root/agentuplink-setup
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
sed -Ei 's@http://([a-z0-9-]+\.ec2\.)?ports\.ubuntu\.com/ubuntu-ports/?@https://ports.ubuntu.com/ubuntu-ports/@g' /etc/apt/sources.list.d/ubuntu.sources
echo 'demo packages starting'
systemctl mask redis-server.service >mask.log 2>&1
apt-get -o Acquire::Retries=3 -o APT::Update::Error-Mode=any update >apt-update.log 2>&1 || { echo 'demo apt update failed'; exit 10; }
apt-get -o Acquire::Retries=3 -y --no-install-recommends install ca-certificates openssl certbot python3-boto3 redis-server redis-tools curl gcc libc6-dev make perl >packages.log 2>&1 || { echo 'demo apt install failed'; exit 11; }
systemctl disable --now certbot.timer >certbot-timer.log 2>&1
getent passwd redis >/dev/null
python3 -c 'import boto3,tomllib'
echo 'demo packages ready'
