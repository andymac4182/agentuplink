#!/bin/sh
# Runs on one host of the AWS cluster (deploy/aws/cluster.yaml), as root, sent
# by deploy/aws/cluster.py over Systems Manager. It installs a pinned release
# beside the running one, switches to it, and answers what the host runs.
#
#   cluster-node.sh setup ROLE       once per host: account, state volume, unit
#   cluster-node.sh preflight ROLE
#   cluster-node.sh install ROLE TAG SOURCE_SHA ARCHIVE_SHA256
#   cluster-node.sh validate ROLE SOURCE_SHA NODE ENDPOINT CATALOG_MODE
#   cluster-node.sh verify ROLE SOURCE_SHA
#   cluster-node.sh activate ROLE SOURCE_SHA
#   cluster-node.sh stop ROLE
#   cluster-node.sh start ROLE SOURCE_SHA
#   cluster-node.sh status ROLE
#
# ROLE is relay. Layout on the host:
#   /opt/agentuplink/releases/<sha>/   one directory per installed release
#   /opt/agentuplink/current           symlink to the release that runs
#   /opt/agentuplink/previous          symlink to the release it replaced
#   /etc/agentuplink/                  configuration and credentials (created
#                                      empty by setup, never written here)
#   /var/lib/agentuplink/              the host's state volume
# The service units run /opt/agentuplink/current/<binary>, so switching a
# release is one atomic rename and going back is the same rename.
#
# Every failure prints `FAILED <what>` and `fix: <what to do>` and exits 1.
set -eu
umask 077

root=${AGENTUPLINK_ROOT:-/opt/agentuplink}
etc=${AGENTUPLINK_ETC:-/etc/agentuplink}
state_dir=${AGENTUPLINK_STATE:-/var/lib/agentuplink}
unit_dir=${AGENTUPLINK_UNIT_DIR:-/etc/systemd/system}
account=agentuplink
repository=andymac4182/agentuplink
target=aarch64-unknown-linux-gnu

fail() {
  printf 'FAILED %s\n       fix: %s\n' "$1" "$2" >&2
  exit 1
}

command=${1:-}
role=${2:-}
case "$role" in
  relay) binary=tunnel-relay unit=agentuplink-relay.service ;;
  *) fail "role must be relay, got '${role}'" "run this through deploy/aws/cluster.py" ;;
esac

is_commit() {
  case "$1" in
    *[!0-9a-f]* | "") return 1 ;;
  esac
  [ "${#1}" = 40 ]
}

# Check the relay build against the verified release manifest.
reported_commit() {
  "$1" --version 2>/dev/null | sed -n 's/^tunnel-relay [^ ]* commit=\([^ ]*\)$/\1/p'
}

# point LINK TARGET: make LINK a symlink to TARGET in one atomic rename, so
# there is no moment at which the service unit's path does not resolve.
point() {
  python3 -I -c 'import os, sys
link, target = sys.argv[1:]
os.symlink(target, link + ".new")
os.replace(link + ".new", link)' "$1" "$2"
}

current_commit() {
  if [ -L "$root/current" ]; then basename "$(readlink "$root/current")"; else echo none; fi
}

case "$command" in
  setup)
    # Once per host, and safe to run again: it never starts a service, never
    # formats a volume that holds a filesystem, and writes no credential.
    [ "$(id -u)" = 0 ] || fail "not running as root" "Systems Manager runs commands as root; do not run this by hand as another user"
    getent passwd "$account" >/dev/null 2>&1 \
      || useradd --system --user-group --home-dir "$state_dir" --no-create-home --shell /usr/sbin/nologin "$account" \
      || fail "could not create the account $account" "read the useradd error above"
    install -d -m 755 "$root" "$root/releases"
    install -d -m 750 -o root -g "$account" "$etc"
    install -d -m 755 "$state_dir"
    if ! mountpoint -q "$state_dir"; then
      # The stack attaches one data volume to each host. It is the only disk
      # that is not the one holding /; anything else is refused, not guessed.
      root_disk=$(lsblk -no PKNAME "$(findmnt -no SOURCE /)" | head -n 1)
      volume=""
      count=0
      for disk in $(lsblk -dno NAME,TYPE | awk '$2 == "disk" { print $1 }'); do
        [ "$disk" = "$root_disk" ] && continue
        volume=/dev/$disk
        count=$((count + 1))
      done
      [ "$count" = 1 ] || fail "expected one data volume besides the root disk, found $count" "attach the state volume of deploy/aws/cluster.yaml to this instance (and nothing else), then run setup again"
      if ! blkid "$volume" >/dev/null 2>&1; then
        mkfs.ext4 -q -L agentuplink-state "$volume" || fail "could not format $volume" "read the mkfs error above"
      fi
      grep -q "[[:space:]]${state_dir}[[:space:]]" /etc/fstab \
        || printf 'LABEL=agentuplink-state %s ext4 defaults,nofail 0 2\n' "$state_dir" >>/etc/fstab
      mount "$state_dir" || fail "could not mount $volume at $state_dir" "it holds a filesystem this script did not make: mount it by hand, or attach the right volume"
    fi
    chown "$account:$account" "$state_dir"
    chmod 700 "$state_dir"
    config=relay.toml
    cat >"$unit_dir/$unit.new" <<UNIT
# Written by deploy/aws/cluster-node.sh setup. It runs whichever release
# $root/current points at; deploy/aws/cluster.py switches that link.
[Unit]
Description=Agent Uplink $role ($binary serve)
Documentation=https://github.com/$repository/blob/main/docs/deployment.md
Wants=network-online.target
After=network-online.target
# Allow retries while the registry becomes reachable.
StartLimitIntervalSec=600
StartLimitBurst=20

[Service]
Type=exec
User=$account
Group=$account
UMask=0077
ExecStart=$root/current/$binary serve --config $etc/$config
KillSignal=SIGTERM
KillMode=mixed
SuccessExitStatus=130
TimeoutStopSec=45s
Restart=on-failure
RestartSec=10s
Environment=RUST_LOG=info
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=$state_dir

[Install]
WantedBy=multi-user.target
UNIT
    chmod 644 "$unit_dir/$unit.new"
    mv "$unit_dir/$unit.new" "$unit_dir/$unit"
    systemctl daemon-reload
    systemctl enable "$unit" >/dev/null 2>&1 || fail "could not enable $unit" "read \`systemctl status $unit\`"
    printf 'ok %s host is set up: account %s, state at %s, %s enabled and not started\n' "$role" "$account" "$state_dir" "$unit"
    ;;

  preflight)
    [ "$(id -u)" = 0 ] || fail "not running as root" "Systems Manager runs commands as root; do not run this by hand as another user"
    [ "$(uname -m)" = aarch64 ] || fail "this host is $(uname -m), not aarch64" "the cluster template uses Arm instances; the release archive installed is aarch64"
    systemctl cat "$unit" >/dev/null 2>&1 \
      || fail "the service $unit is not installed" "finish the first-time host setup (docs/deployment.md, \"AWS: first deployment\")"
    config=$etc/relay.toml
    [ -s "$config" ] || fail "$config is missing" "write the relay's configuration (docs/deployment.md, \"AWS: first deployment\")"
    if [ -x "$root/current/tunnel-relay" ]; then
      "$root/current/tunnel-relay" check-serve-config --config "$config" >/dev/null 2>"$root/.check.err" \
        || fail "the relay refuses its configuration: $(tail -n 1 "$root/.check.err")" "correct $config; \`tunnel-relay check-serve-config --config $config\` names the field"
    fi
    # Every certificate the relay serves, by the keys that name them.
    for key in device_tls_cert_chain consumer_tls_cert_chain; do
      path=$(sed -n "s/^$key *= *\"\\(.*\\)\"/\\1/p" "$config" | head -n 1)
      [ -n "$path" ] || continue
      [ -s "$path" ] || fail "$key names $path, which is missing or empty" "install the certificate chain at that path"
      openssl x509 -in "$path" -noout -checkend 0 >/dev/null 2>&1 \
        || fail "the certificate at $path ($key) has expired" "issue a new certificate and install it before deploying (docs/deployment.md, \"Certificates\")"
      openssl x509 -in "$path" -noout -checkend 259200 >/dev/null 2>&1 \
        || printf 'warning: the certificate at %s (%s) expires within 3 days\n' "$path" "$key"
    done
    printf 'ok %s preflight: unit installed, running release %s\n' "$role" "$(current_commit)"
    ;;

  install)
    tag=${3:-} sha=${4:-} digest=${5:-}
    is_commit "$sha" || fail "'$sha' is not a full commit" "run this through deploy/aws/cluster.py"
    case "$tag" in
      v[0-9]*-main.[1-9]*."$(printf '%s' "$sha" | cut -c1-12)") ;;
      *) fail "release tag '$tag' does not name commit $sha" "run this through deploy/aws/cluster.py, which pairs them" ;;
    esac
    case "$digest" in
      *[!0-9a-f]* | "") fail "the archive digest is not a SHA-256" "run this through deploy/aws/cluster.py" ;;
    esac
    [ "${#digest}" = 64 ] || fail "the archive digest is not a SHA-256" "run this through deploy/aws/cluster.py"
    if [ -x "$root/releases/$sha/$binary" ]; then
      printf 'ok %s already installed at %s\n' "$sha" "$root/releases/$sha"
      exit 0
    fi
    # Not mkdir: the umask above would leave a directory the service account
    # cannot enter.
    install -d -m 755 "$root" "$root/releases"
    staging=$(mktemp -d "$root/releases/.incoming.XXXXXXXX")
    trap 'rm -rf -- "$staging"' EXIT
    archive="agentuplink-$tag-$target.tar.gz"
    curl -q -fsSL --max-time 300 --proto '=https' --proto-redir '=https' \
      "https://github.com/$repository/releases/download/$tag/$archive" -o "$staging/archive" \
      || fail "could not download $archive" "check this host's outbound HTTPS route (NAT) and that release $tag exists"
    printf '%s  %s\n' "$digest" "$staging/archive" | sha256sum --check --status - \
      || fail "the downloaded archive is not the one that was verified (SHA-256 differs)" "do not install it; run the deploy again, and if it repeats, compare the release's .sha256 asset with the digest cluster.py printed"
    python3 -I - "$staging" "$tag" "$sha" "$target" <<'PY' || fail "the release archive is not what its name says" "do not install it; verify the release with scripts/verify_release_archive.py"
import json, shutil, sys, tarfile
staging, tag, sha, target = sys.argv[1:]
with tarfile.open(staging + "/archive", "r:gz") as archive:
    manifest = json.load(archive.extractfile("release.json"))
    expected = dict(version=tag, sourceSha=sha, target=target, ciRun=tag.split(".")[-2], channel="development")
    if manifest != expected:
        sys.exit("release manifest mismatch")
    for name in ("tunnel-relay", "tunnel-exit-node"):
        item = archive.getmember("bin/" + name)
        if not item.isfile() or not 0 < item.size <= 256 * 1024 * 1024:
            sys.exit("invalid release member " + name)
        with archive.extractfile(item) as source, open(staging + "/" + name, "xb") as output:
            shutil.copyfileobj(source, output)
PY
    rm -f "$staging/archive"
    chmod 755 "$staging"/tunnel-*
    said=$(reported_commit "$staging/tunnel-relay")
    [ "$said" = "$sha" ] \
      || fail "the relay in release $tag reports commit '${said:-nothing}', not $sha" "this release was built before relays reported their commit, or is not the build it claims; deploy a commit at or after the one that added \`tunnel-relay --version\`"
    chmod 755 "$staging"
    mv "$staging" "$root/releases/$sha"
    trap - EXIT
    printf 'ok installed %s (%s) at %s; nothing is running it yet\n' "$sha" "$tag" "$root/releases/$sha"
    ;;

  validate)
    sha=${3:-}
    is_commit "$sha" || fail "invalid release" "run this through deploy/aws/cluster.py"
    candidate=$root/releases/$sha/tunnel-relay
    [ "$(reported_commit "$candidate")" = "$sha" ] || fail "unexpected relay build" "verify the installed release"
    runuser -u "$account" -- "$candidate" check-serve-config --config "$etc/relay.toml" >/dev/null 2>&1 \
      || fail "candidate refused relay.toml" "check the distributed membership configuration with the candidate before draining"
    runuser -u "$account" -- "$candidate" check-credentials --config "$etc/relay.toml" >/dev/null 2>&1 \
      || fail "candidate refused serving credentials" "run check-credentials as agentuplink and replace incompatible keys before deploying"
    runuser -u "$account" -- python3 -I - "$etc/relay.toml" "$4" "$5" "$6" <<'PYCONFIG' || fail "invalid distributed membership profile" "check node_id, advertised stack endpoint, TCP peer port, metrics_bind and catalog mode"
import hashlib, json, sys, tomllib
from pathlib import Path
from urllib.parse import urlsplit
path, node, endpoint, mode = sys.argv[1:]
with open(path, "rb") as source:
    cfg = tomllib.load(source)
cluster = cfg["cluster"]
port = endpoint.rsplit(":", 1)[1]
url = cfg.get("redis_url") or Path(cfg["redis_url_path"]).read_text().strip()
server = urlsplit(url)
if not (
    server.scheme == "rediss" and server.hostname
    and cfg.get("consumer_bind") == "0.0.0.0:8443"
    and cfg.get("device_bind") == "0.0.0.0:9443"
    and cfg["node_id"] == node
    and cfg.get("metrics_bind") == "127.0.0.1:9090"
    and cluster["redis_membership"]["advertise"] == endpoint
    and cluster.get("peer_transport") == "http2"
    and cluster["peer_bind"] in (endpoint, "0.0.0.0:" + port)
    and ("redis_cluster" in cfg) == (mode == "ManagedValkey")
):
    sys.exit(1)
identity = [server.hostname, server.port or 6379, server.path, cfg["redis_namespace"], cfg["deployment_incarnation"], cluster["deployment_id"],
            cfg.get("redis_cluster", {}).get("partition")]
print(hashlib.sha256(json.dumps(identity).encode()).hexdigest())
PYCONFIG
    ;;

  activate)
    sha=${3:-}
    is_commit "$sha" || fail "'$sha' is not a full commit" "run this through deploy/aws/cluster.py"
    [ -x "$root/releases/$sha/$binary" ] || fail "release $sha is not installed on this host" "run the install step first; rollback can only return to a release still under $root/releases"
    if systemctl is-active --quiet "$unit"; then
      fail "$unit is running" "stop it first: a running process keeps its old binary, and the next restart would silently change version"
    fi
    before=$(current_commit)
    if [ "$before" != "$sha" ]; then
      [ "$before" = none ] || point "$root/previous" "releases/$before"
      point "$root/current" "releases/$sha"
    fi
    printf 'ok active release is %s (was %s)\n' "$sha" "$before"
    ;;

  stop)
    # SIGTERM: the relay drains and releases its devices' owner leases, where
    # a kill would leave them held for up to the 30 s lease.
    systemctl stop "$unit" || fail "$unit did not stop" "read \`journalctl -u $unit -n 50\`"
    printf 'ok %s stopped\n' "$unit"
    ;;

  start)
    sha=${3:-}
    is_commit "$sha" || fail "'$sha' is not a full commit" "run this through deploy/aws/cluster.py"
    [ "$(current_commit)" = "$sha" ] || fail "the active release is $(current_commit), not $sha" "run the activate step first"
    systemctl reset-failed "$unit" 2>/dev/null || true
    systemctl start "$unit" || fail "$unit did not start" "read \`journalctl -u $unit -n 50\`: the first line names the commit, the last says what refused"
    printf 'ok %s started\n' "$unit"
    ;;

  verify)
    sha=${3:-}
    is_commit "$sha" || fail "invalid release" "run this through deploy/aws/cluster.py"
    attempt=0
    # Do not publish a singleton that happens to report local readiness.
    peers_ready() {
      curl -q -fsS --max-time 3 http://127.0.0.1:9090/metrics | awk '
        $1 == "tunnel_relay_peer_routes_required" && $2 == 2 {required++}
        $1 == "tunnel_relay_peer_routes_reachable" && $2 == 2 {reachable++}
        END {exit !(required == 1 && reachable == 1)}'
    }
    until [ "$(curl -q -ks --max-time 3 -o /dev/null -w '%{http_code}' "https://127.0.0.1:8443/readyz")" = 200 ] && peers_ready; do
      attempt=$((attempt + 1))
      if [ "$attempt" -ge 60 ]; then
        journalctl -u "$unit" -n 15 --no-pager >&2 || true
        fail "the relay is not ready 120 s after it was started" "check both peer routes, registry permissions and the private TCP port"
      fi
      sleep 2
    done
    running=$(curl -q -ks --max-time 3 "https://127.0.0.1:8443/version" | sed -n 's/.*"commit":"\([^"]*\)".*/\1/p')
    [ "$running" = "$sha" ] || fail "the relay that answers on this host reports commit '${running:-nothing}', not $sha" "another process holds the port, or the unit does not run $root/current/$binary: check \`systemctl cat $unit\`"
    printf 'ok %s runs %s and is ready\n' "$unit" "$sha"
    ;;

  status)
    active=$(systemctl is-active "$unit" 2>/dev/null || true)
    previous=none
    [ -L "$root/previous" ] && previous=$(basename "$(readlink "$root/previous")")
    printf 'status role=%s unit=%s release=%s previous=%s\n' "$role" "${active:-unknown}" "$(current_commit)" "$previous"
    ;;

  *)
    fail "unknown command '${command}'" "use setup, preflight, install, validate, activate, stop, start, verify or status"
    ;;
esac
