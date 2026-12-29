#!/usr/bin/env bash
# Deploy the relay to Fly.io from one stated, pushed commit, and prove the
# running relay is that commit (docs/deployment.md, "Fly.io").
#
#   deploy/fly/deploy.sh preflight            check everything; change nothing
#   deploy/fly/deploy.sh plan                 preflight, then print what deploy would run
#   deploy/fly/deploy.sh deploy --yes         build, release, then check the live relay
#   deploy/fly/deploy.sh rollback --image REF --yes
#   deploy/fly/deploy.sh check                compare the live relay with the commit
# --staged-credentials: new certificate secrets are staged with `fly secrets
#   import --stage` and the live relay still presents the old ones. Preflight
#   then leaves the question to the one-off check-credentials run of deploy.
#
# Options:
#   --commit REF     what to deploy (default origin/main). It must be on
#                    origin/main: an unpushed commit is refused.
#   --app NAME       the relay app (default: `app` in deploy/fly/relay/fly.toml)
#   --redis-app NAME the Redis app (default: `app` in deploy/fly/redis/fly.toml)
#   --url URL        the relay's public URL (default https://<app>.fly.dev)
#   --cacert PATH    CA certificate of the consumer listener, when it is private
#   --yes            required by deploy and rollback; without it they only plan
#
# The image is built from `git archive` of the commit, never from the working
# tree, so uncommitted and untracked files cannot reach it, and the commit is
# compiled into the relay, which then reports it at /version.
#
# This script updates a relay that already serves. The first deployment of a
# new app (certificates, secrets, activation and provisioning before any relay
# serves) is docs/deploy-fly.md sections 2 to 6.2; preflight says so when it
# finds no relay.
#
# FLY names the fly executable (default `fly`); the tests replace it.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
fly=${FLY:-fly}
command=""
commit_ref=origin/main
app=""
redis_app=""
url=""
cacert=""
image=""
yes=0
staged_credentials=0

usage() { sed -n '2,32p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

while (($#)); do
  case "$1" in
    preflight | plan | deploy | rollback | check)
      [[ -z "$command" ]] || { echo "deploy.sh: give one command, not '$command' and '$1'" >&2; exit 2; }
      command=$1
      shift
      ;;
    --commit | --app | --redis-app | --url | --cacert | --image)
      (($# >= 2)) || { echo "deploy.sh: $1 needs a value" >&2; exit 2; }
      case "$1" in
        --commit) commit_ref=$2 ;;
        --app) app=$2 ;;
        --redis-app) redis_app=$2 ;;
        --url) url=$2 ;;
        --cacert) cacert=$2 ;;
        --image) image=$2 ;;
      esac
      shift 2
      ;;
    --yes) yes=1; shift ;;
    --staged-credentials) staged_credentials=1; shift ;;
    -h | --help) usage; exit 0 ;;
    *) echo "deploy.sh: unknown argument '$1' (try --help)" >&2; exit 2 ;;
  esac
done
[[ -n "$command" ]] || { usage >&2; exit 2; }

toml_app() { sed -n 's/^app = "\([^"]*\)".*/\1/p' "$1" | head -n 1; }
[[ -n "$app" ]] || app=$(toml_app "$repo/deploy/fly/relay/fly.toml")
[[ -n "$redis_app" ]] || redis_app=$(toml_app "$repo/deploy/fly/redis/fly.toml")
[[ -n "$url" ]] || url="https://$app.fly.dev"
for name in "$app" "$redis_app"; do
  [[ "$name" =~ ^[a-z0-9][a-z0-9-]{1,62}$ ]] || { echo "deploy.sh: '$name' is not a Fly app name" >&2; exit 2; }
done

failures=0
ok() { printf 'ok      %s\n' "$*"; }
note() { printf 'note    %s\n' "$*"; }
# bad WHAT-IS-WRONG WHAT-TO-DO
bad() {
  failures=$((failures + 1))
  printf 'FAILED  %s\n        fix: %s\n' "$1" "$2"
}

required_secrets=(
  AT_DEVICE_TLS_CERT_CHAIN_B64 AT_DEVICE_TLS_KEY_B64 AT_DEVICE_CLIENT_CA_B64
  AT_CONSUMER_TLS_CERT_CHAIN_B64 AT_CONSUMER_TLS_KEY_B64 AT_REDIS_CA_B64
  AT_OIDC_JWKS_B64 AT_REDIS_URL
)

commit=""
current_image=""
serving_machine=""
export_dir=""
cleanup() { [[ -z "$export_dir" ]] || rm -rf "$export_dir"; }
trap cleanup EXIT

check_tools() {
  local missing=()
  for tool in git python3 tar "$fly"; do
    command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
  done
  if ((${#missing[@]})); then
    bad "missing tools: ${missing[*]}" "install them; the Fly CLI is https://fly.io/docs/flyctl/install/"
    return 1
  fi
  ok "tools: git, python3, tar, $fly"
}

resolve_commit() {
  if ! git -C "$repo" fetch --quiet origin main 2>/dev/null; then
    bad "could not fetch origin/main" "check the network and \`git -C $repo remote -v\`; a deploy must compare with the real origin/main"
    return 1
  fi
  local main
  main=$(git -C "$repo" rev-parse --verify --quiet 'origin/main^{commit}') || {
    bad "this checkout has no origin/main" "run \`git fetch origin main\`"
    return 1
  }
  commit=$(git -C "$repo" rev-parse --verify --quiet "$commit_ref^{commit}") || {
    bad "'$commit_ref' is not a commit in this checkout" "pass --commit a branch, tag or commit that exists"
    commit=""
    return 1
  }
  if ! git -C "$repo" merge-base --is-ancestor "$commit" "$main"; then
    bad "commit ${commit:0:12} ($commit_ref) is not on origin/main" "push it to origin/main first; only pushed commits are deployed"
    return 1
  fi
  if [[ "$commit" == "$main" ]]; then
    ok "commit ${commit:0:12} is the tip of origin/main"
  else
    note "commit ${commit:0:12} is $(git -C "$repo" rev-list --count "$commit..$main") commit(s) behind origin/main (${main:0:12}); deploying it is a rollback of the source"
  fi
}

# The build context: exactly the commit's tree.
export_commit() {
  [[ -n "$commit" ]] || return 1
  export_dir=$(mktemp -d "${TMPDIR:-/tmp}/agentuplink-fly-deploy.XXXXXX")
  git -C "$repo" archive "$commit" | tar -x -C "$export_dir"
  local dockerfile=$export_dir/deploy/fly/relay/Dockerfile
  if [[ ! -f "$dockerfile" || ! -f "$export_dir/deploy/fly/relay/fly.toml" ]]; then
    bad "commit ${commit:0:12} has no deploy/fly/relay" "deploy a commit that contains the Fly deployment files"
    return 1
  fi
  if ! grep -q '^ARG AGENTUPLINK_BUILD_COMMIT' "$dockerfile" \
    || [[ ! -f "$export_dir/crates/tunnel-relay-engine/build.rs" \
      && ! -f "$export_dir/crates/tunnel-relay/build.rs" ]]; then
    bad "commit ${commit:0:12} predates commit reporting: its relay cannot say which code it is" "deploy a commit at or after the one that added the relay's build.rs"
    return 1
  fi
  local declared
  declared=$(toml_app "$export_dir/deploy/fly/relay/fly.toml")
  if [[ "$declared" != "$app" ]]; then
    note "fly.toml in ${commit:0:12} names app '$declared'; deploying to '$app' because --app says so"
  fi
  ok "build context is git archive of ${commit:0:12} (no working-tree files)"
}

fly_json() { "$fly" "$@" --json 2>/dev/null; }

check_fly() {
  if ! "$fly" auth whoami >/dev/null 2>&1; then
    bad "the Fly CLI is not signed in" "run \`fly auth login\`"
    return 1
  fi
  ok "Fly CLI is signed in"
  local machines
  if ! machines=$(fly_json machine list -a "$app"); then
    bad "Fly app '$app' was not found, or this account cannot see it" "check --app, or create the app: docs/deploy-fly.md section 4"
    return 1
  fi
  local summary
  summary=$(printf '%s' "$machines" | python3 -I -c '
import json, sys
machines = json.load(sys.stdin)
serving = [m for m in machines if m.get("state") == "started"]
print(len(machines), len(serving))
for m in machines:
    ref = m.get("image_ref") or {}
    image = "{}/{}:{}".format(ref.get("registry", ""), ref.get("repository", ""), ref.get("tag", ""))
    if ref.get("digest"):
        image += "@" + ref["digest"]
    failing = [c.get("name", "?") for c in m.get("checks") or [] if c.get("status") != "passing"]
    print(m.get("id", "?"), m.get("state", "?"), image, ",".join(failing) or "-")
') || { bad "could not read the machine list of '$app'" "run \`fly machine list -a $app\` and check its output"; return 1; }
  local total serving
  read -r total serving <<<"$(printf '%s\n' "$summary" | head -n 1)"
  if [[ "$total" == 0 ]]; then
    bad "app '$app' has no machine: no relay has been deployed yet" "follow docs/deploy-fly.md sections 4 to 6.3 once (a relay must be activated and provisioned before it serves); this script updates a relay that already serves"
    return 0
  fi
  if [[ "$total" != 1 ]]; then
    bad "app '$app' has $total machines; this profile is exactly one relay, and a deploy would turn every machine into a relay" "list them with \`fly machine list -a $app\` and destroy each leftover one-off machine with \`fly machine destroy <id> -a $app\` (no --force)"
    printf '%s\n' "$summary" | tail -n +2 | sed 's/^/        machine: /'
    return 0
  fi
  local id state image_ref failing
  read -r id state image_ref failing <<<"$(printf '%s\n' "$summary" | sed -n 2p)"
  serving_machine=$id
  current_image=$image_ref
  if [[ "$state" != started ]]; then
    bad "the relay machine $id is '$state', not started" "read \`fly logs -a $app --no-tail\`; the first line names the commit and the last lines say why it stopped (docs/deploy-fly.md section 6.4 for a Redis restart)"
  elif [[ "$failing" != - ]]; then
    bad "the relay machine $id has failing checks: $failing" "read \`fly checks list -a $app\` and \`fly logs -a $app --no-tail\` before deploying over a relay that is already unhealthy"
  else
    ok "one relay machine, started, checks passing: $id"
  fi
  note "current image (the rollback target): $current_image"
}

check_secrets() {
  local names
  if ! names=$(fly_json secrets list -a "$app" | python3 -I -c '
import json, sys
print("\n".join(str(s.get("name") or s.get("Name") or "") for s in json.load(sys.stdin)))'); then
    bad "could not list the secrets of '$app'" "run \`fly secrets list -a $app\`"
    return 1
  fi
  local missing=()
  for secret in "${required_secrets[@]}"; do
    grep -qx "$secret" <<<"$names" || missing+=("$secret")
  done
  if ((${#missing[@]})); then
    bad "app '$app' is missing secrets: ${missing[*]}" "set them with \`fly secrets import -a $app\`: docs/deploy-fly.md section 4 says what each one holds"
    return 1
  fi
  ok "all ${#required_secrets[@]} relay secrets are set (names only were read)"
}

check_redis() {
  local machines
  if ! machines=$(fly_json machine list -a "$redis_app"); then
    bad "Redis app '$redis_app' was not found" "check --redis-app, or deploy Redis first: docs/deploy-fly.md section 5"
    return 1
  fi
  local state
  state=$(printf '%s' "$machines" | python3 -I -c '
import json, sys
machines = json.load(sys.stdin)
started = [m for m in machines if m.get("state") == "started"]
failing = [c.get("name", "?") for m in started for c in m.get("checks") or [] if c.get("status") != "passing"]
print(len(machines), len(started), ",".join(failing) or "-")')
  local total started failing
  read -r total started failing <<<"$state"
  if [[ "$total" != 1 || "$started" != 1 ]]; then
    bad "Redis app '$redis_app' has $total machine(s), $started started; it must be exactly one, started" "a relay cannot start without its Redis: see \`fly status -a $redis_app\` and docs/deploy-fly.md section 6.4"
  elif [[ "$failing" != - ]]; then
    bad "Redis app '$redis_app' has failing checks: $failing" "see \`fly checks list -a $redis_app\`; do not restart the relay while its Redis is unhealthy"
  else
    ok "Redis app '$redis_app': one machine, started, check passing"
  fi
}

check_arguments=()
build_check_arguments() {
  check_arguments=(--url "$url" --expect "$commit" --no-fetch)
  [[ -z "$cacert" ]] || check_arguments+=(--cacert "$cacert")
}

# What the live relay runs now. Drift is expected before a deploy; an expired
# certificate is not something a deploy fixes.
check_live() {
  [[ -n "$commit" ]] || return 1
  build_check_arguments
  local output status=0
  output=$(python3 -I "$repo/deploy/check-deployment.py" "${check_arguments[@]}" 2>&1) || status=$?
  case "$status" in
    0) note "the live relay already runs ${commit:0:12}; a deploy would rebuild and restart it for nothing" ;;
    1)
      if grep -q 'expired certificate' <<<"$output"; then
        bad "the live relay serves an expired certificate" "renew it first (docs/deployment.md, \"Certificates\"): a deploy does not change certificates, and the check after it would fail"
      else
        note "live relay: $(sed -n 1p <<<"$output" | sed 's/^DRIFT *//')"
      fi
      ;;
    *)
      note "could not read the live relay's version: $(sed -n 1p <<<"$output")"
      note "if its certificate comes from a private CA, pass --cacert PATH"
      ;;
  esac
}

# The key algorithm of the certificate the live relay presents: from
# DEPLOY_LIVE_KEY_ALGORITHM (the tests), else read with openssl. Empty when it
# cannot be read.
live_key_algorithm() {
  if [[ -n "${DEPLOY_LIVE_KEY_ALGORITHM+set}" ]]; then
    printf '%s' "$DEPLOY_LIVE_KEY_ALGORITHM"
    return 0
  fi
  [[ "$url" == https://* ]] || return 0
  local host=${url#https://}
  host=${host%%/*}
  [[ "$host" == *:* ]] || host="$host:443"
  openssl s_client -connect "$host" -servername "${host%%:*}" </dev/null 2>/dev/null \
    | openssl x509 -noout -text 2>/dev/null \
    | sed -n 's/^ *Public Key Algorithm: *//p' | head -n 1
}

# A deploy changes the image and keeps the secrets. A relay that requires
# ML-DSA-65 credentials refuses to start on RSA or ECDSA ones, and the
# machine then restarts until Fly gives up: on 2026-12-26 that took the demo
# relay down for eight minutes. Refuse before anything changes.
check_credentials_fit() {
  [[ -n "$commit" ]] || return 0
  git -C "$repo" grep -q 'direct TLS credentials require ML-DSA-65' "$commit" -- crates 2>/dev/null || return 0
  local algorithm
  algorithm=$(live_key_algorithm)
  case "$algorithm" in
    "") note "could not read the key algorithm of the live certificate; commit ${commit:0:12} requires ML-DSA-65 credentials" ;;
    ML-DSA-65 | 2.16.840.1.101.3.4.3.18) ok "the live certificate is ML-DSA-65, which commit ${commit:0:12} requires" ;;
    *) if ((staged_credentials)); then
         note "the live certificate key is $algorithm; you said new credentials are staged, so the new image is asked about them before the release"
         return 0
       fi
       bad "the live relay's certificate key is $algorithm, and commit ${commit:0:12} starts only with ML-DSA-65 credentials" \
         "issue ML-DSA-65 certificates and keys for both listeners and set the secrets first (docs/direct-pki.md, docs/deploy-fly.md section 3); every device then needs a certificate from the new CA. Deploying before that leaves no relay running. If new secrets are already staged, pass --staged-credentials: deploy then tries them with the new image before it releases" ;;
  esac
}

preflight() {
  check_tools || return 1
  resolve_commit || true
  export_commit || true
  if check_fly; then
    check_secrets || true
    check_redis || true
  fi
  check_live || true
  check_credentials_fit
  if ((failures)); then
    printf '\npreflight: %d problem(s); nothing was changed\n' "$failures"
    return 1
  fi
  printf '\npreflight: ready to deploy %s to %s\n' "${commit:0:12}" "$app"
}

label() { printf 'main-%s' "${commit:0:12}"; }

build_command=()
release_command=()
commands() {
  local relay=$export_dir/deploy/fly/relay
  build_command=("$fly" deploy "$export_dir" -a "$app" --config "$relay/fly.toml"
    --dockerfile "$relay/Dockerfile" --ignorefile "$relay/Dockerfile.dockerignore"
    --build-only --push --image-label "$(label)"
    --build-arg "AGENTUPLINK_BUILD_COMMIT=$commit")
  release_command=("$fly" deploy "$export_dir" -a "$app" --config "$relay/fly.toml"
    --image "registry.fly.io/$app:$(label)" --ha=false --yes)
}

print_plan() {
  commands
  cat <<EOF

plan: deploy $commit to $app
  1. build and push the image (Fly remote builder; about 3 minutes of build time):
       ${build_command[*]}
  2. replace the one relay machine with that image (strategy "immediate"):
       ${release_command[*]}
     The relay drains on SIGTERM (kill_timeout 60 s), then every device
     session ends and devices reconnect to the new relay by themselves.
  3. wait until the live relay reports this commit:
       deploy/check-deployment.py ${check_arguments[*]}
  rollback, if step 3 fails or the relay misbehaves:
       deploy/fly/deploy.sh rollback --image $current_image --yes
EOF
}

# The new machine needs a moment to start and pass its checks. Until then the
# check answers drift (the old relay) or cannot connect; only its last answer
# is shown. DEPLOY_WAIT_ATTEMPTS and DEPLOY_WAIT_SECONDS bound the wait
# (default 30 tries, 5 s apart).
wait_for_commit() {
  local attempt output=""
  for attempt in $(seq 1 "${DEPLOY_WAIT_ATTEMPTS:-30}"); do
    if output=$(python3 -I "$repo/deploy/check-deployment.py" "${check_arguments[@]}" 2>&1); then
      printf '%s\n' "$output"
      return 0
    fi
    sleep "${DEPLOY_WAIT_SECONDS:-5}"
  done
  printf '%s\n' "$output"
  return 1
}

# The real test of whether the new relay starts on the live credentials: run
# the new image once, beside the serving relay, with the app's own secrets,
# and have it load its certificates exactly as `serve` does. It serves
# nothing, opens no port and is destroyed afterwards. A release built before
# `check-credentials` existed says so and the step is skipped.
check_new_image_credentials() {
  local name="credcheck-${commit:0:12}" id log
  "$fly" machine run "registry.fly.io/$app:$(label)" --name "$name" -a "$app" --restart no --detach \
    -- check-credentials >/dev/null \
    || { printf 'FAILED  could not start the one-off credential check\n        fix: read the fly error above; nothing was released\n' >&2; return 1; }
  id=$(fly_json machine list -a "$app" | python3 -I -c '
import json, sys
print(next((m["id"] for m in json.load(sys.stdin) if m.get("name") == sys.argv[1]), ""))' "$name")
  [[ -n "$id" ]] || { printf 'FAILED  the one-off credential check machine was not found\n        fix: run `fly machine list -a %s` and destroy any machine named %s; nothing was released\n' "$app" "$name" >&2; return 1; }
  "$fly" machine wait "$id" -a "$app" --state stopped >/dev/null 2>&1 || true
  log=$("$fly" logs -a "$app" --machine "$id" --no-tail 2>/dev/null || true)
  "$fly" machine destroy "$id" -a "$app" --force >/dev/null 2>&1 \
    || printf 'note    could not destroy the one-off machine %s: destroy it before deploying again\n' "$id"
  if grep -q 'Serving credentials load as' <<<"$log"; then
    ok "the new image loads the live certificates and keys (one-off check-credentials)"
  elif grep -q "unknown command 'check-credentials'" <<<"$log"; then
    note "commit ${commit:0:12} predates check-credentials; the credentials were not tried before the release"
  else
    printf 'FAILED  the new relay would not serve with the live credentials; nothing was released\n' >&2
    grep -E 'REFUSED|refused' <<<"$log" | sed 's/^/        /' >&2 || true
    printf '        fix: the lines above name each certificate, what it is and what is required; replace those secrets first\n' >&2
    return 1
  fi
}

# After the image changed: make sure the machine runs and passes its checks.
# `fly machine update` leaves a machine stopped if it was stopped, which is the
# state a relay that failed to start is in, so start it and then look.
start_and_wait() {
  "$fly" machine start "$serving_machine" -a "$app" >/dev/null 2>&1 || true
  local attempt state
  for attempt in $(seq 1 "${DEPLOY_WAIT_ATTEMPTS:-30}"); do
    state=$(fly_json machine list -a "$app" | python3 -I -c '
import json, sys
m = next(m for m in json.load(sys.stdin) if m.get("id") == sys.argv[1])
failing = [c for c in m.get("checks") or [] if c.get("status") != "passing"]
print(m.get("state", "?") if not failing or m.get("state") != "started" else "checks-failing")' "$serving_machine" 2>/dev/null) || state=unknown
    [[ "$state" == started ]] && return 0
    sleep "${DEPLOY_WAIT_SECONDS:-5}"
  done
  printf 'the machine is %s\n' "$state"
  return 1
}

roll_back_to() {
  "$fly" machine update "$serving_machine" -a "$app" --image "$1" --yes
  start_and_wait
}

case "$command" in
  preflight)
    preflight
    ;;
  plan)
    preflight || exit 1
    print_plan
    printf '\nnothing was changed. To run this plan: deploy/fly/deploy.sh deploy --commit %s --yes\n' "$commit_ref"
    ;;
  deploy)
    preflight || exit 1
    print_plan
    if ((!yes)); then
      printf '\nnothing was changed: pass --yes to run this plan\n'
      exit 0
    fi
    printf '\n== 1. build\n'
    "${build_command[@]}"
    printf '\n== 2. try the live credentials with the new image\n'
    check_new_image_credentials || exit 1
    printf '\n== 3. release\n'
    "${release_command[@]}"
    printf '\n== 4. check\n'
    if wait_for_commit; then
      printf '\ndeployed: %s runs %s\nrollback target: %s\n' "$app" "$commit" "$current_image"
    else
      printf '\nFAILED  the relay does not report %s after the release; rolling back to %s\n' "${commit:0:12}" "$current_image" >&2
      "$fly" logs -a "$app" --no-tail 2>/dev/null | grep 'tunnel-relay' | tail -n 5 >&2 || true
      if roll_back_to "$current_image"; then
        printf '\nrolled back: %s runs the image it ran before, and its checks pass.\n        fix: the relay lines above say why the new one did not serve; correct that and deploy again\n' "$app" >&2
      else
        printf '\nFAILED  the rollback did not bring the relay back either: NO RELAY IS SERVING\n        fix: read `fly logs -a %s --no-tail` and `fly machine status %s -a %s`\n' "$app" "$serving_machine" "$app" >&2
      fi
      exit 1
    fi
    ;;
  rollback)
    [[ -n "$image" ]] || { echo "deploy.sh: rollback needs --image REF (preflight prints the current one before every deploy)" >&2; exit 2; }
    [[ "$image" == registry.fly.io/"$app":* ]] || { echo "deploy.sh: --image must be an image of this app: registry.fly.io/$app:TAG[@DIGEST]" >&2; exit 2; }
    check_tools || exit 1
    check_fly || true
    ((failures == 0)) || [[ -n "$serving_machine" ]] || { printf '\nrollback: cannot find the relay machine; nothing was changed\n'; exit 1; }
    rollback_command=("$fly" machine update "$serving_machine" -a "$app" --image "$image" --yes)
    printf '\nplan: roll %s back\n       %s\n     Only the image changes; the machine keeps its configuration and secrets.\n     Device sessions end and devices reconnect.\n' "$app" "${rollback_command[*]}"
    if ((!yes)); then
      printf '\nnothing was changed: pass --yes to run this plan\n'
      exit 0
    fi
    "${rollback_command[@]}"
    start_and_wait || { printf '\nFAILED  the image was changed but the machine is not started with passing checks\n        fix: read `fly logs -a %s --no-tail`\n' "$app" >&2; exit 1; }
    printf '\nrolled back to %s; the machine is started and its checks pass. Confirm what runs now with: deploy/fly/deploy.sh check --commit <the commit of that image>\n' "$image"
    ;;
  check)
    check_tools || exit 1
    resolve_commit || exit 1
    build_check_arguments
    python3 -I "$repo/deploy/check-deployment.py" "${check_arguments[@]}"
    ;;
esac
