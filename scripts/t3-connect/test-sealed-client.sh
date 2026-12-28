#!/bin/bash
# Run at the repository root. The checkout is read through local Git objects only.
set -euo pipefail
umask 077
usage() {
    echo "usage: $0 --check LOCAL_CHECKOUT CANDIDATE_COMMIT" >&2
    echo "       $0 --paired LOCAL_CHECKOUT CANDIDATE_COMMIT DISPOSABLE_REDIS_PORT" >&2
    exit 2
}
case "${1-}" in
    --check) [[ $# == 3 ]] || usage ;;
    --paired)
        [[ $# == 4 && $4 =~ ^[1-9][0-9]{0,4}$ && $4 -le 65535 ]] || usage
        : "${CARGO_TARGET_DIR:?set the existing target directory for this worktree}"
        export TUNNEL_CATALOG_REDIS_URL="redis://127.0.0.1:$4"
        export TEST_REDIS_URL="$TUNNEL_CATALOG_REDIS_URL"
        ;;
    *) usage ;;
esac

unset T3CODE_SEALED_DIRECT_ON_REQUEST T3_CONNECT_TEST_BYTE_STREAMS
unset T3_CONNECT_TEST_SEALED T3_CONNECT_TEST_HTTP_PROXY T3_CONNECT_TEST_CLOUDFRONT
work=$(mktemp -d "${TMPDIR:-/tmp}/sealed-pair.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
export TMPDIR="$work" T3_SEALED_CLIENTS="$work/clients"
scripts=scripts/t3-connect
python3 -I -B "$scripts/prepare-sealed-client.py" "$2" "$T3_SEALED_CLIENTS" "$3"
for js in sealed-client sealed-observer sealed-requests; do
    env -i PATH="$PATH" node --check "$scripts/$js.mjs"
done
for client in previous control candidate; do
    env -i PATH="$PATH" node "$scripts/sealed-client.mjs" "$T3_SEALED_CLIENTS" "$client" check
done
if [[ $1 == --check ]]; then exit 0; fi

export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
for route in proxy streams; do
    if [[ $route == streams ]]; then export T3_CONNECT_TEST_BYTE_STREAMS=1; fi
    run="sealed-$route-$(date -u +%Y%m%dT%H%M%SZ)-$$"
    tag="$run head=$(git rev-parse HEAD)"
    log="$work/$run.log"
    echo "$tag" | tee "$log"
    status=0
    nice -n 12 cargo test --locked -p tunnel-relay --features sealed-client-test --test public -- \
        --ignored --exact sealed::paired_sealed_client --nocapture 2>&1 | tee -a "$log" || status=$?
    # A filter that ran zero tests also exits successfully.
    if ! grep -Fq "paired $route: 10 client cases and 1 plain control passed" "$log" ||
       ! grep -Fq "test result: ok. 1 passed; 0 failed; 0 ignored;" "$log"; then
        echo "Missing paired $route result" >&2
        status=1
    fi
    echo "result=$status $tag" | tee -a "$log"
    if [[ $status != 0 ]]; then exit "$status"; fi
done
