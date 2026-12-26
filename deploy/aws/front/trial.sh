#!/bin/sh
# The CloudFront trial of docs/cloudfront-saas-trial.md, one step at a time:
#   trial.sh ready | start | origins | first | second [without-host] | switch |
#            logs | end | gone
# Runs on the operator machine with the AWS CLI signed in, in a clean checkout
# of a pushed commit.  What it made is noted in $TRIAL_STATE, and no key is.
set -eu
export AWS_REGION=us-east-1 AWS_DEFAULT_REGION=us-east-1 AWS_PAGER=''

here=$(cd "$(dirname "$0")" && pwd)
state=${TRIAL_STATE:-$HOME/.agentuplink-front-trial}
apex=agentuplink.dev
public=front-trial.$apex
shards=shards-trial.$apex
customer=andy.$public
stacks='front-trial-andy front-trial front-trial-shards'
kinds=RSA_2048,EC_prime256v1,EC_secp384r1
# The name in the certificate that CloudFront shows the stand-ins.
client=front-trial-client.invalid

fail() { echo "FAIL $*" >&2; exit 1; }
note() { printf '%s\n' "$2" >"$state/$1"; }
noted() { cat "$state/$1" 2>/dev/null || true; }
need() { test -s "$state/$1" || fail "no $1: the step before has not run"; cat "$state/$1"; }
output() {
    aws cloudformation describe-stacks --stack-name "$1" --output text \
        --query "Stacks[0].Outputs[?OutputKey=='$2'].OutputValue"
}
deploy() {
    stack=$1 file=$2
    shift 2
    aws cloudformation deploy --no-fail-on-empty-changeset --stack-name "$stack" \
        --template-file "$here/$file" --parameter-overrides "HostedZoneId=$(need zone)" "$@"
}

front() {
    deploy front-trial front.yaml "PublicDomain=$public" "ShardDomain=$shards" \
        "OriginClientCertificateArn=$(need client-arn)" "$@"
}
servers() {
    aws ec2 describe-instances --output text --query 'Reservations[].Instances[].InstanceId' \
        --filters 'Name=tag:aws:cloudformation:stack-name,Values=front-trial-shards' \
        'Name=instance-state-name,Values=pending,running'
}
# What the stand-ins saw: names asked for, and why a handshake failed.  All of
# it is kept beside the notes, because it goes away with the servers.
logs() {
    for server in $(servers); do
        kept=$state/$server-$(date -u +%H%M%S).log
        aws ec2 get-console-output --instance-id "$server" --latest --output text --query Output |
            tr -d '\r' >"$kept" || true
        test "${1:-}" = quietly && continue
        echo "     $server, all of it in $kept:"
        grep -E 'trial: |[Cc]ertbot|rror' "$kept" | tail -n 25 || echo '     nothing yet'
    done
}

# Prints what AWS answers, or ends: a refused question must not look like "gone".
asked() {
    answer=$("$@") || exit 1
    test -z "$answer" || test "$answer" = None || printf '%s\n' "$answer"
}
# One line for each thing of the trial that is still there.
left() {
    asked aws cloudformation describe-stacks --output text --query \
        "Stacks[?StackName=='front-trial-andy'||StackName=='front-trial'||StackName=='front-trial-shards'].['stack',StackName,StackStatus]"
    asked aws ec2 describe-instances --output text \
        --filters 'Name=tag:aws:cloudformation:stack-name,Values=front-trial-shards' \
        'Name=instance-state-name,Values=pending,running,stopping,stopped,shutting-down' \
        --query "Reservations[].Instances[].['server',InstanceId,State.Name]"
    asked aws ec2 describe-volumes --output text \
        --filters 'Name=tag:Trial,Values=front-trial' --query "Volumes[].['disk',VolumeId,State]"
    asked aws cloudfront list-distributions --output text --query \
        "DistributionList.Items[?Id=='$(noted distribution)'].['distribution',Id,Status]"
    asked aws cloudfront list-distribution-tenants --output text --query \
        "DistributionTenantList[?contains(Name,'front-trial')].['tenant',Id,Name]"
    asked aws cloudfront list-connection-groups --output text --query \
        "ConnectionGroups[?Name=='front-trial'].['connection-group',Id,Name]"
    asked aws cloudfront list-functions --output text --query \
        "FunctionList.Items[?contains(Name,'front-trial')].['function',Name]"
    asked aws acm list-certificates --includes "keyTypes=$kinds" --output text --query \
        "CertificateSummaryList[?contains(DomainName,'$public')||DomainName=='$client'].['certificate',CertificateArn,DomainName]"
    asked aws route53 list-resource-record-sets --hosted-zone-id "$1" --output text --query \
        "ResourceRecordSets[?contains(Name,'front-trial.')||contains(Name,'shards-trial.')].['record',Type,Name]"
}

case ${1:-} in
ready)
    # Reads only.
    for tool in aws git openssl python3; do command -v "$tool" >/dev/null || fail "no $tool"; done
    aws cloudfront list-distribution-tenants --max-items 1 >/dev/null ||
        fail 'this AWS CLI or sign-in cannot list distribution tenants'
    git -C "$here" diff --quiet HEAD -- . || fail 'deploy/aws/front has changes'
    commit=$(git -C "$here" rev-parse HEAD)
    sum=$(openssl dgst -sha256 -r "$here/trial.py" | cut -d' ' -f1)
    there=$(curl -fsS "https://raw.githubusercontent.com/andymac4182/agentuplink/$commit/deploy/aws/front/trial.py" |
        openssl dgst -sha256 -r | cut -d' ' -f1)
    test "$sum" = "$there" || fail "commit $commit is not on GitHub"
    zone=$(aws route53 list-hosted-zones-by-name --dns-name "$apex" --output text \
        --query "HostedZones[?Name=='$apex.' && Config.PrivateZone==\`false\`].Id" | sed 's|.*/||')
    test "$(printf '%s\n' "$zone" | grep -c '^Z[A-Z0-9]*$')" = 1 || fail "one public zone $apex"
    mkdir -p "$state" && chmod 700 "$state"
    test ! -s "$state/client-arn" || fail "$state holds an earlier trial: run end and gone first"
    found=$(left "$zone") || fail "AWS did not answer"
    test -z "$found" || fail "something has these names already:
$found"
    note zone "$zone"
    note commit "$commit"
    note sum "$sum"
    # What the later steps need of this machine, before anything costs.
    sh "$here/../t3-origin.sh" --check
    python3 "$here/trial.py" trusts raw.githubusercontent.com
    test "$(aws ec2 describe-vpcs --filters Name=is-default,Values=true --output text --query 'Vpcs[0].VpcId')" != None ||
        fail 'us-east-1 has no default VPC'
    aws sts get-caller-identity --query Account --output text | sed 's/^/ok   account /'
    echo "ok   zone $zone, commit $commit, and nothing is in the way"
    ;;
start)
    test "${2:-}" = --accept-lets-encrypt-terms ||
        fail 'starting accepts the terms of Let'"'"'s Encrypt: add --accept-lets-encrypt-terms'
    test "$(git -C "$here" rev-parse HEAD)" = "$(need commit)" || fail 'another commit than at ready'
    if ! test -s "$state/client-arn"; then
        # Prints no secret.  Its keys are gone when it ends.
        made=$(T3_ORIGIN_NAME=$client sh "$here/../t3-origin.sh")
        note client-arn "$(printf '%s\n' "$made" | sed -n 's/^ORIGIN_CLIENT_ARN=//p')"
        note client-ca "$(printf '%s\n' "$made" | sed -n 's/^export T3_ORIGIN_CA=//p')"
    fi
    vpc=$(aws ec2 describe-vpcs --filters Name=is-default,Values=true --output text --query 'Vpcs[0].VpcId')
    subnet=$(aws ec2 describe-subnets --filters "Name=vpc-id,Values=$vpc" Name=default-for-az,Values=true \
        --output text --query 'Subnets[0].SubnetId')
    list=$(aws ec2 describe-managed-prefix-lists --output text --query 'PrefixLists[0].PrefixListId' \
        --filters Name=prefix-list-name,Values=com.amazonaws.global.cloudfront.origin-facing)
    from=$(curl -4fsS https://checkip.amazonaws.com)
    note started "$(date -u +%FT%TZ)"
    deploy front-trial-shards trial.yaml "VpcId=$vpc" "SubnetId=$subnet" "ShardDomain=$shards" \
        "CloudFrontPrefixListId=$list" "CheckFrom=$from/32" "OriginClientCa=$(need client-ca)" \
        "SourceCommit=$(need commit)" "SourceSha256=$(need sum)" LetsEncryptTerms=accepted
    for server in $(servers); do
        test "$(aws ec2 describe-instance-attribute --instance-id "$server" --output text \
            --attribute instanceInitiatedShutdownBehavior \
            --query InstanceInitiatedShutdownBehavior.Value)" = terminate ||
            fail "$server would not go away by itself: run end now"
        echo "ok   server $server is removed when its timer ends"
    done
    front PassHost=yes
    note distribution "$(output front-trial DistributionId)"
    echo "ok   two servers and the front, begun at $(need started)"
    ;;
origins)
    # Each server by itself, before CloudFront is asked or blamed.
    for shard in one two; do
        python3 "$here/trial.py" origin "origin.$shard.$shards" --told "$customer" || {
            logs
            exit 1
        }
    done
    note origins ok
    ;;
logs)
    logs
    ;;
first)
    # A new customer: how long until theirs works.
    need origins >/dev/null
    begun=$(date +%s)
    deploy front-trial-andy customer.yaml "Host=$customer" Shard=one \
        "DistributionId=$(need distribution)" \
        "ConnectionGroupId=$(output front-trial ConnectionGroupId)" \
        "RoutingEndpoint=$(output front-trial RoutingEndpoint)"
    note tenant "$(output front-trial-andy TenantId)"
    echo "ok   the customer took $(($(date +%s) - begun)) s"
    ;;
second)
    # Do WebSockets pass, and does CloudFront show its certificate?
    # If CloudFront refuses the shards' certificate, without-host still answers.
    if test "${2:-}" = without-host; then
        front PassHost=no
        set -- second --own-host
    fi
    python3 "$here/trial.py" ask ${2:+"$2"} "$customer" "mac.$customer" || {
        logs
        exit 1
    }
    logs quietly
    ;;
switch)
    # How long until another shard answers.  There, and back.
    for to in two one; do
        python3 "$here/trial.py" switch "mac.$customer" --to "$to" -- sh "$0" move "$to" || {
            logs
            exit 1
        }
    done
    logs quietly
    ;;
move)
    update=$(mktemp)
    trap 'rm -f -- "$update"' EXIT
    now=$(aws cloudfront get-distribution-tenant --identifier "$(need tenant)" --output json)
    printf '%s\n' "$now" | python3 "$here/trial.py" moved "$2" >"$update"
    aws cloudfront update-distribution-tenant --cli-input-json "file://$update"
    ;;
end)
    zone=$(need zone)
    logs quietly || echo '     the logs of the servers could not be kept'
    # What costs goes first, and nothing that stays keeps the rest from going.
    aws cloudformation delete-stack --stack-name front-trial-shards
    stay=
    for stack in $stacks; do
        if aws cloudformation delete-stack --stack-name "$stack" &&
            aws cloudformation wait stack-delete-complete --stack-name "$stack"; then
            echo "ok   $stack is deleted"
        else
            stay="$stay $stack"
        fi
    done
    # ACM's proofs are in the zone, and in no stack.
    batch=$(mktemp)
    trap 'rm -f -- "$batch"' EXIT
    records=$(aws route53 list-resource-record-sets --hosted-zone-id "$zone" --output json)
    printf '%s\n' "$records" | python3 "$here/trial.py" validations "$public" >"$batch"
    if test -s "$batch"; then
        aws route53 change-resource-record-sets --hosted-zone-id "$zone" --change-batch "file://$batch" >/dev/null
        echo 'ok   the records of the proofs are deleted'
    fi
    # By its name, which no other certificate has.  One can be there that was
    # never noted, when AWS made it and the answer was lost.
    arns=$(aws acm list-certificates --includes "keyTypes=$kinds" --output text --query \
        "CertificateSummaryList[?DomainName=='$client'].CertificateArn")
    for arn in $arns; do
        test "$arn" != None || continue
        aws acm delete-certificate --certificate-arn "$arn"
        echo 'ok   the client certificate is deleted'
    done
    test -z "$stay" || fail "still there:$stay. Look at the events, then run end again"
    ;;
gone)
    zone=$(need zone)
    found=$(left "$zone") || fail "AWS did not answer"
    test -z "$found" || fail "still there:
$found"
    echo 'ok   no stack, server, disk, distribution, tenant, certificate or record is left'
    kept=$state-$(date +%s)
    mv "$state" "$kept"
    echo "     the notes and the logs of the servers are in $kept"
    ;;
*)
    sed -n '2,7p' "$0"
    exit 2
    ;;
esac
