#!/usr/bin/env -S python3 -I
# -I: operator.py beside this file would hide the standard module.
"""Prepare a redeploy of the one-instance AWS demo, and change nothing.

  deploy/aws/demo-redeploy.py [--stack NAME] [--region REGION] [--commit REF]

It checks what a redeploy needs and then prints the exact commands, with the
release pinned, for you to run: the host commands in a Session Manager
session, and the checks and the way back from this machine. It reads AWS and
GitHub and writes to neither. docs/deployment.md, "AWS: the existing demo".

The demo is the stack of deploy/aws/http-proxy.yaml. Do not update that stack
to redeploy: its image parameter may resolve to a newer image and replace the
host with its catalog (deploy/aws/t3-connect.md). The relay is replaced on
the host instead, from a release the release workflow built from a commit on
origin/main, verified here by digest and build attestation.

AWS and GH name the `aws` and `gh` executables; the tests replace them.
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("cluster", HERE / "cluster.py")
cluster = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cluster)

RAW = f"https://raw.githubusercontent.com/{cluster.REPOSITORY}"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--stack", default="agentuplink-http-demo", help="the demo's CloudFormation stack")
    parser.add_argument("--region", default=os.environ.get("AWS_REGION", "us-east-1"))
    parser.add_argument("--commit", default="origin/main", help="what to deploy (default origin/main)")
    parser.add_argument("--domain", default="demo.agentuplink.dev", help="the demo's host name")
    arguments = parser.parse_args(argv)
    if not cluster.STACK_NAME.fullmatch(arguments.stack):
        parser.error("--stack is not a CloudFormation stack name")
    tool = cluster.Cluster(arguments)
    try:
        # First, and by name: every later AWS call fails the same way without it.
        try:
            tool.aws("sts", "get-caller-identity")
        except cluster.Problem as problem:
            raise cluster.Problem(
                "no usable AWS credentials found (" + problem.what.split(": ", 1)[-1] + ")",
                "sign in first: `aws sso login` if you use IAM Identity Center, or `aws configure` "
                f"for access keys; then `export AWS_REGION={arguments.region}` and run this again. "
                "The identity must be able to read CloudFormation and start a Session Manager session",
            ) from problem
        cluster.say("ok", "AWS credentials work")
        tool.resolve_commit()
        tool.find_release()
        described = tool.aws("cloudformation", "describe-stacks", "--stack-name", arguments.stack)
        stack = described["Stacks"][0]
        outputs = {item["OutputKey"]: item["OutputValue"] for item in stack.get("Outputs", [])}
        instance = outputs.get("InstanceId")
        if not instance:
            raise cluster.Problem(
                f"stack {arguments.stack} has no InstanceId output",
                "name the demo's stack with --stack; it is the one made from deploy/aws/http-proxy.yaml",
            )
        cluster.say("ok", f"stack {arguments.stack} is {stack['StackStatus']} (it is read, never updated)")
        information = tool.aws(
            "ssm", "describe-instance-information", "--filters", f"Key=InstanceIds,Values={instance}"
        )
        if not any(i.get("PingStatus") == "Online" for i in information.get("InstanceInformationList", [])):
            raise cluster.Problem(
                "Systems Manager cannot reach the demo host",
                "the instance must be running; see its state in the EC2 console",
            )
        cluster.say("ok", "Systems Manager reaches the demo host")
    except cluster.Problem as problem:
        print(f"FAILED  {problem.what}\n        fix: {problem.fix}", file=sys.stderr)
        return 1

    commit, tag, digest, domain, region = tool.commit, tool.tag, tool.digest, arguments.domain, arguments.region
    print(f"""
Ready. Nothing was changed. To redeploy the demo to {commit[:12]}:

1. On this machine, confirm the demo works now, so a later failure is the release's:
     agentuplink-check

2. Open a session on the host and become root:
     aws ssm start-session --region {region} --target {instance}
     sudo -i

3. On the host. The first command prints the commit to go back to; the backup
   prints its directory. Note both.
     cd /root/agentuplink-setup
     cat /opt/agentuplink/source-sha
     export DEMO_DOMAIN={domain}
     export RELEASE_TAG={tag} SOURCE_SHA={commit} ARCHIVE_SHA256={digest}
     install -d source/deploy/aws
     for f in t3-connect.sh install-release.sh; do curl -q -fsSL --proto '=https' {RAW}/{commit}/deploy/aws/$f -o source/deploy/aws/$f; done
     sh source/deploy/aws/t3-connect.sh backup
     sh source/deploy/aws/install-release.sh
     /opt/agentuplink/tunnel-relay --version        # must end: commit={commit}
     (cd /etc/agentuplink && runuser -u au-relay -- /opt/agentuplink/tunnel-relay check-credentials --config /etc/agentuplink/relay/relay.toml)
         # Must exit 0. The old relay is still running at this point. If a line says REFUSED, the new
         # relay will not start with the host's certificates: do NOT restart; restore the backup (step 4).
     systemctl restart agentuplink-relay
     systemctl restart agentuplink-device
     systemctl restart agentuplink-replica
     journalctl -u agentuplink-relay -n 20 --no-pager   # first line names the commit; no certificate ERROR line

4. On this machine. Both must pass:
     agentuplink-check
     deploy/check-deployment.py --url https://{domain}:8443 --expect {commit}

   If either fails, go back, on the host (T3_DOMAIN only has to be a valid name):
     T3_DOMAIN=t3.agentuplink.dev sh source/deploy/aws/t3-connect.sh restore <the backup directory>
   and run `agentuplink-check` again. The catalog is not restored and does not need to be.

Each restart ends the demo's exit-node sessions for a few seconds; they reconnect by themselves.
This adds no AWS resource and no cost.""")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
