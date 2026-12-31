#!/usr/bin/env -S python3 -I
# -I: operator.py beside this file would hide the standard module.
"""Deploy one pushed commit to the AWS relay cluster, and say what it runs.

The cluster is the stack of deploy/aws/cluster.yaml: three relays behind a
Network Load Balancer, relay-managed Redis membership. This tool installs
a published release on the relays and proves each relay
then reports that release's commit.

  deploy/aws/cluster.py setup     --stack NAME --yes   once, on new hosts
  deploy/aws/cluster.py preflight --stack NAME   check everything; change nothing
  deploy/aws/cluster.py plan      --stack NAME   preflight, then print the steps
  deploy/aws/cluster.py deploy    --stack NAME --yes
  deploy/aws/cluster.py rollback  --stack NAME --commit COMMIT --yes
  deploy/aws/cluster.py status    --stack NAME   what each host runs, and drift

Every relay of a cluster must run the same version: mixed versions against
one Redis namespace are not supported (docs/operator.md, "Upgrade"). So a
deploy is not rolling. It installs the release beside the running one on
every host, takes the relays out of the load balancer, waits for the drain,
stops them all, switches every host to the new release and starts them
together. Devices and consumers are disconnected for that window and
reconnect by themselves; docs/deployment.md gives the measured parts of it.

What is deployed is a release the release workflow built from a commit on
origin/main, verified here by digest and build attestation before any host
is told to download it. Nothing is built from a working tree.

AWS and GH name the `aws` and `gh` executables; the tests replace them.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
REPOSITORY = "andymac4182/agentuplink"
TARGET = "aarch64-unknown-linux-gnu"
RELAYS = ("relay-a", "relay-b", "relay-c")
OUTPUT_OF = {
    "relay-a": "RelayAInstanceId",
    "relay-b": "RelayBInstanceId",
    "relay-c": "RelayCInstanceId",
}
TARGET_GROUPS = ("ConsumerTargetGroupArn", "DeviceTargetGroupArn")
FULL_COMMIT = re.compile(r"[0-9a-f]{40}")
STACK_NAME = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,127}")


class Problem(Exception):
    """Something is wrong, with what to do about it."""

    def __init__(self, what: str, fix: str) -> None:
        super().__init__(what)
        self.what, self.fix = what, fix


def say(kind: str, text: str) -> None:
    print(f"{kind:<7} {text}", flush=True)


def run(arguments: list[str], **options) -> subprocess.CompletedProcess[str]:
    return subprocess.run(arguments, check=False, capture_output=True, text=True, **options)


class Cluster:
    def __init__(self, arguments: argparse.Namespace) -> None:
        self.stack: str = arguments.stack
        self.region: str | None = arguments.region
        self.commit_ref: str = arguments.commit
        self.wait = float(os.environ.get("CLUSTER_WAIT_SECONDS", "5"))
        self.aws_binary = os.environ.get("AWS", "aws")
        self.gh_binary = os.environ.get("GH", "gh")
        self.repo = Path(os.environ.get("CLUSTER_REPO", str(REPO)))
        self.outputs: dict[str, str] = {}
        self.commit = ""
        self.tag = ""
        self.digest = ""

    # ---- tools ----
    def aws(self, *arguments: str) -> object:
        command = [self.aws_binary, *arguments, "--output", "json"]
        if self.region:
            command += ["--region", self.region]
        try:
            ran = run(command)
        except OSError as error:
            raise Problem(
                f"could not run the AWS CLI ({error})", "install it: https://aws.amazon.com/cli/"
            ) from error
        if ran.returncode != 0:
            detail = (ran.stderr.strip().splitlines() or ["no detail"])[-1]
            raise Problem(
                f"`aws {' '.join(arguments[:2])}` failed: {detail}",
                "check the credentials (`aws sts get-caller-identity`), the region and that "
                "this identity may read and operate the stack",
            )
        return json.loads(ran.stdout) if ran.stdout.strip() else {}

    def git(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return run(["git", "-C", str(self.repo), *arguments])

    # ---- what to deploy ----
    def resolve_commit(self, *, allow_older: bool = True) -> None:
        if self.git("fetch", "--quiet", "origin", "main").returncode != 0:
            raise Problem(
                "could not fetch origin/main",
                "check the network; a deploy must compare with the real origin/main",
            )
        main = self.git("rev-parse", "--verify", "--quiet", "origin/main^{commit}").stdout.strip()
        resolved = self.git("rev-parse", "--verify", "--quiet", f"{self.commit_ref}^{{commit}}")
        commit = resolved.stdout.strip()
        if resolved.returncode != 0 or not FULL_COMMIT.fullmatch(commit):
            raise Problem(
                f"'{self.commit_ref}' is not a commit in this checkout",
                "pass --commit a branch, tag or commit that exists",
            )
        if self.git("merge-base", "--is-ancestor", commit, main).returncode != 0:
            raise Problem(
                f"commit {commit[:12]} ({self.commit_ref}) is not on origin/main",
                "push it to origin/main first; only pushed commits have a release to deploy",
            )
        self.commit = commit
        if commit == main:
            say("ok", f"commit {commit[:12]} is the tip of origin/main")
        else:
            behind = self.git("rev-list", "--count", f"{commit}..{main}").stdout.strip()
            say("note", f"commit {commit[:12]} is {behind} commit(s) behind origin/main ({main[:12]})")

    def find_release(self) -> None:
        """The release built from the commit, verified before any host fetches it."""
        try:
            listed = run(
                [self.gh_binary, "release", "list", "-R", REPOSITORY, "--limit", "200",
                 "--json", "tagName"]
            )
        except OSError as error:
            raise Problem(
                f"could not run the GitHub CLI ({error})", "install it: https://cli.github.com/"
            ) from error
        if listed.returncode != 0:
            raise Problem(
                f"could not list releases: {listed.stderr.strip()[:200]}", "run `gh auth status`"
            )
        suffix = "." + self.commit[:12]
        tags = [
            item["tagName"]
            for item in json.loads(listed.stdout)
            if re.fullmatch(r"v\d+\.\d+\.\d+-main\.[1-9]\d*" + re.escape(suffix), item["tagName"])
        ]
        if not tags:
            raise Problem(
                f"there is no release built from commit {self.commit[:12]}",
                "the release workflow publishes one after CI passes on main: wait for it "
                f"(`gh run list -R {REPOSITORY} --workflow release.yml`), or if CI failed on that "
                "commit, fix it; a commit without a release cannot be deployed",
            )
        self.tag = sorted(tags, key=lambda tag: int(tag.split(".")[-2]))[-1]
        archive = f"agentuplink-{self.tag}-{TARGET}.tar.gz"
        with tempfile.TemporaryDirectory() as directory:
            fetched = run(
                [self.gh_binary, "release", "download", self.tag, "-R", REPOSITORY, "-D", directory,
                 "-p", archive, "-p", archive + ".sha256"]
            )
            if fetched.returncode != 0:
                raise Problem(
                    f"release {self.tag} has no {TARGET} archive: {fetched.stderr.strip()[:200]}",
                    "the cluster's hosts are Arm; check the release's assets on GitHub",
                )
            data = (Path(directory) / archive).read_bytes()
            self.digest = hashlib.sha256(data).hexdigest()
            published = (Path(directory) / (archive + ".sha256")).read_text().split()[0]
            if published != self.digest:
                raise Problem(
                    f"the archive of {self.tag} does not match its published SHA-256",
                    "do not deploy it; download it again, and if it still differs treat the "
                    "release as tampered with",
                )
            attested = run(
                [self.gh_binary, "attestation", "verify", str(Path(directory) / archive),
                 "-R", REPOSITORY, "--signer-workflow", f"{REPOSITORY}/.github/workflows/release.yml",
                 "--source-ref", "refs/heads/main"]
            )
            if attested.returncode != 0:
                raise Problem(
                    f"the archive of {self.tag} has no valid build attestation from release.yml on main",
                    "do not deploy it: nothing proves which workflow built it",
                )
        say("ok", f"release {self.tag}: digest and build attestation verified ({self.digest[:16]}...)")

    # ---- the stack ----
    def read_stack(self) -> None:
        described = self.aws("cloudformation", "describe-stacks", "--stack-name", self.stack)
        stack = described["Stacks"][0]
        status = stack["StackStatus"]
        if not status.endswith("_COMPLETE") or status.startswith(("DELETE", "ROLLBACK")):
            raise Problem(
                f"stack {self.stack} is {status}",
                "wait for the stack operation to finish, or repair the stack, before deploying",
            )
        self.outputs = {item["OutputKey"]: item["OutputValue"] for item in stack.get("Outputs", [])}
        missing = [key for key in (*OUTPUT_OF.values(), *TARGET_GROUPS, "RelayAPeerEndpoint", "RelayBPeerEndpoint", "RelayCPeerEndpoint") if key not in self.outputs]
        if missing:
            raise Problem(
                f"stack {self.stack} lacks outputs {missing}",
                "it was not created from deploy/aws/cluster.yaml; check --stack",
            )
        if self.outputs.get("MembershipMode") != "redis-http2" or "AuthorityInstanceId" in self.outputs:
            raise Problem("stack does not use distributed membership", "migrate the entire shard before deploying")
        if self.outputs.get("CatalogMode") not in ("ManagedValkey", "SelfHostedRedis"):
            raise Problem("unknown catalog mode", "check the cluster template outputs")
        if len({self.instance(n) for n in RELAYS}) != 3 or len({self.outputs[g] for g in TARGET_GROUPS}) != 2:
            raise Problem("duplicate deployment targets", "check the cluster template outputs")
        say("ok", f"stack {self.stack} is {status}")

    def instance(self, node: str) -> str:
        return self.outputs[OUTPUT_OF[node]]

    def check_managed(self) -> None:
        ids = [self.instance(node) for node in OUTPUT_OF]
        information = self.aws(
            "ssm", "describe-instance-information",
            "--filters", "Key=InstanceIds,Values=" + ",".join(ids),
        )
        online = {
            item["InstanceId"]
            for item in information.get("InstanceInformationList", [])
            if item.get("PingStatus") == "Online"
        }
        offline = [node for node in OUTPUT_OF if self.instance(node) not in online]
        if offline:
            raise Problem(
                f"Systems Manager cannot reach: {', '.join(offline)}",
                "the instance must be running with an outbound HTTPS route (NAT) and its "
                "instance profile; see the instance's state in the EC2 console",
            )
        say("ok", "Systems Manager reaches relay-a, relay-b, relay-c")

    def on_host(self, node: str, *command: str) -> str:
        """Run cluster-node.sh on one host and return what it printed."""
        role = "relay"
        script = base64.b64encode((HERE / "cluster-node.sh").read_bytes()).decode()
        line = " ".join(["sh", "/opt/agentuplink/cluster-node.sh", command[0], role, *command[1:]])
        sent = self.aws(
            "ssm", "send-command", "--document-name", "AWS-RunShellScript",
            "--instance-ids", self.instance(node), "--comment", f"agentuplink {command[0]} {node}",
            "--parameters",
            json.dumps({
                "commands": [
                    "set -eu",
                    "install -d -m 755 /opt/agentuplink",
                    f"printf %s '{script}' | base64 -d > /opt/agentuplink/cluster-node.sh",
                    line,
                ],
                "executionTimeout": ["600"],
            }),
        )
        command_id = sent["Command"]["CommandId"]
        for _ in range(150):
            time.sleep(self.wait)
            try:
                invocation = self.aws(
                    "ssm", "get-command-invocation", "--command-id", command_id,
                    "--instance-id", self.instance(node),
                )
            except Problem:
                continue  # not registered yet
            status = invocation.get("Status")
            if status in ("Pending", "InProgress", "Delayed"):
                continue
            output = (invocation.get("StandardOutputContent") or "").strip()
            errors = (invocation.get("StandardErrorContent") or "").strip()
            if status == "Success":
                return output
            raise Problem(
                f"{node}: `{command[0]}` failed ({status})\n{errors or output}".rstrip(),
                "the lines above are the host's own account of what is wrong and what to do",
            )
        raise Problem(
            f"{node}: `{command[0]}` did not finish",
            f"look at the command in Systems Manager Run Command (id {command_id})",
        )

    def target_states(self) -> dict[str, set[str]]:
        states: dict[str, set[str]] = {node: set() for node in RELAYS}
        by_instance = {self.instance(node): node for node in RELAYS}
        for group in TARGET_GROUPS:
            health = self.aws(
                "elbv2", "describe-target-health", "--target-group-arn", self.outputs[group]
            )
            seen = set()
            for item in health.get("TargetHealthDescriptions", []):
                node = by_instance.get(item["Target"]["Id"])
                if node:
                    seen.add(node)
                    states[node].add(item["TargetHealth"]["State"])
            for node in set(RELAYS) - seen:
                states[node].add("absent")
        return states

    def change_targets(self, action: str) -> None:
        targets = [f"Id={self.instance(node)}" for node in RELAYS]
        for group in TARGET_GROUPS:
            self.aws("elbv2", action, "--target-group-arn", self.outputs[group], "--targets", *targets)

    def wait_targets(self, wanted: str, attempts: int, what: str) -> None:
        states: dict[str, set[str]] = {}
        for _ in range(attempts):
            states = self.target_states()
            if all(
                (found == {wanted}) if wanted == "healthy" else found <= {"absent", "unused"}
                for found in states.values()
            ):
                return
            time.sleep(self.wait)
        shown = ", ".join(f"{node}: {'/'.join(sorted(found)) or 'absent'}" for node, found in states.items())
        raise Problem(
            f"{what} ({shown})",
            "see the target groups' health reasons in the EC2 console; a relay that is running "
            "but unhealthy answers 503 on /readyz, and its log says why",
        )

    # ---- commands ----
    def preflight(self) -> None:
        self.resolve_commit()
        self.find_release()
        self.read_stack()
        self.check_managed()
        for node in OUTPUT_OF:
            say("ok", f"{node}: {self.on_host(node, 'preflight').splitlines()[-1]}")
        states = self.target_states()
        for node, found in states.items():
            if found != {"healthy"}:
                say("note", f"{node} is {'/'.join(sorted(found)) or 'not registered'} in the load balancer now")

    def setup(self, confirmed: bool) -> None:
        """First contact with new hosts: prepare each one and put the release
        on it, started by nobody. The operator then writes configuration and
        credentials with the installed binary, and `deploy` starts the cluster."""
        self.resolve_commit()
        self.find_release()
        self.read_stack()
        self.check_managed()
        if not confirmed:
            print(
                f"\nsetup would, on relay-a, relay-b, relay-c: create the account\n"
                f"agentuplink, format (only if empty) and mount the state volume at /var/lib/agentuplink,\n"
                f"write and enable the service unit without starting it, and install release {self.tag}.\n"
                f"It writes no configuration and no credential. Nothing was changed: pass --yes to run it."
            )
            return
        for node in OUTPUT_OF:
            say("ok", f"{node}: {self.on_host(node, 'setup').splitlines()[-1]}")
            say("ok", f"{node}: {self.on_host(node, 'install', self.tag, self.commit, self.digest).splitlines()[-1]}")
            if " release=none " in self.on_host(node, "status") + " ":
                say("ok", f"{node}: {self.on_host(node, 'activate', self.commit).splitlines()[-1]}")
        print(
            "\nThe hosts are ready and nothing is running. Next: write each host's configuration and\n"
            "credentials (docs/deployment.md, \"AWS: first deployment\", step 4), then run\n"
            f"  deploy/aws/cluster.py deploy --stack {self.stack} --yes"
        )

    def plan(self) -> None:
        print(f"""
plan: put {self.commit} ({self.tag}) on stack {self.stack}
  1. install the release beside the running one on relay-a, relay-b, relay-c
     (each host checks SHA-256 {self.digest[:16]}..., credentials and distributed membership before drain)
  2. deregister the three relays from the load balancer and wait for its 60 s drain,
     so no new connection reaches a relay that is about to stop
  3. stop the three relays (SIGTERM: each drains and releases its devices)
  4. switch every host to the new release; start all relays before checking peer routes
  5. require each relay to be ready and to report commit {self.commit[:12]} at /version
  6. register the relays again and wait until the load balancer finds all three healthy
  From step 2 to step 6 the service is down: devices and consumers are disconnected and
  reconnect by themselves. All relays change together because relays of different
  versions must not share a Redis namespace.
  to go back afterwards: deploy/aws/cluster.py rollback --stack {self.stack} --commit <the commit `status` shows as previous> --yes""")

    def deploy(self) -> None:
        nodes = list(RELAYS)
        say("step", "1. install")
        for node in nodes:
            say("ok", f"{node}: {self.on_host(node, 'install', self.tag, self.commit, self.digest).splitlines()[-1]}")
        identities = set()
        for node in nodes:
            endpoint = self.outputs[f"Relay{node[-1].upper()}PeerEndpoint"]
            if not re.fullmatch(r"[0-9.]+:[0-9]+", endpoint):
                raise Problem("invalid private peer endpoint", "check the stack outputs")
            identity = self.on_host(node, "validate", self.commit, node, endpoint, self.outputs["CatalogMode"]).strip()
            if not re.fullmatch(r"[0-9a-f]{64}", identity):
                raise Problem("missing catalog identity", "check the relay configuration")
            identities.add(identity)
        if len(identities) != 1:
            raise Problem("inconsistent catalog identity", "match namespace, partition, deployment ID and incarnation")
        self.switch(nodes)

    def switch(self, nodes: list[str]) -> None:
        say("step", "2. drain")
        self.change_targets("deregister-targets")
        self.wait_targets("unused", 40, "the load balancer did not finish draining the relays")
        say("ok", "the load balancer sends the relays no new connections")
        try:
            say("step", "3. stop")
            for node in RELAYS:
                say("ok", f"{node}: {self.on_host(node, 'stop').splitlines()[-1]}")
            say("step", "4. switch and start")
            for node in nodes:
                say("ok", f"{node}: {self.on_host(node, 'activate', self.commit).splitlines()[-1]}")
            for node in nodes:
                say("ok", f"{node}: {self.on_host(node, 'start', self.commit).splitlines()[-1]}")
            for node in nodes:
                say("ok", f"{node}: {self.on_host(node, 'verify', self.commit).splitlines()[-1]}")
        except Problem as problem:
            raise Problem(
                problem.what + "\nThe relay rollout failed outside the load balancer: "
                "the service is down until this is resolved.",
                problem.fix + f"\n        Then either run this command again, or go back: "
                f"deploy/aws/cluster.py rollback --stack {self.stack} --commit <previous> --yes",
            ) from problem
        say("step", "5. register")
        try:
            self.change_targets("register-targets")
            self.wait_targets("healthy", 60, "the relays did not all become healthy in the load balancer")
        except Problem as failure:
            # The first registration may have succeeded even when the second failed.
            try:
                self.change_targets("deregister-targets")
                self.wait_targets("unused", 40, "could not confirm withdrawal")
            except Problem as cleanup:
                raise Problem(
                    f"{failure.what}. Withdrawal unconfirmed: {cleanup.what}",
                    "inspect both target groups immediately and isolate the shard",
                ) from cleanup
            raise Problem(f"{failure.what}. Relays withdrawn from both target groups", failure.fix) from failure
        say("ok", f"all three relays run {self.commit} and are healthy in the load balancer")

    def status(self) -> int:
        self.read_stack()
        main = ""
        if self.git("fetch", "--quiet", "origin", "main").returncode == 0:
            main = self.git("rev-parse", "origin/main").stdout.strip()
        states = self.target_states()
        releases = set()
        for node in OUTPUT_OF:
            line = self.on_host(node, "status").splitlines()[-1]
            release = dict(part.split("=", 1) for part in line.split()[1:]).get("release", "?")
            if node in RELAYS:
                releases.add(release)
                line += " load_balancer=" + ("/".join(sorted(states[node])) or "absent")
            print(f"{node}: {line}")
        if len(releases) != 1:
            say("DRIFT", "the relays run different releases; a cluster must run one: deploy again")
            return 1
        release = releases.pop()
        if not main:
            say("note", "could not fetch origin/main to compare with")
            return 2
        if release != main:
            say("DRIFT", f"the cluster runs {release[:12]}, origin/main is {main[:12]}: "
                         f"deploy/aws/cluster.py deploy --stack {self.stack} --yes")
            return 1
        say("ok", f"the cluster runs origin/main ({main[:12]})")
        return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["setup", "preflight", "plan", "deploy", "rollback", "status"])
    parser.add_argument("--stack", required=True, help="the CloudFormation stack of deploy/aws/cluster.yaml")
    parser.add_argument("--region", help="AWS region (default: the AWS CLI's)")
    parser.add_argument("--commit", default="origin/main", help="what to deploy (default origin/main)")
    parser.add_argument("--yes", action="store_true", help="required by setup, deploy and rollback")
    arguments = parser.parse_args(argv)
    if not STACK_NAME.fullmatch(arguments.stack):
        parser.error("--stack is not a CloudFormation stack name")
    if arguments.command == "rollback" and arguments.commit == "origin/main":
        parser.error("rollback needs --commit: the commit `status` shows as previous")
    cluster = Cluster(arguments)
    try:
        if arguments.command == "status":
            return cluster.status()
        if arguments.command == "setup":
            cluster.setup(arguments.yes)
            return 0
        # A rollback is a deploy of an older pushed commit, named on purpose:
        # the same verified release, the same steps. A host that still has
        # that release installs nothing.
        cluster.preflight()
        if arguments.command == "preflight":
            print(f"\npreflight: ready to deploy {cluster.commit[:12]} to {cluster.stack}; nothing was changed")
            return 0
        cluster.plan()
        if arguments.command == "plan" or not arguments.yes:
            print("\nnothing was changed" + ("" if arguments.command == "plan" else ": pass --yes to run this plan"))
            return 0
        cluster.deploy()
        return 0
    except Problem as problem:
        print(f"FAILED  {problem.what}\n        fix: {problem.fix}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
