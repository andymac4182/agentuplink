#!/usr/bin/env python3
"""Tests of deploy/aws/cluster.py and deploy/aws/cluster-node.sh.

cluster.py runs against stand-ins for `aws` and `gh` and a real git history;
the stand-in for Systems Manager really runs cluster-node.sh, once per host,
against a directory per host with stand-ins for systemctl, curl and the
release download. Nothing here reaches AWS or GitHub.
Run: python3 -I -B deploy/aws/test-cluster.py
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
NODES = ("relay-a", "relay-b", "relay-c")
RUN = "51000000001"

# `aws`: answers from $FAKE/state.json, appends each call to $FAKE/calls, and
# for send-command runs the last command line on the named "host".
FAKE_AWS = r'''#!/usr/bin/env python3
import json, os, subprocess, sys
fake = os.environ["FAKE"]
args = sys.argv[1:]
state = json.load(open(fake + "/state.json"))
with open(fake + "/calls", "a") as calls:
    calls.write(" ".join(a for a in args if not a.startswith("{")) + "\n")
def value(flag):
    return args[args.index(flag) + 1]
service, action = args[0], args[1]
if state.get("signed_out"):
    sys.exit("Unable to locate credentials")
if (service, action) == ("sts", "get-caller-identity"):
    print("{}")
elif (service, action) == ("cloudformation", "describe-stacks"):
    if value("--stack-name") != "prod":
        sys.exit("Stack with id %s does not exist" % value("--stack-name"))
    outputs = {n.title().replace("-", "") + "InstanceId": "i-" + n for n in ("relay-a", "relay-b", "relay-c")}
    outputs.update(MembershipMode="redis-http2", CatalogMode="ManagedValkey")
    for i, letter in enumerate("ABC", 1):
        outputs[f"Relay{letter}PeerEndpoint"] = f"10.0.0.{i}:7443"
    if state.get("legacy"):
        outputs["AuthorityInstanceId"] = "i-legacy"
    outputs.update(ConsumerTargetGroupArn="tg-consumer", DeviceTargetGroupArn="tg-device", InstanceId="i-relay-a")
    print(json.dumps({"Stacks": [{"StackStatus": state["stack_status"],
          "Outputs": [{"OutputKey": k, "OutputValue": v} for k, v in outputs.items()]}]}))
elif (service, action) == ("ssm", "describe-instance-information"):
    print(json.dumps({"InstanceInformationList": [
        {"InstanceId": "i-" + n, "PingStatus": "Online"} for n in state["online"]]}))
elif (service, action) == ("ssm", "send-command"):
    node = value("--instance-ids")[2:]
    line = json.loads(value("--parameters"))["commands"][-1]
    words = line.split()[2:]  # after `sh /opt/agentuplink/cluster-node.sh`
    env = dict(os.environ, AGENTUPLINK_ROOT=f"{fake}/{node}/opt", AGENTUPLINK_ETC=f"{fake}/{node}/etc",
               AGENTUPLINK_STATE=f"{fake}/{node}/state", AGENTUPLINK_UNIT_DIR=f"{fake}/{node}/units",
               NODE_DIR=f"{fake}/{node}", PATH=fake + "/bin:" + os.environ["PATH"])
    ran = subprocess.run(["sh", os.environ["NODE_SCRIPT"], *words], capture_output=True, text=True, env=env)
    state["invocations"] = state.get("invocations", 0) + 1
    ident = "c%d" % state["invocations"]
    json.dump({"Status": "Success" if ran.returncode == 0 else "Failed",
               "StandardOutputContent": ran.stdout, "StandardErrorContent": ran.stderr},
              open(f"{fake}/{ident}.json", "w"))
    json.dump(state, open(fake + "/state.json", "w"))
    print(json.dumps({"Command": {"CommandId": ident}}))
elif (service, action) == ("ssm", "get-command-invocation"):
    print(open(f"{fake}/{value('--command-id')}.json").read())
elif (service, action) == ("elbv2", "describe-target-health"):
    if state.get("missing_device") and value("--target-group-arn") == "tg-device":
        state["targets"].pop("relay-b", None)
    print(json.dumps({"TargetHealthDescriptions": [
        {"Target": {"Id": "i-" + n}, "TargetHealth": {"State": s}} for n, s in state["targets"].items()]}))
elif service == "elbv2" and action in ("deregister-targets", "register-targets"):
    new = "unused" if action == "deregister-targets" else state.get("health_after_register", "healthy")
    state["targets"] = {n: new for n in state["targets"]}
    json.dump(state, open(fake + "/state.json", "w"))
    print("{}")
else:
    sys.exit("fake aws: unexpected " + " ".join(args))
'''

FAKE_GH = r'''#!/usr/bin/env python3
import json, os, shutil, sys
fake = os.environ["FAKE"]
args = sys.argv[1:]
if args[:2] == ["release", "list"]:
    print(json.dumps([{"tagName": t} for t in sorted(os.listdir(fake + "/releases"))]))
elif args[:2] == ["release", "download"]:
    out = args[args.index("-D") + 1]
    for name in os.listdir(f"{fake}/releases/{args[2]}"):
        shutil.copy(f"{fake}/releases/{args[2]}/{name}", out)
elif args[:2] == ["attestation", "verify"]:
    sys.exit(1 if os.path.exists(fake + "/no-attestation") else 0)
else:
    sys.exit("fake gh: unexpected " + " ".join(args))
'''

# On-host stand-ins. The "service" is a file; the relay it "runs" is whatever
# $AGENTUPLINK_ROOT/current points at, which is the point of the layout.
STUBS = {
    "systemctl": r'''#!/bin/sh
case "$1" in
  cat) [ -e "$NODE_DIR/unit-installed" ] || [ -e "$NODE_DIR/units/$2" ] ;;
  daemon-reload|enable) ;;
  is-active) [ "$2" = --quiet ] && shift; [ -e "$NODE_DIR/running" ] && { [ "$1" = is-active ] && echo active; exit 0; }; echo inactive; exit 3 ;;
  stop) rm -f "$NODE_DIR/running" ;;
  start) [ -e "$NODE_DIR/start-fails" ] && exit 1; touch "$NODE_DIR/running" ;;
  reset-failed) ;;
esac
''',
    "journalctl": "#!/bin/sh\necho 'journal: relay refused to start'\n",
    "sha256sum": r'''#!/bin/sh
read -r digest path
[ "$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$path")" = "$digest" ]
''',
    "runuser": "#!/bin/sh\nshift 3\nexec \"$@\"\n",
    "id": "#!/bin/sh\necho 0\n",
    "uname": "#!/bin/sh\necho aarch64\n",
    "curl": r'''#!/bin/sh
out="" url="" format=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift ;;
    -w) format=$2; shift ;;
    --max-time|--proto|--proto-redir) shift ;;
    http*) url=$1 ;;
  esac
  shift
done
case "$url" in
  */metrics)
    echo 'tunnel_relay_peer_routes_required 2'
    if [ ! -e "$NODE_DIR/isolated" ]; then echo 'tunnel_relay_peer_routes_reachable 2'; fi ;;
  */readyz) [ -e "$NODE_DIR/running" ] && [ ! -e "$NODE_DIR/never-ready" ] && printf 200 || printf 000 ;;
  */version) "$AGENTUPLINK_ROOT/current/tunnel-relay" --json ;;
  *releases/download/*) cp "$FAKE/releases/$(basename "$(dirname "$url")")/$(basename "$url")" "$out" ;;
esac
''',
    "sleep": "#!/bin/sh\nexit 0\n",
    # Host setup: record what would have been done to the machine.
    "getent": "#!/bin/sh\n[ -e \"$NODE_DIR/account\" ]\n",
    "useradd": "#!/bin/sh\ntouch \"$NODE_DIR/account\"\n",
    "install": r'''#!/bin/sh
for last; do :; done
while [ $# -gt 0 ]; do case "$1" in -m|-o|-g) shift ;; -d) ;; *) mkdir -p "$1" ;; esac; shift; done
''',
    "mountpoint": "#!/bin/sh\n[ -e \"$NODE_DIR/mounted\" ]\n",
    "findmnt": "#!/bin/sh\necho /dev/nvme0n1p1\n",
    "lsblk": r'''#!/bin/sh
case "$*" in *PKNAME*) echo nvme0n1 ;; *) echo "nvme0n1 disk"; cat "$NODE_DIR/disks" ;; esac
''',
    "blkid": "#!/bin/sh\n[ -e \"$NODE_DIR/formatted\" ]\n",
    "mkfs.ext4": "#!/bin/sh\ntouch \"$NODE_DIR/formatted\"; echo mkfs >> \"$NODE_DIR/log\"\n",
    "mount": "#!/bin/sh\ntouch \"$NODE_DIR/mounted\"\n",
    "chown": "#!/bin/sh\nexit 0\n",
    "grep": "#!/bin/sh\ncase \"$*\" in */etc/fstab) exit 0 ;; esac\nexec /usr/bin/grep \"$@\"\n",
}


def executable(path: Path, text: str) -> None:
    path.write_text(text)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


class ClusterTest(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        root = Path(self.directory.name)
        self.fake = root / "fake"
        (self.fake / "bin").mkdir(parents=True)
        (self.fake / "releases").mkdir()
        executable(root / "aws", FAKE_AWS)
        executable(root / "gh", FAKE_GH)
        for name, text in STUBS.items():
            executable(self.fake / "bin" / name, text)

        origin = root / "origin.git"
        self.repo = root / "checkout"
        subprocess.run(["git", "init", "--quiet", "--bare", "-b", "main", str(origin)], check=True)
        subprocess.run(["git", "init", "--quiet", "-b", "main", str(self.repo)], check=True)
        self.git("remote", "add", "origin", str(origin))
        self.commits = []
        for number in range(2):
            (self.repo / "file").write_text(f"{number}\n")
            self.git("add", "file")
            self.git("commit", "--quiet", "-m", f"commit {number}")
            self.commits.append(self.git("rev-parse", "HEAD"))
        self.git("push", "--quiet", "origin", "main")
        self.old, self.new = self.commits
        for commit in self.commits:
            self.publish(commit)

        for node in NODES:
            host = self.fake / node
            (host / "etc").mkdir(parents=True)
            (host / "opt").mkdir()
            (host / "unit-installed").touch()
            (host / "units").mkdir()
            (host / "disks").write_text("nvme1n1 disk\n")
            chain = host / "etc" / "chain.pem"
            (host / "etc" / "relay.toml").write_text(
                'consumer_bind = "0.0.0.0:8443"\n'
                f'consumer_tls_cert_chain = "{chain}"\n'
                'device_bind = "0.0.0.0:9443"\nredis_url = "rediss://cache.internal:6379/0"\n'
                f'node_id = "{node}"\n'
                'metrics_bind = "127.0.0.1:9090"\nredis_namespace = "test"\ndeployment_incarnation = "deployment"\n'
                '[cluster]\ndeployment_id = "test"\npeer_transport = "http2"\npeer_bind = "0.0.0.0:7443"\n'
                f'[cluster.redis_membership]\nadvertise = "10.0.0.{NODES.index(node)+1}:7443"\n'
                '[redis_cluster]\npartition = "example"\n'
            )
        self.certificate(days=30)
        self.state(
            stack_status="CREATE_COMPLETE",
            online=list(NODES),
            targets={node: "healthy" for node in NODES[:3]},
        )
        self.environment = {
            **os.environ,
            "AWS": str(root / "aws"),
            "GH": str(root / "gh"),
            "FAKE": str(self.fake),
            "NODE_SCRIPT": str(HERE / "cluster-node.sh"),
            "CLUSTER_REPO": str(self.repo),
            "CLUSTER_WAIT_SECONDS": "0",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
        }

    def tearDown(self) -> None:
        self.directory.cleanup()

    def git(self, *arguments: str) -> str:
        environment = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.test",
            "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.test",
            "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull,
        }
        return subprocess.run(
            ["git", "-C", str(self.repo), *arguments], check=True, capture_output=True, text=True, env=environment
        ).stdout.strip()

    def state(self, **changes: object) -> dict:
        path = self.fake / "state.json"
        state = json.loads(path.read_text()) if path.exists() else {}
        state.update(changes)
        path.write_text(json.dumps(state))
        return state

    def certificate(self, days: int) -> None:
        for node in NODES:
            key = self.fake / node / "etc" / "key.pem"
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                 "-subj", "/CN=relay.example.test", "-days", str(days),
                 "-keyout", str(key), "-out", str(self.fake / node / "etc" / "chain.pem")],
                check=True, capture_output=True,
            )

    def publish(self, commit: str, *, reported: str | None = None, manifest_sha: str | None = None) -> str:
        """A release archive whose `tunnel-relay` reports `reported`."""
        tag = f"v0.1.0-main.{RUN}.{commit[:12]}"
        directory = self.fake / "releases" / tag
        directory.mkdir(exist_ok=True)
        relay = (
            "#!/bin/sh\n"
            f'case "$1" in --version) echo "tunnel-relay 0.1.0 commit={reported or commit}" ;;\n'
            f'  --json) printf \'{{"name":"tunnel-relay","version":"0.1.0","commit":"{reported or commit}"}}\' ;;\n'
            "  check-serve-config) exit 0 ;; check-credentials) test ! -e \"$NODE_DIR/bad-key\" ;; esac\n"
        ).encode()
        manifest = json.dumps(
            dict(version=tag, sourceSha=manifest_sha or commit, target="aarch64-unknown-linux-gnu",
                 ciRun=RUN, channel="development")
        ).encode()
        name = f"agentuplink-{tag}-aarch64-unknown-linux-gnu.tar.gz"
        with tarfile.open(directory / name, "w:gz") as archive:
            for member, data in (("release.json", manifest), ("bin/tunnel-relay", relay),
                                 ("bin/tunnel-exit-node", b"#!/bin/sh\n")):
                info = tarfile.TarInfo(member)
                info.size, info.mode = len(data), 0o755
                archive.addfile(info, io.BytesIO(data))
        digest = hashlib.sha256((directory / name).read_bytes()).hexdigest()
        (directory / f"{name}.sha256").write_text(f"{digest}  {name}\n")
        return tag

    def cluster(self, *arguments: str) -> tuple[int, str]:
        ran = subprocess.run(
            ["python3", "-I", str(HERE / "cluster.py"), *arguments, "--stack", "prod"],
            capture_output=True, text=True, env=self.environment, check=False,
        )
        return ran.returncode, ran.stdout + ran.stderr

    def calls(self, *prefixes: str) -> list[str]:
        path = self.fake / "calls"
        lines = path.read_text().splitlines() if path.exists() else []
        return [line for line in lines if line.startswith(prefixes)] if prefixes else lines

    def running(self, node: str) -> str:
        link = self.fake / node / "opt" / "current"
        return os.path.basename(os.readlink(link)) if link.is_symlink() else "none"

    def deploy(self, commit: str | None = None) -> tuple[int, str]:
        if commit:
            return self.cluster("rollback", "--commit", commit, "--yes")
        return self.cluster("deploy", "--yes")

    # ---- the path that works ----
    def test_plan_verifies_the_release_and_changes_nothing(self) -> None:
        status, out = self.cluster("plan")
        self.assertEqual(status, 0, out)
        self.assertIn(f"commit {self.new[:12]} is the tip of origin/main", out)
        self.assertIn("digest and build attestation verified", out)
        self.assertIn("nothing was changed", out)
        self.assertEqual(self.calls("elbv2 deregister", "elbv2 register"), [])
        self.assertEqual({self.running(node) for node in NODES}, {"none"})

    def test_deploy_without_yes_only_plans(self) -> None:
        status, out = self.cluster("deploy")
        self.assertEqual(status, 0, out)
        self.assertIn("pass --yes to run this plan", out)
        self.assertEqual(self.calls("elbv2 deregister"), [])

    def test_deploy_puts_one_release_on_every_host_in_order(self) -> None:
        status, out = self.deploy()
        self.assertEqual(status, 0, out)
        self.assertEqual({self.running(node) for node in NODES}, {self.new})
        self.assertTrue(all((self.fake / node / "running").exists() for node in NODES))
        self.assertIn(f"all three relays run {self.new} and are healthy", out)
        # Out of the load balancer before anything stops; back only after every relay answered.
        order = [line.split()[0] for line in out.splitlines() if line.startswith("step")]
        self.assertEqual(len(order), 5)
        changes = self.calls("elbv2 deregister", "elbv2 register", "ssm send-command")
        first_stop = next(i for i, line in enumerate(changes) if "agentuplink stop" in line)
        last_start = max(i for i, line in enumerate(changes) if "agentuplink start" in line)
        first_verify = next(i for i, line in enumerate(changes) if "agentuplink verify" in line)
        self.assertLess(last_start, first_verify)
        self.assertFalse(any("i-authority" in line for line in changes))
        self.assertLess(changes.index(next(l for l in changes if "deregister" in l)), first_stop)
        self.assertGreater(changes.index(next(l for l in changes if l.startswith("elbv2 register"))), last_start)
        status, out = self.cluster("status")
        self.assertEqual(status, 0, out)
        self.assertIn(f"the cluster runs origin/main ({self.new[:12]})", out)

    def test_rollback_returns_to_the_previous_release_without_downloading(self) -> None:
        self.assertEqual(self.deploy(self.old)[0], 0)
        self.assertEqual(self.deploy()[0], 0)
        (self.fake / "releases" / f"v0.1.0-main.{RUN}.{self.old[:12]}").rename(self.fake / "gone")
        (self.fake / "gone").rename(self.fake / "releases" / f"v0.1.0-main.{RUN}.{self.old[:12]}")
        status, out = self.deploy(self.old)
        self.assertEqual(status, 0, out)
        self.assertIn("already installed", out)
        self.assertEqual({self.running(node) for node in NODES}, {self.old})
        previous = os.path.basename(os.readlink(self.fake / "relay-a" / "opt" / "previous"))
        self.assertEqual(previous, self.new)
        status, out = self.cluster("status")
        self.assertEqual(status, 1, out)
        self.assertIn(f"the cluster runs {self.old[:12]}, origin/main is {self.new[:12]}", out)

    def test_rollback_must_name_its_commit(self) -> None:
        status, out = self.cluster("rollback", "--yes")
        self.assertEqual(status, 2, out)
        self.assertIn("rollback needs --commit", out)

    # ---- the one-instance demo: prepared, never changed ----
    def demo(self) -> tuple[int, str]:
        ran = subprocess.run(
            ["python3", "-I", str(HERE / "demo-redeploy.py"), "--stack", "prod"],
            capture_output=True, text=True, env=self.environment, check=False,
        )
        return ran.returncode, ran.stdout + ran.stderr

    def test_demo_redeploy_prints_pinned_commands_and_changes_nothing(self) -> None:
        status, out = self.demo()
        self.assertEqual(status, 0, out)
        tag = f"v0.1.0-main.{RUN}.{self.new[:12]}"
        self.assertRegex(out, rf"export RELEASE_TAG={tag} SOURCE_SHA={self.new} ARCHIVE_SHA256=[0-9a-f]{{64}}\n")
        self.assertIn("aws ssm start-session --region us-east-1 --target i-relay-a", out)
        self.assertIn(f"deploy/check-deployment.py --url https://demo.agentuplink.dev:8443 --expect {self.new}", out)
        self.assertIn("t3-connect.sh restore", out)
        # The new relay is asked about the host's certificates before the old one stops.
        self.assertLess(out.index("check-credentials --config"), out.index("systemctl restart agentuplink-relay"))
        self.assertEqual(self.calls("ssm send-command", "elbv2", "cloudformation deploy"), [])

    def test_demo_redeploy_names_missing_credentials_first(self) -> None:
        self.state(signed_out=True)
        status, out = self.demo()
        self.assertEqual(status, 1, out)
        self.assertIn("no usable AWS credentials found (Unable to locate credentials)", out)
        self.assertIn("aws sso login", out)
        self.assertEqual(len(self.calls()), 1)

    def test_the_tools_start_as_the_documentation_runs_them(self) -> None:
        # Not through `python3 -I`: beside operator.py that is what they need
        # of their own first line.
        for name in ("cluster.py", "demo-redeploy.py"):
            ran = subprocess.run([str(HERE / name), "--help"], capture_output=True, text=True, check=False)
            self.assertEqual(ran.returncode, 0, ran.stderr)

    # ---- first contact with new hosts ----
    def test_setup_prepares_new_hosts_and_starts_nothing(self) -> None:
        for node in NODES:
            (self.fake / node / "unit-installed").unlink()
        status, out = self.cluster("setup")
        self.assertEqual(status, 0, out)
        self.assertIn("Nothing was changed: pass --yes", out)
        self.assertEqual(self.calls("ssm send-command"), [])
        status, out = self.cluster("setup", "--yes")
        self.assertEqual(status, 0, out)
        for node in NODES:
            host = self.fake / node
            self.assertEqual(self.running(node), self.new)
            self.assertFalse((host / "running").exists(), "setup must not start a service")
            self.assertEqual((host / "log").read_text(), "mkfs\n")
            binary = "tunnel-relay"
            unit = next((host / "units").iterdir()).read_text()
            self.assertIn(f"ExecStart={host}/opt/current/{binary} serve --config {host}/etc/", unit)
            self.assertIn(f"ReadWritePaths={host}/state", unit)
        # Again: nothing is formatted twice, and the deploy that follows works.
        status, out = self.cluster("setup", "--yes")
        self.assertEqual(status, 0, out)
        self.assertEqual((self.fake / "relay-a" / "log").read_text(), "mkfs\n")
        status, out = self.deploy()
        self.assertEqual(status, 0, out)

    def test_setup_refuses_a_host_without_exactly_one_data_volume(self) -> None:
        (self.fake / "relay-b" / "disks").write_text("nvme1n1 disk\nnvme2n1 disk\n")
        status, out = self.cluster("setup", "--yes")
        self.assertEqual(status, 1, out)
        self.assertIn("relay-b: `setup` failed", out)
        self.assertIn("expected one data volume besides the root disk, found 2", out)
        self.assertFalse((self.fake / "relay-b" / "formatted").exists())

    # ---- refusals before anything changes ----
    def assert_refused(self, expected: str, fix: str) -> str:
        status, out = self.deploy()
        self.assertEqual(status, 1, out)
        self.assertIn(expected, out)
        self.assertIn(fix, out)
        self.assertEqual(self.calls("elbv2 deregister"), [], "a refused deploy must not touch the load balancer")
        self.assertEqual({self.running(node) for node in NODES}, {"none"})
        return out

    def test_an_unpushed_commit_is_refused(self) -> None:
        (self.repo / "file").write_text("unpushed\n")
        self.git("commit", "--quiet", "-am", "unpushed")
        status, out = self.cluster("deploy", "--commit", "HEAD", "--yes")
        self.assertEqual(status, 1, out)
        self.assertIn("is not on origin/main", out)

    def test_a_commit_without_a_release_is_refused(self) -> None:
        for directory in (self.fake / "releases").iterdir():
            if directory.name.endswith(self.new[:12]):
                for item in directory.iterdir():
                    item.unlink()
                directory.rmdir()
        self.assert_refused(f"there is no release built from commit {self.new[:12]}", "the release workflow publishes one")

    def test_an_archive_that_does_not_match_its_digest_is_refused(self) -> None:
        directory = self.fake / "releases" / f"v0.1.0-main.{RUN}.{self.new[:12]}"
        digest = next(directory.glob("*.sha256"))
        digest.write_text("0" * 64 + "  x\n")
        self.assert_refused("does not match its published SHA-256", "do not deploy it")

    def test_an_archive_without_an_attestation_is_refused(self) -> None:
        (self.fake / "no-attestation").touch()
        self.assert_refused("has no valid build attestation", "nothing proves which workflow built it")

    def test_a_stack_mid_update_or_missing_is_refused(self) -> None:
        self.state(stack_status="UPDATE_IN_PROGRESS")
        self.assert_refused("stack prod is UPDATE_IN_PROGRESS", "wait for the stack operation")
        status, out = subprocess.run(
            ["python3", "-I", str(HERE / "cluster.py"), "preflight", "--stack", "other"],
            capture_output=True, text=True, env=self.environment, check=False,
        ).returncode, ""
        self.assertEqual(status, 1)

    def test_an_unreachable_host_is_named(self) -> None:
        self.state(online=["relay-a", "relay-c", "authority"])
        self.assert_refused("Systems Manager cannot reach: relay-b", "outbound HTTPS route")

    def test_missing_credentials_are_named(self) -> None:
        self.state(signed_out=True)
        self.assert_refused("Unable to locate credentials", "aws sts get-caller-identity")

    def test_an_expired_certificate_stops_the_deploy_on_the_host_that_has_it(self) -> None:
        key = self.fake / "relay-b" / "etc" / "key.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-key", str(key), "-subj", "/CN=relay.example.test",
             "-not_before", "20200101000000Z", "-not_after", "20200102000000Z",
             "-out", str(self.fake / "relay-b" / "etc" / "chain.pem")],
            check=True, capture_output=True,
        )
        out = self.assert_refused("relay-b: `preflight` failed", "issue a new certificate and install it before deploying")
        self.assertIn("(consumer_tls_cert_chain) has expired", out)

    def test_unprepared_host_and_wrong_endpoint_are_named(self) -> None:
        (self.fake / "relay-c" / "unit-installed").unlink()
        self.assert_refused("the service agentuplink-relay.service is not installed", "first-time host setup")
        (self.fake / "relay-c" / "unit-installed").touch()
        config = self.fake / "relay-c" / "etc" / "relay.toml"
        config.write_text(config.read_text().replace("10.0.0.3", "10.0.0.1"))
        status, out = self.deploy()
        self.assertEqual(status, 1, out)
        self.assertIn("invalid distributed membership profile", out)
        self.assertFalse(self.calls("elbv2 deregister"))

    def test_candidate_rejects_credentials_before_drain(self):
        (self.fake / "relay-c" / "bad-key").touch()
        self.assert_refused("candidate refused serving credentials", "run check-credentials")

    def test_split_catalog_prevents_drain(self):
        config = self.fake / "relay-b" / "etc" / "relay.toml"
        config.write_text(config.read_text().replace("example", "other"))
        status, out = self.deploy()
        self.assertEqual(status, 1, out)
        self.assertIn("inconsistent catalog identity", out)
        self.assertFalse(self.calls("elbv2 deregister"))

    def test_legacy_stack_refused(self):
        self.state(legacy=True)
        self.assert_refused("stack does not use distributed membership", "migrate the entire shard")

    def test_incomplete_target_health_fails(self):
        self.state(missing_device=True)
        status, out = self.deploy()
        self.assertEqual(status, 1, out)
        self.assertIn("relay-b: absent/healthy", out)
        self.assertIn("withdrawn from both target groups", out)
        self.assertEqual(len(self.calls("elbv2 deregister")), 4)

    def test_missing_peer_prevents_registration(self):
        (self.fake / "relay-b" / "isolated").touch()
        status, out = self.deploy()
        self.assertEqual(status, 1, out)
        self.assertIn("check both peer routes", out)
        self.assertFalse(self.calls("elbv2 register"))

    def test_a_release_whose_relay_reports_another_commit_is_not_installed(self) -> None:
        self.publish(self.new, reported=self.old)
        status, out = self.deploy()
        self.assertEqual(status, 1, out)
        self.assertIn(f"reports commit '{self.old}', not {self.new}", out)
        self.assertEqual(self.calls("elbv2 deregister"), [])
        self.assertEqual({self.running(node) for node in NODES}, {"none"})

    def test_a_release_whose_manifest_names_another_commit_is_not_installed(self) -> None:
        self.publish(self.new, manifest_sha=self.old)
        status, out = self.deploy()
        self.assertEqual(status, 1, out)
        self.assertIn("the release archive is not what its name says", out)
        self.assertEqual(self.calls("elbv2 deregister"), [])

    # ---- failures after the point of no return say so ----
    def test_a_relay_that_does_not_start_leaves_a_clear_account(self) -> None:
        self.assertEqual(self.deploy(self.old)[0], 0)
        (self.fake / "relay-b" / "start-fails").touch()
        status, out = self.deploy()
        self.assertEqual(status, 1, out)
        self.assertIn("relay-b: `start` failed", out)
        self.assertIn("the service is down until this is resolved", out)
        self.assertIn(f"rollback --stack prod --commit <previous> --yes", out)
        self.assertEqual(self.calls("elbv2 register"), self.calls("elbv2 register")[:2], "not re-registered after the failure")
        (self.fake / "relay-b" / "start-fails").unlink()
        status, out = self.deploy(self.old)
        self.assertEqual(status, 0, out)
        self.assertEqual({self.running(node) for node in NODES}, {self.old})

    def test_a_relay_that_starts_but_is_never_ready_fails_the_deploy(self) -> None:
        (self.fake / "relay-a" / "never-ready").touch()
        status, out = self.deploy()
        self.assertEqual(status, 1, out)
        self.assertIn("the relay is not ready 120 s after it was started", out)
        self.assertIn("journal: relay refused to start", out)

    def test_relays_the_load_balancer_never_finds_healthy_fail_the_deploy(self) -> None:
        self.state(health_after_register="unhealthy")
        status, out = self.deploy()
        self.assertEqual(status, 1, out)
        self.assertIn("did not all become healthy in the load balancer", out)
        self.assertIn("relay-a: unhealthy", out)

    def test_status_reports_relays_on_different_releases(self) -> None:
        self.assertEqual(self.deploy()[0], 0)
        opt = self.fake / "relay-c" / "opt"
        (opt / "current").unlink()
        (opt / "current").symlink_to("releases/" + self.old)
        status, out = self.cluster("status")
        self.assertEqual(status, 1, out)
        self.assertIn("the relays run different releases", out)

    # ---- the node script's own refusals ----
    def node(self, *arguments: str) -> tuple[int, str]:
        host = self.fake / "relay-a"
        environment = {**self.environment, "AGENTUPLINK_ROOT": str(host / "opt"), "AGENTUPLINK_ETC": str(host / "etc"),
                       "NODE_DIR": str(host), "PATH": f"{self.fake / 'bin'}:{os.environ['PATH']}"}
        ran = subprocess.run(["sh", str(HERE / "cluster-node.sh"), *arguments],
                             capture_output=True, text=True, env=environment, check=False)
        return ran.returncode, ran.stdout + ran.stderr

    def test_the_node_script_refuses_what_it_was_not_sent_by_the_tool(self) -> None:
        for arguments, expected in (
            (["install", "relay", "v0.1.0-main.1.aaaaaaaaaaaa", self.new, "0" * 64], "does not name commit"),
            (["install", "relay", f"v0.1.0-main.{RUN}.{self.new[:12]}", self.new, "xyz"], "not a SHA-256"),
            (["install", "relay", f"v0.1.0-main.{RUN}.{self.new[:12]}", self.new[:12], "0" * 64], "not a full commit"),
            (["install", "relay", f"v0.1.0-main.{RUN}.{self.new[:12]}", self.new, "0" * 64], "SHA-256 differs"),
            (["activate", "relay", self.new], "is not installed on this host"),
            (["start", "relay", self.new], "the active release is none"),
            (["preflight", "database"], "role must be relay"),
            (["reboot", "relay"], "unknown command"),
        ):
            status, out = self.node(*arguments)
            self.assertEqual(status, 1, arguments)
            self.assertIn(expected, out)
            self.assertIn("fix:", out)

    def test_a_running_service_is_never_switched_underneath(self) -> None:
        self.assertEqual(self.deploy(self.old)[0], 0)
        status, out = self.node("activate", "relay", self.old)
        self.assertEqual(status, 1)
        self.assertIn("agentuplink-relay.service is running", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
