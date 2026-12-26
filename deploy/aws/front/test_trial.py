"""The trial's two ends against each other, with a TCP switch as the front."""

import asyncio
import concurrent.futures
import contextlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import types
import unittest

import trial

NAME = "mac.trial.example.com"


def openssl(*arguments):
    subprocess.run(["openssl", *arguments], check=True, capture_output=True)


class Front:
    """Ends TLS for the asker, shows the client certificate, and forwards."""

    def __init__(self, shards, server, client):
        self.shards, self.server, self.client = shards, server, client
        self.to = "syd1"

    async def forward(self, reader, writer):
        there = await asyncio.open_connection(
            "127.0.0.1", self.shards[self.to], ssl=self.client, server_hostname="localhost"
        )

        async def copy(source, target):
            with contextlib.suppress(OSError):
                while data := await source.read(4096):
                    target.write(data)
            target.close()

        await asyncio.gather(copy(reader, there[1]), copy(there[0], writer))


class Trial(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        held = tempfile.TemporaryDirectory()
        self.addCleanup(held.cleanup)
        at = self.at = pathlib.Path(held.name)
        for name, subject in (("site", NAME), ("client", "front")):
            openssl(
                *("req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=t".split()),
                *("-addext", f"subjectAltName=DNS:{subject},DNS:localhost"),
                *("-keyout", str(at / f"{name}.key"), "-out", str(at / f"{name}.pem")),
            )
        ports = {}
        for shard in ("syd1", "fra1"):
            probe = await asyncio.start_server(lambda *_: None, "127.0.0.1", 0)
            ports[shard] = probe.sockets[0].getsockname()[1]
            probe.close()
            options = types.SimpleNamespace(
                name=shard, bind="127.0.0.1", port=ports[shard],
                chain=at / "site.pem", key=at / "site.key", client_ca=at / "client.pem",
            )
            task = asyncio.create_task(trial.shard(options))
            self.addCleanup(task.cancel)
        server = trial.ssl.SSLContext(trial.ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(at / "site.pem", at / "site.key")
        client = trial.ssl.create_default_context(cafile=at / "site.pem")
        client.load_cert_chain(at / "client.pem", at / "client.key")
        self.front = Front(ports, server, client)
        listener = await asyncio.start_server(self.front.forward, "127.0.0.1", 0, ssl=server)
        self.addCleanup(listener.close)
        self.port = listener.sockets[0].getsockname()[1]
        self.ports = ports

    def options(self, at, **more):
        base = {"connect": f"127.0.0.1:{at}", "ca": self.at / "site.pem", "hold": 0, "own_host": False}
        return types.SimpleNamespace(**(base | more))

    async def said(self, action, options):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = await action(options)
        return code, out.getvalue()

    async def test_everything_is_asked_and_the_switch_is_timed(self):
        code, said = await self.said(trial.ask, self.options(self.port, names=[NAME]))
        self.assertEqual(code, 0, said)
        self.assertEqual(said.count("ok  "), 4, said)

        def turn():
            self.front.to = "fra1"

        asyncio.get_running_loop().call_later(1, turn)
        options = self.options(
            self.port, name=NAME, to="fra1", limit=20, quiet=1, command=[sys.executable, "-c", ""]
        )
        code, said = await self.said(trial.switch, options)
        self.assertEqual(code, 0, said)
        self.assertIn("the last one from syd1 after 0.", said.replace("after 1.", "after 0."))
        self.assertIn("still reaches syd1", said)
        # There already.
        self.assertEqual((await self.said(trial.switch, options))[0], 1)

    async def test_a_silent_socket_that_is_cut_is_a_failure(self):
        class Impatient(Front):
            async def forward(self, reader, writer):
                try:
                    await asyncio.wait_for(super().forward(reader, writer), 0.5)
                except asyncio.TimeoutError:
                    writer.close()

        front = Impatient(self.front.shards, self.front.server, self.front.client)
        listener = await asyncio.start_server(front.forward, "127.0.0.1", 0, ssl=self.front.server)
        self.addCleanup(listener.close)
        port = listener.sockets[0].getsockname()[1]
        code, said = await self.said(trial.ask, self.options(port, names=[NAME], hold=1))
        self.assertEqual(code, 1)
        self.assertIn(f"FAIL a WebSocket to {NAME}", said)
        self.assertEqual(said.count("ok  "), 3, said)

    async def test_a_console_is_not_filled_with_one_name(self):
        trial.SEEN.clear()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            for _ in range(250):
                trial.asked("a.example.com")
            trial.asked("b.example.com")
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), 6)
        self.assertEqual(lines[-2:], ["trial: asked for a.example.com, 200 times", "trial: asked for b.example.com"])

    async def test_a_front_without_the_client_certificate_is_told_from_no_front(self):
        code, said = await self.said(trial.ask, self.options(self.ports["syd1"], names=[NAME]))
        self.assertEqual(code, 1)
        self.assertIn(f"ok   {NAME} answers: syd1", said)
        self.assertIn("FAIL the front showed its client certificate", said)

    async def test_a_stand_in_is_judged_without_the_front(self):
        def look(**more):
            base = {"name": "localhost", "told": "andy.example.com", "port": 0, "wait": 0}
            return self.said(trial.origin, self.options(self.ports["syd1"], **(base | more)))

        code, said = await look()
        self.assertEqual(code, 0, said)
        self.assertIn("trial: asked for andy.example.com", said)
        self.assertIn("front.yaml has to tell CloudFront", said)
        code, said = await look(told=NAME)
        self.assertEqual(code, 0, said)
        self.assertNotIn("front.yaml", said)
        # Its certificate is for another name, no public one, or not there yet.
        for wrong in ({"name": "origin.example.com"}, {"ca": None}, {"connect": "127.0.0.1:1"}):
            code, said = await look(**wrong)
            self.assertEqual((code, "ok  " in said), (1, False), said)
        # What its console says of whoever does not take its certificate.
        code, said = await look(ca=None)
        self.assertIn("trial: handshake failed", said)

    async def test_an_error_of_the_front_is_shown_whole(self):
        said = trial.told(
            "HTTP/1.1 502 Bad Gateway",
            {"x-cache": "Error from cloudfront", "date": "now", "x-amz-cf-id": "abc"},
            b"<html><style>p{}</style><p>We can't connect to the server</p></html>",
        )
        self.assertEqual(
            [line.strip() for line in said.splitlines()],
            ["HTTP/1.1 502 Bad Gateway", "x-cache: Error from cloudfront", "x-amz-cf-id: abc",
             "We can't connect to the server"],
        )


@unittest.skipUnless(shutil.which("node"), "needs Node.js")
class ShardName(unittest.TestCase):
    def test_the_front_asks_for_the_shards_name_and_leaves_the_host(self):
        template = pathlib.Path(__file__).with_name("front.yaml").read_text()
        code = template.split("FunctionCode: !Sub |\n", 1)[1].split("\n  Distribution:", 1)[0]
        code = code.replace("import cf from 'cloudfront';", "").replace("${ShardDomain}", "shards.example.com")
        name = "origin.syd1.shards.example.com"
        tenant = "{ parameters: { get: (key) => ({ shard: 'syd1' })[key] } }"
        # AWS's page has the tenant in the module, and beside it.
        for inside, beside in ((f", distributionTenant: {tenant}", ""), ("", f"const distributionTenant = {tenant};")):
            stand_in = f"let set; const cf = {{ updateRequestOrigin: (given) => {{ set = given; }}{inside} }}; {beside}"
            run = "const request = {}; console.log(JSON.stringify([handler({ request }) === request, set]));"
            done = subprocess.run(["node", "-e", stand_in + code + run], capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(json.loads(done.stdout), [True, {"sni": name, "allowedCertificateNames": [name]}])


ZONE = "Z0TRIAL"
TENANT = {
    "ETag": "E1",
    "DistributionTenant": {
        "Id": "dt_1", "DistributionId": "D1", "Name": "andy", "ConnectionGroupId": "cg_1", "Enabled": True,
        "Domains": [{"Domain": "andy.front-trial.agentuplink.dev", "Status": "active"}],
        "Customizations": {"Certificate": {"Arn": "arn:c"}},
        "Parameters": [{"Name": "shard", "Value": "one"}],
    },
}


def record(kind, name, value):
    return {"Name": name, "Type": kind, "TTL": 300, "ResourceRecords": [{"Value": value}]}


class Steps(unittest.TestCase):
    """trial.sh against a program that stands in for the AWS CLI."""

    def setUp(self):
        held = tempfile.TemporaryDirectory()
        self.addCleanup(held.cleanup)
        self.at = pathlib.Path(held.name)
        self.state = self.at / "state"
        self.state.mkdir()
        for name, value in (("zone", ZONE), ("tenant", "dt_1"), ("client-arn", "arn:client")):
            (self.state / name).write_text(value)
        aws = self.at / "aws"
        aws.write_text(
            f"#!{sys.executable}\n"
            "import json, pathlib, sys\n"
            f"at = pathlib.Path({str(self.at)!r})\n"
            "said = sys.argv[1:]\n"
            "for word in said:\n"
            "    if word.startswith('file://'):\n"
            "        said.append(pathlib.Path(word[7:]).read_text())\n"
            "        break\n"
            "with open(at / 'calls', 'a') as calls: calls.write(json.dumps(said) + '\\n')\n"
            "answer = json.loads((at / 'answers').read_text()).get(' '.join(said[:2]), '')\n"
            "if answer == 'refused': sys.exit(254)\n"
            "print(answer)\n"
        )
        aws.chmod(0o755)

    def run_step(self, *step, **answers):
        answers = {name.replace("__", " ").replace("_", "-"): given for name, given in answers.items()}
        (self.at / "answers").write_text(json.dumps(answers))
        (self.at / "calls").write_text("")
        script = pathlib.Path(__file__).with_name("trial.sh")
        environment = {**os.environ, "PATH": f"{self.at}:{os.environ['PATH']}", "TRIAL_STATE": str(self.state)}
        done = subprocess.run(["sh", str(script), *step], env=environment, capture_output=True, text=True)
        calls = [json.loads(line) for line in (self.at / "calls").read_text().splitlines()]
        return done, calls

    def test_a_move_says_again_all_that_the_tenant_had(self):
        done, calls = self.run_step("move", "two", cloudfront__get_distribution_tenant=json.dumps(TENANT))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(calls[-1][:2], ["cloudfront", "update-distribution-tenant"])
        self.assertEqual(
            json.loads(calls[-1][-1]),
            {
                "Id": "dt_1", "DistributionId": "D1", "ConnectionGroupId": "cg_1", "Enabled": True,
                "Domains": [{"Domain": "andy.front-trial.agentuplink.dev"}],
                "Customizations": {"Certificate": {"Arn": "arn:c"}},
                "Parameters": [{"Name": "shard", "Value": "two"}], "IfMatch": "E1",
            },
        )

    def test_starting_needs_the_terms(self):
        done, calls = self.run_step("start")
        self.assertEqual((done.returncode, calls), (1, []))

    def test_the_end_deletes_the_trials_records_alone(self):
        ours = record("CNAME", "_a.andy.front-trial.agentuplink.dev.", "_b.x.acm-validations.aws.")
        others = [
            record("CNAME", "_a.t3.agentuplink.dev.", "_b.x.acm-validations.aws."),
            record("A", "demo.agentuplink.dev.", "192.0.2.1"),
            record("CNAME", "mac.front-trial.agentuplink.dev.", "d1.cloudfront.net."),
            {"Name": "agentuplink.dev.", "Type": "NS", "TTL": 1, "ResourceRecords": []},
        ]
        zone = json.dumps({"ResourceRecordSets": [ours, *others]})
        done, calls = self.run_step(
            "end", route53__list_resource_record_sets=zone, acm__list_certificates="arn:client"
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        deleted = [call[3] for call in calls if call[1] == "delete-stack"]
        # The servers cost, so they go first.  Asking twice does no harm.
        first = "front-trial-shards"
        self.assertEqual(deleted, [first, "front-trial-andy", "front-trial", first])
        [batch] = [json.loads(call[-1]) for call in calls if call[1] == "change-resource-record-sets"]
        self.assertEqual(batch, {"Changes": [{"Action": "DELETE", "ResourceRecordSet": ours}]})
        [certificate] = [call for call in calls if call[1] == "delete-certificate"]
        self.assertEqual(certificate[-1], "arn:client")

    def test_gone_only_when_every_answer_is_nothing(self):
        done, _ = self.run_step("gone", acm__list_certificates="refused")
        self.assertEqual(done.returncode, 1, done.stdout)
        done, _ = self.run_step("gone", cloudfront__list_distribution_tenants="tenant\tdt_1\tandy")
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("dt_1", done.stderr)
        self.assertTrue(self.state.exists())
        done, calls = self.run_step("gone", cloudfront__list_distributions="None")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(len(calls), 9)
        self.assertFalse(self.state.exists())


# An AWS that remembers: what a step makes is there until something deletes it.
# The call whose number is in `fail` does not work, or works and says that it did not.
PRETEND = """
import json, pathlib, re, sys
at = pathlib.Path(sys.argv[1])
said = sys.argv[2:]
have = json.loads((at / 'have').read_text())
fail, late = json.loads((at / 'fail').read_text())
number = int((at / 'number').read_text() or 0) + 1
(at / 'number').write_text(str(number))
if number == fail and not late:
    sys.exit(254)
what = ' '.join(said[:2])
def value(flag):
    return said[said.index(flag) + 1] if flag in said else ''
stack = value('--stack-name')
out = ''
if what == 'route53 list-hosted-zones-by-name': out = '/hostedzone/Z0TRIAL'
elif what == 'ec2 describe-vpcs': out = 'vpc-1'
elif what == 'ec2 describe-subnets': out = 'subnet-1'
elif what == 'ec2 describe-managed-prefix-lists': out = 'pl-12345678'
elif what == 'ec2 describe-instance-attribute': out = 'terminate'
elif what == 'sts get-caller-identity': out = '1'
elif what == 'ec2 get-console-output': out = 'trial: one listens on 9444'
elif what == 'acm import-certificate':
    have['certificate'] = True
    out = 'arn:client'
elif what == 'cloudformation deploy':
    have['stacks'][stack] = True
    if stack != 'front-trial-shards': have['proofs'].append(stack)
elif what == 'cloudformation describe-stacks':
    out = 'made' if stack else chr(10).join(f'stack\\t{name}' for name in have['stacks'])
elif what == 'cloudformation delete-stack':
    # What another stack uses is not deleted.
    if not (stack == 'front-trial' and 'front-trial-andy' in have['stacks']):
        have['stacks'].pop(stack, None)
elif what == 'cloudformation wait':
    if stack in have['stacks']: sys.exit(255)
elif what == 'ec2 describe-instances' and 'front-trial-shards' in have['stacks']: out = 'i-1'
elif what == 'cloudfront get-distribution-tenant': out = (at / 'tenant').read_text()
elif what == 'acm list-certificates' and have['certificate'] and 'front-trial-client.invalid' in value('--query'): out = 'arn:client'
elif what == 'acm delete-certificate':
    if have['stacks'].get('front-trial') or not have['certificate']: sys.exit(254)
    have['certificate'] = False
elif what == 'route53 change-resource-record-sets': have['proofs'] = []
elif what == 'route53 list-resource-record-sets':
    proof = {'Name': '_a.andy.front-trial.agentuplink.dev.', 'Type': 'CNAME', 'TTL': 300,
             'ResourceRecords': [{'Value': '_b.x.acm-validations.aws.'}]}
    proofs = [proof] if have['proofs'] else []
    out = json.dumps({'ResourceRecordSets': proofs}) if value('--output') == 'json' else 'record' * len(proofs)
(at / 'have').write_text(json.dumps(have))
if number == fail:
    sys.exit(254)
print(out)
"""


NOTHING = {"stacks": {}, "certificate": False, "proofs": []}


class CleanUp(unittest.TestCase):
    """The whole trial, with each of its calls to AWS failing once."""

    STEPS = (
        ("ready",), ("start", "--accept-lets-encrypt-terms"), ("origins",), ("first",),
        ("second",), ("second", "without-host"), ("switch",),
    )

    def prepare(self):
        held = tempfile.TemporaryDirectory()
        self.addCleanup(held.cleanup)
        at = self.at = pathlib.Path(held.name)
        (at / "have").write_text(json.dumps(NOTHING))
        (at / "fail").write_text("[0, false]")
        (at / "number").write_text("")
        (at / "tenant").write_text(json.dumps(TENANT))
        (at / "pretend.py").write_text(PRETEND)
        commit = "a" * 40
        here = pathlib.Path(__file__).parent
        for name, does in {
            "aws": f'exec {sys.executable} -I "$TRIAL_AT/pretend.py" "$TRIAL_AT" "$@"',
            "git": f'test "$3" != rev-parse || echo {commit}',
            "curl": f'case "$*" in *trial.py) cat {here}/trial.py;; *) echo 192.0.2.1;; esac',
            # Only what needs no network.
            "python3": 'case "$2" in origin|ask|trusts) exit 0;; switch) shift 6; exec "$@";; esac\n'
            f'exec {sys.executable} -I "$@"',
        }.items():
            (at / name).write_text(f"#!/bin/sh\n{does}\n")
            (at / name).chmod(0o755)

    def step(self, at, *step):
        script = pathlib.Path(__file__).with_name("trial.sh")
        environment = {
            **os.environ, "PATH": f"{at}:{os.environ['PATH']}", "TRIAL_STATE": str(at / "state"), "TRIAL_AT": str(at),
        }
        return subprocess.run(["sh", str(script), *step], env=environment, capture_output=True, text=True)

    def before_each_step(self):
        """The trial once, with a copy of everything before each step."""
        copies = []
        for index, step in enumerate((*self.STEPS, ("end",))):
            copy = self.at.with_name(f"{self.at.name}-{index}")
            shutil.copytree(self.at, copy)
            self.addCleanup(shutil.rmtree, copy, True)
            copies.append((step, copy, int((self.at / "number").read_text() or 0)))
            if index < len(self.STEPS):
                done = self.step(self.at, *step)
                self.assertEqual(done.returncode, 0, done.stderr)
        return copies

    def fails_and_ends(self, step, copy, number, late):
        """One call of a step fails, and then the page's last step is done."""
        with tempfile.TemporaryDirectory() as held:
            at = pathlib.Path(held) / "at"
            shutil.copytree(copy, at)
            (at / "fail").write_text(json.dumps([number, late]))
            failed = self.step(at, *step).returncode != 0
            for _ in range(3):
                # Before the zone is noted there is nothing to end.
                if not (at / "state" / "zone").exists():
                    break
                if not (done := self.step(at, "end")).returncode and not (done := self.step(at, "gone")).returncode:
                    break
            else:
                return failed, done.stderr
            have = json.loads((at / "have").read_text())
            return failed, None if have == NOTHING else have

    def test_nothing_is_left_whichever_call_fails(self):
        self.prepare()
        copies = self.before_each_step()
        cases = [
            (step, copy, number, late)
            for (step, copy, begins), (_, _, ends) in zip(copies, copies[1:])
            for number in range(begins + 1, ends + 1)
            for late in (False, True)
        ]
        step, copy, begins = copies[-1]
        cases += [(step, copy, number, late) for number in range(begins + 1, begins + 16) for late in (False, True)]
        self.assertGreater(len(cases), 60)
        failed = set()
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            for case, (stopped, left) in zip(cases, pool.map(lambda case: self.fails_and_ends(*case), cases)):
                self.assertIsNone(left, case)
                if stopped:
                    failed.add(case[0][0])
        self.assertLessEqual({"ready", "start", "first", "second", "switch", "end"}, failed)

    def test_the_logs_of_the_servers_are_kept(self):
        self.prepare()
        self.before_each_step()
        for step in ("end", "gone"):
            self.assertEqual(self.step(self.at, step).returncode, 0)
        [kept] = self.at.glob("state-*")
        self.assertTrue(any("listens" in log.read_text() for log in kept.glob("i-1*.log")))


if __name__ == "__main__":
    unittest.main()
