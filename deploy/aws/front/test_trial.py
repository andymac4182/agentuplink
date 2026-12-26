"""The trial's two ends against each other, with a TCP switch as the front."""

import asyncio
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
        stand_in = (
            "let set; const cf = { updateRequestOrigin: (given) => { set = given; },"
            " distributionTenant: { parameters: { get: (key) => ({ shard: 'syd1' })[key] } } };"
        )
        run = "const request = {}; console.log(JSON.stringify([handler({ request }) === request, set]));"
        done = subprocess.run(["node", "-e", stand_in + code + run], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        name = "origin.syd1.shards.example.com"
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
        done, calls = self.run_step("end", route53__list_resource_record_sets=zone)
        self.assertEqual(done.returncode, 0, done.stderr)
        deleted = [call[3] for call in calls if call[1] == "delete-stack"]
        self.assertEqual(deleted, ["front-trial-andy", "front-trial", "front-trial-shards"])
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


if __name__ == "__main__":
    unittest.main()
