"""The trial's two ends against each other, with a TCP switch as the front."""

import asyncio
import contextlib
import io
import pathlib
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

    def options(self, port, **more):
        base = {"connect": f"127.0.0.1:{port}", "ca": self.at / "site.pem", "hold": 0}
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

    async def test_a_shard_answers_nobody_without_the_client_certificate(self):
        code, said = await self.said(
            trial.ask, self.options(self.ports["syd1"], names=[NAME])
        )
        self.assertEqual(code, 1)
        self.assertNotIn("ok  ", said)


if __name__ == "__main__":
    unittest.main()
