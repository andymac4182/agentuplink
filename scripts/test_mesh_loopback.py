"""Controls for the unprivileged HTTP/3 comparison."""

import copy
import io
import json
import runpy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch


bench = runpy.run_path(str(Path(__file__).with_name("mesh-loopback.py")))


def measurement(adapter="relay"):
    return {
        "adapter": adapter,
        "limits": dict.fromkeys(bench["LIMITS"], 1),
        "client": {"cpu_s": 1.5, "peak_rss_bytes": 1024},
        "server": {"cpu_s": 0.4, "peak_rss_bytes": 512},
    }


class PairedTrials(unittest.TestCase):
    def test_http2_peer_measure_argv_uses_one_real_peer_and_one_phase(self):
        item = bench["Variant"](Path("/tmp/mesh-bench"), "a" * 40, "relay", "digest")
        native = [
            "--measure", "1", "--isolation", "0",
            "--conns", "1", "--streams", "4", "--rpc-slots", "2",
            "--bulk-slots", "2", "--queue-slots", "8", "--conn-window", "524288",
            "--workers", "2", "--revision", "a" * 40,
        ]
        phase = (
            "call,c=2,in=256,out=1024,wait=1,warm=0,dur=5,min-samples=4,"
            "variant=unisolated,match=cccccccccccccccccccccccc,repeat=1"
        )
        server, client = bench["local_commands"](
            item, Path("/tmp/certs"), phase, "127.0.0.1:4443",
            mode="http2", options=native, client_options=["--peer-measure", "1"],
        )
        self.assertEqual(server[1], "server")
        self.assertEqual(client[1], "client")
        self.assertEqual(server.count("--mode"), 1)
        self.assertEqual(client.count("--mode"), 1)
        self.assertEqual(server[server.index("--mode") + 1], "http2")
        self.assertEqual(client[client.index("--mode") + 1], "http2")
        self.assertEqual(client.count("--peer"), 1)
        self.assertEqual(client[client.index("--peer") + 1], "127.0.0.1:4443")
        self.assertEqual(client.count("--phase"), 1)
        self.assertEqual(client[client.index("--phase") + 1], phase)
        self.assertNotIn("--peer-measure", server)
        self.assertEqual(client.count("--peer-measure"), 1)
        for command in (server, client):
            for index in range(0, len(native), 2):
                self.assertIn(native[index], command)
                self.assertEqual(command[command.index(native[index]) + 1], native[index + 1])

    def test_loopback_rejects_duplicate_or_topology_overriding_native_options(self):
        item = bench["Variant"](Path("/tmp/mesh-bench"), "a" * 40, "relay", "digest")
        with self.assertRaisesRegex(ValueError, "unique"):
            bench["local_commands"](
                item, Path("/tmp/certs"), "call,c=1", "127.0.0.1:4443",
                mode="h3", options=["--streams", "4", "--streams", "8"],
            )
        with self.assertRaisesRegex(ValueError, "topology"):
            bench["local_commands"](
                item, Path("/tmp/certs"), "call,c=1", "127.0.0.1:4443",
                mode="h3", options=["--mode", "h2"],
            )

    def test_server_start_retries_a_bind_collision_before_yielding_the_client(self):
        item = bench["Variant"](Path("unused"), "a" * 40, "relay", "digest")
        reserved = MagicMock()
        reserved.__enter__.return_value.getsockname.side_effect = [
            ("127.0.0.1", 4443), ("127.0.0.1", 4444),
        ]
        server = MagicMock()
        server.__enter__.return_value = server
        server.returncode = 1
        server.wait.return_value = 1
        start = bench["open_loopback_server"]
        stderr = io.StringIO()
        launches = []

        def spawn(args, **options):
            launches.append(args)
            if len(launches) == 1:
                options["stderr"].write(
                    b'Error: Os { code: 48, kind: AddrInUse, message: "Address already in use" }\n'
                )
                options["stderr"].flush()
            return server

        with (patch("socket.socket", return_value=reserved),
              patch("selectors.DefaultSelector"),
              patch("os.read", side_effect=[b"", b"ready\n"]),
              patch("subprocess.Popen", side_effect=spawn),
              patch.object(sys, "stderr", stderr)):
            with start(item, Path("unused"), "call,c=1", bench["socket"].SOCK_STREAM,
                       mode="http2", options=[], client_options=[]) as (_, client, address):
                self.assertEqual(address, "127.0.0.1:4444")
                self.assertEqual(client[client.index("--peer") + 1], address)
        self.assertEqual([args[args.index("--listen") + 1] for args in launches],
                         ["127.0.0.1:4443", "127.0.0.1:4444"])
        server.wait.assert_called_once_with(timeout=1)
        self.assertIn("AddrInUse", stderr.getvalue())

    def test_unrelated_startup_failure_is_not_retried(self):
        item = bench["Variant"](Path("unused"), "a" * 40, "relay", "digest")
        reserved = MagicMock()
        reserved.__enter__.return_value.getsockname.return_value = ("127.0.0.1", 4443)
        server = MagicMock()
        server.__enter__.return_value = server
        server.returncode = 1

        def spawn(_args, **options):
            options["stderr"].write(b"Error: invalid server options\n")
            options["stderr"].flush()
            return server

        with (patch("socket.socket", return_value=reserved),
              patch("selectors.DefaultSelector"),
              patch("os.read", return_value=b""),
              patch("subprocess.Popen", side_effect=spawn) as launch,
              patch.object(sys, "stderr", io.StringIO()),
              self.assertRaisesRegex(RuntimeError, "did not signal readiness")):
            with bench["open_loopback_server"](
                item, Path("unused"), "call,c=1", bench["socket"].SOCK_STREAM,
                mode="http2", options=[], client_options=[],
            ):
                self.fail("failed server must never yield the client")
        launch.assert_called_once()
        server.wait.assert_not_called()

    def test_one_missing_result_or_changed_limit_is_incomparable(self):
        a = measurement()
        with self.assertRaises(ValueError):
            bench["check_pair"]([a])
        for field in bench["LIMITS"]:
            b = copy.deepcopy(a)
            b["limits"][field] += 1
            with self.subTest(field=field), self.assertRaises(ValueError):
                bench["check_pair"]([a, b])

    def test_empty_resource_counters_cannot_pass(self):
        for side in ("client", "server"):
            for field in ("cpu_s", "peak_rss_bytes"):
                for value in (0, -1, True, "1", float("nan"), float("inf"), None):
                    bad = measurement()
                    bad[side][field] = value
                    with self.subTest(side=side, field=field, value=value), self.assertRaises(ValueError):
                        bench["check_pair"]([measurement(), bad])

    def test_existing_output_is_preserved_without_starting_a_trial(self):
        with tempfile.TemporaryDirectory() as directory:
            existing = Path(directory) / "results"
            existing.write_text("preserved")
            args = ["mesh-loopback.py", "--binary", __file__, "--revision", "a" * 40,
                    "--out", str(existing)]
            with patch.object(sys, "argv", args), patch.object(sys, "stderr", io.StringIO()) as err:
                with patch("subprocess.run") as run, self.assertRaises(SystemExit):
                    bench["main"]()
                run.assert_not_called()
                self.assertIn("new output", err.getvalue())
                self.assertEqual(existing.read_text(), "preserved")

    def test_balanced_order_and_separate_per_phase_pairs(self):
        items = [bench["Variant"](Path("unused"), "a" * 40, adapter, "digest")
                 for adapter in ("relay", "standalone")]
        results = io.StringIO()
        compare = bench["compare"]
        with patch("subprocess.run"), patch.dict(compare.__globals__, {
            "run_phase": lambda item, _certs, _phase: measurement(item.adapter),
        }):
            with self.assertRaises(ValueError):
                compare(items, 3, results)
            compare(items, 2, results)
        pairs = [json.loads(line) for line in results.getvalue().splitlines()]
        self.assertEqual([row["phase"] for row in pairs], list(bench["PHASES"]) * 2)
        for row in pairs:
            expected = ["relay", "standalone"]
            if row["round"] == 2:
                expected.reverse()
            self.assertEqual([r["adapter"] for r in row["trials"]], expected)

    def test_same_executable_cannot_pass_as_two_relay_builds(self):
        args = ["mesh-loopback.py", "--binary", __file__, "--revision", "a" * 40,
                "--baseline-binary", __file__, "--baseline-revision", "b" * 40,
                "--out", "unused"]
        with patch.object(sys, "argv", args), patch.object(sys, "stderr", io.StringIO()) as err:
            with self.assertRaises(SystemExit):
                bench["main"]()
            self.assertIn("distinct binaries", err.getvalue())


if __name__ == "__main__":
    unittest.main()
