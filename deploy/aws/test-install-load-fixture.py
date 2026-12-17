"""Rehearse forward and rollback order with private temporary units."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import call, patch

spec = importlib.util.spec_from_file_location("load_installer", Path(__file__).with_name("install-load-fixture.py"))
install = importlib.util.module_from_spec(spec)
spec.loader.exec_module(install)


class SyntheticServices(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.enterContext(patch.object(install, "ROOT", root))
        self.enterContext(patch.object(install, "SYSTEM", root))
        self.service = self.enterContext(patch.object(install, "systemctl"))
        self.verify = self.enterContext(patch.object(install, "verify"))
        self.source = Path(__file__).resolve().parents[2] / "scripts"
        for name, unit in install.SERVICES.items():
            opt = "--hosted" if name == "a" else "--replica"
            (root / unit).write_text(f"ExecStart=/usr/bin/python3 -I -B {root}/status.py {opt}\nDynamicUser=yes\n"
                                     "NoNewPrivileges=yes\nIPAddressDeny=any\nIPAddressAllow=localhost\n")

    def test_enable_again_and_disable(self):
        install.roll(self.source)
        self.assertEqual(self.verify.call_args_list, [call("b", True), call("a", True)])
        first = install.dropin("a").read_text()
        self.assertTrue(first.startswith(install.MARKER))
        self.assertIn("http-load-demo.cjs a\n", first)
        self.assertIn("http-load-demo.cjs b\n", install.dropin("b").read_text())
        self.service.reset_mock()
        install.roll(self.source)
        self.assertFalse(any(c.args[0] == "restart" for c in self.service.call_args_list))
        install.roll(None)
        self.assertEqual(self.verify.call_args_list[-2:], [call("b", False), call("a", False)])
        self.assertFalse(any(install.dropin(name).exists() for name in "ab"))

    def test_partial_failure_rolls_back_both_in_reverse_order(self):
        self.verify.side_effect = [None, OSError(), None, None]
        with self.assertRaisesRegex(install.InstallError, "restored"):
            install.roll(self.source)
        self.assertEqual(self.verify.call_args_list,
                         [call("b", True), call("a", True), call("a", False), call("b", False)])
        self.assertFalse(any(install.dropin(name).exists() for name in "ab"))

    def test_disable_also_restores_a_failed_runtime(self):
        install.roll(self.source)
        def require_running(*args):
            if args[0] == "is-active":
                raise OSError("inactive")
        self.service.side_effect = require_running
        install.roll(None)
        self.assertFalse(any(install.dropin(name).exists() for name in "ab"))

    def test_failed_rollback_is_reported_and_other_unit_still_restored(self):
        install.roll(self.source)
        self.verify.side_effect = [None, OSError(), OSError(), None]
        with self.assertRaisesRegex(install.InstallError, "Rollback incomplete"):
            install.roll(None)
        self.assertTrue(all(install.dropin(name).read_text().startswith(install.MARKER) for name in "ab"))

    def test_foreign_dropin_blocks_all_mutations(self):
        path = install.dropin("a")
        path.parent.mkdir()
        path.write_text("other")
        with self.assertRaisesRegex(install.InstallError, "unrelated"):
            install.roll(self.source)
        self.assertEqual(path.read_text(), "other")
        self.assertFalse(install.dropin("b").exists())
        self.verify.assert_not_called()


class Payloads(unittest.TestCase):
    def test_chunked_upload_and_full_download_are_required(self):
        with patch.object(install.http.client, "HTTPConnection") as connect:
            conn = connect.return_value
            response = conn.getresponse.return_value
            response.status = 200
            upload = b"b:0:1\n" + b"z" * 256
            download = b"b:0:2\n" + b"z" * 4194304
            response.read.side_effect = [upload, download, upload, download[:-1] + b"!", upload, download + b"!"]
            self.assertTrue(install.large_probes("b"))
            self.assertEqual(connect.call_args_list, [call("127.0.0.1", 19486, timeout=1)] * 2)
            post, get = conn.request.call_args_list
            self.assertEqual(post.args, ("POST", "/load/0/1?upload=1048576&download=256"))
            self.assertTrue(post.kwargs["encode_chunked"])
            self.assertEqual(b"".join(post.kwargs["body"]), b"x" * 1048576)
            self.assertEqual(get.args, ("GET", "/load/0/2?upload=0&download=4194304"))
            self.assertEqual(response.read.call_args_list[-1], call(len(download) + 1))
            self.assertFalse(install.large_probes("b"))
            self.assertFalse(install.large_probes("b"))
            self.assertEqual(conn.close.call_count, 6)

    def test_incorrect_post_receipt_stops_the_probe(self):
        with patch.object(install, "read", return_value=(200, b"b:0:1\n" + b"z" * 256)) as read:
            self.assertFalse(install.large_probes("a"))
            read.assert_called_once()


if __name__ == "__main__":
    unittest.main()
