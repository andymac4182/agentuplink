"""Validate transport benchmark reports without opening sockets."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = spec_from_file_location("sockets", Path(__file__).with_name("http-load-sockets.py"))
sockets = module_from_spec(spec)
spec.loader.exec_module(sockets)


def fixture(case):
    mode, frames, n, digest = case
    flag = str(digest).lower()
    lines = [
        f"loopback_only=true mtls=ml-dsa-65+hybrid13 frame_bytes=65536 in_flight_bytes={65536 * frames} "
        f"fingerprint={flag} read_buffer_bytes=65600 verification={mode}"
    ]
    for direction in ("upload", "download"):
        lines.append(f"direction={direction} sockets={n} payload_bytes=536870912 frames=8192 "
                     f"elapsed_ms=1000 payload_mib_per_s=512.00 fingerprint={flag}")
    return lines


class Verification(unittest.TestCase):
    def test_all_combinations_are_complete_with_both_directions(self):
        seen = set()

        def run(trial, name, case):
            self.assertNotIn((trial, case), seen)
            seen.add((trial, case))
            self.assertIn(name, ("transport", "depth", "workers"))
            rates = sockets.parse_case(fixture(case), case)
            return dict(upload=rates["upload"] + trial, download=rates["download"])

        markdown = sockets.comparison(3, run)
        self.assertEqual(len(seen), 96)
        self.assertEqual(markdown.count("514 (513–515)"), 32)
        self.assertEqual(markdown.count("512 (512–512)"), 32)
        with self.assertRaises(ValueError):
            sockets.comparison(3, lambda *_: {"upload": 20})

    def test_changed_conditions_or_impossible_rates_fail(self):
        case = ("shared", 16, 4, True)
        for index, key, changed in [
            (0, "loopback_only=true", "loopback_only=false"),
            (0, "ml-dsa-65+hybrid13", "unknown"),
            (0, "1048576", "262144"),
            (0, "shared", "per-socket"),
            (1, "sockets=4", "sockets=8"),
            (1, "536870912", "0"),
            (1, "frames=8192", "frames=8191"),
            (1, "512.00", "513.00"),
            (1, "512.00", "512.00=other"),
            (2, "download", "upload"),
            (2, "fingerprint=true", "fingerprint=false"),
        ]:
            lines = fixture(case)
            lines[index] = lines[index].replace(key, changed)
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                sockets.parse_case(lines, case)
        with self.assertRaises(ValueError):
            sockets.parse_case(fixture(case)[:-1], case)

    def test_does_not_publish_changed_output_or_overwrite_a_run(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            exe = path / "dummy"
            exe.write_bytes(b"initial")
            out = path / "results"

            def fake(command, **_):
                exe.write_bytes(b"changed")
                def option(key):
                    return command[command.index(key) + 1]

                case = (option("--verification"), int(option("--in-flight-frames")),
                        int(option("--sockets")), "--fingerprint" in command)
                return "\n".join(fixture(case)) + "\n"

            with patch.object(sockets, "PROGRAM", exe), patch.object(sockets.subprocess, "check_output", fake):
                with self.assertRaises(ValueError):
                    sockets.measure(out, 3)
                self.assertFalse((out / "summary.md").exists())
                with self.assertRaises(FileExistsError):
                    sockets.measure(out, 3)


if __name__ == "__main__":
    unittest.main()
