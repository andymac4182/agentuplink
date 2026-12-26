"""Run with python3 -I -B test_compare.py. Test data stays in memory."""
import argparse
import csv
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("compare", Path(__file__).with_name("compare.py"))
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)


class ComparatorTests(unittest.TestCase):
    def setUp(self):
        self.output = io.StringIO()
        self.writer = csv.writer(self.output)

    def throughput(self, value, malformed=False):
        args = argparse.Namespace(
            paths=["fixture"], driver="driver", by="case,tls", metric="ops_s",
            trial="round", load="workers", baseline="uplink", twin="twin", min_ratio=0.9,
        )
        data = [
            {"driver": name, "case": "GET", "tls": "off", "ops_s": str(rate),
             "round": str(k), "workers": str(width)}
            for k in range(3) for width in (1, 8, 64)
            for name, rate in [("uplink", 100), ("twin", value if width == 8 else 120)]
        ]
        if malformed:
            del data[-1]
        with patch.object(compare, "rows", return_value=data):
            return compare.throughput(args, self.writer)

    def test_a_high_peak_does_not_mask_a_poor_matched_load(self):
        self.assertFalse(self.throughput(79))
        self.assertIn(",fail", self.output.getvalue())
        self.assertIn("peak@", self.output.getvalue())

    def test_matched_loads(self):
        self.assertTrue(self.throughput(90))

    def test_bad_measurements_and_missing_pairs(self):
        with self.assertRaises(ValueError):
            self.throughput("NaN")
        with self.assertRaises(ValueError):
            self.throughput(110, malformed=True)

    def test_external_normalization_and_instrumentation(self):
        latency = "latency,twin,2,get_8,8,256,2,16,2000,3000,4000,1234\n"
        cpu = "get_8,2,0,0,0,0,0,1600,350,1000\n"
        alloc = "get_8,2,16,16,8,8192,32,0,0,1100\n"
        key, _, data = next(compare.records(io.StringIO(cpu + latency)))
        self.assertEqual(key, ("cpu", 2, "get", 8, 256, 2))
        self.assertEqual(data["instructions_op"], 100)
        key, _, data = next(compare.records(io.StringIO(alloc + latency)))
        self.assertEqual(data, {"alloc_op": 2, "realloc_op": 0.5, "bytes_op": 512})
        for invalid in [cpu, latency, cpu + latency.replace(",16,", ",8,")]:
            with self.assertRaises(ValueError):
                list(compare.records(io.StringIO(invalid)))

    def test_zero_allocation_and_instruction_regressions(self):
        args = argparse.Namespace(before=["old"], after=["new"])
        for metric, old, new in [("instructions_op", 100, 116), ("alloc_op", 0, 1)]:
            key = ("twin", "cpu" if metric == "instructions_op" else "alloc", "pack_reuse", 8)
            tables = [{key: ("request", 1024, {metric: x})} for x in (old, new)]
            with patch.object(compare, "samples", side_effect=tables):
                self.assertFalse(compare.saved(args, self.writer))

    def test_contention_uses_both_widths_and_each_driver(self):
        args = argparse.Namespace(paths=["fixture"])
        data = {(driver, "cpu", case, width): ("request", 8192, {"instructions_op": 5000})
                for driver in ("twin", "uplink", "transport")
                for case in compare.CONTENDED for width in (256, 512)}
        with patch.object(compare, "samples", return_value=data):
            self.assertTrue(compare.duplex(args, self.writer))
            rows = list(csv.reader(io.StringIO(self.output.getvalue())))
            self.assertEqual(len(rows), 9)
            self.assertTrue(any(r[:2] == ["saturated_projected", "512"] for r in rows))
            del data["transport", "cpu", "saturated_projected", 512]
            with self.assertRaises(KeyError):
                compare.duplex(args, self.writer)

    def test_admission_is_separate_and_requires_both_reply_modes(self):
        args = argparse.Namespace(paths=["fixture"])
        data = {(driver, "alloc", case, 512): ("request", 8192, {"alloc_op": 1})
                for driver in ("twin", "uplink", "transport")
                for case in compare.ADMISSION}
        with patch.object(compare, "samples", return_value=data):
            self.assertTrue(compare.duplex(args, self.writer))
            rows = list(csv.reader(io.StringIO(self.output.getvalue())))
            self.assertEqual(len(rows), 5)
            self.assertEqual({(r[0], r[1], r[4]) for r in rows[1:]},
                             {(case, "512", driver) for case in compare.ADMISSION
                              for driver in ("uplink", "transport")})
            del data["transport", "alloc", "admission_projected", 512]
            with self.assertRaises(KeyError):
                compare.duplex(args, self.writer)

    def test_workloads_compare_only_equivalent_commands(self):
        args = argparse.Namespace(paths=["fixture"])
        data = {(driver, "cpu", case, width): ("request", 256, {"instructions_op": 9000})
                for driver in ("twin", "uplink", "transport")
                for case, widths in {**compare.ARRAYS, **compare.VIEWS}.items()
                for width in widths}
        for case in compare.LEASES:
            data["twin", "cpu", case, 1] = ("sequence", 128, {"instructions_op": 15000})
        with patch.object(compare, "samples", return_value=data):
            self.assertTrue(compare.duplex(args, self.writer))
            self.assertNotIn("lease_set_get_wait", self.output.getvalue())
            for case in compare.LEASES:
                data["transport", "cpu", case, 1] = ("sequence", 128, {"instructions_op": 16000})
            self.assertTrue(compare.duplex(args, self.writer))
            self.assertIn("lease_set_get_wait_projected,1,sequence,instructions_op,transport", self.output.getvalue())
            del data["transport", "cpu", compare.LEASES[0], 1]
            with self.assertRaises(KeyError):
                compare.duplex(args, self.writer)


if __name__ == "__main__":
    unittest.main()
