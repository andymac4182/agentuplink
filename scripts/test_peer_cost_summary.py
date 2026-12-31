import io
import json
import runpy
import unittest
from contextlib import redirect_stderr, redirect_stdout

from pathlib import Path

summary = runpy.run_path(str(Path(__file__).with_name('peer_cost_summary.py')))
compare = summary['compare']
report = summary['report']


def sample(binary, links, footprint):
    return dict(binary=binary, links=links, operations=100 * links,
                idle_footprint_kib=footprint, active_footprint_kib=footprint * 2,
                idle_cpu_cores=0, cpu_us_per_operation=4, operations_per_second=100)


class PeerCostTests(unittest.TestCase):
    def setUp(self):
        self.rows = [sample("old", 1, 10), sample("old", 3, 16),
                     sample("new", 1, 20), sample("new", 3, 24)]

    def test_subtract_each_control_and_reverse_second_pair(self):
        a, b, c, d = self.rows
        pairs = compare([a, b, c, d, c, d, a, b])
        self.assertEqual(pairs[0], pairs[1])
        old, new = pairs[0]
        self.assertEqual(old["idle KiB/link"], 3)
        self.assertEqual(new["active KiB/link"], 4)
        with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()):
            report(pairs)
        self.assertIn("idle KiB/link,3.000,2.000,-33.33%,2,0,0", output.getvalue())
        self.assertIn("idle CPU us/s/link,0.000,0.000,n/a,0,2,0", output.getvalue())

    def test_linux_uses_resident_memory_for_both_controls(self):
        for row in self.rows:
            row["memory_metric"] = "rss"
            row["idle_rss_kib"] = row.pop("idle_footprint_kib") * 10
            row["active_rss_kib"] = row.pop("active_footprint_kib") * 10
        old, new = compare(self.rows)[0]
        self.assertEqual(old["idle RSS KiB/link"], 30)
        self.assertEqual(new["active RSS KiB/link"], 40)
        self.assertNotIn("idle KiB/link", old)
        del self.rows[0]["memory_metric"]
        with self.assertRaisesRegex(ValueError, "memory metric"):
            compare(self.rows)

    def test_never_fall_back_to_rss_on_missing_footprint_or_mix_settings(self):
        for change in (dict(memory_metric="rss"), dict(memory_metric="virtual"),
                       dict(idle_seconds=12), dict(tokio_worker_threads_env="4"), dict(passed=False)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                compare([*self.rows[:-1], dict(self.rows[-1], **change)])
        for row in self.rows:
            row["idle_rss_kib"] = row.pop("idle_footprint_kib")
        with self.assertRaises(KeyError):
            compare(self.rows)

    def test_linux_counters_use_process_jiffies_and_resident_pages(self):
        from unittest.mock import patch
        import sys
        with patch.object(sys, "platform", "linux"):
            sampler = runpy.run_path(str(Path(__file__).with_name("peer-connection-cost.py")))
        # utime, stime, rss are fields 14, 15 and 24, after a name with a closing parenthesis.
        stat = "42 (echo (test)) S " + " ".join(map(str, range(4, 25)))
        self.assertEqual(sampler["linux_counters"](stat, 100, 4096), (96, 0.29, None, None, None))

    def test_minimum_operations_keeps_paired_controls_and_alternating_order(self):
        from unittest.mock import Mock, call, patch
        main = runpy.run_path(str(Path(__file__).with_name("peer-connection-cost.py")))["main"]
        recorder = Mock()
        with patch.dict(main.__globals__, measure=recorder):
            main(["old", "new", "--repeats", "2", "--idle", "3", "--minimum-operations", "50000"])
            self.assertEqual(recorder.call_args_list, [
                call(binary, links, rounds, 3)
                for binary in ("old", "new", "new", "old")
                for links, rounds in [(1, 50000), (128, 500)]
            ])
            recorder.reset_mock()
            main(["old", "--repeats", "1", "--links", "3"])
            self.assertEqual(recorder.call_args_list, [call("old", 1, 10000, 12), call("old", 3, 3334, 12)])
            for args in (["0"], ["1", "--three-way"], ["1", "--capacity", "peer"]):
                with self.subTest(args=args), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                    main(["old", "--minimum-operations", *args])
                self.assertEqual(error.exception.code, 2)

    def test_reject_truncated_or_repeated_order(self):
        for rows in [[], self.rows[:-1], self.rows * 2]:
            with self.assertRaises(ValueError):
                compare(rows)

    def test_reject_workload_drift_and_nonfinite_values(self):
        for override in [dict(links=5), dict(operations=301), dict(binary="old"),
                         dict(links=0), dict(operations_per_second=0),
                         dict(operations_per_second=float("nan"))]:
            with self.assertRaises(ValueError):
                compare(self.rows[:-1] + [dict(self.rows[-1], **override)])


class RevisionCostTests(unittest.TestCase):
    def setUp(self):
        archive = Path(__file__).resolve().parents[1] / "docs/benchmarks/peer-revisions-20261230.jsonl"
        self.rows = [json.loads(line) for line in archive.read_text().splitlines()]

    def test_changes_pair_within_each_order_before_taking_medians(self):
        output = io.StringIO()
        with redirect_stdout(output):
            summary["report_revisions"](self.rows)
        lines = output.getvalue().splitlines()
        self.assertIn("setup_seconds,14.236,39.552,14.430,+1.18%,-63.44%", lines)
        self.assertIn("cpu_us_per_operation,107.234,112.068,110.572,+3.35%,-1.10%", lines)

    def test_shared_stream_results_account_for_every_offer(self):
        archive = Path(__file__).resolve().parents[1] / "docs/benchmarks/peer-optimized-20261230.jsonl"
        rows = [json.loads(line) for line in archive.read_text().splitlines()]
        output = io.StringIO()
        with redirect_stdout(output):
            summary["report_revisions"](rows)
        lines = output.getvalue().splitlines()
        self.assertIn("cpu_us_per_operation,107.610,110.851,109.989,+2.05%,-0.15%", lines)
        candidate = [r for r in rows if r["revision"].startswith("15a9b1ae7")]
        self.assertEqual(len(candidate), 6)
        self.assertEqual(min(min(r["completed_per_second"]) for r in candidate), 11_743)
        self.assertEqual(sum(r["operations"] for r in candidate), 4_319_907)
        self.assertEqual(sum(r["unsent"] for r in candidate), 19)
        self.assertEqual(sum(r["answered_after_window"] for r in candidate), 74)

    def test_uncapped_report_checks_distinct_workload_and_cpu_cost(self):
        rows = [dict(row, test="connection_cost", links=256, operations=128000,
                     seconds=8, idle_seconds=6, memory_metric="rss", active_cpu_cores=2,
                     operations_per_second=16000, cpu_us_per_operation=125) for row in self.rows]
        report = summary["report_revisions"]
        metrics = summary["saturation_metrics"]
        output = io.StringIO()
        with redirect_stdout(output):
            report(rows, metrics)
        self.assertIn("cpu_us_per_operation,125.000,125.000,125.000,+0.00%,+0.00%", output.getvalue())
        self.assertNotIn("minimum_rps", output.getvalue())
        for field, value in (("links", 255), ("operations", 127999), ("seconds", 0),
                             ("active_samples", 2), ("active_cpu_cores", 3), ("idle_rss_kib", -1),
                             ("operations_per_second", 15999), ("sha256", rows[0]["sha256"])):
            with self.subTest(field=field), self.assertRaises(ValueError):
                report([rows[0], dict(rows[1], **{field: value})] + rows[2:], metrics)
        with self.assertRaises(ValueError):
            report(rows)
        with self.assertRaises(ValueError):
            report(self.rows, metrics)

    def test_separate_valid_saturation_artifact_must_match_every_window(self):
        folder = Path(__file__).resolve().parents[1] / "docs/benchmarks/pool-20261230"
        fixed, controls = ([json.loads(line) for line in (folder / filename).read_text().splitlines()]
                           for filename in ("peer-fleet.jsonl", "peer-saturation.jsonl"))
        report = summary["report_revisions"]
        with redirect_stdout(io.StringIO()) as out:
            report(fixed, uncapped=controls)
        self.assertEqual(out.getvalue().count("metric,"), 2)
        for field, value in (("sha256", "a" * 64), ("revision", "b" * 40), ("binary", "other")):
            changed = [dict(r, **{field: value}) if r["sha256"] == controls[0]["sha256"] else r
                       for r in controls]
            # This second artifact is internally consistent in isolation.
            with redirect_stdout(io.StringIO()):
                report(changed, summary["saturation_metrics"])
            with self.subTest(field=field), redirect_stdout(io.StringIO()) as out, self.assertRaises(ValueError):
                report(fixed, uncapped=changed)
            self.assertEqual(out.getvalue(), "")
        for bad in (controls[:-1], controls + controls[:1], [dict(controls[0], seconds=0), *controls[1:]]):
            with redirect_stdout(io.StringIO()) as out, self.assertRaises(ValueError):
                report(fixed, uncapped=bad)
            self.assertEqual(out.getvalue(), "")

    def test_missing_failure_and_mixed_builds_produce_no_summary(self):
        for rows in (self.rows[:-1], self.rows[:4] + [None] + self.rows[5:],
                     self.rows[3:6] + self.rows[:3] + self.rows[6:]):
            with self.assertRaises(ValueError), redirect_stdout(io.StringIO()):
                summary["report_revisions"](rows)
        last = self.rows[-1]
        for field, bad in (
            ("sha256", "0" * 64), ("position", 2), ("incomplete", True), ("passed", False),
            ("unique_links", 19_999), ("errors", 1), ("issued", last["issued"] + 1),
            ("answered_after_window", last["answered_after_window"] + 1),
            ("completed_per_second", last["completed_per_second"][:-1]),
            ("idle_samples", 1), ("active_rss_kib_per_pair", 1), ("setup_seconds", float("nan")),
            ("latency_us", dict(last["latency_us"], p99=0)),
        ):
            output = io.StringIO()
            with self.subTest(field=field), redirect_stdout(output), self.assertRaises(ValueError):
                summary["report_revisions"](self.rows[:-1] + [dict(last, **{field: bad})])
            self.assertEqual(output.getvalue(), "")


events = runpy.run_path(str(Path(__file__).with_name('peer_event_cost.py')))


class PeerEventCostTests(unittest.TestCase):
    def test_peer_build_enables_features_required_by_each_checkout(self):
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / "crates/tunnel-transport/Cargo.toml"
            manifest.parent.mkdir(parents=True)
            manifest.write_text('[package]\nname = "tunnel-transport"\n')
            build = events["build_command"]
            self.assertNotIn("--features", build(False, root))
            self.assertEqual(build(True, root)[-2:], ["--features", "tunnel-masque/compact-quic-events"])

            with manifest.open("a") as stream:
                stream.write('\n[[test]]\nname = "peer_stalls"\nrequired-features = ["http3"]\n')
            self.assertEqual(build(False, root)[-2:], ["--features", "tunnel-transport/http3"])
            self.assertEqual(
                build(True, root)[-2:],
                ["--features", "tunnel-transport/http3,tunnel-masque/compact-quic-events"],
            )

    def event_rows(self):
        archive = Path(__file__).resolve().parents[1] / "docs/benchmarks/peer-events-20261230.jsonl"
        # This archive predates setup timing. Its synthetic setup values make
        # the paired change differ from the change between medians.
        setup = (10, 11, 8, 10, 20, 10, 42, 40)
        return [dict(json.loads(line), setup_seconds=seconds)
                for line, seconds in zip(archive.read_text().splitlines(), setup, strict=True)]

    def test_events_cli_pairs_changes_and_handles_zero_readings(self):
        import sys
        from unittest.mock import patch

        rows = self.event_rows()
        rows[0].update(idle_cpu_cores=0, idle_cpu_us_per_pair_second=0)
        data = io.StringIO("".join(json.dumps(row) + "\n" for row in rows))
        script = str(Path(__file__).with_name("peer_cost_summary.py"))
        with patch.object(sys, "argv", [script, "--events"]), patch.object(sys, "stdin", data), \
                redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()):
            runpy.run_path(script, run_name="__main__")
        lines = output.getvalue().splitlines()
        self.assertEqual(lines[0], "metric,default median,compact median,median paired change,lower,equal,higher")
        self.assertIn("setup_seconds,15.000,10.500,-7.50%,2,0,2", lines)
        self.assertTrue(any(line.startswith("idle_rss_kib_per_pair,") and line.endswith(",4,0,0")
                            for line in lines))
        idle, = [line for line in lines if line.startswith("idle_cpu_us_per_pair_second,")]
        self.assertEqual(idle.split(",")[3], "n/a")

    def test_events_reject_mixed_or_incomplete_pairs_before_printing(self):
        rows = self.event_rows()
        last = rows[-1]
        bad = [rows[:-1], rows + rows[:1], rows[:2] + rows[2:4][::-1] + rows[4:],
               [dict(r, sha256=rows[0]["sha256"]) for r in rows],
               [dict(rows[0], sha256="x" * 64)] + rows[1:],
               [dict(rows[0], pair=True)] + rows[1:]]
        for change in (dict(pair=3), dict(layout="compact"), dict(layout="DEFAULT"),
                       dict(sha256="0" * 64), dict(passed=False), dict(incomplete=True),
                       dict(links=19999), dict(offered_rps=10000), dict(unique_links=19999),
                       dict(seconds=59), dict(completed_per_second=[9999] * 60),
                       dict(active_samples=2), dict(errors=1), dict(minimum_rps=0),
                       dict(cpu_us_per_operation=1), dict(setup_seconds=float("nan")),
                       dict(latency_us=dict(last["latency_us"], p99=0))):
            bad.append(rows[:-1] + [dict(last, **change)])
        for i, invalid in enumerate(bad):
            with self.subTest(i=i), redirect_stdout(io.StringIO()) as output, self.assertRaises(ValueError):
                summary["report_events"](invalid)
            self.assertEqual(output.getvalue(), "")
        with self.assertRaises(ValueError):
            summary["revision_metrics"](rows[1])

    def test_events_bind_uncapped_controls_before_printing_any_cost(self):
        directory = Path(__file__).resolve().parents[1] / "docs/benchmarks/peer-events-20261230"

        def read(name):
            return [json.loads(line) for line in (directory / name).read_text().splitlines()]

        windows, controls = read("repeat.jsonl"), read("repeat-uncapped.jsonl")
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
            summary["report_events"](windows, controls)
        self.assertIn("operations_per_second,", out.getvalue())
        self.assertIn("echoes/s,", out.getvalue())
        self.assertEqual(len(compare(controls)), 4)
        bad = [controls[4:], controls[:-1], controls + controls[-4:], controls[2:] + controls[:2]]
        for field, value in (
            ("binary", "wrong"), ("sha256", "b" * 64), ("pair", 3), ("layout", "compact"),
            ("cpus", [1, 4]), ("active_samples", 1), ("idle_cpu_cores", -1), ("passed", False),
            ("operations", 50_001), ("links", 2), ("incomplete", True), ("seconds", 0),
            ("test", "other"), ("links", True),
            ("operations_per_second", 5), ("cpu_us_per_operation", 42), ("active_rss_kib", -1),
        ):
            bad.append([dict(controls[0], **{field: value}), *controls[1:]])
        for field, value in (
            ("cpus", [1, 1]), ("cpus", [True, 3]), ("cpus", [-1, 3]),
            ("idle_seconds", 10), ("tokio_worker_threads_env", "4"), ("memory_metric", "footprint"),
        ):
            bad.append([dict(r, **{field: value}) for r in controls])
        for i, invalid in enumerate(bad):
            with self.subTest(index=i), self.assertRaises(ValueError):
                compare(invalid)
        # Replacing every control for a layout is internally consistent, but
        # no longer measures the binary that served the 20,000 connections.
        switched = [dict(r, sha256="a" * 64) if r["layout"] == "default" else r
                    for r in controls]
        self.assertEqual(len(compare(switched)), 4)
        for i, invalid in enumerate([*bad, switched]):
            with self.subTest(pairing=i), redirect_stdout(io.StringIO()) as out, \
                    redirect_stderr(io.StringIO()), self.assertRaises(ValueError):
                summary["report_events"](windows, invalid)
            self.assertEqual(out.getvalue(), "")

    def test_capacity_sampler_rejects_same_named_binary_in_another_checkout(self):
        import subprocess
        from unittest.mock import patch

        image = Path("before/peer_stalls")
        wrong = subprocess.CompletedProcess([], 0, json.dumps({"binary": "after/peer_stalls"}), "")
        with patch.object(subprocess, "run", return_value=wrong), \
                redirect_stdout(io.StringIO()) as out, self.assertRaisesRegex(ValueError, "binary"):
            events["run_schedule"]([(image, {})], {image: "a" * 64})
        self.assertEqual(out.getvalue(), "")

    def test_uncapped_events_bind_each_one_link_control_and_two_cpu_sample(self):
        from unittest.mock import patch

        binaries = [Path("bin/default"), Path("bin/compact")]
        digests = {binary: digit * 64 for binary, digit in zip(binaries, "ab")}
        schedule = list(events["event_schedule"](*binaries))
        samples = [dict(binary=str(binary), links=links, operations=ops, passed=True,
                        idle_seconds=6, tokio_worker_threads_env="2", memory_metric="rss")
                   for binary, _ in schedule
                   for links, ops in [(1, 50_000), (256, 128_000)]]

        def read(lines, cpus=(7, 1, 3)):
            log = "\n".join(map(json.dumps, lines))
            with patch("os.sched_getaffinity", create=True, return_value=set(cpus)), \
                    patch("subprocess.check_output", return_value=log) as run:
                rows = list(events["event_throughput_rows"](binaries, digests))
                self.assertEqual(run.call_args.args[0][:3], ["taskset", "-c", "1,3"])
                self.assertEqual(run.call_args.args[0][-2:], binaries)
                self.assertEqual(run.call_args.kwargs["env"]["TOKIO_WORKER_THREADS"], "2")
                return rows

        rows = read(samples)
        self.assertEqual(len(rows), 16)
        for i, row in enumerate(rows):
            binary, tags = schedule[i // 2]
            self.assertEqual(row, dict(samples[i], binary=binary.name, sha256=digests[binary],
                                       cpus=[1, 3], **tags))
        with self.assertRaisesRegex(ValueError, "two CPUs"):
            read(samples, (7,))
        for bad in (samples[:-1], samples + samples[:1], samples[2:] + samples[:2],
                    [dict(samples[0], passed=False)] + samples[1:],
                    [dict(samples[0], operations=50001)] + samples[1:],
                    [dict(samples[0], tokio_worker_threads_env="4")] + samples[1:]):
            with self.assertRaises(ValueError):
                read(bad)

    def test_saturation_binds_same_named_images_to_revision_and_position(self):
        from unittest.mock import patch

        versions = {Path(s, "peer_stalls"): s for s in ("original", "certificates", "candidate")}
        hashes = {path: "hash-" + rev for path, rev in versions.items()}
        schedule = list(events["revision_schedule"](versions))
        samples = [dict(binary=str(path), links=256, operations=128000) for path, _ in schedule]

        def read(rows):
            log = "".join(json.dumps(row) + "\n" for row in rows)
            with patch("subprocess.check_output", return_value=log) as run:
                result = list(events["saturation_rows"](versions, hashes))
                self.assertEqual(run.call_args.args[0][-3:], list(versions))
                return result

        rows = read(samples)
        self.assertEqual(len(rows), 18)
        for row, (path, tags) in zip(rows, schedule, strict=True):
            self.assertEqual(row, dict(binary=path.name, links=256, operations=128000,
                                       sha256=hashes[path], test="connection_cost", **tags))
        for bad in (samples[:-1], samples + samples[:1], samples[::-1],
                    [dict(samples[0], operations=127999)] + samples[1:],
                    [dict(samples[0], links=128)] + samples[1:]):
            with self.assertRaises(ValueError):
                read(bad)

    def test_incomplete_setup_keeps_its_position_and_fails_after_all_windows(self):
        import subprocess
        from unittest.mock import patch

        versions = {Path(s): s for s in ("original", "admission", "candidate")}
        ordered = list(events["revision_schedule"](versions))
        log = ("cost idle links=20000 setup_s=10.5\n"
               "peer issued=720000 unsent=0 errors=0 answered_after_window=0 unique_links=20000 "
               "slowest_second=12000 scheduled_to_response_us p50=1 p95=2 p99=3 max=4\n"
               "peer completed_per_second=" + json.dumps([12000] * 60))
        def good(binary, _tags):
            return subprocess.CompletedProcess([], 0, json.dumps(dict(
                binary=str(binary), links=20000, seconds=60, operations=720000, passed=True)), log)

        samples = [good(*sample) for sample in ordered]
        samples[1] = subprocess.CompletedProcess(
            [], 1, "", "peer setup ready=15000 target=20000 elapsed_s=29.784\nError: Timeout\n")
        output, errors = io.StringIO(), io.StringIO()
        with patch.object(subprocess, "run", side_effect=samples), \
                redirect_stdout(output), redirect_stderr(errors), \
                self.assertRaisesRegex(SystemExit, "capacity window failed"):
            events["run_schedule"](ordered, versions)
        rows = list(map(json.loads, output.getvalue().splitlines()))
        self.assertEqual(len(rows), 18)
        self.assertEqual([r["revision"] for r in rows], [t["revision"] for _, t in ordered])
        self.assertEqual(sum(r["passed"] for r in rows), 17)
        self.assertEqual(rows[1], dict(ordered[1][1], passed=False, incomplete=True,
                                       sampler_exit=1, last_reported_ready=15000,
                                       binary="admission", sha256="admission"))
        self.assertEqual(rows[2]["setup_seconds"], 10.5)
        self.assertIn("Error: Timeout", errors.getvalue())
        control, compact = list(versions)[:2]
        samples = [good(*sample) for sample in events["event_schedule"](control, compact)]
        with patch.object(subprocess, "run", side_effect=samples), \
                redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()):
            events["run_schedule"](events["event_schedule"](control, compact), versions)
        self.assertEqual([json.loads(row)["setup_seconds"] for row in output.getvalue().splitlines()],
                         [10.5] * 8)

    def test_revisions_run_in_all_six_orders_and_layout_pairs_still_alternate(self):
        import itertools
        binaries = {"original": "a", "admission": "b", "candidate": "c"}
        schedule = list(events["revision_schedule"](binaries))
        self.assertEqual(len(schedule), 18)
        for n, expected in enumerate(itertools.permutations(binaries), 1):
            group = schedule[3 * (n - 1):3 * n]
            self.assertEqual(tuple(path for path, _ in group), expected)
            for position, (path, tags) in enumerate(group, 1):
                self.assertEqual(tags, dict(order=n, position=position, layout="default",
                                            revision=binaries[path]))
        with self.assertRaises(ValueError):
            list(events["revision_schedule"]({"same": "a", "other": "b"}))
        layouts = list(events["event_schedule"]("d", "c"))
        self.assertEqual("".join(path for path, _ in layouts), "dccddccd")
        for n, (path, tags) in enumerate(layouts):
            self.assertEqual(tags, dict(pair=n // 2 + 1, layout="compact" if path == "c" else "default"))

    def test_revision_workload_and_compiler_must_match(self):
        import tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            roots = [Path(tmp, name) for name in ("first", "second", "third")]
            for root in roots:
                for name in events["WORKLOAD"]:
                    file = root / name
                    file.parent.mkdir(exist_ok=True, parents=True)
                    file.write_bytes(b"same")
            with patch("subprocess.run") as run, patch("subprocess.check_output") as output:
                check = events["checked_revisions"]
                output.side_effect = ["a", "b", "c"]
                self.assertEqual(check(roots), dict(zip("abc", roots)))
                self.assertEqual([c.kwargs["cwd"] for c in run.call_args_list], roots)
                output.side_effect = ["a", "a"]
                with self.assertRaisesRegex(ValueError, "duplicate revision"):
                    check(roots)
                for name in events["WORKLOAD"]:
                    output.side_effect = ["a", "b", "c"]
                    (roots[-1] / name).write_bytes(b"different")
                    with self.assertRaisesRegex(ValueError, "different peer workload"):
                        check(roots)
                    (roots[-1] / name).write_bytes(b"same")

    def test_compiled_feature_and_unique_binary_required(self):
        def artifact(target, features, binary=None):
            return dict(reason="compiler-artifact", package_id=target, target=dict(name=target),
                        executable=binary, features=features)
        peer = artifact("peer_stalls", [], "test")
        base = artifact("quinn_proto", ["aws-lc-rs"])
        compact = artifact("quinn_proto", ["compact-quic-events", "aws-lc-rs"])
        build = events["build_info"]
        self.assertEqual(build([peer, base], False), build([compact, peer], True))
        different = artifact("quinn_proto", ["compact-quic-events", "extra", "aws-lc-rs"])
        self.assertNotEqual(build([peer, base], False), build([different, peer], True))
        for invalid in ([base, peer], [peer], [compact], [compact, peer, peer], [compact, base, peer]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                build(invalid, True)
        feature = [events["FEATURE"]]
        for forward in (("tunnel_masque",), ("tunnel_transport", "peer_stalls")):
            targets = ("tunnel_masque", "tunnel_transport", "peer_stalls")
            plain = [artifact(t, [], "test" if t == "peer_stalls" else None) for t in targets]
            variant = [dict(a, features=feature if a["package_id"] in forward else []) for a in plain]
            reference = build([base, *plain], False, forwarding_targets=forward)
            self.assertEqual(reference, build([compact, *variant], True, forwarding_targets=forward))
            for i, target in enumerate(targets):
                altered = variant.copy()
                altered[i] = dict(variant[i], features=feature + ["extra"] if target in forward else feature)
                self.assertNotEqual(reference, build([compact, *altered], True, forwarding_targets=forward))
            with self.assertRaises(ValueError):
                build([compact, *plain], True, forwarding_targets=forward)
        with self.assertRaises(ValueError):
            build([compact, peer], True, forwarding_targets=("unrelated",))

    def test_no_credit_for_late_replies_or_missing_seconds(self):
        stats = ("peer issued=719999 unsent=1 errors=0 answered_after_window=3 unique_links=20000 "
                 "rps=11999.93 slowest_second=11996 scheduled_to_response_us p50=20 p95=30 p99=50 max=91\n"
                 "peer completed_per_second=")
        row = dict(links=20000, seconds=60, operations=719996, passed=True)
        counts = [11996] + [12000] * 59
        check = events["append_counts"]
        good = stats + str(counts)
        check(row, good)
        self.assertEqual((row["minimum_rps"], row["latency_us"]["p99"]), (11996, 50))
        self.assertEqual(row["answered_after_window"], 3)
        for invalid in [good.replace("unsent=1", "unsent=0"), stats + str(counts[:-1]),
                        good.replace("window=3", "window=0"), good.replace("links=20000", "links=19999"),
                        good.replace("11996", "11997", 1), good + "\n" + good]:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                check(row, invalid)
        below = stats.replace("11996", "9999") + str([9999, 13997] + counts[2:])
        with self.assertRaises(ValueError):
            check(row, below)
        row["passed"] = False
        check(row, below)
        self.assertEqual(row["minimum_rps"], 9999)

    def test_record_capacity_keeps_costs_and_verifies_the_full_window(self):
        import subprocess
        import sys
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            sample, log = (Path(directory) / name for name in ("sample.jsonl", "peer.log"))
            sample.write_text(json.dumps(dict(test="sustained_peer_capacity", passed=True,
                                              links=20000, seconds=60, operations=720000,
                                              idle_rss_kib_per_pair=120)))
            summary_line = ("peer issued=720000 unsent=0 errors=0 answered_after_window=0 unique_links=20000 "
                            "rps=12000.00 slowest_second=12000 scheduled_to_response_us p50=20 p95=30 p99=50 max=91\n")
            log.write_text(summary_line + f"peer completed_per_second={[12000] * 60}\n")
            command = [sys.executable, "-IB", str(Path(__file__).with_name("peer_event_cost.py")),
                       "--record-capacity", str(sample), str(log)]
            row = json.loads(subprocess.check_output(command, text=True))
            self.assertEqual((row["minimum_rps"], row["latency_us"]["p99"], row["idle_rss_kib_per_pair"]),
                             (12000, 50, 120))

            log.write_text(summary_line + f"peer completed_per_second={[12000] * 59}\n")
            rejected = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertEqual(rejected.stdout, "")

    def test_9p_capacity_checks_receipts_and_keeps_reported_latency(self):
        counts = [12786] + [12800] * 59
        sample = dict(test="capacity::tcp_capacity", links=20000, seconds=60, operations=sum(counts),
                      passed=True)
        log = (f"capacity seconds=60 offered_rps=12800 verified={sum(counts)} mean_rps=12799.77 "
               f"min_rps=12786 p50_us=1142 p99_us=2123 close_s=0.640 per_second={counts}")
        parse = events["append_9p_counts"]
        parse(sample, log)
        self.assertEqual(sample["completed_per_second"], counts)
        self.assertEqual(sample["minimum_rps"], 12786)
        self.assertEqual(sample["latency_us"], dict(p50=1142, p99=2123))
        for invalid in (log.replace("min_rps=12786", "min_rps=12800"),
                        log.replace("p99_us=2123", "p99_us=1141"),
                        log.replace(str(counts), str(counts[:-1])),
                        log.replace(f"verified={sum(counts)}", "verified=768000")):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                parse(sample, invalid)


if __name__ == "__main__":
    unittest.main()
