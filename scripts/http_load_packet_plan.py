"""Matched direct HTTP trials, grouped by the network namespace they share."""
from hashlib import sha256

SMOKE_LINKS = {"smoke": "delay", "smoke-wide": "wide", "smoke-access": "access", "smoke-loss": "loss"}
# Keep the initial auto-tuning values fixed while varying only the two
# ceilings.  This table is also consumed by the Docker command and the
# unprivileged calibration, so the namespace and its report cannot drift.
TCP_LIMITS = {
    "base": {"tcp_wmem": [4096, 16384, 4 * 1024 * 1024],
             "tcp_rmem": [4096, 131072, 6 * 1024 * 1024]},
    "send": {"tcp_wmem": [4096, 16384, 64 * 1024 * 1024],
             "tcp_rmem": [4096, 131072, 6 * 1024 * 1024]},
    "receive": {"tcp_wmem": [4096, 16384, 4 * 1024 * 1024],
                 "tcp_rmem": [4096, 131072, 64 * 1024 * 1024]},
    "wide": {"tcp_wmem": [4096, 16384, 64 * 1024 * 1024],
             "tcp_rmem": [4096, 131072, 64 * 1024 * 1024]},
}
TCP_LIMIT_MODES = tuple(TCP_LIMITS)
# The relay is far from both the caller and the exit. Delay each leg.
TCP_LIMITS["far"] = TCP_LIMITS["wide"]
# For the compression comparison: no added delay, and an exit just far enough
# that the relay compresses for it. Both have the same ceilings.
TCP_LIMITS["direct"] = TCP_LIMITS["wide"]
TCP_LIMITS["close"] = TCP_LIMITS["wide"]
ONE_WAY_MS = {"direct": 0, "close": 1}  # Every other link has 100.
CALLER_MODES = ("far", "close")
SUITES = (*SMOKE_LINKS, "post", "concurrency", "tcp", "tcp-limits", "wide", "edge", "rotate",
          "wide-rotate", "access", "loss", "h3", "h3-rotate", "far", "far-bulk", "far-cold",
          "far-rotate", "far-turn", "zstd", "zstd-smoke")
SOURCES = (
    "scripts/http-load.py", "scripts/http-load.cjs", "scripts/http-load-metrics.cjs",
    "scripts/http-load-report.cjs", "scripts/http-load-origin.cjs", "scripts/http-load-demo.cjs",
    "scripts/http_load_udp.py", "scripts/http_load_packet_run.py", "scripts/http_load_packet_plan.py",
    "scripts/http_load_packet_probe.py", "scripts/http_load_packet_tcp.py", "deploy/aws/local_demo.py",
    "deploy/aws/prepare.py", "deploy/aws/status.py", "examples/cloudfront-relay.toml",
    "examples/http-proxy-client.toml", "examples/m6-catalog-proxy.toml",
)
TRANSPORTS = ("websocket", "masque-h2", "masque")
SMALL = ["--http-open-profile", "small-256"]
BULK = ["--http-window-kib", "1024", "--http-window-large-pool", "--http-open-reservations"]
TARGET = ["--min-exit-rps", "1000"]
RAMP = ["--ramp-seconds", "10"]
EARLY = ["--min-early-percent", "99"]
Trial = tuple[str, list[str]]
# Compression off and on (M6-C867). Calls in flight, warm-up, generators.
# "On" is what an operator who sets nothing gets. Only the close link forces it,
# so that it always measures the cost.
ZSTD_SEED = 867
ZSTD_CASES = {"small": (64, 32, 4), "json": (32, 16, 4), "json-1m": (8, 8, 4),
              "random": (32, 16, 4), "events": (16, 16, 1)}


def order(offset, transports=TRANSPORTS):
    start = offset % len(transports)
    return transports[start:] + transports[:start]


def calls(profile, steps, seconds, warmup, rate, generators=4):
    return ["--profiles", profile, "--steps", str(steps), "--seconds", str(seconds),
            "--warmup", str(warmup), "--generator-workers", str(generators), "--rate", str(rate)]


def series(label, transports, args):
    # "masque-bbr" is HTTP/3 with the opt-in congestion controller.
    return [(f"{label}-{mode}", [*(["--tunnel-transport", "masque", "--masque-congestion", "bbr"]
                                   if mode == "masque-bbr" else ["--tunnel-transport", mode]), *args])
            for mode in transports]


def shuffled(items, *key):
    # A hash, not random.Random: the host and the container each compute the
    # plan, with different Python versions, and must agree.
    return [item for _, item in sorted(enumerate(items), key=lambda pair: sha256(
        repr((ZSTD_SEED, *key, *pair)).encode()).digest())]


def zstd_groups(pairs, direct_seconds, far_seconds):
    groups = []
    for i in range(pairs):
        for mode in shuffled(("direct", "close", "far"), "link", i):
            trials = []
            cases = ("json", "json-1m", "random") if mode == "close" else ZSTD_CASES
            for case in shuffled(cases, "case", i, mode):
                width, warmup, generators = ZSTD_CASES[case]
                seconds = far_seconds if mode == "far" else direct_seconds
                args = SMALL + calls(case, width, seconds, warmup, 10000, generators)
                # Off goes first in two or three of five pairs.
                first = shuffled(("off", "on") * 3, "first", mode, case)[i]
                for arm in (first, "on" if first == "off" else "off"):
                    setting = "default" if arm == "on" and mode != "close" else arm
                    trials.append((f"zstd-{mode}-{case}-{i+1}-{arm}",
                                   ["--tunnel-transport", "websocket", "--body-zstd", setting, *args]))
            groups.append((mode, trials))
    return groups


def access_trials():
    # A different carrier goes first for each workload and round.
    cases = (
        ("small", 232, 64, 1120),
        ("medium", 16, 8, 1100),
        ("upload", 8, 4, 1200),
        ("download", 2, 2, 1200),
    )
    trials = []
    for i in range(3):
        for j, (profile, steps, warmup, rate) in enumerate(cases):
            args = ["--profiles", profile, "--seconds", "30", *TARGET,
                    *(SMALL if profile in ("small", "medium") else BULK),
                    "--steps", str(steps), "--warmup", str(warmup)]
            if profile == "small":
                args += ["--generator-workers", "4", "--rate", str(rate), *EARLY]
            else:
                args += ["--rate", str(rate)]
            trials += series(f"access-{profile}-{i+1}", order(i + j), args)
    return trials


def plan(suite: str) -> list[tuple[str, list[Trial]]]:
    if suite in SMOKE_LINKS:
        return [(SMOKE_LINKS[suite], series(suite, TRANSPORTS, SMALL + calls("small", 8, 3, 4, 100, 1)))]
    if suite in ("zstd", "zstd-smoke"):
        return zstd_groups(5, 10, 30) if suite == "zstd" else zstd_groups(1, 3, 5)
    if suite in ("tcp", "tcp-limits"):
        # Each mode uses a fresh namespace. Rotate the ceilings and change
        # the first carrier for every mode from one round to the next.
        modes = TCP_LIMIT_MODES if suite == "tcp-limits" else ("delay", "wide")
        args = SMALL + calls("medium", 240, 30, 64, 1100) + EARLY + TARGET
        return [(mode, series(f"tcp-{mode}-{i+1}", order(i, TRANSPORTS[:2]), args))
                for i in range(3) for mode in order(i, modes)]
    if suite == "concurrency":
        # Each width sees all three carrier orders and a different position
        # in every round. Keep payload, target, caller and TCP limits fixed.
        trials = []
        for i in range(3):
            for width in order(i, (24, 64, 128, 240)):
                args = SMALL + calls("medium", width, 30, 64, 1100) + EARLY + TARGET
                trials += series(f"concurrency-{width}-{i+1}", order(i), args)
        return [("delay", trials)]
    if suite in ("post", "wide", "edge"):
        carriers = TRANSPORTS if suite == "post" else TRANSPORTS[:2]
        args = SMALL + calls("medium", 252 if suite == "edge" else 240, 30, 64, 1100) + EARLY + TARGET
        trials = [t for i in range(3) for t in series(f"{suite}-{i+1}", order(i, carriers), args)]
        return [("delay" if suite == "post" else "wide", trials)]
    if suite == "rotate":
        args = SMALL + calls("small", 248, 335, 128, 1120) + EARLY + TARGET + ["--require-rotation"]
        return [("delay", series(suite, order(1), args))]
    if suite == "wide-rotate":
        trials = []
        for i, width in enumerate((240, 252)):
            args = SMALL + calls("medium", width, 335, 64, 1100) + EARLY + TARGET + ["--require-rotation"]
            trials += series(f"{suite}-{width}", order(i, TRANSPORTS[:2]), args)
        return [("wide", trials)]
    if suite == "access":
        return [("access", access_trials())]
    if suite == "loss":
        # Repeat each order on both links, reversing which link starts round two.
        groups = []
        for i in range(3):
            for mode in order(i, ("delay", "loss")):
                label = f"{mode}-{i+1}"
                trials = series(f"{label}-get", order(i), SMALL + calls("small", 48, 18, 12, 280))
                trials += series(f"{label}-post", order(i + 1), SMALL + calls("medium", 16, 18, 12, 100))
                groups.append((mode, trials))
        return groups
    if suite == "h3-rotate":
        args = SMALL + calls("small", 248, 335, 128, 1120) + EARLY + TARGET + ["--require-rotation"]
        return [("delay", series(suite, ("masque-bbr",), args))]
    if suite == "h3":
        groups = []
        for i in range(3):
            for mode in order(i, ("delay", "loss")):
                carriers = order(i, ("masque", "masque-bbr"))
                label = f"h3-{mode}-{i+1}"
                trials = series(f"{label}-get", carriers, SMALL + calls("small", 48, 18, 12, 280))
                trials += series(f"{label}-post", carriers, SMALL + calls("medium", 64, 18, 12, 1100))
                groups.append((mode, trials))
        return groups
    if suite.startswith("far"):
        carriers = (*TRANSPORTS, "masque-bbr")
        if suite == "far-rotate":
            args = SMALL + calls("medium", 512, 335, 128, 1050, 8) + RAMP + ["--require-rotation"]
            return [("far", series(suite, TRANSPORTS[:2], args))]
        if suite == "far-turn":
            args = SMALL + calls("medium", 512, 45, 128, 1050, 8) + RAMP
            return [("far", series(suite, TRANSPORTS[:1], args))]
        if suite == "far-cold":
            # Full load from the first second, on connections that have not
            # ramped up yet.
            args = SMALL + calls("medium", 512, 20, 8, 1050, 8)
            return [("far", [t for i in range(3) for t in
                             series(f"{suite}-{i+1}", order(i, TRANSPORTS[:2]), args)])]
        cases = [("medium", 512, 128, 1050, 8)] if suite == "far" else [
            ("upload", 16, 8, 1200, 4), ("download", 4, 4, 1200, 4)]
        trials = []
        for i in range(3):
            for profile, width, warmup, rate, workers in cases:
                # Refusals during a cold start are a separate question from
                # the steady rate. The ramp seconds count toward the average.
                ramp = RAMP if profile == "medium" else []
                args = SMALL + calls(profile, width, 40 if ramp else 30, warmup, rate, workers) + ramp
                trials += series(f"{suite}-{profile}-{i+1}", order(i, carriers), args)
        return [("far", trials)]
    raise ValueError("Unknown packet test suite")
