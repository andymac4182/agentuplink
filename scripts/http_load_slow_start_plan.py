"""Trials that compare the opt-in TCP slow start with the default (M6-C846).

Pure data and rules, shared by the host and the container. Nothing here runs.
"""
import random
from typing import NamedTuple

ARMS = ("system", "until-loss")
TRANSPORTS = ("websocket", "masque-h2")
FLOW_PORT = 26320
# A saved run continues only with the same files. The last two never run in the container.
SLOW_START_SOURCES = ("scripts/http_load_slow_start_plan.py", "scripts/http_load_slow_start_run.py",
                      "scripts/http-load-packets.py", "scripts/http_load_slow_start.py")

# Rules fixed before any run.
REFUSED_LIMIT = 1000  # A trial fails when it refuses more calls than this.
REACHED_LIMIT = 10  # A cold start fails when it needs more seconds than this to reach REACHED_SHARE of the rate.
LOW_SSTHRESH = 2000  # Reported on its own. It is the mechanism, not the failure.
REACHED_SHARE = .95
LEFT_OUT = 2  # A harm case may lose this many pairs to a broken trial with `system`.
SEGMENT_BYTES = 1500
# The container prints this once the link is ready, before the relay and the exits start.
STARTED = "started"


class Link(NamedTuple):
    """One shape, the same in both directions, on the device port only."""
    one_way_ms: float
    mbit: int = 0  # 0 means no rate limit.
    queue_ms: int = 0  # Room in the bottleneck, as time at its rate.
    loss_percent: float = 0
    jitter: bool = False  # 5 to 30 ms extra each way, redrawn every 50 ms, order kept.
    flow: bool = False  # One other CUBIC flow from relay to exit through the same queue.
    load: str = "heavy"

    @property
    def queue_bytes(self):
        return self.mbit * 125 * self.queue_ms

    @property
    def burst_bytes(self):
        # One millisecond at the rate, but always several packets.
        return max(10 * SEGMENT_BYTES, self.mbit * 125)

    def shell(self, seed):
        """Arguments for the fixed setup script: microseconds, Mbit/s, bytes, bytes, percent, seed."""
        return [str(value) for value in (round(self.one_way_ms * 1000), self.mbit, self.queue_bytes,
                                         self.burst_bytes, self.loss_percent, seed if self.jitter else 0)]


JITTER_MS = (5, 30)
# The cold start itself runs on the existing `far` link: 200 ms on the caller leg and on the exit leg.
FAR = "far"
LINKS = {
    "clean-200": Link(100),
    "clean-100": Link(50),
    "clean-50": Link(25),
    "clean-20": Link(10),
    "clean-5": Link(2.5),
    "100m-shallow": Link(100, 100, 20),
    "100m-deep": Link(100, 100, 200),
    "1g-shallow": Link(100, 1000, 20),
    "1g-deep": Link(100, 1000, 200),
    "loss-0.1": Link(100, loss_percent=.1, load="light"),
    "loss-1": Link(100, loss_percent=1, load="reads"),
    "jitter": Link(100, jitter=True),
    "compete": Link(100, 100, 200, flow=True),
}
SHORT_LINKS = ("clean-20", "clean-5")
# Each link over WebSocket, and the clean 200 ms link over HTTP/2 too.
HARM_CASES = (*((link, "websocket") for link in LINKS), ("clean-200", "masque-h2"))


class Load(NamedTuple):
    profile: str
    concurrency: int
    rate: int
    seconds: int
    generators: int


LOADS = {
    # The same as the far-cold suite: full load from the first second.
    "cold": Load("medium", 512, 1050, 20, 8),
    "heavy": Load("medium", 240, 1100, 30, 4),
    "light": Load("medium", 16, 100, 30, 1),
    "reads": Load("small", 48, 280, 30, 1),
}


class Stage(NamedTuple):
    blocks: int
    arms: tuple
    cases: tuple
    seconds: int = 0  # 0 keeps the load's own length.


STAGES = {
    # Proves that each link shape works. Too short for any conclusion.
    "smoke": Stage(1, ("until-loss",), ((FAR, "websocket"), *HARM_CASES), 5),
    "main": Stage(60, ARMS, ((FAR, "websocket"),)),
    "main-h2": Stage(60, ARMS, ((FAR, "masque-h2"),)),
    "confirm": Stage(150, ("until-loss",), ((FAR, "websocket"),)),
    "harm": Stage(20, ARMS, HARM_CASES),
}


def load_for(link):
    return LOADS["cold" if link == FAR else LINKS[link].load]


def trials(stage, seed, blocks=None, links=None):
    """List every trial in order. The same stage, seed and options give the same list.

    Each block holds every case once in each arm. The cases, and the arms
    within each case, come in a random order. The two arms of a case stay
    next to each other, so slow changes on the host affect both.
    """
    chosen = STAGES[stage]
    cases = [case for case in chosen.cases if links is None or case[0] in links]
    count = chosen.blocks if blocks is None else blocks
    if not cases or not 1 <= count <= 1000 or (links and set(links) - {link for link, _ in chosen.cases}):
        raise ValueError("Unknown link or block count")
    order = random.Random(f"{stage}:{seed}")
    result = []
    for block in range(1, count + 1):
        order.shuffle(cases)
        for link, transport in cases:
            arms = list(chosen.arms)
            order.shuffle(arms)
            jitter_seed = order.randrange(1, 2**31)
            for arm in arms:
                result.append(dict(tag=f"{block:03}-{link}-{transport}-{arm}", block=block, link=link,
                                   transport=transport, arm=arm, seed=jitter_seed,
                                   seconds=chosen.seconds or load_for(link).seconds))
    return result


def load_args(trial):
    """Options for http-load.py. The two arms differ in one value."""
    load = load_for(trial["link"])
    return ["--tunnel-transport", trial["transport"], "--http-open-profile", "small-256",
            "--profiles", load.profile, "--steps", str(load.concurrency), "--seconds", str(trial["seconds"]),
            "--warmup", "8", "--generator-workers", str(load.generators), "--rate", str(load.rate),
            "--run-through-errors", "--tcp-slow-start", trial["arm"]]
