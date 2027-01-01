"""Run the standard four-metric pair with the candidate profile flags."""

import os
from pathlib import Path
import runpy
import sys
from unittest.mock import patch

repo, clean, candidate = (Path(value).resolve() for value in sys.argv[1:])
flags = {
    "AGENTUPLINK_PROFILE_TLS_HELPER": "1",
    "AGENTUPLINK_PROFILE_IO_EVENTS": "512",
    "AGENTUPLINK_PROFILE_BUSY_IO_EVENTS": "32",
    "AGENTUPLINK_PROFILE_EXIT_IO_EVENTS": "64",
    "AGENTUPLINK_PROFILE_EXIT_BUSY_IO_EVENTS": "8",
}
if any(name in os.environ for name in flags):
    raise SystemExit("unset experimental profile flags before starting the comparison")
sampler = repo / "scripts/auth_resource_pair.py"
module = runpy.run_path(str(sampler))
standard_sample = module["sample"]
entrypoint = module["main"]


def sample(build, streams, size, redis_transport=None):
    with patch.dict(os.environ, flags if build == candidate else {}):
        return standard_sample(build, streams, size, redis_transport)


entrypoint.__globals__["sample"] = sample
sys.argv = [str(sampler), str(clean), str(candidate), "--pairs", "4"]
entrypoint()
