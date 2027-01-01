"""Extract local and remote consumer task layouts from a Rust compiler log."""
import argparse
import json
from pathlib import Path
import re

TYPE = re.compile(r"^print-type-size type: `(.*)`: (\d+) bytes, alignment: (\d+) bytes$")
VARIANT = re.compile(r"^print-type-size\s+variant `(\w+)`: (\d+) bytes$")
AWAITEES = re.compile(r"^print-type-size\s+local `\.__awaitee`: (\d+) bytes")
HANDLER = "{async fn body of http::consumer::handle_consumer_stream()}"


def measure(path):
    handler = None
    handler_states = {}
    task_cells = []
    active = False
    state = None
    for line in path.read_text().splitlines():
        match = TYPE.fullmatch(line)
        if match:
            name, size, alignment = match.groups()
            active = name == HANDLER
            state = None
            if active:
                handler = int(size)
            if (name.startswith("tokio::runtime::task::core::Cell<")
                    and "WebSocketUpgrade::on_upgrade" in name
                    and "http/consumer.rs" in name
                    and "::scheduler::current_thread::Handle" in name):
                task_cells.append((int(size), int(alignment)))
        if not active:
            continue
        if match := VARIANT.fullmatch(line):
            state, size = match.groups()
            handler_states[state] = {"bytes": int(size)}
        elif state is not None and (match := AWAITEES.match(line)):
            handler_states[state]["awaited_bytes"] = int(match[1])
    if handler is None or len(task_cells) != 2:
        raise ValueError(f"missing local or forwarded layout in {path.name}: {task_cells}")
    local, forwarded = sorted(task_cells)
    return {
        "handler_bytes": handler,
        "handler_states": handler_states,
        "local_upgrade_task_bytes": local[0],
        "local_upgrade_task_alignment": local[1],
        "forwarded_upgrade_task_bytes": forwarded[0],
        "forwarded_upgrade_task_alignment": forwarded[1],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logs", type=Path, nargs="+")
    args = parser.parse_args()
    for path in args.logs:
        print(json.dumps({"log": path.name, **measure(path)}))


if __name__ == "__main__":
    main()
