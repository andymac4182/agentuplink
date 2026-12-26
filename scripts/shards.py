#!/usr/bin/env python3
"""Say which shard each customer is on, from the shards' own lists.

Every shard knows its customers.  Save what each one says in a directory, with
the shard's name as the file's:

    tunnel-relay public list --config relay.toml > shards/syd1.txt

    shards.py show  shards andy          where a customer, or a machine's address, is
    shards.py pick  shards               the shard with the fewest machines
    shards.py front shards               "customer shard" lines, for what is in front
    shards.py check shards --front FILE  whether anything contradicts them

Reads files and nothing else, so it works wherever the shards run.  See
docs/shards.md.
"""

import argparse
import pathlib
import sys
from typing import NamedTuple

# A customer in one of these has gone, or is going, elsewhere.
LEFT = {"exported", "removing"}
STATES = LEFT | {"active", "not-open", "suspended"}


class Entry(NamedTuple):
    shard: str
    state: str
    origin: str
    machines: int


class Trouble(Exception):
    pass


def read_lists(directory):
    """Every entry by customer, and the shards, also those without customers."""
    files = sorted(pathlib.Path(directory).glob("*.txt"))
    if not files:
        raise Trouble(f"{directory} has no lists: save each shard's as SHARD.txt")
    customers = {}
    for file in files:
        for number, line in enumerate(file.read_text().splitlines(), 1):
            if not line or line == "There are no tenants yet.":
                continue
            fields = line.split("\t")
            if len(fields) != 5 or fields[1] not in STATES or not fields[4].isdigit():
                raise Trouble(f"{file}:{number} is not a line of `public list`")
            label, state, origin, _, machines = fields
            entry = Entry(file.stem, state, origin, int(machines))
            customers.setdefault(label, []).append(entry)
    return customers, [file.stem for file in files]


def homes(entries):
    return [entry for entry in entries if entry.state not in LEFT]


def host_of(address):
    """The host name of an address, with or without the rest of a URL."""
    return address.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].lower()


def customer_of(name, customers):
    """`andy` of andy, mac--andy, mac.andy.t3.example.com or a link to one."""
    host = host_of(name)
    first, dot, domain = host.partition(".")
    for label, entries in customers.items():
        for entry in entries:
            own = host_of(entry.origin)
            if dot and (host == own or host.endswith(f".{own}")):
                return label
    label = first.rsplit("--", 1)[-1]
    for entry in customers.get(label, []):
        if not dot or host_of(entry.origin) == f"{label}.{domain}":
            return label
    raise Trouble(f"no shard has {name}")


def show(customers, name):
    label = customer_of(name, customers)
    for entry in customers[label]:
        yield f"{label}\t{entry.shard}\t{entry.state}\t{entry.origin}\t{entry.machines}"


def pick(customers, shards, closed):
    """The rule for a new customer: the open shard with the fewest machines."""
    unknown = set(closed) - set(shards)
    if unknown:
        raise Trouble(f"there is no list of {', '.join(sorted(unknown))}")
    machines = {shard: 0 for shard in shards if shard not in closed}
    if not machines:
        raise Trouble("every shard is closed to new customers: set up another")
    for entries in customers.values():
        for entry in homes(entries):
            if entry.shard in machines:
                machines[entry.shard] += entry.machines
    return min(machines, key=lambda shard: (machines[shard], shard))


def front(customers):
    for label, entries in sorted(customers.items()):
        home = homes(entries)
        if len(home) == 1:
            yield f"{label} {home[0].shard}"


def read_front(path):
    sends = {}
    for number, line in enumerate(pathlib.Path(path).read_text().splitlines(), 1):
        fields = line.split()
        if not fields:
            continue
        if len(fields) != 2 or fields[0] in sends:
            raise Trouble(f"{path}:{number} is not one `customer shard` pair")
        sends[fields[0]] = fields[1]
    return sends


def check(customers, sends):
    for label, entries in sorted(customers.items()):
        home = homes(entries)
        if len(home) > 1:
            names = " and ".join(entry.shard for entry in home)
            yield f"{label} is on {names}: suspend all but the one with their machines"
        elif not home and any(entry.state == "exported" for entry in entries):
            left = next(entry.shard for entry in entries if entry.state == "exported")
            yield f"{label} left {left} and arrived nowhere: import the file, or take-back there"
        elif home and sends is not None and sends.get(label) != home[0].shard:
            to = sends.get(label, "nowhere")
            yield f"{label} is on {home[0].shard}, and the front sends them to {to}"
    for label in sorted(set(sends or {}) - set(customers)):
        yield f"the front sends {label} to {sends[label]}, and no shard has them"


def main(arguments=None):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("show", "pick", "front", "check"):
        commands.add_parser(command).add_argument("lists")
    commands.choices["show"].add_argument("name")
    commands.choices["pick"].add_argument(
        "--closed", action="append", default=[], metavar="SHARD"
    )
    commands.choices["check"].add_argument("--front", metavar="FILE")
    options = parser.parse_args(arguments)

    try:
        customers, shards = read_lists(options.lists)
        if options.command == "show":
            lines = list(show(customers, options.name))
        elif options.command == "pick":
            lines = [pick(customers, shards, options.closed)]
        elif options.command == "front":
            lines = list(front(customers))
        else:
            sends = read_front(options.front) if options.front else None
            lines = list(check(customers, sends))
            if lines:
                print("\n".join(lines))
                return 1
            lines = [f"{len(customers)} customers on {len(shards)} shards, each on one"]
    except (Trouble, OSError) as error:
        print(f"shards.py: {error}", file=sys.stderr)
        return 2
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
