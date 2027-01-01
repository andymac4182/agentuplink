#!/usr/bin/env python3
"""Group authenticated process kevent calls by Tokio driver call site."""

import argparse
from collections import Counter
import json
import xml.etree.ElementTree as ET


def count_sites(path, pid, binary):
    values = {}
    loads = set()
    counts = Counter()
    checked = False
    for _, row in ET.iterparse(path, events=("end",)):
        if row.tag == "schema":
            fields = [column.findtext("mnemonic") for column in row.findall("col")]
            if len(fields) < 14 or tuple(fields[i] for i in (1, 2, 4, 13)) != (
                "thread", "call", "process", "backtrace",
            ):
                raise ValueError(f"unexpected syscall schema {fields}")
            checked = True
        if row.tag != "row":
            continue
        if not checked:
            raise ValueError("missing syscall schema")
        for process in (*row[1].iter("process"), row[4]):
            if (identifier := process.get("id")) and (process_pid := process.findtext("pid")):
                values[identifier] = process_pid
        call = row[2]
        if identifier := call.get("id"):
            values[identifier] = call.text
        trace = row[13]
        for frame in trace.iter("frame"):
            if identifier := frame.get("id"):
                values[identifier] = (frame.get("name", ""), frame.get("addr"))
        for image in trace.iter("binary"):
            if image.get("name") == binary and (address := image.get("load-addr")):
                loads.add(int(address, 16))
        if identifier := trace.get("id"):
            values[identifier] = tuple(
                values.get(frame.get("ref") or frame.get("id"), ("", None))
                for frame in trace.iter("frame")
            )

        def value(node):
            return values.get(node.get("ref") or node.get("id"))

        if value(row[4]) == pid and value(call) == "BSC_kevent":
            addresses = [
                int(address, 16)
                for name, address in value(trace) or ()
                if address is not None and "Context13park_internal" in name
            ]
            counts[addresses[0] if len(addresses) == 1 else None] += 1
        row.clear()

    if not counts or len(loads) != 1:
        raise ValueError("expected target kevent calls and one executable load address")
    base = loads.pop()
    return {
        hex((address & ~3) - base) if address is not None else "unresolved": count
        for address, count in counts.items()
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("syscall_xml")
    parser.add_argument("pid")
    parser.add_argument("executable_name")
    args = parser.parse_args()
    print(json.dumps(count_sites(args.syscall_xml, args.pid, args.executable_name), sort_keys=True))


if __name__ == "__main__":
    main()
