#!/usr/bin/env python3
"""Count full TLS record splits in the authenticated exit syscall trace."""

import argparse
import collections
import json
import xml.etree.ElementTree as ET

EXPECTED_FIELDS = (
    "start", "thread", "call", "duration", "process", "cputime",
    "waittime", "arg1", "arg2", "arg3", "arg4", "return", "errno",
)
PREFIX_BYTES = 1536
SUFFIX_BYTES = 14870


def count_splits(path, pid):
    values = {}
    previous = {}
    counts = collections.Counter()
    matching_sockets = set()
    schema_checked = False
    for _, entry in ET.iterparse(path, events=("end",)):
        if entry.tag == "schema":
            fields = tuple(column.findtext("mnemonic") for column in entry.findall("col"))
            if fields[:len(EXPECTED_FIELDS)] != EXPECTED_FIELDS:
                raise ValueError(f"unexpected syscall schema {fields}")
            schema_checked = True
        if entry.tag != "row":
            continue
        if not schema_checked:
            raise ValueError("missing syscall schema")
        for index in (2, 4, 7, 9, 11, 12):
            node = entry[index]
            if identifier := node.get("id"):
                values[identifier] = node.text
        for process in (*entry[1].iter("process"), entry[4]):
            if (identifier := process.get("id")) and (process_pid := process.findtext("pid")):
                values[identifier] = process_pid

        def value(index):
            node = entry[index]
            return values.get(node.get("ref") or node.get("id"))

        if value(4) == pid:
            thread = entry[1].get("ref") or entry[1].get("id")
            call, socket = value(2), value(7)
            counts["target_syscalls"] += 1
            is_prefix = False
            if call == "BSC_recvfrom":
                counts["target_reads"] += 1
                if value(12) == "0":
                    requested, received = value(9), value(11)
                    is_prefix = requested == received == str(PREFIX_BYTES)
                    if requested == received == str(SUFFIX_BYTES):
                        counts["suffix_reads"] += 1
                        if socket is not None and previous.get(thread) == (socket, True):
                            counts["adjacent_splits"] += 1
                            matching_sockets.add(socket)
            previous[thread] = (socket, is_prefix)
        entry.clear()

    if not counts["target_reads"]:
        raise ValueError("no recvfrom calls for the selected process")
    return dict(counts, split_socket_count=len(matching_sockets))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("syscall_xml")
    parser.add_argument("pid")
    args = parser.parse_args()
    print(json.dumps(count_splits(args.syscall_xml, args.pid), sort_keys=True))


if __name__ == "__main__":
    main()
