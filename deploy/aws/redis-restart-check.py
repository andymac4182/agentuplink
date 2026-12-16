#!/usr/bin/env python3
"""Read-only, bounded evidence for the demo's single-node Redis TLS cutover.

Stop writers first. Compare durable records on either side of a restart from
the same data directory, before rebind-redis-run. This does not authorize a
restore, prove physical continuity, change the catalog or rebind a run ID.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import sys
from typing import Any
from urllib.parse import urlsplit

spec = importlib.util.spec_from_file_location(
    "demo_migration", Path(__file__).with_name("migrate-exit-node-groups.py")
)
if spec is None or spec.loader is None:
    raise RuntimeError("demo catalog tools are missing")
migration = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = migration
spec.loader.exec_module(migration)


def fingerprint(db: Any, settings: Any, *, before: bool) -> tuple[int, bytes]:
    """Hash canonical Redis values. Do not retain or print keys or values."""
    call = migration._call
    prefix = settings.prefix
    if migration._writer_keys(db, prefix):
        raise ValueError("wait for the demo leases to drain")
    info = dict(
        line.split(":", 1) for line in call(db, "INFO").decode("ascii").splitlines()
        if line and not line.startswith("#") and ":" in line
    )
    if any(info.get(field) != value for field, value in {
        "role": "master", "connected_slaves": "0", "loading": "0",
        "aof_enabled": "1", "aof_last_write_status": "ok", "aof_rewrite_in_progress": "0",
    }.items()):
        raise ValueError("expected a standalone primary with healthy AOF")
    run = info.get("run_id")
    bound = call(db, "GET", prefix + "meta:redis_run_id")
    if not run or not bound or (bound == run.encode()) != before:
        raise ValueError("unexpected Redis run identity")
    if before:
        migration._authority_state(db, settings)
    active = call(db, "GET", prefix + "meta:active_incarnation")
    if active != settings.deployment_incarnation.encode():
        raise ValueError("wrong deployment incarnation")
    digest = hashlib.sha256()
    size = 0
    count = 0

    def add(value: bytes) -> None:
        nonlocal size
        size += len(value) + 8
        if size > 32 * 1024 * 1024:
            raise ValueError("demo catalog exceeds verification limit")
        digest.update(len(value).to_bytes(8, "big"))
        digest.update(value)

    for key in migration._scan(db, prefix + "*", "catalog"):
        ttl = call(db, "PTTL", key)
        if ttl != -1:
            if not key.startswith(prefix + "coord:"):
                raise ValueError("unexpected expiring catalog record")
            continue
        kind = call(db, "TYPE", key)
        add(key.encode())
        add(kind)
        if kind == b"string":
            parts = [call(db, "GET", key)]
        elif kind == b"hash":
            fields = call(db, "HGETALL", key)
            pairs = zip(fields[::2], fields[1::2], strict=True)
            parts = [value for pair in sorted(pairs) for value in pair]
        elif kind == b"set":
            parts = sorted(call(db, "SMEMBERS", key))
        elif kind == b"zset":
            parts = call(db, "ZRANGE", key, "0", "-1", "WITHSCORES")
        elif kind == b"list":
            parts = call(db, "LRANGE", key, "0", "-1")
        else:
            raise ValueError("unexpected durable type")
        add(len(parts).to_bytes(8, "big"))
        for part in parts:
            add(part)
        count += 1
    if count == 0 or migration._writer_keys(db, prefix):
        raise ValueError("empty or active demo catalog")
    return count, digest.digest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--before", type=Path)
    group.add_argument("--after", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        settings = migration._load_settings(args.config.resolve())
        url = urlsplit(settings.redis_url)
        if url.scheme != "rediss" or url.hostname != "127.0.0.1" or url.path != "/0":
            raise ValueError("local TLS Redis required")
        with migration.RespConnection(settings) as db:
            count, digest = fingerprint(db, settings, before=args.before is not None)
        if args.before:
            with args.before.open("xb") as output:
                output.write(digest)
                output.flush()
                os.fsync(output.fileno())
            print(f"demo recorded {count} durable redis records")
        else:
            with args.after.open("rb") as source:
                if source.read(33) != digest:
                    raise ValueError("durable records changed across restart")
            print(f"demo verified {count} durable redis records on a different run")
        return 0
    except (migration.MigrationError, OSError, TypeError, ValueError):
        print("demo redis continuity unconfirmed, leave writers stopped", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
