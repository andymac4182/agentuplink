#!/usr/bin/env python3
"""Build the public, reproducible enrollment Python zipapp."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import tempfile
import zipfile


SOURCES = (
    ("enroll.py", "__main__.py", 0o100755),
    ("status.py", "status.py", 0o100644),
    ("viewer_roots.py", "viewer_roots.py", 0o100644),
)
ZIP_EPOCH = (1980, 1, 1, 0, 0, 0)


def build(output: Path, source_root: Path | None = None) -> Path:
    """Write a deterministic zipapp containing only public runtime sources."""

    root = (source_root or Path(__file__).resolve().parent).resolve()
    output = output.expanduser().resolve()
    if output == root or output.is_dir():
        raise ValueError("zipapp output must be a file path")
    source_paths = {root / source_name for source_name, _, _ in SOURCES}
    if output in source_paths:
        raise ValueError("zipapp output must not replace a source file")
    sources = []
    for source_name, member_name, mode in SOURCES:
        source = root / source_name
        if not source.is_file():
            raise FileNotFoundError(source)
        sources.append((source, member_name, mode))

    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{output.name}.", suffix=".tmp", dir=output.parent
        )
        os.close(descriptor)
        temporary = Path(temporary_name)
        with zipfile.ZipFile(
            temporary,
            mode="w",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=9,
        ) as archive:
            for source, member_name, mode in sources:
                info = zipfile.ZipInfo(member_name, date_time=ZIP_EPOCH)
                info.create_system = 3
                info.external_attr = mode << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                info.flag_bits = 0x800
                archive.writestr(
                    info,
                    source.read_bytes(),
                    compress_type=zipfile.ZIP_DEFLATED,
                    compresslevel=9,
                )
        os.chmod(temporary, 0o755)
        os.replace(temporary, output)
        os.chmod(output, 0o755)
        temporary = None
        return output
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="destination .pyz file")
    args = parser.parse_args(argv)
    try:
        built = build(args.output)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(built)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
