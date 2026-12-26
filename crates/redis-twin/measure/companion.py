"""Construct a separate optional Cargo manifest for a local redis-transport crate."""
import argparse
import json
from pathlib import Path

if __name__ == "__main__":
    here = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("transport", type=Path)
    parser.add_argument("--client-dir", type=Path)
    parser.add_argument("--views", action="store_true", help="client supports query_view")
    args = parser.parse_args()
    external = args.transport.resolve(strict=True)
    if not (external / "Cargo.toml").is_file():
        raise SystemExit("expected a directory containing the comparison crate's Cargo.toml")
    dest = here / "comparison"
    dest.mkdir(exist_ok=True)
    text = (here / "Cargo.toml").read_text()
    text = text.replace("[package]", '[package]\nbuild = "../build.rs"')
    text = text.replace('path = "src/main.rs"', 'path = "../src/main.rs"')
    prefix = 'redis-twin = { path = "'
    original = text.split(prefix, 1)[1].split('"', 1)[0]
    client = str(args.client_dir.resolve(strict=True)) if args.client_dir else "../" + original
    text = text.replace(prefix + original + '"', 'redis-twin = { path = ' + json.dumps(client))
    text = text.replace("[features]", '[features]\ncompetitor = ["dep:redis-transport"]\ntransport-leases = ["competitor"]')
    if not args.views:
        text = text.replace('default = ["views"]', 'default = []')
    text = text.rstrip() + "\nredis-transport = { optional = true, path = " + json.dumps(str(external)) + " }\n"
    text += '\n[[test]]\nname = "budgets"\npath = "../tests/budgets.rs"\n'
    manifest = dest / "Cargo.toml"
    if not manifest.exists() or manifest.read_text() != text:
        manifest.write_text(text)
    print("comparison/Cargo.toml")
