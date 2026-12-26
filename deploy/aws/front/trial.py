#!/usr/bin/env python3
"""Both ends of the trial in README.md: a stand-in shard, and what asks for it.

    trial.py shard  --name syd1 --port 9444 --chain C --key K --client-ca CA
    trial.py origin origin.syd1.shards.example.com --told trial.example.com
    trial.py ask    mac.trial.example.com trial.example.com
    trial.py switch mac.trial.example.com --to fra1 -- COMMAND...

A stand-in answers with its name and what it was sent, and echoes a WebSocket.
It says whether it was shown a client certificate, and prints each name it is
asked for and why a handshake failed.  `origin` looks at a stand-in without the front
in between.  Python's own library only.
"""

import argparse
import asyncio
import base64
import hashlib
import json
import logging
import os
import re
import socket
import ssl
import subprocess
import sys
import time

GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WAIT = 15


def accept_for(key):
    return base64.b64encode(hashlib.sha1(key.encode() + GUID).digest()).decode()


async def read_head(reader):
    head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1").split("\r\n")
    pairs = (line.split(":", 1) for line in head[1:] if ":" in line)
    return head[0], {name.strip().lower(): value.strip() for name, value in pairs}


async def read_frame(reader):
    """The kind and content of one short WebSocket frame."""
    first, second = await reader.readexactly(2)
    size = second & 127
    if size > 125:
        raise ValueError("a long frame")
    mask = await reader.readexactly(4) if second & 128 else bytes(4)
    content = await reader.readexactly(size)
    return first & 15, bytes(byte ^ mask[at % 4] for at, byte in enumerate(content))


def frame(kind, content, masked):
    mask = os.urandom(4) if masked else b""
    if masked:
        content = bytes(byte ^ mask[at % 4] for at, byte in enumerate(content))
    return bytes([128 | kind, (128 if masked else 0) | len(content)]) + mask + content


# The stand-in.


async def answer(reader, writer, name):
    try:
        while True:
            line, headers = await read_head(reader)
            if headers.get("upgrade", "").lower() == "websocket":
                key = accept_for(headers["sec-websocket-key"])
                writer.write(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                    f"Connection: Upgrade\r\nSec-WebSocket-Accept: {key}\r\n\r\n".encode()
                )
                while True:
                    kind, content = await read_frame(reader)
                    if kind == 8:
                        return
                    said = name.encode() + b" " + content if kind == 1 else content
                    writer.write(frame(10 if kind == 9 else kind, said, False))
                    await writer.drain()
            body = json.dumps(
                {
                    "shard": name,
                    "request": line,
                    "host": headers.get("host"),
                    "forwarded_for": headers.get("x-forwarded-for"),
                    "client_certificate": bool(
                        writer.get_extra_info("ssl_object").getpeercert()
                    ),
                }
            ).encode()
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode()
                + body
            )
            await writer.drain()
            if headers.get("connection", "").lower() == "close":
                return
    except (asyncio.IncompleteReadError, ConnectionError, ValueError, KeyError):
        pass
    finally:
        writer.close()


SEEN = {}


def asked(name):
    """A console keeps its last 64 KB, so this counts instead of repeating."""
    SEEN[name] = count = SEEN.get(name, 0) + 1
    if count < 4 or count % 100 == 0:
        print(f"trial: asked for {name}" + (f", {count} times" if count > 3 else ""), flush=True)


class Refused(logging.Handler):
    """Python tells its debug log alone why a handshake failed."""

    def emit(self, record):
        if record.exc_info and "handshake" in record.getMessage():
            print(f"trial: handshake failed: {record.exc_info[1]}", flush=True)


async def shard(options):
    asyncio.get_running_loop().set_debug(True)
    log = logging.getLogger("asyncio")
    log.setLevel(logging.DEBUG)
    log.propagate = False
    log.handlers = [Refused()]
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.sni_callback = lambda _, name, __: asked(name)
    context.load_cert_chain(options.chain, options.key)
    context.load_verify_locations(options.client_ca)
    # A relay takes nobody without one.  This says so in its answer, which tells
    # a front that shows none from a front that cannot connect.
    context.verify_mode = ssl.CERT_OPTIONAL
    server = await asyncio.start_server(
        lambda reader, writer: answer(reader, writer, options.name),
        options.bind,
        options.port,
        ssl=context,
    )
    print(f"trial: {options.name} listens on {options.port}", flush=True)
    async with server:
        await server.serve_forever()


# What asks.


async def connect(name, options):
    host, _, port = (options.connect or f"{name}:443").rpartition(":")
    context = ssl.create_default_context(cafile=options.ca)
    context.set_alpn_protocols(["http/1.1"])
    opening = asyncio.open_connection(host, int(port), ssl=context, server_hostname=name)
    return await asyncio.wait_for(opening, WAIT)


def told(line, headers, body):
    """The status, and what CloudFront says about an error of its own."""
    names = ("server", "x-cache", "via", "x-amz-cf-pop", "x-amz-cf-id")
    said = [f"{name}: {headers[name]}" for name in names if name in headers]
    said += [f"{name}: {value}" for name, value in headers.items() if "error" in name]
    text = re.sub(r"<style.*?</style>|<[^>]*>", " ", body.decode("utf-8", "replace"), flags=re.S)
    return "\n       ".join([line, *said, " ".join(text.split())[:600]]).rstrip()


async def get(name, options):
    """Which shard answered, or why none did."""
    try:
        reader, writer = await connect(name, options)
        try:
            writer.write(f"GET /{time.time_ns()} HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
            line, headers = await asyncio.wait_for(read_head(reader), WAIT)
            body = await asyncio.wait_for(reader.read(), WAIT)
        finally:
            writer.close()
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError) as error:
        return None, type(error).__name__
    if " 200 " not in line:
        return None, told(line, headers, body)
    # Some send the body in chunks.
    return json.loads(body[body.index(b"{") : body.rindex(b"}") + 1]), line


class Socket:
    async def open(self, name, options):
        self.reader, self.writer = await connect(name, options)
        key = base64.b64encode(os.urandom(16)).decode()
        self.writer.write(
            f"GET /socket HTTP/1.1\r\nHost: {name}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n".encode()
        )
        line, headers = await asyncio.wait_for(read_head(self.reader), WAIT)
        if " 101 " not in line or headers.get("sec-websocket-accept") != accept_for(key):
            raise ConnectionError(line)
        return self

    async def echo(self):
        self.writer.write(frame(1, b"hello", True))
        _, content = await asyncio.wait_for(read_frame(self.reader), WAIT)
        said, _, hello = content.decode().partition(" ")
        if hello != "hello":
            raise ConnectionError("another answer")
        return said


async def direct(options, told):
    """What a stand-in's own certificate and answer are, over TLS 1.2 as
    CloudFront does, but with no client certificate."""
    host, _, port = (options.connect or f"{options.name}:{options.port}").rpartition(":")
    context = ssl.create_default_context(cafile=options.ca)
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    # Another name than its own is looked at below.
    context.check_hostname = told == options.name
    opening = asyncio.open_connection(host, int(port), ssl=context, server_hostname=told)
    reader, writer = await asyncio.wait_for(opening, WAIT)
    try:
        writer.write(f"GET / HTTP/1.1\r\nHost: {options.told}\r\nConnection: close\r\n\r\n".encode())
        await asyncio.wait_for(read_head(reader), WAIT)
        body = json.loads(await asyncio.wait_for(reader.read(), WAIT))
        names = [name for _, name in writer.get_extra_info("peercert")["subjectAltName"]]
        return names, body
    finally:
        writer.close()


async def origin(options):
    """Is a stand-in as CloudFront needs it?  Asked with no CloudFront between."""
    ends = time.monotonic() + options.wait
    while True:
        try:
            names, body = await direct(options, options.name)
            break
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError) as error:
            if time.monotonic() > ends:
                print(f"FAIL {options.name}: {error or type(error).__name__}")
                return 1
            await asyncio.sleep(5)
    print(f"ok   {options.name} answers as {body['shard']}, over TLS 1.2")
    print(f"ok   its certificate is one that the public trusts, for {', '.join(names)}")
    # The name that CloudFront asks for when it passes on the customer's Host.
    others, _ = await direct(options, options.told)
    print(f"{'ok  ' if others == names else 'FAIL'} asked for {options.told}, it shows the same one")
    if options.told not in names:
        print("     and it is not for that name: front.yaml has to tell CloudFront the shard's")
    return 0 if others == names else 1


def trusts(options):
    """Whether this Python can judge a public certificate at all.  Some have no
    authorities on a Mac, and would blame the servers."""
    host = options.host
    try:
        with socket.create_connection((host, 443), WAIT) as plain:
            ssl.create_default_context().wrap_socket(plain, server_hostname=host).close()
    except OSError as error:
        print(f"FAIL {sys.executable} cannot check {host}: {error}")
        return 1
    print(f"ok   Python {sys.version.split()[0]} with {ssl.OPENSSL_VERSION} checks public certificates")
    return 0


async def quiet(name, options):
    """A WebSocket on which nothing is said for a while, and then something."""
    held = await Socket().open(name, options)
    try:
        said = await held.echo()
        await asyncio.sleep(options.hold)
        if await held.echo() != said:
            raise ConnectionError("another shard answers")
        # One that ends says so, and is not cut off.
        held.writer.write(frame(8, b"", True))
    finally:
        held.writer.close()


async def ask(options):
    failed = False

    def say(good, what):
        nonlocal failed
        failed |= not good
        print("ok  " if good else "FAIL", what)

    for name in options.names:
        body, line = await get(name, options)
        say(body is not None, f"{name} answers: {body and body['shard'] or line}")
        if body:
            say(body["client_certificate"], "the front showed its client certificate")
            wants = "origin." if options.own_host else name
            say(body["host"].startswith(wants), f"the shard was told {body['host']}")
    # At once, because the silence is longer than CloudFront waits for an answer.
    ended = await asyncio.gather(
        *(quiet(name, options) for name in options.names), return_exceptions=True
    )
    for name, error in zip(options.names, ended):
        good = f"a WebSocket to {name} opens, and lives through {options.hold} s of silence"
        said = f"a WebSocket to {name}: {error or type(error).__name__}"
        say(error is None, good if error is None else said)
    return 1 if failed else 0


async def switch(options):
    """Time from the command until every answer comes from the new shard."""
    before, line = await get(options.name, options)
    if not before or before["shard"] == options.to:
        print(f"FAIL nothing to switch: {before and before['shard'] or line}")
        return 1
    held = await Socket().open(options.name, options)
    await held.echo()
    started = time.monotonic()
    subprocess.run(options.command, check=True, stdout=subprocess.DEVNULL)
    print(f"the command took {time.monotonic() - started:.1f} s")
    first = last_old = None
    errors = 0
    while (now := time.monotonic() - started) < options.limit:
        body, _ = await get(options.name, options)
        said = body and body["shard"]
        errors += said is None
        if said == options.to:
            first = first or now
        elif said:
            last_old = now
        # A minute of new answers alone, because edges change one by one.
        if first and now - max(first, last_old or 0) > options.quiet:
            break
        await asyncio.sleep(0.5)
    if not first:
        print(f"FAIL no answer from {options.to} within {options.limit} s")
        return 1
    print(f"ok   the first answer from {options.to} after {first:.1f} s")
    print(f"ok   the last one from {before['shard']} after {last_old or 0:.1f} s, {errors} failed")
    try:
        print(f"     a WebSocket from before still reaches {await held.echo()}")
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
        print("     a WebSocket from before was closed")
    held.writer.close()
    return 0


# What trial.sh gives AWS.  An update may turn off what it leaves out, so it says
# again all that the tenant had.


def moved(options):
    answer = json.load(sys.stdin)
    was = answer["DistributionTenant"]
    kept = ("Id", "DistributionId", "Customizations", "ConnectionGroupId")
    update = {key: was[key] for key in kept if was.get(key)}
    update["Domains"] = [{"Domain": each["Domain"]} for each in was["Domains"]]
    update["Enabled"] = was["Enabled"]
    update["Parameters"] = [{"Name": "shard", "Value": options.shard}]
    json.dump({**update, "IfMatch": answer["ETag"]}, sys.stdout)
    return 0


def validations(options):
    """Delete ACM's own records below the trial's domain, and no others."""
    records = json.load(sys.stdin)["ResourceRecordSets"]
    ending = f".{options.domain}."
    found = [
        each
        for each in records
        if each["Type"] == "CNAME"
        and each["Name"].startswith("_")
        and each["Name"].endswith(ending)
        and all(value["Value"].endswith(".acm-validations.aws.") for value in each["ResourceRecords"])
    ]
    changes = [{"Action": "DELETE", "ResourceRecordSet": each} for each in found]
    if changes:
        json.dump({"Changes": changes}, sys.stdout)
    return 0


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    commands = parser.add_subparsers(dest="action", required=True)
    of = commands.add_parser("shard")
    of.add_argument("--bind", default="0.0.0.0")
    of.add_argument("--port", type=int, default=9444)
    for name in ("--name", "--chain", "--key", "--client-ca"):
        of.add_argument(name, required=True)
    look = commands.add_parser("origin")
    look.add_argument("name")
    look.add_argument("--told", required=True, metavar="HOST", help="a customer's address")
    look.add_argument("--port", type=int, default=9444)
    look.add_argument("--wait", type=int, default=600)
    of = commands.add_parser("ask")
    of.add_argument("names", nargs="+")
    # OriginReadTimeout in front.yaml is 120 seconds.
    of.add_argument("--hold", type=int, default=150)
    of.add_argument("--own-host", action="store_true", help="the front passes no customer's name")
    to = commands.add_parser("switch")
    to.add_argument("name")
    to.add_argument("--to", required=True)
    to.add_argument("--limit", type=int, default=1800)
    to.add_argument("--quiet", type=int, default=60)
    to.add_argument("command", nargs="+")
    for each in (look, of, to):
        each.add_argument("--connect", metavar="HOST:PORT", help="ask there, not the DNS")
        each.add_argument("--ca", help="trust this authority alone")
    commands.add_parser("trusts").add_argument("host")
    commands.add_parser("moved").add_argument("shard")
    commands.add_parser("validations").add_argument("domain")
    options = parser.parse_args()
    plain = {"trusts": trusts, "moved": moved, "validations": validations}
    if options.action in plain:
        return plain[options.action](options)
    actions = {"shard": shard, "origin": origin, "ask": ask, "switch": switch}
    return asyncio.run(actions[options.action](options))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        pass
