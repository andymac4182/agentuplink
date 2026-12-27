// For public::sealed::paired_sealed_client only (docs/testing.md). Run the fork's
// desktop connection and gateway without Electron or a T3 account.
import assert from "node:assert/strict";
import { subscribe } from "node:diagnostics_channel";
import dns from "node:dns";
import { EventEmitter, once } from "node:events";
import { readFileSync } from "node:fs";
import { createRequire, registerHooks, syncBuiltinESMExports } from "node:module";
import net from "node:net";
import os from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const [clients, mode, relay, stale] = process.argv.slice(2);
const root = join(clients, mode === "previous" ? "previous" : "current");
const local = "127.0.0.1";
const hostname = "app--home.t3.test";
const elsewhere = "203.0.113.10";
let here = local;
let phase = "load";

// Give the fork a synthetic interface list, and resolve only this test relay.
// TLS still verifies its certificate for the actual hostname.
os.networkInterfaces = () => ({ test: [{ address: here, internal: false }] });
const lookup = dns.lookup;
dns.lookup = (host, ...args) => {
  assert.ok(host === hostname || host === local);
  return lookup(local, ...args);
};
syncBuiltinESMExports();
const file = (name) => pathToFileURL(join(root, name)).href;
const remote = file("packages/shared/src/remote.ts");
registerHooks({
  resolve(name, context, next) {
    return next(name === "@t3tools/shared/remote" ? remote : name, context);
  },
});

async function echo(connection) {
  const body = "sealed-fixture";
  const stream = connection.http.request({
    ":authority": hostname,
    ":method": "POST",
    ":path": "/seen",
  });
  const response = once(stream, "response");
  stream.end(body);
  const [head] = await response;
  assert.equal(head[":status"], 200);
  let answer = "";
  for await (const chunk of stream) answer += chunk;
  const seen = JSON.parse(answer);
  assert.ok(seen.body === body && seen.headers["x-t3-relay-request"]);
}

async function close(connection) {
  const closed = once(connection.http, "close");
  connection.http.destroy();
  await closed;
}

async function gatewayTest(options, port) {
  const { openSealedGateway } = await import(file("apps/desktop/src/sealed/sealedGateway.ts"));
  const { WebSocket } = createRequire(file("apps/desktop/src/sealed/sealedGateway.ts"))("ws");
  const changes = new EventEmitter();
  const active = new Set();
  let direct = 0;
  let relayed = 0;
  subscribe("net.client.socket", ({ socket }) => {
    socket.once("connect", () => {
      if (![port, Number(relay)].includes(socket.remotePort)) return;
      if (socket.remotePort === port) direct++;
      else relayed++;
      active.add(socket);
      socket.once("close", () => {
        active.delete(socket);
        changes.emit("changed");
      });
      changes.emit("changed");
    });
  });
  const until = async (done) => {
    while (!done()) await once(changes, "changed");
  };
  const saved = [];
  const gateway = await openSealedGateway({
    ...options,
    addresses: {
      get: () => [],
      put(addresses) {
        saved.push(...addresses);
        return false;
      },
    },
  });
  try {
    phase = "gateway promotion";
    await gateway.open();
    const allOn = (port) => active.size === 2 && [...active].every((s) => s.remotePort === port);
    await until(() => allOn(port));
    assert.ok(relayed >= 2);
    assert.equal(active.size, 2);
    assert.equal(saved.length, 0);
    phase = "gateway HTTP";
    const url = local + ":" + gateway.port;
    const body = "synthetic".repeat(400);
    const response = await fetch("http://" + url + "/seen", { method: "POST", body });
    assert.equal(response.status, 200);
    assert.ok((await response.json()).body === body);
    phase = "gateway WebSocket";
    const ws = new WebSocket("ws://" + url + "/ws");
    try {
      await once(ws, "open");
      const reply = once(ws, "message");
      ws.send(body);
      assert.ok((await reply)[0].toString() === body);
    } finally {
      ws.terminate();
    }
    assert.equal(saved.length, 0);
    assert.ok(allOn(port));
    console.error("gateway: direct HTTP and WebSocket echoes; temporary addresses saved=0");
    // Lose just this gateway's two test connections. The listener is still
    // reachable, so a stale redial on the other network would actually work.
    phase = "new network";
    here = elsewhere;
    const before = direct;
    for (const socket of active) socket.destroy();
    await until(() => active.size === 0);
    const again = await fetch("http://" + url + "/seen");
    assert.equal(again.status, 200);
    assert.equal((await again.json()).method, "GET");
    await until(() => allOn(Number(relay)));
    assert.equal(direct, before);
    assert.equal(saved.length, 0);
    console.error("gateway: network changed, both lanes back on relay, stale connections=0");
  } finally {
    gateway.close();
  }
  phase = "gateway cleanup";
  await until(() => active.size === 0);
  console.error("gateway: relay sockets=" + relayed + " direct sockets=" + direct + " open=0");
}

async function run() {
  const { readSealedPairingLink } = await import(remote);
  const { generateAppKey, openSealedConnection } = await import(
    file("apps/desktop/src/sealed/sealedConnection.ts")
  );
  const { openBestWay, openDirectWay } = await import(file("apps/desktop/src/sealed/sealedWays.ts"));
  const link = readSealedPairingLink(readFileSync(0, "utf8") + "#token=test");
  assert.ok(link && !link.machine.direct);
  const machine = { ...link.machine, hostname: hostname + ":" + relay };
  assert.ok(link.machine.hostname === hostname || link.machine.hostname === machine.hostname);
  const options = { machine, appKey: generateAppKey() };
  const fresh = { ...options, invite: { secret: link.secret, name: "synthetic" } };
  phase = "relay";
  if (mode === "ask") here = elsewhere;
  const first = await openSealedConnection(fresh);
  const said = await first.welcomed;
  assert.deepEqual(said.direct, []);
  assert.ok(!said.passing);
  await echo(first);
  await close(first);
  if (mode === "previous") {
    console.error("previous: sealed relay echo, no direct offer");
    return 0;
  }
  if (mode === "default") {
    phase = "listener cleanup";
    const probe = net.connect(Number(stale), local);
    await assert.rejects(once(probe, "connect"), { code: "ECONNREFUSED" });
    phase = "fallback";
    const way = await openBestWay(options, [local + ":" + stale], () => assert.fail());
    assert.equal(way.direct, false);
    assert.deepEqual((await way.connection.welcomed).direct, []);
    await echo(way.connection);
    await close(way.connection);
    console.error("default: stopped port refused, sealed relay fallback echo, no direct offer");
    return 0;
  }
  assert.equal(mode, "ask");
  console.error("ask: other network stayed on sealed relay");
  phase = "same network";
  here = local;
  const byRelay = await openSealedConnection(options);
  const offer = await byRelay.welcomed;
  assert.equal(offer.passing, true);
  assert.equal(offer.direct.length, 1);
  assert.match(offer.direct[0], /^127\.0\.0\.1:\d+$/);
  const port = Number(offer.direct[0].split(":")[1]);
  await echo(byRelay);
  phase = "direct";
  const way = await openDirectWay(options, offer.direct);
  assert.equal(way.direct, true);
  const direct = await way.connection.welcomed;
  assert.ok(!direct.passing && !direct.direct.length);
  await echo(way.connection);
  await close(way.connection);
  await close(byRelay);
  console.error("ask: passing offer, sealed relay and direct TCP echoes, no recursive offer");
  await gatewayTest(options, port);
  return port;
}

const deadline = setTimeout(() => {
  console.error(mode, phase, "deadline");
  process.exit(1);
}, 18_000);
try {
  const port = await run();
  console.log(port);
} catch (error) {
  // Never dump an invitation, request, body, key or ticket, even on a failed check.
  console.error(mode, phase, error.name, error.code ?? error.failure ?? "", error.cause?.code ?? "",
    error.stack?.split("\n").find((s) => s.includes("sealed-client.mjs:"))?.trim() ?? "");
  process.exitCode = 1;
} finally {
  clearTimeout(deadline);
}
