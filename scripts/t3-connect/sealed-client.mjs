// For public::sealed::paired_sealed_client only (docs/testing.md). Run the fork's
// desktop connection and gateway without Electron or a T3 account.
import assert from "node:assert/strict";
import { subscribe } from "node:diagnostics_channel";
import dns from "node:dns";
import { EventEmitter, once } from "node:events";
import { request } from "node:http";
import { createRequire, registerHooks, syncBuiltinESMExports } from "node:module";
import net from "node:net";
import os from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";

const [clients, mode, relay, priorPort] = process.argv.slice(2);
const input = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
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
  // The body can finish before HTTP/2 releases the stream.
  const drained = once(stream, "close");
  drained.catch(() => {});
  stream.end(body);
  const [head] = await response;
  assert.equal(head[":status"], 200);
  let answer = "";
  for await (const chunk of stream) answer += chunk;
  await drained;
  const seen = JSON.parse(answer);
  assert.ok(seen.body === body && seen.headers["x-t3-relay-request"]);
}

async function close(connection) {
  const closed = once(connection.http, "close");
  connection.http.close();
  await closed;
}

async function post(url, body) {
  const response = await fetch("http://" + url + "/seen", { method: "POST", body });
  assert.equal(response.status, 200);
  assert.ok((await response.json()).body === body);
}

async function message(socket, body) {
  const reply = once(socket, "message");
  socket.send(body);
  assert.ok((await reply)[0].toString() === body);
}

// Keep an upload and a WebSocket on the relay until the real network watcher
// has independently requested and learned a direct way for both new lanes.
async function watchPromotion(url, connect, until, active, on, port, welcomes) {
  phase = "start relay streams";
  await until(() => on(Number(relay)) === 2 && welcomes() >= 2);
  const old = await connect();
  await message(old, "first-relay-frame");
  const upload = request("http://" + url + "/upload/promotion", {
    method: "POST",
    headers: { "content-length": 11 },
  });
  const response = once(upload, "response");
  response.catch(() => {});
  upload.write("before");
  // The Rust origin has seen this request. Leave it unfinished during the move.
  assert.equal((await input.next()).value, "upload-started");
  const original = [...active];
  assert.equal(original.length, 2);
  const before = welcomes();
  phase = "watcher promotion";
  here = local;
  // No gateway calls or socket faults to induce the change. Wait for one
  // discovery welcome, both new welcomes and the discovery socket to close.
  await until(() => welcomes() >= before + 3 && on(port) === 2 && active.size === 4);
  assert.ok(original.every((s) => active.has(s)));
  phase = "drain old streams";
  const fresh = await connect();
  await message(fresh, "first-direct-frame");
  await post(url, "new-request");
  await message(old, "still-on-relay");
  upload.end("after");
  const [answer] = await response;
  assert.equal(answer.statusCode, 200);
  answer.resume();
  await once(answer, "end");
  await until(() => active.size === 3 && on(port) === 2);
  await message(old, "last-relay-frame");
  old.terminate();
  await until(() => active.size === 2 && on(port) === 2);
  // A new WebSocket attached to the retired lane would have kept it alive.
  await message(fresh, "still-on-direct");
  await post(url, "direct-only");
  assert.equal(on(port), 2);
  assert.equal(active.size, 2);
  console.error("watch: relay upload and WebSocket survived promotion, retired one at a time");
  console.error("watch: new HTTP and WebSocket echoes continued on direct only");
}

async function gatewayTest(options, port) {
  const module = file("apps/desktop/src/sealed/sealedGateway.ts");
  const { openSealedGateway } = await import(module);
  const { WebSocket } = createRequire(module)("ws");
  const changes = new EventEmitter();
  const active = new Set();
  const on = (where) => [...active].filter((s) => s.remotePort === where).length;
  const allOn = (where) => active.size === 2 && on(where) === 2;
  let direct = 0;
  let relayed = 0;
  let welcomes = 0;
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
        // The gateway reports its remembered addresses after each welcome.
        welcomes++;
        changes.emit("changed");
        return false;
      },
    },
  });
  const url = local + ":" + gateway.port;
  const sockets = new Set();
  const connect = async () => {
    const ws = new WebSocket("ws://" + url + "/ws");
    sockets.add(ws);
    await once(ws, "open");
    return ws;
  };
  const fallback = async () => {
    phase = "gateway promotion";
    await until(() => allOn(port));
    assert.ok(relayed >= 2);
    phase = "gateway HTTP";
    await post(url, "synthetic".repeat(400));
    phase = "gateway WebSocket";
    const ws = await connect();
    await message(ws, "before-fallback");
    ws.terminate();
    assert.equal(saved.length, 0);
    assert.ok(allOn(port));
    console.error("gateway: direct HTTP and WebSocket echoes; temporary addresses saved=0");
    // Lose just this gateway's two test connections. The listener is still
    // reachable, so a stale redial on the other network would actually work.
    phase = "new network";
    here = elsewhere;
    const before = direct;
    const lost = [...active];
    for (const socket of lost) socket.destroy();
    await until(() => lost.every((socket) => !active.has(socket)));
    const again = await fetch("http://" + url + "/seen");
    assert.equal(again.status, 200);
    assert.equal((await again.json()).method, "GET");
    phase = "fallback WebSocket";
    const recovered = await connect();
    await message(recovered, "after-fallback");
    await until(() => allOn(Number(relay)));
    assert.equal(direct, before);
    console.error("gateway: relay GET and fresh WebSocket echo after loss, stale connections=0");
  };
  try {
    phase = "gateway open";
    await gateway.open();
    if (mode === "watch") {
      await watchPromotion(url, connect, until, active, on, port, () => welcomes);
    } else {
      await fallback();
    }
  } finally {
    for (const ws of sockets) {
      if (ws.readyState !== WebSocket.CLOSED) {
        const ended = once(ws, "close");
        ws.terminate();
        await ended;
      }
    }
    gateway.close();
  }
  phase = "gateway cleanup";
  await until(() => active.size === 0);
  assert.equal(saved.length, 0);
  console.error(mode, "relay sockets=" + relayed + " direct sockets=" + direct + " saved=0 open=0");
}

async function run() {
  const { readSealedPairingLink } = await import(remote);
  const { generateAppKey, openSealedConnection } = await import(
    file("apps/desktop/src/sealed/sealedConnection.ts")
  );
  const { openBestWay, openDirectWay } = await import(file("apps/desktop/src/sealed/sealedWays.ts"));
  const link = readSealedPairingLink((await input.next()).value + "#token=test");
  assert.ok(link && !link.machine.direct);
  const machine = { ...link.machine, hostname: hostname + ":" + relay };
  assert.ok(link.machine.hostname === hostname || link.machine.hostname === machine.hostname);
  const options = { machine, appKey: generateAppKey() };
  const fresh = { ...options, invite: { secret: link.secret, name: "synthetic" } };
  phase = "relay";
  if (mode === "ask" || mode === "watch") here = elsewhere;
  const first = await openSealedConnection(fresh);
  const said = await first.welcomed;
  assert.deepEqual(said.direct, []);
  assert.ok(!said.passing);
  await echo(first);
  phase = "first close";
  await close(first);
  if (mode === "previous") {
    console.error("previous: sealed relay echo, no direct offer");
    return 0;
  }
  if (mode === "watch") {
    await gatewayTest(options, Number(priorPort));
    phase = "connector restart";
    console.log("restart");
    assert.equal((await input.next()).value, "restarted");
    // Reuse this app key with no invitation after the connector restarts.
    phase = "listener cleanup";
    const probe = net.connect(Number(priorPort), local);
    await assert.rejects(once(probe, "connect"), { code: "ECONNREFUSED" });
    phase = "fallback";
    const way = await openBestWay(options, [local + ":" + priorPort], () => assert.fail());
    assert.equal(way.direct, false);
    const restarted = await way.connection.welcomed;
    assert.deepEqual(restarted.direct, []);
    assert.ok(!restarted.passing);
    await echo(way.connection);
    await close(way.connection);
    console.error("default: old port refused, same approved key, relay echo, no direct offer");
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
  phase = "direct welcome";
  const direct = await way.connection.welcomed;
  assert.ok(!direct.passing && !direct.direct.length);
  phase = "direct echo";
  await echo(way.connection);
  phase = "direct close";
  await close(way.connection);
  phase = "relay close";
  await close(byRelay);
  console.error("ask: passing offer, sealed relay and direct TCP echoes, no recursive offer");
  await gatewayTest(options, port);
  return port;
}

const deadline = setTimeout(() => {
  console.error(mode, phase, "deadline", process.getActiveResourcesInfo());
  process.exit(1);
}, 18_000);
try {
  const port = await run();
  console.log(port);
  phase = "process exit";
} catch (error) {
  // Never dump an invitation, request, body, key or ticket, even on a failed check.
  console.error(mode, phase, error.name, error.code ?? error.failure ?? "", error.cause?.code ?? "",
    error.stack?.split("\n").find((s) => s.includes("sealed-client.mjs:"))?.trim() ?? "");
  process.exitCode = 1;
} finally {
  // Let Node exit naturally. Any remaining referenced work must still fail.
  deadline.unref();
}
