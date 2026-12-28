// For public::sealed::paired_sealed_client only (docs/testing.md).
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { subscribe, unsubscribe } from "node:diagnostics_channel";
import dns from "node:dns";
import { once } from "node:events";
import { request } from "node:http";
import { createRequire, registerHooks, syncBuiltinESMExports } from "node:module";
import net from "node:net";
import os from "node:os";
import { join } from "node:path";
import { setImmediate as nextTurn } from "node:timers/promises";
import { pathToFileURL } from "node:url";
import { createInterface } from "node:readline";
import { expectRequestOn } from "./sealed-requests.mjs";

const [clients, variant, mode, relayPort, priorPort] = process.argv.slice(2);
const relay = Number(relayPort);
const flag = process.env.T3CODE_SEALED_DIRECT_ON_REQUEST;
const candidate = variant === "candidate";
const input = mode === "check"
  ? null
  : createInterface({ input: process.stdin })[Symbol.asyncIterator]();
const local = "127.0.0.1";
const hostname = "app--home.t3.test";
const elsewhere = "203.0.113.10";
let here = local;
let phase = "load";
let changed;

// Expose only a synthetic interface. A read after a move, before any new
// gateway request, lets the negative cases wait for the actual watcher.
os.networkInterfaces = () => {
  changed?.();
  return { test: [{ address: here, internal: false }] };
};
const lookup = dns.lookup;
dns.lookup = (host, ...args) => {
  assert.ok(host === hostname || host === local);
  return lookup(local, ...args);
};
syncBuiltinESMExports();
const file = (name) => pathToFileURL(join(clients, variant, name)).href;
const remote = file("packages/shared/src/remote.ts");
const sealed = (name) => file("apps/desktop/src/sealed/" + name + ".ts");
const observer = new URL("./sealed-observer.mjs", import.meta.url).href;
registerHooks({
  resolve(name, context, next) {
    if (name === "@t3tools/shared/remote") return next(remote, context);
    if (name === "fixture:connection") return next(sealed("sealedConnection"), context);
    if (
      name === "./sealedConnection.ts" &&
      [sealed("sealedGateway"), sealed("sealedWays")].includes(context.parentURL)
    ) {
      return next(observer, context);
    }
    return next(name, context);
  },
});
const { changes, openings } = await import(observer);

function noOffer(said) {
  assert.ok(!said.passing);
  assert.deepEqual(said.direct ?? [], []);
}

// A standalone connection has no gateway to supply the hello callback.
// Gateway cases always exercise the client's own opt-in and network logic.
function standalone(options) {
  if (!candidate || flag !== "1") return options;
  return {
    ...options,
    onRelayHello() {
      const network = { here: [here], signal: new AbortController().signal };
      return { network, order: 1, request: { here: network.here, expiresAt: Date.now() + 30_000 } };
    },
  };
}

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

const uploadPath = (id) => "/paired-upload/" + variant + "-" + id;

// The origin acknowledges the first six bytes through the Rust parent.
// Keep the body incomplete until the specific network transition under test.
async function beginUpload(url, id) {
  const upload = request("http://" + url + uploadPath(id), {
    method: "POST",
    agent: false,
    headers: { "content-length": 11 },
  });
  const response = once(upload, "response");
  response.catch(() => {});
  upload.write("before");
  assert.equal((await input.next()).value, "upload-started");
  return { upload, response };
}

async function until(done) {
  while (!done()) await once(changes, "changed");
}

const relays = () => openings.filter((item) => !item.direct);
const directs = () => openings.filter((item) => item.direct);
const ready = (item) => item.offer && item.admitted;
const hint = (attempt, expected) => {
  if (!candidate) return;
  assert.ok(attempt.hello);
  assert.deepEqual(attempt.hints, flag === "1" ? [expected] : undefined);
};

async function watchPromotion({ url, connect, active, on, port }) {
  phase = "start relay streams";
  await until(() => on(relay) === 2 && relays().filter(ready).length === 2);
  const initial = relays().filter(ready);
  const old = await expectRequestOn(initial, "/ws", connect);
  await message(old, "first-relay-frame");
  const { upload, response } = await expectRequestOn(initial, uploadPath("watch"),
    () => beginUpload(url, "watch"));
  const original = [...active];
  assert.equal(original.length, 2);
  for (const entry of relays()) {
    noOffer(entry.offer);
    hint(entry, elsewhere);
  }
  assert.equal(directs().length, 0);
  const before = relays().length;
  phase = "watcher promotion";
  here = local;
  // No requests, faults or explicit discovery calls after the move. Observe
  // a separate relay welcome, two direct welcomes with HTTP/2 SETTINGS, and
  // the discovery socket closing while both old carriers remain.
  await until(() =>
    relays().slice(before).some((entry) => entry.offer?.passing) &&
    directs().filter(ready).length === 2 && on(port) === 2 && active.size === 4
  );
  assert.equal(relays().length, before + 1);
  const discovery = relays()[before];
  hint(discovery, local);
  assert.deepEqual(discovery.offer.direct, [local + ":" + port]);
  assert.ok(original.every((s) => active.has(s)));
  console.error(variant, "watch: discovery welcome=1 direct welcomes with SETTINGS=2 old relay=2");
  phase = "drain old streams";
  const promoted = directs().filter(ready);
  const fresh = await expectRequestOn(promoted, "/ws", connect);
  await message(fresh, "first-direct-frame");
  await expectRequestOn(promoted, "/seen", () => post(url, "new-request"));
  await message(old, "still-on-relay");
  upload.end("after");
  const [answer] = await response;
  assert.equal(answer.statusCode, 200);
  let digest = "";
  for await (const chunk of answer) digest += chunk;
  assert.ok(digest === createHash("sha256").update("beforeafter").digest("base64url"));
  await until(() => active.size === 3 && on(port) === 2);
  await message(old, "last-relay-frame");
  old.terminate();
  await until(() => active.size === 2 && on(port) === 2);
  await message(fresh, "still-on-direct");
  await post(url, "direct-only");
  assert.equal(on(port), 2);
  assert.equal(active.size, 2);
  console.error(variant, "watch: upload digest matched, old lanes drained separately, new echoes direct");
}

async function fallback({ url, connect, active, allOn, port }) {
  phase = "gateway promotion";
  await until(() => allOn(port) && directs().filter(ready).length === 2);
  assert.ok(relays().length >= 2);
  await post(url, "synthetic".repeat(400));
  const ws = await connect();
  await message(ws, "before-fallback");
  const { upload, response } = await expectRequestOn(directs().filter(ready), uploadPath("loss"),
    () => beginUpload(url, "loss"));
  assert.ok(allOn(port));
  phase = "forced loss";
  const closed = once(ws, "close");
  const before = directs().length;
  const lost = [...active];
  here = elsewhere;
  for (const socket of lost) socket.destroy();
  await until(() => lost.every((socket) => !active.has(socket)));
  await closed;
  // This POST was already submitted. The origin must see one interruption
  // and no retry. Only a fresh request and WebSocket should succeed.
  const [failure] = await response;
  assert.equal(failure.statusCode, 502);
  failure.resume();
  upload.destroy();
  phase = "fresh fallback echoes";
  const again = await fetch("http://" + url + "/seen");
  assert.equal(again.status, 200);
  assert.equal((await again.json()).method, "GET");
  const recovered = await connect();
  await message(recovered, "after-fallback");
  await until(() => allOn(relay));
  assert.equal(directs().length, before);
  console.error(variant, "loss: POST failed, relay GET and new WebSocket echoed, stale direct attempts=0");
}

async function relayOnly({ url, connect, active, allOn }, move) {
  phase = "relay only";
  await until(() => allOn(relay) && relays().filter(ready).length === 2);
  const ws = await connect();
  await message(ws, "relay-start");
  await post(url, "relay-start");
  const original = [...active];
  if (move) {
    phase = "opt-out network change";
    const read = Promise.withResolvers();
    changed = read.resolve;
    here = elsewhere;
    await read.promise;
    changed = undefined;
    await nextTurn();
  }
  await post(url, "relay-after");
  await message(ws, "relay-after");
  assert.ok(allOn(relay) && original.every((socket) => active.has(socket)));
  assert.equal(directs().length, 0);
  assert.equal(relays().length, 2);
  for (const entry of relays()) {
    hint(entry, local);
    noOffer(entry.offer);
  }
  console.error(variant, move ? "no hints or discovery across move" : "direct disabled, no offer",
    "flag=" + (flag ?? "unset"), "relay HTTP and WebSocket echoed");
}

async function gatewayTest(options, port, scenario) {
  phase = "gateway open";
  const module = sealed("sealedGateway");
  const { openSealedGateway } = await import(module);
  const { WebSocket } = createRequire(module)("ws");
  openings.length = 0;
  const active = new Set();
  const on = (where) => [...active].filter((s) => s.remotePort === where).length;
  const allOn = (where) => active.size === 2 && on(where) === 2;
  const track = ({ socket }) => {
    socket.once("connect", () => {
      if (![port, relay].includes(socket.remotePort)) return;
      active.add(socket);
      socket.once("close", () => {
        active.delete(socket);
        changes.emit("changed");
      });
      changes.emit("changed");
    });
  };
  let saved = 0;
  const gateway = await openSealedGateway({
    ...options,
    addresses: {
      get: () => [],
      put(addresses) {
        saved += addresses.length;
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
  subscribe("net.client.socket", track);
  try {
    await gateway.open();
    await scenario({ url, connect, active, on, allOn, port });
  } finally {
    for (const ws of sockets) {
      if (ws.readyState !== WebSocket.CLOSED) {
        const ended = once(ws, "close");
        ws.terminate();
        await ended;
      }
    }
    gateway.close();
    unsubscribe("net.client.socket", track);
  }
  phase = "gateway cleanup";
  await until(() => active.size === 0);
  assert.equal(saved, 0);
  console.error(variant, mode, "relay opens=" + relays().length, "direct opens=" + directs().length,
    "saved=0 open=0");
}

async function refused(port) {
  assert.ok(port > 0);
  const probe = net.connect(port, local);
  await assert.rejects(once(probe, "connect"), { code: "ECONNREFUSED" });
}

async function run() {
  const { readSealedPairingLink } = await import(remote);
  const { generateAppKey, openSealedConnection } = await import(sealed("sealedConnection"));
  const { openBestWay, openDirectWay } = await import(sealed("sealedWays"));
  if (mode === "check") {
    for (const fn of [generateAppKey, openSealedConnection, openBestWay, openDirectWay, readSealedPairingLink]) {
      assert.equal(typeof fn, "function");
    }
    if (variant !== "previous") {
      const { openSealedGateway } = await import(sealed("sealedGateway"));
      assert.equal(typeof openSealedGateway, "function");
    }
    console.error(variant, "module imports passed");
    return;
  }

  const enabled = candidate && ["ask", "watch"].includes(mode);
  const expected = mode === "zero" ? "0" : enabled ? "1" : undefined;
  assert.equal(flag, expected);
  const link = readSealedPairingLink((await input.next()).value + "#token=test");
  assert.ok(link && !link.machine.direct);
  const machine = { ...link.machine, hostname: hostname + ":" + relay };
  assert.ok(link.machine.hostname === hostname || link.machine.hostname === machine.hostname);
  const options = { machine, appKey: generateAppKey() };
  const fresh = { ...options, invite: { secret: link.secret, name: "synthetic" } };
  phase = "relay";
  if (mode === "ask" || mode === "watch") here = elsewhere;
  const first = await openSealedConnection(standalone(fresh));
  noOffer(await first.welcomed);
  await echo(first);
  phase = "first close";
  await close(first);
  if (variant === "previous") {
    console.error("previous: sealed relay echo, no direct offer");
    return 0;
  }
  if (mode === "unset" || mode === "zero") {
    await gatewayTest(options, 0, (state) => relayOnly(state, true));
    return 0;
  }
  if (mode === "disabled") {
    await refused(Number(priorPort));
    await gatewayTest(options, 0, relayOnly);
    return 0;
  }
  if (mode === "watch") {
    await gatewayTest(options, Number(priorPort), watchPromotion);
    phase = "connector restart";
    console.log("restart");
    assert.equal((await input.next()).value, "restarted");
    // Retain this app key in memory. Do not supply another invitation.
    phase = "listener cleanup";
    await refused(Number(priorPort));
    phase = "fallback";
    const way = await openBestWay(standalone(options), [local + ":" + priorPort], () => assert.fail());
    assert.equal(way.direct, false);
    noOffer(await way.connection.welcomed);
    await echo(way.connection);
    await close(way.connection);
    await gatewayTest(options, 0, relayOnly);
    console.error(variant, "restart: old port refused, same approved key, no direct offer");
    return 0;
  }
  assert.equal(mode, "ask");
  phase = "same network";
  here = local;
  const byRelay = await openSealedConnection(standalone(options));
  const offer = await byRelay.welcomed;
  assert.equal(offer.passing, true);
  assert.equal(offer.direct?.length, 1);
  assert.match(offer.direct[0], /^127\.0\.0\.1:\d+$/);
  const port = Number(offer.direct[0].split(":")[1]);
  await echo(byRelay);
  phase = "direct";
  const way = await openDirectWay(options, offer.direct);
  assert.equal(way.direct, true);
  noOffer(await way.connection.welcomed);
  await echo(way.connection);
  phase = "direct close";
  await close(way.connection);
  phase = "relay close";
  await close(byRelay);
  console.error(variant, "ask: other network stayed on relay, same network direct echo, no recursive offer");
  await gatewayTest(options, port, fallback);
  return port;
}

const deadline = setTimeout(() => {
  console.error(variant, mode, phase, "deadline", process.getActiveResourcesInfo());
  process.exit(1);
}, 18_000);
try {
  const port = await run();
  if (port !== undefined) console.log(port);
  phase = "process exit";
} catch (error) {
  // Never dump an invitation, request, body, key or ticket, even on a failed check.
  console.error(variant, mode, phase, error.name, error.code ?? error.failure ?? "", error.cause?.code ?? "",
    error.stack?.split("\n").find((s) => s.includes("sealed-client.mjs:"))?.trim() ?? "");
  process.exitCode = 1;
} finally {
  // Let Node exit naturally. Any remaining referenced work must still fail.
  deadline.unref();
}
