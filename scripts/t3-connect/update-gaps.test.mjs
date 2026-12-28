import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import test from "node:test";

import { holdForRelay } from "./stack.mjs";
import { longestSilence, reconnectContext } from "./update-gaps.mjs";

const gap = (samples) => longestSilence(samples, 8_500, 10_000, 15_000);

test("no answers bound the outage by the entire observation window", () => {
  assert.deepEqual(gap([]), { from: -1.5, to: 5, seconds: 6.5, lowerBound: true });
});

test("a missing recovery or baseline cannot look like zero silence", () => {
  assert.deepEqual(gap([9_750]), { from: -0.25, to: 5, seconds: 5.25, lowerBound: true });
  assert.deepEqual(gap([14_000, 14_500]), { from: -1.5, to: 4, seconds: 5.5, lowerBound: true });
});

test("a success on a window boundary counts as observed", () => {
  assert.deepEqual(gap([8_500, 15_000]), { from: -1.5, to: 5, seconds: 6.5, lowerBound: false });
});

test("a fully observed gap still uses consecutive successes", () => {
  assert.deepEqual(gap([8_750, 9_750, 13_000, 14_500]), { from: -0.25, to: 3, seconds: 3.25, lowerBound: false });
});

test("only a reconnect behind the test listener is labelled as held", () => {
  assert.deepEqual(reconnectContext({ held: true }), { measurement: "reconnect", heldByTestListener: true });
  assert.equal(reconnectContext({ held: false }).heldByTestListener, false);
  assert.equal(reconnectContext({ held: true, cluster: "fixture" }).heldByTestListener, false);
});

class Socket extends EventEmitter {
  destroyed = false;

  pipe(other) {
    return other;
  }

  destroy() {
    if (this.destroyed) return;
    this.destroyed = true;
    this.emit("close");
  }
}

function heldSockets(client) {
  const sockets = [];
  holdForRelay(client, () => {
    const socket = new Socket();
    sockets.push(socket);
    return socket;
  });
  return sockets;
}

test("a cancelled listener request leaves neither a delayed dial nor a live socket", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  for (const refused of [false, true]) {
    const client = new Socket();
    const sockets = heldSockets(client);
    if (refused) sockets[0].emit("error", new Error("not listening"));
    client.destroy();
    t.mock.timers.tick(40);
    assert.equal(sockets.length, 1);
    assert.ok(sockets[0].destroyed);
  }
});

test("the listener retries refusals but never redials after handoff", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const client = new Socket();
  const sockets = heldSockets(client);
  sockets[0].emit("error", new Error("not listening"));
  t.mock.timers.tick(20);
  assert.equal(sockets.length, 2);
  sockets[1].emit("connect");
  sockets[1].emit("error", new Error("reset after handoff"));
  t.mock.timers.tick(40);
  assert.ok(client.destroyed);
  assert.equal(sockets.length, 2);
});

test("a listener that never reaches its upstream drops the client after the retry limit", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const client = new Socket();
  const sockets = heldSockets(client);
  for (let attempt = 0; attempt <= 1_500; attempt += 1) {
    assert.equal(client.listenerCount("close"), 1);
    sockets[attempt].emit("error", new Error("not listening"));
    t.mock.timers.tick(20);
  }
  assert.ok(client.destroyed);
  assert.equal(sockets.length, 1_501);
  assert.ok(sockets.every((socket) => socket.destroyed));
});
