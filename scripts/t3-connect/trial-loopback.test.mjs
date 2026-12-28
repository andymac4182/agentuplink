import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { createServer } from "node:http";
import { test } from "node:test";
import { connectorGate } from "./trial-gate.mjs";
import { attach, listenerArgs } from "./trial-loopback.mjs";

test("the networkless guest reaches exactly the three local fixtures over its stdio", { timeout: 5000 }, async (t) => {
  const ports = {};
  for (const name of ["relay", "connector", "git"]) {
    const server = createServer(async (request, response) => {
      let count = 0;
      for await (const chunk of request) count += chunk.length;
      response.end(name + "-" + count);
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    t.after(() => { server.closeAllConnections(); server.close(); });
    ports[name] = server.address().port;
  }
  const child = spawn(process.execPath, listenerArgs({ relay: 0, connector: 0, git: 0 }), {
    stdio: ["pipe", "pipe", "inherit"],
  });
  t.after(() => child.kill());
  const counts = { down: 0, valid: true, matched: true };
  const connector = connectorGate({ waitForReady: true, counters: () => counts });
  t.after(() => connector.close());
  const blocked = Promise.withResolvers();
  const { listeners, close } = await attach(child, ports, {
    wait(stream) {
      const pending = connector.wait(stream);
      blocked.resolve();
      return pending;
    },
  });
  t.after(close);
  const post = async (name) => {
    const answer = await fetch("http://127.0.0.1:" + listeners[name], {
      method: "POST", body: "x".repeat(110_000), signal: AbortSignal.timeout(2000),
    });
    assert.equal(await answer.text(), name + "-110000");
  };
  let connected = false;
  const waiting = post("connector").then(() => { connected = true; });
  await Promise.all([blocked.promise, ...["relay", "git", "relay"].map(post)]);
  assert.equal(connected, false, "link and checkout do not imply a ready connector");
  assert.ok(Number.isFinite(connector.evidence().blocked));
  connector.observe({ started: 0, trace: {}, refresh: async () => true });
  counts.down++;
  assert.ok(await connector.logChanged());
  await waiting;
});
