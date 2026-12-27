import assert from "node:assert/strict";
import { test } from "node:test";
import { runInNewContext } from "node:vm";

import { allowed, isConnect, outcome, verifyOpen, watchOpen } from "./trial-browser.mjs";

const web = "http://localhost:47000";
const relay = new URL("https://home.t3-connect.test:47001");
const device = "001122334455abcd--home.t3-connect.test:47001";

test("the browser accepts only the staged site and the test relay's origins", () => {
  assert.ok(allowed(web + "/settings/connections", web, relay));
  assert.ok(allowed(relay.href, web, relay));
  assert.ok(allowed("https://" + device, web, relay));
  assert.ok(allowed("wss://" + device, web, relay, true));
  for (const url of [
    "http://localhost:47002/", "https://other.test/", "http://" + device, "https://other.t3-connect.test:47001",
    "https://home.t3-connect.test:47002", "https://home.t3-connect.test.invalid:47001",
    "https://user@" + device,
  ]) assert.equal(allowed(url, web, relay), false);
  assert.equal(allowed("ws://" + device, web, relay, true), false);
  assert.equal(allowed("wss://localhost:47000", web, relay, true), false);
});

test("step 6 counts the relay POSTs only and records a bounded diagnostic", () => {
  const path = "/v1/environments/example/connect";
  const request = (url, method = "POST") => isConnect({ url: () => url, method: () => method }, relay);
  assert.ok(request(relay.origin + path));
  assert.ok(!request(relay.origin + path, "OPTIONS"));
  assert.ok(!request(web + path));
  assert.ok(!request(relay.origin + "/v1/environments/example/status"));
  assert.ok(!request(relay.origin + path + "/another"));
  assert.deepEqual(outcome(502, {
    reason: "endpoint_request_failed", endpointFailure: "tunnel_down", message: "omit", traceId: "omit",
  }), { status: 502, reason: "endpoint_request_failed", failure: "tunnel_down" });
  assert.deepEqual(outcome(502, { reason: "omit", endpointFailure: "omit", endpointStatus: "omit" }), { status: 502 });
  assert.deepEqual(outcome(502, { endpointFailure: "invalid_response", endpointStatus: 503 }),
    { status: 502, failure: "invalid_response", upstream: 503 });
  assert.deepEqual(outcome(200, null), { status: 200 });
});

test("a same-frame error or a second connect fails even if Connected is visible", () => {
  // Playwright serializes this function into the page. Run the very same
  // function against a minimal DOM observer, without launching a browser.
  let emit;
  let stopped = false;
  const stop = runInNewContext("(" + watchOpen + ")()", {
    document: { body: {} },
    MutationObserver: class {
      constructor(callback) { emit = callback; }
      observe(_target, options) { assert.ok(options.characterDataOldValue && options.childList && options.subtree); }
      disconnect() { stopped = true; }
    },
  });
  const flash = "Relay could not reach the environment endpoint.";
  const node = (textContent) => ({ textContent });
  emit([{ type: "childList", addedNodes: [node("Connecting…")], removedNodes: [] }]);
  emit([{ type: "characterData", oldValue: flash, target: node("Connected") }]);
  const flags = stop();
  assert.ok(stopped && flags.connecting && flags.flashed);
  const first = { requests: 1, status: 200, connecting: true, flashed: false };
  verifyOpen(first);
  assert.throws(() => verifyOpen({ ...first, ...flags }), /flashed/u);
  assert.throws(() => verifyOpen({ ...first, requests: 2 }), /only one/u);
  assert.throws(() => verifyOpen({ ...first, status: 502 }), /first connect/u);
  assert.throws(() => verifyOpen({ ...first, connecting: false }), /connecting state/u);
});
