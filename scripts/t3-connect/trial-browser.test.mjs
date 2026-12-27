import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { test } from "node:test";
import { runInNewContext } from "node:vm";

import { allowed, isConnect, observeOpen, outcome, verifyFirst, verifyOpen, verifyStartup, watchOpen } from "./trial-browser.mjs";

const web = "http://localhost:47000";
const relay = new URL("https://home.t3-connect.test:47001");
const device = "001122334455abcd--home.t3-connect.test:47001";

test("Open requires a subsequent socket and one verified opted-in mint in both return modes", () => {
  const machine = { down: 1, unreachable: 0, prepared: 1, verified: 1 };
  const open = {
    requests: 1, status: 200, connecting: true, flashed: false,
    relayAgeMs: 1250, responseMs: 400, socketMs: 450, connectedMs: 500,
  };
  for (const deviceReturn of [false, true]) {
    verifyStartup(open, { deviceReturn });
    const options = { deviceReturn, waitForReady: true, hold: true };
    const check = (change = {}) => {
      const evidence = { ...open, machine, ...change };
      verifyFirst(evidence, options);
      verifyStartup(evidence, options);
    };
    check();
    assert.throws(() => check({ socketMs: null }), /WebSocket/u);
    assert.throws(() => check({ socketMs: 300 }), /WebSocket/u);
    assert.throws(() => check({ machine: { ...machine, prepared: 2 } }), /prepared mint/u);
    assert.throws(() => check({ machine: { ...machine, verified: 0 } }), /verified mint/u);
    assert.throws(() => check({ machine: { ...machine, down: 0 } }), /probed offline/u);
    if (deviceReturn) assert.throws(() => check({ relayAgeMs: 900 }), /startup grace/u);
  }
});

test("the held control requires the first POST to report a down tunnel before release", () => {
  const first = { status: 502, reason: "endpoint_request_failed", failure: "tunnel_down", relayAgeMs: 1000 };
  for (const deviceReturn of [false, true]) {
    const options = { deviceReturn, hold: true, waitForReady: false };
    const check = (change = {}) => verifyFirst({ ...first, ...change }, options);
    check();
    for (const status of [0, 200, 504]) assert.throws(() => check({ status }), /502/u);
    assert.throws(() => check({ reason: undefined }), /endpoint_request_failed/u);
    assert.throws(() => check({ failure: "origin_unreachable" }), /tunnel_down/u);
    if (deviceReturn) assert.throws(() => check({ relayAgeMs: 999 }), /startup grace/u);
    assert.throws(() => verifyStartup({ ...first, connectedMs: 800 }, options), /first connect/u);
  }
});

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
  const first = { requests: 1, status: 200, connecting: true, flashed: false, connectedMs: 510 };
  verifyOpen(first);
  assert.throws(() => verifyOpen({ ...first, ...flags }), /flashed/u);
  assert.throws(() => verifyOpen({ ...first, requests: 2 }), /only one/u);
  assert.throws(() => verifyOpen({ ...first, status: 502 }), /first connect/u);
  assert.throws(() => verifyOpen({ ...first, connecting: false }), /connecting state/u);
  assert.throws(() => verifyOpen({ ...first, connectedMs: null }), /never reached/u);
});

test("a retry which finishes first cannot replace the original 502", async () => {
  const page = new EventEmitter();
  page.evaluateHandle = async () => ({
    evaluate: async () => ({ connecting: true, flashed: true }),
    dispose: async () => {},
  });
  const trace = await observeOpen(page, relay);
  const request = (response) => ({
    url: () => relay.origin + "/v1/environments/example/connect",
    method: () => "POST",
    response,
  });
  page.emit("response", {
    url: () => relay.origin + "/v1/environments",
    request: () => ({ method: () => "GET" }),
    ok: () => true,
    json: async () => ({ environments: [{ cloudMachineId: "synthetic" }] }),
  });
  const original = Promise.withResolvers();
  page.emit("request", request(() => original.promise));
  page.emit("request", request(async () => ({ status: () => 200, ok: () => true })));
  original.resolve({
    status: () => 502, ok: () => false,
    json: async () => ({ reason: "endpoint_request_failed", endpointFailure: "tunnel_down" }),
  });
  const result = { ...await trace.firstAnswer(), ...await trace.stop(), connectedMs: 510 };
  assert.equal(result.status, 502);
  assert.equal(result.failure, "tunnel_down");
  assert.equal(result.requests, 2);
  assert.ok(Number.isFinite(result.linkedMs) && result.requestMs <= result.responseMs);
  assert.throws(() => verifyOpen(result), /first connect/u);
  assert.equal(page.listenerCount("request") + page.listenerCount("response"), 0);
});
