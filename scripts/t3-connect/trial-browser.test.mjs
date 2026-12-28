import assert from "node:assert/strict";
import { test } from "node:test";

import { allowed, verifyFirst, verifyStartup } from "./trial-browser.mjs";
import { isConnect, outcome } from "./trial-open.mjs";

const web = "http://localhost:47000";
const relay = new URL("https://home.t3-connect.test:47001");
const device = "001122334455abcd--home.t3-connect.test:47001";

const selected = {
  selection: "matched", overflow: false, unmatchedRequests: 0, beforeOpen: 0, openedMs: 200, requestMs: 300, linkBeforePost: true,
};

test("Open requires a subsequent socket and one verified opted-in mint in both return modes", () => {
  const machine = { down: 1, unreachable: 0, prepared: 1, verified: 1, matched: true, valid: true, ordered: true, atReply: true };
  const open = {
    ...selected, replyMatches: true, soleReplyAttempt: 1, firstFrameMs: 460, otherRequests: 0,
    firstHttp: { status: 200 }, credentialBeforeHttp: true, httpBeforeSocket: true, firstUi: "connected", uiOrdered: true,
    oneSocket: true, sockets: 1, retries: 0, bootstrap: { ordered: true },
    requests: 1, status: 200, connecting: true, flashed: false, currentConnected: true,
    relayAgeMs: 1250, responseMs: 400, socketMs: 450, connectedMs: 500,
  };
  for (const deviceReturn of [false, true]) {
    verifyStartup(open, { deviceReturn });
    const options = { deviceReturn, waitForReady: true, hold: true };
    const check = (change = {}) => {
      const evidence = { ...open, machine, routedRequests: 1, connector: { cause: "offline_probe", ordered: true }, ...change };
      verifyStartup(evidence, options);
    };
    check();
    assert.throws(() => check({ socketMs: null }), /WebSocket/u);
    assert.throws(() => check({ socketMs: 300 }), /WebSocket/u);
    assert.throws(() => check({ soleReplyAttempt: 2 }), /WebSocket/u);
    assert.throws(() => check({ otherRequests: 1 }), /ambiguous/u);
    for (const routedRequests of [undefined, 0, 2]) {
      assert.throws(() => check({ routedRequests }), /one routed/u);
    }
    for (const unmatchedRequests of [undefined, 1]) {
      assert.throws(() => check({ unmatchedRequests }), /unmatched/u);
    }
    assert.throws(() => check({ replyMatches: false }), /reply/u);
    assert.throws(() => check({ firstFrameMs: null }), /server frame/u);
    assert.throws(() => check({ requests: 2 }), /only one/u);
    assert.throws(() => check({ connecting: false }), /connecting state/u);
    assert.throws(() => check({ connectedMs: null }), /never reached/u);
    assert.throws(() => check({ firstHttp: null }), /first selected device HTTP/u);
    assert.throws(() => check({ credentialBeforeHttp: false }), /before the first device HTTP/u);
    assert.throws(() => check({ uiOrdered: false }), /out of order/u);
    assert.throws(() => check({ machine: { ...machine, prepared: 2 } }), /prepared mint/u);
    assert.throws(() => check({ machine: { ...machine, verified: 0 } }), /verified mint/u);
    assert.throws(() => check({ machine: { ...machine, down: 0 } }), /probed offline/u);
    assert.throws(() => check({ machine: { ...machine, partial: true } }), /incomplete/u);
    for (const key of ["matched", "valid", "ordered", "atReply"]) {
      assert.throws(() => check({ machine: { ...machine, [key]: false } }), /ordered Open trace/u);
    }
    assert.throws(() => check({ connector: undefined }), /fresh offline probe/u);
    assert.throws(() => check({ connector: { cause: "typed_502", ordered: true } }), /fresh offline probe/u);
    assert.throws(() => check({ connector: { cause: "offline_probe", ordered: false } }), /fresh offline probe/u);
    if (deviceReturn) assert.throws(() => check({ relayAgeMs: 900 }), /startup grace/u);
  }
});

test("the held control requires the first POST to report a down tunnel before release", () => {
  const first = {
    ...selected, status: 502, reason: "endpoint_request_failed", failure: "tunnel_down", relayAgeMs: 1000,
    code: "environment_endpoint_unavailable", typedTunnelDown: true, requests: 1, connectedMs: null,
  };
  for (const deviceReturn of [false, true]) {
    const options = { deviceReturn, hold: true, waitForReady: false };
    const check = (change = {}) => verifyFirst({ ...first, ...change }, options);
    check();
    assert.throws(() => check({ selection: "missing_or_ambiguous_link" }), /selection/u);
    assert.throws(() => check({ beforeOpen: 1 }), /before Open/u);
    assert.throws(() => check({ openedMs: 330 }), /Open click/u);
    assert.throws(() => check({ linkBeforePost: false }), /link/u);
    assert.throws(() => check({ overflow: true }), /overflow/u);
    for (const status of [0, 200, 504]) assert.throws(() => check({ status }), /502/u);
    assert.throws(() => check({ reason: undefined }), /endpoint_request_failed/u);
    assert.throws(() => check({ failure: "origin_unreachable" }), /tunnel_down/u);
    assert.throws(() => check({ code: "auth_invalid" }), /environment_endpoint_unavailable/u);
    assert.throws(() => check({ extraError: true }), /typed/u);
    assert.throws(() => check({ requests: 2 }), /another connect/u);
    assert.throws(() => check({ sockets: 1 }), /device traffic/u);
    if (deviceReturn) assert.throws(() => check({ relayAgeMs: 999 }), /startup grace/u);
    assert.throws(() => verifyStartup(first, options), /first connect/u);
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
  }), { status: 502, typedTunnelDown: false, reason: "endpoint_request_failed", failure: "tunnel_down" });
  assert.deepEqual(outcome(502, { reason: "omit", endpointFailure: "omit", endpointStatus: "omit" }),
    { status: 502, typedTunnelDown: false });
  assert.deepEqual(outcome(502, { endpointFailure: "invalid_response", endpointStatus: 503 }),
    { status: 502, typedTunnelDown: false, failure: "invalid_response", upstream: 503 });
  assert.deepEqual(outcome(200, null), { status: 200 });
});

test("endpoint and API deadlines have distinct redacted outcomes", () => {
  const extra = { traceId: "discard", message: "discard", credential: "discard", url: "discard" };
  const endpoint = "environment_endpoint_timed_out";
  const api = "relay_request_deadline_exceeded";
  assert.deepEqual(outcome(504, { ...extra, code: endpoint }), { status: 504, code: endpoint });
  assert.deepEqual(outcome(504, { ...extra, error: api }), { status: 504, code: api });
  assert.deepEqual(outcome(504, { code: api, error: endpoint }), { status: 504, extraError: true });
  assert.deepEqual(outcome(504, { ...extra, code: "discard", error: "discard" }), { status: 504, extraError: true });
});
