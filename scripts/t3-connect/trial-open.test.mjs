import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { test } from "node:test";
import { setImmediate as drain } from "node:timers/promises";
import { runInNewContext } from "node:vm";

import { verifyFirst, verifyOpen, verifyStartup } from "./trial-browser.mjs";
import { observeOpen, watchOpen } from "./trial-open.mjs";

const relay = new URL("https://home.t3-connect.test:47001");
const device = "001122334455abcd--home.t3-connect.test:47001";
const other = "998877665544abcd--home.t3-connect.test:47001";
const endpoint = (host) => ({ httpBaseUrl: "https://" + host + "/", wsBaseUrl: "wss://" + host + "/ws" });
const machine = { id: "private-machine", repository: "github.com/example/app" };
const running = { ...machine, state: "running", environmentId: "private env" };
const link = { cloudMachineId: machine.id, environmentId: running.environmentId, endpoint: endpoint(device) };
const success = { environmentId: running.environmentId, endpoint: endpoint(device), credential: "private-credential" };
const down = { code: "environment_endpoint_unavailable", reason: "endpoint_request_failed", endpointFailure: "tunnel_down" };
const click = { starts: 1, started: 100, opens: 1, opened: 130 };
const bounded = { timeout: 1000 };

test("the real click handler ignores untrusted and other-row events and catches a same-frame error", bounded, () => {
  let at = 100;
  let emit;
  let listener;
  let observing = false;
  const row = { contains: (element) => element.row === row };
  const button = (label, parentElement) => ({
    textContent: label, row: parentElement, parentElement, getAttribute: () => null,
  });
  const actions = button("Actions for example/app", row);
  const state = runInNewContext("(" + watchOpen + ")()", {
    performance: { timeOrigin: 10, now: () => at - 10 },
    document: {
      body: {},
      querySelectorAll: () => [actions],
      addEventListener: (type, fn, capture) => {
        assert.equal(type, "click");
        assert.ok(capture);
        listener = fn;
      },
      removeEventListener: (_type, fn) => { assert.equal(fn, listener); listener = undefined; },
    },
    MutationObserver: class {
      constructor(callback) { emit = callback; }
      observe(_target, options) { observing = options.characterDataOldValue && options.childList && options.subtree; }
      takeRecords() { return []; }
      disconnect() { observing = false; }
    },
  });
  const press = (label, parent, isTrusted = true) => listener({ isTrusted, target: { closest: () => button(label, parent) } });
  press("Start machine");
  press("Open", row, false);
  press("Open", {});
  assert.ok(!observing);
  at = 130;
  press("Open", row);
  at = 150;
  assert.deepEqual({ ...state.clicks() }, click);
  assert.ok(observing);
  emit([{ type: "childList", target: { row }, addedNodes: [{ textContent: "Connecting…" }], removedNodes: [] }]);
  emit([{ type: "characterData", oldValue: "Relay could not reach the environment endpoint.", target: { textContent: "Connected" } }]);
  const flags = state.stop();
  assert.ok(!observing && !listener && flags.connecting && flags.flashed);
  assert.throws(() => verifyOpen({ ...flags, requests: 1, status: 200, connectedMs: 200 }), /flashed/u);
});

// The observer receives events as Playwright would deliver them. Advance
// an explicit clock without sleeping and resolve HTTP bodies independently.
async function fixture({ marks = click, timeoutMs = 50 } = {}) {
  const page = new EventEmitter();
  let time = 100;
  let disposed = false;
  const sockets = [];
  page.evaluateHandle = async () => ({
    evaluate: async (read) => read({ clicks: () => marks, stop: () => ({ ...marks, connecting: true, flashed: false }) }),
    dispose: async () => { disposed = true; },
  });
  const trace = await observeOpen(page, relay, { clock: () => time, timeoutMs });
  function list(at, path, body, method = "GET") {
    time = at;
    page.emit("response", {
      url: () => relay.origin + path, ok: () => true,
      request: () => ({ method: () => method, timing: () => ({ startTime: at - 1, responseEnd: 1 }) }),
      json: async () => body,
    });
  }
  function select({ rows = [running], links = [link], linkedAt = 135 } = {}) {
    list(110, "/v1/machines", machine, "POST");
    list(120, "/v1/machines/changes?after=1", { machines: rows });
    list(linkedAt, "/v1/environments", { environments: links });
  }
  function post(at, reply, environment = running.environmentId, startTime = at, responseEnd) {
    time = at;
    page.emit("request", {
      method: () => "POST",
      url: () => relay.origin + "/v1/environments/" + encodeURIComponent(environment) + "/connect?private-query",
      timing: () => ({ startTime, responseEnd }),
      response: async () => reply,
    });
  }
  function socket(at, host = device, path = "/ws") {
    time = at;
    const ws = new EventEmitter();
    ws.url = () => "wss://" + host + path + "?ticket=private-ticket";
    sockets.push(ws);
    page.emit("websocket", ws);
    return ws;
  }
  async function stop() {
    time = 300;
    const result = await trace.stop();
    assert.ok(disposed);
    for (const target of [page, ...sockets]) assert.deepEqual(target.eventNames(), []);
    const report = { ...result, connectedMs: result.observedMs };
    assert.doesNotMatch(JSON.stringify(report), /private|home\.t3-connect|github\.com|example\/app/u);
    return report;
  }
  return { first: trace.firstAnswer, list, select, post, socket, stop, at: (at) => { time = at; } };
}

const answer = (status, body) => ({ status: () => status, json: async () => body });

test("only the started machine's link, connect reply and actual device socket count", bounded, async () => {
  const trial = await fixture();
  const unrelated = { id: "private-other", repository: machine.repository, environmentId: "private-other-env", state: "running" };
  const different = { environmentId: unrelated.environmentId, endpoint: endpoint(other), cloudMachineId: unrelated.id };
  trial.select({ rows: [unrelated, running], links: [different, link] });
  trial.post(136, answer(502, down), unrelated.environmentId);
  trial.socket(137, other).emit("framereceived", "private-frame");
  trial.socket(138, device, "/elsewhere");
  trial.post(140, answer(200, success));
  // The request is already in flight when the Playwright click returns.
  trial.at(160);
  const first = await trial.first();
  verifyFirst(first, {});
  assert.deepEqual([first.openedMs, first.linkedMs, first.requestMs, first.responseMs], [30, 35, 40, 60]);
  const ws = trial.socket(175);
  trial.at(180);
  ws.emit("framereceived", "private-frame");
  const result = await trial.stop();
  assert.deepEqual([result.requests, result.retries, result.sockets, result.otherRequests, result.otherSockets], [1, 0, 1, 1, 1]);
  assert.deepEqual([result.socketMs, result.firstFrameMs, result.postDurationMs, result.socketToFrameMs], [75, 80, 20, 5]);
  verifyStartup(result, {});
});

test("late JSON decoding cannot move a matching link past the POST or a reply past the socket", bounded, async () => {
  const trial = await fixture();
  const pendingLink = Promise.withResolvers();
  const pendingBody = Promise.withResolvers();
  trial.select({ links: [] });
  trial.list(136, "/v1/environments", pendingLink.promise);
  trial.post(140, answer(200, pendingBody.promise), running.environmentId, 140, 10);
  const first = trial.first();
  await drain();
  trial.socket(175).emit("framereceived");
  pendingBody.resolve(success);
  pendingLink.resolve({ environments: [link] });
  assert.equal((await first).linkedMs, 36);
  verifyStartup(await trial.stop(), {});
});

test("a pre-click request, late link or missing click never qualifies for the held control", bounded, async () => {
  for (const mode of ["pre-click", "late link", "missing", "double"]) {
    const marks = { ...click, opens: mode === "missing" ? 0 : mode === "double" ? 2 : 1 };
    const trial = await fixture({ marks });
    trial.select({ linkedAt: mode === "late link" ? 145 : 135 });
    // A request can be delivered by Playwright after the real click even
    // though its browser network start time was earlier.
    trial.post(150, answer(502, down), running.environmentId, mode === "pre-click" ? 129 : 140);
    const first = await trial.first();
    assert.throws(() => verifyFirst(first, { hold: true }), /before Open|link|selection/u);
    await trial.stop();
  }
});

test("foreign, missing or ambiguous links and machines never select the POST by its own ID", bounded, async () => {
  for (const selection of [
    { links: [{ ...link, cloudMachineId: "private-other" }] },
    { links: [{ ...link, environmentId: "private-other" }] },
    { links: [link, { ...link, endpoint: endpoint(other) }] },
    { rows: [{ ...running, id: "private-other" }] },
    { rows: [running, { ...running, environmentId: "private-other" }] },
  ]) {
    const trial = await fixture({ timeoutMs: 0 });
    trial.select(selection);
    trial.post(140, answer(200, success));
    const first = await trial.first();
    assert.equal(first.status, 0);
    assert.throws(() => verifyFirst(first, {}), /selection/u);
    await trial.stop();
  }
});

test("a wrong reply, early or unrelated socket, or failed handshake cannot establish success", bounded, async () => {
  for (const mode of ["environment", "reply host", "empty", "early", "during body", "unrelated", "failed", "closed", "silent"]) {
    const trial = await fixture();
    trial.select();
    const reply = { ...success };
    if (mode === "environment") reply.environmentId = "private-other";
    if (mode === "reply host") reply.endpoint = endpoint(other);
    if (mode === "empty") reply.credential = "";
    if (mode === "early") trial.socket(136).emit("framereceived");
    trial.post(140, answer(200, reply), running.environmentId, 140, mode === "during body" ? 20 : 5);
    await trial.first();
    const ws = trial.socket(155, mode === "unrelated" ? other : device);
    if (mode === "failed") ws.emit("socketerror", "private-error");
    if (mode !== "silent") ws.emit("framereceived", "private-frame");
    if (mode === "closed") {
      ws.emit("close");
      trial.socket(180).emit("framereceived");
    }
    const result = await trial.stop();
    assert.throws(() => verifyStartup(result, {}), /reply|WebSocket/u);
  }
});

test("a successful retry that answers first cannot replace the selected first 502", bounded, async () => {
  const trial = await fixture();
  const original = Promise.withResolvers();
  trial.select();
  trial.post(140, original.promise);
  const first = trial.first();
  trial.post(145, answer(200, success));
  await drain();
  trial.socket(160).emit("framereceived");
  trial.at(180);
  original.resolve(answer(502, { ...down, traceId: "private-trace" }));
  const result = await first;
  verifyFirst(result, { hold: true });
  assert.equal(result.failure, "tunnel_down");
  const final = await trial.stop();
  assert.deepEqual([final.status, final.responseMs, final.requests, final.retries], [502, 80, 2, 1]);
  assert.equal(final.soleReplyAttempt, 2);
  assert.deepEqual(final.retryResults, [{ requestMs: 45, responseMs: 45, postDurationMs: 0, status: 200, replyMatches: true }]);
  assert.throws(() => verifyStartup(final, {}), /first connect/u);
});

test("both timeouts, a lost answer and unreadable JSON stay distinct through recovery", bounded, async () => {
  const trial = await fixture();
  trial.select();
  trial.post(140, answer(504, { code: "environment_endpoint_timed_out", traceId: "private-trace" }));
  assert.equal((await trial.first()).code, "environment_endpoint_timed_out");
  trial.post(150, answer(504, { error: "relay_request_deadline_exceeded" }));
  trial.post(160, null);
  trial.post(170, { status: () => 502, json: async () => { throw Error("private-body"); } });
  trial.post(180, answer(200, success));
  await drain();
  trial.socket(190).emit("framereceived");
  const result = await trial.stop();
  assert.equal(result.code, "environment_endpoint_timed_out");
  assert.equal(result.retries, 4);
  assert.equal(result.soleReplyAttempt, 5);
  assert.deepEqual(result.retryResults.map(({ status, code }) => [status, code]), [
    [504, "relay_request_deadline_exceeded"], [0, "no_response"], [502, "unreadable_response"], [200, undefined],
  ]);
  assert.throws(() => verifyStartup(result, {}), /first connect/u);
});

test("missing requests and stalled bodies terminate without relabelling the observation as a relay timeout", bounded, async () => {
  for (const mode of ["missing", "stalled"]) {
    const trial = await fixture({ timeoutMs: 0 });
    trial.select();
    if (mode === "stalled") trial.post(140, answer(200, new Promise(() => {})));
    const result = await trial.first();
    assert.equal(result.code, mode === "missing" ? "no_matching_post" : "pending");
    assert.throws(() => verifyFirst(result, {}), /link|deadline/u);
    await trial.stop();
  }
});

test("repeated retries are counted with a bounded report and overflow cannot pass", bounded, async () => {
  const trial = await fixture();
  trial.select();
  trial.post(140, answer(200, success));
  await trial.first();
  for (let index = 0; index < 40; index++) trial.post(150 + index, answer(502, down));
  await drain();
  const result = await trial.stop();
  assert.equal(result.overflow, true);
  assert.equal(result.requests, 32);
  assert.equal(result.retryResults.length, 4);
  assert.throws(() => verifyFirst(result, {}), /overflow/u);
});

test("two completed credentials before one socket leave its source ambiguous", bounded, async () => {
  const trial = await fixture();
  trial.select();
  trial.post(140, answer(200, success));
  await trial.first();
  trial.post(150, answer(200, success));
  await drain();
  trial.socket(175).emit("framereceived");
  const result = await trial.stop();
  assert.equal(result.repliesBeforeSocket, 2);
  assert.equal(result.soleReplyAttempt, null);
  assert.throws(() => verifyStartup(result, {}), /only one/u);
});

test("headers alone never qualify an early socket when browser body timing is absent", bounded, async () => {
  const trial = await fixture();
  trial.select();
  const body = Promise.withResolvers();
  trial.post(140, answer(200, body.promise));
  const first = trial.first();
  await drain();
  trial.socket(150).emit("framereceived");
  trial.at(180);
  body.resolve(success);
  assert.equal((await first).responseMs, 80);
  const result = await trial.stop();
  assert.equal(result.repliesBeforeSocket, 0);
  assert.throws(() => verifyStartup(result, {}), /WebSocket/u);
});
