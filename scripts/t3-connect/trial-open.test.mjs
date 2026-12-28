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
const down = {
  _tag: "RelayEnvironmentEndpointUnavailableError", code: "environment_endpoint_unavailable",
  reason: "endpoint_request_failed", endpointFailure: "tunnel_down",
};
const click = { starts: 1, started: 100, opens: 1, opened: 130 };
const bounded = { timeout: 1000 };

function openingRow() {
  let at = 100;
  let emit;
  let listener;
  let observing = false;
  const row = { contains: (element) => element.row === row };
  const item = { contains: (element) => row.contains(element) || element.row === item, querySelectorAll: () => [actions] };
  row.parentElement = item;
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
      observe(target, options) {
        assert.equal(target, item);
        observing = options.characterDataOldValue && options.childList && options.subtree;
      }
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
  assert.deepEqual({ ...state.clicks() }, click);
  assert.ok(observing);
  return {
    show(time, textContent, area = "controls", oldValue) {
      at = time;
      const target = { row: area === "controls" ? row : area === "item" ? item : {}, textContent };
      emit([oldValue === undefined
        ? { type: "childList", target, addedNodes: [{ textContent }], removedNodes: [] }
        : { type: "characterData", oldValue, target }]);
    },
    stop() {
      const flags = state.stop();
      assert.ok(!observing && !listener);
      return flags;
    },
  };
}

const flash = "Relay could not reach the environment endpoint.";
test("the real click handler ignores untrusted and other-row events and catches a same-frame error", bounded, () => {
  const row = openingRow();
  row.show(150, "Connecting…");
  row.show(180, "Connected", "controls", flash);
  const flags = row.stop();
  assert.deepEqual([flags.connectingAt, flags.flashedAt, flags.connectedAt, flags.firstUi], [150, 180, 180, "endpoint_error"]);
  assert.throws(() => verifyOpen({ connecting: true, flashed: true, requests: 1, status: 200, connectedMs: 200 }), /flashed/u);
});

// The observer receives events as Playwright would deliver them. Advance
// an explicit clock without sleeping and resolve HTTP bodies independently.
async function fixture({ marks = click, timeoutMs = 50, ui = {} } = {}) {
  const page = new EventEmitter();
  let time = 100;
  let disposed = false;
  const sockets = [];
  page.evaluateHandle = async () => ({
    evaluate: async (read) => read({
      clicks: () => marks,
      stop: () => ({ ...marks, connectingAt: 132, connectedAt: 250, firstUi: "connected", ...ui }),
    }),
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
  function status(at, environment = running.environmentId) {
    time = at;
    page.emit("request", {
      method: () => "POST", timing: () => ({ startTime: at }),
      url: () => relay.origin + "/v1/environments/" + encodeURIComponent(environment) + "/status",
    });
  }
  function http(at, code = 200, { host = device, method = "POST", end = 1, finish } = {}) {
    time = at;
    page.emit("request", {
      method: () => method,
      url: () => "https://" + host + "/oauth/token?private-query",
      timing: () => ({ startTime: at, responseEnd: end }),
      response: async () => code === null ? null : { status: () => code, finished: async () => finish },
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
    await drain();
    const result = await trace.stop();
    assert.ok(disposed);
    for (const target of [page, ...sockets]) assert.deepEqual(target.eventNames(), []);
    assert.doesNotMatch(JSON.stringify(result), /private|home\.t3-connect|github\.com|example\/app/u);
    return result;
  }
  return { first: trace.firstAnswer, list, select, post, status, http, socket, stop, at: (at) => { time = at; } };
}

const answer = (status, body) => ({ status: () => status, json: async () => body });

test("only the started machine's link, connect reply and actual device socket count", bounded, async () => {
  const trial = await fixture();
  const unrelated = { id: "private-other", repository: machine.repository, environmentId: "private-other-env", state: "running" };
  const different = { environmentId: unrelated.environmentId, endpoint: endpoint(other), cloudMachineId: unrelated.id };
  trial.select({ rows: [unrelated, running], links: [different, link] });
  trial.status(125, unrelated.environmentId);
  trial.http(126, 502, { host: other });
  trial.http(127, 502, { method: "OPTIONS" });
  trial.post(136, answer(502, down), unrelated.environmentId);
  trial.socket(137, other).emit("framereceived", "private-frame");
  trial.socket(138, device, "/elsewhere");
  trial.post(140, answer(200, success));
  // The request is already in flight when the Playwright click returns.
  trial.at(160);
  const first = await trial.first();
  verifyFirst(first, {});
  assert.deepEqual([first.openedMs, first.linkedMs, first.requestMs, first.responseMs], [30, 35, 40, 60]);
  trial.http(165);
  const ws = trial.socket(175);
  trial.at(180);
  ws.emit("framereceived", "private-frame");
  const result = await trial.stop();
  assert.deepEqual([result.requests, result.retries, result.sockets, result.otherRequests, result.otherSockets], [1, 0, 1, 1, 1]);
  assert.deepEqual([result.socketMs, result.firstFrameMs, result.postDurationMs, result.socketToFrameMs], [75, 80, 20, 5]);
  assert.deepEqual([result.firstHttp.requestMs, result.firstHttp.status, result.connectedMs, result.observedMs], [65, 200, 150, 200]);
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
  trial.http(165);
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
    trial.http(148);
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
  assert.throws(() => verifyFirst(result, { hold: true }), /another connect/u);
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

// Only one observation changes from the passing sequence in each case.
// Every later reply, frame and UI transition remains successful.
async function sequence({ before, deviceStep, ui, socketStep, after } = {}) {
  const trial = await fixture({ timeoutMs: 0, ui });
  trial.select();
  before?.(trial);
  trial.post(140, answer(200, success), running.environmentId, 140, 10);
  await trial.first();
  deviceStep?.(trial);
  trial.http(170);
  socketStep?.(trial);
  trial.socket(180).emit("framereceived");
  after?.(trial);
  return await trial.stop();
}

test("only the selected row contributes its first UI result, before the later locator check", bounded, async () => {
  const row = openingRow();
  row.show(132, "Connecting…");
  row.show(133, "Connected", "other");
  row.show(140, flash, "other");
  row.show(190, "Connected");
  const report = await sequence({ ui: row.stop() });
  assert.deepEqual([report.connectedMs, report.observedMs, report.flashedMs], [90, 200, null]);
  verifyStartup(report, {});
});

test("a first Connected before the POST cannot be replaced by a later one", bounded, async () => {
  const row = openingRow();
  row.show(131, "Connecting…");
  row.show(133, "Connected");
  row.show(195, "Connected");
  const report = await sequence({ ui: row.stop() });
  assert.equal(report.connectedMs, 33);
  assert.equal(report.uiOrdered, false);
  assert.throws(() => verifyStartup(report, {}), /before Connected/u);
});

test("the selected item's actual error and eventual Connected have separate times", bounded, async () => {
  const row = openingRow();
  row.show(131, "Connecting…");
  row.show(165, flash, "item");
  row.show(210, "Connected");
  const report = await sequence({ ui: row.stop() });
  assert.deepEqual([report.firstUi, report.flashedMs, report.connectedMs], ["endpoint_error", 65, 110]);
  assert.throws(() => verifyStartup(report, {}), /flashed/u);
});

for (const [name, before] of [
  ["status", (trial) => trial.status(124)],
  ["device HTTP", (trial) => trial.http(124)],
  ["device socket", (trial) => trial.socket(124)],
]) {
  test("a selected pre-click " + name + " invalidates the cold trial", bounded, async () => {
    const report = await sequence({ before });
    assert.equal(report.beforeOpen, 1);
    assert.throws(() => verifyStartup(report, {}), /before Open/u);
  });
}

for (const [name, code, options, expected] of [
  ["failed", 502, {}, 502],
  ["lost", null, {}, "no_response"],
  ["interrupted", 200, { finish: new Error("private-error") }, "body_failed"],
  ["pending", 200, { finish: new Promise(() => {}) }, "pending"],
]) {
  test("a later 200 cannot hide a " + name + " first device request", bounded, async () => {
    const report = await sequence({ deviceStep: (trial) => trial.http(160, code, options) });
    assert.equal(report.deviceRequests, 2);
    assert.equal(report.firstHttp.code ?? report.firstHttp.status, expected);
    assert.throws(() => verifyStartup(report, {}), /first selected device HTTP/u);
  });
}

test("a successful HTTP body that completes after the first socket fails ordering", bounded, async () => {
  const report = await sequence({ deviceStep: (trial) => trial.http(160, 200, { end: 30 }) });
  assert.throws(() => verifyStartup(report, {}), /finish before/u);
});

test("a device 502 followed by a 200 before the POST still fails the first HTTP check", bounded, async () => {
  const report = await sequence({ before(trial) {
    trial.http(136, 502);
    trial.http(138, 200);
  } });
  assert.deepEqual([report.beforeOpen, report.firstHttp.status, report.status], [0, 502, 200]);
  assert.throws(() => verifyStartup(report, {}), /first selected device HTTP/u);
});

test("a first socket with no frame cannot be replaced by a working socket", bounded, async () => {
  const report = await sequence({ socketStep: (trial) => trial.socket(175) });
  assert.deepEqual([report.sockets, report.firstFrameMs], [2, null]);
  assert.throws(() => verifyStartup(report, {}), /server frame/u);
});

for (const [name, environments] of [
  ["withdrawn", []],
  ["reassigned to another machine", [{ ...link, cloudMachineId: "private-other" }]],
  ["reassigned to another environment", [{ ...link, environmentId: "private-other" }]],
  ["replaced by another device", [{ ...link, endpoint: endpoint(other) }]],
  ["shared by a second environment", [link, { ...link, cloudMachineId: "private-other", environmentId: "private-other" }]],
]) {
  test("a link " + name + " before the POST cannot qualify", bounded, async () => {
    const report = await sequence({ before: (trial) => trial.list(139, "/v1/environments", { environments }) });
    assert.throws(() => verifyStartup(report, {}), /selection/u);
  });
}

test("an unrelated machine delta leaves the selected row intact", bounded, async () => {
  const report = await sequence({ before: (trial) => trial.list(128, "/v1/machines/changes", { machines: [] }) });
  verifyStartup(report, {});
});

test("a full refresh without the selected machine invalidates its previous row", bounded, async () => {
  const report = await sequence({ before: (trial) => trial.list(128, "/v1/machines", { machines: [] }) });
  assert.throws(() => verifyStartup(report, {}), /selection/u);
});

test("a delayed withdrawal cannot be overwritten by a later matching list", bounded, async () => {
  const trial = await fixture({ timeoutMs: 0 });
  trial.select();
  const withdrawal = Promise.withResolvers();
  trial.list(137, "/v1/environments", withdrawal.promise);
  trial.post(140, answer(502, down));
  trial.list(145, "/v1/environments", { environments: [link] });
  const first = trial.first();
  await Promise.resolve();
  withdrawal.resolve({ environments: [] });
  const report = await first;
  assert.throws(() => verifyFirst(report, { hold: true }), /selection/u);
  await trial.stop();
});

for (const [name, change] of [
  ["missing type", { _tag: undefined }],
  ["auth code", { code: "auth_invalid" }],
  ["extra diagnostic error", { error: "private-diagnostic" }],
  ["conflicting upstream status", { endpointStatus: 503 }],
]) {
  test("a 502 with " + name + " cannot release the held connector", bounded, async () => {
    const trial = await fixture();
    trial.select();
    trial.post(140, answer(502, { ...down, ...change }));
    const result = await trial.first();
    assert.throws(() => verifyFirst(result, { hold: true }), /typed|environment_endpoint_unavailable/u);
    await trial.stop();
  });
}
