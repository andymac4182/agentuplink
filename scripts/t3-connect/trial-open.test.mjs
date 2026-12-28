import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { test } from "node:test";
import { setImmediate as drain } from "node:timers/promises";
import { runInNewContext } from "node:vm";

import { startAndOpen, verifyFirst, verifyOpen, verifyStartup } from "./trial-browser.mjs";
import { connectorGate } from "./trial-gate.mjs";
import { observeOpen, watchOpen } from "./trial-open.mjs";

const relay = new URL("https://home.t3-connect.test:47001");
const device = "001122334455abcd--home.t3-connect.test:47001";
const other = "998877665544abcd--home.t3-connect.test:47001";
const endpoint = (host) => ({ httpBaseUrl: "https://" + host + "/", wsBaseUrl: "wss://" + host + "/ws" });
const account = "private-account";
const machine = { version: 1, id: "private-machine", repository: "github.com/example/app" };
const running = { ...machine, version: 2, state: "running", environmentId: "private env" };
const link = { linkedAt: "2026-01-01T00:00:00.000Z", cloudMachineId: machine.id, environmentId: running.environmentId, endpoint: endpoint(device) };
const success = { environmentId: running.environmentId, endpoint: endpoint(device), credential: "private-credential" };
const down = {
  _tag: "RelayEnvironmentEndpointUnavailableError", code: "environment_endpoint_unavailable",
  reason: "endpoint_request_failed", endpointFailure: "tunnel_down",
};
const click = { starts: 1, started: 100, opens: 1, opened: 130 };
const bounded = { timeout: 1000 };
const machineList = "/v1/machines";
const machineChanges = "/v1/machines/changes";
const resetFeed = (cursor) => ({ machines: [], cursor, reset: true });
const snapshot = (cursor, machines = [running]) => ({ cursor, machines });

function openingRow(initial = "Open", hiddenMessage = "") {
  let at = 100;
  let emit;
  let listener;
  let observing = false;
  const label = { textContent: initial, checkVisibility: () => true };
  const message = { textContent: hiddenMessage, checkVisibility: () => false };
  const row = { isConnected: true, contains: (element) => element === row || element.row === row, querySelectorAll: () => [label] };
  const item = {
    // A visible wrapper can still include its transparent child's text.
    children: [label, message], checkVisibility: () => true,
    get textContent() { return label.textContent + message.textContent; },
    get innerText() { return label.textContent + (message.checkVisibility() ? message.textContent : ""); },
    contains: (element) => element === item || row.contains(element) || element.row === item,
    querySelectorAll: (selector) => selector === "*" ? [label, message] : [actions],
  };
  label.row = row;
  message.row = item;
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
        observing = options.characterDataOldValue && options.childList && options.subtree && options.attributes;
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
  if (initial === "Open") assert.deepEqual({ ...state.clicks() }, { ...click, currentConnected: false });
  assert.ok(observing);
  return {
    detach() { row.isConnected = false; },
    replaceControls() { actions.parentElement = {}; },
    hide() { label.checkVisibility = () => false; },
    reveal() { label.checkVisibility = () => true; },
    toggleMessage(time, visible, attributeName = "hidden") {
      at = time;
      message.checkVisibility = () => visible;
      if (attributeName) emit([{ type: "attributes", target: message, attributeName }]);
    },
    remove(time, textContent) {
      at = time;
      label.textContent = "";
      emit([{ type: "childList", target: row, addedNodes: [], removedNodes: [{ textContent }] }]);
    },
    current() { return state.clicks(); },
    replaceText(time, ...values) {
      at = time;
      const target = { nodeType: 3, row, parentElement: label, textContent: values.pop() };
      label.textContent = target.textContent;
      emit(values.map((oldValue) => ({ type: "characterData", oldValue, target })));
    },
    show(time, textContent, area = "controls", oldValue) {
      at = time;
      const node = area === "controls" ? label : area === "item" ? message : { row: {} };
      node.textContent = textContent;
      if (node === message) message.checkVisibility = () => true;
      const target = { nodeType: 3, row: node.row, parentElement: node, textContent };
      emit([oldValue === undefined
        ? { type: "childList", target: node.row, addedNodes: [node], removedNodes: [] }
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
for (const attribute of ["hidden", "class", "style", null]) {
  test("the selected error revealed by " + (attribute ?? "final capture") + " counts once", bounded, () => {
    const row = openingRow("Open", flash);
    row.show(132, "Connecting…");
    row.toggleMessage(158, true, attribute);
    if (attribute) {
      row.toggleMessage(165, false, attribute);
      row.show(210, "Connected");
    }
    const ui = row.stop();
    assert.deepEqual([ui.firstUi, ui.flashedAt, Boolean(ui.staleUi)], ["endpoint_error", 158, false]);
  });
}

for (const change of ["added", "removed", "replaced"]) {
  test("a hidden error that is " + change + " cannot establish the symptom", bounded, async () => {
    const row = openingRow();
    row.show(132, "Connecting…");
    row.hide();
    if (change === "added") row.show(158, flash);
    if (change === "removed") row.remove(158, flash);
    if (change === "replaced") row.show(158, "", "controls", flash);
    row.reveal();
    row.show(210, "Connected");
    const { trial } = await negativeControl({ ui: row.stop() });
    const report = await trial.stop();
    assert.deepEqual([report.flashed, report.symptomObserved, report.firstUi], [false, false, "connected"]);
  });
}

test("a visibly sampled error survives replacement at the same timestamp", bounded, () => {
  const row = openingRow();
  row.show(150, "Connecting…");
  for (const text of [flash, "Connected"]) row.show(180, text);
  const flags = row.stop();
  assert.deepEqual([flags.connectingAt, flags.flashedAt, flags.connectedAt, flags.firstUi], [150, 180, 180, "endpoint_error"]);
  assert.throws(() => verifyOpen({ connecting: true, flashed: true, requests: 1, status: 200, connectedMs: 200 }), /flashed/u);
});

// The observer receives events as Playwright would deliver them. Advance
// an explicit clock without sleeping and resolve HTTP bodies independently.
async function fixture({
  marks = click, timeoutMs = 50, ui = {}, hold, ready = hold === "positive", routeFirst = false, drive = false,
} = {}) {
  const page = new EventEmitter();
  let time = 100;
  let disposed = false;
  let closing;
  let cleanup;
  const sockets = [];
  page.evaluateHandle = async () => ({
    evaluate: async (read) => read({
      clicks: () => ({ ...marks }),
      stop: () => {
        closing?.();
        return { ...marks, connectingAt: 132, connectedAt: 250, firstUi: "connected", currentConnected: true, ...ui };
      },
    }),
    dispose: async () => { disposed = true; },
  });
  const clock = () => time;
  let route;
  const parents = [];
  page.route = async (match, handle) => { route = { match, handle }; };
  page.unroute = async (match, handle) => {
    assert.deepEqual(route, { match, handle });
    cleanup?.();
    route = undefined;
  };
  const log = { text: "", partial: false };
  const counters = (trace) => ({ ...trace.read(log.text), partial: log.partial });
  const probes = new Map();
  function record(kind, { trace = parents[0] ?? "f".repeat(32), open = "a".repeat(32), attempt } = {}) {
    const wait = kind === "down" || kind === "unreachable";
    if (wait) probes.set(trace, (probes.get(trace) ?? 0) + 1);
    log.text += JSON.stringify({
      level: "DEBUG", target: "t3_connect::environment", fields: {
        message: "t3-connect: " + (wait ? "waiting for machine health" : "machine mint " + kind),
        trace_id: trace, open_id: open, discard: "private-line",
        ...(wait && { attempt: attempt ?? probes.get(trace), failure: kind === "down" ? "TunnelDown" : "OriginUnreachable" }),
      },
    }) + "\n";
  }
  const connector = hold && connectorGate({ waitForReady: ready, counters, clock });
  const trace = drive ? undefined : await observeOpen(page, relay, {
    clock, timeoutMs, connector, account, counters: ready ? counters : undefined,
  });
  function block(at) {
    time = at;
    const stream = new EventEmitter();
    return { stream, waiting: connector.wait(stream) };
  }
  const release = () => trace.releaseControl((report) => verifyFirst(report, { hold: true }));
  function list(at, path, body, method = "GET", sent = at - 1) {
    time = at;
    page.emit("response", {
      url: () => relay.origin + path, ok: () => true,
      request: () => ({ method: () => method, timing: () => ({ startTime: sent, responseEnd: at - sent }) }),
      json: async () => body,
    });
  }
  function select({ rows = [running], links = [link], linkedAt = 135, sent = 109 } = {}) {
    list(110, "/v1/machines", machine, "POST", sent);
    list(120, "/v1/machines/changes?after=1", { machines: rows, cursor: 2, reset: false });
    list(linkedAt, "/v1/environments", { environments: links });
  }
  function connect(at, reply, environment = running.environmentId, startTime = at, responseEnd, responseStart) {
    time = at;
    const timing = { startTime, responseEnd, responseStart };
    const request = {
      method: () => "POST",
      headers: () => ({ traceparent: "private-original", "content-type": "application/json" }),
      url: () => relay.origin + "/v1/environments/" + encodeURIComponent(environment) + "/connect?private-query",
      timing: () => ({ ...timing }),
      response: async () => reply,
    };
    const tag = () => {
      if (!route) return;
      assert.equal(route.match(new URL(request.url())), true);
      route.handle({ request: () => request, fallback: ({ headers } = {}) => {
        if (!headers) return;
        assert.equal(headers["content-type"], "application/json");
        assert.match(headers.traceparent, /^00-[a-f0-9]{32}-[a-f0-9]{16}-01$/u);
        parents.push(headers.traceparent.split("-")[1]);
      } });
    };
    return {
      tag, timing, finish: () => page.emit("requestfinished", request),
      publish: () => page.emit("request", request),
      headers(when, status = 200) {
        time = when;
        page.emit("response", {
          url: request.url, request: () => request, status: () => status, ok: () => status === 200,
        });
      },
    };
  }
  function post(...args) {
    const event = connect(...args);
    if (routeFirst) event.tag();
    event.publish();
    if (!routeFirst) event.tag();
    return event;
  }
  function status(at, environment = running.environmentId, { code = 200, start = at, atFinish = false } = {}) {
    time = at;
    let sent = start === at ? at : -1;
    page.emit("request", {
      method: () => "POST", timing: () => ({ startTime: sent, responseEnd: 1 }),
      url: () => relay.origin + "/v1/environments/" + encodeURIComponent(environment) + "/status",
      response: async () => {
        if (!atFinish) sent = start;
        return { status: () => code, finished: async () => { sent = start; return null; } };
      },
    });
  }
  function http(at, code = 200, { host = device, path = "/oauth/token", method = "POST", start = at, end = 1, finish, failure } = {}) {
    time = at;
    page.emit("request", {
      method: () => method,
      url: () => "https://" + host + path + "?private-query",
      timing: () => ({ startTime: start, responseEnd: end }),
      failure: () => failure,
      response: async () => code === null ? null : { status: () => code, finished: async () => finish },
    });
  }
  const ticket = (at, code = 200, options = {}) => http(at, code, { path: "/api/auth/websocket-ticket", ...options });
  function socket(at, host = device, path = "/ws") {
    time = at;
    const ws = new EventEmitter();
    ws.url = () => "wss://" + host + path + "?ticket=private-ticket";
    sockets.push(ws);
    page.emit("websocket", ws);
    return ws;
  }
  function check(result) {
    connector?.close();
    assert.ok(disposed && !route);
    for (const target of [page, ...sockets]) assert.deepEqual(target.eventNames(), []);
    assert.doesNotMatch(JSON.stringify(result), /private|home\.t3-connect|github\.com|example\/app|[a-f0-9]{32}/u);
    return result;
  }
  async function stop() {
    time = 300;
    await drain();
    return check(await trace.stop());
  }
  return {
    first: trace?.firstAnswer, list, select, post, connect, status, http, ticket, socket, stop, at: (at) => { time = at; },
    block, release, connector, record, log, parents, onStop: (callback) => { closing = callback; },
    page, counters, clock, check, onCleanup: (callback) => { cleanup = callback; },
  };
}

const answer = (status, body) => ({ status: () => status, json: async () => body });

test("replacing a hidden error before reveal cannot prove a visible symptom", bounded, async () => {
  const row = openingRow("Open", flash);
  row.show(132, "Connecting…");
  row.show(158, "Ready", "item", flash);
  row.show(210, "Connected");
  const ui = row.stop();
  const { trial } = await negativeControl({ ui });
  const report = await trial.stop();
  assert.deepEqual([report.flashed, report.flashedMs, report.symptomObserved], [false, null, false]);
  assert.equal(report.errorVisibilityUncertain, true);
  const positive = await sequence({ ui });
  assert.throws(() => verifyStartup(positive, {}), /visibility/u);
});

test("an error and Connected first sampled together have no known order", bounded, async () => {
  const row = openingRow("Open", flash);
  row.show(132, "Connecting…");
  row.toggleMessage(158, true, null);
  row.show(158, "Connected");
  const { trial } = await negativeControl({ ui: row.stop() });
  const report = await trial.stop();
  assert.deepEqual([report.flashed, report.firstUi, report.symptomObserved], [true, "uncertain", false]);
});

for (const via of ["response", "requestfinished"]) {
  test("a late responseEnd alone via " + via + " can disprove a held 502", bounded, async () => {
    const trial = await fixture({ hold: "negative" });
    trial.select();
    const post = trial.post(140, answer(502, down), running.environmentId, 140, -1, -1);
    trial.block(148);
    trial.at(150);
    const first = await trial.first();
    trial.at(160);
    assert.equal(await trial.release(), true);
    post.timing.responseEnd = 4;
    trial.at(165);
    if (via === "response") post.headers(165, 502);
    else post.finish();
    const report = await trial.stop();
    assert.equal(first.responseMs, 50);
    assert.deepEqual([report.headersMs, report.responseMs, report.postDurationMs], [44, 44, 4]);
    assert.deepEqual([report.connector.blockedMs, report.connector.ordered], [48, false]);
  });
}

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
  trial.post(140, answer(200, success));
  // The request is already in flight when the Playwright click returns.
  trial.at(160);
  const first = await trial.first();
  verifyFirst(first, {});
  assert.deepEqual([first.openedMs, first.linkedMs, first.requestMs, first.responseMs], [30, 35, 40, 60]);
  trial.http(165);
  trial.ticket(168);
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
  trial.ticket(168);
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
    trial.ticket(151);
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
    if (mode === "stalled") trial.post(140, answer(200, new Promise(() => {})), running.environmentId, 140, 4);
    const result = await trial.first();
    assert.equal(result.code, mode === "missing" ? "no_matching_post" : "pending");
    if (mode === "stalled") assert.equal(result.responseMs, null);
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
async function sequence({ selection, before, deviceStep, exchange, ui, socketStep, after } = {}) {
  const trial = await fixture({ timeoutMs: 0, ui });
  trial.select(selection);
  before?.(trial);
  trial.post(140, answer(200, success), running.environmentId, 140, 10);
  await trial.first();
  deviceStep?.(trial);
  if (exchange) exchange(trial);
  else {
    trial.http(170);
    trial.ticket(173);
  }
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

test("overwritten text in one batch cannot prove either result was visible", bounded, () => {
  const row = openingRow();
  row.replaceText(180, "Connecting…", flash, "Connected");
  const ui = row.stop();
  assert.deepEqual([ui.errorVisibilityUncertain, ui.flashedAt, ui.connectedAt], [true, undefined, 180]);
  const reverse = openingRow();
  reverse.replaceText(180, "Connecting…", "Connected", flash);
  const stale = reverse.stop();
  assert.deepEqual([stale.staleUi, stale.flashedAt, stale.connectedAt], [true, 180, undefined]);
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
  ["cancelled", 200, { failure: { errorText: "private-error" } }, "body_failed"],
  ["pending", 200, { finish: new Promise(() => {}) }, "pending"],
]) {
  test("a later 200 cannot hide a " + name + " first device request", bounded, async () => {
    const report = await sequence({ deviceStep: (trial) => trial.http(160, code, options) });
    assert.equal(report.deviceRequests, 3);
    assert.equal(report.firstHttp.code ?? report.firstHttp.status, expected);
    assert.throws(() => verifyStartup(report, {}), /first selected device HTTP/u);
  });
}

test("a successful HTTP body that completes after the first socket fails ordering", bounded, async () => {
  const report = await sequence({ deviceStep: (trial) => trial.http(160, 200, { end: 30 }) });
  assert.throws(() => verifyStartup(report, {}), /finish before/u);
});

test("a pre-credential 200 cannot stand in for the selected device exchange", bounded, async () => {
  const report = await sequence({ deviceStep: (trial) => trial.http(145) });
  assert.deepEqual([report.responseMs, report.firstHttp.requestMs], [50, 45]);
  assert.throws(() => verifyStartup(report, {}), /before the first device HTTP/u);
});

test("a status request with late browser timing still reveals a pre-click contact", bounded, async () => {
  const report = await sequence({ before: (trial) => trial.status(136, running.environmentId, { start: 125 }) });
  assert.deepEqual([report.beforeOpen, report.statusMs], [1, 25]);
  assert.throws(() => verifyStartup(report, {}), /before Open/u);
});

for (const code of [200, 502]) {
  test("the first selected status response is retained when it returns " + code, bounded, async () => {
    const report = await sequence({ before(trial) {
      trial.status(135, running.environmentId, { code });
      trial.status(138);
    } });
    assert.deepEqual([report.statusRequests, report.firstStatus.status], [2, code]);
    if (code === 200) verifyStartup(report, {});
    else assert.throws(() => verifyStartup(report, {}), /first selected status/u);
  });
}

test("a device 502 followed by a 200 before the POST still fails the first HTTP check", bounded, async () => {
  const report = await sequence({ before(trial) {
    trial.http(136, 502);
    trial.http(138, 200);
  } });
  assert.deepEqual([report.beforeOpen, report.firstHttp.status, report.status], [0, 502, 200]);
  assert.throws(() => verifyStartup(report, {}), /first selected device HTTP/u);
});

test("the earliest device request stays first even when its event arrives late", bounded, async () => {
  const report = await sequence({ socketStep: (trial) => trial.http(175, 502, { start: 161 }) });
  assert.deepEqual([report.firstHttp.requestMs, report.firstHttp.status], [61, 502]);
  assert.throws(() => verifyStartup(report, {}), /first selected device HTTP/u);
});

test("the earliest connect stays first even when its event arrives late", bounded, async () => {
  const report = await sequence({ deviceStep: (trial) => trial.post(155, answer(502, down), running.environmentId, 138, 8) });
  assert.deepEqual([report.requestMs, report.responseMs, report.status, report.soleReplyAttempt], [38, 46, 502, 2]);
  assert.throws(() => verifyStartup(report, {}), /first connect/u);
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

const positive = { hold: true, waitForReady: true };

for (const streamFirst of [true, false]) {
  test("only a fresh probe releases the positive control with " + (streamFirst ? "stream" : "POST") + " first", bounded, async () => {
    const trial = await fixture({ hold: "positive", timeoutMs: 500 });
    const reply = Promise.withResolvers();
    trial.select();
    let block = streamFirst && trial.block(136);
    trial.record("down");
    assert.equal(await trial.connector.logChanged(), false);
    trial.post(140, reply.promise);
    const first = trial.first();
    await drain();
    if (!streamFirst) {
      trial.record("down");
      assert.equal(await trial.connector.logChanged(), false);
      block = trial.block(143);
    }
    assert.equal(await trial.connector.logChanged(), false, "replaying a previous event must not release");
    trial.at(145);
    trial.record("down");
    assert.equal(await trial.connector.logChanged(), true);
    assert.equal(await block.waiting, true);
    assert.deepEqual(block.stream.eventNames(), []);
    assert.equal(await trial.connector.logChanged(), false);
    trial.at(155);
    trial.record("prepared");
    trial.record("verified");
    reply.resolve(answer(200, success));
    assert.equal((await first).status, 200);
    trial.http(165);
    trial.ticket(168);
    trial.socket(180).emit("framereceived");
    const report = await trial.stop();
    assert.deepEqual(report.connector, {
      blockedMs: streamFirst ? 36 : 43, armedMs: streamFirst ? 40 : 43, releasedMs: 45,
      cause: "offline_probe", ordered: true,
    });
    assert.equal(report.symptomObserved, false);
    assert.equal(report.recovered, false);
    verifyStartup(report, positive);
  });
}

for (const [name, change] of [
  ["a closed stream", (_trial, block) => block.stream.emit("close")],
  ["a destroyed stream", (_trial, block) => { block.stream.destroyed = true; }],
  ["a partial health record", (trial) => { trial.log.partial = true; }],
  ["a prepared mint", (trial) => { trial.record("prepared"); }],
  ["a verified mint", (trial) => { trial.record("verified"); }],
  ["a selected status request", (trial) => trial.status(142)],
  ["a selected HTTP request", (trial) => trial.http(142)],
  ["an early selected socket", (trial) => trial.socket(142)],
  ["a second connect", (trial) => trial.post(142, answer(200, success))],
  ["another environment's connect", (trial) => trial.post(142, answer(200, success), "private-other")],
  ["a withdrawn link", (trial) => trial.list(142, "/v1/environments", { environments: [] })],
  ["response headers alone", (_trial, _block, reply) => reply.resolve(answer(200, new Promise(() => {})))],
]) {
  test("an offline event cannot release the positive control after " + name, bounded, async () => {
    const trial = await fixture({ hold: "positive", timeoutMs: 10 });
    trial.select();
    const block = trial.block(136);
    const reply = Promise.withResolvers();
    trial.post(140, reply.promise);
    const first = trial.first();
    await drain();
    assert.equal(trial.connector.evidence().armed, 140);
    change(trial, block, reply);
    await drain();
    trial.record("down");
    assert.equal(await trial.connector.logChanged(), false);
    assert.equal(trial.connector.evidence().cause, null);
    reply.resolve(answer(200, success));
    await first;
    await trial.stop();
    assert.equal(await block.waiting, false);
    assert.deepEqual(block.stream.eventNames(), []);
  });
}

test("a partial line begun before the connector was blocked cannot release it", bounded, async () => {
  const trial = await fixture({ hold: "positive" });
  trial.select();
  const reply = Promise.withResolvers();
  trial.post(140, reply.promise);
  const first = trial.first();
  await drain();
  trial.log.partial = true;
  const block = trial.block(141);
  trial.log.partial = false;
  trial.record("down");
  assert.equal(await trial.connector.logChanged(), false);
  trial.record("down");
  assert.equal(await trial.connector.logChanged(), true);
  assert.equal(await block.waiting, true);
  reply.resolve(answer(200, success));
  await first;
  await trial.stop();
});

test("the connector hold is bounded and fails closed on overflow", bounded, async () => {
  const trial = await fixture({ hold: "positive" });
  const blocks = Array.from({ length: 33 }, (_, index) => trial.block(100 + index));
  for (const { waiting, stream } of blocks) {
    assert.equal(await waiting, false);
    assert.deepEqual(stream.eventNames(), []);
  }
  assert.equal(await trial.connector.logChanged(), false);
  await trial.stop();
});

async function negativeControl({ ui, marks, body = down, blockedAt = 136 } = {}) {
  const trial = await fixture({ hold: "negative", ui, marks });
  trial.select();
  const block = blockedAt && trial.block(blockedAt);
  trial.post(140, answer(502, body), running.environmentId, 140, 10);
  trial.at(150);
  const first = await trial.first();
  trial.at(160);
  return { trial, block, first };
}

for (const start of [156, 161]) {
  test("status timing at completion puts the request at " + (start - 100) + " ms", bounded, async () => {
    const { trial } = await negativeControl({ ui: { flashedAt: 158, firstUi: "endpoint_error" } });
    assert.equal(await trial.release(), true);
    trial.status(173, running.environmentId, { start, atFinish: true });
    const report = await trial.stop();
    assert.equal(report.statusMs, start - 100);
    assert.equal(report.interveningAttempts, start < 158 ? 1 : 0);
    assert.equal(report.symptomObserved, start > 158);
    assert.equal(report.connector.ordered, start >= 160);
  });
}

for (const [delivery, blockedAt] of [["page", 142], ["page", 148], ["completion", 148], ["late event", 148]]) {
  test("earliest 502 headers via " + delivery + " with a stream blocked at " + (blockedAt - 100) + " ms", bounded, async () => {
    const trial = await fixture({ hold: "negative" });
    trial.select();
    const body = Promise.withResolvers();
    const post = trial.post(140, answer(502, body.promise), running.environmentId, 140, 10);
    if (delivery === "page") post.headers(142, 502);
    const block = trial.block(blockedAt);
    trial.at(149);
    await drain();
    if (delivery === "completion") post.timing.responseStart = 2;
    trial.at(150);
    body.resolve(down);
    const first = await trial.first();
    trial.at(160);
    const released = await trial.release();
    if (delivery === "late event") {
      post.timing.responseStart = 2;
      post.headers(165, 502);
    }
    trial.post(170, answer(200, success), running.environmentId, 170, 5).headers(172);
    trial.http(180);
    trial.ticket(183);
    trial.socket(190).emit("framereceived");
    const report = await trial.stop();
    const ordered = blockedAt <= 142;
    const allowed = ordered || delivery === "late event";
    assert.equal(first.headersMs, delivery === "late event" ? 49 : 42);
    assert.deepEqual([report.headersMs, report.responseMs], [42, 50]);
    assert.deepEqual([released, await block.waiting], [allowed, allowed]);
    assert.deepEqual([report.connector.ordered, report.recovered], [ordered, ordered]);
  });
}

for (const flashed of [true, false]) {
  test("a typed 502 and recovery are distinct from " + (flashed ? "a selected error" : "an unrelated error"), bounded, async () => {
    const row = openingRow();
    row.show(132, "Connecting…");
    row.show(155, flash, flashed ? "item" : "other");
    row.show(230, "Connected");
    const { trial, block, first } = await negativeControl({ ui: row.stop() });
    assert.equal(first.typedTunnelDown, true);
    assert.equal(first.connector.releasedMs, null);
    assert.equal(await trial.release(), true);
    assert.equal(await block.waiting, true);
    trial.post(170, answer(200, success), running.environmentId, 170, 5);
    await drain();
    trial.http(180);
    trial.ticket(183);
    trial.socket(190).emit("framereceived");
    const report = await trial.stop();
    assert.deepEqual(report.connector, { cause: "typed_502", blockedMs: 36, armedMs: null, releasedMs: 60, ordered: true });
    assert.deepEqual([report.status, report.responseMs, report.flashedMs, report.retryResults[0].requestMs,
      report.retryResults[0].responseMs, report.soleReplyAttempt, report.connectedMs], [502, 50, flashed ? 55 : null, 70, 75, 2, 130]);
    assert.equal(report.symptomObserved, flashed);
    assert.equal(report.recovered, true);
    assert.throws(() => verifyStartup(report, { hold: true }), /first connect/u);
  });
}

for (const [name, race, message] of [
  ["a retry", (trial) => trial.post(155, answer(200, success)), /another connect/u],
  ["a socket", (trial) => trial.socket(155), /device traffic/u],
  ["device HTTP", (trial) => trial.http(155), /device traffic/u],
  ["a status check", (trial) => trial.status(155), /device traffic/u],
  ["a withdrawn link", (trial) => trial.list(155, "/v1/environments", { environments: [] }), /selection/u],
  ["early Connected", (_trial, marks) => { marks.connectedAt = 155; }, /Connected/u],
]) {
  test("recheck the held negative control if " + name + " races release", bounded, async () => {
    const marks = { ...click };
    const { trial, block, first } = await negativeControl({ marks });
    verifyFirst(first, { hold: true });
    race(trial, marks);
    trial.at(160);
    await assert.rejects(trial.release(), message);
    const report = await trial.stop();
    assert.equal(report.connector.releasedMs, null);
    assert.equal(await block.waiting, false);
  });
}

for (const [kind, blockedAt] of [["absent", null], ["closed", 136], ["late", null], ["pre-start", 97]]) {
  test("the held 502 control fails when the connector is " + kind, bounded, async () => {
    const { trial, block, first } = await negativeControl({ blockedAt });
    verifyFirst(first, { hold: true });
    if (kind === "closed") block.stream.emit("close");
    if (kind === "late") trial.block(155);
    assert.equal(await trial.release(), false);
    assert.equal((await trial.stop()).connector.ordered, false);
  });
}

test("an auth diagnostic alongside tunnel_down cannot release the live connector", bounded, async () => {
  const { trial, block, first } = await negativeControl({ body: { ...down, error: "auth_invalid" } });
  assert.equal(first.extraError, true);
  assert.equal(first.typedTunnelDown, false);
  await assert.rejects(trial.release(), /typed/u);
  const report = await trial.stop();
  assert.equal(report.connector.releasedMs, null);
  assert.equal(await block.waiting, false);
  assert.doesNotMatch(JSON.stringify(report), /auth_invalid/u);
});

test("late delivery of a pre-release retry never counts as recovery", bounded, async () => {
  const { trial } = await negativeControl();
  assert.equal(await trial.release(), true);
  trial.post(170, answer(200, success), running.environmentId, 159, 10);
  await drain();
  trial.http(180);
  trial.ticket(183);
  trial.socket(190).emit("framereceived");
  const report = await trial.stop();
  assert.equal(report.connector.ordered, false);
  assert.equal(report.recovered, false);
});

test("device HTTP before the successful retry reply cannot establish recovery", bounded, async () => {
  const { trial } = await negativeControl();
  assert.equal(await trial.release(), true);
  trial.post(170, answer(200, success), running.environmentId, 170, 10);
  trial.http(175);
  trial.ticket(178);
  trial.socket(190).emit("framereceived");
  const report = await trial.stop();
  assert.equal(report.connector.ordered, true);
  assert.equal(report.recovered, false);
});

test("the selected bootstrap needs exactly one successful token, ticket and framed socket", bounded, async () => {
  const report = await sequence({ deviceStep(trial) {
    trial.ticket(161, 502, { host: other });
    trial.ticket(162, 502, { method: "OPTIONS" });
  } });
  verifyStartup(report, {});
  assert.equal(report.bootstrap.ordered, true);
  assert.deepEqual([report.bootstrap.token.count, report.bootstrap.ticket.count, report.retries], [1, 1, 0]);
  assert.deepEqual(report.socketResults, [{ eligible: true, socketMs: 80, frameMs: 80, failed: false, closed: false }]);
});

for (const [name, exchange] of [
  ["an unrelated GET alone", (trial) => trial.http(170, 200, { method: "GET", path: "/private-unrelated" })],
  ["a token GET", (trial) => { trial.http(170, 200, { method: "GET" }); trial.ticket(173); }],
  ["a ticket GET", (trial) => { trial.http(170); trial.ticket(173, 200, { method: "GET" }); }],
  ["a token alone", (trial) => trial.http(170)],
  ["a ticket alone", (trial) => trial.ticket(170)],
  ["an empty token response", (trial) => { trial.http(170, 204); trial.ticket(173); }],
  ["an empty ticket response", (trial) => { trial.http(170); trial.ticket(173, 204); }],
  ["a ticket before the token", (trial) => { trial.ticket(170); trial.http(173); }],
  ["an unfinished token", (trial) => { trial.http(170, 200, { end: 4 }); trial.ticket(173); }],
  ["a ticket finishing after the socket", (trial) => { trial.http(170); trial.ticket(173, 200, { end: 10 }); }],
  ["a cancelled ticket", (trial) => { trial.http(170); trial.ticket(173, 200, { failure: { errorText: "private" } }); }],
  ["a ticket for a different device", (trial) => { trial.http(170); trial.ticket(173, 200, { host: other }); }],
]) {
  test("reject " + name + " despite later Connected", bounded, async () => {
    const report = await sequence({ exchange });
    assert.equal(report.bootstrap.ordered, false);
    assert.throws(() => verifyStartup(report, {}), /token exchange/u);
  });
}

for (const stage of ["token", "ticket"]) {
  for (const code of [502, 200]) {
    test(stage + " " + code + " followed by 200 is recorded as a failed trial", bounded, async () => {
      const report = await sequence({ exchange(trial) {
        if (stage === "token") trial.http(160, code);
        trial.http(165);
        if (stage === "ticket") trial.ticket(170, code);
        trial.ticket(175);
      } });
      assert.deepEqual(report.bootstrap[stage].results.map((entry) => entry.status), [code, 200]);
      assert.equal(report.bootstrap[stage].retries, 1);
      assert.deepEqual([report.retries, report.connectRetries, report.bootstrap.retries], [1, 0, 1]);
      assert.throws(() => verifyStartup(report, {}), /first selected device HTTP|token exchange/u);
    });
  }
}

for (const kind of ["framed", "failed", "closed", "silent", "different path"]) {
  test("a second selected socket is ambiguous even when " + kind, bounded, async () => {
    const report = await sequence({ after(trial) {
      const next = trial.socket(195, device, kind === "different path" ? "/private-path" : "/ws");
      if (kind === "framed") next.emit("framereceived", "private-frame");
      if (kind === "failed") next.emit("socketerror", "private-error");
      if (kind === "closed") next.emit("close");
    } });
    assert.deepEqual([report.sockets, report.socketRetries, report.retries], [2, 1, 1]);
    assert.equal(report.socketResults[1].failed, kind === "failed");
    assert.equal(report.socketResults[1].closed, kind === "closed");
    assert.equal(report.socketResults[1].eligible, kind !== "different path");
    assert.equal(report.socketResults[1].frameMs, kind === "framed" ? 95 : null);
    assert.throws(() => verifyStartup(report, {}), /WebSocket/u);
  });
}

test("all selected attempts affect the verdict even beyond the bounded report", bounded, async () => {
  const report = await sequence({ after(trial) {
    for (let at = 190; at < 200; at++) {
      trial.ticket(at);
      trial.socket(at).emit(at === 199 ? "socketerror" : "framereceived", "private");
    }
  } });
  assert.equal(report.socketError, true);
  assert.deepEqual([report.retries, report.sockets, report.bootstrap.ticket.count], [20, 11, 11]);
  assert.deepEqual([report.socketResults.length, report.bootstrap.ticket.results.length], [4, 4]);
  assert.throws(() => verifyStartup(report, {}), /WebSocket/u);
});

for (const [name, selection] of [
  ["a creation sent before Start", { sent: 99 }],
  ["an unknown creation time", { sent: -1 }],
  ["a foreign machine owner", { rows: [{ ...running, user: "private-other" }] }],
  ["a missing version", { rows: [{ ...running, version: undefined }] }],
  ["a missing link generation", { links: [{ ...link, linkedAt: undefined }] }],
]) {
  test(name + " cannot qualify", bounded, async () => {
    const report = await sequence({ selection });
    assert.throws(() => verifyFirst(report, {}), /selection/u);
  });
}

for (const [name, before] of [
  ["paused v3 followed by stale running v2", (trial) => trial.list(115, "/v1/machines/changes",
    { machines: [{ ...running, state: "paused", version: 3 }] })],
  ["conflicting rows at one version", (trial) => trial.list(115, "/v1/machines",
    { machines: [{ ...running, state: "paused" }] })],
  ["a foreign owner on an earlier version", (trial) => trial.list(116, "/v1/machines/changes?everyone=1",
    { machines: [{ ...running, user: "private-other" }] })],
  ["missing owner in the admin list", (trial) => trial.list(126, "/v1/machines?everyone=1", { machines: [running] })],
  ["new linkedAt on an unchanged endpoint", (trial) => trial.list(137, "/v1/environments",
    { environments: [{ ...link, linkedAt: "2026-01-01T00:00:00.001Z" }] })],
]) {
  test(name + " invalidates selection despite a good socket", bounded, async () => {
    const report = await sequence({ before });
    assert.throws(() => verifyStartup(report, {}), /selection/u);
  });
}

test("the signed-in owner and newer running version keep the same link", bounded, async () => {
  const report = await sequence({ before(trial) {
    trial.list(127, "/v1/machines?everyone=1", { machines: [{ ...running, version: 3, user: account }] });
    trial.list(138, "/v1/environments", { environments: [link] });
  } });
  verifyStartup(report, {});
});

test("an intervening origin failure leaves the selected error unattributed through recovery", bounded, async () => {
  const { trial } = await negativeControl({ ui: { flashedAt: 178, firstUi: "endpoint_error" } });
  assert.equal(await trial.release(), true);
  trial.post(170, answer(502, { ...down, endpointFailure: "origin_unreachable" }), running.environmentId, 170, 4);
  trial.post(185, answer(200, success), running.environmentId, 185, 5);
  trial.http(195);
  trial.ticket(200);
  trial.socket(210).emit("framereceived");
  const report = await trial.stop();
  assert.equal(report.interveningAttempts, 1);
  assert.equal(report.failure, "tunnel_down");
  assert.equal(report.retryResults[0].failure, "origin_unreachable");
  assert.deepEqual([report.flashed, report.symptomObserved, report.recovered], [true, false, true]);
  assert.equal(report.retries, 2);
  assert.throws(() => verifyStartup(report, { hold: true }), /first connect/u);
});

// Keep the selected POST pending until the test chooses the exact log
// prefix visible to the gate and at response headers. No relay or browser.
async function opening({ held = true, routeFirst = false, responseStart } = {}) {
  const marks = { ...click };
  const trial = await fixture({ ready: true, hold: held ? "positive" : undefined, marks, routeFirst, timeoutMs: 500 });
  const reply = Promise.withResolvers();
  trial.select();
  const block = held && trial.block(136);
  const post = trial.post(140, reply.promise, running.environmentId, 140, undefined, responseStart);
  const first = trial.first();
  await drain();
  if (held) assert.equal(trial.connector.evidence().armed, 140);
  trial.at(145);
  const finish = async (afterHeaders) => {
    trial.at(155);
    reply.resolve(answer(200, success));
    assert.equal((await first).status, 200);
    afterHeaders?.();
    trial.http(165);
    trial.ticket(168);
    trial.socket(180).emit("framereceived");
    const report = await trial.stop();
    if (block) {
      assert.equal(await block.waiting, Boolean(report.connector.cause));
      assert.deepEqual(block.stream.eventNames(), []);
    }
    return report;
  };
  async function cancel() {
    const report = await trial.stop();
    reply.resolve(null);
    await first;
    assert.equal(await block.waiting, false);
    return report;
  }
  return { trial, marks, finish, cancel, post };
}

for (const routeFirst of [false, true]) {
  test("only the selected trace releases and verifies with " + (routeFirst ? "route" : "request") + " first", bounded, async () => {
    const { trial, finish } = await opening({ routeFirst });
    trial.record("down", { trace: "e".repeat(32) });
    assert.equal(await trial.connector.logChanged(), false);
    assert.equal(trial.connector.evidence().cause, null);
    trial.record("down");
    assert.equal(await trial.connector.logChanged(), true);
    trial.record("prepared");
    trial.record("verified", { trace: "e".repeat(32) });
    trial.record("verified");
    const report = await finish();
    assert.deepEqual(report.machine, {
      down: 1, unreachable: 0, prepared: 1, verified: 1, matched: true, valid: true, ordered: true, atReply: true, partial: false,
    });
    verifyStartup(report, positive);
  });
}

for (const [name, change] of [
  ["another Open ID on the same trace", (trial) => trial.record("down", { open: "b".repeat(32) })],
  ["another trace with the same Open ID", (trial) => trial.record("down", { trace: "e".repeat(32) })],
  ["a missing Open ID", (trial) => trial.record("down", { open: null })],
  ["a repeated health ordinal", (trial) => trial.record("down", { attempt: 1 })],
  ["an already visible Connected", (trial, marks) => { marks.connectedAt = 144; trial.record("down"); }],
  ["a selected error", (trial, marks) => { marks.flashedAt = 144; trial.record("down"); }],
]) {
  test("the positive gate rejects " + name, bounded, async () => {
    const { trial, finish, marks } = await opening();
    trial.record("unreachable");
    assert.equal(await trial.connector.logChanged(), false);
    change(trial, marks);
    assert.equal(await trial.connector.logChanged(), false);
    assert.equal(trial.connector.evidence().cause, null);
    trial.record("prepared");
    trial.record("verified");
    const report = await finish();
    assert.equal(report.connector.ordered, false);
    assert.throws(() => verifyStartup(report, positive));
  });
}

for (const [name, race] of [
  ["a second Open ID", (trial) => trial.record("down", { open: "c".repeat(32) })],
  ["a premature mint", (trial) => trial.record("prepared")],
  ["a retry", (trial) => trial.post(146, answer(200, success))],
  ["an early socket", (trial) => trial.socket(146)],
  ["a new link generation", (trial) => trial.list(146, "/v1/environments",
    { environments: [{ ...link, linkedAt: "2026-01-01T01:02:03Z" }] })],
]) {
  test("a positive release is cancelled when the UI read races " + name, bounded, async () => {
    const { trial, cancel } = await opening();
    trial.record("down");
    const release = trial.connector.logChanged();
    race(trial);
    assert.equal(await release, false);
    assert.equal(trial.connector.evidence().cause, null);
    assert.equal((await cancel()).connector.releasedMs, null);
  });
}

test("a healthy unheld Open has a prepared and verified mint without an offline wait", bounded, async () => {
  const { trial, finish } = await opening({ held: false });
  trial.record("prepared");
  trial.record("verified");
  verifyStartup(await finish(), { waitForReady: true });
});

for (const [name, record] of [
  ["reversed mints", (trial) => { trial.record("verified"); trial.record("prepared"); }],
  ["a repeated prepared mint", (trial) => { trial.record("prepared"); trial.record("prepared"); trial.record("verified"); }],
  ["a repeated verified mint", (trial) => { trial.record("prepared"); trial.record("verified"); trial.record("verified"); }],
  ["a probe after preparing", (trial) => { trial.record("prepared"); trial.record("down"); trial.record("verified"); }],
  ["a different Open preparing", (trial) => { trial.record("prepared", { open: "c".repeat(32) }); trial.record("verified"); }],
  ["a different Open verifying", (trial) => { trial.record("prepared"); trial.record("verified", { open: "c".repeat(32) }); }],
  ["a different trace verifying", (trial) => { trial.record("prepared"); trial.record("verified", { trace: "e".repeat(32) }); }],
]) {
  test("a framed socket cannot excuse " + name, bounded, async () => {
    const { trial, finish } = await opening();
    trial.record("down");
    assert.equal(await trial.connector.logChanged(), true);
    record(trial);
    const report = await finish();
    assert.equal(report.connector.ordered, true);
    assert.equal(report.machine.ordered, false);
    assert.throws(() => verifyStartup(report, positive), /mint|ordered Open/u);
  });
}

test("a late verified event cannot qualify a response already received", bounded, async () => {
  const { trial, finish } = await opening();
  trial.record("down");
  assert.equal(await trial.connector.logChanged(), true);
  trial.record("prepared");
  const report = await finish(() => trial.record("verified"));
  assert.equal(report.machine.ordered, true);
  assert.equal(report.machine.atReply, false);
  assert.throws(() => verifyStartup(report, positive), /ordered Open/u);
});

test("every opt-in POST has a fresh parent and a retry cannot supply the first mint", bounded, async () => {
  const { trial, finish } = await opening({ held: false });
  trial.post(146, answer(200, success));
  assert.equal(new Set(trial.parents).size, 2);
  trial.record("prepared", { trace: trial.parents[1] });
  trial.record("verified", { trace: trial.parents[1] });
  const report = await finish();
  assert.equal(report.machine.matched, false);
  assert.equal(report.connectRetries, 1);
  assert.throws(() => verifyStartup(report, { waitForReady: true }), /only one/u);
});

for (const [name, mutate] of [
  ["a detached row", (row) => row.detach()],
  ["a different Actions parent", (row) => row.replaceControls()],
  ["a hidden label", (row) => row.hide()],
  ["a return to Open", (row) => row.show(214, "Open")],
  ["a second Connecting transition", (row) => { row.show(214, "Connecting…"); row.show(229, "Connected"); }],
  ["a removed and restored Connected", (row) => row.replaceText(230, "Connected", "Open", "Connected")],
]) {
  test("a locator cannot reuse a stale Connected after " + name, bounded, async () => {
    const row = openingRow();
    row.show(132, "Connecting…");
    row.show(210, "Connected");
    assert.equal(row.current().currentConnected, true);
    mutate(row);
    const report = await sequence({ ui: row.stop() });
    assert.equal(report.staleUi, true);
    assert.throws(() => verifyStartup(report, {}), /stale/u);
  });
}

test("an initially Connected label invalidates a later apparently correct transition", bounded, async () => {
  const row = openingRow("Connected");
  row.show(132, "Connecting…");
  row.show(210, "Connected");
  const report = await sequence({ ui: row.stop() });
  assert.equal(report.currentConnected, true);
  assert.equal(report.uiOrdered, false);
  assert.throws(() => verifyStartup(report, {}), /stale/u);
});

test("a live row that has lost its identity cannot release the positive control", bounded, async () => {
  const { trial, marks, cancel } = await opening();
  const row = openingRow();
  row.show(132, "Connecting…");
  row.replaceControls();
  Object.assign(marks, row.stop());
  trial.record("down");
  assert.equal(await trial.connector.logChanged(), false);
  assert.equal((await cancel()).connector.cause, null);
});

for (const [name, race] of [
  ["socket closure", (_trial, ws) => ws.emit("close")],
  ["a later failed socket", (trial) => trial.socket(300).emit("socketerror", "private-reason")],
  ["a ticket retry", (trial) => trial.ticket(300)],
  ["a new connect", (trial) => trial.post(300, answer(200, success))],
]) {
  test("keep observing " + name + " during the last selected UI read", bounded, async () => {
    const trial = await fixture();
    trial.select();
    trial.post(140, answer(200, success));
    await trial.first();
    trial.http(160);
    trial.ticket(170);
    const ws = trial.socket(180);
    ws.emit("framereceived");
    trial.onStop(() => race(trial, ws));
    const report = await trial.stop();
    assert.ok(report.socketClosed || report.retries === 1);
    assert.throws(() => verifyStartup(report, {}), /WebSocket|only one/u);
  });
}

test("the final snapshot cannot attest a future Connected", bounded, async () => {
  const report = await sequence({ ui: { connectedAt: 301 } });
  assert.equal(report.uiOrdered, false);
  assert.throws(() => verifyStartup(report, {}), /out of order/u);
});

// Exercise the actual step 5/6 driver against the same event fixture.
// A resolved locator alone cannot pass the trial. Its log is the evidence
// retained by the operator even on a rejected negative control.
for (const [mode, failure] of [
  ["positive"], ["negative", /first connect/u],
  ["early Connected", /first connect/u], ["ticket retry", /token exchange/u],
  ["failed second socket", /WebSocket/u], ["reversed mints", /mint/u],
  ["routed retry during release", /unmatched/u], ["routed retry during final read", /only one connect/u],
  ["headers before release", /ordered Open trace/u], ["stale replacement", /selection/u],
  ["current replacement"], ["stable list at shutdown"],
]) {
  test("the in-memory startAndOpen driver reports " + mode, bounded, async (t) => {
    const negative = mode === "negative";
    const earlyHeaders = mode === "headers before release";
    const stale = mode === "stale replacement";
    const shouldRelease = !stale && !earlyHeaders && mode !== "early Connected" && mode !== "routed retry during release";
    if (stale) t.mock.timers.enable({ apis: ["setTimeout"] });
    const marks = { ...click, connectingAt: 132 };
    const ui = negative ? { firstUi: "endpoint_error", flashedAt: 158 } : {};
    const trial = await fixture({ drive: true, hold: negative ? "negative" : "positive", marks, ui });
    const { page, connector, counters, clock } = trial;
    const log = t.mock.method(console, "log", () => {});
    const options = { hold: true, waitForReady: !negative };
    const saved = { account: { subject: account } };
    let block;
    let release;
    function retry(at) {
      const second = trial.connect(at, answer(200, success));
      second.tag();
      trial.onCleanup(second.publish);
    }
    if (mode === "routed retry during final read") trial.onStop(() => retry(299));
    if (mode === "stable list at shutdown") trial.onStop(() => {
      const late = Promise.withResolvers();
      trial.list(299, machineList, late.promise);
      setImmediate(() => late.resolve(snapshot(3)));
    });
    const open = () => {
      trial.list(135, "/v1/environments", { environments: [link] });
      block = trial.block(136);
      if (negative) {
        trial.post(140, answer(502, down), running.environmentId, 140, 10);
        trial.at(160);
        return;
      }
      const pending = Promise.withResolvers();
      const post = trial.post(140, pending.promise);
      release = drain().then(async () => {
        if (earlyHeaders) post.headers(144);
        trial.at(145);
        if (mode === "early Connected") marks.connectedAt = 143;
        trial.record("down");
        const releasing = connector.logChanged();
        if (mode === "routed retry during release") retry(146);
        const released = await releasing;
        if (released || earlyHeaders) {
          const stages = mode === "reversed mints" ? ["verified", "prepared"] : ["prepared", "verified"];
          for (const event of stages) trial.record(event);
        }
        trial.at(155);
        pending.resolve(released || earlyHeaders ? answer(200, success) : answer(502, down));
        if (stale) {
          await drain();
          t.mock.timers.tick(25_000);
        }
        return released;
      });
    };
    const connected = async () => {
      if (negative) trial.post(165, answer(200, success), running.environmentId, 165, 5);
      if (mode !== "early Connected") {
        trial.http(180);
        if (mode === "ticket retry") trial.ticket(183, 502);
        trial.ticket(185);
        trial.socket(200).emit("framereceived", "private-frame");
        if (mode === "failed second socket") trial.socket(210).emit("socketerror", "private-error");
      }
      trial.at(300);
      await drain();
    };
    const controls = {
      getByRole(_role, { name }) { assert.equal(name, "Open"); return { click: open }; },
      getByText(name) { assert.equal(name, "Connected"); return { waitFor: connected }; },
    };
    const actions = { locator: () => controls };
    const dialog = {
      getByLabel: () => ({ fill: async () => {} }),
      locator: () => ({ innerText: async () => "before", filter: () => ({ waitFor: async () => {} }) }),
      getByRole: (_role, { name }) => ({ click() {
        if (name !== "Start machine") return;
        trial.list(110, "/v1/machines", machine, "POST");
        trial.list(120, machineChanges + "?everyone=1", snapshot(2, [{ ...running, user: account }]));
        if (stale || mode === "current replacement") {
          trial.list(123, machineChanges, resetFeed(3));
          trial.list(128, machineList, snapshot(stale ? 2 : 3), "GET", 121);
        }
      } }),
    };
    page.getByRole = (role, { name } = {}) => {
      if (role === "dialog") return dialog;
      return name === "Actions for example/app" ? actions : { click: async () => {} };
    };
    const run = startAndOpen(page, relay, { connector, counters, clock, saved, options, relayStarted: performance.now() });
    if (failure) await assert.rejects(run, failure);
    else assert.equal(await run, actions);
    if (!negative) assert.equal(await release, shouldRelease);
    const reports = log.mock.calls.map(({ arguments: args }) => args);
    assert.doesNotMatch(JSON.stringify(reports), /private|home\.t3-connect|github\.com|example\/app|[a-f0-9]{32}/u);
    assert.equal(reports.at(-1)[0], "step 6");
    const report = trial.check(JSON.parse(reports.at(-1)[1]));
    assert.equal(await block.waiting, shouldRelease);
    const retried = mode.startsWith("routed retry");
    assert.equal(trial.parents.length, negative ? 0 : retried ? 2 : 1);
    assert.equal(report.connector.cause, negative ? "typed_502" : shouldRelease ? "offline_probe" : null);
    if (retried) {
      assert.deepEqual([report.routedRequests, report.requests, report.retries, report.unmatchedRequests], [2, 2, 1, 0]);
      assert.equal(report.connector.ordered, false);
    }
    if (earlyHeaders) {
      assert.deepEqual([report.headersMs, report.responseMs, report.machine.atReply], [44, 55, false]);
      assert.equal(report.machine.ordered, true);
    }
    if (stale) assert.equal(report.selection, "missing_or_ambiguous_environment");
    assert.equal(report.recovered, negative);
    assert.equal(report.symptomObserved, negative);
    if (mode === "ticket retry") assert.deepEqual([report.connectRetries, report.bootstrap.retries], [0, 1]);
    if (mode === "failed second socket") assert.equal(report.socketResults[1].failed, true);
    if (mode === "reversed mints") assert.equal(report.machine.ordered, false);
  });
}

// Separate route, request, headers and body delivery. Playwright can
// deliver the request event during cleanup after routing a second POST.
for (const phase of ["during release", "after release", "during the final UI read"]) {
  test("callback order keeps a routed retry " + phase, bounded, async () => {
    const { trial, finish } = await opening();
    const retry = () => {
      const second = trial.connect(phase === "during the final UI read" ? 299 : 146, answer(200, success));
      second.tag();
      trial.onCleanup(second.publish);
    };
    trial.record("down");
    const release = trial.connector.logChanged();
    if (phase === "during release") retry();
    const released = await release;
    trial.record("prepared");
    trial.record("verified");
    if (phase === "after release") retry();
    if (phase === "during the final UI read") trial.onStop(retry);
    const report = await finish();
    assert.equal(trial.parents.length, 2);
    assert.equal(released, phase !== "during release");
    assert.deepEqual([report.routedRequests, report.unmatchedRequests], [2, 0]);
    assert.equal(report.connector.ordered, false);
    assert.deepEqual([report.requests, report.connectRetries, report.retries], [2, 1, 1]);
    assert.throws(() => verifyStartup(report, positive));
  });
}

test("callback order disarms at headers before a delayed response promise", bounded, async () => {
  const { trial, post, finish } = await opening();
  post.headers(144);
  trial.at(145);
  trial.record("down");
  const released = await trial.connector.logChanged();
  trial.record("prepared");
  trial.record("verified");
  const report = await finish();
  assert.equal(released, false);
  assert.deepEqual([report.headersMs, report.responseMs], [44, 55]);
  assert.equal(report.machine.atReply, false);
  assert.throws(() => verifyStartup(report, positive));
});

test("callback order freezes incomplete mint evidence at the first response event", bounded, async () => {
  const { trial, post, finish } = await opening();
  trial.record("down");
  assert.equal(await trial.connector.logChanged(), true);
  trial.record("prepared");
  post.headers(150);
  trial.record("verified");
  const report = await finish();
  assert.equal(report.machine.atReply, false);
  assert.throws(() => verifyStartup(report, positive));
});

test("a reset cursor barrier cannot be cleared by a delayed stale running list", bounded, async () => {
  const report = await sequence({ before(trial) {
    trial.list(123, "/v1/machines/changes", { machines: [], cursor: 3, reset: true });
    trial.list(128, "/v1/machines", { machines: [running], cursor: 2 }, "GET", 121);
  } });
  assert.throws(() => verifyStartup(report, {}), /selection/u);
});

for (const mode of ["hidden", "removed", "old text"]) {
  test("Connecting visibility cannot come from " + mode + " content", bounded, async () => {
    const row = openingRow();
    if (mode === "hidden") {
      row.hide();
      row.show(135, "Connecting…");
      row.reveal();
    }
    if (mode === "removed") row.remove(135, "Connecting…");
    row.show(210, "Connected", "controls", mode === "old text" ? "Connecting…" : undefined);
    const report = await sequence({ ui: { connectingAt: undefined, ...row.stop() } });
    assert.throws(() => verifyStartup(report, {}), /connecting state|order/u);
  });
}

test("a stable list decoding at shutdown can finish before the final verdict", bounded, async () => {
  const report = await sequence({ after(trial) {
    trial.onStop(() => {
      const late = Promise.withResolvers();
      trial.list(299, "/v1/machines", late.promise);
      setImmediate(() => late.resolve({ machines: [running], cursor: 3 }));
    });
  } });
  verifyStartup(report, {});
});

test("a route seen before the page request needs a fresh probe after pairing", bounded, async () => {
  const trial = await fixture({ hold: "positive", timeoutMs: 500 });
  trial.select();
  const block = trial.block(136);
  const reply = Promise.withResolvers();
  const post = trial.connect(140, reply.promise);
  post.tag();
  const first = trial.first();
  await drain();
  trial.record("down");
  assert.equal(await trial.connector.logChanged(), false);
  post.publish();
  post.publish();
  assert.equal(await trial.connector.logChanged(), false);
  trial.at(145);
  trial.record("down");
  assert.equal(await trial.connector.logChanged(), true);
  assert.equal(await block.waiting, true);
  trial.record("prepared");
  trial.record("verified");
  post.headers(150);
  post.headers(152);
  trial.at(155);
  reply.resolve(answer(200, success));
  assert.equal((await first).headersMs, 50);
  trial.http(165);
  trial.ticket(170);
  trial.socket(180).emit("framereceived");
  const report = await trial.stop();
  assert.deepEqual([report.requests, report.routedRequests, report.unmatchedRequests, report.retries], [1, 1, 0, 0]);
  assert.deepEqual([report.headersMs, report.responseMs], [50, 55]);
  verifyStartup(report, positive);
});

for (const phase of ["UI", "cleanup"]) {
  test("an unmatched route during " + phase + " cannot pass with the first trace", bounded, async () => {
    const { trial, finish } = await opening();
    trial.record("down");
    assert.equal(await trial.connector.logChanged(), true);
    trial.record("prepared");
    trial.record("verified");
    const retry = () => trial.connect(299, answer(200, success)).tag();
    if (phase === "UI") trial.onStop(retry);
    else trial.onCleanup(retry);
    const report = await finish();
    assert.deepEqual([report.requests, report.routedRequests, report.unmatchedRequests, report.retries], [2, 2, 1, 1]);
    assert.throws(() => verifyStartup(report, positive), /unmatched/u);
  });
}

test("identical URLs on different Request objects cannot satisfy each other's callbacks", bounded, async () => {
  const trial = await fixture({ hold: "positive" });
  trial.select();
  const block = trial.block(136);
  const reply = Promise.withResolvers();
  trial.connect(140, reply.promise).tag();
  trial.connect(140, reply.promise).publish();
  const first = trial.first();
  await drain();
  trial.record("down");
  assert.equal(await trial.connector.logChanged(), false);
  const report = await trial.stop();
  reply.resolve(null);
  await first;
  assert.equal(await block.waiting, false);
  assert.deepEqual([report.requests, report.unmatchedRequests], [2, 2]);
  assert.throws(() => verifyStartup(report, positive), /unmatched/u);
});

test("route-only notifications share the bounded request collection", bounded, async () => {
  const trial = await fixture({ ready: true });
  trial.select();
  for (let i = 0; i < 45; i++) trial.connect(140 + i, null).tag();
  const report = await trial.stop();
  assert.deepEqual([report.overflow, report.routedRequests, report.unmatchedRequests, trial.parents.length], [true, 32, 32, 32]);
  assert.throws(() => verifyStartup(report, { waitForReady: true }), /overflow/u);
});

for (const status of [200, 502]) {
  test("a " + status + " response event racing the gate disarms it before the promise", bounded, async () => {
    const { trial, post, cancel } = await opening();
    trial.record("down");
    const release = trial.connector.logChanged();
    post.headers(146, status);
    assert.equal(await release, false);
    const report = await cancel();
    assert.equal(report.headersMs, 46);
    assert.equal(report.connector.releasedMs, null);
  });
}

test("a delayed page event cannot upgrade a response-promise snapshot", bounded, async () => {
  const { trial, post, finish } = await opening();
  trial.record("down");
  assert.equal(await trial.connector.logChanged(), true);
  trial.record("prepared");
  const report = await finish(() => {
    trial.record("verified");
    post.timing.responseStart = 9;
    post.headers(160);
  });
  assert.equal(report.headersMs, 49);
  assert.equal(report.machine.atReply, false);
  assert.throws(() => verifyStartup(report, positive), /ordered Open/u);
});

test("browser timing can disprove release order even if both header callbacks are delayed", bounded, async () => {
  const { trial, finish } = await opening({ responseStart: 4 });
  trial.record("down");
  assert.equal(await trial.connector.logChanged(), true);
  trial.record("prepared");
  trial.record("verified");
  const report = await finish();
  assert.deepEqual([report.headersMs, report.connector.releasedMs, report.responseMs], [44, 45, 55]);
  assert.equal(report.connector.ordered, false);
  assert.throws(() => verifyStartup(report, positive), /offline probe/u);
});

for (const cursor of [3, 4]) {
  test("a full list at cursor " + cursor + " can replace reset 3 before Open", bounded, async () => {
    const report = await sequence({ before(trial) {
      trial.list(122, machineChanges, resetFeed(3));
      trial.list(125, machineList, snapshot(2));
      trial.list(129, machineList, snapshot(cursor));
    } });
    verifyStartup(report, {});
  });
}

for (const [name, update] of [
  ["a later delta alone", (trial) => trial.list(127, machineChanges, snapshot(4))],
  ["a list without a cursor", (trial) => trial.list(127, machineList, snapshot(undefined))],
  ["a fractional cursor", (trial) => trial.list(127, machineList, snapshot(3.5))],
  ["a newer version on an older cursor", (trial) => trial.list(127, machineList, snapshot(2, [{ ...running, version: 4 }]))],
  ["the first replacement after Open", (trial) => trial.list(131, machineList, snapshot(3))],
  ["an intervening newer reset", (trial) => {
    trial.list(126, machineChanges, resetFeed(4));
    trial.list(127, machineList, snapshot(3));
  }],
  ["an intervening newer change", (trial) => {
    trial.list(126, machineChanges, snapshot(4, []));
    trial.list(127, machineList, snapshot(3));
  }],
  ["a delayed list after an empty replacement", (trial) => {
    trial.list(126, machineList, snapshot(4, []));
    trial.list(127, machineList, snapshot(3));
  }],
  ["a newer pause on a delayed snapshot", (trial) => {
    trial.list(126, machineList, snapshot(4));
    trial.list(127, machineList, snapshot(3, [{ ...running, state: "paused", version: 5 }]));
  }],
  ["a reset after Open", (trial) => {
    trial.list(126, machineList, snapshot(3));
    trial.list(131, machineChanges, resetFeed(4));
    trial.list(132, machineList, snapshot(4));
  }],
]) {
  test("a reset cannot be certified with " + name, bounded, async () => {
    const report = await sequence({ before(trial) {
      trial.list(123, machineChanges, resetFeed(3));
      update(trial);
    } });
    assert.equal(report.selection, "missing_or_ambiguous_environment");
    assert.throws(() => verifyStartup(report, {}), /selection/u);
  });
}

test("a delayed running list cannot restore a newer empty snapshot without a reset", bounded, async () => {
  const report = await sequence({ before(trial) {
    trial.list(123, machineList, snapshot(3, []));
    trial.list(128, machineList, snapshot(2), "GET", 121);
  } });
  assert.equal(report.selection, "missing_or_ambiguous_environment");
});

for (const cursor of [2, 3]) {
  test("a reset decoded last still precedes a full list at cursor " + cursor, bounded, async () => {
    const reset = Promise.withResolvers();
    const report = await sequence({ before(trial) {
      trial.list(123, machineChanges, reset.promise);
      trial.list(128, machineList, snapshot(cursor));
      queueMicrotask(() => reset.resolve(resetFeed(3)));
    } });
    if (cursor === 3) verifyStartup(report, {});
    else assert.equal(report.selection, "missing_or_ambiguous_environment");
  });
}

for (const [name, path, body] of [
  ["a withdrawn link", "/v1/environments", { environments: [] }],
  ["a changed machine", machineList, snapshot(3, [{ ...running, state: "paused", version: 3 }])],
  ["a reset", machineChanges, resetFeed(3)],
]) {
  test(name + " decoding at shutdown invalidates the final selection", bounded, async () => {
    const report = await sequence({ after(trial) {
      trial.onStop(() => {
        const late = Promise.withResolvers();
        trial.list(299, path, late.promise);
        setImmediate(() => late.resolve(body));
      });
    } });
    assert.match(report.selection, /^missing_or_ambiguous_/u);
    assert.throws(() => verifyStartup(report, {}), /selection/u);
  });
}

test("a stalled metadata body at shutdown fails at the bounded deadline", bounded, async (t) => {
  const trial = await fixture();
  trial.select();
  trial.post(140, answer(200, success));
  await trial.first();
  trial.http(165);
  trial.ticket(168);
  trial.socket(180).emit("framereceived");
  const late = Promise.withResolvers();
  trial.onStop(() => trial.list(299, machineList, late.promise));
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const stopping = trial.stop();
  await drain();
  t.mock.timers.tick(250);
  const report = await stopping;
  assert.equal(report.selection, "pending_update");
  late.resolve(snapshot(3));
  await drain();
  assert.throws(() => verifyStartup(report, {}), /selection/u);
});

test("Connecting counts when the selected label becomes visible", bounded, async () => {
  const row = openingRow();
  row.hide();
  row.show(134, "Connecting…");
  assert.equal(row.current().connectingAt, undefined);
  row.reveal();
  assert.equal(row.current().connectingAt, 134);
  row.show(210, "Connected");
  const report = await sequence({ ui: { connectingAt: undefined, ...row.stop() } });
  verifyStartup(report, {});
});
