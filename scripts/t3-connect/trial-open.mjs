// Observe only the isolated page's own traffic. No probes, retries or browser
// dependencies. Keep the machine, environment and device identities private.
import { heldFailure } from "./trial-gate.mjs";
import { openTrace } from "./trial-trace.mjs";

export const deviceName = /^[0-9a-f]{16}--home\.t3-connect\.test$/u;

function environmentRequest(request, relay, url = new URL(request.url())) {
  if (request.method() === "OPTIONS") return;
  if (url.origin !== relay.origin) return;
  const match = /^\/v1\/environments\/([^/]+)\/(connect|status)$/u.exec(url.pathname);
  if (!match || (match[2] === "connect" && request.method() !== "POST")) return;
  try { return { environment: decodeURIComponent(match[1]), operation: match[2] }; } catch { return; }
}

export function isConnect(request, relay) {
  return environmentRequest(request, relay)?.operation === "connect";
}

// The API encodes a typed endpoint timeout in 'code'. The outer deadline
// middleware writes 'error' instead. Don't copy arbitrary strings from either.
export function outcome(status, error) {
  const codes = ["environment_endpoint_timed_out", "environment_endpoint_unavailable",
    "environment_connect_not_authorized", "auth_invalid", "internal_error"];
  const failures = ["tunnel_down", "origin_unreachable", "invalid_response", "timeout", "dns", "tls", "refused", "unknown"];
  const reasons = ["endpoint_request_failed", "endpoint_response_invalid", "environment_link_not_found",
    "managed_endpoint_allocation_not_ready", "managed_endpoint_allocation_not_found", "managed_endpoint_mismatch",
    "endpoint_provider_not_managed", "invalid_bearer", "missing_bearer", "invalid_dpop", "not_authorized"];
  return {
    status,
    ...(status === 502 && { typedTunnelDown: error?._tag === "RelayEnvironmentEndpointUnavailableError"
      && error.code === "environment_endpoint_unavailable" && error.reason === "endpoint_request_failed"
      && error.endpointFailure === "tunnel_down" && !Object.hasOwn(error, "endpointStatus")
      && !Object.hasOwn(error, "error") }),
    ...(codes.includes(error?.code) && { code: error.code }),
    ...(error?.error === "relay_request_deadline_exceeded" && error.code === undefined && { code: error.error }),
    ...(error && Object.hasOwn(error, "error") && error.code !== undefined && { extraError: true }),
    ...(failures.includes(error?.endpointFailure) && { failure: error.endpointFailure }),
    ...(reasons.includes(error?.reason) && { reason: error.reason }),
    ...(Number.isInteger(error?.endpointStatus) && error.endpointStatus >= 100
      && error.endpointStatus <= 599 && { upstream: error.endpointStatus }),
  };
}

// Playwright serializes this function into the page. Capture before the app
// handles the trusted click. Its POST may precede resolution of locator.click().
export function watchOpen() {
  const clicks = { starts: 0, opens: 0 };
  const now = () => performance.timeOrigin + performance.now();
  let controls;
  let row;
  const endpointError = "Relay could not reach the environment endpoint";
  const rendered = (node) => node?.checkVisibility({ visibilityProperty: true, opacityProperty: true });
  const visible = (root, text) => Array.from(root.querySelectorAll("*")).some((node) =>
    node.textContent?.trim() === text && rendered(node)
    && (node.innerText ?? node.textContent).trim() === text);
  const connecting = () => visible(controls, "Connecting…") || visible(row, "Connecting to example/app");
  // A visible wrapper's innerText can include a transparent child. Check
  // the element carrying the message, including errors beside the controls.
  const showsError = (node) => node.textContent?.includes(endpointError)
    && !Array.from(node.children ?? []).some((child) => child.textContent?.includes(endpointError))
    && rendered(node) && (node.innerText ?? node.textContent).includes(endpointError);
  const visibleError = (root) => showsError(root) || Array.from(root.querySelectorAll?.("*") ?? []).some(showsError);
  const changes = (records) => {
    if (!controls?.isConnected || !row.contains(controls)) return;
    // Mutation history can invalidate a result, but it cannot tell us
    // whether the old text was visible before its container changed.
    let historicalError = false;
    for (const record of records) {
      if (!row.contains(record.target)) continue;
      const local = controls.contains(record.target);
      if (record.type === "characterData") {
        if (record.oldValue?.includes(endpointError)) historicalError = true;
        if (local && record.oldValue?.trim() === "Connected") clicks.staleUi = true;
      } else if (record.type === "childList") {
        for (const node of record.removedNodes) {
          if (node.textContent?.includes(endpointError)) historicalError = true;
          if (local && node.textContent?.trim() === "Connected") clicks.staleUi = true;
        }
      }
    }
    // Sample text and visibility together on delivery and final capture.
    const at = now();
    const error = visibleError(row);
    const connected = visible(controls, "Connected");
    if (error && connected) clicks.firstUi ??= "uncertain";
    if (error) {
      clicks.flashedAt ??= at;
      clicks.firstUi ??= "endpoint_error";
    } else if (historicalError && clicks.flashedAt === undefined) {
      clicks.errorVisibilityUncertain = true;
    }
    if (connected) {
      clicks.connectedAt ??= at;
      clicks.firstUi ??= "connected";
    }
    if (connecting()) {
      if (clicks.connectedAt !== undefined) clicks.staleUi = true;
      clicks.connectingAt ??= at;
    }
  };
  const observer = new MutationObserver(changes);
  const named = (button, name) => button.getAttribute("aria-label") === name || button.title === name
    || button.textContent.trim() === name;
  const click = (event) => {
    if (!event.isTrusted) return;
    const at = now();
    const button = event.target.closest("button");
    if (!button) return;
    if (named(button, "Start machine")) {
      clicks.starts++;
      clicks.started ??= at;
    }
    if (!named(button, "Open")) return;
    // Use the same scope as the Playwright locator, even with a wrapper
    // between Open and the parent of the row's Actions button.
    const actions = Array.from(document.querySelectorAll("button"))
      .find((item) => named(item, "Actions for example/app") && item.parentElement.contains(button));
    if (!actions) return;
    if (++clicks.opens !== 1) return;
    clicks.opened = at;
    controls = actions.parentElement;
    // Errors may be siblings of the controls. Never widen observation to
    // the list, which can contain a second machine with the same message.
    const item = controls.parentElement;
    const peers = item?.querySelectorAll('button[aria-label^="Actions for "],button[title^="Actions for "]');
    row = peers?.length === 1 && peers[0] === actions ? item : controls;
    if (visible(controls, "Connected") || connecting() || visibleError(row)) {
      clicks.staleUi = true;
    }
    observer.observe(row, {
      subtree: true, childList: true, characterData: true, characterDataOldValue: true,
      attributes: true,
    });
  };
  const snapshot = () => {
    changes(observer.takeRecords());
    if (!controls) return { ...clicks };
    // A locator resolves again after a rerender. Its new row must never
    // inherit a transition observed on the detached one.
    const actions = Array.from(document.querySelectorAll("button")).filter((item) => named(item, "Actions for example/app"));
    if (!controls.isConnected || !row.contains(controls) || actions.length !== 1 || actions[0].parentElement !== controls) {
      clicks.staleUi = true;
    }
    const currentConnected = visible(controls, "Connected");
    if (currentConnected !== (clicks.connectedAt !== undefined)) clicks.staleUi = true;
    return { ...clicks, currentConnected };
  };
  document.addEventListener("click", click, true);
  return {
    clicks: snapshot,
    stop() {
      document.removeEventListener("click", click, true);
      const final = snapshot();
      observer.disconnect();
      return final;
    },
  };
}

function deviceSocket(raw, relay) {
  try {
    const url = new URL(raw);
    if (url.protocol === "wss:" && url.port === relay.port && deviceName.test(url.hostname)
        && !url.username && !url.password) return { host: url.host, eligible: url.pathname === "/ws" };
  } catch { /* An invalid advertised address cannot identify the device. */ }
}

function linkedHost(endpoint, relay) {
  if (!endpoint?.wsBaseUrl) return;
  const host = deviceSocket(endpoint.wsBaseUrl, relay)?.host;
  if (host && endpoint.wsBaseUrl === "wss://" + host + "/ws" && endpoint.httpBaseUrl === "https://" + host + "/") return host;
}

// Browser click and Request.timing().startTime use epoch milliseconds.
// For events with no browser timestamp, use the time Playwright delivered
// the event. Never use JSON decoding order as the order of the requests.
const now = () => performance.timeOrigin + performance.now();
const fixture = "github.com/example/app";
const maxRecords = 32;
const metadataDeadlineMs = 250;
const elapsed = (from, to) => Number.isFinite(from) && Number.isFinite(to) ? Math.round(to - from) : null;
const chronological = (a, b) => a.at - b.at || a.order - b.order;
const byRequestTime = (a, b) => a.sent - b.sent;

// Browser timings can become available only at completion. Refresh the
// request's own start and tighten its header bound without sampling logs.
function refreshTiming(request, attempt, completedAt = attempt.answered) {
  const timing = request.timing();
  const { startTime, responseStart } = timing;
  if (startTime > 0) attempt.sent = startTime;
  // A later callback can supply responseEnd alone. Only correct a body
  // already read, never turn a pending response into a completed one.
  const end = responseTime(timing, completedAt);
  if (completedAt !== undefined) attempt.answered = end;
  if (Number.isFinite(attempt.headersAt)) {
    if (startTime > 0 && Number.isFinite(responseStart) && responseStart >= 0) {
      attempt.headersAt = Math.min(attempt.headersAt, startTime + responseStart);
    }
    if (Number.isFinite(end)) attempt.headersAt = Math.min(attempt.headersAt, end);
  }
}

// responseEnd is relative to startTime. If Chromium can't supply it, use
// the time we finished reading the body. Headers alone are insufficient.
function responseTime({ startTime, responseEnd }, observed) {
  return startTime > 0 && Number.isFinite(responseEnd) && responseEnd >= 0 ? startTime + responseEnd : observed;
}

async function readAttempt(request, relay, attempt, clock, headers) {
  const response = await request.response();
  headers(request, attempt, Boolean(response));
  if (!response) {
    attempt.answered = clock();
    attempt.result = { status: 0, code: "no_response" };
    return;
  }
  const status = response.status();
  const body = await response.json().catch(() => null);
  refreshTiming(request, attempt, clock());
  if (!body) {
    attempt.result = { status, code: "unreadable_response" };
  } else if (status === 200) {
    // Discard the credential. Check the reply against the independently
    // observed machine link before accepting any socket to this endpoint.
    if (body.environmentId === attempt.environment && typeof body.credential === "string" && body.credential) {
      attempt.host = linkedHost(body.endpoint, relay);
    }
    attempt.result = { status };
  } else {
    attempt.result = outcome(status, body);
  }
}

// The first selected HTTP and status requests must finish successfully.
// Observe completion without reading content, which can include a token.
export function completedHttp(result) {
  return result?.status >= 200 && result.status < 300 && !result.code;
}

async function readHttp(request, attempt, clock) {
  const response = await request.response();
  refreshTiming(request, attempt);
  if (!response) {
    attempt.result = { status: 0, code: "no_response" };
    return;
  }
  const status = response.status();
  const failed = await response.finished().catch(() => true) || request.failure?.();
  refreshTiming(request, attempt, clock());
  attempt.result = failed ? { status, code: "body_failed" } : { status };
}

// Keep only the first few redacted attempts for the report. Counts include
// every observed attempt up to the hard limit. Overflow fails the trial.
function report(attempt, started, host) {
  return {
    requestMs: elapsed(started, attempt.sent),
    responseMs: elapsed(started, attempt.answered),
    postDurationMs: elapsed(attempt.sent, attempt.answered),
    ...(attempt.result ?? { status: 0, code: "pending" }),
    ...(host && attempt.result?.status === 200 && { replyMatches: attempt.host === host }),
  };
}

function deviceOperation(method, path) {
  if (method === "POST" && path === "/oauth/token") return "token";
  if (method === "POST" && path === "/api/auth/websocket-ticket") return "ticket";
  return "other";
}

// Each bootstrap exchange is independently retryable. Keep response
// content out of the observer and compare unrounded request/body times.
function bootstrapReport(requests, started, replies, socket) {
  const stage = (operation) => requests.filter((entry) => entry.operation === operation);
  const summarize = (entries) => ({
    count: entries.length, results: entries.slice(0, 4).map((entry) => report(entry, started)),
  });
  const tokens = stage("token");
  const tickets = stage("ticket");
  const [token] = tokens;
  const [ticket] = tickets;
  const tokenRetries = Math.max(0, tokens.length - 1);
  const ticketRetries = Math.max(0, tickets.length - 1);
  return {
    token: { ...summarize(tokens), retries: tokenRetries },
    ticket: { ...summarize(tickets), retries: ticketRetries },
    other: summarize(stage("other")), retries: tokenRetries + ticketRetries,
    ordered: Boolean(replies.length === 1 && tokens.length === 1 && tickets.length === 1
      && completedHttp(token.result) && completedHttp(ticket.result)
      && token.result.status === 200 && ticket.result.status === 200
      && replies[0].answered <= token.sent && token.sent <= token.answered
      && token.answered <= ticket.sent && ticket.sent <= ticket.answered && ticket.answered <= socket.at),
  };
}

// A row version orders changes to that machine. The feed cursor orders
// snapshots, including empty ones. A reset revokes the old view until a
// full list reaches the reset cursor and any subsequent changes.
function runningEnvironment(updates, id, started, opened) {
  let previous;
  let environment;
  let cursor;
  let needsList = false;
  for (const item of updates.filter((entry) => entry.at >= started).sort(chronological)) {
    const known = Number.isSafeInteger(item.cursor) && item.cursor >= 0;
    if (known) cursor = Math.max(cursor ?? 0, item.cursor);
    if (item.reset) {
      if (!known || item.at > opened) return;
      needsList = true;
      environment = undefined;
      continue;
    }
    const matches = item.rows.filter((row) => row.id === id);
    const [row] = matches;
    if (row) {
      if (matches.length !== 1 || !row.owned || !Number.isSafeInteger(row.version) || row.version <= 0
          || row.version < previous?.version || (row.version === previous?.version &&
            (row.state !== previous.state || row.environment !== previous.environment))) return;
      previous = row;
    }
    if (!item.full && !row) continue;
    const current = known && item.cursor === cursor;
    if (needsList) {
      if (!item.full || !current) continue;
      needsList = false;
    }
    // The manager reads its cursor before reading the rows. An older
    // snapshot cannot restore a missing selection, but it can still carry
    // a newer pause. Fail on conflicting evidence in either direction.
    if (cursor !== undefined && !current && row?.environment !== environment) return;
    if (item.at <= opened) environment = row?.environment;
    else if (!environment || row?.environment !== environment) return;
  }
  return environment;
}

// Match the new machine to its running row and to that row's environment.
// The list, changes and link JSON can finish decoding in any order.
export async function observeOpen(page, relay, { clock = now, timeoutMs = 25_000, connector, account, counters } = {}) {
  const watcher = await page.evaluateHandle(watchOpen);
  const created = [];
  const updates = [];
  const links = [];
  const attempts = [];
  const statuses = [];
  const http = [];
  const sockets = [];
  const detach = [];
  const ready = Promise.withResolvers();
  let overflow = false;
  let stopping = false;
  let stopped = false;
  let clicks;
  let order = 0;
  const pending = new Set();

  const add = (list, record) => {
    if (list.length >= maxRecords) {
      overflow = true;
      return false;
    }
    list.push(record);
    return true;
  };

  // The first callback for a Request owns its entry. A route-only retry
  // must already be visible while the browser reads the UI for release.
  const connects = new WeakMap();
  function register(request, target) {
    const existing = connects.get(request);
    if (existing) return existing;
    const { startTime } = request.timing();
    const attempt = { sent: startTime > 0 ? startTime : clock(), environment: target.environment };
    if (!add(attempts, attempt)) {
      changed();
      return;
    }
    if (counters) attempt.trace = openTrace();
    connects.set(request, attempt);
    return attempt;
  }
  const connectPath = (url) => url.origin === relay.origin && /^\/v1\/environments\/[^/]+\/connect$/u.test(url.pathname);
  const tagConnect = (route) => {
    const request = route.request();
    const target = environmentRequest(request, relay);
    if (stopped || target?.operation !== "connect") return route.fallback();
    const attempt = register(request, target);
    if (!attempt) return route.fallback();
    if (!attempt.routeSeen) {
      attempt.routeSeen = true;
      const before = counters(attempt.trace);
      attempt.trace.routed = before.valid && !before.matched && !before.unreadable;
      changed();
    }
    // Opt-in trials only. Preserve the context's existing allowlist.
    return route.fallback({ headers: { ...request.headers(), traceparent: attempt.trace.traceparent } });
  };

  // The page response event can precede request.response() by an arbitrary
  // interval. Stop the hold and freeze the proof on the first notification,
  // before any await or body decoding. Later notifications cannot upgrade it.
  function headers(request, attempt, hasResponse = true) {
    if (stopped) return;
    const first = attempt.headersAt === undefined;
    if (first) attempt.headersAt = hasResponse ? clock() : null;
    refreshTiming(request, attempt);
    if (!first) return;
    if (hasResponse && attempt.trace?.routed) {
      const proof = counters(attempt.trace);
      attempt.atReply = Boolean(proof.matched && proof.valid && proof.ordered && !proof.partial && !proof.unreadable);
    }
    changed();
  }

  const select = () => {
    const { started, opened, starts, opens } = clicks;
    if (starts !== 1 || opens !== 1 || !Number.isFinite(started) || !Number.isFinite(opened) || started > opened) {
      return { selection: "missing_or_ambiguous_click" };
    }
    if (pending.size) return { selection: "pending_update" };
    const creation = created[0];
    if (created.length !== 1 || !creation.id || !(started <= creation.sent && creation.sent <= creation.at && creation.at <= opened)) {
      return { selection: "missing_or_ambiguous_machine" };
    }
    const { id } = creation;
    const environment = runningEnvironment(updates, id, started, opened);
    if (!environment) return { selection: "missing_or_ambiguous_environment" };

    // Empty lists while linking are normal. Once visible, the complete
    // binding must remain unique through the request and socket. Retain
    // withdrawals, including an empty list followed by a reappearance.
    const missing = { selection: "missing_or_ambiguous_link" };
    let host, linked, generation;
    for (const list of links.filter((item) => item.at >= started).sort(chronological)) {
      const matches = list.rows.filter((row) => row.id === id || row.environment === environment);
      if (!matches.length && !host) continue;
      const row = matches[0];
      if (matches.length !== 1 || row.id !== id || row.environment !== environment || !row.host
          || !row.generation || (generation && row.generation !== generation)
          || (host && row.host !== host) || list.rows.some((other) => other !== row && other.host === row.host)) {
        return missing;
      }
      host = row.host;
      generation = row.generation;
      linked ??= list.at;
    }
    return host ? { selection: "matched", environment, host, linked } : missing;
  };

  function snapshot(end = Infinity) {
    const { selection, environment, host, linked } = select();
    const { started, opened, connectingAt, flashedAt, connectedAt, firstUi } = clicks;
    const ms = (at) => elapsed(started, at);
    const selected = attempts.filter((attempt) => attempt.environment === environment);
    const after = selected.filter((attempt) => attempt.sent >= opened).sort(byRequestTime);
    const first = after[0];
    const unmatchedRequests = attempts.filter((item) => !item.pageSeen || (counters && !item.routeSeen)).length;
    const machine = Number.isFinite(end) && first?.trace?.routed ? counters(first.trace) : undefined;
    const status = statuses.filter((item) => item.environment === environment).sort(byRequestTime);
    const requests = http.filter((item) => item.host === host).sort(byRequestTime);
    const firstHttp = requests[0];
    const device = sockets.filter((socket) => socket.host === host);
    const socket = device[0];
    // A later 200 can precede a recovered socket after a 502 or lost reply.
    // Show temporal order only. Never guess which credential the app used.
    const matched = after.filter((entry) => entry.host === host && Number.isFinite(entry.answered));
    const replies = socket ? matched.filter((entry) => entry.answered <= socket.at) : [];
    const bootstrap = bootstrapReport(requests, started, replies, socket);
    const credentialBeforeHttp = Boolean(firstHttp && matched.filter((entry) => entry.answered <= firstHttp.sent).length === 1);
    const connectRetries = Math.max(after.length - 1, 0);
    const socketRetries = Math.max(device.length - 1, 0);
    const socketError = device.some((entry) => entry.failed);
    const socketClosed = device.some((entry) => entry.closed);
    const oneSocket = device.length === 1 && socket.eligible && !socketError && !socketClosed;
    // Even an identical message after a retry cannot identify the
    // original failure. Preserve the UI and eventual recovery separately.
    const interveningAttempts = Number.isFinite(flashedAt)
      ? [...after.slice(1), ...status, ...requests].filter((entry) => entry.sent <= flashedAt).length
        + device.filter((entry) => entry.at <= flashedAt).length
      : null;
    const gate = connector?.evidence();
    const uiOrdered = Boolean(!clicks.staleUi && clicks.currentConnected && opened <= connectingAt
      && connectingAt <= connectedAt && socket?.frame <= connectedAt && connectedAt <= end);
    const trafficAfterRelease = gate && [...requests, ...status, ...after.slice(1)].every((item) => item.sent >= gate.released)
      && device.every((item) => item.at >= gate.released) && (connectedAt === undefined || connectedAt >= gate.released);
    const ordered = Boolean(gate && !overflow && !unmatchedRequests && !clicks.staleUi
      && selected.length === attempts.length && selected.length === after.length
      && started <= gate.blocked && first && linked <= first.sent && trafficAfterRelease && (
      gate.cause === "offline_probe" && after.length === 1 && first.sent <= gate.armed && gate.blocked <= gate.armed
        && gate.armed <= gate.released && gate.released <= first.headersAt && gate.released <= first.answered
      || gate.cause === "typed_502" && first.result?.typedTunnelDown && heldFailure(gate.blocked, first, gate.released)
    ));
    return {
      selection, overflow, openedMs: ms(opened), linkedMs: ms(linked),
      ...(machine && { machine: { ...machine, atReply: first.atReply === true } }),
      headersMs: ms(first?.headersAt), routedRequests: attempts.filter((item) => item.routeSeen).length, unmatchedRequests,
      requests: after.length, otherRequests: attempts.length - selected.length,
      beforeOpen: selected.length - after.length + [...requests, ...status].filter((item) => item.sent < opened).length
        + device.filter((item) => item.at < opened).length,
      statusRequests: status.length, statusMs: ms(status[0]?.sent),
      firstStatus: status.length ? report(status[0], started) : null,
      deviceRequests: requests.length, firstHttp: firstHttp ? report(firstHttp, started) : null, bootstrap,
      credentialBeforeHttp,
      httpBeforeSocket: Boolean(firstHttp && socket && firstHttp.answered <= socket.at),
      linkBeforePost: Boolean(first && linked <= first.sent),
      ...(first ? report(first, started, host) : { status: 0, code: "no_matching_post" }),
      retries: connectRetries + bootstrap.retries + socketRetries, connectRetries, socketRetries,
      retryResults: after.slice(1, 5).map((entry) => report(entry, started, host)),
      sockets: device.length, otherSockets: sockets.length - device.length, socketMs: ms(socket?.at),
      repliesBeforeSocket: replies.length,
      soleReplyAttempt: replies.length === 1 ? after.indexOf(replies[0]) + 1 : null,
      socketToFrameMs: elapsed(socket?.at, socket?.frame),
      firstFrameMs: ms(socket?.frame), socketError, socketClosed, oneSocket,
      socketResults: device.slice(0, 4).map((entry) => ({
        eligible: entry.eligible, socketMs: ms(entry.at), frameMs: ms(entry.frame),
        failed: Boolean(entry.failed), closed: Boolean(entry.closed),
      })),
      connecting: Number.isFinite(connectingAt), connectingMs: ms(connectingAt),
      flashed: Number.isFinite(flashedAt), flashedMs: ms(flashedAt),
      errorVisibilityUncertain: Boolean(clicks.errorVisibilityUncertain),
      firstUi: firstUi ?? null, connectedMs: ms(connectedAt),
      staleUi: Boolean(clicks.staleUi), currentConnected: Boolean(clicks.currentConnected), uiOrdered,
      ...(gate && { connector: {
        cause: gate.cause, blockedMs: ms(gate.blocked), armedMs: ms(gate.armed), releasedMs: ms(gate.released), ordered,
      } }),
      // Keep the selected error separate from both release and recovery.
      // A typed relay failure does not prove that the UI displayed it.
      interveningAttempts,
      symptomObserved: Boolean(!overflow && !clicks.staleUi && !clicks.errorVisibilityUncertain && interveningAttempts === 0
        && first?.result?.typedTunnelDown && firstUi === "endpoint_error"
        && linked <= first.sent && first.answered <= flashedAt && flashedAt <= end
        && (connectedAt === undefined || flashedAt <= connectedAt)),
      recovered: Boolean(ordered && gate.cause === "typed_502" && credentialBeforeHttp && bootstrap.ordered && oneSocket
        && replies[0] === after.at(-1) && (!status.length || completedHttp(status[0].result)) && completedHttp(firstHttp.result)
        && firstHttp.answered <= socket.at && uiOrdered),
    };
  }

  async function refresh() {
    const latest = await watcher.evaluate((state) => state.clicks());
    if (stopping) return false;
    clicks = latest;
    return changed();
  }

  function changed() {
    if (!clicks || stopping) return false;
    const result = snapshot();
    const inFlight = !overflow && !result.beforeOpen && result.linkBeforePost && result.requests === 1
      && !result.otherRequests && !result.unmatchedRequests && attempts[0].headersAt === undefined && !attempts[0].result
      && !result.statusRequests && !result.deviceRequests && !result.sockets && result.connectedMs === null
      && !result.staleUi && !result.currentConnected && !result.flashed && !result.errorVisibilityUncertain
      && !result.firstUi && attempts[0].trace?.routed;
    connector?.observe(inFlight ? { started: clicks.started, trace: attempts[0].trace, refresh } : undefined);
    if (overflow || result.selection === "missing_or_ambiguous_click" || result.beforeOpen
        || (result.requests && result.code !== "pending")) ready.resolve(result);
    return Boolean(inFlight);
  }

  // Completion can be the only notification with a usable responseEnd.
  function onRequestFinished(request) {
    const attempt = connects.get(request);
    if (attempt) headers(request, attempt);
  }

  function onResponse(response) {
    const url = new URL(response.url());
    if (url.origin !== relay.origin) return;
    const request = response.request();
    const target = environmentRequest(request, relay, url);
    if (target?.operation === "connect") {
      const attempt = register(request, target);
      if (attempt) headers(request, attempt);
      return;
    }
    if (!response.ok()) return;
    const method = request.method();
    const start = method === "POST" && url.pathname === "/v1/machines";
    const list = method === "GET" && ["/v1/machines", "/v1/machines/changes"].includes(url.pathname);
    const linked = method === "GET" && url.pathname === "/v1/environments";
    if (!start && !list && !linked) return;
    if (overflow || pending.size >= maxRecords) {
      overflow = true;
      changed();
      return;
    }
    const task = decodeMetadata(response, request, url, start, linked, ++order)
      .catch(() => { overflow = true; })
      .finally(() => {
        pending.delete(task);
        changed();
      });
    pending.add(task);
    changed();
  }

  async function decodeMetadata(response, request, url, start, linked, sequence) {
    const body = await response.json().catch(() => null);
    if (stopped) return;
    const at = responseTime(request.timing(), clock());
    const rows = linked ? body?.environments : start ? [body] : body?.machines;
    if (!Array.isArray(rows) || rows.length > maxRecords) {
      overflow = true;
    } else if (linked) {
      add(links, { at, order: sequence, rows: rows.map((item) => ({
        id: item?.cloudMachineId, environment: item?.environmentId, host: linkedHost(item?.endpoint, relay),
        generation: typeof item?.linkedAt === "string" && Number.isFinite(Date.parse(item.linkedAt)) ? item.linkedAt : undefined,
      })) });
    } else {
      if (start && body?.repository === fixture && body.id) add(created, { sent: request.timing().startTime, at, id: body.id });
      const full = !start && url.pathname === "/v1/machines";
      // User-scoped lists omit user. The admin's everyone=1 view includes it.
      const everyone = url.searchParams.get("everyone") === "1";
      add(updates, {
        at, order: sequence, full, reset: !start && body?.reset === true, cursor: body?.cursor,
        rows: rows.map((item) => ({
          id: item?.id, version: item?.version, state: item?.state,
          owned: item?.repository === fixture && (item.user === undefined ? !everyone : item.user === account)
            && (item.owner === undefined || item.owner === account),
          environment: item?.repository === fixture && item.state === "running" ? item.environmentId : undefined,
        })),
      });
    }
  }

  // Wait only for metadata whose headers were observed before detaching.
  // No delay on the idle path. A timeout leaves pending_update in force.
  async function finishMetadata() {
    if (!pending.size) return;
    let timer;
    try {
      await Promise.race([
        Promise.all(pending),
        new Promise((resolve) => { timer = setTimeout(resolve, metadataDeadlineMs); }),
      ]);
    } finally {
      clearTimeout(timer);
    }
  }

  const onRequest = (request) => {
    if (request.method() === "OPTIONS") return;
    const url = new URL(request.url());
    const target = environmentRequest(request, relay, url);
    if (target?.operation === "connect") {
      const attempt = register(request, target);
      if (!attempt || attempt.pageSeen) return;
      attempt.pageSeen = true;
      readAttempt(request, relay, attempt, clock, headers)
        .catch(() => { attempt.result = { status: 0, code: "no_response" }; }).then(changed);
      changed();
      return;
    }
    const device = url.protocol === "https:" && url.port === relay.port && deviceName.test(url.hostname)
      && !url.username && !url.password;
    if (!target && !device) return;
    const { startTime } = request.timing();
    const sent = startTime > 0 ? startTime : clock();
    const list = device ? http : statuses;
    const attempt = device ? { sent, host: url.host, operation: deviceOperation(request.method(), url.pathname) }
      : { sent, environment: target.environment };
    if (add(list, attempt)) {
      readHttp(request, attempt, clock)
        .catch(() => { attempt.result = { status: 0, code: "no_response" }; }).then(changed);
    }
    changed();
  };
  const onSocket = (ws) => {
    const target = deviceSocket(ws.url(), relay);
    if (!target) return;
    const socket = { ...target, at: clock() };
    const added = add(sockets, socket);
    changed();
    if (!added) return;
    const frame = () => { socket.frame = clock(); };
    const failed = () => { socket.failed = true; };
    const closed = () => { socket.closed = true; };
    ws.once("framereceived", frame);
    ws.once("socketerror", failed);
    ws.once("close", closed);
    detach.push(() => {
      ws.off("framereceived", frame);
      ws.off("socketerror", failed);
      ws.off("close", closed);
    });
  };
  if (counters) await page.route(connectPath, tagConnect);
  page.on("request", onRequest);
  page.on("response", onResponse);
  page.on("requestfinished", onRequestFinished);
  page.on("websocket", onSocket);
  return {
    async firstAnswer() {
      await refresh();
      const timer = setTimeout(() => ready.resolve(snapshot()), timeoutMs);
      try { return await ready.promise; } finally { clearTimeout(timer); }
    },
    async releaseControl(verify) {
      // During the Playwright round trip the supervisor can retry or
      // the selected link can change. Check again and release in one turn.
      clicks = await watcher.evaluate((state) => state.clicks());
      const latest = snapshot();
      verify(latest);
      return connector.afterFailure(clicks.started, attempts[0]);
    },
    async stop() {
      // Disarm release immediately. Keep listening through the final UI
      // read and route teardown so those callbacks share one verdict.
      stopping = true;
      connector?.observe(undefined);
      let end;
      try {
        try {
          clicks = await watcher.evaluate((state) => state.stop());
          end = clock();
        } finally {
          try {
            if (counters) await page.unroute(connectPath, tagConnect);
          } finally {
            await watcher.dispose();
          }
        }
      } finally {
        page.off("request", onRequest);
        page.off("response", onResponse);
        page.off("requestfinished", onRequestFinished);
        page.off("websocket", onSocket);
        for (const off of detach) off();
        await finishMetadata();
        stopped = true;
      }
      const final = { ...snapshot(end), observedMs: elapsed(clicks.started, end) };
      ready.resolve(final);
      return final;
    },
  };
}
