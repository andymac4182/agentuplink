// Observe only the isolated page's own traffic. No probes, retries or browser
// dependencies. Keep the machine, environment and device identities private.
export const deviceName = /^[0-9a-f]{16}--home\.t3-connect\.test$/u;

function connectTarget(request, relay) {
  if (request.method() !== "POST") return;
  const url = new URL(request.url());
  if (url.origin !== relay.origin) return;
  const match = /^\/v1\/environments\/([^/]+)\/connect$/u.exec(url.pathname);
  if (!match) return;
  try { return decodeURIComponent(match[1]); } catch { return; }
}

export function isConnect(request, relay) {
  return connectTarget(request, relay) !== undefined;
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
    ...(codes.includes(error?.code) && { code: error.code }),
    ...(error?.error === "relay_request_deadline_exceeded" && { code: error.error }),
    ...(failures.includes(error?.endpointFailure) && { failure: error.endpointFailure }),
    ...(reasons.includes(error?.reason) && { reason: error.reason }),
    ...(Number.isInteger(error?.endpointStatus) && error.endpointStatus >= 100
      && error.endpointStatus <= 599 && { upstream: error.endpointStatus }),
  };
}

// Playwright serializes this function into the page. Capture before the app
// handles the trusted click. Its POST may precede resolution of locator.click().
export function watchOpen() {
  const flags = { connecting: false, flashed: false };
  const clicks = { starts: 0, opens: 0 };
  const now = () => performance.timeOrigin + performance.now();
  let controls;
  const read = (text, local) => {
    if ((local && text.includes("Connecting…")) || text.includes("Connecting to example/app")) flags.connecting = true;
    if (text.includes("Relay could not reach the environment endpoint")) flags.flashed = true;
  };
  const changes = (records) => {
    for (const record of records) {
      const local = controls.contains(record.target);
      if (record.type === "characterData") {
        read(record.oldValue ?? "", local);
        read(record.target.textContent ?? "", local);
      } else {
        for (const node of [...record.addedNodes, ...record.removedNodes]) read(node.textContent ?? "", local);
      }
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
    observer.observe(document.body, { subtree: true, childList: true, characterData: true, characterDataOldValue: true });
  };
  document.addEventListener("click", click, true);
  return {
    clicks: () => ({ ...clicks }),
    stop() {
      document.removeEventListener("click", click, true);
      changes(observer.takeRecords());
      observer.disconnect();
      return { ...clicks, ...flags };
    },
  };
}

function socketHost(raw, relay) {
  try {
    const url = new URL(raw);
    if (url.protocol === "wss:" && url.port === relay.port && deviceName.test(url.hostname)
        && !url.username && !url.password && url.pathname === "/ws") return url.host;
  } catch { /* An invalid advertised address cannot identify the device. */ }
}

function linkedHost(endpoint, relay) {
  if (!endpoint?.wsBaseUrl) return;
  const host = socketHost(endpoint.wsBaseUrl, relay);
  if (host && endpoint.wsBaseUrl === "wss://" + host + "/ws" && endpoint.httpBaseUrl === "https://" + host + "/") return host;
}

// Browser click and Request.timing().startTime use epoch milliseconds.
// For events with no browser timestamp, use the time Playwright delivered
// the event. Never use JSON decoding order as the order of the requests.
const now = () => performance.timeOrigin + performance.now();
const fixture = "github.com/example/app";
const maxRecords = 32;
const elapsed = (from, to) => Number.isFinite(from) && Number.isFinite(to) ? Math.round(to - from) : null;

// responseEnd is relative to startTime. If Chromium can't supply it, use
// the time we finished reading the body. Headers alone are insufficient.
function responseTime(request, observed) {
  const { startTime, responseEnd } = request.timing();
  return startTime > 0 && responseEnd >= 0 ? startTime + responseEnd : observed;
}

async function readAttempt(request, relay, attempt, clock) {
  const response = await request.response();
  const { startTime } = request.timing();
  if (startTime > 0) attempt.sent = startTime;
  if (!response) {
    attempt.answered = clock();
    attempt.result = { status: 0, code: "no_response" };
    return;
  }
  const status = response.status();
  const body = await response.json().catch(() => null);
  attempt.answered = responseTime(request, clock());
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

// Keep only the first few redacted attempts for the report. Counts include
// every observed attempt up to the hard limit. Overflow fails the trial.
function report(attempt, started, host) {
  return {
    requestMs: elapsed(started, attempt.sent),
    responseMs: elapsed(started, attempt.answered),
    postDurationMs: elapsed(attempt.sent, attempt.answered),
    ...(attempt.result ?? { status: 0, code: "pending" }),
    ...(attempt.result?.status === 200 && { replyMatches: Boolean(host && attempt.host === host) }),
  };
}

// Match the new machine to its running row and to that row's environment.
// The list, changes and link JSON can finish decoding in any order.
export async function observeOpen(page, relay, { clock = now, timeoutMs = 25_000 } = {}) {
  const watcher = await page.evaluateHandle(watchOpen);
  const created = [];
  const running = [];
  const links = [];
  const attempts = [];
  const sockets = [];
  const detach = [];
  const ready = Promise.withResolvers();
  let overflow = false;
  let stopped = false;
  let clicks;

  const add = (list, record) => {
    // Long polling can report the same link and row many times.
    if (record.id) {
      const seen = list.find((item) => item.id === record.id && item.environment === record.environment && item.host === record.host);
      if (seen) {
        seen.at = Math.min(seen.at, record.at);
        return true;
      }
    }
    if (list.length >= maxRecords) {
      overflow = true;
      return false;
    }
    list.push(record);
    return true;
  };
  const select = () => {
    const { started, opened, starts, opens } = clicks;
    if (starts !== 1 || opens !== 1 || !Number.isFinite(started) || !Number.isFinite(opened) || started > opened) {
      return { selection: "missing_or_ambiguous_click" };
    }
    const ids = new Set(created.filter((item) => started <= item.at && item.at <= opened).map((item) => item.id));
    if (ids.size !== 1) return { selection: "missing_or_ambiguous_machine" };
    const [id] = ids;
    const rows = running.filter((item) => item.id === id && started <= item.at && item.at <= opened);
    if (new Set(rows.map((item) => item.environment)).size !== 1) return { selection: "missing_or_ambiguous_environment" };
    const { environment } = rows[0];
    const matches = links.filter((link) => link.id === id && link.environment === environment && link.at >= started);
    const hosts = new Set(matches.map((link) => link.host));
    if (hosts.size !== 1 || !matches[0].host) return { selection: "missing_or_ambiguous_link" };
    return { selection: "matched", environment, host: matches[0].host, linked: Math.min(...matches.map((item) => item.at)) };
  };

  function snapshot() {
    const { selection, environment, host, linked } = select();
    const { started, opened } = clicks;
    const ms = (at) => elapsed(started, at);
    const selected = attempts.filter((attempt) => attempt.environment === environment);
    const after = selected.filter((attempt) => attempt.sent >= opened);
    const first = after[0];
    const device = sockets.filter((socket) => socket.host === host);
    const socket = device[0];
    // A later 200 can precede a recovered socket after a 502 or lost reply.
    // Show temporal order only. Never guess which credential the app used.
    const replies = socket ? after.filter((entry) => entry.host === host && entry.answered <= socket.at) : [];
    return {
      selection, overflow, openedMs: ms(opened), linkedMs: ms(linked),
      requests: after.length, beforeOpen: selected.length - after.length, otherRequests: attempts.length - selected.length,
      linkBeforePost: Boolean(first && linked <= first.sent),
      ...(first ? report(first, started, host) : { status: 0, code: "no_matching_post" }),
      retries: Math.max(after.length - 1, 0),
      retryResults: after.slice(1, 5).map((entry) => report(entry, started, host)),
      sockets: device.length, otherSockets: sockets.length - device.length, socketMs: ms(socket?.at),
      repliesBeforeSocket: replies.length,
      soleReplyAttempt: replies.length === 1 ? after.indexOf(replies[0]) + 1 : null,
      socketToFrameMs: elapsed(socket?.at, socket?.frame),
      firstFrameMs: ms(socket?.frame), socketError: Boolean(socket?.failed), socketClosed: Boolean(socket?.closed),
    };
  }

  function changed() {
    if (!clicks || stopped) return;
    const result = snapshot();
    if (overflow || result.selection === "missing_or_ambiguous_click" || result.beforeOpen
        || (result.requests && result.code !== "pending")) ready.resolve(result);
  }

  async function onResponse(response) {
    const url = new URL(response.url());
    if (url.origin !== relay.origin || !response.ok()) return;
    const request = response.request();
    const method = request.method();
    const start = method === "POST" && url.pathname === "/v1/machines";
    const list = method === "GET" && ["/v1/machines", "/v1/machines/changes"].includes(url.pathname);
    const linked = method === "GET" && url.pathname === "/v1/environments";
    if (!start && !list && !linked) return;
    const body = await response.json().catch(() => null);
    if (!body || stopped) return;
    const at = responseTime(request, clock());
    if (linked && Array.isArray(body.environments)) {
      for (const item of body.environments) {
        if (!item?.cloudMachineId || !item.environmentId) continue;
        const host = linkedHost(item.endpoint, relay);
        if (!add(links, { at, id: item.cloudMachineId, environment: item.environmentId, host })) break;
      }
    } else if (start || (list && Array.isArray(body.machines))) {
      for (const item of start ? [body] : body.machines) {
        if (item?.repository !== fixture || !item.id) continue;
        if (start) add(created, { at, id: item.id });
        if (item.state === "running" && item.environmentId) {
          if (!add(running, { at, id: item.id, environment: item.environmentId })) break;
        }
      }
    }
    changed();
  }

  const onRequest = (request) => {
    const environment = connectTarget(request, relay);
    if (!environment) return;
    const attempt = { environment, sent: clock() };
    if (add(attempts, attempt)) {
      readAttempt(request, relay, attempt, clock).catch(() => {
        attempt.result = { status: 0, code: "no_response" };
      }).then(changed);
    }
    changed();
  };
  const onSocket = (ws) => {
    const host = socketHost(ws.url(), relay);
    if (!host) return;
    const socket = { host, at: clock() };
    if (!add(sockets, socket)) return;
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
  page.on("request", onRequest);
  page.on("response", onResponse);
  page.on("websocket", onSocket);
  return {
    async firstAnswer() {
      clicks = await watcher.evaluate((state) => state.clicks());
      changed();
      const timer = setTimeout(() => ready.resolve(snapshot()), timeoutMs);
      try { return await ready.promise; } finally { clearTimeout(timer); }
    },
    async stop() {
      const end = clock();
      stopped = true;
      page.off("request", onRequest);
      page.off("response", onResponse);
      page.off("websocket", onSocket);
      for (const off of detach) off();
      let flags;
      try {
        flags = await watcher.evaluate((state) => state.stop());
      } finally {
        await watcher.dispose();
      }
      clicks = flags;
      const { connecting, flashed } = flags;
      return { ...snapshot(), connecting, flashed, observedMs: elapsed(clicks.started, end) };
    },
  };
}
