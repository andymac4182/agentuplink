// The pinned fork's web UI. No browser, packages, or network on import.
import assert from "node:assert/strict";

const ENDPOINT = /^\/v1\/environments\/[^/]+\/connect$/u;
const deviceName = /^[0-9a-f]{16}--home\.t3-connect\.test$/u;

// Route both HTTP and WebSockets. The resolver setting below also blocks
// background name lookups outside the fixture domain.
export function allowed(url, origin, relay, socket = false) {
  const target = new URL(url);
  if (target.username || target.password) return false;
  if (!socket && target.origin === origin) return true;
  return target.protocol === (socket ? "wss:" : "https:")
    && target.port === relay.port
    && (target.hostname === relay.hostname || deviceName.test(target.hostname));
}

export function isConnect(request, relay) {
  const url = new URL(request.url());
  return request.method() === "POST" && url.origin === relay.origin && ENDPOINT.test(url.pathname);
}

// Keep only known codes. Never print request headers, URL, body, remote
// messages, credentials, console content or a browser error's call trace.
export function outcome(status, error) {
  const failures = ["tunnel_down", "origin_unreachable", "invalid_response", "timeout"];
  const reasons = ["endpoint_request_failed", "endpoint_response_invalid", "environment_link_not_found",
    "managed_endpoint_allocation_not_ready", "managed_endpoint_mismatch"];
  return {
    status,
    ...(failures.includes(error?.endpointFailure) && { failure: error.endpointFailure }),
    ...(reasons.includes(error?.reason) && { reason: error.reason }),
    ...(Number.isInteger(error?.endpointStatus) && error.endpointStatus >= 100
      && error.endpointStatus <= 599 && { upstream: error.endpointStatus }),
  };
}

export function verifyOpen({ requests, status, connecting, flashed, connectedMs }) {
  assert.equal(status, 200, "the first connect must succeed");
  assert.equal(requests, 1, "the app must make only one connect request");
  assert.ok(connecting, "the page did not show the connecting state");
  assert.equal(flashed, false, "the endpoint error flashed before Connected");
  assert.ok(Number.isFinite(connectedMs), "the page never reached Connected");
}

// Validate the negative control before releasing the connector. A different
// 502 or a missing response would make subsequent recovery inconclusive.
export function verifyFirst({ relayAgeMs, status, reason, failure }, options) {
  if (options.deviceReturn) {
    assert.ok(relayAgeMs >= 1000, "the relay was still within its startup grace");
  }
  if (options.hold && !options.waitForReady) {
    assert.equal(status, 502, "expected the held connector to cause a 502");
    assert.equal(reason, "endpoint_request_failed");
    assert.equal(failure, "tunnel_down");
  }
}

export function verifyStartup(evidence, options) {
  verifyOpen(evidence);
  const { responseMs, socketMs, connectedMs, machine } = evidence;
  assert.ok(Number.isFinite(socketMs) && responseMs <= socketMs && socketMs <= connectedMs,
    "expected the device WebSocket after the credential response and before Connected");
  if (options.waitForReady) {
    assert.equal(machine.prepared, 1, "expected one prepared mint");
    assert.equal(machine.verified, 1, "expected one verified mint reply");
    if (options.hold) assert.ok(machine.down > 0, "the held machine was never probed offline");
  }
}

// Capture even a message removed before the next animation frame.
export function watchOpen() {
  const flags = { connecting: false, flashed: false };
  const read = (text) => {
    if (/Connecting…|Connecting to example\/app/u.test(text)) flags.connecting = true;
    if (text.includes("Relay could not reach the environment endpoint")) flags.flashed = true;
  };
  const observer = new MutationObserver((records) => {
    for (const record of records) {
      if (record.type === "characterData") {
        read(record.oldValue ?? "");
        read(record.target.textContent ?? "");
      } else {
        for (const node of [...record.addedNodes, ...record.removedNodes]) read(node.textContent ?? "");
      }
    }
  });
  observer.observe(document.body, { subtree: true, childList: true, characterData: true, characterDataOldValue: true });
  return () => {
    observer.disconnect();
    return flags;
  };
}

const button = (root, name) => root.getByRole("button", { name, exact: true });
const text = (root, value) => root.getByText(value, { exact: true });
const field = (dialog, name) => dialog.getByLabel(name, { exact: true });
const row = (page, name) => page.locator('[data-slot="settings-row"]').filter({
  has: page.getByRole("heading", { name, exact: true }),
});
const step = (number, action) => console.log("step", number, action);

async function configure(page, { image, clientId, privateKey }) {
  const dialog = page.getByRole("dialog");
  const open = async (heading) => button(row(page, heading), "Set up").click();
  const save = async () => {
    await button(dialog, "Save").click();
    await dialog.waitFor({ state: "hidden" });
  };

  step(1, "empty admin account");
  await text(page, "Cloud machines for your team").waitFor();
  await text(page, "Connect a cloud provider first.").waitFor();
  assert.equal(await button(page, "New machine").count(), 0);

  step(2, "Docker provider");
  await open("Cloud provider");
  await dialog.getByRole("combobox").click();
  await page.getByRole("option", { name: "Docker", exact: true }).click();
  await save();
  await text(page, "Docker: Connected").waitFor();

  step(3, "limits and invalid input");
  await open("Machines and limits");
  await field(dialog, "Image").fill(image);
  await field(dialog, "Repositories").fill("https://github.com/example/app.git\nexample/*");
  await field(dialog, "US dollars a month for the team").fill("12.50");
  const running = field(dialog, "Running machines per person");
  await running.fill("x");
  assert.ok(await button(dialog, "Save").isDisabled());
  await running.fill("3");
  await save();
  await button(page, "New machine").waitFor();

  step(4, "synthetic providers and redaction");
  await open("Anthropic key");
  await field(dialog, "API key").fill("sk-wrong-000000000000");
  await button(dialog, "Save").click();
  await dialog.getByRole("alert").filter({ hasText: /refused this key/iu }).waitFor();
  const pretend = "sk-pretend-key-1234";
  await field(dialog, "API key").fill(pretend);
  await save();
  await open("GitHub App");
  await field(dialog, "Client ID").fill(clientId);
  await field(dialog, "Private key").fill(privateKey);
  await save();
  for (const reload of [false, true]) {
    if (reload) await page.reload();
    await row(page, "GitHub App").getByText(/machines can fetch and push/u).waitFor();
    await row(page, "Anthropic key").getByText(/ends in 1234/u).waitFor();
    assert.ok(await page.evaluate((markers) => {
      const displayed = [document.body.innerText, ...Array.from(document.querySelectorAll("input,textarea"), (e) => e.value)];
      return !displayed.some((s) => markers.some((m) => s.includes(m)));
    }, [pretend, privateKey.split("\n")[1]]));
  }
}

async function startAndOpen(page, relay, { afterFirst, counters, relayStarted, options }, sockets) {
  step(5, "start synthetic machine");
  const dialog = page.getByRole("dialog");
  await button(page, "New machine").click();
  await field(dialog, "Repository").fill("example/app");
  const size = dialog.locator('p[aria-live="polite"][aria-busy="false"]');
  const before = await size.innerText();
  await dialog.getByRole("button", { name: /^Less: Memory/u }).click();
  await size.filter({ hasNotText: before }).waitFor();

  const actions = button(page, "Actions for example/app");
  const controls = actions.locator("..");
  const trace = await observeOpen(page, relay);
  const relayAgeMs = Math.floor(performance.now() - relayStarted);
  await button(dialog, "Start machine").click();
  // The locator waits only for the real control. Do not visit /status or
  // preflight the endpoint on behalf of the app before clicking.
  await button(controls, "Open").click({ timeout: 75_000 });
  const openedMs = trace.elapsed();
  step(6, "Open after " + openedMs + " ms");
  const first = { ...await trace.firstAnswer(), relayAgeMs };
  console.log("first connect", JSON.stringify({ openedMs, ...first }));
  verifyFirst(first, options);
  if (options.hold && !options.waitForReady) {
    console.log("step 6  expected tunnel_down control, releasing connector");
    afterFirst();
  }
  // Keep observing after a 502. A supervisor retry may make the page look
  // healthy again, but it cannot change the first result or pass this check.
  let connectedMs = null;
  if (first.status !== 0) {
    try {
      await text(controls, "Connected").waitFor({ timeout: 30_000 });
      connectedMs = trace.elapsed();
    } catch (error) {
      if (error.name !== "TimeoutError") throw error;
    }
  }
  const evidence = {
    ...first, ...await trace.stop(), connectedMs,
    socketMs: sockets.count ? trace.elapsed(sockets.firstAt) : null, sockets: sockets.count,
    ...(options.waitForReady && { machine: counters() }),
  };
  console.log("step 6", JSON.stringify(evidence));
  verifyStartup(evidence, options);
  return actions;
}

export async function observeOpen(page, relay) {
  const first = Promise.withResolvers();
  let requests = 0;
  const stopWatching = await page.evaluateHandle(watchOpen);
  const began = performance.now();
  const elapsed = (at = performance.now()) => Math.round(at - began);
  let linkedMs;
  let requestMs;
  // Observe the app's own link check. No extra HTTP requests, including in
  // the interval between the link becoming visible and the first POST.
  const onList = async (response) => {
    const url = new URL(response.url());
    if (linkedMs !== undefined || url.origin !== relay.origin || url.pathname !== "/v1/environments"
        || response.request().method() !== "GET" || !response.ok()) return;
    const seen = elapsed();
    const list = await response.json().catch(() => null);
    if (list?.environments?.some((env) => env.cloudMachineId)) linkedMs ??= seen;
  };
  const onRequest = (request) => {
    if (!isConnect(request, relay) || ++requests !== 1) return;
    requestMs = elapsed();
    first.resolve(request.response().then((response) => ({ response, responseMs: elapsed() }), () => null));
  };
  page.on("request", onRequest);
  page.on("response", onList);
  return {
    elapsed,
    async firstAnswer() {
      const deadline = Promise.withResolvers();
      const timeout = setTimeout(() => deadline.resolve(null), 25_000);
      const answer = await Promise.race([first.promise, deadline.promise]).finally(() => clearTimeout(timeout));
      const { response, responseMs = elapsed() } = answer ?? {};
      const error = response && !response.ok() ? await response.json().catch(() => null) : null;
      return { linkedMs, requestMs, responseMs, ...outcome(response?.status() ?? 0, error) };
    },
    async stop() {
      const flags = await stopWatching.evaluate((stop) => stop());
      page.off("request", onRequest);
      page.off("response", onList);
      await stopWatching.dispose();
      return { requests, ...flags };
    },
  };
}

async function lifecycle(page, actions, { checkMachine, oldSettings }) {
  const item = actions.locator("../..");
  const action = async (name) => {
    await actions.click();
    await page.getByRole("menuitem", { name, exact: true }).click();
  };
  step(7, "setup waits for approval");
  await text(page, "sh setup.sh").waitFor({ timeout: 60_000 });
  await checkMachine("test ! -e /workspace/app/set-up-by.txt");
  await button(page, "Run it").click();
  await item.getByText(/^Running ·/u).waitFor({ timeout: 45_000 });
  await checkMachine('test "$(cat /workspace/app/set-up-by.txt)" = setup && rm /workspace/app/set-up-by.txt');

  step(8, "close, pause and resume");
  await action("Close on this device");
  await button(item, "Open").waitFor();
  await action("Pause");
  await button(item, "Resume").click({ timeout: 45_000 });
  await button(item, "Open").waitFor({ timeout: 45_000 });

  step(9, "cancel once before deleting unsaved work");
  await checkMachine("echo hello > /workspace/app/notes.txt");
  const confirm = page.getByRole("alertdialog");
  for (const answer of ["Cancel", "Confirm"]) {
    await action("Delete…");
    await button(confirm, "Confirm").click();
    await text(confirm, "app: 1 file not committed").waitFor({ timeout: 45_000 });
    await button(confirm, answer).click();
    await confirm.waitFor({ state: "hidden" });
    if (answer === "Cancel") await checkMachine("test -f /workspace/app/notes.txt");
  }
  await page.getByText(/You have no cloud machines/u).waitFor({ timeout: 45_000 });

  step(10, "obsolete settings on an open page");
  await oldSettings();
  const dialog = page.getByRole("dialog");
  const create = button(page, "New machine");
  const warning = /Nobody can start a new cloud machine right now/u;
  await create.click();
  await field(dialog, "Repository").fill("example/app");
  await button(dialog, "Start machine").click();
  await dialog.getByText(warning).waitFor();
  await button(dialog, "Cancel").click();

  step(11, "obsolete settings after reload");
  await page.reload();
  await page.getByText(warning).waitFor();
  assert.ok(await create.isDisabled());
  const limits = row(page, "Machines and limits");
  await limits.getByText(/check the sizes and press Save/u).waitFor();

  step(12, "resave the old size");
  await button(limits, "Change").click();
  await dialog.getByText(/standard: 2 CPU, 4 GB memory/u).waitFor();
  await button(dialog, "Save").click();
  await page.getByText(warning).waitFor({ state: "hidden" });
  await create.click();
  await text(dialog, "New cloud machine").waitFor();
  await button(dialog, "Cancel").click();
}

export async function exercise(fixture) {
  const { chrome, chromium, pin, origin, saved, options, cleanup, signal } = fixture;
  const relay = new URL(saved.server.url);
  assert.equal(relay.hostname, "home.t3-connect.test");
  const browser = await chromium.launch({
    executablePath: chrome, headless: true, chromiumSandbox: true,
    handleSIGINT: false, handleSIGTERM: false, handleSIGHUP: false,
    args: [
      "--no-first-run", "--disable-background-networking", "--disable-sync", "--no-proxy-server",
      "--host-resolver-rules=MAP *.t3-connect.test 127.0.0.1, MAP localhost 127.0.0.1, MAP * ~NOTFOUND",
      "--ignore-certificate-errors-spki-list=" + pin,
    ],
  });
  const abort = () => void browser.close().catch(() => {});
  cleanup.defer(async () => {
    signal.removeEventListener("abort", abort);
    await browser.close();
  });
  signal.throwIfAborted();
  signal.addEventListener("abort", abort, { once: true });
  const context = await browser.newContext({ locale: "en-US", serviceWorkers: "block" });
  let blocked = 0;
  let errors = 0;
  await context.route("**/*", (route) => {
    if (allowed(route.request().url(), origin, relay)) return route.continue();
    blocked++;
    return route.abort();
  });
  const sockets = { count: 0, firstAt: null };
  await context.routeWebSocket("**/*", (route) => {
    if (allowed(route.url(), origin, relay, true)) {
      if (deviceName.test(new URL(route.url()).hostname)) {
        sockets.firstAt ??= performance.now();
        sockets.count++;
      }
      return route.connectToServer();
    }
    blocked++;
    return route.close();
  });
  const page = await context.newPage();
  page.setDefaultTimeout(15_000);
  page.on("console", (msg) => { if (msg.type() === "error") errors++; });
  page.on("pageerror", () => { errors++; });
  await page.addInitScript(({ origin, saved }) => {
    const key = "t3code:connect-server:v1";
    if (location.origin === origin && !localStorage.getItem(key)) localStorage.setItem(key, JSON.stringify(saved));
  }, { origin, saved });
  try {
    await page.goto(origin + "/settings/connections");
    if (!options.focus) await configure(page, fixture);
    const actions = await startAndOpen(page, relay, fixture, sockets);
    if (!options.focus) await lifecycle(page, actions, fixture);
  } finally {
    console.log("browser", JSON.stringify({ blocked, errors }));
  }
}
