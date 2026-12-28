// The pinned fork's web UI. No browser, packages, or network on import.
import assert from "node:assert/strict";

import { completedHttp, deviceName, observeOpen } from "./trial-open.mjs";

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

export function verifyOpen({ requests, status, connecting, flashed, errorVisibilityUncertain, connectedMs, firstUi }) {
  assert.equal(status, 200, "the first connect must succeed");
  assert.equal(requests, 1, "the app must make only one connect request");
  assert.ok(connecting, "the page did not show the connecting state");
  assert.equal(flashed, false, "the endpoint error flashed before Connected");
  assert.ok(!errorVisibilityUncertain, "endpoint error visibility was uncertain");
  assert.ok(Number.isFinite(connectedMs), "the page never reached Connected");
  assert.equal(firstUi, "connected", "the first selected UI result was not Connected");
}

// Validate the negative control before releasing the connector. A different
// 502 or a missing response would make subsequent recovery inconclusive.
export function verifyFirst(first, options, { beforeRelease = true } = {}) {
  const { relayAgeMs, status, reason, failure } = first;
  assert.equal(first.overflow, false, "the bounded observation overflowed");
  assert.equal(first.unmatchedRequests, 0, "unmatched connect route or page event");
  assert.equal(first.selection, "matched", "missing or ambiguous selection");
  assert.ok(!first.staleUi, "the selected row or its result was stale");
  assert.equal(first.beforeOpen, 0, "the selected environment was contacted before Open");
  assert.ok(first.linkBeforePost, "no selected link before the first POST");
  assert.ok(first.openedMs <= first.requestMs, "the connect POST preceded the Open click");
  assert.notEqual(first.code, "pending", "the first response was still pending at the observation deadline");
  if (options.deviceReturn) {
    assert.ok(relayAgeMs >= 1000, "the relay was still within its startup grace");
  }
  if (options.hold && !options.waitForReady) {
    assert.equal(status, 502, "expected the held connector to cause a 502");
    assert.equal(first.code, "environment_endpoint_unavailable");
    assert.equal(reason, "endpoint_request_failed");
    assert.equal(failure, "tunnel_down");
    assert.ok(first.typedTunnelDown && !first.extraError, "expected the typed tunnel_down response alone");
    if (!beforeRelease) return;
    assert.ok(first.requests === 1 && !first.otherRequests && !first.retries, "another connect preceded release");
    assert.ok(!first.sockets && !first.deviceRequests && !first.statusRequests, "device traffic preceded release");
    assert.ok(first.connectedMs === null && !first.currentConnected, "the UI already reported Connected before release");
  }
}

export function verifyStartup(evidence, options) {
  // The negative control's no-retry checks apply at release. A retry
  // observed afterwards must still leave the first POST as a failure.
  verifyFirst(evidence, options, { beforeRelease: false });
  verifyOpen(evidence);
  const { responseMs, socketMs, firstFrameMs, connectedMs, machine } = evidence;
  assert.equal(evidence.replyMatches, true, "the reply must identify the selected environment and endpoint");
  assert.ok(evidence.soleReplyAttempt === 1 && Number.isFinite(socketMs) && responseMs <= socketMs && socketMs <= connectedMs,
    "expected the selected device WebSocket after the credential response and before Connected");
  assert.ok(!evidence.socketError && !evidence.socketClosed, "the selected WebSocket failed or closed");
  assert.ok(Number.isFinite(firstFrameMs) && socketMs <= firstFrameMs && firstFrameMs <= connectedMs,
    "no server frame on the selected WebSocket");
  assert.ok(evidence.oneSocket && evidence.sockets === 1, "expected exactly one eligible selected WebSocket");
  assert.ok(evidence.currentConnected && evidence.uiOrdered, "Connected appeared out of order on the selected row");
  assert.ok(!evidence.statusRequests || completedHttp(evidence.firstStatus), "the first selected status request must succeed");
  assert.ok(completedHttp(evidence.firstHttp), "the first selected device HTTP request must succeed");
  assert.ok(evidence.credentialBeforeHttp, "the credential must arrive before the first device HTTP request");
  assert.ok(evidence.httpBeforeSocket, "the first device HTTP request must finish before the WebSocket");
  assert.ok(evidence.bootstrap?.ordered && evidence.retries === 0,
    "expected one successful token exchange then one successful ticket before the WebSocket, without retries");
  if (options.waitForReady) {
    assert.equal(evidence.otherRequests, 0, "other connects make the selection ambiguous");
    assert.equal(evidence.routedRequests, 1, "expected exactly one routed connect POST");
    assert.ok(machine && !machine.unreadable && !machine.partial, "the relay trace was incomplete");
    assert.equal(machine.prepared, 1, "expected one prepared mint");
    assert.equal(machine.verified, 1, "expected one verified mint reply");
    assert.ok(machine.matched && machine.valid && machine.ordered && machine.atReply,
      "the selected POST needs a single ordered Open trace by reply headers");
    if (options.hold) {
      assert.ok(machine.down > 0, "the held machine was never probed offline");
      assert.ok(evidence.connector?.cause === "offline_probe" && evidence.connector.ordered,
        "no fresh offline probe while the selected Open and connector were blocked");
    }
  }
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

export async function startAndOpen(page, relay, { connector, counters, relayStarted, options, saved, clock }) {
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
  const trace = await observeOpen(page, relay, {
    connector, account: saved.account.subject, counters: options.waitForReady ? counters : undefined, clock,
  });
  const relayAgeMs = Math.floor(performance.now() - relayStarted);
  let evidence;
  try {
    await button(dialog, "Start machine").click();
    // Wait only for the real control, with the observer already installed.
    // Never visit the endpoint or poll for a link on the app's behalf.
    await button(controls, "Open").click({ timeout: 75_000 });
    const first = { ...await trace.firstAnswer(), relayAgeMs };
    console.log("first connect", JSON.stringify(first));
    verifyFirst(first, options);
    if (options.hold && !options.waitForReady) {
      const released = await trace.releaseControl((latest) => verifyFirst({ ...latest, relayAgeMs }, options));
      assert.ok(released, "the connector was not blocked at the first failure");
      step(6, "expected tunnel_down control, released connector");
    }
    // A supervisor can retry even after an uncertain mint. Keep observing
    // through Connected or the bounded UI wait, without driving a retry.
    try {
      await text(controls, "Connected").waitFor({ timeout: 30_000 });
    } catch (error) {
      if (error.name !== "TimeoutError") throw error;
      // Preserve the first rendered state even if it disappeared again.
      throw new Error("The selected row did not remain Connected");
    }
  } finally {
    const final = await trace.stop();
    evidence = { ...final, relayAgeMs };
    console.log("step 6", JSON.stringify(evidence));
  }
  verifyStartup(evidence, options);
  return actions;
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
  await context.routeWebSocket("**/*", (route) => {
    if (allowed(route.url(), origin, relay, true)) {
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
    const actions = await startAndOpen(page, relay, fixture);
    if (!options.focus) await lifecycle(page, actions, fixture);
  } finally {
    console.log("browser", JSON.stringify({ blocked, errors }));
  }
}
