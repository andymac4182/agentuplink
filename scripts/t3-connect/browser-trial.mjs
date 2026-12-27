// Opt-in synthetic headless trial. See browser-trial.md. Without --run, only check prerequisites.
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as http from "node:http";
import * as os from "node:os";
import * as path from "node:path";

import { setTimeout as tick } from "node:timers/promises";
import { disposableImage, disposableRedis, machineCounts, prerequisites, seedRepository, waitingForConnector } from "./trial-local.mjs";
import { attachMachine } from "./trial-loopback.mjs";
import { EMAIL, Stack, listen } from "./stack.mjs";
import { exercise } from "./trial-browser.mjs";

const TYPES = { ".html": "text/html", ".js": "text/javascript", ".mjs": "text/javascript", ".css": "text/css", ".json": "application/json", ".svg": "image/svg+xml", ".wasm": "application/wasm", ".woff2": "font/woff2", ".png": "image/png", ".ico": "image/x-icon", ".webmanifest": "application/manifest+json" };

// Serve only the pinned static build. Sign-in and fixture controls stay in
// the runner, never in a file, URL, or HTTP endpoint.
function webApp(web) {
  const folder = fs.realpathSync(web);
  return http.createServer((request, response) => {
    if (request.method !== "GET") return response.writeHead(405).end();
    try {
      const { pathname } = new URL(request.url, "http://localhost");
      const asked = path.join(folder, path.normalize(decodeURIComponent(pathname)));
      const file = fs.realpathSync(fs.statSync(asked, { throwIfNoEntry: false })?.isFile()
        ? asked : path.join(folder, "index.html"));
      if (!file.startsWith(folder + path.sep)) return response.writeHead(404).end();
      response.writeHead(200, { "content-type": TYPES[path.extname(file)] ?? "application/octet-stream" });
      fs.createReadStream(file).on("error", () => response.destroy()).pipe(response);
    } catch { response.writeHead(404).end(); }
  });
}

function close(server) {
  server.close();
  server.closeAllConnections();
}

// Wait for the first failed health check. In the negative control only,
// release after the first failed POST so the app can recover on its own.
function holdConnector(directory, cleanup, cancel, waitForReady) {
  const gate = Promise.withResolvers();
  if (!waitForReady) return { ready: gate.promise, afterFirst: gate.resolve };
  const file = path.join(directory, "relay.log");
  const watcher = fs.watch(file, () => {
    let lines;
    try { lines = fs.readFileSync(file, "utf8").split("\n"); }
    catch { return cancel(); }
    if (!lines.some(waitingForConnector)) return;
    watcher.close();
    console.log("step 6  relay observed tunnel_down before mint, releasing connector");
    gate.resolve();
  });
  watcher.on("error", cancel);
  cleanup.defer(() => watcher.close());
  return { ready: gate.promise };
}

async function run({ binaries, socketPath, web, chrome, require, ...inputs }, options) {
  await using cleanup = new AsyncDisposableStack();
  const controller = new AbortController();
  const cancel = () => controller.abort();
  const { signal } = controller;
  for (const event of ["SIGINT", "SIGTERM", "SIGHUP"]) {
    process.on(event, cancel);
    cleanup.defer(() => process.off(event, cancel));
  }
  const directory = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), "codex-jay-browser-"));
  cleanup.defer(() => fs.rmSync(directory, { recursive: true, force: true }));
  // Do not inherit a user's Git settings, provider keys, proxy, Docker
  // credentials, desktop profile or alternate relay configuration.
  const { PATH } = process.env;
  process.env = { PATH, HOME: directory, TMPDIR: directory, LANG: "en_US.UTF-8",
    GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_TERMINAL_PROMPT: "0",
    DOCKER_BUILDKIT: "1", RUST_LOG: "warn,t3_connect::environment=debug" };
  const { chromium } = require("playwright-core");
  const { DockerDriver, Manager, RedisStore, Vault, accessTicket, aiToken, anthropic, machinePass, serve, tellEnded } = await import("../../packages/machine-manager/src/index.ts");
  const { PretendAnthropic } = await import("../../packages/machine-manager/src/testing/anthropic.ts");
  const { FakeDriver, FakeProvider } = await import("../../packages/machine-manager/src/testing/fake.ts");
  const { PretendGitHub } = await import("../../packages/machine-manager/src/testing/github.ts");
  const { App } = await import("./app.mjs");

  signal.throwIfAborted();
  const { image, remove } = disposableImage({ ...inputs, socketPath }, directory, cleanup);
  const redis = await disposableRedis(directory, cleanup);
  signal.throwIfAborted();
  const secret = crypto.randomUUID();
  let manager;
  const calls = serve({ secret, manager: new Proxy({}, { get: (_, name) => (...options) => manager[name](...options) }) });
  await listen(calls);
  cleanup.defer(() => close(calls));
  fs.writeFileSync(path.join(directory, "machines-secret"), secret);
  const stack = new Stack({
    directory, binaries: path.resolve(binaries), redis,
    tables: `[public.machines]\nsecret_file = "${directory}/machines-secret"\nmanager = "127.0.0.1:${calls.address().port}"\nwait_for_ready = ${options.waitForReady}\n`
      + (options.deviceReturn ? "[public.http_forward]\ndevice_return_seconds = 1\n" : ""),
    tenant: `[machines]\nadmins = ["${EMAIL}"]\n`,
  });
  cleanup.defer(() => stack.stop());
  await stack.start();
  const relayStarted = performance.now();
  const counters = () => machineCounts(fs.readFileSync(path.join(directory, "relay.log"), "utf8"));
  const connector = options.hold ? holdConnector(directory, cleanup, cancel, options.waitForReady) : undefined;
  const signed = await stack.signIn("t3-web", stack.authenticator);
  signal.throwIfAborted();

  // Only the image made for this run can be selected, even in the admin UI.
  const driver = new class extends DockerDriver {
    async create(request) {
      if (request.image.ref !== image) throw new Error("Unexpected trial image");
      return super.create(request);
    }
    async delete(id) { remove(id); }
  }({ socketPath, network: "none" });
  const namespace = `browser-trial-${crypto.randomUUID()}`;
  const { T3CODE_RELAY_CONNECTOR_PATH: _, NODE_EXTRA_CA_CERTS: __, NODE_OPTIONS: ___, ...env } = stack.environment();
  const files = {
    "/tmp/ca.pem": fs.readFileSync(stack.ca, "utf8"),
    "/tmp/route.cjs": fs.readFileSync(path.join(import.meta.dirname, "route-tunnels.cjs"), "utf8"),
  };
  const store = await RedisStore.connect(redis, namespace, () => {});
  cleanup.defer(() => store.close());
  const ai = await PretendAnthropic.start();
  cleanup.defer(() => ai.stop());
  ai.keys.add("sk-pretend-key-1234");
  const github = await PretendGitHub.start();
  cleanup.defer(() => github.stop());
  seedRepository(github);
  const cloud = new FakeProvider();
  manager = new Manager({
    store, vault: new Vault(crypto.randomBytes(32)), installation: namespace,
    // Work on a machine counts as saved only at an address that is not the machine's own.
    github: { ...github.server, web: github.server.web.replace("127.0.0.1", "git.trial.test") },
    drivers: { docker: { needsKey: false, open: () => driver }, daytona: { needsKey: true, open: (key) => new FakeDriver(cloud, key) } },
    ai: { anthropic: anthropic(ai.server) },
    accessTicket: ({ id: machine, origin, user }, ticket, expiresAt) => accessTicket(secret, { origin, account: user, machine, expiresAt }, ticket),
    aiToken: ({ id: machine, origin, user, runningSince }, expiresAt) => aiToken(secret, { origin, account: user, machine, expiresAt }, runningSince),
    boot: ({ id: machine, origin, user }, git) => JSON.stringify({
      git, wait: Object.keys(files),
      join: machinePass(secret, { origin, account: user, machine, expiresAt: Date.now() + 600_000 }),
      env: { ...env, NODE_EXTRA_CA_CERTS: "/tmp/ca.pem", NODE_OPTIONS: "--require /tmp/route.cjs" },
    }),
    ended: ({ id: machine, origin, user, environmentId: environment }) => tellEnded(secret, { origin, account: user, machine, environment },
      async (url, { method, headers, body }) => await stack.browser().send(url, method, headers, body)),
  });

  const machines = async () => {
    const [tenant] = await store.tenants();
    return tenant ? (await driver.list({ owner: `${namespace}.${tenant}` })).machines : [];
  };
  const ports = { relay: stack.port, connector: stack.proxy.port, git: Number(new URL(github.url).port) };
  const attached = new Map();
  let stopping = false;
  const worker = (async () => {
    while (!stopping && !signal.aborted) {
      await manager.tick();
      for (const { id, state } of await machines()) {
        if (state !== "running" || attached.has(id)) continue;
        const bridge = await attachMachine(socketPath, id, ports, connector?.ready);
        attached.set(id, bridge);
        // Give the fixture repository a name distinct from the machine's own
        // local repositories. Only git in this disposable container sees it.
        const setup = await driver.run(id, ["git", "config", "--global", "http.curloptResolve", `git.trial.test:${ports.git}:127.0.0.1`], 10);
        if (setup.exitCode !== 0) throw new Error("Cannot configure the fixture repository");
        for (const [file, content] of Object.entries(files)) {
          const command = 'printf %s "$2" > "$1.new" && mv "$1.new" "$1"';
          const result = await driver.run(id, ["sh", "-c", command, "sh", file, content], 10);
          if (result.exitCode !== 0) throw new Error("Cannot prepare the machine");
        }
      }
      await tick(400);
    }
  })();
  worker.catch(cancel);
  cleanup.defer(async () => {
    stopping = true;
    try { await worker; } finally {
      for (const bridge of attached.values()) bridge.close();
      for (const { id } of await machines()) await driver.delete(id);
      if ((await machines()).length) throw new Error("A machine remains");
    }
  });

  async function checkMachine(command) {
    const found = await machines();
    if (found.length !== 1 || found[0].state !== "running") throw new Error("Expected one trial machine");
    const result = await driver.run(found[0].id, ["sh", "-ec", command], 10);
    if (result.exitCode !== 0) throw new Error("Fixture assertion failed");
  }

  async function oldSettings() {
    // As the first version kept them, which asked no provider.
    const [tenant] = await store.tenants();
    await store.changeCustomer(tenant, (found) => {
      const { ownSizes, limits: { usdPerHour, ...limits }, ...rest } = found.settings;
      return { ...found, settings: { ...rest, limits, sizes: { standard: { cpus: 2, memoryGb: 4, diskGb: null, arch: process.arch === "arm64" ? "arm64" : "x64" } } } };
    });
  }

  // In focused runs, prepare the same settings through the local admin API.
  if (options.focus) {
    const admin = await App.signIn(stack, signed.session);
    await admin.ok("PUT", "/v1/machine-provider", { driver: "docker" });
    await admin.ok("PUT", "/v1/machine-settings", { image: { kind: "oci", ref: image }, repositories: ["github.com/example/*"] });
    await admin.ok("PUT", "/v1/machine-github", { clientId: github.clientId, privateKey: github.privateKey });
  }

  const saved = {
    server: {
      url: stack.relayUrl, name: "Check", authorizationEndpoint: `${stack.relayUrl}/oauth/authorize`,
      tokenEndpoint: `${stack.relayUrl}/oauth/token`, pushNotifications: false,
    },
    account: {
      subject: signed.account, email: "check@example.test",
      grant: { accessToken: signed.session, refreshToken: signed.refresh, expiresAtMillis: Date.now() + 3_000_000 },
    },
  };
  // Chrome is told which certificate this one server has, for this one profile.
  const leaf = new crypto.X509Certificate(fs.readFileSync(path.join(directory, "server.pem")));
  const pin = crypto.createHash("sha256").update(leaf.publicKey.export({ type: "spki", format: "der" })).digest("base64");

  const door = webApp(web);
  const origin = `http://localhost:${await listen(door)}`;
  cleanup.defer(() => close(door));
  signal.throwIfAborted();
  await exercise({
    chromium, chrome, origin, pin, image, saved, checkMachine, oldSettings, options, relayStarted, counters,
    clientId: github.clientId, privateKey: github.privateKey, cleanup, signal, afterFirst: connector?.afterFirst,
  });
  signal.throwIfAborted();
}

const args = process.argv.slice(2);
if (args.some((flag) => !["--check", "--run", "--focus", "--wait-for-ready", "--hold-connector", "--device-return"].includes(flag))) {
  console.error("See scripts/t3-connect/browser-trial.md for the supported options");
  process.exitCode = 2;
} else {
  const spec = prerequisites();
  for (const [name, ready] of Object.entries(spec.checks)) console.log(ready ? "ready  " : "missing", name);
  if (!Object.values(spec.checks).every(Boolean)) process.exitCode = 2;
  else if (args.includes("--run") && !args.includes("--check")) {
    try {
      await run(spec, {
        waitForReady: args.includes("--wait-for-ready"), hold: args.includes("--hold-connector"),
        focus: args.includes("--focus"), deviceReturn: args.includes("--device-return"),
      });
      console.log("Passed. Trial resources removed.");
    } catch {
      // Exceptions from browsers, Git and the relay may contain credentials.
      console.error("Trial failed. Check the last reported step and verify disposal.");
      process.exitCode = 1;
    }
  }
}
