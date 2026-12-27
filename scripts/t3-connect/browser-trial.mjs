// The cloud machine screens in a real browser: a relay, its machine manager and T3 Code's web app
// on this computer, machines in Docker, and stand-ins for GitHub, Anthropic and a second provider.
// It listens on 127.0.0.1 only, uses no real key, and removes its machines when it ends (Ctrl+C).
//
//   RELAY=folder-with-tunnel-relay WEB=built-web-app IMAGE=tag REDIS_URL=redis://127.0.0.1:56379 \
//     node scripts/t3-connect/browser-trial.mjs
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as http from "node:http";
import * as os from "node:os";
import * as path from "node:path";

import { DockerDriver, Manager, RedisStore, Vault, accessTicket, aiToken, anthropic, machinePass, serve, tellEnded } from "../../packages/machine-manager/src/index.ts";
import { PretendAnthropic } from "../../packages/machine-manager/src/testing/anthropic.ts";
import { FakeDriver, FakeProvider } from "../../packages/machine-manager/src/testing/fake.ts";
import { PretendGitHub } from "../../packages/machine-manager/src/testing/github.ts";
import { App } from "./app.mjs";
import { EMAIL, Stack } from "./stack.mjs";

const { RELAY: binaries, WEB: web, IMAGE: image, REDIS_URL: redis } = process.env;
if (![binaries, web, image, redis].every(Boolean)) throw new Error("set RELAY, WEB, IMAGE and REDIS_URL");

// Docker on a Mac runs in a machine of its own, which reaches this computer under this name.
const isMac = process.platform === "darwin";
const here = isMac ? "host.docker.internal" : "127.0.0.1";
// The Mac's own temporary folder is behind a link (/var), and the relay takes no path with a link in it.
const directory = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), "browser-trial-"));
const secret = crypto.randomUUID();
let manager;
const calls = serve({ secret, manager: new Proxy({}, { get: (_, name) => (...options) => manager[name](...options) }) });
await new Promise((resolve) => calls.listen(0, "127.0.0.1", resolve));
fs.writeFileSync(path.join(directory, "machines-secret"), secret);
const stack = new Stack({
  directory, binaries: path.resolve(binaries), redis,
  tables: `[public.machines]\nsecret_file = "${directory}/machines-secret"\nmanager = "127.0.0.1:${calls.address().port}"\n`,
  tenant: `[machines]\nadmins = ["${EMAIL}"]\n`,
});
await stack.start();
const signed = await stack.signIn("t3-web", stack.authenticator);
const admin = await App.signIn(stack, signed.session);

// Docker Desktop's socket is in the home folder; /var/run/docker.sock is there only if the person turned that on.
const macSocket = path.join(os.homedir(), ".docker/run/docker.sock");
const driver = new DockerDriver(isMac ? (fs.existsSync(macSocket) ? { socketPath: macSocket } : {}) : { network: "host" });
const namespace = `browser-trial-${crypto.randomUUID()}`;
const { T3CODE_RELAY_CONNECTOR_PATH: _, NODE_EXTRA_CA_CERTS: __, NODE_OPTIONS: ___, ...env } = stack.environment();
env.RELAY_CONNECTOR_PROXY = env.RELAY_CONNECTOR_PROXY.replace("127.0.0.1", here);
const files = {
  "/tmp/ca.pem": fs.readFileSync(stack.ca, "utf8"),
  "/tmp/route.cjs": fs.readFileSync(path.join(import.meta.dirname, "route-tunnels.cjs"), "utf8").replace('host: "127.0.0.1"', `host: "${here}"`),
};
const store = await RedisStore.connect(redis, namespace, () => {});
const ai = await PretendAnthropic.start();
ai.keys.add("sk-pretend-key-1234");
const github = await PretendGitHub.start(isMac ? "127.0.0.1" : process.env.BRIDGE ?? "172.17.0.1");
github.files = {
  "t3.json": JSON.stringify({ scripts: [{ name: "Setup", command: "sh setup.sh", runOnWorktreeCreate: true }] }),
  "setup.sh": "sleep 3; id -un > set-up-by.txt\n",
};
github.add("example/app");
github.installed.add("example/app");
const cloud = new FakeProvider();
manager = new Manager({
  store, vault: new Vault(crypto.randomBytes(32)), installation: namespace,
  // Work on a machine counts as saved only at an address that is not the machine's own.
  github: { ...github.server, web: github.server.web.replace("127.0.0.1", here) },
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
  log: (event, about) => console.log(event, JSON.stringify(about)),
});

const machines = async () => {
  const [tenant] = await store.tenants();
  return tenant ? (await driver.list({ owner: `${namespace}.${tenant}` })).machines : [];
};
const given = new Set();
let isStopping = false;
const work = (async () => {
  while (!isStopping) {
    try {
      await manager.tick();
      for (const { id, state } of await machines()) {
        if (state !== "running" || given.has(id)) continue;
        for (const [file, content] of Object.entries(files)) {
          const { exitCode } = await driver.run(id, ["sh", "-c", 'printf %s "$2" > "$1.new" && mv "$1.new" "$1"', "sh", file, content], 30);
          if (exitCode !== 0) throw new Error("the machine takes no files yet");
        }
        given.add(id);
      }
    } catch (error) { console.error("again:", error.message); }
    await new Promise((resolve) => setTimeout(resolve, 400));
  }
})();

// SET_UP=1 begins with what an admin would have chosen, to try a person's screens alone.
if (process.env.SET_UP) {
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
const TYPES = { ".html": "text/html", ".js": "text/javascript", ".mjs": "text/javascript", ".css": "text/css", ".json": "application/json", ".svg": "image/svg+xml", ".wasm": "application/wasm", ".woff2": "font/woff2", ".png": "image/png", ".ico": "image/x-icon", ".webmanifest": "application/manifest+json" };
const folder = path.resolve(web);
const door = http.createServer(async (request, response) => {
  const chunks = [];
  for await (const chunk of request) chunks.push(chunk);
  const body = Buffer.concat(chunks).toString();
  try {
    const { pathname } = new URL(request.url, "http://localhost");
    if (pathname === "/start") {
      // Signed in, as the app keeps it itself, and on to the page with the screens.
      response.writeHead(200, { "content-type": "text/html" }).end(`<script>localStorage.setItem("t3code:connect-server:v1", ${JSON.stringify(JSON.stringify(saved)).replaceAll("<", "\\u003c")}); location.replace("/settings/connections");</script>`);
    } else if (pathname === "/pretend-github") {
      response.writeHead(200, { "content-type": "text/plain" }).end(`${github.clientId}\n\n${github.privateKey}`);
    } else if (pathname === "/old-settings") {
      // As the first version kept them, which asked no provider.
      const [tenant] = await store.tenants();
      await store.changeCustomer(tenant, (found) => {
        const { ownSizes, limits: { usdPerHour, ...limits }, ...rest } = found.settings;
        return { ...found, settings: { ...rest, limits, sizes: { standard: { cpus: 2, memoryGb: 4, diskGb: null, arch: process.arch === "arm64" ? "arm64" : "x64" } } } };
      });
      response.end("[]");
    } else if (pathname === "/run") {
      const answers = [];
      for (const { id } of await machines()) answers.push(await driver.run(id, ["sh", "-c", body], 30));
      response.end(JSON.stringify(answers));
    } else if (pathname === "/stop") {
      response.end("ok");
      void stop();
    } else if (request.headers["x-real-url"]) {
      // For a test without a browser of its own.
      const headers = Object.fromEntries(["authorization", "dpop", "content-type"].filter((name) => request.headers[name]).map((name) => [name, request.headers[name]]));
      const answer = await stack.browser().send(request.headers["x-real-url"], request.method, headers, body || undefined);
      response.writeHead(answer.status, { "content-type": "application/json" }).end(answer.body);
    } else {
      const asked = path.join(folder, path.normalize(decodeURIComponent(pathname)));
      const file = asked.startsWith(folder + path.sep) && fs.existsSync(asked) && fs.statSync(asked).isFile() ? asked : path.join(folder, "index.html");
      response.writeHead(200, { "content-type": TYPES[path.extname(file)] ?? "application/octet-stream" });
      fs.createReadStream(file).pipe(response);
    }
  } catch (error) { response.writeHead(502).end(String(error)); }
});
await new Promise((resolve) => door.listen(Number(process.env.PORT ?? 3999), "127.0.0.1", resolve));
async function stop() {
  if (isStopping) return;
  isStopping = true;
  await work;
  for (const { id } of await machines()) await driver.delete(id);
  calls.closeAllConnections(); calls.close();
  await store.close(); await github.stop(); await stack.stop();
  fs.rmSync(directory, { recursive: true, force: true });
  console.log("Stopped, and its machines are gone.");
  process.exit(0);
}
process.on("SIGTERM", stop);
process.on("SIGINT", stop);

// Chrome is told which certificate this one server has, for this one profile.
const leaf = new crypto.X509Certificate(fs.readFileSync(path.join(directory, "server.pem")));
const pin = crypto.createHash("sha256").update(leaf.publicKey.export({ type: "spki", format: "der" })).digest("base64");
const { hostname } = new URL(stack.relayUrl);
if (process.env.READY) fs.writeFileSync(process.env.READY, JSON.stringify({ relayUrl: stack.relayUrl, ...signed, door: door.address().port, github: { clientId: github.clientId, privateKey: github.privateKey } }));
console.log(`
Ready. Open Chrome with a profile of its own:

"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --user-data-dir="$(mktemp -d)" --no-first-run \\
  --host-resolver-rules="MAP *.${hostname.split(".").slice(1).join(".")} 127.0.0.1" \\
  --ignore-certificate-errors-spki-list=${pin} http://localhost:${door.address().port}/start

The image to type in Machines and limits: ${image}
The AI key to type: sk-pretend-key-1234   GitHub App: http://localhost:${door.address().port}/pretend-github
Settings from before: curl -X POST http://localhost:${door.address().port}/old-settings
`);
