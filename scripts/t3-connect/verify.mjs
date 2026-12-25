// Runs T3 Code itself against a relay built from this checkout: T3 Code's
// relay test, its host (`t3 serve`) and its client library.  T3CODE_CHECKOUT is
// one of our fork, whose hosts can start `tunnel-exit-node`.  Its people sign
// in at a real OpenID provider, or with passkeys without one.
//
//   node scripts/t3-connect/verify.mjs T3CODE_CHECKOUT [OIDC_PROVIDER] [--cloudfront]
//
// With `--cloudfront`, everything goes through a stand-in for CloudFront, on
// port 443 if this user may have it.
//
// OIDC_PROVIDER is an installed `oidc-provider` package (tried with 9.16.3):
// `npm install oidc-provider` in a directory of its own, then
// `node_modules/oidc-provider` there.  Also needs the Node version T3 Code
// pins, its dependencies installed, openssl, python3,
// `cargo build -p tunnel-relay -p tunnel-exit-node`, and a Redis at
// TUNNEL_CATALOG_REDIS_URL.  See docs/t3-connect.md.
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { promisify } from "node:util";

import { EMAIL, Stack } from "./stack.mjs";

const run = promisify(execFile);
const cloudfront = process.argv.includes("--cloudfront");
const [t3code, provider] = process.argv
  .slice(2)
  .filter((argument) => argument !== "--cloudfront")
  .map((argument) => path.resolve(argument));
const root = path.resolve(import.meta.dirname, "../..");
const redis = process.env.TUNNEL_CATALOG_REDIS_URL;
if (!t3code || !redis) {
  console.error("usage: TUNNEL_CATALOG_REDIS_URL=redis://... verify.mjs T3CODE_CHECKOUT [OIDC_PROVIDER] [--cloudfront]");
  process.exit(2);
}
const binaries = process.env.T3_CONNECT_CHECK_BINARIES ?? path.join(root, "target/debug");
const directory = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), "t3-connect-check-"));
const stack = new Stack({ directory, binaries, redis, provider, cloudfront });
const delay = (milliseconds) => new Promise((resolve) => setTimeout(resolve, milliseconds));

/** The environment of a T3 Code process: no telemetry, and its own home. */
const environment = (extra = {}) => ({
  PATH: process.env.PATH,
  HOME: directory,
  DO_NOT_TRACK: "1",
  T3CODE_NO_BROWSER: "1",
  ...stack.environment(),
  ...extra,
});

let session;
let account;

async function client(command, environmentId = "") {
  const file = path.join(import.meta.dirname, "client.ts");
  const args = [file, t3code, command, stack.relayUrl, session, account, environmentId];
  const { stdout } = await run(process.execPath, args, { env: environment(), timeout: 60_000 });
  return JSON.parse(stdout.trim().split("\n").at(-1));
}

async function until(what, seconds, probe) {
  const deadline = Date.now() + seconds * 1000;
  let last;
  while (Date.now() < deadline) {
    try {
      last = await probe();
      if (last) return last;
    } catch (error) {
      last = error;
    }
    await delay(500);
  }
  throw new Error(`${what}: not within ${seconds} s (last: ${last?.message ?? last})`);
}

class T3Host {
  #entry = path.join(t3code, "apps/server/src/bin.ts");
  #base = ["--base-dir", path.join(directory, "t3")];

  async cli(...args) {
    const { stdout } = await run(process.execPath, [this.#entry, ...args, ...this.#base], {
      env: environment(),
      cwd: directory,
      timeout: 60_000,
    });
    return stdout;
  }

  /** Run a command that waits for a person, and be that person. */
  async signIn(args, act) {
    const command = [process.execPath, this.#entry, ...args, ...this.#base];
    // It reads keys, so it wants a terminal.
    const terminal = "import pty, sys; sys.exit(pty.spawn(sys.argv[1:]) >> 8)";
    const child = spawn("python3", ["-c", terminal, ...command], {
      env: environment({ TERM: "dumb", COLUMNS: "1000" }),
      cwd: directory,
    });
    let output = "";
    const ended = new Promise((resolve) => child.once("exit", resolve));
    const done = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`${args}: no end: ${output}`)), 60_000);
      let address;
      child.stdout.on("data", (text) => {
        output += text;
        address ??= output.match(/https:\/\/home\.[^\s\u001b]+(?=\s)/)?.[0];
        if (!address) return;
        child.stdout.removeAllListeners("data").on("data", (more) => (output += more));
        act(address).catch(reject);
      });
      child.once("exit", (code) => {
        clearTimeout(timer);
        if (code === 0) resolve();
        else reject(new Error(`${args} ended with ${code}: ${output}`));
      });
    });
    try {
      await done;
    } finally {
      child.kill();
      await ended;
    }
    return output;
  }

  async start() {
    const port = await new Promise((resolve) => {
      const server = net.createServer().listen(0, "127.0.0.1", () => {
        const { port } = server.address();
        server.close(() => resolve(port));
      });
    });
    const log = fs.openSync(path.join(directory, "host.log"), "a");
    this.child = spawn(
      process.execPath,
      [this.#entry, "serve", "--port", String(port), "--host", "127.0.0.1", ...this.#base],
      { env: environment(), cwd: directory, stdio: ["ignore", log, log] },
    );
    fs.closeSync(log);
  }

  async stop() {
    if (!this.child || this.child.exitCode !== null) return;
    const exited = new Promise((resolve) => this.child.once("exit", resolve));
    this.child.kill("SIGTERM");
    await exited;
  }
}

const host = new T3Host();
const step = async (name, action) => {
  const started = performance.now();
  const detail = await action();
  const seconds = ((performance.now() - started) / 1000).toFixed(1);
  console.log(`ok   ${name} (${seconds} s)${detail ? `: ${detail}` : ""}`);
};

const online = (environmentId) =>
  until("the host is online", 60, async () => {
    const status = await client("status", environmentId);
    return status.status === "online" && status;
  });

let failed = false;
try {
  await stack.start();
  ({ session, account } = await stack.signIn("t3-web"));
  let environmentId;
  let endpoint;

  await step("the relay has every operation of T3 Code's contract", async () => {
    const { operations, missing: lacks, unknown } = await client("contract");
    // Phones get their push addresses from the gateway that holds Apple's and
    // Google's credentials for T3 Code's app, not from here (docs/encrypted-push.md).
    const missing = lacks.filter((operation) => !operation.includes(" /v1/sealed-push/addresses"));
    assert.deepEqual({ missing, unknown }, { missing: [], unknown: [] });
    return `${operations} operations`;
  });

  await step("the relay's copy of the contract is this T3 Code's", async () => {
    const script = path.join(import.meta.dirname, "contract.ts");
    const { stdout } = await run(process.execPath, [script, t3code], { maxBuffer: 1 << 24 });
    const copy = path.join(root, "crates/t3-connect/src/contract.openapi.json");
    assert.deepEqual(JSON.parse(fs.readFileSync(copy, "utf8")), JSON.parse(stdout));
  });

  await step("T3 Code's own live relay test passes", async () => {
    const file = "stories/LiveStage.e2e.test.ts";
    const args = ["test", "run", "--config", "../../vite.config.ts", file];
    const phone = await stack.signIn("t3-mobile");
    const vp = path.join(t3code, "infra/relay/node_modules/.bin/vp");
    const { stdout } = await run(vp, args, {
      cwd: path.join(t3code, "infra/relay"),
      env: environment({
        PATH: `${path.dirname(process.execPath)}:${process.env.PATH}`,
        RELAY_LIVE_URL: stack.relayUrl,
        RELAY_LIVE_CLERK_TOKEN: phone.session,
      }),
      timeout: 120_000,
    });
    const summary = stdout.split("\n").find((line) => /^\s*Tests\s/.test(line));
    assert.match(summary ?? stdout, /1 passed/);
  });

  await step("t3 connect login signs in with a browser on the same machine", async () => {
    const output = await host.signIn(["connect", "login"], async (address) => {
      // What the script on this page does with what follows the `#`.
      const page = new URL(address);
      const browser = stack.browser();
      const { body } = await browser.visit(page.href);
      assert.match(body, /location\.replace\('\/oauth\/authorize\?'/);
      const asked = new URLSearchParams(page.hash.slice(1));
      const query = new URLSearchParams({
        response_type: "code",
        client_id: "t3-code-cli",
        redirect_uri: `http://127.0.0.1:${asked.get("port")}/callback`,
        scope: "openid profile email offline_access",
        state: asked.get("state"),
        code_challenge: asked.get("challenge"),
        code_challenge_method: "S256",
      });
      const first = await browser.visit(`${stack.relayUrl}/oauth/authorize?${query}`);
      const question = await stack.asPerson(browser, first);
      const answer = await fetch(await browser.leave(question, { answer: "yes" }));
      assert.equal(answer.status, 200);
    });
    assert.ok(output.includes(EMAIL), output);
    await host.cli("connect", "logout");
  });

  await step("t3 connect link signs in from another machine and accepts the connector", async () => {
    const link = ["connect", "link", "--headless"];
    const output = await host.signIn(link, async (address) => {
      const browser = stack.browser();
      const page = await browser.visit(address);
      const first = await browser.submit(page, {
        user_code: page.body.match(/value="([A-Z]{4}-[A-Z]{4})"/)[1],
      });
      const question = await stack.asPerson(browser, first);
      const answer = await browser.submit(question, { answer: "yes" });
      assert.match(answer.body, /The machine is signed in/);
    });
    assert.match(output, /Relay client ready/);
    assert.ok(output.includes(`Authorized as ${EMAIL}`), output);
  });

  await step("T3 Code's client is told this server's tunnel limit", async () => {
    assert.equal(await client("limit"), 16);
  });

  await step("t3 serve links itself and comes online", async () => {
    await host.start();
    const [environment] = await until("the environment is listed", 60, async () => {
      const environments = await client("list");
      return environments.length > 0 && environments;
    });
    environmentId = environment.environmentId;
    endpoint = environment.endpoint.httpBaseUrl;
    await online(environmentId);
    return endpoint;
  });

  const connects = async () => {
    const connection = await until("a client connects", 60, () => client("connect", environmentId));
    assert.equal(connection.answer, "Success");
    assert.equal(connection.environmentId, environmentId);
    assert.equal(connection.httpBaseUrl, endpoint);
    return `authorized in ${connection.authorizedInMs} ms`;
  };
  await step("T3 Code's client signs in to the host and calls it over WebSocket", connects);

  await step("an app pairs with the host by its tunnel address and a code", async () => {
    const create = ["auth", "pairing", "create", "--base-url", endpoint, "--json"];
    const { pairUrl } = JSON.parse(await host.cli(...create));
    assert.ok(pairUrl.startsWith(`${endpoint}pair#token=`), pairUrl);
    assert.deepEqual(await client("pair", pairUrl), { answer: "Success", environmentId });
  });

  await step("the host's connector comes back after a relay restart", async () => {
    await stack.stopServer();
    await stack.serve();
    await online(environmentId);
    return await connects();
  });

  await step("the host keeps its name after its own restart", async () => {
    await host.stop();
    const status = await client("status", environmentId);
    assert.equal(status.status, "offline");
    await host.start();
    await online(environmentId);
    return await connects();
  });

  await step("an unlinked host is gone", async () => {
    await client("unlink", environmentId);
    assert.deepEqual(await client("list"), []);
    await assert.rejects(client("connect", environmentId));
  });

  await step("t3 connect --for is approved by a signed-in person", async () => {
    await host.cli("connect", "unlink");
    const filed = await host.cli("connect", "--for", EMAIL, "--json");
    const api = async (method, route, body) => {
      const headers = { authorization: `Bearer ${session}`, "content-type": "application/json" };
      const answer = await stack.browser().send(`${stack.relayUrl}${route}`, method, headers, body);
      assert.equal(answer.status, 200, `${route}: ${answer.body} ${filed}`);
      return JSON.parse(answer.body);
    };
    const route = "/v1/client/host-requests";
    const { requests } = await api("GET", route);
    assert.equal(requests.length, 1);
    const [{ requestId, hostKeyThumbprint }] = requests;
    await api("POST", `${route}/${requestId}/approve`, JSON.stringify({ hostKeyThumbprint }));
    await online(environmentId);
    return await connects();
  });
} catch (error) {
  failed = true;
  console.error(`FAIL ${error.stack}\n${error.stdout ?? ""}\n${error.stderr ?? ""}`);
} finally {
  await host.stop();
  await stack.stop();
  if (failed) console.error(`logs: ${directory}`);
  else fs.rmSync(directory, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
