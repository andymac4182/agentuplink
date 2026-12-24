// Runs T3 Code itself against a T3 Connect server built from this checkout:
// its relay test, its host (`t3 serve`) and its client library, unmodified.
//
//   node scripts/t3-connect/verify.mjs T3CODE_CHECKOUT
//
// Needs the Node version T3 Code pins, its dependencies installed, openssl,
// `cargo build -p t3-connect-server -p t3-connect-connector`, and a Redis at
// TUNNEL_CATALOG_REDIS_URL.  See docs/t3-connect.md.
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { promisify } from "node:util";

import { Stack } from "./stack.mjs";

const run = promisify(execFile);
const t3code = path.resolve(process.argv[2] ?? "");
const root = path.resolve(import.meta.dirname, "../..");
const redis = process.env.TUNNEL_CATALOG_REDIS_URL;
if (!process.argv[2] || !redis) {
  console.error("usage: TUNNEL_CATALOG_REDIS_URL=redis://... verify.mjs T3CODE_CHECKOUT");
  process.exit(2);
}
const binaries = process.env.T3_CONNECT_CHECK_BINARIES ?? path.join(root, "target/debug");
const directory = fs.mkdtempSync(path.join(os.tmpdir(), "t3-connect-check-"));
const stack = new Stack({ directory, binaries, redis });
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

async function client(command, environmentId = "") {
  const file = path.join(import.meta.dirname, "client.ts");
  const args = [file, t3code, command, stack.relayUrl, stack.provider.session(), environmentId];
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
  let environmentId;
  let endpoint;

  await step("the server has every operation of T3 Code's contract", async () => {
    const { operations, missing, unknown } = await client("contract");
    assert.deepEqual({ missing, unknown }, { missing: [], unknown: [] });
    return `${operations} operations`;
  });

  await step("T3 Code's own live relay test passes", async () => {
    const file = "stories/LiveStage.e2e.test.ts";
    const args = ["test", "run", "--config", "../../vite.config.ts", file];
    const vp = path.join(t3code, "infra/relay/node_modules/.bin/vp");
    const { stdout } = await run(vp, args, {
      cwd: path.join(t3code, "infra/relay"),
      env: environment({
        PATH: `${path.dirname(process.execPath)}:${process.env.PATH}`,
        RELAY_LIVE_URL: stack.relayUrl,
        RELAY_LIVE_CLERK_TOKEN: stack.provider.session(),
      }),
      timeout: 120_000,
    });
    const summary = stdout.split("\n").find((line) => /^\s*Tests\s/.test(line));
    assert.match(summary ?? stdout, /1 passed/);
  });

  await step("t3 connect link signs in and accepts the connector", async () => {
    const output = await host.cli("connect", "link", "--headless");
    assert.match(output, /Relay client ready/);
    assert.match(output, /Authorized as check@example\.test/);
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

  await step("the host's connector comes back after a server restart", async () => {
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
