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
import { execFile } from "node:child_process";
import { once } from "node:events";
import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { promisify } from "node:util";

import { T3Host } from "./host.mjs";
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

let host;
const step = async (name, action) => {
  const started = performance.now();
  const detail = await action();
  const seconds = ((performance.now() - started) / 1000).toFixed(1);
  console.log(`ok   ${name} (${seconds} s)${detail ? `: ${detail}` : ""}`);
};

// T3 Code fixes its CLI listener at this port (apps/server/src/cloud/publicConfig.ts).
// Keep setup's ephemeral listeners and outbound connections from claiming it.
const cliPort = net.createServer((socket) => socket.destroy());
let failed = false;
try {
  await once(cliPort.listen(34338, "127.0.0.1"), "listening");
  await stack.start();
  host = new T3Host({ t3code, stack, directory });
  await host.signIn();
  const client = host.client.bind(host);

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
      env: host.environment({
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
    await cliPort[Symbol.asyncDispose]();
    const output = await host.withPerson(["connect", "login"], async (address) => {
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
    const output = await host.link();
    assert.ok(output.includes(`Authorized as ${EMAIL}`), output);
  });

  await step("T3 Code's client is told this server's tunnel limit", async () => {
    assert.equal(await client("limit"), 16);
  });

  await step("t3 serve links itself and comes online", async () => {
    await host.start();
    return host.endpoint;
  });

  const connects = () => host.connects();
  await step("T3 Code's client signs in to the host and calls it over WebSocket", connects);

  await step("an app pairs with the host by its tunnel address and a code", async () => {
    const pairUrl = await host.pairing();
    const { environmentId } = host;
    assert.deepEqual(await client("pair", pairUrl), { answer: "Success", environmentId });
  });

  await step("the host's connector comes back after a relay restart", async () => {
    await stack.stopServer();
    await stack.serve();
    await host.online();
    return await connects();
  });

  await step("the host keeps its name after its own restart", async () => {
    await host.stop();
    const { environmentId, endpoint } = host;
    const status = await client("status", environmentId);
    assert.equal(status.status, "offline");
    await host.start();
    assert.deepEqual([host.environmentId, host.endpoint], [environmentId, endpoint]);
    return await connects();
  });

  const conditionalUnlink = async (id, linkedAt) => {
    const route = new URL(`/v1/client/environment-links/${encodeURIComponent(id)}`, stack.relayUrl);
    route.searchParams.set("linkedAt", linkedAt);
    const reply = await stack.browser().send(route.href, "DELETE", {
      authorization: `Bearer ${host.session}`,
    });
    assert.equal(reply.status, 200);
    return JSON.parse(reply.body);
  };
  const id = host.environmentId;
  const currentLink = async () => {
    const row = (await client("list")).find((link) => link.environmentId === id);
    assert.equal(typeof row?.linkedAt, "string");
    assert.equal(row.endpoint.httpBaseUrl, host.endpoint);
    return row.linkedAt;
  };
  const original = await currentLink();
  await step("an unlinked host is gone", async () => {
    assert.deepEqual(await conditionalUnlink(id, "1970-01-01T00:00:00.000Z"), { ok: false });
    assert.ok((await client("list")).some((link) => link.environmentId === id));
    await client("unlink", host.environmentId);
    assert.deepEqual(await client("list"), []);
    await assert.rejects(client("connect", host.environmentId));
  });

  await step("t3 connect --for is approved by a signed-in person", async () => {
    await host.cli("connect", "unlink");
    const filed = await host.cli("connect", "--for", EMAIL, "--json");
    const api = async (method, route, body) => {
      const headers = { authorization: `Bearer ${host.session}`, "content-type": "application/json" };
      const answer = await stack.browser().send(`${stack.relayUrl}${route}`, method, headers, body);
      assert.equal(answer.status, 200, `${route}: ${answer.body} ${filed}`);
      return JSON.parse(answer.body);
    };
    const route = "/v1/client/host-requests";
    const { requests } = await api("GET", route);
    assert.equal(requests.length, 1);
    const [{ requestId, hostKeyThumbprint }] = requests;
    await api("POST", `${route}/${requestId}/approve`, JSON.stringify({ hostKeyThumbprint }));
    await host.online();
    return await connects();
  });

  await step("the old link cannot unlink the same host after approval", async () => {
    const replacement = await currentLink();
    assert.notEqual(replacement, original);
    assert.deepEqual(await conditionalUnlink(id, original), { ok: false });
    assert.equal(await currentLink(), replacement);
    await connects();
    assert.deepEqual(await conditionalUnlink(id, replacement), { ok: true });
    assert.deepEqual(await client("list"), []);
    await assert.rejects(client("connect", id));
  });
} catch (error) {
  failed = true;
  console.error(`FAIL ${error.stack}\n${error.stdout ?? ""}\n${error.stderr ?? ""}`);
} finally {
  if (cliPort.listening) await cliPort[Symbol.asyncDispose]();
  await host?.stop();
  await stack.stop();
  if (failed) console.error(`logs: ${directory}`);
  else fs.rmSync(directory, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
