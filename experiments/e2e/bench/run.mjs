// Measures today's path and the sealed one side by side, in a real browser,
// through a relay built from this checkout behind the CloudFront stand-in:
//
//   browser --near-- CloudFront --far-- relay --far-- CloudFront --near-- machine
//
// node run.mjs CHROMIUM [FAR_MS] [NEAR_MS] [MIB] [ROUNDS]
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { createRequire } from "node:module";
import { Stack, tunnelsTo } from "../../../scripts/t3-connect/stack.mjs";

const { chromium } = createRequire(process.env.PLAYWRIGHT ?? import.meta.url)("playwright-core");
const [executablePath, far = "0", near = "0", mib = "4", rounds = "3"] = process.argv.slice(2);
const root = path.join(import.meta.dirname, "../../..");
const tools = path.join(import.meta.dirname, "../target/release");
const directory = fs.mkdtempSync(path.join(os.tmpdir(), "e2e-"));
const children = [];
const start = (program, args, options = {}) => {
  const log = fs.openSync(path.join(directory, `${path.basename(program)}-${children.length}.log`), "a");
  const child = spawn(program, args, { stdio: ["ignore", options.pipe ? "pipe" : log, log], ...options });
  children.push(child);
  return child;
};
const free = () => new Promise((resolve) => {
  const server = net.createServer().listen(0, "127.0.0.1", () => {
    const { port } = server.address();
    server.close(() => resolve(port));
  });
});
const open = async (port) => {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const ok = await new Promise((resolve) => {
      const socket = net.connect(port, "127.0.0.1", () => { socket.destroy(); resolve(true); });
      socket.once("error", () => resolve(false));
    });
    if (ok) return;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error(`nothing listens on ${port}`);
};
/** Another port that leads to `target`, and maybe a copy of what passes. */
async function line(target, milliseconds, ...copy) {
  const port = await free();
  start(path.join(tools, "line"), [`127.0.0.1:${port}`, `127.0.0.1:${target}`, String(milliseconds), ...copy]);
  await open(port);
  return port;
}

let stack, browser;
try {
  const redis = await free();
  start("redis-server", ["--port", redis, "--dir", directory, "--appendonly", "yes", "--appendfsync", "always", "--no-appendfsync-on-rewrite", "no"].map(String));
  await open(redis);
  stack = new Stack({
    directory, binaries: path.join(root, "target/release"), redis: `redis://127.0.0.1:${redis}/0`, cloudfront: true,
    // Whoever stands between CloudFront and the relay is not the relay: that
    // one is looked at below, where its bytes reach the machine.
    line: (port) => line(port, far),
  });
  await stack.start();

  const service = await free(), end = await free();
  start(path.join(tools, "origin"), [`127.0.0.1:${service}`, path.join(import.meta.dirname, "page")]);
  await open(service);
  const terminator = start(path.join(tools, "terminator"), [`127.0.0.1:${end}`, `127.0.0.1:${service}`], { pipe: true });
  const pin = [...Buffer.from(String(await new Promise((resolve) => terminator.stdout.once("data", resolve))).trim(), "hex")];

  // What the relay handed over, byte for byte: it can read exactly this.
  const seen = { today: path.join(directory, "today.bin"), sealed: path.join(directory, "sealed.bin") };
  const origins = { today: await line(service, 0, seen.today), sealed: await line(end, 0, seen.sealed) };
  const nearPort = await line(stack.port, near);
  const proxy = tunnelsTo(() => ({ host: "127.0.0.1", port: nearPort }));
  await new Promise((resolve) => proxy.listen(0, "127.0.0.1", resolve));
  const hosts = {};
  for (const [name, port] of Object.entries(origins)) {
    const child = start(path.join(root, "target/release/tunnel-exit-node"), ["join", stack.relayUrl, "--to", `127.0.0.1:${port}`, "--name", name, "--access", "service"], {
      pipe: true,
      stdio: ["ignore", "ignore", "pipe"],
      env: { ...process.env, AGENT_UPLINK_HOME: path.join(directory, name), NODE_EXTRA_CA_CERTS: stack.ca, RELAY_CONNECTOR_PROXY: `http://127.0.0.1:${proxy.address().port}` },
    });
    let text = "";
    const said = (pattern) => new Promise((resolve, reject) => {
      const look = () => { const found = text.match(pattern); if (found) resolve(found[0]); };
      child.stderr.on("data", (part) => { text += part; look(); });
      setTimeout(() => reject(new Error(text)), 30_000).unref();
      look();
    });
    const address = await said(/https:\S*user_code=\S+/);
    const visitor = stack.browser();
    let page = await visitor.visit(address);
    page = await visitor.submit(page, { user_code: page.body.match(/value="([A-Z]{4}-[A-Z]{4})"/)?.[1] });
    page = await stack.asPerson(visitor, page);
    await visitor.submit(page, { answer: "yes" });
    hosts[name] = (await said(/https:\S+ leads to/)).split(" ")[0];
  }

  if (process.env.HOLD) {
    console.log(JSON.stringify({ hosts, nearPort, front: stack.port, relay: stack.bind, origins, service, end, directory }));
    await new Promise((resolve) => setTimeout(resolve, Number(process.env.HOLD) * 1000));
  }

  browser = await chromium.launch({
    executablePath, headless: true,
    // Every name leads to this machine, so a proxy for the internet is not asked.
    env: Object.fromEntries(Object.entries(process.env).filter(([name]) => !/_proxy$/i.test(name))),
    args: ["--no-sandbox", "--headless=new", "--ignore-certificate-errors", `--host-resolver-rules=MAP * 127.0.0.1:${nearPort}`],
  });
  console.error(browser.version(), hosts);
  const sealedUrl = `${hosts.sealed.replace("https", "wss")}/`;
  const fresh = async () => {
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const page = await context.newPage();
    page.on("console", (message) => process.env.VERBOSE && console.error("page:", message.text()));
    page.on("pageerror", (error) => console.error("page:", String(error)));
    await page.goto(`${hosts.today}/page/index.html`);
    await page.waitForFunction(() => window.ready);
    return page;
  };
  if (process.env.LAST) {
    const page = await fresh();
    console.log("one connection:", await page.evaluate(([...args]) => window.last(...args), [sealedUrl, pin, Number(process.env.LAST)]));
  }
  const results = { today: [], sealed: [] };
  for (let round = 0; round < Number(rounds); round += 1) {
    for (const name of round % 2 ? ["sealed", "today"] : ["today", "sealed"]) {
      const page = await fresh();
      results[name].push(await page.evaluate(([...args]) => window.run(...args), [name, sealedUrl, pin, Number(mib) << 20]));
      await page.context().close();
    }
  }
  const median = (values) => values.toSorted((a, b) => a - b)[values.length >> 1];
  const table = Object.fromEntries(Object.keys(results.today[0]).map((what) => [what, Object.fromEntries(
    Object.entries(results).map(([name, all]) => [name, `${Math.round(median(all.map((one) => one[what])) * 10) / 10} (${all.map((one) => Math.round(one[what])).join(", ")})`]),
  )]));
  console.table(table);

  // Another key is refused before anything is sent.
  const page = await fresh();
  const refused = await page.evaluate(([...args]) => window.refused(...args), [sealedUrl, pin.toReversed()]);
  console.log("a machine with another key:", refused);
  assert.notEqual(refused, "let in");
  const count = (name) => Number(execFileSync("grep", ["-aoc", "MARKER-only-the-two-ends", seen[name]], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim());
  const readable = (name) => { try { return count(name); } catch { return 0; } };
  console.log("lines the relay could read:", { today: readable("today"), sealed: readable("sealed") }, "bytes:", { today: fs.statSync(seen.today).size, sealed: fs.statSync(seen.sealed).size });
  assert.ok(readable("today") > 0);
  assert.equal(readable("sealed"), 0);
} catch (error) {
  console.error(error);
  console.error(`logs: ${directory}`);
  process.exitCode = 1;
} finally {
  await browser?.close();
  for (const child of children.reverse()) child.kill();
  await stack?.stop();
  await new Promise((resolve) => setTimeout(resolve, 500));
  if (!process.exitCode) fs.rmSync(directory, { recursive: true, force: true });
  setTimeout(() => process.exit(), 500);
}
