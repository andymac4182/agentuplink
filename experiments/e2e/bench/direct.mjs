// How long a machine takes to open: today, sealed inside today's connection,
// and sealed with TLS that a trial relay passes through:
//
//   browser --near-- CloudFront --far-- relay --far-- CloudFront --near-- machine
//
// node direct.mjs [FAR_MS] [NEAR_MS] [ROUNDS]
import { execFile, execFileSync, spawn } from "node:child_process";
import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { promisify } from "node:util";
import { Stack, tunnelsTo } from "../../../scripts/t3-connect/stack.mjs";

const [far = "0", near = "0", rounds = "5"] = process.argv.slice(2);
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

let stack;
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

  const service = await free();
  start(path.join(tools, "origin"), [`127.0.0.1:${service}`, path.join(import.meta.dirname, "page")]);
  await open(service);
  const nearPort = await line(stack.port, near);
  const proxy = tunnelsTo(() => ({ host: "127.0.0.1", port: nearPort }));
  await new Promise((resolve) => proxy.listen(0, "127.0.0.1", resolve));
  const program = path.join(root, "target/release/tunnel-exit-node");
  const env = { ...process.env, AGENT_UPLINK_HOME: path.join(directory, "machine"), NODE_EXTRA_CA_CERTS: stack.ca, RELAY_CONNECTOR_PROXY: `http://127.0.0.1:${proxy.address().port}` };
  const child = start(program, ["join", stack.relayUrl, "--to", `127.0.0.1:${service}`, "--name", "app", "--access", "service", "--sealed", "on"], {
    pipe: true, stdio: ["ignore", "ignore", "pipe"], env,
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
  const host = new URL((await said(/https:\S+ leads to/)).split(" ")[0]).hostname;
  const invite = execFileSync(program, ["apps", "invite", stack.relayUrl, "--name", "app"], { env, stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
  const direct = await line(stack.bind, Number(near) + Number(far));
  const example = path.join(root, "target/release/examples/opening");
  const told = await promisify(execFile)(example, [host, nearPort, direct, stack.ca, invite, rounds, near, far].map(String));
  if (process.env.VERBOSE) console.log(told.stderr);
  console.log(told.stdout);
} finally {
  for (const child of children.reverse()) child.kill();
  await stack?.stop();
  await new Promise((resolve) => setTimeout(resolve, 500));
  if (!process.exitCode) fs.rmSync(directory, { recursive: true, force: true });
  setTimeout(() => process.exit(), 500);
}
