// What a person who works in T3 Code sees while the relay is updated under
// them: every state of their app, and every second without an answer.
//
//   node scripts/t3-connect/updates.mjs T3CODE_CHECKOUT RESULT FROM TO [CONNECTOR] [--away SECONDS,...] [--kill] [--held]
//
// FROM, TO and CONNECTOR are directories with a `tunnel-relay` or a
// `tunnel-exit-node`.  The machine keeps the connector of CONNECTOR, or of FROM.  For each of SECONDS the
// relay of FROM stops, stays away for so long, and that of TO starts; after
// 33 s of peace, after which the apps count from new, it goes back the same way.  A web app and a phone app are open
// all the time.  With --held requests wait for the relay instead of failing.  It needs `redis-server`, and what `verify.mjs --cloudfront` does.
import { spawn } from "node:child_process";
import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import * as readline from "node:readline";
import { parseArgs } from "node:util";

import { Cluster } from "./cluster.mjs";
import { delay, T3Host, until } from "./host.mjs";
import { OpenApp } from "./open-app.mjs";
import { Stack } from "./stack.mjs";
import { longestSilence, reconnectContext } from "./update-gaps.mjs";

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: { away: { type: "string", default: "0,3,10" }, kill: { type: "boolean", default: false }, held: { type: "boolean", default: false }, cluster: { type: "string" }, drops: { type: "string", default: "0" } },
});
const [t3code, result, from, to, connector = from] = positionals.map((it) => path.resolve(it));
const directory = fs.mkdtempSync(path.join(os.tmpdir(), "t3-updates-"));

const port = await new Promise((resolve) => {
  const server = net.createServer().listen(0, "127.0.0.1", () => {
    const { port } = server.address();
    server.close(() => resolve(port));
  });
});
const redis = spawn("redis-server", [
  ...["--port", String(port), "--bind", "127.0.0.1", "--dir", directory, "--save", ""],
  ...["--appendonly", "yes", "--appendfsync", "always"],
], { stdio: "ignore" });
await until("Redis answers", 15, () => new Promise((resolve) => {
  const socket = net.connect(port, "127.0.0.1", () => (socket.destroy(), resolve(true)));
  socket.once("error", () => resolve(false));
}));

/** One app, and all it said. */
class Watched {
  said = [];

  constructor(name, host, extra = {}) {
    this.name = name;
    const environment = { ...host.environment(), T3_CONNECT_CHECK_ENDPOINT: host.endpoint, ...extra };
    this.child = spawn(process.execPath, host.clientCommand("session", host.environmentId), { env: environment });
    this.errors = "";
    this.child.stderr.on("data", (text) => (this.errors += text));
    readline.createInterface({ input: this.child.stdout }).on("line", (line) => {
      if (line.startsWith("{")) this.said.push(JSON.parse(line));
    });
  }

  phase() {
    return this.said.findLast(({ phase }) => phase)?.phase;
  }

  /** From just before `stopped`: states, and the longest time without each kind of answer. */
  since(stopped) {
    const seconds = (at) => Number(((at - stopped) / 1000).toFixed(2));
    const start = stopped - 1_500;
    const end = Date.now();
    const mine = this.said.filter(({ at }) => at >= start && at <= end);
    const changes = mine.filter(({ phase }) => phase);
    const states = changes.map(({ at, ...state }) => ({ after: seconds(at), ...state }));
    const resumed = changes.findLast(({ at, phase }, i) =>
      at >= stopped && phase === "connected" && changes[i - 1]?.phase !== "connected",
    );
    const quiet = (key, good) => {
      const at = mine.filter((it) => good(it[key])).map((it) => it.at);
      return longestSilence(at, start, stopped, end);
    };
    const answers = (key) => {
      const all = {};
      for (const it of mine) if (it[key] !== undefined) all[it[key]] = (all[it[key]] ?? 0) + 1;
      return all;
    };
    const lines = mine.filter(({ line }) => line !== undefined);
    return {
      app: this.name,
      connectedAgain: resumed && seconds(resumed.at),
      page: { silent: quiet("page", (it) => it === "200"), answers: answers("page") },
      request: { silent: quiet("request", (it) => it === "200"), answers: answers("request") },
      terminal: { silent: quiet("line", (it) => it !== undefined), last: lines.at(-1)?.line },
      states,
    };
  }
}

const relay = "redis_restart_continuity_seconds = 5";
const redisUrl = `redis://127.0.0.1:${port}/`;
const stack = values.cluster
  ? new Cluster({ program: path.resolve(values.cluster), redis: redisUrl, binaries: connector })
  : new Stack({ directory, binaries: connector, redis: redisUrl, cloudfront: true, relay });
if (!values.cluster) stack.program = from;
const context = reconnectContext(values);
stack.held = context.heldByTestListener;
console.log(stack.held ? "Reconnect with a synthetic listener holding requests" : "Reconnect without a holding listener");
const silence = ({ silent }) => (silent.lowerBound ? "≥" : "") + silent.seconds;
const watched = [];
const host = new T3Host({ t3code, stack, directory: path.join(directory, "home") });
fs.mkdirSync(host.directory);
const told = [];
try {
  await stack.start();
  const tunnels = new Set();
  if (values.cluster) {
    host.authenticator = await stack.join(await stack.invite("one", "one@example.test"));
    stack.server.on("connection", (socket) => {
      tunnels.add(socket);
      socket.once("close", () => tunnels.delete(socket));
    });
  }
  await host.signIn();
  await host.link();
  await host.start();
  await host.connects();
  const typist = new OpenApp(host);
  await typist.open();
  const terminal = { threadId: "accept", terminalId: "counter" };
  await typist.call("terminal.open", { ...terminal, cwd: directory, cols: 80, rows: 24 });
  const count = "i=0; while :; do i=$((i+1)); echo count-$i-; sleep 0.2; done\n";
  await typist.call("terminal.write", { ...terminal, data: count });
  typist.close();
  watched.push(new Watched("web", host), new Watched("phone", host, { T3_CONNECT_CHECK_APP: "mobile" }));
  /** Do something to them while both work, and tell how they took it. */
  const breaks = async (name, act) => {
    await until("both apps are connected", 90, () => watched.every((it) => it.phase() === "connected"));
    await delay(33_000);
    const stopped = Date.now();
    await act();
    await delay(3_000);
    await until("both apps are connected", 120, () => watched.every((it) => it.phase() === "connected"));
    await delay(8_000);
    told.push({ ...context, to: name, away: 0, servedAfter: 0, apps: watched.map((it) => it.since(stopped)) });
    fs.writeFileSync(result, JSON.stringify(told, null, 1));
    console.log(`${name}: ${told.at(-1).apps.map((it) => `${it.app} ${it.connectedAgain} s, silent page ${silence(it.page)} terminal ${silence(it.terminal)}`).join("; ")}`);
  };
  for (let drop = 0; drop < Number(values.drops); drop += 1) {
    if (values.cluster) {
      await breaks("the machine's relay goes, two others stay", () => {
        stack.machinesAt = (stack.machinesAt + 1) % stack.ports.length;
        for (const socket of tunnels) socket.destroy();
      });
    } else await breaks("the server stays, and every connection to it goes", () => stack.dropConnections());
  }
  for (const away of values.cluster ? [] : values.away.split(",").filter(Boolean).map(Number)) {
    for (const program of [to, from]) {
      await until("both apps are connected", 90, () => watched.every((it) => it.phase() === "connected"));
      await delay(33_000);
      const stopped = Date.now();
      await stack.stopServer(values.kill ? "SIGKILL" : "SIGTERM");
      const ended = Date.now();
      await delay(away * 1000);
      stack.program = program;
      await stack.serve();
      const serves = Date.now();
      await until("both apps are connected", 120, () => watched.every((it) => it.phase() === "connected" && it.said.findLast(({ phase }) => phase).at > stopped));
      await delay(8_000);
      const update = {
        ...context,
        to: path.basename(program),
        away,
        stopTook: (ended - stopped) / 1000,
        servedAfter: (serves - stopped) / 1000,
        apps: watched.map((it) => it.since(stopped)),
      };
      told.push(update);
      fs.writeFileSync(result, JSON.stringify(told, null, 1));
      const brief = ({ app, connectedAgain, page, request, terminal }) =>
        `${app}: connected ${connectedAgain} s, silent page ${silence(page)} request ${silence(request)} terminal ${silence(terminal)}`;
      console.log(`to ${update.to}, away ${away}: stop ${update.stopTook}, serves ${update.servedAfter}; ${update.apps.map(brief).join("; ")}`);
    }
  }
} catch (error) {
  console.log(error.stack, watched.map((it) => [it.name, it.errors.slice(-1500), it.said.slice(-3)]));
  process.exitCode = 1;
} finally {
  for (const it of watched) it.child.kill("SIGKILL");
  await host.stop();
  await stack.stop();
  redis.kill();
  if (process.exitCode) console.log(directory);
  else fs.rmSync(directory, { recursive: true, force: true });
}
process.exit();
