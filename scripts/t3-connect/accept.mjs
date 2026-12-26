// Two people use T3 Connect while things break: what has to hold before
// anyone is invited to a relay.  docs/t3-connect-acceptance.md is the list, and
// says what only a deployed relay and real devices can show.
//
//   node scripts/t3-connect/accept.mjs T3CODE_CHECKOUT [PART ...]
//   node scripts/t3-connect/accept.mjs T3CODE_CHECKOUT --deployed FILE
//     [--on-host COMMAND] [--ca FILE] [PART ...]
//   node scripts/t3-connect/accept.mjs T3CODE_CHECKOUT limits
//   node scripts/t3-connect/accept.mjs T3CODE_CHECKOUT --cluster PROGRAM
//   Either of the first two with `day [--hours N]` keeps an app open for that long, 25 by itself.
//
// The first starts a relay of its own, and needs what `verify.mjs --cloudfront`
// needs, with `redis-server` in place of a Redis, because it restarts it.  The
// second goes to a deployed one, and breaks nothing there unless a part that
// does is named.  Either starts two machines of its own on this computer, and
// unlinks them at the end.  `--cluster` starts three relays, and one machine
// moves between them.  PROGRAM is what `cargo test -p tunnel-relay --test public
// --no-run` builds.
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as http from "node:http";
import * as https from "node:https";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { parseArgs, promisify } from "node:util";

import { Cluster } from "./cluster.mjs";
import { Deployed } from "./deployed.mjs";
import { delay, T3Host, until } from "./host.mjs";
import { limits, shortSessions } from "./limits.mjs";
import { OpenApp } from "./open-app.mjs";
import { listen, Stack } from "./stack.mjs";

const run = promisify(execFile);
/** What breaks on these people's own machines, and what on the relay's host. */
const HERE = ["use", "work", "machine"];
const THERE = ["cloudfront", "relay", "redis", "remove", "reboot"];
/** What needs a tenant's file, which a deployed relay's operator has. */
const ITS_OWN = ["path", "tokens", "load", "busy", "hammer", "older"];
/** By itself: it takes as long as `--hours` says, and people sign in for one. */
const LONG = ["day"];
/** By itself too, with programs built for it. */
const SHORT = ["limits"];
/** With `--cluster`, and only then. */
const MOVES = ["moves"];
const usage = `usage: accept.mjs T3CODE_CHECKOUT [--deployed FILE [--on-host COMMAND] [--ca FILE]] [--cluster PROGRAM] [--hours N] [PART ...]
parts: ${[...HERE, ...ITS_OWN, ...THERE, ...LONG, ...SHORT].join(", ")}
With --deployed only ${HERE.join(", ")} run by themselves, ${THERE.join(", ")} need --on-host, and ${ITS_OWN.join(", ")} cannot run.
"older" needs T3_CONNECT_OLDER_BINARIES, directories with an older tunnel-relay each, and ":" between them.
"day" goes alone, for 25 hours or --hours.  So does "limits", with programs built with \`short-limits\`.`;
const string = { type: "string" };
const options = { deployed: string, "on-host": string, ca: string, cluster: string, hours: { ...string, default: "25" } };
const { values: given, positionals } = parseArgs({ options, allowPositionals: true });
const [checkout, ...named] = positionals;
const wrong =
  !checkout ||
  named.some((part) => ![...HERE, ...ITS_OWN, ...THERE, ...LONG, ...SHORT].includes(part)) ||
  !(Number(given.hours) > 0) ||
  (given.cluster && (named.length > 0 || given.deployed)) ||
  (named.includes("older") && !process.env.T3_CONNECT_OLDER_BINARIES) ||
  ([...LONG, ...SHORT].some((part) => named.includes(part)) && named.length > 1) ||
  (given.deployed && named.some((part) => [...ITS_OWN, ...SHORT].includes(part))) ||
  (!given.deployed && (given["on-host"] || given.ca)) ||
  (given.deployed && !given["on-host"] && named.some((part) => THERE.includes(part)));
if (wrong) {
  console.error(usage);
  process.exit(2);
}
const older = (process.env.T3_CONNECT_OLDER_BINARIES ?? "").split(":").filter(Boolean);
const ownParts = ITS_OWN.filter((part) => part !== "older" || older.length > 0);
const parts = named.length > 0 ? named : given.cluster ? MOVES : given.deployed ? HERE : [...HERE, ...ownParts, ...THERE];
const t3code = path.resolve(checkout);
const root = path.resolve(import.meta.dirname, "../..");
const binaries = process.env.T3_CONNECT_CHECK_BINARIES ?? path.join(root, "target/debug");
const directory = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), "t3-connect-accept-"));
/** Within this many seconds an app works again, without anyone's help. */
const BACK = 60;
const MIB = 1 << 20;
/** To a method that T3 Code does not know, it says 404, and the HTTP proxy, which knows seven, 400. */
const PATHS = new Map([[400, true], [404, false]]);
/** What a failure quotes may hold sign-ins, codes and invitations. */
const clean = (text) =>
  String(text)
    .replaceAll(/eyJ[\w-]+\.[\w-]+(\.[\w-]+)?/g, "(a token)")
    .replaceAll(/#[\w.~%=&-]+/g, "#(a secret)")
    .replaceAll(/\b((?:\w*token|code|ticket|state|code_verifier)["']?[=:]\s*["']?)[\w.~%-]{8,}/gi, "$1(a secret)");

/** A Redis that keeps every write, as a deployed one is set up. */
class Redis {
  async start() {
    this.port ??= await new Promise((resolve) => {
      const server = net.createServer().listen(0, "127.0.0.1", () => {
        const { port } = server.address();
        server.close(() => resolve(port));
      });
    });
    const options = { port: this.port, bind: "127.0.0.1", dir: directory, save: "" };
    const durable = { appendonly: "yes", appendfsync: "always", "no-appendfsync-on-rewrite": "no" };
    const args = Object.entries({ ...options, ...durable }).flatMap(([name, value]) => [`--${name}`, String(value)]);
    this.child = spawn("redis-server", args, { stdio: "ignore" });
    await until("Redis answers", 15, () =>
      new Promise((resolve) => {
        const socket = net.connect(this.port, "127.0.0.1", () => socket.write("PING\r\n"));
        socket.once("data", (data) => {
          socket.destroy();
          resolve(String(data).startsWith("+PONG"));
        });
        socket.once("error", () => resolve(false));
      }),
    );
  }

  async stop(signal = "SIGTERM") {
    if (!this.child || this.child.exitCode !== null || this.child.signalCode !== null) return;
    const exited = new Promise((resolve) => this.child.once("exit", resolve));
    this.child.kill(signal);
    await exited;
  }
}

/** Redis does not answer for so many seconds, and has lost nothing after that. */
const redisHangs = async (seconds) => {
  redis.child.kill("SIGSTOP");
  await delay(seconds * 1_000);
  redis.child.kill("SIGCONT");
};

/** A machine's way to an address, which can go silent as a lost network does. */
class Wire {
  #sockets = new Set();
  #silent = false;

  /** `target` has a host and a port. */
  async open(target) {
    const server = net.createServer({ allowHalfOpen: true, pauseOnConnect: true }, (near) => {
      const far = net.connect({ ...target, allowHalfOpen: true });
      const pair = { near, far };
      this.#sockets.add(pair);
      const end = () => {
        near.destroy();
        far.destroy();
        this.#sockets.delete(pair);
      };
      for (const socket of [near, far]) socket.on("error", end).on("close", end);
      if (!this.#silent) this.#join(pair);
    });
    this.server = server;
    return await new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));
  }

  #join({ near, far }) {
    near.pipe(far).pipe(near);
  }

  async silent(seconds) {
    this.#silent = true;
    for (const { near, far } of this.#sockets) {
      near.unpipe(far).pause();
      far.unpipe(near).pause();
    }
    await delay(seconds * 1000);
    this.#silent = false;
    for (const pair of this.#sockets) this.#join(pair);
  }

  /** What is open ends at once, and new connections work. */
  cut() {
    for (const { near, far } of this.#sockets) near.destroy(far.destroy());
  }

  close() {
    this.server.close();
    this.cut();
  }
}

/** A person: an invitation, a machine with its own network, and an app. */
class Person extends T3Host {
  constructor(name, stack) {
    const home = path.join(directory, name);
    fs.mkdirSync(home);
    super({ t3code, stack, directory: home });
    this.name = name;
    this.app = new OpenApp(this);
  }

  async plugIn() {
    this.wires = [new Wire(), new Wire()];
    const [names, proxy] = this.wires;
    this.network = {
      NODE_OPTIONS: `--require ${path.join(import.meta.dirname, "route-tunnels.cjs")}`,
      T3_CONNECT_CHECK_DOMAIN: this.stack.domain,
      T3_CONNECT_CHECK_PORT: String(await names.open(this.stack.address)),
      RELAY_CONNECTOR_PROXY: `http://127.0.0.1:${await proxy.open(this.stack.proxy)}`,
    };
  }

  async offline(seconds) {
    await Promise.all(this.wires.map((wire) => wire.silent(seconds)));
  }

  /** The processes on the machine: T3 Code's host, and the connector it started. */
  async processes() {
    const { stdout } = await run("ps", ["-A", "-o", "pid=,ppid=,args="]);
    const all = stdout.trim().split("\n").map((line) => line.trim().split(/\s+/));
    const below = (parent) =>
      all.filter(([, ppid]) => Number(ppid) === parent).flatMap(([pid, , ...args]) => [
        { pid: Number(pid), program: args[0] },
        ...below(Number(pid)),
      ]);
    return below(this.child.pid);
  }

  async connector() {
    const connector = (await this.processes()).find(({ program }) => program.endsWith("tunnel-exit-node"));
    assert.ok(connector, "no connector runs");
    return connector.pid;
  }

  /** The lid is closed: nothing on the machine runs. */
  async sleeps(seconds) {
    const pids = [this.child.pid, await this.connector()];
    for (const pid of pids) process.kill(pid, "SIGSTOP");
    await delay(seconds * 1000);
    for (const pid of pids) process.kill(pid, "SIGCONT");
  }

  /** Lines that a program in a terminal on the machine counts. */
  counted = [];

  async count(pause = 0.2) {
    const terminal = { threadId: "accept", terminalId: "counter" };
    const script = `i=0; while :; do i=$((i+1)); echo count-$i-; sleep ${pause}; done\n`;
    await this.app.call("terminal.open", { ...terminal, cwd: this.directory, cols: 80, rows: 24 });
    await this.app.call("terminal.write", { ...terminal, data: script });
  }

  watch() {
    this.counted = this.app.subscribe("terminal.attach", { threadId: "accept", terminalId: "counter" });
  }

  /** The last line that the open app has seen. */
  async last() {
    const lines = () => [...JSON.stringify(this.counted).matchAll(/count-(\d+)-/g)].map(([, at]) => Number(at));
    return Math.max(...(await until(`${this.name}'s terminal shows something`, 15, () => lines().length > 0 && lines())));
  }

  /** Something breaks while the app is open; then it has to work again by itself. */
  async survives(breaks) {
    await this.app.open();
    this.watch();
    const before = await this.last();
    await breaks();
    const broke = performance.now();
    const { at: cut = broke } = this.app.closed ?? {};
    await until(`${this.name}'s app works again`, BACK, async () => {
      await this.app.open();
      return true;
    });
    this.watch();
    const since = (then) => ((performance.now() - then) / 1000).toFixed(0);
    // A command on a deployed relay's host takes a while to say that it is done.
    const back = `back after ${since(broke)} s${given.deployed ? `, ${since(cut)} s after it was cut off` : ""}`;
    await until("the terminal goes on", 10, async () => (await this.last()) > before);
    return `${back}, and the terminal went on`;
  }

  /**
   * The app stays open, and opens again by itself what is closed.  Every hour
   * it renews its sign-in, and another app opens the machine.  Says what
   * happened when, goes on after a problem, and fails at the end for it.
   */
  async staysOpen(hours) {
    const start = Date.now();
    const problems = [];
    const say = (text) => {
      const minutes = Math.floor((Date.now() - start) / 60_000);
      console.log(clean(`     ${new Date().toISOString()} ${Math.floor(minutes / 60)} h ${minutes % 60} min: ${text}`));
    };
    /** As long as it takes, up to an hour, but only `BACK` seconds are fine. */
    const again = async (what, act) => {
      const began = Date.now();
      await until(what, 3600, () => act().then(() => true));
      const took = Math.round((Date.now() - began) / 1000);
      if (took > BACK) problems.push(`${what}: after ${took} s`);
      return took;
    };
    let [closed, slept, line, moved, renewed] = [0, 0, 0, Date.now(), 0];
    const reopen = () =>
      again("the app works", async () => {
        await this.app.open();
        this.watch();
        const now = await this.last();
        assert.ok(now > line, "the terminal does not go on");
        [line, moved] = [now, Date.now()];
      });
    await reopen();
    say(`open, at line ${line}`);
    for (let looked = Date.now(); Date.now() - start < hours * 3_600_000; ) {
      await delay(5_000);
      const away = Math.round((Date.now() - looked) / 1000);
      if (away > 90) {
        slept += 1;
        moved = Date.now();
        say(`this computer did nothing for ${away} s`);
      }
      const now = this.app.closed ? line : await this.last();
      // What was seen need not be kept for a day.
      this.counted.splice(0, this.counted.length - 5);
      if (now > line) [line, moved] = [now, Date.now()];
      const still = Math.round((Date.now() - moved) / 1000);
      if (this.app.closed || still > 30) {
        closed += 1;
        const { closed: code, reason, ended } = this.app.closed ?? {};
        if (!this.app.closed) problems.push(`the terminal stood still for ${still} s, and the app was not told`);
        say(`${this.app.closed ? "closed" : "stood still"} at line ${line}: ${JSON.stringify({ code, reason, ended })}`);
        say(`open again after ${await reopen()} s, at line ${line}`);
      }
      // An access token lasts an hour.
      if (Date.now() - renewed > 55 * 60_000) {
        await again("the sign-in is renewed", () => this.renew());
        await again("another app opens the machine", () => this.connects());
        renewed = Date.now();
        say(`the sign-in is renewed, and another app opened the machine; line ${line}`);
      }
      looked = Date.now();
    }
    assert.deepEqual(problems, []);
    return `closed ${closed} times and open again each time, up to line ${line}; this computer slept ${slept} times`;
  }

  async sends(size) {
    const file = { type: "file", name: "large.bin", mimeType: "application/octet-stream", sizeBytes: size };
    const { relativeUrl } = await this.app.call("attachments.createUploadUrl", file);
    return await this.app.upload(relativeUrl, size);
  }

  /** Many apps at once, whose terminals answer while large files go up. */
  async crowd(count) {
    await this.app.open();
    const apps = Array.from({ length: count }, () => new OpenApp(this));
    try {
      await Promise.all(apps.map((app) => app.open()));
      const terminals = await Promise.all(
        apps.map(async (app, at) => {
          const terminal = { threadId: "accept", terminalId: `crowd-${at}` };
          await app.call("terminal.open", { ...terminal, cwd: this.directory, cols: 80, rows: 24 });
          return { app, terminal, shown: app.subscribe("terminal.attach", terminal) };
        }),
      );
      const took = [];
      let busy = true;
      const typing = terminals.map(async ({ app, terminal, shown }, at) => {
        for (let line = 0; busy || line < 20; line += 1) {
          const started = performance.now();
          await app.call("terminal.write", { ...terminal, data: `echo $((${line} + 100000))-${at}-\n` });
          await until("a terminal answers", 15, () => JSON.stringify(shown).includes(`${line + 100000}-${at}-`), 10);
          took.push(performance.now() - started);
        }
      });
      const sent = await Promise.all([0, 1, 2].map(() => this.sends(50 * MIB))).finally(() => (busy = false));
      assert.deepEqual(sent.map(({ status }) => status), [204, 204, 204]);
      await Promise.all(typing);
      took.sort((a, b) => a - b);
      const at = (part) => took[Math.floor((took.length - 1) * part)].toFixed(0);
      assert.ok(took.at(-1) < 5_000, `a line took ${at(1)} ms`);
      return `${took.length} lines, half within ${at(0.5)} ms, the slowest ${at(1)} ms`;
    } finally {
      for (const app of apps) app.close();
    }
  }

  /**
   * Everything a person does at once, while things are killed one after another
   * and sooner than they recover.  Then all of it has to work by itself.
   */
  async hammered(kill, count) {
    await this.app.open();
    const threadId = await this.converse();
    const reads = async (app) => {
      const values = app.subscribe("orchestration.subscribeThread", { threadId, eventLogId: "none", acceptBoundedSnapshot: true });
      await until("the conversation shows", 30, () => values.length > 0 || app.closed, 20);
      const end = JSON.stringify(values);
      const cursor = end.match(/"historyCursor":"([^"]+)"/)?.[1];
      assert.ok(cursor, "the conversation has no beginning");
      const all = end + JSON.stringify(await app.history(threadId, cursor));
      assert.equal(new Set(all.match(/message-\d+ /g)).size, 200);
    };
    const uploader = new OpenApp(this);
    const sends = async (size) => {
      const file = { type: "file", name: "large.bin", mimeType: "application/octet-stream", sizeBytes: size };
      const { relativeUrl } = await uploader.call("attachments.createUploadUrl", file);
      return (await uploader.upload(relativeUrl, size)).status;
    };
    const apps = Array.from({ length: count }, () => new OpenApp(this));
    const page = Buffer.from(Array.from({ length: 160_000 }, (_, at) => `line ${at} of a page that is previewed\n`).join(""));
    const server = http.createServer((_, response) => response.end(page));
    const port = await listen(server);
    const digest = (bytes) => crypto.createHash("sha256").update(bytes).digest("hex");
    const viewers = [new OpenApp(this), new OpenApp(this)];
    const wrong = [];
    /** A cut connection leaves the beginning of a page, and nothing else. */
    const views = async (app) => {
      const { status, bytes, digest: got } = await app.preview(port, "/");
      const whole = status === 200 && bytes === page.length;
      if (status === 200 && got !== digest(page.subarray(0, bytes))) wrong.push(`${bytes} bytes of the preview`);
      assert.ok(whole, "the preview was cut off");
    };
    const did = { opened: 0, read: 0, uploaded: 0, previewed: 0, interrupted: 0 };
    let killing = true;
    /** What an app does when it is closed: open again, for as long as it takes. */
    const keep = async (app, act) => {
      while (killing) {
        try {
          if (!app.child || app.closed) {
            await app.open();
            did.opened += 1;
          }
          await act(app);
        } catch {
          did.interrupted += 1;
          await delay(200);
        }
      }
    };
    const terminal = { threadId: "accept", terminalId: "counter" };
    const busy = [
      ...apps.map((app, at) =>
        keep(app, async () => {
          if (at % 4 === 0) {
            await reads(app);
            did.read += 1;
          } else {
            const shown = app.subscribe("terminal.attach", terminal);
            await until("the terminal shows", 15, () => app.closed || JSON.stringify(shown).includes("count-"), 20);
            await delay(500);
          }
        }),
      ),
      keep(uploader, async () => {
        assert.equal(await sends(50 * MIB), 204);
        did.uploaded += 1;
      }),
      ...viewers.map((app) =>
        keep(app, async () => {
          await views(app);
          did.previewed += 1;
        }),
      ),
    ];
    const all = [uploader, ...viewers, ...apps];
    /** Every app is open, and has been at work for long enough to be in the middle of it. */
    const atWork = async () => {
      await until("every app is back", BACK, () => all.every((app) => app.child && !app.closed), 20);
      const before = did.previewed;
      await until("a preview comes through", BACK, () => did.previewed > before, 20);
      await delay(700);
    };
    /** Whether anything was cut off, within the time that takes to show. */
    const cutOff = async (seconds) => {
      const before = did.interrupted;
      const cut = () => all.some((app) => app.closed) || did.interrupted > before;
      return await until("the apps are cut off", seconds, cut, 5).then(() => true, () => false);
    };
    try {
      await delay(3_000);
      await kill(atWork, cutOff);
    } finally {
      killing = false;
    }
    const stopped = performance.now();
    // An act that hangs instead of failing shows here.
    let ended = false;
    void Promise.all(busy).then(() => (ended = true));
    await until("no app hangs", BACK, () => ended);
    await until("every app works again", BACK, async () => {
      await Promise.all(all.map(async (app) => (app.child && !app.closed) || (await app.open())));
      return true;
    });
    await Promise.all(apps.map(async (app) => await app.call("server.getConfig")));
    const back = ((performance.now() - stopped) / 1000).toFixed(1);
    assert.equal(await sends(50 * MIB), 204);
    await reads(apps[0]);
    await Promise.all(viewers.map(views));
    assert.deepEqual(wrong, []);
    for (const app of all) app.close();
    server.close();
    server.closeAllConnections();
    await this.app.open();
    this.watch();
    const line = await this.last();
    await until("the terminal goes on", 10, async () => (await this.last()) > line);
    const { opened, read, uploaded, previewed, interrupted } = did;
    return `all back ${back} s after the last; ${opened} opened, ${read} conversations read, ${uploaded} uploads and ${previewed} previews through, ${interrupted} interrupted`;
  }

  /** So many requests at the same moment, from one address: how many had which answer. */
  async burst(count) {
    const browser = this.stack.browser();
    const ask = async () => (await browser.send(`${this.endpoint}api/auth/session`, "GET", {})).status;
    const started = performance.now();
    const statuses = await Promise.all(Array.from({ length: count }, ask));
    const took = Math.round(performance.now() - started);
    return { took, busy: statuses.filter((status) => status === 503).length, other: statuses.filter((status) => ![200, 401, 503].includes(status)) };
  }

  /** Whether requests to this machine go through the HTTP proxy. */
  async proxied() {
    const { status } = await this.stack.browser().send(`${this.endpoint}api/auth/session`, "PROPFIND", {});
    return PATHS.get(status);
  }

  async project(workspaceRoot, title) {
    const projectId = crypto.randomUUID();
    const create = { type: "project.create", commandId: crypto.randomUUID(), projectId, title, workspaceRoot };
    await this.app.call("projects.mutate", create);
    return projectId;
  }

  /** Files are changed on the machine, read back, and shown as a diff. */
  async edit() {
    const cwd = path.join(this.directory, "edited");
    fs.mkdirSync(cwd);
    await this.project(cwd, "Edited");
    await this.app.call("vcs.init", { cwd });
    const text = Array.from({ length: 2_000 }, (_, at) => `line ${at} of what the app wrote`).join("\n");
    const files = { "src.txt": text, "empty.txt": "", "naïve file %2F.txt": "ünï\n" };
    for (const [relativePath, contents] of Object.entries(files)) {
      await this.app.call("projects.writeFile", { cwd, relativePath, contents });
      assert.equal(fs.readFileSync(path.join(cwd, relativePath), "utf8"), contents);
      const read = await this.app.call("projects.readFile", { cwd, relativePath });
      assert.equal(read.contents, contents);
    }
    const diff = JSON.stringify(await this.app.call("review.getDiffPreview", { cwd }));
    assert.match(diff, /line 1999 of what the app wrote/);
    return `${Object.keys(files).length} files`;
  }

  /** A web server on the machine shows in the app. */
  async preview() {
    const large = crypto.randomBytes(8 * MIB);
    const server = http.createServer((request, response) => response.end(request.url === "/large" ? large : "a page"));
    const port = await listen(server);
    try {
      const digest = (bytes) => crypto.createHash("sha256").update(bytes).digest("hex");
      assert.deepEqual(await this.app.preview(port, "/"), { status: 200, bytes: 6, digest: digest("a page") });
      const many = await Promise.all(Array.from({ length: 6 }, () => this.app.preview(port, "/large")));
      for (const answer of many) assert.deepEqual(answer, { status: 200, bytes: large.length, digest: digest(large) });
    } finally {
      server.close();
      server.closeAllConnections();
    }
    await assert.rejects(this.app.preview(port, "/"), /did not open/);
    return "a page, and 8 MiB six times at once";
  }

  /**
   * The machine goes from relay to relay while apps ask it for short and for
   * long answers and send it files, each at a relay of its own.  Its exit node
   * tries again within three seconds, if its last session was no short one.
   */
  async moves(times) {
    const relays = this.stack.ports.length;
    await this.app.open();
    const threadId = await this.converse();
    const did = { asked: 0, read: 0, uploaded: 0, cutOff: 0 };
    const failed = [];
    let moving = true;
    /** When the machine last left, and when it answered again. */
    let left = 0;
    let back = 0;
    const url = new URL(`${this.endpoint}.well-known/t3/environment`);
    const ca = fs.readFileSync(this.stack.ca);
    const get = (at) =>
      new Promise((resolve) => {
        const { hostname, host, pathname } = url;
        const to = { host: "127.0.0.1", port: this.stack.ports[at % relays], servername: hostname, ca };
        const request = https.get({ ...to, path: pathname, headers: { host } }, async (response) => {
          let body = "";
          try {
            for await (const part of response) body += part;
            resolve({ status: response.statusCode, body });
          } catch {
            resolve({ status: "cut off" });
          }
        });
        request.on("error", (error) => resolve({ status: error.code }));
      });
    const asks = async (at) => {
      while (moving) {
        const started = performance.now();
        const { status, body } = await get(at);
        did.asked += 1;
        if (status === 200) {
          assert.equal(JSON.parse(body).environmentId, this.environmentId);
          // An answer right after the cut had come through before it.
          if (back < left && performance.now() - left > 50) back = performance.now();
          continue;
        }
        failed.push({ status, lost: started < left, during: started < left || back < left, after: performance.now() - Math.max(started, left) });
        await delay(20);
      }
    };
    const apps = [new OpenApp(this), new OpenApp(this), new OpenApp(this)];
    const keeps = async (app, what, act) => {
      while (moving) {
        try {
          if (!app.child || app.closed) await app.open();
          await act(app);
          did[what] += 1;
        } catch (error) {
          // An answer that came whole and wrong is no interruption.
          if (error.message.includes("came twice")) throw error;
          did.cutOff += 1;
          await delay(100);
        }
      }
    };
    let whole;
    const reads = async (app) => {
      const values = app.subscribe("orchestration.subscribeThread", { threadId, eventLogId: "none", acceptBoundedSnapshot: true });
      await until("the conversation shows", 30, () => values.length > 0 || app.closed, 20);
      const end = JSON.stringify(values);
      const all = end + JSON.stringify(await app.history(threadId, end.match(/"historyCursor":"([^"]+)"/)?.[1]));
      const seen = all.match(/message-\d+ /g);
      // The end and the pages overlap, always by as much.
      whole ??= seen.length;
      assert.deepEqual([seen.length, new Set(seen).size], [whole, 200], "messages are missing or came twice");
    };
    const sends = async (app) => {
      const file = { type: "file", name: "large.bin", mimeType: "application/octet-stream", sizeBytes: 20 * MIB };
      const { relativeUrl } = await app.call("attachments.createUploadUrl", file);
      assert.equal((await app.upload(relativeUrl, 20 * MIB)).status, 204);
    };
    await reads(this.app);
    const busy = Promise.all([
      ...Array.from({ length: 24 }, (_, at) => asks(at)),
      keeps(apps[0], "read", reads),
      keeps(apps[1], "read", reads),
      keeps(apps[2], "uploaded", sends),
    ]);
    busy.catch(() => (moving = false));
    const told = [];
    const wrong = [];
    try {
      for (let time = 1; time <= times; time += 1) {
        // A session of half a minute starts the exit node's waits afresh.
        await delay(31_000);
        failed.length = 0;
        const survived = await this.survives(async () => {
          this.stack.machinesAt = time % relays;
          left = performance.now();
          this.wires[1].cut();
        });
        await delay(500);
        const away = (back - left) / 1000;
        const count = (which) => failed.filter(which).length;
        const lost = count(({ lost, status }) => lost && status !== "cut off");
        const cut = count(({ status }) => status === "cut off");
        const statuses = [...new Set(failed.map(({ status }) => status))].join(" ");
        told.push(`away ${away.toFixed(1)} s, app ${survived.match(/\d+ s/)[0]}, ${lost} lost on their way, ${cut} cut off, ${failed.length} failed (${statuses})`);
        const slowest = Math.max(0, ...failed.map(({ after }) => after));
        if (slowest > 5_000) wrong.push(`one was told only after ${(slowest / 1000).toFixed(1)} s`);
        if (failed.some(({ during }) => !during)) wrong.push("one failed with the machine there");
        // What was on its way waits up to two seconds for the machine.
        if (this.stack.proxied && away < 1.8 && lost > 0) wrong.push(`${lost} lost, though it was back after ${away.toFixed(1)} s`);
      }
    } finally {
      moving = false;
      await busy.finally(() => apps.forEach((app) => app.close()));
    }
    told.push(JSON.stringify(did));
    assert.deepEqual(wrong, [], told.join("; "));
    assert.ok(did.read > 0 && did.uploaded > 0, told.join("; "));
    return told.join("; ");
  }

  /** A long conversation, as T3 Code brings in those of Claude Code.  One is enough. */
  async converse() {
    return (this.conversation ??= await this.#converse(200, 60_000));
  }

  async #converse(count, bytes) {
    const sessionId = crypto.randomUUID();
    const project = path.join(this.directory, "project");
    fs.mkdirSync(project);
    const folder = path.join(this.directory, ".claude/projects", project.replaceAll(/[^A-Za-z0-9]/g, "-"));
    fs.mkdirSync(folder, { recursive: true });
    const start = Date.now() - count * 10_000;
    const lines = Array.from({ length: count }, (_, at) => {
      const type = at % 2 ? "assistant" : "user";
      const text = `message-${at} ${crypto.randomBytes(bytes / 2).toString("hex")}`;
      const content = at % 2 ? [{ type: "text", text }] : text;
      const timestamp = new Date(start + at * 10_000).toISOString();
      return JSON.stringify({ type, sessionId, cwd: project, uuid: crypto.randomUUID(), timestamp, message: { role: type, content } });
    });
    fs.writeFileSync(path.join(folder, `${sessionId}.jsonl`), `${lines.join("\n")}\n`);
    const projectId = await this.project(project, "Long");
    const { importedCount } = await this.app.call("agentSessions.import", { projectId });
    assert.equal(importedCount, 1);
    return `import:claudeAgent:${sessionId}`;
  }
}

const redis = new Redis();

/** A relay of this check's own, and how each part breaks it. */
class Accepted extends Stack {
  #faults = {
    cloudfront: async () => {
      this.dropConnections();
      await until("the app is cut off", 10, () => one.app.closed);
    },
    relay: async () => {
      await this.stopServer();
      await this.serve();
    },
    redis: async () => {
      await redis.stop();
      await redis.start();
    },
    remove: () => this.operate("remove-person", "--label", "home", "--person", "two"),
    // Last: a relay that does not come back takes everything with it.
    reboot: async () => {
      await this.stopServer();
      await redis.stop();
      await redis.start();
      await this.serve();
    },
  };

  async breaks(what) {
    await this.#faults[what]();
  }
}

const results = [];
const step = async (name, action) => {
  const started = performance.now();
  try {
    const detail = await action();
    const seconds = ((performance.now() - started) / 1000).toFixed(1);
    console.log(`ok   ${name} (${seconds} s)${detail ? `: ${detail}` : ""}`);
    results.push(true);
  } catch (error) {
    console.log(clean(`FAIL ${name}: ${error.stack}\n${error.stderr ?? ""}`));
    results.push(false);
    return false;
  }
  return true;
};
/** Nothing after it makes sense without it. */
const first = async (name, action) => {
  if (!(await step(name, action))) throw new Error("the rest needs this");
};
const wanted = (part) => parts.includes(part);

let stack;
let one;
let two;
try {
  if (given.cluster) {
    await redis.start();
    const url = `redis://127.0.0.1:${redis.port}/`;
    stack = new Cluster({ program: path.resolve(given.cluster), redis: url, binaries });
  } else if (given.deployed) {
    const [file, ca] = [given.deployed, given.ca].map((name) => name && path.resolve(name));
    stack = new Deployed({ file, ca, onHost: given["on-host"], binaries });
  } else {
    await redis.start();
    const url = `redis://127.0.0.1:${redis.port}/`;
    const relay = "redis_restart_continuity_seconds = 5";
    stack = new Accepted({ directory, binaries, redis: url, cloudfront: true, relay });
  }
  await stack.start();
  one = new Person("one", stack);
  two = new Person("two", stack);
  const both = [one, two];

  await first("each person joins with an invitation, adds a passkey and signs in", async () => {
    for (const person of both) {
      const invitation = await stack.invite(person.name, `${person.name}@example.test`);
      person.authenticator = await stack.join(invitation);
      await assert.rejects(stack.join(invitation), "an invitation was good for a second passkey");
      await person.signIn();
      const machines = await person.client("list");
      assert.deepEqual(machines, [], `${person.name} has machines already, so this is somebody's account`);
    }
  });
  await first("each person links a machine and reaches it", async () => {
    await Promise.all(
      both.map(async (person) => {
        // At a deployed relay the second machine goes the way everybody's does.
        if (person === one || !given.deployed) await person.plugIn();
        if (wanted("limits") && person === two) person.network = shortSessions(person.network);
        await person.link();
        await person.start();
        await person.connects();
        await person.app.open();
        await person.count(wanted("day") ? 2 : wanted("limits") ? 0.05 : 0.2);
        if (!given.deployed) assert.equal(await person.proxied(), stack.proxied, "it went the other way");
      }),
    );
  });
  await first("neither sees or reaches the other's machine", async () => {
    for (const [person, other] of [both, both.toReversed()]) {
      const listed = await person.client("list");
      assert.deepEqual(listed.map(({ environmentId }) => environmentId), [person.environmentId]);
      await assert.rejects(person.client("status", other.environmentId));
      await assert.rejects(person.client("connect", other.environmentId));
      assert.deepEqual(await person.client("unlink", other.environmentId), { ok: false });
      const page = await stack.browser().visit(`${other.endpoint}api/auth/session`);
      assert.equal(JSON.parse(page.body).authenticated, false);
    }
    for (const person of both) await person.connects();
  });
  await step("a pairing code adds an app, and works once", async () => {
    const link = await two.pairing();
    assert.equal((await one.client("pair", link)).answer, "Success");
    await assert.rejects(one.client("pair", link));
  });

  if (wanted("use")) {
    await step("a file of 50 MiB, the largest T3 Code takes, is uploaded", async () => {
      const { status } = await one.sends(50 * MIB);
      assert.equal(status, 204);
      const refused = await one.sends(60 * MIB);
      assert.equal(refused.status, 413);
      return `a larger one is told: ${refused.body}`;
    });
    await step("a conversation of 200 messages and 12 MB is read to its beginning", async () => {
      const threadId = await one.converse();
      const asked = { threadId, eventLogId: "none", acceptBoundedSnapshot: true };
      const started = performance.now();
      const values = one.app.subscribe("orchestration.subscribeThread", asked);
      await until("the conversation shows", 30, () => values.length > 0);
      const shown = ((performance.now() - started) / 1000).toFixed(1);
      const end = JSON.stringify(values);
      const pages = await one.app.history(threadId, end.match(/"historyCursor":"([^"]+)"/)[1]);
      const all = end + JSON.stringify(pages);
      assert.equal(new Set(all.match(/message-\d+ /g)).size, 200);
      const seconds = ((performance.now() - started) / 1000).toFixed(1);
      return `its end shows after ${shown} s, all of it after ${seconds} s`;
    });
  }

  if (wanted("moves")) await step("a machine moves between three relays six times while apps are at work", () => one.moves(6));
  if (wanted("limits")) await limits({ one, two, stack, redis, step });
  if (wanted("day")) {
    await step(`an app is left open for ${given.hours} hours`, async () => {
      two.app.close();
      await two.client("unlink", two.environmentId);
      await two.stop();
      two.environmentId = null;
      return await one.staysOpen(Number(given.hours));
    });
  }

  if (wanted("work")) {
    await step("files on a machine are changed from the app, and their diff shows", () => one.edit());
    await step("the app shows a web server on the machine", () => one.preview());
  }

  if (wanted("path")) {
    await step("a linked machine moves between the HTTP proxy and byte streams, and back", async () => {
      const { proxied } = stack;
      const { environmentId, endpoint } = one;
      // Off and on again are at once for a machine that has taken the service
      // already; any other takes it when it connects again.
      const settled = (on) => until(`it goes ${on ? "through the proxy" : "as byte streams"}`, 30, async () => (await one.proxied()) === on);
      const told = [];
      await settled(proxied);
      told.push(`off: ${await one.survives(() => stack.throughProxy(false))}`);
      await settled(false);
      await one.app.open();
      one.watch();
      await stack.throughProxy(true);
      await delay(3_000);
      assert.equal(one.app.closed, null, "turning it on cut the app off");
      assert.equal(await one.proxied(), proxied);
      told.push(`on: ${await one.survives(async () => process.kill(await one.connector(), "SIGKILL"))}`);
      await settled(true);
      assert.equal(await two.proxied(), proxied);
      await Promise.all(both.map((person) => person.connects()));
      if (!proxied) told.push(`off: ${await one.survives(() => stack.throughProxy(false))}`);
      await settled(proxied);
      const [listed] = await one.client("list");
      assert.deepEqual([listed.environmentId, listed.endpoint.httpBaseUrl], [environmentId, endpoint]);
      return told.join("; ");
    });
  }

  if (wanted("load")) {
    await step("12 apps, each with its own terminal, stay quick beside three uploads of 50 MiB", () => one.crowd(12));
    await step("the relay restarts while an upload is on its way", async () => {
      await one.app.open();
      const sending = new OpenApp(one);
      await sending.open();
      let arrived = 0;
      const file = { type: "file", name: "large.bin", mimeType: "application/octet-stream", sizeBytes: 50 * MIB };
      const cut = (async () => {
        for (;;) {
          const { relativeUrl } = await sending.call("attachments.createUploadUrl", file);
          assert.equal((await sending.upload(relativeUrl, file.sizeBytes)).status, 204);
          arrived += 1;
        }
      })().catch(() => {});
      await delay(1_000);
      const back = await one.survives(() => stack.breaks("relay"));
      await cut;
      sending.close();
      const { status } = await one.sends(50 * MIB);
      assert.equal(status, 204);
      return `${back}; ${arrived} arrived before, one was cut off, and the next one arrived`;
    });
  }

  if (wanted("busy")) {
    await step("requests that find no place wait for one, and those over the limit are told", async () => {
      await one.app.open();
      const told = [];
      for (let round = 0; round < 5; round += 1) {
        const { took, busy, other } = await one.burst(55);
        assert.deepEqual([busy, other], [0, []], "55 at once");
        told.push(took);
      }
      const { took, busy, other } = await one.burst(200);
      assert.deepEqual(other, []);
      const after = await one.burst(20);
      assert.deepEqual([after.busy, after.other], [0, []], "a place was not given back");
      await one.app.call("server.getConfig");
      return `55 at once answered in ${told.join(", ")} ms; of 200, ${busy} were refused, in ${took} ms`;
    });
    await step("Redis does not answer for 8 s, with one app open and the other closed", async () => {
      two.app.close();
      const back = await one.survives(() => redisHangs(8));
      const started = performance.now();
      await until("the other machine works", BACK, async () => (await two.connects(), true));
      return `${back}; the other after ${((performance.now() - started) / 1000).toFixed(1)} s`;
    });
    await step("both machines come back at once while Redis does not answer", async () => {
      const waits = [];
      for (const seconds of [2, 5]) {
        const back = one.survives(async () => {
          await stack.stopServer("SIGKILL");
          await stack.serve();
          await redisHangs(seconds);
        });
        await back;
        const started = performance.now();
        await until("the other machine works", BACK, async () => (await two.connects(), true));
        waits.push(`${await back}; the other after ${((performance.now() - started) / 1000).toFixed(1)} s`);
      }
      return waits.join(" | ");
    });
  }

  if (wanted("tokens")) {
    await step("what signs an app in crosses the tunnel as it is, and other bodies are compressed", async () => {
      const { relay } = stack;
      // Compress for a machine on this computer too.
      await stack.restartWith("http_body_zstd_min_rtt_ms = 0");
      await until("the machine is back", BACK, async () => (await one.app.open(), true));
      const browser = stack.browser();
      const counted = async (act) => {
        const name = "tunnel_relay_http_body_zstd";
        const read = async () => {
          const all = await stack.metrics();
          const raw = (direction) => all[`${name}_raw_bytes_total{direction="${direction}"}`];
          return { up: raw("compress"), down: raw("expand"), left: all[`${name}_untried_total{reason="private"}`] };
        };
        const before = await read();
        const answer = await act();
        const after = await read();
        return { answer, ...Object.fromEntries(Object.entries(after).map(([key, value]) => [key, value - before[key]])) };
      };
      // As T3 Code's apps pair, but without asking for an answer that T3 Code compresses.
      const code = new URL(await one.pairing()).hash.slice("#token=".length);
      const kind = "urn:ietf:params:oauth";
      const signed = await counted(() =>
        browser.post(`${one.endpoint}oauth/token`, {
          grant_type: `${kind}:grant-type:token-exchange`,
          subject_token: code,
          subject_token_type: "urn:t3:params:oauth:token-type:environment-bootstrap",
          requested_token_type: `${kind}:token-type:access_token`,
        }),
      );
      const { status, headers, body } = signed.answer;
      assert.equal(status, 200, body.slice(0, 200));
      const { access_token: token } = JSON.parse(body);
      assert.ok(token && !headers["content-encoding"]);
      const authorization = `Bearer ${token}`;
      const ticket = await counted(() => browser.send(`${one.endpoint}api/auth/websocket-ticket`, "POST", { authorization }));
      assert.equal(ticket.answer.status, 200);
      for (const { up, down } of [signed, ticket]) assert.deepEqual({ up, down }, { up: 0, down: 0 });
      const folder = path.join(one.directory, "titled");
      fs.mkdirSync(folder);
      // Not too regular either: what shrinks to less than a 32nd is sent plain.
      const words = (count) => Array.from({ length: count }, () => `one of many words ${crypto.randomUUID()}`).join(" ");
      await one.project(folder, words(40));
      const text = JSON.stringify({ text: words(100) });
      const other = await counted(async () => {
        await browser.send(`${one.endpoint}api/projects/mutate`, "POST", { "content-type": "application/json" }, text);
        return await browser.send(`${one.endpoint}api/projects`, "GET", { authorization });
      });
      assert.equal(other.answer.status, 200);
      const bytes = other.answer.body.length;
      if (stack.proxied && !stack.plain) {
        assert.equal(signed.left, 1, "the relay did not see that it was a sign-in");
        assert.equal(other.up, text.length);
        assert.ok(other.down > 512, `${bytes} bytes of an ordinary answer, and ${other.down} compressed`);
      } else assert.deepEqual([other.up, other.down], [0, 0]);
      await stack.restartWith(relay);
      await until("the machine is back", BACK, async () => (await one.app.open(), true));
      return `a token answer of ${body.length} bytes, none compressed; beside it ${other.up} bytes up and ${other.down} of ${bytes} down were`;
    });
  }

  if (wanted("hammer")) {
    const relay = async () => {
      await stack.stopServer("SIGKILL");
      await stack.serve();
    };
    const connector = async () => process.kill(await one.connector(), "SIGKILL");
    const kept = async () => {
      await redis.stop("SIGKILL");
      await redis.start();
    };
    await step("12 apps, uploads, previews and long conversations while the relay, the connector and Redis are killed 12 times", () =>
      one.hammered(async () => {
        const kills = [relay, connector, kept, relay, relay, () => Promise.all([relay(), connector()]), kept, connector, connector, relay, kept, relay];
        for (const [at, kill] of kills.entries()) {
          await kill().catch((error) => {
            // The connector may not be back from the last time.
            if (!/no connector runs|ESRCH/.test(error.message)) throw error;
          });
          await delay(300 + ((at * 700) % 2_500));
        }
      }, 12),
    );
    await step("the same work is cut off in its middle, by each of the three, twice", async () => {
      const waits = [];
      const told = await one.hammered(async (atWork, cutOff) => {
        await atWork();
        for (const kill of [relay, connector, kept, relay, connector, kept]) {
          const from = performance.now();
          // Only a restart of Redis may pass unnoticed.
          const [cut] = await Promise.all([cutOff(kill === kept ? 5 : 20), kill()]);
          assert.ok(cut || kill === kept, "nothing was cut off");
          await atWork();
          waits.push(((performance.now() - from) / 1000).toFixed(1));
        }
      }, 12);
      return `at work again after ${waits.join(", ")} s; ${told}`;
    });
    await step("the other person's machine was not harmed", () => two.connects());
  }

  if (wanted("older")) {
    await step("the relay goes back to an older one and forward again with chats open", async () => {
      const { binaries } = stack;
      const told = [];
      for (const directory_ of older) {
        for (const [program, on] of [[path.resolve(directory_), false], [binaries, stack.proxied]]) {
          let watching = false;
          const swap = async () => {
            await until("the other app watches too", 20, () => watching, 20);
            await stack.stopServer();
            stack.program = program;
            await stack.serve();
          };
          const others = two.survives(async () => {
            // One of the two breaks the relay for both.
            watching = true;
            while (stack.program !== program) await delay(20);
          });
          const back = await one.survives(swap);
          await others;
          assert.equal(await one.proxied(), on, "it went the other way");
          const { status } = await one.sends(20 * MIB);
          assert.equal(status, 204);
          await Promise.all(both.map((person) => person.connects()));
          told.push(`${path.basename(program)}: ${back}`);
        }
      }
      return told.join("; ");
    });
    await step("an older relay refuses a file with the new line, says so, and serves again without it", async () => {
      const { binaries, plain } = stack;
      stack.program = binaries;
      const told = [];
      for (const directory_ of older) {
        stack.plain = true;
        await stack.update();
        await one.connects();
        await stack.stopServer();
        stack.program = path.resolve(directory_);
        await stack.serve();
        const front = async () => (await stack.browser().send(stack.relayUrl, "GET", {})).status;
        const status = await front();
        assert.ok(status >= 400, `an older relay answered ${status}`);
        const log = fs.readFileSync(path.join(stack.directory, "relay.log"), "utf8");
        assert.match(log, /settings cannot be read.*http_body_zstd/);
        const started = performance.now();
        stack.plain = false;
        await stack.update();
        await until("the older relay serves again", BACK, async () => (await front()) === 200);
        await Promise.all(both.map((person) => person.connects()));
        const back = ((performance.now() - started) / 1000).toFixed(1);
        told.push(`${path.basename(directory_)}: ${status}, and both machines back ${back} s after the line went`);
        await stack.stopServer();
        stack.program = binaries;
        stack.plain = plain;
        await stack.serve();
        await stack.update();
        await Promise.all(both.map((person) => person.connects()));
      }
      return told.join("; ");
    });
  }

  if (wanted("machine")) {
    await step("the connector on a machine is killed", () =>
      one.survives(async () => process.kill(await one.connector(), "SIGKILL")),
    );
    await step("a machine has no network for 20 s, and another sleeps for 60 s", async () => {
      const [lost, slept] = await Promise.all([
        one.survives(() => one.offline(20)),
        two.survives(() => two.sleeps(60)),
      ]);
      return `${lost}; ${slept}`;
    });
    await step("a machine has no network for 100 s", () => one.survives(() => one.offline(100)));
    await step("T3 Code's host is killed and starts again under its name", async () => {
      const { environmentId, endpoint } = two;
      await two.stop("SIGKILL");
      await two.start();
      assert.deepEqual([two.environmentId, two.endpoint], [environmentId, endpoint]);
      await two.connects();
    });
  }

  const breaks = async (part, name) => {
    if (wanted(part)) await step(name, () => one.survives(() => stack.breaks(part)));
  };
  await breaks("cloudfront", "CloudFront closes every connection");
  await breaks("relay", "the relay restarts");
  await breaks("redis", "Redis restarts and keeps its data");
  if (wanted("remove")) {
    await step("a person who is removed loses everything at once, and nobody else does", async () => {
      // What broke before may still be coming back for one of them.
      await until("both apps open", BACK, async () => {
        await Promise.all(both.map((person) => person.app.open()));
        return true;
      });
      await stack.breaks("remove");
      await until("what they had open closes", 10, () => two.app.closed);
      await assert.rejects(two.signIn(), "they signed in again");
      await assert.rejects(two.client("list"));
      await assert.rejects(two.client("connect", two.environmentId));
      // The relay cannot tell whose an open connection is and ends all of the
      // tenant's.  An app opens its own again.
      await one.app.open();
      await one.app.call("server.getConfig");
    });
  }
  await breaks("reboot", "the server restarts: Redis and the relay");
} catch (error) {
  if (!results.includes(false)) results.push(false);
  console.error(clean(`FAIL ${error.stack}\n${error.stdout ?? ""}\n${error.stderr ?? ""}`));
} finally {
  for (const person of [one, two]) {
    person?.app.close();
    // Who was removed has no machine left to unlink.
    if (person?.environmentId) await person.client("unlink", person.environmentId).catch(() => {});
    await person?.stop();
    for (const wire of person?.wires ?? []) wire.close();
  }
  await stack?.stop();
  await redis.stop();
}
const failed = results.includes(false);
console.log(`${results.filter(Boolean).length} of ${results.length} passed`);
if (failed) console.error(`logs, and keys of the machines and people it made: ${directory}`);
else fs.rmSync(directory, { recursive: true, force: true });
process.exit(failed ? 1 : 0);
