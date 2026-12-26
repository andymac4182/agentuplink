// What a day shows, in minutes: every limit on a connection passes, and
// connections are cut under load, while memory and open files are measured.
//
// The relay and the connector have to be built with `short-limits`, which has
// these values in place of 24 hours and an hour.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as http from "node:http";
import * as net from "node:net";
import * as path from "node:path";
import * as tls from "node:tls";
import { promisify } from "node:util";

import { delay, until } from "./host.mjs";
import { listen } from "./stack.mjs";

const run = promisify(execFile);
const STREAM_SECONDS = 90;
/** Of the second person's machine; the first keeps T3 Code's hour. */
const SESSION_SECONDS = 45;
/** How long the relay takes an access token: what it lasts, and the tolerance for clocks. */
const ACCESS_SECONDS = 120 + 60;
const LATE = 15;
/** An app works again within this many seconds, without anyone's help. */
const BACK = 60;
const ROUNDS = 5;
const PREVIEW = 1 << 20;
const MIB = 1 << 20;
const EVERYBODY = "CloudFront closes every connection";

/** The settings of a machine whose sessions are short. */
export const shortSessions = (network) => ({
  ...network,
  NODE_OPTIONS: `${network.NODE_OPTIONS} --require ${path.join(import.meta.dirname, "short-sessions.cjs")}`,
  T3_CONNECT_CHECK_SESSION_SECONDS: String(SESSION_SECONDS),
});

const since = (then) => (performance.now() - then) / 1000;
const digest = (bytes) => crypto.createHash("sha256").update(bytes).digest("hex");

/** What is or was last cut, for whoever reads of a problem. */
let during = "at first";
let cutAt = 0;

/** A person whose app opens itself again, as T3 Code's does, and what they saw. */
class Watched {
  opened = 0;
  closes = [];
  slowest = 0;
  problems = [];
  line = 0;
  /** Since when nothing was cut off, so that an answer has to be whole. */
  #cut = performance.now();
  #running = true;
  /** What comes meanwhile may be refused or late. */
  quiet = false;

  constructor(person, limit) {
    Object.assign(this, { person, limit });
  }

  problem(what) {
    this.problems.push(`${this.person.name}, ${during}: ${what}`);
  }

  async open() {
    const began = performance.now();
    this.#cut = Infinity;
    await until(`${this.person.name}'s app works`, 300, async () => {
      // An access token is short here, and each refresh token is good once.
      await this.person.renew();
      await this.person.app.open();
      this.person.watch();
      this.seen = 0;
      this.text = "";
      this.next = null;
      const before = this.line;
      await until("the terminal goes on", 15, () => this.#read() > before || this.person.app.closed);
      return !this.person.app.closed;
    });
    this.opened = performance.now();
    this.#cut = this.opened;
    return since(began);
  }

  read() {
    this.#read();
  }

  /** The counter's last line.  Within one connection no line may be missing or come twice. */
  #read() {
    const events = this.person.counted;
    for (; this.seen < events.length; this.seen += 1) {
      const event = events[this.seen];
      if (event.type === "snapshot") [this.text, this.next] = [event.snapshot.history, null];
      else if (event.type === "output") this.text += event.data;
      events[this.seen] = null;
      let end = 0;
      for (const { 0: whole, 1: digits, index } of this.text.matchAll(/count-(\d+)-/g)) {
        const at = Number(digits);
        // What a snapshot shows first may be a line that was cut in two.
        if (this.next !== null && at !== this.next) this.problem(`line ${at} came where ${this.next} belongs`);
        this.next = at + 1;
        this.line = Math.max(this.line, at);
        end = index + whole.length;
      }
      this.text = this.text.slice(end);
    }
    return this.next === null ? 0 : this.line;
  }

  /** Whether everything between `then` and now had an open connection. */
  steady(then) {
    return !this.person.app.closed && this.#cut < then && !this.quiet;
  }

  /** Until `stop`: read, and open again whatever closes. */
  async keep() {
    let [line, moved] = [this.line, performance.now()];
    while (this.#running) {
      await delay(100);
      const now = this.#read();
      if (now > line) [line, moved] = [now, performance.now()];
      const { closed } = this.person.app;
      const still = since(moved);
      if (!closed && still < BACK) continue;
      if (!closed) this.problem(`the terminal stood still for ${still.toFixed(0)} s, and the app was not told`);
      const { closed: code = "none", at = performance.now() } = closed ?? {};
      this.closes.push({ code, after: (at - this.opened) / 1000 });
      const opened = await this.open();
      this.slowest = Math.max(this.slowest, opened);
      if (opened > BACK) this.problem(`the app worked again only after ${opened.toFixed(0)} s`);
      [line, moved] = [this.line, performance.now()];
    }
  }

  start() {
    this.#running = true;
    this.kept = this.keep().catch((error) => this.problem(error.message));
  }

  async stop() {
    this.#running = false;
    await this.kept;
  }
}

/** Pages of a server on the machine, over and over, each checked byte for byte. */
class Load {
  whole = 0;
  cut = 0;

  constructor(watched, workers) {
    Object.assign(this, { watched, workers });
  }

  async start() {
    const page = crypto.randomBytes(PREVIEW);
    this.expected = digest(page);
    this.server = http.createServer((_, response) => response.end(page));
    this.port = await listen(this.server);
    this.on = true;
    this.running = Promise.all(Array.from({ length: this.workers }, () => this.#work()));
  }

  async #work() {
    while (this.on) {
      const began = performance.now();
      const { app } = this.watched.person;
      let wrong;
      try {
        if (app.closed) throw new Error("closed");
        const answer = await app.preview(this.port, "/");
        if (answer.bytes === PREVIEW && answer.digest !== this.expected) this.watched.problem("a page came with other bytes");
        if (answer.bytes !== PREVIEW) wrong = `a page came with ${answer.bytes} of ${PREVIEW} bytes`;
      } catch (error) {
        wrong = `a page did not come: ${error.message.slice(0, 300)}`;
      }
      if (!wrong) this.whole += 1;
      else {
        this.cut += 1;
        // The app may hear of the same cut a moment later.
        await delay(1_000);
        if (this.watched.steady(began)) this.watched.problem(`${wrong} (asked ${((began - cutAt) / 1000).toFixed(1)} s after it)`);
      }
    }
  }

  async stop() {
    this.on = false;
    await this.running;
    this.server.close();
    this.server.closeAllConnections();
  }
}

/** Many apps that come and vanish in the middle of opening. */
async function storm(stack, endpoint, count) {
  const { hostname } = new URL(endpoint);
  const ca = fs.readFileSync(stack.ca);
  await Promise.all(
    Array.from({ length: count }, async (_, at) => {
      const socket = tls.connect({ host: "127.0.0.1", port: stack.port, servername: hostname, ca, ALPNProtocols: ["http/1.1"] });
      socket.on("error", () => {});
      socket.once("secureConnect", () =>
        socket.write(
          `GET /ws HTTP/1.1\r\nhost: ${hostname}\r\nconnection: Upgrade\r\nupgrade: websocket\r\n` +
            `sec-websocket-version: 13\r\nsec-websocket-key: ${crypto.randomBytes(16).toString("base64")}\r\n\r\n`,
        ),
      );
      await delay(100 + (at % 20) * 50);
      socket.destroy();
    }),
  );
}

/** One command to Redis, and its answer's text. */
const ask = (port, command) =>
  new Promise((resolve, reject) => {
    const socket = net.connect(port, "127.0.0.1", () => socket.write(`${command}\r\n`));
    let answer = "";
    socket.on("error", reject);
    socket.on("data", (data) => {
      answer += data;
      if (!answer.startsWith("$") || answer.length > Number(answer.slice(1, answer.indexOf("\r")))) {
        socket.destroy();
        resolve(answer);
      }
    });
  });

async function measure(pids, redis) {
  const measured = {};
  for (const [name, pid] of Object.entries(pids)) {
    const { stdout: rss } = await run("ps", ["-o", "rss=", "-p", String(pid)]);
    const { stdout: files } = await run("lsof", ["-nP", "-p", String(pid)], { maxBuffer: 16 * MIB });
    measured[name] = { memory: Number(rss) / 1024, files: files.trim().split("\n").length - 1 };
  }
  const memory = await ask(redis.port, "INFO memory");
  const [, keys, expire] = (await ask(redis.port, "INFO keyspace")).match(/keys=(\d+),expires=(\d+)/);
  // Those that Redis removes by itself come and go with every sign-in.
  measured.redis = { memory: Number(memory.match(/used_memory:(\d+)/)[1]) / MIB, files: keys - expire };
  return measured;
}

const row = (name, measured) =>
  `     ${name.padEnd(9)}${Object.entries(measured)
    .map(([what, { memory, files }]) => `${what} ${memory.toFixed(1)} MiB, ${files} ${what === "redis" ? "keys that stay" : "files"}`)
    .join("; ")}`;

export async function limits({ one, two, stack, redis, step }) {
  const [first, second] = [new Watched(one, STREAM_SECONDS), new Watched(two, SESSION_SECONDS)];
  const both = [first, second];
  const old = one.session;
  const signedIn = performance.now();

  const ends = async (watched, who) => {
    await watched.open();
    await until("the connection ends", watched.limit + LATE + 30, () => (watched.read(), watched.person.app.closed));
    const { closed: code = "none", at = performance.now() } = watched.person.app.closed;
    const after = (at - watched.opened) / 1000;
    const back = await watched.open();
    assert.ok(Math.abs(after - watched.limit) <= LATE, `it ended after ${after.toFixed(0)} s, not ${watched.limit}`);
    assert.ok(back <= BACK, `back after ${back.toFixed(0)} s`);
    return `${who} after ${after.toFixed(0)} s with code ${code}; back in ${back.toFixed(1)} s`;
  };
  const [byRelay, byHost] = await Promise.allSettled([ends(first, "the relay"), ends(second, "T3 Code's host")]);
  const told = ({ status, value, reason }) => {
    if (status === "rejected") throw reason;
    return value;
  };
  await step("a connection at its longest, 24 hours outside this test, ends and opens again", () => told(byRelay));
  await step("a session of an app, an hour outside this test, ends and opens again", () => told(byHost));

  // None of these is killed before the last measurement.
  const pids = {
    relay: stack.child.pid,
    connector: await one.connector(),
    host: one.child.pid,
  };
  const loads = both.map((watched) => new Load(watched, 4));
  const table = [];
  const idle = async (name) => {
    await delay(20_000);
    const measured = await measure(pids, redis);
    table.push(measured);
    console.log(row(name, measured));
  };
  for (const watched of both) watched.start();
  await idle("start");

  const cuts = {
    [EVERYBODY]: () => stack.dropConnections(),
    "200 apps vanish while they open": () => storm(stack, one.endpoint, 200),
    "a connector is killed": async () => process.kill(await two.connector(), "SIGKILL"),
    "Redis restarts": async () => {
      // Who asks for something new meanwhile is refused, and the relay takes
      // the restarted Redis within five seconds.
      for (const watched of both) watched.quiet = true;
      await stack.breaks("redis");
      await delay(6_000);
      for (const watched of both) watched.quiet = false;
    },
    "a machine has no network for 8 s": async () => {
      first.quiet = true;
      await one.offline(8);
      // What waited comes at once, and what gave up meanwhile was cut off.
      await delay(5_000);
      first.quiet = false;
    },
  };
  /** Cut, and wait until both people's terminals go on. */
  const cut = async (what, act) => {
    const before = both.map(({ closes }) => closes.length);
    [during, cutAt] = [`after "${what}"`, performance.now()];
    await act();
    const broke = performance.now();
    if (what === EVERYBODY) await until("everybody's app is cut off", 10, () => both.every(({ closes }, at) => closes.length > before[at]));
    const lines = both.map(({ line }) => line);
    await until(`both work again after: ${what}`, 2 * BACK, () => both.every(({ line }, at) => line > lines[at] + 20));
    const closed = both.map(({ closes }, at) =>
      closes.slice(before[at]).map(({ code, after }) => `${code} at ${after.toFixed(0)} s`).join(" ") || "stayed open",
    );
    return `${what}: ${since(broke).toFixed(0)} s (${closed.join(", ")})`;
  };

  await step(`connections are cut under load, ${ROUNDS} times each way`, async () => {
    const slow = [];
    for (let round = 1; round <= ROUNDS; round += 1) {
      await Promise.all(loads.map((load) => load.start()));
      const said = [];
      for (const [what, act] of Object.entries(cuts)) {
        await delay(3_000);
        try {
          said.push(await cut(what, act));
        } catch (error) {
          slow.push(`round ${round}: ${error.message}`);
        }
      }
      await Promise.all(loads.map((load) => load.stop()));
      console.log(`     round ${round}: ${said.join("; ")}`);
      await idle(`round ${round}`);
    }
    const problems = [...slow, ...both.flatMap(({ problems }) => problems)];
    for (const watched of both) watched.problems = [];
    assert.deepEqual(problems, []);
    const [whole, broken] = ["whole", "cut"].map((what) => loads.reduce((sum, load) => sum + load[what], 0));
    assert.ok(whole > 100, `only ${whole} pages came`);
    const closes = both.map(({ person, closes, slowest }) => {
      return `${person.name}'s app closed ${closes.length} times, back in ${slowest.toFixed(1)} s at most`;
    });
    return `${whole} pages of 1 MiB came whole and ${broken} were cut off; ${closes.join("; ")}`;
  });
  await step("nothing piles up", async () => {
    const [start, warm, ...rest] = table;
    const last = rest.at(-1);
    const problems = [];
    for (const what of Object.keys(last)) {
      const [had, has] = [warm[what], last[what]];
      if (has.files > had.files + 10) problems.push(`${what}: ${had.files} files or keys, then ${has.files}`);
      if (has.memory > had.memory * 1.25 + 8) {
        problems.push(`${what}: ${had.memory.toFixed(1)} MiB, then ${has.memory.toFixed(1)}`);
      }
    }
    assert.deepEqual(problems, []);
    const change = Object.keys(last).map((what) => `${what} ${start[what].memory.toFixed(1)} to ${last[what].memory.toFixed(1)} MiB`);
    return `from start to end ${change.join(", ")}`;
  });
  await step("the relay is killed under load and starts again", async () => {
    await Promise.all(loads.map((load) => load.start()));
    await delay(3_000);
    const told = await cut("the relay is killed", async () => {
      const exited = new Promise((resolve) => stack.child.once("exit", resolve));
      stack.child.kill("SIGKILL");
      await exited;
      await stack.serve();
    });
    await Promise.all(loads.map((load) => load.stop()));
    assert.deepEqual(both.flatMap(({ problems }) => problems), []);
    return told;
  });
  for (const watched of both) await watched.stop();
  await step("a sign-in past its time is refused, and a renewed one works", async () => {
    await delay(Math.max(0, ACCESS_SECONDS + 5 - since(signedIn)) * 1000);
    await one.renew();
    const { session } = one;
    try {
      one.session = old;
      await assert.rejects(one.client("list"), "an old access token still works");
    } finally {
      one.session = session;
    }
    assert.equal((await one.client("list")).length, 1);
    await Promise.all([one, two].map(async (person) => (await person.renew(), await person.connects())));
  });
}
