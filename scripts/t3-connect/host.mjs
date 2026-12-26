// One person with a machine: T3 Code's program on it, and T3 Code's client
// library as the apps they use.
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import * as fs from "node:fs";
import * as net from "node:net";
import * as path from "node:path";
import { promisify } from "node:util";

const run = promisify(execFile);

export const delay = (milliseconds) => new Promise((resolve) => setTimeout(resolve, milliseconds));

export async function until(what, seconds, probe, pause = 500) {
  const deadline = Date.now() + seconds * 1000;
  let last;
  while (Date.now() < deadline) {
    try {
      last = await probe();
      if (last) return last;
    } catch (error) {
      last = error;
    }
    await delay(pause);
  }
  throw new Error(`${what}: not within ${seconds} s (last: ${last?.message ?? JSON.stringify(last)})`);
}

export class T3Host {
  #entry;
  #base;

  /**
   * `directory` is the person's home.  `authenticator` holds their passkey,
   * and `network` replaces how their machine reaches the relay.
   */
  constructor({ t3code, stack, directory, authenticator = stack.authenticator, network = {} }) {
    Object.assign(this, { t3code, stack, directory, authenticator, network });
    this.#entry = path.join(t3code, "apps/server/src/bin.ts");
    this.#base = ["--base-dir", path.join(directory, "t3")];
  }

  /** The environment of a T3 Code process: no telemetry, and its own home. */
  environment(extra = {}) {
    return {
      PATH: process.env.PATH,
      HOME: this.directory,
      DO_NOT_TRACK: "1",
      T3CODE_NO_BROWSER: "1",
      ...this.stack.environment(),
      ...extra,
    };
  }

  /** Sign in to the apps `client` stands for. */
  async signIn() {
    Object.assign(this, await this.stack.signIn("t3-web", this.authenticator));
  }

  async renew() {
    Object.assign(this, await this.stack.renew("t3-web", this.refresh));
  }

  clientCommand(command, environmentId = "") {
    const file = path.join(import.meta.dirname, "client.ts");
    const { relayUrl } = this.stack;
    return [file, this.t3code, command, relayUrl, this.session, this.account, environmentId];
  }

  async client(command, environmentId) {
    const { stdout } = await run(process.execPath, this.clientCommand(command, environmentId), {
      env: this.environment(),
      timeout: 60_000,
    });
    return JSON.parse(stdout.trim().split("\n").at(-1));
  }

  async cli(...args) {
    const { stdout } = await run(process.execPath, [this.#entry, ...args, ...this.#base], {
      env: this.environment(this.network),
      cwd: this.directory,
      timeout: 60_000,
    });
    return stdout;
  }

  /** Run a command that waits for a person, and be that person. */
  async withPerson(args, act) {
    const command = [process.execPath, this.#entry, ...args, ...this.#base];
    // It reads keys, so it wants a terminal.
    const terminal = "import pty, sys; sys.exit(pty.spawn(sys.argv[1:]) >> 8)";
    const child = spawn("python3", ["-c", terminal, ...command], {
      env: this.environment({ ...this.network, TERM: "dumb", COLUMNS: "1000" }),
      cwd: this.directory,
    });
    let output = "";
    const ended = new Promise((resolve) => child.once("exit", resolve));
    const done = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`${args}: no end: ${output}`)), 60_000);
      let address;
      child.stdout.on("data", (text) => {
        output += text;
        address ??= output.match(/https:\/\/[^\s\u001b]+(?=\s)/g)?.find((link) => link.startsWith(this.stack.relayUrl));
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

  /** `t3 connect link`, signed in to with a browser elsewhere. */
  async link() {
    const output = await this.withPerson(["connect", "link", "--headless"], async (address) => {
      const browser = this.stack.browser();
      const page = await browser.visit(address);
      const first = await browser.submit(page, {
        user_code: page.body.match(/value="([A-Z]{4}-[A-Z]{4})"/)[1],
      });
      const question = await this.stack.asPerson(browser, first, this.authenticator);
      const answer = await browser.submit(question, { answer: "yes" });
      assert.match(answer.body, /The machine is signed in/);
    });
    assert.match(output, /Relay client ready/);
    return output;
  }

  /** `t3 serve`, up to its machine being online, if the relay can tell. */
  async start(online = true) {
    const port = await new Promise((resolve) => {
      const server = net.createServer().listen(0, "127.0.0.1", () => {
        const { port } = server.address();
        server.close(() => resolve(port));
      });
    });
    const log = fs.openSync(path.join(this.directory, "host.log"), "a");
    const serve = ["serve", "--port", String(port), "--host", "127.0.0.1", ...this.#base];
    this.child = spawn(process.execPath, [this.#entry, ...serve], {
      env: this.environment(this.network),
      cwd: this.directory,
      stdio: ["ignore", log, log],
    });
    fs.closeSync(log);
    const [listed] = await until("the machine is listed", 60, async () => {
      const environments = await this.client("list");
      return environments.length > 0 && environments;
    });
    this.environmentId = listed.environmentId;
    this.endpoint = listed.endpoint.httpBaseUrl;
    if (online) await this.online();
  }

  async online(seconds = 60) {
    await until("the machine is online", seconds, async () => {
      const { status } = await this.client("status", this.environmentId);
      return status === "online";
    });
  }

  async connects() {
    const connect = () => this.client("connect", this.environmentId);
    const connection = await until("a client connects", 60, connect);
    assert.equal(connection.answer, "Success");
    assert.equal(connection.environmentId, this.environmentId);
    assert.equal(connection.httpBaseUrl, this.endpoint);
    return `authorized in ${connection.authorizedInMs} ms`;
  }

  /** A link that adds this machine to an app without an account. */
  async pairing() {
    const create = ["auth", "pairing", "create", "--base-url", this.endpoint, "--json"];
    const { pairUrl } = JSON.parse(await this.cli(...create));
    assert.ok(pairUrl.startsWith(`${this.endpoint}pair#token=`), pairUrl);
    return pairUrl;
  }

  async stop(signal = "SIGTERM") {
    const { child } = this;
    if (!child || child.exitCode !== null || child.signalCode !== null) return;
    const exited = new Promise((resolve) => child.once("exit", resolve));
    child.kill(signal);
    await exited;
  }
}
