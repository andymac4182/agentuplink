// An app that a person has open, through T3 Code's own client library.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import * as readline from "node:readline";

import { until } from "./host.mjs";

export class OpenApp {
  #next = 1;
  #answers = new Map();
  #values = new Map();

  constructor(host) {
    this.host = host;
  }

  async open() {
    this.close();
    const command = this.host.clientCommand("stay", this.host.environmentId);
    const child = spawn(process.execPath, command, { env: this.host.environment() });
    this.child = child;
    this.closed = null;
    let errors = "";
    let open = false;
    child.stderr.on("data", (text) => (errors += text));
    // It may end while something is said to it.
    child.stdin.on("error", () => {});
    readline.createInterface({ input: child.stdout }).on("line", (line) => {
      const said = JSON.parse(line);
      if (said.open) open = true;
      else if ("closed" in said) this.closed ??= { ...said, at: performance.now() };
      else if ("value" in said) this.#values.get(said.id)?.push(said.value);
      else this.#answers.set(said.id, said);
    });
    const ended = () => {
      if (this.child === child) this.closed ??= { ended: errors.slice(-2000) };
    };
    child.once("exit", ended);
    await until("the app opens", 30, () => {
      if (this.closed) open = "never";
      return open;
    });
    if (open === "never") throw new Error(`the app did not open: ${JSON.stringify(this.closed)}`);
  }

  close() {
    this.child?.kill("SIGKILL");
    this.child = null;
  }

  #say(request) {
    const id = this.#next++;
    this.#values.set(id, []);
    this.child.stdin.write(`${JSON.stringify({ id, ...request })}\n`);
    return id;
  }

  async #answer(id, what, seconds) {
    const answer = await until(what, seconds, () => this.#answers.get(id) ?? this.closed, 5);
    if (answer === this.closed) throw new Error(`${what}: the app was closed`);
    return { ...answer, values: this.#values.get(id) };
  }

  async call(tag, payload = {}) {
    const answer = await this.#answer(this.#say({ tag, payload }), tag, 120);
    assert.ok("ok" in answer, `${tag}: ${JSON.stringify(answer)}`);
    return answer.ok;
  }

  /** The values so far of a subscription that goes on. */
  subscribe(tag, payload) {
    return this.#values.get(this.#say({ tag, payload }));
  }

  async upload(url, size) {
    return await this.#answer(this.#say({ upload: size, url }), "the upload", 120);
  }

  /** A page of a web server on the machine, as T3 Code's preview gets it. */
  async preview(port, page) {
    const answer = await this.#answer(this.#say({ preview: port, path: page }), "the preview", 120);
    assert.ok("ok" in answer, answer.failed);
    return answer.ok;
  }

  async history(thread, cursor) {
    const answer = await this.#answer(this.#say({ history: thread, cursor }), "the history", 120);
    assert.ok("ok" in answer, answer.failed);
    return answer.values;
  }
}
