// Three relays of one cluster, for `accept.mjs --cluster`: the ones of the
// relay's own tests, which `tests/public/cluster.rs` starts.  Apps ask the
// first one.  Machines connect to the one that `machinesAt` names.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import * as readline from "node:readline";

import { Browser } from "./browser.mjs";
import { listen, Server, settingsIn, tunnelsTo } from "./stack.mjs";

export class Cluster extends Server {
  proxied = !process.env.T3_CONNECT_TEST_BYTE_STREAMS;
  /** The relay, by its number, that a machine reaches when it connects. */
  machinesAt = 0;
  #said = [];
  #heard = () => {};

  /** `program` is the relay's `public` test program, and `redis` where its Redis is. */
  constructor({ program, redis, binaries }) {
    super();
    Object.assign(this, { program, redis, binaries });
  }

  async start() {
    const args = ["cluster::relays_for_t3_code", "--exact", "--ignored", "--nocapture"];
    const env = { ...process.env, T3_CONNECT_CLUSTER: "1", TUNNEL_CATALOG_REDIS_URL: this.redis };
    this.child = spawn(this.program, args, { env, stdio: ["pipe", "pipe", "inherit"] });
    this.ended = new Promise((resolve) => this.child.once("close", resolve));
    void this.ended.then(() => this.#heard());
    readline.createInterface({ input: this.child.stdout }).on("line", (line) => {
      const said = line.match(/cluster (\{.*\})$/)?.[1];
      if (!said) return;
      this.#said.push(JSON.parse(said));
      this.#heard();
    });
    const { settings, ca, ports } = await this.#next();
    this.settings = settingsIn(settings);
    this.relayUrl = this.settings.T3CODE_RELAY_URL;
    const { hostname, port } = new URL(this.relayUrl);
    this.domain = hostname.split(".").slice(1).join(".");
    assert.equal(Number(port), ports[0]);
    Object.assign(this, { ca, ports });
    this.address = { host: "127.0.0.1", port: ports[0] };
    this.server = tunnelsTo(() => ({ host: "127.0.0.1", port: ports[this.machinesAt] }));
    this.proxy = { host: "127.0.0.1", port: await listen(this.server) };
  }

  async #next() {
    while (this.#said.length === 0) {
      assert.equal(this.child.exitCode, null, "the relays ended");
      await new Promise((resolve) => (this.#heard = resolve));
    }
    return this.#said.shift();
  }

  async invite(person) {
    this.child.stdin.write(`${person}\n`);
    return (await this.#next()).invited.match(/https:\S+/)[0];
  }

  /** Asks the relay with this number. */
  browser(at = 0) {
    const toRelay = (hostname) => (hostname.endsWith(this.domain) ? this.ports[at] : undefined);
    return new Browser({ ca: fs.readFileSync(this.ca), toRelay });
  }

  environment() {
    return {
      ...this.settings,
      T3CODE_RELAY_CONNECTOR_PATH: path.join(this.binaries, "tunnel-exit-node"),
      RELAY_CONNECTOR_PROXY: `http://127.0.0.1:${this.proxy.port}`,
      NODE_EXTRA_CA_CERTS: this.ca,
      NODE_OPTIONS: `--require ${path.join(import.meta.dirname, "route-tunnels.cjs")}`,
      T3_CONNECT_CHECK_PORT: String(this.ports[0]),
      T3_CONNECT_CHECK_DOMAIN: this.domain,
    };
  }

  async stop() {
    this.child?.stdin.end();
    await this.ended;
    this.server?.close();
  }
}
