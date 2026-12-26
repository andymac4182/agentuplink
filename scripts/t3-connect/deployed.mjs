// A deployed relay, by its real address, for `accept.mjs --deployed`.  Only
// ever the tenant that `deploy/aws/t3-connect-accept.sh` makes for it.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { rootCertificates } from "node:tls";

import { Browser } from "./browser.mjs";
import { listen, Server, settingsIn, tunnelsTo } from "./stack.mjs";

const TENANT = "check";

export class Deployed extends Server {
  /**
   * `file` has what `t3-connect-accept.sh begin` printed: T3 Code's settings
   * and an invitation for each person.  `onHost` is a command that runs its
   * last word there, `ca` a private CA.
   */
  constructor({ file, onHost, ca, binaries }) {
    super();
    const text = fs.readFileSync(file, "utf8");
    this.settings = settingsIn(text);
    this.relayUrl = this.settings.T3CODE_RELAY_URL;
    assert.ok(this.relayUrl, `${file} has no T3CODE_RELAY_URL`);
    const { hostname, port } = new URL(this.relayUrl);
    const [label, ...domain] = hostname.split(".");
    assert.equal(label, TENANT, `this only runs against the tenant ${TENANT}, made for it, and not against ${label}`);
    this.domain = domain.join(".");
    this.address = { host: hostname, port: Number(port || 443) };
    this.links = text.match(/https:\S+#\S+/g) ?? [];
    assert.ok(this.links.every((link) => link.startsWith(`${this.relayUrl}/`)), "an invitation is for another server");
    Object.assign(this, { onHost, ca, binaries });
  }

  async start() {
    // The way out of a machine whose network goes away, for its exit node.
    this.server = tunnelsTo(([, host, port]) => ({ host, port: Number(port) }));
    this.proxy = { host: "127.0.0.1", port: await listen(this.server) };
    const { status } = await this.browser().visit(`${this.relayUrl}/health`);
    assert.equal(status, 200, `${this.relayUrl} answers ${status}`);
  }

  invite() {
    const link = this.links.shift();
    assert.ok(link, "the file needs two invitations");
    return link;
  }

  browser() {
    const ca = this.ca && [...rootCertificates, fs.readFileSync(this.ca, "utf8")];
    return new Browser({ ca, toRelay: () => undefined });
  }

  /** As a person has it: nothing leads anything anywhere. */
  environment() {
    return {
      ...this.settings,
      T3CODE_RELAY_CONNECTOR_PATH: path.join(this.binaries, "tunnel-exit-node"),
      ...(this.ca && { NODE_EXTRA_CA_CERTS: this.ca }),
    };
  }

  /** Break something on the relay's host. */
  async breaks(what) {
    const child = spawn("sh", ["-c", `${this.onHost} ${what}`], { stdio: ["ignore", "pipe", "pipe"] });
    let said = "";
    for (const stream of [child.stdout, child.stderr]) stream.on("data", (text) => (said += text));
    const code = await new Promise((resolve, reject) => child.once("error", reject).once("close", resolve));
    assert.equal(code, 0, `${what} on the host ended with ${code}: ${said.slice(-2000)}`);
  }

  async stop() {
    this.server?.close();
  }
}
