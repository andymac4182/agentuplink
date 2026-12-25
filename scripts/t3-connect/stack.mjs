// A relay built from this checkout that serves T3 Connect to one tenant, on
// loopback.  Its people sign in with a real OpenID provider, the
// `oidc-provider` package, which knows nothing of T3 Connect; or, without
// one, with passkeys the relay keeps.
import assert from "node:assert/strict";
import { execFile, execFileSync, spawn } from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as https from "node:https";
import * as net from "node:net";
import * as path from "node:path";
import * as tls from "node:tls";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";

import { Authenticator, runScript } from "./authenticator.mjs";
import { Browser, signInAtProvider } from "./browser.mjs";

export const EMAIL = "check@example.test";
const DOMAIN = "t3-connect.test";
const TENANT = "home";
const REDIRECTS = {
  "t3-web": "http://localhost:3773/connect/callback",
  "t3-mobile": "dev.agentuplink.t3code:/oauth/callback",
};

const listen = (server) =>
  new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve(server.address().port));
  });

async function freePort() {
  const server = net.createServer();
  const port = await listen(server);
  await new Promise((resolve) => server.close(resolve));
  return port;
}

function join(one, other) {
  one.pipe(other).pipe(one);
  one.on("error", () => other.destroy());
  other.on("error", () => one.destroy());
}

function certificates(directory) {
  const openssl = (...args) => execFileSync("openssl", args, { cwd: directory, stdio: "pipe" });
  const curve = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"];
  openssl(
    ...["req", "-x509", ...curve, "-keyout", "ca-key.pem", "-out", "ca.pem", "-days", "2"],
    ...["-subj", "/CN=T3 Connect check CA", "-addext", "keyUsage=critical,keyCertSign"],
  );
  openssl(
    ...["req", ...curve, "-keyout", "server-key.pem", "-out", "server.csr"],
    ...["-subj", "/CN=localhost"],
  );
  fs.writeFileSync(
    path.join(directory, "names.cnf"),
    `subjectAltName=DNS:localhost,DNS:*.${DOMAIN}\nextendedKeyUsage=serverAuth\n`,
  );
  openssl(
    ...["x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca-key.pem"],
    ...["-days", "2", "-extfile", "names.cnf", "-out", "server.pem"],
  );
}

export class Stack {
  #servers = [];
  #secret = crypto.randomUUID();

  constructor({ directory, binaries, redis, provider }) {
    Object.assign(this, { directory, binaries, redis, provider });
    this.namespace = `t3-connect-check-${crypto.randomUUID()}`;
  }

  async start() {
    certificates(this.directory);
    this.port = await freePort();
    this.relayUrl = `https://${TENANT}.${DOMAIN}:${this.port}`;
    this.config = this.#write("relay.toml", await this.#relay());
    const issuer = this.provider && (await this.#startProvider());
    this.proxy = `http://127.0.0.1:${await this.#serve(this.#proxy())}`;
    await this.#operate("init");
    fs.mkdirSync(path.join(this.directory, "state/secrets"), { recursive: true });
    this.#write("state/secrets/client", this.#secret);
    fs.copyFileSync(this.ca, path.join(this.directory, "state/secrets/ca.pem"));
    await this.serve();
    // While the relay serves, as an operator would.
    const added = await this.#operate("add", "--tenant", this.#write("home.toml", this.#tenant(issuer)));
    if (added.includes("Warning")) throw new Error(added);
    this.settings = Object.fromEntries(
      [...added.matchAll(/^\s*(T3CODE_\w+)=(\S+)$/gm)].map(([, name, value]) => [name, value]),
    );
    for (let attempt = 0; ; attempt += 1) {
      const { status } = await this.browser().visit(`${this.relayUrl}/health`);
      if (status === 200) break;
      if (attempt === 50) throw new Error(`the tenant is not served: ${status}`);
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
    if (!this.provider) await this.#invite();
  }

  /** Open the link an operator sends, and add a passkey. */
  async #invite() {
    const person = ["--label", TENANT, "--person", "check", "--email", EMAIL];
    const invited = await this.#operate("invite", ...person);
    const address = invited.match(/https:\S+/)[0];
    this.authenticator = new Authenticator(new URL(address).origin);
    const browser = this.browser();
    const first = await browser.visit(address);
    const offer = await browser.submit(first, await runScript(first, { address }));
    const added = await browser.submit(offer, await this.#press(offer));
    assert.match(added.body, /Your passkey is added/);
  }

  async #press(page) {
    const { authenticator } = this;
    return await runScript(page, { address: page.url, authenticator, press: true });
  }

  /** From the first page of a sign-in to the one that asks for a yes. */
  async asPerson(browser, page) {
    if (this.provider) return await signInAtProvider(browser, page, EMAIL);
    return await browser.submit(page, await this.#press(page));
  }

  get ca() {
    return path.join(this.directory, "ca.pem");
  }

  get #tls() {
    const read = (name) => fs.readFileSync(path.join(this.directory, name));
    return { cert: read("server.pem"), key: read("server-key.pem") };
  }

  #write(name, content) {
    const file = path.join(this.directory, name);
    fs.writeFileSync(file, content, { mode: 0o600 });
    return file;
  }

  async #serve(server) {
    this.#servers.push(server);
    return await listen(server);
  }

  /** The relay takes a Redis over TLS only, and the one for tests is plain. */
  async #relay() {
    const { hostname, port, pathname } = new URL(this.redis);
    const front = tls.createServer(this.#tls, (client) =>
      join(client, net.connect(Number(port || 6379), hostname)),
    );
    return `redis_url = "rediss://localhost:${await this.#serve(front)}${pathname}"
redis_tls_root_ca_path = "${this.ca}"
redis_namespace = "${this.namespace}"
deployment_incarnation = "check-1"
[t3_connect]
domain = "${DOMAIN}"
bind = "127.0.0.1:${this.port}"
public_port = ${this.port}
tls_cert_chain = "${this.directory}/server.pem"
tls_private_key = "${this.directory}/server-key.pem"
state_dir = "${this.directory}/state"
`;
  }

  #tenant(issuer) {
    const tenant = `label = "${TENANT}"\nname = "The check's server"\n`;
    if (!issuer) return `${tenant}[passkeys]\n`;
    return `${tenant}[provider]
issuer = "${issuer}"
client_id = "agentuplink"
client_secret_file = "client"
ca_file = "ca.pem"
[access]
emails = ["${EMAIL}"]
`;
  }

  async #startProvider() {
    const { Provider } = await import(pathToFileURL(path.join(this.provider, "lib/index.js")).href);
    const port = await freePort();
    const issuer = `https://localhost:${port}`;
    const provider = new Provider(issuer, {
      clients: [
        {
          client_id: "agentuplink",
          client_secret: this.#secret,
          redirect_uris: [`${this.relayUrl}/oauth/callback`],
        },
      ],
      claims: { openid: ["sub"], email: ["email", "email_verified"], profile: ["name"] },
      cookies: { keys: [crypto.randomUUID()] },
      findAccount: (_, id) => ({
        accountId: id,
        claims: () => ({ sub: id, email: id, email_verified: true, name: "Check" }),
      }),
    });
    const server = https.createServer(this.#tls, provider.callback());
    this.#servers.push(server);
    await new Promise((resolve) => server.listen(port, "127.0.0.1", resolve));
    return issuer;
  }

  /** Leads the connector, which asks DNS, to names that no DNS has. */
  #proxy() {
    return net.createServer((client) => {
      client.once("data", () => {
        const relay = net.connect(this.port, "127.0.0.1", () => {
          client.write("HTTP/1.1 200 OK\r\n\r\n");
          join(client, relay);
        });
        relay.on("error", () => client.destroy());
      });
      client.on("error", () => {});
    });
  }

  get #program() {
    return path.join(this.binaries, "tunnel-relay");
  }

  /** `tunnel-relay t3-connect …` */
  async #operate(command, ...options) {
    const args = ["t3-connect", command, "--config", this.config, ...options];
    const { stdout } = await promisify(execFile)(this.#program, args);
    return stdout;
  }

  async serve() {
    const log = fs.openSync(path.join(this.directory, "relay.log"), "a");
    this.child = spawn(this.#program, ["serve", "--config", this.config], {
      stdio: ["ignore", log, log],
    });
    fs.closeSync(log);
    for (let attempt = 0; attempt < 100; attempt += 1) {
      if (this.child.exitCode !== null) break;
      const open = await new Promise((resolve) => {
        const socket = net.connect(this.port, "127.0.0.1");
        socket.once("connect", () => resolve(true)).once("error", () => resolve(false));
        socket.once("connect", () => socket.destroy());
      });
      if (open) return;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    throw new Error("the relay did not start; see relay.log");
  }

  /** T3 Code's settings for this server, for a host and for the checks. */
  environment() {
    return {
      ...this.settings,
      T3CODE_CLOUDFLARED_PATH: path.join(this.binaries, "t3-connect-connector"),
      T3_CONNECT_PROXY: this.proxy,
      NODE_EXTRA_CA_CERTS: this.ca,
      NODE_OPTIONS: `--require ${path.join(import.meta.dirname, "route-tunnels.cjs")}`,
      T3_CONNECT_CHECK_PORT: String(this.port),
      T3_CONNECT_CHECK_DOMAIN: DOMAIN,
    };
  }

  browser() {
    const toRelay = (hostname) => (hostname.endsWith(DOMAIN) ? this.port : undefined);
    return new Browser({ ca: fs.readFileSync(this.ca), toRelay });
  }

  /** Sign in as one of T3 Code's apps does, up to its access token. */
  async signIn(client) {
    const verifier = crypto.randomBytes(32).toString("base64url");
    const state = crypto.randomUUID();
    const query = new URLSearchParams({
      response_type: "code",
      client_id: client,
      redirect_uri: REDIRECTS[client],
      scope: "openid profile email offline_access",
      state,
      code_challenge: crypto.createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
    });
    const browser = this.browser();
    const page = await browser.visit(`${this.relayUrl}/oauth/authorize?${query}`);
    const asked = await this.asPerson(browser, page);
    const back = new URL(await browser.leave(asked, { answer: "yes" }));
    if (back.searchParams.get("state") !== state) throw new Error(`answered with ${back}`);
    const answer = await browser.post(`${this.relayUrl}/oauth/token`, {
      grant_type: "authorization_code",
      client_id: client,
      redirect_uri: REDIRECTS[client],
      code: back.searchParams.get("code"),
      code_verifier: verifier,
    });
    const { access_token: session } = JSON.parse(answer.body);
    const { sub: account } = JSON.parse(Buffer.from(session.split(".")[1], "base64url"));
    return { session, account };
  }

  async stopServer() {
    if (this.child?.exitCode !== null) return;
    const exited = new Promise((resolve) => this.child.once("exit", resolve));
    this.child.kill("SIGTERM");
    await exited;
  }

  async stop() {
    if (this.child) await this.stopServer();
    for (const server of this.#servers) {
      server.close();
      server.closeAllConnections?.();
    }
  }
}
