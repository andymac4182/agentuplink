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
import { distribution } from "./cloudfront.mjs";

export const EMAIL = "check@example.test";
const DOMAIN = "t3-connect.test";
const TENANT = "home";
const REDIRECTS = {
  "t3-web": "http://localhost:3773/connect/callback",
  "t3-mobile": "dev.agentuplink.t3code:/oauth/callback",
};

export const listen = (server) =>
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

/** The port that no address has to name, where this process may have it. */
async function httpsPort() {
  const server = net.createServer();
  const free = await new Promise((resolve) => {
    server.once("error", () => resolve(false));
    server.listen(443, "127.0.0.1", () => resolve(true));
  });
  if (free) await new Promise((resolve) => server.close(resolve));
  return free ? 443 : await freePort();
}

function join(one, other) {
  one.pipe(other).pipe(one);
  one.on("error", () => other.destroy());
  other.on("error", () => one.destroy());
}

// Retry the connection only until this test listener has handed it off.
// A reset after handoff must never open another upstream for the same client.
export function holdForRelay(client, dial) {
  let relay;
  let retry;
  client.on("error", () => client.destroy());
  client.once("close", () => {
    clearTimeout(retry);
    relay?.destroy();
  });
  const knock = (tries) => {
    if (client.destroyed) return;
    relay = dial();
    const refused = () => {
      relay.destroy();
      if (client.destroyed) return;
      if (tries === 1_500) client.destroy();
      else retry = setTimeout(knock, 20, tries + 1);
    };
    relay.once("error", refused);
    relay.once("connect", () => {
      relay.off("error", refused);
      if (client.destroyed) return relay.destroy();
      join(client, relay);
      relay.once("close", () => client.destroy());
    });
  };
  knock(0);
}

/** An HTTP proxy that takes a client to where `route` says its target is. */
export const tunnelsTo = (route) =>
  net.createServer((client) => {
    client.once("data", (head) => {
      const relay = net.connect(route(String(head).match(/^CONNECT (\S+):(\d+) /)), () => {
        client.write("HTTP/1.1 200 OK\r\n\r\n");
        join(client, relay);
        client.once("close", () => relay.destroy());
      });
      relay.on("error", () => client.destroy());
    });
    client.on("error", () => {});
  });

function certificates(directory) {
  const openssl = (...args) => execFileSync("openssl", args, { cwd: directory, stdio: "pipe" });
  const curve = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"];
  openssl(
    ...["req", "-x509", ...curve, "-keyout", "ca-key.pem", "-out", "ca.pem", "-days", "2"],
    ...["-subj", "/CN=T3 Connect check CA", "-addext", "keyUsage=critical,keyCertSign"],
  );
  const issue = (name, subject, extensions) => {
    openssl(
      ...["req", ...curve, "-keyout", `${name}-key.pem`, "-out", `${name}.csr`],
      ...["-subj", `/CN=${subject}`],
    );
    fs.writeFileSync(path.join(directory, `${name}.cnf`), `${extensions}\n`);
    openssl(
      ...["x509", "-req", "-in", `${name}.csr`, "-CA", "ca.pem", "-CAkey", "ca-key.pem"],
      ...["-days", "2", "-extfile", `${name}.cnf`, "-out", `${name}.pem`],
    );
  };
  const names = `subjectAltName=DNS:localhost,DNS:*.${DOMAIN}`;
  issue("server", "localhost", `${names}\nextendedKeyUsage=serverAuth`);
  issue("origin", "cloudfront.invalid", "extendedKeyUsage=clientAuth");
}

/** T3 Code's settings for a server, from what `tunnel-relay public add` prints. */
export const settingsIn = (text) =>
  Object.fromEntries([...text.matchAll(/^\s*(T3CODE_\w+)=(\S+)$/gm)].map(([, name, value]) => [name, value]));

/** What a person does at a server that serves T3 Connect at `relayUrl`. */
export class Server {
  /** Open such a link and add a passkey: the person's from then on. */
  async join(address) {
    const authenticator = new Authenticator(new URL(address).origin);
    const browser = this.browser();
    const first = await browser.visit(address);
    const offer = await browser.submit(first, await runScript(first, { address }));
    const added = await browser.submit(offer, await this.#press(offer, authenticator));
    assert.match(added.body, /Your passkey is added/);
    return authenticator;
  }

  async #press(page, authenticator) {
    return await runScript(page, { address: page.url, authenticator, press: true });
  }

  /** From the first page of a sign-in to the one that asks for a yes. */
  async asPerson(browser, page, authenticator = this.authenticator) {
    if (this.provider) return await signInAtProvider(browser, page, EMAIL);
    return await browser.submit(page, await this.#press(page, authenticator));
  }

  /** Sign in as one of T3 Code's apps does, up to its access token. */
  async signIn(client, authenticator) {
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
    const asked = await this.asPerson(browser, page, authenticator);
    const back = new URL(await browser.leave(asked, { answer: "yes" }));
    if (back.searchParams.get("state") !== state) throw new Error(`answered with ${back}`);
    const answer = await browser.post(`${this.relayUrl}/oauth/token`, {
      grant_type: "authorization_code",
      client_id: client,
      redirect_uri: REDIRECTS[client],
      code: back.searchParams.get("code"),
      code_verifier: verifier,
    });
    return this.#signedIn(answer);
  }

  /** Open the address that a machine shows, as its person, and say yes. */
  async approve(address, authenticator = this.authenticator) {
    const browser = this.browser();
    const page = await browser.visit(address);
    const first = await browser.submit(page, {
      user_code: page.body.match(/value="([A-Z]{4}-[A-Z]{4})"/)[1],
    });
    const question = await this.asPerson(browser, first, authenticator);
    const answer = await browser.submit(question, { answer: "yes" });
    assert.match(answer.body, /The machine is signed in/);
  }

  #signedIn({ body }) {
    const { access_token: session, refresh_token: refresh } = JSON.parse(body);
    if (!session) throw new Error("the server gave no access token");
    const { sub: account } = JSON.parse(Buffer.from(session.split(".")[1], "base64url"));
    return { session, account, refresh };
  }

  /** What an app does before its access token ends.  Each refresh token is good once. */
  async renew(client, refresh) {
    const fields = { grant_type: "refresh_token", client_id: client, refresh_token: refresh };
    return this.#signedIn(await this.browser().post(`${this.relayUrl}/oauth/token`, fields));
  }
}

export class Stack extends Server {
  domain = DOMAIN;
  #servers = [];
  #secret = crypto.randomUUID();
  #issuer;
  /** As T3 Connect's machines are unless a tenant's file says no. */
  proxied = !process.env.T3_CONNECT_TEST_BYTE_STREAMS;
  /** With `cloudfront`: a relay that is away keeps requests waiting. */
  held = false;
  /** The file says that bodies stay as they are in the tunnel. */
  plain = Boolean(process.env.T3_CONNECT_TEST_PLAIN_BODIES);

  /**
   * `relay` is more of the relay's configuration, above its tables, `tables` more tables, and
   * `tenant` more tables of the tenant.
   */
  constructor({ directory, binaries, redis, provider, cloudfront = false, relay = process.env.T3_CONNECT_TEST_RELAY_SETTINGS ?? "", tables = process.env.T3_CONNECT_TEST_RELAY_TABLES ?? "", tenant = "" }) {
    super();
    Object.assign(this, { directory, binaries, redis, provider, cloudfront, relay, tables, tenant });
    this.namespace = `t3-connect-check-${crypto.randomUUID()}`;
  }

  async start() {
    certificates(this.directory);
    this.bind = await freePort();
    this.port = this.cloudfront ? await httpsPort() : this.bind;
    this.metricsPort = await freePort();
    this.relayUrl = new URL(`https://${TENANT}.${DOMAIN}:${this.port}`).origin;
    if (this.cloudfront) await this.#distribute();
    this.config = this.#write("relay.toml", await this.#relay());
    const issuer = this.provider && (await this.#startProvider());
    this.address = { host: "127.0.0.1", port: this.port };
    this.proxy = { host: "127.0.0.1", port: await this.#serve(this.#proxy()) };
    await this.operate("init");
    fs.mkdirSync(path.join(this.directory, "state/secrets"), { recursive: true });
    this.#write("state/secrets/client", this.#secret);
    fs.copyFileSync(this.ca, path.join(this.directory, "state/secrets/ca.pem"));
    await this.serve();
    // While the relay serves, as an operator would.
    this.#issuer = issuer;
    const added = await this.operate("add", "--tenant", this.#write("home.toml", this.#tenant()));
    if (added.includes("Warning")) throw new Error(added);
    this.settings = settingsIn(added);
    for (let attempt = 0; ; attempt += 1) {
      const { status } = await this.browser().visit(`${this.relayUrl}/health`);
      if (status === 200) break;
      if (attempt === 50) throw new Error(`the tenant is not served: ${status}`);
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
    if (!this.provider) this.authenticator = await this.join(await this.invite("check", EMAIL));
  }

  /** The link that an operator sends to a person. */
  async invite(person, email) {
    const invited = await this.operate(...["invite", "--label", TENANT], "--person", person, "--email", email);
    return invited.match(/https:\S+/)[0];
  }

  get ca() {
    return path.join(this.directory, "ca.pem");
  }

  get #tls() {
    const read = (name) => fs.readFileSync(path.join(this.directory, name));
    return { cert: read("server.pem"), key: read("server-key.pem") };
  }

  async #distribute() {
    const read = (name) => fs.readFileSync(path.join(this.directory, name));
    const server = distribution(this.#tls, {
      ...{ host: "127.0.0.1", port: this.held ? await this.#door() : this.bind },
      servername: `t3-origin.${DOMAIN}`,
      ...{ ca: read("ca.pem"), cert: read("origin.pem"), key: read("origin-key.pem") },
    });
    this.#servers.push(server);
    await new Promise((resolve) => server.listen(this.port, "127.0.0.1", resolve));
  }

  /** A listener that stays when the relay goes, as a socket of systemd's does: who knocks waits. */
  async #door() {
    return await this.#serve(
      net.createServer({ pauseOnConnect: true }, (client) => {
        holdForRelay(client, () => net.connect(this.bind, "127.0.0.1"));
      }),
    );
  }

  #cloudfrontTable() {
    if (!this.cloudfront) return "";
    const certificate = new crypto.X509Certificate(fs.readFileSync(path.join(this.directory, "origin.pem")));
    const key = certificate.publicKey.export({ type: "spki", format: "der" });
    return `[public.cloudfront]
origin_client_ca = "${this.ca}"
origin_client_spki_sha256 = ["${crypto.createHash("sha256").update(key).digest("hex")}"]
`;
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
metrics_bind = "127.0.0.1:${this.metricsPort}"
${this.relay}
[public]
domain = "${DOMAIN}"
bind = "127.0.0.1:${this.bind}"
public_port = ${this.port}
tls_cert_chain = "${this.directory}/server.pem"
tls_private_key = "${this.directory}/server-key.pem"
state_dir = "${this.directory}/state"
${this.#cloudfrontTable()}${this.tables}`;
  }

  /** Give the relay other settings above its tables, and start it again. */
  async restartWith(relay) {
    this.relay = relay;
    await this.stopServer();
    this.#write("relay.toml", await this.#relay());
    await this.serve();
  }

  /** What the relay has counted since it started, by the names of its series. */
  async metrics() {
    const answer = await fetch(`http://127.0.0.1:${this.metricsPort}/metrics`);
    const lines = (await answer.text()).split("\n").filter((line) => line && !line.startsWith("#"));
    return Object.fromEntries(lines.map((line) => [line.slice(0, line.lastIndexOf(" ")), Number(line.slice(line.lastIndexOf(" ")))]));
  }

  /** Send this tenant's machines through the HTTP proxy, or as byte streams, from now on. */
  async throughProxy(on) {
    this.proxied = on;
    await this.update();
  }

  /** Give the relay the tenant's file as it is now. */
  async update() {
    await this.operate("update", "--tenant", this.#write("home.toml", this.#tenant()));
  }

  #tenant() {
    const issuer = this.#issuer;
    const plain = this.plain ? "http_body_zstd = false\n" : "";
    const tenant = `label = "${TENANT}"\nname = "The check's server"\n${plain}`;
    const proxy = this.proxied ? "" : "[http_proxy]\nenabled = false\n";
    const adapter = `${proxy}[adapter]\nkind = "t3-connect"\n`;
    if (!issuer) return `${tenant}[passkeys]\n${adapter}${this.tenant}`;
    return `${tenant}${adapter}[provider]
issuer = "${issuer}"
client_id = "agentuplink"
client_secret_file = "client"
ca_file = "ca.pem"
[access]
emails = ["${EMAIL}"]
${this.tenant}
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
    return tunnelsTo(() => this.address);
  }

  /** The directory of the relay that serves, if not that of the other programs. */
  program;

  get #program() {
    return path.join(this.program ?? this.binaries, "tunnel-relay");
  }

  /** `tunnel-relay public …` */
  async operate(command, ...options) {
    const args = ["public", command, "--config", this.config, ...options];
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
        const socket = net.connect(this.bind, "127.0.0.1");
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
      T3CODE_RELAY_CONNECTOR_PATH: path.join(this.binaries, "tunnel-exit-node"),
      RELAY_CONNECTOR_PROXY: `http://127.0.0.1:${this.proxy.port}`,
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

  /** CloudFront closes what is open; new connections work. */
  dropConnections() {
    for (const server of this.#servers) server.closeAllConnections?.();
  }

  async stopServer(signal = "SIGTERM") {
    if (this.child?.exitCode !== null || this.child.signalCode !== null) return;
    const exited = new Promise((resolve) => this.child.once("exit", resolve));
    this.child.kill(signal);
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
