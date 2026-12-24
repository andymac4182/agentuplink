// A T3 Connect server built from this checkout, on localhost, with a stand-in
// for Clerk: its keys, its device sign-in (approved at once) and its tokens.
import { execFileSync, spawn } from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as https from "node:https";
import * as net from "node:net";
import * as path from "node:path";

export const TUNNEL_DOMAIN = "tunnels.t3-connect.test";
export const USER = "user_check";
const EMAIL = "check@example.test";
const CLI_CLIENT = "check-cli";
const AUDIENCE = "t3-code-relay";

const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
const now = () => Math.floor(Date.now() / 1000);

const freePort = () =>
  new Promise((resolve, reject) => {
    const server = net.createServer().once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });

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
    `subjectAltName=DNS:localhost,DNS:*.${TUNNEL_DOMAIN}\nextendedKeyUsage=serverAuth\n`,
  );
  openssl(
    ...["x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca-key.pem"],
    ...["-days", "2", "-extfile", "names.cnf", "-out", "server.pem"],
  );
}

class IdentityProvider {
  #keys = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  #server;

  async start(directory) {
    this.#server = https.createServer(
      {
        cert: fs.readFileSync(path.join(directory, "server.pem")),
        key: fs.readFileSync(path.join(directory, "server-key.pem")),
      },
      (request, response) => {
        request.resume();
        const body = this.#answer(new URL(request.url, this.issuer).pathname);
        response.writeHead(body ? 200 : 404, { "content-type": "application/json" });
        response.end(JSON.stringify(body ?? { error: "not_found" }));
      },
    );
    await new Promise((resolve) => this.#server.listen(0, "127.0.0.1", resolve));
    this.host = `localhost:${this.#server.address().port}`;
    this.issuer = `https://${this.host}`;
  }

  #answer(pathname) {
    switch (pathname) {
      case "/.well-known/jwks.json": {
        const jwk = this.#keys.publicKey.export({ format: "jwk" });
        return { keys: [{ ...jwk, kid: "check", alg: "RS256", use: "sig" }] };
      }
      case "/oauth/device_authorization":
        return {
          device_code: "check",
          user_code: "CHECK",
          verification_uri: `${this.issuer}/device`,
          expires_in: 600,
          interval: 1,
        };
      case "/oauth/token":
        return {
          access_token: this.#sign("at+jwt", { client_id: CLI_CLIENT, scope: "openid" }),
          refresh_token: "check",
          id_token: this.#sign("JWT", { aud: CLI_CLIENT, email: EMAIL }),
          token_type: "Bearer",
          expires_in: 3600,
        };
      default:
        return undefined;
    }
  }

  #sign(typ, claims) {
    const input = `${encode({ alg: "RS256", kid: "check", typ })}.${encode({
      iss: this.issuer,
      sub: USER,
      iat: now(),
      exp: now() + 3600,
      ...claims,
    })}`;
    const signature = crypto.sign("sha256", Buffer.from(input), this.#keys.privateKey);
    return `${input}.${signature.toString("base64url")}`;
  }

  /** What a signed-in app gets from Clerk. */
  session() {
    return this.#sign("JWT", { aud: AUDIENCE, sid: "sess_check" });
  }

  stop() {
    this.#server.closeAllConnections();
    this.#server.close();
  }
}

export class Stack {
  constructor({ directory, binaries, redis }) {
    this.directory = directory;
    this.binaries = binaries;
    this.redis = redis;
    this.provider = new IdentityProvider();
    this.namespace = `t3-connect-check-${crypto.randomUUID()}`;
  }

  async start() {
    certificates(this.directory);
    await this.provider.start(this.directory);
    this.port = await freePort();
    this.relayUrl = `https://localhost:${this.port}`;
    this.config = path.join(this.directory, "server.toml");
    fs.writeFileSync(
      this.config,
      `relay_url = "${this.relayUrl}"
tunnel_domain = "${TUNNEL_DOMAIN}"
state_dir = "${this.directory}/state"
[listen]
address = "127.0.0.1:${this.port}"
tls_cert_chain = "${this.directory}/server.pem"
tls_private_key = "${this.directory}/server-key.pem"
[redis]
namespace = "${this.namespace}"
[identity]
issuer = "${this.provider.issuer}"
ca_file = "${this.directory}/ca.pem"
oauth_client_ids = ["${CLI_CLIENT}"]
[[identity.user]]
subject = "${USER}"
emails = ["${EMAIL}"]
`,
    );
    this.#server("init", { stdio: "inherit" });
    await this.serve();
  }

  #server(command, options) {
    const file = path.join(this.binaries, "t3-connect-server");
    const args = [command, "--config", this.config];
    const env = { ...process.env, T3_CONNECT_REDIS_URL: this.redis };
    return command === "serve"
      ? spawn(file, args, { ...options, env })
      : execFileSync(file, args, { ...options, env });
  }

  async serve() {
    const log = fs.openSync(path.join(this.directory, "server.log"), "a");
    this.child = this.#server("serve", { stdio: ["ignore", log, log] });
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
    throw new Error("t3-connect-server did not start; see server.log");
  }

  /** T3 Code's settings for this server, for a host and for the checks. */
  environment() {
    return {
      T3CODE_RELAY_URL: this.relayUrl,
      T3CODE_CLERK_PUBLISHABLE_KEY: `pk_test_${Buffer.from(`${this.provider.host}$`).toString("base64")}`,
      T3CODE_CLERK_CLI_OAUTH_CLIENT_ID: CLI_CLIENT,
      T3CODE_CLOUDFLARED_PATH: path.join(this.binaries, "t3-connect-connector"),
      NODE_EXTRA_CA_CERTS: path.join(this.directory, "ca.pem"),
      NODE_OPTIONS: `--require ${path.join(import.meta.dirname, "route-tunnels.cjs")}`,
      T3_CONNECT_CHECK_PORT: String(this.port),
      T3_CONNECT_CHECK_DOMAIN: TUNNEL_DOMAIN,
    };
  }

  async stopServer() {
    if (this.child?.exitCode !== null) return;
    const exited = new Promise((resolve) => this.child.once("exit", resolve));
    this.child.kill("SIGTERM");
    await exited;
  }

  async stop() {
    await this.stopServer();
    this.provider.stop();
  }
}
