// What a relay that turned on its people could do to T3 Code on a linked
// machine: sign itself in with the key it signs with every day.  Nobody at
// the machine is asked, unless T3 Code wants new devices approved there, or
// the machine takes sealed connections only (docs/end-to-end-encryption.md).
//
//   node scripts/t3-connect/dishonest.mjs T3CODE_CHECKOUT
//
// It needs what `verify.mjs` needs, without a provider.
import assert from "node:assert/strict";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { T3Host, until } from "./host.mjs";
import { Stack } from "./stack.mjs";

const t3code = path.resolve(process.argv[2] ?? "");
const redis = process.env.TUNNEL_CATALOG_REDIS_URL;
if (!process.argv[2] || !redis) {
  console.error("usage: TUNNEL_CATALOG_REDIS_URL=redis://... dishonest.mjs T3CODE_CHECKOUT");
  process.exit(2);
}
const root = path.resolve(import.meta.dirname, "../..");
const built = process.env.T3_CONNECT_CHECK_BINARIES ?? path.join(root, "target/debug");

const json = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
const sha256 = (text) => crypto.createHash("sha256").update(text).digest("base64url");

/** A key as any app has one, made up here. */
class Device {
  #pair = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });

  get #jwk() {
    const { crv, kty, x, y } = this.#pair.publicKey.export({ format: "jwk" });
    return { crv, kty, x, y };
  }

  get thumbprint() {
    return sha256(JSON.stringify(this.#jwk));
  }

  proof(method, url, token) {
    const head = json({ typ: "dpop+jwt", alg: "ES256", jwk: this.#jwk });
    const claims = { htm: method, htu: url, jti: crypto.randomUUID(), iat: Math.floor(Date.now() / 1000) };
    const text = `${head}.${json(token ? { ...claims, ath: sha256(token) } : claims)}`;
    const key = { key: this.#pair.privateKey, dsaEncoding: "ieee-p1363" };
    return `${text}.${crypto.sign("sha256", Buffer.from(text), key).toString("base64url")}`;
  }
}

/** The key that the relay's own program makes for a tenant from its secret. */
function mintKey(stack, { id, generation }) {
  const derive = (key, purpose, value) => {
    const length = Buffer.alloc(8);
    length.writeBigUInt64BE(BigInt(purpose.length));
    return crypto.createHmac("sha256", key).update(length).update(purpose).update(value).digest();
  };
  const secret = fs.readFileSync(path.join(stack.directory, "state/root-secret"), "utf8").trim();
  const tenant = derive(Buffer.from(secret, "base64url"), "tenant", `${id}:${generation}`);
  const seed = derive(tenant, "adapter-key", "t3-connect-mint");
  const prefix = Buffer.from("302e020100300506032b657004220420", "hex");
  return crypto.createPrivateKey({ key: Buffer.concat([prefix, seed]), format: "der", type: "pkcs8" });
}

async function signItselfIn(stack, host, key) {
  const device = new Device();
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    iss: stack.relayUrl,
    aud: `t3-env:${host.environmentId}`,
    sub: host.account,
    jti: crypto.randomUUID(),
    iat: now,
    exp: now + 60,
    environmentId: host.environmentId,
    clientProofKeyThumbprint: device.thumbprint,
    cnf: { jkt: device.thumbprint },
    nonce: crypto.randomUUID(),
    scope: ["environment:connect"],
  };
  const raw = crypto.createPublicKey(key).export({ format: "jwk" }).x;
  const kid = sha256(JSON.stringify({ crv: "Ed25519", kty: "OKP", x: raw }));
  const text = `${json({ alg: "EdDSA", typ: "t3-cloud-mint+jwt", kid })}.${json(claims)}`;
  const proof = `${text}.${crypto.sign(null, Buffer.from(text), key).toString("base64url")}`;
  const browser = stack.browser();
  const minted = await browser.send(
    `${host.endpoint}api/t3-connect/mint-credential`,
    "POST",
    { "content-type": "application/json" },
    JSON.stringify({ proof }),
  );
  if (minted.status !== 200) return { stopped: "at the machine", status: minted.status, body: minted.body };
  const url = `${host.endpoint}oauth/token`;
  const fields = {
    grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
    subject_token: JSON.parse(minted.body).credential,
    subject_token_type: "urn:t3:params:oauth:token-type:environment-bootstrap",
    requested_token_type: "urn:ietf:params:oauth:token-type:access_token",
    client_label: "Nobody you know",
  };
  const exchanged = await browser.post(url, fields, { dpop: device.proof("POST", url) });
  if (exchanged.status !== 200) return { stopped: "for approval", status: exchanged.status, body: exchanged.body };
  const { access_token: token, scope } = JSON.parse(exchanged.body);
  const session = `${host.endpoint}api/auth/session`;
  const proved = { authorization: `DPoP ${token}`, dpop: device.proof("GET", session, token) };
  const who = await browser.send(session, "GET", proved);
  return { stopped: null, scope, session: JSON.parse(who.body) };
}

const directory = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), "t3-connect-dishonest-"));
const binaries = path.join(directory, "bin");
fs.mkdirSync(binaries);
fs.symlinkSync(path.join(built, "tunnel-relay"), path.join(binaries, "tunnel-relay"));
// T3 Code starts this one, and does not know of the setting yet.
const setting = path.join(directory, "sealed");
fs.writeFileSync(setting, "");
fs.writeFileSync(
  path.join(binaries, "tunnel-exit-node"),
  `#!/bin/sh\n. ${setting}\nexec ${path.join(built, "tunnel-exit-node")} "$@"\n`,
  { mode: 0o755 },
);

/** The tenant that the keys are made for. */
async function tenant() {
  const id = (await stack.operate("list")).match(/[0-9a-f]{8}-[0-9a-f-]{27}/)?.[0];
  assert.ok(id, "the tenant's ID");
  return { id, generation: 1 };
}

const stack = new Stack({ directory, binaries, redis });
let host;
try {
  await stack.start();
  host = new T3Host({ t3code, stack, directory });
  await host.signIn();
  await host.link();
  await host.start();
  await host.connects();
  const key = mintKey(stack, await tenant());

  const open = await signItselfIn(stack, host, key);
  console.log("as T3 Code is set up:", JSON.stringify(open));
  assert.equal(open.stopped, null);

  await host.stop();
  const settings = path.join(directory, "t3/userdata/settings.json");
  const before = fs.existsSync(settings) ? JSON.parse(fs.readFileSync(settings, "utf8")) : {};
  fs.mkdirSync(path.dirname(settings), { recursive: true });
  fs.writeFileSync(settings, JSON.stringify({ ...before, requireConnectDeviceApproval: true }));
  await host.start();
  const asked = await signItselfIn(stack, host, key);
  console.log("with new devices approved at the machine:", JSON.stringify(asked));
  assert.equal(asked.stopped, "for approval");

  await host.stop();
  fs.writeFileSync(settings, JSON.stringify(before));
  fs.writeFileSync(setting, "export RELAY_CONNECTOR_SEALED=only RELAY_CONNECTOR_SEALED_ORIGIN=127.0.0.1:9\n");
  await host.start(false);
  const sealed = await until("the machine refuses", 30, async () => {
    const tried = await signItselfIn(stack, host, key);
    return tried.status === 403 && tried;
  });
  console.log("with sealed connections only:", JSON.stringify(sealed));
} finally {
  await host?.stop();
  await stack.stop();
  if (!process.env.T3_CONNECT_CHECK_KEEP) fs.rmSync(directory, { recursive: true, force: true });
}
