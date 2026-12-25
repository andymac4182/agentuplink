// A passkey in software, and just enough of a page for the scripts that ask
// for one to run as they are served.
import assert from "node:assert/strict";
import * as crypto from "node:crypto";
import * as vm from "node:vm";

const sha256 = (data) => crypto.createHash("sha256").update(data).digest();
const PRESENT = 0x01;
const VERIFIED = 0x04;
const ATTESTED = 0x40;

/** CBOR of what an authenticator says: integers, text, bytes and maps. */
function cbor(value) {
  const head = (major, count) =>
    count < 24
      ? Buffer.from([(major << 5) | count])
      : count < 256
        ? Buffer.from([(major << 5) | 24, count])
        : Buffer.from([(major << 5) | 25, count >> 8, count & 255]);
  if (typeof value === "number") return value < 0 ? head(1, -1 - value) : head(0, value);
  if (typeof value === "string") return Buffer.concat([head(3, value.length), Buffer.from(value)]);
  if (Buffer.isBuffer(value)) return Buffer.concat([head(2, value.length), value]);
  const members = [...value].flatMap(([key, member]) => [cbor(key), cbor(member)]);
  return Buffer.concat([head(5, value.size), ...members]);
}

/** `navigator.credentials` of a browser on `origin`, with room for one passkey. */
export class Authenticator {
  #key;

  constructor(origin) {
    this.origin = origin;
    this.host = new URL(origin).hostname;
  }

  #data(type, challenge) {
    const { origin } = this;
    const text = Buffer.from(challenge).toString("base64url");
    return Buffer.from(JSON.stringify({ type, challenge: text, origin, crossOrigin: false }));
  }

  async create({ publicKey: options }) {
    assert.equal(options.rp.id, this.host);
    assert.equal(options.authenticatorSelection.residentKey, "required");
    assert.ok(options.pubKeyCredParams.some(({ alg }) => alg === -7));
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
    const { x, y } = publicKey.export({ format: "jwk" });
    const id = crypto.randomBytes(32);
    this.#key = { id, privateKey, user: Buffer.from(options.user.id) };
    const coordinate = (value) => Buffer.from(value, "base64url");
    const data = Buffer.concat([
      sha256(this.host),
      Buffer.from([PRESENT | VERIFIED | ATTESTED, 0, 0, 0, 0]),
      Buffer.alloc(16),
      Buffer.from([0, id.length]),
      id,
      cbor(new Map([[1, 2], [3, -7], [-1, 1], [-2, coordinate(x)], [-3, coordinate(y)]])),
    ]);
    const attestation = new Map([["fmt", "none"], ["attStmt", new Map()], ["authData", data]]);
    return this.#credential({
      clientDataJSON: this.#data("webauthn.create", options.challenge),
      attestationObject: cbor(attestation),
    });
  }

  async get({ publicKey: options }) {
    assert.equal(options.rpId, this.host);
    assert.equal(options.userVerification, "required");
    const clientDataJSON = this.#data("webauthn.get", options.challenge);
    const authenticatorData = Buffer.concat([
      sha256(this.host),
      Buffer.from([PRESENT | VERIFIED, 0, 0, 0, 0]),
    ]);
    const signed = Buffer.concat([authenticatorData, sha256(clientDataJSON)]);
    const signature = crypto.sign("sha256", signed, this.#key.privateKey);
    return this.#credential({
      clientDataJSON,
      authenticatorData,
      signature,
      userHandle: this.#key.user,
    });
  }

  #credential(response) {
    const { id } = this.#key;
    return { id: id.toString("base64url"), rawId: id, type: "public-key", response };
  }
}

/**
 * Run a page's own script until it sends its form, and say what is in it then.
 * `address` is what the browser shows, and `press` whether someone presses the
 * button.
 */
export async function runScript({ body, headers }, { address, authenticator, press }) {
  const script = body.match(/<script>([\s\S]*)<\/script>/)[1];
  const hash = sha256(script).toString("base64");
  assert.ok(headers["content-security-policy"].includes(`script-src 'sha256-${hash}'`));
  const unescape = (text) => text.replaceAll("&quot;", '"').replaceAll("&amp;", "&");
  const dataset = Object.fromEntries(
    [...body.matchAll(/ data-(\w+)="([^"]*)"/g)].map(([, name, value]) => [name, unescape(value)]),
  );
  const elements = Object.fromEntries(
    [...body.matchAll(/type="hidden" name="(\w+)" value="([^"]*)"/g)].map(
      ([, name, value]) => [name, { value }],
    ),
  );
  const problem = { textContent: "" };
  return await new Promise((resolve, reject) => {
    const listeners = {};
    const form = {
      dataset,
      elements,
      addEventListener: (type, listener) => (listeners[type] = listener),
      submit: () =>
        resolve(Object.fromEntries(Object.entries(elements).map(([k, { value }]) => [k, value]))),
    };
    const byId = { passkey: form, invitation: form, problem };
    const sandbox = {
      document: { getElementById: (id) => byId[id] },
      location: new URL(address),
      history: { replaceState: (_, __, path) => assert.ok(!path.includes("#")) },
      navigator: { credentials: authenticator },
      PublicKeyCredential: class {},
      atob,
      btoa,
      console,
    };
    sandbox.window = sandbox;
    vm.runInNewContext(script, sandbox);
    if (!press) return;
    listeners
      .submit({ preventDefault() {} })
      .then(() => problem.textContent && reject(new Error(problem.textContent)))
      .catch(reject);
  });
}
