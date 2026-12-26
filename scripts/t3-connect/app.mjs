// What a signed-in T3 Code app sends: each request signed with the app's own
// key (RFC 9449), as T3 Code's client library does.
import assert from "node:assert/strict";
import * as crypto from "node:crypto";

const encode = (value) => Buffer.from(value).toString("base64url");

export class App {
  #key = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  #token;

  static async signIn(stack, session) {
    const app = new App();
    app.stack = stack;
    const answer = await stack.browser().post(
      `${stack.relayUrl}/v1/client/dpop-token`,
      {
        grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
        subject_token: session,
        subject_token_type: "urn:ietf:params:oauth:token-type:jwt",
        requested_token_type: "urn:ietf:params:oauth:token-type:access_token",
        resource: stack.relayUrl,
        scope: "environment:connect environment:status",
        client_id: "t3-web",
      },
      { dpop: app.#proof("POST", `${stack.relayUrl}/v1/client/dpop-token`) },
    );
    assert.equal(answer.status, 200, answer.body);
    app.#token = JSON.parse(answer.body).access_token;
    return app;
  }

  #proof(method, url) {
    const { kty, crv, x, y } = this.#key.publicKey.export({ format: "jwk" });
    const { origin, pathname } = new URL(url);
    const claims = {
      ...{ jti: crypto.randomUUID(), htm: method, htu: `${origin}${pathname}`, iat: Math.floor(Date.now() / 1000) },
      ...(this.#token && { ath: crypto.createHash("sha256").update(this.#token).digest("base64url") }),
    };
    const header = { typ: "dpop+jwt", alg: "ES256", jwk: { kty, crv, x, y } };
    const text = `${encode(JSON.stringify(header))}.${encode(JSON.stringify(claims))}`;
    const signature = crypto.sign("sha256", Buffer.from(text), { key: this.#key.privateKey, dsaEncoding: "ieee-p1363" });
    return `${text}.${encode(signature)}`;
  }

  async ask(method, path, body) {
    const url = `${this.stack.relayUrl}${path}`;
    const headers = {
      ...{ authorization: `DPoP ${this.#token}`, dpop: this.#proof(method, url) },
      ...(body && { "content-type": "application/json" }),
    };
    return await this.stack.browser().send(url, method, headers, body && JSON.stringify(body));
  }

  async ok(method, path, body) {
    const answer = await this.ask(method, path, body);
    assert.ok(answer.status < 300, `${method} ${path}: ${answer.status} ${answer.body}`);
    return answer.body ? JSON.parse(answer.body) : undefined;
  }
}
