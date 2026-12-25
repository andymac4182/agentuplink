// As much of a browser as signing in takes: cookies, redirects and forms.
// It runs no script; `authenticator.mjs` does, for the pages that need it.
import * as https from "node:https";

const unescape = (text) =>
  text.replace(/&(amp|quot|lt|gt|#39);/g, (_, name) =>
    ({ amp: "&", quot: '"', lt: "<", gt: ">", "#39": "'" })[name],
  );
const attribute = (tag, name) => {
  const value = tag.match(new RegExp(`\\b${name}="([^"]*)"`))?.[1];
  return value === undefined ? undefined : unescape(value);
};

export class Browser {
  #cookies = new Map();
  #ca;
  #toRelay;

  constructor({ ca, toRelay }) {
    this.#ca = ca;
    this.#toRelay = toRelay;
  }

  async #request(url, { method = "GET", headers = {}, body } = {}) {
    const { hostname, port, host, pathname, search } = new URL(url);
    const jar = this.#cookies.get(hostname) ?? new Map();
    this.#cookies.set(hostname, jar);
    const relayPort = this.#toRelay(hostname);
    const answer = await new Promise((resolve, reject) => {
      const request = https.request(
        {
          host: relayPort ? "127.0.0.1" : hostname,
          port: relayPort ?? port,
          servername: hostname,
          ca: this.#ca,
          method,
          path: `${pathname}${search}`,
          headers: {
            host,
            cookie: [...jar].map(([name, value]) => `${name}=${value}`).join("; "),
            ...headers,
          },
        },
        async (response) => {
          let text = "";
          for await (const part of response) text += part;
          resolve({ url, status: response.statusCode, headers: response.headers, body: text });
        },
      );
      request.on("error", reject);
      request.end(body);
    });
    for (const cookie of answer.headers["set-cookie"] ?? []) {
      const [, name, value] = cookie.match(/^([^=]+)=([^;]*)/);
      if (value) jar.set(name, value);
      else jar.delete(name);
    }
    return answer;
  }

  #next(answer) {
    const { location, refresh } = answer.headers;
    const next = location ?? refresh?.replace(/^0;\s*url=/, "");
    return next && new URL(next, answer.url).href;
  }

  /** Follow redirects until there is a page. */
  async #follow(answer) {
    for (let hop = 0; hop < 12; hop += 1) {
      const next = this.#next(answer);
      if (!next) return answer;
      answer = await this.#request(next);
    }
    throw new Error(`redirected without end from ${answer.url}`);
  }

  async visit(url) {
    return await this.#follow(await this.#request(url));
  }

  async send(url, method, headers, body) {
    return await this.#request(url, { method, headers, body });
  }

  async post(url, fields, headers = {}) {
    return await this.#request(url, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", ...headers },
      body: new URLSearchParams(fields).toString(),
    });
  }

  async #submitForm(page, fields) {
    const form = page.body.match(/<form[^>]*>[\s\S]*?<\/form>/)?.[0];
    if (!form) throw new Error(`no form at ${page.url} (${page.status}): ${page.body.slice(-600)}`);
    const hidden = [...form.matchAll(/<input[^>]*type="hidden"[^>]*>/g)].map(([tag]) => [
      attribute(tag, "name"),
      attribute(tag, "value") ?? "",
    ]);
    const action = new URL(attribute(form, "action") ?? "", page.url).href;
    const headers = { origin: new URL(page.url).origin, "sec-fetch-site": "same-origin" };
    return await this.post(action, { ...Object.fromEntries(hidden), ...fields }, headers);
  }

  async submit(page, fields) {
    return await this.#follow(await this.#submitForm(page, fields));
  }

  /** Submit a form that leads away from every page: the address it leads to. */
  async leave(page, fields) {
    const answer = await this.#submitForm(page, fields);
    const next = this.#next(answer);
    if (!next) throw new Error(`led nowhere: ${answer.status} ${answer.body.slice(-600)}`);
    return next;
  }
}

/** From the provider's first page to the one that asks for a yes. */
export async function signInAtProvider(browser, page, login) {
  while (page.body.includes('name="prompt"')) {
    const prompt = page.body.match(/name="prompt" value="(\w+)"/)[1];
    page = await browser.submit(page, prompt === "login" ? { login, password: "any" } : {});
  }
  return page;
}
