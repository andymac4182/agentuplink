// Shows what a tenant with `[managed_devices]` does to phones: a relay from
// this checkout, a real T3 Code host behind it, and phones that run T3 Code's
// own client library with the settings an MDM would send them.  Its people sign
// in with a passkey.
//
//   node scripts/t3-connect/managed.mjs T3CODE_CHECKOUT
//
// T3CODE_CHECKOUT needs managed app settings (`managedAppConfig.ts`).  The rest
// is as `verify.mjs` says.  It prints what each phone is told, and no token.
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { promisify } from "node:util";

import { EMAIL, Stack } from "./stack.mjs";

const run = promisify(execFile);
const redis = process.env.TUNNEL_CATALOG_REDIS_URL;
if (!process.argv[2] || !redis) {
  console.error("usage: TUNNEL_CATALOG_REDIS_URL=redis://... managed.mjs T3CODE_CHECKOUT");
  process.exit(2);
}
const t3code = path.resolve(process.argv[2]);
const root = path.resolve(import.meta.dirname, "../..");
const binaries = process.env.T3_CONNECT_CHECK_BINARIES ?? path.join(root, "target/debug");
const directory = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), "t3-managed-"));
const stack = new Stack({ directory, binaries, redis });

const environment = (extra = {}) => ({
  PATH: process.env.PATH,
  HOME: directory,
  DO_NOT_TRACK: "1",
  T3CODE_NO_BROWSER: "1",
  ...stack.environment(),
  ...extra,
});

let environmentId = "";
let host;

async function t3(...args) {
  const command = [path.join(t3code, "apps/server/src/bin.ts"), ...args];
  const base = ["--base-dir", path.join(directory, "t3")];
  const options = { env: environment(), cwd: directory, timeout: 60_000 };
  return (await run(process.execPath, [...command, ...base], options)).stdout;
}

async function serveHost() {
  const probe = net.createServer().listen(0, "127.0.0.1");
  await new Promise((resolve) => probe.once("listening", resolve));
  const { port } = probe.address();
  await new Promise((resolve) => probe.close(resolve));
  const log = fs.openSync(path.join(directory, "host.log"), "a");
  const args = ["serve", "--port", String(port), "--host", "127.0.0.1"];
  host = spawn(
    process.execPath,
    [path.join(t3code, "apps/server/src/bin.ts"), ...args, "--base-dir", path.join(directory, "t3")],
    { env: environment(), cwd: directory, stdio: ["ignore", log, log] },
  );
  fs.closeSync(log);
}

/** One app: signed in, and with `settings` a phone that an MDM manages. */
class App {
  constructor(name, signedIn, settings) {
    Object.assign(this, { name, signedIn });
    if (settings === undefined) return;
    this.file = path.join(directory, `${name}.json`);
    this.configure(settings);
  }

  configure(settings) {
    const { key } = fs.existsSync(this.file) ? JSON.parse(fs.readFileSync(this.file)) : {};
    fs.writeFileSync(this.file, JSON.stringify({ key, settings }), { mode: 0o600 });
  }

  async ask(command, argument = environmentId) {
    const { session, account } = this.signedIn;
    const file = path.join(import.meta.dirname, "client.ts");
    const args = [file, t3code, command, stack.relayUrl, session, account, argument];
    const env = environment(this.file ? { T3_CONNECT_CHECK_PHONE: this.file } : {});
    const { stdout } = await run(process.execPath, args, { env, timeout: 60_000 });
    return JSON.parse(stdout.trim().split("\n").at(-1));
  }
}

async function until(what, probe) {
  const deadline = Date.now() + 60_000;
  let last;
  while (Date.now() < deadline) {
    try {
      last = await probe();
      if (last) return last;
    } catch (error) {
      last = error;
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  throw new Error(`${what}: not within 60 s (last: ${last?.message ?? last})`);
}

const operate = async (command, ...options) => {
  const args = ["public", command, "--config", stack.config, ...options];
  return (await run(path.join(binaries, "tunnel-relay"), args)).stdout;
};

const tenant = async (command, label, managed) => {
  const file = path.join(directory, `${label}.toml`);
  const settings = `label = "${label}"\nname = "The ${label} server"\n[passkeys]\n[adapter]\nkind = "t3-connect"\n`;
  fs.writeFileSync(file, `${settings}[managed_devices]\n${managed}`, { mode: 0o600 });
  await operate(command, "--tenant", file);
};

const token = async (label, device) => {
  const csv = await operate("device-tokens", "--label", label, "--device", device);
  return csv.trim().split("\n")[1].split(",")[1];
};

const step = async (name, action) => {
  const detail = await action();
  console.log(`ok   ${name}${detail ? `\n       ${detail}` : ""}`);
};

const works = (answer) => {
  assert.equal(answer.answer, "Success", JSON.stringify(answer));
  assert.equal(answer.environmentId, environmentId);
  return "connected to the machine and called it over its WebSocket";
};
const refused = (answer, words) => {
  assert.match(answer.refused ?? JSON.stringify(answer), words);
  return `"${answer.refused}"`;
};

let failed = false;
try {
  await stack.start();
  const phoneSession = await stack.signIn("t3-mobile");
  const web = new App("web", await stack.signIn("t3-web"));
  const settings = { organization: "Example Corp", connectServerUrl: stack.relayUrl };
  const plain = new App("plain", phoneSession, {});
  const work = new App("work", phoneSession, settings);

  await step("a machine joins T3 Connect", async () => {
    const filed = await t3("connect", "--for", EMAIL, "--json");
    const api = async (method, route, body) => {
      const { session } = web.signedIn;
      const headers = { authorization: `Bearer ${session}`, "content-type": "application/json" };
      const answer = await stack.browser().send(`${stack.relayUrl}${route}`, method, headers, body);
      assert.equal(answer.status, 200, `${route}: ${answer.body} ${filed}`);
      return JSON.parse(answer.body);
    };
    const route = "/v1/client/host-requests";
    const { requests } = await api("GET", route);
    const [{ requestId, hostKeyThumbprint }] = requests;
    await api("POST", `${route}/${requestId}/approve`, JSON.stringify({ hostKeyThumbprint }));
    await serveHost();
    const [listed] = await until("the machine is listed", async () => {
      const environments = await web.ask("list");
      return environments.length > 0 && environments;
    });
    environmentId = listed.environmentId;
    await until("the machine is online", async () => {
      return (await web.ask("status")).status === "online";
    });
  });

  await step("without the rule, any phone connects", async () => works(await plain.ask("connect")));

  let first;
  await step("while enrolling is optional, a phone enrolls and others still connect", async () => {
    await tenant("update", "home", "required = false\n");
    first = await token("home", "phone-1");
    work.configure({ ...settings, enrollmentToken: first });
    // Relays follow a tenant's change within seconds.
    const devices = await until("the phone is enrolled", async () => {
      works(await work.ask("connect"));
      const listed = await operate("devices", "--label", "home");
      return !listed.includes("not enrolled") && listed;
    });
    works(await plain.ask("connect"));
    return devices.trim().replaceAll("\n", "\n       ");
  });

  await step("with the rule on, a phone without MDM is refused", async () => {
    await tenant("update", "home", "");
    return await until("the rule applies", async () => {
      return refused(await plain.ask("connect"), /has not authorized this device/);
    });
  });
  await step("so is the web app", () => assert.rejects(web.ask("connect")));
  await step("the enrolled phone connects", async () => works(await work.ask("connect")));
  await step("and does without its token", async () => {
    work.configure(settings);
    return works(await work.ask("connect"));
  });

  await step("a copy of its token does nothing for another phone", async () => {
    const copy = new App("copy", phoneSession, { ...settings, enrollmentToken: first });
    return refused(await copy.ask("connect"), /was already used/);
  });
  await step("nor does a made-up token", async () => {
    const guess = new App("guess", phoneSession, { ...settings, enrollmentToken: "t3md_guess" });
    return refused(await guess.ask("connect"), /is not valid/);
  });
  await step("nor another tenant's", async () => {
    await tenant("add", "other", "");
    const theirs = await token("other", "phone-1");
    const lost = new App("lost", phoneSession, { ...settings, enrollmentToken: theirs });
    return refused(await lost.ask("connect"), /is not valid/);
  });

  await step("a mistake in the settings connects to nothing and says what is wrong", async () => {
    const connectServerUrl = stack.relayUrl.replace("https:", "http:");
    const wrong = new App("wrong", phoneSession, { ...settings, connectServerUrl });
    const address = refused(await wrong.ask("connect"), /connectServerUrl/);
    wrong.configure({ connectServerUrl: stack.relayUrl });
    return `${address}\n       ${refused(await wrong.ask("connect"), /organization/)}`;
  });
  await step("a phone keeps to its organization's server", async () => {
    const connectServerUrl = "https://t3.example.com";
    const elsewhere = new App("elsewhere", phoneSession, { ...settings, connectServerUrl });
    return refused(await elsewhere.ask("connect"), /may only use/);
  });
  await step("a phone without direct pairing does not pair, and another does", async () => {
    const { httpBaseUrl } = await work.ask("connect");
    const create = ["auth", "pairing", "create", "--base-url", httpBaseUrl, "--json"];
    const { pairUrl } = JSON.parse(await t3(...create));
    work.configure({ ...settings, allowPairing: false });
    const words = refused(await work.ask("pair", pairUrl), /allows only machines/);
    works(await work.ask("connect"));
    works(await plain.ask("pair", pairUrl));
    return words;
  });

  await step("a phone the operator removes is refused", async () => {
    await operate("remove-device", "--label", "home", "--device", "phone-1");
    return refused(await work.ask("connect"), /has not authorized this device/);
  });
  await step("and gets back in with a new token", async () => {
    const enrollmentToken = await token("home", "phone-1");
    work.configure({ ...settings, enrollmentToken });
    return works(await work.ask("connect"));
  });

  await step("the relay's log names no token", () => {
    const log = fs.readFileSync(path.join(directory, "relay.log"), "utf8");
    assert.ok(!log.includes("t3md_") && !log.includes(first));
    const lines = log.split("\n").filter((line) => /managed device|enroll/i.test(line));
    return lines.slice(0, 8).join("\n       ");
  });
} catch (error) {
  failed = true;
  console.error(`FAIL ${error.stack}\n${error.stdout ?? ""}\n${error.stderr ?? ""}`);
} finally {
  if (host?.exitCode === null) {
    const exited = new Promise((resolve) => host.once("exit", resolve));
    host.kill("SIGTERM");
    await exited;
  }
  await stack.stop();
  if (failed) console.error(`logs: ${directory}`);
  else fs.rmSync(directory, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
