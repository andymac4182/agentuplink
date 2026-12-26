// A real T3 Code in a container that the machine manager starts.  It joins the
// account of the person who asked for it, at a relay built from this checkout,
// with nobody there to say yes.
//
//   node scripts/t3-connect/machine.mjs IMAGE
//
// IMAGE is built from packages/machine-manager/machine (docs/cloud-machines.md).
// Also needs Docker, openssl, `npm ci` in packages/machine-manager,
// `cargo build -p tunnel-relay`, and a Redis at TUNNEL_CATALOG_REDIS_URL.
import assert from "node:assert/strict";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { DockerDriver, Manager, RedisStore, Vault, machinePass, t3Settings } from "../../packages/machine-manager/src/index.ts";
import { until } from "./host.mjs";
import { Stack } from "./stack.mjs";

const [image] = process.argv.slice(2);
const redis = process.env.TUNNEL_CATALOG_REDIS_URL;
if (!image || !redis) {
  console.error("usage: TUNNEL_CATALOG_REDIS_URL=redis://... machine.mjs IMAGE");
  process.exit(2);
}
const root = path.resolve(import.meta.dirname, "../..");
const binaries = process.env.T3_CONNECT_CHECK_BINARIES ?? path.join(root, "target/debug");
const directory = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), "t3-machine-check-"));
const secret = crypto.randomUUID();
const stack = new Stack({
  directory, binaries, redis, tables: `[public.machines]\nsecret_file = "${directory}/machines-secret"\n`,
});
const step = async (name, action) => {
  const started = performance.now();
  const detail = await action();
  console.log(`ok   ${name} (${((performance.now() - started) / 1000).toFixed(1)} s)${detail ? `: ${detail}` : ""}`);
};

// The container has the relay's network, which is this computer's loopback.
const driver = new DockerDriver({ network: "host" });
const namespace = `t3-machine-check-${crypto.randomUUID()}`;
let ann;
let store;
let manager;
let failed = false;
try {
  fs.writeFileSync(path.join(directory, "machines-secret"), secret);
  await stack.start();
  const { session, account } = await stack.signIn("t3-web", stack.authenticator);
  ann = { tenant: "home", user: account, admin: true };
  assert.deepEqual(t3Settings(stack.relayUrl), stack.settings);
  const { T3CODE_RELAY_CONNECTOR_PATH: _, NODE_EXTRA_CA_CERTS: __, NODE_OPTIONS: ___, ...env } = stack.environment();
  // The check's own certificate authority and names, which no machine would need.
  const files = {
    "/tmp/ca.pem": fs.readFileSync(stack.ca, "utf8"),
    "/tmp/route.cjs": fs.readFileSync(path.join(import.meta.dirname, "route-tunnels.cjs"), "utf8"),
  };
  store = await RedisStore.connect(redis, namespace, () => {});
  manager = new Manager({
    store,
    vault: new Vault(crypto.randomBytes(32)),
    installation: namespace,
    drivers: { docker: { needsKey: false, open: () => driver } },
    boot: ({ id: machine, user }) => JSON.stringify({
      join: machinePass(secret, {
        origin: stack.relayUrl, account: user, machine, expiresAt: Date.now() + 60_000,
      }),
      env: { ...env, NODE_EXTRA_CA_CERTS: "/tmp/ca.pem", NODE_OPTIONS: "--require /tmp/route.cjs" },
      wait: Object.keys(files),
    }),
    log: (event, about) => console.log("    ", event, JSON.stringify(about)),
  });
  await manager.changeProvider(ann, { driver: "docker" });
  await manager.changeSettings(ann, {
    image: { kind: "oci", ref: image },
    sizes: { standard: { cpus: 2, memoryGb: 4, diskGb: 20 } },
    repositories: ["github.com/example/*"],
  });
  const get = async (url, headers = {}) => await stack.browser().send(url, "GET", headers);
  const listed = async () => {
    const { status, body } = await get(`${stack.relayUrl}/v1/environments`, { authorization: `Bearer ${session}` });
    assert.equal(status, 200, body);
    return JSON.parse(body);
  };
  const act = async (id, state) => await until(`the machine is ${state}`, 60, async () => {
    await manager.tick();
    const { machines } = await manager.list(ann);
    const found = machines.find((it) => it.id === id);
    assert.notEqual(found?.state, "failed", JSON.stringify(found));
    return found?.state === state && found;
  });
  const own = async () => (await driver.list({ owner: `${namespace}.home` })).machines[0].id;
  const inside = async (...command) => {
    const { exitCode, output } = await driver.run(await own(), command, 30);
    assert.equal(exitCode, 0, output);
    return output;
  };

  let id;
  await step("the manager starts a machine", async () => {
    ({ id } = await manager.start(ann, { requestId: "one", size: "standard", repository: "github.com/example/app" }));
    await act(id, "running");
    for (const [file, content] of Object.entries(files)) {
      await inside("sh", "-c", 'printf %s "$2" > "$1.new" && mv "$1.new" "$1"', "sh", file, content);
    }
  });

  let endpoint;
  const answers = async () => {
    const { status, body } = await get(new URL("/.well-known/t3/environment", endpoint).href);
    return status === 200 && JSON.parse(body);
  };
  await step("it joins by itself, the person's apps list it, and T3 Code answers through its tunnel", async () => {
    const [environment] = await until("it is listed", 60, async () => {
      const { environments } = await listed();
      return environments.length > 0 && environments;
    });
    endpoint = environment.endpoint.httpBaseUrl;
    const said = await until("it answers", 60, answers);
    assert.equal(said.environmentId, environment.environmentId);
    return JSON.stringify(said).slice(0, 300);
  });

  await step("it pauses, and says that nothing is lost", async () => {
    await manager.pause(ann, id);
    const { unsaved, work } = await act(id, "paused");
    assert.deepEqual({ unsaved, work }, { unsaved: 0, work: [] });
    assert.ok(!(await answers().catch(() => false)), "a paused machine answers");
  });

  await step("it resumes, and its tunnel comes back by itself", async () => {
    await manager.resume(ann, id);
    await act(id, "running");
    const started = performance.now();
    await until("it answers again", 90, answers);
    return `${((performance.now() - started) / 1000).toFixed(1)} s after it ran again`;
  });

  await step("it is not deleted with work on it, and then it is", async () => {
    await inside("sh", "-c", "cd /workspace && git init -q app && echo hello > app/notes.txt");
    await assert.rejects(manager.remove(ann, id), (error) => {
      assert.deepEqual([error.code, error.details.unsaved, error.details.work], ["unsaved_work", 1, ["app: 1 file not committed"]]);
      return true;
    });
    await inside("rm", "-r", "/workspace/app");
    await manager.remove(ann, id);
    await act(id, "deleted");
  });
} catch (error) {
  failed = true;
  console.error(error);
  const { machines } = await driver.list({ owner: `${namespace}.home` });
  for (const machine of machines) console.error("left:", machine.id.slice(0, 12), machine.state);
} finally {
  if (!process.env.T3_CONNECT_CHECK_KEEP) {
    for (const { id } of (await driver.list({ owner: `${namespace}.home` })).machines) await driver.delete(id);
  }
  await store?.close();
  await stack.stop();
  if (!failed) fs.rmSync(directory, { recursive: true });
  else console.error("logs:", directory);
}
process.exit(failed ? 1 : 0);
