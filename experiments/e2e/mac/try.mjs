// The real T3 Code desktop app, a real T3 Code server on a "machine" and a real relay between them,
// all on this computer. See README.md.
//
//   node try.mjs T3CODE AGENTUPLINK FOLDER [--sleep]
//   node try.mjs --clean FOLDER
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import * as fs from "node:fs";
import { createRequire } from "node:module";
import * as path from "node:path";

const NAME = "T3 Code Encryption Try";
const ITEM = `${NAME} Safe Storage`;
const MARK = "made-by-the-encryption-try";
const mac = process.platform === "darwin";
/** Without its secret, so macOS asks nothing. */
const keychain = (service) => mac && spawnSync("security", ["find-generic-password", "-s", service]).status === 0;

function clean(folder) {
  if (!fs.existsSync(path.join(folder, MARK))) throw new Error(`${folder} was not made by this try, so it stays`);
  if (keychain(ITEM)) execFileSync("security", ["delete-generic-password", "-s", ITEM], { stdio: "ignore" });
  fs.rmSync(folder, { recursive: true });
  console.log(`Removed ${folder}${mac ? ` and the keychain item "${ITEM}"` : ""}. Left: ${fs.existsSync(folder) || keychain(ITEM) ? "something, look" : "nothing"}.`);
}

const sleeping = process.argv.includes("--sleep");
const args = process.argv.slice(2).filter((argument) => !argument.startsWith("--")).map((argument) => path.resolve(argument));
if (process.argv.includes("--clean")) {
  clean(args[0]);
  process.exit();
}
const [t3code, agentuplink, folder] = args;
const redis = process.env.TUNNEL_CATALOG_REDIS_URL;
if (!folder || !redis) {
  console.error("usage: TUNNEL_CATALOG_REDIS_URL=redis://127.0.0.1:PORT/0 node try.mjs T3CODE AGENTUPLINK FOLDER [--sleep]");
  process.exit(2);
}
if (fs.existsSync(folder)) throw new Error(`${folder} exists already. Remove it with --clean, or name another.`);
fs.mkdirSync(folder, { recursive: true });
fs.writeFileSync(path.join(folder, MARK), "");

const scripts = path.join(agentuplink, "scripts/t3-connect");
const { T3Host, until, delay } = await import(path.join(scripts, "host.mjs"));
const { Stack } = await import(path.join(scripts, "stack.mjs"));
const fromDesktop = createRequire(path.join(t3code, "apps/desktop/package.json"));
const { _electron } = fromDesktop("playwright-core");
const electron = fromDesktop("electron");

const shots = path.join(folder, "pictures");
fs.mkdirSync(shots);
const home = path.join(folder, "app");
fs.mkdirSync(home);
const stack = new Stack({ directory: folder, binaries: process.env.TRY_BINARIES ?? path.join(agentuplink, "target/release"), redis });
const results = [];
let host, app, page;

const text = async () => (await page.locator("body").innerText()).replace(/\n+/g, " | ");
const says = (what, words, seconds = 60) => until(what, seconds, async () => (await text()).match(words)?.[0]);
const linked = (seconds) => says("an encrypted connection", /Connected[^]*Encrypted to the machine/, seconds);
const picture = (name) => page.screenshot({ path: path.join(shots, `${name}.png`) });

async function open() {
  const environment = {
    ...process.env, ...stack.environment(), DO_NOT_TRACK: "1",
    T3CODE_HOME: path.join(home, "t3"), TRY_HOME: home, TRY_NAME: NAME,
  };
  delete environment.T3CODE_RELAY_CONNECTOR_PATH;
  delete environment.ELECTRON_RUN_AS_NODE;
  if (process.platform === "linux") Object.assign(environment, { XDG_CONFIG_HOME: path.join(home, ".config"), XDG_RUNTIME_DIR: home });
  app = await _electron.launch({
    executablePath: electron,
    args: ["-r", path.join(scripts, "route-tunnels.cjs"), "-r", path.join(import.meta.dirname, "apart.cjs"),
      ...(process.platform === "linux" ? ["--no-sandbox", "--disable-gpu"] : []), path.join(t3code, "apps/desktop")],
    cwd: path.join(t3code, "apps/desktop"), env: environment, timeout: 60_000,
  });
  const log = fs.createWriteStream(path.join(folder, "app.log"), { flags: "a" });
  app.process().stdout.pipe(log, { end: false });
  app.process().stderr.pipe(log, { end: false });
  page = await app.firstWindow();
  page.setDefaultTimeout(20_000);
  await page.waitForLoadState();
  await until("the app's window", 60, async () => (await text()).length > 40);
  await delay(3_000);
  const skip = page.getByText("Skip for now");
  if (await skip.isVisible().catch(() => false)) { await skip.click(); await delay(2_000); }
  await page.evaluate(() => { location.hash = "/settings/connections"; });
  await page.getByRole("button", { name: "Add environment" }).first().waitFor();
  await asList();
}

/** The map, which the page opens with, says less in words. */
async function asList() {
  await delay(1_500);
  const list = page.getByText("List", { exact: true }).first();
  if (await list.isVisible().catch(() => false)) await list.click();
}

async function add(link) {
  const dialog = page.getByRole("dialog", { name: "Add Environment" });
  await page.getByRole("button", { name: "Add environment" }).first().click();
  await page.getByPlaceholder("backend.example.com").fill(link);
  const started = Date.now();
  await dialog.getByRole("button", { name: "Add environment" }).click();
  const answer = await Promise.race([
    dialog.waitFor({ state: "hidden", timeout: 30_000 }).then(() => "added"),
    dialog.locator(".text-destructive").first().innerText({ timeout: 30_000 }),
  ]);
  const took = Date.now() - started;
  if (answer !== "added") await page.keyboard.press("Escape");
  await asList();
  return { answer, took };
}

const encryption = (...words) => host.cli("connect", "encryption", ...words);
const newLink = () => until("a link", 40, async () => (await encryption("link")).match(/agentuplink-sealed-0:\S+/)?.[0]);
const devices = async () => (await encryption("devices")).trim().split("\n").filter((line) => /[\w-]{43}\s*$/.test(line));

async function step(name, action) {
  const started = Date.now();
  try {
    const detail = await action();
    results.push(`ok   ${name} (${((Date.now() - started) / 1000).toFixed(1)} s)${detail ? `: ${detail}` : ""}`);
  } catch (error) {
    results.push(`FAIL ${name}: ${error.message.split("\n")[0]}`);
    await picture(`failed-${results.length}`).catch(() => {});
    throw error;
  } finally {
    console.log(results.at(-1));
  }
}

/** What an installed T3 Code owns, to see at the end that it is as it was. */
const theirs = () => {
  const real = process.env.HOME;
  const names = mac ? ["Library/Application Support/t3code-v2/gpu-cache-electron-version"] : [".config/t3code-v2/gpu-cache-electron-version"];
  const files = names.map((name) => fs.statSync(path.join(real, name), { throwIfNoEntry: false })?.mtimeMs ?? "none");
  const item = mac ? spawnSync("security", ["find-generic-password", "-s", "T3 Code (Beta) Safe Storage"], { encoding: "utf8" }).stdout.match(/"mdat".*/)?.[0] ?? "none" : "none";
  return JSON.stringify([files, item]);
};

try {
  const before = theirs();
  await stack.start();
  host = new T3Host({ t3code, stack, directory: folder });
  await host.signIn();
  await host.link();
  await host.start();
  assert.match(await encryption("set", "on"), /on/);
  // Then the app finds the machine at an address of its own too, and prefers it.
  const direct = process.argv.find((word) => word.startsWith("--direct="))?.slice(9);
  if (direct) console.log((await encryption("listen", direct)).trim());
  await open();

  let link;
  await step("1 first link", async () => {
    link = await newLink();
    const { answer, took } = await add(link);
    assert.equal(answer, "added");
    await linked();
    await picture("1-linked");
    return `${took} ms; the machine lists ${(await devices()).length} device`;
  });
  await step("2 the same link again is refused", async () => {
    const { answer } = await add(link);
    assert.notEqual(answer, "added");
    return answer;
  });
  await step("3 the app's key is kept encrypted, and a restart needs no link", async () => {
    const saved = path.join(home, "t3/userdata/connection-catalog.json");
    const { encryptedCatalog } = JSON.parse(fs.readFileSync(saved, "utf8"));
    assert.ok(!Buffer.from(encryptedCatalog, "base64").includes("sealedAppKey"), "the catalog can be read");
    if (mac) assert.ok(keychain(ITEM), `no keychain item "${ITEM}"`);
    await app.close();
    await open();
    await linked();
    return mac ? `keychain item "${ITEM}"` : "no keychain on this system";
  });
  await step("4 a device removed on the machine is told so", async () => {
    const id = (await devices()).at(-1).trim().split(/\s+/).at(-1);
    assert.match(await encryption("remove", id), /Removed/);
    const said = await says("the removal", /This device was removed on [^|]*/);
    await picture("4-removed");
    return said;
  });
  await step("5 a new link lets it in again", async () => {
    assert.equal((await add(await newLink())).answer, "added");
    await linked();
  });
  await step("6 with encryption required, the old way is refused and this app works", async () => {
    await encryption("set", "only");
    await delay(8_000);
    await assert.rejects(host.client("connect", host.environmentId));
    await linked();
  });
  await step("7 with encryption off, the app does not go on without it", async () => {
    await encryption("set", "off");
    const said = await says("the refusal", /No encrypted connection to [^|]*/, 90);
    await delay(15_000);
    assert.doesNotMatch(await text(), /· Connected|Not encrypted|can read it/);
    await picture("7-off");
    await encryption("set", "on");
    await linked(90);
    return said;
  });
  await step("8 a relay that goes silent, then comes back", async () => {
    // The app waits longer after each failure, and forgets the ones of the case before only after a steady while.
    await delay(35_000);
    await linked(30);
    stack.child.kill("SIGSTOP");
    try { await says("that it is gone", /No encrypted connection to [^|]*|did not answer|Reconnecting/, 90); }
    finally { stack.child.kill("SIGCONT"); }
    const back = Date.now();
    await linked(90);
    return `back ${((Date.now() - back) / 1000).toFixed(0)} s after the relay`;
  });
  if (sleeping) {
    await step("9 sleep and wake", async () => {
      console.log("\n>>> Put this computer to sleep now, for two minutes or more, then wake it. Waiting up to 15 minutes.\n");
      let last = Date.now(), slept = 0;
      for (const end = last + 900_000; slept === 0 && Date.now() < end; last = Date.now()) {
        await delay(1_000);
        if (Date.now() - last > 60_000) slept = Date.now() - last;
      }
      assert.ok(slept > 0, "it did not sleep");
      const woke = Date.now();
      await delay(5_000);
      await linked(120);
      // The page can still show the state from before the sleep, so it has to hold past the app's own check.
      await delay(30_000);
      await linked(60);
      await picture("9-after-sleep");
      return `slept ${(slept / 60_000).toFixed(1)} min, fine ${((Date.now() - woke) / 1000).toFixed(0)} s after waking`;
    });
  }
  await step("10 a changed key stops the app", async () => {
    await host.stop();
    fs.rmSync(path.join(folder, "t3/userdata/relay-connector/sealed/machine.key"));
    await host.start();
    const said = await says("the changed key", /The key of [^|]* has changed/, 90);
    await picture("10-changed-key");
    return said;
  });
  await step("11 an installed T3 Code was not touched", async () => {
    assert.equal(theirs(), before);
  });
} catch (error) {
  console.error(error);
  process.exitCode = 1;
} finally {
  await app?.close().catch(() => {});
  await host?.stop().catch(() => {});
  await stack.stop().catch(() => {});
  fs.writeFileSync(path.join(folder, "results.txt"), `${results.join("\n")}\n`);
  console.log(`\nKept in ${folder}: results.txt, app.log, pictures. Remove it all with:\n  node ${path.relative(process.cwd(), import.meta.filename)} --clean ${folder}`);
  process.exit();
}
