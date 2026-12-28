import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fixtureChecks, relayCounters, revision, seedRepository, trialResources } from "./trial-local.mjs";
import { openTrace } from "./trial-trace.mjs";

test("the staged fixture check rejects empty builds, wrong pins and a substitute connector", (t) => {
  const directory = mkdtempSync(join(process.cwd(), ".jay-fixture-"));
  t.after(() => rmSync(directory, { recursive: true }));
  for (const name of ["t3", "web"]) mkdirSync(join(directory, name));
  writeFileSync(join(directory, "web/index.html"), "");
  writeFileSync(join(directory, "t3/t3"), "placeholder", { mode: 0o600 });
  writeFileSync(join(directory, "REVISION"), "different");
  writeFileSync(join(directory, "tunnel-exit-node"), "placeholder", { mode: 0o755 });
  assert.ok(Object.values(fixtureChecks(directory)).every((ready) => !ready));
  writeFileSync(join(directory, "REVISION"), revision + "\n");
  assert.ok(fixtureChecks(directory)["fork revision"]);
  assert.deepEqual(readdirSync(directory).sort(), ["REVISION", "t3", "tunnel-exit-node", "web"]);
});

test("the disposable Git fixture has only the setup example and no remote", (t) => {
  const directory = mkdtempSync(join(process.cwd(), ".jay-test-git-"));
  t.after(() => rmSync(directory, { recursive: true }));
  const installed = new Set();
  seedRepository({ directory, installed });
  const read = (...args) => execFileSync("git", ["--git-dir=" + join(directory, "example/app.git"), ...args], {
    encoding: "utf8", env: { PATH: process.env.PATH, HOME: directory, GIT_CONFIG_NOSYSTEM: "1" },
  }).trim();
  assert.deepEqual([...installed], ["example/app"]);
  assert.equal(read("remote"), "");
  assert.equal(read("ls-tree", "--name-only", "HEAD"), "setup.sh\nt3.json");
  assert.equal(read("show", "HEAD:setup.sh"), "id -un > set-up-by.txt");
  assert.equal(JSON.parse(read("show", "HEAD:t3.json")).scripts[0].command, "sh setup.sh");
  assert.match(read("log", "-1", "--format=%s"), /\[skip ci\]/u);
});

function record(trace, message, fields = {}) {
  return JSON.stringify({
    target: "t3_connect::environment", level: "DEBUG",
    fields: {
      trace_id: trace.traceparent.split("-")[1], open_id: "b".repeat(32),
      message: "t3-connect: " + message, discard: "private", ...fields,
    },
  });
}
const wait = "waiting for machine health";
const probe = { failure: "TunnelDown", attempt: 1 };
const empty = { down: 0, unreachable: 0, prepared: 0, verified: 0, matched: false, valid: true, ordered: false };

test("only the requested trace contributes ordered health and mint evidence", () => {
  const trace = openTrace();
  const lines = [
    record(openTrace(), wait, probe), record(trace, wait, probe),
    record(trace, wait, { failure: "OriginUnreachable", attempt: 2 }),
    record(trace, "machine mint prepared"), record(trace, "machine mint verified"),
    record(trace, "machine mint verified").replace("t3_connect::environment", "elsewhere"),
    record(trace, "machine mint verified").slice(0, -1),
  ];
  assert.deepEqual(trace.read(lines.join("\n")), {
    down: 1, unreachable: 1, prepared: 1, verified: 1, matched: true, valid: true, ordered: true,
  });
});

test("a selected health record requires a valid retry ordinal and Open ID", () => {
  for (const fields of [
    ...[undefined, 0, 1.5, 20, "1"].map((attempt) => ({ ...probe, attempt })),
    ...[undefined, null, "invalid", "0".repeat(32), "A".repeat(32)].map((open_id) => ({ ...probe, open_id })),
  ]) {
    const trace = openTrace();
    const sample = trace.read(record(trace, wait, fields));
    assert.equal(sample.valid, false);
    assert.equal(sample.down, 0);
  }
});

test("an armed trace cannot be rewritten, truncated or switched to a different Open", () => {
  for (const mode of ["rewrite", "truncate", "switch"]) {
    const trace = openTrace();
    const original = record(trace, wait, probe);
    assert.ok(trace.read(original).valid);
    const next = mode === "rewrite" ? original.replace("TunnelDown", "OriginUnreachable")
      : mode === "truncate" ? "" : original.replace("b".repeat(32), "c".repeat(32));
    assert.equal(trace.read(next).valid, false);
    assert.equal(trace.read(original).valid, false);
  }
});

test("the bounded relay reader excludes an unfinished line and cancels on overflow", (t) => {
  const directory = mkdtempSync(join(process.cwd(), ".jay-fixture-"));
  t.after(() => rmSync(directory, { recursive: true }));
  using cleanup = new DisposableStack();
  const file = join(directory, "relay.log");
  const trace = openTrace();
  writeFileSync(file, record(trace, wait, probe));
  let cancelled = false;
  const counters = relayCounters(file, cleanup, () => { cancelled = true; });
  assert.deepEqual(counters(trace), { ...empty, partial: true });
  writeFileSync(file, "\n", { flag: "a" });
  assert.deepEqual(counters(trace), { ...empty, down: 1, matched: true, partial: false });
  assert.equal(cancelled, false);
  writeFileSync(file, Buffer.alloc(1024 * 1024), { flag: "a" });
  assert.deepEqual(counters(trace), { unreadable: true });
  assert.equal(cancelled, true);
});

test("an existing trial or base image stops preparation after one read", () => {
  for (const existing of ["agentuplink-browser-trial:trial", "node:24-trixie"]) {
    const calls = [];
    assert.throws(() => trialResources("trial", (...args) => {
      calls.push(args);
      return existing;
    }), /existing tag/u);
    assert.deepEqual(calls, [["image", "ls", "--format", "{{.Repository}}:{{.Tag}}"]]);
  }
});

test("interrupted runs remove only their labelled containers and image, without force", () => {
  // An in-memory inventory. No Docker process or socket.
  const changes = [];
  const containers = new Map([["a", "paused"], ["b", "created"], ["c", "exited"]]);
  let image = "agentuplink-browser-trial:trial";
  const docker = (kind, action, ...args) => {
    if (action === "ls") {
      if (kind === "image" && !args.includes("--filter")) return "redis:other";
      assert.ok(args.includes("label=dev.agentuplink.browser-trial=trial"));
      if (kind === "image") return image;
      assert.ok(args.includes("--no-trunc"));
      return [...containers].map((pair) => pair.join(" ")).join("\n");
    }
    changes.push([kind, action, ...args].join(" "));
    if (action === "rm" && kind === "container") containers.delete(args.at(-1));
    if (action === "rm" && kind === "image") image = "";
    return "";
  };
  const { remove, dispose } = trialResources("trial", docker);
  remove("other");
  assert.deepEqual(changes, []);
  dispose();
  dispose();
  assert.deepEqual(changes, [
    "container unpause a", "container stop --time 3 a", "container rm --volumes a",
    "container rm --volumes b", "container rm --volumes c", "image rm agentuplink-browser-trial:trial",
  ]);
});
