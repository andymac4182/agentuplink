import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { seedRepository, trialResources, waitingForConnector } from "./trial-local.mjs";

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

test("only a failed tunnel check for the first Open releases the held connector", () => {
  const event = {
    target: "t3_connect::environment",
    fields: { message: "t3-connect: waiting for machine health", failure: "TunnelDown", attempt: 1 },
  };
  const line = JSON.stringify(event);
  assert.ok(waitingForConnector(line));
  assert.ok(!waitingForConnector(line.slice(0, -1)));
  assert.ok(!waitingForConnector(line.replace("TunnelDown", "OriginUnreachable")));
  assert.ok(!waitingForConnector(line.replace("t3_connect::environment", "elsewhere")));
  assert.ok(!waitingForConnector(JSON.stringify({ ...event, fields: { failure: "TunnelDown" } })));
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
