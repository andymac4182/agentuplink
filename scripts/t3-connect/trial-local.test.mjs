import assert from "node:assert/strict";
import { test } from "node:test";
import { trialResources, waitingForConnector } from "./trial-local.mjs";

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
