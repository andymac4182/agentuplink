// Resources belonging to one browser trial. Never adopt a running Redis, a
// Docker context from the environment, a pre-existing image or a user profile.
import { execFileSync, spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { once } from "node:events";
import * as fs from "node:fs";
import { createRequire } from "node:module";
import { createServer } from "node:net";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";

const root = resolve(import.meta.dirname, "../..");
const manager = join(root, "packages/machine-manager");
export const revision = "3a5f5b5bad6f721b695833e987bc76dd1176957c";
const connectorHash = "749c3e91375daf095cbf98e5dbd52cb7a6a5b6d6558eeafdd19f6b4e85bd7095";
const label = "dev.agentuplink.browser-trial";
function file(path, executable = false) {
  const info = fs.statSync(path, { throwIfNoEntry: false });
  return info?.isFile() === true && info.size > 0 && (!executable || (info.mode & 0o111) !== 0);
}

export function fixtureChecks(inputs) {
  const marker = join(inputs, "REVISION");
  const connector = join(inputs, "tunnel-exit-node");
  return {
    "fork revision": file(marker) && fs.readFileSync(marker, "utf8").trim() === revision,
    "fork web build": file(join(inputs, "web/index.html")),
    "fork Linux machine build": file(join(inputs, "t3/t3"), true),
    "pinned Linux ARM64 connector": file(connector, true)
      && createHash("sha256").update(fs.readFileSync(connector)).digest("hex") === connectorHash,
  };
}

function machineEvent(line) {
  if (!line.includes("t3-connect:")) return null;
  // The last line can still be incomplete when fs.watch fires.
  try {
    const { target, fields } = JSON.parse(line);
    return target === "t3_connect::environment" ? fields : null;
  } catch { return null; }
}

function healthCheck(fields) {
  return fields?.message === "t3-connect: waiting for machine health"
    && Number.isInteger(fields.attempt) && fields.attempt > 0 && fields.attempt < 20;
}

export function machineCounts(log) {
  const counts = { down: 0, unreachable: 0, prepared: 0, verified: 0 };
  for (const line of log.split("\n")) {
    const fields = machineEvent(line);
    if (healthCheck(fields)) {
      if (fields.failure === "TunnelDown") counts.down++;
      if (fields.failure === "OriginUnreachable") counts.unreachable++;
    }
    if (fields?.message === "t3-connect: machine mint prepared") counts.prepared++;
    if (fields?.message === "t3-connect: machine mint verified") counts.verified++;
  }
  return counts;
}

export function waitingForConnector(line) {
  return machineCounts(line).down === 1;
}

// The isolated relay appends newline-delimited JSON. Read a bounded
// snapshot and expose only counters, even on a partial or oversized log.
export function relayCounters(file, cleanup, cancel) {
  const fd = fs.openSync(file, "r");
  cleanup.defer(() => fs.closeSync(fd));
  const buffer = Buffer.alloc(1024 * 1024 + 1);
  return () => {
    try {
      const size = fs.fstatSync(fd).size;
      const bytes = fs.readSync(fd, buffer, 0, buffer.length, 0);
      if (bytes === buffer.length || bytes < size) throw new Error("Incomplete relay log");
      const end = buffer.subarray(0, bytes).lastIndexOf(10) + 1;
      return { ...machineCounts(buffer.toString("utf8", 0, end)), partial: end !== bytes };
    } catch {
      cancel();
      return { unreadable: true };
    }
  };
}

// Seed the synthetic Git server directly, without a remote, a push, or
// inheriting the project's Git index or an operator's identity.
export function seedRepository(github) {
  const work = fs.mkdtempSync(join(github.directory, "seed-"));
  const bare = join(github.directory, "example/app.git");
  const git = (...args) => execFileSync("git", args, {
    cwd: work, stdio: "pipe",
    env: {
      PATH: process.env.PATH, HOME: work, GIT_CONFIG_NOSYSTEM: "1",
      GIT_CONFIG_GLOBAL: "/dev/null", GIT_TERMINAL_PROMPT: "0",
    },
  });
  const repo = ["--git-dir=" + bare, "--work-tree=" + work];
  try {
    fs.writeFileSync(join(work, "t3.json"), JSON.stringify({
      scripts: [{ name: "Setup", command: "sh setup.sh", runOnWorktreeCreate: true }],
    }));
    fs.writeFileSync(join(work, "setup.sh"), "id -un > set-up-by.txt\n");
    git("init", "--bare", "-b", "trial", bare);
    git(...repo, "add", "--", "t3.json", "setup.sh");
    git(...repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
      "commit", "-m", "Synthetic setup [skip ci]");
    github.installed.add("example/app");
  } finally {
    fs.rmSync(work, { recursive: true });
  }
}

export function prerequisites() {
  const inputs = resolve(process.env.TRIAL_INPUTS ?? join(root, "work/browser-inputs"));
  const binaries = resolve(process.env.RELAY ?? join(process.env.CARGO_TARGET_DIR ?? join(root, "target"), "debug"));
  const chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
  const desktop = join(homedir(), ".docker/run/docker.sock");
  const socketPath = fs.existsSync(desktop) ? desktop : "/var/run/docker.sock";
  const web = join(inputs, "web");
  // TRIAL_INPUTS may be a read-only handoff. Keep the browser driver and
  // all generated dependencies in this worktree.
  const require = createRequire(join(root, "work/browser-driver/package.json"));
  const checks = {
    "Node 24+": Number(process.versions.node.split(".")[0]) >= 24,
    "local Docker socket": fs.statSync(socketPath, { throwIfNoEntry: false })?.isSocket() === true,
    "Chrome executable": file(chrome, true),
    "locked machine-manager dependencies": file(join(manager, "node_modules/@redis/client/package.json")),
    "compiled relay": file(join(binaries, "tunnel-relay"), true),
    ...fixtureChecks(inputs),
  };
  for (const program of ["redis-server", "docker", "git", "openssl"]) {
    checks[program] = process.env.PATH.split(":").some((dir) => file(join(dir, program)));
  }
  try { checks["Playwright core 1.64.1"] = require("playwright-core/package.json").version === "1.64.1"; }
  catch { checks["Playwright core 1.64.1"] = false; }
  return { inputs, web, binaries, chrome, socketPath, checks, require };
}

// A port reservation can race. Only the readiness message from our own
// spawned process counts. Never fall back to whoever answered on that port.
export async function disposableRedis(directory, cleanup) {
  const reserve = createServer();
  reserve.listen(0, "127.0.0.1");
  await once(reserve, "listening");
  const { port } = reserve.address();
  await new Promise((done) => reserve.close(done));
  const child = spawn("redis-server", [
    "--bind", "127.0.0.1", "--port", String(port), "--dir", directory, "--save", "",
    "--appendonly", "no", "--daemonize", "no", "--logfile", "",
  ], { stdio: ["ignore", "pipe", "ignore"] });
  const stopped = once(child, "exit");
  cleanup.defer(async () => {
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGTERM");
    await stopped;
  });
  const { promise, resolve, reject } = Promise.withResolvers();
  const lines = createInterface({ input: child.stdout });
  lines.on("line", (line) => { if (line.includes("Ready to accept connections")) resolve(); });
  const failed = () => reject(new Error("The trial Redis could not start"));
  stopped.then(failed, failed);
  const timer = setTimeout(failed, 5000);
  try { await promise; } finally { clearTimeout(timer); }
  return `redis://127.0.0.1:${port}`;
}

// Use the same ownership check on the normal Delete path and after an
// interrupted start. The Docker client never gets a wildcard delete.
export function trialResources(id, docker) {
  const image = "agentuplink-browser-trial:" + id;
  const tags = docker("image", "ls", "--format", "{{.Repository}}:{{.Tag}}").split("\n");
  if (tags.includes(image) || tags.includes("node:24-trixie")) {
    throw new Error("The trial will not reuse an existing tag");
  }
  const tag = label + "=" + id;
  const owned = ["--filter", "label=" + tag];
  const containers = () => docker("container", "ls", "--all", "--no-trunc", ...owned, "--format", "{{.ID}} {{.State}}")
    .split("\n").filter(Boolean).map((row) => row.split(" "));
  const images = () => docker("image", "ls", ...owned, "--format", "{{.Repository}}:{{.Tag}}");
  const remove = (container) => {
    const found = containers().find(([candidate]) => candidate === container);
    if (!found) return;
    const [, state] = found;
    if (state === "paused") docker("container", "unpause", container);
    if (state === "running" || state === "paused") docker("container", "stop", "--time", "3", container);
    docker("container", "rm", "--volumes", container);
  };
  const dispose = () => {
    for (const [container] of containers()) remove(container);
    if (containers().length) throw new Error("Trial container cleanup failed");
    if (images().split("\n").includes(image)) docker("image", "rm", image);
    if (images()) throw new Error("Trial image cleanup failed");
  };
  return { image, tag, remove, dispose };
}

export function disposableImage({ inputs, socketPath }, directory, cleanup) {
  const docker = (...args) => execFileSync("docker", ["--host", "unix://" + socketPath, ...args], {
    encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 180_000,
  }).trim();
  const resources = trialResources(randomUUID(), docker);
  const context = join(directory, "image");
  fs.mkdirSync(context);
  for (const file of ["Dockerfile", "access.mjs", "setup.mjs", "start.mjs"]) {
    fs.copyFileSync(join(manager, "machine", file), join(context, file));
  }
  fs.copyFileSync(join(inputs, "tunnel-exit-node"), join(context, "tunnel-exit-node"));
  fs.chmodSync(join(context, "tunnel-exit-node"), 0o755);
  fs.cpSync(join(inputs, "t3"), join(context, "t3"), { recursive: true, verbatimSymlinks: true });
  console.log("disposable image", resources.image);
  cleanup.defer(resources.dispose);
  docker("build", "--network=none", "--target", "machine", "--label", resources.tag, "--tag", resources.image, context);
  return resources;
}
