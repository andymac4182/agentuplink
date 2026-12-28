// The trial machine has Docker NetworkMode "none". Its three fixture listeners
// share the stdio of one docker exec. The host chooses all destinations before
// the machine starts. A stream can name a fixture, never a host or port.
import { spawn } from "node:child_process";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { connect, performServerHandshake } from "node:http2";
import { createConnection, createServer } from "node:net";
import { Duplex } from "node:stream";

const names = ["relay", "connector", "git"];
const loopback = "127.0.0.1";

function pair(socket, stream) {
  socket.on("error", () => stream.destroy());
  stream.on("error", () => socket.destroy());
  socket.on("close", () => stream.close());
  stream.on("close", () => socket.destroy());
  socket.pipe(stream).pipe(socket);
}

function pipeOf(readable, writable) {
  const pipe = Duplex.from({ readable, writable });
  pipe.on("error", () => pipe.destroy());
  return pipe;
}

// Also run in a child process with ephemeral listener ports for the Node test.
async function inside(ports) {
  const session = connect("http://fixture.invalid", {
    createConnection: () => pipeOf(process.stdin, process.stdout),
  });
  session.on("error", () => process.exit(1));
  session.on("close", () => process.exit(0));
  const ready = { ":path": "/ready" };
  for (const name of names) {
    const server = createServer((socket) => {
      if (session.closed || session.destroyed) return socket.destroy();
      pair(socket, session.request({ ":method": "POST", ":path": "/" + name }, { endStream: false }));
    });
    server.listen(ports[name], loopback);
    await once(server, "listening");
    ready[name] = String(server.address().port);
  }
  session.request(ready).resume();
}

if (process.argv[1] === "trial-listeners") await inside(JSON.parse(process.argv[2]));

export function listenerArgs(ports) {
  return ["--input-type=module", "-e", readFileSync(import.meta.filename, "utf8"), "trial-listeners", JSON.stringify(ports)];
}

export async function attach(child, ports, connector) {
  const { promise, resolve, reject } = Promise.withResolvers();
  const failed = () => reject(new Error("Trial listeners did not start"));
  const timer = setTimeout(failed, 10_000);
  child.once("error", failed);
  child.once("exit", failed);
  const session = performServerHandshake(pipeOf(child.stdout, child.stdin), {
    settings: { maxConcurrentStreams: 96 },
  });
  session.on("error", failed);
  session.on("stream", async (stream, headers) => {
    stream.on("error", () => {});
    const route = headers[":path"];
    if (route === "/ready") {
      stream.respond({ ":status": 204 });
      stream.end();
      resolve(Object.fromEntries(names.map((name) => [name, Number(headers[name])])));
      return;
    }
    const fixture = names.find((name) => route === "/" + name);
    if (!fixture) return stream.close();
    if (fixture === "connector" && connector && !await connector.wait(stream)) {
      if (!stream.destroyed && !stream.closed) stream.close();
      return;
    }
    if (stream.destroyed || stream.closed) return;
    stream.respond({ ":status": 200 });
    pair(createConnection(ports[fixture], loopback), stream);
  });
  const close = () => {
    session.destroy();
    if (child.exitCode === null && child.signalCode === null) child.kill();
  };
  try {
    const listeners = await promise;
    return { listeners, close, child };
  } catch (error) {
    close();
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

export async function attachMachine(socketPath, id, ports, connector) {
  const child = spawn("docker", [
    "--host", "unix://" + socketPath, "exec", "-i", id, "node", ...listenerArgs(ports),
  ], { stdio: ["pipe", "pipe", "ignore"] });
  return await attach(child, ports, connector);
}
