// What crosses the network for a chat, with encryption off, on, and on with other ways to compress.
//   node sizes.mjs   (T3CODE, HARD_MACHINE and NODE_EXTRA_CA_CERTS as for storm.mjs)
import zlib from "node:zlib"; import http from "node:http"; import https from "node:https"; import net from "node:net"; import fs from "node:fs"; import os from "node:os"; import path from "node:path"; import crypto from "node:crypto";
import { spawn, execFileSync } from "node:child_process"; import readline from "node:readline"; import { createRequire } from "node:module";
const T3 = path.join(process.env.T3CODE, "apps/desktop");
const { openSealedGateway } = await import(`${T3}/src/sealed/sealedGateway.ts`); const { generateAppKey } = await import(`${T3}/src/sealed/sealedConnection.ts`);
const { WebSocketServer, WebSocket } = createRequire(createRequire(`${T3}/package.json`).resolve("@effect/platform-node/NodeWS"))("ws");
const HALF_TRIP = 100, BYTES_PER_MS = 2500; // 200 ms there and back, 20 Mbit/s

// A chat made of T3 Code's own documents and commits, in the shape of its events.
const repo = process.env.T3CODE; const docs = execFileSync("git", ["-C", repo, "ls-files", "docs", "*.md"], { encoding: "utf8" }).split("\n").filter((f) => f.endsWith(".md")).slice(0, 40).map((f) => fs.readFileSync(path.join(repo, f), "utf8")).join("\n\n");
const diff = execFileSync("git", ["-C", repo, "diff", "origin/custom-t3-connect", "HEAD", "--", "*.ts", "*.tsx"], { encoding: "utf8", maxBuffer: 1e9 });
const id = () => crypto.randomUUID(); const thread = id(); let sequence = 0;
const event = (payload) => JSON.stringify({ _tag: "Chunk", requestId: "7", values: [{ kind: "event", event: { sequence: ++sequence, eventId: id(), aggregateKind: "thread", aggregateId: thread, occurredAt: new Date(17667e8 + sequence * 40).toISOString(), commandId: id(), causationEventId: null, correlationId: id(), metadata: {}, ...payload } }] });
const words = docs.slice(0, 60000).match(/\S+\s*|\s+/g); const message = id(), turn = id();
const burst = Array.from({ length: 4000 }, (_, i) => event({ type: "thread.message-sent", payload: { threadId: thread, messageId: message, role: "assistant", text: words.slice(i * 2 % words.length, i * 2 % words.length + 2).join(""), turnId: turn, streaming: true, createdAt: "2026-12-26T10:00:00.000Z", updatedAt: "2026-12-26T10:00:00.000Z" } }));
const work = {
  "catching up on an answer (4,000 small messages at once)": burst,
  get "an answer as it is written (1,000 small messages, one by one)"() { return burst.slice(0, 1000); },
  "opening a long chat (one message)": [JSON.stringify({ _tag: "Chunk", requestId: "3", values: [{ kind: "snapshot", snapshot: { thread: { id: thread, messages: Array.from({ length: 200 }, (_, i) => ({ id: id(), role: i % 2 ? "assistant" : "user", text: docs.slice(i * 2500 % (docs.length - 2500), i * 2500 % (docs.length - 2500) + 2500), turnId: id(), streaming: false, createdAt: "2026-12-26T10:00:00.000Z" })) } } }] })],
  "a diff (one message)": [JSON.stringify({ _tag: "Exit", requestId: "9", exit: { _tag: "Success", value: { diff: diff.slice(0, 400000) } } })],
};
const paced = /one by one/; let current; const service = http.createServer(); new WebSocketServer({ server: service, perMessageDeflate: true }).on("connection", (ws) => ws.on("message", () => { const all = work[current]; if (!paced.test(current)) return all.forEach((m) => ws.send(m)); let i = 0; const timer = setInterval(() => (i < all.length ? ws.send(all[i++]) : clearInterval(timer)), 5); }));
await new Promise((d) => service.listen(0, "127.0.0.1", d));
const slow = (to) => {
  let free = 0, timer; const queue = []; // One timer, because two can fire in the wrong order.
  const pump = () => { timer = undefined; while (queue.length && queue[0][0] <= performance.now()) { const [, b] = queue.shift(); if (to.writable) to.write(b); } if (queue.length) timer = setTimeout(pump, Math.max(1, queue[0][0] - performance.now())); };
  return (b) => { const now = performance.now(); free = Math.max(now, free) + b.length / BYTES_PER_MS; queue.push([free + HALF_TRIP, b]); timer ??= setTimeout(pump, HALF_TRIP); };
};
/** A road that counts, and takes its time. */
const count = { up: 0, down: 0 };
const road = (port) => new Promise((d) => { const s = net.createServer((a) => { const b = net.connect(port, "127.0.0.1"); a.setNoDelay(true); b.setNoDelay(true); const up = slow(b), down = slow(a); a.on("data", (x) => { count.up += x.length; up(x); }); b.on("data", (x) => { count.down += x.length; down(x); }); for (const [x, y] of [[a, b], [b, a]]) { x.on("error", () => {}); x.on("close", () => setTimeout(() => y.destroy(), HALF_TRIP + 50)); } }); s.listen(0, "127.0.0.1", () => d(s.address().port)); });
const plainRoad = await road(service.address().port);
const state = fs.mkdtempSync(path.join(os.tmpdir(), "hard-")); const machine = spawn(process.env.HARD_MACHINE, [state, String(service.address().port), "localhost:1"], { stdio: ["pipe", "pipe", "ignore"] });
const lines = readline.createInterface({ input: machine.stdout })[Symbol.asyncIterator](); const machineRoad = await road(Number((await lines.next()).value.split(" ")[1]));
// TLS as on any website ends here, and the road is counted behind it.
const front = https.createServer({ key: fs.readFileSync(new URL("k.pem", import.meta.url)), cert: fs.readFileSync(new URL("c.pem", import.meta.url)) });
front.on("upgrade", (q, s, head) => { const to = net.connect(machineRoad, "127.0.0.1"); to.setNoDelay(true); s.setNoDelay(true); to.write(`GET ${q.url} HTTP/1.1\r\n` + Object.entries(q.headers).map(([k, v]) => `${k}: ${v}\r\n`).join("") + "\r\n"); to.write(head); s.pipe(to); to.pipe(s); s.on("error", () => to.destroy()); to.on("error", () => s.destroy()); });
front.on("tlsClientError", (e) => console.log("tls", e.message));
await new Promise((d) => front.listen(0, "127.0.0.1", d));
machine.stdin.write("invite\n"); const [, key, secret] = /\/([^/.]+)\.(.+)$/.exec((await lines.next()).value.split(" ")[1]);
const gate = await openSealedGateway({ machine: { hostname: `localhost:${front.address().port}`, key }, appKey: generateAppKey(), invite: { secret, name: "sizes" } }); await gate.open();
const ways = {
  "off, as T3 Code is today": [plainRoad, { perMessageDeflate: true }], "on, as it is": [gate.port, { perMessageDeflate: true }],
  "on, each message by itself": [gate.port, { perMessageDeflate: { serverNoContextTakeover: true, clientNoContextTakeover: true, threshold: 0 } }], "on, no compression": [gate.port, { perMessageDeflate: false }], "off, no compression": [plainRoad, { perMessageDeflate: false }],
};
for (current of Object.keys(work)) { const alone = work[current].reduce((n, m) => n + zlib.deflateRawSync(m).length, 0);
  console.log(`\n${current}: ${(work[current].reduce((n, m) => n + Buffer.byteLength(m), 0) / 1000).toFixed(0)} KB of text, ${(alone / 1000).toFixed(0)} KB with each message deflated by itself`);
  for (const [name, [port, options]] of Object.entries(ways)) { const times = [], sizes = [];
    for (let i = 0; i < 3; i++) { const ws = new WebSocket(`ws://127.0.0.1:${port}/ws`, options); await new Promise((d) => ws.once("open", d)); await new Promise((d) => setTimeout(d, 60)); const before = count.down, wanted = work[current]; let n = 0; const began = performance.now(); ws.send("go");
      await new Promise((d, no) => ws.on("message", (m) => { if (String(m) !== wanted[n++]) no(new Error("changed")); if (n === wanted.length) d(); })); times.push(performance.now() - began); sizes.push(count.down - before); ws.close(); await new Promise((d) => setTimeout(d, 260)); }
    const mid = (l) => l.sort((a, b) => a - b)[1]; console.log(`  ${name.padEnd(28)} ${(mid(sizes) / 1000).toFixed(0).padStart(6)} KB ${(mid(times) / 1000).toFixed(2).padStart(6)} s`); } }
machine.kill(); process.exit(0);
