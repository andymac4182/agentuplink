// Time to the first byte and for large bodies, plain and sealed, at a distance.
//   node speed.mjs   (T3CODE, HARD_MACHINE and NODE_EXTRA_CA_CERTS as for storm.mjs)
import http from "node:http"; import https from "node:https"; import net from "node:net"; import fs from "node:fs"; import os from "node:os"; import path from "node:path"; import zlib from "node:zlib"; import { spawn } from "node:child_process"; import readline from "node:readline"; import { Transform } from "node:stream";
const T3 = path.join(process.env.T3CODE, "apps/desktop"); const { openSealedGateway } = await import(`${T3}/src/sealed/sealedGateway.ts`); const { generateAppKey } = await import(`${T3}/src/sealed/sealedConnection.ts`);
const BYTES_PER_MS = 2500; // 20 Mbit/s
const text = fs.readFileSync(path.join(T3, "dist-electron/main.cjs")).subarray(0, 5e6);
const service = http.createServer((q, r) => { let n = 0; q.on("data", (c) => (n += c.length)); q.on("end", () => (q.url.startsWith("/file") ? (r.setHeader("content-type", "text/javascript"), r.end(text)) : r.end(String(n)))); }); await new Promise((d) => service.listen(0, "127.0.0.1", d));
let trip = 0;
const line = (to, first) => { let free = first; const queue = []; let timer; const pump = () => { timer = undefined; while (queue.length && queue[0][0] <= performance.now()) { const b = queue.shift()[1]; if (to.writable) to.write(b); } if (queue.length) timer = setTimeout(pump, Math.max(0, queue[0][0] - performance.now())); };
  return (b) => { free = Math.max(performance.now(), free) + b.length / BYTES_PER_MS; queue.push([free + trip / 2, b]); timer ??= setTimeout(pump, trip / 2); }; };
/** A long road: TCP's own round trip first, then half a trip each way. */
const road = (port) => new Promise((d) => { const s = net.createServer((a) => { const b = net.connect(port, "127.0.0.1"); a.setNoDelay(true); b.setNoDelay(true); const up = line(b, performance.now() + trip), down = line(a, 0); a.on("data", up); b.on("data", down); for (const [x, y] of [[a, b], [b, a]]) { x.on("error", () => {}); x.on("close", () => setTimeout(() => y.destroy(), trip + 20)); } }).listen(0, "127.0.0.1", () => d(s.address().port)); });
const tls = { key: fs.readFileSync(new URL("k.pem", import.meta.url)), cert: fs.readFileSync(new URL("c.pem", import.meta.url)) };
/** A relay beside the machine: ends the outer TLS and passes on. `early`: as it is, or without the header that saves a round trip. */
const relay = async (early, squeeze) => { const s = https.createServer(tls, (q, r) => { const to = http.request({ port: service.address().port, path: q.url, method: q.method, headers: q.headers }, (a) => { r.writeHead(a.statusCode, a.headers); a.pipe(r); }); q.pipe(to); });
  s.on("upgrade", (q, a, head) => { const b = net.connect(machinePort, "127.0.0.1"); b.setNoDelay(true); a.setNoDelay(true); const h = { ...q.headers }; if (!early) delete h["x-sealed-hello"]; b.write(`GET ${q.url} HTTP/1.1\r\n` + Object.entries(h).map(([k, v]) => `${k}: ${v}\r\n`).join("") + "\r\n"); b.write(head); a.pipe(b); b.pipe(a); a.on("error", () => b.destroy()); b.on("error", () => a.destroy()); a.on("close", () => b.destroy()); b.on("close", () => a.destroy()); });
  await new Promise((d) => s.listen(0, "127.0.0.1", d)); return road(s.address().port); };
const state = fs.mkdtempSync(path.join(os.tmpdir(), "hard-")); const machine = spawn(process.env.HARD_MACHINE, [state, String(service.address().port), "localhost:1"], { stdio: ["pipe", "pipe", "ignore"] }); const lines = readline.createInterface({ input: machine.stdout })[Symbol.asyncIterator](); const machinePort = Number((await lines.next()).value.split(" ")[1]);
machine.stdin.write("invite\n"); const [, key, secret] = /\/([^/.]+)\.(.+)$/.exec((await lines.next()).value.split(" ")[1]); const appKey = generateAppKey(); const early = await relay(true), late = await relay(false);
const gate = (port, invite) => openSealedGateway({ machine: { hostname: `localhost:${port}`, key }, appKey, ...(invite ? { invite: { secret, name: "s" } } : {}) }); { const g = await gate(early, true); await g.open(); g.close(); }
const ca = tls.cert; const ask = (o, body) => new Promise((resolve, no) => { const began = performance.now(); const q = (o.tls ? https : http).request({ host: "localhost", ca, agent: o.agent ?? false, port: o.port, path: o.path ?? "/", method: body ? "POST" : "GET", headers: { host: o.tls ? "localhost" : `127.0.0.1:${o.port}`, ...(body ? { "content-length": body.length, "content-type": "text/plain" } : {}) }, ...(o.tls ? {} : { host: "127.0.0.1" }) }, (r) => { const first = performance.now() - began; let n = 0; r.on("data", (c) => (n += c.length)); r.on("end", () => resolve({ first, all: performance.now() - began, n })); }); q.on("error", no); q.end(body); });
const mid = (l) => l.sort((a, b) => a - b)[l.length >> 1]; const five = async (f) => { const l = []; for (let i = 0; i < 5; i++) l.push(await f()); return mid(l).toFixed(0).padStart(5); };
console.log("ms to the first byte, by round trip:        0    30    80"); const show = async (name, f) => { const l = []; for (trip of [0, 30, 80]) l.push(await five(f)); console.log(name.padEnd(40), l.join(" ")); };
await show("plain, new connection", async () => (await ask({ tls: true, port: early })).first);
await show("sealed as before, new connection", async () => { const g = await gate(late); const r = await ask({ port: g.port }); g.close(); return r.first; });
await show("sealed now, new connection", async () => { const g = await gate(early); const r = await ask({ port: g.port }); g.close(); return r.first; });
const agent = new https.Agent({ keepAlive: true }); trip = 0; await ask({ tls: true, port: early, agent }); await show("plain, open connection", async () => (await ask({ tls: true, port: early, agent })).first);
trip = 0; const g = await gate(early); await g.open(); await show("sealed, open connection", async () => (await ask({ port: g.port })).first);
trip = 80; await ask({ port: g.port }); console.log("\n5 MB of program text, 80 ms, 20 Mbit/s:   down     up");
const both = async (name, down, up) => { const l = []; for (const f of [down, up]) { const all = []; for (let i = 0; i < 3; i++) { const r = await f(); all.push(r.all); } l.push((mid(all) / 1000).toFixed(2).padStart(6)); } console.log(name.padEnd(40), l.join(" ")); };
await both("plain", () => ask({ tls: true, port: early, agent, path: "/file" }), () => ask({ tls: true, port: early, agent }, text));
await both("sealed with zstd", () => ask({ port: g.port, path: "/file" }), () => ask({ port: g.port }, text));
await both("sealed, zstd kept out by the address", () => ask({ port: g.port, path: "/file/token" }), () => ask({ port: g.port, path: "/token" }, text));
machine.kill(); process.exit(0);
