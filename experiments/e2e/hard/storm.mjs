// storm.mjs [TRIALS] [SEED]: the Mac app's own gateway against a relay at its worst.
import http from "node:http"; import https from "node:https"; import fs from "node:fs"; import os from "node:os"; import path from "node:path";
import { spawn } from "node:child_process"; import crypto from "node:crypto"; import readline from "node:readline";
import { createRequire } from "node:module";
const T3 = path.join(process.env.T3CODE, "apps/desktop");
const { openSealedGateway } = await import(`${T3}/src/sealed/sealedGateway.ts`);
const { generateAppKey } = await import(`${T3}/src/sealed/sealedConnection.ts`);
const req = createRequire(createRequire(`${T3}/package.json`).resolve("@effect/platform-node/NodeWS"));
const { WebSocketServer, WebSocket } = req("ws");
const TRIALS = Number(process.argv[2] ?? 600), SEED = Number(process.argv[3] ?? Math.floor(Math.random() * 2 ** 31));
console.log("seed", SEED);
// A relay that drops what the app says with its request. The machine has room for only a few such strangers at once.
const STRIP = process.env.STRIP === "1";
const rng = (s) => () => { s |= 0; s = (s + 0x6d2b79f5) | 0; let t = Math.imul(s ^ (s >>> 15), 1 | s); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const sha = (b) => crypto.createHash("sha256").update(b).digest("hex");
// The service: says what it got, in chunks with no length, so that only a proper end says it is whole.
const got = new Map();
const service = http.createServer(async (q, r) => {
  const parts = []; try { for await (const c of q) parts.push(c); } catch { return; }
  const body = Buffer.concat(parts); const [, trial, n] = q.url.split("/");
  if (!got.has(trial)) got.set(trial, []); got.get(trial).push([Number(n), sha(body)]);
  const line = `${q.url} ${sha(body)}\n`;
  for (let i = 0; i < 6; i++) { r.write(line.repeat(1 + (body.length >> 7))); await new Promise((d) => setImmediate(d)); }
  r.end("END");
});
new WebSocketServer({ server: service }).on("connection", (ws) => ws.on("message", (m, b) => ws.send(m, { binary: b })));
await new Promise((d) => service.listen(0, "127.0.0.1", d));
const HARMLESS = ["none", "split", "join", "pause", "chatter"];
const ACTS = [...HARMLESS, "drop", "repeat", "swap", "flip", "retype", "shorten", "cut", "stall", "reflect", "older", "foreign", "end"];
let foreign = [[Buffer.from([0x17, 3, 3, 0, 1, 0])], [Buffer.from([0x17, 3, 3, 0, 1, 0])]];
let plans = new Map(); // by port path header: SNI cannot tell, so one listener per trial
const tls = { key: fs.readFileSync(new URL("k.pem", import.meta.url)), cert: fs.readFileSync(new URL("c.pem", import.meta.url)) };
let machinePort;
function relay(plan) {
  const server = https.createServer(tls); const wss = new WebSocketServer({ server, perMessageDeflate: false }); if (!STRIP) wss.on("headers", (said) => said.push("x-sealed-hello: read")); const open = new Set();
  wss.on("connection", (app, asked) => {
    open.add(app); const m = new WebSocket(`ws://127.0.0.1:${machinePort}/agentuplink/sealed/0`, { perMessageDeflate: false, headers: STRIP ? {} : { "x-sealed-hello": asked.headers["x-sealed-hello"], "x-sealed-pass": asked.headers["x-sealed-pass"] } }); open.add(m);
    const early = []; const seen = [[], []]; plan.lane = (plan.lane ?? -1) + 1; const mine = plan.lane === plan.hit;
    const way = (dir, from, to) => {
      let buf = Buffer.alloc(0), count = 0, held = null, dead = false, queue = Promise.resolve(); const R = rng(plan.seed + dir);
      const pick = (l) => l[Math.floor(R() * l.length)] ?? foreign[dir][0];
      const send = (b) => { if (to.readyState === 1) to.send(b); };
      const rec = async (r) => {
        if (dead) return; const now = mine && dir === plan.dir && count++ === plan.at; seen[dir].push(r); if (plan.keep) foreign = seen;
        if (held) { const h = held; held = null; return plan.act === "join" ? send(Buffer.concat([h, r])) : (send(r), send(h)); }
        if (!now) return send(r);
        const at = Math.floor(R() * r.length); const c = Buffer.from(r); plan.done = true;
        switch (plan.act) {
          case "split": for (const b of r.subarray(0, 200)) send(Buffer.of(b)); return send(r.subarray(200));
          case "join": held = r; return void setTimeout(() => { if (held) { const h = held; held = null; send(h); } }, 20);
          case "swap": held = r; return;
          case "pause": await new Promise((d) => setTimeout(d, 150)); return send(r);
          case "chatter": for (let i = 0; i < 50; i++) { if (to.readyState === 1) { to.ping(Buffer.alloc(100)); send(Buffer.alloc(0)); } } return send(r);
          case "drop": return; case "repeat": send(r); return send(r);
          case "flip": c[at] ^= 1 << Math.floor(R() * 8); return send(c);
          case "retype": c[0] = 0x14 + Math.floor(R() * 5); return send(c);
          case "shorten": { const k = Buffer.from(r.subarray(0, Math.max(6, at))); k.writeUInt16BE(k.length - 5, 3); return send(k); }
          case "cut": send(r.subarray(0, at)); dead = true; return plan.R() < 0.5 ? to.close() : to.terminate();
          case "end": dead = true; return to.close(1000);
          case "stall": dead = true; return;
          case "reflect": send(pick(seen[1 - dir])); return send(r);
          case "older": send(pick(seen[dir])); return send(r);
          case "foreign": return send(pick(foreign[dir]));
          default: return send(r);
        }
      };
      from.on("message", (d, binary) => { if (!binary) return; buf = Buffer.concat([buf, d]);
        while (buf.length >= 5 && buf.length >= 5 + buf.readUInt16BE(3)) { const n = 5 + buf.readUInt16BE(3); const r = Buffer.from(buf.subarray(0, n)); buf = buf.subarray(n); queue = queue.then(() => rec(r)); } });
      from.on("close", () => queue.then(() => to.readyState < 2 && to.close())); from.on("error", () => {});
      return null;
    };
    app.on("message", (d, b) => m.readyState === 0 && early.push([d, b]));
    m.on("open", () => { way(1, app, m); for (const [d, b] of early) app.emit("message", d, b); early.length = 0; });
    way(0, m, app);
    for (const w of [app, m]) w.on("close", () => open.delete(w));
  });
  return new Promise((d) => server.listen(0, "127.0.0.1", () => d({ port: server.address().port, close() { for (const w of open) w.terminate(); server.close(); server.closeAllConnections(); } })));
}
const state = fs.mkdtempSync(path.join(os.tmpdir(), "hard-"));
const machine = spawn(process.env.HARD_MACHINE, [state, String(service.address().port), "localhost:1"], { stdio: ["pipe", "pipe", "ignore"] });
const lines = readline.createInterface({ input: machine.stdout })[Symbol.asyncIterator]();
const say = async (w) => { if (w) machine.stdin.write(w + "\n"); return (await lines.next()).value.split(" "); };
machinePort = Number((await say())[1]);
const link = async () => { const [, l] = await say("invite"); const [, key, secret] = /\/([^/.]+)\.(.+)$/.exec(l); return { key, secret }; };
export const get = (port, p, body, ms) => new Promise((resolve) => {
  const q = http.request({ host: "127.0.0.1", port, path: p, method: "POST", agent: false, headers: { "transfer-encoding": "chunked" } }, (r) => {
    const parts = []; r.on("data", (c) => parts.push(c)); r.on("end", () => resolve({ status: r.statusCode, whole: r.complete, body: Buffer.concat(parts).toString() })); r.on("error", () => resolve({ cut: true })); r.on("aborted", () => resolve({ cut: true })); });
  q.on("error", () => resolve({ failed: true })); q.setTimeout(ms, () => { q.destroy(); }); q.end(body);
});
const socket = (port, ms) => new Promise((resolve) => { const ws = new WebSocket(`ws://127.0.0.1:${port}/ws`); const said = []; let n = 0;
  const t = setTimeout(() => { ws.terminate(); }, ms); ws.on("open", () => ws.send("m0")); ws.on("message", (m) => { said.push(String(m)); if (++n === 20) ws.close(); else ws.send("m" + n); }); ws.on("error", () => {}); ws.on("close", () => { clearTimeout(t); resolve(said); }); });
const bad = []; const count = {};
async function trial(seed, app) {
  const R = rng(seed); const act = app.keep ? "none" : ACTS[Math.floor(R() * ACTS.length)];
  const plan = { seed, act, dir: R() < 0.4 ? 1 : 0, at: Math.floor(R() * 24), hit: Math.floor(R() * 2), R, keep: app.keep };
  const what = `seed ${seed}: ${act} dir ${plan.dir} at ${plan.at} lane ${plan.hit}`; const road = await relay(plan);
  const gate = await openSealedGateway({ machine: { hostname: `localhost:${road.port}`, key: app.key }, appKey: app.appKey });
  let opened = true; const limit = new Promise((d) => setTimeout(() => d("late"), 2500));
  const o = await Promise.race([gate.open().then(() => "open", (e) => e.failure), limit]);
  let answered = 0; const sent = [];
  if (o === "open" || o === "late") {
    const ws = socket(gate.port, 2500);
    for (let n = 0; n < 4; n++) {
      const body = crypto.randomBytes([0, 700, 20000, 90000][Math.floor(R() * 4)]); sent.push(sha(body));
      const a = await get(gate.port, `/${seed}/${n}`, body, 2000);
      const want = `/${seed}/${n} ${sha(body)}\n`.repeat(1 + (body.length >> 7)).repeat(6) + "END";
      if (a.status === 200 && a.whole) { if (a.body !== want) bad.push(`${what}: request ${n} looked whole and was not (${a.body.length} of ${want.length})`); else answered++; }
      else if (a.status && a.status !== 502 && a.status !== 200) bad.push(`${what}: status ${a.status}`);
    }
    const said = await ws; said.forEach((m, i) => m !== "m" + i && bad.push(`${what}: socket ${i} said ${m}`));
    if (HARMLESS.includes(act) && said.length !== 20) bad.push(`${what}: socket ended after ${said.length}`);
  } else if (o !== "unreachable" && !(o === "wrong-key")) bad.push(`${what}: ${o}`);
  if (o === "wrong-key") bad.push(`${what}: said wrong-key`);
  if (HARMLESS.includes(act) && answered !== 4) bad.push(`${what}: ${o}, ${answered} answers`);
  const c = (count[act] ??= [0, 0]); c[0]++; if (answered === 4) c[1]++;
  // It comes back by itself over a road that is good again.
  const before = (got.get(String(seed)) ?? []); before.forEach(([n, h]) => { if (sent[n] !== h) bad.push(`${what}: the service got something else for ${n}`); });
  if (new Set(before.map(([n]) => n)).size !== before.length) bad.push(`${what}: a request came twice`);
  if (o !== "wrong-key") {
    if (act !== "stall") {
      // A piece of the handshake that went missing is only noticed after 15 seconds.
      const until = Date.now() + 17000; let back = false;
      for (let n = 9; !back && Date.now() < until; n++) back = (await get(gate.port, `/${seed}/${n}`, "", 17000)).status === 200;
      if (!back) bad.push(`${what}: it did not come back`);
    }
  }
  gate.close(); road.close();
}
const apps = []; for (let i = 0; i < 6; i++) { const { key, secret } = await link(); const appKey = generateAppKey(); const road = await relay({ seed: 1, act: "none", R: rng(1) }); const g = await openSealedGateway({ machine: { hostname: `localhost:${road.port}`, key }, appKey, invite: { secret, name: "t" } }); await g.open(); g.close(); road.close(); apps.push({ key, appKey }); }
await trial(1, { ...apps[0], keep: true });
const began = Date.now(); let next = 0;
await Promise.all(Array.from({ length: STRIP ? 6 : 24 }, async (_, w) => { while (next < TRIALS) { const s = SEED + next++; try { await trial(s, apps[w % 6]); } catch (e) { bad.push(`seed ${s}: ${e.stack}`); } } }));
console.log(JSON.stringify(count)); console.log(`${TRIALS} in ${(Date.now() - began) / 1000}s, ${bad.length} bad`); console.log(bad.slice(0, 25).join("\n"));
machine.kill(); process.exit(bad.length ? 1 : 0);
