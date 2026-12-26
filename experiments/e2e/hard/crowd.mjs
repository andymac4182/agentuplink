// A crowd of strangers that comes back without end, and the app from far away in between.
//   node crowd.mjs [STRANGERS]   (T3CODE, HARD_MACHINE and NODE_EXTRA_CA_CERTS as for storm.mjs)
import http from "node:http"; import https from "node:https"; import net from "node:net"; import fs from "node:fs"; import os from "node:os"; import path from "node:path"; import { spawn } from "node:child_process"; import readline from "node:readline";
const T3 = path.join(process.env.T3CODE, "apps/desktop"); const { openSealedGateway } = await import(`${T3}/src/sealed/sealedGateway.ts`); const { generateAppKey } = await import(`${T3}/src/sealed/sealedConnection.ts`);
const STRANGERS = Number(process.argv[2] ?? 160), ONE_WAY = 85;
const service = http.createServer((q, r) => r.end("here")); await new Promise((d) => service.listen(0, "127.0.0.1", d));
const state = fs.mkdtempSync(path.join(os.tmpdir(), "hard-")); const machine = spawn(process.env.HARD_MACHINE, [state, String(service.address().port), "localhost:1"], { stdio: ["pipe", "pipe", "ignore"] }); const lines = readline.createInterface({ input: machine.stdout })[Symbol.asyncIterator](); const machinePort = Number((await lines.next()).value.split(" ")[1]);
const link = async () => { machine.stdin.write("invite\n"); return /\/([^/.]+)\.(.+)$/.exec((await lines.next()).value.split(" ")[1]).slice(1); };
/** Ends the outer TLS as a relay does, 85 ms from the app. */
const late = (from, to) => { from.on("data", (b) => setTimeout(() => to.writable && to.write(b), ONE_WAY)); from.on("error", () => {}); from.on("close", () => setTimeout(() => to.destroy(), ONE_WAY)); };
const tls = { key: fs.readFileSync(new URL("k.pem", import.meta.url)), cert: fs.readFileSync(new URL("c.pem", import.meta.url)) };
const relay = https.createServer(tls); let pass = true;
relay.on("upgrade", (q, a, head) => { const h = { ...q.headers }; if (!pass) delete h["x-sealed-pass"]; setTimeout(() => { const b = net.connect(machinePort, "127.0.0.1"); b.setNoDelay(true); b.write(`GET ${q.url} HTTP/1.1\r\n` + Object.entries(h).map(([k, v]) => `${k}: ${v}\r\n`).join("") + "\r\n"); b.write(head); late(a, b); late(b, a); }, ONE_WAY); });
await new Promise((d) => relay.listen(0, "127.0.0.1", d));
let going = true, came = 0; const ask = "GET /agentuplink/sealed/0 HTTP/1.1\r\nhost: a\r\nconnection: upgrade\r\nupgrade: websocket\r\nsec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
const stranger = () => { if (!going) return; came++; const s = net.connect(machinePort, "127.0.0.1", () => s.write(ask)); s.on("data", () => {}); s.on("error", () => {}); s.on("close", () => setTimeout(stranger, 20)); }; for (let i = 0; i < STRANGERS; i++) stranger();
const visit = async (appKey, invite) => { const g = await openSealedGateway({ machine: { hostname: `localhost:${relay.address().port}`, key }, appKey, ...(invite ? { invite: { secret: invite, name: "s" } } : {}) }); try { await g.open(); return true; } catch { return false; } finally { g.close(); } };
const [key] = await link(); await new Promise((d) => setTimeout(d, 300)); let bad = 0;
for (pass of [true, false]) { let linked = 0, back = 0, tries = 0; const until = Date.now() + 8000; while (Date.now() < until) { tries++; const [, secret] = await link(); const appKey = generateAppKey(); if (!(await visit(appKey, secret))) continue; linked++; if (await visit(appKey)) back++; }
  if (pass) bad = 2 * tries - linked - back; console.log(`${pass ? "with" : "without"} a pass: ${linked} of ${tries} linked, ${back} of those came back; ${came} strangers so far`); }
going = false; machine.kill(); process.exit(bad ? 1 : 0);
