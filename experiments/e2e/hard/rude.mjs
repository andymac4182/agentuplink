// The Mac app's connection against a relay that is rude below the encryption: floods, huge messages, odd answers, silence.
import https from "node:https"; import fs from "node:fs"; import { createRequire } from "node:module";
const T3 = `${process.env.T3CODE}/apps/desktop`; const { openSealedConnection, generateAppKey } = await import(`${T3}/src/sealed/sealedConnection.ts`);
const req = createRequire(createRequire(`${T3}/package.json`).resolve("@effect/platform-node/NodeWS")); const { WebSocketServer } = req("ws");
const tls = { key: fs.readFileSync("k.pem"), cert: fs.readFileSync("c.pem") };
const mb = () => { global.gc?.(); const m = process.memoryUsage(); return Math.round((m.rss) / 1e6); };
const cases = {
  "pings, never read": (ws) => { ws._socket.pause(); const p = Buffer.alloc(125); const go = () => { for (let i = 0; i < 3000 && ws.readyState === 1; i++) ws.ping(p); if (ws.readyState === 1) (ws._socket.writableLength < 5e6 ? setImmediate : (f) => setTimeout(f, 5))(go); }; go(); },
  "one 90 MB message": (ws) => ws.send(Buffer.alloc(90e6)),
  "endless fragments": (ws) => { const go = () => { if (ws.readyState !== 1) return; ws.send(Buffer.alloc(60000), { fin: false }); (ws._socket.writableLength < 5e6 ? setImmediate : (f) => setTimeout(f, 5))(go); }; go(); },
  "text": (ws) => { for (let i = 0; i < 1000; i++) ws.send("hello"); },
  "a TLS alert": (ws) => ws.send(Buffer.from([0x15, 3, 3, 0, 2, 2, 40])),
  "half a frame and gone": (ws) => { ws._socket.write(Buffer.from([0x82, 0x7e])); ws._socket.end(); },
  "silence": () => {},
};
let act; const server = https.createServer(tls, (q, r) => r.end("no")); const wss = new WebSocketServer({ server, perMessageDeflate: false }); wss.on("connection", (ws) => { ws.on("error", () => {}); act(ws); });
await new Promise((d) => server.listen(0, "127.0.0.1", d));
const machine = { hostname: `localhost:${server.address().port}`, key: "k".repeat(43) };
for (const [name, a] of Object.entries(cases)) { act = a; const before = mb(); let peak = before; const t = setInterval(() => (peak = Math.max(peak, mb())), 100); const began = Date.now();
  const r = await Promise.race([openSealedConnection({ machine, appKey: generateAppKey() }).then(() => "opened", (e) => e.failure), new Promise((d) => setTimeout(() => d("still waiting"), 17000))]);
  clearInterval(t); console.log(name, "→", r, `after ${Date.now() - began} ms, memory +${peak - before} MB`); for (const w of wss.clients) w.terminate(); await new Promise((d) => setTimeout(d, 200)); }
server.removeAllListeners("upgrade");
for (const [name, text] of Object.entries({ "a redirect": "HTTP/1.1 302 Found\r\nlocation: https://localhost/x\r\n\r\n", "a page": "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nhi", "nonsense": "\0\0\0nope\r\n\r\n", "a compressed WebSocket": "HTTP/1.1 101 x\r\nupgrade: websocket\r\nconnection: upgrade\r\nsec-websocket-accept: x\r\nsec-websocket-extensions: permessage-deflate\r\n\r\n" })) {
  server.removeAllListeners("upgrade"); server.on("upgrade", (q, s) => s.end(text));
  console.log(name, "→", await openSealedConnection({ machine, appKey: generateAppKey() }).then(() => "opened", (e) => e.failure)); }
process.exit(0);
