// The same successful echo can come from either of two live HTTP/2 sessions.
import assert from "node:assert/strict";
import { once } from "node:events";
import { connect, createServer } from "node:http2";
import test from "node:test";
import { expectRequestOn, sessionOwners } from "./sealed-requests.mjs";

test("promotion requires a single stream on the admitted session", { timeout: 10_000 }, async (t) => {
  const server = createServer({ settings: { enableConnectProtocol: true } });
  server.on("stream", (stream) => {
    stream.respond({ ":status": 200 });
    stream.end();
  });
  const clients = [];
  t.after(() => {
    for (const client of clients) client.destroy();
    server.close();
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const open = async (owner) => {
    const session = connect("http://127.0.0.1:" + server.address().port);
    clients.push(session);
    sessionOwners.set(session, owner);
    await once(session, "remoteSettings");
    return session;
  };
  const original = { direct: false };
  const promoted = { direct: true };
  const relay = await open(original);
  const direct = await open(promoted);
  const send = async (session, path = "/seen") => {
    const method = path === "/ws" ? { ":method": "CONNECT", ":protocol": "websocket" }
      : { ":method": "POST" };
    const stream = session.request({ ...method, ":path": path });
    const response = once(stream, "response");
    stream.end();
    const [headers] = await response;
    stream.resume();
    return headers[":status"];
  };
  assert.equal(await expectRequestOn([original], "/ws", () => send(relay, "/ws")), 200);
  assert.equal(await expectRequestOn([promoted], "/seen", () => send(direct)), 200);
  await assert.rejects(expectRequestOn([promoted], "/seen", () => send(relay)), /different session/);
  await assert.rejects(expectRequestOn([promoted], "/seen", () => send(direct, "/other")), /one new/);
  await assert.rejects(expectRequestOn([promoted], "/seen", async () => {
    await send(direct);
    await send(direct);
  }), /one new/);
  assert.equal(await expectRequestOn([promoted], "/ws", () => send(direct, "/ws")), 200);
});
