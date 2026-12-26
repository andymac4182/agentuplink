// A stand-in for a CloudFront distribution in front of the relay, that does
// to requests what AWS documents: HTTP/2 or 1.1 for viewers and HTTP/1.1 with
// a client certificate for the origin, its own headers, WebSockets, and an end
// to origins that say nothing.  See docs/t3-connect.md, "Behind CloudFront".
import * as http2 from "node:http2";
import * as https from "node:https";

const MAX_HEAD = 32_768;
const RESPONSE_TIMEOUT = 120_000;
const SOCKET_IDLE = 600_000;
const DROPPED = new Set(
  ["keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade", "expect"].concat(
    ["connection", "x-forwarded-proto", "x-real-ip"],
  ),
);

/** What the origin gets of a viewer's request, or the status it ends with. */
function translate(request) {
  const headers = {};
  let size = request.url.length;
  for (const [name, value] of Object.entries(request.headers)) {
    size += name.length + String(value).length + 4;
    if (!name.startsWith(":") && !DROPPED.has(name)) headers[name] = value;
  }
  if (size > MAX_HEAD) return { refused: 494 };
  if (request.method === "GET" && Number(request.headers["content-length"] ?? 0) > 0) {
    return { refused: 403 };
  }
  headers.host = request.headers[":authority"] ?? request.headers.host;
  const viewer = request.socket.remoteAddress.replace("::ffff:", "");
  const claimed = request.headers["x-forwarded-for"];
  headers["x-forwarded-for"] = claimed ? `${claimed}, ${viewer}` : viewer;
  headers["x-amz-cf-id"] = "stand-in";
  return { headers };
}

/** `origin` has the TLS settings and the port of the relay's listener. */
export function distribution(tls, origin) {
  const agent = new https.Agent({ keepAlive: true, timeout: 20_000 });
  const ask = (request, headers, extra = {}) =>
    https.request({ ...origin, agent, method: request.method, path: request.url, headers, ...extra });
  const server = http2.createSecureServer({ ...tls, allowHTTP1: true }, (request, response) => {
    const { refused, headers } = translate(request);
    const end = (status) => {
      if (response.headersSent) return response.destroy?.() ?? response.stream.destroy();
      response.writeHead(status).end();
    };
    if (refused) return end(refused);
    const upstream = ask(request, headers);
    upstream.setTimeout(RESPONSE_TIMEOUT, () => upstream.destroy(new Error("silent")));
    upstream.on("error", (error) => end(error.message === "silent" ? 504 : 502));
    upstream.on("response", (answer) => {
      for (const name of ["connection", "keep-alive", "transfer-encoding"]) delete answer.headers[name];
      response.writeHead(answer.statusCode, answer.headers);
      answer.pipe(response);
      answer.on("error", () => end(502));
    });
    response.on("close", () => upstream.destroy());
    request.pipe(upstream);
  });
  // Node's own leaves out WebSockets and HTTP/2.
  const open = new Set();
  server.on("secureConnection", (socket) => {
    open.add(socket);
    socket.once("close", () => open.delete(socket));
  });
  server.closeAllConnections = () => {
    for (const socket of open) socket.destroy();
  };
  server.on("upgrade", (request, socket, head) => {
    const { refused, headers } = translate(request);
    const answer = (status, text, fields, separator) => {
      const lines = [];
      for (let index = 0; index < fields.length; index += 2) {
        lines.push(`${fields[index]}: ${fields[index + 1]}\r\n`);
      }
      socket.write(`HTTP/1.1 ${status} ${text}\r\n${lines.join("")}${separator}\r\n`);
    };
    socket.on("error", () => {});
    if (refused) return socket.end(`HTTP/1.1 ${refused} \r\n\r\n`);
    Object.assign(headers, { connection: "Upgrade", upgrade: request.headers.upgrade });
    const upstream = ask(request, headers, { agent: false });
    upstream.on("error", () => socket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n"));
    upstream.on("upgrade", (response, relay, first) => {
      answer(101, "Switching Protocols", response.rawHeaders, "");
      socket.write(first);
      relay.write(head);
      let idle;
      const heard = () => {
        clearTimeout(idle);
        idle = setTimeout(() => socket.destroy(), SOCKET_IDLE);
      };
      heard();
      relay.on("data", heard).on("error", () => socket.destroy());
      relay.on("close", () => {
        clearTimeout(idle);
        socket.destroy();
      });
      socket.on("close", () => relay.destroy());
      relay.pipe(socket).pipe(relay);
    });
    upstream.on("response", (response) => {
      answer(response.statusCode, response.statusMessage, response.rawHeaders, "connection: close\r\n");
      response.resume();
      response.on("end", () => socket.end());
    });
    upstream.end();
  });
  return server;
}
