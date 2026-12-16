// Standalone demo UI. One event loop owns a bounded, memory-only pairing
// table. All service calls still go through the normal HTTPS consumer route.
'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const https = require('node:https');
const path = require('node:path');

const COOKIE = '__Host-uplink-demo';
const PAIR_MS = 180_000;
const SESSION_MS = 600_000;
const MAX_SESSIONS = 96;
const MAX_CALLS = 12;
const MAX_BYTES = 16_384;
const ALLOWED_PATHS = ['/', '/status', '/status?detail=1'];
const UUID = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const policy = [
  "default-src 'none'", "script-src 'self'", "style-src 'self'",
  "img-src 'self' data:", "connect-src 'self'", "base-uri 'none'",
  "frame-ancestors 'none'", "form-action 'none'", "object-src 'none'",
].join('; ');

function pages(directory) {
  const read = name => fs.readFileSync(path.join(directory, name));
  return new Map([
    ['/', ['text/html; charset=utf-8', read('index.html')]],
    ['/app.css', ['text/css; charset=utf-8', read('app.css')]],
    ['/app.js', ['text/javascript; charset=utf-8', read('app.js')]],
  ]);
}

function reply(res, status, body = {}, type = 'application/json') {
  if (res.destroyed || res.writableEnded) return;
  res.writeHead(status, {
    'Content-Type': type, 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': policy, 'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff', 'Cross-Origin-Resource-Policy': 'same-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Strict-Transport-Security': 'max-age=86400',
  });
  res.end(Buffer.isBuffer(body) ? body : JSON.stringify(body));
}

async function readBody(req) {
  if (req.headers['content-type']?.split(';')[0] !== 'application/json' ||
      req.headers['transfer-encoding'] || !/^[0-9]{1,3}$/.test(req.headers['content-length'] || '')) {
    throw new Error('Expected a small JSON object');
  }
  let raw = '';
  for await (const part of req) raw += part.toString('utf8');
  const data = JSON.parse(raw);
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('Invalid request');
  return data;
}

// Connect exclusively to the local relay. Use its public DNS identity for
// TLS verification. No URL parsing, redirect following or cookie forwarding.
function callRelay(domain, token, target, route) {
  const started = performance.now();
  return new Promise((resolve, reject) => {
    const outgoing = https.request({
      host: '127.0.0.1', port: 8443, servername: domain, path: route,
      method: 'GET', agent: false, minVersion: 'TLSv1.3', signal: AbortSignal.timeout(15000),
      headers: {
        Host: domain + ':8443', Authorization: 'Bearer ' + token,
        'X-Client-ID': target.device, 'X-Service-ID': target.service, Accept: 'application/json',
      },
    }, response => {
      const chunks = [];
      let count = 0;
      response.on('error', reject);
      response.on('data', chunk => {
        count += chunk.length;
        if (count > MAX_BYTES) return response.destroy(new Error('Demo response too large'));
        chunks.push(chunk);
      });
      response.on('end', () => resolve({
        status: response.statusCode, elapsed_ms: Math.round(performance.now() - started),
        body: Buffer.concat(chunks).toString('utf8'),
      }));
    });
    outgoing.on('error', reject);
    outgoing.end();
  });
}

function createTester({domain, targets, assets, dispatch = callRelay, now = Date.now}) {
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(domain) || targets.length !== 2 ||
      targets.some(t => !UUID.test(t.device) || !UUID.test(t.service)) ||
      targets[0].device === targets[1].device || targets[0].service === targets[1].service) {
    throw new Error('Configure two distinct enrolled demo clients');
  }
  const sessions = new Map();
  const buckets = new Map();
  let inFlight = 0;
  function expire() {
    for (const [key, s] of sessions) if (s.until <= now()) sessions.delete(key);
    for (const [key, b] of buckets) if (b.until <= now()) buckets.delete(key);
  }
  function admitted(ip, action, limit) {
    const key = ip + '/' + action;
    if (!buckets.has(key)) {
      if (buckets.size >= 512) return false;
      buckets.set(key, {count: 0, until: now() + 60_000});
    }
    return ++buckets.get(key).count <= limit;
  }
  function current(req) {
    const part = (req.headers.cookie || '').split(/; */).find(v => v.startsWith(COOKIE + '='));
    return sessions.get(part?.slice(COOKIE.length + 1));
  }
  function describe(s) {
    if (!s) return {state: 'signed_out'};
    const expires_in = Math.ceil((s.until - now()) / 1000);
    return s.token ? {state: 'ready', expires_in, targets}
      : {state: 'pending', expires_in, code: s.code};
  }
  function setCookie(res, id, seconds) {
    res.setHeader('Set-Cookie', COOKIE + '=' + id + '; Path=/; Max-Age=' + seconds +
      '; Secure; HttpOnly; SameSite=Strict');
  }
  async function run(s, token, target, route) {
    if (s.busy || inFlight >= MAX_CALLS) return null;
    ++inFlight;
    s.busy = true;
    try { return await dispatch(domain, token, target, route); }
    finally { --inFlight; s.busy = false; }
  }

  async function handle(req, res) {
    const route = req.url;
    if (req.headers.host !== domain && req.headers.host !== domain + ':443') return reply(res, 421);
    const get = req.method === 'GET';
    if (get && assets.has(route)) {
      const [type, bytes] = assets.get(route);
      return reply(res, 200, bytes, type);
    }
    if (get && route === '/favicon.ico') return reply(res, 204);
    expire();
    if (get && route === '/api/session') return reply(res, 200, describe(current(req)));
    if (req.method !== 'POST') return reply(res, 404);
    if (req.headers.origin !== 'https://' + domain) return reply(res, 403);
    let data;
    try { data = await readBody(req); } catch { return reply(res, 400); }
    expire();
    const s = current(req);
    const ip = req.socket.remoteAddress;
    if (route === '/api/logout') {
      if (s) sessions.delete(s.id);
      setCookie(res, '', 0);
      return reply(res, 200, describe(null));
    }
    if (route === '/api/pair') {
      if (s) return reply(res, 200, describe(s));
      if (sessions.size >= MAX_SESSIONS || !admitted(ip, 'pair', 8)) return reply(res, 429);
      const id = crypto.randomBytes(32).toString('base64url');
      let code;
      do {
        code = crypto.randomInt(100_000_000).toString().padStart(8, '0');
        code = code.slice(0, 4) + '-' + code.slice(4);
      } while ([...sessions.values()].some(p => p.code === code));
      const pending = {id, code, until: now() + PAIR_MS};
      sessions.set(id, pending);
      setCookie(res, id, (PAIR_MS + SESSION_MS) / 1000);
      return reply(res, 200, describe(pending));
    }
    if (route === '/api/approve') {
      // Only the local operator helper sends a credential. Validate it with
      // an authenticated, read-only call to the hosted status service. No
      // browser sees it and it can authorize only one pending pairing.
      if (!admitted(ip, 'approve', 10)) return reply(res, 429);
      const auth = req.headers.authorization || '';
      if (auth.length > 4096 || !/^Bearer [\w-]+\.[\w-]+\.[\w-]+$/.test(auth) ||
          typeof data.code !== 'string' || !/^\d{4}-\d{4}$/.test(data.code)) return reply(res, 403);
      const pending = [...sessions.values()].find(p => p.code === data.code);
      if (!pending || pending.busy) return reply(res, 403);
      const token = auth.slice(7);
      const checked = await run(pending, token, targets[0], '/status');
      if (!checked) return reply(res, 429);
      if (checked.status !== 200) return reply(res, checked.status >= 500 ? 503 : 403);
      expire();
      if (sessions.get(pending.id) !== pending || pending.code !== data.code) return reply(res, 403);
      const claims = JSON.parse(Buffer.from(token.split('.')[1], 'base64url'));
      if (!Number.isSafeInteger(claims.exp) || claims.exp * 1000 <= now()) return reply(res, 403);
      pending.until = Math.min(claims.exp * 1000, now() + SESSION_MS);
      pending.token = token;
      delete pending.code;
      return reply(res, 200, {approved: true});
    }
    if (route !== '/api/run') return reply(res, 404);
    if (!s?.token) return reply(res, 401);
    const target = targets.find(t => t.device === data.device && t.service === data.service);
    if (!target || !ALLOWED_PATHS.includes(data.path) || Object.keys(data).length !== 3) {
      return reply(res, 400);
    }
    if (!admitted(ip, 'run', 40)) return reply(res, 429);
    const response = await run(s, s.token, target, data.path);
    if (!response) return reply(res, 429);
    expire();
    if (sessions.get(s.id) !== s) return reply(res, 401);
    return reply(res, 200, response);
  }
  return {
    expire,
    handle(req, res) { handle(req, res).catch(() => reply(res, 502, {error: 'Relay unavailable'})); },
  };
}

module.exports = {createTester, pages};
if (require.main === module) {
  const root = process.argv[2];
  const config = JSON.parse(fs.readFileSync(path.join(root, 'tester.json'), 'utf8'));
  const tester = createTester({...config, assets: pages(path.join(__dirname, 'phone'))});
  setInterval(tester.expire, 5000).unref();
  const server = https.createServer({
    key: fs.readFileSync(path.join(root, 'key.pem')),
    cert: fs.readFileSync(path.join(root, 'fullchain.pem')),
    minVersion: 'TLSv1.2', handshakeTimeout: 6000, headersTimeout: 6000,
    requestTimeout: 10000, keepAliveTimeout: 3000, maxHeaderSize: 8192,
  }, tester.handle);
  server.maxConnections = 96;
  server.maxRequestsPerSocket = 100;
  server.setTimeout(20000, socket => socket.destroy());
  server.listen(443, '0.0.0.0');
}
