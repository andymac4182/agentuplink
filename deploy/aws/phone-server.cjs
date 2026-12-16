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
const NIL_UUID = /^0{8}-0{4}-0{4}-0{4}-0{12}$/;
const policy = [
  "default-src 'none'", "script-src 'self'", "style-src 'self'",
  "img-src 'self' data:", "connect-src 'self'", "base-uri 'none'",
  "frame-ancestors 'none'", "form-action 'none'", "object-src 'none'",
].join('; ');

function pages(directory, enrollment = false) {
  const read = name => fs.readFileSync(path.join(directory, name));
  const home = read('index.html');
  return new Map([
    ['/', ['text/html; charset=utf-8', enrollment ? home : Buffer.from(
      home.toString('utf8').replace('<div class="other-path">', '<div class="other-path" hidden>'))]],
    ['/app.css', ['text/css; charset=utf-8', read('app.css')]],
    ['/app.js', ['text/javascript; charset=utf-8', read('app.js')]],
    ...(enrollment ? [
      ['/enroll', ['text/html; charset=utf-8', read('enroll.html')]],
      ['/enroll.css', ['text/css; charset=utf-8', read('enroll.css')]],
      ['/enroll.js', ['text/javascript; charset=utf-8', read('enroll.js')]],
      ...(fs.existsSync(path.join(directory, 'agentuplink-enroll.pyz')) ?
        [['/agentuplink-enroll.pyz', ['application/octet-stream', read('agentuplink-enroll.pyz')]]] : []),
    ] : []),
  ]);
}

function canonicalUuid(value) {
  return typeof value === 'string' && UUID.test(value) && !NIL_UUID.test(value);
}

function exactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const actual = Object.keys(value).sort();
  const keys = [...expected].sort();
  return actual.length === keys.length && actual.every((key, index) => key === keys[index]);
}

function validName(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 128;
}

function validDirectTarget(target) {
  return exactKeys(target, ['name', 'device', 'service']) && validName(target.name) &&
    canonicalUuid(target.device) && canonicalUuid(target.service);
}

function validGroupTarget(target) {
  return exactKeys(target, ['name', 'group', 'service']) && validName(target.name) &&
    canonicalUuid(target.group) && canonicalUuid(target.service);
}

function validateTargets(targets) {
  if (!Array.isArray(targets)) throw new Error('Configure demo targets as an array');

  if (targets.length === 2 && targets.every(validDirectTarget)) {
    if (targets[0].device === targets[1].device || targets[0].service === targets[1].service) {
      throw new Error('Configure two distinct enrolled demo clients');
    }
    return targets.map(target => Object.freeze({...target}));
  }

  const grouped = targets.length === 4 && validGroupTarget(targets[0]) &&
    targets.slice(1).every(validDirectTarget);
  if (!grouped) throw new Error('Configure two direct clients or one four-target client group');

  const [group, clientA, clientB, local] = targets;
  if (clientA.service !== group.service || clientB.service !== group.service ||
      local.service === group.service ||
      new Set([clientA.device, clientB.device, local.device]).size !== 3) {
    throw new Error('Configure group members and the local client with distinct services');
  }
  return targets.map(target => Object.freeze({...target}));
}

function validateRunRequest(data) {
  const direct = exactKeys(data, ['device', 'service', 'path']);
  const grouped = exactKeys(data, ['group', 'service', 'path']);
  if (!direct && !grouped) return null;
  if (typeof data.path !== 'string' || !ALLOWED_PATHS.includes(data.path) ||
      !canonicalUuid(data.service)) return null;
  if (direct && !canonicalUuid(data.device)) return null;
  if (grouped && !canonicalUuid(data.group)) return null;
  return grouped
    ? {kind: 'group', group: data.group, service: data.service, path: data.path}
    : {kind: 'device', device: data.device, service: data.service, path: data.path};
}

function clientFromBody(body) {
  if (typeof body !== 'string') return undefined;
  try {
    const parsed = JSON.parse(body);
    return typeof parsed.client === 'string' && parsed.client.length <= 128 ? parsed.client : undefined;
  } catch {
    return undefined;
  }
}

function withClient(response) {
  if (!response || typeof response !== 'object' || Array.isArray(response)) return response;
  if (typeof response.client === 'string' && response.client.length <= 128) return response;
  const client = clientFromBody(response.body);
  return client ? {...response, client} : response;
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

async function readBody(req, limit = 999) {
  if (req.headers['content-type']?.split(';')[0] !== 'application/json' ||
      req.headers['transfer-encoding'] || !/^[0-9]{1,4}$/.test(req.headers['content-length'] || '') ||
      Number(req.headers['content-length']) > limit) {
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
        ...(target.group ? {'X-Client-Group-ID': target.group} : {'X-Client-ID': target.device}),
        'X-Service-ID': target.service, Accept: 'application/json',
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
      response.on('end', () => resolve(withClient({
        status: response.statusCode, elapsed_ms: Math.round(performance.now() - started),
        body: Buffer.concat(chunks).toString('utf8'),
      })));
    });
    outgoing.on('error', reject);
    outgoing.end();
  });
}

function createTester({domain, targets, assets, dispatch = callRelay, now = Date.now, enrollment}) {
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(domain)) throw new Error('Configure a public demo domain');
  const configuredTargets = validateTargets(targets);
  const sessions = new Map();
  const buckets = new Map();
  // The standalone host passes false until the optional issuer is installed.
  const registrar = enrollment ? require('./enrollment.cjs').createEnrollment({
    domain, reply, readBody, dispatch, admitted, now, config: enrollment,
  }) : null;
  let inFlight = 0;
  function expire() {
    registrar?.expire();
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
    return s.token ? {state: 'ready', expires_in, targets: configuredTargets}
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
      if (route === '/agentuplink-enroll.pyz') {
        res.setHeader('Content-Disposition', 'attachment; filename="agentuplink-enroll.pyz"');
      }
      return reply(res, 200, bytes, type);
    }
    if (get && route === '/favicon.ico') return reply(res, 204);
    expire();
    if (registrar && route.startsWith('/api/enroll/')) return registrar.handle(req, res);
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
      const approvalTarget = configuredTargets.find(target => target.group) || configuredTargets[0];
      const checked = await run(pending, token, approvalTarget, '/status');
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
    const requested = validateRunRequest(data);
    const target = requested?.kind === 'group'
      ? configuredTargets.find(t => t.group === requested.group && t.service === requested.service)
      : requested?.kind === 'device'
        ? configuredTargets.find(t => t.device === requested.device && t.service === requested.service)
        : null;
    if (!target) {
      return reply(res, 400);
    }
    if (!admitted(ip, 'run', 40)) return reply(res, 429);
    const response = await run(s, s.token, target, requested.path);
    if (!response) return reply(res, 429);
    expire();
    if (sessions.get(s.id) !== s) return reply(res, 401);
    return reply(res, 200, withClient(response));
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
  const enrollmentPath = path.join(root, 'enrollment.json');
  const enrollment = fs.existsSync(enrollmentPath) && JSON.parse(fs.readFileSync(enrollmentPath, 'utf8'));
  const tester = createTester({...config, enrollment, assets: pages(path.join(__dirname, 'phone'), !!enrollment)});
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
