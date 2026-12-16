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
      ...(fs.existsSync(path.join(directory, 'enroll.sh')) ?
        [['/enroll.sh', ['text/plain; charset=utf-8', read('enroll.sh')]]] : []),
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
      throw new Error('Configure two distinct enrolled exit nodes');
    }
    return targets.map(target => Object.freeze({...target}));
  }

  const grouped = targets.length === 4 && validGroupTarget(targets[0]) &&
    targets.slice(1).every(validDirectTarget);
  if (!grouped) throw new Error('Configure two direct exit nodes or one four-target exit node group');

  const [group, clientA, clientB, local] = targets;
  if (clientA.service !== group.service || clientB.service !== group.service ||
      local.service === group.service ||
      new Set([clientA.device, clientB.device, local.device]).size !== 3) {
    throw new Error('Configure group members and the local exit node with distinct services');
  }
  return targets.map(target => Object.freeze({...target}));
}

// This issuer is synthetic, confined to the two hosted Envoy routes. The
// browser can select an approved service, never supply claims or a token.
function configureGateways(targets, gateway) {
  if (!gateway) return null;
  const {services, key} = gateway;
  if (targets.length !== 4 || !exactKeys(services, ['orders', 'reports']) ||
      !Object.values(services).every(canonicalUuid) || services.orders === services.reports ||
      targets.some(t => Object.values(services).includes(t.service)) ||
      key?.type !== 'private' || key.asymmetricKeyType !== 'rsa' ||
      !(key.asymmetricKeyDetails?.modulusLength >= 2048)) {
    throw new Error('Invalid hosted gateway configuration');
  }
  const allowed = Object.freeze({...services});
  return {
    services: allowed,
    name(id) { return Object.keys(allowed).find(name => allowed[name] === id); },
    issue(time) {
      const iat = Math.floor(time / 1000);
      const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
      const input = encode({typ: 'JWT', alg: 'RS256', kid: 'ci-demo'}) + '.' + encode({
        iss: 'https://ci.example.invalid', aud: 'agentuplink-envoy-demo',
        sub: 'repo:example/demo:ref:refs/heads/main', iat, nbf: iat, exp: iat + 90,
        jti: crypto.randomUUID(),
      });
      return input + '.' + crypto.sign('RSA-SHA256', Buffer.from(input), key).toString('base64url');
    },
  };
}

// Reconstruct the tiny public response. Never echo an Envoy error, arbitrary
// backend JSON, headers or either bearer credential to the browser.
function gatewayReply(result, service, route) {
  const {status, elapsed_ms} = result;
  if (status !== 200) {
    return {status: Number.isInteger(status) && status >= 400 && status <= 599 ? status : 502,
      elapsed_ms, body: 'Gateway request was refused or unavailable.'};
  }
  const body = JSON.parse(result.body);
  if (body.status !== 'ok' || body.service !== service || body.exchanged !== true ||
      !['Envoy 1', 'Envoy 2'].includes(body.gateway) || body.path !== '/status' ||
      body.detail !== (route === '/status?detail=1' ? 1 : undefined)) {
    throw new Error('Unexpected gateway response');
  }
  return {status, elapsed_ms, body: JSON.stringify({
    status: 'ok', service, gateway: body.gateway, exchanged: true, path: '/status', detail: body.detail,
  })};
}

function readLive(role) {
  // A fixed, small regular file in a per-unit runtime directory. Never follow
  // a link or block the event loop waiting on a pipe.
  const fd = fs.openSync('/run/agentuplink-live-' + role + '/status.json',
    fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    if (!fs.fstatSync(fd).isFile()) return null;
    const bytes = Buffer.alloc(1025);
    const length = fs.readSync(fd, bytes, 0, bytes.length, null);
    return length < bytes.length ? JSON.parse(bytes.toString('utf8', 0, length)) : null;
  } finally { fs.closeSync(fd); }
}

function liveNode(read, role, time) {
  try {
    const {observed, ready, expires, generation, rotations, candidate, phase} = read(role);
    if (![observed, expires, generation, rotations].every(n => Number.isSafeInteger(n) && n >= 0) ||
        observed > time || time - observed > 12 || typeof ready !== 'boolean' ||
        typeof candidate !== 'boolean' || !['active', 'rotating', 'offline'].includes(phase)) return null;
    return {observed, ready, expires, generation, rotations, candidate, phase};
  } catch { return null; }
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
function callRelay(domain, token, target, route, workload) {
  const started = performance.now();
  return new Promise((resolve, reject) => {
    const outgoing = https.request({
      host: '127.0.0.1', port: 8443, servername: domain, path: route,
      // Both processes on this hop support hybrid exchange. The browser's
      // ability to reach the phone site must not set policy for the relay.
      method: 'GET', agent: false, signal: AbortSignal.timeout(15000),
      minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768',
      headers: {
        Host: domain + ':8443', Authorization: 'Bearer ' + token,
        ...(target.group ? {'X-Exit-Node-Group-ID': target.group} : {'X-Exit-Node-ID': target.device}),
        'X-Service-ID': target.service, Accept: 'application/json',
        ...(workload ? {'X-Authorization': 'Bearer ' + workload} : {}),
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

function createTester({domain, targets, assets, dispatch = callRelay, now = Date.now, enrollment,
  gateway, live = readLive}) {
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(domain)) throw new Error('Configure a public demo domain');
  const configuredTargets = validateTargets(targets);
  const gateways = configureGateways(configuredTargets, gateway);
  const browserTargets = gateways ? configuredTargets.map(target =>
    target.service === configuredTargets[0].service ? {...target, gateways: gateways.services} : target
  ) : configuredTargets;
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
    return s.token ? {state: 'ready', expires_in, targets: browserTargets}
      : {state: 'pending', expires_in, code: s.code};
  }
  function setCookie(res, id, seconds) {
    res.setHeader('Set-Cookie', COOKIE + '=' + id + '; Path=/; Max-Age=' + seconds +
      '; Secure; HttpOnly; SameSite=Strict');
  }
  async function run(s, token, target, route, service) {
    if (s.busy || inFlight >= MAX_CALLS) return null;
    ++inFlight;
    s.busy = true;
    try {
      if (!service) return await dispatch(domain, token, target, route);
      return gatewayReply(await dispatch(domain, token, target, route, gateways.issue(now())), service, route);
    }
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
    if (registrar && route.startsWith('/api/enroll/')) return registrar.handle(req, res);
    if (get && route === '/api/session') return reply(res, 200, describe(current(req)));
    if (get && route === '/api/live') {
      if (!current(req)?.token) return reply(res, 401);
      if (!admitted(req.socket.remoteAddress, 'live', 120)) return reply(res, 429);
      const time = Math.floor(now() / 1000);
      const nodes = ['device', 'replica'].map(role => liveNode(live, role, time));
      return reply(res, 200, {now: time, nodes});
    }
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
    if (!requested) return reply(res, 400);
    const target = configuredTargets.find(t => requested.kind === 'group'
      ? t.group === requested.group : t.device === requested.device);
    if (!target) return reply(res, 400);
    const service = gateways?.name(requested.service);
    if (service) {
      if (target.service !== configuredTargets[0].service || requested.path === '/') {
        return reply(res, 400);
      }
    } else if (target.service !== requested.service) {
      return reply(res, 400);
    }
    if (!admitted(ip, 'run', 40)) return reply(res, 429);
    const response = await run(s, s.token, service ? {...target, service: requested.service} : target,
      requested.path, service);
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
  const assets = pages(path.join(__dirname, 'phone'), !!enrollment);
  if (enrollment && !assets.has('/enroll.sh')) throw Error('missing pinned enrollment launcher');
  const gatewayPath = path.join(root, 'gateway.json');
  const gateway = fs.existsSync(gatewayPath) && {
    services: JSON.parse(fs.readFileSync(gatewayPath, 'utf8')),
    key: crypto.createPrivateKey(fs.readFileSync(path.join(root, 'workload-key.pem'))),
  };
  const tester = createTester({...config, enrollment, gateway, assets});
  setInterval(tester.expire, 5000).unref();
  const server = https.createServer({
    key: fs.readFileSync(path.join(root, 'key.pem')),
    cert: fs.readFileSync(path.join(root, 'fullchain.pem')),
    minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768:X25519:prime256v1',
    handshakeTimeout: 6000, headersTimeout: 6000,
    requestTimeout: 10000, keepAliveTimeout: 3000, maxHeaderSize: 8192,
  }, tester.handle);
  server.maxConnections = 96;
  server.maxRequestsPerSocket = 100;
  server.setTimeout(20000, socket => socket.destroy());
  server.listen(443, '0.0.0.0');
}
