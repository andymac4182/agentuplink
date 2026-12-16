// Small, dependency-free services for the Envoy ext_authz demonstration.
// This process is deliberately local-only: it never makes an outbound call,
// logs a request, or exposes an issuer endpoint.
'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');

const EXT_AUTHZ_PORT = 9191;
const COUNTS_PORT = 9192;
const ORDERS_PORT = 8081;
const REPORTS_PORT = 8082;
const TOKEN_TTL_SECONDS = 30;
const MAX_TOKEN_TTL_SECONDS = 180;
const MAX_SCOPED_TOKENS = 1024;
const MAX_HEADER_BYTES = 8 * 1024;
const BEARER_PATTERN = /^Bearer ([A-Za-z0-9_-]{32,256})$/u;
const JWT_BEARER_PATTERN = /^Bearer ([A-Za-z0-9_-]{1,4096}\.[A-Za-z0-9_-]{1,4096}\.[A-Za-z0-9_-]{1,4096})$/u;
const JWT_SEGMENT_PATTERN = /^[A-Za-z0-9_-]+$/u;
const PATHS = new Set(['/status', '/status?detail=1']);
const EXPECTED = Object.freeze({
  issuer: 'https://ci.example.invalid',
  audience: 'agentuplink-envoy-demo',
  subject: 'repo:example/demo:ref:refs/heads/main',
});
const VHOSTS = Object.freeze({
  'orders.demo.internal': Object.freeze({service: 'orders', port: ORDERS_PORT}),
  'reports.demo.internal': Object.freeze({service: 'reports', port: REPORTS_PORT}),
});
const INSTANCE_PROFILES = Object.freeze({
  '1': Object.freeze({
    gateway: 'Envoy 1',
    ports: Object.freeze({extAuthz: EXT_AUTHZ_PORT, counts: COUNTS_PORT, orders: ORDERS_PORT, reports: REPORTS_PORT}),
  }),
  '2': Object.freeze({
    gateway: 'Envoy 2',
    ports: Object.freeze({extAuthz: 9291, counts: 9292, orders: 8181, reports: 8182}),
  }),
});

function publicError(res, status) {
  if (res.writableEnded || res.destroyed) return;
  res.writeHead(status, {
    'cache-control': 'no-store',
    'content-length': '0',
  });
  res.end();
}

function json(res, status, value) {
  if (res.writableEnded || res.destroyed) return;
  const body = Buffer.from(JSON.stringify(value));
  res.writeHead(status, {
    'cache-control': 'no-store',
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(body.length),
  });
  res.end(body);
}

function requestHeaderOccurrences(req, name) {
  const wanted = name.toLowerCase();
  const raw = Array.isArray(req.rawHeaders) ? req.rawHeaders : [];
  const values = [];
  for (let index = 0; index + 1 < raw.length; index += 2) {
    if (String(raw[index]).toLowerCase() === wanted) values.push(raw[index + 1]);
  }
  return values;
}

function hasUnexpectedAuthHeader(req) {
  const denied = /(?:^|[-_])(?:proxy-authorization|authorization|authentication|auth|api[-_]?key|auth[-_]?token|access[-_]?token|id[-_]?token)(?:$|[-_])/iu;
  for (const name of Object.keys(req.headers || {})) {
    const lower = name.toLowerCase();
    if (lower === 'authorization') continue;
    if (lower === 'x-envoy-auth-failure-mode-allowed') continue;
    if (lower === 'x-exit-node-id' || lower === 'x-exit-node-group-id' || lower === 'x-service-id') return true;
    if (lower === 'cookie' || lower === 'proxy-authorization' || denied.test(lower)) return true;
  }
  return false;
}

function bearerValue(req, pattern = BEARER_PATTERN) {
  const values = requestHeaderOccurrences(req, 'authorization');
  if (values.length !== 1 || typeof values[0] !== 'string') return null;
  const match = pattern.exec(values[0]);
  return match ? match[1] : null;
}

function decodeJsonSegment(segment) {
  if (typeof segment !== 'string' || segment.length === 0 ||
      segment.length > 4096 || !JWT_SEGMENT_PATTERN.test(segment)) throw new Error('invalid token');
  const bytes = Buffer.from(segment, 'base64url');
  if (bytes.length === 0 || bytes.toString('base64url') !== segment) throw new Error('invalid token');
  const value = JSON.parse(bytes.toString('utf8'));
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error('invalid token');
  return value;
}

function isIntegerSeconds(value) {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

function verifyJwt(token, publicKey, nowSeconds) {
  const parts = token.split('.');
  if (parts.length !== 3 || parts.some(part => part.length > 4096)) throw new Error('invalid token');
  const header = decodeJsonSegment(parts[0]);
  const claims = decodeJsonSegment(parts[1]);
  if (header.alg !== 'RS256' || header.typ !== 'JWT' || header.kid !== 'ci-demo') {
    throw new Error('invalid token');
  }
  if (claims.iss !== EXPECTED.issuer || claims.aud !== EXPECTED.audience ||
      claims.sub !== EXPECTED.subject || !isIntegerSeconds(claims.iat) ||
      !isIntegerSeconds(claims.nbf) || !isIntegerSeconds(claims.exp)) {
    throw new Error('invalid token');
  }
  if (claims.exp <= claims.iat || claims.exp - claims.iat > MAX_TOKEN_TTL_SECONDS ||
      claims.iat > nowSeconds || claims.nbf > nowSeconds || claims.exp <= nowSeconds ||
      nowSeconds - claims.iat > MAX_TOKEN_TTL_SECONDS || nowSeconds - claims.nbf > MAX_TOKEN_TTL_SECONDS) {
    throw new Error('invalid token');
  }
  const signed = Buffer.from(parts[0] + '.' + parts[1]);
  const signature = Buffer.from(parts[2], 'base64url');
  if (signature.length === 0 || !crypto.verify('RSA-SHA256', signed, publicKey, signature)) {
    throw new Error('invalid token');
  }
  return claims;
}

function assertPublicRsa2048(publicKeyPem) {
  let publicKey;
  try {
    publicKey = crypto.createPublicKey(publicKeyPem);
  } catch {
    throw new TypeError('workload public key is invalid');
  }
  const details = publicKey.asymmetricKeyDetails || {};
  if (publicKey.type !== 'public' || publicKey.asymmetricKeyType !== 'rsa' ||
      details.modulusLength !== 2048) {
    throw new TypeError('workload public key must be RSA 2048');
  }
  return publicKey;
}

function routeForHost(host) {
  return typeof host === 'string' ? VHOSTS[host] : undefined;
}

function makeServer(handler) {
  return http.createServer({maxHeaderSize: MAX_HEADER_BYTES}, handler);
}

function createService({
  publicKeyPem,
  now = () => Math.floor(Date.now() / 1000),
  tokenTtlSeconds = TOKEN_TTL_SECONDS,
  maxTokens = MAX_SCOPED_TOKENS,
  ports = {},
    gateway,
} = {}) {
  const publicKey = assertPublicRsa2048(publicKeyPem);
  if (!Number.isSafeInteger(tokenTtlSeconds) || tokenTtlSeconds < 1 ||
      tokenTtlSeconds > MAX_TOKEN_TTL_SECONDS) throw new TypeError('invalid token lifetime');
  if (!Number.isSafeInteger(maxTokens) || maxTokens < 1 || maxTokens > MAX_SCOPED_TOKENS) {
    throw new TypeError('invalid token bound');
  }
  if (typeof now !== 'function') throw new TypeError('invalid clock');

  const scopedTokens = new Map();
  const counts = {checks: 0, allowed: 0, orders: 0, reports: 0};

  function cleanup() {
    const current = now();
    for (const [token, grant] of scopedTokens) {
      if (grant.expiresAt <= current) scopedTokens.delete(token);
    }
  }

  function issueScoped(service, path) {
    cleanup();
    if (scopedTokens.size >= maxTokens) return null;
    let token;
    do {
      token = crypto.randomBytes(32).toString('base64url');
    } while (scopedTokens.has(token));
    scopedTokens.set(token, Object.freeze({
      service,
      method: 'GET',
      path,
      expiresAt: now() + tokenTtlSeconds,
    }));
    return token;
  }

  function consumeScoped(service, method, path, token) {
    cleanup();
    const grant = scopedTokens.get(token);
    scopedTokens.delete(token);
    if (!grant || grant.service !== service || grant.method !== method || grant.path !== path ||
        grant.expiresAt <= now()) return false;
    counts.allowed += 1;
    return true;
  }

  function handleExtAuthz(req, res) {
    counts.checks += 1;
    const target = routeForHost(req.headers.host);
    const authorization = bearerValue(req, JWT_BEARER_PATTERN);
    if (req.method !== 'GET' || !target || !PATHS.has(req.url) ||
        !authorization || hasUnexpectedAuthHeader(req)) {
      return publicError(res, 403);
    }
    try {
      verifyJwt(authorization, publicKey, now());
    } catch {
      return publicError(res, 403);
    }
    const scoped = issueScoped(target.service, req.url);
    if (!scoped) return publicError(res, 503);
    res.writeHead(200, {
      authorization: 'Bearer ' + scoped,
      'cache-control': 'no-store',
      'content-length': '0',
    });
    res.end();
  }

  function handleBackend(service, req, res) {
    counts[service] += 1;
    const authorization = bearerValue(req);
    const expectedHost = service === 'orders' ? 'orders.demo.internal' : 'reports.demo.internal';
    const valid = req.method === 'GET' && req.headers.host === expectedHost && PATHS.has(req.url) && authorization &&
      !hasUnexpectedAuthHeader(req) && consumeScoped(service, req.method, req.url, authorization);
    if (!valid) return publicError(res, 403);
    const response = {status: 'ok', service, exchanged: true, path: '/status'};
    if (req.url === '/status?detail=1') response.detail = 1;
    if (gateway !== undefined) response.gateway = gateway;
    return json(res, 200, response);
  }

  function handleCounts(req, res) {
    if (req.method !== 'GET' || req.url !== '/counts') return publicError(res, 404);
    return json(res, 200, {...counts});
  }

  const servers = {
    extAuthz: makeServer(handleExtAuthz),
    orders: makeServer((req, res) => handleBackend('orders', req, res)),
    reports: makeServer((req, res) => handleBackend('reports', req, res)),
    counts: makeServer(handleCounts),
  };
  const listenPorts = {
    extAuthz: ports.extAuthz ?? EXT_AUTHZ_PORT,
    orders: ports.orders ?? ORDERS_PORT,
    reports: ports.reports ?? REPORTS_PORT,
    counts: ports.counts ?? COUNTS_PORT,
  };
  let cleanupTimer;

  async function listen() {
    const opened = [];
    try {
      for (const name of Object.keys(servers)) {
        await new Promise((resolve, reject) => {
          const server = servers[name];
          const onError = error => { server.off('listening', resolve); reject(error); };
          server.once('error', onError);
          server.listen({host: '127.0.0.1', port: listenPorts[name]}, () => {
            server.off('error', onError);
            resolve();
          });
        });
        opened.push(name);
      }
      cleanupTimer = setInterval(cleanup, 1_000);
      cleanupTimer.unref();
      return api;
    } catch (error) {
      await Promise.all(opened.map(name => closeServer(servers[name])));
      throw error;
    }
  }

  async function closeServer(server) {
    if (!server.listening) return;
    await new Promise(resolve => server.close(resolve));
  }

  async function close() {
    if (cleanupTimer) clearInterval(cleanupTimer);
    await Promise.all(Object.values(servers).map(closeServer));
    scopedTokens.clear();
  }

  function port(name) {
    const address = servers[name].address();
    return address && typeof address === 'object' ? address.port : undefined;
  }

  const api = Object.freeze({
    servers,
    listen,
    close,
    port,
    cleanup,
    tokenCount: () => scopedTokens.size,
    counts: () => ({...counts}),
  });
  return api;
}

async function start(publicKeyPath, options = {}) {
  if (typeof publicKeyPath !== 'string' || publicKeyPath.length === 0) {
    throw new TypeError('a workload public key path is required');
  }
  if (typeof options === 'string') {
    if (!Object.hasOwn(INSTANCE_PROFILES, options)) throw new TypeError('unknown service profile');
    options = INSTANCE_PROFILES[options];
  }
  if (options === null || typeof options !== 'object') throw new TypeError('invalid service options');
  let publicKeyPem;
  try {
    publicKeyPem = fs.readFileSync(publicKeyPath);
  } catch {
    throw new Error('workload public key could not be read');
  }
  const service = createService({...options, publicKeyPem});
  await service.listen();
  return service;
}

module.exports = {
  COUNTS_PORT,
  EXT_AUTHZ_PORT,
  INSTANCE_PROFILES,
  ORDERS_PORT,
  REPORTS_PORT,
  EXPECTED,
  VHOSTS,
  createService,
  start,
};

if (require.main === module) {
  const profile = process.argv[3];
  const options = profile === undefined ? {} : INSTANCE_PROFILES[profile];
  if (profile !== undefined && options === undefined) {
    process.stderr.write('services startup failed\n');
    process.exitCode = 1;
  } else {
    start(process.argv[2], options).catch(() => {
      process.stderr.write('services startup failed\n');
      process.exitCode = 1;
    });
  }
}
