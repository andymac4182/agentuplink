// Offline contract tests for services.cjs.  The only network traffic is to
// ephemeral loopback listeners owned by the test process.
'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const {after, before, test} = require('node:test');

const {
  EXPECTED,
  INSTANCE_PROFILES,
  createService,
} = require('./services.cjs');

const {privateKey, publicKey} = crypto.generateKeyPairSync('rsa', {modulusLength: 2048});
const publicKeyPem = publicKey.export({type: 'spki', format: 'pem'}).toString();
const opaqueAuthorization = /^Bearer [A-Za-z0-9_-]{32,256}$/u;
const countKeys = ['allowed', 'checks', 'orders', 'reports'];
let clock;
let service;
let ports;

function encode(value) {
  return Buffer.from(JSON.stringify(value)).toString('base64url');
}

function jwt({header = {}, claims = {}, omit = []} = {}) {
  const now = clock;
  const tokenHeader = {alg: 'RS256', typ: 'JWT', kid: 'ci-demo', ...header};
  const tokenClaims = {
    iss: EXPECTED.issuer,
    aud: EXPECTED.audience,
    sub: EXPECTED.subject,
    iat: now,
    nbf: now,
    exp: now + 60,
    ...claims,
  };
  for (const field of omit) delete tokenClaims[field];
  const encodedHeader = encode(tokenHeader);
  const encodedClaims = encode(tokenClaims);
  const signed = encodedHeader + '.' + encodedClaims;
  const signature = crypto.sign('RSA-SHA256', Buffer.from(signed), privateKey).toString('base64url');
  return signed + '.' + signature;
}

function tamper(token) {
  const parts = token.split('.');
  const last = parts[2];
  parts[2] = (last[0] === 'A' ? 'B' : 'A') + last.slice(1);
  return parts.join('.');
}

function request(port, {method = 'GET', host, path = '/', headers = {}, body} = {}) {
  return new Promise((resolve, reject) => {
    const requestHeaders = {...headers};
    if (host !== undefined) requestHeaders.host = host;
    const req = http.request({
      hostname: '127.0.0.1',
      port,
      method,
      path,
      headers: requestHeaders,
      agent: false,
    }, response => {
      const chunks = [];
      let length = 0;
      response.on('data', chunk => {
        length += chunk.length;
        if (length <= 1 << 20) chunks.push(chunk);
      });
      response.on('end', () => resolve({
        status: response.statusCode,
        headers: response.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      }));
    });
    req.once('error', reject);
    if (body !== undefined) req.end(body);
    else req.end();
  });
}

function parseJson(response) {
  return JSON.parse(response.body);
}

function assertCountsShape(value) {
  assert.deepEqual(Object.keys(value).sort(), countKeys);
  for (const key of countKeys) assert.ok(Number.isSafeInteger(value[key]));
}

async function counts() {
  const response = await request(ports.counts, {host: 'counts.demo.internal', path: '/counts'});
  assert.equal(response.status, 200);
  const value = parseJson(response);
  assertCountsShape(value);
  return value;
}

async function exchange(host, path = '/status?detail=1', headers = {}) {
  return request(ports.extAuthz, {
    host,
    path,
    headers: {authorization: 'Bearer ' + jwt(), ...headers},
  });
}

function scopedHeader(response) {
  assert.equal(typeof response.headers.authorization, 'string');
  assert.ok(opaqueAuthorization.test(response.headers.authorization));
  return response.headers.authorization;
}

function appPorts(instance) {
  return {
    extAuthz: instance.port('extAuthz'),
    orders: instance.port('orders'),
    reports: instance.port('reports'),
    counts: instance.port('counts'),
  };
}

before(async () => {
  clock = Math.floor(Date.now() / 1000);
  service = createService({
    publicKeyPem,
    now: () => clock,
    tokenTtlSeconds: 5,
    ports: {extAuthz: 0, orders: 0, reports: 0, counts: 0},
  });
  await service.listen();
  ports = appPorts(service);
  for (const value of Object.values(ports)) assert.ok(Number.isInteger(value) && value > 0);
  for (const server of Object.values(service.servers)) {
    assert.equal(server.address().address, '127.0.0.1');
  }
});

after(async () => {
  await service.close();
});

test('exchanges a fresh CI JWT into a service-scoped token for both vhosts', async () => {
  const beforeCounts = await counts();
  const ordersAuth = await exchange('orders.demo.internal', '/status?detail=1');
  assert.equal(ordersAuth.status, 200);
  const ordersToken = scopedHeader(ordersAuth);
  assert.equal(ordersAuth.body, '');

  const orders = await request(ports.orders, {
    host: 'orders.demo.internal',
    path: '/status?detail=1',
    headers: {authorization: ordersToken},
  });
  assert.equal(orders.status, 200);
  assert.deepEqual(parseJson(orders), {
    status: 'ok', service: 'orders', exchanged: true, path: '/status', detail: 1,
  });
  assert.equal(orders.body.includes(ordersToken), false);
  assert.equal(service.tokenCount(), 0);

  const reportsAuth = await exchange('reports.demo.internal', '/status');
  assert.equal(reportsAuth.status, 200);
  const reportsToken = scopedHeader(reportsAuth);
  assert.equal(reportsToken === ordersToken, false);
  const reports = await request(ports.reports, {
    host: 'reports.demo.internal',
    path: '/status',
    headers: {authorization: reportsToken},
  });
  assert.equal(reports.status, 200);
  assert.deepEqual(parseJson(reports), {
    status: 'ok', service: 'reports', exchanged: true, path: '/status',
  });
  assert.equal(Object.hasOwn(parseJson(reports), 'detail'), false);
  assert.equal(reports.body.includes(reportsToken), false);

  const afterCounts = await counts();
  assert.equal(afterCounts.checks - beforeCounts.checks, 2);
  assert.equal(afterCounts.allowed - beforeCounts.allowed, 2);
  assert.equal(afterCounts.orders - beforeCounts.orders, 1);
  assert.equal(afterCounts.reports - beforeCounts.reports, 1);
});

test('JWT claims, signature, vhosts, routes and authentication headers fail closed before dispatch', async () => {
  const beforeCounts = await counts();
  const cases = [
    {host: 'unknown.demo.internal', path: '/status'},
    {host: 'orders.demo.internal', path: '/status?detail=2'},
    {host: 'orders.demo.internal', path: '/other'},
    {host: 'orders.demo.internal', method: 'POST', path: '/status'},
    {host: 'orders.demo.internal', token: jwt({header: {alg: 'HS256'}})},
    {host: 'orders.demo.internal', token: jwt({header: {typ: 'at+jwt'}})},
    {host: 'orders.demo.internal', token: jwt({header: {kid: 'other'}})},
    {host: 'orders.demo.internal', token: jwt({claims: {iss: 'https://other.invalid'}})},
    {host: 'orders.demo.internal', token: jwt({claims: {aud: 'other-audience'}})},
    {host: 'orders.demo.internal', token: jwt({claims: {sub: 'repo:other/project'}})},
    {host: 'orders.demo.internal', token: jwt({claims: {iat: clock - 181, nbf: clock - 181, exp: clock + 20}})},
    {host: 'orders.demo.internal', token: jwt({claims: {nbf: clock + 1}})},
    {host: 'orders.demo.internal', token: jwt({claims: {exp: clock + 181}})},
    {host: 'orders.demo.internal', token: tamper(jwt())},
    {host: 'orders.demo.internal', token: 'not-a-jwt'},
    {host: 'orders.demo.internal', noAuthorization: true},
    {host: 'orders.demo.internal', headers: {'x-api-key': 'fixture'}},
    {host: 'orders.demo.internal', headers: {'x-other-auth': 'fixture'}},
    {host: 'orders.demo.internal', headers: {'proxy-authorization': 'Bearer fixture'}},
    {host: 'orders.demo.internal', headers: {cookie: 'session=fixture'}},
  ];
  for (const item of cases) {
    const headers = {...(item.headers || {})};
    if (item.token !== undefined) headers.authorization = 'Bearer ' + item.token;
    else if (!item.noAuthorization && !Object.hasOwn(headers, 'authorization')) {
      headers.authorization = 'Bearer ' + jwt();
    }
    const response = await request(ports.extAuthz, {
      method: item.method || 'GET',
      host: item.host,
      path: item.path || '/status',
      headers,
    });
    assert.equal(response.status, 403);
    assert.equal(typeof response.headers.authorization, 'undefined');
    assert.equal(response.body, '');
  }
  const afterCounts = await counts();
  assert.equal(afterCounts.checks - beforeCounts.checks, cases.length);
  assert.equal(afterCounts.allowed, beforeCounts.allowed);
  assert.equal(afterCounts.orders, beforeCounts.orders);
  assert.equal(afterCounts.reports, beforeCounts.reports);

  const duplicate = await request(ports.extAuthz, {
    host: 'orders.demo.internal',
    path: '/status',
    headers: {authorization: ['Bearer ' + jwt(), 'Bearer ' + jwt()]},
  });
  assert.equal(duplicate.status, 403);
  assert.equal(typeof duplicate.headers.authorization, 'undefined');

  const noIssuance = await request(ports.extAuthz, {
    host: 'orders.demo.internal', path: '/issue', method: 'GET',
    headers: {authorization: 'Bearer ' + jwt()},
  });
  assert.equal(noIssuance.status, 403);
});

test('opaque credentials are one-use, service-scoped and never accept the upstream JWT', async () => {
  const beforeCounts = await counts();
  const ciToken = jwt();
  const issued = await request(ports.extAuthz, {
    host: 'orders.demo.internal', path: '/status',
    headers: {authorization: 'Bearer ' + ciToken},
  });
  assert.equal(issued.status, 200);
  const scoped = scopedHeader(issued);

  const unchanged = await request(ports.orders, {
    host: 'orders.demo.internal', path: '/status',
    headers: {authorization: 'Bearer ' + ciToken},
  });
  assert.equal(unchanged.status, 403);

  const wrongService = await request(ports.reports, {
    host: 'reports.demo.internal', path: '/status', headers: {authorization: scoped},
  });
  assert.equal(wrongService.status, 403);
  const replay = await request(ports.orders, {
    host: 'orders.demo.internal', path: '/status', headers: {authorization: scoped},
  });
  assert.equal(replay.status, 403);

  const validReports = await exchange('reports.demo.internal', '/status');
  assert.equal(validReports.status, 200);
  const validReportsToken = scopedHeader(validReports);
  const reports = await request(ports.reports, {
    host: 'reports.demo.internal', path: '/status', headers: {authorization: validReportsToken},
  });
  assert.equal(reports.status, 200);
  assert.equal(reports.body.includes(validReportsToken), false);

  const afterCounts = await counts();
  assert.equal(afterCounts.checks - beforeCounts.checks, 2);
  assert.equal(afterCounts.allowed - beforeCounts.allowed, 1);
  assert.equal(afterCounts.orders - beforeCounts.orders, 2);
  assert.equal(afterCounts.reports - beforeCounts.reports, 2);
});

test('short-lived grants expire and token storage remains bounded', async () => {
  const issued = await exchange('orders.demo.internal', '/status');
  assert.equal(issued.status, 200);
  const token = scopedHeader(issued);
  assert.equal(service.tokenCount(), 1);
  clock += 6;
  service.cleanup();
  assert.equal(service.tokenCount(), 0);
  const expired = await request(ports.orders, {
    host: 'orders.demo.internal', path: '/status', headers: {authorization: token},
  });
  assert.equal(expired.status, 403);

  const bounded = createService({
    publicKeyPem,
    now: () => clock,
    tokenTtlSeconds: 30,
    maxTokens: 1,
    ports: {extAuthz: 0, orders: 0, reports: 0, counts: 0},
  });
  await bounded.listen();
  try {
    const first = await request(bounded.port('extAuthz'), {
      host: 'orders.demo.internal', path: '/status', headers: {authorization: 'Bearer ' + jwt()},
    });
    assert.equal(first.status, 200);
    const second = await request(bounded.port('extAuthz'), {
      host: 'orders.demo.internal', path: '/status', headers: {authorization: 'Bearer ' + jwt()},
    });
    assert.equal(second.status, 503);
  } finally {
    await bounded.close();
  }
});

test('numbered profiles isolate ports and gateway labels, and bind every token to its host', async () => {
  assert.equal(INSTANCE_PROFILES['1'].gateway, 'Envoy 1');
  assert.equal(INSTANCE_PROFILES['2'].gateway, 'Envoy 2');
  assert.equal(INSTANCE_PROFILES['1'].ports.extAuthz, 9191);
  assert.equal(INSTANCE_PROFILES['2'].ports.extAuthz, 9291);
  const first = createService({
    publicKeyPem,
    now: () => clock,
    gateway: 'Envoy 1',
    ports: {extAuthz: 0, orders: 0, reports: 0, counts: 0},
  });
  const second = createService({
    publicKeyPem,
    now: () => clock,
    gateway: 'Envoy 2',
    ports: {extAuthz: 0, orders: 0, reports: 0, counts: 0},
  });
  await Promise.all([first.listen(), second.listen()]);
  const firstPorts = appPorts(first);
  const secondPorts = appPorts(second);
  try {
    const firstAuth = await request(firstPorts.extAuthz, {
      host: 'orders.demo.internal', path: '/status?detail=1',
      headers: {authorization: 'Bearer ' + jwt()},
    });
    const firstToken = scopedHeader(firstAuth);
    const secondAuth = await request(secondPorts.extAuthz, {
      host: 'orders.demo.internal', path: '/status?detail=1',
      headers: {authorization: 'Bearer ' + jwt()},
    });
    const secondToken = scopedHeader(secondAuth);
    assert.equal(firstToken === secondToken, false);

    const firstResponse = await request(firstPorts.orders, {
      host: 'orders.demo.internal', path: '/status?detail=1',
      headers: {authorization: firstToken},
    });
    assert.equal(firstResponse.status, 200);
    assert.deepEqual(parseJson(firstResponse), {
      status: 'ok', service: 'orders', exchanged: true, path: '/status', detail: 1, gateway: 'Envoy 1',
    });
    assert.equal(firstResponse.body.includes(firstToken), false);

    const secondResponse = await request(secondPorts.orders, {
      host: 'orders.demo.internal', path: '/status?detail=1',
      headers: {authorization: secondToken},
    });
    assert.equal(secondResponse.status, 200);
    assert.deepEqual(parseJson(secondResponse), {
      status: 'ok', service: 'orders', exchanged: true, path: '/status', detail: 1, gateway: 'Envoy 2',
    });
    assert.equal(secondResponse.body.includes(secondToken), false);

    const wrongHost = await request(firstPorts.orders, {
      host: 'reports.demo.internal', path: '/status', headers: {authorization: firstToken},
    });
    assert.equal(wrongHost.status, 403);
    assert.equal(wrongHost.body.includes(firstToken), false);

    const selectors = ['x-exit-node-id', 'x-exit-node-group-id', 'x-service-id'];
    for (const selector of selectors) {
      const response = await request(firstPorts.extAuthz, {
        host: 'orders.demo.internal', path: '/status',
        headers: {authorization: 'Bearer ' + jwt(), [selector]: 'synthetic-selector'},
      });
      assert.equal(response.status, 403);
      assert.equal(response.body, '');
    }

    const selectorAuth = await request(firstPorts.extAuthz, {
      host: 'orders.demo.internal', path: '/status',
      headers: {authorization: 'Bearer ' + jwt()},
    });
    const selectorToken = scopedHeader(selectorAuth);
    const backendSelector = await request(firstPorts.orders, {
      host: 'orders.demo.internal', path: '/status',
      headers: {authorization: selectorToken, 'x-service-id': 'synthetic-selector'},
    });
    assert.equal(backendSelector.status, 403);

    const firstCountsResponse = await request(firstPorts.counts, {
      host: 'counts.demo.internal', path: '/counts',
    });
    const secondCountsResponse = await request(secondPorts.counts, {
      host: 'counts.demo.internal', path: '/counts',
    });
    const firstCounts = parseJson(firstCountsResponse);
    const secondCounts = parseJson(secondCountsResponse);
    assertCountsShape(firstCounts);
    assertCountsShape(secondCounts);
    assert.equal(secondCounts.checks, 1);
    assert.equal(secondCounts.allowed, 1);
    assert.equal(secondCounts.orders, 1);
    assert.equal(secondCounts.reports, 0);
    assert.ok(firstCounts.checks >= 5);
    assert.ok(firstCounts.orders >= 3);
    assert.equal(firstCounts.reports, 0);
  } finally {
    await Promise.all([first.close(), second.close()]);
  }
});
