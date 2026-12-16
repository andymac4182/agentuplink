// Contract tests for the synthetic, local enrollment portal.  No network,
// deployment credentials or real certificates are used here.
'use strict';

const {test} = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const {Readable} = require('node:stream');
const {createTester} = require('./phone-server.cjs');

const domain = 'demo.example.test';
const edge = 'd1111111111111111111111111111111.cloudfront.net';
const service = '88888888-8888-4888-8888-888888888888';
const group = '77777777-7777-4777-8777-777777777777';
const localService = '99999999-9999-4999-8999-999999999999';
const password = 'synthetic-enrollment-password';
const salt = '00112233445566778899aabbccddeeff';
const verifier = crypto.scryptSync(password, Buffer.from(salt, 'hex'), 32).toString('hex');
const certificate = `-----BEGIN CERTIFICATE-----\n${Buffer.from('synthetic-certificate').toString('base64')}\n-----END CERTIFICATE-----\n`;

const targets = [
  {name: 'Hosted group', group, service},
  {name: 'Hosted A', device: '33333333-3333-4333-8333-333333333333', service},
  {name: 'Hosted B', device: '44444444-4444-4444-8444-444444444444', service},
  {name: 'Local client', device: '55555555-5555-4555-8555-555555555555', service: localService},
];

const UUID = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;
const invitationPattern = /^[0-9A-F]{24}$/;
const claimPattern = /^[0-9a-f]{64}$/;
const fingerprintPattern = /^[0-9A-F]{64}$/;

function fingerprintFor(device) {
  return crypto.createHash('sha256').update('fixture-fingerprint:' + device).digest('hex').toUpperCase();
}

function csrFor(device) {
  const body = Buffer.from('synthetic-csr:' + device).toString('base64');
  return `-----BEGIN CERTIFICATE REQUEST-----\n${body}\n-----END CERTIFICATE REQUEST-----\n`;
}

function isCsr(value) {
  return typeof value === 'string' &&
    /^-----BEGIN CERTIFICATE REQUEST-----\n[\s\S]+\n-----END CERTIFICATE REQUEST-----\n?$/.test(value);
}

function fixture({now = 1_700_000_000_000} = {}) {
  let clock = now;
  const issueCalls = [];
  const dispatchCalls = [];
  const app = createTester({
    domain,
    targets,
    assets: new Map(),
    now: () => clock,
    dispatch: async (server, bearer, target, route) => {
      dispatchCalls.push({
        server,
        route,
        bearerOk: bearer === 'synthetic',
        target: {...target},
      });
      return {status: 200, body: JSON.stringify({client: target.group ? 'group' : 'device', route})};
    },
    enrollment: {
      edge,
      service,
      group,
      salt,
      verifier,
      issue: async data => {
        const call = {
          kind: data?.kind,
          keys: Object.keys(data || {}).sort(),
          device: data?.device,
          name: data?.name,
          grouped: data?.grouped,
          fingerprint: data?.fingerprint,
          deadline: data?.deadline,
          csrEnvelope: isCsr(data?.csr),
        };
        issueCalls.push(call);
        switch (data?.kind) {
          case 'inventory':
            return {clients: []};
          case 'inspect':
            if (!isCsr(data.csr)) throw new Error('synthetic CSR envelope invalid');
            return {fingerprint: fingerprintFor(data.device)};
          case 'approve':
            if (!isCsr(data.csr)) throw new Error('synthetic CSR envelope invalid');
            return {certificate, expires_at: Math.floor(clock / 1000) + 1800};
          case 'revoke':
            return {ok: true};
          case 'token':
            return {token: 'synthetic'};
          default:
            throw new Error('unknown fixture issuance kind');
        }
      },
    },
  });

  const send = (route, data, options = {}) => new Promise(resolve => {
    const method = options.method || (data === undefined ? 'GET' : 'POST');
    const body = method === 'GET' ? '' : JSON.stringify(data ?? {});
    const headers = {host: domain};
    if (method === 'POST') {
      headers['content-type'] = 'application/json';
      headers['content-length'] = String(Buffer.byteLength(body));
    }
    if (options.browser !== false) headers.origin = options.origin || 'https://' + domain;
    if (options.cookie) headers.cookie = options.cookie;
    Object.assign(headers, options.headers || {});
    const req = Object.assign(Readable.from(body ? [Buffer.from(body)] : []), {
      headers,
      url: '/api/' + route,
      method,
      socket: {remoteAddress: options.remoteAddress || '127.0.0.1'},
    });
    const res = {
      headers: {},
      status: 0,
      writableEnded: false,
      destroyed: false,
      setHeader(key, value) { this.headers[key] = value; },
      writeHead(status, responseHeaders) {
        this.status = status;
        Object.assign(this.headers, responseHeaders || {});
      },
      end(raw) {
        this.writableEnded = true;
        const text = raw == null ? '' : Buffer.isBuffer(raw) ? raw.toString('utf8') : String(raw);
        let data = {};
        try { data = JSON.parse(text || '{}'); } catch { /* assertion below handles invalid JSON */ }
        resolve({
          status: this.status,
          data,
          cookie: this.headers['Set-Cookie'] || this.headers['set-cookie'],
          headers: this.headers,
        });
      },
    };
    app.handle(req, res);
  });

  return {
    send,
    issueCalls,
    dispatchCalls,
    now: () => clock,
    advance: milliseconds => { clock += milliseconds; },
  };
}

function assertSuccess(response) {
  assert.ok(response.status >= 200 && response.status < 300);
}

function assertFailure(response) {
  assert.ok(response.status >= 400);
}

function adminCookie(response) {
  assert.equal(typeof response.cookie, 'string');
  assert.ok(/^__Host-uplink-admin=[^;]+;/.test(response.cookie));
  assert.ok(/Path=\//.test(response.cookie));
  assert.ok(/Secure/.test(response.cookie));
  assert.ok(/HttpOnly/.test(response.cookie));
  assert.ok(/SameSite=Strict/.test(response.cookie));
  assert.equal(/Domain=/i.test(response.cookie), false);
  return response.cookie.split(';', 1)[0];
}

function assertReadyState(state) {
  assert.equal(state.state, 'ready');
  assert.equal(state.edge, edge);
  assert.equal(state.service, service);
  assert.equal(state.group, group);
  assert.equal(typeof state.csrf, 'string');
  assert.ok(state.csrf.length > 0);
  assert.ok(Number.isSafeInteger(state.expires_in));
  assert.ok(state.expires_in > 0);
  assert.ok(Array.isArray(state.clients));
  for (const client of state.clients) {
    const keys = Object.keys(client).sort();
    assert.ok(keys.every(key => ['device', 'name', 'grouped', 'phase', 'expires_at', 'code', 'fingerprint', 'claimed'].includes(key)));
    assert.ok(UUID.test(client.device));
    assert.equal(typeof client.name, 'string');
    assert.equal(typeof client.grouped, 'boolean');
    assert.equal(typeof client.phase, 'string');
    assert.ok(Number.isSafeInteger(client.expires_at));
    if (client.code !== undefined) assert.ok(/^[0-9A-F]{4}-[0-9A-F]{4}$/.test(client.code));
    if (client.fingerprint !== undefined) assert.ok(fingerprintPattern.test(client.fingerprint));
  }
}

function assertNoSensitiveState(state) {
  const encoded = JSON.stringify(state);
  assert.equal(encoded.includes(password), false);
  assert.equal(encoded.includes('synthetic'), false);
  assert.equal(encoded.includes('BEGIN CERTIFICATE'), false);
  assert.equal(encoded.includes('CERTIFICATE REQUEST'), false);
  assert.equal(encoded.includes('Bearer '), false);
}

function assertInvitation(response, fx) {
  assertSuccess(response);
  assert.deepEqual(Object.keys(response.data).sort(), ['device', 'expires_at', 'invitation']);
  assert.ok(UUID.test(response.data.device));
  assert.ok(invitationPattern.test(response.data.invitation) ||
    /^[0-9A-F]{4}(?:-[0-9A-F]{4}){5}$/.test(response.data.invitation));
  assert.ok(response.data.expires_at * 1000 > fx.now());
  return response.data.invitation.replaceAll('-', '');
}

function assertClaim(data, grouped) {
  assert.deepEqual(Object.keys(data).sort(), ['claim', 'device', 'edge', 'expires_at', 'group', 'service']);
  assert.ok(UUID.test(data.device));
  assert.ok(claimPattern.test(data.claim));
  assert.equal(data.group, grouped ? group : null);
  assert.equal(data.service, service);
  assert.equal(data.edge, edge);
  assert.ok(Number.isSafeInteger(data.expires_at));
}

function assertCertificate(value) {
  assert.equal(typeof value, 'string');
  assert.ok(/^-----BEGIN CERTIFICATE-----\n[\s\S]+\n-----END CERTIFICATE-----\n?$/.test(value));
}

async function login(fx) {
  const response = await fx.send('enroll/login', {password});
  assertSuccess(response);
  const cookie = adminCookie(response);
  assertReadyState(response.data);
  assertNoSensitiveState(response.data);
  return {cookie, csrf: response.data.csrf};
}

function adminSend(fx, session, route, data = {}, options = {}) {
  return fx.send('enroll/' + route, data, {
    ...options,
    cookie: options.cookie === undefined ? session.cookie : options.cookie,
    headers: {
      'x-enroll-csrf': session.csrf,
      ...(options.headers || {}),
    },
  });
}

test('enrollment state is signed out first, then exposes only bounded ready metadata', async () => {
  const fx = fixture();
  const signedOut = await fx.send('enroll/state', undefined, {browser: false});
  assertSuccess(signedOut);
  assert.deepEqual(signedOut.data, {state: 'signed_out'});

  assertFailure(await fx.send('enroll/login', {password}, {origin: 'https://other.example.test'}));
  assertFailure(await fx.send('enroll/login', {password, extra: true}));

  const session = await login(fx);
  assert.equal(fx.issueCalls.filter(call => call.kind === 'inventory').length, 1);
  const state = await fx.send('enroll/state', undefined, {cookie: session.cookie});
  assertSuccess(state);
  assertReadyState(state.data);
  assert.equal(state.data.clients.length, 0);
  assertNoSensitiveState(state.data);
});

test('browser administration and device pickup have separate headers and CSRF roles', async () => {
  const fx = fixture();
  const session = await login(fx);

  assertFailure(await fx.send('enroll/invite', {name: 'No session', grouped: false}));
  assertFailure(await fx.send('enroll/invite', {name: 'No CSRF', grouped: false}, {
    cookie: session.cookie,
    headers: {'x-enroll-csrf': 'wrong'},
  }));
  assertFailure(await adminSend(fx, session, 'invite', {
    name: 'Unexpected field', grouped: false, extra: true,
  }));

  const invitationResponse = await adminSend(fx, session, 'invite', {name: 'Device A', grouped: false});
  const invitation = assertInvitation(invitationResponse, fx);

  assertFailure(await fx.send('enroll/claim', {invitation}, {cookie: session.cookie}));
  assertFailure(await fx.send('enroll/claim', {invitation}, {
    browser: false,
    headers: {cookie: session.cookie},
  }));

  const claimResponse = await fx.send('enroll/claim', {invitation}, {browser: false});
  assertSuccess(claimResponse);
  assertClaim(claimResponse.data, false);
  const consumed = await fx.send('enroll/state', undefined, {cookie: session.cookie});
  assert.equal(consumed.data.clients[0].claimed, true);
  assert.equal(consumed.data.clients[0].claim, undefined);
  assert.equal(consumed.data.clients[0].invitation, undefined);

  assertFailure(await fx.send('enroll/submit', {claim: claimResponse.data.claim, csr: csrFor(claimResponse.data.device)}));
  assertFailure(await fx.send('enroll/submit', {
    claim: claimResponse.data.claim,
    csr: csrFor(claimResponse.data.device),
    extra: true,
  }, {browser: false}));
  const submit = await fx.send('enroll/submit', {
    claim: claimResponse.data.claim,
    csr: csrFor(claimResponse.data.device),
  }, {browser: false});
  assertSuccess(submit);
  assert.deepEqual(submit.data, {ok: true});

  assertFailure(await fx.send('enroll/collect', {claim: claimResponse.data.claim}));
  const collect = await fx.send('enroll/collect', {claim: claimResponse.data.claim}, {browser: false});
  assertSuccess(collect);
  assert.equal(typeof collect.data.phase, 'string');
  assert.equal(collect.data.certificate, undefined);
});

test('direct enrollment validates CSR and fingerprint, issues a certificate, tests the fixed route, and revokes', async () => {
  const fx = fixture();
  const session = await login(fx);
  const invitationResponse = await adminSend(fx, session, 'invite', {
    name: 'Direct client', grouped: false,
  });
  const invitation = assertInvitation(invitationResponse, fx);
  const invitationExpiry = invitationResponse.data.expires_at;
  const claim = await fx.send('enroll/claim', {invitation}, {browser: false});
  assertSuccess(claim);
  assertClaim(claim.data, false);
  const csr = csrFor(claim.data.device);

  assertSuccess(await fx.send('enroll/submit', {claim: claim.data.claim, csr}, {browser: false}));
  const pending = await fx.send('enroll/state', undefined, {cookie: session.cookie});
  assertSuccess(pending);
  assertReadyState(pending.data);
  assert.equal(pending.data.clients.length, 1);
  assert.equal(pending.data.clients[0].device, claim.data.device);
  assert.equal(pending.data.clients[0].phase, 'pending');
  assert.ok(fingerprintPattern.test(pending.data.clients[0].fingerprint));
  assertNoSensitiveState(pending.data);

  assertFailure(await adminSend(fx, session, 'approve', {
    device: claim.data.device,
    fingerprint: 'A'.repeat(64),
  }));
  const fingerprint = fingerprintFor(claim.data.device);
  const approved = await adminSend(fx, session, 'approve', {
    device: claim.data.device,
    fingerprint,
  });
  assertSuccess(approved);
  assert.deepEqual(approved.data, {ok: true});

  const collected = await fx.send('enroll/collect', {claim: claim.data.claim}, {browser: false});
  assertSuccess(collected);
  assert.equal(collected.data.phase, 'active');
  assertCertificate(collected.data.certificate);

  const testReply = await adminSend(fx, session, 'test', {device: claim.data.device});
  assertSuccess(testReply);
  assert.equal(fx.dispatchCalls.length, 1);
  assert.equal(fx.dispatchCalls[0].server, domain);
  assert.equal(fx.dispatchCalls[0].route, '/status?detail=1');
  assert.equal(fx.dispatchCalls[0].bearerOk, true);
  assert.deepEqual(fx.dispatchCalls[0].target, {device: claim.data.device, service});

  const revoked = await adminSend(fx, session, 'revoke', {device: claim.data.device});
  assertSuccess(revoked);
  assert.deepEqual(revoked.data, {ok: true});
  assertFailure(await adminSend(fx, session, 'test', {device: claim.data.device}));
  assert.equal(fx.dispatchCalls.length, 1);
  const afterRevoke = await fx.send('enroll/collect', {claim: claim.data.claim}, {browser: false});
  assertSuccess(afterRevoke);
  assert.notEqual(afterRevoke.data.phase, 'active');
  assert.equal(afterRevoke.data.certificate, undefined);

  const calls = fx.issueCalls;
  assert.deepEqual(calls.find(call => call.kind === 'inventory').keys, ['kind']);
  assert.deepEqual(calls.find(call => call.kind === 'inspect').keys, ['csr', 'device', 'kind']);
  assert.deepEqual(calls.find(call => call.kind === 'approve').keys,
    ['csr', 'deadline', 'device', 'fingerprint', 'grouped', 'kind', 'name']);
  assert.equal(calls.find(call => call.kind === 'approve').deadline, invitationExpiry);
  assert.deepEqual(calls.find(call => call.kind === 'revoke').keys, ['device', 'kind']);
  assert.ok(calls.find(call => call.kind === 'inspect').csrEnvelope);
  assert.ok(calls.find(call => call.kind === 'approve').csrEnvelope);
});

test('group enrollment admits only the group selector and a configured active group', async () => {
  const fx = fixture();
  const session = await login(fx);
  const invitation = assertInvitation(await adminSend(fx, session, 'invite', {
    name: 'Shared group', grouped: true,
  }), fx);
  const claim = await fx.send('enroll/claim', {invitation}, {browser: false});
  assertSuccess(claim);
  assertClaim(claim.data, true);
  const csr = csrFor(claim.data.device);
  assertSuccess(await fx.send('enroll/submit', {claim: claim.data.claim, csr}, {browser: false}));
  assertSuccess(await adminSend(fx, session, 'approve', {
    device: claim.data.device,
    fingerprint: fingerprintFor(claim.data.device),
  }));

  const groupReply = await adminSend(fx, session, 'test', {group});
  assertSuccess(groupReply);
  assert.equal(fx.dispatchCalls.length, 1);
  assert.deepEqual(fx.dispatchCalls[0].target, {group, service});
  assert.equal(fx.dispatchCalls[0].route, '/status?detail=1');

  const before = fx.dispatchCalls.length;
  const invalid = [
    {device: targets[1].device},
    {group, device: targets[1].device},
    {group: '00000000-0000-4000-8000-000000000001'},
    {group, extra: true},
    {group, service},
    {group, path: '/other'},
    {device: targets[3].device},
  ];
  for (const request of invalid) assertFailure(await adminSend(fx, session, 'test', request));
  assert.equal(fx.dispatchCalls.length, before);

  assertSuccess(await adminSend(fx, session, 'revoke', {device: claim.data.device}));
  assertFailure(await adminSend(fx, session, 'test', {group}));
  assert.equal(fx.dispatchCalls.length, before);
});

test('invitations are single-use under concurrent claims and expire without a backend call', async () => {
  const fx = fixture();
  const session = await login(fx);
  const invitationResponse = await adminSend(fx, session, 'invite', {
    name: 'Concurrent client', grouped: false,
  });
  const invitation = assertInvitation(invitationResponse, fx);
  const claims = await Promise.all([
    fx.send('enroll/claim', {invitation}, {browser: false}),
    fx.send('enroll/claim', {invitation}, {browser: false}),
  ]);
  assert.equal(claims.filter(response => response.status >= 200 && response.status < 300).length, 1);
  assert.equal(claims.filter(response => response.status >= 400).length, 1);
  const winner = claims.find(response => response.status >= 200 && response.status < 300);
  assertClaim(winner.data, false);

  const expiring = fixture();
  const expiringSession = await login(expiring);
  const expiringInvitation = assertInvitation(await adminSend(expiring, expiringSession, 'invite', {
    name: 'Expiring client', grouped: false,
  }), expiring);
  expiring.advance(10 * 60_000 + 1);
  assertFailure(await expiring.send('enroll/claim', {invitation: expiringInvitation}, {browser: false}));
  assert.equal(expiring.dispatchCalls.length, 0);
});

test('approval is fail-closed, denial is terminal, and expiry prevents issuance', async () => {
  const fx = fixture();
  const session = await login(fx);
  const invitation = assertInvitation(await adminSend(fx, session, 'invite', {
    name: 'Denied client', grouped: false,
  }), fx);
  const claim = await fx.send('enroll/claim', {invitation}, {browser: false});
  assertSuccess(claim);
  const csr = csrFor(claim.data.device);

  assertFailure(await adminSend(fx, session, 'approve', {
    device: claim.data.device,
    fingerprint: fingerprintFor(claim.data.device),
  }));
  assertSuccess(await fx.send('enroll/submit', {claim: claim.data.claim, csr}, {browser: false}));
  assertFailure(await adminSend(fx, session, 'approve', {
    device: claim.data.device,
    fingerprint: 'B'.repeat(64),
  }));
  assertSuccess(await adminSend(fx, session, 'deny', {device: claim.data.device}));
  const denied = await fx.send('enroll/collect', {claim: claim.data.claim}, {browser: false});
  assertSuccess(denied);
  assert.equal(denied.data.phase, 'denied');
  assert.equal(denied.data.certificate, undefined);
  assertFailure(await adminSend(fx, session, 'test', {device: claim.data.device}));
  assert.equal(fx.issueCalls.some(call => call.kind === 'approve'), false);

  const expiring = fixture();
  const expiringSession = await login(expiring);
  const expiringInvitation = assertInvitation(await adminSend(expiring, expiringSession, 'invite', {
    name: 'Pending expiry', grouped: false,
  }), expiring);
  const expiringClaim = await expiring.send('enroll/claim', {invitation: expiringInvitation}, {browser: false});
  assertSuccess(expiringClaim);
  assertSuccess(await expiring.send('enroll/submit', {
    claim: expiringClaim.data.claim,
    csr: csrFor(expiringClaim.data.device),
  }, {browser: false}));
  expiring.advance(10 * 60_000 + 1);
  assertFailure(await adminSend(expiring, expiringSession, 'approve', {
    device: expiringClaim.data.device,
    fingerprint: fingerprintFor(expiringClaim.data.device),
  }));
  assert.equal(expiring.issueCalls.some(call => call.kind === 'approve'), false);
});

test('logout requires CSRF and repeated failed logins are rate-limited without leaking credentials', async () => {
  const fx = fixture();
  const session = await login(fx);
  assertFailure(await fx.send('enroll/logout', {}, {
    cookie: session.cookie,
    headers: {'x-enroll-csrf': 'wrong'},
  }));
  const logout = await adminSend(fx, session, 'logout', {});
  assertSuccess(logout);
  assert.deepEqual(logout.data, {ok: true});
  const signedOut = await fx.send('enroll/state', undefined, {cookie: session.cookie});
  assertSuccess(signedOut);
  assert.deepEqual(signedOut.data, {state: 'signed_out'});
  assertFailure(await fx.send('enroll/invite', {name: 'No session', grouped: false}));

  const limited = fixture();
  const statuses = [];
  for (let index = 0; index < 9; index++) {
    const response = await limited.send('enroll/login', {password: 'wrong-fixture-password'});
    statuses.push(response.status);
    assertFailure(response);
  }
  assert.ok(statuses.some(status => status === 429));
});
