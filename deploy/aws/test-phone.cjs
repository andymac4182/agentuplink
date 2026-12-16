// No network or credentials. Verify the portal contract with synthetic sessions.
'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const {Readable} = require('node:stream');
const {createTester} = require('./phone-server.cjs');

const domain = 'demo.example.test';
const targets = ['1', '2'].map(n => ({
  name: 'Fixture ' + n, device: n + '0000000-0000-4000-8000-000000000001',
  service: n + '0000000-0000-4000-8000-000000000002',
}));
const sample = {device: targets[1].device, service: targets[1].service, path: '/status?detail=1'};

function fixture() {
  let now = 10_000;
  const calls = [];
  const token = 'fixture.' + Buffer.from(JSON.stringify({exp: 610})).toString('base64url') + '.test';
  const auth = {authorization: 'Bearer ' + token};
  let wait;
  const app = createTester({
    domain, targets, assets: new Map(), now: () => now,
    dispatch: async (server, bearer, target, route) => {
      assert.equal(server, domain);
      calls.push({target, route});
      if (wait) await wait;
      return {status: bearer === token ? 200 : 401, elapsed_ms: 23, body: 'ok'};
    },
  });
  const send = (route, data, cookie = '', headers = {}) => new Promise(resolve => {
    const body = JSON.stringify(data ?? {});
    const req = Object.assign(Readable.from([Buffer.from(body)]), {
      headers: {host: domain, origin: 'https://' + domain, cookie, 'content-type': 'application/json',
        'content-length': String(Buffer.byteLength(body)), ...headers},
      url: '/api/' + route, method: data ? 'POST' : 'GET', socket: {remoteAddress: '127.0.0.1'},
    });
    const res = {
      headers: {},
      setHeader(k, v) { this.headers[k] = v; },
      writeHead(s, h) { this.status = s; Object.assign(this.headers, h); },
      end(raw) {
        assert(!raw.includes(token));
        assert.equal(this.headers['Cache-Control'], 'no-store');
        resolve({status: this.status, cookie: this.headers['Set-Cookie'],
          data: JSON.parse(raw || '{}')});
      },
    };
    app.handle(req, res);
  });
  return {send, auth, calls, advance: ms => { now += ms; }, wait: promise => { wait = promise; }};
}

test('only the paired phone can select a configured service and inspect its reply', async () => {
  const {send, auth, calls} = fixture();
  assert.equal((await send('run', sample)).status, 401);
  const pair = await send('pair', {});
  const cookie = pair.cookie.split(';')[0];
  assert.match(pair.cookie, /Secure; HttpOnly; SameSite=Strict/);
  assert.match(pair.data.code, /^[0-9]{4}-[0-9]{4}$/);
  assert.equal((await send('session', null, cookie)).data.code, pair.data.code);
  const request = {code: pair.data.code};
  assert.equal((await send('approve', request)).status, 403);
  assert.equal((await send('approve', request, '', auth)).status, 200);
  assert.equal((await send('approve', request, '', auth)).status, 403);
  assert.equal((await send('session')).data.state, 'signed_out');
  const session = (await send('session', null, cookie)).data;
  assert.deepEqual(session.targets, targets);
  assert(!session.code);
  for (const change of [{device: targets[0].device}, {path: '/other'}, {host: 'example.test'}]) {
    assert.equal((await send('run', {...sample, ...change}, cookie)).status, 400);
  }
  const reply = await send('run', sample, cookie);
  assert.deepEqual(reply.data, {status: 200, elapsed_ms: 23, body: 'ok'});
  assert.deepEqual(calls, [{target: targets[0], route: '/status'}, {target: targets[1], route: sample.path}]);
  assert.equal((await send('logout', {}, cookie)).data.state, 'signed_out');
  assert.equal((await send('run', sample, cookie)).status, 401);
});

test('origin, expiry and relay authorization are enforced before showing results', async () => {
  const {send, auth, advance} = fixture();
  assert.equal((await send('pair', {}, '', {origin:'https://elsewhere.example'})).status, 403);
  const pair = await send('pair', {});
  const request = {code: pair.data.code};
  assert.equal((await send('approve', request, '', {authorization:'Bearer invalid.fixture.test'})).status, 403);
  advance(180001);
  assert.equal((await send('approve', request, '', auth)).status, 403);
  const next = await send('pair', {});
  assert.equal((await send('approve', {code:next.data.code}, '', auth)).status, 200);
  const cookie = next.cookie.split(';')[0];
  assert.equal((await send('session', null, cookie)).data.expires_in, 420);
  advance(420000);
  assert.equal((await send('run', sample, cookie)).status, 401);
});

test('logout during approval cancels activation, parallel approvals do not dispatch twice', async () => {
  const {send, auth, wait, calls} = fixture();
  const pair = await send('pair', {});
  const cookie = pair.cookie.split(';')[0];
  let finish;
  wait(new Promise(resolve => { finish = resolve; }));
  const first = send('approve', {code:pair.data.code}, '', auth);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal((await send('approve', {code:pair.data.code}, '', auth)).status, 403);
  await send('logout', {}, cookie);
  finish();
  assert.equal((await first).status, 403);
  assert.equal(calls.length, 1);
  assert.equal((await send('session', null, cookie)).data.state, 'signed_out');
});

test('new pairings are bounded and a pending cookie reuses the same challenge', async () => {
  const {send, advance} = fixture();
  const pair = await send('pair', {});
  const cookie = pair.cookie.split(';')[0];
  assert.equal((await send('pair', {}, cookie)).data.code, pair.data.code);
  for (let i = 1; i < 8; i++) assert.equal((await send('pair', {})).status, 200);
  assert.equal((await send('pair', {})).status, 429);
  advance(60001);
  assert.equal((await send('pair', {})).status, 200);
});
