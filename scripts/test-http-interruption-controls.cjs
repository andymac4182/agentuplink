// SWITCHYARD-11A. One wave per case, 32 calls in total. Run only the Node
// caller and origin. A local TCP reset has no relay status or execution proof.
'use strict';
const assert = require('node:assert/strict');
const {randomUUID} = require('node:crypto');
const http = require('node:http');
const https = require('node:https');
const {once} = require('node:events');
const {test} = require('node:test');
const {runStep} = require('./http-load.cjs');
const {createOrigin} = require('./http-load-origin.cjs');
const metrics = require('./http-load-metrics.cjs');

// Wait for every connection decision before completing any upload. Otherwise
// a fast response can free a slot before the last caller reaches the server.
function holdUploads(server, width) {
  const pending = new Map();
  const admitted = [];
  let decisions = 0;
  function decided() {
    if (++decisions === width) {
      for (const path of admitted) pending.get(path)();
    }
  }
  server.on('drop', decided);
  server.on('request', req => {
    admitted.push(req.url);
    decided();
  });
  return (client, path) => {
    const end = client.end.bind(client);
    client.end = body => {
      pending.set(path, () => end(body));
      client.flushHeaders();
      return client;
    };
  };
}

async function control(t, {width = 1, cap, mode}) {
  const download = mode === 'pause';
  const origin = createOrigin({
    label:'a', uploadBytes:download ? 0 : 65536, downloadBytes:download ? 4194304 : 65536,
    delayMs:0, close:true, pathTiming:true,
  });
  const {server} = origin;
  assert.equal(server.maxConnections, 256);
  if (cap !== undefined) server.maxConnections = cap;
  const hold = width > 1 && holdUploads(server, width);
  let drains = 0, aliveBeforeDeadline = false;
  if (mode === 'deadline') t.mock.timers.enable({apis:['setTimeout']});
  server.on('request', (_, res) => {
    res.on('drain', () => ++drains);
    if (mode === 'truncate' || mode === 'corrupt') {
      // Keep the declared length and receipt intact. Change only the last
      // write, after the origin has checked the complete upload.
      const end = res.end.bind(res);
      res.end = body => {
        if (mode === 'truncate') return end(body.subarray(0, -1));
        const changed = Buffer.from(body);
        changed[changed.length - 1] ^= 1;
        return end(changed);
      };
    }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => { if (server.listening) return server.shutdown(); });
  const {port} = server.address();
  // As in test-http-load.cjs, replace the relay hop and its metrics only.
  // Pass no caller identity, authorization or routing headers to the origin.
  t.mock.method(metrics, 'sample', async () => ({}));
  t.mock.method(metrics, 'summarize', () => ({sampled:{ready:{min:1}, deviceSessions:{min:2}}}));
  let resets = 0, heads = 0;
  t.mock.method(https, 'request', ({method, path, headers}) => {
    const client = http.request({
      host:'127.0.0.1', port, method, path, agent:false, signal:t.signal,
      headers:download ? {} : {'content-length':headers['content-length']},
    });
    client.on('error', err => { if (err.code === 'ECONNRESET') ++resets; });
    client.on('response', res => {
      ++heads;
      if (mode === 'deadline') {
        // Advance only the caller's timer before it can consume the body.
        t.mock.timers.tick(29999);
        aliveBeforeDeadline = !client.destroyed;
        t.mock.timers.tick(1);
      }
      if (download) {
        res.pause();
        setImmediate(() => res.resume());
      }
    });
    if (hold) hold(client, path);
    return client;
  });
  const step = await runStep({
    target:'local', selector:'a', id:randomUUID(), service:randomUUID(), bearer:'synthetic-only',
    port, metricsPort:port, ca:'-----BEGIN CERTIFICATE-----', connection:'fresh',
    profile:download ? 'download' : 'medium', phase:0, pathTiming:true,
    concurrency:width, requests:width, warmup:0, seconds:0, rate:0,
  });
  const {phases, responseCounters, invalid, rejected, aborted} = await server.shutdown();
  const {received, unique, duplicates, connections} = phases[0];
  const [queued, finished, beforeHead, afterHead] = responseCounters.phases[0];
  const drops = responseCounters.droppedConnections;
  const {attempted, peakInFlight, ok, failed, unknownPosts, errors} = step;
  t.diagnostic(JSON.stringify({attempted, peakInFlight, ok, failed, errors, unknownPosts,
    resets, heads, drops, received, unique, duplicates, queued, finished, beforeHead, afterHead, drains}));
  assert.deepEqual([attempted, peakInFlight, ok + failed], [width, width, width]);
  assert.equal(unknownPosts, download ? 0 : failed);
  assert.deepEqual([invalid, rejected, aborted, duplicates, beforeHead, afterHead], [0, 0, 0, 0, 0, 0]);
  const accepted = Math.min(width, server.maxConnections);
  assert.deepEqual([received, unique, connections, queued, finished], Array(5).fill(accepted));
  assert.equal(drops, width - accepted);
  assert.equal(resets, drops);
  assert.equal(heads, accepted);
  if (mode === 'deadline') assert.ok(aliveBeforeDeadline);
  if (download) assert.ok(drains > 0, 'the service must resume after backpressure');
  return {ok, failed, errors};
}

// The parent starts exactly one wave at a time. Check identities before
// sending, even when a retry would fail before reaching the origin.
function smokeLedger(phase, id) {
  if (!Number.isInteger(phase) || phase < 0 || phase > 2) throw Error('smoke phase');
  const width = phase === 2 ? 1 : 8;
  const paths = Array.from({length:width}, (_, i) => '/load/' + phase + '/' + i + '?upload=65536&download=65536');
  const calls = [], receipts = [], incoming = new Set();
  function start({method, path, headers, host, agent}) {
    const index = paths.indexOf(path);
    if (method !== 'POST' || host !== '127.0.0.1' || agent !== false ||
        headers['x-exit-node-id'] !== id || index < 0 || calls.some(c => c.index === index)) {
      throw Error('unexpected or repeated smoke call');
    }
    const call = {index};
    calls.push(call);
    return call;
  }
  function accept({method, url}) {
    const index = paths.indexOf(url);
    if (method !== 'POST' || index < 0 || !calls.some(c => c.index === index) || incoming.has(index)) {
      throw Error('unexpected or repeated origin request');
    }
    incoming.add(index);
    return index;
  }
  return {width, calls, receipts, start, accept};
}

function observeResponse(call, res) {
  if (call.status !== undefined) throw Error('duplicate smoke response');
  call.status = res.statusCode;
  if (call.status === 200) return; // runStep checks the full indexed receipt and body.
  let text = '';
  res.on('data', chunk => {
    if (text.length + chunk.length > 8192) throw Error('oversize smoke error');
    text += chunk.toString();
  });
  res.once('end', () => {
    let error;
    try { error = JSON.parse(text).error; } catch {}
    if (call.status !== 502 || !res.complete || error?.code !== 'HTTP_STREAM_INTERRUPTED' ||
        !['dispatched','unknown'].includes(error.execution)) throw Error('unexpected smoke error');
    call.code = error.code;
    call.execution = error.execution;
  });
}

// Optional real hop. No transport or metrics are mocked. Only the private
// pipe to the parent carries synthetic indexes and the unabridged load step.
async function relaySmoke() {
  let raw = '';
  for await (const chunk of process.stdin) {
    raw += chunk;
    if (raw.length > 65536) throw Error('configuration');
  }
  console.log(JSON.stringify(await relayWave(JSON.parse(raw))));
}

async function relayWave({id, service, bearer, ca, port, metricsPort, originPort, idlePort, phase}) {
  const {width, calls, receipts, start, accept} = smokeLedger(phase, id);
  const fixture = {uploadBytes:65536, downloadBytes:65536, delayMs:1900, close:true, pathTiming:true};
  const {server} = createOrigin({...fixture, label:'a'});
  const {server:idle} = createOrigin({...fixture, label:'b'});
  if (phase === 0) server.maxConnections = 4;
  let accepted = 0, idleConnections = 0, injected = false;
  server.on('connection', () => ++accepted);
  idle.on('connection', () => ++idleConnections);
  server.prependListener('request', (req, res) => {
    const index = accept(req);
    // Every complete upload must also appear in the origin's validated
    // receipt counters. Aborts, rejections and partial replies fail the gate.
    req.once('end', () => {
      if (!req.complete) throw Error('incomplete smoke upload');
      receipts.push(index);
      if (phase === 2) setTimeout(() => {
        const socket = res.socket;
        if (res.destroyed || res.headersSent || !socket || socket.destroyed) return;
        res.destroy();
        injected = res.destroyed && socket.destroyed;
      }, 1500);
    });
  });
  const request = https.request;
  https.request = options => {
    const call = start(options);
    const client = request(options);
    client.on('response', res => {
      // A later close during body delivery or shutdown cannot explain a
      // response whose headers the caller has already parsed.
      if (phase === 2) call.injectedAtHead = injected;
      observeResponse(call, res);
    });
    return client;
  };
  let step, a, b;
  try {
    for (const [listener, localPort] of [[server, originPort], [idle, idlePort]]) {
      listener.listen(localPort, '127.0.0.1');
      await once(listener, 'listening');
    }
    step = await runStep({target:'local', selector:'a', id, service, bearer, ca, port,
      metricsPort, connection:'fresh', profile:'medium', phase, pathTiming:true,
      concurrency:width, requests:width, warmup:0, seconds:0, rate:0});
  } finally {
    https.request = request;
    [a, b] = await Promise.all([server, idle].map(s => s.listening && s.shutdown()));
  }
  return {step, cap:server.maxConnections, calls, receipts, injected, accepted, idleConnections, origins:{a,b}};
}

if (require.main === module && process.argv[2] === '--relay-smoke') {
  relaySmoke().catch(() => { console.error('Relay smoke failed'); process.exitCode = 1; });
} else for (const [name, plan, error, failed] of [
  ['four callers fit four origin connections', {width:4, cap:4}, null, 0],
  ['four of eight connections reset before a receipt', {width:8, cap:4}, 'CONNECTION_RESET', 4],
  ['eight callers fit the default cap', {width:8}, null, 0],
  ['eight callers with no connection cap', {width:8, cap:Infinity}, null, 0],
  ['caller deadline after origin finish', {mode:'deadline'}, 'TIMEOUT', 1],
  ['200 with a truncated body', {mode:'truncate'}, 'INCOMPLETE', 1],
  ['200 with a wrong final byte', {mode:'corrupt'}, 'INVALID_BODY', 1],
  ['paused reader drains the complete response', {mode:'pause'}, null, 0],
]) {
  test(name, {timeout:5000}, async t => {
    const result = await control(t, plan);
    assert.deepEqual(result, {ok:(plan.width ?? 1) - failed, failed, errors:error ? {[error]:failed} : {}});
  });
}

if (process.argv[2] !== '--relay-smoke') {
  // Keep both HTTP parsers, the real upload validator and the caller's error
  // classifier. Substitute in-memory byte streams for the relay and sockets.
  for (const [name, headMs, bodyMs, expected, peerClosed = false] of [
    ['502 after delayed upload, close during drain', 1715, 1716, false],
    ['502 headers before close, body after close', 2115, 2117, false],
    ['close before 502 headers', 2116, 2117, true],
    ['an earlier peer close is never an injection', 2117, 2118, false, true],
  ]) test('offline smoke ' + name, {timeout:2000}, async t => {
    const {Duplex} = require('node:stream');
    const {setImmediate: turn} = require('node:timers/promises');
    t.mock.timers.enable({apis:['setTimeout']});
    t.mock.method(require('node:net').Socket.prototype, 'connect', () => assert.fail('unexpected connection'));
    t.mock.method(require('node:os'), 'cpus', () => []);
    t.mock.method(metrics, 'sample', async () => ({at:0}));
    t.mock.method(metrics, 'summarize', () => ({sampled:{ready:{min:1,max:1}, deviceSessions:{min:2,max:2}},
      httpOpenings:{ordinary:1, reserved:0, early_data:0}}));
    const servers = [], upload = [];
    t.mock.method(http.Server.prototype, 'listen', function() {
      servers.push(this);
      Object.defineProperty(this, 'listening', {value:true});
      process.nextTick(() => this.emit('listening'));
      return this;
    });
    const caller = new Duplex({read() {}, write(bytes, _, done) { upload.push(bytes); done(); }});
    const origin = new Duplex({read() {}, write() { assert.fail('unexpected origin response'); }});
    origin.setTimeout = () => origin;
    t.after(() => { caller.destroy(); origin.destroy(); });
    let client;
    t.mock.method(https, 'request', ({method, path, headers}) => {
      assert.equal(client, undefined, 'no replay');
      caller.connecting = true;
      client = http.request({method, path, headers:{'content-length':headers['content-length']},
        createConnection:() => caller});
      client.once('socket', () => process.nextTick(() => {
        caller.connecting = false;
        caller.emit('connect');
        caller.emit('secureConnect');
      }));
      return client;
    });
    const wave = relayWave({phase:2, id:randomUUID(), service:randomUUID(), bearer:'synthetic-only',
      ca:'-----BEGIN CERTIFICATE-----', port:8443, metricsPort:9443});
    await turn();
    assert.ok(client.writableFinished);
    const request = Buffer.concat(upload);
    const shutdown = t.mock.method(servers[0], 'shutdown');
    servers[0].emit('connection', origin);
    origin.push(request.subarray(0, -1));
    await turn();
    t.mock.timers.tick(616);
    origin.push(request.subarray(-1));
    await turn(); // The last byte starts the 1,500 ms close timer.
    if (peerClosed) {
      origin.destroy();
      await turn();
    }
    t.mock.timers.tick(headMs - 616);
    assert.equal(origin.destroyed, expected || peerClosed);
    const body = JSON.stringify({error:{code:'HTTP_STREAM_INTERRUPTED', execution:'dispatched'}});
    const head = once(client, 'response');
    caller.push(Buffer.from('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: ' + body.length + '\r\n\r\n'));
    const [response] = await head;
    assert.equal(response.complete, false);
    t.mock.timers.tick(bodyMs - headMs);
    caller.push(Buffer.from(body));
    await turn();
    assert.equal(shutdown.mock.callCount(), 1);
    t.mock.timers.tick(2118 - bodyMs);
    await turn(); // Deliver the origin close before the drain timeout.
    t.mock.timers.tick(2516 - 2118);
    const result = await wave;
    assert.equal(result.injected, !peerClosed);
    assert.deepEqual([result.accepted, result.idleConnections, result.step.connections, result.step.unknownPosts],
      [1, 0, 1, 1]);
    assert.deepEqual(result.receipts, [0]);
    assert.deepEqual(result.origins.a.responseCounters.phases[2], [0, 0, 1, 0]);
    assert.deepEqual(result.step.errors, {HTTP_INTERRUPTED_AFTER_DISPATCH:1});
    assert.deepEqual(result.calls, [{index:0, status:502, code:'HTTP_STREAM_INTERRUPTED',
      execution:'dispatched', injectedAtHead:expected}]);
  });

  test('offline smoke blocks retries before sending or accepting a duplicate', () => {
    const {start, accept} = smokeLedger(0, 'a');
    const path = '/load/0/5?upload=65536&download=65536';
    const options = {host:'127.0.0.1', agent:false, method:'POST', path, headers:{'x-exit-node-id':'a'}};
    const incoming = {method:'POST', url:path};
    assert.throws(() => accept(incoming), /unexpected/);
    assert.throws(() => start({...options, headers:{'x-exit-node-id':'b'}}), /unexpected/);
    assert.throws(() => start({...options, path:path.replace('/0/', '/1/')}), /unexpected/);
    assert.deepEqual(start(options), {index:5});
    assert.throws(() => start(options), /repeated/);
    assert.equal(accept(incoming), 5);
    assert.throws(() => accept(incoming), /repeated/);
  });

  test('offline smoke accepts only the three fixed wave sizes', () => {
    assert.deepEqual([0, 1, 2].map(p => smokeLedger(p, 'a').width), [8, 8, 1]);
    for (const phase of [undefined, null, '1', -1, 0.5, 3, 8000]) {
      assert.throws(() => smokeLedger(phase, 'a'), /phase/);
    }
  });

  test('offline smoke distinguishes exact gateway outcomes from other errors', () => {
    function observe(execution, statusCode = 502, complete = true) {
      const res = Object.assign(new (require('node:events').EventEmitter)(), {statusCode, complete});
      const call = {index:0};
      observeResponse(call, res);
      res.emit('data', Buffer.from(JSON.stringify({error:{code:'HTTP_STREAM_INTERRUPTED', execution}})));
      res.emit('end');
      assert.throws(() => observeResponse(call, res), /duplicate/);
      return call;
    }
    for (const execution of ['unknown','dispatched']) {
      assert.deepEqual(observe(execution), {index:0, status:502, code:'HTTP_STREAM_INTERRUPTED', execution});
    }
    assert.throws(() => observe('not_dispatched'), /unexpected/);
    assert.throws(() => observe('dispatched', 503), /unexpected/);
    assert.throws(() => observe('unknown', 502, false), /unexpected/);
  });
}
