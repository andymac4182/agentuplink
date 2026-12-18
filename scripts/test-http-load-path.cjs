'use strict';

// The parallel fixture is loaded as a preload in the coordinator and every
// worker. It keeps this test entirely local and gives each successful response
// a valid synthetic path-timing ETag.
if (process.env.HTTP_LOAD_PATH_PARALLEL_FIXTURE === '1') {
  const {EventEmitter} = require('node:events');
  const http2 = require('node:http2');
  const metrics = require('./http-load-metrics.cjs');

  http2.connect = () => {
    const connection = new EventEmitter();
    connection.alpnProtocol = 'h2';
    connection.closed = false;
    connection.destroyed = false;
    connection.setLocalWindowSize = () => {};
    connection.destroy = () => {
      if (connection.destroyed) return;
      connection.destroyed = true;
      connection.closed = true;
      queueMicrotask(() => connection.emit('close'));
    };
    queueMicrotask(() => connection.emit('connect'));
    connection.request = headers => {
      const request = new EventEmitter();
      request.destroyed = false;
      request.closed = false;
      request.destroy = () => {
        request.destroyed = true;
        request.closed = true;
      };
      request.end = () => {
        const match = /^\/load\/(\d+)\/(\d+)\?/.exec(headers[':path']);
        if (!match) throw Error('fixture path');
        const phase = match[1];
        const index = match[2];
        setTimeout(() => {
          if (request.destroyed) return;
          const stamp = process.hrtime.bigint();
          request.complete = true;
          request.rstCode = 0;
          const etag = `"${stamp}:${stamp}:${stamp}"`;
          request.emit('response', {':status':200, etag}, 0, [':status', '200', 'etag', etag]);
          request.emit('data', Buffer.from(`a:${phase}:${index}\n`));
          request.emit('data', Buffer.alloc(256, 0x7a));
          request.emit('end');
        }, 10);
      };
      return request;
    };
    return connection;
  };
  let sampleAt = Date.now();
  metrics.sample = async () => ({at:++sampleAt});
  metrics.summarize = () => ({sampled:{ready:{min:1}, deviceSessions:{min:2}}});
} else {
  const assert = require('node:assert/strict');
  const {execFileSync, spawnSync} = require('node:child_process');
  const {EventEmitter} = require('node:events');
  const https = require('node:https');
  const path = require('node:path');
  const test = require('node:test');
  const metrics = require('./http-load-metrics.cjs');
  const {createOrigin} = require('./http-load-origin.cjs');
  const {parsePathTiming, runStep, validate} = require('./http-load.cjs');

  const local = {
    target:'local', selector:'a', service:'11111111-1111-4111-8111-111111111111',
    id:'22222222-2222-4222-8222-222222222222', bearer:'path-fixture-token',
    ca:'-----BEGIN CERTIFICATE-----', port:11223, metricsPort:11224, phase:0,
    profile:'small', connection:'reuse', concurrency:1, warmup:0, requests:2, seconds:0, rate:0,
  };

  function responseParts(request, response, etagFactory) {
    const pathMatch = /\/load\/(\d+)\/(\d+)\?/.exec(request.options.path);
    const phase = pathMatch[1];
    const index = pathMatch[2];
    const etag = etagFactory?.();
    response.statusCode = 200;
    response.complete = true;
    response.rawHeaders = etag === undefined ? [] :
      Array.isArray(etag) ? etag : ['ETag', etag];
    request.emit('response', response);
    response.emit('data', Buffer.from(`a:${phase}:${index}\n`));
    response.emit('data', Buffer.alloc(256, 0x7a));
    response.emit('end');
  }

  function fixture(t, etagFactory) {
    t.mock.method(metrics, 'sample', async () => ({}));
    t.mock.method(metrics, 'summarize', () => ({sampled:{ready:{min:1}, deviceSessions:{min:2}}}));
    t.mock.method(https, 'request', options => {
      const request = new EventEmitter();
      request.options = options;
      request.destroy = () => { request.destroyed = true; };
      request.end = () => queueMicrotask(() => {
        if (request.destroyed) return;
        const response = new EventEmitter();
        response.statusCode = 200;
        response.complete = true;
        responseParts(request, response, etagFactory);
      });
      return request;
    });
  }

  test('parses only the exact quoted decimal ETag and enforces caller bounds', () => {
    assert.deepEqual(parsePathTiming('"110:200:300"', 100n, 500n), {
      entryNs:110n, bodyNs:200n, readyNs:300n,
    });
    for (const value of [
      '110:200:300', 'W/"110:200:300"', '"110:200:300" ', '"110:200:300,400"',
      '"110:200"', '"011:200:300"', '"110:201:200"', '"99:200:300"', '"110:200:501"',
    ]) assert.equal(parsePathTiming(value, 100n, 500n), null, value);
    assert.equal(parsePathTiming('"110:200:300"', 100, 500n), null);
  });

  test('path timing is opt-in, local-only, and all-failed steps keep a bounded empty shape', async t => {
    assert.doesNotThrow(() => validate({...local, pathTiming:false}));
    assert.throws(() => validate({
      ...local, target:'aws', selector:'group', ca:undefined, port:undefined, metricsPort:undefined,
      connection:'reuse', rate:8, pathTiming:true,
    }), /invalid plan/);
    fixture(t);
    const result = await runStep({...local, pathTiming:true, requests:1});
    assert.equal(result.ok, 0);
    assert.deepEqual(result.errors, {INVALID_BODY:1});
    assert.equal(result.pathTiming.count, 0);
    for (const field of ['toOriginMs','uploadMs','originMs','toHeadersMs','receiveMs','totalMs']) {
      assert.deepEqual(result.pathTiming[field], {mean:null, p50:null, p95:null, p99:null, max:null});
    }
    assert.doesNotThrow(() => validate({...local, pathTiming:false}));
  });

  test('a duplicate timing field fails even when the first ETag is valid', async t => {
    fixture(t, () => {
      const stamp = process.hrtime.bigint();
      const tag = `"${stamp}:${stamp}:${stamp}"`;
      return ['ETag', tag, 'etag', tag];
    });
    const result = await runStep({...local, pathTiming:true, requests:1});
    assert.equal(result.ok, 0);
    assert.deepEqual(result.errors, {INVALID_BODY:1});
    assert.equal(result.pathTiming.count, 0);
  });

  test('the origin CLI rejects duplicate timing flags before opening a listener', () => {
    const script = path.join(__dirname, 'http-load-origin.cjs');
    for (const flags of [['--path-timing', '--path-timing'], ['--close', '--close']]) {
      const result = spawnSync(process.execPath,
        [script, '12345', 'a', '0', '1', '0', ...flags], {encoding:'utf8'});
      assert.equal(result.status, 2);
      assert.equal(result.signal, null);
      assert.match(result.stderr, /Synthetic loopback origin unavailable/);
    }
  });

  test('single-thread summaries exclude warm-ups and expose no raw stamps', async t => {
    fixture(t, () => {
      const stamp = process.hrtime.bigint();
      return `"${stamp}:${stamp}:${stamp}"`;
    });
    const result = await runStep({...local, pathTiming:true, warmup:1, requests:2});
    assert.equal(result.ok, 2);
    assert.equal(result.pathTiming.count, result.ok);
    assert.deepEqual(Object.keys(result.pathTiming).sort(), [
      'count','originMs','receiveMs','toHeadersMs','toOriginMs','totalMs','uploadMs',
    ]);
    for (const field of ['toOriginMs','uploadMs','originMs','toHeadersMs','receiveMs','totalMs']) {
      assert.ok(Number.isFinite(result.pathTiming[field].mean));
      assert.ok(result.pathTiming[field].mean >= 0);
    }
    assert.equal(result.warmupExits.a, 1);
    assert.deepEqual(result.failures, []);
    assert.doesNotMatch(JSON.stringify(result), /entryNs|bodyNs|readyNs|path-fixture-token/);
  });

  test('parallel workers merge path timing by count and exclude warm-ups', () => {
    const plan = {
      ...local, connection:'h2', selector:'a', concurrency:4, generatorWorkers:2,
      warmup:2, requests:0, seconds:1, rate:2, pathTiming:true,
    };
    const output = execFileSync(process.execPath, ['--require', __filename, path.join(__dirname, 'http-load.cjs')], {
      env:{...process.env, HTTP_LOAD_PATH_PARALLEL_FIXTURE:'1'},
      input:JSON.stringify(plan), encoding:'utf8', timeout:15_000, maxBuffer:512 * 1024,
    });
    const result = JSON.parse(output);
    assert.equal(result.ok, 2);
    assert.equal(result.pathTiming.count, result.ok);
    assert.equal(result.warmupExits.a, 2);
    assert.deepEqual(result.failures, []);
    for (const field of ['toOriginMs','uploadMs','originMs','toHeadersMs','receiveMs','totalMs']) {
      assert.ok(Number.isFinite(result.pathTiming[field].p95));
    }
  });

  test('shared synthetic origins refuse path timing without leaving a server', () => {
    assert.throws(() => createOrigin({label:'a', delayMs:0, pathTiming:true}), /Invalid synthetic origin/);
    const origin = createOrigin({label:'a', uploadBytes:0, downloadBytes:1, delayMs:0, pathTiming:false});
    assert.equal(origin.server.listening, false);
    assert.deepEqual(origin.summary(), {invalid:0, aborted:0, rejected:0, phases:{}});
  });
}
