'use strict';

// The parallel fixture is loaded as a preload in the coordinator and every
// worker. It keeps this test entirely local and gives each successful response
// a valid synthetic path-timing ETag.
if (process.env.HTTP_LOAD_PATH_PARALLEL_FIXTURE === '1' ||
    process.env.HTTP_LOAD_PATH_PARALLEL_TAIL_FIXTURE === '1' ||
    process.env.HTTP_LOAD_PATH_HEAD_FIXTURE === '1') {
  const {EventEmitter} = require('node:events');
  const http2 = require('node:http2');
  const metrics = require('./http-load-metrics.cjs');
  const tailFixture = process.env.HTTP_LOAD_PATH_PARALLEL_TAIL_FIXTURE === '1';
  const headFixture = process.env.HTTP_LOAD_PATH_HEAD_FIXTURE === '1';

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
          const finish = () => {
            if (request.destroyed) return;
            request.emit('data', Buffer.from(`a:${phase}:${index}\n`));
            const body = Buffer.alloc(256, 0x7a);
            if (headFixture && phase === '0') {
              Buffer.from(`HTTP/1.1 200 OK\r\netag: ${etag}\r\n\r\na:${phase}:${index}\n`).copy(body);
            }
            request.emit('data', body);
            request.emit('end');
          };
          // Use the first indexes so even a busy host that misses the final
          // pacing slots still issues all three delayed calls.
          if (tailFixture && Number(index) < 3) setTimeout(finish, 500);
          else finish();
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
  const {parsePathTiming, runStep, validate, SlowestPaths} = require('./http-load.cjs');

  function phases(outbound, inbound) {
    return {
      toOriginMs:outbound, uploadMs:0n, originMs:0n,
      toHeadersMs:0n, receiveMs:inbound, totalMs:outbound + inbound,
    };
  }

  test('selects complete slow requests globally, even if one worker holds the entire tail', () => {
    const many = new SlowestPaths();
    for (let i = 0; i < 38; ++i) many.record(phases(1_000_000n, 0n));
    const few = new SlowestPaths();
    few.record(phases(2_000_000n, 18_000_000n));
    few.record(phases(10_000_000n, 0n));
    const merged = new SlowestPaths();
    assert.equal(merged.summary(0), null);
    merged.merge(many.pack(), 38);
    merged.merge(few.pack(), 2);
    assert.deepEqual(merged.summary(40), {
      count:2, cutoffMs:10,
      means:{toOriginMs:6, uploadMs:0, originMs:0, toHeadersMs:0, receiveMs:9, totalMs:15},
    });
    merged.record(phases(0n, 6_000_000n));
    assert.equal(merged.summary(41).count, 3);
    assert.equal(merged.summary(41).means.totalMs, 12);
    assert.throws(() => merged.summary(42), /incomplete/);
  });

  test('retains bounded exact tail durations across heap replacements and worker merges', () => {
    const left = new SlowestPaths();
    const right = new SlowestPaths();
    const all = new SlowestPaths();
    // The maximum is 50,000 stored samples, even at a million calls.
    for (let i = 0; i < 55_000; ++i) {
      left.record(phases(0n, BigInt(i) * 1000n));
      right.record(phases(BigInt(110_000 - i) * 1000n, 0n));
    }
    const packed = left.pack();
    assert.equal(packed.byteLength, 2_400_000);
    all.merge(packed, 55_000);
    all.merge(right.pack(), 55_000);
    const slow = all.summary(110_000);
    assert.equal(slow.count, 5500);
    assert.equal(slow.cutoffMs, 104.501);
    assert.equal(slow.means.totalMs, 107.251);
    assert.equal(slow.means.toOriginMs, slow.means.totalMs);
    assert.equal(slow.means.receiveMs, 0);
  });

  test('merging uneven workers matches sorting every call by total duration', () => {
    const limit = 1003;
    const workers = [0, 1, 2].map(() => new SlowestPaths(limit));
    const counts = [0, 0, 0];
    const rows = [];
    // A reproducible permutation with unique totals and an uneven worker split.
    for (let i = 0; i < limit; ++i) {
      const total = (i * 313) % limit + 1;
      const outbound = (i * 17) % total;
      const worker = i % 5 === 0 ? 2 : i % 2;
      workers[worker].record(phases(BigInt(outbound) * 1_000_000n, BigInt(total - outbound) * 1_000_000n));
      counts[worker]++;
      rows.push({total, outbound});
    }
    const expected = rows.sort((a,b) => b.total - a.total).slice(0, 51);
    const all = new SlowestPaths(limit);
    for (const i of [2, 0, 1]) all.merge(workers[i].pack(), counts[i]);
    const slow = all.summary(limit);
    assert.equal(slow.count, 51);
    assert.equal(slow.cutoffMs, expected.at(-1).total);
    assert.equal(slow.means.toOriginMs, Number((expected.reduce((n, r) => n + r.outbound, 0) / 51).toFixed(3)));
    assert.equal(slow.means.totalMs, 978);
    assert.throws(() => all.summary(1021), /incomplete/);
  });

  test('invalid worker duration rows cannot contribute to the slow path', () => {
    for (const samples of [null, [], new Float64Array(7), Float64Array.of(-1,0,0,0,0,-1),
        Float64Array.of(1,2,3,4,5,16), Float64Array.of(1,NaN,0,0,0,1),
        Float64Array.of(60e9,1,0,0,0,60e9+1)]) {
      assert.throws(() => new SlowestPaths().merge(samples, 1), /invalid worker timing/);
    }
  });

  const local = {
    target:'local', selector:'a', service:'11111111-1111-4111-8111-111111111111',
    id:'22222222-2222-4222-8222-222222222222', bearer:'path-fixture-token',
    ca:'-----BEGIN CERTIFICATE-----', port:11223, metricsPort:11224, phase:0,
    profile:'small', connection:'reuse', concurrency:1, warmup:0, requests:2, seconds:0, rate:0,
  };

  function responseParts(request, response, etagFactory, bodyByte = 0x7a, bodyFactory) {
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
    response.emit('data', bodyFactory ? bodyFactory({etag, phase, index}) : Buffer.alloc(256, bodyByte));
    response.emit('end');
  }

  function fixture(t, etagFactory, bodyByte = 0x7a, bodyFactory) {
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
        responseParts(request, response, etagFactory, bodyByte, bodyFactory);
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
    assert.deepEqual(result.errors, {INVALID_TIMING_HEADER:1});
    assert.equal(result.pathTiming.count, 0);
    assert.equal(result.pathTiming.slowest, null);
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
    assert.deepEqual(result.errors, {INVALID_TIMING_HEADER:1});
    assert.equal(result.pathTiming.count, 0);
  });

  test('malformed timing ETags fail as INVALID_TIMING_HEADER without exposing the value', async t => {
    const malformed = '"timing-secret"';
    fixture(t, () => malformed);
    const result = await runStep({...local, pathTiming:true, requests:1});
    assert.equal(result.ok, 0);
    assert.deepEqual(result.errors, {INVALID_TIMING_HEADER:1});
    assert.equal(result.pathTiming.count, 0);
    assert.doesNotMatch(JSON.stringify(result), /timing-secret/);
  });

  test('decimal timing stamps outside request bounds fail as INVALID_TIMING_RANGE', async t => {
    const invalid = '"1:2:3"';
    fixture(t, () => invalid);
    const result = await runStep({...local, pathTiming:true, requests:1});
    assert.equal(result.ok, 0);
    assert.deepEqual(result.errors, {INVALID_TIMING_RANGE:1});
    assert.equal(result.pathTiming.count, 0);
    assert.doesNotMatch(JSON.stringify(result), /1:2:3/);
  });

  test('unordered decimal timing stamps fail as INVALID_TIMING_RANGE', async t => {
    const invalid = '"100:90:110"';
    fixture(t, () => invalid);
    const result = await runStep({...local, pathTiming:true, requests:1});
    assert.equal(result.ok, 0);
    assert.deepEqual(result.errors, {INVALID_TIMING_RANGE:1});
    assert.equal(result.pathTiming.count, 0);
    assert.doesNotMatch(JSON.stringify(result), /100:90:110/);
  });

  test('ordinary response byte mismatches remain INVALID_BODY', async t => {
    fixture(t, () => {
      const stamp = process.hrtime.bigint();
      return `"${stamp}:${stamp}:${stamp}"`;
    }, 0x78);
    const result = await runStep({...local, pathTiming:true, requests:1});
    assert.equal(result.ok, 0);
    assert.deepEqual(result.errors, {INVALID_BODY:1});
    assert.deepEqual(result.bodyMismatches, {minOffset:0, maxOffset:0, unconfirmed:0});
    assert.equal(result.pathTiming.count, 0);
  });

  function timingTag() {
    const stamp = process.hrtime.bigint();
    return `"${stamp}:${stamp}:${stamp}"`;
  }

  function markedBody(marker) {
    const body = Buffer.alloc(256, 0x7a);
    Buffer.from(marker).copy(body);
    return body;
  }

  test('counts an exact repeated synthetic response head at the confirmed mismatch', async t => {
    fixture(t, timingTag, 0x7a, ({etag, phase, index}) => markedBody(
      `HTTP/1.1 200 OK\r\netag: ${etag}\r\n\r\na:${phase}:${index}\n`));
    const result = await runStep({...local, pathTiming:true, requests:1});
    assert.deepEqual(result.errors, {INVALID_BODY:1});
    assert.deepEqual(result.bodyMismatches, {
      minOffset:0, maxOffset:0, unconfirmed:0, repeatedResponseHeads:1,
    });
    assert.doesNotMatch(JSON.stringify(result), /HTTP\/1\.1 200 OK|etag/);
  });

  test('does not count a response head with the wrong tag, prefix or incomplete header', async t => {
    const cases = [
      ['wrong tag', ({phase, index}) => `HTTP/1.1 200 OK\r\netag: "0:0:0"\r\n\r\na:${phase}:${index}\n`],
      ['wrong receipt', ({etag, phase, index}) => `HTTP/1.1 200 OK\r\nETag: ${etag}\r\n\r\nb:${phase}:${index}\n`],
      ['duplicate tag', ({etag, phase, index}) =>
        `HTTP/1.1 200 OK\r\nETag: ${etag}\r\netag: ${etag}\r\n\r\na:${phase}:${index}\n`],
      ['late marker', ({etag, phase, index}) => `!HTTP/1.1 200 OK\r\nETag: ${etag}\r\n\r\na:${phase}:${index}\n`],
      ['wrong prefix', ({etag, phase, index}) => `HTTP/1.0 200 OK\r\netag: ${etag}\r\n\r\na:${phase}:${index}\n`],
      ['incomplete header', ({etag, phase, index}) => `HTTP/1.1 200 OK\r\netag: ${etag}\r\na:${phase}:${index}\n`],
    ];
    for (const [name, marker] of cases) {
      await t.test(name, async tt => {
        fixture(tt, timingTag, 0x7a, values => markedBody(marker(values)));
        const result = await runStep({...local, pathTiming:true, requests:1});
        assert.deepEqual(result.errors, {INVALID_BODY:1});
        assert.deepEqual(result.bodyMismatches, {minOffset:0, maxOffset:0, unconfirmed:0});
      });
    }
  });

  for (const length of [1024, 1025]) {
    test(`checks the receipt within the first 1024 bytes of a ${length}-byte marker`, async t => {
      fixture(t, timingTag, 0x7a, ({etag, phase, index}) => {
        const head = 'HTTP/1.1 200 OK\r\nPad: ';
        const tail = `\r\nETag: ${etag}\r\n\r\na:${phase}:${index}\n`;
        return Buffer.from(head.padEnd(length - tail.length, 'x') + tail);
      });
      const result = await runStep({...local, profile:'medium', pathTiming:true, requests:1});
      assert.deepEqual(result.errors, {INVALID_BODY:1});
      assert.equal(result.bodyMismatches.repeatedResponseHeads, length === 1024 ? 1 : undefined);
    });
  }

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
      'count','originMs','receiveMs','slowest','toHeadersMs','toOriginMs','totalMs','uploadMs',
    ]);
    assert.equal(result.pathTiming.slowest.count, 1);
    assert.equal(result.pathTiming.slowest.cutoffMs, result.pathTiming.slowest.means.totalMs);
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
    assert.equal(result.pathTiming.slowest.count, 1);
    assert.ok(result.pathTiming.slowest.means.totalMs >= result.pathTiming.totalMs.mean);
    assert.deepEqual(result.failures, []);
    for (const field of ['toOriginMs','uploadMs','originMs','toHeadersMs','receiveMs','totalMs']) {
      assert.ok(Number.isFinite(result.pathTiming[field].p95));
    }
  });

  test('parallel workers merge positive repeated-response-head counts', () => {
    const plan = {
      ...local, connection:'h2', selector:'a', concurrency:4, generatorWorkers:2,
      warmup:0, requests:0, seconds:1, rate:8, pathTiming:true,
    };
    const output = execFileSync(process.execPath, ['--require', __filename, path.join(__dirname, 'http-load.cjs')], {
      env:{...process.env, HTTP_LOAD_PATH_HEAD_FIXTURE:'1'},
      input:JSON.stringify(plan), encoding:'utf8', timeout:15_000, maxBuffer:512 * 1024,
    });
    const result = JSON.parse(output);
    assert.ok(result.failures.includes('INVALID_BODY'));
    assert.ok(result.bodyMismatches.repeatedResponseHeads > 0);
    assert.equal(result.bodyMismatches.repeatedResponseHeads, result.errors.INVALID_BODY);
  });

  test('parallel workers select the global slow tail instead of averaging worker tails', () => {
    const calls = 60;
    const plan = {
      ...local, connection:'h2', selector:'a', concurrency:16, generatorWorkers:2,
      warmup:0, requests:0, seconds:1, rate:calls, pathTiming:true,
    };
    const output = execFileSync(process.execPath, ['--require', __filename, path.join(__dirname, 'http-load.cjs')], {
      env:{...process.env, HTTP_LOAD_PATH_PARALLEL_TAIL_FIXTURE:'1'},
      input:JSON.stringify(plan), encoding:'utf8', timeout:15_000, maxBuffer:512 * 1024,
    });
    const result = JSON.parse(output);
    assert.ok(result.ok > 40 && result.ok <= calls);
    assert.equal(result.pathTiming.count, result.ok);
    assert.deepEqual(result.failures, []);
    const slow = result.pathTiming.slowest;
    assert.equal(slow.count, 3);
    // The three indexed tail calls each wait 500 ms after response headers.
    // Each worker retains three rows, so averaging worker-local tails would
    // dilute those three calls with three ordinary rows. A global top-three
    // merge keeps the receive mean at least as large as the injected delay,
    // allowing some timer rounding. There is no scheduling upper bound.
    assert.ok(slow.means.receiveMs >= 480);
  });

  test('shared synthetic origins refuse path timing without leaving a server', () => {
    assert.throws(() => createOrigin({label:'a', delayMs:0, pathTiming:true}), /Invalid synthetic origin/);
    const origin = createOrigin({label:'a', uploadBytes:0, downloadBytes:1, delayMs:0, pathTiming:false});
    assert.equal(origin.server.listening, false);
    assert.deepEqual(origin.summary(), {invalid:0, aborted:0, rejected:0, phases:{}});
  });
}
