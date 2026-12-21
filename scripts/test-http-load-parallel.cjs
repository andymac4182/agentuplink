'use strict';

// The fixture branch is loaded as a preload in the coordinator child and in
// every worker thread. It patches only the in-memory test process; no
// listener, socket, TLS key or external service is used.
if (process.env.HTTP_LOAD_PARALLEL_FIXTURE === '1') {
  const {EventEmitter} = require('node:events');
  const http2 = require('node:http2');
  const metrics = require(require('node:path').join(__dirname, 'http-load-metrics.cjs'));
  const direct = process.env.HTTP_LOAD_DIRECT_FIXTURE === '1';
  const shortBody = process.env.HTTP_LOAD_SHORT_BODY === '1';
  const responseDelayMs = direct ? 20 : 600;

  function sessionSummary() {
    const gate = process.env.HTTP_LOAD_FLEET_GATE;
    if (!gate) return {sampled:{ready:{min:1}, deviceSessions:{min:2}}};
    return {sampled:{ready:{min:gate === 'ready' ? 0 : 1},
      deviceSessions:{min:20000,max:20000},
      deviceSockets:{min:40000,max:gate === 'socket-ok' ? 40008 : 40015},
      sessionsOwnerWriteUnknown:{max:0}}};
  }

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
        if (request.destroyed) return;
        request.destroyed = true;
        request.closed = true;
        queueMicrotask(() => request.emit('close'));
      };
      request.end = () => {
        const match = /^\/load\/(\d+)\/(\d+)\?/.exec(headers[':path']);
        if (!match) throw Error('fixture path');
        const phase = match[1];
        const index = Number(match[2]);
        setTimeout(() => {
          if (request.destroyed) return;
          request.complete = true;
          request.rstCode = 0;
          const responseHeaders = {':status':200};
          const rawHeaders = process.env.HTTP_LOAD_FLEET_GATE
            ? ['etag', `"${process.hrtime.bigint()}:${process.hrtime.bigint()}:${process.hrtime.bigint()}"`]
            : undefined;
          request.emit('response', responseHeaders, undefined, rawHeaders);
          const label = direct || !(index % 2) ? 'a' : 'b';
          request.emit('data', Buffer.from(`${label}:${phase}:${index}\n`));
          const body = Buffer.alloc(shortBody ? 128 : 256, 0x7a);
          if (process.env.HTTP_LOAD_INVALID_BODY === '1' ||
              (process.env.HTTP_LOAD_INVALID_BODY === 'measure' && phase === '0')) {
            body[index % 2 ? 255 : 0] = 0;
          }
          request.emit('data', body);
          request.emit('end');
        }, responseDelayMs);
      };
      return request;
    };
    return connection;
  };

  let sampleAt = Date.now();
  metrics.sample = async () => ({at:++sampleAt});
  metrics.summarize = sessionSummary;
} else {
  const assert = require('node:assert/strict');
  const {execFileSync} = require('node:child_process');
  const {test} = require('node:test');
  const path = require('node:path');

  const config = {
    target:'local', selector:'group',
    service:'11111111-1111-4111-8111-111111111111',
    id:'22222222-2222-4222-8222-222222222222', bearer:'parallel-fixture-token',
    ca:'-----BEGIN CERTIFICATE-----', port:11223, metricsPort:11224, phase:0,
    profile:'small', connection:'h2', concurrency:4, generatorWorkers:2,
    warmup:2, requests:0, seconds:3, rate:4, h2WindowKiB:0,
  };

  function runFixture(plan, env = {}, args = []) {
    const script = path.join(__dirname, 'http-load.cjs');
    return JSON.parse(execFileSync(process.execPath, ['--require', __filename, script, ...args], {
      env: {HTTP_LOAD_PARALLEL_FIXTURE: '1', ...env},
      stdio: 'pipe',
      input: JSON.stringify(plan),
      encoding: 'utf8',
      timeout: 15_000,
      maxBuffer: 512 * 1024,
    }));
  }

  test('caller control returns only totals and cannot be selected in a normal plan', () => {
    const plan = {...config, selector:'a', profile:'upload', warmup:64, seconds:2, generatorWorkers:3,
      rate:2950, concurrency:12, h2WindowKiB:5120, metricsPort:config.port};
    const fixture = {HTTP_LOAD_DIRECT_FIXTURE:'1'};
    const control = ['--caller-control'];
    const result = runFixture(plan, fixture, control);
    assert.deepEqual(Object.keys(result).sort(), ['callerCpuMs','count','elapsedMs','hostBusyPercent','p95Ms']);
    assert.ok(result.count > 0 && result.elapsedMs >= 2000);
    assert.throws(() => runFixture({...plan, selector:'group'}, fixture, control), {status:2});
    assert.throws(() => runFixture({...plan, target:'aws'}, fixture, control), {status:2});
    for (const [mode, warmup] of [['1', true], ['measure', false]]) {
      assert.throws(() => runFixture(plan, {...fixture, HTTP_LOAD_INVALID_BODY:mode}, control), error => {
        assert.equal(error.status, 2);
        const failed = JSON.parse(error.stdout);
        assert.deepEqual(Object.keys(failed).sort(),
          ['attempted','failure','minOffset','ok','unconfirmed','unknownPosts','warmup','warmupPostUnknown']);
        assert.equal(failed.failure, 'INVALID_BODY');
        assert.equal(failed.warmup, warmup);
        assert.equal(failed.warmupPostUnknown, warmup);
        assert.equal(failed.ok, 0);
        assert.equal(failed.unconfirmed, 0);
        if (warmup) {
          assert.equal(failed.attempted, 0);
          assert.equal(failed.minOffset, null);
        } else {
          assert.ok(failed.attempted > 0);
          assert.equal(failed.unknownPosts, failed.attempted);
          assert.equal(failed.minOffset, 0);
        }
        assert.ok(!error.stdout.includes(plan.bearer));
        return true;
      });
    }
    const regular = runFixture({...config, seconds:1, warmup:0, callerOnly:true});
    assert.equal(regular.metrics.sampled.deviceSessions.min, 2);
    assert.deepEqual(regular.failures, []);
  });

  test('a fatal response stops the clock after outstanding calls finish', () => {
    const plan = {...config, seconds:30, warmup:0};
    const result = runFixture(plan, {HTTP_LOAD_INVALID_BODY:'1'});
    assert.ok(result.failures.includes('INCOMPLETE_RUN'));
    assert.ok(result.failures.includes('INVALID_BODY'));
    assert.ok(result.failures.includes('REQUEST_ERRORS'));
    assert.ok(result.attempted > 0);
    assert.equal(result.failed, result.attempted);
    assert.equal(result.errors.INVALID_BODY, result.attempted);
    assert.deepEqual(result.bodyMismatches, {minOffset:0, maxOffset:255, unconfirmed:0});
    assert.equal(result.errors.SHORT_BODY, undefined);
    const last = result.intervals.at(-1).second;
    assert.equal(Math.floor(result.elapsedMs / 1000), last);
    assert.ok(result.elapsedMs < plan.seconds * 1000);
  });

  test('missing path timing is a parallel fatal halt followed by an outstanding-call drain', () => {
    const plan = {...config, pathTiming:true, seconds:30, warmup:0};
    const result = runFixture(plan);
    assert.ok(result.failures.includes('INCOMPLETE_RUN'));
    assert.ok(result.failures.includes('INVALID_TIMING_HEADER'));
    assert.ok(result.failures.includes('REQUEST_ERRORS'));
    assert.ok(result.attempted > 0 && result.attempted <= config.concurrency);
    assert.equal(result.ok, 0);
    assert.equal(result.failed, result.attempted);
    assert.equal(result.errors.INVALID_TIMING_HEADER, result.attempted);
    assert.equal(result.pathTiming.count, 0);
    assert.ok(result.elapsedMs < plan.seconds * 1000);
  });

  test('a short parallel body is fatal as SHORT_BODY and drains outstanding calls', () => {
    const plan = {...config, seconds:30, warmup:0};
    const result = runFixture(plan, {HTTP_LOAD_SHORT_BODY:'1'});
    assert.ok(result.failures.includes('INCOMPLETE_RUN'));
    assert.ok(result.failures.includes('SHORT_BODY'));
    assert.ok(result.failures.includes('REQUEST_ERRORS'));
    assert.ok(result.attempted > 0 && result.attempted <= config.concurrency);
    assert.equal(result.ok, 0);
    assert.equal(result.failed, result.attempted);
    assert.equal(result.errors.SHORT_BODY, result.attempted);
    assert.equal(result.errors.INVALID_BODY, undefined);
    assert.ok(result.elapsedMs < plan.seconds * 1000);
  });

  test('a complete paced step counts the time after its last slot', () => {
    const result = runFixture({...config, seconds:2, rate:1, warmup:0});
    assert.deepEqual(result.failures, []);
    assert.equal(result.ok, 2);
    assert.ok(result.elapsedMs >= 2000);
    assert.ok(result.rps <= 1);
  });

  test('parallel coordinator shares rate/concurrency and drains merged receipts', () => {
    const result = runFixture(config);

    // rate * seconds is the shared measured-call ceiling, excluding the two
    // warm-ups. A worker-local allocator would overshoot this under two
    // workers; the coordinator must produce exactly this bounded ledger.
    assert.equal(result.generatorWorkers, 2);
    assert.equal(result.attempted, 12);
    assert.equal(result.ok, 12);
    assert.equal(result.failed, 0);
    assert.ok(result.peakInFlight <= config.concurrency);
    assert.ok(result.peakInFlight >= 2);
    assert.equal(result.reused, result.ok);

    assert.deepEqual(result.warmupExits, {a:1, b:1, l:0});
    assert.deepEqual(result.exits, {a:6, b:6, l:0});
    assert.equal(result.intervals.reduce((sum, item) => sum + item.ok, 0), result.ok);
    assert.equal(result.intervals.reduce((sum, item) => sum + item.failed, 0), result.failed);
    for (const key of ['a', 'b', 'l']) {
      assert.equal(result.intervals.reduce((sum, item) => sum + item.exits[key], 0), result.exits[key]);
    }
    const seconds = result.intervals.map(item => item.second);
    assert.deepEqual(seconds, [...new Set(seconds)].sort((a, b) => a - b));
    for (const item of result.intervals) {
      assert.equal(item.exits.a + item.exits.b + item.exits.l, item.ok);
    }

    // The final slot is paced at 2.75 s and the fixture drains each request
    // for 600 ms, so the common denominator must include the final completion.
    assert.ok(result.elapsedMs > config.seconds * 1000);
    assert.deepEqual(result.failures, []);
  });

  test('single and multi-worker fleet gates classify socket-only failures', () => {
    const base = {...config, expectedSessions:20000, pathTiming:true, warmup:0, requests:0, seconds:1, rate:2};
    for (const generatorWorkers of [1, 2]) {
      const result = runFixture({...base, generatorWorkers}, {HTTP_LOAD_FLEET_GATE:'socket'});
      assert.ok(result.failures.includes('EXIT_SOCKET_BUDGET'));
      assert.ok(!result.failures.includes('EXIT_NOT_READY'));
    }
    const ready = runFixture({...base, generatorWorkers:2}, {HTTP_LOAD_FLEET_GATE:'socket-ok'});
    assert.ok(!ready.failures.includes('EXIT_SOCKET_BUDGET'));
    assert.ok(!ready.failures.includes('EXIT_NOT_READY'));
    const unavailable = runFixture({...base, generatorWorkers:1}, {HTTP_LOAD_FLEET_GATE:'ready'});
    assert.ok(unavailable.failures.includes('EXIT_NOT_READY'));
    assert.ok(!unavailable.failures.includes('EXIT_SOCKET_BUDGET'));
  });
}
