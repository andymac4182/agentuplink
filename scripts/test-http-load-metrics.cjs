'use strict';

const assert = require('node:assert/strict');
const http = require('node:http');
const { test } = require('node:test');

const { sample, summarize } = require('./http-load-metrics.cjs');

const SERIES = [
  '# HELP tunnel_relay_ready ready',
  '# TYPE tunnel_relay_ready gauge',
  'tunnel_relay_ready 1',
  'tunnel_relay_device_sessions 2',
  'tunnel_relay_device_sockets 4',
  'tunnel_relay_streams 6',
  'tunnel_relay_sessions_rotating 0',
  'tunnel_relay_sessions_owner_write_unknown 0',
  'tunnel_relay_queue_bytes 100',
  'tunnel_relay_replay_bytes 20',
  'tunnel_relay_actor_commands_total 10',
  'tunnel_relay_actor_busy_microseconds_total 1000',
  'tunnel_relay_actor_queue_depth 2',
  'tunnel_relay_actor_queue_capacity 8',
  'tunnel_relay_application_dispatches_total 7',
  'tunnel_relay_control_registration_conflicts_total 0',
  'tunnel_relay_consumer_write_timeouts_total 0',
  'tunnel_relay_http_writer_parks_total 1',
  'tunnel_relay_http_writer_reparks_total 2',
  'tunnel_relay_listener_under_pressure{listener="consumer"} 0',
  'tunnel_relay_listener_under_pressure{listener="device"} 1',
  'tunnel_relay_listener_pressure_episodes_total{listener="consumer"} 1',
  'tunnel_relay_listener_pressure_episodes_total{listener="device"} 2',
  'tunnel_relay_listener_capacity_refusals_total{listener="consumer"} 3',
  'tunnel_relay_listener_capacity_refusals_total{listener="device"} 4',
  'tunnel_relay_listener_fairness_handoffs_total{listener="consumer"} 5',
  'tunnel_relay_listener_fairness_handoffs_total{listener="device"} 6',
  'tunnel_relay_listener_fairness_recycled_total{listener="consumer"} 7',
  'tunnel_relay_listener_fairness_recycled_total{listener="device"} 8',
  'tunnel_relay_sessions_by_rotation_phase{phase="active"} 2',
  'tunnel_relay_sessions_by_rotation_phase{phase="preparing"} 0',
  'tunnel_relay_sessions_by_rotation_phase{phase="quiescing"} 0',
  'tunnel_relay_sessions_by_rotation_phase{phase="draining"} 0',
  'tunnel_relay_sessions_by_rotation_phase{phase="committing"} 0',
  'tunnel_relay_sessions_by_rotation_phase{phase="retiring"} 0',
  'tunnel_relay_sessions_by_rotation_phase{phase="aborting"} 0',
  'tunnel_relay_sessions_by_rotation_phase{phase="recovering"} 0',
  'tunnel_relay_sessions_by_rotation_phase{phase="closed"} 0',
  'tunnel_relay_rotation_freeze_hold_held_total 2',
  'tunnel_relay_rotation_freeze_hold_current 0',
  'tunnel_relay_rotation_freeze_hold_admitted_total 2',
  'tunnel_relay_rotation_freeze_hold_released_with_deferred_writes_total 1',
  'tunnel_relay_rotation_freeze_hold_cancelled_total 0',
  'tunnel_relay_rotation_freeze_hold_max_wait_ms 12',
  'tunnel_relay_rotation_freeze_hold_released_total{outcome="commit"} 1',
  'tunnel_relay_rotation_freeze_hold_released_total{outcome="abort"} 0',
  'tunnel_relay_rotation_freeze_hold_released_total{outcome="recovery"} 0',
  'tunnel_relay_rotation_freeze_hold_released_total{outcome="session_loss"} 0',
  'tunnel_relay_rotation_freeze_hold_refused_total{reason="after_bound"} 0',
  'tunnel_relay_rotation_freeze_hold_refused_total{reason="hold_full"} 0',
  'tunnel_relay_rotation_freeze_hold_refused_total{reason="revocation"} 0',
  'tunnel_relay_consumer_refusals_total{route="http-forward",stage="grant"} 1',
  'tunnel_relay_build_info{version="canary-must-not-escape"} 1',
].join('\n') + '\n';

function listen(handler) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}

function close(server) {
  return new Promise((resolve) => server.close(resolve));
}

test('sample is loopback GET /metrics and returns a closed shape', async () => {
  let requestMethod;
  let requestPath;
  const server = await listen((request, response) => {
    requestMethod = request.method;
    requestPath = request.url;
    response.writeHead(200, { 'content-type': 'text/plain; version=0.0.4' });
    response.end(SERIES);
  });
  try {
    const address = server.address();
    const result = await sample(address.port);
    assert.equal(requestMethod, 'GET');
    assert.equal(requestPath, '/metrics');
    assert.equal(result.metrics.queueBytes, 100);
    assert.equal(result.metrics.counters.requestRefusalsByStage.grant, 1);
    assert(!JSON.stringify(result).includes('canary-must-not-escape'));
    assert.equal(typeof result.at, 'number');
  } finally {
    await close(server);
  }
});

test('summarize reports fixed ranges, deltas and the actor lower bound', () => {
  const first = {
    at: 1_000,
    metrics: null,
  };
  // Reuse the parser through a short loopback fixture so the test does not
  // duplicate the private sample shape.
  return listen((request, response) => {
    response.writeHead(200);
    response.end(SERIES);
  }).then(async (server) => {
    try {
      const address = server.address();
      first.metrics = (await sample(address.port)).metrics;
      const secondMetrics = structuredClone(first.metrics);
      secondMetrics.queueBytes = 250;
      secondMetrics.replayBytes = 40;
      secondMetrics.streams = 9;
      secondMetrics.actorQueueDepth = 5;
      secondMetrics.deviceSockets = 6;
      secondMetrics.deviceSessions = 3;
      secondMetrics.pressure.consumer = 1;
      secondMetrics.actorBusyMicroseconds += 4_000;
      secondMetrics.actorCommands += 5;
      secondMetrics.counters.consumerCapacityRefusals += 2;
      secondMetrics.counters.requestRefusalsByStage.grant += 3;
      secondMetrics.counters.dispatches += 8;
      secondMetrics.counters.consumerWriteTimeouts += 1;
      secondMetrics.rotation.freezeHoldHeld += 1;
      secondMetrics.rotation.freezeHoldAdmitted += 1;
      const result = summarize([first, { at: 2_000, metrics: secondMetrics }]);
      assert.deepEqual(result.sampled.queueBytes, { min: 100, max: 250, peak: 250 });
      assert.deepEqual(result.sampled.deviceSockets, { min: 4, max: 6 });
      assert.equal(result.sampled.pressurePeak.consumer, 1);
      assert.equal(result.counters.consumerCapacityRefusals, 2);
      assert.equal(result.counters.requestRefusalsByStage.grant, 3);
      assert.equal(result.counters.dispatches, 8);
      assert.equal(result.counters.failures.consumerWriteTimeouts, 1);
      assert.equal(result.actorBusyFractionLowerBound, 0.004);
      assert.equal(result.counters.actorCommands, 5);
      assert.equal(result.counters.actorBusyMicroseconds, 4000);
      assert.doesNotThrow(() => JSON.stringify(result));
    } finally {
      await close(server);
    }
  });
});

test('summarize rejects incomplete, unordered and reset evidence', () => {
  const metrics = {
    queueBytes: 0,
  };
  assert.throws(() => summarize([]), /invalid relay metrics evidence/);
  assert.throws(() => summarize([{ at: 1, metrics }, { at: 2, metrics }]), /invalid relay metrics evidence/);
});

test('sample refuses non-200, malformed and over-sized bodies', async () => {
  const servers = [
    await listen((_request, response) => response.end('not metrics')),
    await listen((_request, response) => {
      response.writeHead(200);
      response.end('tunnel_relay_ready nope\n');
    }),
    await listen((_request, response) => {
      response.writeHead(200, { 'content-length': String(300 * 1024) });
      response.end('x'.repeat(300 * 1024));
    }),
  ];
  try {
    for (const server of servers) {
      const address = server.address();
      await assert.rejects(sample(address.port), /invalid relay metrics evidence/);
    }
  } finally {
    await Promise.all(servers.map(close));
  }
});

test('local proxy stages are optional as a set and monotonic across the measurement', async () => {
  const keys = ['identity', 'selection', 'grant', 'admission', 'open', 'head'];
  const heads = 'tunnel_relay_http_proxy_local_heads_total 10\n';
  const times = keys.map((key, i) =>
    'tunnel_relay_http_proxy_local_stage_microseconds_total{stage="' + key + '"} ' + (i + 5) + '\n').join('');
  let suffix = heads + times;
  const server = await listen((_request, response) => response.end(SERIES + suffix));
  try {
    const {port} = server.address();
    const first = await sample(port);
    const next = structuredClone(first);
    next.at += 1000;
    next.metrics.localProxy.heads += 4;
    for (const stage of keys) next.metrics.localProxy[stage] += 16;
    assert.deepEqual(summarize([first, next]).optional.localProxy, {
      heads:4, stageMicroseconds:Object.fromEntries(keys.map(k => [k, 16])),
    });
    const partial = structuredClone(next);
    delete partial.metrics.localProxy;
    assert.throws(() => summarize([first, partial]));
    const reset = structuredClone(next);
    reset.at -= 500;
    reset.metrics.localProxy.selection = 0;
    assert.throws(() => summarize([first, reset, next]));
    for (suffix of [heads, times, heads + times + heads, heads + times + times,
      heads + times.replace('identity', 'caller-id'), heads + times.replace(' 5\n', ' -1\n')]) {
      await assert.rejects(sample(port), /invalid relay metrics evidence/);
    }
  } finally {
    await close(server);
  }
});

test('counter resets and busy fractions above one reject', async () => {
  const server = await listen((_request, response) => {
    response.writeHead(200);
    response.end(SERIES);
  });
  try {
    const address = server.address();
    const first = await sample(address.port);
    const reset = structuredClone(first.metrics);
    reset.counters.dispatches = 0;
    assert.throws(() => summarize([first, { at: first.at + 1_000, metrics: reset }]), /invalid relay metrics evidence/);
    const busy = structuredClone(first.metrics);
    busy.actorBusyMicroseconds += 2_000_000;
    assert.throws(() => summarize([first, { at: first.at + 1_000, metrics: busy }]), /invalid relay metrics evidence/);
  } finally {
    await close(server);
  }
});
