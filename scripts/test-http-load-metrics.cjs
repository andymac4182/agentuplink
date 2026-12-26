'use strict';

const assert = require('node:assert/strict');
const http = require('node:http');
const { test } = require('node:test');

const { sample, summarize, rampSummary, rotationWindows } = require('./http-load-metrics.cjs');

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

function httpWindowSeries(values = {le128:1, '256':2, '512':3, '1024':4}) {
  return Object.entries(values).map(([window, value]) =>
    `tunnel_relay_http_initial_response_windows_total{window_kib="${window}"} ${value}`).join('\n') + '\n';
}

function httpOpenRefusalSeries(values = {
  authorization_window_expired: 1, stream_limit: 2, admission_full: 3, retention_full: 4, other: 5,
}) {
  return Object.entries(values).map(([reason, value]) =>
    `tunnel_relay_http_open_refusals_total{reason="${reason}"} ${value}`).join('\n') + '\n';
}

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
      secondMetrics.counters.listenerCapacityRefusals.device += 3;
      const ramp = rampSummary([first, {at:2_000, metrics:secondMetrics}]);
      assert.deepEqual(ramp, {sampleCount:2, durationMs:1000, peakSessions:3, peakSockets:6, peakQueue:5,
        queueCapacity:8, peakDevicePressure:1, uncertainOwners:0, deviceRefusals:3,
        registrationConflicts:0, actorBusyMicroseconds:4000});
      assert.equal(result.counters.actorCommands, 5);
      assert.equal(result.counters.actorBusyMicroseconds, 4000);
      assert.doesNotThrow(() => JSON.stringify(result));
    } finally {
      await close(server);
    }
  });
});

test('keeps unavailable caller lookups separate from unknown callers and grant refusals', async () => {
  const denied = (stage, value, route = 'http-forward') =>
    `tunnel_relay_consumer_refusals_total{route="${route}",stage="${stage}"} ${value}\n`;
  const unavailable = 'identity_lookup_unavailable';
  let suffix = '';
  const server = await listen((_request, response) => response.end(SERIES + suffix));
  try {
    const {port} = server.address();
    const first = await sample(port);
    suffix = denied(unavailable, 48) + denied(unavailable, 1, 'echo') + denied('identity', 2);
    const second = await sample(port);
    second.at = first.at + 1_000;
    assert.equal(first.metrics.counters.requestRefusalsByStage[unavailable], 0);
    const counts = summarize([first, second]).counters.requestRefusalsByStage;
    assert.equal(counts[unavailable], 49);
    assert.equal(counts.identity, 2);
    assert.equal(counts.grant, 0);
    // A newer relay's stages count together, and their names go nowhere.
    suffix = denied('unknown_stage', 3) + denied('unknown_stage', 1, 'echo') + denied('another', 2) + denied('identity', 2);
    const newer = await sample(port);
    assert.equal(newer.metrics.counters.requestRefusalsByStage.other, 6);
    assert.equal(newer.metrics.counters.requestRefusalsByStage.identity, 2);
    assert(!JSON.stringify(newer).includes('unknown_stage'));
    for (const invalid of [denied('Bad stage', 1), denied('unknown_stage', 1, 'unknown_route'),
      denied('unknown_stage', 1) + denied('unknown_stage', 1), denied('unknown_stage', -1),
      denied(unavailable, 1, 'unknown_route'),
      denied(unavailable, -1), denied(unavailable, 1) + denied(unavailable, 2)]) {
      suffix = invalid;
      await assert.rejects(sample(port), /invalid relay metrics evidence/);
    }
  } finally {
    await close(server);
  }
});

test('attributes cancellation failures only to fixed causes and rejects partial samples', async () => {
  const counters = (encoding, byte_budget, writer_full, writer_closed) =>
    Object.entries({encoding, byte_budget, writer_full, writer_closed}).map(([key, value]) =>
      `tunnel_relay_http_cancel_refusals_total{reason="${key}"} ${value}\n`).join('');
  let suffix = counters(2, 1, 6, 7);
  const server = await listen((_request, response) => {
    response.writeHead(200);
    response.end(SERIES + suffix);
  });
  try {
    const {port} = server.address();
    const first = await sample(port);
    suffix = counters(3, 3, 9, 11);
    const second = await sample(port);
    second.at = first.at + 1_000;
    assert.deepEqual(summarize([first, second]).httpCancelRefusals,
      {encoding:1, byte_budget:2, writer_full:3, writer_closed:4});
    for (const invalid of [suffix.split('\n')[0] + '\n', suffix + suffix,
      suffix.replace('encoding', 'unrecognized'), counters(1, 2, 3, -1)]) {
      suffix = invalid;
      await assert.rejects(sample(port), /invalid relay metrics evidence/);
    }
  } finally {
    await close(server);
  }
});

test('counts delayed credit once per retry path and rejects inconsistent samples', async () => {
  const triggers = (read, command, sweep) => Object.entries({read, command, sweep}).map(([key, value]) =>
    `tunnel_relay_http_delayed_credit_bytes_total{trigger="${key}"} ${value}\n`).join('');
  let suffix = triggers(1, 2, 3);
  const server = await listen((_request, response) => {
    response.writeHead(200);
    response.end(SERIES + suffix);
  });
  try {
    const {port} = server.address();
    const first = await sample(port);
    suffix = triggers(12, 1048578, 10);
    const second = await sample(port);
    second.at = first.at + 1_000;
    assert.deepEqual(summarize([first, second]).httpDelayedCreditBytes,
      {read:11, command:1048576, sweep:7});
    const middle = structuredClone(second);
    middle.at -= 500;
    middle.metrics.httpDelayedCreditBytes.sweep = 0;
    assert.throws(() => summarize([first, middle, second]), /invalid relay metrics evidence/);
    delete middle.metrics.httpDelayedCreditBytes;
    assert.throws(() => summarize([first, middle]), /invalid relay metrics evidence/);
    assert.throws(() => summarize([middle, second]), /invalid relay metrics evidence/);
    for (const invalid of [
      triggers(1, 2, 3).split('\n')[0] + '\n',
      triggers(1, 2, 3) + triggers(1, 2, 3),
      triggers(1, 2, 3).replace('sweep', 'unrecognized'),
      triggers(1, 2, -1),
    ]) {
      suffix = invalid;
      await assert.rejects(sample(port), /invalid relay metrics evidence/);
    }
  } finally {
    await close(server);
  }
});

test('opening counters distinguish the first early DATA from a reserved OPEN', async () => {
  let calls = 0;
  const server = await listen((_request, response) => {
    const counts = calls++ ? {ordinary:8, reserved:30, early_data:27} : {ordinary:2, reserved:8, early_data:7};
    response.end(SERIES + Object.entries(counts).map(([mode, value]) =>
      "tunnel_relay_http_openings_total{mode=\"" + mode + "\"} " + value + "\n").join(''));
  });
  try {
    const {port} = server.address();
    const first = await sample(port);
    const second = await sample(port);
    second.at = first.at + 1_000;
    assert.deepEqual(summarize([first, second]).httpOpenings, {ordinary:6, reserved:22, early_data:20});
  } finally {
    await close(server);
  }
});

test('HTTP OPEN refusal counters are optional, fixed-label and delta-based', async () => {
  let calls = 0;
  const server = await listen((_request, response) => {
    const counts = calls++
      ? {authorization_window_expired:7, stream_limit:11, admission_full:13, retention_full:17, other:19}
      : {authorization_window_expired:2, stream_limit:3, admission_full:5, retention_full:7, other:11};
    response.end(SERIES + httpOpenRefusalSeries(counts));
  });
  try {
    const first = await sample(server.address().port);
    const second = await sample(server.address().port);
    second.at = first.at + 1_000;
    assert.deepEqual(first.metrics.httpOpenRefusals,
      {authorization_window_expired:2, stream_limit:3, admission_full:5, retention_full:7, other:11});
    assert.deepEqual(summarize([first, second]).httpOpenRefusals,
      {authorization_window_expired:5, stream_limit:8, admission_full:8, retention_full:10, other:8});

    const reset = structuredClone(second);
    reset.metrics.httpOpenRefusals.other = 0;
    assert.throws(() => summarize([first, reset]), /invalid relay metrics evidence/);
  } finally {
    await close(server);
  }
});

test('historic relays may omit HTTP OPEN refusal counters', async () => {
  const server = await listen((_request, response) => response.end(SERIES));
  try {
    const first = await sample(server.address().port);
    const second = await sample(server.address().port);
    second.at = first.at + 1_000;
    assert.equal(first.metrics.httpOpenRefusals, undefined);
    assert.equal(summarize([first, second]).httpOpenRefusals, undefined);
  } finally {
    await close(server);
  }
});

test('HTTP OPEN refusal counters reject partial, duplicate and unknown evidence', async () => {
  const valid = httpOpenRefusalSeries();
  const server = await listen((_request, response) => response.end(SERIES + valid));
  try {
    const first = await sample(server.address().port);
    const partial = structuredClone(first);
    delete partial.metrics.httpOpenRefusals.other;
    partial.at += 1_000;
    assert.throws(() => summarize([first, partial]), /invalid relay metrics evidence/);
  } finally {
    await close(server);
  }

  for (const suffix of [
    valid.split('\n')[0] + '\n',
    valid + valid,
    valid.replace('stream_limit', 'unrecognized'),
    valid.replace('{reason="other"}', '{reason="other",extra="x"}'),
    valid.replace(' 2\n', ' -1\n'),
  ]) {
    const invalid = await listen((_request, response) => response.end(SERIES + suffix));
    try {
      await assert.rejects(sample(invalid.address().port), /invalid relay metrics evidence/);
    } finally {
      await close(invalid);
    }
  }

  let suffix = valid;
  const changing = await listen((_request, response) => response.end(SERIES + suffix));
  try {
    const first = await sample(changing.address().port);
    suffix = '';
    const second = await sample(changing.address().port);
    second.at = first.at + 1_000;
    assert.throws(() => summarize([first, second]), /invalid relay metrics evidence/);
  } finally {
    await close(changing);
  }
});

test('rotation windows bracket only changing adjacent scrapes and preserve deltas', () => {
  const samples = [
    {metrics:{rotation:{freezeHoldHeld:0, freezeHoldAdmitted:0}}},
    {metrics:{rotation:{freezeHoldHeld:2, freezeHoldAdmitted:1}}},
    {metrics:{rotation:{freezeHoldHeld:2, freezeHoldAdmitted:1}}},
    {metrics:{rotation:{freezeHoldHeld:4, freezeHoldAdmitted:4}}},
  ];
  const brackets = [
    {before:900, after:910},
    {before:1900, after:1910},
    {before:2900, after:2910},
    {before:3900, after:3910},
  ];
  assert.deepEqual(
    rotationWindows(samples, brackets, 1_000, {freezeHoldHeld:4, freezeHoldAdmitted:4}),
    [
      {fromMs:-100, throughMs:910, held:2, admitted:1},
      {fromMs:1_900, throughMs:2_910, held:2, admitted:3},
    ],
  );
  assert.deepEqual(
    rotationWindows(
      [{metrics:{rotation:{freezeHoldHeld:4, freezeHoldAdmitted:4}}},
       {metrics:{rotation:{freezeHoldHeld:5, freezeHoldAdmitted:7}}}],
      [{before:10n, after:20n}, {before:1_000_000_010n, after:1_000_001_010n}],
      10n,
      {freezeHoldHeld:1, freezeHoldAdmitted:3},
    ),
    [{fromMs:0, throughMs:1_001, held:1, admitted:3}],
  );
});

test('rotation windows omit unsafe or incomplete optional diagnostics', () => {
  const samples = [
    {metrics:{rotation:{freezeHoldHeld:0, freezeHoldAdmitted:0}}},
    {metrics:{rotation:{freezeHoldHeld:1, freezeHoldAdmitted:0}}},
  ];
  const brackets = [{before:0, after:1}, {before:2, after:3}];
  const totals = {freezeHoldHeld:1, freezeHoldAdmitted:0};
  const zero = {freezeHoldHeld:0, freezeHoldAdmitted:0};
  assert.deepEqual(rotationWindows([samples[0], samples[0]], brackets, 0, zero), []);
  for (const second of [{before:0, after:3}, {before:3, after:2}, {before:2, after:780_001},
                        {before:2, after:NaN}, {before:1, after:2n}]) {
    assert.equal(rotationWindows(samples, [brackets[0],second], 0, totals), undefined);
  }
  assert.equal(rotationWindows(samples.toReversed(), brackets, 0, totals), undefined);
  assert.equal(rotationWindows(samples, brackets, 0, {freezeHoldHeld:0, freezeHoldAdmitted:0}), undefined);
  assert.equal(rotationWindows([
    samples[0],
    {metrics:{rotation:{freezeHoldHeld:Number.MAX_SAFE_INTEGER + 1, freezeHoldAdmitted:0}}},
  ], brackets, 0, {freezeHoldHeld:1, freezeHoldAdmitted:0}), undefined);
  assert.equal(rotationWindows(samples, brackets.slice(0, 1), 0, {freezeHoldHeld:1, freezeHoldAdmitted:0}), undefined);
  assert.equal(
    rotationWindows(samples, [{before:-121_000, after:-120_999}, brackets[1]], 0,
      {freezeHoldHeld:1, freezeHoldAdmitted:0}),
    undefined,
  );
});

test('exit journal notices and repeated admission waits use independent counters', async () => {
  let calls = 0;
  const server = await listen((_request, response) => {
    const counts = calls++ ? {released:48, batches:7, waits:14} : {released:12, batches:2, waits:0};
    response.end(SERIES + Object.entries(counts).map(([event, value]) =>
      "tunnel_relay_http_reclamation_total{event=\"" + event + "\"} " + value + "\n").join(''));
  });
  try {
    const first = await sample(server.address().port);
    const last = await sample(server.address().port);
    last.at = first.at + 1_000;
    assert.deepEqual(summarize([first, last]).httpReclamation, {released:36, batches:5, waits:14});
  } finally {
    await close(server);
  }
});

test('parses all four optional HTTP initial response windows and emits deltas', async () => {
  let calls = 0;
  const server = await listen((_request, response) => {
    response.writeHead(200);
    response.end(SERIES + httpWindowSeries(calls++ ? {le128:7, '256':8, '512':10, '1024':11}
      : {le128:2, '256':3, '512':4, '1024':5}));
  });
  try {
    const {port} = server.address();
    const first = await sample(port);
    const second = await sample(port);
    second.at = first.at + 1_000;
    assert.deepEqual(first.metrics.httpInitialResponseWindows, {le128:2, '256':3, '512':4, '1024':5});
    assert.deepEqual(summarize([first, second]).httpInitialResponseWindows,
      {le128:5, '256':5, '512':6, '1024':6});
  } finally {
    await close(server);
  }
});

test('HTTP initial response windows are all-or-none and monotonic', async () => {
  const server = await listen((_request, response) => {
    response.writeHead(200);
    response.end(SERIES + httpWindowSeries({le128:2, '256':3, '512':4, '1024':5}));
  });
  try {
    const {port} = server.address();
    const first = await sample(port);
    const reset = structuredClone(first);
    reset.at += 1_000;
    reset.metrics.httpInitialResponseWindows['256'] = 0;
    assert.throws(() => summarize([first, reset]), /invalid relay metrics evidence/);
  } finally {
    await close(server);
  }

  for (const suffix of [
    'tunnel_relay_http_initial_response_windows_total{window_kib="le128"} 1\n',
    httpWindowSeries() + 'tunnel_relay_http_initial_response_windows_total{window_kib="le128"} 1\n',
    httpWindowSeries({le128:1, '256':2, '512':3, '1024':4})
      .replace('window_kib="1024"', 'window_kib="2048"'),
  ]) {
    const invalid = await listen((_request, response) => {
      response.writeHead(200);
      response.end(SERIES + suffix);
    });
    try {
      await assert.rejects(sample(invalid.address().port), /invalid relay metrics evidence/);
    } finally {
      await close(invalid);
    }
  }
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

test('socket reservations and local permits are separate optional gauges', async () => {
  const slots = 'tunnel_relay_device_socket_slots 40164\n';
  const permits = 'tunnel_relay_device_ingress_permits_in_use 40157\n';
  let suffix = '';
  const fleet = SERIES.replace('device_sessions 2\n', 'device_sessions 20000\n')
    .replace('device_sockets 4\n', 'device_sockets 40000\n');
  const server = await listen((_request, response) => response.end(fleet + suffix));
  try {
    const {port} = server.address();
    const legacy = await sample(port);
    suffix = slots + permits;
    const first = await sample(port);
    const next = structuredClone(first);
    next.at += 1000;
    Object.assign(next.metrics, {deviceSocketSlots:40000, deviceIngressPermits:40001});
    const {sampled} = summarize([first, next]);
    assert.deepEqual(sampled.deviceSocketSlots, {min:40000, max:40164});
    assert.deepEqual(sampled.deviceIngressPermits, {min:40001, max:40157});
    assert.deepEqual(sampled.deviceSockets, {min:40000, max:40000});
    const ramp = rampSummary([first, next]);
    assert.equal(ramp.peakSocketSlots, 40164);
    assert.equal(ramp.peakIngressPermits, 40157);
    assert.equal(ramp.peakSockets, 40000);
    assert.equal(ramp.ingressHighWater, undefined);

    const high = 'tunnel_relay_device_ingress_permits_high_water 40157\n';
    suffix = slots + permits + high;
    const start = await sample(port);
    const end = structuredClone(start);
    start.metrics.deviceIngressPermits = 40000;
    start.metrics.deviceIngressHighWater = 40002;
    end.metrics.deviceIngressPermits = 40001;
    end.at += 1000;
    const peak = summarize([start, end]).sampled;
    assert.deepEqual(peak.deviceIngressHighWater, {min:40002, max:40157});
    assert.equal(peak.deviceIngressPermits.max, 40001);
    assert.equal(rampSummary([start, end]).ingressHighWater, 40157);
    for (const bad of [high, slots + permits + high + high, slots + permits + high.replace('40157', '40156')]) {
      suffix = bad;
      await assert.rejects(sample(port), /invalid relay metrics evidence/);
    }
    for (const bad of [40001, -1, 0.5, 2 ** 53, undefined]) {
      const reset = structuredClone(end);
      if (bad === undefined) delete reset.metrics.deviceIngressHighWater;
      else reset.metrics.deviceIngressHighWater = bad;
      assert.throws(() => summarize([start, reset]), /invalid relay metrics evidence/);
    }
    const missing = structuredClone(start);
    delete missing.metrics.deviceIngressHighWater;
    assert.throws(() => summarize([missing, end]), /invalid relay metrics evidence/);
    legacy.at = first.at - 1;
    assert.throws(() => summarize([legacy, next]), /invalid relay metrics evidence/);
    legacy.at = next.at + 1;
    assert.throws(() => summarize([next, legacy]), /invalid relay metrics evidence/);
    for (suffix of [slots, permits, slots + slots + permits, slots + permits + permits,
      slots + permits.replace(' 40157', ' -1'), permits + slots.replace(' 40164', '{id="x"} 40164')]) {
      await assert.rejects(sample(port), /invalid relay metrics evidence/);
    }
  } finally {
    await close(server);
  }
});

test('fleet maintenance samples preserve maxima, backlog ranges and counter deltas', async () => {
  const names = ['policy_ticks_total', 'policy_tick_microseconds_total', 'policy_tick_max_microseconds',
    'maintenance_due_dispatches_total', 'maintenance_identity_rechecks_total',
    'maintenance_oldest_confirmed_lease_age_milliseconds', 'maintenance_queued', 'maintenance_in_flight',
    'maintenance_identity_lookup_errors_total', 'maintenance_identity_timeouts_total', 'maintenance_renew_errors_total',
    'maintenance_unknown_owner_writes_total', 'maintenance_unknown_owner_readbacks_total', 'maintenance_authority_session_closures_total'];
  const valid = names.map((name, i) => 'tunnel_relay_actor_' + name + ' ' + (10 + i) + '\n').join('');
  let suffix = valid;
  const server = await listen((_request, response) => response.end(SERIES + suffix));
  try {
    const {port} = server.address();
    const first = await sample(port);
    const last = structuredClone(first);
    last.at += 1000;
    Object.assign(last.metrics.maintenance, {ticks:14, tickMicroseconds:45, maxTickMicroseconds:20,
      dueDispatches:15, identityRechecks:24, oldestLeaseAgeMs:10, queued:3, inFlight:64,
      identityLookupErrors:22, identityTimeouts:21, renewErrors:21,
      unknownOwnerWrites:27, unknownOwnerReadbacks:27, authoritySessionClosures:28});
    assert.deepEqual(summarize([first, last]).optional.maintenance, {
      ticks:4, tickMicroseconds:34, maxTickMicroseconds:20, dueDispatches:2, identityRechecks:10,
      identityLookupErrors:4, identityTimeouts:2, renewErrors:1,
      unknownOwnerWrites:6, unknownOwnerReadbacks:5, authoritySessionClosures:5,
      oldestLeaseAgeMs:{min:10,max:15}, queued:{min:3,max:16}, inFlight:{min:17,max:64},
    });
    const ramp = rampSummary([first, last]);
    assert.equal(ramp.peakLeaseAgeMs, 15);
    assert.equal(ramp.peakMaintenanceQueued, 16);
    assert.equal(ramp.peakMaintenanceInFlight, 64);
    assert.equal(ramp.dueDispatches, 2);
    assert.equal(ramp.identityRechecks, 10);
    for (const [key, expected] of Object.entries({identityLookupErrors:4, identityTimeouts:2, renewErrors:1,
      unknownOwnerWrites:6, unknownOwnerReadbacks:5, authoritySessionClosures:5})) assert.equal(ramp[key], expected);
    for (const key of ['ticks', 'maxTickMicroseconds', 'dueDispatches', 'identityRechecks',
      'identityLookupErrors', 'identityTimeouts', 'renewErrors',
      'unknownOwnerWrites', 'unknownOwnerReadbacks', 'authoritySessionClosures']) {
      const reset = structuredClone(first);
      reset.at += 500;
      reset.metrics.maintenance[key] = 1;
      assert.throws(() => summarize([first, reset, last]));
    }
    const missing = structuredClone(last);
    delete missing.metrics.maintenance;
    assert.throws(() => summarize([first, missing]));
    for (suffix of [valid.slice(valid.indexOf('\n')+1), valid + valid,
      valid.replace(' 10\n', ' -1\n'), valid.replace(' 11\n', '{name="x"} 11\n')]) {
      await assert.rejects(sample(port), /invalid relay metrics evidence/);
    }
  } finally {
    await close(server);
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

test('compression counters are read as differences with every label', async () => {
  let calls = 0;
  const family = (name, label, keys, value) => keys.map(key =>
    `tunnel_relay_http_body_zstd_${name}_total{${label}="${key}"} ${value}\n`).join('');
  const server = await listen((_request, response) => {
    const n = ++calls;
    response.end(SERIES + ['raw_bytes', 'wire_bytes', 'records'].map((name, i) =>
      family(name, 'direction', ['compress', 'expand'], n * (i + 1))).join('') +
      family('misses', 'reason', ['little_saving', 'over_ratio', 'compressor_failed', 'unexpected_frame'], 4 * n) +
      family('untried', 'reason', ['short_body', 'compressed_type', 'short_chunk', 'private'], 5 * n) +
      family('failures', 'reason', ['corrupt', 'local', 'header', 'not_negotiated'], 0) +
      family('streams', 'outcome', ['selected', 'not_allowed', 'session_off', 'near_exit', 'busy_relay'], 6 * n));
  });
  try {
    const {port} = server.address();
    const first = await sample(port);
    const second = await sample(port);
    second.at = first.at + 1_000;
    const summary = summarize([first, second]);
    assert.deepEqual(summary.bodyZstdRawBytes, {compress:1, expand:1});
    assert.deepEqual(summary.bodyZstdWireBytes, {compress:2, expand:2});
    assert.equal(summary.bodyZstdMisses.little_saving, 4);
    assert.equal(summary.bodyZstdUntried.short_body, 5);
    assert.equal(summary.bodyZstdFailures.corrupt, 0);
    assert.equal(summary.bodyZstdStreams.selected, 6);
  } finally {
    await close(server);
  }
});
