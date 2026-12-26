'use strict';

const http = require('node:http');
const HOST = '127.0.0.1';
const TIMEOUT = 2_000;
const MAX_BODY = 256 * 1024;
const LISTENERS = ['consumer', 'device'];
const ROUTES = ['devices', 'services', 'echo', 'stream', 'http-forward', 'fs', 'other'];
const STAGES = [
  'bearer', 'token', 'algorithm', 'kid', 'claims', 'identity', 'identity_lookup_unavailable',
  'verifier_configuration', 'scope', 'grant', 'rotation_freeze', 'other',
];
const PHASES = ['active', 'preparing', 'quiescing', 'draining', 'committing', 'retiring', 'aborting', 'recovering', 'closed'];
const OUTCOMES = ['commit', 'abort', 'recovery', 'session_loss'];
const REASONS = ['after_bound', 'hold_full', 'revocation'];
const REFUSALS = 'tunnel_relay_consumer_refusals_total';
const LOCAL_STAGES = ['identity', 'selection', 'grant', 'admission', 'open', 'head'];
const LOCAL_HEADS = 'tunnel_relay_http_proxy_local_heads_total';
const LOCAL_TIMES = 'tunnel_relay_http_proxy_local_stage_microseconds_total';
// Each optional family can be absent on older builds. When present it
// must include its complete set of labels throughout a measurement.
const HTTP_COUNTERS = new Map([
  ['tunnel_relay_http_openings_total',
    {path:'httpOpenings', label:'mode', keys:['ordinary', 'reserved', 'early_data']}],
  ['tunnel_relay_http_open_refusals_total',
    {path:'httpOpenRefusals', label:'reason', keys:['authorization_window_expired', 'stream_limit', 'admission_full', 'retention_full', 'other']}],
  ['tunnel_relay_http_reclamation_total',
    {path:'httpReclamation', label:'event', keys:['released', 'batches', 'waits']}],
  ['tunnel_relay_http_initial_response_windows_total',
    {path:'httpInitialResponseWindows', label:'window_kib', keys:['le128', '256', '512', '1024']}],
  ['tunnel_relay_http_delayed_credit_bytes_total',
    {path:'httpDelayedCreditBytes', label:'trigger', keys:['read', 'command', 'sweep']}],
  ['tunnel_relay_http_cancel_refusals_total',
    {path:'httpCancelRefusals', label:'reason', keys:['encoding', 'byte_budget', 'writer_full', 'writer_closed']}],
  ['tunnel_relay_http_body_zstd_raw_bytes_total',
    {path:'bodyZstdRawBytes', label:'direction', keys:['compress', 'expand']}],
  ['tunnel_relay_http_body_zstd_wire_bytes_total',
    {path:'bodyZstdWireBytes', label:'direction', keys:['compress', 'expand']}],
  ['tunnel_relay_http_body_zstd_records_total',
    {path:'bodyZstdRecords', label:'direction', keys:['compress', 'expand']}],
  ['tunnel_relay_http_body_zstd_misses_total',
    {path:'bodyZstdMisses', label:'reason', keys:['little_saving', 'over_ratio', 'compressor_failed', 'unexpected_frame']}],
  ['tunnel_relay_http_body_zstd_untried_total',
    {path:'bodyZstdUntried', label:'reason', keys:['short_body', 'compressed_type', 'short_chunk', 'private']}],
  ['tunnel_relay_http_body_zstd_failures_total',
    {path:'bodyZstdFailures', label:'reason', keys:['corrupt', 'local', 'header', 'not_negotiated']}],
  ['tunnel_relay_http_body_zstd_streams_total',
    {path:'bodyZstdStreams', label:'outcome', keys:['selected', 'not_allowed', 'session_off', 'near_exit', 'busy_relay']}],
]);
const SOCKET_GAUGES = new Map([
  ['tunnel_relay_device_socket_slots', 'deviceSocketSlots'],
  ['tunnel_relay_device_ingress_permits_in_use', 'deviceIngressPermits'],
  ['tunnel_relay_device_ingress_permits_high_water', 'deviceIngressHighWater'],
]);
const MAINTENANCE = new Map([
  ['tunnel_relay_actor_policy_ticks_total', 'ticks'],
  ['tunnel_relay_actor_policy_tick_microseconds_total', 'tickMicroseconds'],
  ['tunnel_relay_actor_policy_tick_max_microseconds', 'maxTickMicroseconds'],
  ['tunnel_relay_actor_maintenance_due_dispatches_total', 'dueDispatches'],
  ['tunnel_relay_actor_maintenance_identity_rechecks_total', 'identityRechecks'],
  ['tunnel_relay_actor_maintenance_identity_lookup_errors_total', 'identityLookupErrors'],
  ['tunnel_relay_actor_maintenance_identity_timeouts_total', 'identityTimeouts'],
  ['tunnel_relay_actor_maintenance_renew_errors_total', 'renewErrors'],
  ['tunnel_relay_actor_maintenance_unknown_owner_writes_total', 'unknownOwnerWrites'],
  ['tunnel_relay_actor_maintenance_unknown_owner_readbacks_total', 'unknownOwnerReadbacks'],
  ['tunnel_relay_actor_maintenance_authority_session_closures_total', 'authoritySessionClosures'],
  ['tunnel_relay_actor_maintenance_oldest_confirmed_lease_age_milliseconds', 'oldestLeaseAgeMs'],
  ['tunnel_relay_actor_maintenance_queued', 'queued'],
  ['tunnel_relay_actor_maintenance_in_flight', 'inFlight'],
]);
const RAMP_COUNTERS = ['dueDispatches', 'identityRechecks',
  'identityLookupErrors', 'identityTimeouts', 'renewErrors',
  'unknownOwnerWrites', 'unknownOwnerReadbacks', 'authoritySessionClosures'];
const MAINTENANCE_COUNTERS = ['ticks', 'tickMicroseconds', ...RAMP_COUNTERS];
const MAINTENANCE_GAUGES = ['oldestLeaseAgeMs', 'queued', 'inFlight'];
const SERIES = [
  ['tunnel_relay_queue_bytes', 'queueBytes', 'g', null, null, 'queueBytes'],
  ['tunnel_relay_replay_bytes', 'replayBytes', 'g', null, null, 'replayBytes'],
  ['tunnel_relay_streams', 'streams', 'g', null, null, 'streams'],
  ['tunnel_relay_actor_queue_depth', 'actorQueueDepth', 'g', null, null, 'actorQueueDepth'],
  ['tunnel_relay_actor_queue_capacity', 'actorQueueCapacity', 'g', null, null, 'actorQueueCapacity'],
  ['tunnel_relay_device_sockets', 'deviceSockets', 'g', null, null, 'deviceSockets:n'],
  ['tunnel_relay_device_sessions', 'deviceSessions', 'g', null, null, 'deviceSessions:n'],
  ['tunnel_relay_sessions_rotating', 'sessionsRotating', 'g', null, null, 'sessionsRotating'],
  ['tunnel_relay_sessions_owner_write_unknown', 'sessionsOwnerWriteUnknown', 'g', null, null, 'sessionsOwnerWriteUnknown:n'],
  ['tunnel_relay_ready', 'ready', 'g', null, null, 'ready:n'],
  ['tunnel_relay_actor_commands_total', 'actorCommands', 'c', null, null, null, 'actorCommands'],
  ['tunnel_relay_actor_busy_microseconds_total', 'actorBusyMicroseconds', 'c', null, null, null, 'actorBusyMicroseconds'],
  ['tunnel_relay_application_dispatches_total', 'counters.dispatches', 'c', null, null, null, 'dispatches'],
  ['tunnel_relay_control_registration_conflicts_total', 'counters.controlRegistrationConflicts', 'c', null, null, null, 'failures.controlRegistrationConflicts'],
  ['tunnel_relay_consumer_write_timeouts_total', 'counters.consumerWriteTimeouts', 'c', null, null, null, 'failures.consumerWriteTimeouts'],
  ['tunnel_relay_http_writer_parks_total', 'counters.httpWriterParks', 'c', null, null, null, 'failures.httpWriterParks'],
  ['tunnel_relay_http_writer_reparks_total', 'counters.httpWriterReparks', 'c', null, null, null, 'failures.httpWriterReparks'],
  ['tunnel_relay_listener_under_pressure', 'pressure', 'g', { listener: LISTENERS }, null, 'pressure', null, 'listener'],
  ['tunnel_relay_listener_pressure_episodes_total', 'counters.listenerPressureEpisodes', 'c', { listener: LISTENERS }, { listener: 'consumer' }, null, 'listener.pressureEpisodes'],
  ['tunnel_relay_listener_capacity_refusals_total', 'counters.listenerCapacityRefusals', 'c', { listener: LISTENERS }, null, null, 'listener.capacityRefusals', 'listener'],
  ['tunnel_relay_listener_capacity_refusals_total', 'counters.consumerCapacityRefusals', 'c', { listener: LISTENERS }, { listener: 'consumer' }, null, 'consumerCapacityRefusals'],
  ['tunnel_relay_listener_fairness_handoffs_total', 'counters.listenerFairnessHandoffs', 'c', { listener: LISTENERS }, { listener: 'consumer' }, null, 'listener.fairnessHandoffs'],
  ['tunnel_relay_listener_fairness_recycled_total', 'counters.listenerFairnessRecycled', 'c', { listener: LISTENERS }, { listener: 'consumer' }, null, 'listener.fairnessRecycled'],
  [REFUSALS, 'counters.requestRefusalsByStage', 'c', { route: ROUTES, stage: STAGES }, null, null, 'requestRefusalsByStage', 'stage'],
  ['tunnel_relay_sessions_by_rotation_phase', 'rotation.sessionsByPhase', 'g', { phase: PHASES }, null, null, null, 'phase'],
  ['tunnel_relay_rotation_freeze_hold_held_total', 'rotation.freezeHoldHeld', 'c', null, null, null, 'rotation.freezeHoldHeld'],
  ['tunnel_relay_rotation_freeze_hold_current', 'rotation.freezeHoldCurrent', 'g', null, null, null, 'rotation.freezeHoldCurrent'],
  ['tunnel_relay_rotation_freeze_hold_admitted_total', 'rotation.freezeHoldAdmitted', 'c', null, null, null, 'rotation.freezeHoldAdmitted'],
  ['tunnel_relay_rotation_freeze_hold_released_with_deferred_writes_total', 'rotation.freezeHoldReleasedWithDeferredWrites', 'c', null, null, null, 'rotation.freezeHoldReleasedWithDeferredWrites'],
  ['tunnel_relay_rotation_freeze_hold_cancelled_total', 'rotation.freezeHoldCancelled', 'c', null, null, null, 'rotation.freezeHoldCancelled'],
  ['tunnel_relay_rotation_freeze_hold_max_wait_ms', 'rotation.freezeHoldMaxWaitMs', 'g'],
  ['tunnel_relay_rotation_freeze_hold_released_total', 'rotation.freezeHoldReleased', 'c', { outcome: OUTCOMES }, null, null, 'rotation.freezeHoldReleased', 'outcome'],
  ['tunnel_relay_rotation_freeze_hold_refused_total', 'rotation.freezeHoldRefused', 'c', { reason: REASONS }, null, null, 'rotation.freezeHoldRefused', 'reason'],
].map((entry) => Object.freeze({
  metric: entry[0], path: entry[1], kind: entry[2], labels: entry[3], select: entry[4],
  range: entry[5] && entry[5].split(':')[0], noPeak: entry[5]?.endsWith(':n'),
  counter: entry[6], by: entry[7],
}));
const BY_METRIC = new Map();
for (const row of SERIES) {
  if (!BY_METRIC.has(row.metric)) BY_METRIC.set(row.metric, []);
  BY_METRIC.get(row.metric).push(row);
}
const COUNTERS = SERIES.filter((row) => row.counter);
const REQUIRED = SERIES.filter((row) => !row.metric.includes('consumer_refusals'));
function bad() { return new Error('invalid relay metrics evidence'); }
function own(object, key) { return Object.prototype.hasOwnProperty.call(object, key); }
function plain(value) { return value !== null && typeof value === 'object' && !Array.isArray(value); }
function get(object, path) { return path.split('.').reduce((value, key) => value?.[key], object); }
function put(object, path, value) { const parts = path.split('.'); let target = object; for (let i = 0; i < parts.length - 1; i += 1) target = target[parts[i]]; target[parts.at(-1)] = value; }
function zeros(keys) { return Object.fromEntries(keys.map((key) => [key, 0])); }
function integer(token, signed = false) { if (!/^[+-]?[0-9]+$/.test(token)) throw bad(); const value = Number(token); if (!Number.isSafeInteger(value) || (!signed && value < 0)) throw bad(); return value; }
function labels(text) {
  const result = Object.create(null);
  if (!text) return result;
  for (const part of text.split(',')) {
    const match = /^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*"((?:\\.|[^"\\])*)"\s*$/.exec(part);
    if (!match || own(result, match[1]) || /\\(?![n"\\])/.test(match[2])) throw bad();
    result[match[1]] = match[2].replaceAll('\\n', '\n').replaceAll('\\"', '"').replaceAll('\\\\', '\\');
  }
  return result;
}
function parseLine(line) {
  const match = /^([^ \t]+)[ \t]+([^ \t]+)$/.exec(line); if (!match) throw bad();
  const brace = match[1].indexOf('{'); const name = brace < 0 ? match[1] : match[1].slice(0, brace);
  if (!/^[a-zA-Z_:][a-zA-Z0-9_:]*$/.test(name)) throw bad();
  if (brace < 0) return { name, labels: {}, value: match[2] };
  const token = match[1]; if (!token.endsWith('}') || token.indexOf('{', brace + 1) >= 0) throw bad();
  return { name, labels: labels(token.slice(brace + 1, -1)), value: match[2] };
}
function exactLabels(actual, expected) {
  const keys = Object.keys(actual);
  if (!expected || keys.length !== Object.keys(expected).length) throw bad();
  for (const [key, allowed] of Object.entries(expected)) if (!allowed.includes(actual[key])) throw bad();
}
function initial() {
  const metrics = { pressure: {}, counters: {}, rotation: {} };
  for (const row of SERIES) {
    const current = get(metrics, row.path);
    if (row.labels && row.by && (current === undefined || (plain(current) && !Object.keys(current).length))) put(metrics, row.path, zeros(row.labels[row.by]));
  }
  return metrics;
}
function parse(text) {
  const metrics = initial();
  const seen = new Set();
  const labelsSeen = new Set();
  for (let line of text.split('\n')) {
    if (line.endsWith('\r')) line = line.slice(0, -1);
    if (line.includes('\r')) throw bad();
    if (!line.trim() || line.startsWith('#')) continue;
    const sample = parseLine(line);
    // Check each optional family after reading the complete exposition.
    if (MAINTENANCE.has(sample.name) || SOCKET_GAUGES.has(sample.name)) {
      exactLabels(sample.labels, {});
      const key = MAINTENANCE.get(sample.name) ?? SOCKET_GAUGES.get(sample.name);
      const values = MAINTENANCE.has(sample.name) ? (metrics.maintenance ??= {}) : metrics;
      if (own(values, key)) throw bad();
      values[key] = integer(sample.value);
      continue;
    }
    if (sample.name === LOCAL_HEADS || sample.name === LOCAL_TIMES) {
      const heads = sample.name === LOCAL_HEADS;
      exactLabels(sample.labels, heads ? {} : {stage:LOCAL_STAGES});
      const local = metrics.localProxy ??= {};
      const key = heads ? 'heads' : sample.labels.stage;
      if (own(local, key)) throw bad();
      local[key] = integer(sample.value);
      continue;
    }
    const family = HTTP_COUNTERS.get(sample.name);
    if (family) {
      exactLabels(sample.labels, {[family.label]:family.keys});
      const values = metrics[family.path] ??= {};
      const key = sample.labels[family.label];
      if (own(values, key)) throw bad();
      values[key] = integer(sample.value);
      continue;
    }
    const rows = BY_METRIC.get(sample.name);
    if (!rows) { integer(sample.value, true); continue; }
    // A newer relay has stages this program doesn't know. That is still a
    // refusal, and no reason to lose the whole sample.
    if (sample.name === REFUSALS && /^[a-z_]{1,64}$/.test(sample.labels.stage) && !STAGES.includes(sample.labels.stage)) {
      const unknown = `${sample.name}|${Object.entries(sample.labels).sort().join('|')}`;
      if (seen.has(unknown)) throw bad();
      seen.add(unknown);
      exactLabels({...sample.labels, stage:'other'}, rows[0].labels);
      metrics.counters.requestRefusalsByStage.other += integer(sample.value);
      continue;
    }
    for (const row of rows) exactLabels(sample.labels, row.labels || {});
    const key = `${sample.name}|${Object.entries(sample.labels).sort().join('|')}`;
    if (seen.has(key)) throw bad();
    seen.add(key);
    const value = integer(sample.value, false);
    for (const row of rows) {
      if (row.select && Object.entries(row.select).some(([keyName, valueName]) => sample.labels[keyName] !== valueName)) continue;
      if ((row.path === 'ready' || row.path === 'pressure') && value > 1) throw bad();
      if (row.by) {
        const label = sample.labels[row.by];
        const map = get(metrics, row.path);
        if (!map || !own(map, label)) throw bad();
        if (row.counter && row.path.includes('requestRefusals')) map[label] += value;
        else map[label] = value;
        labelsSeen.add(`${row.metric}|${row.by}|${row.path}|${label}`);
      } else {
        if (get(metrics, row.path) !== undefined) throw bad();
        put(metrics, row.path, value);
      }
    }
  }
  validateHttpCounters(metrics);
  for (const row of REQUIRED) {
    if (row.labels && row.by) {
      const required = row.labels[row.by];
      if (!required.every((key) => labelsSeen.has(`${row.metric}|${row.by}|${row.path}|${key}`))) throw bad();
    } else if (get(metrics, row.path) === undefined) throw bad();
  }
  if (metrics.actorQueueDepth > metrics.actorQueueCapacity) throw bad();
  if (metrics.localProxy) validateLocalProxy(metrics.localProxy);
  validateMaintenance(metrics.maintenance);
  validateSocketGauges(metrics);
  return metrics;
}
function body(chunks, length) { try { return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, length)); } catch { throw bad(); } }
async function sample(port) {
  if (typeof port === 'string' && /^[0-9]+$/.test(port)) port = Number(port);
  if (!Number.isInteger(port) || port < 1 || port > 65_535) throw bad();
  return new Promise((resolve, reject) => {
    let done = false;
    let timer;
    const finish = (error, result) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      error ? reject(error) : resolve(result);
    };
    let request;
    try {
      request = http.request({ host: HOST, port, path: '/metrics', method: 'GET', agent: false, headers: { connection: 'close' } });
    } catch { finish(bad()); return; }
    timer = setTimeout(() => { request.destroy(); finish(bad()); }, TIMEOUT);
    request.once('error', (error) => {
      const failure = bad();
      if (error && (error.code === 'EADDRNOTAVAIL' || error.code === 'EADDRINUSE')) failure.code = 'LOCAL_PORT';
      finish(failure);
    });
    request.once('response', (response) => {
      if (response.statusCode !== 200) { response.resume(); finish(bad()); return; }
      const declared = response.headers['content-length'];
      if (declared !== undefined && (!/^\d+$/.test(declared) || Number(declared) > MAX_BODY)) { response.resume(); finish(bad()); return; }
      const chunks = [];
      let length = 0;
      response.on('data', (chunk) => {
        length += chunk.length;
        if (length > MAX_BODY) { response.destroy(); finish(bad()); return; }
        chunks.push(chunk);
      });
      response.once('error', () => finish(bad()));
      response.once('end', () => {
        if (done) return;
        try { finish(null, { at: Date.now(), metrics: parse(body(chunks, length)) }); } catch { finish(bad()); }
      });
    });
    request.end();
  });
}

function safe(value, signed = false) { if (!Number.isSafeInteger(value) || (!signed && value < 0)) throw bad(); return value; }
function validateLocalProxy(proxy) {
  if (!plain(proxy) || Object.keys(proxy).length !== LOCAL_STAGES.length + 1) throw bad();
  safe(proxy.heads);
  for (const stage of LOCAL_STAGES) safe(proxy[stage]);
}
function validateSocketGauges(metrics) {
  // The original socket count predates both the slots/permits pair and
  // the later lifetime maximum. Preserve complete historical formats.
  const peak = own(metrics, 'deviceIngressHighWater');
  if (!peak && !own(metrics, 'deviceSocketSlots') && !own(metrics, 'deviceIngressPermits')) return;
  safe(metrics.deviceSocketSlots);
  safe(metrics.deviceIngressPermits);
  if (peak && safe(metrics.deviceIngressHighWater) < metrics.deviceIngressPermits) throw bad();
}
function validateMaintenance(values) {
  if (values === undefined) return;
  if (!plain(values) || Object.keys(values).length !== MAINTENANCE.size) throw bad();
  for (const key of MAINTENANCE.values()) safe(values[key]);
}
function validateHttpCounters(metrics) {
  for (const {path, keys} of HTTP_COUNTERS.values()) {
    const values = metrics[path];
    if (values === undefined) continue;
    if (!plain(values) || Object.keys(values).length !== keys.length ||
        keys.some(key => !own(values, key))) throw bad();
    for (const key of keys) safe(values[key]);
  }
}
function validate(metrics) {
  if (!plain(metrics)) throw bad();
  for (const row of REQUIRED) {
    if (row.labels && row.by) {
      const map = get(metrics, row.path);
      for (const key of row.labels[row.by]) safe(map?.[key]);
    } else safe(get(metrics, row.path));
  }
  for (const key of LISTENERS) if (get(metrics, 'pressure')?.[key] !== 0 && get(metrics, 'pressure')?.[key] !== 1) throw bad();
  validateHttpCounters(metrics);
  if (metrics.actorQueueDepth > metrics.actorQueueCapacity) throw bad();
  return metrics;
}
function delta(samples, path, key) {
  const first = get(samples[0].metrics, path);
  const last = get(samples.at(-1).metrics, path);
  const a = key ? first[key] : first;
  const b = key ? last[key] : last;
  if (b < a) throw bad();
  return b - a;
}
function ranges(samples, path, peak = true) {
  let min;
  let max;
  for (const item of samples) { const value = get(item.metrics, path); min = min === undefined ? value : Math.min(min, value); max = max === undefined ? value : Math.max(max, value); }
  return peak ? { min, max, peak: max } : { min, max };
}
function mapDelta(samples, path, keys) { return Object.fromEntries(keys.map((key) => [key, delta(samples, path, key)])); }

// The counters are read at some point inside each scrape. A change
// therefore falls between the earlier start and the later end. Round
// outwards. Never attribute the whole gap to the handover.
function rotationWindows(samples, brackets, started, expected) {
  if (!Array.isArray(samples) || samples.length < 2 || samples.length > 700 ||
      !Array.isArray(brackets) || brackets.length !== samples.length) return undefined;
  const relative = value => {
    if (typeof value === 'bigint' && typeof started === 'bigint') return Number(value - started) / 1e6;
    if (Number.isFinite(value) && Number.isFinite(started)) return value - started;
    return NaN;
  };
  const valid = value => Number.isSafeInteger(value) && value >= 0;
  const windows = [];
  let sumHeld = 0, sumAdmitted = 0, previous, previousStart, previousEnd;
  for (let i = 0; i < samples.length; i++) {
    const current = samples[i]?.metrics?.rotation;
    const start = relative(brackets[i]?.before);
    const end = relative(brackets[i]?.after);
    if (!valid(current?.freezeHoldHeld) || !valid(current?.freezeHoldAdmitted) ||
        !Number.isFinite(start) || !Number.isFinite(end) || start < -120_000 ||
        end > 780_000 || end < start || (i && start < previousEnd)) return undefined;
    if (previous) {
      const held = current.freezeHoldHeld - previous.freezeHoldHeld;
      const admitted = current.freezeHoldAdmitted - previous.freezeHoldAdmitted;
      if (held < 0 || admitted < 0) return undefined;
      if (held || admitted) {
        windows.push({fromMs:Math.floor(previousStart), throughMs:Math.ceil(end), held, admitted});
        sumHeld += held;
        sumAdmitted += admitted;
      }
    }
    previous = current;
    previousStart = start;
    previousEnd = end;
  }
  if (sumHeld !== expected?.freezeHoldHeld || sumAdmitted !== expected?.freezeHoldAdmitted) return undefined;
  return windows;
}

function summarize(samples) {
  if (!Array.isArray(samples) || samples.length < 2) throw bad();
  const local = samples[0]?.metrics?.localProxy !== undefined;
  for (let i = 0; i < samples.length; i += 1) {
    if (!plain(samples[i]) || !Number.isSafeInteger(samples[i].at) || (i && samples[i].at <= samples[i - 1].at)) throw bad();
    validate(samples[i].metrics);
    validateSocketGauges(samples[i].metrics);
    if (i) {
      const current = samples[i].metrics;
      const previous = samples[i - 1].metrics;
      for (const key of SOCKET_GAUGES.values()) if (own(current, key) !== own(previous, key)) throw bad();
      if (current.deviceIngressHighWater < previous.deviceIngressHighWater) throw bad();
    }
    const currentMaintenance = samples[i].metrics.maintenance;
    validateMaintenance(currentMaintenance);
    if (i) {
      const previous = samples[i - 1].metrics.maintenance;
      if ((currentMaintenance === undefined) !== (previous === undefined)) throw bad();
      if (previous && (currentMaintenance.maxTickMicroseconds < previous.maxTickMicroseconds ||
          MAINTENANCE_COUNTERS.some(key => currentMaintenance[key] < previous[key]))) throw bad();
      for (const {path, keys} of HTTP_COUNTERS.values()) {
        const current = samples[i].metrics[path];
        const previous = samples[i - 1].metrics[path];
        if ((current === undefined) !== (previous === undefined)) throw bad();
        if (current && keys.some(key => current[key] < previous[key])) throw bad();
      }
    }
    const proxy = samples[i].metrics.localProxy;
    if ((proxy !== undefined) !== local) throw bad();
    if (local) {
      validateLocalProxy(proxy);
      if (i && ['heads', ...LOCAL_STAGES].some(key => proxy[key] < samples[i - 1].metrics.localProxy[key])) throw bad();
    }
  }
  const durationMs = samples.at(-1).at - samples[0].at;
  const durationUs = durationMs * 1_000;
  if (!Number.isSafeInteger(durationUs) || durationUs <= 0) throw bad();
  for (const row of COUNTERS) {
    if (row.by) for (const key of row.labels[row.by]) delta(samples, row.path, key);
    else delta(samples, row.path);
  }
  const busy = delta(samples, 'actorBusyMicroseconds');
  if (busy > durationUs) throw bad();
  const counters = {
    actorCommands: delta(samples, 'actorCommands'),
    actorBusyMicroseconds: busy,
    consumerCapacityRefusals: delta(samples, 'counters.consumerCapacityRefusals'),
    requestRefusalsByStage: mapDelta(samples, 'counters.requestRefusalsByStage', STAGES),
    dispatches: delta(samples, 'counters.dispatches'),
    failures: {
      controlRegistrationConflicts: delta(samples, 'counters.controlRegistrationConflicts'),
      consumerWriteTimeouts: delta(samples, 'counters.consumerWriteTimeouts'),
      httpWriterParks: delta(samples, 'counters.httpWriterParks'),
      httpWriterReparks: delta(samples, 'counters.httpWriterReparks'),
    },
    listener: {
      pressureEpisodes: delta(samples, 'counters.listenerPressureEpisodes'),
      capacityRefusals: mapDelta(samples, 'counters.listenerCapacityRefusals', LISTENERS),
      fairnessHandoffs: delta(samples, 'counters.listenerFairnessHandoffs'),
      fairnessRecycled: delta(samples, 'counters.listenerFairnessRecycled'),
    },
    rotation: {
      freezeHoldHeld: delta(samples, 'rotation.freezeHoldHeld'),
      freezeHoldAdmitted: delta(samples, 'rotation.freezeHoldAdmitted'),
      freezeHoldReleasedWithDeferredWrites: delta(samples, 'rotation.freezeHoldReleasedWithDeferredWrites'),
      freezeHoldCancelled: delta(samples, 'rotation.freezeHoldCancelled'),
      freezeHoldReleased: mapDelta(samples, 'rotation.freezeHoldReleased', OUTCOMES),
      freezeHoldRefused: mapDelta(samples, 'rotation.freezeHoldRefused', REASONS),
    },
  };
  const sampled = {};
  for (const row of SERIES.filter((item) => item.range && item.range !== 'pressure')) sampled[row.range] = ranges(samples, row.path, !row.noPeak);
  for (const key of SOCKET_GAUGES.values()) {
    if (own(samples[0].metrics, key)) sampled[key] = ranges(samples, key, false);
  }
  sampled.pressurePeak = Object.fromEntries(LISTENERS.map((key) => [key, ranges(samples, `pressure.${key}`, false).max]));
  const optional = {};
  if (samples[0].metrics.maintenance) {
    optional.maintenance = {
      ...mapDelta(samples, 'maintenance', MAINTENANCE_COUNTERS),
      // Lifetime high water, as distinct from an interval maximum.
      maxTickMicroseconds: samples.at(-1).metrics.maintenance.maxTickMicroseconds,
      ...Object.fromEntries(MAINTENANCE_GAUGES.map(key => [key, ranges(samples, 'maintenance.' + key, false)])),
    };
  }
  const httpCounters = {};
  for (const {path, keys} of HTTP_COUNTERS.values()) {
    if (samples[0].metrics[path] !== undefined) httpCounters[path] = mapDelta(samples, path, keys);
  }
  if (local) {
    optional.localProxy = {
      heads: delta(samples, 'localProxy', 'heads'),
      stageMicroseconds: mapDelta(samples, 'localProxy', LOCAL_STAGES),
    };
  }
  return { sampleCount: samples.length, durationMs, sampled, actorBusyFractionLowerBound: busy / durationUs,
    counters, optional, ...httpCounters };
}

// The local fleet controller opens stdin for the connection ramp, then
// closes it before measuring steady traffic. Keep the same strict metric
// parser and deadline. Retain only counters, never the raw exposition.
function rampSummary(samples) {
  const {sampleCount, durationMs, sampled, counters, optional} = summarize(samples);
  const m = optional.maintenance;
  const ramp = {
    sampleCount, durationMs, peakSessions: sampled.deviceSessions.max, peakSockets: sampled.deviceSockets.max,
    peakQueue: sampled.actorQueueDepth.max, queueCapacity: sampled.actorQueueCapacity.max,
    peakDevicePressure: sampled.pressurePeak.device, uncertainOwners: sampled.sessionsOwnerWriteUnknown.max,
    deviceRefusals: counters.listener.capacityRefusals.device,
    registrationConflicts: counters.failures.controlRegistrationConflicts,
    actorBusyMicroseconds: counters.actorBusyMicroseconds,
  };
  if (sampled.deviceSocketSlots) {
    ramp.peakSocketSlots = sampled.deviceSocketSlots.max;
    ramp.peakIngressPermits = sampled.deviceIngressPermits.max;
    if (sampled.deviceIngressHighWater) ramp.ingressHighWater = sampled.deviceIngressHighWater.max;
  }
  if (m) {
    ramp.peakLeaseAgeMs = m.oldestLeaseAgeMs.max;
    ramp.peakMaintenanceQueued = m.queued.max;
    ramp.peakMaintenanceInFlight = m.inFlight.max;
    for (const key of RAMP_COUNTERS) ramp[key] = m[key];
  }
  return ramp;
}

async function ramp(port) {
  const {setTimeout: delay} = require('node:timers/promises');
  const stop = new AbortController();
  process.stdin.once('end', () => stop.abort());
  process.stdin.resume();
  const samples = [await sample(port)];
  process.stdout.write('{"phase":"watching","counters":{}}\n');
  while (!stop.signal.aborted) {
    try {
      await delay(1000, null, {signal:stop.signal});
    } catch (error) {
      if (error.name !== 'AbortError') throw error;
      break;
    }
    if (samples.length >= 902) throw bad();
    samples.push(await sample(port));
  }
  // Keep the two endpoints distinct even for a one-exit SDK fixture.
  await delay(50);
  samples.push(await sample(port));
  process.stdout.write(JSON.stringify({phase:'ramp', counters:rampSummary(samples)}) + '\n');
}

if (require.main === module) {
  if (process.argv[2] !== '--ramp' || process.argv.length !== 4) process.exitCode = 2;
  else ramp(process.argv[3]).catch(() => { process.stdin.pause(); process.exitCode = 1; });
}

module.exports = { sample, summarize, rampSummary, rotationWindows };
