'use strict';

const http = require('node:http');
const HOST = '127.0.0.1';
const TIMEOUT = 2_000;
const MAX_BODY = 256 * 1024;
const LISTENERS = ['consumer', 'device'];
const ROUTES = ['devices', 'services', 'echo', 'stream', 'http-forward', 'fs', 'other'];
const STAGES = ['bearer', 'token', 'algorithm', 'kid', 'claims', 'identity', 'verifier_configuration', 'scope', 'grant', 'rotation_freeze', 'other'];
const PHASES = ['active', 'preparing', 'quiescing', 'draining', 'committing', 'retiring', 'aborting', 'recovering', 'closed'];
const OUTCOMES = ['commit', 'abort', 'recovery', 'session_loss'];
const REASONS = ['after_bound', 'hold_full', 'revocation'];
const LOCAL_STAGES = ['identity', 'selection', 'grant', 'admission', 'open', 'head'];
const LOCAL_HEADS = 'tunnel_relay_http_proxy_local_heads_total';
const LOCAL_TIMES = 'tunnel_relay_http_proxy_local_stage_microseconds_total';
const SERIES = [
  ['tunnel_relay_queue_bytes', 'queueBytes', 'g', null, null, 'queueBytes'],
  ['tunnel_relay_replay_bytes', 'replayBytes', 'g', null, null, 'replayBytes'],
  ['tunnel_relay_streams', 'streams', 'g', null, null, 'streams'],
  ['tunnel_relay_actor_queue_depth', 'actorQueueDepth', 'g', null, null, 'actorQueueDepth'],
  ['tunnel_relay_actor_queue_capacity', 'actorQueueCapacity', 'g', null, null, 'actorQueueCapacity'],
  ['tunnel_relay_device_sockets', 'deviceSockets', 'g', null, null, 'deviceSockets:n'],
  ['tunnel_relay_device_sessions', 'deviceSessions', 'g', null, null, 'deviceSessions:n'],
  ['tunnel_relay_sessions_rotating', 'sessionsRotating', 'g', null, null, 'sessionsRotating'],
  ['tunnel_relay_sessions_owner_write_unknown', 'sessionsOwnerWriteUnknown', 'g'],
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
  ['tunnel_relay_consumer_refusals_total', 'counters.requestRefusalsByStage', 'c', { route: ROUTES, stage: STAGES }, null, null, 'requestRefusalsByStage', 'stage'],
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
    // Historical relay builds predate this pair of metrics. Once any
    // member appears, the entire fixed set must be present exactly once.
    if (sample.name === LOCAL_HEADS || sample.name === LOCAL_TIMES) {
      const heads = sample.name === LOCAL_HEADS;
      exactLabels(sample.labels, heads ? {} : {stage:LOCAL_STAGES});
      const local = metrics.localProxy ??= {};
      const key = heads ? 'heads' : sample.labels.stage;
      if (own(local, key)) throw bad();
      local[key] = integer(sample.value);
      continue;
    }
    const rows = BY_METRIC.get(sample.name);
    if (!rows) { integer(sample.value, true); continue; }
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
  for (const row of REQUIRED) {
    if (row.labels && row.by) {
      const required = row.labels[row.by];
      if (!required.every((key) => labelsSeen.has(`${row.metric}|${row.by}|${row.path}|${key}`))) throw bad();
    } else if (get(metrics, row.path) === undefined) throw bad();
  }
  if (metrics.actorQueueDepth > metrics.actorQueueCapacity) throw bad();
  if (metrics.localProxy) validateLocalProxy(metrics.localProxy);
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
function validate(metrics) {
  if (!plain(metrics)) throw bad();
  for (const row of REQUIRED) {
    if (row.labels && row.by) {
      const map = get(metrics, row.path);
      for (const key of row.labels[row.by]) safe(map?.[key]);
    } else safe(get(metrics, row.path));
  }
  for (const key of LISTENERS) if (get(metrics, 'pressure')?.[key] !== 0 && get(metrics, 'pressure')?.[key] !== 1) throw bad();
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
function summarize(samples) {
  if (!Array.isArray(samples) || samples.length < 2) throw bad();
  const local = samples[0]?.metrics?.localProxy !== undefined;
  for (let i = 0; i < samples.length; i += 1) {
    if (!plain(samples[i]) || !Number.isSafeInteger(samples[i].at) || (i && samples[i].at <= samples[i - 1].at)) throw bad();
    validate(samples[i].metrics);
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
  sampled.pressurePeak = Object.fromEntries(LISTENERS.map((key) => [key, ranges(samples, `pressure.${key}`, false).max]));
  const optional = {};
  if (local) {
    optional.localProxy = {
      heads: delta(samples, 'localProxy', 'heads'),
      stageMicroseconds: mapDelta(samples, 'localProxy', LOCAL_STAGES),
    };
  }
  return { sampleCount: samples.length, durationMs, sampled, actorBusyFractionLowerBound: busy / durationUs, counters, optional };
}

module.exports = { sample, summarize };
