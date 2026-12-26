#!/usr/bin/env node
'use strict'

// Render the payload-free HTTP proxy benchmark contract as a standalone report.
// This module deliberately accepts the report object and no filesystem or
// network inputs.  The caller owns parsing and writing the benchmark JSON.

const TARGET_LABELS = Object.freeze({
  local: 'This machine → local relay → synthetic exits',
  aws: 'AWS relay → hosted exits',
  laptop: 'This machine → AWS relay → this laptop',
})

const SELECTOR_LABELS = Object.freeze({
  group: 'Exit-node group',
  a: 'Exit node A',
  b: 'Exit node B',
  l: 'Local exit node',
})

const CONNECTION_LABELS = Object.freeze({
  reuse: 'Connection reuse · HTTP/1.1',
  h2: 'Multiplexed HTTP/2',
  fresh: 'Fresh TLS · HTTP/1.1',
})

const PROFILE_LABELS = Object.freeze({
  small: 'Small payload',
  medium: 'Medium payload',
  upload: 'Upload',
  download: 'Download',
  json: 'JSON, 64 KiB each way',
  'json-1m': 'JSON, 1 MiB each way',
  random: 'Random, 64 KiB each way',
  events: 'Streamed events',
})

const STATUS_LABELS = Object.freeze({
  pass: 'Pass',
  fail: 'Fail',
})

const EXIT_KEYS = Object.freeze(['a', 'b', 'l'])
const EXIT_LABELS = Object.freeze({ a: 'Exit A', b: 'Exit B', l: 'Local exit' })

// Error and failure names are report vocabulary, not user-provided labels. An
// unknown key is counted as "Other" and is never copied into the HTML.
const ERROR_LABELS = Object.freeze({
  H2_CALM: 'HTTP/2 ENHANCE_YOUR_CALM',
  H2_REFUSED: 'HTTP/2 REFUSED_STREAM',
  H2_INTERNAL: 'HTTP/2 INTERNAL_ERROR',
  H2_CANCEL: 'HTTP/2 cancellation',
  H2_RESET: 'HTTP/2 stream reset',
  H2_GOAWAY: 'HTTP/2 session draining',
  H2_SESSION: 'HTTP/2 session error',
  CONNECTION_RESET: 'Connection reset',
  AUTH: 'Authentication failure',
  AUTHORIZATION_UNAVAILABLE: 'Authorization unavailable',
  DEVICE_REJECTED: 'Device rejected',
  CONNECTION: 'Connection error',
  LOCAL_PORT: 'No available local TCP port',
  HTTP_STREAM_INTERRUPTED: 'HTTP stream interrupted after handoff',
  CONNECTION_LIMIT: 'Connection limit',
  ADMISSION_LIMIT: 'Admission limit',
  STREAM_LIMIT: 'Stream limit',
  DEVICE_OFFLINE: 'Device offline',
  FORBIDDEN: 'Forbidden',
  HTTP_4XX: 'HTTP 4xx',
  HTTP_5XX_UNKNOWN: 'HTTP 5xx with unknown execution',
  HTTP_INTERRUPTED_AFTER_DISPATCH: 'HTTP stream interrupted after handler dispatch',
  HTTP_DEADLINE_EXCEEDED: 'HTTP gateway deadline exceeded',
  HTTP_CANCELLED: 'HTTP exchange cancelled',
  HTTP_BAD_RECORD: 'Invalid tunnel HTTP record',
  HTTP_INVALID_HEAD: 'Invalid HTTP head',
  HTTP_LENGTH_MISMATCH: 'HTTP length mismatch',
  HTTP_BODY_LIMIT: 'HTTP body limit exceeded',
  REVERSE_CHANNEL_INTERRUPTED: 'Reverse channel interrupted',
  REVERSE_CHANNEL_UNAVAILABLE: 'Reverse channel unavailable after admission',
  HTTP_429: 'HTTP 429',
  INCOMPLETE: 'Incomplete response',
  INVALID_BODY: 'Invalid body',
  INVALID_TIMING_HEADER: 'Missing or malformed timing header',
  INVALID_TIMING_RANGE: 'Timing outside request bounds',
  INVALID_PREFIX: 'Wrong request marker',
  SHORT_BODY: 'Short response body',
  EXTRA_BODY: 'Excess response bytes',
  NOT_DISPATCHED: 'Not dispatched',
  OWNER_NOT_READY: 'Owner not ready',
  OVERSIZE_ERROR: 'Oversize error response',
  RESOURCE_EXHAUSTED: 'Resource exhausted',
  ROTATION_FREEZE: 'Rotation freeze',
  TIMEOUT: 'Timeout',
  UNEXPECTED_STATUS: 'Unexpected status',
  WRONG_EXIT: 'Wrong exit',
})

const FAILURE_LABELS = Object.freeze({
  ...ERROR_LABELS,
  ABOVE_INTERVAL_P95: 'one-second p95 threshold exceeded',
  EXIT_NOT_READY: 'the relay or an exit was unavailable',
  EXIT_SOCKET_BUDGET: 'the fleet socket count was outside its allowed budget',
  HEALTH_SNAPSHOT_UNAVAILABLE: 'health snapshot was unavailable',
  RESOURCE_WINDOW_MISMATCH: 'caller and process timers disagree, rerun with the host awake',
  FLEET_MAINTENANCE_FAILED: 'fleet maintenance evidence was missing or outside its bounds',
  FLEET_CHECKPOINT_FAILED: 'fleet verification failed between payloads',
  PROFILE_UNAVAILABLE: 'profiling data was incomplete or unavailable',
  WORKER_FAILURE: 'a caller thread failed to complete the step',
  SESSION_CHANGED: 'an exit started a new session',
  SESSION_SNAPSHOT_UNAVAILABLE: 'session snapshot was unavailable',
  ROTATION_MISSING: 'a required tunnel rotation was missing',
  TUNNEL_DELAY_INVALID: 'the tunnel delay fixture missed traffic, filled a queue or dropped a datagram',
  ROTATION_UNCLASSIFIED: 'the exit could not distinguish rotations from recoveries',
  INTERRUPTION_MISMATCH: 'expected one data socket cut and three total connections on exit A',
  RECOVERY_MISMATCH: 'expected exactly one retained recovery on exit A and no other replacements',
  WARMUP: 'the untimed warm-up failed',
  WARMUP_POST_UNKNOWN: 'an untimed POST has an uncertain outcome and was not retried',
  UNKNOWN_POSTS: 'a measured POST has an uncertain outcome',
  METRICS_INVALID: 'inconsistent relay counters',
  ABOVE_MAX_P95: 'p95 latency threshold exceeded',
  BELOW_MIN_RPS: 'minimum success RPS was not met',
  BELOW_MIN_EXIT_RPS: 'per-exit target was not met',
  BELOW_MIN_EARLY_PERCENT: 'too few valid requests queued DATA before OPENED',
  DUPLICATE_RECEIPT: 'duplicate origin receipt',
  INCOMPLETE_RUN: 'step was incomplete',
  METRICS_UNAVAILABLE: 'metrics were unavailable',
  REDIS_COUNTERS_UNAVAILABLE: 'Redis timing or script counters were unavailable',
  REDIS_PROBE_UNAVAILABLE: 'Redis probe was unavailable',
  MISSING_EXIT: 'an expected exit was not observed',
  RECEIPTS_UNAVAILABLE: 'exit receipts were unavailable',
  RECEIPT_SNAPSHOT_UNAVAILABLE: 'receipt snapshot was unavailable',
  RECEIPT_FINALIZATION_UNAVAILABLE: 'receipt finalization was unavailable',
  RECEIPT_RECONCILIATION_FAILED: 'receipt reconciliation failed',
  RECEIPT_MISMATCH: 'origin receipt count did not match',
  POSTCHECK_FAILED: 'post-check failed with an uncertain outcome',
  POSTFLIGHT_FAILED: 'post-flight check failed with an uncertain outcome',
  CLEANUP_FAILED: 'cleanup failed after the measurement',
  REQUEST_ERRORS: 'one or more requests failed',
})

const LOCAL_METRICS = Object.freeze({
  sampleCount: { label: 'Metric observations', unit: 'samples' },
  actorBusyFractionLowerBound: { label: 'Actor busy lower bound', unit: '%' },
  commandsPerCall: { label: 'Actor commands per call', unit: 'commands', derived: true },
  actorTimePerCall: { label: 'Actor time per call', unit: 'µs', derived: true },
  'sampled.streams.max': { label: 'Peak relay streams', unit: 'streams' },
  'sampled.queueBytes.max': { label: 'Peak relay queue', unit: 'B' },
  'sampled.replayBytes.max': { label: 'Peak replay buffer', unit: 'B' },
  'sampled.actorQueueDepth.max': { label: 'Peak actor queue depth', unit: 'items' },
  'sampled.deviceSessions.min': { label: 'Minimum device sessions', unit: 'sessions' },
  'sampled.deviceSockets.max': { label: 'Peak device sockets', unit: 'sockets' },
  'sampled.deviceSocketSlots.max': { label: 'Peak live or reserved socket slots', unit: 'slots' },
  'sampled.deviceIngressPermits.max': { label: 'Peak sampled device ingress permits', unit: 'permits' },
  'sampled.deviceIngressHighWater.max': { label: 'Highest ingress permits since relay start', unit: 'permits' },
  'sampled.ready.min': { label: 'Minimum relay readiness', unit: 'ready=1' },
  'sampled.pressurePeak.consumer': { label: 'Consumer pressure peak', unit: 'pressure=1' },
  'sampled.sessionsRotating.max': { label: 'Peak exits rotating', unit: 'exits' },
  'counters.rotation.freezeHoldHeld': { label: 'Requests held during rotation', unit: 'requests' },
  'counters.rotation.freezeHoldAdmitted': { label: 'Held requests admitted', unit: 'requests' },
  'counters.failures.httpWriterParks': { label: 'HTTP writer waits', unit: 'events' },
  'counters.failures.consumerWriteTimeouts': { label: 'Caller write timeouts', unit: 'timeouts' },
  'counters.consumerCapacityRefusals': { label: 'Consumer capacity refusals', unit: 'refusals' },
})

const MAX_STEPS = 128
const MAX_INTERVALS = 710
const MAX_ERROR_CLASSES = 32
const MAX_FAILURES = 32
const MAX_COUNT = 1_000_000_000_000
const MAX_BYTES = 1_000_000_000_000_000
const MAX_DURATION_MS = 86_400_000
const MAX_LATENCY_MS = 86_400_000
const MAX_CONCURRENCY = 1_000_000
const MAX_ORIGIN_COUNT = 1_000_000
const ORIGIN_RESPONSE_FIELDS = Object.freeze(['heads', 'finished', 'closedBeforeHead', 'closedAfterHead'])
const REDIS_PROBE_MAX_SECONDS = 600
const REDIS_PROBE_FAILURES = new Map([
  ['ping_timeout', 'Diagnostic PING timed out'],
  ['ping_response', 'Unexpected diagnostic PING reply or duration'],
  ['timer', 'Diagnostic timer failed'],
  ['alignment', 'Could not align the observation clocks'],
  ['coverage', 'Incomplete observation coverage'],
  ['collector', 'Diagnostic collector failed'],
])
const REDIS_PROBE_MAX_TIMING_MS = 700_000
const ROTATION_WINDOW_MAX_COUNT = 699
const ROTATION_WINDOW_MIN_MS = -120_000
const ROTATION_WINDOW_MAX_MS = 780_000
const ROTATION_WINDOW_KEYS = Object.freeze(['fromMs', 'throughMs', 'held', 'admitted'])
const HTTP_WINDOW_KIB = Object.freeze([128, 512, 1024])
const HTTP_WINDOW_RELAY_QUEUE_KIB = 65_536
const HTTP_WINDOW_EXIT_QUEUE_KIB = 131_072
const REDIS_PEAKS = Object.freeze([
  { key: 'fsync', label: 'Append-only file sync' },
  { key: 'write', label: 'Append-only file write' },
  { key: 'command', label: 'Command execution' },
  { key: 'other', label: 'Other Redis work' },
])
const HTTP_DELAYED_CREDIT = Object.freeze([
  { key: 'command', label: 'Early retry' },
  { key: 'read', label: 'Later read' },
  { key: 'sweep', label: 'Maintenance or activation' },
])
const HTTP_CANCEL_REFUSALS = Object.freeze([
  { key: 'encoding', label: 'Encoding' },
  { key: 'byte_budget', label: 'Byte budget exhausted' },
  { key: 'writer_full', label: 'Control writer full' },
  { key: 'writer_closed', label: 'Control writer closed' },
])
const HTTP_OPENINGS = Object.freeze([
  { key: 'ordinary', label: 'Ordinary openings' },
  { key: 'reserved', label: 'Reserved openings' },
  { key: 'early_data', label: 'First DATA before OPENED' },
])
const HTTP_OPEN_REFUSALS = Object.freeze([
  { key: 'authorization_window_expired', label: 'Authorization window expired' },
  { key: 'stream_limit', label: 'Stream limit' },
  { key: 'admission_full', label: 'Admission full' },
  { key: 'retention_full', label: 'Retention full' },
  { key: 'other', label: 'Other' },
])
const HTTP_RECLAMATION = Object.freeze([
  { key: 'released', label: 'Slots released' },
  { key: 'batches', label: 'Release batches' },
  { key: 'waits', label: 'Waits at capacity' },
])
const HTTP_INITIAL_WINDOW_BUCKETS = Object.freeze([
  { key: 'le128', label: '≤128 KiB', ceiling: 128 },
  { key: '256', label: '256 KiB', ceiling: 256 },
  { key: '512', label: '512 KiB', ceiling: 512 },
  { key: '1024', label: '1,024 KiB', ceiling: 1024 },
])
// A process can use more than one core, so cumulative CPU milliseconds may be
// greater than the wall-clock duration. Keep the bound finite without making
// a valid multi-worker sample disappear.
const MAX_CPU_MS = 100_000_000_000_000

const PROCESS_KEYS = Object.freeze(['relay', 'exitA', 'exitB', 'redis', 'originA', 'originB'])
const PROCESS_LABELS = Object.freeze({
  caller: 'Caller / generator',
  relay: 'Relay',
  redis: 'Redis',
  exitA: 'Exit A',
  exitB: 'Exit B',
  originA: 'Origin A',
  originB: 'Origin B',
  idleSdk: 'Idle SDK worker',
})
const SHARED_PROCESS_KEYS = Object.freeze(['caller', 'relay', 'redis'])

// These labels are deliberately fixed. Timing data is diagnostic data, not a
// source of report headings, endpoint names or payload text.
const PATH_TIMING_STAGES = Object.freeze([
  { key: 'toOriginMs', label: 'Caller start → origin handler begins', note: 'Caller setup, scheduling, relay checks and tunnel delivery' },
  { key: 'uploadMs', label: 'Origin handler begins → full request body verified', note: 'Request body transfer and verification' },
  { key: 'originMs', label: 'Full request body verified → reply ready', note: 'Origin work and configured delay' },
  { key: 'toHeadersMs', label: 'Reply ready → caller response headers', note: 'Response path to headers' },
  { key: 'receiveMs', label: 'Caller response headers → caller validated', note: 'Transfer and unmodified-data validation' },
  { key: 'totalMs', label: 'Caller start → caller validated (overall)', note: 'End-to-end path' },
])
const PATH_TIMING_STATS = Object.freeze(['mean', 'p50', 'p95', 'p99', 'max'])
const LOCAL_STAGES = Object.freeze({
  identity: 'Caller authentication',
  selection: 'Target and exit selection',
  grant: 'Service and grant checks',
  admission: 'Request preparation and owner lookup',
  open: 'Local stream registration',
  head: 'Registered stream to response headers',
})

function escapeHtml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')
}

function finiteNumber(value, minimum = 0, maximum = Number.MAX_SAFE_INTEGER) {
  return typeof value === 'number' && Number.isFinite(value) && value >= minimum && value <= maximum
    ? value
    : null
}

// Short transfers can finish between marks. Accept only a contiguous
// prefix of the forwarder's fixed milestones.
const RECOVERY_MARKS = [
  ['replacementTcp', 'replacement TCP'], ['first64KiB', '64 KiB'],
  ...[1, 4, 16, 32, 64, 128].map(mib => ['first' + mib + 'MiB', mib + ' MiB'])
]

function safeRecoveryTiming(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null
  const times = {}
  let previous = 0
  for (const [key] of RECOVERY_MARKS) {
    if (!Object.hasOwn(input, key)) {
      previous = null
      continue
    }
    if (previous === null) return null
    const value = finiteNumber(input[key], previous, MAX_DURATION_MS)
    if (value === null) return null
    times[key] = value
    previous = value
  }
  return times.replacementTcp === undefined ? null : times
}

function count(value, maximum = MAX_COUNT) {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= maximum
    ? value
    : null
}

function own(input, key) {
  return input && typeof input === 'object' && !Array.isArray(input) &&
    Object.prototype.hasOwnProperty.call(input, key)
}

function safeProcess(input) {
  const source = input && typeof input === 'object' && !Array.isArray(input) ? input : {}
  return {
    cpu: finiteNumber(source.cpuPercent, 0, 100000),
    // Keep whether the new field was supplied. An explicitly malformed value
    // must not silently fall back to a different, older counter.
    cpuMs: finiteNumber(source.cpuMs, 0, MAX_CPU_MS),
    cpuMsProvided: own(source, 'cpuMs'),
    sampleElapsedMs: finiteNumber(source.sampleElapsedMs, Number.MIN_VALUE, MAX_DURATION_MS),
    rss: count(source.endRssKiB),
    peakCpu: finiteNumber(source.peakSampledCpuPercent, 0, 100000),
    peakRss: count(source.peakSampledRssKiB),
  }
}

function safePathTiming(input, verifiedCount) {
  if (!input || typeof input !== 'object' || Array.isArray(input) ||
      verifiedCount === null || verifiedCount <= 0 || count(input.count) !== verifiedCount) {
    return null
  }
  const stages = {}
  for (const {key} of PATH_TIMING_STAGES) {
    const source = input[key]
    if (!source || typeof source !== 'object' || Array.isArray(source)) return null
    const values = {}
    for (const stat of PATH_TIMING_STATS) {
      values[stat] = finiteNumber(source[stat], 0, MAX_LATENCY_MS)
      if (values[stat] === null) return null
    }
    if (values.mean > values.max || values.p50 > values.p95 || values.p95 > values.p99 || values.p99 > values.max) return null
    stages[key] = values
  }
  const sum = PATH_TIMING_STAGES.slice(0, -1).reduce((n, {key}) => n + stages[key].mean, 0)
  if (Math.abs(sum - stages.totalMs.mean) > 0.003001) return null
  const timing = {count: verifiedCount, ...stages}
  return {...timing, slowest:safeSlowest(input.slowest, timing)}
}

function safeSlowest(slow, timing) {
  if (!slow || typeof slow !== 'object' || Array.isArray(slow) ||
      count(slow.count) !== Math.ceil(timing.count / 20) ||
      !slow.means || typeof slow.means !== 'object' || Array.isArray(slow.means)) return null
  const means = {}
  for (const {key} of PATH_TIMING_STAGES) {
    const ms = finiteNumber(slow.means[key], 0, 60000)
    if (ms === null || ms > timing[key].max ||
        (ms - 0.000501) * slow.count > (timing[key].mean + 0.000501) * timing.count) return null
    means[key] = ms
  }
  const cutoffMs = finiteNumber(slow.cutoffMs, 0, means.totalMs)
  const sum = PATH_TIMING_STAGES.slice(0, -1).reduce((n, {key}) => n + means[key], 0)
  if (cutoffMs === null || Math.abs(sum - means.totalMs) > 0.003001 ||
      means.totalMs < timing.totalMs.mean || !means.totalMs || !sum) return null
  return {count:slow.count, cutoffMs, means}
}

function localHeadCost(input, ok) {
  const proxy = input.metrics?.optional?.localProxy
  if (!ok || count(proxy?.heads) !== ok) return null
  const values = {}
  for (const stage of Object.keys(LOCAL_STAGES)) {
    const us = count(proxy.stageMicroseconds?.[stage])
    if (us === null) return null
    values[stage] = us / (1000 * ok)
  }
  return values
}

function redisPeaks(source) {
  const peaks = safeCounterSet(source, REDIS_PEAKS, 86_400_000)
  return peaks && Object.values(peaks).every(value => value === 0 || value >= 5) ? peaks : null
}

function redisCost(input, ok) {
  const calls = count(input.redisScripts?.calls)
  const micros = count(input.redisScripts?.microseconds)
  const a = count(input.warmupExits?.a, 256)
  const b = count(input.warmupExits?.b, 256)
  if (!ok || !calls || micros === null || a === null || b === null || a + b > 256) return null
  return {calls:calls / (ok + a + b), micros:micros / (ok + a + b)}
}

function enumValue(value, values) {
  return typeof value === 'string' && Object.prototype.hasOwnProperty.call(values, value) ? value : null
}

function validStartedAt(value) {
  if (typeof value !== 'string' || value.length > 64) return null
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:\d{2})$/.test(value)) return null
  return Number.isNaN(Date.parse(value)) ? null : value
}

function formatNumber(value, decimals = 0) {
  if (value === null || value === undefined || !Number.isFinite(value)) return 'Unavailable'
  return new Intl.NumberFormat('en-US', { maximumFractionDigits: decimals }).format(value)
}

function formatCount(value) {
  return value === null ? 'Unavailable' : formatNumber(value)
}

function formatMs(value) {
  return value === null ? 'Unavailable' : `${formatNumber(value, 2)} ms`
}

function formatRate(value) {
  return value === null ? 'Unavailable' : `${formatNumber(value, 2)} req/s`
}

function formatBytes(value) {
  if (value === null) return 'Unavailable'
  if (value >= 1024 * 1024 * 1024) return `${formatNumber(value / (1024 * 1024 * 1024), 2)} GiB/s`
  if (value >= 1024 * 1024) return `${formatNumber(value / (1024 * 1024), 2)} MiB/s`
  if (value >= 1024) return `${formatNumber(value / 1024, 2)} KiB/s`
  return `${formatNumber(value, 0)} B/s`
}

function formatBytesPlain(value) {
  if (value === null) return 'Unavailable'
  return formatBytes(value).replace(/\/s$/, '')
}

function sum(values) {
  const present = values.filter((value) => value !== null)
  return present.length === 0 ? null : present.reduce((total, value) => total + value, 0)
}

function safeErrorEntries(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return []
  const entries = []
  let other = 0
  for (const [key, value] of Object.entries(input).slice(0, MAX_ERROR_CLASSES)) {
    const amount = count(value)
    if (amount === null || amount === 0) continue
    if (Object.prototype.hasOwnProperty.call(ERROR_LABELS, key)) {
      entries.push({ key, label: ERROR_LABELS[key], count: amount })
    } else {
      other += amount
    }
  }
  if (other > 0) entries.push({ key: 'OTHER', label: 'Other benchmark errors', count: other })
  return entries.sort((left, right) => right.count - left.count || left.label.localeCompare(right.label))
}

function safeFailureLabels(input) {
  if (!Array.isArray(input)) return []
  const labels = []
  let other = false
  for (const value of input.slice(0, MAX_FAILURES)) {
    if (typeof value !== 'string') {
      other = true
      continue
    }
    if (Object.prototype.hasOwnProperty.call(FAILURE_LABELS, value)) labels.push(FAILURE_LABELS[value])
    else other = true
  }
  if (other) labels.push('Other recorded failure')
  return [...new Set(labels)]
}

function safeMetricEntries(input, target, verifiedCalls) {
  if (target !== 'local' || !input || typeof input !== 'object' || Array.isArray(input)) return []
  const values = {}
  for (const path of Object.keys(LOCAL_METRICS)) {
    if (LOCAL_METRICS[path].derived) continue
    const max = path === 'actorBusyFractionLowerBound' || path.endsWith('ready.min') || path.endsWith('.consumer')
      ? 1 : MAX_COUNT
    values[path] = finiteNumber(path.split('.').reduce((obj, key) => obj?.[key], input), 0, max)
  }
  // Derive ratios only from counters of the same successful measured
  // interval. Historical reports do not contain these deltas.
  const commands = count(input.counters?.actorCommands)
  const busyUs = count(input.counters?.actorBusyMicroseconds)
  const durationMs = count(input.durationMs, MAX_DURATION_MS)
  if (verifiedCalls > 0 && commands > 0 && durationMs > 0 &&
      busyUs !== null && busyUs <= durationMs * 1000 &&
      values.actorBusyFractionLowerBound === busyUs / (durationMs * 1000)) {
    values.commandsPerCall = commands / verifiedCalls
    values.actorTimePerCall = busyUs / verifiedCalls
  }
  return Object.entries(values)
    .filter(([, value]) => value !== null)
    .map(([key, value]) => ({
      key,
      label: LOCAL_METRICS[key].label,
      unit: LOCAL_METRICS[key].unit,
      value: key === 'actorBusyFractionLowerBound' ? value * 100 : value,
    }))
}

function plainObject(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return false
  const prototype = Object.getPrototypeOf(input)
  return prototype === Object.prototype || prototype === null
}

function safeRotationWindows(metrics) {
  const windows = metrics?.rotationWindows
  if (!Array.isArray(windows) || windows.length > ROTATION_WINDOW_MAX_COUNT) return []
  const heldTotal = count(metrics?.counters?.rotation?.freezeHoldHeld)
  const admittedTotal = count(metrics?.counters?.rotation?.freezeHoldAdmitted)
  if (heldTotal === null || admittedTotal === null) return []
  let heldSum = 0
  let admittedSum = 0
  let previousFrom = null
  let previousThrough = null
  const normalized = []
  for (const window of windows) {
    if (!plainObject(window) || Object.keys(window).length !== ROTATION_WINDOW_KEYS.length ||
        ROTATION_WINDOW_KEYS.some(key => !own(window, key))) return []
    const fromMs = Number.isSafeInteger(window.fromMs) &&
      window.fromMs >= ROTATION_WINDOW_MIN_MS && window.fromMs <= ROTATION_WINDOW_MAX_MS
      ? window.fromMs : null
    const throughMs = Number.isSafeInteger(window.throughMs) &&
      window.throughMs >= ROTATION_WINDOW_MIN_MS && window.throughMs <= ROTATION_WINDOW_MAX_MS
      ? window.throughMs : null
    const held = count(window.held)
    const admitted = count(window.admitted)
    if (fromMs === null || throughMs === null || fromMs > throughMs || held === null ||
        admitted === null || (held === 0 && admitted === 0) ||
        (previousFrom !== null && (fromMs < previousFrom || throughMs < previousThrough))) return []
    normalized.push({fromMs, throughMs, held, admitted})
    heldSum += held
    admittedSum += admitted
    previousFrom = fromMs
    previousThrough = throughMs
  }
  return heldSum === heldTotal && admittedSum === admittedTotal ? normalized : []
}

function safeCounterSet(source, buckets, maximum = MAX_COUNT) {
  if (!source || typeof source !== 'object' || Array.isArray(source) ||
      Object.keys(source).length !== buckets.length ||
      buckets.some(({key}) => !own(source, key))) return null
  const values = Object.fromEntries(buckets.map(({key}) => [key, count(source[key], maximum)]))
  return Object.values(values).some(value => value === null) ? null : values
}

function safeHttpOpenings(input, ok, attempted, allowMedium) {
  if (ok === null || attempted === null || ok === 0) return null
  const values = safeCounterSet(input?.metrics?.httpOpenings, HTTP_OPENINGS, 1_000_000)
  if (!values || values.early_data > values.reserved ||
      (input.uploadBytes !== 0 && values.reserved !== 0 &&
       !(allowMedium && ['medium', 'json', 'json-1m', 'random'].includes(input.profile)))) return null
  const total = values.ordinary + values.reserved
  return total >= ok && total <= attempted ? values : null
}

function safeHttpReclamation(input) {
  const values = safeCounterSet(input?.metrics?.httpReclamation, HTTP_RECLAMATION)
  if (!values || values.batches > values.released || values.released > 32 * values.batches) return null
  return values
}

function safeHttpInitialResponseWindows(input, requested, ok, attempted) {
  if (!HTTP_WINDOW_KIB.includes(requested) || ok === null || attempted === null || ok === 0) return null
  const values = safeCounterSet(input?.metrics?.httpInitialResponseWindows, HTTP_INITIAL_WINDOW_BUCKETS)
  if (!values) return null
  const total = Object.values(values).reduce((sum, value) => sum + value, 0)
  if (total < ok || total > attempted || HTTP_INITIAL_WINDOW_BUCKETS.some(({key, ceiling}) =>
    ceiling > requested && values[key] !== 0)) return null
  return values
}

function safeIntervals(input) {
  if (!Array.isArray(input)) return []
  return input
    .slice(0, MAX_INTERVALS)
    .map((interval) => {
      if (!interval || typeof interval !== 'object' || Array.isArray(interval)) return null
      return {
        second: count(interval.second, MAX_DURATION_MS / 1000),
        ok: count(interval.ok),
        failed: count(interval.failed),
        p95Ms: finiteNumber(interval.p95Ms, 0, MAX_LATENCY_MS),
        // Older reports do not carry per-exit completion counts. Preserve
        // that distinction so they render as unavailable rather than as zero.
        exits: interval.exits && typeof interval.exits === 'object' && !Array.isArray(interval.exits)
          ? safeExits(interval.exits)
          : null,
      }
    })
    .filter(Boolean)
    .sort((left, right) => (left.second ?? Number.MAX_SAFE_INTEGER) - (right.second ?? Number.MAX_SAFE_INTEGER))
}

function emptyPathTiming(input) {
  return input?.count === 0 &&
    PATH_TIMING_STAGES.every(({key}) => PATH_TIMING_STATS.every(stat => input[key]?.[stat] === null))
}

function safeRedisProbe(input, stage, elapsedMs, generatorWorkers, pathTiming) {
  const attempted = count(input.attempted)
  const ok = count(input.ok)
  const failed = count(input.failed)
  const concurrency = count(stage?.concurrency, MAX_CONCURRENCY)
  // No successful requests means there was no validated path to time.
  // The independent PING and timer observations can still be complete.
  const noSuccesses = ok === 0 && emptyPathTiming(input.pathTiming)
  if (!stage || stage.requests !== 0 ||
      count(stage.seconds, REDIS_PROBE_MAX_SECONDS) === null ||
      input.phase !== stage.phase || input.profile !== stage.profile ||
      !concurrency || input.concurrency !== concurrency || generatorWorkers > concurrency ||
      (own(input, 'generatorWorkers') ? count(input.generatorWorkers, 8) : 1) !== generatorWorkers ||
      (!pathTiming && !noSuccesses) ||
      attempted === null || ok === null || failed === null ||
      attempted !== failed + ok || !Array.isArray(input.intervals)) return null
  const seconds = Math.min(stage.seconds, Math.floor(elapsedMs / 1000))
  if (seconds < 1 || seconds > REDIS_PROBE_MAX_SECONDS) return null

  const source = input.redisProbe
  const sourceKeys = ['startUncertaintyMs', 'pingCount', 'timerCount', 'intervals']
  if (!source || typeof source !== 'object' || Array.isArray(source) ||
      Object.keys(source).length !== sourceKeys.length ||
      sourceKeys.some(key => !own(source, key))) return null
  const startUncertaintyMs = finiteNumber(source.startUncertaintyMs, 0, 50)
  const pingCount = count(source.pingCount, 16_000)
  const timerCount = count(source.timerCount, 32_000)
  if (startUncertaintyMs === null || pingCount === null || pingCount < 1 ||
      timerCount === null || timerCount < 1 || !Array.isArray(source.intervals) ||
      source.intervals.length !== seconds) return null

  const intervalKeys = ['second', 'pingMs', 'timerLateMs']
  const probeIntervals = []
  let pending = null
  for (let second = 0; second < seconds; second += 1) {
    const interval = source.intervals[second]
    if (!interval || typeof interval !== 'object' || Array.isArray(interval) ||
        Object.keys(interval).length !== intervalKeys.length + Number(own(interval, 'pingLowerBound')) ||
        (own(interval, 'pingLowerBound') && interval.pingLowerBound !== true) ||
        intervalKeys.some(key => !own(interval, key)) ||
        count(interval.second, seconds - 1) !== second) return null
    const pingMs = finiteNumber(interval.pingMs, 0, REDIS_PROBE_MAX_TIMING_MS)
    const timerLateMs = finiteNumber(interval.timerLateMs, 0, REDIS_PROBE_MAX_TIMING_MS)
    if (pingMs === null || timerLateMs === null) return null
    const pingLowerBound = interval.pingLowerBound === true
    // One final unanswered PING can cover several consecutive seconds.
    if (pending !== null && (!pingLowerBound || pending !== pingMs)) return null
    if (pingLowerBound) pending = pingMs
    probeIntervals.push({second, pingMs, timerLateMs, pingLowerBound})
  }

  // Gaps mean zero completed calls only when the full totals reconcile.
  if (input.intervals.length > MAX_INTERVALS) return null
  const seen = new Set()
  let verified = 0, failures = 0
  for (const interval of input.intervals) {
    if (!interval || typeof interval !== 'object' || Array.isArray(interval)) return null
    const second = count(interval.second, MAX_DURATION_MS / 1000)
    if (second === null || count(interval.ok) === null ||
        count(interval.failed) === null || seen.has(second)) return null
    if (second * 1000 > elapsedMs) return null
    seen.add(second)
    verified += interval.ok
    failures += interval.failed
  }
  if (verified !== ok || failures !== failed) return null
  return {startUncertaintyMs, pingCount, timerCount, intervals:probeIntervals}
}

function safePercentiles(input) {
  const source = input && typeof input === 'object' && !Array.isArray(input) ? input : {}
  return {
    p50: finiteNumber(source.p50, 0, MAX_LATENCY_MS),
    p95: finiteNumber(source.p95, 0, MAX_LATENCY_MS),
    p99: finiteNumber(source.p99, 0, MAX_LATENCY_MS),
    max: finiteNumber(source.max, 0, MAX_LATENCY_MS),
  }
}

function safeExits(input) {
  const source = input && typeof input === 'object' && !Array.isArray(input) ? input : {}
  return Object.fromEntries(EXIT_KEYS.map((key) => [key, count(source[key])]))
}

function safeOriginPair(input) {
  const source = input && typeof input === 'object' && !Array.isArray(input) ? input : {}
  return Object.fromEntries(['a', 'b'].map((key) => [key, count(source[key], MAX_ORIGIN_COUNT)]))
}

function safeOriginCounterPair(input) {
  if (!plainObject(input) || Object.keys(input).length !== 2 ||
      !own(input, 'a') || !own(input, 'b')) return null
  const values = {a: count(input.a, MAX_ORIGIN_COUNT), b: count(input.b, MAX_ORIGIN_COUNT)}
  return Object.values(values).some(value => value === null) ? null : values
}

function safeOriginResponses(input, receipts) {
  if (!plainObject(input) || Object.keys(input).length !== 2 ||
      !own(input, 'a') || !own(input, 'b')) return null
  const values = {}
  for (const key of ['a', 'b']) {
    const source = input[key]
    if (!plainObject(source) || Object.keys(source).length !== ORIGIN_RESPONSE_FIELDS.length ||
        ORIGIN_RESPONSE_FIELDS.some(field => !own(source, field))) return null
    const response = Object.fromEntries(ORIGIN_RESPONSE_FIELDS.map(field => [field, count(source[field], MAX_ORIGIN_COUNT)]))
    const received = count(receipts?.[key], MAX_ORIGIN_COUNT)
    if (Object.values(response).some(value => value === null) || received === null ||
        response.heads > received || response.finished + response.closedAfterHead > response.heads ||
        response.closedBeforeHead > received - response.heads) return null
    values[key] = response
  }
  return values
}

function derivedExitRate(exitCount, elapsedMs) {
  if (exitCount === null || elapsedMs === null || elapsedMs <= 0) return null
  const value = exitCount * 1000 / elapsedMs
  return Number.isFinite(value) && value >= 0 && value <= MAX_COUNT ? value : null
}

function hasExitCounts(exits) {
  return EXIT_KEYS.every((key) => exits[key] !== null)
}

function appendFailure(failures, label) {
  const text = Object.prototype.hasOwnProperty.call(FAILURE_LABELS, label) ? FAILURE_LABELS[label] : label
  return failures.includes(text) ? failures : [...failures, text]
}

function intervalReceiptMismatch(intervals, exits, ok) {
  const withReceipts = intervals.filter((interval) => interval.exits !== null)
  if (!withReceipts.length) return false
  if (withReceipts.length !== intervals.length) return true
  if (withReceipts.some((interval) => !hasExitCounts(interval.exits)
      || interval.ok === null
      || EXIT_KEYS.reduce((total, key) => total + interval.exits[key], 0) !== interval.ok)) {
    return true
  }
  if (!hasExitCounts(exits)) return true
  const totals = Object.fromEntries(EXIT_KEYS.map((key) => [key, 0]))
  for (const interval of withReceipts) {
    for (const key of EXIT_KEYS) totals[key] += interval.exits[key]
  }
  return EXIT_KEYS.some((key) => totals[key] !== exits[key])
}

function stepReceiptMismatch(input, exits, intervals, ok) {
  const hasStepCounts = input.exits && typeof input.exits === 'object' && !Array.isArray(input.exits)
  if (!hasStepCounts) return false
  if (!hasExitCounts(exits)) return true
  if (ok !== null && EXIT_KEYS.reduce((total, key) => total + exits[key], 0) !== ok) return true
  return intervalReceiptMismatch(intervals, exits, ok)
}

function safeUnknownPosts(input, failed) {
  if (input.unknownPosts === undefined) return null
  const value = count(input.unknownPosts)
  // The driver treats an uncertain POST as a conservative subset of failed
  // requests. Refuse an impossible count instead of displaying attacker data.
  return value !== null && (failed === null || value <= failed) ? value : null
}

function expectedExitKeys(target, selector) {
  if (selector === 'a' || selector === 'b' || selector === 'l') return [selector]
  return target === 'laptop' ? ['l'] : ['a', 'b']
}

const PROFILE_CATEGORIES = Object.freeze({
  io:'Socket I/O', crypto:'TLS and cryptography', memory:'Memory operations', http:'HTTP',
  tunnel:'Tunnel', redis:'Redis', runtime:'Runtime', wait:'Waiting', other:'Other',
})

const CRYPTO_GROUPS = Object.freeze({
  sha256:'SHA-256', aesGcm:'AES, GCM and GHASH', chachaPoly:'ChaCha and Poly1305',
  otherDigest:'Other digests, HMAC and key derivation', postQuantum:'ML-KEM and ML-DSA',
  publicKey:'Classical public keys', handshake:'Handshake and certificate handling',
  record:'Record processing and AEAD', tlsLibrary:'Other rustls work', provider:'Other crypto library work',
})

const PROFILE_CPU_ROLES = Object.freeze({
  relay: 'Relay',
  a: 'Exit A',
  b: 'Exit B',
  redis: 'Redis',
  originA: 'Origin A',
  originB: 'Origin B',
  caller: 'Caller / generator',
})

// Only show details when they reconcile with both totals. Old reports
// contain no such measurements, so an absent breakdown cannot imply zero.
function cryptoSamples(stacks) {
  const keys = Object.keys(CRYPTO_GROUPS)
  for (const stack of stacks) {
    const groups = stack?.cryptoGroups
    if (!groups || Array.isArray(groups) || typeof groups !== 'object' ||
        Object.keys(groups).length !== keys.length) return null
    const values = keys.map(key => count(groups[key]))
    if (values.includes(null) || values.reduce((a,b) => a+b,0) !== count(stack.categories?.crypto)) return null
  }
  return keys.map(key => [CRYPTO_GROUPS[key], ...stacks.map(stack => stack.cryptoGroups[key])])
}

function safeProfile(input, ok) {
  if (input?.schema !== 1 || input.status !== 'ok' || !ok) return null
  if (input.mode === 'cpu' || input.mode === 'cpu-path') {
    const roles = input.mode === 'cpu-path'
      ? PROFILE_CPU_ROLES
      : {relay:'Relay', a:'Exit A'}
    const kind = input.platform === 'darwin' ? 'wall' : 'cpu'
    const rows = Object.keys(PROFILE_CATEGORIES).map(key => [
      PROFILE_CATEGORIES[key],
      ...Object.keys(roles).map(role => count(input.targets?.[role]?.stacks?.[kind]?.categories?.[key])),
    ])
    const stacks = Object.keys(roles).map(role => input.targets?.[role]?.stacks?.[kind])
    const crypto = cryptoSamples(stacks)
    const fingerprints = kind === 'wall' && crypto ? stacks.map(stack => {
      const total = stack.cryptoGroups.sha256
      return total > 0 ? count(stack.fingerprintSha256, total) : null
    }) : null
    return {kind, rows, crypto, fingerprints, roles}
  }
  if (input.mode !== 'alloc-relay' && input.mode !== 'alloc-exit') return null
  const role = input.mode === 'alloc-relay' ? 'relay' : 'a'
  const data = input.targets?.[role]?.allocation
  const perRequest = (label, calls, bytes) => {
    const events = count(calls, Number.MAX_SAFE_INTEGER)
    const volume = count(bytes, Number.MAX_SAFE_INTEGER)
    return [label, events === null ? null : events / ok, volume === null ? null : volume / ok]
  }
  const rows = Object.entries(PROFILE_CATEGORIES).map(([key, label]) => {
    const group = data?.categories?.[key]
    return perRequest(label, group?.count, group?.bytes)
  })
  rows.unshift(perRequest('Total', data?.events, data?.bytes))
  return {kind:'allocation', role:role === 'relay' ? 'Relay' : 'Exit A', rows}
}

function mismatchLabel(input, profile, failed) {
  const total = count(input.errors?.INVALID_BODY, failed)
  if (!total || !input.bodyMismatches) return null
  const {minOffset, maxOffset, unconfirmed} = input.bodyMismatches
  if (count(unconfirmed, total) === null) return null
  const confirmed = total - unconfirmed
  let repeatedResponseHeads = null
  if (own(input.bodyMismatches, 'repeatedResponseHeads')) {
    repeatedResponseHeads = count(input.bodyMismatches.repeatedResponseHeads, confirmed)
    if (repeatedResponseHeads === null || repeatedResponseHeads < 1) return null
  }
  const limit = {small:256, medium:65536, upload:256, download:4194304, json:65536, 'json-1m':1048576, random:65536, events:8000}[profile]
  if (total === unconfirmed) {
    if (minOffset !== null || maxOffset !== null) return null
  } else if (count(minOffset, limit - 1) === null || count(maxOffset, limit - 1) === null ||
      minOffset > maxOffset || (total - unconfirmed === 1 && minOffset !== maxOffset)) return null
  const offsets = minOffset === null ? 'none' : minOffset === maxOffset
    ? formatCount(minOffset) : `${formatCount(minOffset)} to ${formatCount(maxOffset)}`
  const headers = repeatedResponseHeads === null ? '' :
    ` · ${formatCount(repeatedResponseHeads)} matching response headers`
  return `First differing payload byte (zero-based) · ${offsets} · unconfirmed comparisons ${formatCount(unconfirmed)}${headers}`
}

// A missed target can still teach us where time went. Only use the
// observed costs if both origins and every per-second receipt reconcile.
const PERFORMANCE_FAILURES = new Set(['BELOW_MIN_RPS', 'BELOW_MIN_EXIT_RPS', 'ABOVE_MAX_P95',
  'ABOVE_INTERVAL_P95'].map(code => FAILURE_LABELS[code]))

function reconciledMiss(input, selector, exits, intervals, failures, elapsedMs) {
  if (!Array.isArray(input.failures) || input.failures.length > MAX_FAILURES ||
      !failures.length || !failures.every(label => PERFORMANCE_FAILURES.has(label)) ||
      !['a', 'b', 'group'].includes(selector) || input.unknownPosts !== 0 || own(input, 'bodyMismatches') ||
      !input.errors || typeof input.errors !== 'object' || Array.isArray(input.errors) ||
      Object.keys(input.errors).length || !hasExitCounts(exits) || exits.l !== 0) return false
  const expected = expectedExitKeys('local', selector)
  if (['a','b'].some(key => (exits[key] > 0) !== expected.includes(key) ||
    input.originReceipts?.[key] !== exits[key] || input.originAborted?.[key] !== 0 ||
    input.originRejected?.[key] !== 0)) return false
  // stepReceiptMismatch already checked individual counts and totals.
  return intervals.length > 0 && intervals.length === input.intervals.length &&
    intervals.every((v, i) => v.exits && v.failed === 0 && v.second !== null &&
      v.second * 1000 <= elapsedMs && (i === 0 || v.second > intervals[i-1].second))
}

function normalizeStep(input, index, context) {
  const {target, plan, requestedHttpWindowKiB, hostCpus, selector, minExitRps, interrupted} = context
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null
  const profile = enumValue(input.profile, PROFILE_LABELS)
  if (!profile) return null
  const elapsedMs = finiteNumber(input.elapsedMs, 0, MAX_DURATION_MS)
  const stage = Array.isArray(plan) ? plan[index] : null
  const plannedSeconds = stage?.phase === index && input.phase === index &&
    stage.profile === profile && stage.requests === 0 ? count(stage.seconds, MAX_INTERVALS) : null
  const attempted = count(input.attempted)
  const ok = count(input.ok)
  const failed = count(input.failed)
  const exits = safeExits(input.exits)
  const originReceipts = safeOriginPair(input.originReceipts)
  const intervals = safeIntervals(input.intervals)
  const unknownPosts = safeUnknownPosts(input, failed)
  let failures = safeFailureLabels(input.failures)
  if (unknownPosts !== null && unknownPosts > 0) failures = appendFailure(failures, 'UNKNOWN_POSTS')
  if (input.unknownPosts !== undefined && unknownPosts === null) failures = appendFailure(failures, 'POSTCHECK_FAILED')
  if (stepReceiptMismatch(input, exits, intervals, ok)) failures = appendFailure(failures, 'RECEIPT_MISMATCH')
  const exitRps = Object.fromEntries(EXIT_KEYS.map(key => [key, derivedExitRate(exits[key], elapsedMs)]))
  if (minExitRps !== null) {
    const expected = expectedExitKeys(target, selector)
    if (expected.some(key => exitRps[key] === null)) {
      failures = appendFailure(failures, 'RECEIPTS_UNAVAILABLE')
    } else if (expected.some(key => exitRps[key] < minExitRps)) {
      failures = appendFailure(failures, 'BELOW_MIN_EXIT_RPS')
    }
  }
  const httpOpenings = target === 'local' ? safeHttpOpenings(input, ok, attempted, context.small256) : null
  if (context.minEarlyPercent !== null &&
      (!httpOpenings || failed === null || !ok ||
       100 * Math.max(0, httpOpenings.early_data - failed) < context.minEarlyPercent * ok)) {
    failures = appendFailure(failures, 'BELOW_MIN_EARLY_PERCENT')
  }
  // Recheck older path-timing reports that predate the barrier guard.
  // A laptop can suspend while only one of the two clocks advances.
  const cpuWindowMs = target === 'local' && elapsedMs > 0
    ? finiteNumber(input.cpuWindowMs, Math.max(Number.MIN_VALUE, elapsedMs - 0.001), 750_000) : null
  if (cpuWindowMs !== null && context.processKeys.some(name => {
    const span = input.processes?.[name]?.sampleElapsedMs
    return Number.isFinite(span) && (span + 0.001 < elapsedMs || Math.abs(span - cpuWindowMs) > 1000)
  })) failures = appendFailure(failures, 'RESOURCE_WINDOW_MISMATCH')
  const pathTiming = target === 'local' ? safePathTiming(input.pathTiming, ok) : null
  const measuredOrigin = target === 'local' && context.timedOrigin && (pathTiming || ok === 0 && emptyPathTiming(input.pathTiming))
  const originResponses = measuredOrigin ? safeOriginResponses(input.originResponses, originReceipts) : null
  const originClientErrors = measuredOrigin ? safeOriginCounterPair(input.originClientErrors) : null
  const originDroppedConnections = measuredOrigin ? safeOriginCounterPair(input.originDroppedConnections) : null
  const probeFailed = own(input, 'redisProbeFailure')
  const redisProbe = context.redisProbeSupported && plannedSeconds !== null && !probeFailed
    ? safeRedisProbe(input, stage, elapsedMs, context.generatorWorkers, pathTiming)
    : null
  const rotationWindows = redisProbe ? safeRotationWindows(input.metrics) : []
  if ((context.redisProbeRequested || own(input, 'redisProbe') || probeFailed) && redisProbe === null) {
    failures = appendFailure(failures, 'REDIS_PROBE_UNAVAILABLE')
    const reason = context.redisProbeSupported && REDIS_PROBE_FAILURES.get(input.redisProbeFailure)
    if (reason) failures = appendFailure(failures, reason)
  }
  if (redisProbe && elapsedMs < plannedSeconds * 1000) {
    failures = appendFailure(failures, 'INCOMPLETE_RUN')
  }
  const complete = ok > 0 && failed === 0 && attempted === ok && elapsedMs > 0
  const measuredOnly = complete && target === 'local' && !interrupted &&
    reconciledMiss(input, selector, exits, intervals, failures, elapsedMs)
  const reportCosts = complete && target === 'local' && (!failures.length || measuredOnly)
  const generatorSource = own(input, 'generatorCpuMs')
    ? {cpuMs: input.generatorCpuMs}
    : (input.processes?.caller ?? input.processes?.generator)
  const generator = safeProcess(generatorSource)
  return {
    profile,
    uploadBytes: count(input.uploadBytes, MAX_BYTES),
    downloadBytes: count(input.downloadBytes, MAX_BYTES),
    concurrency: count(input.concurrency, MAX_CONCURRENCY),
    elapsedMs,
    plannedSeconds,
    attempted,
    ok,
    failed,
    rps: finiteNumber(input.rps, 0, MAX_COUNT),
    // Goodput is intentionally recomputed from the bounded receipt counts and
    // one common wall-clock duration. A supplied rate cannot hide a mismatch.
    exitRps,
    unknownPosts,
    bodyMs: safePercentiles(input.bodyMs),
    maxBodyGapMs: safePercentiles(input.maxBodyGapMs),
    // Newer callers provide a cumulative millisecond counter. Older reports
    // may have only process-style CPU fields, which are retained for the
    // renderer's bounded legacy fallback.
    generatorCpuMs: generator.cpuMs,
    generatorCpuMsProvided: own(input, 'generatorCpuMs') || own(input.processes, 'caller') || own(input.processes, 'generator'),
    generatorCpuPercent: generator.cpu,
    generatorSampleElapsedMs: generator.sampleElapsedMs,
    generatorPeakRssKiB: count(input.generatorPeakRssKiB),
    cpuWindowMs,
    hostBusyPercent: target === 'local' ? finiteNumber(input.hostBusyPercent, 0, 100) : null,
    hostCpus: target === 'local' ? count(hostCpus, 65536) : null,
    diagnostic: target === 'local' ? safeProfile(input.diagnostics, ok) : null,
    originReceipts,
    originConnections: count(input.originConnections, MAX_ORIGIN_COUNT * 2),
    originAborted: safeOriginPair(input.originAborted),
    originRejected: safeOriginPair(input.originRejected),
    rotations: safeExits(input.rotations),
    recoveries: safeExits(input.recoveries),
    tunnelConnectionsA: count(input.tunnelConnectionsA),
    dataInterruptions: count(input.dataInterruptions),
    recoveryTimingMs: safeRecoveryTiming(input.recoveryTimingMs),
    processes: Object.fromEntries(context.processKeys.map(name => [name, safeProcess(input.processes?.[name])])),
    callerProcess: generator,
    pathTiming,
    originResponses,
    originClientErrors,
    originDroppedConnections,
    redisProbe,
    rotationWindows,
    httpOpenings,
    httpOpenRefusals: target === 'local'
      ? safeCounterSet(input?.metrics?.httpOpenRefusals, HTTP_OPEN_REFUSALS) : null,
    httpReclamation: context.small256 ? safeHttpReclamation(input) : null,
    httpInitialResponseWindows: target === 'local'
      ? safeHttpInitialResponseWindows(input, requestedHttpWindowKiB, ok, attempted) : null,
    httpDelayedCreditBytes: target === 'local'
      ? safeCounterSet(input?.metrics?.httpDelayedCreditBytes, HTTP_DELAYED_CREDIT, Number.MAX_SAFE_INTEGER) : null,
    // The relay records failed caller lookups separately from unknown
    // identities and refused grants. A missing final sample can hide them.
    identityLookupRefusals: target === 'local' && Array.isArray(input.failures) &&
      !input.failures.includes('METRICS_UNAVAILABLE')
      ? count(input.metrics?.counters?.requestRefusalsByStage?.identity_lookup_unavailable) : null,
    httpCancelRefusals: target === 'local'
      ? safeCounterSet(input?.metrics?.httpCancelRefusals, HTTP_CANCEL_REFUSALS) : null,
    localHead: reportCosts ? localHeadCost(input, ok) : null,
    // A step-level peak is useful even when no requests completed.
    redisPeakMs: target === 'local' ? redisPeaks(input.redisPeakMs) : null,
    redisCost: reportCosts ? redisCost(input, ok) : null,
    latencyMs: safePercentiles(input.latencyMs),
    ttfbMs: safePercentiles(input.ttfbMs),
    tlsConnectMs: safePercentiles(input.tlsConnectMs),
    exitLatencyMs: Object.fromEntries(EXIT_KEYS.map((key) => [key, safePercentiles(input.exitLatencyMs?.[key])])),
    eventLoopP99Ms: finiteNumber(input.eventLoopP99Ms, 0, MAX_LATENCY_MS),
    peakInFlight: count(input.peakInFlight, MAX_CONCURRENCY),
    exits,
    errors: safeErrorEntries(input.errors),
    mismatch: target === 'local' ? mismatchLabel(input, profile, failed) : null,
    connections: count(input.connections),
    reused: count(input.reused),
    bytesPerSecond: finiteNumber(input.bytesPerSecond, 0, MAX_BYTES),
    intervals,
    metrics: safeMetricEntries(input.metrics, target, failed === 0 && input.attempted === ok ? ok : null),
    failures,
    measuredOnly,
    cpuEligible: complete && !failures.length,
  }
}

const MAINTENANCE_EVENTS = [
  'identityLookupErrors', 'identityTimeouts', 'renewErrors',
  'unknownOwnerWrites', 'unknownOwnerReadbacks', 'authoritySessionClosures',
]

const RAMP_ACTIVITY = ['peakLeaseAgeMs', 'peakMaintenanceQueued', 'peakMaintenanceInFlight',
  'dueDispatches', 'identityRechecks', ...MAINTENANCE_EVENTS]

// A failed ramp may be the only source of evidence. Render only known
// numbers, independently of the all-or-nothing fleet verification below.
function rampDiagnostics(r) {
  if (!r || typeof r !== 'object' || Array.isArray(r)) return null
  const facts = []
  for (const [key, unit] of [['peakSessions', 'sessions'], ['peakSockets', 'device sockets'],
    ['peakSocketSlots', 'protocol slots'], ['peakIngressPermits', 'ingress permits sampled'],
    ['ingressHighWater', 'ingress permits since relay start'],
    ['peakMaintenanceQueued', 'queued'], ['peakMaintenanceInFlight', 'in flight']]) {
    if (count(r[key]) !== null) facts.push(formatCount(r[key]) + ' ' + unit)
  }
  const age = count(r.peakLeaseAgeMs)
  if (age !== null) facts.push('oldest confirmed lease age ' + formatMs(age))
  if (!facts.length) return null
  const totals = []
  for (const [key, label] of [['dueDispatches', 'due dispatches'], ['identityRechecks', 'identity rechecks'],
    ['identityLookupErrors', 'lookup errors'], ['identityTimeouts', 'lookup timeouts'],
    ['renewErrors', 'renewal errors'], ['unknownOwnerWrites', 'uncertain writes'],
    ['unknownOwnerReadbacks', 'owner readbacks'], ['authoritySessionClosures', 'authority closures']]) {
    if (count(r[key]) > 0) totals.push(formatCount(r[key]) + ' ' + label)
  }
  return 'Connection ramp peaks · ' + facts.join(' · ') +
    (totals.length ? '. Ramp totals · ' + totals.join(' · ') : '')
}

// Failed runs may lack a final ownership sample. Retain fixed numeric
// evidence for the stage that stopped, including a sub-second outage.
function maintenanceEvents(steps) {
  if (!Array.isArray(steps)) return []
  const rows = []
  for (const step of steps.slice(0, 4)) {
    const profile = enumValue(step?.profile, PROFILE_LABELS)
    const m = step?.metrics?.optional?.maintenance
    if (!profile || !m) continue
    const values = MAINTENANCE_EVENTS.map(key => count(m[key]))
    if (values.some(n => n > 0)) rows.push([PROFILE_LABELS[profile], ...values.map(formatCount)])
  }
  return rows
}

function safeCatalogRoutes(routes, registered) {
  const keys = ['devices', 'groups', 'members', 'elapsedMs']
  if (!routes || typeof routes !== 'object' || Array.isArray(routes) ||
      Object.keys(routes).length !== keys.length || keys.some(key => !own(routes, key))) return null
  const devices = count(routes.devices, 25000)
  const groups = count(routes.groups)
  const members = count(routes.members)
  const elapsedMs = count(routes.elapsedMs, 300000)
  const additional = registered - 2
  const expectedGroups = 1 + Math.floor(additional / 4) + (additional % 4 >= 3 ? 1 : 0)
  if (devices !== registered || groups !== expectedGroups || members !== 2 * expectedGroups ||
      elapsedMs === null) return null
  return {devices, groups, members, elapsedMs}
}

// Only the two named WebSocket exits run through the delay process. Never
// infer latency for the idle SDK connections from the requested RTT.
function fleetRtt(source, input, profile, recoveryTest) {
  const rtt = own(source, 'tunnelRttMs') ? count(source.tunnelRttMs, 350) : 0
  if (rtt === 0) return own(input, 'delayScope') || own(source, 'tunnelDelay') ? null : 0
  const data = source.tunnelDelay
  const pair = data?.profiles?.[profile]
  if (!rtt || recoveryTest || input.delayScope !== 'active_exits' || source.tunnelTransport !== 'websocket' ||
      !own(data?.profiles, profile) || Object.keys(data.profiles).length !== 1 ||
      safeTunnelDelay(data, false).length !== 2 || count(pair?.connections) < 4 ||
      [pair.toRelay, pair.toExit].some(leg => !leg.maxPendingChunks || !leg.maxPendingBytes ||
        leg.fullEvents || own(leg, 'droppedDatagrams'))) return null
  return rtt
}

// The data sockets that rotations may add: the relay's
// `scheduled_rotations_preparing`, for a `max_devices` of `connected`.
const replacementSlots = connected =>
  Math.min(connected, Math.max(8, Math.min(256, Math.ceil(connected / 128))))

function safeFleet(report, selector, recoveryTest) {
  const source = report && typeof report === 'object' && !Array.isArray(report) ? report : {}
  const {fleet:input, steps, plan, requestedSteps:required, requireRotation:rotation} = source
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null
  if (!['a', 'group'].includes(selector) || !Array.isArray(steps) || !Array.isArray(plan) ||
      ![1, 4].includes(required) || steps.length !== required || plan.length !== required ||
      typeof rotation !== 'boolean' ||
      (input.requireCatalogRoutes !== undefined && typeof input.requireCatalogRoutes !== 'boolean')) return null
  if (own(input, 'catalogRoutes') && input.requireCatalogRoutes !== true) return null
  const rtt = fleetRtt(source, input, required === 4 ? 'all' : steps[0]?.profile, recoveryTest)
  if (rtt === null) return null
  const connected = count(input?.connected, 25000)
  const registered = count(input?.registered, 25000)
  if (connected < 3 || registered < connected || input.idle !== connected - 2) return null
  const catalogRoutes = input.requireCatalogRoutes ? safeCatalogRoutes(input.catalogRoutes, registered) : null
  if (input.requireCatalogRoutes && !catalogRoutes) return null
  if (input.registrationPages !== undefined) {
    const pages = Math.ceil((registered - 2) / 16)
    if (input.registrationPages !== pages || count(input.provisionMs) === null ||
        (input.registrationRedisScripts !== undefined &&
          count(input.registrationRedisScripts?.calls) < pages + 2)) return null
  }
  // Only the explicit, independently verified interruption can drop one
  // data socket inside the sample. All ownership checkpoints stay strict.
  if (recoveryTest) {
    const [step] = steps
    const [burst] = plan
    if (!input.ramp || rotation || required !== 1 || burst?.seconds !== 0 || burst.rate !== 0 ||
        burst.warmup !== 0 || !count(burst.concurrency, 48) || burst.requests !== burst.concurrency ||
        step?.attempted !== burst.requests || step?.originReceipts?.a !== burst.requests ||
        step.originReceipts.b !== 0 || step.unknownPosts !== 0 || step.exits?.a !== burst.requests ||
        step.exits.b !== 0 || ['a','b'].some(exit =>
          step.originAborted?.[exit] !== 0 || step.originRejected?.[exit] !== 0)) return null
  }
  const idle = connected - 2
  const maxSockets = 2 * connected + replacementSlots(connected)
  let ramp = null
  if (input.ramp !== undefined) {
    const r = input.ramp
    if (!r || r.uncertainOwners !== 0 || r.deviceRefusals !== 0 || r.registrationConflicts !== 0 ||
        r.peakSessions !== connected || count(r.peakSockets, maxSockets) < 2 * connected ||
        count(r.sampleCount, 903) < 2 || !count(r.durationMs) || !count(r.queueCapacity) ||
        count(r.peakQueue, r.queueCapacity) === null || count(r.peakDevicePressure, 1) === null ||
        count(r.actorBusyMicroseconds, r.durationMs * 1000) === null) return null
    if (RAMP_ACTIVITY.some(key => own(r, key)) &&
        (RAMP_ACTIVITY.some(key => count(r[key]) === null) || MAINTENANCE_EVENTS.some(key => r[key] !== 0) ||
        r.peakLeaseAgeMs >= 30000 || r.peakMaintenanceInFlight > 64 || r.peakMaintenanceQueued > connected)) return null
    if ((own(r, 'peakSocketSlots') || own(r, 'peakIngressPermits') || own(r, 'ingressHighWater')) &&
        (count(r.peakSocketSlots, 3 * connected) < 2 * connected ||
        count(r.peakIngressPermits, maxSockets) < 2 * connected ||
        (own(r, 'ingressHighWater') && count(r.ingressHighWater, maxSockets) < r.peakIngressPermits))) return null
    ramp = {samples:r.sampleCount, queue:r.peakQueue, capacity:r.queueCapacity, pressure:r.peakDevicePressure,
      sockets:r.peakSockets, busy:r.actorBusyMicroseconds / (10 * r.durationMs)}
  }
  const checkpoints = input.stageChecks
  const staged = required === 4 && (input.registrationPages !== undefined || checkpoints !== undefined)
  if (staged && (!checkpoints || Object.keys(checkpoints).length !== 3)) return null
  const boundaries = staged ? [checkpoints.small, checkpoints.medium, checkpoints.upload] : []
  const samples = [input.initial, input.before, ...boundaries, input.after].map(s => {
    if (s?.ready !== idle || s.connected !== idle || s.session_changes !== 0 ||
        s.not_ready !== 0 || s.recoveries_sum !== 0 || s.socket_timeouts !== 0 ||
        s.leases?.verified !== idle || !count(s.leases.minRemainingMs) ||
        count(s.rotatedSinceVerification, idle) === null) return null
    const sockets = count(s.establishedDeviceSockets, maxSockets)
    if (s.establishedDeviceSockets !== undefined && sockets < connected * 2) return null
    const scans = s.establishedSocketScans
    if (scans !== undefined || (report.host?.os === 'Linux' && input.registrationPages !== undefined)) {
      if (!Array.isArray(scans) || scans.length < 1 || scans.length > 3 ||
          scans.some(n => count(n) === null) || scans.at(-1) !== sockets) return null
    }
    return {leases: s.leases.verified, minRemaining: s.leases.minRemainingMs, sockets,
      rotated: s.rotatedSinceVerification, rss: count(s.relayRssKiB), sdk: count(s.sdkRssKiB),
      relayFiles: count(s.relayFiles), sdkFiles: count(s.sdkFiles),
      relayPeak: count(s.relayHighWaterRssKiB), sdkPeak: count(s.sdkHighWaterRssKiB)}
  })
  // Every checkpoint peeks at the same pre-traffic rotation baseline.
  if (samples.some(s => !s) || samples.slice(2).some((s, i, a) =>
      (rotation && s.rotated !== idle) || (i > 0 && s.rotated < a[i-1].rotated)) ||
      count(input.stopMs) === null || input.failure !== undefined) return null
  const profiles = Object.keys(PROFILE_LABELS)
  const maintenance = []
  let previousHigh = input.ramp?.ingressHighWater
  for (const [i, step] of steps.entries()) {
    const measured = step?.metrics?.sampled
    const validSockets = (range, max) => {
      const min = count(range?.min, max)
      const peak = count(range?.max, max)
      return min !== null && peak !== null && min >= 2 * connected - (recoveryTest ? 1 : 0) &&
        peak >= Math.max(2 * connected, min)
    }
    const extended = measured?.deviceSocketSlots !== undefined || measured?.deviceIngressPermits !== undefined
    if (step?.phase !== i || plan[i]?.phase !== i || plan[i].profile !== step.profile ||
        (required === 4 && step.profile !== profiles[i]) ||
        measured?.deviceSessions?.min !== connected || measured.deviceSessions.max !== connected ||
        !validSockets(measured.deviceSockets, maxSockets) ||
        (extended && (!validSockets(measured.deviceIngressPermits, maxSockets) ||
          !validSockets(measured.deviceSocketSlots, 3 * connected))) ||
        measured.sessionsOwnerWriteUnknown?.max !== 0 || measured.ready?.min !== 1) return null
    const high = measured.deviceIngressHighWater
    if (high !== undefined || previousHigh !== undefined) {
      if (!extended || !validSockets(high, maxSockets) || high.max < measured.deviceIngressPermits.max ||
          high.min < Math.max(2 * connected, measured.deviceIngressPermits.min) ||
          (previousHigh === undefined ? (i > 0 || ramp !== null) : high.min < previousHigh)) return null
      previousHigh = high.max
    }
    if (rotation && i === 0 && ['a', 'b'].some(exit =>
      !count(step.rotations?.[exit]) || count(step.recoveries?.[exit]) === null ||
      step.rotations[exit] <= step.recoveries[exit])) return null
    const m = step.metrics.optional?.maintenance
    if (m !== undefined) {
      const fields = [m?.ticks, m?.tickMicroseconds, m?.maxTickMicroseconds, m?.dueDispatches,
        m?.identityRechecks, m?.oldestLeaseAgeMs?.max, m?.queued?.max, m?.inFlight?.max]
      if ((staged || MAINTENANCE_EVENTS.some(key => m[key] !== undefined)) &&
          MAINTENANCE_EVENTS.some(key => m[key] !== 0)) return null
      if (fields.some(value => count(value) === null) || m.inFlight.max > 64 || m.queued.max > connected ||
          m.oldestLeaseAgeMs.max >= 30000 || (plan[i].seconds >= 30 &&
            (!m.ticks || m.dueDispatches < connected || !m.identityRechecks))) return null
      maintenance.push([PROFILE_LABELS[step.profile], formatCount(m.ticks),
        formatMs(m.ticks ? m.tickMicroseconds / (1000 * m.ticks) : null), formatMs(m.maxTickMicroseconds / 1000),
        formatCount(m.dueDispatches), formatCount(m.identityRechecks), formatMs(m.oldestLeaseAgeMs.max),
        formatCount(m.queued.max), formatCount(m.inFlight.max)])
    }
  }
  if ((maintenance.length || staged) && maintenance.length !== required) return null
  const members = registered >= 5 ? Math.min(2, idle - 1) : 0
  if (ramp && [input.routesBefore, input.routesAfter].some(sample => {
    return sample?.individual !== Math.min(4, idle) || sample.members !== members ||
      count(sample.groupCalls, members ? 8 : 0) === null || sample.groupCalls < members
  })) return null
  if (ramp && ['a','b'].some(exit => {
    const initial = count(input.activeRotationsBefore?.[exit])
    const total = count(input.activeRotationsTotal?.[exit])
    if (initial === null || total === null || total < initial) return true
    const expected = recoveryTest && exit === 'a' ? 1 : 0
    if (steps.some(s => count(s.rotations?.[exit]) === null || s.recoveries?.[exit] !== expected)) return true
    return steps.reduce((sum, s) => sum + s.rotations[exit], initial) > total
  })) return null
  return {connected, registered, samples, maintenance, ramp, members, rtt, startup: count(input.startup?.startup_latency_ms_p95),
    observation: count(input.recovery?.keys), duration: count(input.recovery?.elapsedMs),
    rampRelayPeak: count(input.rampProcesses?.relay?.peakSampledRssKiB),
    rampSdkPeak: count(input.rampProcesses?.idleSdk?.peakSampledRssKiB),
    workerPeak: count(input.recoveryProcesses?.worker?.peakSampledRssKiB),
    redisPeak: count(input.recoveryProcesses?.redis?.peakSampledRssKiB),
    commandPeak: count(input.recoveryRedisPeakMs?.command),
    idleSeconds: count(input.idleSeconds, 120), scripts: count(input.idleRedisScripts?.calls),
    cpu: safeProcess(input.idleProcesses?.relay).cpu, sdkCpu: safeProcess(input.idleProcesses?.idleSdk).cpu,
    ...(catalogRoutes ? {catalogRoutes} : {})}
}

function renderFleet(fleet) {
  if (!fleet) return ''
  const rows = [
    ['Verified idle owner leases', s => formatCount(s.leases)],
    ['Shortest remaining lease', s => formatMs(s.minRemaining)],
    ['Established tunnel sockets on Linux', s => formatCount(s.sockets)],
    ['Idle exits rotated since baseline', s => formatCount(s.rotated)],
    ['Relay resident memory', s => formatBytesPlain(s.rss === null ? null : s.rss * 1024)],
    ['Idle SDK resident memory', s => formatBytesPlain(s.sdk === null ? null : s.sdk * 1024)],
    ['Relay peak resident memory', s => formatBytesPlain(s.relayPeak === null ? null : s.relayPeak * 1024)],
    ['Idle SDK peak resident memory', s => formatBytesPlain(s.sdkPeak === null ? null : s.sdkPeak * 1024)],
    ['Relay open files', s => formatCount(s.relayFiles)],
    ['Idle SDK open files', s => formatCount(s.sdkFiles)],
  ]
  const facts = [formatCount(fleet.registered) + ' registered in one tenant',
    formatCount(fleet.connected) + ' connected, including exits A and B',
    'Idle exit connection p95 ' + formatMs(fleet.startup)]
  if (fleet.rtt) facts.push(formatMs(fleet.rtt) + ' added round trip on exits A and B only. Idle SDK exits use direct loopback.')
  if (fleet.ramp) {
    const r = fleet.ramp
    const idle = fleet.connected - 2
    facts.push('SDK routing checks before and after traffic · individual exits ' +
      formatCount(Math.min(4, idle)) + ' · members reached through an additional group ' +
      formatCount(fleet.members))
    facts.push('Connection ramp across ' + formatCount(r.samples) + ' samples · peak queue ' +
      formatCount(r.queue) + ' of ' + formatCount(r.capacity) + ' · peak sockets ' + formatCount(r.sockets) +
      ' · actor busy at least ' + formatNumber(r.busy, 1) + '% · ' +
      (r.pressure ? 'device listener pressure observed' : 'no device listener pressure sampled') +
      ' · no refused device connections or registration conflicts')
  }
  if (fleet.catalogRoutes) {
    const c = fleet.catalogRoutes
    facts.push('Offline Redis catalog grants · ' + formatCount(c.devices) + ' exit IDs · ' +
      formatCount(c.groups) + (c.groups === 1 ? ' group · ' : ' groups · ') +
      formatCount(c.members) + ' pair memberships · elapsed ' + formatMs(c.elapsedMs))
  }
  if (fleet.rampRelayPeak && fleet.rampSdkPeak) {
    facts.push('Peak sampled memory during connection ramp · relay ' + formatBytesPlain(fleet.rampRelayPeak * 1024) +
      ' · idle SDK worker ' + formatBytesPlain(fleet.rampSdkPeak * 1024))
  }
  if (fleet.observation) facts.push('Recovery observation of ' + formatCount(fleet.observation) +
    ' keys in ' + formatMs(fleet.duration))
  if (fleet.observation && fleet.workerPeak && fleet.redisPeak) {
    facts.push('Peak sampled memory during recovery observation · worker ' + formatBytesPlain(fleet.workerPeak * 1024) +
      ' · Redis ' + formatBytesPlain(fleet.redisPeak * 1024))
  }
  if (fleet.commandPeak) facts.push('Longest recorded Redis command during observation ' + formatMs(fleet.commandPeak))
  if (fleet.idleSeconds && fleet.scripts !== null) facts.push(formatCount(fleet.scripts) +
    ' Redis script calls in ' + formatCount(fleet.idleSeconds) + ' idle seconds')
  if (fleet.cpu !== null) facts.push('Idle relay CPU ' + formatNumber(fleet.cpu, 1) + '%')
  if (fleet.sdkCpu !== null) facts.push('Idle SDK CPU ' + formatNumber(fleet.sdkCpu, 1) + '%')
  return '<section><h2>Connected exit fleet</h2><p>' + escapeHtml(facts.join(' · ')) + '</p>' +
    table('Ownership and resource checks outside timed traffic. Payload checks count rotations since traffic began.',
      ['Check', 'After ramp', 'Before traffic', ...(fleet.samples.length === 6
        ? ['After small', 'After medium', 'After upload'] : []), 'After traffic'],
      rows.map(([label, read]) => [label, ...fleet.samples.map(read)])) +
    (fleet.maintenance.length ? table('Relay maintenance during traffic. Queue, in-flight and lease values are sampled peaks.',
      ['Payload', 'Ticks', 'Mean tick', 'Longest tick since start', 'Due checks', 'Identity checks',
        'Oldest lease age', 'Queued', 'In flight'], fleet.maintenance) : '') + '</section>'
}

// Setup may fail before any request is made. Keep partial worker counters
// separate from the validated fleet measurements in safeFleet.
function sessionFailure(fleet) {
  const phase = fleet.failedCountsPhase
  if (fleet.failure !== 'session check' || !['startup', 'snapshot'].includes(phase)) return null
  const counters = fleet.failedCounts
  if (!counters || typeof counters !== 'object' || Array.isArray(counters)) return null
  const summary = []
  for (const [key, label] of [
    ['connected', 'connected'], ['ready', 'ready'], ['not_ready', 'unready'],
    ['startup_count', 'started'], ['session_changes', 'session changes'],
    ['socket_timeouts', 'socket timeouts'], ['recoveries_sum', 'recoveries'],
    ['rotated', 'rotated'], ['rotatedSinceVerification', 'rotated since the previous check']
  ]) {
    const value = count(counters[key], Number.MAX_SAFE_INTEGER)
    if (value !== null) summary.push(formatCount(value) + ' ' + label)
  }
  const when = phase === 'startup' ? 'at startup' : 'during a snapshot'
  return summary.length ? 'SDK session check failed ' + when + '. Worker reported ' + summary.join(', ') : null
}

function registrationSummary(fleet) {
  const registered = count(fleet?.registered, 25000)
  if (registered < 3) return null
  const facts = []
  const pages = count(fleet.registrationPages)
  const floor = count(fleet.registrationFloor, registered - 2)
  if (pages === Math.ceil((registered - 2) / 16) && count(fleet.provisionMs) !== null) {
    facts.push(formatCount(pages) + ' owner pages in ' + formatMs(fleet.provisionMs))
  } else if (floor !== null && floor % 1000 === 0 && fleet.failure !== undefined) {
    facts.push('Registration stopped after at least ' + formatCount(floor) + ' additional exits')
    if (['write_unknown_timeout', 'write_unknown_connection', 'write_unknown_reply'].includes(fleet.failureClass)) {
      facts.push('Write outcome unknown. Discard this fixture and start with a fresh catalog.')
    } else if (fleet.failureClass === 'timeout') {
      facts.push('Catalog operation timed out')
    }
  } else return sessionFailure(fleet)
  const calls = count(fleet.registrationRedisScripts?.calls)
  if (calls !== null) facts.push(formatCount(calls) + ' Redis script calls')
  for (const [key, label] of [['fsync','file sync'], ['write','write'], ['command','command']]) {
    const peak = count(fleet.registrationRedisPeakMs?.[key])
    if (peak !== null) facts.push('Peak ' + label + ' ' + formatMs(peak))
  }
  if (fleet.requireCatalogRoutes === true && fleet.failure === 'catalog route verification') {
    facts.push('Offline catalog route check failed before the connection ramp.')
  }
  const failure = sessionFailure(fleet)
  if (failure) facts.push(failure)
  return facts.join(' · ')
}

function safeTunnelDelay(data, udp) {
  if (data?.chunkBytes !== (udp ? 65535 : 65536) || data?.queueChunks !== (udp ? 65536 : 4096) ||
      data?.queueBytes !== 64 * 1024 * 1024) return []
  const rows = []
  for (const [key, label] of [...Object.entries(PROFILE_LABELS), ['all', 'Fleet']]) {
    const pair = data.profiles?.[key]
    if (!pair) continue
    const starts = pair.socketStartMs
    const gap = pair.connections === 6 && Array.isArray(starts) && starts.length === 6 &&
      starts[0] === 0 && starts.every((ms, i) => finiteNumber(ms, 0, MAX_DURATION_MS) !== null &&
        (!i || starts[i - 1] <= ms)) ? formatMs(starts[5] - starts[4]) : '—'
    for (const [direction, leg] of [['toRelay', 'Exit to relay'], ['toExit', 'Relay to exit']]) {
      const stats = pair[direction]
      const depth = count(stats?.maxPendingChunks, data.queueChunks)
      const bytes = count(stats?.maxPendingBytes, data.queueBytes)
      const full = count(stats?.fullEvents, Number.MAX_SAFE_INTEGER)
      const late = finiteNumber(stats?.maxLateMs, 0, MAX_DURATION_MS)
      const drops = udp ? count(stats?.droppedDatagrams, Number.MAX_SAFE_INTEGER) : 0
      if ([depth, bytes, full, late, drops].includes(null)) return []
      rows.push([label, leg, formatCount(depth), formatBytesPlain(bytes), formatCount(full),
        ...(udp ? [formatCount(drops)] : []), formatMs(late), gap])
    }
  }
  return rows
}

function normalizeReport(report) {
  const input = report && typeof report === 'object' && !Array.isArray(report) ? report : {}
  const target = enumValue(input.target, TARGET_LABELS)
  const selector = enumValue(input.selector, SELECTOR_LABELS)
  const connection = enumValue(input.connection, CONNECTION_LABELS)
  const status = enumValue(input.status, STATUS_LABELS) || 'fail'
  const minExitRps = finiteNumber(input.minExitRps, Number.MIN_VALUE, MAX_COUNT)
  const minEarlyPercent = target === 'local' && input.httpOpenReservations === true
    ? count(input.minEarlyPercent, 100) || null : null
  const small256 = target === 'local' && input.httpWindowKiB === 1024 && input.httpOpenReservations === true &&
    input.httpWindowLargePool === true && input.httpOpenProfile === 'small-256'
  const generatorWorkers = count(input.generatorWorkers, 8)
  const redisProbeRequested = own(input, 'redisProbe')
  const redisProbeSupported = input.redisProbe === true && target === 'local' && connection === 'h2' &&
    input.pathTiming === true && generatorWorkers !== null && generatorWorkers >= 1 &&
    !own(input, 'interruptAfterKiB') && input.observer == null && !own(input, 'testDevicePort') &&
    Array.isArray(input.plan)
  const context = {target, selector, minExitRps, minEarlyPercent, small256, timedOrigin:input.pathTiming === true, plan:input.plan, requestedHttpWindowKiB:input.httpWindowKiB,
    hostCpus:input.host?.cpus, interrupted:input.interruptAfterKiB !== undefined,
    generatorWorkers, redisProbeRequested, redisProbeSupported,
    processKeys:target === 'local' && input.fleet !== undefined ? [...PROCESS_KEYS, 'idleSdk'] : PROCESS_KEYS}
  const steps = Array.isArray(input.steps)
    ? input.steps.slice(0, MAX_STEPS).map((step, i) => normalizeStep(step, i, context)).filter(Boolean)
    : []
  const required = count(input.requestedSteps, 48)
  const interruptAfterKiB = count(input.interruptAfterKiB, 16384)
  const recoveryTest = target === 'local' && selector === 'a' && connection === 'h2' &&
    interruptAfterKiB >= 128 && steps.length === 1 && ['upload','download'].includes(steps[0].profile)
  if (recoveryTest) {
    const [step] = steps
    if (step.tunnelConnectionsA !== 3 || step.dataInterruptions !== 1) {
      step.failures = appendFailure(step.failures, 'INTERRUPTION_MISMATCH')
    }
    if (step.rotations.a !== 1 || step.recoveries.a !== 1 || step.rotations.b !== 0 || step.recoveries.b !== 0) {
      step.failures = appendFailure(step.failures, 'RECOVERY_MISMATCH')
    }
    step.cpuEligible = false
  }
  const fleet = target === 'local' && connection === 'h2' && input.fleet
    ? safeFleet(input, selector, recoveryTest) : null
  const rtt = target === 'local' && input.fleet === undefined ? count(input.tunnelRttMs, 350) : fleet?.rtt ?? null
  const complete = (input.fleet === undefined || fleet !== null) &&
    (input.interruptAfterKiB === undefined || recoveryTest) &&
    steps.length > 0 && steps.length === input.steps.length &&
    (input.requestedSteps === undefined || steps.length === required) &&
    steps.every(step => step.failed === 0 && step.ok > 0 && step.ok === step.attempted &&
      step.elapsedMs > 0 && step.failures.length === 0)
  const httpWindowKiB = target === 'local' &&
    Number.isSafeInteger(input.httpWindowKiB) && HTTP_WINDOW_KIB.includes(input.httpWindowKiB) &&
    input.relayQueueKiB === HTTP_WINDOW_RELAY_QUEUE_KIB &&
    input.exitQueueKiB === HTTP_WINDOW_EXIT_QUEUE_KIB
    ? input.httpWindowKiB : null
  return {
    schema: input.schema === 1 ? 1 : null,
    fleet,
    registration: target === 'local' && connection === 'h2' ? registrationSummary(input.fleet) : null,
    ramp: target === 'local' && connection === 'h2' ? rampDiagnostics(input.fleet?.ramp) : null,
    maintenanceEvents: target === 'local' && input.fleet ? maintenanceEvents(input.steps) : [],
    target,
    selector,
    connection,
    startedAt: validStartedAt(input.startedAt),
    status: complete && target && selector && connection && input.schema === 1 ? status : 'fail',
    rate: count(input.plan?.[0]?.rate, 10_000),
    h2WindowKiB: connection === 'h2' ? count(input.h2WindowKiB, 8192) : null,
    httpWindowKiB,
    tunnelTransport: target === 'local' && ['websocket', 'masque', 'masque-h2'].includes(input.tunnelTransport)
      ? input.tunnelTransport : null,
    httpOpenProfile: small256,
    httpOpenReservations: target === 'local' && input.httpOpenReservations === true,
    httpWindowLargePool: [512, 1024].includes(httpWindowKiB) && input.httpWindowLargePool === true,
    interruptAfterKiB: recoveryTest ? interruptAfterKiB : null,
    relayQueueKiB: httpWindowKiB !== null ? HTTP_WINDOW_RELAY_QUEUE_KIB :
      target === 'local' && count(input.relayQueueKiB, 65536) >= 256 ? input.relayQueueKiB : null,
    exitQueueKiB: httpWindowKiB !== null ? HTTP_WINDOW_EXIT_QUEUE_KIB :
      target === 'local' && count(input.exitQueueKiB, 8192) >= 256 ? input.exitQueueKiB : null,
    generatorWorkers: count(input.generatorWorkers, 8),
    warmup: count(input.warmup, 256),
    delay: count(input.delayMs, 2000),
    startGap: target === 'local' && selector === 'group' && input.requireRotation === true
      ? count(input.exitStartGapSeconds, 30) : null,
    callerRtt: target === 'local' && connection === 'h2' ? count(input.callerRttMs, 350) : null,
    redisRtt: target === 'local' ? count(input.redisRttMs, 20) : null,
    rtt,
    minEarlyPercent,
    tunnelDelay: rtt > 0
      ? safeTunnelDelay(input.tunnelDelay, input.tunnelTransport === 'masque') : [],
    required,
    maxP95: finiteNumber(input.maxP95Ms),
    maxSecond: finiteNumber(input.maxIntervalP95Ms),
    minRps: finiteNumber(input.minRps),
    minExitRps,
    steps,
  }
}

function groupSteps(steps) {
  return Object.keys(PROFILE_LABELS)
    .map((profile) => ({
      profile,
      steps: steps
        .filter((step) => step.profile === profile)
        .sort((left, right) => (left.concurrency ?? Number.MAX_SAFE_INTEGER) - (right.concurrency ?? Number.MAX_SAFE_INTEGER)),
    }))
    .filter((group) => group.steps.length > 0)
}

function chartLabel(value) {
  return value === null ? 'n/a' : formatNumber(value, 2)
}

function chartPoints(steps, valueFor, width = 700, height = 220) {
  const values = steps.map(valueFor)
  const present = values.filter((value) => value !== null)
  const maximum = Math.max(1, ...present)
  const left = 80
  const right = width - 18
  const top = 20
  const bottom = height - 38
  const x = (index) => steps.length <= 1 ? (left + right) / 2 : left + (right - left) * index / (steps.length - 1)
  const y = (value) => bottom - (bottom - top) * value / maximum
  return { values, maximum, left, right, top, bottom, x, y }
}

function svgLineChart({ id, title, steps, series }) {
  const width = 700
  const height = 220
  const first = chartPoints(steps, () => null, width, height)
  const allValues = series.flatMap((item) => steps.map(item.valueFor)).filter((value) => value !== null)
  const maximum = Math.max(1, ...allValues)
  const scale = { ...first, maximum, y: (value) => first.bottom - (first.bottom - first.top) * value / maximum }
  const content = []
  for (let index = 0; index <= 4; index += 1) {
    const value = maximum * (4 - index) / 4
    const y = scale.y(value)
    content.push(`<line class="grid" x1="${scale.left}" x2="${scale.right}" y1="${y}" y2="${y}" />`)
    content.push(`<text class="axis-label" x="${scale.left - 8}" y="${y + 4}" text-anchor="end">${escapeHtml(chartLabel(value))}</text>`)
  }
  steps.forEach((step, index) => {
    const x = scale.x(index)
    content.push(`<text class="axis-label" x="${x}" y="${height - 14}" text-anchor="middle">${escapeHtml(formatCount(step.concurrency))}</text>`)
  })
  series.forEach((item) => {
    const points = steps.map((step, index) => {
      const value = item.valueFor(step)
      return value === null ? null : { x: scale.x(index), y: scale.y(value), value }
    })
    let segment = []
    const segments = []
    for (const point of points) {
      if (point) segment.push(point)
      else if (segment.length > 0) { segments.push(segment); segment = [] }
    }
    if (segment.length > 0) segments.push(segment)
    for (const line of segments) {
      const path = line.map((point, index) => `${index === 0 ? 'M' : 'L'} ${point.x.toFixed(2)} ${point.y.toFixed(2)}`).join(' ')
      content.push(`<path class="series-line" stroke="${item.color}" d="${path}" />`)
    }
    for (const point of points.filter(Boolean)) {
      content.push(`<circle class="series-point" fill="${item.color}" cx="${point.x.toFixed(2)}" cy="${point.y.toFixed(2)}" r="4"><title>${escapeHtml(`${item.label}: ${chartLabel(point.value)}`)}</title></circle>`)
    }
  })
  const legend = series.map((item) => `<span class="legend-item"><i style="background:${item.color}" aria-hidden="true"></i>${escapeHtml(item.label)}</span>`).join('')
  const noValues = allValues.length === 0 ? '<text class="empty-chart" x="350" y="115" text-anchor="middle">No numeric values available</text>' : ''
  return `<figure class="chart-card"><figcaption>${escapeHtml(title)}</figcaption><svg role="img" aria-labelledby="${id}-title" viewBox="0 0 ${width} ${height}" focusable="false"><title id="${id}-title">${escapeHtml(title)}</title><g class="chart-axis">${content.join('')}</g>${noValues}</svg><div class="legend" aria-hidden="true">${legend}</div><p class="chart-note">Each point represents a concurrency level.</p></figure>`
}

function svgBarChart({ id, title, steps, series }) {
  const width = 700
  const height = 220
  const values = steps.map((step) => series.reduce((total, item) => total + (item.valueFor(step) ?? 0), 0))
  const present = steps.flatMap((step) => series.map((item) => item.valueFor(step))).filter((value) => value !== null)
  const maximum = Math.max(1, ...values)
  const left = 80
  const right = width - 18
  const top = 20
  const bottom = height - 38
  const slot = steps.length > 0 ? (right - left) / steps.length : right - left
  const barWidth = Math.max(8, Math.min(54, slot * 0.64))
  const content = []
  for (let index = 0; index <= 4; index += 1) {
    const value = maximum * (4 - index) / 4
    const y = bottom - (bottom - top) * value / maximum
    content.push(`<line class="grid" x1="${left}" x2="${right}" y1="${y}" y2="${y}" /><text class="axis-label" x="${left - 8}" y="${y + 4}" text-anchor="end">${escapeHtml(chartLabel(value))}</text>`)
  }
  steps.forEach((step, index) => {
    const center = left + slot * index + slot / 2
    content.push(`<text class="axis-label" x="${center}" y="${height - 14}" text-anchor="middle">${escapeHtml(formatCount(step.concurrency))}</text>`)
    let cursor = bottom
    for (const item of series) {
      const value = item.valueFor(step)
      if (value === null) continue
      const barHeight = (bottom - top) * value / maximum
      cursor -= barHeight
      content.push(`<rect class="bar" fill="${item.color}" x="${center - barWidth / 2}" y="${cursor}" width="${barWidth}" height="${barHeight}" rx="2"><title>${escapeHtml(`${item.label}: ${chartLabel(value)}`)}</title></rect>`)
    }
  })
  const legend = series.map((item) => `<span class="legend-item"><i style="background:${item.color}" aria-hidden="true"></i>${escapeHtml(item.label)}</span>`).join('')
  const noValues = present.length === 0 ? '<text class="empty-chart" x="350" y="115" text-anchor="middle">No numeric values available</text>' : ''
  return `<figure class="chart-card"><figcaption>${escapeHtml(title)}</figcaption><svg role="img" aria-labelledby="${id}-title" viewBox="0 0 ${width} ${height}" focusable="false"><title id="${id}-title">${escapeHtml(title)}</title>${content.join('')}${noValues}</svg><div class="legend" aria-hidden="true">${legend}</div><p class="chart-note">Each bar counts requests at one concurrency level.</p></figure>`
}

function table(caption, headings, rows) {
  const head = headings.map(value => `<th scope="col">${escapeHtml(value)}</th>`).join('')
  const body = rows.map(row => {
    const cells = row.slice(1).map(value => `<td>${escapeHtml(value)}</td>`).join('')
    return `<tr><th scope="row">${escapeHtml(row[0])}</th>${cells}</tr>`
  }).join('')
  return `<div class="table-wrap" tabindex="0" role="region" aria-label="${escapeHtml(caption)}"><table>
  <caption>${escapeHtml(caption)}</caption><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`
}

function renderOverview(steps) {
  return table('Successful requests and end-to-end latency',
    ['Profile','Workers','Valid / sent','Errors','Uncertain POSTs','Success RPS','p50 latency','p95','p99','Payload rate'],
    steps.map(s => [PROFILE_LABELS[s.profile], formatCount(s.concurrency),
      `${formatCount(s.ok)} / ${formatCount(s.attempted)}`, formatCount(s.failed), formatCount(s.unknownPosts),
      formatRate(s.rps),formatMs(s.latencyMs.p50),formatMs(s.latencyMs.p95),formatMs(s.latencyMs.p99),
      formatBytes(s.bytesPerSecond)]))
}

// A completion bucket is absent when every outstanding call was still
// waiting. Count those seconds as zero. For timed runs, stop at the end
// of the planned measurement even when draining takes another full second.
// Older reports without per-exit buckets cannot support this diagnostic.
function renderExitSeconds(steps, expected, target) {
  if (target === null) return ''
  const rows = []
  for (const step of steps) {
    const elapsed = Math.floor(step.elapsedMs / 1000)
    const seconds = step.plannedSeconds ? Math.min(elapsed, step.plannedSeconds) : elapsed
    if (seconds < 1 || seconds > MAX_INTERVALS || !step.intervals.length ||
        step.intervals.some(v => v.second === null || !v.exits || !hasExitCounts(v.exits)) ||
        intervalReceiptMismatch(step.intervals, step.exits, step.ok)) continue
    const buckets = new Map(step.intervals.map(v => [v.second, v.exits]))
    if (buckets.size !== step.intervals.length) continue
    const byExit = expected.map(key => Array.from({length: seconds}, (_, i) => buckets.get(i)?.[key] ?? 0))
    function addRow(label, counts) {
      const low = Math.min(...counts)
      let dips = 0, streak = 0, longest = 0
      for (const value of counts) {
        if (value < target) {
          dips++
          streak++
          longest = Math.max(longest, streak)
        } else streak = 0
      }
      rows.push([PROFILE_LABELS[step.profile], formatCount(step.concurrency), label,
        formatCount(seconds), formatCount(dips), formatCount(low), formatCount(counts.indexOf(low)) + ' s',
        formatCount(seconds - dips), formatCount(longest) + ' s'])
    }
    expected.forEach((key, i) => addRow(EXIT_LABELS[key], byExit[i]))
    if (expected.length === 2) {
      // Which member is slower can change from one second to the next.
      addRow('Slower each second', byExit[0].map((n, i) => Math.min(n, byExit[1][i])))
    }
  }
  if (!rows.length) return ''
  return table('One-second dips by exit',
    ['Profile', 'Workers', 'Exit', 'Full seconds', 'Below target', 'Lowest count', 'First low', 'At target', 'Longest dip'], rows)
    + '<p class="muted">Time starts at zero. Counts include valid replies in full seconds only. Timed runs exclude the drain from this table. The rate verdict includes the drain. Longest dip counts consecutive seconds below target.</p>'
    + (expected.length === 2 ? '<p class="muted">Slower each second uses the smaller count for that second. It meets the target only when both members do.</p>' : '')
}

function renderExitRates(steps, target, selector, minExitRps) {
  const expected = expectedExitKeys(target, selector)
  const headings = ['Profile', 'Workers', ...expected.map((key) => `${EXIT_LABELS[key]} · full step`), 'Target']
  const rows = steps.map((step) => {
    const rates = expected.map((key) => {
      const rate = step.exitRps[key]
      if (minExitRps === null) return formatRate(rate)
      if (rate === null) return 'Unavailable'
      return `${formatRate(rate)} · ${rate >= minExitRps ? 'Pass' : 'Miss'}`
    })
    let verdict = 'Not configured'
    if (minExitRps !== null) {
      verdict = expected.some((key) => step.exitRps[key] === null)
        ? 'Unavailable'
        : expected.every((key) => step.exitRps[key] >= minExitRps) ? 'Pass' : 'Miss'
    }
    return [PROFILE_LABELS[step.profile], formatCount(step.concurrency), ...rates, verdict]
  })
  const targetText = minExitRps === null
    ? 'No per-exit target was configured.'
    : `Every selected exit must reach ${formatRate(minExitRps)}. A group passes only when both exits pass independently.`
  return `${table('Per-exit goodput over the full step', headings, rows)}
  <p class="muted">${escapeHtml(targetText)} Each rate divides validated exit receipts by the full elapsed time, including drain.</p>
  ${renderExitSeconds(steps, expected, minExitRps)}`
}

function renderDiagnostics(steps, target) {
  const timings = table('Request timing and connection costs',
    ['Workers','In flight¹','Elapsed','p95 TLS','p95 TTFB','p95 body','p95 gap²','New TLS','Reused','Loop p99'],
    steps.map(s => [formatCount(s.concurrency),formatCount(s.peakInFlight),formatMs(s.elapsedMs),
      formatMs(s.tlsConnectMs.p95),formatMs(s.ttfbMs.p95),formatMs(s.bodyMs.p95),formatMs(s.maxBodyGapMs.p95),
      formatCount(s.connections),formatCount(s.reused),formatMs(s.eventLoopP99Ms)]))
  const rows = steps.map(step => {
    const cells = [formatCount(step.concurrency)]
    for (const key of target === 'laptop' ? ['l'] : ['a','b']) {
      cells.push(formatCount(step.exits[key]),formatMs(step.exitLatencyMs[key].p95))
    }
    if (target === 'local') cells.push(formatCount(step.originConnections),
      formatCount(step.rotations.a),formatCount(step.recoveries.a),
      formatCount(step.rotations.b),formatCount(step.recoveries.b))
    if (target === 'laptop') cells.push(formatCount(step.rotations.l),formatCount(step.recoveries.l))
    return cells
  })
  const headings = ['Workers', ...(target === 'laptop' ? ['Laptop','Laptop p95'] : ['Exit A','A p95','Exit B','B p95'])]
  if (target === 'local') headings.push('New origin TCP','A replacements','A recoveries','B replacements','B recoveries')
  if (target === 'laptop') headings.push('Laptop replacements','Laptop recoveries')
  const counts = table('Requests by exit', headings, rows)
  const failures = steps.flatMap(s => {
    const labels = [...s.errors.map(e => `${e.label} (${formatCount(e.count)})`),...s.failures]
    if (s.mismatch) labels.push(s.mismatch)
    return labels.length ? [`<li>${formatCount(s.concurrency)} workers · ${escapeHtml(labels.join(' · '))}</li>`] : []
  })
  return `${failures.length ? `<aside class="notice"><strong>Failed checks</strong><ul>${failures.join('')}</ul></aside>` : ''}
  ${counts}
  ${target === 'aws' ? '' : '<p class="muted">Replacements include rotations and recoveries. Only rotations satisfy the rotation check. A dash means the count was unavailable.</p>'}
  ${timings}
  <p class="muted">¹ Maximum simultaneous calls. TLS covers new connections during measurement. TTFB includes any upload and ends at the response headers.
  ² For each successful request, the longest wait for another response chunk. Loop p99 measures scheduling delay in the generator.</p>`
}

function renderProfileSamples({diagnostic}) {
  if (!diagnostic) return ''
  const {kind, role, rows} = diagnostic
  if (kind === 'allocation') {
    return table(`${role} allocation traffic per verified request`, ['Category','Allocations','Allocated bytes'],
      rows.map(([name, n, bytes]) => [name,formatNumber(n,1),formatNumber(bytes)])) +
      '<p class="muted">Cumulative heap allocations during this run include connection setup and temporary buffers. Resident memory is measured separately.</p>'
  }
  const wall = kind === 'wall'
  const title = wall ? 'Wall-clock stack samples' : 'User-space CPU samples'
  const roles = diagnostic.roles ?? {relay:'Relay', a:'Exit A'}
  const roleLabels = Object.values(roles)
  const detail = diagnostic.crypto ? table('Inside TLS and cryptography', ['Sampled work', ...roleLabels],
    diagnostic.crypto.map(row=>[row[0], ...row.slice(1).map(formatCount)])) +
    '<p class="muted">These counts split the TLS and cryptography row above. A SHA-256 sample can come from a frame fingerprint or another caller. Zero samples cannot rule out brief work such as certificate verification.</p>' : ''
  const callers = diagnostic.fingerprints?.some(n => n !== null)
    ? table('Where SHA-256 ran', ['Subset of SHA-256 samples', ...roleLabels],
      [['Under FrameFingerprint::of', ...diagnostic.fingerprints.map(formatCount)]]) +
      '<p class="muted">The macOS call tree shows these samples inside the receiver’s duplicate check. Unavailable means no visible SHA-256 samples or no matching call tree. Other callers and inlined functions can be unresolved.</p>'
    : ''
  return table(title, ['Category', ...roleLabels],rows.map(row=>[row[0], ...row.slice(1).map(formatCount)])) +
    (wall ? '<p class="muted">macOS samples include waiting threads. The table counts frequently observed top frames. See process CPU for time on cores.</p>' :
      '<p class="muted">Linux perf sampled user-space instructions. Kernel time and off-CPU waits are outside this sample.</p>') + detail + callers
}

function cpuStepTarget(step, target, selector) {
  if ((!step.cpuEligible && !step.measuredOnly) || target !== 'local') return null
  const expected = expectedExitKeys(target, selector)
  if (!expected.length || expected.some(key => step.exits[key] === null || step.exits[key] <= 0)) return null
  // A group estimate is based on the exits that actually carried validated
  // traffic. Requiring every selected receipt count avoids turning a missing
  // counter into an apparent zero-cost exit.
  return {expected, selectedExitCount: expected.length}
}

function processCpuMs(step, key) {
  if (key === 'caller') {
    if (step.generatorCpuMs !== null) return step.generatorCpuMs
    if (step.generatorCpuMsProvided) return null
    const elapsed = step.generatorSampleElapsedMs ?? step.elapsedMs
    return step.generatorCpuPercent !== null && elapsed !== null && elapsed > 0
      ? step.generatorCpuPercent * elapsed / 100
      : null
  }
  const process = step.processes[key]
  if (!process) return null
  if (process.cpuMs !== null) return process.cpuMs
  if (process.cpuMsProvided) return null
  const elapsed = process.sampleElapsedMs ?? step.elapsedMs
  return process.cpu !== null && elapsed !== null && elapsed > 0
    ? process.cpu * elapsed / 100
    : null
}

function processRequestCount(step, key) {
  if (SHARED_PROCESS_KEYS.includes(key)) return step.ok
  if (key === 'exitA') return step.exits.a
  if (key === 'exitB') return step.exits.b
  if (key === 'originA') return step.originReceipts.a
  if (key === 'originB') return step.originReceipts.b
  return null
}

function processSelectedExit(step, key, expected) {
  if (key === 'exitA' || key === 'originA') return expected.includes('a')
  if (key === 'exitB' || key === 'originB') return expected.includes('b')
  return true
}

function cpuCost(step, key, target, selector) {
  const selected = cpuStepTarget(step, target, selector)
  if (!selected || !processSelectedExit(step, key, selected.expected)) return {perRequest: null, cores: null}
  const requests = processRequestCount(step, key)
  const cpuMs = processCpuMs(step, key)
  if (requests === null || requests <= 0 || cpuMs === null) return {perRequest: null, cores: null}
  // Origin receipts are the independent verified-request count. If they are
  // present but disagree with the selected exit's receipts, do not turn a
  // reconciliation defect into a capacity estimate.
  if (key === 'originA' && step.originReceipts.a !== step.exits.a) return {perRequest: null, cores: null}
  if (key === 'originB' && step.originReceipts.b !== step.exits.b) return {perRequest: null, cores: null}
  const perRequest = cpuMs / requests
  const targetRps = SHARED_PROCESS_KEYS.includes(key) ? 1000 * selected.selectedExitCount : 1000
  const cores = perRequest * targetRps / 1000
  return Number.isFinite(perRequest) && Number.isFinite(cores) && perRequest >= 0 && cores >= 0 &&
    perRequest <= MAX_CPU_MS && cores <= MAX_CPU_MS
    ? {perRequest, cores: step.cpuEligible ? cores : null}
    : {perRequest: null, cores: null}
}

function formatCpuPerRequest(value) {
  return value === null ? 'Unavailable' : `${formatNumber(value, 3)} ms / validated request`
}

function formatCpuCores(value) {
  return value === null ? 'Unavailable' : `${formatNumber(value, 3)} ${value === 1 ? 'core' : 'cores'}`
}

function cpuScope(steps) {
  return steps.every(step => step.cpuWindowMs !== null)
    ? 'Host and process CPU exclude warm-up. The parallel interval includes the shared worker start delay and collection of worker results.'
    : 'The caller excludes warm-up. Server and host CPU can include setup and warm-up, so short runs can overstate server cost per call.'
}

function renderCpuCosts(steps, target, selector) {
  const keys = ['caller', ...PROCESS_KEYS]
  const costs = Object.fromEntries(keys.map(key => [key, steps.map(step => cpuCost(step, key, target, selector))]))
  if (!keys.some(key => costs[key].some(value => value.perRequest !== null))) return ''
  const headings = steps.map(s => `${formatCount(s.concurrency)} workers`)
  const perRequest = table('CPU time per validated request', ['Process', ...headings],
    keys.map(key => [PROCESS_LABELS[key], ...costs[key].map(value => formatCpuPerRequest(value.perRequest))]))
  const projected = keys.some(key => costs[key].some(value => value.cores !== null))
  const cores = projected
    ? table('Estimated CPU cores at 1,000 validated requests/s per selected exit', ['Process', ...headings],
      keys.map(key => [PROCESS_LABELS[key], ...costs[key].map(value => formatCpuCores(value.cores))]))
    : ''
  const note = projected
    ? ' The core figure extrapolates the observed CPU cost. For two exits the shared caller, relay and Redis each handle 2,000 requests/s. Each exit and its origin handle 1,000. Actual capacity also depends on parallelism and bandwidth.'
    : ''
  return `${perRequest}${cores}
    <p class="muted">${cpuScope(steps)} Caller CPU covers all generator threads.${note}</p>`
}

function formatShare(value, total) {
  if (value === null || total === null || total <= 0) return 'Unavailable'
  const share = value / total
  return Number.isFinite(share) && share >= 0 && share <= MAX_CPU_MS ? `${formatNumber(share * 100, 1)}%` : 'Unavailable'
}

const PATH_FOCUS = Object.freeze({
  toOriginMs: ['Getting to the origin', '#2369cb',
    'Check caller event-loop delay, stream scheduling, connection reuse and TLS setup. Then compare a pinned exit with group routing at the same concurrency. Check relay selection and authorization against Redis round trips.'],
  uploadMs: ['Request body', '#0b947b',
    'Check upload flow control and the time the origin spends verifying bytes. Compare the 512 and 1,024 KiB tunnel windows at the same delay. Both use larger queues than the default profile.'],
  originMs: ['Origin work', '#b76907',
    'Repeat with the origin delay set to zero. This interval includes the service’s own work after reading the request.'],
  toHeadersMs: ['Returning headers', '#9658c6',
    'Check the response route. Compare the same workload with and without added tunnel delay and check how long the relay waits for headers.'],
  receiveMs: ['Response body', '#cb4b66',
    'Check the credit actually granted, gaps between chunks and CPU at the relay and caller. Compare the 512 and 1,024 KiB tunnel windows at the same concurrency and delay. Both use larger queues than the default profile.'],
})

const duration = ms => `${formatNumber(ms, 3)} ms`

// Compare only coordinated, post-warm-up measurements. The parent and child
// read the counters in sequence, so use their respective sample durations.
function fixtureCpuShare(step) {
  if (!step.cpuEligible || !step.hostCpus || step.hostBusyPercent === null ||
      step.generatorCpuMs === null || !step.cpuWindowMs) return null
  let cores = step.generatorCpuMs / step.cpuWindowMs
  for (const {cpuMs, sampleElapsedMs} of Object.values(step.processes)) {
    if (cpuMs === null || !(sampleElapsedMs > 0)) return null
    cores += cpuMs / sampleElapsedMs
  }
  return finiteNumber(100 * cores / step.hostCpus, 0, 100)
}

function timingFocus(step) {
  const timing = step.pathTiming
  const fixture = fixtureCpuShare(step)
  const host = fixture === null ? '' :
    `<p class="chart-note">Whole host ${formatNumber(step.hostBusyPercent, 1)}% busy · test processes used about ${formatNumber(fixture, 1)}% of host CPU. If the host is busy and the test accounts for little of it, repeat on a quiet machine.</p>`
  const stages = PATH_TIMING_STAGES.slice(0, -1)
  const slow = timing.slowest
  const mean = Object.fromEntries(stages.map(({key}) => [key, timing[key].mean]))
  const largest = score => stages.reduce((a, b) => score(b.key) > score(a.key) ? b : a).key
  const main = largest(key => mean[key])
  const extra = key => slow.means[key] - mean[key]
  const increase = largest(extra)
  const driver = extra(increase) > 0.001 && slow.count < timing.count ? increase : null
  const scale = slow.means.totalMs
  function bar(label, values, overall) {
    const sum = stages.reduce((n, {key}) => n + values[key], 0)
    const segments = stages.map(({key}) => {
      const width = sum > 0 ? (values[key] / sum) * (overall / scale) * 100 : 0
      return `<i style="width:${width.toFixed(5)}%;background:${PATH_FOCUS[key][1]}"></i>`
    }).join('')
    return `<div class="duration-row"><span>${label}</span><strong>${duration(overall)}</strong></div>
      <div class="duration-bar" aria-hidden="true">${segments}</div>`
  }
  const legend = stages.map(({key}) =>
    `<span class="legend-item"><i style="background:${PATH_FOCUS[key][1]}"></i>${PATH_FOCUS[key][0]}</span>`).join('')
  const change = driver
    ? `The largest increase on slow calls was <strong>${PATH_FOCUS[driver][0].toLowerCase()}</strong>, up ${duration(extra(driver))} from the overall average.`
    : ''
  return `<figure class="chart-card">
    <figcaption>Where requests spend time</figcaption>
    <p>${PATH_FOCUS[main][0]} took <strong>${duration(mean[main])}</strong> on average (${formatShare(mean[main], timing.totalMs.mean)}). ${change}</p>
    ${bar('All verified calls', mean, timing.totalMs.mean)}
    ${bar('Slowest ' + formatCount(slow.count) + ' of ' + formatCount(timing.count), slow.means, scale)}
    <div class="legend">${legend}</div>
    <p class="chart-note">Both bars use the same scale. The second averages the slowest 5% of verified calls by total duration, rounded up to a whole call. Each took at least ${duration(slow.cutoffMs)}.</p>
    <p class="chart-note"><strong>Next check</strong> · ${PATH_FOCUS[driver || main][2]}</p>
    ${host}
  </figure>`
}

function renderPathTiming(step, index = 0, profile = 'path') {
  if (!step.pathTiming) return ''
  const overall = step.pathTiming.totalMs.mean
  const slow = overall > 0 && step.pathTiming.slowest
  const rows = PATH_TIMING_STAGES.map(({key, label, note}) => {
    const values = step.pathTiming[key]
    const comparison = slow ? [duration(slow.means[key]), duration(slow.means[key] - values.mean)] : []
    return [label, note, duration(values.mean), key === 'totalMs' ? 'Overall' : formatShare(values.mean, overall), ...comparison,
      formatMs(values.p50), formatMs(values.p95), formatMs(values.p99), formatMs(values.max)]
  })
  const columns = slow ? ['Slow calls mean', 'Change from mean'] : []
  const headingId = `path-timing-${profile}-${index}`
  return `<section class="path-timing" aria-labelledby="${headingId}">
    <h3 id="${headingId}">Validated request path timing · ${escapeHtml(formatCount(step.concurrency))} workers</h3>
    ${slow ? timingFocus(step) : '<p class="muted">The slow-call comparison is unavailable. The table covers all verified calls.</p>'}
    ${table('Validated request path timing', ['Stage', 'Definition', 'Mean', 'Mean share', ...columns, 'p50', 'p95', 'p99', 'Max'], rows)}
    <p class="muted">Measured ${formatCount(step.pathTiming.count)} verified requests after warm-up. Mean shares show where the time went. Compare percentiles within each row because different requests can be slow at different stages.</p>
    <p class="muted">The synthetic origin verifies each request body. The caller verifies every response byte and receipt. No payloads are rendered.</p>
  </section>`
}

function relayTimingSection(steps) {
  const headings = steps.map(s => formatCount(s.concurrency) + ' workers')
  const rows = Object.entries(LOCAL_STAGES).map(([key, label]) =>
    [label, ...steps.map(s => s.localHead ? formatMs(s.localHead[key]) : 'Unavailable')])
  const relay = steps.some(s => s.localHead)
    ? table('Mean time inside the owning relay', ['Relay stage', ...headings], rows) +
      '<p class="muted">Each response head matches a validated call. These stages overlap the caller and origin timeline. The last stage includes upload time, origin work and the return path to the relay.</p>'
    : ''
  const redis = steps.some(s => s.redisCost)
    ? table('Redis work per call', ['Redis measure', ...headings], [
      ['Script calls', ...steps.map(s => s.redisCost ? formatNumber(s.redisCost.calls, 2) : 'Unavailable')],
      ['Script execution', ...steps.map(s => s.redisCost ? formatNumber(s.redisCost.micros, 2) + ' µs' : 'Unavailable')],
    ]) + '<p class="muted">Redis totals include warm-up and background work. Script execution excludes time in the network and client queue.</p>'
    : ''
  const pauses = steps.some(s => s.redisPeakMs)
    ? table('Redis pauses during the step', ['Server event', ...headings],
      REDIS_PEAKS.map(({key, label}) => [label, ...steps.map(s => {
        const ms = s.redisPeakMs?.[key]
        if (ms === undefined) return 'Unavailable'
        return ms ? formatCount(ms) + ' ms' : 'None recorded'
      })])) +
      '<p class="muted">Longest event of at least 5 ms in the disposable Redis, including warm-up and background work. Peaks can overlap. Compare file sync with the 2,000 ms command deadline. These values cannot identify a particular request.</p>'
    : ''
  return relay + redis + pauses
}

function renderHttpOpenings(steps, headings) {
  if (!steps.some(step => step.httpOpenings)) return ''
  const rows = HTTP_OPENINGS.map(({key, label}) => [label, ...steps.map(step =>
    formatCount(step.httpOpenings?.[key] ?? null))])
  return table('HTTP stream openings', ['Relay count', ...headings], rows) +
    '<p class="muted">First DATA before OPENED counts a subset of reserved openings. The relay queued request bytes before the exit acknowledgement. The exit still requires a fresh authorization confirmation before dispatch.</p>'
}

function renderHttpReclamation(steps, headings) {
  if (!steps.some(step => step.httpReclamation)) return ''
  const rows = HTTP_RECLAMATION.map(({key, label}) => [label, ...steps.map(step =>
    formatCount(step.httpReclamation?.[key] ?? null))])
  return table('Exit journal capacity', ['Relay count', ...headings], rows) +
    '<p class="muted">Releases can cross a measurement boundary. Waits include repeated checks before opening a stream. A release does not confirm application completion.</p>'
}

function renderHttpOpenRefusals(steps, headings) {
  if (!steps.some(step => step.httpOpenRefusals &&
      Object.values(step.httpOpenRefusals).some(value => value > 0))) return ''
  const rows = HTTP_OPEN_REFUSALS.map(({key, label}) => [label, ...steps.map(step =>
    formatCount(step.httpOpenRefusals?.[key] ?? null))])
  return `${table('HTTP OPEN refusals', ['Reason', ...headings], rows)}
  <p class="muted">Each count is the first matched exit refusal of a pending HTTP OPEN. Compare these totals across the relay with caller errors and origin receipts separately. For expired authorization, check queue delays and clock changes. The counters contain no identities.</p>`
}

function renderHttpInitialResponseWindows(steps, requested) {
  if (!HTTP_WINDOW_KIB.includes(requested) || !steps.some(step => step.httpInitialResponseWindows !== null)) return ''
  const headings = steps.map(step => `${formatCount(step.concurrency)} workers`)
  const rows = HTTP_INITIAL_WINDOW_BUCKETS.map(({key, label}) => [label, ...steps.map(step =>
    formatCount(step.httpInitialResponseWindows?.[key] ?? null))])
  return `${table(`Initial response credit · requested ceiling ${formatCount(requested)} KiB`,
    ['Credit per stream', ...headings], rows)}
  <p class="muted">Each queued HTTP OPEN counts once in its measured step. The relay can grant less credit than requested on every stream. A missing or invalid count appears as unavailable.</p>`
}

function renderDelayedCredit(steps, headings) {
  if (!steps.some(step => step.httpDelayedCreditBytes)) return ''
  const rows = HTTP_DELAYED_CREDIT.map(({key, label}) => [label, ...steps.map(step =>
    formatBytesPlain(step.httpDelayedCreditBytes?.[key] ?? null))])
  return `${table('Delayed response credit', ['Update queued by', ...headings], rows)}
  <p class="muted">These bytes had to wait for a credit update. Each counts once when the relay queues the increase.
  An early retry uses activity on the same tunnel. Maintenance runs every 500 ms and after a socket change.</p>`
}

function renderCancelRefusals(steps, headings) {
  if (!steps.some(step => step.httpCancelRefusals && Object.values(step.httpCancelRefusals).some(n => n > 0))) return ''
  const rows = HTTP_CANCEL_REFUSALS.map(({key, label}) => [label, ...steps.map(step =>
    formatCount(step.httpCancelRefusals?.[key] ?? null))])
  return `${table('Refused HTTP cancellations', ['Reason', ...headings], rows)}
  <p class="muted">The relay closes the session when a required CANCEL cannot reach the control writer.
  One such failure can interrupt several requests. Check the origin before repeating a request with side effects.</p>`
}

function formatPing(sample) {
  if (!sample) return 'Unavailable'
  return sample.pingLowerBound ? '≥ ' + formatMs(Math.floor(sample.pingMs * 100) / 100) : formatMs(sample.pingMs)
}

function redisProbeSummary(step) {
  if (!step.redisProbe) return null
  const seconds = step.redisProbe.intervals.length
  const bySecond = new Map(step.intervals.map(interval => [interval.second, interval.ok]))
  const verified = Array.from({length:seconds}, (_, second) => bySecond.get(second) ?? 0)
  const quiet = verified.map(value => value < 1_000)
  let fewestSecond = 0
  for (let second = 1; second < seconds; second += 1) {
    if (verified[second] < verified[fewestSecond]) fewestSecond = second
  }
  return {
    startUncertaintyMs: step.redisProbe.startUncertaintyMs,
    peakPing: step.redisProbe.intervals.reduce((a, b) => a.pingMs > b.pingMs ? a : b),
    peakTimerLateMs: Math.max(...step.redisProbe.intervals.map(interval => interval.timerLateMs)),
    quietSeconds: quiet.filter(Boolean).length,
    quietPingSeconds: quiet.reduce((total, isQuiet, second) =>
      total + (isQuiet && step.redisProbe.intervals[second].pingMs >= 20 ? 1 : 0), 0),
    quietTimerSeconds: quiet.reduce((total, isQuiet, second) =>
      total + (isQuiet && step.redisProbe.intervals[second].timerLateMs >= 20 ? 1 : 0), 0),
    fewestSecond,
    fewestCalls: verified[fewestSecond],
    slowest: step.redisProbe.intervals[fewestSecond],
  }
}

function renderProbeSeconds(steps) {
  const tables = []
  for (const step of steps) {
    if (!step.redisProbe) continue
    const completed = new Map(step.intervals.map(v => [v.second, v]))
    const samples = step.redisProbe.intervals.map(probe => {
      const interval = completed.get(probe.second)
      return {...probe, ok:interval?.ok ?? 0, failed:interval?.failed ?? 0, p95Ms:interval?.p95Ms ?? null}
    })
    // A second with no completions cannot appear in the p95 ranking.
    // Include it even if successful traffic was high in the adjacent seconds.
    const fewest = [...samples].sort((a,b) => a.ok - b.ok || a.second - b.second).slice(0, 5)
    const errors = samples.filter(v => v.failed).sort((a,b) => b.failed - a.failed || a.second - b.second).slice(0, 5)
    const selected = [...new Set([...fewest, ...errors])].sort((a,b) => a.second - b.second)
    const rows = selected.map(v => [formatCount(v.second), formatCount(v.ok), formatCount(v.failed),
      formatMs(v.p95Ms), formatPing(v), formatMs(v.timerLateMs)])
    tables.push(table(`Completions and observer timing · ${formatCount(step.concurrency)} workers`,
      ['Second', 'Valid', 'Failed', 'p95', 'Peak PING', 'Largest timer delay'], rows))
  }
  return `<details><summary>Compare low throughput and failures with Redis timing</summary>
    <p class="muted">Up to five full seconds with the fewest valid replies and five with the most failures per step, in time order from second zero. A long observation can overlap more than one second. Seconds without completions have no p95.</p>
    ${tables.join('')}</details>`
}

function rotationWindowObservation(step, window) {
  const completed = new Map(step.intervals.map(interval => [interval.second, interval.ok]))
  let slowest = null
  let peakPing = null
  for (const probe of step.redisProbe.intervals) {
    const fromMs = probe.second * 1000
    const throughMs = fromMs + 1000
    if (throughMs < window.fromMs || fromMs > window.throughMs) continue
    const valid = completed.get(probe.second) ?? 0
    if (slowest === null || valid < slowest) slowest = valid
    if (peakPing === null || probe.pingMs > peakPing.pingMs) peakPing = probe
  }
  return {slowest, peakPing}
}

function renderRotationWindows(steps) {
  const entries = steps.flatMap(step => step.rotationWindows.map(window => ({step, window})))
  if (!entries.length) return ''
  const visible = entries.slice(0, 8)
  const rows = visible.map(({step, window}) => {
    const observation = rotationWindowObservation(step, window)
    return [
      formatCount(step.concurrency),
      `${formatNumber(window.fromMs)} to ${formatNumber(window.throughMs)} ms`,
      formatCount(window.held),
      formatCount(window.admitted),
      observation.slowest === null ? 'Unavailable' : `${formatCount(observation.slowest)} valid/s`,
      formatPing(observation.peakPing),
    ]
  })
  const truncated = entries.length - visible.length
  const note = 'The relay held or admitted calls between consecutive observations. Ranges start at the earlier poll and end after the later one. '
    + 'Times are relative to the scheduled start. The comparison includes every full second that touched the range. '
    + 'Ranges can overlap, so the same second can appear more than once.'
    + (truncated ? ` ${formatCount(truncated)} more ranges in the JSON report.` : '')
  return `${table('Rotation hold windows',
    ['Workers', 'Sampled range from caller start', 'Held', 'Admitted', 'Slowest full second', 'Max PING'], rows)}
  <p class="muted">${note}</p>`
}

function renderRedisProbe(steps, headings) {
  const summaries = steps.map(redisProbeSummary)
  if (!summaries.some(Boolean)) return ''
  const value = (summary, read) => summary ? read(summary) : null
  const rows = [
    ['Start uncertainty', ...summaries.map(summary => formatMs(value(summary, s => s.startUncertaintyMs)))],
    ['Peak PING', ...summaries.map(summary => formatPing(summary?.peakPing))],
    ['Largest timer delay', ...summaries.map(summary => formatMs(value(summary, s => s.peakTimerLateMs)))],
    ['Full seconds below 1,000 verified', ...summaries.map(summary => formatCount(value(summary, s => s.quietSeconds)))],
    ['Below 1,000 with PING ≥20 ms', ...summaries.map(summary => formatCount(value(summary, s => s.quietPingSeconds)))],
    ['Below 1,000 with timer ≥20 ms late', ...summaries.map(summary => formatCount(value(summary, s => s.quietTimerSeconds)))],
    ['Fewest validated calls', ...summaries.map(summary => summary
      ? `${formatCount(summary.fewestSecond)} s (zero-based) · ${formatCount(summary.fewestCalls)} valid`
      : 'Unavailable')],
    ['PING in that second', ...summaries.map(summary => formatPing(summary?.slowest))],
    ['Timer delay in that second', ...summaries.map(summary => formatMs(value(summary, s => s.slowest.timerLateMs)))],
  ]
  return `${table('Redis timing probe', ['Measure', ...headings], rows)}
  <p class="muted">Observational only. A ≥ marks a PING still waiting at the end of the measurement. The probe includes process scheduling, the Redis socket and Redis. A slow PING cannot distinguish a blocked server from a delayed observer.</p>
  ${renderProbeSeconds(steps)}${renderRotationWindows(steps)}`
}

function renderMetrics(steps, target, selector, requestedHttpWindowKiB) {
  if (target !== 'local') return ''
  const headings = steps.map(s => `${formatCount(s.concurrency)} workers`)
  const originRows = [
    ['Validated receipts · Origin A', ...steps.map(s => formatCount(s.originReceipts.a))],
    ['Validated receipts · Origin B', ...steps.map(s => formatCount(s.originReceipts.b))],
    ['New origin TCP', ...steps.map(s => formatCount(s.originConnections))],
    ['Aborted bodies · Origin A', ...steps.map(s => formatCount(s.originAborted.a))],
    ['Aborted bodies · Origin B', ...steps.map(s => formatCount(s.originAborted.b))],
    ['Rejected requests · Origin A', ...steps.map(s => formatCount(s.originRejected.a))],
    ['Rejected requests · Origin B', ...steps.map(s => formatCount(s.originRejected.b))],
  ]
  const hasResponses = steps.some(step => step.originResponses)
  const hasErrors = steps.some(step => step.originClientErrors || step.originDroppedConnections)
  if (hasResponses) {
    const outcomes = [
      ['Response heads queued', 'heads'], ['Responses finished', 'finished'],
      ['Closed before headers', 'closedBeforeHead'], ['Closed after headers', 'closedAfterHead'],
    ]
    for (const [label, field] of outcomes) {
      originRows.push([label + ' · A / B', ...steps.map(({originResponses}) => originResponses
        ? formatCount(originResponses.a[field]) + ' / ' + formatCount(originResponses.b[field]) : 'Unavailable')])
    }
  }
  if (hasErrors) {
    const pair = data => data ? formatCount(data.a) + ' / ' + formatCount(data.b) : 'Unavailable'
    originRows.push(['Origin client errors · A / B', ...steps.map(step => pair(step.originClientErrors))],
      ['Connections dropped · A / B', ...steps.map(step => pair(step.originDroppedConnections))])
  }
  const origin = `${table('Synthetic origin evidence', ['Signal', ...headings], originRows)}
  <p class="muted">Receipts count requests with accepted bodies and exclude warm-ups. ${hasResponses
    ? 'A finished response means Node handed the response to the OS. Only the caller verifies delivery. '
    : ''}Aborted and rejected requests${hasErrors ? ', client errors and dropped connections' : ''}
  include traffic between snapshots, including warm-up, readiness and shutdown. Unavailable means a field was missing or invalid.</p>`
  const keys = [...new Set(steps.flatMap(s => s.metrics.map(m => m.key)))]
  const rows = keys.map(key => [LOCAL_METRICS[key].label, ...steps.map(s => {
    const metric = s.metrics.find(item => item.key === key)
    return metric ? `${formatNumber(metric.value,2)} ${metric.unit}` : 'Unavailable'
  })])
  const lookupFailures = steps.some(s => s.identityLookupRefusals > 0)
  if (lookupFailures) {
    rows.push(['Caller identity lookup unavailable', ...steps.map(s => formatCount(s.identityLookupRefusals))])
  }
  // All steps share the same fixed process list. Idle sessions cost CPU
  // independently of calls and are excluded from per-call projections.
  const processKeys = Object.keys(steps[0].processes)
  const procs = Object.fromEntries(processKeys.map(key => [key, PROCESS_LABELS[key]]))
  procs.caller = PROCESS_LABELS.caller
  const processRows = Object.entries(procs).map(([key, label]) => [label, ...steps.map(s => {
    const source = key === 'caller' ? s.callerProcess : s.processes[key]
    const interval = s.cpuWindowMs ?? s.elapsedMs
    const cpu = key === 'caller'
      ? (source.cpu ?? (s.generatorCpuMs !== null && interval > 0
          ? s.generatorCpuMs * 100 / interval : null))
      : source.cpu
    const rss = key === 'caller' ? (s.generatorPeakRssKiB ?? source.rss) : source.rss
    const peakCpu = key === 'caller' ? null : source.peakCpu
    const peakRss = key === 'caller' ? null : source.peakRss
    if (cpu === null || rss === null) return 'Unavailable'
    const summary = `${formatNumber(cpu,1)}% · ${formatBytesPlain(rss * 1024)}`
    if (peakCpu === null || peakRss === null) return summary
    return `${summary} · Peak ${formatNumber(peakCpu,1)}% · ${formatBytesPlain(peakRss * 1024)}`
  })])
  const relay = rows.length
    ? `${table('Relay counters and sampled gauges',['Metric', ...headings],rows)}
  <p class="muted">Most gauge peaks come from start, end and one-second observations. Short events can fall between samples. The ingress high-water mark includes earlier peaks and admissions between samples. Actor time measures wall time in the shared command loop, including maintenance. Per-call averages include other commands over the same interval.</p>
  ${lookupFailures ? '<p class="muted">The relay could not look up the caller in the catalog. Check Redis latency and connection errors. These counters span the relay, so they can include other requests.</p>' : ''}`
    : ''
  const cpu = steps.some(s => processKeys.some(key => s.processes[key].cpu !== null))
    ? `${table('CPU and resident memory', ['Process', ...headings],processRows)}
  <p class="muted">One full core is 100%. Caller memory is the process high-water mark. Other processes show resident size at the end of each step. Timed runs also show the highest CPU and resident memory observed at roughly one-second intervals. Short spikes can fall between samples.</p>` : ''
  const costs = renderCpuCosts(steps, target, selector)
  const estimates = steps.map(fixtureCpuShare)
  const host = steps.some(step => step.hostBusyPercent !== null)
    ? table('Whole host', ['Measure', ...headings], [
        ['CPU busy', ...steps.map(step => step.hostBusyPercent === null
          ? 'Unavailable' : formatNumber(step.hostBusyPercent, 1) + '%')],
        ...(estimates.some(value => value !== null)
          ? [['Test processes · estimate', ...estimates.map(value =>
              value === null ? 'Unavailable' : formatNumber(value, 1) + '%')]]
          : []),
      ]) + '<p class="muted">100% here means all cores busy. The host reading includes other applications. Where available, the estimate adds CPU time divided by sample duration across the caller, relay, Redis, both exits and both origins, then divides by the host CPU count. Fleet runs also include the idle SDK worker in this estimate. Counters are read in sequence, so the gap is approximate.</p>'
    : ''
  return `<details><summary>Optional local diagnostics</summary>
  ${origin}${renderRedisProbe(steps, headings)}${renderHttpOpenings(steps, headings)}${renderHttpOpenRefusals(steps, headings)}${renderHttpReclamation(steps, headings)}${renderHttpInitialResponseWindows(steps, requestedHttpWindowKiB)}${renderDelayedCredit(steps, headings)}${renderCancelRefusals(steps, headings)}${relay}${host}${cpu}${costs}</details>`
}

function renderTimeline(s) {
  const data = s.intervals.filter(v => v.p95Ms !== null && v.second !== null)
  if (data.length < 10) return ''
  const max = Math.max(1, ...data.map(v => v.p95Ms))
  const last = Math.max(1, data.at(-1).second)
  const x = v => 48 + 908 * v.second / last
  const y = v => 142 - 112 * v.p95Ms / max
  const tail = data.reduce((a,b) => a.p95Ms > b.p95Ms ? a : b)
  const points = data.map(v => `<line x1="${x(v)}" x2="${x(v)}" y1="142" y2="${y(v)}" stroke="currentColor" stroke-width="${Math.min(6,680/last)}"><title>${v.second} s · ${formatMs(v.p95Ms)} · ${formatCount(v.ok)} valid</title></line>`).join('')
  const label = `Workers ${formatCount(s.concurrency)} · slowest one-second p95 ${formatMs(tail.p95Ms)} at ${formatCount(tail.second)} s`
  const align = x(tail) > 730 ? 'end' : 'start'
  return `<figure class="timeline"><figcaption>${escapeHtml(label)}</figcaption>
    <svg role="img" aria-label="One-second p95 response time by completion second" viewBox="0 0 984 174">
      <line x1="48" x2="956" y1="142" y2="142" class="grid"/>${points}
      <circle cx="${x(tail)}" cy="${y(tail)}" r="5" fill="var(--bad)"/>
      <text x="${x(tail)}" y="17" text-anchor="${align}">${escapeHtml(formatMs(tail.p95Ms))}</text>
      <text x="48" y="166">0 s</text><text x="956" y="166" text-anchor="end">${formatCount(last)} s</text>
    </svg></figure>`
}

function renderIntervals(steps) {
  const values = steps.flatMap(s => s.intervals.map(v => ({ ...v, concurrency:s.concurrency })))
    .sort((a,b) => (b.p95Ms ?? -1) - (a.p95Ms ?? -1)).slice(0,8)
  if (!values.length) return ''
  const rows = values.map(v => [formatCount(v.concurrency),formatCount(v.second),formatCount(v.ok),
    formatCount(v.failed),formatMs(v.p95Ms),
    ...(values.some(value => value.exits !== null)
      ? EXIT_KEYS.map((key) => formatCount(v.exits?.[key] ?? null))
      : [])])
  const headings = ['Workers','Second','Valid','Failed','p95',
    ...(values.some(value => value.exits !== null) ? ['Exit A','Exit B','Local exit'] : [])]
  return `${steps.map(renderTimeline).join('')}
    <details><summary>Worst recorded one-second intervals</summary>
    ${table('Slowest one-second p95 by completion time',headings,rows)}
    <p class="muted">Time starts at zero for each step. Seconds without a completed response have no percentile. Per-exit columns show one-second completion samples. The rate check uses the full step.</p></details>`
}

function renderProfile({profile,steps},target,selector,requestedHttpWindowKiB) {
  const id = `profile-${profile}`
  const plots = [
    svgLineChart({id:id+'-rps',title:'Validated success rate · req/s',steps,
      series:[{label:'Valid requests per second',color:'#2775df',valueFor:s=>s.rps}]}),
    svgLineChart({id:id+'-latency',title:'Latency percentiles · ms',steps,
      series:[{label:'p50',color:'#0a9576',valueFor:s=>s.latencyMs.p50},
        {label:'p95',color:'#ce741e',valueFor:s=>s.latencyMs.p95},
        {label:'p99',color:'#dc3750',valueFor:s=>s.latencyMs.p99}]}),
  ]
  if (steps.some(s=>s.failed)) plots.push(svgBarChart({id:id+'-errors',title:'Errors by concurrency',steps,
    series:[{label:'Errors',color:'#dc3750',valueFor:s=>s.failed}]}))
  if (target !== 'laptop' && steps.some(s=>s.exits.a) && steps.some(s=>s.exits.b)) {
    plots.push(svgBarChart({id:id+'-exits',title:'Requests by exit',steps,
      series:[{label:'Exit A',color:'#2775df',valueFor:s=>s.exits.a},
        {label:'Exit B',color:'#0a9576',valueFor:s=>s.exits.b}]}))
  }
  const {uploadBytes,downloadBytes} = steps[0]
  const chart = steps.length > 1 || steps.every(s=>s.rps===null)
    ? `<div class="chart-grid">${plots.join('')}</div>` : ''
  return `<section class="profile" id="${id}">
    <div class="heading"><h2>${escapeHtml(PROFILE_LABELS[profile])}</h2>
    <span>${formatBytesPlain(uploadBytes)} up · ${formatBytesPlain(downloadBytes)} down</span></div>
    ${chart}${steps.map(renderProfileSamples).join('')}${renderIntervals(steps)}${renderDiagnostics(steps,target)}${steps.map((step,index)=>renderPathTiming(step,index,profile)).join('')}${relayTimingSection(steps)}${renderMetrics(steps,target,selector,requestedHttpWindowKiB)}
    <a href="#report-content" class="top">Back to summary ↑</a></section>`
}

const STYLE = `:root{color-scheme:light dark;--bg:#f3f6fa;--paper:#fff;--ink:#102339;--muted:#52647a;--line:#d6dfeb;--accent:#145ac0;--good:#006c54;--bad:#b42138}
@media(prefers-color-scheme:dark){:root{--bg:#0e1620;--paper:#16232f;--ink:#eff4ff;--muted:#b1c2d7;--line:#354b62;--accent:#82b6ff;--good:#79dbc1;--bad:#ffa19e}}
*{box-sizing:border-box}
html{font:15px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--ink);font-variant-numeric:tabular-nums}
body{margin:0}main{max-width:1320px;margin:auto;padding:clamp(14px,3vw,44px)}
h1,h2,h3,p,figure,dl,dd{margin:0}
header{border-top:4px solid var(--accent);padding-top:20px}
.brand,.heading,.scope,nav,.legend{display:flex;align-items:center;flex-wrap:wrap;gap:10px}
.brand{color:var(--muted);font-size:.9rem}.brand b{color:var(--accent);letter-spacing:.13em;font-size:.78rem}
.heading{justify-content:space-between;margin:.85rem 0}
h1{font-size:clamp(1.65rem,3.1vw,2.8rem);line-height:1.15;letter-spacing:-.035em}
h2{font-size:1.55rem;letter-spacing:-.02em}
.pass,.fail{padding:.25rem .9rem;border:1px solid currentColor;border-radius:2rem}
.pass{color:var(--good)}.fail,.notice{color:var(--bad)}
.scope span,nav a{display:inline-block;padding:.26rem .68rem;border:1px solid var(--line);background:var(--paper);border-radius:.5rem;font-size:.88rem}
.scope span:first-child{font-weight:650}
a{color:var(--accent);text-underline-offset:.2em}nav a{font-weight:650;text-decoration:none}
a:hover{text-decoration:underline}.top{display:inline-block;margin-top:1.2rem}
p,.notice,nav{margin:.9rem 0}.notice{border-left:4px solid var(--bad);padding:.8rem 1.2rem;background:var(--paper)}
.muted,.heading span,.chart-note,.legend,footer{color:var(--muted);font-size:.9rem}
dl{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin:1.5rem 0}
dl div,.chart-card,.timeline,.table-wrap,details{background:var(--paper);border:1px solid var(--line);border-radius:.8rem;min-width:0}
dl div{padding:1.05rem}dt{font-size:.83rem;color:var(--muted);font-weight:550}
dd{font-size:clamp(1.1rem,1.9vw,1.65rem);font-weight:700;letter-spacing:-.02em;margin-top:.22rem;overflow-wrap:anywhere}
.profile{border-top:1px solid var(--line);margin-top:2rem;padding-top:1rem}
.chart-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,420px),1fr));gap:.85rem;margin:.8rem 0}
.chart-card,.timeline,details{padding:1rem;margin:.75rem 0}.timeline svg{color:var(--accent)}
summary{font-weight:650;cursor:pointer;color:var(--accent)}
.chart-card svg,.timeline svg{display:block;width:100%;height:auto;margin:8px auto}
figcaption,caption{font-weight:700;text-align:left;overflow-wrap:anywhere;white-space:normal}svg text{fill:var(--muted);font-size:15px}
svg .grid{stroke:var(--line);stroke-dasharray:4 4}.series-line{fill:none;stroke-width:3}.series-point{stroke:var(--paper);stroke-width:1.5}
.legend-item{display:inline-flex;align-items:center;gap:.45rem}.legend i{width:10px;height:10px;border-radius:50%}.chart-note{margin:6px 0 0}
.duration-row{display:flex;justify-content:space-between;flex-wrap:wrap;gap:.25rem;font-size:.9rem}
.duration-bar{display:flex;height:1rem;background:var(--bg);border-radius:.25rem;overflow:hidden;margin:.35rem 0 .9rem}
.path-timing th:first-child,.path-timing td:nth-child(2){white-space:normal;min-width:8rem;max-width:14rem;text-align:left}
.table-wrap{overflow-x:auto;margin:.8rem 0;max-width:100%}
table{width:100%;border-collapse:separate;border-spacing:0;font-size:.91rem}
td,th,caption{padding:.68rem .84rem}
td,th{white-space:nowrap;text-align:right;border-top:1px solid var(--line)}
thead th{background:var(--bg);color:var(--muted);font-size:.83rem;letter-spacing:.01em}
th:first-child{text-align:left;position:sticky;left:0;z-index:1;background:var(--paper)}
thead th:first-child{background:var(--bg)}
tbody tr:hover td,tbody tr:hover th{background:var(--bg)}
:focus-visible{outline:3px solid var(--accent);outline-offset:1px}
footer{margin:2rem 0 .75rem;border-top:1px solid var(--line);padding-top:1rem}
@media(max-width:940px){dl{grid-template-columns:repeat(3,minmax(0,1fr))}td,th,caption{padding:.65rem}.heading span{width:100%}}
@media(max-width:570px){dl{grid-template-columns:repeat(2,minmax(0,1fr))}dl div{padding:.75rem}dl div:last-child:nth-child(odd){grid-column:1/-1}
header{padding-top:12px}.heading{gap:.65rem}.chart-card,.timeline,details{padding:.75rem}dt{font-size:.78rem}svg text{font-size:20px}.table-wrap caption,figcaption{overflow-wrap:anywhere;white-space:normal}}
@media(prefers-contrast:more){.chart-card,.table-wrap,dl div{border-color:var(--ink)}}
@media print{main{padding:8px}.table-wrap{overflow:visible}table{font-size:8pt}td,th,caption{padding:3px}thead th{font-size:8pt}nav,.top{display:none}figure{break-inside:avoid}}`

function renderReport(report) {
  const r = normalizeReport(report)
  const groups = groupSteps(r.steps)
  const highest = values => values.reduce((max,v)=>v===null?max:Math.max(max ?? 0,v), null)
  const worst = highest(r.steps.flatMap(s=>s.intervals.map(v=>v.p95Ms)))
  const valid = sum(r.steps.map(s=>s.ok))
  const failed = sum(r.steps.map(s=>s.failed))
  const unknownPosts = sum(r.steps.map(s=>s.unknownPosts))
  const peak = highest(r.steps.map(s=>s.rps))
  const p95 = highest(r.steps.map(s=>s.latencyMs.p95))
  const summary = [
    ['Validated',formatCount(valid)], ['Errors',formatCount(failed)],
    ['Highest success RPS',formatRate(peak)], ['Highest step p95',formatMs(p95)],
    ['Highest 1 s p95',formatMs(worst)],
  ]
  if (unknownPosts > 0) summary.splice(2, 0, ['Uncertain POSTs', formatCount(unknownPosts)])
  if (r.minExitRps !== null) {
    const expected = expectedExitKeys(r.target, r.selector)
    const rates = r.steps.flatMap(s => expected.map(key => s.exitRps[key]))
    const slowest = rates.length && !rates.includes(null) ? Math.min(...rates) : null
    summary.unshift(['Lowest per-exit average', formatRate(slowest)])
  } else if (unknownPosts === 0) {
    summary.splice(2, 0, ['Uncertain POSTs', '0'])
  }
  const notes = []
  if(r.schema===null) notes.push('Unrecognized report schema.')
  if (r.steps.some(step => step.measuredOnly)) notes.push('Steps that missed a performance target still fail. Where all receipts match, the report shows measured costs and omits CPU projections for those steps.')
  if (r.steps.some(step => step.diagnostic || step.pathTiming)) notes.push('Profiling or path timing adds overhead. Use a separate uninstrumented run to measure throughput.')
  if(!r.steps.length) notes.push('No valid benchmark steps were available.')
  if(r.required!==null && r.steps.length!==r.required) {
    notes.push(`Only ${formatCount(r.steps.length)} of ${formatCount(r.required)} planned steps returned results.`)
  }
  const context = [TARGET_LABELS[r.target] ?? 'Unspecified target', SELECTOR_LABELS[r.selector], CONNECTION_LABELS[r.connection]]
  if (r.tunnelTransport) {
    const modes = {websocket: 'WebSocket over TCP', masque: 'MASQUE over HTTP/3 and UDP',
      'masque-h2': 'MASQUE over HTTP/2 and TCP'}
    context.push('Exit tunnel · ' + modes[r.tunnelTransport])
  }
  if (r.rate) context.push(`Up to ${formatCount(r.rate)} starts/s`)
  if (r.generatorWorkers > 1) context.push(`${formatCount(r.generatorWorkers)} caller threads sharing total concurrency`)
  if (r.relayQueueKiB !== null) context.push(`Relay queue · ${formatCount(r.relayQueueKiB)} KiB per exit`)
  if (r.exitQueueKiB !== null) context.push(`Exit queue · ${formatCount(r.exitQueueKiB)} KiB per exit`)
  if (r.httpWindowKiB !== null) context.push(`Requested tunnel ceiling · ${formatCount(r.httpWindowKiB)} KiB/stream`)
  if (r.httpOpenProfile) context.push('Requested small-256 profile')
  if (r.httpOpenReservations) context.push('Requested opening reservations')
  if (r.httpWindowLargePool) context.push('Requested 32 MiB HTTP pool')
  if (r.httpWindowKiB === 128) context.push('Queue control · 128 KiB relay, 1,024 KiB exits')
  if (r.interruptAfterKiB !== null) {
    const [step] = r.steps
    context.push(`Recovery test · interrupt exit A after ${formatCount(r.interruptAfterKiB)} KiB of encrypted traffic`)
    context.push(`Observed data cuts · ${formatCount(step.dataInterruptions)} · Total connections on A · ${formatCount(step.tunnelConnectionsA)}`)
    const timing = step.recoveryTimingMs
    if (timing && step.dataInterruptions === 1 && step.tunnelConnectionsA === 3) {
      for (const [key, label] of RECOVERY_MARKS) {
        if (timing[key] !== undefined) context.push('Cut to ' + label + ' · ' + formatMs(timing[key]))
      }
      notes.push('The local forwarder times replacement TCP setup and counts encrypted bytes across all streams in the interrupted direction, including handshake and replay traffic. A caller can pause at a different time.')
    }
  }
  if (r.h2WindowKiB !== null) {
    context.push(r.h2WindowKiB ? `Caller window · ${formatCount(r.h2WindowKiB)} KiB/stream` : 'Default Node receive windows')
  }
  if (r.callerRtt) context.push(`${formatCount(r.callerRtt)} ms added caller RTT`)
  if (r.rtt) context.push(`${formatCount(r.rtt)} ms added tunnel RTT${r.fleet ? ' on A and B only' : ''}`)
  if (r.redisRtt) context.push(`${formatCount(r.redisRtt)} ms added Redis RTT`)
  if (r.startGap) context.push(`${formatCount(r.startGap)} s wait after A is ready before starting B`)
  if (r.delay) context.push(`${formatCount(r.delay)} ms origin delay`)
  const limits = []
  if (r.maxP95 !== null) limits.push(`step p95 ≤ ${formatMs(r.maxP95)}`)
  if (r.maxSecond !== null) limits.push(`one-second p95 ≤ ${formatMs(r.maxSecond)}`)
  if (r.minEarlyPercent !== null) limits.push(`early DATA on ≥ ${r.minEarlyPercent}% of valid requests`)
  if (r.minRps !== null) limits.push(`goodput ≥ ${formatRate(r.minRps)}`)
  if (r.minExitRps !== null) limits.push(`each selected exit ≥ ${formatRate(r.minExitRps)}`)
  const scope = r.target === 'local'
    ? 'The caller, relay, Redis, both exits and their synthetic services share this machine.'
    : 'The shared demo limits request starts to eight per second and concurrency to four. Use these results to compare paths.'
  const cards = summary.map(([k,v])=>`<div><dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v)}</dd></div>`).join('')
  const links = groups.map(g=>`<a href="#profile-${g.profile}">${escapeHtml(PROFILE_LABELS[g.profile])} ↓</a>`).join('')
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Agent Uplink · HTTP relay load report</title>
<style>${STYLE}</style>
</head>
<body>
<main id="report-content">
<header>
  <div class="brand"><b>AGENT UPLINK</b> <span>Offline synthetic benchmark</span></div>
  <div class="heading"><h1>HTTP relay load report</h1><strong class="${r.status}">${STATUS_LABELS[r.status]}</strong></div>
  <div class="scope">${context.filter(Boolean).map(v=>`<span>${escapeHtml(v)}</span>`).join('')}</div>
  <p class="muted">${escapeHtml(r.startedAt ?? 'Time unavailable')} · ${escapeHtml(scope)}</p>
</header>
${notes.length ? `<aside class="notice">${escapeHtml(notes.join(' '))}</aside>` : ''}
<dl>${cards}</dl>
${r.registration || r.ramp ? `<section><h2>Fleet setup</h2>
  ${r.registration ? `<p>${escapeHtml(r.registration)}</p>` : ''}
  ${r.ramp ? `<p>${escapeHtml(r.ramp)}</p>` : ''}</section>` : ''}
${r.maintenanceEvents.length ? table('Authority events during timed traffic. Identity timeouts are included in lookup errors.',
  ['Payload', 'Identity lookup errors', 'Identity timeouts', 'Renewal errors', 'Uncertain writes',
    'Confirmed owner reads', 'Authority closures'], r.maintenanceEvents) : ''}
${renderFleet(r.fleet)}
${r.tunnelDelay.length ? table('Simulated tunnel delay including warm-up and setup',
  ['Payload', 'Direction', r.tunnelTransport === 'masque' ? 'Peak datagrams queued' : 'Peak chunks queued',
    'Peak bytes queued', 'Queue full events', ...(r.tunnelTransport === 'masque' ? ['Proxy drops'] : []),
    'Max late write', 'Gap between sockets 5 and 6'], r.tunnelDelay) +
  (r.tunnelTransport === 'masque'
    ? '<p class="muted">Each direction holds up to 65,536 UDP datagrams and 64 MiB across associations. Proxy drops count discarded datagrams through postflight. Kernel drops and QUIC retransmissions are outside this counter.'
    : '<p class="muted">Each socket direction holds up to 4,096 chunks of at most 64 KiB each, with a 64 MiB total byte limit. A full queue slows the reader.') +
  ' Late writes add to the requested delay. When exactly six sockets connect, the gap shows how far apart the last two opened after the four steady sockets. Check the rotation and recovery counts to distinguish handovers from reconnects.</p>' : ''}
${limits.length ? `<p>Configured checks · ${escapeHtml(limits.join(' · '))}</p>` : ''}
${r.steps.length ? renderOverview(r.steps) : '<p>No valid steps were supplied.</p>'}
<p class="muted">Percentiles use valid replies. Small samples can put p95 at the slowest response.
  ${r.warmup !== null ? `${formatCount(r.warmup)} warm-up calls per step were excluded.` : ''}
  Short bursts and paced tests do not establish sustained capacity.
  ${unknownPosts !== null && unknownPosts > 0 ? 'Uncertain POST outcomes are conservatively counted as failures and were not retried.' : ''}</p>
${r.steps.length ? renderExitRates(r.steps, r.target, r.selector, r.minExitRps) : ''}
<nav aria-label="Payload profiles">${links}</nav>
${groups.map(group=>renderProfile(group,r.target,r.selector,r.httpWindowKiB)).join('')}
<footer>Agent Uplink · Synthetic load test · Payload rates exclude framing and receipt markers.</footer>
</main></body></html>`
}

module.exports = { render: renderReport }
