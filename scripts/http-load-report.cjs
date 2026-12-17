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
  DEVICE_OFFLINE: 'Device offline',
  FORBIDDEN: 'Forbidden',
  HTTP_4XX: 'HTTP 4xx',
  HTTP_5XX_UNKNOWN: 'HTTP 5xx with unknown execution',
  HTTP_429: 'HTTP 429',
  INCOMPLETE: 'Incomplete response',
  INVALID_BODY: 'Invalid body',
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
  HEALTH_SNAPSHOT_UNAVAILABLE: 'health snapshot was unavailable',
  PROFILE_UNAVAILABLE: 'profiling data was incomplete or unavailable',
  WORKER_FAILURE: 'a caller thread failed to complete the step',
  SESSION_CHANGED: 'an exit started a new session',
  SESSION_SNAPSHOT_UNAVAILABLE: 'session snapshot was unavailable',
  ROTATION_MISSING: 'a required tunnel rotation was missing',
  WARMUP: 'the untimed warm-up failed',
  WARMUP_POST_UNKNOWN: 'an untimed POST has an uncertain outcome and was not retried',
  UNKNOWN_POSTS: 'a measured POST has an uncertain outcome',
  METRICS_INVALID: 'inconsistent relay counters',
  ABOVE_MAX_P95: 'p95 latency threshold exceeded',
  BELOW_MIN_RPS: 'minimum success RPS was not met',
  BELOW_MIN_EXIT_RPS: 'per-exit target was not met',
  DUPLICATE_RECEIPT: 'duplicate origin receipt',
  INCOMPLETE_RUN: 'step was incomplete',
  METRICS_UNAVAILABLE: 'metrics were unavailable',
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

function count(value, maximum = MAX_COUNT) {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= maximum
    ? value
    : null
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
  const roles = {relay:'Relay', a:'Exit A'}
  if (input.mode === 'cpu') {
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
    return {kind, rows, crypto, fingerprints}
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
  return {kind:'allocation', role:roles[role], rows}
}

function normalizeStep(input, target, plan, index) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null
  const profile = enumValue(input.profile, PROFILE_LABELS)
  if (!profile) return null
  const elapsedMs = finiteNumber(input.elapsedMs, 0, MAX_DURATION_MS)
  const stage = Array.isArray(plan) ? plan[index] : null
  const plannedSeconds = stage?.phase === index && input.phase === index &&
    stage.profile === profile && stage.requests === 0 ? count(stage.seconds, MAX_INTERVALS) : null
  const ok = count(input.ok)
  const failed = count(input.failed)
  const exits = safeExits(input.exits)
  const intervals = safeIntervals(input.intervals)
  const unknownPosts = safeUnknownPosts(input, failed)
  let failures = safeFailureLabels(input.failures)
  if (unknownPosts !== null && unknownPosts > 0) failures = appendFailure(failures, 'UNKNOWN_POSTS')
  if (input.unknownPosts !== undefined && unknownPosts === null) failures = appendFailure(failures, 'POSTCHECK_FAILED')
  if (stepReceiptMismatch(input, exits, intervals, ok)) failures = appendFailure(failures, 'RECEIPT_MISMATCH')
  return {
    profile,
    uploadBytes: count(input.uploadBytes, MAX_BYTES),
    downloadBytes: count(input.downloadBytes, MAX_BYTES),
    concurrency: count(input.concurrency, MAX_CONCURRENCY),
    elapsedMs,
    plannedSeconds,
    attempted: count(input.attempted),
    ok,
    failed,
    rps: finiteNumber(input.rps, 0, MAX_COUNT),
    // Goodput is intentionally recomputed from the bounded receipt counts and
    // one common wall-clock duration. A supplied rate cannot hide a mismatch.
    exitRps: Object.fromEntries(EXIT_KEYS.map((key) => [key, derivedExitRate(exits[key], elapsedMs)])),
    unknownPosts,
    bodyMs: safePercentiles(input.bodyMs),
    maxBodyGapMs: safePercentiles(input.maxBodyGapMs),
    generatorCpuMs: finiteNumber(input.generatorCpuMs),
    generatorPeakRssKiB: count(input.generatorPeakRssKiB),
    diagnostic: target === 'local' ? safeProfile(input.diagnostics, ok) : null,
    originReceipts: safeOriginPair(input.originReceipts),
    originConnections: count(input.originConnections, MAX_ORIGIN_COUNT * 2),
    originAborted: safeOriginPair(input.originAborted),
    originRejected: safeOriginPair(input.originRejected),
    rotations: safeExits(input.rotations),
    processes: Object.fromEntries(['relay','exitA','exitB','redis','originA','originB'].map(name => [name, {
      cpu: finiteNumber(input.processes?.[name]?.cpuPercent, 0, 100000),
      rss: count(input.processes?.[name]?.endRssKiB),
      peakCpu: finiteNumber(input.processes?.[name]?.peakSampledCpuPercent, 0, 100000),
      peakRss: count(input.processes?.[name]?.peakSampledRssKiB),
    }])),
    latencyMs: safePercentiles(input.latencyMs),
    ttfbMs: safePercentiles(input.ttfbMs),
    tlsConnectMs: safePercentiles(input.tlsConnectMs),
    exitLatencyMs: Object.fromEntries(EXIT_KEYS.map((key) => [key, safePercentiles(input.exitLatencyMs?.[key])])),
    eventLoopP99Ms: finiteNumber(input.eventLoopP99Ms, 0, MAX_LATENCY_MS),
    peakInFlight: count(input.peakInFlight, MAX_CONCURRENCY),
    exits,
    errors: safeErrorEntries(input.errors),
    connections: count(input.connections),
    reused: count(input.reused),
    bytesPerSecond: finiteNumber(input.bytesPerSecond, 0, MAX_BYTES),
    intervals,
    metrics: safeMetricEntries(input.metrics, target, failed === 0 && input.attempted === ok ? ok : null),
    failures,
  }
}

function normalizeReport(report) {
  const input = report && typeof report === 'object' && !Array.isArray(report) ? report : {}
  const target = enumValue(input.target, TARGET_LABELS)
  const selector = enumValue(input.selector, SELECTOR_LABELS)
  const connection = enumValue(input.connection, CONNECTION_LABELS)
  const status = enumValue(input.status, STATUS_LABELS) || 'fail'
  const steps = Array.isArray(input.steps)
    ? input.steps.slice(0, MAX_STEPS).map((step, i) => normalizeStep(step, target, input.plan, i)).filter(Boolean)
    : []
  const minExitRps = finiteNumber(input.minExitRps, Number.MIN_VALUE, MAX_COUNT)
  const required = count(input.requestedSteps, 48)
  if (minExitRps !== null) {
    const expected = expectedExitKeys(target, selector)
    for (const step of steps) {
      if (expected.some((key) => step.exitRps[key] === null)) {
        step.failures = appendFailure(step.failures, 'RECEIPTS_UNAVAILABLE')
      } else if (expected.some((key) => step.exitRps[key] < minExitRps)) {
        step.failures = appendFailure(step.failures, 'BELOW_MIN_EXIT_RPS')
      }
    }
  }
  const complete = steps.length > 0 && steps.length === input.steps.length &&
    (input.requestedSteps === undefined || steps.length === required) &&
    steps.every(step => step.failed === 0 && step.ok > 0 && step.ok === step.attempted &&
      step.elapsedMs > 0 && step.failures.length === 0)
  return {
    schema: input.schema === 1 ? 1 : null,
    target,
    selector,
    connection,
    startedAt: validStartedAt(input.startedAt),
    status: complete && target && selector && connection && input.schema === 1 ? status : 'fail',
    rate: count(input.plan?.[0]?.rate, 10_000),
    h2WindowKiB: connection === 'h2' ? count(input.h2WindowKiB, 8192) : null,
    relayQueueKiB: target === 'local' && count(input.relayQueueKiB, 65536) >= 256 ? input.relayQueueKiB : null,
    exitQueueKiB: target === 'local' && count(input.exitQueueKiB, 8192) >= 256 ? input.exitQueueKiB : null,
    generatorWorkers: count(input.generatorWorkers, 8),
    warmup: count(input.warmup, 256),
    delay: count(input.delayMs, 2000),
    callerRtt: target === 'local' && connection === 'h2' ? count(input.callerRttMs, 350) : null,
    rtt: count(input.tunnelRttMs, 350),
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
    for (const key of expected) {
      const counts = Array.from({ length: seconds }, (_, i) => buckets.get(i)?.[key] ?? 0)
      const low = Math.min(...counts)
      const dips = counts.filter(value => value < target).length
      rows.push([PROFILE_LABELS[step.profile], formatCount(step.concurrency), EXIT_LABELS[key],
        formatCount(seconds), formatCount(dips), formatCount(low), formatCount(counts.indexOf(low)) + ' s'])
    }
  }
  if (!rows.length) return ''
  return table('One-second dips by exit',
    ['Profile', 'Workers', 'Exit', 'Full seconds', 'Below target', 'Lowest count', 'First low'], rows)
    + '<p class="muted">Time starts at zero. Counts include valid replies in full seconds only. Timed runs exclude the drain from this table. The rate verdict includes the drain.</p>'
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
      formatCount(step.rotations.a),formatCount(step.rotations.b))
    if (target === 'laptop') cells.push(formatCount(step.rotations.l))
    return cells
  })
  const headings = ['Workers', ...(target === 'laptop' ? ['Laptop','Laptop p95'] : ['Exit A','A p95','Exit B','B p95'])]
  if (target === 'local') headings.push('New origin TCP','A rotations','B rotations')
  if (target === 'laptop') headings.push('Laptop rotations')
  const counts = table('Requests by exit', headings, rows)
  const failures = steps.flatMap(s => {
    const labels = [...s.errors.map(e => `${e.label} (${formatCount(e.count)})`),...s.failures]
    return labels.length ? [`<li>${formatCount(s.concurrency)} workers · ${escapeHtml(labels.join(' · '))}</li>`] : []
  })
  return `${failures.length ? `<aside class="notice"><strong>Failed checks</strong><ul>${failures.join('')}</ul></aside>` : ''}
  ${counts}${timings}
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
  const detail = diagnostic.crypto ? table('Inside TLS and cryptography', ['Sampled work','Relay','Exit A'],
    diagnostic.crypto.map(([name, r, e])=>[name,formatCount(r),formatCount(e)])) +
    '<p class="muted">These counts split the TLS and cryptography row above. A SHA-256 sample can come from a frame fingerprint or another caller. Zero samples cannot rule out brief work such as certificate verification.</p>' : ''
  const callers = diagnostic.fingerprints?.some(n => n !== null)
    ? table('Where SHA-256 ran', ['Subset of SHA-256 samples','Relay','Exit A'],
      [['Under FrameFingerprint::of', ...diagnostic.fingerprints.map(formatCount)]]) +
      '<p class="muted">The macOS call tree shows these samples inside the receiver’s duplicate check. Unavailable means no visible SHA-256 samples or no matching call tree. Other callers and inlined functions can be unresolved.</p>'
    : ''
  return table(title, ['Category','Relay','Exit A'],rows.map(([name, r, e])=>[name,formatCount(r),formatCount(e)])) +
    (wall ? '<p class="muted">macOS samples include waiting threads. The table counts frequently observed top frames. See process CPU for time on cores.</p>' :
      '<p class="muted">Linux perf sampled user-space instructions. Kernel time and off-CPU waits are outside this sample.</p>') + detail + callers
}

function renderMetrics(steps, target) {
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
  const origin = `${table('Synthetic origin evidence', ['Signal', ...headings], originRows)}
  <p class="muted">Validated receipts are full measured requests and exclude warm-ups. Aborted bodies and rejected requests are bounded counter deltas since the previous origin snapshot, so they can include warm-up and finalization traffic. Unavailable means the field was absent or invalid, not zero.</p>`
  const keys = [...new Set(steps.flatMap(s => s.metrics.map(m => m.key)))]
  const rows = keys.map(key => [LOCAL_METRICS[key].label, ...steps.map(s => {
    const metric = s.metrics.find(item => item.key === key)
    return metric ? `${formatNumber(metric.value,2)} ${metric.unit}` : 'Unavailable'
  })])
  const procs = {relay:'Relay',exitA:'Exit A',exitB:'Exit B',redis:'Redis',originA:'Origin A',originB:'Origin B'}
  const processRows = Object.entries(procs).map(([key, label]) => [label, ...steps.map(s => {
    const {cpu,rss,peakCpu,peakRss} = s.processes[key]
    if (cpu === null || rss === null) return 'Unavailable'
    const summary = `${formatNumber(cpu,1)}% · ${formatBytesPlain(rss * 1024)}`
    if (peakCpu === null || peakRss === null) return summary
    return `${summary} · Peak ${formatNumber(peakCpu,1)}% · ${formatBytesPlain(peakRss * 1024)}`
  })])
  const relay = keys.length
    ? `${table('Relay counters and sampled gauges',['Metric', ...headings],rows)}
  <p class="muted">Gauge peaks come from start, end and one-second observations. Short events can fall between samples. Actor time measures wall time in the shared command loop, including maintenance. Per-call averages include other commands over the same interval.</p>`
    : ''
  const cpu = steps.some(s => s.processes.relay.cpu !== null)
    ? `${table('CPU and resident memory', ['Process', ...headings],processRows)}
    <p class="muted">One full core is 100%. Average CPU includes warm-up and setup. Memory is the resident size at the end of each step. Timed runs also show the highest CPU and resident memory observed at roughly one-second intervals. Short spikes can fall between samples.</p>` : ''
  return `<details><summary>Optional local diagnostics</summary>
  ${origin}${relay}${cpu}</details>`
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

function renderProfile({profile,steps},target) {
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
    ${chart}${steps.map(renderProfileSamples).join('')}${renderIntervals(steps)}${renderDiagnostics(steps,target)}${renderMetrics(steps,target)}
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
  if (r.steps.some(step => step.diagnostic)) notes.push('Profiling adds overhead. Use a separate uninstrumented run to measure throughput.')
  if(!r.steps.length) notes.push('No valid benchmark steps were available.')
  if(r.required!==null && r.steps.length!==r.required) {
    notes.push(`Only ${formatCount(r.steps.length)} of ${formatCount(r.required)} planned steps returned results.`)
  }
  const context = [TARGET_LABELS[r.target] ?? 'Unspecified target', SELECTOR_LABELS[r.selector], CONNECTION_LABELS[r.connection]]
  if (r.rate) context.push(`Up to ${formatCount(r.rate)} starts/s`)
  if (r.generatorWorkers > 1) context.push(`${formatCount(r.generatorWorkers)} caller threads sharing total concurrency`)
  if (r.relayQueueKiB !== null) context.push(`Relay queue · ${formatCount(r.relayQueueKiB)} KiB per exit`)
  if (r.exitQueueKiB !== null) context.push(`Exit queue · ${formatCount(r.exitQueueKiB)} KiB per exit`)
  if (r.h2WindowKiB !== null) {
    context.push(r.h2WindowKiB ? `Caller window · ${formatCount(r.h2WindowKiB)} KiB/stream` : 'Default Node receive windows')
  }
  if (r.callerRtt) context.push(`${formatCount(r.callerRtt)} ms added caller RTT`)
  if (r.rtt) context.push(`${formatCount(r.rtt)} ms added tunnel RTT`)
  if (r.delay) context.push(`${formatCount(r.delay)} ms origin delay`)
  const limits = []
  if (r.maxP95 !== null) limits.push(`step p95 ≤ ${formatMs(r.maxP95)}`)
  if (r.maxSecond !== null) limits.push(`one-second p95 ≤ ${formatMs(r.maxSecond)}`)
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
${limits.length ? `<p>Configured checks · ${escapeHtml(limits.join(' · '))}</p>` : ''}
${r.steps.length ? renderOverview(r.steps) : '<p>No valid steps were supplied.</p>'}
<p class="muted">Percentiles use valid replies. Small samples can put p95 at the slowest response.
  ${r.warmup !== null ? `${formatCount(r.warmup)} warm-up calls per step were excluded.` : ''}
  Short bursts and paced tests do not establish sustained capacity.
  ${unknownPosts !== null && unknownPosts > 0 ? 'Uncertain POST outcomes are conservatively counted as failures and were not retried.' : ''}</p>
${r.steps.length ? renderExitRates(r.steps, r.target, r.selector, r.minExitRps) : ''}
<nav aria-label="Payload profiles">${links}</nav>
${groups.map(group=>renderProfile(group,r.target)).join('')}
<footer>Agent Uplink · Synthetic load test · Payload rates exclude framing and receipt markers.</footer>
</main></body></html>`
}

module.exports = { render: renderReport }
