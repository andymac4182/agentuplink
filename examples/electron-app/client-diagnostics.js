'use strict'

// The native client deliberately includes a human-readable `message` on a
// few events and errors.  That is useful to a developer at a terminal, but it
// is not a safe boundary for an application's logs: a parser diagnostic can
// quote a profile line, and a future error could quote a credential-bearing
// value.  Keep the process boundary boring and allowlist the fields that are
// useful for a status/tray UI.

const EVENT_FIELDS = Object.freeze({
  ready: ['sessionId', 'epoch', 'generation', 'failurePolicy'],
  status: [
    'phase',
    'sessionId',
    'epoch',
    'generation',
    'connectionId',
    'candidateGeneration',
    'rotationId',
    'streams',
  ],
  disconnected: ['attempt', 'sessions', 'sessionId', 'readyMs', 'code'],
  backoff: ['attempt', 'sessions', 'code', 'delayMs'],
  reconnecting: ['attempt', 'sessions'],
  reconnected: ['attempt', 'sessions', 'sessionId'],
  children_unreaped: ['unreaped', 'boundMs'],
  renewal_recovered: ['recovery'],
  ipc_unavailable: ['code'],
  stopped: ['failurePolicy', 'request'],
})

// These are the stable cause codes documented by client-napi.  Unknown native
// codes are intentionally collapsed rather than copied into diagnostics.
const SAFE_CODES = new Set([
  'INVALID_CONFIG',
  'CONFIG_ERROR',
  'CREDENTIAL_ERROR',
  'AUTHORIZATION_STALE',
  'TRANSPORT_ERROR',
  'SESSION_CLOSED',
  'DEADLINE_EXCEEDED',
  'OWNER_BUSY',
  'RESOURCE_EXHAUSTED',
  'CANCELLED',
  'PROTOCOL_ERROR',
  'RELAY_UNTRUSTED',
  'TLS_VERSION_UNSUPPORTED',
  'SUPERVISOR_FAILED',
  'INVALID_COMMAND',
  'STATUS_UNAVAILABLE',
  'IPC_UNAVAILABLE',
  'WORKER_ERROR',
  'WORKER_EXITED',
  'WORKER_UNAVAILABLE',
  'PARENT_GONE',
  'UNCAUGHT_EXCEPTION',
  'UNHANDLED_REJECTION',
  'CREDENTIALS_UNAVAILABLE',
  'ADDON_VERSION_MISMATCH',
  'UNSUPPORTED_PLATFORM',
  'MODULE_NOT_FOUND',
  'REPLACEMENT_BUSY',
  'HOST_CLOSED',
  'HOST_FAILED',
  'REPLACEMENT_UNAVAILABLE',
  'CREDENTIAL_PREFLIGHT_FAILED',
  'CERTIFICATE_INVALID',
  'CERTIFICATE_NOT_YET_VALID',
  'CERTIFICATE_EXPIRED',
  'CERTIFICATE_KEY_MISMATCH',
  'SERVER_CA_INVALID',
])

const SAFE_PHASES = new Set(['starting', 'connecting', 'ready', 'backoff', 'stopping'])

function safeCode(value, fallback = 'UNKNOWN') {
  return typeof value === 'string' && SAFE_CODES.has(value) ? value : fallback
}

function safeString(value, { nullable = false, max = 160 } = {}) {
  if (value === null && nullable) return null
  if (typeof value !== 'string' || value.length === 0 || value.length > max) return undefined
  // IDs and labels are intentionally restricted to the characters used by
  // the protocol's identifiers.  This also stops a newline from becoming a
  // second log record if a future event grows an untrusted field.
  if (!/^[A-Za-z0-9._:/+-]+$/.test(value)) return undefined
  return value
}

function safeNumber(value, { nullable = false, integer = true, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (value === null && nullable) return null
  if (typeof value !== 'number' || !Number.isFinite(value) || (integer && !Number.isInteger(value))) return undefined
  if (value < 0 || value > max) return undefined
  return value
}

function safeLabel(value) {
  return safeString(value, { max: 64 })
}

function copyAllowed(source, fields) {
  const output = {}
  if (!source || typeof source !== 'object') return output
  for (const field of fields) {
    let value
    try {
      value = source[field]
    } catch {
      continue
    }
    if (field === 'code') {
      const code = safeCode(value)
      if (code !== 'UNKNOWN') output[field] = code
    } else if (
      field === 'epoch' ||
      field === 'generation' ||
      field === 'candidateGeneration' ||
      field === 'attempt' ||
      field === 'sessions' ||
      field === 'readyMs' ||
      field === 'delayMs' ||
      field === 'unreaped' ||
      field === 'boundMs' ||
      field === 'streams'
    ) {
      const number = safeNumber(value, { nullable: true })
      if (number !== undefined) output[field] = number
    } else if (field === 'sessionId' || field === 'connectionId' || field === 'rotationId') {
      const string = safeString(value, { nullable: true, max: 160 })
      if (string !== undefined) output[field] = string
    } else if (field === 'phase') {
      if (typeof value === 'string' && SAFE_PHASES.has(value)) output[field] = value
    } else if (field === 'failurePolicy' || field === 'request' || field === 'recovery') {
      const string = safeLabel(value)
      if (string !== undefined) output[field] = string
    }
  }
  return output
}

function sanitizeEvent(event) {
  if (!event || typeof event !== 'object') return { type: 'unknown' }
  let eventType
  try {
    eventType = event.type
  } catch {
    return { type: 'unknown' }
  }
  const type = typeof eventType === 'string' && Object.hasOwn(EVENT_FIELDS, eventType) ? eventType : 'unknown'
  if (type === 'unknown') return { type }
  return { type, ...copyAllowed(event, EVENT_FIELDS[type]) }
}

function sanitizeStatus(status) {
  if (status === null || status === undefined) return null
  let source = status
  if (typeof status === 'string') {
    try {
      source = JSON.parse(status)
    } catch {
      return null
    }
  }
  if (!source || typeof source !== 'object' || Array.isArray(source)) return null

  const output = {}
  const fields = {
    state: 'phase',
    phase: 'phase',
    sessionId: 'id',
    sessions: 'number',
    attempt: 'number',
    retry_delay_ms: 'number',
    last_error_code: 'code',
    certificate_expires_at_unix: 'number',
    connectionId: 'id',
    candidateGeneration: 'number',
    rotationId: 'id',
    socket_receive_timeouts: 'number',
    events_dropped: 'number',
  }
  for (const [field, kind] of Object.entries(fields)) {
    let value
    try {
      value = source[field]
    } catch {
      continue
    }
    if (kind === 'code') {
      const code = safeCode(value)
      if (code !== 'UNKNOWN') output[field] = code
    } else if (kind === 'phase') {
      if (typeof value === 'string' && SAFE_PHASES.has(value)) output[field] = value
    } else if (kind === 'number') {
      const number = safeNumber(value, { nullable: true })
      if (number !== undefined) output[field] = number
    } else if (kind === 'id') {
      const string = safeString(value, { nullable: true, max: 160 })
      if (string !== undefined) output[field] = string
    } else if (kind === 'label') {
      const string = safeLabel(value)
      if (string !== undefined) output[field] = string
    }
  }
  copyStatusDetails(source, output)
  return output
}

const SESSION_NUMBER_FIELDS = [
  'epoch',
  'active_generation',
  'candidate_generation',
  'rotations_completed',
  'socket_receive_timeouts',
  'late_candidate_readiness_ignored',
  'streams',
  'open_journal_entries',
  'emitted_sequences',
  'received_sequences',
  'drain_fences',
  'drain_acks',
  'drain_wait_unknown_streams',
  'drain_wait_unknown_nonzero_streams',
  'drain_wait_below_fence_streams',
  'queue_frames',
  'queue_bytes',
  'replay_frames',
  'replay_bytes',
  'recovery_attempt',
  'recovery_attempt_deadline_ms',
  'recovery_episode_deadline_ms',
]

function copyStatusDetails(source, output) {
  const pid = safeNumber(read(source, 'pid'))
  if (pid !== undefined) output.pid = pid
  const deviceId = safeString(read(source, 'device_id'), { max: 160 })
  if (deviceId !== undefined) output.device_id = deviceId

  const rotation = read(source, 'rotation_policy')
  if (rotation && typeof rotation === 'object' && !Array.isArray(rotation)) {
    output.rotation_policy = copyNumbers(rotation, ['interval_seconds', 'handshake_timeout_seconds', 'overlap_seconds'])
  }

  const exports = read(source, 'exports')
  if (Array.isArray(exports)) {
    output.exports = exports
      .map((entry) => {
        if (!entry || typeof entry !== 'object') return null
        const name = safeString(read(entry, 'name'), { max: 160 })
        const kind = safeLabel(read(entry, 'kind'))
        return name !== undefined && kind !== undefined ? { name, kind } : null
      })
      .filter(Boolean)
  }

  const session = read(source, 'session')
  if (session && typeof session === 'object' && !Array.isArray(session)) {
    output.session = sanitizeSession(session)
  } else if (session === null) {
    output.session = null
  }

  const ipc = read(source, 'ipc')
  if (ipc && typeof ipc === 'object' && !Array.isArray(ipc)) {
    output.ipc = copyNumbers(ipc, ['requests_served', 'peers_refused', 'bad_requests', 'disconnects_requested'])
  }
}

function sanitizeSession(source) {
  const output = {}
  const phase = read(source, 'phase')
  if (typeof phase === 'string' && SAFE_PHASES.has(phase)) output.phase = phase
  for (const field of ['session_id', 'active_connection_id', 'candidate_connection_id', 'rotation_id']) {
    const value = safeString(read(source, field), { nullable: true, max: 160 })
    if (value !== undefined) output[field] = value
  }
  Object.assign(output, copyNumbers(source, SESSION_NUMBER_FIELDS))
  const refusals = read(source, 'open_refusals_sent')
  if (refusals && typeof refusals === 'object' && !Array.isArray(refusals)) {
    const safeRefusals = {}
    for (const [code, value] of Object.entries(refusals)) {
      if (/^[A-Z0-9_]{1,64}$/.test(code)) {
        const number = safeNumber(value)
        if (number !== undefined) safeRefusals[code] = number
      }
    }
    output.open_refusals_sent = safeRefusals
  }
  return output
}

function copyNumbers(source, fields) {
  const output = {}
  for (const field of fields) {
    const number = safeNumber(read(source, field), { nullable: true })
    if (number !== undefined) output[field] = number
  }
  return output
}

function read(source, field) {
  try {
    return source[field]
  } catch {
    return undefined
  }
}

function errorCode(error, fallback = 'WORKER_ERROR') {
  return safeCode(error && error.code, fallback)
}

module.exports = {
  EVENT_FIELDS,
  SAFE_CODES,
  errorCode,
  safeCode,
  sanitizeEvent,
  sanitizeStatus,
}
