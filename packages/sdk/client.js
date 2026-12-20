'use strict'

const https = require('node:https')
const net = require('node:net')
const { URL } = require('node:url')
const { Buffer } = require('node:buffer')

const MAX_PATH_BYTES = 8192
const MAX_HEADER_VALUE_BYTES = 8192
const MAX_REQUEST_BODY_BYTES = 1 << 20
const MAX_RESPONSE_BODY_BYTES = 16 << 20
const MAX_TOKEN_BYTES = 16 << 10
const DEFAULT_TIMEOUT_MS = 30_000
const MIN_TIMEOUT_MS = 50
const MAX_TIMEOUT_MS = 300_000

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const TOKEN = /^[\x21-\x7e]+$/
const HEADER_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/
const METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'])
const REQUEST_HEADERS = new Set([
  'accept',
  'content-type',
  'accept-language',
  'if-modified-since',
  'if-none-match',
  'range',
])
const RESERVED_HEADERS = new Set([
  'authorization',
  'x-authorization',
  'x-exit-node-id',
  'x-exit-node-group-id',
  'x-service-id',
  'host',
  'content-length',
  'transfer-encoding',
  'connection',
  'upgrade',
  'cookie',
  'proxy-authorization',
  'proxy-connection',
  'origin',
])

const CLIENT_CONFIG = new WeakMap()

class RelayClientError extends Error {
  constructor(code, message, options = {}) {
    super(message)
    this.name = 'RelayClientError'
    this.code = code
    if (options.uncertain === true) this.uncertain = true
    if (Number.isInteger(options.statusCode)) this.statusCode = options.statusCode
  }
}

function invalidConfig(message) {
  return new RelayClientError('INVALID_CONFIG', message)
}

function invalidRequest(message) {
  return new RelayClientError('INVALID_REQUEST', message)
}

function aborted(uncertain) {
  return new RelayClientError('ABORTED', 'the relay request was aborted', { uncertain })
}

function throwIfAborted(signal) {
  if (signal && signal.aborted) throw aborted(false)
}

function validateOrigin(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 2048) {
    throw invalidConfig('origin must be an HTTPS origin')
  }
  if ([...value].some((character) => character <= ' ' || character === '\u007f')) {
    throw invalidConfig('origin must be an HTTPS origin')
  }
  let url
  try {
    url = new URL(value)
  } catch {
    throw invalidConfig('origin must be an HTTPS origin')
  }
  if (
    url.protocol !== 'https:' ||
    !url.hostname ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    (url.pathname !== '' && url.pathname !== '/')
  ) {
    throw invalidConfig('origin must be an HTTPS origin')
  }
  const hostname = url.hostname.startsWith('[') && url.hostname.endsWith(']')
    ? url.hostname.slice(1, -1)
    : url.hostname
  const port = url.port === '' ? 443 : Number(url.port)
  if (!hostname || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw invalidConfig('origin must be an HTTPS origin')
  }
  const originHost = net.isIP(hostname) === 6 ? `[${hostname}]` : hostname
  return {
    hostname,
    port,
    origin: `https://${originHost}${port === 443 ? '' : `:${port}`}`,
  }
}

function copyCa(value) {
  if (value === undefined) return undefined
  let ca
  if (typeof value === 'string') {
    if (Buffer.byteLength(value) > 512 * 1024) throw invalidConfig('ca must be PEM text or bytes')
    ca = Buffer.from(value)
  } else if (value instanceof Uint8Array) {
    if (value.byteLength > 512 * 1024) throw invalidConfig('ca must be PEM text or bytes')
    ca = Buffer.from(value)
  }
  else throw invalidConfig('ca must be PEM text or bytes')
  if (ca.length === 0 || ca.length > 512 * 1024) {
    throw invalidConfig('ca must be PEM text or bytes')
  }
  return ca
}

function validateTimeout(value) {
  if (value === undefined) return DEFAULT_TIMEOUT_MS
  if (!Number.isInteger(value) || value < MIN_TIMEOUT_MS || value > MAX_TIMEOUT_MS) {
    throw invalidConfig(`timeoutMs must be an integer from ${MIN_TIMEOUT_MS} to ${MAX_TIMEOUT_MS}`)
  }
  return value
}

function validateProvider(value) {
  if (typeof value !== 'function') {
    throw invalidConfig('token must be a synchronous or asynchronous provider function')
  }
  return value
}

function validateUuid(value, field) {
  if (typeof value !== 'string' || !UUID.test(value)) {
    throw invalidRequest(`${field} must be a canonical UUID`)
  }
  return value.toLowerCase()
}

function validateToken(value, field) {
  if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value) > MAX_TOKEN_BYTES || !TOKEN.test(value)) {
    throw invalidRequest(`${field} must be a bounded token value`)
  }
  return value
}

function validatePath(value, field = 'path') {
  if (typeof value !== 'string' || value.length === 0 || Buffer.byteLength(value) > MAX_PATH_BYTES) {
    throw invalidRequest(`${field} must be an origin-form path`)
  }
  if (!value.startsWith('/') || value === '*' || value.startsWith('//')) {
    throw invalidRequest(`${field} must be an origin-form path`)
  }
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index)
    if (code <= 0x20 || code === 0x7f || value[index] === '\\' || value[index] === '#') {
      throw invalidRequest(`${field} contains an invalid character`)
    }
    if (value[index] === '%') {
      const pair = value.slice(index + 1, index + 3)
      if (!/^[0-9a-f]{2}$/i.test(pair)) {
        throw invalidRequest(`${field} contains an invalid escape`)
      }
      index += 2
    }
  }
  const pathOnly = value.split('?', 1)[0].toLowerCase()
  if (/%2f|%5c/.test(pathOnly)) {
    throw invalidRequest(`${field} contains an encoded separator`)
  }
  return value
}

function validateSignal(signal) {
  if (signal === undefined) return undefined
  if (
    signal === null ||
    typeof signal !== 'object' ||
    typeof signal.aborted !== 'boolean' ||
    typeof signal.addEventListener !== 'function' ||
    typeof signal.removeEventListener !== 'function'
  ) {
    throw invalidRequest('signal must be an AbortSignal')
  }
  return signal
}

function normalizeHeaders(value) {
  if (value === undefined) return Object.create(null)
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw invalidRequest('headers must be an object')
  }
  const headers = Object.create(null)
  const entries = typeof value.entries === 'function'
    ? Array.from(value.entries())
    : Object.entries(value)
  if (entries.length > 32) throw invalidRequest('headers exceeds the bounded header count')
  for (const [name, headerValue] of entries) {
    const lower = name.toLowerCase()
    if (!HEADER_NAME.test(name)) throw invalidRequest('headers contains an invalid name')
    if (RESERVED_HEADERS.has(lower)) throw invalidRequest('headers contains a reserved name')
    if (!REQUEST_HEADERS.has(lower)) throw invalidRequest('headers contains a name not allowed by http-proxy-v1')
    if (Object.prototype.hasOwnProperty.call(headers, lower)) {
      throw invalidRequest('headers contains a duplicate name')
    }
    if (typeof headerValue !== 'string' || Buffer.byteLength(headerValue) > MAX_HEADER_VALUE_BYTES) {
      throw invalidRequest('headers contains an invalid value')
    }
    if (/[^\x20-\x7e\t]/.test(headerValue) || /[\r\n]/.test(headerValue)) {
      throw invalidRequest('headers contains an invalid value')
    }
    headers[lower] = headerValue
  }
  return headers
}

function copyBody(value) {
  if (value === undefined || value === null) return null
  let body
  if (typeof value === 'string') {
    if (Buffer.byteLength(value) > MAX_REQUEST_BODY_BYTES) {
      throw invalidRequest('body exceeds the http-proxy-v1 request limit')
    }
    body = Buffer.from(value)
  } else if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    if (value.byteLength > MAX_REQUEST_BODY_BYTES) {
      throw invalidRequest('body exceeds the http-proxy-v1 request limit')
    }
    body = Buffer.from(value)
  } else if (typeof ArrayBuffer !== 'undefined' && value instanceof ArrayBuffer) {
    if (value.byteLength > MAX_REQUEST_BODY_BYTES) {
      throw invalidRequest('body exceeds the http-proxy-v1 request limit')
    }
    body = Buffer.from(new Uint8Array(value))
  } else throw invalidRequest('body must be a string or bytes')
  if (body.length > MAX_REQUEST_BODY_BYTES) {
    throw invalidRequest('body exceeds the http-proxy-v1 request limit')
  }
  return body
}

function normalizeCommon(input) {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) {
    throw invalidRequest('request must be an object')
  }
  const method = input.method === undefined ? 'GET' : String(input.method).toUpperCase()
  if (!METHODS.has(method)) throw invalidRequest('method is not supported by http-proxy-v1')
  const path = validatePath(input.path)
  const headers = normalizeHeaders(input.headers)
  const body = copyBody(input.body)
  if (body && body.length > 0 && (method === 'GET' || method === 'HEAD')) {
    throw invalidRequest('GET and HEAD requests cannot have a body')
  }
  const workloadToken = input.workloadToken === undefined
    ? undefined
    : validateToken(input.workloadToken, 'workloadToken')
  return {
    method,
    path,
    headers,
    body,
    workloadToken,
    signal: validateSignal(input.signal),
  }
}

function normalizeProxyRequest(input) {
  const request = normalizeCommon(input)
  const hasId = input.exitNodeId !== undefined
  const hasGroup = input.exitNodeGroupId !== undefined
  if (hasId === hasGroup) {
    throw invalidRequest('supply exactly one exitNodeId or exitNodeGroupId')
  }
  request.serviceId = validateUuid(input.serviceId, 'serviceId')
  if (hasId) request.exitNodeId = validateUuid(input.exitNodeId, 'exitNodeId')
  else request.exitNodeGroupId = validateUuid(input.exitNodeGroupId, 'exitNodeGroupId')
  return request
}

function normalizeServiceRequest(input, fixedPath) {
  const path = input.path === undefined ? fixedPath : validatePath(input.path)
  if (path !== fixedPath && !path.startsWith(`${fixedPath}?`)) {
    throw invalidRequest('the scoped endpoint path is fixed')
  }
  return normalizeCommon({ ...input, path })
}

async function accessToken(provider, signal) {
  throwIfAborted(signal)
  let token
  try {
    token = await provider()
  } catch {
    throw new RelayClientError('TOKEN_PROVIDER_FAILED', 'the access token provider failed')
  }
  throwIfAborted(signal)
  return validateToken(token, 'token')
}

function requestHeaders(request, route) {
  const headers = { ...request.headers, authorization: `Bearer ${route.token}` }
  if (route.serviceId) {
    headers['x-service-id'] = route.serviceId
    headers['x-exit-node-id'] = route.exitNodeId
    if (route.exitNodeGroupId) {
      delete headers['x-exit-node-id']
      headers['x-exit-node-group-id'] = route.exitNodeGroupId
    }
  }
  if (request.workloadToken !== undefined) {
    headers['x-authorization'] = `Bearer ${request.workloadToken}`
  }
  if (request.body && request.body.length > 0) headers['content-length'] = String(request.body.length)
  return headers
}

function cloneResponseHeaders(headers) {
  const result = Object.create(null)
  for (const [name, value] of Object.entries(headers)) {
    if (Array.isArray(value)) result[name] = value.slice()
    else if (value !== undefined) result[name] = value
  }
  return result
}

function exchange(config, request, route, slot) {
  return new Promise((resolve, reject) => {
    let settled = false
    let dispatched = false
    let timer
    let requestObject

    const finish = (error, result) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      if (requestObject && request.signal) request.signal.removeEventListener('abort', abort)
      if (error) reject(error)
      else resolve(result)
    }

    const fail = (code, message, uncertain = dispatched) => {
      finish(new RelayClientError(code, message, { uncertain }))
    }

    // Destruction may synchronously emit 'aborted' on an incoming body.
    // Settle with the original cause before any transport cleanup.
    const abort = () => {
      if (settled) return
      finish(aborted(dispatched))
      requestObject?.destroy()
    }

    const timeout = () => {
      if (settled) return
      fail('TIMEOUT', 'the relay request exceeded its deadline')
      requestObject?.destroy()
    }

    const options = {
      protocol: 'https:',
      hostname: config.hostname,
      port: config.port,
      method: request.method,
      path: request.path,
      headers: requestHeaders(request, route),
      agent: slot?.agent ?? false,
      rejectUnauthorized: true,
      minVersion: 'TLSv1.3',
      ...(config.requireHybrid ? { ecdhCurve: 'X25519MLKEM768' } : {}),
    }
    if (config.ca !== undefined) options.ca = config.ca
    if (net.isIP(config.hostname) === 0) options.servername = config.hostname

    try {
      requestObject = https.request(options, (response) => {
        const declared = response.headers['content-length']
        if (declared !== undefined && /^\d+$/.test(String(declared)) && Number(declared) > MAX_RESPONSE_BODY_BYTES) {
          fail('RESPONSE_TOO_LARGE', 'the relay response exceeded the bounded response limit', true)
          response.destroy()
          return
        }
        const chunks = []
        let length = 0
        response.on('data', (chunk) => {
          if (settled) return
          length += chunk.length
          if (length > MAX_RESPONSE_BODY_BYTES) {
            fail('RESPONSE_TOO_LARGE', 'the relay response exceeded the bounded response limit', true)
            response.destroy()
            return
          }
          // Keep a whole incoming buffer only until final assembly. Copy
          // slices so a small piece cannot pin a much larger allocation.
          chunks.push(chunk.length === chunk.buffer.byteLength ? chunk : Buffer.from(chunk))
        })
        response.on('aborted', () => fail('NETWORK_ERROR', 'the relay response ended unexpectedly', true))
        response.on('error', () => fail('NETWORK_ERROR', 'the relay response ended unexpectedly', true))
        response.on('end', () => {
          if (settled) return
          resolveResponse(response, chunks, length, finish)
        })
      })
      if (slot) slot.request = requestObject
      requestObject.on('error', () => fail('NETWORK_ERROR', 'the relay request failed'))
      requestObject.setTimeout(config.timeoutMs, timeout)
      if (request.signal) {
        if (request.signal.aborted) {
          abort()
          return
        }
        request.signal.addEventListener('abort', abort, { once: true })
      }
      timer = setTimeout(timeout, config.timeoutMs)
      dispatched = true
      requestObject.end(request.body || undefined)
    } catch {
      fail('NETWORK_ERROR', 'the relay request failed', dispatched)
      requestObject?.destroy()
    }
  })
}

function resolveResponse(response, chunks, length, finish) {
  finish(null, {
    status: response.statusCode || 0,
    headers: cloneResponseHeaders(response.headers),
    body: Buffer.concat(chunks, length),
  })
}

async function callProxy(config, input, slot) {
  const request = normalizeProxyRequest(input)
  const token = await accessToken(config.provider, request.signal)
  return exchange(config, request, {
    serviceId: request.serviceId,
    exitNodeId: request.exitNodeId,
    exitNodeGroupId: request.exitNodeGroupId,
    token,
  }, slot)
}

async function callService(config, scope, input, fixedPath) {
  const request = normalizeServiceRequest(input, fixedPath)
  const token = await accessToken(config.provider, request.signal)
  return exchange(config, request, { token })
}

function clientConfig(client) {
  const config = CLIENT_CONFIG.get(client)
  if (!config) throw new TypeError('client must be created by createRelayClient')
  return config
}

// A separate agent per pool keeps sockets scoped to one fixed origin and trust
// configuration. Only the connection is reused. Every call authenticates afresh.
function createRelayCallPool(client, maxConnections) {
  const config = clientConfig(client)
  if (!Number.isInteger(maxConnections) || maxConnections < 1 || maxConnections > 16) {
    throw invalidConfig('maxConnections must be an integer from 1 to 16')
  }
  const agent = new https.Agent({
    keepAlive: true,
    maxSockets: maxConnections,
    maxTotalSockets: maxConnections,
    maxFreeSockets: maxConnections,
    maxCachedSessions: 0,
    timeout: config.timeoutMs,
  })
  let active = 0
  let closed = false

  function release() {
    active--
    if (closed && active === 0) agent.destroy()
  }

  async function call(input) {
    if (closed) throw new RelayClientError('POOL_CLOSED', 'the relay call pool is closed')
    if (active >= maxConnections) throw new RelayClientError('POOL_BUSY', 'the relay call pool is full')
    active++
    const slot = { agent }
    try {
      return await callProxy(config, input, slot)
    } finally {
      // A cancelled request can still be waiting for the agent to assign a
      // socket. Keep it charged until Node removes it from the pending queue.
      const request = slot.request
      if (request && !request.socket && !request.closed) request.once('close', release)
      else release()
    }
  }

  function close() {
    if (closed) return
    closed = true
    if (active === 0) agent.destroy()
  }

  return Object.freeze({ call, close })
}

function exactEndpointUrl(config, path) {
  return `${config.origin}${path}`
}

function makeScopedFetch(endpoint, request) {
  return async function scopedFetch(input, init = {}) {
    let inputUrl
    if (typeof input === 'string' || input instanceof URL) inputUrl = String(input)
    else if (input && typeof input.url === 'string') inputUrl = input.url
    else throw invalidRequest('endpoint fetch input must be a URL')
    let url
    try {
      url = new URL(inputUrl)
    } catch {
      throw invalidRequest('endpoint fetch input must be a URL')
    }
    if (url.origin !== endpoint.origin || url.pathname !== endpoint.pathname || url.hash) {
      throw invalidRequest('endpoint fetch cannot cross its fixed origin or path')
    }
    const options = { ...init }
    if (input && typeof input === 'object' && !(typeof input === 'string') && !(input instanceof URL)) {
      if (options.method === undefined && typeof input.method === 'string') options.method = input.method
      if (options.headers === undefined && input.headers) options.headers = input.headers
      if (options.body === undefined && typeof input.arrayBuffer === 'function') {
        options.body = Buffer.from(await input.arrayBuffer())
      }
      if (options.signal === undefined && input.signal) options.signal = input.signal
    }
    const response = await request({
      ...options,
      path: `${endpoint.pathname}${url.search}`,
    })
    if (typeof Response !== 'function') throw new RelayClientError('FETCH_UNAVAILABLE', 'the Node Response API is unavailable')
    const responseHeaders = new Headers()
    for (const [name, value] of Object.entries(response.headers)) {
      if (Array.isArray(value)) {
        for (const item of value) responseHeaders.append(name, item)
      } else responseHeaders.set(name, value)
    }
    return new Response(response.body, { status: response.status, headers: responseHeaders })
  }
}

function serviceScope(client, options) {
  if (options === null || typeof options !== 'object') throw invalidConfig('endpoint options must be an object')
  const config = clientConfig(client)
  return {
    config,
    deviceId: validateUuid(options.deviceId, 'deviceId'),
    serviceId: validateUuid(options.serviceId, 'serviceId'),
  }
}

function endpoint(client, options, kind, suffix) {
  const scope = serviceScope(client, options)
  const pathname = `/v1/devices/${scope.deviceId}/services/${scope.serviceId}/${suffix}`
  const url = exactEndpointUrl(scope.config, pathname)
  const request = (input = {}) => callService(scope.config, scope, input, pathname)
  const result = {
    kind,
    origin: scope.config.origin,
    pathname,
    url,
    request,
  }
  result.fetch = makeScopedFetch({ origin: scope.config.origin, pathname }, request)
  return Object.freeze(result)
}

function createRelayClient(options) {
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw invalidConfig('options must be an object')
  }
  const origin = validateOrigin(options.origin)
  if (options.requireHybrid !== undefined && typeof options.requireHybrid !== 'boolean') {
    throw invalidConfig('requireHybrid must be a boolean')
  }
  const provider = validateProvider(options.token)
  const config = {
    ...origin,
    ca: copyCa(options.ca),
    requireHybrid: options.requireHybrid === true,
    timeoutMs: validateTimeout(options.timeoutMs),
    provider,
  }
  const client = {
    call: (input) => callProxy(config, input),
    acp: (scope) => createAcpEndpoint(client, scope),
    computer: (scope) => createComputerEndpoint(client, scope),
    mcp: (scope) => createMcpEndpoint(client, scope),
    filesystem: (scope) => createFilesystemEndpoint(client, scope),
  }
  CLIENT_CONFIG.set(client, config)
  return Object.freeze(client)
}

function createAcpEndpoint(client, options) {
  return endpoint(client, options, 'acp', 'http/acp')
}

function createComputerEndpoint(client, options) {
  return endpoint(client, options, 'computer', 'http/computer')
}

function createMcpEndpoint(client, options) {
  if (options === null || typeof options !== 'object' || typeof options.path !== 'string') {
    throw invalidConfig('MCP endpoint requires the exported HTTP path')
  }
  const suffix = `http${validatePath(options.path, 'MCP endpoint path')}`
  return endpoint(client, options, 'mcp', suffix)
}

function createFilesystemEndpoint(client, options) {
  const result = endpoint(client, options, 'filesystem', 'fs')
  const webSocketUrl = result.url.replace(/^https:/, 'wss:')
  const discover = async (input = {}) => {
    const response = await result.request({ ...input, method: 'GET', path: result.pathname })
    let descriptor
    try {
      descriptor = JSON.parse(response.body.toString('utf8'))
    } catch {
      throw new RelayClientError('PROTOCOL_ERROR', 'the filesystem descriptor was not valid JSON')
    }
    return { ...response, descriptor }
  }
  return Object.freeze({ ...result, webSocketUrl, discover })
}

module.exports = {
  MAX_REQUEST_BODY_BYTES,
  MAX_RESPONSE_BODY_BYTES,
  RelayClientError,
  createRelayClient,
  createRelayCallPool,
  createAcpEndpoint,
  createComputerEndpoint,
  createMcpEndpoint,
  createFilesystemEndpoint,
}
