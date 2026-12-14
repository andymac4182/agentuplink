'use strict'

const crypto = require('node:crypto')
const { test } = require('node:test')
const assert = require('node:assert/strict')

const {
  ConsumerAuthConfigError,
  ConsumerAuthUnavailableError,
  DEFAULT_TOKEN_LIFETIME_SECONDS,
  MAX_TOKEN_LIFETIME_SECONDS,
  createConsumerAuth,
} = require('./consumer-auth')

const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })
const issuer = 'https://app.example.test/'
const audience = 'agentuplink'
const kid = 'host-app-1'
const principal = {
  sub: 'alice',
  tenant_id: 'tenant-a',
  scope: 'echo:invoke fs:connect http:invoke',
}

const request = (headers = {}, fields = {}) => ({
  headers,
  destroyed: false,
  ...fields,
})

const testAbortSignal = () => {
  let aborted = false
  const listeners = new Set()
  return {
    get aborted() { return aborted },
    get listenerCount() { return listeners.size },
    addEventListener(type, listener) {
      if (type === 'abort') listeners.add(listener)
    },
    removeEventListener(type, listener) {
      if (type === 'abort') listeners.delete(listener)
    },
    abort() {
      if (aborted) return
      aborted = true
      for (const listener of [...listeners]) listener()
    },
  }
}

const makeAuth = (overrides = {}) =>
  createConsumerAuth({
    issuer,
    audience,
    kid,
    privateKey,
    login: async () => principal,
    ...overrides,
  })

const decodeToken = (authorization) => {
  assert.match(authorization, /^Bearer [^.]+\.[^.]+\.[^.]+$/u)
  const token = authorization.slice('Bearer '.length)
  const [encodedHeader, encodedClaims, encodedSignature] = token.split('.')
  const header = JSON.parse(Buffer.from(encodedHeader, 'base64url').toString('utf8'))
  const claims = JSON.parse(Buffer.from(encodedClaims, 'base64url').toString('utf8'))
  const valid = crypto.verify(
    'RSA-SHA256',
    Buffer.from(`${encodedHeader}.${encodedClaims}`),
    publicKey,
    Buffer.from(encodedSignature, 'base64url'),
  )
  return { header, claims, valid }
}

test('validates issuer, audience, key id and RSA signing key before serving requests', () => {
  for (const [field, value] of [
    ['issuer', ''],
    ['audience', []],
    ['kid', ''],
  ]) {
    assert.throws(
      () => makeAuth({ [field]: value }),
      (error) => error instanceof ConsumerAuthConfigError && error.code === 'INVALID_CONFIG',
    )
  }
  assert.throws(
    () => makeAuth({ privateKey: publicKey }),
    (error) => error instanceof ConsumerAuthConfigError && error.code === 'INVALID_CONFIG',
  )
  assert.throws(
    () => makeAuth({ lifetimeSeconds: MAX_TOKEN_LIFETIME_SECONDS + 1 }),
    (error) => error instanceof ConsumerAuthConfigError && error.code === 'INVALID_CONFIG',
  )
})

test('requires a host verifier unless DEMO_USERS is explicitly configured', () => {
  assert.throws(
    () => createConsumerAuth({ issuer, audience, kid, privateKey, demoUsers: null }),
    (error) => error instanceof ConsumerAuthConfigError && error.code === 'INVALID_CONFIG',
  )

  const auth = createConsumerAuth({
    issuer,
    audience,
    kid,
    privateKey,
    demoUsers: { alice: principal },
  })
  return auth.forRequest(request({ 'x-demo-user': 'alice' })).then((result) => {
    assert.ok(result)
    assert.equal(result.principal.sub, 'alice')
  })
})

test('x-demo-user is ignored when a host verifier is configured', async () => {
  let calls = 0
  const auth = makeAuth({
    demoUsers: { alice: { ...principal, sub: 'demo-alice' } },
    login: async () => {
      calls += 1
      return { ...principal, sub: 'verified-alice' }
    },
  })
  const result = await auth.forRequest(request({ 'x-demo-user': 'alice' }))
  assert.equal(calls, 1)
  assert.equal(result.principal.sub, 'verified-alice')
})

test('runs asynchronous host login and returns fresh per-operation RS256 options', async () => {
  let calls = 0
  const auth = makeAuth({
    login: async (req, context) => {
      calls += 1
      assert.equal(req.headers.authorization, 'Bearer host-session')
      assert.ok(context.signal)
      return principal
    },
    lifetimeSeconds: 120,
  })
  const req = request({ authorization: 'Bearer host-session', cookie: 'session=secret', 'x-demo-user': 'alice' })
  const first = await auth.forRequest(req, { scope: 'echo:invoke' })
  const second = await auth.forRequest(req, { scope: 'echo:invoke' })
  assert.equal(calls, 2)
  assert.ok(first)
  assert.ok(second)
  assert.notEqual(first.options.headers.authorization, second.options.headers.authorization)
  assert.equal(first.scope, 'echo:invoke')
  assert.equal(first.relayOptions, first.options)
  assert.equal(first.lifetimeSeconds, first.expiresAt - decodeToken(first.options.headers.authorization).claims.iat)
  const token = decodeToken(first.options.headers.authorization)
  assert.equal(token.valid, true)
  assert.deepEqual(token.header, { alg: 'RS256', typ: 'JWT', kid })
  assert.equal(token.claims.iss, issuer)
  assert.equal(token.claims.aud, audience)
  assert.equal(token.claims.sub, 'alice')
  assert.equal(token.claims.tenant_id, 'tenant-a')
  assert.equal(token.claims.scope, 'echo:invoke')
  assert.equal(typeof token.claims.jti, 'string')
  assert.deepEqual(first.options.removeHeaders, [
    'authorization',
    'cookie',
    'proxy-authorization',
    'x-api-key',
    'x-auth-token',
    'x-demo-user',
    'x-stub-user',
  ])
  assert.equal(JSON.stringify(first.options).includes('host-session'), false)
  assert.equal(JSON.stringify(first.options).includes('session=secret'), false)
})

test('operation scope can narrow but never widen the verified host scope', async () => {
  const auth = makeAuth()
  const req = request()
  const narrow = await auth.forRequest(req, { scope: ['fs:connect', 'fs:connect'] })
  assert.ok(narrow)
  assert.equal(narrow.scope, 'fs:connect')
  const refused = await auth.forRequestDetailed(req, { scope: 'admin:all' })
  assert.deepEqual(refused, { ok: false, code: 'INSUFFICIENT_SCOPE', status: 403, retryable: false })
  const empty = await auth.forRequestDetailed(req, { scope: '' })
  assert.equal(empty.code, 'INVALID_OPERATION')
})

test('bounds the token lifetime and caps it by the host session expiry', async () => {
  const now = Math.floor(Date.now() / 1_000)
  const auth = makeAuth({ lifetimeSeconds: 240 })
  const result = await auth.forRequest(request(), {
    scope: 'echo:invoke',
    lifetimeSeconds: MAX_TOKEN_LIFETIME_SECONDS,
    hostExpiresAt: now + 7,
  })
  assert.ok(result)
  assert.ok(result.expiresAt <= now + 7)
  assert.equal(result.expiresAt, result.hostExpiresAt)
  assert.equal(result.lifetimeSeconds, result.expiresAt - decodeToken(result.options.headers.authorization).claims.iat)
  assert.ok(result.refreshAt < result.expiresAt)

  const principalExpiringSoon = { ...principal, hostExpiresAt: now + 4 }
  const capped = makeAuth({ login: async () => principalExpiringSoon })
  const cappedResult = await capped.forRequest(request(), { hostExpiresAt: now + 100 })
  assert.ok(cappedResult)
  assert.ok(cappedResult.expiresAt <= now + 4)

  const expired = await auth.forRequestDetailed(request(), { hostExpiresAt: now - 1 })
  assert.deepEqual(expired, { ok: false, code: 'HOST_SESSION_EXPIRED', status: 401, retryable: false })
})

test('exposes an early refresh point without automatic reconnect or indefinite lifetime', async () => {
  const auth = makeAuth({ lifetimeSeconds: DEFAULT_TOKEN_LIFETIME_SECONDS })
  const result = await auth.forRequest(request(), { scope: 'echo:invoke' })
  assert.ok(result)
  assert.equal(result.lifetimeSeconds, DEFAULT_TOKEN_LIFETIME_SECONDS)
  assert.equal(result.refreshAt, result.expiresAt - 30)
  assert.equal(Object.hasOwn(result, 'reconnect'), false)
  assert.ok(Number.isFinite(result.expiresAt))
})

test('verified host injection is explicit and bound to the request', async () => {
  const auth = makeAuth({ login: async () => { throw new Error('login should not run') } })
  const req = request()
  const marker = auth.injectVerifiedHost(req, principal)
  assert.ok(marker)
  const result = await auth.forRequest(req, { verifiedPrincipal: marker, scope: 'echo:invoke' })
  assert.ok(result)
  assert.equal(result.principal.sub, principal.sub)

  const otherRequest = request()
  const wrongRequest = await auth.forRequestDetailed(otherRequest, { verifiedPrincipal: marker })
  assert.equal(wrongRequest.code, 'INVALID_VERIFIED_PRINCIPAL')
  const rawInjection = await auth.forRequestDetailed(req, { verifiedPrincipal: { principal } })
  assert.equal(rawInjection.code, 'INVALID_VERIFIED_PRINCIPAL')
})

test('request-bound verified injection preserves the same scope and expiry rules', async () => {
  const auth = makeAuth({ lifetimeSeconds: 30 })
  const req = request()
  const marker = auth.injectVerifiedHost(req, principal)
  const result = await auth.forRequest(req, { verifiedPrincipal: marker, scope: 'http:invoke' })
  assert.ok(result)
  assert.equal(result.scope, 'http:invoke')
  assert.match(result.options.headers.authorization, /^Bearer /u)
  const refused = await auth.forRequestDetailed(req, { verifiedPrincipal: marker, scope: 'not-granted' })
  assert.equal(refused.code, 'INSUFFICIENT_SCOPE')
})

test('refuses closed requests, invalid host sessions and unsafe operation settings without secrets', async () => {
  const auth = makeAuth()
  const closed = await auth.forRequestDetailed(request({}, { destroyed: true }))
  assert.equal(closed.code, 'REQUEST_CLOSED')
  const invalidExpiry = await auth.forRequestDetailed(request(), { hostExpiresAt: Infinity })
  assert.equal(invalidExpiry.code, 'INVALID_OPERATION')
  const unsafe = await auth.forRequestDetailed(request(), { lifetimeSeconds: Number.POSITIVE_INFINITY })
  assert.equal(unsafe.code, 'INVALID_OPERATION')
  const hostExpired = await makeAuth({ login: async () => ({ ...principal, hostExpiresAt: Infinity }) }).forRequestDetailed(request())
  assert.equal(hostExpired.code, 'UNAUTHENTICATED')
  const refused = await auth.forRequestDetailed(request(), { lifetimeSeconds: Number.POSITIVE_INFINITY })
  assert.equal(refused.ok, false)
  assert.equal(JSON.stringify(refused).includes('Infinity'), false)
})

test('an already-aborted signal refuses before login and does not mint', async () => {
  const controller = new AbortController()
  controller.abort()
  let calls = 0
  const auth = makeAuth({
    login: async () => {
      calls += 1
      return principal
    },
  })
  const req = request()
  const detailed = await auth.forRequestDetailed(req, { signal: controller.signal })
  assert.deepEqual(detailed, { ok: false, code: 'REQUEST_CLOSED', status: 499, retryable: false })
  assert.equal(await auth.forRequest(req, { signal: controller.signal }), null)
  assert.equal(calls, 0)
})

test('outer cancellation aborts a stalled provider, cleans up and cannot mint late', async () => {
  const outer = testAbortSignal()
  let providerSignal
  let release
  let calls = 0
  const auth = makeAuth({
    login: async (_request, { signal }) => {
      calls += 1
      providerSignal = signal
      return new Promise((resolve) => { release = resolve })
    },
  })
  const pending = auth.forRequestDetailed(request(), { signal: outer })
  await new Promise((resolve) => setImmediate(resolve))
  assert.equal(calls, 1)
  assert.equal(outer.listenerCount, 1)

  outer.abort()
  const timeout = Symbol('auth cancellation timeout')
  const result = await Promise.race([
    pending,
    new Promise((resolve) => setTimeout(() => resolve(timeout), 100)),
  ])
  assert.notEqual(result, timeout)
  assert.deepEqual(result, { ok: false, code: 'REQUEST_CLOSED', status: 499, retryable: false })
  assert.equal(providerSignal.aborted, true)
  assert.equal(outer.listenerCount, 0)

  // A provider that ignores its aborted signal may still settle later, but it
  // must not be able to mint a token after the caller has gone away.
  release(principal)
  await new Promise((resolve) => setImmediate(resolve))
})

test('cancellation observed while validating operation fields prevents signing', async () => {
  const outer = new AbortController()
  const auth = makeAuth({ login: async () => { throw new Error('login should not run') } })
  const req = request()
  const marker = auth.injectVerifiedHost(req, principal)
  const operation = {
    signal: outer.signal,
    verifiedPrincipal: marker,
    get scope() {
      outer.abort()
      return 'echo:invoke'
    },
  }
  const result = await auth.forRequestDetailed(req, operation)
  assert.deepEqual(result, { ok: false, code: 'REQUEST_CLOSED', status: 499, retryable: false })
})

test('bounds and aborts a slow host login', async () => {
  let aborted = false
  const auth = makeAuth({
    loginTimeoutMs: 10,
    login: async (_request, { signal }) => {
      await new Promise((resolve) => setTimeout(resolve, 100))
      aborted = signal.aborted
      return principal
    },
  })
  const started = Date.now()
  const result = await auth.forRequestDetailed(request())
  assert.equal(result.code, 'AUTHENTICATION_UNAVAILABLE')
  assert.equal(result.status, 503)
  assert.ok(Date.now() - started < 80)
  await new Promise((resolve) => setTimeout(resolve, 110))
  assert.equal(aborted, true)
})

test('forRequest surfaces only a typed safe 503 for host-login outages', async () => {
  const auth = makeAuth({
    login: async () => {
      throw new Error('cookie-secret-must-not-escape')
    },
  })
  await assert.rejects(
    () => auth.forRequest(request({ cookie: 'cookie-secret-must-not-escape' })),
    (error) => {
      assert.ok(error instanceof ConsumerAuthUnavailableError)
      assert.equal(error.code, 'HOST_AUTH_UNAVAILABLE')
      assert.equal(error.status, 503)
      assert.doesNotMatch(error.message, /cookie-secret/)
      return true
    },
  )
})
