'use strict'

// Consumer authentication for the embedded Node samples.
//
// The relay does not know the host application's login.  The host verifies its
// own session (or supplies a request-bound principal that it has already
// verified), and this module mints one short-lived RS256 token for the one
// operation being handed to the relay.  The returned relay options replace
// the caller's credentials; changing req.headers in the host is not enough
// because the native bridge reads the raw request head.

const crypto = require('node:crypto')
const fs = require('node:fs')

const DEFAULT_TOKEN_LIFETIME_SECONDS = 60
const MAX_TOKEN_LIFETIME_SECONDS = 300
const DEFAULT_LOGIN_TIMEOUT_MS = 2_000
const MAX_LOGIN_TIMEOUT_MS = 30_000
const DEFAULT_REFRESH_LEAD_SECONDS = 30

// These are credentials or demo selectors belonging to the host.  The relay's
// authorization header is installed after removal, so the caller's bearer is
// never forwarded.  Applications with another credential header can add it
// through credentialHeaders at construction time.
const DEFAULT_CREDENTIAL_HEADERS = Object.freeze([
  'authorization',
  'cookie',
  'proxy-authorization',
  'x-api-key',
  'x-auth-token',
  'x-demo-user',
  'x-stub-user',
])

const VERIFIED_PRINCIPAL = Symbol('verified consumer principal')
const LOGIN_UNAVAILABLE = Symbol('consumer login unavailable')
const LOGIN_CANCELLED = Symbol('consumer login cancelled')

class ConsumerAuthConfigError extends TypeError {
  constructor(message) {
    super(message)
    this.name = 'ConsumerAuthConfigError'
    this.code = 'INVALID_CONFIG'
  }
}

class ConsumerAuthUnavailableError extends Error {
  constructor(code = 'HOST_AUTH_UNAVAILABLE') {
    super('consumer authentication is unavailable')
    this.name = 'ConsumerAuthUnavailableError'
    this.code = code
    this.status = 503
    this.retryable = true
  }
}

// A refusal intentionally carries only a stable code and public status.  In
// particular, it never carries a bearer, cookie, host-login error or claim
// value.  `forRequest()` returns null for ordinary refusals; the detailed form
// is available to a host that needs to choose 401 vs 503.
const refusal = (code, status = 401, retryable = false) =>
  Object.freeze({ ok: false, code, status, retryable })

const isObject = (value) => value !== null && typeof value === 'object'

const isAbortSignal = (value) => value === undefined || (
  isObject(value)
  && typeof value.aborted === 'boolean'
  && typeof value.addEventListener === 'function'
  && typeof value.removeEventListener === 'function'
)

const safeString = (value, field, { required = true, max = 512 } = {}) => {
  if (typeof value !== 'string') {
    if (!required && value === undefined) return undefined
    throw new ConsumerAuthConfigError(`${field} must be a string`)
  }
  if (value.length === 0 && required) throw new ConsumerAuthConfigError(`${field} is required`)
  if (value.length > max) throw new ConsumerAuthConfigError(`${field} is too long`)
  if (/[\r\n\0]/u.test(value)) throw new ConsumerAuthConfigError(`${field} contains invalid characters`)
  return value
}

const safeHeaderName = (value) => {
  const name = String(value).toLowerCase()
  if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/u.test(name)) {
    throw new ConsumerAuthConfigError('credentialHeaders contains an invalid header name')
  }
  return name
}

const parseScopes = (value, field = 'scope', { required = true } = {}) => {
  let values
  if (typeof value === 'string') values = value.trim().split(/\s+/u).filter(Boolean)
  else if (Array.isArray(value)) values = value
  else if (!required && value === undefined) return []
  else throw new ConsumerAuthConfigError(`${field} must be a space-separated string or an array`)

  const seen = new Set()
  const scopes = []
  for (const scope of values) {
    if (typeof scope !== 'string' || scope.length === 0 || scope.length > 256 || /[\s\r\n\0]/u.test(scope)) {
      throw new ConsumerAuthConfigError(`${field} contains an invalid scope`)
    }
    if (!seen.has(scope)) {
      seen.add(scope)
      scopes.push(scope)
    }
  }
  if (required && scopes.length === 0) throw new ConsumerAuthConfigError(`${field} is required`)
  return scopes
}

const parseAudience = (value) => {
  const values = Array.isArray(value) ? value : [value]
  if (values.length === 0) throw new ConsumerAuthConfigError('audience is required')
  const audience = values.map((item) => safeString(item, 'audience', { max: 512 }))
  if (new Set(audience).size !== audience.length) throw new ConsumerAuthConfigError('audience contains duplicates')
  return audience
}

const parsePositiveInteger = (value, field, min, max) => {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    throw new ConsumerAuthConfigError(`${field} must be an integer between ${min} and ${max}`)
  }
  return value
}

const parseLifetime = (value, field = 'lifetimeSeconds') => parsePositiveInteger(value, field, 1, MAX_TOKEN_LIFETIME_SECONDS)

const parseLoginTimeout = (value) => parsePositiveInteger(value, 'loginTimeoutMs', 1, MAX_LOGIN_TIMEOUT_MS)

const parseDemoUsers = (value) => {
  if (value === undefined || value === null) return null
  let parsed = value
  if (typeof value === 'string') {
    if (value.length === 0) throw new ConsumerAuthConfigError('DEMO_USERS must not be empty')
    try {
      parsed = JSON.parse(value)
    } catch {
      throw new ConsumerAuthConfigError('DEMO_USERS is not valid JSON')
    }
  }
  if (!isObject(parsed) || Array.isArray(parsed)) throw new ConsumerAuthConfigError('DEMO_USERS must be a JSON object')

  const users = Object.create(null)
  for (const [name, principal] of Object.entries(parsed)) {
    if (!name || name.length > 256 || /[\r\n\0]/u.test(name)) {
      throw new ConsumerAuthConfigError('DEMO_USERS contains an invalid user name')
    }
    users[name] = normalizePrincipal(principal, `DEMO_USERS.${name}`)
  }
  return Object.freeze(users)
}

const readPrivateKey = (options) => {
  let key = options.privateKey ?? options.privateKeyPem
  if (key === undefined && options.privateKeyPath !== undefined) {
    if (typeof options.privateKeyPath !== 'string' || options.privateKeyPath.length === 0) {
      throw new ConsumerAuthConfigError('privateKeyPath must be a non-empty string')
    }
    try {
      key = fs.readFileSync(options.privateKeyPath)
    } catch {
      throw new ConsumerAuthConfigError('consumer private key could not be read')
    }
  }
  if (key === undefined) throw new ConsumerAuthConfigError('privateKeyPath or privateKey is required')

  let keyObject
  try {
    if (key instanceof crypto.KeyObject) keyObject = key
    else {
      const keyOptions = { key }
      if (options.privateKeyPassphrase !== undefined) keyOptions.passphrase = options.privateKeyPassphrase
      keyObject = crypto.createPrivateKey(keyOptions)
    }
  } catch {
    throw new ConsumerAuthConfigError('consumer private key is invalid')
  }

  const details = keyObject.asymmetricKeyDetails || {}
  if (keyObject.type !== 'private' || keyObject.asymmetricKeyType !== 'rsa') {
    throw new ConsumerAuthConfigError('consumer private key must be RSA')
  }
  if (!Number.isInteger(details.modulusLength) || details.modulusLength < 2048 || details.modulusLength > 4096) {
    throw new ConsumerAuthConfigError('consumer RSA key must be 2048 to 4096 bits')
  }
  if (details.publicExponent !== undefined) {
    const exponent = typeof details.publicExponent === 'bigint' ? details.publicExponent : BigInt(details.publicExponent)
    if (exponent < 3n || exponent % 2n === 0n) throw new ConsumerAuthConfigError('consumer RSA key has an invalid public exponent')
  }
  return keyObject
}

const normalizeHostExpiry = (value, field = 'hostExpiresAt') => {
  if (value === undefined || value === null) return undefined
  let seconds = value
  if (value instanceof Date) seconds = value.getTime() / 1_000
  if (typeof seconds !== 'number' || !Number.isFinite(seconds) || seconds <= 0) {
    throw new ConsumerAuthConfigError(`${field} must be a finite Unix timestamp in seconds`)
  }
  return seconds
}

const unwrapPrincipal = (value) => {
  if (!isObject(value)) return value
  // Permit a host verifier to return { principal, expiresAt } without making
  // it necessary to duplicate the expiry field inside the principal.
  if (isObject(value.principal) && value.sub === undefined) {
    const nested = { ...value.principal }
    if (nested.hostExpiresAt === undefined && value.hostExpiresAt !== undefined) nested.hostExpiresAt = value.hostExpiresAt
    if (nested.expiresAt === undefined && value.expiresAt !== undefined) nested.expiresAt = value.expiresAt
    return nested
  }
  return value
}

const normalizePrincipal = (value, field = 'principal') => {
  const principal = unwrapPrincipal(value)
  if (!isObject(principal)) throw new ConsumerAuthConfigError(`${field} must be an object`)
  const sub = safeString(principal.sub, `${field}.sub`, { max: 512 })
  const scopes = parseScopes(principal.scope ?? principal.scopes, `${field}.scope`)
  const tenantId = principal.tenant_id
  if (tenantId !== undefined) safeString(tenantId, `${field}.tenant_id`, { max: 128 })
  const hostExpiresAt = normalizeHostExpiry(principal.hostExpiresAt ?? principal.expiresAt, `${field}.hostExpiresAt`)
  // Copy only the claims the relay needs.  A host verifier cannot smuggle
  // request-selected claims into a token through an arbitrary object.
  return Object.freeze({
    sub,
    scope: scopes.join(' '),
    scopes: Object.freeze(scopes),
    ...(tenantId === undefined ? {} : { tenant_id: tenantId }),
    ...(hostExpiresAt === undefined ? {} : { hostExpiresAt }),
  })
}

const requestIsClosed = (request) => Boolean(request && (request.destroyed || request.complete === false && request.socket && request.socket.destroyed))

const base64url = (value) => Buffer.from(value).toString('base64url')

const freezeRelayOptions = (token, credentialHeaders) =>
  Object.freeze({
    headers: Object.freeze({ authorization: `Bearer ${token}` }),
    removeHeaders: Object.freeze([...credentialHeaders]),
  })

const clampRefreshLead = (lifetime, requested) => {
  const lead = requested === undefined ? DEFAULT_REFRESH_LEAD_SECONDS : requested
  if (typeof lead !== 'number' || !Number.isInteger(lead) || lead < 0 || lead > MAX_TOKEN_LIFETIME_SECONDS) return null
  return Math.min(lead, Math.max(0, lifetime - 1), Math.floor(lifetime / 2))
}

class ConsumerAuth {
  constructor(config) {
    this.issuer = config.issuer
    this.audience = Object.freeze([...config.audience])
    this.kid = config.kid
    this.privateKey = config.privateKey
    this.lifetimeSeconds = config.lifetimeSeconds
    this.loginTimeoutMs = config.loginTimeoutMs
    this.refreshLeadSeconds = config.refreshLeadSeconds
    this.credentialHeaders = Object.freeze([...config.credentialHeaders])
    this.demoUsers = config.demoUsers
    this.loginProvider = config.loginProvider
    Object.freeze(this)
  }

  /**
   * Return a request-bound marker for a principal verified by host middleware.
   * Raw principal objects are not accepted through the injection path, which
   * makes accidental trust of a caller-supplied object visible at the call
   * site.  The marker must be used with the same request object.
   */
  injectVerifiedHost(request, principal) {
    if (!isObject(request)) throw new ConsumerAuthConfigError('request is required for verified host injection')
    let normalized
    try {
      normalized = normalizePrincipal(principal)
    } catch {
      return null
    }
    const marker = {}
    Object.defineProperties(marker, {
      [VERIFIED_PRINCIPAL]: { value: this },
      request: { value: request },
      principal: { value: normalized },
    })
    return Object.freeze(marker)
  }

  async #runLogin(request, context = {}) {
    if (requestIsClosed(request)) return null
    const outerSignal = context.signal
    if (outerSignal?.aborted) return LOGIN_CANCELLED
    if (this.loginProvider) {
      const controller = new AbortController()
      let timer
      let onAbort
      let resolveCancelled
      const cancellation = new Promise((resolve) => {
        resolveCancelled = resolve
      })
      try {
        onAbort = () => {
          controller.abort()
          resolveCancelled(LOGIN_CANCELLED)
        }
        outerSignal?.addEventListener('abort', onAbort, { once: true })
        if (outerSignal?.aborted) onAbort()

        const promise = Promise.resolve().then(() => {
          // The outer signal can be aborted between the first check above and
          // this microtask. Do not invoke a provider after that cancellation.
          if (outerSignal?.aborted) return LOGIN_CANCELLED
          return this.loginProvider(request, { ...context, signal: controller.signal })
        })
          .then((value) => value, () => LOGIN_UNAVAILABLE)
        const timeout = new Promise((resolve) => {
          timer = setTimeout(() => {
            controller.abort()
            resolve(LOGIN_UNAVAILABLE)
          }, this.loginTimeoutMs)
          timer.unref?.()
        })
        const pending = [promise, timeout]
        if (outerSignal) pending.push(cancellation)
        const value = await Promise.race(pending)
        if (value === LOGIN_CANCELLED || outerSignal?.aborted) return LOGIN_CANCELLED
        if (value === LOGIN_UNAVAILABLE) return LOGIN_UNAVAILABLE
        if (value === null || value === undefined || requestIsClosed(request)) return null
        try {
          return normalizePrincipal(value)
        } catch {
          return null
        }
      } catch {
        return LOGIN_UNAVAILABLE
      } finally {
        clearTimeout(timer)
        if (outerSignal && onAbort) outerSignal.removeEventListener('abort', onAbort)
      }
    }

    // The demo path exists only when DEMO_USERS was explicitly configured.
    // It is never a fallback when a real host login provider is installed.
    if (outerSignal?.aborted) return LOGIN_CANCELLED
    const name = request && request.headers && request.headers['x-demo-user']
    if (this.demoUsers && typeof name === 'string' && Object.hasOwn(this.demoUsers, name)) {
      return this.demoUsers[name]
    }
    return null
  }

  /**
   * Detailed authentication result.  `forRequest()` below unwraps the
   * successful result to the value a host hands to relay-napi, or null.
   */
  async forRequestDetailed(request, operation = {}) {
    if (!isObject(request)) return refusal('INVALID_REQUEST', 400)
    if (requestIsClosed(request)) return refusal('REQUEST_CLOSED', 499)
    if (!isObject(operation)) return refusal('INVALID_OPERATION', 400)
    if (!isAbortSignal(operation.signal)) return refusal('INVALID_OPERATION', 400)
    if (operation.signal?.aborted) return refusal('REQUEST_CLOSED', 499)

    let principal
    if (operation.verifiedPrincipal !== undefined) {
      const marker = operation.verifiedPrincipal
      if (!marker || marker[VERIFIED_PRINCIPAL] !== this || marker.request !== request) {
        return refusal('INVALID_VERIFIED_PRINCIPAL', 401)
      }
      principal = marker.principal
    } else {
      principal = await this.#runLogin(request, operation)
    }
    if (principal === LOGIN_CANCELLED || operation.signal?.aborted) return refusal('REQUEST_CLOSED', 499)
    if (principal === LOGIN_UNAVAILABLE) return refusal('AUTHENTICATION_UNAVAILABLE', 503, true)
    if (!principal) return refusal('UNAUTHENTICATED', 401)

    return this.#issuePrincipal(principal, operation)
  }

  #issuePrincipal(principal, operation = {}) {
    if (!isObject(operation)) return refusal('INVALID_OPERATION', 400)
    if (operation.signal?.aborted) return refusal('REQUEST_CLOSED', 499)
    let operationScopes
    try {
      if (operation.scope !== undefined && operation.scopes !== undefined) return refusal('INVALID_OPERATION', 400)
      operationScopes = parseScopes(operation.scope ?? operation.scopes, 'operation.scope', { required: false })
      if ((operation.scope !== undefined || operation.scopes !== undefined) && operationScopes.length === 0) {
        return refusal('INVALID_OPERATION', 400)
      }
    } catch {
      return refusal('INVALID_OPERATION', 400)
    }
    const allowed = new Set(principal.scopes)
    if (operationScopes.some((scope) => !allowed.has(scope))) return refusal('INSUFFICIENT_SCOPE', 403)
    const scopes = operationScopes.length === 0 ? principal.scopes : operationScopes

    let hostExpiresAt
    try {
      const principalExpiry = normalizeHostExpiry(principal.hostExpiresAt, 'principal.hostExpiresAt')
      const operationExpiry = normalizeHostExpiry(operation.hostExpiresAt ?? operation.hostExpiry, 'hostExpiresAt')
      hostExpiresAt = principalExpiry === undefined
        ? operationExpiry
        : operationExpiry === undefined
          ? principalExpiry
          : Math.min(principalExpiry, operationExpiry)
    } catch {
      return refusal('INVALID_OPERATION', 400)
    }
    const now = Math.floor(Date.now() / 1_000)
    const lifetimeValue = operation.lifetimeSeconds === undefined ? this.lifetimeSeconds : operation.lifetimeSeconds
    if (typeof lifetimeValue !== 'number' || !Number.isFinite(lifetimeValue) || lifetimeValue <= 0) {
      return refusal('INVALID_OPERATION', 400)
    }
    const lifetime = Math.min(this.lifetimeSeconds, MAX_TOKEN_LIFETIME_SECONDS, Math.floor(lifetimeValue))
    if (lifetime < 1) return refusal('INVALID_OPERATION', 400)
    let exp = now + lifetime
    if (hostExpiresAt !== undefined) exp = Math.min(exp, Math.floor(hostExpiresAt))
    if (exp <= now) return refusal('HOST_SESSION_EXPIRED', 401)

    const refreshLead = clampRefreshLead(exp - now, operation.refreshLeadSeconds ?? this.refreshLeadSeconds)
    if (refreshLead === null) return refusal('INVALID_OPERATION', 400)
    // Operation fields can be supplied by host code with getters. Re-check
    // after all validation and immediately before signing so a cancellation
    // observed during validation can never produce a relay token.
    if (operation.signal?.aborted) return refusal('REQUEST_CLOSED', 499)

    const claims = {
      iss: this.issuer,
      aud: this.audience[0],
      sub: principal.sub,
      ...(principal.tenant_id === undefined ? {} : { tenant_id: principal.tenant_id }),
      scope: scopes.join(' '),
      iat: now,
      exp,
      // RS256 signatures are deterministic for identical bytes.  A jti makes
      // every request/upgrade token fresh even when minted in one second.
      jti: crypto.randomUUID(),
    }
    const header = base64url(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: this.kid }))
    const encodedClaims = base64url(JSON.stringify(claims))
    const signature = crypto.sign('RSA-SHA256', Buffer.from(`${header}.${encodedClaims}`), this.privateKey)
    const token = `${header}.${encodedClaims}.${base64url(signature)}`
    const options = freezeRelayOptions(token, this.credentialHeaders)
    return Object.freeze({
      ok: true,
      principal,
      options,
      relayOptions: options,
      expiresAt: exp,
      hostExpiresAt,
      refreshAt: exp - refreshLead,
      lifetimeSeconds: exp - now,
      scope: scopes.join(' '),
    })
  }

  async forRequest(request, operation = {}) {
    const result = await this.forRequestDetailed(request, operation)
    if (result.ok) return result
    if (result.retryable) throw new ConsumerAuthUnavailableError(
      result.code === 'AUTHENTICATION_UNAVAILABLE' ? 'HOST_AUTH_UNAVAILABLE' : result.code,
    )
    return null
  }
}

const normalizeConfig = (options) => {
  if (!isObject(options)) throw new ConsumerAuthConfigError('options must be an object')
  const issuer = safeString(options.issuer, 'issuer')
  const audience = parseAudience(options.audience)
  const kid = safeString(options.kid, 'kid', { max: 128 })
  const privateKey = readPrivateKey(options)
  const lifetimeSeconds = parseLifetime(options.lifetimeSeconds ?? DEFAULT_TOKEN_LIFETIME_SECONDS)
  const loginTimeoutMs = parseLoginTimeout(options.loginTimeoutMs ?? DEFAULT_LOGIN_TIMEOUT_MS)
  const refreshLeadSeconds = options.refreshLeadSeconds === undefined
    ? DEFAULT_REFRESH_LEAD_SECONDS
    : parsePositiveInteger(options.refreshLeadSeconds, 'refreshLeadSeconds', 0, MAX_TOKEN_LIFETIME_SECONDS)
  const loginProvider = options.login
  if (loginProvider !== undefined && typeof loginProvider !== 'function') {
    throw new ConsumerAuthConfigError('login must be a function')
  }
  const demoValue = options.demoUsers !== undefined ? options.demoUsers : process.env.DEMO_USERS
  const demoUsers = parseDemoUsers(demoValue)
  if (!loginProvider && demoUsers === null) {
    throw new ConsumerAuthConfigError('login is required when DEMO_USERS is not configured')
  }
  const customHeaders = options.credentialHeaders ?? []
  if (!Array.isArray(customHeaders)) throw new ConsumerAuthConfigError('credentialHeaders must be an array')
  const credentialHeaders = [...new Set([...DEFAULT_CREDENTIAL_HEADERS, ...customHeaders.map(safeHeaderName)])]
  return {
    issuer,
    audience,
    kid,
    privateKey,
    lifetimeSeconds,
    loginTimeoutMs,
    refreshLeadSeconds,
    credentialHeaders,
    demoUsers,
    loginProvider,
  }
}

const createConsumerAuth = (options) => new ConsumerAuth(normalizeConfig(options))

const envConfig = (env = process.env) => {
  const lifetimeRaw = env.CONSUMER_JWT_LIFETIME_SECONDS
  let lifetimeSeconds
  if (lifetimeRaw !== undefined) {
    if (!/^\d+$/u.test(lifetimeRaw)) throw new ConsumerAuthConfigError('CONSUMER_JWT_LIFETIME_SECONDS must be an integer')
    lifetimeSeconds = Number(lifetimeRaw)
  }
  return {
    issuer: env.CONSUMER_JWT_ISSUER,
    audience: env.CONSUMER_JWT_AUDIENCE,
    kid: env.CONSUMER_JWT_KID,
    privateKeyPath: env.CONSUMER_JWT_KEY,
    demoUsers: env.DEMO_USERS,
    ...(lifetimeSeconds === undefined ? {} : { lifetimeSeconds }),
  }
}

const createConsumerAuthFromEnv = (options = {}) => {
  if (!isObject(options)) throw new ConsumerAuthConfigError('options must be an object')
  const { env = process.env, ...overrides } = options
  return createConsumerAuth({ ...envConfig(env), ...overrides })
}

module.exports = {
  ConsumerAuth,
  ConsumerAuthConfigError,
  ConsumerAuthUnavailableError,
  DEFAULT_CREDENTIAL_HEADERS,
  DEFAULT_LOGIN_TIMEOUT_MS,
  DEFAULT_REFRESH_LEAD_SECONDS,
  DEFAULT_TOKEN_LIFETIME_SECONDS,
  MAX_LOGIN_TIMEOUT_MS,
  MAX_TOKEN_LIFETIME_SECONDS,
  createConsumerAuth,
  createConsumerAuthFromEnv,
  parseDemoUsers,
}
