'use strict'

const ADDON = '@agentuplink/relay-napi'
const DEVICE_CREDENTIAL_CODES = new Set([
  'INVALID_CREDENTIAL',
  'CREDENTIAL_CONFLICT',
  'CREDENTIAL_BUSY',
  'RELAY_STOPPED',
  'CREDENTIAL_OUTCOME_UNKNOWN',
  'CREDENTIAL_UNAVAILABLE',
])
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const CONSTRUCTION = Symbol('sdk relay construction')

function nativeUnavailable() {
  const error = new Error('the optional @agentuplink/relay-napi package is required for the relay role')
  error.code = 'NATIVE_RELAY_UNAVAILABLE'
  return error
}

function addon() {
  try {
    return require(ADDON)
  } catch (error) {
    if (error && error.code === 'MODULE_NOT_FOUND') throw nativeUnavailable()
    throw error
  }
}

class EmbeddedRelay {
  #native

  constructor(native, token) {
    if (token !== CONSTRUCTION || !native || typeof native !== 'object') {
      throw new TypeError('EmbeddedRelay instances are created by EmbeddedRelay.start')
    }
    this.#native = native
  }

  static async start(configPath) {
    if (typeof configPath !== 'string' || configPath.length === 0) {
      const error = new TypeError('configPath must be a non-empty string')
      error.code = 'INVALID_CONFIG'
      throw error
    }
    const started = await addon().EmbeddedRelay.start(configPath)
    return new EmbeddedRelay(started, CONSTRUCTION)
  }

  static isDeviceCredentialError(error) {
    if (!(error instanceof Error) || !DEVICE_CREDENTIAL_CODES.has(error.code)) return false
    if (error.code === 'INVALID_CREDENTIAL') return error.credentialId === undefined
    return typeof error.credentialId === 'string' && UUID.test(error.credentialId)
  }

  get pathPrefix() {
    return this.#native.pathPrefix
  }

  get wellKnownPath() {
    return this.#native.wellKnownPath
  }

  ready() {
    return this.#native.ready()
  }

  handleRequest(request, response, options) {
    return this.#native.handleRequest(request, response, options)
  }

  handleUpgrade(request, socket, head, options) {
    return this.#native.handleUpgrade(request, socket, head, options)
  }

  shutdown() {
    return this.#native.shutdown()
  }

  metrics() {
    return this.#native.metrics()
  }

  addDeviceCredential(input) {
    return this.#native.addDeviceCredential(input)
  }

  isDeviceCredentialActive(input) {
    return this.#native.isDeviceCredentialActive(input)
  }

  reloadPeerKeys() {
    return this.#native.reloadPeerKeys()
  }

  get stopped() {
    return this.#native.stopped
  }
}

async function startRelay(configPath) {
  return EmbeddedRelay.start(configPath)
}

function initLogging() {
  return addon().initLogging()
}

function getVersion() {
  return addon().version
}

const exported = {
  EmbeddedRelay,
  startRelay,
  initLogging,
  getVersion,
}

Object.defineProperty(exported, 'version', {
  enumerable: true,
  get: getVersion,
})

module.exports = exported
