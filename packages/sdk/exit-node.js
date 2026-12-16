'use strict'

const ADDON = '@agentuplink/client-napi'

function nativeUnavailable() {
  const error = new Error('the optional @agentuplink/client-napi package is required for the exit-node role')
  error.code = 'NATIVE_CLIENT_UNAVAILABLE'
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

function startExitNode(options, onEvent) {
  return addon().startClient(options, onEvent)
}

function createExitNodeCsr(deviceId) {
  return addon().createDeviceCsr(deviceId)
}

// The aliases make migration from the native package explicit while giving
// the public SDK vocabulary a role-specific primary name. Native metadata is
// lazy too, so requiring this subpath remains safe without a prebuild.
const exported = {
  startExitNode,
  createExitNodeCsr,
  startClient: startExitNode,
  createDeviceCsr: createExitNodeCsr,
}

Object.defineProperty(exported, 'EVENT_QUEUE_CAPACITY', {
  enumerable: true,
  get: () => addon().EVENT_QUEUE_CAPACITY,
})
Object.defineProperty(exported, 'version', {
  enumerable: true,
  get: () => addon().version,
})

module.exports = exported
