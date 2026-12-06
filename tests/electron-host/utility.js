'use strict'
// The Electron utility process of the E1-15 smoke test: the client addon,
// loaded and driven the way docs/embedding.md tells an application to.  It
// speaks only over `process.parentPort`.  The addon is loaded by its package
// name: the harness runs a copy of this directory with the package assembled
// under `node_modules`.
//
// From the main process: {type: 'start', options}, {type: 'status'},
// {type: 'stop'}.  To it: 'hello', 'loaded', 'started', 'event', 'status',
// 'ended', 'failed'.

const port = process.parentPort
const tell = (message) => port.postMessage(message)

let client = null

const start = (options) => {
  const { startClient } = require('@agentuplink/client-napi')
  tell({ type: 'loaded' })
  // The callback must not throw; if it did, the addon would report a process
  // warning and keep the client running.
  client = startClient(options, (event) => tell({ type: 'event', event }))
  tell({ type: 'started' })
  // stop(), then wait(), then exit.  The explicit exit is needed: an
  // Electron utility process does not exit when it has nothing left to do
  // (measured: neither the addon nor the `message` listener below is what
  // keeps it; see docs/embedding.md).
  client.wait().then(
    () => {
      tell({ type: 'ended', ok: true })
      process.exit(0)
    },
    (error) => {
      // `error.code` is the cause code; never parse the message.
      tell({ type: 'ended', ok: false, code: error.code, message: String(error.message) })
      process.exit(3)
    },
  )
}

port.on('message', ({ data }) => {
  try {
    if (data.type === 'start') {
      if (client) throw new Error('the client is already started')
      start(data.options)
    } else if (data.type === 'status') {
      // Before `start`, and until the first snapshot exists, there is none.
      const status = client ? client.status() : null
      tell({ type: 'status', status: status === null ? null : JSON.parse(status) })
    } else if (data.type === 'stop') {
      if (client) {
        client.stop()
      } else {
        // Nothing was started: there is nothing to stop in order.
        tell({ type: 'ended', ok: true })
        process.exit(0)
      }
    }
  } catch (error) {
    tell({ type: 'failed', on: data.type, message: String(error.message) })
    process.exit(2)
  }
})

tell({
  type: 'hello',
  pid: process.pid,
  processType: process.type,
  electron: process.versions.electron,
  node: process.versions.node,
  napi: process.versions.napi,
  modules: process.versions.modules,
  arch: process.arch,
})
