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
  client = startClient(options, (event) => tell({ type: 'event', event }))
  tell({ type: 'started' })
  // The explicit exit is needed: without it this process was still running
  // 30 s after the supervisor ended.
  client.wait().then(
    () => {
      tell({ type: 'ended', ok: true })
      process.exit(0)
    },
    (error) => {
      tell({ type: 'ended', ok: false, message: String(error.message) })
      process.exit(3)
    },
  )
}

port.on('message', ({ data }) => {
  try {
    if (data.type === 'start') start(data.options)
    else if (data.type === 'status') tell({ type: 'status', status: JSON.parse(client.status()) })
    else if (data.type === 'stop') client.stop()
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
