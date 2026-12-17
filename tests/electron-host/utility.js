'use strict'
// The Electron utility process of the E1-15 smoke test: the client addon,
// loaded and driven the way docs/embedding.md tells an application to.  It
// speaks only over `process.parentPort`.  The addon is loaded by its package
// name: the harness runs a copy of this directory with the package assembled
// under `node_modules`.
//
// From the main process: {type: 'start', options}, {type: 'status'},
// {type: 'stop'}, {type: 'reconnect-now'}, {type: 'terminal-received'}.
// To it: 'hello', 'loaded',
// 'started', 'start_refused', 'event', 'status', 'reconnect_now', 'ended',
// 'failed'.

const port = process.parentPort
const tell = (message) => port.postMessage(message)

let client = null
let terminalCode = null
let receiptTimer

// postMessage queues a message. Exiting immediately can discard it on
// Windows. Stay within the main process's two-second driver-loss bound.
function finish(result, code) {
  if (terminalCode !== null) return
  terminalCode = code
  receiptTimer = setTimeout(() => process.exit(code || 1), 1500)
  tell(result)
}

// The addon as this process mapped it: the path the operating system's
// loader has for it, from the process's own diagnostic report.  In a
// packaged application it is the file under `app.asar.unpacked`; were the
// addon inside the archive, Electron would map a copy it extracted to a
// temporary file under another name, and this finds nothing.
const mappedAddon = () => {
  try {
    const objects = process.report.getReport().sharedObjects
    return objects.find((object) => /[\\/]client-napi\.node$/i.test(object)) ?? null
  } catch {
    return null
  }
}

const start = (options) => {
  const { startClient } = require('@agentuplink/client-napi')
  tell({ type: 'loaded', addon: mappedAddon() })
  // The callback must not throw; if it did, the addon would report a process
  // warning and keep the client running.
  client = startClient(options, (event) => tell({ type: 'event', event }))
  tell({ type: 'started' })
  // stop(), then wait(), then exit.  The explicit exit is needed: an
  // Electron utility process does not exit when it has nothing left to do
  // (measured: neither the addon nor the `message` listener below is what
  // keeps it; see docs/embedding.md).
  client.wait().then(
    () => finish({ type: 'ended', ok: true }, 0),
    (error) => {
      // `error.code` is the cause code; never parse the message.
      finish({ type: 'ended', ok: false, code: error.code, message: String(error.message) }, 3)
    },
  )
}

port.on('message', ({ data }) => {
  if (terminalCode !== null) {
    if (data.type === 'terminal-received') {
      clearTimeout(receiptTimer)
      process.exit(terminalCode)
    }
    return
  }
  try {
    if (data.type === 'start') {
      if (client) {
        // A `Client` is single-use and this process runs one.  A second
        // `start` -- a duplicated message, a retried handler -- is refused
        // and said so; it must not take the running client down with it.
        tell({ type: 'start_refused', reason: 'already_started' })
        return
      }
      start(data.options)
    } else if (data.type === 'status') {
      // Before `start`, and until the first snapshot exists, there is none.
      const status = client ? client.status() : null
      tell({ type: 'status', status: status === null ? null : JSON.parse(status) })
    } else if (data.type === 'reconnect-now') {
      // Cuts the wait to reconnect short; does nothing in any other state.
      if (client) client.reconnectNow()
      tell({ type: 'reconnect_now', reason: data.reason, started: client !== null })
    } else if (data.type === 'stop') {
      if (client) {
        // Idempotent: a second `stop` is the same ordered stop.
        client.stop()
      } else {
        // Nothing was started: there is nothing to stop in order.
        finish({ type: 'ended', ok: true }, 0)
      }
    }
  } catch (error) {
    finish({ type: 'failed', on: data.type, message: String(error.message) }, 2)
  }
})

tell({
  type: 'hello',
  pid: process.pid,
  processType: process.type,
  script: __filename,
  electron: process.versions.electron,
  node: process.versions.node,
  napi: process.versions.napi,
  modules: process.versions.modules,
  arch: process.arch,
})
