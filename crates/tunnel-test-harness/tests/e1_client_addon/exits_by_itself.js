'use strict'
// After the client has ended, the addon keeps nothing alive: a Node process
// with no other work exits by itself, without `process.exit()`.  (An
// Electron utility process still needs the explicit exit, because its
// `parentPort` message listener keeps it alive; see docs/embedding.md.)

const { assert, options } = require('./scenario')
const { startClient } = require('@agentuplink/client-napi')

const seen = []
const client = startClient(options(), (event) => {
  seen.push(event)
  if (event.type === 'backoff') client.stop()
})
// Fails the scenario if the process is still here; unref'd, so it is not
// what keeps the process alive.
setTimeout(() => {
  console.error('the process did not exit by itself within 15 s of starting')
  process.exit(1)
}, 15000).unref()

client.wait().then(
  () => {
    assert.strictEqual(seen[seen.length - 1].type, 'stopped')
    console.log(JSON.stringify({ settledAt: Date.now() }))
    process.on('exit', (code) => {
      // Synchronous, at the natural end of the event loop.
      console.log(JSON.stringify({ exitedAt: Date.now(), code }))
      if (code === 0) console.log('ok')
    })
  },
  (error) => {
    console.error(error)
    process.exit(1)
  },
)
