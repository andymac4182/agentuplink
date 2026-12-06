'use strict'
// A host's `onEvent` that throws -- or returns a promise that rejects --
// must not take the client down: later events still arrive, and each error
// is reported as a process warning, not lost.  The relay refuses every
// connection, so the supervisor produces events in a steady loop.

const { assert, options, until, run } = require('./scenario')
const { startClient } = require('@agentuplink/client-napi')

run(async () => {
  const warnings = []
  process.on('warning', (warning) => warnings.push(warning))
  const seen = []
  startClient(options(), (event) => {
    seen.push(event)
    if (seen.length === 1) throw new Error('synthetic host bug, thrown')
    if (seen.length === 2) return Promise.reject(new Error('synthetic host bug, rejected'))
    return undefined
  })
  // Without the guard the first event's throw is an uncaught exception and
  // this process is gone before a second event.
  await until('events after the throw', () => seen.length >= 6)
  await until('both errors reported', () => warnings.length >= 2)
  for (const [index, text] of ['synthetic host bug, thrown', 'synthetic host bug, rejected'].entries()) {
    const warning = warnings[index]
    assert.strictEqual(warning.name, 'ClientEventHandlerWarning')
    assert.strictEqual(warning.code, 'CLIENT_EVENT_HANDLER_THREW')
    assert.ok(warning.cause instanceof Error, 'the thrown error is kept as the cause')
    assert.strictEqual(warning.cause.message, text)
  }
  assert.strictEqual(warnings.length, 2, 'one warning for each error')
})
