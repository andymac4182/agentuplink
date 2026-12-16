'use strict'
// A terminal cause rejects `wait()` with an Error whose `code` is the cause
// code -- the vocabulary of the `tunnel-exit-node` executable -- so a host
// never parses a message.  Errors thrown by `startClient` carry one too.

const { assert, options, run } = require('./scenario')
const { startClient } = require('@agentuplink/client-napi')

run(async () => {
  // Reconnect off and a relay that refuses: the first failure is terminal.
  const seen = []
  const client = startClient(options({ reconnect: false }), (event) => seen.push(event))
  const error = await client.wait().then(
    () => assert.fail('wait() resolved although nothing was stopped'),
    (reason) => reason,
  )
  assert.ok(error instanceof Error)
  assert.strictEqual(error.code, 'TRANSPORT_ERROR')
  assert.ok(error.message.startsWith('TRANSPORT_ERROR: '), error.message)
  assert.ok(!seen.some((event) => event.type === 'stopped'), 'nothing was stopped')
  // The same rejection again, not a hang.
  const again = await client.wait().then(() => null, (reason) => reason)
  assert.strictEqual(again && again.code, 'TRANSPORT_ERROR')

  const thrown = (change) => {
    try {
      startClient(options(change), () => {})
    } catch (reason) {
      return reason
    }
    return assert.fail('startClient accepted invalid options')
  }
  assert.strictEqual(thrown({ profileToml: 'device_id = 7' }).code, 'INVALID_CONFIG')
  const credential = thrown({ privateKeyPem: 'not a key' })
  assert.strictEqual(credential.code, 'CREDENTIAL_ERROR')
  assert.ok(!credential.message.includes('not a key'), 'no key text in the message')
})
