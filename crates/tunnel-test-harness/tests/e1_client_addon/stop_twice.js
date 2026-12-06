'use strict'
// `stop()` is idempotent (review round 2, item 4): calling it again -- two
// handlers reacting to the same quit, say -- is the same ordered stop, not a
// request to abandon it.  The relay accepts and never answers, so the
// client is in a connect attempt: the phase in which a second request used
// to end it `CANCELLED`.  `abort()` is the explicit way to abandon.

const { assert, options, sleep, run } = require('./scenario')
const { startClient } = require('@agentuplink/client-napi')

run(async () => {
  const seen = []
  const client = startClient(options(), (event) => seen.push(event))
  await sleep(300)
  assert.strictEqual(JSON.parse(client.status()).state, 'connecting')
  const first = client.stop()
  const second = client.stop()
  const third = client.stop()
  assert.ok(first instanceof Promise, 'stop() returns a promise')
  assert.strictEqual(second, first, 'the same promise every time')
  assert.strictEqual(third, first)
  await client.wait()
  assert.strictEqual(await first, undefined)
  assert.strictEqual(seen.filter((event) => event.type === 'stopped').length, 1)
  assert.strictEqual(seen[seen.length - 1].type, 'stopped')
  // After the end: still the same answer, and nothing happens.
  assert.strictEqual(client.stop(), first)
  await client.stop()
  await client.abort()
  client.reconnectNow()
  await client.wait()
  assert.strictEqual(seen.filter((event) => event.type === 'stopped').length, 1)

  // abort() abandons a connect attempt in flight: `wait()` rejects
  // CANCELLED, and the promise abort() returns still does not reject.
  const again = []
  const aborted = startClient(options(), (event) => again.push(event))
  await sleep(300)
  const done = aborted.abort()
  assert.strictEqual(aborted.abort(), done, 'abort() is idempotent too')
  assert.strictEqual(aborted.stop(), done, 'and stop() after it changes nothing')
  const error = await aborted.wait().then(
    () => assert.fail('wait() resolved although the attempt was abandoned'),
    (reason) => reason,
  )
  assert.strictEqual(error.code, 'CANCELLED')
  assert.strictEqual(await done, undefined)
  assert.ok(!again.some((event) => event.type === 'stopped'), 'nothing stopped in order')
})
