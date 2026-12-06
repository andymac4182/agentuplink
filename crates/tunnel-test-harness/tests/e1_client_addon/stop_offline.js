'use strict'
// `stop()` while no session is live -- during a connect attempt
// (STOP_DURING=connect, the relay never answers) or during the wait to
// reconnect (STOP_DURING=backoff, the relay refuses) -- is still the stop
// the host asked for: `wait()` resolves and the last event is `stopped`.

const { assert, options, sleep, until, run } = require('./scenario')
const { startClient } = require('@agentuplink/client-napi')

run(async () => {
  const during = process.env.STOP_DURING
  const seen = []
  const client = startClient(options(), (event) => seen.push(event))
  if (during === 'connect') {
    await sleep(500)
    assert.deepStrictEqual(seen, [], 'the first attempt is still connecting')
    assert.strictEqual(JSON.parse(client.status()).state, 'connecting')
  } else if (during === 'backoff') {
    await until('backoff', () => seen.some((event) => event.type === 'backoff'))
    assert.ok(!seen.some((event) => event.type === 'reconnecting'), 'still waiting to reconnect')
  } else {
    throw new Error('STOP_DURING must be connect or backoff')
  }
  client.stop()
  await client.wait()
  const last = seen[seen.length - 1]
  assert.ok(last, 'a final event was delivered before wait() resolved')
  assert.strictEqual(last.type, 'stopped')
  assert.strictEqual(last.request, 'stop request')
  assert.strictEqual(seen.filter((event) => event.type === 'stopped').length, 1)
  // Settled for good: a second wait() resolves too.
  await client.wait()
})
